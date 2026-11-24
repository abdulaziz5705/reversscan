"""
Backward constant slicing over Dalvik bytecode.

E4 does not match on API names. `Cipher.getInstance(x)` is only a finding once we
know what `x` is, and `new SecretKeySpec(k, "AES")` only once we know whether `k`
came from a literal or from `SecureRandom`. So for each call site the engine walks
the register definition chain backwards until it reaches a constant or something it
cannot resolve — the approach CryptoGuard uses, at a smaller scale.

CryptoGuard's paper documents the failure mode this has to avoid: a naive def-use
analysis reports `getProperty("pass.key")` as a hardcoded key, because it sees a
string literal flowing towards a key argument without noticing the `getProperty`
call in between. The slicer therefore distinguishes "a literal reached this
argument" from "a method call reached this argument, and one of its arguments was a
literal" — see `SliceKind.FROM_CALL`.

Analysis is intra-procedural and flow-insensitive with respect to branches: it scans
linearly backwards and takes the nearest definition. That is sound enough for the
straight-line crypto setup code these rules target, and the limitation is reported
as the finding's confidence rather than hidden.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from ..bytecode import (  # re-exported: callers import these from here
    KIND_FIELD,
    KIND_METH,
    KIND_STRING,
    KIND_TYPE,
    OP_LITERAL,
    OP_REGISTER,
    Instr,
    MethodBody,
)

__all__ = [
    "Instr", "MethodBody", "SliceKind", "SliceValue", "UNRESOLVED", "resolve_register",
    "OP_REGISTER", "OP_LITERAL", "KIND_METH", "KIND_STRING", "KIND_FIELD", "KIND_TYPE",
]

MAX_DEPTH = 12

# Calls that merely re-encode a value: resolving through them preserves the
# "this came from a literal" conclusion.
_TRANSPARENT_CALLS = {
    "Ljava/lang/String;->getBytes": "BYTES",
    "Ljava/lang/String;->toCharArray": "CHARS",
    "Ljava/lang/String;->trim": "STRING",
    "Ljava/lang/String;->toLowerCase": "STRING",
    "Ljava/lang/String;->toUpperCase": "STRING",
    "Ljava/lang/String;->concat": "STRING",
    "Landroid/util/Base64;->decode": "BYTES",
    "Lorg/apache/commons/codec/binary/Hex;->decodeHex": "BYTES",
    "Ljavax/xml/bind/DatatypeConverter;->parseHexBinary": "BYTES",
}

_SECURE_RANDOM = "Ljava/security/SecureRandom;"
_UTIL_RANDOM = "Ljava/util/Random;"
_RANDOM_FILLERS = ("nextBytes", "nextInt", "nextLong", "nextDouble", "nextFloat", "generateSeed")


class SliceKind(StrEnum):
    STRING = "STRING"                      # a string literal reached the argument
    INT = "INT"                            # an integer literal reached the argument
    BYTES_FROM_LITERAL = "BYTES_FROM_LITERAL"      # literal string -> getBytes()/Base64.decode()
    CHARS_FROM_LITERAL = "CHARS_FROM_LITERAL"      # literal string -> toCharArray()
    CONST_ARRAY = "CONST_ARRAY"            # array built entirely from constants (incl. all-zero)
    FROM_SECURE_RANDOM = "FROM_SECURE_RANDOM"
    FROM_WEAK_RANDOM = "FROM_WEAK_RANDOM"
    NEW_OBJECT = "NEW_OBJECT"
    FROM_CALL = "FROM_CALL"                # a method return value; NOT a constant
    FROM_FIELD = "FROM_FIELD"
    FROM_PARAM = "FROM_PARAM"              # an incoming parameter of this method
    UNKNOWN = "UNKNOWN"


_CONSTANT_KINDS = {
    SliceKind.STRING, SliceKind.INT, SliceKind.BYTES_FROM_LITERAL,
    SliceKind.CHARS_FROM_LITERAL, SliceKind.CONST_ARRAY,
}


@dataclass(frozen=True)
class SliceValue:
    kind: SliceKind
    value: object | None = None
    detail: str | None = None
    provenance: tuple[str, ...] = ()

    @property
    def is_constant(self) -> bool:
        return self.kind in _CONSTANT_KINDS

    @property
    def is_random(self) -> bool:
        return self.kind in {SliceKind.FROM_SECURE_RANDOM, SliceKind.FROM_WEAK_RANDOM}

    def text(self) -> str:
        if self.kind in (SliceKind.STRING, SliceKind.BYTES_FROM_LITERAL,
                         SliceKind.CHARS_FROM_LITERAL, SliceKind.INT):
            return str(self.value)
        return self.detail or self.kind.value


UNRESOLVED = SliceValue(SliceKind.UNKNOWN)


def resolve_register(body: MethodBody, index: int, reg: int, depth: int = 0) -> SliceValue:
    """
    What reaches register `reg` immediately before instruction `index`?

    Scans backwards to the nearest definition. Returns FROM_PARAM when no
    definition exists earlier in the method, which for straight-line code means
    the value arrived as an argument.
    """
    if depth > MAX_DEPTH:
        return SliceValue(SliceKind.UNKNOWN, detail="slice depth limit reached")

    for i in range(index - 1, -1, -1):
        ins = body.instrs[i]
        if not ins.defines_first_reg or not ins.regs or ins.regs[0] != reg:
            continue
        return _value_of_definition(body, i, ins, reg, depth, index)

    return SliceValue(SliceKind.FROM_PARAM, detail=f"v{reg} is an incoming parameter")


def _value_of_definition(body: MethodBody, i: int, ins: Instr, reg: int, depth: int,
                         use_index: int) -> SliceValue:
    name = ins.name
    prov = (ins.disasm(),)

    if name.startswith("const-string"):
        return SliceValue(SliceKind.STRING, ins.ref, provenance=prov)

    if name.startswith("const"):
        return SliceValue(SliceKind.INT, ins.literal, provenance=prov)

    if name.startswith("move-result"):
        return _value_of_call_result(body, i, depth, prov)

    if name.startswith("move"):
        if len(ins.regs) >= 2:
            inner = resolve_register(body, i, ins.regs[1], depth + 1)
            return SliceValue(inner.kind, inner.value, inner.detail, prov + inner.provenance)
        return SliceValue(SliceKind.UNKNOWN, provenance=prov)

    if name == "new-array":
        return _value_of_array(body, i, reg, depth, prov, use_index)

    if name == "filled-new-array":
        return SliceValue(SliceKind.CONST_ARRAY, None,
                          detail="array built from registers at construction", provenance=prov)

    if name.startswith("new-instance"):
        return SliceValue(SliceKind.NEW_OBJECT, ins.ref, detail=ins.ref, provenance=prov)

    if name.startswith(("sget", "iget")):
        return SliceValue(SliceKind.FROM_FIELD, ins.ref, detail=ins.ref, provenance=prov)

    if name.startswith("check-cast"):
        inner = resolve_register(body, i, reg, depth + 1)
        return SliceValue(inner.kind, inner.value, inner.detail, prov + inner.provenance)

    return SliceValue(SliceKind.UNKNOWN, detail=name, provenance=prov)


def _value_of_call_result(body: MethodBody, move_result_index: int, depth: int,
                          prov: tuple[str, ...]) -> SliceValue:
    """`move-result*` takes the return value of the immediately preceding invoke."""
    invoke = None
    for j in range(move_result_index - 1, -1, -1):
        if body.instrs[j].is_invoke:
            invoke = body.instrs[j]
            break
        if body.instrs[j].name.startswith(("const", "move", "new-")):
            break           # an intervening definition means we lost the pairing
    if invoke is None or not invoke.ref:
        return SliceValue(SliceKind.UNKNOWN, provenance=prov)

    ref = invoke.ref
    base = ref.split("(", 1)[0]
    prov = prov + (invoke.disasm(),)

    # Re-encoding calls keep the literal conclusion intact.
    for transparent, result in _TRANSPARENT_CALLS.items():
        if base == transparent:
            source_reg = invoke.receiver if invoke.receiver is not None else (
                invoke.call_args[0] if invoke.call_args else None)
            if source_reg is None:
                return SliceValue(SliceKind.UNKNOWN, provenance=prov)
            inner = resolve_register(body, invoke.index, source_reg, depth + 1)
            if inner.kind == SliceKind.STRING:
                kind = (SliceKind.BYTES_FROM_LITERAL if result == "BYTES"
                        else SliceKind.CHARS_FROM_LITERAL if result == "CHARS"
                        else SliceKind.STRING)
                return SliceValue(kind, inner.value,
                                  detail=f"literal {inner.value!r} via {base}",
                                  provenance=prov + inner.provenance)
            return SliceValue(inner.kind, inner.value, inner.detail, prov + inner.provenance)

    if ref.startswith(_SECURE_RANDOM):
        return SliceValue(SliceKind.FROM_SECURE_RANDOM, detail=base, provenance=prov)
    if ref.startswith(_UTIL_RANDOM) or base == "Ljava/lang/Math;->random":
        return SliceValue(SliceKind.FROM_WEAK_RANDOM, detail=base, provenance=prov)

    # Anything else is a method return value. This is the distinction that keeps
    # CryptoGuard's `getProperty("pass.key")` case from being called a hardcoded key.
    return SliceValue(SliceKind.FROM_CALL, None, detail=base, provenance=prov)


def _value_of_array(body: MethodBody, new_array_index: int, reg: int, depth: int,
                    prov: tuple[str, ...], use_index: int) -> SliceValue:
    """
    Classify an array between its allocation and its use.

    An array filled by `SecureRandom.nextBytes` is not a constant, even though it
    was allocated from a constant size — getting this right is what stops the
    hardened fixture's random IV from being reported as a static one.

    The scan stops at `use_index`: instructions at or after the use site cannot
    have affected the value that reached it. Scanning the whole method instead
    made every array look modified, because the sink call itself takes the array
    as an argument.
    """
    aput_values: list[SliceValue] = []
    for j in range(new_array_index + 1, min(use_index, len(body.instrs))):
        ins = body.instrs[j]
        if ins.name.startswith("aput") and len(ins.regs) >= 2 and ins.regs[1] == reg:
            aput_values.append(resolve_register(body, j, ins.regs[0], depth + 1))
            continue
        if ins.is_invoke and reg in ins.call_args:
            ref = ins.ref or ""
            base = ref.split("(", 1)[0]
            if any(base.endswith(f) for f in _RANDOM_FILLERS):
                if ref.startswith(_SECURE_RANDOM):
                    return SliceValue(SliceKind.FROM_SECURE_RANDOM,
                                      detail=f"array filled by {base}", provenance=prov + (ins.disasm(),))
                if ref.startswith(_UTIL_RANDOM):
                    return SliceValue(SliceKind.FROM_WEAK_RANDOM,
                                      detail=f"array filled by {base}", provenance=prov + (ins.disasm(),))
            # Passed to some other method, which may well have written to it.
            return SliceValue(SliceKind.UNKNOWN,
                              detail=f"array passed to {base} before use", provenance=prov + (ins.disasm(),))

    if not aput_values:
        # Allocated and never written: a zero-filled array. For an IV or a key
        # that is the weakest possible value, so it counts as constant.
        return SliceValue(SliceKind.CONST_ARRAY, None,
                          detail="array allocated and never written (all zero bytes)", provenance=prov)
    if all(v.is_constant for v in aput_values):
        return SliceValue(SliceKind.CONST_ARRAY,
                          [v.value for v in aput_values],
                          detail=f"array built from {len(aput_values)} constant element(s)",
                          provenance=prov + tuple(p for v in aput_values for p in v.provenance))
    non_const = next(v for v in aput_values if not v.is_constant)
    return SliceValue(non_const.kind, None,
                      detail=f"array element from {non_const.detail or non_const.kind.value}",
                      provenance=prov + non_const.provenance)
