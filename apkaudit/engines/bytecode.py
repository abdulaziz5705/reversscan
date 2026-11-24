"""
Decoded Dalvik bytecode, shared by every engine that reads code.

androguard hands out instructions as objects whose operands must be unpacked tag
by tag. Doing that once here means E3 and E4 agree on what an instruction's
registers, literal and reference are, and on how an offset maps to an index —
which matters because `get_xref_from()` reports call sites by byte offset.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# androguard operand tags (androguard.core.dex.Operand)
OP_REGISTER = 0
OP_LITERAL = 1
KIND_METH = 256
KIND_STRING = 257
KIND_FIELD = 258
KIND_TYPE = 259

# Opcodes whose first register operand is the destination.
DEFINES_FIRST_REG = (
    "const", "move", "new-instance", "new-array", "filled-new-array",
    "sget", "iget", "aget", "array-length", "instance-of", "check-cast",
    "neg-", "not-", "int-to", "long-to", "float-to", "double-to",
    "add-", "sub-", "mul-", "div-", "rem-", "and-", "or-", "xor-",
    "shl-", "shr-", "ushr-", "cmp", "rsub-",
)


def split_ref(ref: str | None) -> tuple[str, str]:
    """'Lcom/x/A;->m(Ljava/lang/String;)V' -> ('Lcom/x/A;', 'm')."""
    if not ref or "->" not in ref:
        return "", ""
    cls, rest = ref.split("->", 1)
    return cls, rest.split("(", 1)[0]


@dataclass
class Instr:
    """One decoded instruction with its offset and operands flattened."""
    index: int
    offset: int
    name: str
    regs: tuple[int, ...] = ()
    literal: int | None = None
    ref: str | None = None
    ref_kind: int | None = None
    output: str = ""

    @property
    def defines_first_reg(self) -> bool:
        if self.name.startswith(("invoke", "return")):
            return False
        if self.name.startswith(("aput", "sput", "iput")):
            return False
        return self.name.startswith(DEFINES_FIRST_REG)

    @property
    def is_invoke(self) -> bool:
        return self.name.startswith("invoke")

    @property
    def is_static_invoke(self) -> bool:
        return self.name.startswith("invoke-static")

    @property
    def call_args(self) -> tuple[int, ...]:
        """
        Argument registers of an invoke, with the receiver removed.

        For `invoke-direct` on a constructor the "receiver" is the freshly
        allocated object, so the same rule applies.
        """
        if not self.is_invoke:
            return ()
        return self.regs if self.is_static_invoke else self.regs[1:]

    @property
    def receiver(self) -> int | None:
        if not self.is_invoke or self.is_static_invoke or not self.regs:
            return None
        return self.regs[0]

    @property
    def target(self) -> tuple[str, str]:
        return split_ref(self.ref)

    def disasm(self) -> str:
        return f"{self.offset:#06x}  {self.name} {self.output}".rstrip()


@dataclass
class MethodBody:
    """Decoded instruction list for one method, indexed by offset."""
    class_name: str
    method_name: str
    descriptor: str
    instrs: list[Instr] = field(default_factory=list)
    _by_offset: dict[int, int] = field(default_factory=dict)

    @classmethod
    def from_encoded(cls, class_name: str, encoded) -> MethodBody | None:
        try:
            raw = list(encoded.get_instructions())
        except Exception:  # noqa: BLE001 — a method without code, or an unparseable body
            return None
        body = cls(class_name=class_name, method_name=encoded.get_name(),
                   descriptor=encoded.get_descriptor())
        offset = 0
        for i, ins in enumerate(raw):
            regs: list[int] = []
            literal: int | None = None
            ref: str | None = None
            ref_kind: int | None = None
            try:
                operands = ins.get_operands()
            except Exception:  # noqa: BLE001
                operands = []
            for op in operands:
                tag = int(op[0])
                if tag == OP_REGISTER:
                    regs.append(int(op[1]))
                elif tag == OP_LITERAL:
                    literal = int(op[1])
                elif tag >= KIND_METH:
                    ref_kind = tag
                    ref = str(op[-1])
            try:
                out = ins.get_output()
            except Exception:  # noqa: BLE001
                out = ""
            body._by_offset[offset] = i
            body.instrs.append(Instr(
                index=i, offset=offset, name=ins.get_name(), regs=tuple(regs),
                literal=literal, ref=ref, ref_kind=ref_kind, output=(out or "").strip(),
            ))
            offset += ins.get_length()
        return body

    @classmethod
    def from_analysis(cls, method_analysis) -> MethodBody | None:
        """
        Decode a MethodAnalysis. `get_xref_from()` yields these rather than
        EncodedMethod, so the bytecode has to be fetched with `get_method()`.
        """
        try:
            encoded = method_analysis.get_method()
        except Exception:  # noqa: BLE001
            return None
        if encoded is None or not hasattr(encoded, "get_instructions"):
            return None
        return cls.from_encoded(str(method_analysis.class_name), encoded)

    def index_at(self, offset: int) -> int | None:
        return self._by_offset.get(offset)

    def at(self, offset: int) -> Instr | None:
        i = self.index_at(offset)
        return self.instrs[i] if i is not None else None

    def window(self, index: int, before: int = 6, after: int = 2) -> str:
        lo = max(0, index - before)
        hi = min(len(self.instrs), index + after + 1)
        lines = []
        for i in range(lo, hi):
            marker = ">>" if i == index else "  "
            lines.append(f"{marker} {self.instrs[i].disasm()}")
        return "\n".join(lines)

    def slice_lines(self, indices) -> str:
        """Render only the given instruction indices, in order, as a flow trail."""
        wanted = sorted(set(indices))
        return "\n".join(f"   {self.instrs[i].disasm()}" for i in wanted
                         if 0 <= i < len(self.instrs))

    @property
    def locator(self) -> str:
        return f"{self.class_name}->{self.method_name}{self.descriptor}"
