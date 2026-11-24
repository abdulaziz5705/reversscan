"""
A minimal DEX assembler, in pure Python.

Why this exists: E2 (code patterns), E3 (privacy flow) and E4 (crypto misuse) all
operate on Dalvik bytecode, so none of them can be tested without an APK that
contains real DEX. Producing one normally needs the Android SDK (`d8`) and a JVM.
Rather than make the test suite depend on a toolchain download — and rather than
test the engines against hand-made stub objects, which would only verify our
assumptions about androguard's API — this module synthesises genuine DEX that
androguard parses through its ordinary code path.

Scope is deliberately small: enough bytecode to express the API-misuse patterns
the engines look for (constant loading, method invocation, field access, object
construction), not a general-purpose compiler. There is no verifier, no register
allocator and no control flow beyond straight-line code plus `return`.

Format reference: Android "Dalvik Executable format" (dex 035) and
"Dalvik bytecode" instruction-format tables.
"""
from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field

DEX_MAGIC = b"dex\n035\x00"
HEADER_SIZE = 0x70
ENDIAN_TAG = 0x12345678

# access flags
ACC_PUBLIC = 0x0001
ACC_PRIVATE = 0x0002
ACC_STATIC = 0x0008
ACC_FINAL = 0x0010
ACC_INTERFACE = 0x0200
ACC_CONSTRUCTOR = 0x10000

# map_list item types
TYPE_HEADER_ITEM = 0x0000
TYPE_STRING_ID_ITEM = 0x0001
TYPE_TYPE_ID_ITEM = 0x0002
TYPE_PROTO_ID_ITEM = 0x0003
TYPE_FIELD_ID_ITEM = 0x0004
TYPE_METHOD_ID_ITEM = 0x0005
TYPE_CLASS_DEF_ITEM = 0x0006
TYPE_MAP_LIST = 0x1000
TYPE_TYPE_LIST = 0x1001
TYPE_CLASS_DATA_ITEM = 0x2000
TYPE_CODE_ITEM = 0x2001
TYPE_STRING_DATA_ITEM = 0x2002

NO_INDEX = 0xFFFFFFFF


def uleb128(value: int) -> bytes:
    """Unsigned LEB128, as DEX uses for counts, sizes and index deltas."""
    if value < 0:
        raise ValueError("uleb128 is unsigned")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _align(buf: bytearray, boundary: int = 4) -> None:
    while len(buf) % boundary:
        buf.append(0)


def _mutf8(s: str) -> bytes:
    """
    MUTF-8 encoding of a string, plus the terminating NUL.

    Restricted to the BMP, which is all the fixtures need; a real encoder would
    also split surrogate pairs into two three-byte sequences.
    """
    out = bytearray()
    for ch in s:
        cp = ord(ch)
        if cp == 0:
            out += b"\xc0\x80"                      # modified UTF-8 encodes NUL as two bytes
        elif cp < 0x80:
            out.append(cp)
        elif cp < 0x800:
            out.append(0xC0 | (cp >> 6))
            out.append(0x80 | (cp & 0x3F))
        elif cp < 0x10000:
            out.append(0xE0 | (cp >> 12))
            out.append(0x80 | ((cp >> 6) & 0x3F))
            out.append(0x80 | (cp & 0x3F))
        else:
            raise ValueError(f"character outside the BMP is not supported: {ch!r}")
    out.append(0)
    return bytes(out)


# ---------------------------------------------------------------------------
# Symbolic references. Instructions hold these; indices are resolved after every
# pool is finalised, because DEX requires the index tables to be sorted.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MethodRef:
    cls: str
    name: str
    proto: str          # e.g. "(Ljava/lang/String;)Ljava/security/MessageDigest;"


@dataclass(frozen=True)
class FieldRef:
    cls: str
    name: str
    type: str


@dataclass(frozen=True)
class StringRef:
    value: str


@dataclass(frozen=True)
class TypeRef:
    descriptor: str


def _parse_proto(proto: str) -> tuple[str, list[str]]:
    """'(Ljava/lang/String;I)V' -> ('V', ['Ljava/lang/String;', 'I'])."""
    if not proto.startswith("(") or ")" not in proto:
        raise ValueError(f"malformed prototype: {proto!r}")
    args_part, ret = proto[1:proto.index(")")], proto[proto.index(")") + 1:]
    args: list[str] = []
    i = 0
    while i < len(args_part):
        c = args_part[i]
        if c in "ZBSCIJFD":
            args.append(c)
            i += 1
        elif c == "[":
            j = i
            while args_part[j] == "[":
                j += 1
            if args_part[j] == "L":
                end = args_part.index(";", j) + 1
            else:
                end = j + 1
            args.append(args_part[i:end])
            i = end
        elif c == "L":
            end = args_part.index(";", i) + 1
            args.append(args_part[i:end])
            i = end
        else:
            raise ValueError(f"unsupported type char {c!r} in {proto!r}")
    return ret, args


def _shorty(ret: str, args: list[str]) -> str:
    def one(t: str) -> str:
        if t.startswith(("L", "[")):
            return "L"
        return t
    return one(ret) + "".join(one(a) for a in args)


# ---------------------------------------------------------------------------
# Instructions
# ---------------------------------------------------------------------------

@dataclass
class Insn:
    fmt: str                       # "10x" | "11x" | "12x" | "11n" | "21s" | "21c" | "22c" | "23x" | "35c"
    opcode: int
    regs: tuple[int, ...] = ()
    literal: int = 0
    ref: object | None = None      # MethodRef | FieldRef | StringRef | TypeRef

    @property
    def size_units(self) -> int:
        return {"10x": 1, "11x": 1, "12x": 1, "11n": 1,
                "21s": 2, "21c": 2, "22c": 2, "23x": 2, "31i": 3, "35c": 3}[self.fmt]

    def encode(self, resolve) -> bytes:
        idx = resolve(self.ref) if self.ref is not None else 0
        f, op, r = self.fmt, self.opcode, self.regs
        if f == "10x":
            return struct.pack("<BB", op, 0)
        if f == "11x":
            return struct.pack("<BB", op, r[0])
        if f == "12x":
            return struct.pack("<BB", op, (r[1] << 4) | (r[0] & 0xF))
        if f == "11n":
            return struct.pack("<BB", op, ((self.literal & 0xF) << 4) | (r[0] & 0xF))
        if f == "21s":
            return struct.pack("<BBh", op, r[0], self.literal)
        if f == "31i":
            return struct.pack("<BBi", op, r[0], self.literal)
        if f == "21c":
            return struct.pack("<BBH", op, r[0], idx)
        if f == "22c":
            return struct.pack("<BBH", op, (r[1] << 4) | (r[0] & 0xF), idx)
        if f == "23x":
            return struct.pack("<BBBB", op, r[0], r[1], r[2])
        if f == "35c":
            a = len(r)
            padded = list(r) + [0] * (5 - a)
            c, d, e, ff, g = padded
            return struct.pack("<BBHH", op, (a << 4) | (g & 0xF), idx,
                               (c & 0xF) | ((d & 0xF) << 4) | ((e & 0xF) << 8) | ((ff & 0xF) << 12))
        raise ValueError(f"unsupported instruction format {f}")


class MethodBuilder:
    """Straight-line bytecode for one method. Registers are plain integers."""

    def __init__(self, cls: str, name: str, proto: str, access: int, locals_: int | None = None):
        self.cls = cls
        self.name = name
        self.proto = proto
        self.access = access
        self.insns: list[Insn] = []
        ret, args = _parse_proto(proto)
        self._is_static = bool(access & ACC_STATIC)
        # Dalvik lays a frame out as [locals ... | incoming args], so `this` and
        # the declared parameters occupy the HIGHEST registers. A method that uses
        # both locals and parameters must therefore say how many locals it wants,
        # otherwise a local and `this` would be assigned the same register.
        self.ins_size = len(args) + (0 if self._is_static else 1)
        self._locals = locals_
        if self.ins_size and locals_ is None:
            self._locals = 0
        self._max_reg = -1
        self._max_outs = 0

    # -- register bookkeeping ------------------------------------------------
    def _use(self, *regs: int) -> None:
        for r in regs:
            if r > 0xF:
                raise ValueError(f"v{r}: this assembler only emits 4-bit register forms")
            self._max_reg = max(self._max_reg, r)

    @property
    def locals_size(self) -> int:
        if self._locals is not None:
            return self._locals
        return max(self._max_reg + 1, 0)

    @property
    def registers_size(self) -> int:
        return max(self.locals_size + self.ins_size, 1)

    def param_reg(self, index: int) -> int:
        """
        Register holding incoming parameter `index`. For an instance method,
        index 0 is `this` and declared parameters start at 1.
        """
        if index >= self.ins_size:
            raise IndexError(f"{self.name} has {self.ins_size} incoming registers, asked for {index}")
        return self.locals_size + index

    @property
    def outs_size(self) -> int:
        return self._max_outs

    # -- instruction helpers -------------------------------------------------
    def const4(self, reg: int, value: int) -> MethodBuilder:
        # const/4 carries a SIGNED 4-bit literal, so 8 would decode as -8.
        if not -8 <= value <= 7:
            raise ValueError(f"const/4 literal {value} out of range -8..7; use const16")
        self._use(reg)
        self.insns.append(Insn("11n", 0x12, (reg,), literal=value))
        return self

    def const16(self, reg: int, value: int) -> MethodBuilder:
        # const/16 carries a SIGNED 16-bit literal.
        if not -0x8000 <= value <= 0x7FFF:
            raise ValueError(f"const/16 literal {value} out of range; use const32")
        self._use(reg)
        self.insns.append(Insn("21s", 0x13, (reg,), literal=value))
        return self

    def const32(self, reg: int, value: int) -> MethodBuilder:
        """`const vAA, #+BBBBBBBB` (format 31i) — for literals beyond 16 bits."""
        self._use(reg)
        self.insns.append(Insn("31i", 0x14, (reg,), literal=value))
        return self

    def const_string(self, reg: int, value: str) -> MethodBuilder:
        self._use(reg)
        self.insns.append(Insn("21c", 0x1A, (reg,), ref=StringRef(value)))
        return self

    def new_instance(self, reg: int, descriptor: str) -> MethodBuilder:
        self._use(reg)
        self.insns.append(Insn("21c", 0x22, (reg,), ref=TypeRef(descriptor)))
        return self

    def new_array(self, dest: int, size_reg: int, descriptor: str) -> MethodBuilder:
        self._use(dest, size_reg)
        self.insns.append(Insn("22c", 0x23, (dest, size_reg), ref=TypeRef(descriptor)))
        return self

    def aput_byte(self, src: int, array: int, index: int) -> MethodBuilder:
        self._use(src, array, index)
        self.insns.append(Insn("23x", 0x4F, (src, array, index)))
        return self

    def move_object(self, dest: int, src: int) -> MethodBuilder:
        self._use(dest, src)
        self.insns.append(Insn("12x", 0x07, (dest, src)))
        return self

    def move_result_object(self, reg: int) -> MethodBuilder:
        self._use(reg)
        self.insns.append(Insn("11x", 0x0C, (reg,)))
        return self

    def sget_object(self, reg: int, cls: str, name: str, type_: str) -> MethodBuilder:
        self._use(reg)
        self.insns.append(Insn("21c", 0x62, (reg,), ref=FieldRef(cls, name, type_)))
        return self

    def sput_object(self, reg: int, cls: str, name: str, type_: str) -> MethodBuilder:
        self._use(reg)
        self.insns.append(Insn("21c", 0x67, (reg,), ref=FieldRef(cls, name, type_)))
        return self

    def iget_object(self, dest: int, obj: int, cls: str, name: str, type_: str) -> MethodBuilder:
        self._use(dest, obj)
        self.insns.append(Insn("22c", 0x54, (dest, obj), ref=FieldRef(cls, name, type_)))
        return self

    def iput_object(self, src: int, obj: int, cls: str, name: str, type_: str) -> MethodBuilder:
        self._use(src, obj)
        self.insns.append(Insn("22c", 0x5B, (src, obj), ref=FieldRef(cls, name, type_)))
        return self

    def _invoke(self, opcode: int, cls: str, name: str, proto: str, regs: list[int]) -> MethodBuilder:
        if len(regs) > 5:
            raise ValueError("invoke with more than 5 registers needs format 3rc")
        self._use(*regs)
        self._max_outs = max(self._max_outs, len(regs))
        self.insns.append(Insn("35c", opcode, tuple(regs), ref=MethodRef(cls, name, proto)))
        return self

    def invoke_virtual(self, cls, name, proto, regs) -> MethodBuilder:
        return self._invoke(0x6E, cls, name, proto, regs)

    def invoke_direct(self, cls, name, proto, regs) -> MethodBuilder:
        return self._invoke(0x70, cls, name, proto, regs)

    def invoke_static(self, cls, name, proto, regs) -> MethodBuilder:
        return self._invoke(0x71, cls, name, proto, regs)

    def invoke_interface(self, cls, name, proto, regs) -> MethodBuilder:
        return self._invoke(0x72, cls, name, proto, regs)

    def return_void(self) -> MethodBuilder:
        self.insns.append(Insn("10x", 0x0E))
        return self

    def return_value(self, reg: int) -> MethodBuilder:
        """`return vAA` — for 32-bit primitive returns (int, boolean, float)."""
        self._use(reg)
        self.insns.append(Insn("11x", 0x0F, (reg,)))
        return self

    def return_object(self, reg: int) -> MethodBuilder:
        self._use(reg)
        self.insns.append(Insn("11x", 0x11, (reg,)))
        return self


@dataclass
class ClassBuilder:
    descriptor: str
    super_: str = "Ljava/lang/Object;"
    access: int = ACC_PUBLIC
    interfaces: list[str] = field(default_factory=list)
    methods: list[MethodBuilder] = field(default_factory=list)
    static_fields: list[tuple[str, str]] = field(default_factory=list)   # (name, type)
    instance_fields: list[tuple[str, str]] = field(default_factory=list)
    source_file: str | None = None

    def add_method(self, name: str, proto: str, *, access: int = ACC_PUBLIC | ACC_STATIC,
                   locals_: int | None = None) -> MethodBuilder:
        m = MethodBuilder(self.descriptor, name, proto, access, locals_)
        self.methods.append(m)
        return m

    def add_static_field(self, name: str, type_: str) -> ClassBuilder:
        self.static_fields.append((name, type_))
        return self

    def add_instance_field(self, name: str, type_: str) -> ClassBuilder:
        self.instance_fields.append((name, type_))
        return self


class DexBuilder:
    """Collects classes, then emits a single valid DEX blob."""

    def __init__(self) -> None:
        self.classes: list[ClassBuilder] = []

    def add_class(self, descriptor: str, *, super_: str = "Ljava/lang/Object;",
                  access: int = ACC_PUBLIC, interfaces: list[str] | None = None,
                  source_file: str | None = None) -> ClassBuilder:
        c = ClassBuilder(descriptor, super_, access, list(interfaces or []), source_file=source_file)
        self.classes.append(c)
        return c

    # -- pool collection -----------------------------------------------------
    def _collect(self):
        strings: set[str] = set()
        types: set[str] = set()
        protos: set[str] = set()
        fields: set[FieldRef] = set()
        methods: set[MethodRef] = set()

        def add_type(t: str):
            types.add(t)
            strings.add(t)

        def add_proto(p: str):
            protos.add(p)
            ret, args = _parse_proto(p)
            add_type(ret)
            for a in args:
                add_type(a)
            strings.add(_shorty(ret, args))

        for c in self.classes:
            add_type(c.descriptor)
            add_type(c.super_)
            for i in c.interfaces:
                add_type(i)
            if c.source_file:
                strings.add(c.source_file)
            for name, t in list(c.static_fields) + list(c.instance_fields):
                strings.add(name)
                add_type(t)
                fields.add(FieldRef(c.descriptor, name, t))
            for m in c.methods:
                strings.add(m.name)
                add_proto(m.proto)
                methods.add(MethodRef(c.descriptor, m.name, m.proto))
                for insn in m.insns:
                    ref = insn.ref
                    if isinstance(ref, StringRef):
                        strings.add(ref.value)
                    elif isinstance(ref, TypeRef):
                        add_type(ref.descriptor)
                    elif isinstance(ref, FieldRef):
                        add_type(ref.cls)
                        add_type(ref.type)
                        strings.add(ref.name)
                        fields.add(ref)
                    elif isinstance(ref, MethodRef):
                        add_type(ref.cls)
                        add_proto(ref.proto)
                        strings.add(ref.name)
                        methods.add(ref)

        # DEX requires every index table sorted. String order is by UTF-16 code
        # point, which for the BMP is Python's own string order.
        self.string_list = sorted(strings)
        self.string_idx = {s: i for i, s in enumerate(self.string_list)}

        self.type_list = sorted(types, key=lambda t: self.string_idx[t])
        self.type_idx = {t: i for i, t in enumerate(self.type_list)}

        def proto_key(p: str):
            ret, args = _parse_proto(p)
            return (self.type_idx[ret], [self.type_idx[a] for a in args])
        self.proto_list = sorted(protos, key=proto_key)
        self.proto_idx = {p: i for i, p in enumerate(self.proto_list)}

        self.field_list = sorted(
            fields, key=lambda f: (self.type_idx[f.cls], self.string_idx[f.name], self.type_idx[f.type]))
        self.field_idx = {f: i for i, f in enumerate(self.field_list)}

        self.method_list = sorted(
            methods, key=lambda m: (self.type_idx[m.cls], self.string_idx[m.name], self.proto_idx[m.proto]))
        self.method_idx = {m: i for i, m in enumerate(self.method_list)}

    def _resolve(self, ref) -> int:
        if isinstance(ref, StringRef):
            return self.string_idx[ref.value]
        if isinstance(ref, TypeRef):
            return self.type_idx[ref.descriptor]
        if isinstance(ref, FieldRef):
            return self.field_idx[ref]
        if isinstance(ref, MethodRef):
            return self.method_idx[ref]
        raise TypeError(f"cannot resolve {ref!r}")

    # -- emission ------------------------------------------------------------
    def build(self) -> bytes:
        self._collect()
        data = bytearray()
        data_base = 0          # filled in once the fixed tables are sized

        n_str, n_typ = len(self.string_list), len(self.type_list)
        n_pro, n_fld = len(self.proto_list), len(self.field_list)
        n_mth, n_cls = len(self.method_list), len(self.classes)

        string_ids_off = HEADER_SIZE
        type_ids_off = string_ids_off + 4 * n_str
        proto_ids_off = type_ids_off + 4 * n_typ
        field_ids_off = proto_ids_off + 12 * n_pro
        method_ids_off = field_ids_off + 8 * n_fld
        class_defs_off = method_ids_off + 8 * n_mth
        data_base = class_defs_off + 32 * n_cls
        while data_base % 4:
            data_base += 1

        def off(local: int) -> int:
            return data_base + local

        # 1. type_lists (4-aligned), deduplicated by content
        _align(data)
        type_list_offs: dict[tuple[str, ...], int] = {}

        def emit_type_list(types: list[str]) -> int:
            if not types:
                return 0
            key = tuple(types)
            if key in type_list_offs:
                return type_list_offs[key]
            _align(data)
            here = off(len(data))
            data.extend(struct.pack("<I", len(types)))
            for t in types:
                data.extend(struct.pack("<H", self.type_idx[t]))
            type_list_offs[key] = here
            return here

        proto_param_offs: dict[str, int] = {}
        for p in self.proto_list:
            _ret, args = _parse_proto(p)
            proto_param_offs[p] = emit_type_list(args)
        interface_offs: dict[str, int] = {}
        for c in self.classes:
            interface_offs[c.descriptor] = emit_type_list(c.interfaces)

        # 2. string_data_items
        string_data_offs: list[int] = []
        for s in self.string_list:
            string_data_offs.append(off(len(data)))
            encoded = _mutf8(s)
            data.extend(uleb128(len(s)))        # length in UTF-16 code units
            data.extend(encoded)

        # 3. code_items (4-aligned)
        code_offs: dict[tuple[str, str, str], int] = {}
        for c in self.classes:
            for m in c.methods:
                if c.access & ACC_INTERFACE:
                    continue
                _align(data)
                here = off(len(data))
                body = bytearray()
                for insn in m.insns:
                    enc = insn.encode(self._resolve)
                    assert len(enc) == insn.size_units * 2, (insn.fmt, len(enc))
                    body.extend(enc)
                insns_units = len(body) // 2
                data.extend(struct.pack("<HHHHII",
                                        m.registers_size, m.ins_size, m.outs_size,
                                        0,                      # tries_size
                                        0,                      # debug_info_off
                                        insns_units))
                data.extend(body)
                if insns_units % 2:
                    data.extend(b"\x00\x00")    # padding to 4-byte boundary
                code_offs[(c.descriptor, m.name, m.proto)] = here

        # 4. class_data_items
        class_data_offs: dict[str, int] = {}
        for c in self.classes:
            if not (c.static_fields or c.instance_fields or c.methods):
                class_data_offs[c.descriptor] = 0
                continue
            here = off(len(data))
            direct, virtual = [], []
            for m in c.methods:
                if m.access & (ACC_STATIC | ACC_PRIVATE | ACC_CONSTRUCTOR):
                    direct.append(m)
                else:
                    virtual.append(m)
            data.extend(uleb128(len(c.static_fields)))
            data.extend(uleb128(len(c.instance_fields)))
            data.extend(uleb128(len(direct)))
            data.extend(uleb128(len(virtual)))

            # `owner` is passed in rather than captured: these helpers are defined
            # inside the class loop, and a closure over the loop variable would
            # read whatever class the loop had reached by call time.
            def emit_fields(pairs, access, owner):
                prev = 0
                keyed = sorted(pairs, key=lambda p: self.field_idx[FieldRef(owner, p[0], p[1])])
                for name, t in keyed:
                    idx = self.field_idx[FieldRef(owner, name, t)]
                    data.extend(uleb128(idx - prev))
                    data.extend(uleb128(access))
                    prev = idx

            emit_fields(c.static_fields, ACC_PUBLIC | ACC_STATIC, c.descriptor)
            emit_fields(c.instance_fields, ACC_PUBLIC, c.descriptor)

            def emit_methods(ms, owner):
                prev = 0
                keyed = sorted(ms, key=lambda m: self.method_idx[MethodRef(owner, m.name, m.proto)])
                for m in keyed:
                    idx = self.method_idx[MethodRef(owner, m.name, m.proto)]
                    data.extend(uleb128(idx - prev))
                    data.extend(uleb128(m.access))
                    data.extend(uleb128(code_offs.get((owner, m.name, m.proto), 0)))
                    prev = idx

            emit_methods(direct, c.descriptor)
            emit_methods(virtual, c.descriptor)
            class_data_offs[c.descriptor] = here

        # 5. map_list (4-aligned, entries sorted by offset)
        _align(data)
        map_off = off(len(data))
        entries = [(TYPE_HEADER_ITEM, 1, 0), (TYPE_STRING_ID_ITEM, n_str, string_ids_off)]
        if n_typ:
            entries.append((TYPE_TYPE_ID_ITEM, n_typ, type_ids_off))
        if n_pro:
            entries.append((TYPE_PROTO_ID_ITEM, n_pro, proto_ids_off))
        if n_fld:
            entries.append((TYPE_FIELD_ID_ITEM, n_fld, field_ids_off))
        if n_mth:
            entries.append((TYPE_METHOD_ID_ITEM, n_mth, method_ids_off))
        entries.append((TYPE_CLASS_DEF_ITEM, n_cls, class_defs_off))
        if type_list_offs:
            entries.append((TYPE_TYPE_LIST, len(type_list_offs), min(type_list_offs.values())))
        entries.append((TYPE_STRING_DATA_ITEM, n_str, string_data_offs[0] if string_data_offs else 0))
        if code_offs:
            entries.append((TYPE_CODE_ITEM, len(code_offs), min(code_offs.values())))
        real_class_data = {k: v for k, v in class_data_offs.items() if v}
        if real_class_data:
            entries.append((TYPE_CLASS_DATA_ITEM, len(real_class_data), min(real_class_data.values())))
        entries.append((TYPE_MAP_LIST, 1, map_off))
        entries.sort(key=lambda e: e[2])
        data.extend(struct.pack("<I", len(entries)))
        for t, size, offset in entries:
            data.extend(struct.pack("<HHII", t, 0, size, offset))

        data_size = len(data)

        # -- fixed tables ----------------------------------------------------
        out = bytearray(b"\x00" * data_base)
        p = string_ids_off
        for o in string_data_offs:
            struct.pack_into("<I", out, p, o)
            p += 4
        p = type_ids_off
        for t in self.type_list:
            struct.pack_into("<I", out, p, self.string_idx[t])
            p += 4
        p = proto_ids_off
        for pr in self.proto_list:
            ret, args = _parse_proto(pr)
            struct.pack_into("<III", out, p,
                             self.string_idx[_shorty(ret, args)], self.type_idx[ret], proto_param_offs[pr])
            p += 12
        p = field_ids_off
        for f in self.field_list:
            struct.pack_into("<HHI", out, p,
                             self.type_idx[f.cls], self.type_idx[f.type], self.string_idx[f.name])
            p += 8
        p = method_ids_off
        for m in self.method_list:
            struct.pack_into("<HHI", out, p,
                             self.type_idx[m.cls], self.proto_idx[m.proto], self.string_idx[m.name])
            p += 8
        p = class_defs_off
        for c in self.classes:
            struct.pack_into(
                "<IIIIIIII", out, p,
                self.type_idx[c.descriptor],
                c.access,
                self.type_idx[c.super_] if c.super_ else NO_INDEX,
                interface_offs[c.descriptor],
                self.string_idx[c.source_file] if c.source_file else NO_INDEX,
                0,                                      # annotations_off
                class_data_offs[c.descriptor],
                0,                                      # static_values_off
            )
            p += 32

        out.extend(data)

        # -- header ----------------------------------------------------------
        struct.pack_into("<8s", out, 0, DEX_MAGIC)
        struct.pack_into(
            "<IIIIIIIIIIIIIIIIIIII", out, 32,
            len(out),           # file_size
            HEADER_SIZE,
            ENDIAN_TAG,
            0, 0,               # link_size, link_off
            map_off,
            n_str, string_ids_off if n_str else 0,
            n_typ, type_ids_off if n_typ else 0,
            n_pro, proto_ids_off if n_pro else 0,
            n_fld, field_ids_off if n_fld else 0,
            n_mth, method_ids_off if n_mth else 0,
            n_cls, class_defs_off if n_cls else 0,
            data_size, data_base,
        )
        # signature over everything after it, then checksum over everything after itself
        struct.pack_into("<20s", out, 12, hashlib.sha1(bytes(out[32:])).digest())
        struct.pack_into("<I", out, 8, zlib.adler32(bytes(out[12:])) & 0xFFFFFFFF)
        return bytes(out)
