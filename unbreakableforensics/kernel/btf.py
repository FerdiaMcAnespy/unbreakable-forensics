"""Parse the kernel's BPF Type Format (BTF) type information.

The binary layout follows the kernel documentation, Documentation/bpf/btf.rst
(Linux v6.1): a 24-byte header, a type section of ``btf_type`` records (each
possibly followed by kind-specific data) and a string section. Type ID 0 is
``void``; real types are numbered from 1 in the order they appear.

A kernel built with ``CONFIG_DEBUG_INFO_BTF`` keeps its BTF in the ``.BTF``
section of the kernel image, so a full RAM capture normally contains it.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

BTF_MAGIC = 0xEB9F
HEADER_PREFIX = b"\x9f\xeb\x01\x00\x18\x00\x00\x00"  # magic, version 1, flags 0, hdr_len 24
HEADER_SIZE = 24

KINDS = {
    1: "INT", 2: "PTR", 3: "ARRAY", 4: "STRUCT", 5: "UNION", 6: "ENUM", 7: "FWD",
    8: "TYPEDEF", 9: "VOLATILE", 10: "CONST", 11: "RESTRICT", 12: "FUNC",
    13: "FUNC_PROTO", 14: "VAR", 15: "DATASEC", 16: "FLOAT", 17: "DECL_TAG",
    18: "TYPE_TAG", 19: "ENUM64",
}
SIZED = {"INT", "ENUM", "STRUCT", "UNION", "DATASEC", "FLOAT", "ENUM64"}
QUALIFIERS = {"TYPEDEF", "VOLATILE", "CONST", "RESTRICT", "TYPE_TAG"}
INT_SIGNED, INT_CHAR, INT_BOOL = 1, 2, 4
MAX_ARRAY_DEPTH = 64


class BtfError(ValueError):
    """The bytes are not BTF this parser understands."""


@dataclass
class Member:
    name: str
    type_id: int
    bit_offset: int
    bitfield_size: int  # 0 when the member is not a bitfield


@dataclass
class BtfType:
    id: int
    kind: str
    name: str
    vlen: int = 0
    kind_flag: bool = False
    size: int | None = None
    ref: int | None = None  # referenced type for PTR, TYPEDEF, qualifiers, VAR, FUNC
    encoding: int = 0  # INT only
    bits: int = 0  # INT only
    int_offset: int = 0  # INT only
    elem: int = 0  # ARRAY only
    nelems: int = 0  # ARRAY only
    members: list[Member] = field(default_factory=list)  # STRUCT, UNION
    values: list[tuple[str, int]] = field(default_factory=list)  # ENUM, ENUM64
    sections: list[tuple[int, int, int]] = field(default_factory=list)  # DATASEC


@dataclass
class BtfHeader:
    type_off: int
    type_len: int
    str_off: int
    str_len: int

    @property
    def total(self) -> int:
        return HEADER_SIZE + max(self.type_off + self.type_len, self.str_off + self.str_len)


def read_header(data: bytes) -> BtfHeader:
    if len(data) < HEADER_SIZE:
        raise BtfError("too short for a BTF header")
    magic, version, _flags, hdr_len = struct.unpack_from("<HBBI", data, 0)
    if magic != BTF_MAGIC or version != 1 or hdr_len != HEADER_SIZE:
        raise BtfError("not a version 1 BTF header")
    return BtfHeader(*struct.unpack_from("<IIII", data, 8))


def plausible_header(data: bytes) -> BtfHeader | None:
    """Header check used when searching memory: types first, strings straight after."""
    try:
        header = read_header(data)
    except BtfError:
        return None
    if header.type_off != 0 or header.type_len == 0 or header.str_len == 0:
        return None
    if header.str_off != header.type_len:
        return None
    return header


class Btf:
    """All types from one BTF blob, indexed by ID."""

    def __init__(self, types: list[BtfType | None], header: BtfHeader):
        self.types = types
        self.header = header

    def __len__(self) -> int:
        return len(self.types) - 1

    def get(self, type_id: int) -> BtfType | None:
        return self.types[type_id] if type_id else None

    def strip(self, type_id: int) -> int:
        """Follow typedefs and qualifiers to the underlying type ID."""
        seen = 0
        while type_id and self.types[type_id].kind in QUALIFIERS:
            type_id = self.types[type_id].ref
            seen += 1
            if seen > 64:
                raise BtfError("qualifier chain too long")
        return type_id

    def size_of(self, type_id: int, pointer_size: int = 8, _depth: int = 0) -> int:
        if _depth > MAX_ARRAY_DEPTH:
            raise BtfError("array nesting too deep (an array type that contains itself)")
        type_id = self.strip(type_id)
        if not type_id:
            return 0
        item = self.types[type_id]
        if item.kind == "PTR":
            return pointer_size
        if item.kind == "ARRAY":
            return item.nelems * self.size_of(item.elem, pointer_size, _depth + 1)
        return item.size or 0

    def find(self, kind: str, name: str) -> BtfType | None:
        for item in self.types[1:]:
            if item.kind == kind and item.name == name:
                return item
        return None


def parse(data: bytes) -> Btf:
    """Parse a complete (base, not split) BTF blob."""
    header = read_header(data)
    type_base = HEADER_SIZE + header.type_off
    string_base = HEADER_SIZE + header.str_off
    if header.total > len(data):
        raise BtfError("BTF blob is truncated")
    strings = data[string_base : string_base + header.str_len]

    def name_at(offset: int) -> str:
        if offset == 0:
            return ""
        if offset >= len(strings):
            raise BtfError(f"string offset {offset} is outside the string section")
        end = strings.find(b"\0", offset)
        if end == -1:
            raise BtfError("unterminated string")
        return strings[offset:end].decode("utf-8", "replace")

    types: list[BtfType | None] = [None]
    try:
        position, end = _read_types(data, header, type_base, name_at, types)
    except struct.error:
        raise BtfError(f"a type record near type {len(types)} runs past the end of the BTF data") from None
    if position != end:
        raise BtfError("type records overrun the type section")
    for item in types[1:]:
        refs = [item.ref, item.elem if item.kind == "ARRAY" else None]
        refs.extend(member.type_id for member in item.members)
        for ref in refs:
            if ref is not None and ref >= len(types):
                raise BtfError(f"type {item.id} refers to missing type {ref}")
    return Btf(types, header)


def _read_types(data: bytes, header: BtfHeader, type_base: int, name_at, types: list):
    """Read every type record into ``types``; return (position, end). ``struct.error`` means a record is cut short."""
    position, end = type_base, type_base + header.type_len
    while position < end:
        name_off, info, size_or_type = struct.unpack_from("<III", data, position)
        position += 12
        code = (info >> 24) & 0x1F
        kind = KINDS.get(code)
        if kind is None:
            raise BtfError(f"unknown BTF kind {code} at type {len(types)}")
        item = BtfType(len(types), kind, name_at(name_off), info & 0xFFFF, bool(info >> 31))
        if kind in SIZED:
            item.size = size_or_type
        else:
            item.ref = size_or_type
        if kind == "INT":
            (value,) = struct.unpack_from("<I", data, position)
            position += 4
            item.encoding = (value >> 24) & 0xF
            item.int_offset = (value >> 16) & 0xFF
            item.bits = value & 0xFF
        elif kind == "ARRAY":
            item.elem, _index_type, item.nelems = struct.unpack_from("<III", data, position)
            position += 12
        elif kind in ("STRUCT", "UNION"):
            for _ in range(item.vlen):
                m_name, m_type, m_offset = struct.unpack_from("<III", data, position)
                position += 12
                if item.kind_flag:
                    member = Member(name_at(m_name), m_type, m_offset & 0xFFFFFF, m_offset >> 24)
                else:
                    member = Member(name_at(m_name), m_type, m_offset, 0)
                item.members.append(member)
        elif kind == "ENUM":
            for _ in range(item.vlen):
                e_name, e_value = struct.unpack_from("<Ii", data, position)
                position += 8
                if not item.kind_flag:
                    e_value &= 0xFFFFFFFF
                item.values.append((name_at(e_name), e_value))
        elif kind == "ENUM64":
            for _ in range(item.vlen):
                e_name, low, high = struct.unpack_from("<III", data, position)
                position += 12
                value = (high << 32) | low
                if item.kind_flag and value >= 1 << 63:
                    value -= 1 << 64
                item.values.append((name_at(e_name), value))
        elif kind == "FUNC_PROTO":
            position += 8 * item.vlen
        elif kind == "VAR":
            position += 4
        elif kind == "DATASEC":
            for _ in range(item.vlen):
                item.sections.append(struct.unpack_from("<III", data, position))
                position += 12
        elif kind == "DECL_TAG":
            position += 4
        types.append(item)
    return position, end
