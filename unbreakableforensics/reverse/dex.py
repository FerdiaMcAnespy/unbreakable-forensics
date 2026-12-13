"""A DEX reader for code found in memory.

Layout from the Dalvik executable format, read on 5 December 2026 (https://source.android.com/docs/core/runtime/dex-format):

- header_item: magic (8 bytes, ``dex\\n`` then three digits and a zero byte), checksum, signature (20 bytes),
  file_size at 0x20, header_size at 0x24 (0x70 up to version 040, 0x78 from version 041), endian_tag at 0x28, then
  link_size, link_off, map_off, and the size and offset of string_ids (0x38), type_ids (0x40), proto_ids (0x48),
  field_ids (0x50), method_ids (0x58), class_defs (0x60) and data (0x68).
- string_id_item: a uint offset to string_data_item (a uleb128 UTF-16 length, then MUTF-8 bytes and a zero byte).
- type_id_item: a uint index into string_ids (the type's descriptor).
- field_id_item and method_id_item: a ushort class index (into type_ids), a ushort type or prototype index and a uint
  name index (into string_ids): 8 bytes each.
- class_def_item: 32 bytes, starting with a uint class index (into type_ids), a uint access_flags and a uint
  superclass index (into type_ids, or NO_INDEX 0xffffffff for none).

Version 041's container format is "experimental in the Android 16 release" and is refused as
``dex_version_not_supported``. A DEX found in memory may be partial: the bytes given may stop before ``file_size``.
Each table and each string that lies outside the bytes given is counted as not present; nothing is filled in.
Every refusal has a name. Standard library only.
"""

from __future__ import annotations

import bisect
import struct
from dataclasses import dataclass, field

HEADER_SIZE = 0x70
ENDIAN_CONSTANT = 0x12345678
REVERSE_ENDIAN_CONSTANT = 0x78563412
NO_INDEX = 0xFFFFFFFF
SUPPORTED_VERSIONS = (b"035", b"037", b"038", b"039", b"040")
MAX_OBJECT = 256 * 1024 * 1024
MAX_IDS = 2_000_000
MAX_TYPE_IDS = 65_535
MAX_STRING = 4096
# shortcut: a fixed budget of string bytes decoded per DEX (release review of 10 December 2026, B2); the rest are
# counted as not decoded. Raise it if a real framework DEX ever reaches it.
MAX_STRING_BYTES = 64 * 1024 * 1024
MAX_STRINGS = 500_000


class DexRefused(Exception):
    """The bytes are not a DEX this reader reads; ``code`` names the refusal."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


@dataclass
class Dex:
    version: str
    file_size: int
    present: int
    whole: bool
    strings: list = field(default_factory=list)
    classes: list = field(default_factory=list)       # descriptors of the classes this file defines
    superclasses: dict = field(default_factory=dict)  # class descriptor -> its superclass descriptor
    methods: list = field(default_factory=list)       # (class descriptor, method name, defined here)
    fields: list = field(default_factory=list)        # (class descriptor, field name, defined here)
    not_present: dict = field(default_factory=dict)   # what lay outside the bytes given, counted
    notes: list = field(default_factory=list)

    @property
    def imports(self) -> list:
        """Methods referred to on classes this file does not define."""
        return [(owner, name) for owner, name, defined in self.methods if not defined]


def is_dex(data: bytes) -> bool:
    return len(data) >= 8 and data[:4] == b"dex\n" and data[7] == 0


def uleb128(data: bytes, offset: int, end: int | None = None) -> tuple[int, int]:
    """(value, bytes used); at most 5 bytes, as the format allows, and none at or past ``end`` (default: the end
    of ``data``). The limit is an index, not a slice, so a large DEX is never copied per string."""
    end = len(data) if end is None else min(end, len(data))
    value = 0
    for count in range(5):
        if offset + count >= end:
            raise DexRefused("dex_offset_not_present", f"a uleb128 at {offset:#x} runs past the bytes given")
        byte = data[offset + count]
        value |= (byte & 0x7F) << (7 * count)
        if not byte & 0x80:
            return value, count + 1
    raise DexRefused("dex_bad_leb128", f"a uleb128 at {offset:#x} is longer than 5 bytes")


def read(data: bytes, present_ranges: list | None = None) -> Dex:
    """Read a DEX from the start of ``data``; raises DexRefused with a named code.

    ``present_ranges`` are the (start, end) offsets of ``data`` that hold bytes from memory, when a DEX in memory
    crosses pages that are not present: the bytes between them are not filled in and are never read. By default all
    of ``data`` is present."""
    if len(data) > MAX_OBJECT:
        raise DexRefused("object_too_large", f"{len(data):,} bytes is above {MAX_OBJECT:,}")
    if not is_dex(data):
        raise DexRefused("dex_bad_magic", "the bytes do not start with dex\\n, three digits and a zero byte")
    version = data[4:7]
    if version not in SUPPORTED_VERSIONS:
        raise DexRefused("dex_version_not_supported", f"version {version.decode('ascii', 'replace')} is not read")
    if len(data) < HEADER_SIZE:
        raise DexRefused("dex_header_size", f"only {len(data)} bytes, less than the 0x70-byte header")
    (file_size, header_size, endian) = struct.unpack_from("<III", data, 0x20)
    if endian == REVERSE_ENDIAN_CONSTANT:
        raise DexRefused("dex_reverse_endian", "the file is byte-swapped")
    if endian != ENDIAN_CONSTANT:
        raise DexRefused("dex_bad_magic", f"endian_tag {endian:#x} is neither constant")
    if header_size != HEADER_SIZE:
        raise DexRefused("dex_header_size", f"header_size {header_size:#x}, not 0x70")
    if file_size < HEADER_SIZE or file_size > MAX_OBJECT:
        raise DexRefused("dex_count_too_large", f"file_size {file_size:,} is not plausible")
    view = data[:file_size]
    # clamped before the empty ones are dropped: a range past the bytes given once counted as negative bytes
    clamped = ((max(0, s), min(e, len(view))) for s, e in (present_ranges or [(0, len(view))]))
    ranges = sorted((s, e) for s, e in clamped if e > s)
    if not ranges or ranges[0][0] != 0 or ranges[0][1] < HEADER_SIZE:
        raise DexRefused("dex_header_size", "the header is not wholly present")
    present = sum(e - s for s, e in ranges)

    starts = [s for s, _e in ranges]

    def span(at: int) -> int | None:
        """The end of the present range holding offset ``at``, or None when ``at`` is not present."""
        index = bisect.bisect_right(starts, at) - 1
        if index >= 0 and at < ranges[index][1]:
            return ranges[index][1]
        return None

    def covered(at: int, length: int) -> bool:
        end = span(at)
        return end is not None and at + length <= end
    sizes = {name: struct.unpack_from("<II", data, at) for name, at in
             (("string_ids", 0x38), ("type_ids", 0x40), ("field_ids", 0x50), ("method_ids", 0x58),
              ("class_defs", 0x60))}
    for name, (count, offset) in sizes.items():
        limit = MAX_TYPE_IDS if name == "type_ids" else MAX_IDS
        if count > limit:
            raise DexRefused("dex_count_too_large", f"{name} has {count:,} entries, above {limit:,}")
        item = {"string_ids": 4, "type_ids": 4, "field_ids": 8, "method_ids": 8, "class_defs": 32}[name]
        if count and offset + count * item > file_size:
            raise DexRefused("dex_offset_outside_file", f"{name} runs past file_size")
    dex = Dex(version.decode("ascii"), file_size, present, covered(0, file_size))
    if not dex.whole:
        dex.notes.append(f"partial: {present:,} of {file_size:,} bytes are present; tables and strings outside them "
                         f"are counted as not present")

    def table(name: str, item: int) -> list[tuple[int, int]]:
        """(index, offset) of each entry of a table that is present; the rest are counted. Each entry keeps its own
        index, so an entry missing before it never shifts the ones after it."""
        count, offset = sizes[name]
        inside = [(i, offset + i * item) for i in range(count) if covered(offset + i * item, item)]
        if len(inside) < count:
            dex.not_present[name] = count - len(inside)
        return inside

    strings: list[str | None] = [None] * sizes["string_ids"][0]
    decoded = 0
    for index, at in table("string_ids", 4):
        target = struct.unpack_from("<I", view, at)[0]
        if decoded >= MAX_STRING_BYTES:
            dex.not_present["string_data_over_budget"] = dex.not_present.get("string_data_over_budget", 0) + 1
            continue
        try:
            limit = span(target)
            if limit is None:
                raise DexRefused("dex_offset_not_present", "string data is not in the bytes present")
            _length, used = uleb128(view, target, limit)
            start = target + used
            end = view.find(b"\0", start, min(limit, start + MAX_STRING + 1))
            if end < 0:
                if start + MAX_STRING < limit:
                    strings[index] = view[start:start + MAX_STRING].decode("utf-8", "replace") + " [cut]"
                else:
                    raise DexRefused("dex_offset_not_present", "string data runs past the bytes given")
            else:
                strings[index] = view[start:end].decode("utf-8", "replace")
            decoded += len(strings[index])
        except DexRefused:
            dex.not_present["string_data"] = dex.not_present.get("string_data", 0) + 1
    sizes_strings = sizes["string_ids"][0]
    dex.strings = [s for s in strings if s is not None][:MAX_STRINGS]
    if len(dex.strings) == MAX_STRINGS and sizes_strings > MAX_STRINGS:
        dex.notes.append(f"strings listed: the first {MAX_STRINGS:,}")
    if dex.not_present.get("string_data_over_budget"):
        dex.notes.append(f"string data decoded: the first {MAX_STRING_BYTES:,} bytes; "
                         f"{dex.not_present['string_data_over_budget']:,} strings past that were not decoded")

    def string(index: int) -> str | None:
        if index >= sizes_strings:
            raise DexRefused("dex_index_out_of_range", f"string index {index} of {sizes_strings}")
        return strings[index]

    types: list[str | None] = [None] * sizes["type_ids"][0]
    for index, at in table("type_ids", 4):
        types[index] = string(struct.unpack_from("<I", view, at)[0])

    def type_name(index: int) -> str | None:
        if index >= sizes["type_ids"][0]:
            raise DexRefused("dex_index_out_of_range", f"type index {index} of {sizes['type_ids'][0]}")
        return types[index]

    for _index, at in table("class_defs", 32):
        class_idx, _flags, superclass_idx = struct.unpack_from("<III", view, at)
        descriptor = type_name(class_idx)
        if descriptor is not None:
            dex.classes.append(descriptor)
            if superclass_idx != NO_INDEX:
                parent = type_name(superclass_idx)
                if parent is not None:
                    dex.superclasses[descriptor] = parent
    defined = set(dex.classes)
    for name, target in (("method_ids", dex.methods), ("field_ids", dex.fields)):
        for _index, at in table(name, 8):
            owner, _middle, member = struct.unpack_from("<HHI", view, at)
            owner_name, member_name = type_name(owner), string(member)
            if owner_name is not None and member_name is not None:
                target.append((owner_name, member_name, owner_name in defined))
    return dex
