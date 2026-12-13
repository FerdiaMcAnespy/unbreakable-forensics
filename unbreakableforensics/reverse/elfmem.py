"""An ELF reader for arm64 libraries and programs as they sit in a process's memory.

In memory an image is laid out by its load segments, not by file offsets, and its section headers are usually
not mapped. So this reader starts at the ELF header found at the start of a mapping, reads the program headers,
works out the load bias (where the image sits against the addresses it was linked for), and goes through the
dynamic segment to the libraries the image needs (DT_NEEDED) and the names it imports and exports (DT_SYMTAB with
DT_STRTAB).

Constants from the Linux UAPI headers at v6.1 (read on 5 December 2026):
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/include/uapi/linux/elf.h?h=v6.1
(PT_LOAD 1, PT_DYNAMIC 2, ET_EXEC 2, ET_DYN 3, DT_NULL 0, DT_NEEDED 1, DT_HASH 4, DT_STRTAB 5, DT_SYMTAB 6,
DT_STRSZ 10, DT_SYMENT 11, STB_GLOBAL 1, STB_WEAK 2, SHN_UNDEF 0) and
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/include/uapi/linux/elf-em.h?h=v6.1
(EM_AARCH64 183). The layouts are those of struct elf64_hdr, elf64_phdr, elf64_dyn and elf64_sym in elf.h.

The symbol count comes from DT_HASH's chain count where the image has one. Without it, the count is estimated as
the space between the symbol table and the string table, divided by the entry size, and the result says so. A
dynamic entry holding an address is tried as linked (plus the load bias) and then as already relocated. Every
offset, size and count is checked against the bytes present; a missing page ends what it would be needed for, with
a named reason. 32-bit and other machines are listed and not read (``elf_not_arm64``). Standard library only.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

PT_LOAD, PT_DYNAMIC = 1, 2
ET_EXEC, ET_DYN = 2, 3
DT_NULL, DT_NEEDED, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_STRSZ, DT_SYMENT = 0, 1, 4, 5, 6, 10, 11
STB_GLOBAL, STB_WEAK = 1, 2
SHN_UNDEF = 0
EM_AARCH64 = 183
MAX_PHDRS = 256
MAX_DYNAMIC = 4096
MAX_SYMBOLS = 500_000
MAX_NAME = 4096


class ElfRefused(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


@dataclass
class ElfImage:
    base: int
    kind: str
    load_bias: int
    needed: list = field(default_factory=list)
    imports: list = field(default_factory=list)
    exports: list = field(default_factory=list)
    symbol_count: int = 0
    symbol_count_basis: str = ""
    notes: list = field(default_factory=list)


def is_elf(data: bytes) -> bool:
    return data[:4] == b"\x7fELF"


def read(read_at, base: int) -> ElfImage:
    """The image whose ELF header is at virtual address ``base``; ``read_at(va, n)`` gives bytes or None."""
    header = read_at(base, 64)
    if header is None or len(header) < 64 or not is_elf(header):
        raise ElfRefused("elf_bad_header", f"no ELF header at {base:#x}")
    if header[4] != 2 or header[5] != 1:
        raise ElfRefused("elf_not_arm64", "not a 64-bit little-endian image")
    e_type, e_machine = struct.unpack_from("<HH", header, 16)
    if e_machine != EM_AARCH64:
        raise ElfRefused("elf_not_arm64", f"machine {e_machine}, not AArch64 (183)")
    if e_type not in (ET_EXEC, ET_DYN):
        raise ElfRefused("elf_bad_header", f"type {e_type} is neither an executable nor a shared object")
    e_phoff = struct.unpack_from("<Q", header, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", header, 54)
    if e_phentsize != 56 or not 0 < e_phnum <= MAX_PHDRS:
        raise ElfRefused("elf_bad_header", f"{e_phnum} program headers of {e_phentsize} bytes")
    table = read_at(base + e_phoff, 56 * e_phnum)
    if table is None or len(table) < 56 * e_phnum:
        raise ElfRefused("elf_segment_outside_run", "the program headers are not in the bytes present")
    loads, dynamic = [], None
    for i in range(e_phnum):
        p_type, _flags, _offset, p_vaddr, _paddr, _filesz, p_memsz = struct.unpack_from("<IIQQQQQ", table, i * 56)
        if p_type == PT_LOAD:
            loads.append((p_vaddr, p_memsz))
        elif p_type == PT_DYNAMIC:
            dynamic = (p_vaddr, p_memsz)
    if not loads:
        raise ElfRefused("elf_bad_header", "no load segment")
    bias = base - (min(vaddr for vaddr, _ in loads) & ~0xFFF)
    image = ElfImage(base, "shared object" if e_type == ET_DYN else "executable", bias)
    span = (bias + min(v for v, _ in loads), bias + max(v + m for v, m in loads))
    if dynamic is None:
        image.notes.append("no dynamic segment: a static image, nothing imported or needed")
        return image
    raw = read_at(bias + dynamic[0], min(dynamic[1], MAX_DYNAMIC * 16))
    if raw is None:
        raise ElfRefused("elf_dynamic_not_present", "the dynamic segment is not in the bytes present")
    tags: dict[int, list[int]] = {}
    for at in range(0, len(raw) - 15, 16):
        tag, value = struct.unpack_from("<qQ", raw, at)
        if tag == DT_NULL:
            break
        tags.setdefault(tag, []).append(value)

    def address(value: int) -> int:
        """A dynamic address as linked (plus the bias), or as already relocated, whichever lies in the image."""
        for candidate in (value + bias, value):
            if span[0] <= candidate < span[1]:
                return candidate
        return value + bias

    strtab = address(tags.get(DT_STRTAB, [0])[0]) if DT_STRTAB in tags else None
    strsz = tags.get(DT_STRSZ, [0])[0]
    if strtab is None or not 0 < strsz <= 64 * 1024 * 1024:
        image.notes.append("no usable string table: names not read")
        return image
    strings = read_at(strtab, strsz)
    if strings is None:
        image.notes.append("the string table is not in the bytes present: names not read")
        return image

    def name(offset: int) -> str:
        if offset >= len(strings):
            return ""
        end = strings.find(b"\0", offset, offset + MAX_NAME)
        return strings[offset:end if end >= 0 else offset + MAX_NAME].decode("utf-8", "replace")

    image.needed = [name(v) for v in tags.get(DT_NEEDED, [])]
    if DT_SYMTAB not in tags:
        return image
    symtab = address(tags[DT_SYMTAB][0])
    syment = tags.get(DT_SYMENT, [24])[0]
    if syment != 24:
        image.notes.append(f"symbol entries of {syment} bytes, not 24: symbols not read")
        return image
    count = None
    if DT_HASH in tags:
        hashed = read_at(address(tags[DT_HASH][0]), 8)
        if hashed is not None:
            count = struct.unpack_from("<II", hashed, 0)[1]
            image.symbol_count_basis = "DT_HASH chain count"
    if count is None and strtab > symtab:
        count = (strtab - symtab) // 24
        image.symbol_count_basis = ("estimated: the space between the symbol table and the string table (the image "
                                    "has no DT_HASH)")
    if not count:
        image.notes.append("the symbol count could not be found: symbols not read")
        return image
    if count > MAX_SYMBOLS:
        image.notes.append(f"{count:,} symbols, above the limit of {MAX_SYMBOLS:,}: the first {MAX_SYMBOLS:,} read")
        count = MAX_SYMBOLS
    table = read_at(symtab, count * 24)
    if table is None:
        image.notes.append("the symbol table is not in the bytes present: symbols not read")
        return image
    image.symbol_count = count
    for i in range(1, count):  # entry 0 is the null symbol
        st_name, st_info, _other, st_shndx, _value, _size = struct.unpack_from("<IBBHQQ", table, i * 24)
        if st_info >> 4 not in (STB_GLOBAL, STB_WEAK) or not st_name:
            continue
        (image.imports if st_shndx == SHN_UNDEF else image.exports).append(name(st_name))
    return image
