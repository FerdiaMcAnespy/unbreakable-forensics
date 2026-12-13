"""Read a little-endian AArch64 ELF64 file (a clean ``vmlinux``) with the standard library only.

Layouts from the generic ABI:
https://refspecs.linuxfoundation.org/elf/gabi4+/ch4.eheader.html (file header, sections, symbols)
https://refspecs.linuxfoundation.org/elf/gabi4+/ch5.pheader.html (program headers, notes)
and the constants in Linux v6.1:
https://raw.githubusercontent.com/torvalds/linux/v6.1/include/uapi/linux/elf.h
https://raw.githubusercontent.com/torvalds/linux/v6.1/include/uapi/linux/elf-em.h (EM_AARCH64 = 183)

Only what the clean-kernel comparison needs is read: the file header,
section headers (with the extended numbering of section 0), program headers
(PT_LOAD gives the virtual-address to file-offset map), the symbol table and
its string table, and notes (the GNU build ID). Every offset, size and count
is checked against the file length before use, and counts are capped. A
malformed file raises ``ElfError`` naming the field. Anything else, such as
32-bit, big-endian or another machine's files, is refused rather than read.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

EHDR = struct.Struct("<16sHHIQQQIHHHHHH")
SHDR = struct.Struct("<IIQQQQIIQQ")
PHDR = struct.Struct("<IIQQQQQQ")
SYM = struct.Struct("<IBBHQQ")

ELFCLASS64 = 2
ELFDATA2LSB = 1
EM_AARCH64 = 183
ET_EXEC, ET_DYN = 2, 3
PT_LOAD = 1
SHT_SYMTAB, SHT_STRTAB, SHT_NOTE, SHT_NOBITS = 2, 3, 7, 8
SHN_UNDEF, SHN_LORESERVE, SHN_ABS, SHN_XINDEX = 0, 0xFF00, 0xFFF1, 0xFFFF
NT_GNU_BUILD_ID = 3

MAX_SECTIONS = 65535
MAX_SEGMENTS = 4096
MAX_SYMBOLS = 4_000_000
MAX_NOTES = 4096
MAX_NAME = 4096
MAX_NOBITS_BYTES = 256 << 20   # the zeros a SHT_NOBITS section may be expanded to


class ElfError(ValueError):
    """The file is not a well-formed little-endian AArch64 ELF64 file."""


@dataclass
class Section:
    index: int
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    entsize: int
    addralign: int = 0


@dataclass
class Segment:
    type: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


@dataclass
class ElfSymbol:
    name: str
    value: int
    size: int
    type: int      # info & 0xF: 0 NOTYPE, 1 OBJECT, 2 FUNC, 3 SECTION, 4 FILE
    binding: int   # info >> 4: 0 LOCAL, 1 GLOBAL, 2 WEAK
    shndx: int


@dataclass
class Note:
    name: bytes
    type: int
    desc: bytes


def _string(data, offset: int, end: int, what: str) -> str:
    """A NUL-terminated ASCII string at ``offset`` that must end before ``end``."""
    if offset >= end:
        raise ElfError(f"{what}: name offset {offset:#x} is outside its string table")
    stop = min(end, offset + MAX_NAME)
    raw = bytes(data[offset:stop])
    nul = raw.find(b"\0")
    if nul == -1:
        raise ElfError(f"{what}: name at {offset:#x} has no terminating NUL inside its string table")
    return raw[:nul].decode("ascii", "replace")


def parse_notes(data: bytes, what: str = "note") -> list[Note]:
    """Notes laid end to end: ``namesz, descsz, type`` (u32 each), then name and desc padded to 4 bytes."""
    notes: list[Note] = []
    position = 0
    length = len(data)
    while position < length:
        if len(notes) >= MAX_NOTES:
            raise ElfError(f"{what}: more than {MAX_NOTES} notes")
        if position + 12 > length:
            raise ElfError(f"{what}: a note header at {position:#x} runs past the end ({length:#x} bytes)")
        namesz, descsz, kind = struct.unpack_from("<III", data, position)
        name_end = position + 12 + namesz
        if name_end > length:
            raise ElfError(f"{what}: namesz {namesz} at {position:#x} runs past the end")
        desc_start = position + 12 + ((namesz + 3) & ~3)
        desc_end = desc_start + descsz
        if desc_end > length:
            raise ElfError(f"{what}: descsz {descsz} at {position:#x} runs past the end")
        name = bytes(data[position + 12:name_end]).rstrip(b"\0")
        notes.append(Note(name, kind, bytes(data[desc_start:desc_end])))
        position = desc_start + ((descsz + 3) & ~3)
    return notes


def build_id_from_notes(notes: list[Note]) -> bytes | None:
    for note in notes:
        if note.type == NT_GNU_BUILD_ID and note.name == b"GNU":
            return note.desc
    return None


class ElfFile:
    """A parsed ELF64 file over ``data`` (bytes, or a read-only mmap kept open by the caller)."""

    def __init__(self, data):
        self.data = data
        self.length = len(data)
        if self.length < EHDR.size:
            raise ElfError(f"the file is {self.length} bytes, shorter than the 64-byte ELF header")
        (ident, self.e_type, machine, _version, self.entry, phoff, shoff, _flags, ehsize, phentsize, phnum,
         shentsize, shnum, shstrndx) = EHDR.unpack_from(data, 0)
        if ident[:4] != b"\x7fELF":
            raise ElfError("ELF magic: the file does not start with 7F 45 4C 46")
        if ident[4] != ELFCLASS64:
            raise ElfError(f"EI_CLASS is {ident[4]}; only 2 (64-bit) is read")
        if ident[5] != ELFDATA2LSB:
            raise ElfError(f"EI_DATA is {ident[5]}; only 1 (little-endian) is read")
        if machine != EM_AARCH64:
            raise ElfError(f"e_machine is {machine}; only {EM_AARCH64} (AArch64) is read")
        if self.e_type not in (ET_EXEC, ET_DYN):
            raise ElfError(f"e_type is {self.e_type}; only ET_EXEC (2) and ET_DYN (3) are read")
        if ehsize < EHDR.size:
            raise ElfError(f"e_ehsize is {ehsize}; expected 64")
        self.segments = self._segments(phoff, phentsize, phnum)
        self.sections = self._sections(shoff, shentsize, shnum, shstrndx)

    # ---- headers ----
    def _table(self, offset: int, entsize: int, count: int, expected: int, field: str) -> None:
        if count and entsize != expected:
            raise ElfError(f"{field}entsize is {entsize}; expected {expected}")
        if offset < 0 or offset + entsize * count > self.length:
            raise ElfError(f"{field}off {offset:#x} with {count} entries runs past the end of the file "
                           f"({self.length:#x} bytes)")

    def _segments(self, phoff: int, phentsize: int, phnum: int) -> list[Segment]:
        if phnum > MAX_SEGMENTS:
            raise ElfError(f"e_phnum {phnum} is more than {MAX_SEGMENTS}")
        self._table(phoff, phentsize, phnum, PHDR.size, "e_ph")
        segments = []
        for i in range(phnum):
            kind, _flags, offset, vaddr, _paddr, filesz, memsz, _align = PHDR.unpack_from(
                self.data, phoff + i * PHDR.size)
            if kind != PT_LOAD:
                continue
            if offset + filesz > self.length:
                raise ElfError(f"program header {i}: p_offset {offset:#x} + p_filesz {filesz:#x} runs past "
                               "the end of the file")
            if filesz > memsz:
                raise ElfError(f"program header {i}: p_filesz {filesz:#x} is larger than p_memsz {memsz:#x}")
            if vaddr + memsz > 1 << 64:
                raise ElfError(f"program header {i}: p_vaddr + p_memsz passes 2**64")
            segments.append(Segment(kind, offset, vaddr, filesz, memsz))
        return segments

    def _sections(self, shoff: int, shentsize: int, shnum: int, shstrndx: int) -> list[Section]:
        if shoff == 0:
            return []
        if shoff + SHDR.size > self.length:
            raise ElfError(f"e_shoff {shoff:#x} runs past the end of the file ({self.length:#x} bytes)")
        if shentsize != SHDR.size:
            raise ElfError(f"e_shentsize is {shentsize}; expected {SHDR.size}")
        first = SHDR.unpack_from(self.data, shoff)
        if shnum == 0:
            shnum = first[5]   # extended numbering: the count is sh_size of section 0
        if shstrndx == SHN_XINDEX:
            shstrndx = first[6]   # and the string table index is its sh_link
        if shnum > MAX_SECTIONS:
            raise ElfError(f"section count {shnum} is more than {MAX_SECTIONS}")
        self._table(shoff, shentsize, shnum, SHDR.size, "e_sh")
        raw = [SHDR.unpack_from(self.data, shoff + i * SHDR.size) for i in range(shnum)]
        for i, (_name, kind, _flags, _addr, offset, size, *_rest) in enumerate(raw):
            if kind != SHT_NOBITS and i and offset + size > self.length:
                raise ElfError(f"section {i}: sh_offset {offset:#x} + sh_size {size:#x} runs past the end of "
                               f"the file ({self.length:#x} bytes)")
        if not 0 < shstrndx < shnum:
            raise ElfError(f"e_shstrndx {shstrndx} is not a section index (0 < index < {shnum})")
        strtab = raw[shstrndx]
        if strtab[1] != SHT_STRTAB:
            raise ElfError(f"e_shstrndx {shstrndx} names a section of type {strtab[1]}, not SHT_STRTAB")
        start, end = strtab[4], strtab[4] + strtab[5]
        sections = []
        for i, (name, kind, flags, addr, offset, size, link, info, align, entsize) in enumerate(raw):
            text = _string(self.data, start + name, end, f"section {i} sh_name") if i else ""
            sections.append(Section(i, text, kind, flags, addr, offset, size, link, info, entsize, align))
        return sections

    # ---- lookups ----
    def section(self, name: str) -> Section | None:
        for section in self.sections:
            if section.name == name:
                return section
        return None

    def section_bytes(self, section: Section) -> bytes:
        if section.type == SHT_NOBITS:
            if section.size > MAX_NOBITS_BYTES:
                raise ElfError(f"section {section.index} ({section.name}): SHT_NOBITS sh_size {section.size:#x} is "
                               f"more than {MAX_NOBITS_BYTES:#x} bytes of zeros")
            return bytes(section.size)
        return bytes(self.data[section.offset:section.offset + section.size])

    def covers(self, va: int, length: int) -> bool:
        """True when every byte of ``va`` .. ``va + length`` is inside a PT_LOAD segment (no gap)."""
        position, end = va, va + length
        spans = sorted((s.vaddr, s.vaddr + s.memsz) for s in self.segments if s.memsz)
        for low, high in spans:
            if position >= end:
                break
            if low <= position < high:
                position = high
        return position >= end

    def gaps(self, va: int, length: int) -> list[tuple[int, int]]:
        """The ranges of ``va`` .. ``va + length`` that no PT_LOAD segment covers, as (start, end), in address order."""
        found = []
        position, end = va, va + length
        spans = sorted((s.vaddr, s.vaddr + s.memsz) for s in self.segments if s.memsz)
        for low, high in spans:
            if position >= end:
                break
            if high <= position:
                continue
            if low > position:
                found.append((position, min(low, end)))
            position = max(position, high)
        if position < end:
            found.append((position, end))
        return found

    def read_va(self, va: int, length: int, zeros=()) -> bytes:
        """``length`` bytes at virtual address ``va`` through the PT_LOAD segments; zeros past ``p_filesz``.

        ``zeros`` lists (start, end) ranges outside every segment that the caller has accepted as padding;
        they read as zero bytes. Any other byte outside the segments raises ``ElfError``.
        """
        if length < 0:
            raise ElfError("a read of negative length")
        for segment in self.segments:
            if segment.vaddr <= va and va + length <= segment.vaddr + segment.memsz:
                start = va - segment.vaddr
                in_file = max(0, min(length, segment.filesz - start))
                data = bytes(self.data[segment.offset + start:segment.offset + start + in_file])
                return data + bytes(length - in_file)
        # a read that spans two adjacent segments
        out = bytearray()
        position = va
        end = va + length
        while position < end:
            for segment in self.segments:
                if segment.vaddr <= position < segment.vaddr + segment.memsz:
                    step = min(end, segment.vaddr + segment.memsz) - position
                    out += self.read_va(position, step)
                    position += step
                    break
            else:
                pad = next((high for low, high in zeros if low <= position < high), None)
                if pad is None:
                    raise ElfError(f"virtual address {position:#x} is not inside a loaded segment")
                later = [s.vaddr for s in self.segments if s.memsz and s.vaddr > position]
                step = min([end, pad] + later) - position
                out += bytes(step)
                position += step
        return bytes(out)

    def symbols(self) -> list[ElfSymbol]:
        """Every entry of the SHT_SYMTAB section after the null entry, in file order."""
        table = next((s for s in self.sections if s.type == SHT_SYMTAB), None)
        if table is None:
            return []
        if table.entsize != SYM.size:
            raise ElfError(f".symtab sh_entsize is {table.entsize}; expected {SYM.size}")
        if table.size % SYM.size:
            raise ElfError(f".symtab sh_size {table.size} is not a multiple of {SYM.size}")
        count = table.size // SYM.size
        if count > MAX_SYMBOLS:
            raise ElfError(f".symtab has {count} entries, more than {MAX_SYMBOLS}")
        if not 0 < table.link < len(self.sections) or self.sections[table.link].type != SHT_STRTAB:
            raise ElfError(f".symtab sh_link {table.link} does not name a string table")
        strings = self.sections[table.link]
        start, end = strings.offset, strings.offset + strings.size
        out = []
        raw = bytes(self.data[table.offset:table.offset + table.size])
        for i, (name, info, _other, shndx, value, size) in enumerate(SYM.iter_unpack(raw)):
            if i == 0:
                continue
            text = _string(self.data, start + name, end, f"symbol {i} st_name") if name else ""
            out.append(ElfSymbol(text, value, size, info & 0xF, info >> 4, shndx))
        return out

    def notes(self) -> list[Note]:
        """Notes from every SHT_NOTE section, in section order."""
        found: list[Note] = []
        for section in self.sections:
            if section.type == SHT_NOTE:
                found += parse_notes(self.section_bytes(section), f"note section {section.name}")
        return found

    def build_id(self) -> bytes | None:
        return build_id_from_notes(self.notes())
