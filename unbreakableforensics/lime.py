"""Read LiME memory images, and raw or padded dumps, without changing them.

The range header below was checked against upstream ``src/lime.h`` and
``src/main.c`` in 504ensicsLabs/LiME at commit f8c1345 (24 March 2026, the
latest change to lime.h when checked on 2026-11-04)::

    typedef struct {
        unsigned int magic;          /* LIME_MAGIC 0x4C694D45, "LiME" */
        unsigned int version;        /* main.c writes 1 */
        unsigned long long s_addr;   /* first physical address of the range */
        unsigned long long e_addr;   /* last physical address (inclusive) */
        unsigned char reserved[8];   /* zeroed by memset() in main.c */
    } __attribute__ ((__packed__)) lime_mem_range_header;

The struct is packed, so each header is exactly 32 bytes. Android devices are
little-endian, so fields are read little-endian. LEMON (eurecom-s3/lemon)
writes the same format.

Three layouts are supported, matching LiME's ``format=`` option:

``lime``
    One header before every System RAM range. This is the default and the
    only layout that keeps physical addresses without extra information.
``padded``
    No headers. Gaps between RAM ranges are zero-filled from physical
    address 0, so a file offset equals a physical address.
``raw``
    No headers and no padding: ranges are concatenated. Physical addresses
    are lost, so addresses are reported as file offsets (plus ``base``).

A fourth layout is read too:

``elf``
    An ELF64 core file, as QEMU's ``dump-guest-memory`` writes for a virtual
    machine's RAM (and so for the Android emulator). Each ``PT_LOAD`` program
    header gives one range: its ``p_paddr`` is the guest physical address,
    ``p_offset`` where the bytes are in the file and ``p_filesz`` how many
    (the ELF-64 Object File Format, version 1.5, "Program Header":
    https://uclibc.org/docs/elf-64-gen.pdf; QEMU's dump code fills
    ``p_paddr`` with the guest physical address:
    https://gitlab.com/qemu-project/qemu/-/blob/master/dump/dump.c). It is
    recognised by its ELF magic and type ``ET_CORE`` (4), little-endian,
    64-bit or 32-bit: QEMU writes a 32-bit core (ELFCLASS32) for a 32-bit ARM
    or x86 guest whose memory ends below 4 GiB. A
    segment with no bytes in the file is skipped and noted.

Five more, ``qualcomm`` (a crash ramdump set with load.cmm), ``avml`` (Snappy-compressed LiME),
``kdump`` (makedumpfile's compressed form, flattened or not), ``regions`` (a folder of region files whose
addresses are in their names or in an examiner's list) and ``lime-zlib`` (LiME written with compress=1),
are read by ``imageformats.py``. Each was built on synthetic data; see there for what has been read from
a real file. An Android Emulator snapshot (``emusnap``: a snapshot folder, its
``ram.bin`` or its ``ram.img``) is read by ``emusnap.py``.

An ELF copy of ``/proc/kcore`` is read as ``elf``: its segments with no physical address (``p_paddr`` all
ones, which ``fs/proc/kcore.c`` writes for vmalloc, module and other areas that are not RAM:
https://github.com/torvalds/linux/blob/master/fs/proc/kcore.c) are skipped and counted, and a segment
wholly inside another with the same bytes (the kernel text, which kcore also maps where it lies in RAM)
is dropped and named. Any other overlap is refused.
"""

from __future__ import annotations

import bisect
import os
import struct
from dataclasses import dataclass
from typing import Iterator

LIME_MAGIC = 0x4C694D45
LIME_MAGIC_BYTES = struct.pack("<I", LIME_MAGIC)  # b"EMiL" on disk
LIME_VERSION = 1
HEADER = struct.Struct("<IIQQ8s")
HEADER_SIZE = HEADER.size  # 32
FORMATS = ("auto", "lime", "padded", "raw", "elf", "qualcomm", "avml", "kdump", "regions", "lime-zlib", "emusnap")
STORE_FORMATS = ("qualcomm", "avml", "kdump", "regions", "lime-zlib", "emusnap")  # read through imageformats.py or emusnap.py; data is decoded
ELF_MAGIC = b"\x7fELF"
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")  # Elf64_Ehdr, 64 bytes
ELF_PHDR = struct.Struct("<IIQQQQQQ")  # Elf64_Phdr, 56 bytes
ELF32_HEADER = struct.Struct("<16sHHIIIIIHHHHHH")  # Elf32_Ehdr, 52 bytes
ELF32_PHDR = struct.Struct("<IIIIIIII")  # Elf32_Phdr, 32 bytes: type, offset, vaddr, paddr, filesz, memsz, flags, align
ET_CORE, PT_LOAD = 4, 1

DEFAULT_CHUNK = 16 * 1024 * 1024
DEFAULT_OVERLAP = 64 * 1024
MAX_RANGES = 100_000  # most range headers read from one image; real captures have had 2 to 14


class LimeFormatError(ValueError):
    """The file does not match the layout it was opened as."""


@dataclass(frozen=True)
class MemoryRange:
    """One contiguous physical memory range stored in the image."""

    index: int
    start: int  # first physical address
    end: int  # last physical address, inclusive (as LiME stores it)
    data_offset: int  # file offset of the first data byte
    header_offset: int | None = None  # file offset of the LiME header, if any

    @property
    def size(self) -> int:
        return self.end - self.start + 1

    def contains(self, address: int) -> bool:
        return self.start <= address <= self.end

    def to_offset(self, address: int) -> int:
        return self.data_offset + (address - self.start)

    def as_dict(self) -> dict:
        return {
            "index": self.index,
            "start": self.start,
            "end": self.end,
            "size": self.size,
            "data_offset": self.data_offset,
            "header_offset": self.header_offset,
        }


@dataclass(frozen=True)
class Chunk:
    """A window over part of one range.

    Only matches that *start* inside ``[own_start, own_end)`` belong to this
    chunk. The bytes either side are context, so a string that crosses a
    chunk edge is seen whole and reported exactly once. This holds while the
    longest possible match is shorter than the overlap.
    """

    mem_range: MemoryRange
    address: int  # physical address of data[0]
    data: bytes
    own_start: int  # index into data
    own_end: int  # index into data, exclusive

    def owns(self, index: int) -> bool:
        return self.own_start <= index < self.own_end


def detect_format(path: str | os.PathLike) -> str:
    """Name the format from the file's signature (or a folder holding load.cmm or region files), else raise.

    Raw and padded dumps have no signature, so they are never guessed: the
    examiner has to say which one they have.
    """
    from . import imageformats  # imageformats imports this module

    if os.path.isdir(path):
        if os.path.isfile(os.path.join(path, "load.cmm")):
            return "qualcomm"
        if imageformats.is_region_folder(os.fspath(path)):
            return "regions"  # before emusnap: an examiner's regions.txt may name a file ram.bin
        if any(os.path.isfile(os.path.join(path, name)) for name in ("ram.bin", "ram.img")):
            return "emusnap"  # an Android Emulator snapshot folder (emusnap.py)
        raise LimeFormatError("the folder holds no load.cmm, regions.txt or region files named name_start_end.lst, "
                              "and no ram.bin or ram.img, so it is not a Qualcomm ramdump set, a region-file "
                              "folder or an emulator snapshot")
    if os.path.basename(path).lower() == "load.cmm":
        return "qualcomm"
    if os.path.basename(path).lower() in ("ram.bin", "ram.img"):
        return "emusnap"
    if os.path.basename(path).lower() == imageformats.REGIONS_LIST:
        return "regions"
    with open(path, "rb") as handle:
        first = handle.read(12)
    if first[:4] == LIME_MAGIC_BYTES:
        return "lime"
    if first[:4] == ELF_MAGIC:
        return "elf"
    if first[:4] == b"AVML":
        return "avml"
    if first[:8] in (b"KDUMP   ", b"DISKDUMP") or first == b"makedumpfile":
        return "kdump"  # the kdump reader refuses the old and flattened forms by name
    if first[:4] == b"PK\x03\x04":
        return "qualcomm"  # the reader refuses a zip without exactly one load.cmm
    if imageformats.starts_as_lime_zlib(os.fspath(path)):
        return "lime-zlib"
    first = first[:4]
    if not first:
        raise LimeFormatError("the file is empty")
    raise LimeFormatError(
        f"no LiME header at offset 0 (first bytes {first.hex()}). If this is a raw "
        "or padded dump, pass --format raw or --format padded."
    )


def read_lime_headers(path: str | os.PathLike, strict: bool = True) -> tuple[list[MemoryRange], list[str]]:
    """Walk the chain of LiME range headers.

    With ``strict`` (the default) a truncated or corrupt image is an error.
    Without it, the readable part is kept and every problem is returned as a
    warning so it can be written into the report.

    At most ``MAX_RANGES`` ranges are read. If another header follows the last
    allowed range, strict mode refuses the image and lenient mode stops there
    with a warning.
    """
    file_size = os.path.getsize(path)
    ranges: list[MemoryRange] = []
    warnings: list[str] = []
    offset = 0
    with open(path, "rb") as handle:
        while offset < file_size:
            handle.seek(offset)
            raw = handle.read(HEADER_SIZE)
            index = len(ranges)
            if len(raw) < HEADER_SIZE:
                message = (
                    f"truncated header at file offset {offset:#x}: "
                    f"{len(raw)} of {HEADER_SIZE} bytes present"
                )
                if strict or not ranges:
                    raise LimeFormatError(message)
                warnings.append(message + "; ignored")
                break
            magic, version, start, end, reserved = HEADER.unpack(raw)
            if magic != LIME_MAGIC:
                if not ranges:
                    raise LimeFormatError(
                        f"no LiME header at offset 0 (found {raw[:4].hex()}). If this is a "
                        "raw or padded dump, pass --format raw or --format padded."
                    )
                message = (
                    f"bad LiME magic {magic:#010x} at file offset {offset:#x}, "
                    f"after range {index - 1}"
                )
                if strict:
                    raise LimeFormatError(message)
                warnings.append(message + "; parsing stopped here")
                break
            if index >= MAX_RANGES:
                message = (
                    f"range limit reached: the image has more than {MAX_RANGES:,} LiME range headers "
                    f"(the next is at file offset {offset:#x}, after range {index - 1})"
                )
                if strict:
                    raise LimeFormatError(message + ". Use --lenient to read the ranges up to the limit.")
                warnings.append(
                    message + f"; parsing stopped here and the last {file_size - offset:,} "
                    "bytes of the file were not read"
                )
                break
            if version != LIME_VERSION:
                warnings.append(f"range {index}: header version {version}, expected {LIME_VERSION}")
            if reserved != bytes(8):
                warnings.append(f"range {index}: reserved bytes are not zero ({reserved.hex()})")
            if end < start:
                raise LimeFormatError(
                    f"range {index} at file offset {offset:#x}: end {end:#x} is before start {start:#x}"
                )
            data_offset = offset + HEADER_SIZE
            length = end - start + 1
            available = file_size - data_offset
            if length > available:
                message = (
                    f"range {index} ({start:#x}-{end:#x}) needs {length:,} bytes but only "
                    f"{max(available, 0):,} remain, so the image is truncated"
                )
                if strict:
                    raise LimeFormatError(message + ". Use --lenient to read the part that is present.")
                warnings.append(message)
                if available <= 0:
                    break
                end = start + available - 1
                length = available
            if ranges and start <= ranges[-1].end:
                warnings.append(
                    f"range {index} starts at {start:#x}, which is not after the previous "
                    f"range end {ranges[-1].end:#x}"
                )
            ranges.append(MemoryRange(index, start, end, data_offset, offset))
            offset = data_offset + length
    if not ranges:
        raise LimeFormatError("the file is empty")
    # two ranges for one address would give two answers for it: refused, as the ELF reader does (finding 15)
    ordered = sorted(ranges, key=lambda item: item.start)
    for before, after in zip(ordered, ordered[1:]):
        if after.start <= before.end:
            raise LimeFormatError(f"two LiME ranges overlap at {after.start:#x} (ranges {before.index} and "
                                  f"{after.index}), so the image is refused")
    return ranges, warnings


def _elf_layout(head: bytes):
    """(phoff, phentsize, phnum, e_type, program headers) for a little-endian ELF64 or ELF32 header, where the
    program headers yield ``(p_type, p_offset, p_paddr, p_filesz, p_memsz)``; None for any other class or byte
    order. The two classes differ only in field widths and in where p_flags sits (System V ABI, "ELF Header" and
    "Program Header": https://refspecs.linuxfoundation.org/elf/gabi4+/contents.html)."""
    if len(head) < 6 or head[:4] != ELF_MAGIC or head[5] != 1:
        return None
    if head[4] == 2 and len(head) >= ELF_HEADER.size:
        fields = ELF_HEADER.unpack_from(head)

        def entries(table, count):
            for index in range(count):
                p_type, _f, p_offset, _v, p_paddr, p_filesz, p_memsz, _a = ELF_PHDR.unpack_from(table, index * 56)
                yield p_type, p_offset, p_paddr, p_filesz, p_memsz
        return fields[5], fields[9], fields[10], fields[1], ELF_PHDR.size, entries
    if head[4] == 1 and len(head) >= ELF32_HEADER.size:
        fields = ELF32_HEADER.unpack_from(head)

        def entries(table, count):
            for index in range(count):
                p_type, p_offset, _v, p_paddr, p_filesz, p_memsz, _f, _a = ELF32_PHDR.unpack_from(table, index * 32)
                yield p_type, p_offset, p_paddr, p_filesz, p_memsz
        return fields[5], fields[9], fields[10], fields[1], ELF32_PHDR.size, entries
    return None


def read_elf_core(path: str | os.PathLike, strict: bool = True) -> tuple[list[MemoryRange], list[str]]:
    """The ranges of an ELF64 or ELF32 little-endian core file: one per PT_LOAD with bytes in the file.

    A segment whose bytes run past the end of the file is refused, unless ``strict`` is False (``--lenient``):
    then the part in the file is kept and the rest is named in a warning, as for a truncated LiME image."""
    size = os.path.getsize(path)
    with open(path, "rb") as handle:
        head = handle.read(ELF_HEADER.size)
        if len(head) < ELF32_HEADER.size or head[:4] != ELF_MAGIC:
            raise LimeFormatError("not an ELF file: the ELF magic 7f 45 4c 46 is missing")
        layout = _elf_layout(head)
        if layout is None:
            raise LimeFormatError("only 64-bit and 32-bit little-endian ELF core files are read (EI_CLASS 2 or 1, "
                                  "EI_DATA 1)")
        phoff, phentsize, phnum, e_type, entry_size, entries = layout
        if e_type != ET_CORE:
            raise LimeFormatError(f"ELF type {e_type} is not a core file (ET_CORE, 4)")
        if phentsize != entry_size or not 0 < phnum <= MAX_RANGES or phoff + phnum * phentsize > size:
            raise LimeFormatError("the ELF program header table is missing, malformed or past the end of the file")
        handle.seek(phoff)
        table = handle.read(phnum * phentsize)
    ranges: list[MemoryRange] = []
    headers: list[int] = []  # the program header number of each range
    warnings: list[str] = []
    no_address = (1 << (64 if entry_size == ELF_PHDR.size else 32)) - 1  # kcore's (elf_addr_t)-1
    unaddressed = 0
    for index, (p_type, p_offset, p_paddr, p_filesz, p_memsz) in enumerate(entries(table, phnum)):
        if p_type != PT_LOAD:
            continue
        if p_paddr == no_address:
            unaddressed += 1
            continue
        if p_filesz == 0:
            warnings.append(f"program header {index}: a PT_LOAD at {p_paddr:#x} with no bytes in the file, skipped")
            continue
        if p_paddr + p_filesz - 1 > no_address:
            raise LimeFormatError(f"program header {index}: the segment at {p_paddr:#x} runs past the end of the "
                                  "address space")
        if p_offset + p_filesz > size:
            if strict:
                raise LimeFormatError(f"program header {index}: its bytes run past the end of the file "
                                      "(the dump may be cut short; --lenient reads the part that is there)")
            present = max(0, size - p_offset)
            warnings.append(f"program header {index}: {p_filesz - present:,} of {p_filesz:,} bytes of the segment at "
                            f"{p_paddr:#x} are past the end of the file and are not read")
            if present == 0:
                continue
            p_filesz = present
        if p_memsz > p_filesz:
            warnings.append(f"program header {index}: {p_memsz - p_filesz:,} bytes at the end of the segment at "
                            f"{p_paddr:#x} are not in the file")
        ranges.append(MemoryRange(len(ranges), p_paddr, p_paddr + p_filesz - 1, p_offset, None))
        headers.append(index)
    if unaddressed:
        one = unaddressed == 1
        warnings.insert(0, f"{unaddressed:,} PT_LOAD segment{' has' if one else 's have'} no physical address "
                           "(p_paddr all ones, as /proc/kcore marks vmalloc, module and other areas that are not RAM) "
                           f"and {'is' if one else 'are'} skipped")
    if not ranges:
        raise LimeFormatError("the ELF core file has no PT_LOAD segment with a physical address and bytes in the file")
    kept: list[MemoryRange] = []
    for item in sorted(ranges, key=lambda r: (r.start, -r.size)):
        outer = kept[-1] if kept else None
        if outer is not None and item.start <= outer.end:
            if item.end > outer.end:
                raise LimeFormatError(f"two PT_LOAD segments overlap at {item.start:#x}")
            inner, host = headers[item.index], headers[outer.index]
            if not _same_bytes(path, outer.to_offset(item.start), item.data_offset, item.size):
                raise LimeFormatError(f"program header {inner} ({item.start:#x}-{item.end:#x}) overlaps and lies inside program "
                                      f"header {host} but its bytes differ, so the core is refused")
            warnings.append(f"program header {inner} ({item.start:#x}-{item.end:#x}) lies inside program header "
                            f"{host} with the same bytes (as /proc/kcore maps the kernel text twice) and is dropped")
            continue
        kept.append(item)
    if len(kept) == len(ranges):
        return ranges, warnings
    kept.sort(key=lambda item: item.index)
    return [MemoryRange(n, r.start, r.end, r.data_offset, None) for n, r in enumerate(kept)], warnings


def _same_bytes(path, first: int, second: int, length: int, step: int = 1 << 20) -> bool:
    with open(path, "rb") as one, open(path, "rb") as two:
        one.seek(first)
        two.seek(second)
        while length > 0:
            size = min(step, length)
            if one.read(size) != two.read(size):
                return False
            length -= size
    return True


MAX_NOTE_BYTES = 1 << 20  # the PT_NOTE bytes read to name an ELF core's notes


def elf_note_names(path: str | os.PathLike) -> set[str]:
    """The owner names of the notes in an ELF64 or ELF32 core's PT_NOTE segments (at most MAX_NOTE_BYTES are read).

    QEMU's dump-guest-memory writes a note named "QEMU" for each x86 CPU (cpu_write_qemu_note,
    https://gitlab.com/qemu-project/qemu/-/blob/master/target/i386/arch_dump.c, line 342 on 10 December 2026);
    a kernel's own crash dump (kdump) has "CORE" and "VMCOREINFO" notes and no "QEMU" one. Damaged notes end the
    reading; what was read is kept."""
    names: set[str] = set()
    try:
        with open(path, "rb") as handle:
            layout = _elf_layout(handle.read(ELF_HEADER.size))
            if layout is None:
                return names
            phoff, phentsize, phnum, _type, entry_size, entries = layout
            if phentsize != entry_size or not 0 < phnum <= MAX_RANGES:
                return names
            handle.seek(phoff)
            table = handle.read(phnum * phentsize)
            budget = MAX_NOTE_BYTES
            for p_type, p_offset, _p, p_filesz, _m in entries(table, len(table) // entry_size):
                if p_type != 4 or budget <= 0:  # PT_NOTE
                    continue
                handle.seek(p_offset)
                data = handle.read(min(p_filesz, budget))
                budget -= len(data)
                at = 0
                while at + 12 <= len(data):
                    namesz, descsz, _type = struct.unpack_from("<III", data, at)
                    name_end = at + 12 + namesz
                    if name_end > len(data):
                        break
                    names.add(data[at + 12:name_end].rstrip(b"\0").decode("ascii", "replace"))
                    at = name_end + (-namesz % 4) + descsz + (-descsz % 4)
    except (OSError, struct.error, ValueError, OverflowError):  # an offset no file can hold is not a seek
        pass
    return names


class MemoryImage:
    """Read-only view of a memory image.

    Addresses are physical addresses for ``lime`` and ``padded`` images, and
    file offsets plus ``base`` for ``raw`` images.
    """

    def __init__(self, path: str | os.PathLike, fmt: str = "auto", base: int = 0, strict: bool = True):
        if fmt not in FORMATS:
            raise ValueError(f"unknown format {fmt!r}; choose one of {', '.join(FORMATS)}")
        self.path = os.fspath(path)
        if fmt == "auto":
            fmt = detect_format(self.path)
        self.format = fmt
        self.base = base
        self.warnings: list[str] = []
        self.store = None
        if fmt in STORE_FORMATS:
            from . import imageformats  # imageformats imports this module

            if base:
                raise ValueError("--base only applies to raw images")
            reader = {"qualcomm": imageformats.read_qualcomm, "avml": imageformats.read_avml,
                      "kdump": imageformats.read_kdump, "regions": imageformats.read_regions,
                      "lime-zlib": imageformats.read_lime_zlib, "emusnap": _read_emusnap}[fmt]
            self.path, self.ranges, warnings, self.store = reader(self.path)
            self.warnings = [imageformats.DECODED_NOTE, *warnings]
            if fmt != "emusnap":  # a real emulator snapshot was read (emusnap.py)
                note = imageformats.NOTES.get(fmt, imageformats.SYNTHETIC_NOTE)
                self.warnings.insert(0, f"{fmt} format: {note}")
            self.address_kind = getattr(self.store, "address_kind", "physical")
        self.file_size = os.path.getsize(self.path)
        if fmt in STORE_FORMATS:
            pass
        elif fmt == "lime":
            if base:
                raise ValueError("--base only applies to raw images")
            self.ranges, self.warnings = read_lime_headers(self.path, strict)
            self.address_kind = "physical"
        elif fmt == "elf":
            if base:
                raise ValueError("--base only applies to raw images")
            self.ranges, self.warnings = read_elf_core(self.path, strict)
            self.address_kind = "physical"
        else:
            if self.file_size == 0:
                raise LimeFormatError("the file is empty")
            if fmt == "padded":
                if base:
                    raise ValueError("--base only applies to raw images")
                self.address_kind = "physical"
                self.warnings.append(
                    "padded format: zero-filled gaps cannot be told apart from real RAM pages"
                )
            else:
                self.address_kind = "file offset" if base == 0 else "file offset + base"
                note = f" plus base {base:#x}" if base else ""
                self.warnings.append(
                    "raw format: the file does not record physical addresses, so addresses "
                    f"are file offsets{note}"
                )
            self.ranges = [MemoryRange(0, base, base + self.file_size - 1, 0, None)]
        self._sorted = sorted(self.ranges, key=lambda item: item.start)
        self._starts = [item.start for item in self._sorted]

    @property
    def total_bytes(self) -> int:
        return sum(item.size for item in self.ranges)

    def find_range(self, address: int) -> MemoryRange | None:
        position = bisect.bisect_right(self._starts, address) - 1
        if position >= 0 and self._sorted[position].contains(address):
            return self._sorted[position]
        for item in self.ranges:  # the readers refuse overlapping ranges; a padded or raw image could still hold some
            if item.contains(address):
                return item
        return None

    def offset_of(self, address: int) -> int | None:
        found = self.find_range(address)
        return None if found is None else found.to_offset(address)

    def address_of_offset(self, offset: int) -> int | None:
        """Map a file offset back to an address, or ``None`` if it is a header."""
        for item in self.ranges:
            if item.data_offset <= offset < item.data_offset + item.size:
                return item.start + (offset - item.data_offset)
        return None

    def read(self, address: int, length: int) -> bytes:
        """Read up to ``length`` bytes from ``address``, stopping at the range end."""
        found = self.find_range(address)
        if found is None:
            raise ValueError(f"address {address:#x} is not inside any range in the image")
        length = max(0, min(length, found.end - address + 1))
        with self.open_data() as handle:
            handle.seek(found.to_offset(address))
            return handle.read(length)

    def iter_chunks(self, chunk_size: int = DEFAULT_CHUNK, overlap: int = DEFAULT_OVERLAP) -> Iterator[Chunk]:
        """Yield every range as owned windows with ``overlap`` bytes of context each side."""
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        if overlap < 0:
            raise ValueError("overlap cannot be negative")
        with self.open_data() as handle:
            for item in self.ranges:
                own = 0
                while own < item.size:
                    own_end = min(own + chunk_size, item.size)
                    low = max(0, own - overlap)
                    high = min(item.size, own_end + overlap)
                    handle.seek(item.data_offset + low)
                    data = handle.read(high - low)
                    if len(data) != high - low:
                        raise LimeFormatError(
                            f"short read in range {item.index} at file offset {item.data_offset + low:#x}"
                        )
                    yield Chunk(item, item.start + low, data, own - low, own_end - low)
                    own = own_end

    def open_data(self):
        """A read-only handle on the bytes that ranges' ``data_offset`` count in: the file itself, or a
        decoding handle for the formats in ``STORE_FORMATS``. It has seek, read and readinto."""
        return open(self.path, "rb") if self.store is None else self.store.open()

    def describe(self) -> dict:
        return {
            "path": self.path,
            "file_size": self.file_size,
            "format": self.format,
            "address_kind": self.address_kind,
            "base": self.base,
            "range_count": len(self.ranges),
            "total_bytes": self.total_bytes,
            "ranges": [item.as_dict() for item in self.ranges],
            "warnings": list(self.warnings),
        }


def _read_emusnap(path):
    from .emusnap import read_emusnap  # emusnap imports this module

    return read_emusnap(path)


def write_lime(path: str | os.PathLike, ranges: list[tuple[int, bytes]]) -> None:
    """Write ``(start_address, data)`` pairs as a LiME image (used by tests and fixtures)."""
    with open(path, "wb") as handle:
        for start, data in ranges:
            if not data:
                raise ValueError("a LiME range cannot be empty")
            handle.write(HEADER.pack(LIME_MAGIC, LIME_VERSION, start, start + len(data) - 1, bytes(8)))
            handle.write(data)
