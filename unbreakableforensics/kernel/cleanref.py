"""The clean kernel reference: read a vmlinux, Image or boot image given by the examiner and verify its build.

Stage 1 (sections 2.4 to 2.6
and the slide from section 3). Nothing is downloaded: every file is one the
examiner gives, and each is hashed. No kernel text is compared here.

One ``CleanKernel`` object serves a ``vmlinux`` and an ``Image`` alike, so a
later comparison never asks which it was given:

- ``vmlinux``: bytes through the ELF PT_LOAD segments; symbols, sizes,
  ``$d`` mapping symbols and section bounds from the ELF file. Small gaps
  between the segments inside ``_text`` .. ``_end`` read as zeros (see
  "Padding between segments" below).
- ``Image`` (bare, or peeled out of a boot image, LZ4 or gzip): bytes are
  the file slice at ``va - _text``, with zeros from the end of the file up
  to ``_end`` (bss); symbols from the ``System.map`` given with it.

``verify_build`` decides whether the reference is this capture's kernel.
Four checks, each recorded as passed, failed or not compared:

1. banner: the reference's ``linux_banner`` string equals the capture's
   banner byte for byte (with no ``linux_banner`` symbol, the capture's
   banner must occur in the reference's bytes);
2. build ID: the note bytes at ``__start_notes`` in the capture (read
   through the page tables, then the image copy) equal the reference's
   (Linux reads its own build ID there:
   https://raw.githubusercontent.com/torvalds/linux/v6.1/lib/buildid.c).
   The reference's notes are found by ``__start_notes`` .. ``__stop_notes``
   or, when it lacks those linker symbols, by the vmlinux's ``.notes``
   section, which the linker script fills with exactly that range; in the
   capture by its own ``__start_notes``, else the reference's address plus
   the slide. When they cannot be read the check is "not compared" and says
   so;
3. symbols: for every name that occurs once in both symbol lists (absolute
   and mapping symbols left out), capture address minus reference address
   is the same value, the slide. The slide must be a multiple of 4 KiB and
   not negative: KASLR only ever adds an offset to the link address
   (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/pi/kaslr_early.c
   line 109 returns ``BIT(VA_BITS_MIN - 3) + (seed & GENMASK(VA_BITS_MIN - 3, 0))``).
   A few agreeing names prove little, so the check also has a floor:
   ``linux_banner``, ``_stext`` and ``_etext`` are unique in both lists,
   the capture has ``__start_notes`` and the reference has it or a
   ``.notes`` section, at least ``MIN_SYMBOL_NAMES`` (1,000) names agree,
   and they are at least ``MIN_SYMBOL_SHARE`` (90 per cent) of the
   capture's unique non-absolute names. The counts and share are recorded;
4. size: ``_end - _text`` is the same on both sides and equals the Image
   header's ``image_size``.

Any failed check refuses the reference: ``verify_build`` then returns no
slide, and nothing may be compared against it. A slide is also withheld
unless the build ID was compared and passed or the symbols check met its
floor: a banner and a size alone do not show the same build.

Why the floor is 1,000 names and 90 per cent: a real arm64 kernel lists
tens of thousands of unique symbols (Android GKI builds set
CONFIG_KALLSYMS_ALL, so data symbols are listed too), and every name in the
running kernel's kallsyms comes from its vmlinux symbol table, so the same
build agrees on nearly all of them; module symbols are left out when
kallsyms is read. A System.map or symbol table cut down to a few names, or
one from another configuration, falls far short. 90 per cent leaves room
for names a kallsyms file may lose or rename, and 1,000 keeps a short list
from passing on its share alone. The figures are judgement, not taken from
a source; the synthetic tests lower ``MIN_SYMBOL_NAMES`` because their toy
kernel has 21 symbols.

Padding between segments: a real arm64 GKI vmlinux has gaps between its
PT_LOAD segments inside ``_text`` .. ``_end``. The Image the bootloader loads
is made with ``objcopy -O binary``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/boot/Makefile
line 17; the same line at v5.10, v6.6 and v6.12), which writes zero bytes in
those gaps, so in memory they hold no code from the file. From an earlier session a
gap is accepted, and reads as zeros, only when every byte of it is explained
by one of three things, each recorded in ``padding_gaps``:

- an SHT_NOBITS section with SHF_ALLOC (zero-filled, no bytes in the file);
- a range the arm64 linker script reserves by moving the location counter
  (``. +=``) between sections, bounded by its own symbols (``RESERVATIONS``):
  the page tables ``idmap_pg_dir``, ``tramp_pg_dir``, ``reserved_pg_dir``
  and ``swapper_pg_dir`` (one page each), ``init_idmap_pg_dir`` ..
  ``init_idmap_pg_end`` and ``init_pg_dir`` .. ``init_pg_end``
  (https://github.com/torvalds/linux/blob/v6.6/arch/arm64/kernel/vmlinux.lds.S
  lines 212 to 224, 251 to 253 and 317 to 319; at v6.12 lines 212 to 224,
  251 to 253 and 320 to 322), the 4 KiB early C stack below
  ``early_init_stack`` (v6.12 lines 325 and 326), and at v5.10
  ``idmap_pg_dir`` .. ``idmap_pg_end``, ``tramp_pg_dir``, ``reserved_ttbr0``
  and ``swapper_pg_dir`` .. ``swapper_pg_end``
  (https://github.com/torvalds/linux/blob/v5.10/arch/arm64/kernel/vmlinux.lds.S
  lines 158 to 173 and 262 to 264). Page tables are built at boot, so these
  bytes are not code from the file, and the Image holds zeros there;
- alignment: the bytes from the end of what comes before up to the next
  multiple of an alignment A, where the hole is shorter than A and ends on a
  multiple of A, and A is either the ``sh_addralign`` of the section that
  starts at the hole's end or one the linker script aligns to between
  sections (``PAD_ALIGNMENTS``: 4, SZ_2K, PAGE_SIZE and SEGMENT_ALIGN, at
  v6.6 lines 186, 226, 238, 247, 284, 304, 316 and 321). SEGMENT_ALIGN
  is 64 KiB
  (https://github.com/torvalds/linux/blob/v6.6/arch/arm64/include/asm/memory.h
  line 131; v5.10 line 125, v6.12 line 163), and no hole may reach
  ``MAX_PAD_GAP`` (64 KiB).

All gap bytes together must still be at most ``MAX_PAD_SHARE`` (1 per cent)
of ``_text`` .. ``_end``; the 1 per cent is judgement, not taken from a
source. Any byte not explained this way refuses the vmlinux as "not
covered", naming the first such range. Before an earlier session the rule was size
only (each gap under 64 KiB), which refused Google's 6.6 and 6.12 GKI
vmlinux files; a gap that holds the four reserved page-table
pages and then the alignment to 64 KiB can be longer than 64 KiB and still
be padding. PAGE_SIZE is taken as 4 KiB, the GKI page size.
"""

from __future__ import annotations

import bisect
import collections
import hashlib
import mmap
import struct
import traceback
from dataclasses import dataclass, field
from pathlib import Path

from . import bootimg, elf64, lz4legacy
from . import kallsyms as kallsyms_mod
from . import modules as modules_mod

FORMAT = "unbreakableforensics-clean-kernel/1"
PAGE = 4096
BANNER_LIMIT = 1024
NOTES_LIMIT = 4096
STT_FUNC, STT_OBJECT, STT_SECTION, STT_FILE = 2, 1, 3, 4
SHF_ALLOC = 2
TEXT_TYPES = ("T", "t", "W")
ABSOLUTE_TYPES = ("A", "a")
CAPTURE_SOURCE = "capture kallsyms with the slide removed"
IMAGE_SOURCE = "the Image's own kallsyms tables"
SYSTEM_MAP_SOURCE = "System.map"
R_AARCH64_RELATIVE = 1027
LINK_ALIGN = 0x10000        # the link address of _text is a multiple of this (arm64 SEGMENT_ALIGN, see MAX_PAD_GAP)
LINK_CANDIDATE_LIMIT = 4096  # most link addresses tried when the window is wide
LINK_SAMPLE = 32            # RELATIVE entries read from the capture for each candidate link address
LINK_AGREE = 0.9            # share of the sampled entries that must agree (judgement, like MIN_SYMBOL_SHARE)
RELOCATE_FUNCTION = "__relocate_kernel"
RELOCATE_SCAN_WORDS = 128   # __relocate_kernel at v5.15 is about 50 instructions (head.S lines 753 to 855)
LDR_LITERAL_W_MASK = 0xFF000000   # LDR (literal), 32-bit register: opc 00, V 0
LDR_LITERAL_W = 0x18000000
RET_X30 = 0xD65F03C0
SHT_RELA, SHT_RELR, SHT_ANDROID_RELR = 4, 19, 0x6FFFFF00
# (key, section, entry size, section types accepted) for a vmlinux whose symbols do not name its tables
RELOCATION_SECTIONS = (("rela", ".rela.dyn", 24, (SHT_RELA,)), ("relr", ".relr.dyn", 8, (SHT_RELR, SHT_ANDROID_RELR)))
WORD_SIZE = 4
LEVEL_TEXT = {
    1: "level 1: vendor Image with symbols from the capture; the records that explain changes were located with "
       "addresses from the device under examination",
    2: "level 2: Image with symbols that do not come from the capture (the Image's own kallsyms tables, or the "
       "System.map given with it)",
    3: "level 3: the build's vmlinux",
}
REQUIRED_SYMBOLS = ("linux_banner", "_stext", "_etext")
MIN_SYMBOL_NAMES = 1000     # agreeing names needed on a real kernel; see the module notes
MIN_SYMBOL_SHARE = 0.9      # of the capture's unique non-absolute names
MAX_PAD_GAP = 0x10000      # each accepted gap is shorter than this (arm64 SEGMENT_ALIGN); see the module notes
MAX_PAD_SHARE = 0.01       # all accepted gaps together, as a share of _text .. _end
SEGMENT_ALIGN = 0x10000    # arm64 SEGMENT_ALIGN (memory.h at v5.10, v6.1, v6.6 and v6.12)
PAD_ALIGNMENTS = (4, 0x800, PAGE, SEGMENT_ALIGN)   # ALIGN(4), ALIGN(SZ_2K), ALIGN(PAGE_SIZE), ALIGN(SEGMENT_ALIGN)
LDS_SOURCE = "https://github.com/torvalds/linux/blob/v6.6/arch/arm64/kernel/vmlinux.lds.S"
# Ranges the arm64 linker script reserves with ". +=" between sections: (start symbol, end symbol, size used when
# only one of the two is a symbol, what it is). See the module notes for the lines.
RESERVATIONS = (
    ("idmap_pg_dir", "idmap_pg_end", PAGE, "identity map page tables"),
    ("tramp_pg_dir", None, PAGE, "trampoline page table"),
    ("reserved_pg_dir", None, PAGE, "reserved TTBR0 page table"),
    ("reserved_ttbr0", None, PAGE, "reserved TTBR0 page table (v5.10)"),
    ("swapper_pg_dir", "swapper_pg_end", PAGE, "swapper page table"),
    ("init_idmap_pg_dir", "init_idmap_pg_end", None, "initial identity map page tables"),
    ("init_pg_dir", "init_pg_end", None, "initial kernel page tables"),
    (None, "early_init_stack", 0x1000, "stack for the early C runtime (v6.12)"),
)
RESERVATION_NAMES = frozenset(n for row in RESERVATIONS for n in row[:2] if n)
KASLR_SOURCE = ("https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/pi/kaslr_early.c "
                "line 109")

# (name, start symbol, end symbol, entry size or None, ELF section expected to hold exactly that range)
RECORD_TABLES = (
    ("alternatives", "__alt_instructions", "__alt_instructions_end", 12, ".altinstructions"),
    ("RELA relocations", "__rela_start", "__rela_end", 24, ".rela.dyn"),
    ("RELR relocations", "__relr_start", "__relr_end", 8, ".relr.dyn"),
    ("jump table", "__start___jump_table", "__stop___jump_table", 16, "__jump_table"),
    ("unwind data (.eh_frame)", "__eh_frame_start", "__eh_frame_end", None, ".eh_frame"),
    ("kernel notes", "__start_notes", "__stop_notes", None, ".notes"),
)


class CleanKernelError(ValueError):
    """The clean kernel files cannot be used as a reference."""


@dataclass
class BuildCheck:
    name: str
    result: str   # "passed", "failed" or "not compared"
    detail: str
    figures: dict = field(default_factory=dict)   # counts behind the result, recorded in the JSON

    @property
    def failed(self) -> bool:
        return self.result == "failed"


@dataclass
class CleanKernel:
    kind: str                       # "vmlinux" or "Image"
    text_va: int | None             # link address of _text (None for an Image with no symbols yet)
    end_va: int | None              # link address of _end
    symbols: dict = field(default_factory=dict)       # unique names only
    duplicates: set = field(default_factory=set)      # names that occur more than once
    sizes: dict = field(default_factory=dict)         # vmlinux only
    functions: list = field(default_factory=list)     # (start, end, name), sorted
    data_marks: list = field(default_factory=list)    # ($d start, end) inside text; vmlinux only
    symbol_source: str = "none"
    sections: dict = field(default_factory=dict)      # ELF section name -> (start, end); vmlinux only
    banner: bytes | None = None
    build_id: bytes | None = None
    build_id_source: str = ""
    files: list = field(default_factory=list)         # role, name (no directory), size, sha256
    notes: list = field(default_factory=list)
    steps: list = field(default_factory=list)         # layers peeled to reach the Image
    image_header: bootimg.ImageHeader | None = None
    absolute_symbols: int = 0
    capture_slide: int | None = None   # only when the symbols were taken from the capture
    offsets_only: bool = False         # symbols are offsets from _text: the link address is found from the capture
    _elf: elf64.ElfFile | None = None
    _padding: list = field(default_factory=list)      # (start, end) gaps between segments read as zeros
    padding_gaps: list = field(default_factory=list)  # each accepted gap and what explains each part of it
    _image: bytes = b""
    _closers: list = field(default_factory=list)

    # ---- bytes ----
    def read(self, va: int, length: int) -> bytes:
        """The clean bytes at link address ``va``. Raises ValueError outside ``_text`` .. ``_end``."""
        if self.text_va is None or self.end_va is None:
            raise ValueError("the reference has no symbols, so its link addresses are not known")
        if length < 0 or va < self.text_va or va + length > self.end_va:
            raise ValueError(f"{va:#x} + {length:#x} is outside _text .. _end of the reference")
        if self._elf is not None:
            return self._elf.read_va(va, length, self._padding)   # ElfError is a ValueError
        start = va - self.text_va
        data = self._image[start:start + length]
        return data + bytes(length - len(data))

    @property
    def level(self) -> int | None:
        """The reference level (section 2(d)); None until an Image has symbols."""
        if self.kind == "vmlinux":
            return 3
        if self.symbol_source == CAPTURE_SOURCE:
            return 1
        if self.symbol_source in (SYSTEM_MAP_SOURCE, IMAGE_SOURCE):
            return 2
        return None

    @property
    def level_text(self) -> str:
        level = self.level
        if level is None:
            return ("no level yet: the Image has no symbols, so none is set until it is verified against a "
                    "capture, which then gives it level 1")
        return LEVEL_TEXT[level]

    def span(self, start_symbol: str, end_symbol: str) -> tuple[int, int] | None:
        start, end = self.symbols.get(start_symbol), self.symbols.get(end_symbol)
        if start is None or end is None or end < start:
            return None
        return start, end

    def find(self, needle: bytes) -> bool:
        """True when ``needle`` occurs in the reference's loaded bytes."""
        if self._elf is not None:
            data = self._elf.data
            for segment in self._elf.segments:
                if data.find(needle, segment.offset, segment.offset + segment.filesz) != -1:
                    return True
            return False
        return needle in self._image

    def close(self) -> None:
        while self._closers:
            self._closers.pop()()
        self._elf = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # ---- description ----
    def record_tables(self) -> list[dict]:
        rows = []
        for name, low, high, entry, section_name in RECORD_TABLES:
            row = {"name": name, "start_symbol": low, "end_symbol": high, "entry_size": entry,
                   "start": None, "end": None, "bytes": None, "entries": None, "whole_entries": None,
                   "section": section_name, "section_agrees": None, "state": ""}
            bounds = self.span(low, high)
            if bounds is None:
                missing = [s for s in (low, high) if s not in self.symbols]
                row["state"] = ("not located: " + ", ".join(missing) + " not among the reference's unique symbols"
                                if missing else "not located: the end symbol is before the start symbol")
                rows.append(row)
                continue
            start, end = bounds
            row.update(start=start, end=end, bytes=end - start, state="located by linker symbol")
            if entry:
                row["entries"] = (end - start) // entry
                row["whole_entries"] = (end - start) % entry == 0
            if section_name in self.sections:
                row["section_agrees"] = self.sections[section_name] == (start, end)
            rows.append(row)
        return rows

    def describe(self) -> dict:
        header = self.image_header
        return {
            "kind": self.kind,
            "steps": list(self.steps),
            "files": list(self.files),
            "symbol_source": self.symbol_source,
            "level": self.level,
            "level_text": self.level_text,
            "symbols_unique": len(self.symbols),
            "symbols_duplicate_names": len(self.duplicates),
            "absolute_symbols_left_out": self.absolute_symbols,
            "functions": len(self.functions),
            "data_marks": len(self.data_marks),
            "text_va": None if self.text_va is None else hex(self.text_va),
            "end_va": None if self.end_va is None else hex(self.end_va),
            "image_header": None if header is None else {
                "text_offset": hex(header.text_offset), "image_size": header.image_size,
                "flags": hex(header.flags), "page_size": header.page_size,
                "physical_placement_anywhere": header.physical_placement_anywhere},
            "banner": None if self.banner is None else self.banner.decode("ascii", "replace"),
            "build_id": None if self.build_id is None else self.build_id.hex(),
            "build_id_source": self.build_id_source,
            "sections": len(self.sections),
            "record_tables": [{**row, "start": None if row["start"] is None else hex(row["start"]),
                               "end": None if row["end"] is None else hex(row["end"])}
                              for row in self.record_tables()],
            "padding_gaps": [dict(gap, pieces=[dict(p) for p in gap["pieces"]]) for gap in self.padding_gaps],
            "notes": list(self.notes),
        }


# ---- loading ----

def _sha256(data) -> str:
    digest = hashlib.sha256()
    view = memoryview(data)
    for start in range(0, len(view), 1 << 22):
        digest.update(view[start:start + (1 << 22)])
    return digest.hexdigest()


def _open_mapped(path: Path, closers: list):
    handle = open(path, "rb")
    closers.append(handle.close)
    try:
        mapped = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
    except ValueError:
        raise CleanKernelError(f"{path.name} is empty") from None
    closers.append(mapped.close)
    return mapped


def _index(entries, end_va):
    """From (name, address, letter, size) rows: unique symbols, duplicate names, sizes and functions."""
    counts = collections.Counter(name for name, *_ in entries)
    symbols = {name: address for name, address, *_ in entries if counts[name] == 1}
    duplicates = {name for name, count in counts.items() if count > 1}
    sizes = {name: size for name, _address, _letter, size in entries if counts[name] == 1 and size}
    addresses = sorted({address for _name, address, *_ in entries})
    functions = []
    for name, address, letter, size in entries:
        if letter not in TEXT_TYPES:
            continue
        if size:
            end = address + size
        else:
            position = bisect.bisect_right(addresses, address)
            end = addresses[position] if position < len(addresses) else end_va
        if end is not None and end > address:
            functions.append((address, end, name))
    functions.sort()
    return symbols, duplicates, sizes, functions


def _elf_entries(symbols):
    entries, mapping, absolute = [], [], 0
    for symbol in symbols:
        if not symbol.name or symbol.type in (STT_SECTION, STT_FILE) or symbol.shndx == elf64.SHN_UNDEF:
            continue
        if modules_mod.is_mapping_symbol(symbol.name):
            mapping.append((symbol.value, symbol.name[1]))
            continue
        if symbol.shndx == elf64.SHN_ABS:
            absolute += 1
            continue
        letter = "T" if symbol.type == STT_FUNC else ("D" if symbol.type == STT_OBJECT else "N")
        size = symbol.size if symbol.type in (STT_FUNC, STT_OBJECT) else 0
        entries.append((symbol.name, symbol.value, letter, size))
    return entries, mapping, absolute


def _map_entries(path: Path):
    """Entries, absolute count and the raw bytes, read once, so the hash is of the bytes that were parsed."""
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise CleanKernelError(f"cannot read the System.map: {error}") from None
    text = raw.decode("ascii", "replace")
    try:
        table = kallsyms_mod.parse_text(text)
    except kallsyms_mod.KallsymsFileError as error:
        raise CleanKernelError(f"the System.map cannot be used: {error}") from None
    entries, absolute = [], 0
    for symbol in table.symbols:
        if modules_mod.is_mapping_symbol(symbol.name):
            continue
        if symbol.type in ABSOLUTE_TYPES:
            absolute += 1
            continue
        entries.append((symbol.name, symbol.address, symbol.type, 0))
    return entries, absolute, raw


def _data_marks(mapping):
    """($d address, next mapping symbol address above it) for each $d; one sort and a bisect per $d."""
    addresses = sorted({address for address, _kind in mapping})
    marks = []
    for address, kind in sorted(mapping):
        if kind != "d":
            continue
        position = bisect.bisect_right(addresses, address)
        if position < len(addresses):
            marks.append((address, addresses[position]))
    return marks


def _file_row(role: str, path: Path, data) -> dict:
    return {"role": role, "name": path.name, "size": len(data), "sha256": _sha256(data)}


def _banner(clean: CleanKernel) -> bytes | None:
    address = clean.symbols.get("linux_banner")
    if address is None or clean.end_va is None:
        return None
    try:
        raw = clean.read(address, min(BANNER_LIMIT, clean.end_va - address))
    except ValueError:
        return None
    end = raw.find(b"\0")
    return raw[:end] if end != -1 else None


def _notes_range(clean: CleanKernel) -> tuple[tuple[int, int] | None, str]:
    """The reference's notes: __start_notes .. __stop_notes, else the vmlinux's .notes section."""
    bounds = clean.span("__start_notes", "__stop_notes")
    if bounds is not None:
        return bounds, "__start_notes"
    if ".notes" in clean.sections:
        return clean.sections[".notes"], "the ELF .notes section"
    return None, ""


def _read_range(clean: CleanKernel, bounds) -> bytes | None:
    if bounds is None or not 0 < bounds[1] - bounds[0] <= NOTES_LIMIT:
        return None
    try:
        return clean.read(bounds[0], bounds[1] - bounds[0])
    except ValueError:
        return None


def _notes_bytes(clean: CleanKernel) -> bytes | None:
    return _read_range(clean, clean.span("__start_notes", "__stop_notes"))


def _notes_build_id(clean: CleanKernel) -> bytes | None:
    raw = _notes_bytes(clean)
    if raw is None:
        return None
    try:
        return elf64.build_id_from_notes(elf64.parse_notes(raw, "__start_notes .. __stop_notes"))
    except elf64.ElfError as error:
        raise CleanKernelError(f"the reference's notes cannot be read: {error}") from None


def _finish(clean: CleanKernel) -> None:
    """The banner, and the build ID from __start_notes checked against the note section, once symbols are known."""
    clean.banner = _banner(clean)
    from_notes = _notes_build_id(clean)
    if clean.build_id is not None and from_notes is not None:
        if clean.build_id != from_notes:
            raise CleanKernelError("the build ID in the ELF note section differs from the one at __start_notes")
        clean.build_id_source = "ELF note section and __start_notes"
    elif from_notes is not None:
        clean.build_id, clean.build_id_source = from_notes, "__start_notes"
    elif clean.build_id is not None:
        clean.build_id_source = "ELF note section"


def _check_map_against(clean: CleanKernel, map_symbols: dict) -> None:
    common = [n for n in clean.symbols if n in map_symbols]
    wrong = [n for n in common if map_symbols[n] != clean.symbols[n]]
    if wrong:
        raise CleanKernelError(f"the System.map does not match the vmlinux symbol table ({len(wrong)} of "
                               f"{len(common)} names differ, for example {wrong[0]})")
    clean.notes.append(f"System.map checked against the vmlinux symbol table: {len(common):,} names agree")


def _load_vmlinux(path: Path, mapped, closers, system_map: Path | None) -> CleanKernel:
    try:
        elf = elf64.ElfFile(mapped)
        elf_symbols = elf.symbols()
        entries, mapping, absolute = _elf_entries(elf_symbols)
        elf_build_id = elf.build_id()
    except elf64.ElfError as error:
        raise CleanKernelError(f"{path.name} is not a usable vmlinux: {error}") from None
    files = [_file_row("clean kernel", path, mapped)]
    map_entries = None
    if system_map is not None:
        map_entries, map_absolute, map_raw = _map_entries(system_map)
        files.append(_file_row("System.map", system_map, map_raw))
    source = "vmlinux .symtab"
    if not entries and map_entries is not None:
        entries, absolute, source = map_entries, map_absolute, "System.map"
    elif not entries:
        source = "none"
    clean = CleanKernel("vmlinux", None, None, symbol_source=source, files=files, _elf=elf, _closers=closers,
                        absolute_symbols=absolute)
    clean.symbols, clean.duplicates, clean.sizes, clean.functions = _index(entries, None)
    clean.data_marks = _data_marks(mapping)
    clean.sections = {s.name: (s.addr, s.addr + s.size) for s in elf.sections
                      if s.flags & SHF_ALLOC and s.addr and s.name}
    if map_entries is not None and source == "vmlinux .symtab":
        _check_map_against(clean, _index(map_entries, None)[0])
    loads = elf.segments
    if "_text" in clean.symbols and "_end" in clean.symbols:
        clean.text_va, clean.end_va = clean.symbols["_text"], clean.symbols["_end"]
    elif loads:
        clean.text_va = min(s.vaddr for s in loads)
        clean.end_va = max(s.vaddr + s.memsz for s in loads)
        clean.notes.append("_text or _end is not among the symbols: the bounds are those of the loaded segments")
    else:
        raise CleanKernelError(f"{path.name} has no loaded segments")
    if not clean.end_va > clean.text_va:
        raise CleanKernelError("_end is not after _text")
    _accept_padding(clean, elf, _reservation_symbols(clean, elf_symbols))
    if not elf_symbols:
        clean.notes.append("the vmlinux has no symbol table (.symtab)")
    clean.functions = _index(entries, clean.end_va)[3]
    clean.build_id = elf_build_id
    _finish(clean)
    try:
        head = clean.read(clean.text_va, min(64, clean.end_va - clean.text_va))
    except ValueError as error:
        raise CleanKernelError(f"the Image header at _text cannot be read: {error}") from None
    if bootimg.detect(head) == "image":
        try:
            clean.image_header = bootimg.parse_image_header(head)
        except bootimg.BootImageError as error:
            raise CleanKernelError(f"the Image header at _text cannot be used: {error}") from None
    return clean


def _reservation_symbols(clean: CleanKernel, elf_symbols) -> dict:
    """The symbols that bound the linker script's reservations, each listed once (absolute ones included)."""
    counts = collections.Counter(symbol.name for symbol in elf_symbols if symbol.name in RESERVATION_NAMES)
    found = {symbol.name: symbol.value for symbol in elf_symbols
             if symbol.name in RESERVATION_NAMES and counts[symbol.name] == 1 and symbol.shndx != elf64.SHN_UNDEF}
    for name in RESERVATION_NAMES:
        if name not in found and not counts[name] and name in clean.symbols:
            found[name] = clean.symbols[name]
    return found


def _known_ranges(elf: elf64.ElfFile, symbols: dict) -> list:
    """(start, end, explanation) of the SHT_NOBITS sections and the linker script's reservations, sorted."""
    known = []
    for section in elf.sections:
        if section.type == elf64.SHT_NOBITS and section.flags & SHF_ALLOC and section.addr and section.size:
            known.append((section.addr, section.addr + section.size,
                          f"SHT_NOBITS section {section.name} (zero-filled, no bytes in the file)"))
    for start_name, end_name, size, what in RESERVATIONS:
        start = symbols.get(start_name) if start_name else None
        end = symbols.get(end_name) if end_name else None
        if start is not None and end is not None:
            label = f"{start_name} .. {end_name}"
        elif start is not None and size:
            end, label = start + size, f"{start_name} + {size:#x}"
        elif start_name is None and end is not None and size:
            start, label = end - size, f"{end_name} - {size:#x}"
        else:
            continue
        if end > start:
            known.append((start, end, f"{what}, reserved by the linker script ({label})"))
    known.sort()
    return known


def _alignment_hole(low: int, high: int, starts: dict) -> dict:
    """low .. high as alignment padding up to ``high``, or unexplained. ``starts``: section start -> sh_addralign."""
    candidates = set(PAD_ALIGNMENTS)
    if starts.get(high, 0) > 1:
        candidates.add(starts[high])
    piece = {"start": hex(low), "end": hex(high), "bytes": high - low, "explained_by": None}
    for align in sorted(candidates):
        if high % align == 0 and high - low < min(align, MAX_PAD_GAP):
            where = (f"the sh_addralign of the section that starts at {high:#x}" if align == starts.get(high)
                     else f"an ALIGN({align:#x}) between sections in the linker script")
            piece["explained_by"] = f"alignment padding up to a multiple of {align:#x} ({where})"
            break
    return piece


def explain_gaps(gaps: list, known: list, starts: dict) -> list:
    """Split each gap into known ranges and the holes between them; every piece says what explains it, or None."""
    rows = []
    for low, high in gaps:
        pieces, position = [], low
        for k_low, k_high, why in known:
            if k_high <= position or k_low >= high:
                continue
            if k_low > position:
                pieces.append(_alignment_hole(position, k_low, starts))
                position = k_low
            stop = min(k_high, high)
            pieces.append({"start": hex(position), "end": hex(stop), "bytes": stop - position, "explained_by": why})
            position = stop
        if position < high:
            pieces.append(_alignment_hole(position, high, starts))
        rows.append({"start": hex(low), "end": hex(high), "bytes": high - low, "pieces": pieces,
                     "explained": all(p["explained_by"] for p in pieces)})
    return rows


def _accept_padding(clean: CleanKernel, elf: elf64.ElfFile, symbols: dict | None = None) -> None:
    """Accept the gaps between the segments inside _text .. _end as zero padding when every byte of them is
    explained (see the module notes), or refuse the vmlinux."""
    span = clean.end_va - clean.text_va
    gaps = elf.gaps(clean.text_va, span)
    if not gaps:
        return
    total = sum(high - low for low, high in gaps)
    largest = max(high - low for low, high in gaps)
    starts: dict = {}
    for section in elf.sections:
        if section.flags & SHF_ALLOC and section.addr and section.size:
            starts[section.addr] = max(starts.get(section.addr, 0), section.addralign)
    rows = explain_gaps(gaps, _known_ranges(elf, symbols or {}), starts)
    figures = f"{len(gaps)} gaps, {total:,} bytes in all, the largest {largest:,}"
    loose = [piece for row in rows for piece in row["pieces"] if not piece["explained_by"]]
    if loose:
        first = loose[0]
        raise CleanKernelError(f"_text .. _end ({clean.text_va:#x} .. {clean.end_va:#x}) is not covered by the "
                               f"loaded segments: part of the kernel has no bytes in the vmlinux ({figures}); "
                               f"{len(loose)} part(s) of the gaps are not explained, the first {first['start']} .. "
                               f"{first['end']} ({first['bytes']:,} bytes); a gap is read as padding only where it is "
                               "an SHT_NOBITS section, a range the linker script reserves, or alignment padding "
                               f"shorter than its alignment and than {MAX_PAD_GAP:,} bytes ({LDS_SOURCE})")
    if total > MAX_PAD_SHARE * span:
        raise CleanKernelError(f"_text .. _end ({clean.text_va:#x} .. {clean.end_va:#x}) is not covered by the "
                               f"loaded segments: part of the kernel has no bytes in the vmlinux ({figures}; the "
                               f"gaps together are more than {MAX_PAD_SHARE * 100:g} per cent of _text .. _end)")
    clean._padding = gaps
    clean.padding_gaps = rows
    clean.notes.append(f"{len(gaps)} gaps between the loaded segments inside _text .. _end, {total:,} bytes in all "
                       f"(the largest {largest:,}), are read as zero padding, as objcopy -O binary writes them")
    kinds = collections.Counter(_piece_kind(piece["explained_by"]) for row in rows for piece in row["pieces"])
    clean.notes.append("every part of each gap is explained (listed in padding_gaps): " + ", ".join(
        f"{count} {kind}" for kind, count in sorted(kinds.items())))


def _piece_kind(explanation: str) -> str:
    if explanation.startswith("alignment"):
        return "alignment holes"
    if explanation.startswith("SHT_NOBITS"):
        return "SHT_NOBITS sections"
    return "linker script reservations"


def _load_image(path: Path, mapped, system_map: Path | None, limit: int) -> CleanKernel:
    try:
        image, steps = bootimg.unwrap(mapped, limit)
        header = bootimg.parse_image_header(image, limit)
    except bootimg.BootImageError as error:
        raise CleanKernelError(f"{path.name}: {error}") from None
    files = [_file_row("clean kernel", path, mapped)]
    if steps != ["arm64 Image"]:
        files.append({"role": "decoded Image", "name": "(decoded from " + path.name + ")", "size": len(image),
                      "sha256": _sha256(image)})
    if len(image) > header.image_size:
        raise CleanKernelError(f"the Image is {len(image):,} bytes, longer than its header's image_size "
                               f"{header.image_size:,}")
    clean = CleanKernel("Image", None, None, files=files, steps=steps, image_header=header, _image=image)
    if system_map is None:
        if not _attach_own_kallsyms(clean):
            clean.notes.append("no System.map and no usable kallsyms tables in the Image: its symbols are taken "
                               "from the capture when it is verified")
        return clean
    entries, absolute, raw = _map_entries(system_map)
    clean.files.insert(1, _file_row("System.map", system_map, raw))
    _place_image(clean, _index(entries, None)[0], "System.map")
    clean.symbols, clean.duplicates, _sizes, clean.functions = _index(entries, clean.end_va)
    clean.absolute_symbols = absolute
    clean.symbol_source = SYSTEM_MAP_SOURCE
    _finish(clean)
    return clean


def _shift(clean: CleanKernel, delta: int) -> None:
    """Move every address of an Image whose symbols are offsets from _text up by the link address."""
    clean.symbols = {name: address + delta for name, address in clean.symbols.items()}
    clean.functions = [(low + delta, high + delta, name) for low, high, name in clean.functions]
    clean.text_va += delta
    clean.end_va += delta
    clean.offsets_only = False


def _attach_own_kallsyms(clean: CleanKernel) -> bool:
    """Level 2: read the kallsyms tables inside the Image. True when exactly one table decodes and fits the Image.

    The file's ``kallsyms_relative_base`` is not yet relocated. When it holds the link address the symbols are
    link addresses; when it holds zero they are offsets from ``_text`` and the link address is found later from
    the capture (``_complete_image``). Absolute symbols (per-CPU data) are left out, as for a System.map.
    """
    image, found, seen, start = clean._image, [], set(), 0
    while True:
        hit = image.find(kallsyms_mod.DIGITS, start)
        if hit == -1:
            break
        start = hit + 1
        table, _reason = kallsyms_mod.decode_with_reason(image, hit, 0)
        if table is not None and table.token_table_address not in seen:
            seen.add(table.token_table_address)
            found.append(table)
    if len(found) != 1:
        clean.notes.append(f"the Image holds {len(found)} decodable kallsyms tables, so none is used" if found
                           else "no kallsyms table that decodes was found in the Image")
        return False
    entries = [(symbol.name, symbol.address, symbol.type, 0) for symbol in found[0].symbols
               if symbol.type not in ABSOLUTE_TYPES and not modules_mod.is_mapping_symbol(symbol.name)]
    symbols = _index(entries, None)[0]
    text = symbols.get("_text")
    if text is None:
        clean.notes.append("the Image's kallsyms tables do not list _text once, so they are not used")
        return False
    offsets = text < 1 << 63
    if offsets:
        entries = [(name, address - text, letter, size) for name, address, letter, size in entries]
        symbols = _index(entries, None)[0]
    try:
        _place_image(clean, symbols, "Image's kallsyms tables")
    except CleanKernelError as error:
        clean.notes.append(f"the Image's kallsyms tables do not fit the Image and are not used: {error}")
        return False
    clean.symbols, clean.duplicates, _sizes, clean.functions = _index(entries, clean.end_va)
    clean.absolute_symbols = sum(1 for symbol in found[0].symbols if symbol.type in ABSOLUTE_TYPES)
    clean.symbol_source = IMAGE_SOURCE
    clean.offsets_only = offsets
    clean.notes.append(f"symbols read from the Image's own kallsyms tables ({found[0].num_syms:,} entries, layout "
                       f"{found[0].layout}); " + ("the file stores offsets from _text, so the link address is "
                                                  "found from the capture's relocated pointers"
                                                  if offsets else "the file stores link addresses"))
    _finish(clean)
    return True


def find_link_text(clean: CleanKernel, rela_start: int, rela_end: int, capture_text: int, reader):
    """The link address of ``_text`` of an Image, from its RELA table and the capture. Returns (address, reason).

    ``rela_start`` and ``rela_end`` are file offsets from ``_text``. At boot the kernel writes each RELATIVE
    entry's addend plus the slide at the entry's place, so for the right link address L the capture holds
    addend + (capture _text - L) at file offset r_offset - L. L is a multiple of 64 KiB and lies in the window
    the entries leave (every place and addend is inside _text .. _end). Exactly one candidate must agree
    for at least LINK_AGREE of up to LINK_SAMPLE entries; none or several give no address.
    """
    image = clean._image
    size = clean.image_header.image_size
    if not 0 <= rela_start <= rela_end <= len(image) or (rela_end - rela_start) % 24:
        return None, "the RELA table is not inside the Image or is not whole entries"
    entries = []
    for at in range(rela_start, rela_end, 24):
        r_offset, r_info, addend = struct.unpack_from("<QQq", image, at)
        if r_info & 0xFFFFFFFF == R_AARCH64_RELATIVE:
            entries.append((r_offset, addend & 0xFFFFFFFFFFFFFFFF))
    if not entries:
        return None, "the Image has no RELATIVE relocations, so its link address cannot be found"
    values = [v for entry in entries for v in entry]
    low, high = min(values), max(values)
    first = -(-(high - size + 1) // LINK_ALIGN) * LINK_ALIGN
    candidates = range(first, low + 1, LINK_ALIGN)
    if len(candidates) > LINK_CANDIDATE_LIMIT:
        return None, f"the relocations leave {len(candidates):,} possible link addresses, too many to test"
    sample = entries[::max(1, len(entries) // LINK_SAMPLE)][:LINK_SAMPLE]
    accepted = []
    for link in candidates:
        slide = capture_text - link
        if slide < 0 or slide % PAGE:
            continue
        read = agree = 0
        for place, addend in sample:
            at = place - link
            if not 0 <= at <= len(image) - 8:
                continue
            raw = reader.read(capture_text + at, 8, image=True)
            if raw is None:
                continue
            read += 1
            agree += struct.unpack("<Q", raw)[0] == (addend + slide) & 0xFFFFFFFFFFFFFFFF
        if read and agree / read >= LINK_AGREE:
            accepted.append(link)
    if len(accepted) == 1:
        return accepted[0], ""
    if accepted:
        return None, f"{len(accepted)} link addresses fit the capture's relocated pointers equally well"
    return None, ("no link address makes the capture's relocated pointers equal the Image's RELA addends plus "
                  "the slide")


def relocation_tables_from_code(image, function_offset: int):
    """The RELA and RELR tables of an Image whose kallsyms has no __rela_start, read from __relocate_kernel's code.

    Linux v5.15 has no __rela_start or __relr_start. Its linker script defines the absolute symbols
    __rela_offset, __rela_size, __relr_offset and __relr_size instead
    (https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/kernel/vmlinux.lds.S, lines 241 to 254),
    and scripts/kallsyms.c drops absolute symbols
    (https://raw.githubusercontent.com/torvalds/linux/v5.15/scripts/kallsyms.c, lines 167 to 174), so neither a
    capture's kallsyms nor the Image's own tables name them. __relocate_kernel loads them as 32-bit literals:
    ``ldr w9, =__rela_offset`` and ``ldr w10, =__rela_size``, then, with CONFIG_RELR, ``ldr w9, =__relr_offset``
    and ``ldr w10, =__relr_size``
    (https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/kernel/head.S, lines 753 to 855: lines
    758, 759, 814 and 815; v5.15.197 has the same lines). The literals are fixed at link time, so the Image's
    own bytes hold them. Each offset is from KIMAGE_VADDR, which is _text (vmlinux.lds.S lines 145 to 148 and
    342), so it is an offset in the Image.

    Linux v5.10 has the same shape (checked in an earlier session): the same four absolute symbols
    (https://github.com/torvalds/linux/blob/v5.10/arch/arm64/kernel/vmlinux.lds.S lines 213 to 226, with
    ``. = KIMAGE_VADDR`` and ``_text = .`` at lines 118 and 121) and the same loads in __relocate_kernel
    (https://github.com/torvalds/linux/blob/v5.10/arch/arm64/kernel/head.S lines 853 to 955: lines 858, 859,
    914 and 915), applied by the same rules.

    ``function_offset`` is __relocate_kernel's offset from _text. The words up to its first RET (at most
    RELOCATE_SCAN_WORDS) must hold exactly two or four 32-bit LDR (literal) loads, into w9 then w10, twice; the
    RELA table must be whole 24-byte entries at an 8-byte aligned offset, the RELR table whole 8-byte entries
    starting where RELA ends (both sections are ALIGN(8) and RELR follows RELA), and both inside the file.
    Returns ({"rela": (start, end), "relr": (start, end) or None}, "") as offsets from _text, or (None, reason).
    """
    size = len(image)

    def read(at: int, length: int):
        return bytes(image[at:at + length]) if 0 <= at <= size - length else None

    return _tables_from_code(read, size, function_offset, "the Image")


def _tables_from_code(read, size: int, function_offset: int, where: str):
    """relocation_tables_from_code over ``read(offset from _text, length)`` (None outside) and ``size`` bytes."""
    loads = []
    for index in range(RELOCATE_SCAN_WORDS):
        at = function_offset + WORD_SIZE * index
        raw = read(at, WORD_SIZE)
        if raw is None:
            return None, f"{RELOCATE_FUNCTION} runs outside {where} before its RET"
        word = struct.unpack("<I", raw)[0]
        if word == RET_X30:
            break
        if word & LDR_LITERAL_W_MASK == LDR_LITERAL_W:
            imm19 = (word >> 5) & 0x7FFFF
            literal = at + WORD_SIZE * (imm19 - (1 << 19) if imm19 & (1 << 18) else imm19)
            value = read(literal, WORD_SIZE)
            if value is None:
                return None, f"a literal load in {RELOCATE_FUNCTION} points outside {where}"
            loads.append((word & 31, struct.unpack("<I", value)[0]))
    else:
        return None, f"no RET in the first {RELOCATE_SCAN_WORDS} words of {RELOCATE_FUNCTION}"
    registers = [register for register, _value in loads]
    if registers not in ([9, 10], [9, 10, 9, 10]):
        return None, (f"{RELOCATE_FUNCTION} loads 32-bit literals into {registers or 'no register'}, not w9 and w10 "
                      "(RELA), then w9 and w10 again (RELR), as head.S at v5.15 does")
    rela = (loads[0][1], loads[0][1] + loads[1][1])
    if rela[0] % 8 or (rela[1] - rela[0]) % 24 or rela[1] > size:
        return None, (f"the RELA table {rela[0]:#x} .. {rela[1]:#x} that {RELOCATE_FUNCTION} loads is not whole "
                      f"24-byte entries at an 8-byte aligned offset inside {where}")
    relr = None
    if len(loads) == 4:
        relr = (loads[2][1], loads[2][1] + loads[3][1])
        if relr[0] != rela[1] or (relr[1] - relr[0]) % 8 or relr[1] > size:
            return None, (f"the RELR table {relr[0]:#x} .. {relr[1]:#x} that {RELOCATE_FUNCTION} loads does not "
                          f"start where RELA ends ({rela[1]:#x}), is not whole 8-byte entries or is outside "
                          f"{where}")
        # the RELR format (head.S at v5.15, lines 785 and 791 to 793): "start with an address, followed by any
        # number of bitmaps", and an address is even, a bitmap odd; a table that starts with a bitmap is not one
        first = read(relr[0], 8) if relr[1] > relr[0] else None
        if first is not None and struct.unpack("<Q", first)[0] & 1:
            return None, f"the RELR table that {RELOCATE_FUNCTION} loads starts with a bitmap, not an address"
    return {"rela": rela, "relr": relr}, ""


def image_relocation_tables(clean: CleanKernel):
    """The relocation tables of an Image reference with no __rela_start or __relr_start, as link addresses.

    Found by ``relocation_tables_from_code`` at the reference's own __relocate_kernel. Returns
    ({"rela": (start, end), "relr": (start, end) or None}, "") or (None, reason).
    """
    if clean.kind != "Image" or clean.text_va is None:
        return None, "the reference is not an Image with its link address known"
    if RELOCATE_FUNCTION in clean.duplicates:
        return None, f"{RELOCATE_FUNCTION} is listed more than once in the reference"
    function = clean.symbols.get(RELOCATE_FUNCTION)
    if function is None:
        return None, f"{RELOCATE_FUNCTION} is not among the reference's symbols"
    tables, reason = relocation_tables_from_code(clean._image, function - clean.text_va)
    if tables is None:
        return None, reason
    return {name: None if span is None else (span[0] + clean.text_va, span[1] + clean.text_va)
            for name, span in tables.items()}, ""


def _section_tables(clean: CleanKernel):
    """RELA and RELR bounds from the vmlinux's own section headers .rela.dyn and .relr.dyn. (tables, reason)."""
    elf = clean._elf
    tables = {}
    for key, name, entry, types in RELOCATION_SECTIONS:
        section = elf.section(name)
        if section is None or not section.flags & SHF_ALLOC:
            tables[key] = None
            continue
        start, end = section.addr, section.addr + section.size
        if section.type not in types:
            return None, f"the vmlinux's {name} section has type {section.type:#x}, not a {key.upper()} table"
        if start % 8 or section.size % entry or not clean.text_va <= start <= end <= clean.end_va:
            return None, (f"the vmlinux's {name} section {start:#x} .. {end:#x} is not whole {entry}-byte entries "
                          "at an 8-byte aligned address inside _text .. _end")
        tables[key] = (start, end)
    if tables["rela"] is None and tables["relr"] is None:
        return None, "the vmlinux has no allocated .rela.dyn or .relr.dyn section"
    relr = tables["relr"]
    if relr is not None and relr[1] > relr[0]:
        try:
            first = struct.unpack("<Q", clean.read(relr[0], 8))[0]
        except ValueError as error:
            return None, f"the vmlinux's .relr.dyn section cannot be read: {error}"
        if first & 1:
            return None, "the vmlinux's .relr.dyn section starts with a bitmap, not an address"
    return tables, ""


def _code_tables(clean: CleanKernel):
    """The tables from the reference's own __relocate_kernel, as link addresses. (tables, reason)."""
    if RELOCATE_FUNCTION in clean.duplicates:
        return None, f"{RELOCATE_FUNCTION} is listed more than once in the reference"
    function = clean.symbols.get(RELOCATE_FUNCTION)
    if function is None:
        return None, f"{RELOCATE_FUNCTION} is not among the reference's symbols"
    if clean._elf is None:
        tables, reason = relocation_tables_from_code(clean._image, function - clean.text_va)
    else:
        def read(at: int, length: int):
            try:
                return clean.read(clean.text_va + at, length) if at >= 0 else None
            except ValueError:
                return None

        tables, reason = _tables_from_code(read, clean.end_va - clean.text_va, function - clean.text_va,
                                           "the vmlinux")
    if tables is None:
        return None, reason
    return {name: None if span is None else (span[0] + clean.text_va, span[1] + clean.text_va)
            for name, span in tables.items()}, ""


def _empty_as_none(span):
    return None if span is None or span[1] == span[0] else span


def vmlinux_relocation_tables(clean: CleanKernel):
    """The relocation tables of a vmlinux reference whose symbols name no __rela_start or __relr_start.

    First source: the vmlinux's own section headers. The linker script puts the tables in the output sections
    .rela.dyn and .relr.dyn (https://github.com/torvalds/linux/blob/v5.10/arch/arm64/kernel/vmlinux.lds.S lines
    213 to 226; v5.15 lines 241 to 254; https://github.com/torvalds/linux/blob/v6.12/arch/arm64/kernel/vmlinux.lds.S
    lines 274 to 284, where the symbols are renamed __pi_rela_start and __pi_relr_start), so a section header
    gives the same bounds as the symbols. When __relocate_kernel is a unique symbol and its literals can be read
    (v5.10 and v5.15), they must give the same tables; a disagreement gives no tables. When the sections are
    missing or malformed, the literals alone are used, as for an Image.
    Returns ({"rela", "relr", "source", "located_by", "notes"}, "") or (None, reason).
    """
    if clean.kind != "vmlinux" or clean._elf is None or clean.text_va is None:
        return None, "the reference is not a vmlinux with its link address known"
    sections, section_reason = _section_tables(clean)
    code, code_reason = _code_tables(clean)
    if sections is not None:
        found = dict(sections, source="sections", notes=[],
                     located_by="the vmlinux's own section headers .rela.dyn and .relr.dyn, as the reference names "
                                "no __rela_start or __relr_start")
        if code is None:
            found["notes"].append(f"{RELOCATE_FUNCTION}'s literals were not compared with the section headers: "
                                  f"{code_reason}")
            return found, ""
        same = all(_empty_as_none(code[key]) == _empty_as_none(sections[key]) for key in ("rela", "relr"))
        if not same:
            shown = "; ".join(f"{key.upper()} {span[0]:#x} .. {span[1]:#x}" if span else f"{key.upper()} none"
                              for key, span in (("rela", code["rela"]), ("relr", code["relr"])))
            return None, (f"the vmlinux's section headers and {RELOCATE_FUNCTION}'s literals give different tables "
                          f"({RELOCATE_FUNCTION}: {shown})")
        found["located_by"] += f", and {RELOCATE_FUNCTION}'s 32-bit literals give the same bounds"
        return found, ""
    if code is not None:
        return dict(code, source="code", notes=[f"the section headers were not used: {section_reason}"],
                    located_by=f"the 32-bit literals that {RELOCATE_FUNCTION} loads in the vmlinux (head.S at "
                               "v5.10, lines 858, 859, 914 and 915; at v5.15, lines 758, 759, 814 and 815), as the "
                               "reference names no __rela_start or __relr_start"), ""
    return None, f"{section_reason}; and {code_reason}"


EH_FRAME_PI = ("__pi___eh_frame_start", "__pi___eh_frame_end")
EH_FRAME_SOURCE = ("https://github.com/torvalds/linux/blob/v6.12/arch/arm64/kernel/vmlinux.lds.S lines 127 to "
                   "132 and 245")


def eh_frame_without_symbols(clean: CleanKernel):
    """.eh_frame bounds for a reference whose symbols name no __eh_frame_start .. __eh_frame_end.

    Linux v6.12 renames the bounds __pi___eh_frame_start and __pi___eh_frame_end inside the output section
    .eh_frame (vmlinux.lds.S at v6.12 lines 127 to 132, used at line 245; at v6.6 the same lines name
    __eh_frame_start), because map_kernel.c refers to them from the early code that pi/Makefile line 27 prefixes
    with __pi_. So the vmlinux's own section header .eh_frame gives the same range. When both the section and the
    __pi_ symbols are there they must agree; when they do not, both are given and nothing is returned.
    Returns ((start, end), located_by) or (None, reason).
    """
    by_symbol = clean.span(*EH_FRAME_PI)
    section = None
    if clean._elf is not None:
        found = clean._elf.section(".eh_frame")
        if found is not None and found.flags & SHF_ALLOC and found.type != elf64.SHT_NOBITS:
            section = (found.addr, found.addr + found.size)
            if clean.text_va is None or not clean.text_va <= section[0] <= section[1] <= clean.end_va:
                return None, (f"the vmlinux's .eh_frame section {section[0]:#x} .. {section[1]:#x} is not inside "
                              "_text .. _end")
    if section is not None and by_symbol is not None and section != by_symbol:
        return None, (f"record unavailable: the vmlinux's .eh_frame section header gives {section[0]:#x} .. "
                      f"{section[1]:#x} and {EH_FRAME_PI[0]} .. {EH_FRAME_PI[1]} give {by_symbol[0]:#x} .. "
                      f"{by_symbol[1]:#x}, which disagree")
    if section is not None:
        located = ("the vmlinux's own section header .eh_frame, as the reference names no __eh_frame_start .. "
                   f"__eh_frame_end ({EH_FRAME_SOURCE})")
        if by_symbol is not None:
            located += f", and {EH_FRAME_PI[0]} .. {EH_FRAME_PI[1]} give the same bounds"
        return section, located
    if by_symbol is not None:
        return by_symbol, (f"{EH_FRAME_PI[0]} .. {EH_FRAME_PI[1]}, the names Linux v6.12 gives the bounds "
                           f"({EH_FRAME_SOURCE})")
    return None, (f"neither __eh_frame_start .. __eh_frame_end nor {EH_FRAME_PI[0]} .. {EH_FRAME_PI[1]} is among "
                  "the reference's unique symbols, and the reference has no allocated .eh_frame section")


def _complete_image(clean: CleanKernel, capture: dict, reader) -> BuildCheck | None:
    """Give an Image the symbols it lacks. None when done or not needed, else the failed symbols check.

    No symbols at all: the capture's (level 1). Symbols that are offsets from _text: the link address is added.
    """
    from_capture = clean.symbol_source == "none"
    if clean.kind != "Image" or not (from_capture or clean.offsets_only):
        return None
    advice = "; give the System.map of the same build, or the vmlinux"
    capture_text = capture.get("_text")
    if capture_text is None:
        return BuildCheck("symbols", "failed", "_text is not a unique symbol in the capture, so the Image cannot "
                                               "be placed" + advice)
    if clean.image_header is None:
        return BuildCheck("symbols", "failed", "the Image has no header" + advice)
    names = ("__rela_start", "__rela_end")
    if from_capture:
        span = None if any(n not in capture for n in names) else (capture["__rela_start"] - capture_text,
                                                                  capture["__rela_end"] - capture_text)
        function = capture.get(RELOCATE_FUNCTION)
        function = None if function is None else function - capture_text
        missing = "the Image has no symbols and the capture does not name __rela_start and __rela_end"
    else:
        span = clean.span(*names)
        function = None if RELOCATE_FUNCTION in clean.duplicates else clean.symbols.get(RELOCATE_FUNCTION)
        missing = "the Image's kallsyms tables do not name __rela_start and __rela_end"
    if span is None:
        # Linux v5.15 has no __rela_start: the table is found from __relocate_kernel's literals instead
        if function is None:
            return BuildCheck("symbols", "failed", f"{missing} or {RELOCATE_FUNCTION}, so its link address cannot "
                                                   "be found" + advice)
        tables, reason = relocation_tables_from_code(clean._image, function)
        if tables is None:
            return BuildCheck("symbols", "failed", f"{missing}, and {reason}, so its link address cannot be "
                                                   "found" + advice)
        span = tables["rela"]
    start, end = span
    link, reason = find_link_text(clean, start, end, capture_text, reader)
    if link is None:
        return BuildCheck("symbols", "failed", reason + advice)
    if from_capture:
        try:
            attach_capture_symbols(clean, capture, capture_text - link)
        except CleanKernelError as error:
            return BuildCheck("symbols", "failed", str(error) + advice)
    else:
        _shift(clean, link)
    return None


def _place_image(clean: CleanKernel, symbols: dict, source: str) -> None:
    """Set _text and _end of an Image from ``symbols``; _end - _text must equal the header's image_size."""
    text = symbols.get("_text")
    if text is None:
        raise CleanKernelError(f"_text is not a unique symbol in the {source}, so the Image cannot be placed")
    end = symbols.get("_end")
    size = clean.image_header.image_size
    if end is not None and end - text != size:
        raise CleanKernelError(f"_end - _text in the {source} is {end - text:#x} but the Image header's image_size "
                               f"is {size:#x}: they are not from the same build")
    clean.text_va, clean.end_va = text, text + size


def load(path, system_map=None, limit: int = bootimg.DEFAULT_LIMIT) -> CleanKernel:
    """Read the reference file (its type from its bytes) and an optional System.map."""
    path = Path(path)
    map_path = Path(system_map) if system_map is not None else None
    if not path.is_file():
        raise CleanKernelError(f"{path} is not a file")
    if map_path is not None and not map_path.is_file():
        raise CleanKernelError(f"{map_path} is not a file")
    closers: list = []
    try:
        mapped = _open_mapped(path, closers)
        if bootimg.detect(mapped) == "elf":
            return _load_vmlinux(path, mapped, closers, map_path)
        clean = _load_image(path, mapped, map_path, limit)
    except (elf64.ElfError, bootimg.BootImageError, lz4legacy.Lz4Error) as error:
        _release(error, closers)
        raise CleanKernelError(f"{path.name}: {error}") from None
    except BaseException as error:
        _release(error, closers)
        raise
    while closers:
        closers.pop()()
    return clean


def _release(error: BaseException, closers: list) -> None:
    """Close the file after a failure. Locals of the finished frames in the error's traceback (and those of
    the errors it was raised from or during) may still hold views of the mmap, which would stop it closing,
    so those frames are cleared first. A view that is still held leaves the mmap to be closed when it is freed;
    the original error is what the caller sees."""
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        traceback.clear_frames(error.__traceback__)
        error = error.__cause__ or error.__context__
    while closers:
        closer = closers.pop()
        try:
            closer()
        except BufferError:
            pass


def attach_capture_symbols(clean: CleanKernel, capture_symbols: dict, slide: int) -> None:
    """Give an Image with no System.map the capture's symbols with ``slide`` removed. Stated in the output."""
    if clean.kind != "Image" or clean.symbol_source != "none":
        raise CleanKernelError("capture symbols are only attached to an Image that has no symbols of its own")
    clean.symbols = {name: address - slide for name, address in capture_symbols.items()
                     if not modules_mod.is_mapping_symbol(name)}
    clean.duplicates = set()
    clean.symbol_source = CAPTURE_SOURCE
    clean.capture_slide = slide
    _place_image(clean, clean.symbols, "capture kallsyms")
    addresses = sorted(set(clean.symbols.values()))
    clean.functions = []
    for name, address in clean.symbols.items():
        position = bisect.bisect_right(addresses, address)
        end = addresses[position] if position < len(addresses) else clean.end_va
        if clean.text_va <= address < end <= clean.end_va:
            clean.functions.append((address, end, name))
    clean.functions.sort()
    clean.notes.append(f"symbols taken from the capture's kallsyms with a slide of {slide:#x} removed: the "
                       "addresses that locate records come from the device under examination")
    _finish(clean)


def compare_image(clean: CleanKernel, image: bytes) -> tuple[bool, str]:
    """Is ``image`` byte for byte the loadable bytes of the vmlinux ``clean`` from ``_text``?"""
    if clean.kind != "vmlinux" or clean.text_va is None:
        raise CleanKernelError("the byte check needs a vmlinux as the reference")
    try:
        header = bootimg.parse_image_header(image)
    except bootimg.BootImageError as error:
        return False, f"the Image header cannot be read: {error}"
    size = clean.end_va - clean.text_va
    if header.image_size != size:
        return False, f"the Image header's image_size {header.image_size:#x} differs from _end - _text {size:#x}"
    if len(image) > size:
        return False, f"the Image is {len(image):,} bytes, longer than _end - _text ({size:,})"
    try:
        expected = clean.read(clean.text_va, len(image))
    except ValueError as error:
        raise CleanKernelError(f"the vmlinux bytes from _text cannot be read: {error}") from None
    if expected == image:
        return True, f"the {len(image):,} bytes of the Image equal the vmlinux from _text"
    first = None
    pages = 0
    for start in range(0, len(image), PAGE):
        a, b = expected[start:start + PAGE], image[start:start + PAGE]
        if a != b:
            pages += 1
            if first is None:
                first = start + next(i for i, (x, y) in enumerate(zip(a, b)) if x != y)
    return False, (f"the Image differs from the vmlinux: first at offset {first:#x} from _text; "
                   f"{pages:,} of {(len(image) + PAGE - 1) // PAGE:,} pages differ")


# ---- verification against a capture ----

def capture_reader(profile):
    """A reader for the capture: page tables first, image copy as a fallback."""
    from .kread import KernelReader

    ctx = None
    try:
        from .pages import PageContext

        ctx = PageContext(profile)
    except Exception:  # noqa: BLE001 - without page tables, reads fall back to the image copy
        ctx = None
    return KernelReader(profile, ctx)


def _short(data: bytes) -> str:
    text = data.decode("ascii", "replace").replace("\n", "\\n")
    return text if len(text) <= 160 else text[:157] + "..."


def _capture_symbols(profile):
    """Unique non-absolute capture symbols, and the names that occur more than once."""
    listed = getattr(getattr(profile, "kallsyms", None), "symbols", None)
    if listed is None:
        return dict(profile.symbols), set(), 0
    counts = collections.Counter(s.name for s in listed)
    absolute = {s.name for s in listed if s.type in ABSOLUTE_TYPES}
    unique = {s.name: s.address for s in listed
              if counts[s.name] == 1 and s.name not in absolute and not modules_mod.is_mapping_symbol(s.name)}
    return unique, {n for n, c in counts.items() if c > 1}, len(absolute)


def _banner_check(clean: CleanKernel, profile) -> BuildCheck:
    captured = bytes(profile.banner).rstrip(b"\0")
    if not captured:
        return BuildCheck("banner", "failed", "the capture's banner is empty")
    if clean.banner is not None:
        if clean.banner == captured:
            return BuildCheck("banner", "passed", f"linux_banner equals the capture's: {_short(captured)}")
        return BuildCheck("banner", "failed", f"linux_banner differs: reference {_short(clean.banner)}; "
                                              f"capture {_short(captured)}")
    if clean.find(captured + b"\0"):
        return BuildCheck("banner", "passed", "no linux_banner symbol; the capture's banner occurs in the "
                                              f"reference byte for byte: {_short(captured)}")
    return BuildCheck("banner", "failed", f"the capture's banner does not occur in the reference: {_short(captured)}")


def _build_id_check(clean: CleanKernel, capture: dict, reader, slide: int | None) -> BuildCheck:
    if clean.build_id is None:
        return BuildCheck("build_id", "not compared", "the reference has no GNU build ID note")
    bounds, located = _notes_range(clean)
    reference = _read_range(clean, bounds)
    if reference is None or bounds is None:
        return BuildCheck("build_id", "not compared", "neither the reference's __start_notes .. __stop_notes nor an "
                                                      "ELF .notes section is known, so the capture's notes cannot be "
                                                      "found")
    if "__start_notes" in capture:
        address, where = capture["__start_notes"], "the capture's __start_notes"
    elif slide is None:
        return BuildCheck("build_id", "not compared", "the capture has no __start_notes and the slide is not known, "
                                                      "so the capture's notes cannot be found")
    else:
        address, where = bounds[0] + slide, "the reference's notes address plus the slide"
    raw = reader.read(address, len(reference), image=True)
    if raw is None:
        return BuildCheck("build_id", "not compared",
                          f"the notes at {address:#x} ({where}) could not be read in the capture; the build ID was "
                          "not compared")
    try:
        captured = elf64.build_id_from_notes(elf64.parse_notes(raw, "the capture's notes"))
    except elf64.ElfError as error:
        captured = None
        reason = str(error)
    else:
        reason = "no GNU build ID note in them"
    if raw == reference:
        return BuildCheck("build_id", "passed", f"the notes at {address:#x} ({where}) equal the reference's, found "
                                                f"by {located}; build ID {clean.build_id.hex()}")
    shown = captured.hex() if captured is not None else f"not readable ({reason})"
    return BuildCheck("build_id", "failed", f"the capture's notes differ: reference build ID {clean.build_id.hex()}, "
                                            f"capture {shown}")


def _symbol_check(clean: CleanKernel, capture: dict, capture_duplicates: set, slide: int | None) -> BuildCheck:
    if slide is None:
        return BuildCheck("symbols", "failed", "_text is not a unique symbol in both the capture and the reference, "
                                               "so the slide cannot be worked out")
    if slide < 0:
        return BuildCheck("symbols", "failed", f"the slide is negative ({slide:#x}): KASLR only adds an offset to "
                                               f"the link address ({KASLR_SOURCE}), so the reference is linked "
                                               "higher than the capture's kernel")
    if slide % PAGE:
        return BuildCheck("symbols", "failed", f"the slide {slide:#x} is not a multiple of 4 KiB")
    if clean.symbol_source == CAPTURE_SOURCE:
        return BuildCheck("symbols", "not compared", "the reference's symbols were taken from the capture, so they "
                                                     f"cannot check it; slide {slide:#x} as given")
    left_out = clean.duplicates | capture_duplicates
    names = [n for n in clean.symbols if n in capture and n not in left_out]
    wrong = [n for n in names if capture[n] - clean.symbols[n] != slide]
    agreeing = len(names) - len(wrong)
    share = agreeing / len(capture) if capture else 0.0
    missing = [n for n in REQUIRED_SYMBOLS if n not in names]
    if "__start_notes" not in capture:
        missing.append("__start_notes (capture)")
    if "__start_notes" not in clean.symbols and ".notes" not in clean.sections:
        missing.append("__start_notes or a .notes section (reference)")
    figures = {"capture_names": len(capture), "compared": len(names), "agreeing": agreeing,
               "disagreeing": len(wrong), "share": round(share, 4), "minimum_names": MIN_SYMBOL_NAMES,
               "minimum_share": MIN_SYMBOL_SHARE, "duplicates_left_out": len(left_out), "required_missing": missing}
    counts = (f"{agreeing:,} of the capture's {len(capture):,} unique non-absolute names agree on the slide "
              f"{slide:#x} ({share:.1%})")
    if not names:
        return BuildCheck("symbols", "failed", "no symbol name is unique in both the capture and the reference",
                          figures)
    if wrong:
        shown = ", ".join(f"{n} ({capture[n] - clean.symbols[n] - slide:+#x})" for n in sorted(wrong)[:10])
        return BuildCheck("symbols", "failed", f"{len(wrong):,} of {len(names):,} symbols disagree with the slide "
                                               f"{slide:#x}: {shown}", figures)
    if missing:
        return BuildCheck("symbols", "failed", f"below the floor: {', '.join(missing)} not unique in both; "
                                               f"{counts}", figures)
    if agreeing < MIN_SYMBOL_NAMES:
        return BuildCheck("symbols", "failed", f"below the floor: {counts}, fewer than {MIN_SYMBOL_NAMES:,} names",
                          figures)
    if share < MIN_SYMBOL_SHARE:
        return BuildCheck("symbols", "failed", f"below the floor: {counts}, less than {MIN_SYMBOL_SHARE:.0%} of "
                                               "the capture's names", figures)
    return BuildCheck("symbols", "passed", f"{counts}; the floor of {MIN_SYMBOL_NAMES:,} names and "
                                           f"{MIN_SYMBOL_SHARE:.0%} is met; {len(left_out):,} names that occur more "
                                           "than once (duplicates) were not used", figures)


def _size_check(clean: CleanKernel, capture: dict) -> BuildCheck:
    if clean.text_va is None or clean.end_va is None:
        reference = None
    else:
        reference = clean.end_va - clean.text_va
    header = clean.image_header.image_size if clean.image_header is not None else None
    if "_text" not in capture or "_end" not in capture:
        return BuildCheck("size", "not compared", "_text or _end is not a unique symbol in the capture")
    captured = capture["_end"] - capture["_text"]
    parts = [f"capture {captured:#x}"]
    values = [captured]
    if reference is not None:
        parts.append(f"reference _end - _text {reference:#x}")
        values.append(reference)
    if header is not None:
        parts.append(f"Image header image_size {header:#x}")
        values.append(header)
    if len(values) == 1:
        return BuildCheck("size", "not compared", "the reference's size is not known")
    result = "passed" if len(set(values)) == 1 else "failed"
    return BuildCheck("size", result, ("equal: " if result == "passed" else "differ: ") + ", ".join(parts))


def verify_build(clean: CleanKernel, profile, reader) -> tuple[list[BuildCheck], int | None]:
    """The four build checks, and the slide when every check passed or was not comparable; else None."""
    capture, capture_duplicates, _absolute = _capture_symbols(profile)
    try:
        incomplete = _complete_image(clean, capture, reader)
    except CleanKernelError as error:
        incomplete = BuildCheck("symbols", "failed", str(error))
    checks = [_banner_check(clean, profile)]
    if incomplete is not None or clean.text_va is None or clean.symbol_source == "none":
        checks.append(BuildCheck("build_id", "not compared", "the reference has no symbols, so __start_notes is not "
                                                             "known"))
        checks.append(incomplete or BuildCheck(
            "symbols", "failed", "the reference has no symbols, so the slide cannot be worked out: give the "
                                 "System.map of the same build, or the vmlinux"))
        checks.append(_size_check(clean, capture))
        return checks, None
    slide = None
    if "_text" in capture and "_text" in clean.symbols:
        slide = capture["_text"] - clean.symbols["_text"]
    checks.append(_build_id_check(clean, capture, reader, slide))
    checks.append(_symbol_check(clean, capture, capture_duplicates, slide))
    checks.append(_size_check(clean, capture))
    if any(check.failed for check in checks) or not _confirmed(checks):
        return checks, None
    return checks, slide


def _confirmed(checks: list[BuildCheck]) -> bool:
    """The build ID was compared and passed, or the symbols check met its floor."""
    return any(c.name in ("build_id", "symbols") and c.result == "passed" for c in checks)


def refusal_reason(checks: list[BuildCheck]) -> str:
    failed = [c for c in checks if c.failed]
    if failed:
        return "the clean kernel is not this capture's build: " + "; ".join(f"{c.name}: {c.detail}" for c in failed)
    if not _confirmed(checks):
        return ("the clean kernel is not shown to be this capture's build: neither was the build ID compared and "
                "passed nor did the symbols meet the floor; " + "; ".join(f"{c.name}: {c.result} ({c.detail})"
                                                                          for c in checks))
    return ""


SHF_WRITE, SHF_EXECINSTR = 1, 4
SECTION_FLAGS_SOURCE = "the clean vmlinux's ELF section flags"
SYMBOL_BOUNDS_SOURCE = "the symbols that bound text and read-only data"
SYMBOL_BOUNDS = (("kernel text (_stext to _etext)", "_stext", "_etext", True),
                 ("read-only data (__start_rodata to __end_rodata)", "__start_rodata", "__end_rodata", False))


def expected_permissions(clean: CleanKernel) -> list[tuple]:
    """What the clean build says about the permissions of each part of the kernel image:
    ``(name, start, end, writable, executable, source)`` at link addresses.

    With a vmlinux, each loaded ELF section and its write and execute flags (the flags say how the build marked
    the section, not what the running kernel does with it later). With only an Image, the ranges bounded by
    _stext and _etext (read-only, executable) and __start_rodata and __end_rodata (read-only, not executable),
    where the reference has those symbols; a range whose symbols are missing is left out, and the caller says
    so. At reference level 1 the symbols are the capture's own with the slide removed."""
    if clean._elf is not None:
        return [(s.name, s.addr, s.addr + s.size, bool(s.flags & SHF_WRITE), bool(s.flags & SHF_EXECINSTR),
                 SECTION_FLAGS_SOURCE)
                for s in clean._elf.sections if s.flags & SHF_ALLOC and s.addr and s.name and s.size]
    found = []
    for name, low, high, executable in SYMBOL_BOUNDS:
        bounds = clean.span(low, high)
        if bounds is not None and bounds[1] > bounds[0]:
            found.append((name, bounds[0], bounds[1], False, executable, SYMBOL_BOUNDS_SOURCE))
    return found
