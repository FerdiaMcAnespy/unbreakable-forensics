"""Synthetic clean kernels and captures for the kernel text comparison tests.

Built on the stage 1 helpers in clean_kernel_fixture.py (Image header, build
ID note, banner, System.map writer). Nothing here calls the code under test
to produce expected bytes: the tests write every expected word themselves.

Layout from _text (offsets):

    0x0000  Image header
    STEXT   _stext (0x800, so the first text page is only half text)
    ...     functions given by the test
    ETEXT   _etext, then linux_banner
    +0x100  notes (build ID)
    +0x200  .altinstructions   +0x400  .rela.dyn   +0x800  .relr.dyn
    +0xA00  __jump_table       +0xC00  .hyp.reloc  +0xE00  static keys
    +0x1000 .eh_frame (only when the test gives frames)
    +0x1700 __mcount_loc (only when the test gives ftrace sites)
    +0x1800 records read from the capture (RECORDS below)
    +0x1900 stage 4 records read from the capture (STAGE4_RECORDS below)
    +0x1BC0 .rodata.text parts the test asks for (RODATA_TEXT)
    +0x1C00 heap: kprobes and ftrace pages written by the test (HEAP)
    +0x2000 end of the file; +0x3000 _end (bss)

The records at +0x1800 and +0x1900 are named only in the capture's symbols
(as kallsyms would name them), never in the clean kernel's System.map.
"""

from __future__ import annotations

import struct
import types

from unbreakableforensics.kernel import cleanref
from unbreakableforensics.kernel.kallsyms import Symbol

import clean_kernel_fixture as fx

TEXT_VA = fx.TEXT_VA
STEXT = 0x800
SLIDE = 0x1234000
MODULE_BASE = TEXT_VA - 0x2000000     # 32 MiB below _text: within reach of a direct branch
MODULE_SIZE = 0x10000
R_AARCH64_RELATIVE = 1027
R_AARCH64_ABS64 = 257
EH_FRAME = 0x1000          # .eh_frame, from the end of text
RECORD_BASE = 0x1800       # records read from the capture, from the end of text
# name -> offset from RECORD_BASE; the last one only bounds the one before it (gap to the next symbol)
RECORDS = (("applied_alternatives", 0x00), ("cpu_hwcaps", 0x20), ("dynamic_scs_enabled", 0x40),
           ("boot_cpu_data", 0x60), ("fixture_records_end", 0xA0))
# struct cpuinfo_arm64 field offsets that the fake profile gives (a real profile reads them from BTF)
CPUINFO_OFFSETS = {("cpuinfo_arm64", "reg_id_aa64isar1"): 0x10, ("cpuinfo_arm64", "reg_id_aa64isar2"): 0x18}
MCOUNT = 0x1700            # __mcount_loc, from the end of text
STAGE4_BASE = 0x1900       # stage 4 records, from the end of text
RODATA_TEXT = 0x1BC0       # .rodata.text parts (up to 0x40 bytes), from the end of text
HEAP = 0x1C00              # heap objects (kprobes, ftrace pages), from the end of text
# name -> offset from STAGE4_BASE; the last one only bounds the one before it
STAGE4_RECORDS = (("kprobe_table", 0x000), ("kprobes_all_disarmed", 0x200), ("system_bhb_mitigations", 0x208),
                  ("spectre_bhb_loop_affected.max_bhb_k", 0x210), ("smccc_version", 0x218),
                  ("smccc_conduit", 0x21C), ("kasan_flag_enabled", 0x220), ("kimage_voffset", 0x228),
                  ("arm64_ftr_reg_ctrel0", 0x230), ("memstart_addr", 0x270), ("tag_lsb", 0x278),
                  ("tag_val", 0x280), ("va_mask", 0x288), ("ftrace_pages_start", 0x290),
                  ("fixture_stage4_end", 0x298), ("register_kprobe", 0x2A0))
# field offsets and sizes a profile's BTF would give for the stage 4 records (chosen for the fixture)
STAGE4_OFFSETS = {("hlist_head", "first"): 0, ("hlist_node", "next"): 0, ("kprobe", "hlist"): 0,
                  ("kprobe", "addr"): 0x28, ("kprobe", "opcode"): 0x48, ("kprobe", "flags"): 0x58,
                  ("kprobe", "ainsn.api.insn"): 0x60, ("kprobe", "ainsn.api.pstate_cc"): 0x68,
                  ("kprobe", "ainsn.api.handler"): 0x70, ("kprobe", "ainsn.api.restore"): 0x78,
                  ("arm64_ftr_reg", "sys_val"): 0x18, ("ftrace_page", "next"): 0, ("ftrace_page", "records"): 8,
                  ("ftrace_page", "index"): 0x10, ("dyn_ftrace", "ip"): 0, ("dyn_ftrace", "flags"): 8}
STAGE4_SIZES = {"dyn_ftrace": 16}
# the kernel image offset (virtual minus physical) the fake profile reports, as a profile's anchors would find it,
# and its virtual address size
IMAGE_OFFSET = 0xFFFFFFBF70000000
VA_BITS = 39


class Kernel:
    """A clean kernel's bytes and symbols, before it is written to files."""

    def __init__(self, text_size: int = 0x1800, functions=()):
        self.etext = STEXT + text_size
        self.after = self.etext
        self.file_size = self.after + 0x2000
        self.image_size = self.after + 0x3000
        self.data = bytearray(self.file_size)
        self.data[0:64] = fx.image_header(self.image_size)
        self.functions = list(functions)
        self.alts: list[tuple] = []
        self.rela: list[tuple] = []
        self.relr: list[int] = []
        self.jumps: list[tuple] = []
        self.hyp: list[int] = []
        self.eh_frames: list[tuple] | None = None   # ("cie", bytes) or ("fde", target, range, body)
        self.mcount: list[int] | None = None        # __mcount_loc entries: link offsets from _text (0 for padding)
        self.rodata_text: list[tuple] = []          # (start name, end name, offset from the end of text, size)
        self.extra_symbols: list[tuple] = []        # (name, offset from _text) for the System.map
        self.eh_extra = b""                         # raw bytes after the frames (to test the parser's stops)
        banner = fx.BANNER
        self.data[self.after:self.after + len(banner) + 1] = banner + b"\0"
        note = fx.build_note()
        self.data[self.after + 0x100:self.after + 0x100 + len(note)] = note

    def word(self, offset: int, value: int) -> None:
        struct.pack_into("<I", self.data, offset, value)

    def quad(self, offset: int, value: int) -> None:
        struct.pack_into("<Q", self.data, offset, value)

    def finish(self) -> None:
        base = self.after
        for i, (orig, repl, feature, orig_len, alt_len) in enumerate(self.alts):
            at = base + 0x200 + 12 * i
            struct.pack_into("<iiHBB", self.data, at, orig - at, repl - (at + 4), feature, orig_len, alt_len)
        for i, (place, kind, addend) in enumerate(self.rela):
            struct.pack_into("<QQQ", self.data, base + 0x400 + 24 * i, TEXT_VA + place, kind,
                             addend & 0xFFFFFFFFFFFFFFFF)
        for i, entry in enumerate(self.relr):
            struct.pack_into("<Q", self.data, base + 0x800 + 8 * i, entry)
        for i, (code, target, key) in enumerate(self.jumps):
            at = base + 0xA00 + 16 * i
            struct.pack_into("<iiq", self.data, at, code - at, target - (at + 4), key - (at + 8))
        for i, place in enumerate(self.hyp):
            at = base + 0xC00 + 4 * i
            struct.pack_into("<i", self.data, at, place - at)
        if self.eh_frames is not None:
            raw = self.eh_frame_bytes()
            self.data[base + EH_FRAME:base + EH_FRAME + len(raw)] = raw
        for i, place in enumerate(self.mcount or ()):
            struct.pack_into("<Q", self.data, base + MCOUNT + 8 * i, TEXT_VA + place if place else 0)

    def eh_frame_bytes(self) -> bytes:
        """The .eh_frame bytes: each CIE as given; each FDE as length, CIE pointer, initial_loc, range, body."""
        out = bytearray()
        start = self.after + EH_FRAME
        last_cie = None
        for frame in self.eh_frames or ():
            at = start + len(out)
            if frame[0] == "cie":
                last_cie = at
                out += frame[1]
                continue
            _kind, target, size, body = frame
            body = bytes(body) + bytes(-len(body) % 4)          # padded with DW_CFA_nop
            length = 4 + 4 + 4 + len(body)
            out += struct.pack("<IIiI", length, (at + 4) - last_cie, target - (at + 8), size) + body
        return bytes(out + self.eh_extra)

    def symbols(self):
        base = self.after
        rows = [("_text", 0, "NOTYPE", 0, ".head.text"), ("_stext", STEXT, "NOTYPE", 0, ".text")]
        rows += [(name, offset, "FUNC", size, ".text") for name, offset, size in self.functions]
        rows += [
            ("_etext", self.etext, "NOTYPE", 0, ".rodata"),
            ("linux_banner", base, "OBJECT", len(fx.BANNER) + 1, ".rodata"),
            ("__start_notes", base + 0x100, "NOTYPE", 0, ".notes"),
            ("__stop_notes", base + 0x124, "NOTYPE", 0, ".notes"),
            ("__alt_instructions", base + 0x200, "NOTYPE", 0, ".altinstructions"),
            ("__alt_instructions_end", base + 0x200 + 12 * len(self.alts), "NOTYPE", 0, ".altinstructions"),
            ("__rela_start", base + 0x400, "NOTYPE", 0, ".rela.dyn"),
            ("__rela_end", base + 0x400 + 24 * len(self.rela), "NOTYPE", 0, ".rela.dyn"),
            ("__relr_start", base + 0x800, "NOTYPE", 0, ".relr.dyn"),
            ("__relr_end", base + 0x800 + 8 * len(self.relr), "NOTYPE", 0, ".relr.dyn"),
            ("__start___jump_table", base + 0xA00, "NOTYPE", 0, "__jump_table"),
            ("__stop___jump_table", base + 0xA00 + 16 * len(self.jumps), "NOTYPE", 0, "__jump_table"),
            ("__hyp_reloc_begin", base + 0xC00, "NOTYPE", 0, ".hyp.reloc"),
            ("__hyp_reloc_end", base + 0xC00 + 4 * len(self.hyp), "NOTYPE", 0, ".hyp.reloc"),
        ]
        if self.eh_frames is not None:
            rows += [("__eh_frame_start", base + EH_FRAME, "NOTYPE", 0, ".eh_frame"),
                     ("__eh_frame_end", base + EH_FRAME + len(self.eh_frame_bytes()), "NOTYPE", 0, ".eh_frame")]
        if self.mcount is not None:
            rows += [("__start_mcount_loc", base + MCOUNT, "NOTYPE", 0, ".init.data"),
                     ("__stop_mcount_loc", base + MCOUNT + 8 * len(self.mcount), "NOTYPE", 0, ".init.data")]
        for low, high, offset, size in self.rodata_text:
            rows += [(low, base + offset, "NOTYPE", 0, ".rodata.text"),
                     (high, base + offset + size, "NOTYPE", 0, ".rodata.text")]
        rows += [(name, offset, "NOTYPE", 0, ".text") for name, offset in self.extra_symbols]
        rows += [
            ("_end", self.image_size, "NOTYPE", 0, ".bss"),
        ]
        return rows

    def load(self, tmp_path) -> cleanref.CleanKernel:
        """Write the Image and System.map and read them back as a CleanKernel."""
        self.finish()
        image = tmp_path / "Image"
        image.write_bytes(bytes(self.data))
        system_map = tmp_path / "System.map"
        system_map.write_text(fx.system_map(self.symbols()), encoding="ascii")
        return cleanref.load(image, system_map=system_map)


class FakeReader:
    """Kernel virtual reads from a capture holding ``data`` at ``base``; ``hide`` ranges read as None."""

    def __init__(self, data, base, hide=()):
        self.data = bytes(data)
        self.base = base
        self.hide = list(hide)

    def read(self, va, length, image=False):
        for low, high in self.hide:
            if va < high and va + length > low:
                return None
        offset = va - self.base
        if offset < 0 or offset + length > len(self.data):
            return None
        return self.data[offset:offset + length]


def cie(augmentation: bytes = b"zR", code_alignment: int = 1, data_alignment: int = 0x78,
        return_register: int = 30, augmentation_data: bytes = b"\x1b", instructions: bytes = b"\x0c\x1f\x00") -> bytes:
    """A CIE: length, CIE id 0, version 1, augmentation string, factors (one byte each here), the rest."""
    body = bytes([1]) + augmentation + b"\0" + bytes([code_alignment, data_alignment, return_register])
    if augmentation.startswith(b"z"):
        body += bytes([len(augmentation_data)]) + augmentation_data
    body += instructions
    body += bytes(-(len(body) + 8) % 4)
    return struct.pack("<II", 4 + len(body), 0) + body


def record_symbols(kernel: Kernel, slide: int = SLIDE, names=None):
    """Capture symbols for the records at RECORD_BASE (all of them, or only ``names`` plus the bounding one)."""
    rows = []
    for name, offset in RECORDS:
        if names is None or name in names or name == "fixture_records_end":
            rows.append((name, TEXT_VA + kernel.after + RECORD_BASE + offset + slide))
    return rows


def record_offset(kernel: Kernel, name: str) -> int:
    """The offset from _text of a record at RECORD_BASE."""
    return kernel.after + RECORD_BASE + dict(RECORDS)[name]


def stage4_symbols(kernel: Kernel, names=None, slide: int = SLIDE):
    """Capture symbols for the stage 4 records (all of them, or only ``names`` plus the bounding one)."""
    rows = []
    for name, offset in STAGE4_RECORDS:
        if names is None or name in names or name == "fixture_stage4_end":
            rows.append((name, TEXT_VA + kernel.after + STAGE4_BASE + offset + slide))
    return rows


def stage4_offset(kernel: Kernel, name: str) -> int:
    """The offset from _text of a stage 4 record."""
    return kernel.after + STAGE4_BASE + dict(STAGE4_RECORDS)[name]


def heap_offset(kernel: Kernel, offset: int = 0) -> int:
    """The offset from _text of a heap object at HEAP + ``offset``."""
    return kernel.after + HEAP + offset


def capture_va(offset: int, slide: int = SLIDE) -> int:
    """The capture's virtual address of the byte at ``offset`` from _text."""
    return TEXT_VA + offset + slide


def capture(kernel: Kernel, ram: bytes, slide: int = SLIDE, hide=(), extra_symbols=(), offsets=None, sizes=None,
            image_offset=IMAGE_OFFSET, va_bits=VA_BITS):
    """A profile-like object and a reader for a capture holding ``ram`` (from _text) at ``slide``.

    ``offsets`` maps (struct, field) to a byte offset, as a profile's BTF would; missing fields raise KeyError.
    ``sizes`` maps a struct name to its size; a missing one raises KeyError. ``image_offset`` and ``va_bits`` are
    what a profile's anchors and page-table walk would give (None: not known).
    """
    symbols = []
    for name, offset, _kind, _size, section in kernel.symbols():
        symbols.append(Symbol(TEXT_VA + offset + slide, "T", name))
    for name, address in extra_symbols:
        symbols.append(Symbol(address, "T", name))
    by_name = {}
    for symbol in symbols:
        by_name.setdefault(symbol.name, symbol.address)
    known = dict(CPUINFO_OFFSETS if offsets is None else offsets)

    def offset(struct_name, field_path):
        return known[(struct_name, field_path)]

    known_sizes = dict(sizes or {})

    def size(struct_name):
        return known_sizes[struct_name]

    profile = types.SimpleNamespace(banner=fx.BANNER + b"\0", symbols=by_name,
                                    kallsyms=types.SimpleNamespace(symbols=symbols), offset=offset, size=size,
                                    image_offset=image_offset, arch=types.SimpleNamespace(va_bits=va_bits))
    base = TEXT_VA + slide
    hidden = [(base + low, base + high) for low, high in hide]
    return profile, FakeReader(ram, base, hidden)


def module(name: str = "fakemod", base: int = MODULE_BASE, size: int = MODULE_SIZE):
    return types.SimpleNamespace(name=name, core_base=base, core_size=size)
