"""A synthetic arm64 kernel for the profile refusals and the clean-kernel fallback. Not a real kernel.

One kernel image (``KERNEL_SIZE`` bytes from ``_text``) is written twice: as it
would sit in RAM after boot (the slide applied: ``kimage_voffset`` set, page
tables written, ``kallsyms_relative_base`` relocated) and as the clean vmlinux
holds it (those values unset or at their link values). The RAM copy holds its
own layout B kallsyms table, so the image's own tables give a profile unless
a test damages them. Names, addresses, the banner and the build ID are invented.
Nothing here calls the code under test.
"""

from __future__ import annotations

import struct

import clean_kernel_fixture as fx
from test_kernel import _arm64_map, kallsyms_layout, sample_btf

from unbreakableforensics.lime import write_lime

LINK_TEXT = 0xFFFFFFC008000000      # link address of _text (39-bit arm64)
SLIDE = 0x12400000                  # a multiple of 2 MiB, as arm64 KASLR gives
BASE_PA = 0x4000_0000               # physical address of the captured range
KERNEL_AT = 0x200000                # where _text sits in the range (2 MiB aligned)
KERNEL_SIZE = 0x20000
BANNER = b"Linux version 6.1.0-fallback-synthetic (builder) (clang) #1 SMP PREEMPT\n"
BUILD_ID = bytes(range(0x40, 0x54))
OTHER_BUILD_ID = bytes(range(0x60, 0x74))
TABLE_AT = 0xA000                   # the kallsyms table, from _text
FILLERS = 300                       # extra function symbols, so the table has two markers


def _btf() -> bytes:
    return sample_btf().blob()


def offsets() -> dict:
    """Symbol name -> offset from _text."""
    blob = _btf()
    place = {"_text": 0, "swapper_pg_dir": 0x1000, "idmap_pg_dir": 0x4000, "init_task": 0x5000,
             "linux_banner": 0x6000, "kimage_voffset": 0x7000, "__start_notes": 0x7100,
             "__stop_notes": 0x7100 + len(fx.build_note(BUILD_ID)), "__start_BTF": 0x8000,
             "__stop_BTF": 0x8000 + len(blob), "_end": KERNEL_SIZE}
    for i in range(FILLERS):
        place[f"fn_{i:03d}"] = 0x10000 + 0x20 * i
    return place


def _table(base: int) -> tuple[bytes, int, int, int]:
    """The layout B kallsyms table for virtual ``_text`` at ``base``; where its relative_base, markers and
    token table are, from the table's start."""
    rows = sorted((base + at, "T" if name.startswith("fn_") or name == "_text" else "D", name.encode())
                  for name, at in offsets().items())
    blob, _digit0, table_at, markers_at = kallsyms_layout(rows, base, percpu=False, seqs=True)
    relative_base_at = -(-4 * len(rows) // 8) * 8
    return blob, relative_base_at, markers_at, table_at


def kernel_bytes(build_id: bytes = BUILD_ID, link: bool = False) -> bytearray:
    """The kernel from _text: as the clean vmlinux holds it (``link``) or as RAM holds it after boot
    (kimage_voffset and the page tables are written by ``image`` once the physical place is known)."""
    place = offsets()
    data = bytearray(KERNEL_SIZE)
    data[place["init_task"] + 16:place["init_task"] + 26] = b"swapper/0\0"   # comm; pid (at +8) stays 0
    data[place["linux_banner"]:place["linux_banner"] + len(BANNER) + 1] = BANNER + b"\0"
    note = fx.build_note(build_id)
    data[place["__start_notes"]:place["__start_notes"] + len(note)] = note
    blob = _btf()
    data[place["__start_BTF"]:place["__start_BTF"] + len(blob)] = blob
    table, relative_base_at, _markers, _tokens = _table(LINK_TEXT + SLIDE)
    data[TABLE_AT:TABLE_AT + len(table)] = table
    if link:
        struct.pack_into("<Q", data, TABLE_AT + relative_base_at, LINK_TEXT)
    return data


def image(path, places=(KERNEL_AT,), damage_markers: bool = False, damage_btf_header: bool = False,
          truncate_tokens: bool = False, voffset_error: int = 0):
    """Write a LiME image with the booted kernel at each of ``places`` (offsets in the range). Each copy has
    its own kimage_voffset and page tables, so each is a complete, consistent kernel."""
    size = max(places) + KERNEL_SIZE
    ram = bytearray(size)
    place = offsets()
    _table_bytes, _relative_base_at, markers_at, tokens_at = _table(LINK_TEXT + SLIDE)
    for at in places:
        physical_text = BASE_PA + at
        ram[at:at + KERNEL_SIZE] = kernel_bytes()
        struct.pack_into("<Q", ram, at + place["kimage_voffset"], LINK_TEXT + SLIDE - physical_text + voffset_error)
        _arm64_map(ram, BASE_PA, physical_text + place["swapper_pg_dir"], LINK_TEXT + SLIDE + place["init_task"],
                   physical_text + place["init_task"], 39,
                   (physical_text + 0x2000, physical_text + 0x3000))
        if damage_markers:
            second = at + TABLE_AT + markers_at + 4
            struct.pack_into("<I", ram, second, struct.unpack_from("<I", ram, second)[0] + 1)
        if damage_btf_header:
            str_off = at + place["__start_BTF"] + 16
            struct.pack_into("<I", ram, str_off, struct.unpack_from("<I", ram, str_off)[0] + 4)
    if truncate_tokens:
        ram = ram[:max(places) + TABLE_AT + tokens_at + 300]
    write_lime(path, [(BASE_PA, bytes(ram))])
    return path


def vmlinux(path, build_id: bytes = BUILD_ID):
    """The clean vmlinux of the same build (or, with another ``build_id``, of another build)."""
    place = offsets()
    blob = _btf()
    _table_bytes, relative_base_at, _markers, _tokens = _table(LINK_TEXT + SLIDE)
    sections = [(".text", 1, 0, 0x6000), (".rodata", 1, 0x6000, 0x1100),
                (".notes", 7, place["__start_notes"], place["__stop_notes"] - place["__start_notes"]),
                (".BTF", 1, place["__start_BTF"], len(blob)), (".data", 1, TABLE_AT, KERNEL_SIZE - TABLE_AT)]
    symbols = []
    for name, at in place.items():
        if name.startswith("fn_"):
            symbols.append((name, at, "FUNC", 0x20, ".text"))
        elif name in ("_text", "swapper_pg_dir", "idmap_pg_dir"):
            symbols.append((name, at, "NOTYPE", 0, ".text"))
        elif name == "linux_banner":
            symbols.append((name, at, "OBJECT", len(BANNER) + 1, ".rodata"))
        elif name in ("__start_notes", "__stop_notes"):
            symbols.append((name, at, "NOTYPE", 0, ".notes"))
        elif name in ("__start_BTF", "__stop_BTF"):
            symbols.append((name, at, "NOTYPE", 0, ".BTF"))
        else:
            symbols.append((name, at, "OBJECT", 8, ".data"))
    symbols.append(("kallsyms_relative_base", TABLE_AT + relative_base_at, "OBJECT", 8, ".data"))
    data = fx.vmlinux(bytes(kernel_bytes(build_id, link=True)), symbols=symbols, mapping=[],
                      segments=[(0, KERNEL_SIZE, KERNEL_SIZE)], sections=sections, text_va=LINK_TEXT,
                      file_size=KERNEL_SIZE)
    path.write_bytes(data)
    return path
