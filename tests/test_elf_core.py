"""ELF64 and ELF32 core files (QEMU dump-guest-memory) read as memory images (lime.read_elf_core)."""
import struct

import pytest

from unbreakableforensics import lime

PT_NOTE = 4


def core(path, segments, e_type=4, ident_class=2):
    """segments: (p_type, paddr, data, memsz or None). Data is placed after the headers in order."""
    phoff = 64
    offset = phoff + 56 * len(segments)
    headers, blobs = b"", b""
    for p_type, paddr, data, memsz in segments:
        headers += struct.pack("<IIQQQQQQ", p_type, 6, offset if data else 0, 0, paddr, len(data),
                               len(data) if memsz is None else memsz, 0x1000)
        blobs += data
        offset += len(data)
    ident = b"\x7fELF" + bytes([ident_class, 1, 1]) + bytes(9)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, e_type, 62, 1, 0, phoff, 0, 0, 64, 56, len(segments), 64, 0, 0)
    path.write_bytes(header + headers + blobs)
    return path


def test_each_pt_load_becomes_a_physical_range_and_notes_and_empty_loads_are_skipped(tmp_path):
    path = core(tmp_path / "dump.elf", [(PT_NOTE, 0, b"note", None), (1, 0x1000, b"A" * 0x100, None),
                                         (1, 0x100000, b"B" * 0x200, 0x300), (1, 0x200000, b"", 0x1000)])
    image = lime.MemoryImage(path)
    assert image.format == "elf" and image.address_kind == "physical"
    assert [(r.start, r.end) for r in image.ranges] == [(0x1000, 0x10FF), (0x100000, 0x1001FF)]
    assert image.read(0x1000, 4) == b"AAAA" and image.read(0x100010, 2) == b"BB"
    assert any("not in the file" in w for w in image.warnings) and any("no bytes" in w for w in image.warnings)


def test_damaged_or_other_elf_files_are_refused_by_name(tmp_path):
    with pytest.raises(lime.LimeFormatError, match="not a core file"):
        lime.MemoryImage(core(tmp_path / "exec.elf", [(1, 0, b"x", None)], e_type=2))
    with pytest.raises(lime.LimeFormatError, match="64-bit and 32-bit little-endian"):
        lime.MemoryImage(core(tmp_path / "class3.elf", [(1, 0, b"x", None)], ident_class=3))
    with pytest.raises(lime.LimeFormatError, match="malformed"):  # a 64-bit table under a 32-bit class byte
        lime.MemoryImage(core(tmp_path / "32.elf", [(1, 0, b"x", None)], ident_class=1))
    big = core(tmp_path / "big.elf", [(1, 0, b"x", None)])
    big.write_bytes(big.read_bytes()[:5] + b"\x02" + big.read_bytes()[6:])
    with pytest.raises(lime.LimeFormatError, match="little-endian"):
        lime.MemoryImage(big)
    with pytest.raises(lime.LimeFormatError, match="overlap"):
        lime.MemoryImage(core(tmp_path / "overlap.elf", [(1, 0x1000, b"x" * 0x100, None), (1, 0x1080, b"y", None)]))
    with pytest.raises(lime.LimeFormatError, match="no PT_LOAD"):
        lime.MemoryImage(core(tmp_path / "notes.elf", [(PT_NOTE, 0, b"n", None)]))
    short = core(tmp_path / "short.elf", [(1, 0x1000, b"z" * 64, None)])
    short.write_bytes(short.read_bytes()[:-10])
    with pytest.raises(lime.LimeFormatError, match="past the end"):
        lime.MemoryImage(short)


def test_elf_is_accepted_as_a_format_choice():
    assert "elf" in lime.FORMATS


def test_a_cut_short_dump_is_refused_unless_lenient_and_then_the_missing_part_is_named(tmp_path):
    path = core(tmp_path / "cut.elf", [(1, 0x1000, b"A" * 0x100, None), (1, 0x400000000, b"B" * 0x80, None)])
    path.write_bytes(path.read_bytes()[:-0x80])  # the second segment's bytes are missing
    with pytest.raises(lime.LimeFormatError, match="--lenient"):
        lime.MemoryImage(path)
    image = lime.MemoryImage(path, strict=False)
    assert [(r.start, r.end) for r in image.ranges] == [(0x1000, 0x10FF)]
    assert any("128 of 128 bytes of the segment at 0x400000000" in w for w in image.warnings)


def core32(path, segments):
    """An ELF32 core as QEMU writes for a 32-bit ARM or x86 guest. segments: (p_type, paddr, data)."""
    phoff = 52
    offset = phoff + 32 * len(segments)
    headers, blobs = b"", b""
    for p_type, paddr, data in segments:
        headers += struct.pack("<IIIIIIII", p_type, offset, 0, paddr, len(data), len(data), 6, 0)
        blobs += data
        offset += len(data)
    ident = b"\x7fELF" + bytes([1, 1, 1]) + bytes(9)
    header = struct.pack("<16sHHIIIIIHHHHHH", ident, 4, 40, 1, 0, phoff, 0, 0, 52, 32, len(segments), 40, 0, 0)
    path.write_bytes(header + headers + blobs)
    return path


def test_a_32_bit_core_from_qemu_is_read_with_its_notes(tmp_path):
    note = struct.pack("<III", 5, 4, 1) + b"QEMU\0\0\0\0" + b"abcd"
    path = core32(tmp_path / "arm32.elf", [(PT_NOTE, 0, note), (1, 0x40000000, b"C" * 0x100),
                                            (1, 0x40100000, b"D" * 0x80)])
    image = lime.MemoryImage(path)
    assert image.format == "elf" and image.address_kind == "physical"
    assert [(r.start, r.end) for r in image.ranges] == [(0x40000000, 0x400000FF), (0x40100000, 0x4010007F)]
    assert image.read(0x40000010, 2) == b"CC" and image.read(0x40100000, 1) == b"D"
    assert lime.elf_note_names(path) == {"QEMU"}
    cut = core32(tmp_path / "cut32.elf", [(1, 0x1000, b"E" * 0x40)])
    cut.write_bytes(cut.read_bytes()[:-8])
    with pytest.raises(lime.LimeFormatError, match="past the end"):
        lime.MemoryImage(cut)
