"""The ELF64 reader for a clean vmlinux (synthetic files only)."""

from __future__ import annotations

import struct

import pytest

from unbreakableforensics.kernel import elf64

import clean_kernel_fixture as fx


def test_a_synthetic_vmlinux_gives_its_sections_symbols_sizes_and_segments():
    elf = elf64.ElfFile(fx.vmlinux())
    names = [s.name for s in elf.sections]
    assert ".text" in names and ".notes" in names and ".symtab" in names
    text = elf.section(".text")
    assert (text.addr, text.size) == (fx.TEXT_VA + 0x1000, 0x1000)
    assert [(p.vaddr, p.filesz, p.memsz) for p in elf.segments] == [
        (fx.TEXT_VA, 0x2000, 0x2000), (fx.TEXT_VA + 0x2000, 0x2000, 0x3000)]
    by_name = {}
    for symbol in elf.symbols():
        by_name.setdefault(symbol.name, []).append(symbol)
    assert by_name["func_b"][0].value == fx.TEXT_VA + 0x1010
    assert by_name["func_b"][0].size == 16 and by_name["func_b"][0].type == 2   # STT_FUNC
    assert len(by_name["dup_name"]) == 2
    assert by_name["abs_value"][0].shndx == 0xFFF1
    assert [m.name for m in elf.symbols() if m.name.startswith("$")] == ["$x", "$d", "$x"]


def test_read_va_gives_the_file_bytes_and_zeros_beyond_filesz():
    elf = elf64.ElfFile(fx.vmlinux())
    expected = bytes(fx.layout()[0x2000:0x2000 + 16])
    assert elf.read_va(fx.TEXT_VA + 0x2000, 16) == expected
    assert elf.read_va(fx.TEXT_VA + 0x3FF8, 16) == bytes(fx.layout()[0x3FF8:0x4000]) + bytes(8)
    assert elf.read_va(fx.TEXT_VA + 0x4800, 32) == bytes(32)
    with pytest.raises(elf64.ElfError, match="not inside a loaded segment"):
        elf.read_va(fx.TEXT_VA + 0x5000, 4)


def test_extended_section_numbering_is_read_from_section_zero():
    elf = elf64.ElfFile(fx.vmlinux(extended=True))
    assert len(elf.sections) == 1 + len(fx.SECTIONS) + 3
    assert elf.section(".rodata").addr == fx.TEXT_VA + 0x2000


def test_each_section_keeps_its_sh_addralign():
    sections = [row if row[0] != ".eh_frame" else row + (0x100,) for row in fx.SECTIONS]
    elf = elf64.ElfFile(fx.vmlinux(sections=sections))
    assert elf.section(".eh_frame").addralign == 0x100
    assert elf.section(".rodata").addralign == 8


def test_a_truncated_elf_is_refused_naming_the_field():
    data = fx.vmlinux()
    with pytest.raises(elf64.ElfError, match="e_shoff"):
        elf64.ElfFile(data[: len(data) - 100])


def test_a_section_past_the_end_of_the_file_is_refused_naming_the_field():
    data = bytearray(fx.vmlinux())
    sh_off = struct.unpack_from("<Q", data, 0x28)[0]
    struct.pack_into("<Q", data, sh_off + 64 * 2 + 0x18, len(data) + 0x1000)   # .text sh_offset
    with pytest.raises(elf64.ElfError, match="sh_offset"):
        elf64.ElfFile(bytes(data))


def test_a_32_bit_elf_is_refused_naming_the_class():
    with pytest.raises(elf64.ElfError, match="EI_CLASS"):
        elf64.ElfFile(fx.vmlinux(ei_class=1))


def test_an_elf_for_another_machine_is_refused_naming_e_machine():
    with pytest.raises(elf64.ElfError, match="e_machine"):
        elf64.ElfFile(fx.vmlinux(machine=62))   # EM_X86_64


def test_a_big_endian_elf_is_refused_naming_the_data_encoding():
    with pytest.raises(elf64.ElfError, match="EI_DATA"):
        elf64.ElfFile(fx.vmlinux(ei_data=2))


def test_the_build_id_is_read_from_the_note_section():
    elf = elf64.ElfFile(fx.vmlinux())
    notes = elf.notes()
    assert [(n.name, n.type) for n in notes] == [(b"GNU", 3)]
    assert elf.build_id() == fx.BUILD_ID


def test_a_note_whose_description_runs_past_its_section_is_refused():
    data = bytearray(fx.vmlinux())
    struct.pack_into("<I", data, 0x10000 + 0x2100 + 4, 200)   # descsz far beyond the 0x24-byte section
    with pytest.raises(elf64.ElfError, match="descsz"):
        elf64.ElfFile(bytes(data)).notes()


def test_a_file_that_is_not_elf_is_refused():
    with pytest.raises(elf64.ElfError, match="magic"):
        elf64.ElfFile(b"MZ" + bytes(100))


def test_a_section_count_above_max_sections_is_refused():
    data = bytearray(fx.vmlinux(extended=True))
    sh_off = struct.unpack_from("<Q", data, 0x28)[0]
    struct.pack_into("<Q", data, sh_off + 0x20, elf64.MAX_SECTIONS + 1)   # sh_size of section 0
    with pytest.raises(elf64.ElfError, match="more than 65535"):
        elf64.ElfFile(bytes(data))


def test_a_symbol_count_above_max_symbols_is_refused(monkeypatch):
    elf = elf64.ElfFile(fx.vmlinux())
    monkeypatch.setattr(elf64, "MAX_SYMBOLS", 5)
    with pytest.raises(elf64.ElfError, match="more than 5"):
        elf.symbols()


def test_section_bytes_of_a_huge_nobits_section_is_refused_not_allocated():
    elf = elf64.ElfFile(fx.vmlinux())
    bss = elf.section(".bss")
    assert elf.section_bytes(bss) == bytes(0x1000)
    bss.size = 1 << 62
    with pytest.raises(elf64.ElfError, match="SHT_NOBITS"):
        elf.section_bytes(bss)


def test_covers_says_whether_the_loaded_segments_cover_a_range_without_a_gap():
    elf = elf64.ElfFile(fx.vmlinux())
    assert elf.covers(fx.TEXT_VA, fx.IMAGE_SIZE)
    assert not elf.covers(fx.TEXT_VA, fx.IMAGE_SIZE + 1)
    gap = elf64.ElfFile(fx.vmlinux(segments=[(0, 0x2000, 0x2000), (0x3000, 0x1000, 0x2000)]))
    assert gap.covers(fx.TEXT_VA, 0x2000) and gap.covers(fx.TEXT_VA + 0x3000, 0x2000)
    assert not gap.covers(fx.TEXT_VA, fx.IMAGE_SIZE)


# segments with two small gaps: 0x30 bytes at _text + 0x2200 and 0x20 bytes before _end (_text + 0x5000)
PAD_SEGMENTS = [(0, 0x2000, 0x2000), (0x2000, 0x200, 0x200),
                (0x2230, fx.FILE_SIZE - 0x2230, fx.IMAGE_SIZE - 0x2230 - 0x20)]


def test_gaps_lists_the_ranges_no_loaded_segment_covers_in_address_order():
    elf = elf64.ElfFile(fx.vmlinux(segments=PAD_SEGMENTS))
    assert elf.gaps(fx.TEXT_VA, fx.IMAGE_SIZE) == [
        (fx.TEXT_VA + 0x2200, fx.TEXT_VA + 0x2230), (fx.TEXT_VA + 0x4FE0, fx.TEXT_VA + 0x5000)]
    assert elf.gaps(fx.TEXT_VA, 0x2200) == []
    assert elf.gaps(fx.TEXT_VA + 0x2210, 0x10) == [(fx.TEXT_VA + 0x2210, fx.TEXT_VA + 0x2220)]
    assert elf64.ElfFile(fx.vmlinux()).gaps(fx.TEXT_VA, fx.IMAGE_SIZE) == []


def test_read_va_across_a_gap_gives_zeros_only_for_ranges_the_caller_accepted():
    data = fx.layout()
    data[0x2200:0x2230] = b"\xAA" * 0x30   # file bytes no segment loads: they must not be read
    elf = elf64.ElfFile(fx.vmlinux(data=bytes(data), segments=PAD_SEGMENTS))
    gaps = elf.gaps(fx.TEXT_VA, fx.IMAGE_SIZE)
    got = elf.read_va(fx.TEXT_VA + 0x21F0, 0x60, gaps)
    assert got == bytes(data[0x21F0:0x2200]) + bytes(0x30) + bytes(data[0x2230:0x2250])
    assert elf.read_va(fx.TEXT_VA + 0x4FD0, 0x30, gaps) == bytes(0x30)
    with pytest.raises(elf64.ElfError, match="not inside a loaded segment"):
        elf.read_va(fx.TEXT_VA + 0x21F0, 0x60)
