"""Gaps between the loaded segments of a vmlinux: each part accepted only when it is explained.

Google's 6.6 and 6.12 GKI vmlinux files were refused because one gap was longer than 64 KiB. In
the arm64 linker script at v6.6 and v6.12 such a gap can hold page tables reserved with ". +=" and then the
alignment to SEGMENT_ALIGN (https://github.com/torvalds/linux/blob/v6.6/arch/arm64/kernel/vmlinux.lds.S lines
212 to 226). Every input here is synthetic (tests/clean_kernel_fixture.py), laid out by hand; the expected
pieces are written here, not made by the code under test.
"""

from __future__ import annotations

import pytest

from unbreakableforensics.kernel import cleanref

import clean_kernel_fixture as fx

END = 0x800000          # _end - _text of the larger toy kernel: 8 MiB, so a 72 KiB gap is under 1 per cent
DATA_SIZE = 0x31000     # bytes of the file from _text
PAGE_TABLES = [("idmap_pg_dir", 0x1E000), ("tramp_pg_dir", 0x1F000), ("reserved_pg_dir", 0x20000),
               ("swapper_pg_dir", 0x21000)]


def write(tmp_path, data: bytes):
    path = tmp_path / "vmlinux"
    path.write_bytes(data)
    return path


def gki_shaped(tmp_path, segments, extra=(), sections=()):
    """The fixture kernel stretched to END, with ``extra`` symbols (name, offset) in .rodata.text."""
    data = bytearray(DATA_SIZE)
    data[:fx.FILE_SIZE] = fx.layout(image_size=END)
    symbols = [row for row in fx.SYMBOLS if row[0] != "_end"]
    symbols += [("_end", END, "NOTYPE", 0, ".bss")]
    symbols += [(name, offset, "NOTYPE", 0, ".rodata.text") for name, offset in extra]
    table = [row for row in fx.SECTIONS if row[0] != ".bss"]
    table += [(".rodata.text", 1, 0x1D000, 0x1000), (".init.text", 1, 0x30000, 0x1000, 0x10000)]
    table += list(sections) or [(".bss", 8, DATA_SIZE, END - DATA_SIZE)]
    blob = fx.vmlinux(bytes(data), symbols=symbols, segments=segments, sections=table, file_size=DATA_SIZE)
    return write(tmp_path, blob)


# the 6.6 shape: text and read-only data end at 0x1E000, four reserved page-table pages follow, then the
# alignment to 64 KiB; the next segment starts at 0x30000. The gap is 0x12000 bytes (73,728), longer than 64 KiB.
GAP_66 = [(0, 0x1E000, 0x1E000), (0x30000, DATA_SIZE - 0x30000, END - 0x30000)]


def test_a_gap_of_reserved_page_tables_and_alignment_longer_than_64_kib_is_accepted_with_each_part(tmp_path):
    with cleanref.load(gki_shaped(tmp_path, GAP_66, PAGE_TABLES)) as reference:
        gaps = reference.describe()["padding_gaps"]
        assert len(gaps) == 1
        gap = gaps[0]
        assert (gap["start"], gap["end"], gap["bytes"], gap["explained"]) == (
            hex(fx.TEXT_VA + 0x1E000), hex(fx.TEXT_VA + 0x30000), 0x12000, True)
        assert [(p["start"], p["bytes"]) for p in gap["pieces"]] == [
            (hex(fx.TEXT_VA + 0x1E000), 0x1000), (hex(fx.TEXT_VA + 0x1F000), 0x1000),
            (hex(fx.TEXT_VA + 0x20000), 0x1000), (hex(fx.TEXT_VA + 0x21000), 0x1000),
            (hex(fx.TEXT_VA + 0x22000), 0xE000)]
        reasons = [p["explained_by"] for p in gap["pieces"]]
        assert reasons[0] == "identity map page tables, reserved by the linker script (idmap_pg_dir + 0x1000)"
        assert reasons[3] == "swapper page table, reserved by the linker script (swapper_pg_dir + 0x1000)"
        assert reasons[4].startswith("alignment padding up to a multiple of 0x10000")
        notes = reference.describe()["notes"]
        assert "1 gaps between the loaded segments inside _text .. _end, 73,728 bytes in all (the largest 73,728), " \
               "are read as zero padding, as objcopy -O binary writes them" in notes
        assert ("every part of each gap is explained (listed in padding_gaps): 1 alignment holes, "
                "4 linker script reservations") in notes
        assert reference.read(fx.TEXT_VA + 0x1DFF0, 0x20) == bytes(0x20)


def test_an_unexplained_gap_of_the_same_size_is_refused(tmp_path):
    path = gki_shaped(tmp_path, GAP_66)   # no page-table symbols: nothing explains 0x1E000 .. 0x30000
    with pytest.raises(cleanref.CleanKernelError) as caught:
        cleanref.load(path)
    message = str(caught.value)
    assert "is not covered by the loaded segments" in message
    assert "1 gaps, 73,728 bytes in all, the largest 73,728" in message
    assert (f"1 part(s) of the gaps are not explained, the first {fx.TEXT_VA + 0x1E000:#x} .. "
            f"{fx.TEXT_VA + 0x30000:#x} (73,728 bytes)") in message


def test_a_page_table_symbol_listed_twice_explains_nothing(tmp_path):
    path = gki_shaped(tmp_path, GAP_66, PAGE_TABLES + [("idmap_pg_dir", 0x1E800)])
    with pytest.raises(cleanref.CleanKernelError, match="not explained, the first"):
        cleanref.load(path)


def test_alignment_after_the_reserved_pages_must_end_on_its_boundary(tmp_path):
    # the next segment starts 0x1000 above the 64 KiB boundary, so the last hole is no alignment padding
    segments = [(0, 0x1E000, 0x1E000), (0x31000, 0, END - 0x31000)]
    with pytest.raises(cleanref.CleanKernelError) as caught:
        cleanref.load(gki_shaped(tmp_path, segments, PAGE_TABLES))
    assert f"the first {fx.TEXT_VA + 0x22000:#x} .. {fx.TEXT_VA + 0x31000:#x} (61,440 bytes)" in str(caught.value)


def test_a_pair_of_bounding_symbols_explains_the_initial_identity_map(tmp_path):
    # the 6.12 shape before .init.data: alignment to 64 KiB, then init_idmap_pg_dir .. init_idmap_pg_end
    extra = [("init_idmap_pg_dir", 0x20000), ("init_idmap_pg_end", 0x30000)]
    with cleanref.load(gki_shaped(tmp_path, GAP_66, extra)) as reference:
        pieces = reference.describe()["padding_gaps"][0]["pieces"]
    assert [(p["bytes"], p["explained_by"].split(",")[0].split(" (")[0]) for p in pieces] == [
        (0x2000, "alignment padding up to a multiple of 0x10000"),
        (0x10000, "initial identity map page tables")]
    assert pieces[1]["explained_by"].endswith("(init_idmap_pg_dir .. init_idmap_pg_end)")


def test_the_trailing_gap_of_initial_page_tables_and_the_early_stack_is_accepted(tmp_path):
    # the 6.12 shape after .bss: page alignment, init_pg_dir .. init_pg_end, the 4 KiB stack below
    # early_init_stack, then the alignment to 64 KiB at _end
    segments = [(0, DATA_SIZE, 0x7ED100)]
    extra = [("init_pg_dir", 0x7EE000), ("init_pg_end", 0x7F2000), ("early_init_stack", 0x7F3000)]
    bss = [(".bss", 8, DATA_SIZE, 0x7ED100 - DATA_SIZE)]
    with cleanref.load(gki_shaped(tmp_path, segments, extra, bss)) as reference:
        gap = reference.describe()["padding_gaps"][0]
    assert gap["bytes"] == 0x12F00 and gap["explained"]
    assert [p["bytes"] for p in gap["pieces"]] == [0xF00, 0x4000, 0x1000, 0xD000]
    assert gap["pieces"][0]["explained_by"].startswith("alignment padding up to a multiple of 0x1000")
    assert gap["pieces"][2]["explained_by"] == ("stack for the early C runtime (v6.12), reserved by the linker "
                                                "script (early_init_stack - 0x1000)")


def test_a_hole_up_to_a_section_aligned_by_its_own_sh_addralign_is_alignment(tmp_path):
    # 0x30 bytes before .eh_frame at 0x3100: not a 2 KiB or page boundary, but .eh_frame asks for 0x100
    segments = [(0, 0x2000, 0x2000), (0x2000, 0x10D0, 0x10D0), (0x3100, fx.FILE_SIZE - 0x3100,
                                                                fx.IMAGE_SIZE - 0x3100)]
    sections = [row if row[0] != ".eh_frame" else row + (0x100,) for row in fx.SECTIONS]
    blob = fx.vmlinux(segments=segments, sections=sections)
    with cleanref.load(write(tmp_path, blob)) as reference:
        piece = reference.describe()["padding_gaps"][0]["pieces"][0]
    assert piece["bytes"] == 0x30
    assert piece["explained_by"] == (f"alignment padding up to a multiple of 0x100 (the sh_addralign of the section "
                                     f"that starts at {fx.TEXT_VA + 0x3100:#x})")


def test_the_same_hole_before_a_section_aligned_to_8_is_refused(tmp_path):
    segments = [(0, 0x2000, 0x2000), (0x2000, 0x10D0, 0x10D0), (0x3100, fx.FILE_SIZE - 0x3100,
                                                                fx.IMAGE_SIZE - 0x3100)]
    with pytest.raises(cleanref.CleanKernelError, match=r"not explained, the first .* \(48 bytes\)"):
        cleanref.load(write(tmp_path, fx.vmlinux(segments=segments)))


def test_the_old_padding_shape_with_no_explanation_is_now_refused(tmp_path):
    # the layout the size-only rule accepted before an earlier session: 0x30 bytes at 0x2200 that end on no boundary
    segments = [(0, 0x2000, 0x2000), (0x2000, 0x200, 0x200),
                (0x2230, fx.FILE_SIZE - 0x2230, fx.IMAGE_SIZE - 0x2230 - 0x20)]
    with pytest.raises(cleanref.CleanKernelError) as caught:
        cleanref.load(write(tmp_path, fx.vmlinux(segments=segments)))
    assert f"the first {fx.TEXT_VA + 0x2200:#x} .. {fx.TEXT_VA + 0x2230:#x} (48 bytes)" in str(caught.value)


def test_explained_gaps_above_the_share_bound_are_still_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(cleanref, "MAX_PAD_SHARE", 0.005)   # 73,728 bytes is about 0.88 per cent of 8 MiB
    with pytest.raises(cleanref.CleanKernelError, match="more than 0.5 per cent of _text .. _end"):
        cleanref.load(gki_shaped(tmp_path, GAP_66, PAGE_TABLES))


def test_a_vmlinux_with_no_gaps_records_none(tmp_path):
    with cleanref.load(write(tmp_path, fx.vmlinux())) as reference:
        described = reference.describe()
    assert described["padding_gaps"] == []
    assert not [n for n in described["notes"] if "gap" in n]
