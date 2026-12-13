"""The kernel page-permission check (kernel/pageperms.py). Synthetic page tables only.

arm64 descriptors follow the Arm Architecture Reference Manual (VMSAv8-64, stage 1): bit 0 Valid, bit 1 table or
page, AP[2] bit 7 read-only, PXN bit 53, and in a table descriptor PXNTable bit 59 and APTable[1] bit 62. x86_64
entries follow the Intel SDM volume 3A section 4.5: bit 0 Present, bit 1 R/W, bit 7 PS, bit 63 XD."""

from __future__ import annotations

import csv
import random
import struct
from types import SimpleNamespace

from unbreakableforensics import cli
from unbreakableforensics.kernel import arch as arch_mod
from unbreakableforensics.kernel import cleanref, pageperms, rammap, trust
from unbreakableforensics.kernel import memory as memory_mod
from unbreakableforensics.lime import write_lime

from test_process_indicators_outputs import stub_ram_map

RO, PXN, TABLE_RO, TABLE_PXN = 1 << 7, 1 << 53, 1 << 62, 1 << 59
TOP39 = 0xFFFF_FF80_0000_0000  # the first kernel address with 39-bit addresses
TEXT = TOP39 | (1 << 30)  # level 1 slot 1
TEXT_PA = 0x8000_0000
PAGE = 4096
RW, PS, NX = 2, 0x80, 1 << 63
X86_TEXT = 0xFFFF_FFFF_8000_0000  # PGD slot 511, PUD slot 510
JUDGEMENT_WORDS = ("malicious", "suspicious", "tampered", "compromised", "attack", "is clean",
                   "safe", "infected", "rootkit found")


class Tables:
    """Page-table pages by physical address. A page that was never set is not in the image."""

    def __init__(self, page_size=PAGE):
        self.pages = {}
        self.page_size = page_size
        self.reads = 0

    def put(self, table_pa, index, value):
        page = self.pages.setdefault(table_pa, [0] * (self.page_size // 8))
        page[index] = value

    def table(self, address):
        self.reads += 1
        address &= memory_mod.PHYS_MASK
        if address not in self.pages:
            raise ValueError("not in the image")
        return tuple(self.pages[address])

    def read(self, address, length):
        return struct.pack(f"<{length // 8}Q", *self.table(address))


def arm64_image(text_second=RO, wx_block=False, table_bits=0, leaf_text=RO):
    """Three levels (39-bit): two text pages, one read-only data page and one data page under TEXT, and with
    ``wx_block`` a 2 MiB block elsewhere that is writable and executable."""
    tables = Tables()
    root, middle, leaves, other = 0x1000, 0x2000, 0x3000, 0x4000
    tables.put(root, 1, middle | 3 | table_bits)  # bits 38:30 of TEXT are 1
    tables.put(middle, 0, leaves | 3)
    tables.put(leaves, 0, TEXT_PA | 3 | leaf_text)
    tables.put(leaves, 1, (TEXT_PA + PAGE) | 3 | text_second)
    tables.put(leaves, 2, (TEXT_PA + 2 * PAGE) | 3 | RO | PXN)
    tables.put(leaves, 3, (TEXT_PA + 3 * PAGE) | 3 | PXN)
    if wx_block:
        tables.put(root, 2, other | 3)
        tables.put(other, 5, 0x9020_0000 | 1)  # a block: valid, bit 1 clear, AP[2] and PXN clear
    return tables, root


def expected_at(text):
    return [(".text", text, text + 2 * PAGE, False, True, cleanref.SECTION_FLAGS_SOURCE),
            (".rodata", text + 2 * PAGE, text + 3 * PAGE, False, False, cleanref.SECTION_FLAGS_SOURCE),
            (".data", text + 3 * PAGE, text + 4 * PAGE, True, False, cleanref.SECTION_FLAGS_SOURCE)]


def arm64_check(tables, root, **kwargs):
    kwargs.setdefault("expected", expected_at(TEXT))
    return pageperms.check(arch_mod.ARM64_39, tables, root, image=(TEXT, TEXT + 4 * PAGE),
                           image_phys=(TEXT_PA, TEXT_PA + 4 * PAGE), classify=lambda pa: "kernel_image", **kwargs)


def of(rows, result):
    return [row for row in rows if row["result"] == result]


def test_the_39_bit_test_address_sits_where_the_fixture_puts_it():
    assert (TEXT >> 30) & 0x1FF == 1 and (TEXT >> 21) & 0x1FF == 0


def test_arm64_planted_writable_and_executable_block_gives_exactly_that_row_once_with_its_size():
    tables, root = arm64_image(wx_block=True)
    section, rows = arm64_check(tables, root)
    found = of(rows, pageperms.WRITABLE_EXECUTABLE)
    assert len(found) == 1
    row = found[0]
    assert row["virtual_start"] == hex(TOP39 | (2 << 30) | (5 << 21))
    assert row["virtual_end"] == hex((TOP39 | (2 << 30) | (5 << 21)) + (2 << 20))
    assert row["physical_address"] == "0x90200000" and row["bytes"] == 2 << 20
    assert row["level"] == 2 and row["mappings"] == 1 and row["ram_map_class"] == "kernel_image"
    assert row["writable"] == "yes" and row["executable"] == "yes"
    assert section["status"] == "found an indicator" and section["counts"]["writable_and_executable"] == 1
    assert "1 kernel mappings writable and executable" in section["summary"]
    assert section["indicators"][0]["virtual_start"] == row["virtual_start"]
    assert not of(rows, pageperms.DIFFERS)


def test_arm64_text_page_made_writable_differs_from_the_clean_build():
    tables, root = arm64_image(text_second=0)
    section, rows = arm64_check(tables, root)
    found = of(rows, pageperms.DIFFERS)
    assert len(found) == 1
    row = found[0]
    assert row["virtual_start"] == hex(TEXT + PAGE) and row["physical_address"] == hex(TEXT_PA + PAGE)
    assert row["section"] == ".text" and row["expected"] == "read-only and executable"
    assert "permissions differ from the clean build's section" in row["reason"]
    assert "found writable and executable" in row["reason"]
    assert section["status"] == "found an indicator" and section["counts"]["differs"] == 1
    assert rows[0] is row  # indicator rows come first
    assert not of(rows, pageperms.WRITABLE_EXECUTABLE)


def test_arm64_read_only_data_made_executable_differs_from_the_clean_build():
    tables, root = arm64_image()
    tables.put(0x3000, 2, (TEXT_PA + 2 * PAGE) | 3 | RO)  # PXN cleared on the read-only data page
    _section, rows = arm64_check(tables, root)
    found = of(rows, pageperms.DIFFERS)
    assert len(found) == 1 and found[0]["section"] == ".rodata"
    assert found[0]["expected"] == "read-only and not executable"


def test_arm64_unchanged_image_gives_no_indicator_row_and_does_not_call_itself_clean():
    tables, root = arm64_image()
    section, rows = arm64_check(tables, root)
    assert not of(rows, pageperms.WRITABLE_EXECUTABLE) and not of(rows, pageperms.DIFFERS)
    expected = of(rows, pageperms.AS_EXPECTED)
    assert [(row["section"], row["mappings"], row["bytes"]) for row in expected] == [(".text", 2, 2 * PAGE),
                                                                                    (".rodata", 1, PAGE)]
    data = of(rows, pageperms.NOT_COMPARED)
    assert len(data) == 1 and data[0]["reason"] == pageperms.SECTION_WRITABLE
    assert section["status"] == "none found in what was read" and section["indicators"] == []
    assert "clean" not in section["status"]
    assert section["counts"]["as_expected"] == 3 and section["counts"]["mappings"] == 4


def test_arm64_leaf_that_looks_writable_under_a_read_only_table_is_not_reported_writable():
    tables, root = arm64_image(text_second=0, leaf_text=0, table_bits=TABLE_RO)
    section, rows = arm64_check(tables, root)
    assert not of(rows, pageperms.DIFFERS) and not of(rows, pageperms.WRITABLE_EXECUTABLE)
    assert all(row["writable"] == "no" for row in rows)
    assert section["status"] == "none found in what was read"


def test_arm64_table_marked_not_executable_reaches_the_text_below_which_is_stricter_and_not_compared():
    # Until a review (B1) this row was "differs from the clean build". A stricter mapping is not a
    # difference, so the walk's result (not executable under PXNTable) is now checked on a "not compared" row.
    tables, root = arm64_image(table_bits=TABLE_PXN)
    section, rows = arm64_check(tables, root)
    found = [row for row in of(rows, pageperms.NOT_COMPARED) if row["section"] == ".text"]
    assert len(found) == 1 and found[0]["mappings"] == 2 and found[0]["executable"] == "no"
    assert not of(rows, pageperms.DIFFERS) and section["status"] == "none found in what was read"


def test_arm64_section_flagged_executable_and_mapped_read_only_not_executable_is_not_compared_with_the_reason():
    # Linux 6.1 on arm64: .rodata.text is built from code and mapped read-only and not executable on purpose.
    tables, root = arm64_image()
    expected = [(".text", TEXT, TEXT + 2 * PAGE, False, True, cleanref.SECTION_FLAGS_SOURCE),
                (".rodata.text", TEXT + 2 * PAGE, TEXT + 3 * PAGE, False, True, cleanref.SECTION_FLAGS_SOURCE)]
    section, rows = arm64_check(tables, root, expected=expected)
    assert not of(rows, pageperms.DIFFERS) and not of(rows, pageperms.WRITABLE_EXECUTABLE)
    found = [row for row in of(rows, pageperms.NOT_COMPARED) if row["section"] == ".rodata.text"]
    assert len(found) == 1 and found[0]["expected"] == "read-only and executable"
    assert found[0]["writable"] == "no" and found[0]["executable"] == "no"
    assert found[0]["reason"].startswith(pageperms.STRICTER)
    assert "found read-only and not executable" in found[0]["reason"] and ".rodata.text" in found[0]["reason"]
    assert section["status"] == "none found in what was read" and section["counts"]["differs"] == 0
    assert section["counts"]["as_expected"] == 2 and section["indicators"] == []


def test_a_writable_mapping_of_a_section_flagged_executable_still_differs_when_it_is_not_executable():
    tables, root = arm64_image(text_second=PXN)  # the second text page: writable, not executable
    section, rows = arm64_check(tables, root)
    found = of(rows, pageperms.DIFFERS)
    assert len(found) == 1 and found[0]["writable"] == "yes" and found[0]["executable"] == "no"
    assert section["counts"]["differs_writable_and_executable"] == 0


def test_a_writable_and_executable_mapping_inside_a_compared_section_is_counted_as_both():
    tables, root = arm64_image(text_second=0)
    section, rows = arm64_check(tables, root)
    assert len(of(rows, pageperms.DIFFERS)) == 1
    assert section["counts"]["differs"] == 1 and section["counts"]["differs_writable_and_executable"] == 1
    assert "(1 of these are also writable and executable)" in section["summary"]


def test_rows_beyond_the_cap_are_counted_and_not_kept():
    tables = Tables()
    root, middle, leaves = 0x1000, 0x2000, 0x3000
    tables.put(root, 2, middle | 3)
    tables.put(middle, 0, leaves | 3)
    for index in range(0, 512, 2):  # 256 writable and executable pages, none next to another
        tables.put(leaves, index, (0x9000_0000 + index * PAGE) | 3)
    built = []
    original = pageperms._row

    def counting(item):
        built.append(item)
        return original(item)

    pageperms._row = counting
    try:
        section, rows = pageperms.check(arch_mod.ARM64_39, tables, root, row_cap=3)
    finally:
        pageperms._row = original
    assert len(rows) == 3 and len(built) == 3
    assert section["rows_total"] == 256 and section["counts"]["writable_and_executable"] == 256
    assert section["status"] == "found an indicator" and "256 rows; the first 3 are written" in section["notes"][-1]
    section, rows = pageperms.check(arch_mod.ARM64_39, tables, root, row_cap=0)
    assert rows == [] and section["status"] == "found an indicator"  # a cap never hides that there is an indicator


def test_arm64_table_that_points_at_itself_ends_with_unknown_and_no_hang():
    tables = Tables()
    root, middle = 0x1000, 0x2000
    tables.put(root, 1, middle | 3)
    tables.put(middle, 0, middle | 3)  # the entry names its own table
    section, rows = pageperms.check(arch_mod.ARM64_39, tables, root)
    assert [row["result"] for row in rows] == ["unknown"]
    assert rows[0]["reason"] == memory_mod.TABLE_REPEATED and rows[0]["physical_address"] == ""
    assert rows[0]["virtual_start"] == hex(TEXT) and rows[0]["bytes"] == 2 << 20
    assert section["status"] == "unknown" and "no kernel mapping was read" in section["reason"]


def test_arm64_walk_reads_each_table_of_a_crafted_image_a_bounded_number_of_times():
    tables = Tables()
    root, middle, leaves = 0x1000, 0x2000, 0x3000
    for index in range(512):  # every entry at every level names the same table below
        tables.put(root, index, middle | 3)
        tables.put(middle, index, leaves | 3)
        tables.put(leaves, index, (0x10_0000 + index * PAGE) | 3 | PXN)
    found = list(arch_mod.ARM64_39.kernel_mappings(tables, root))
    assert sum(1 for item in found if item[1] is not None) == 512  # the one leaf table, walked once
    assert sum(1 for item in found if item[6] == memory_mod.TABLE_REPEATED) == 511 + 511
    assert tables.reads <= 6  # each of the three tables: one check that it is in the image, one walk
    assert tables.repeated_tables == 1022


def test_arm64_table_outside_the_image_is_unknown_with_the_reason():
    tables = Tables()
    tables.put(0x1000, 1, 0x7000 | 3)  # 0x7000 was never written
    _section, rows = pageperms.check(arch_mod.ARM64_39, tables, 0x1000)
    assert [(row["result"], row["reason"]) for row in rows] == [("unknown", memory_mod.TABLE_NOT_READ)]


def test_arm64_16_kib_pages_are_walked_with_their_own_sizes():
    tables = Tables(page_size=0x4000)
    root, middle, leaves = 0x4000_0000, 0x4000_4000, 0x4000_8000
    va = 0xFFFF_8000_0000_0000 | (1 << 36) | (2 << 25) | (3 << 14)  # 47-bit kernel half, slots 1, 2 and 3
    tables.put(root, 1, middle | 3)
    tables.put(middle, 2, leaves | 3)
    tables.put(leaves, 3, 0x4800_0000 | 3)  # writable and executable page
    tables.put(middle, 4, 0x8200_0000 | 1 | RO | PXN)  # a 32 MiB block, read-only and not executable
    found = list(arch_mod.ARM64_16K_47.kernel_mappings(tables, root))
    assert (va, 0x4800_0000, 0x4000, 3, True, True, "") in found
    assert (0xFFFF_8000_0000_0000 | (1 << 36) | (4 << 25), 0x8200_0000, 32 << 20, 2, False, False, "") in found
    section, rows = pageperms.check(arch_mod.ARM64_16K_47, tables, root)
    assert [(row["result"], row["bytes"], row["level"]) for row in rows] == [("writable and executable", 0x4000, 3)]
    assert section["counts"]["not_listed"] == 1


def test_arm64_16_kib_block_at_level_1_is_unknown_not_a_mapping():
    tables = Tables(page_size=0x4000)
    tables.put(0x4000_0000, 1, 0x8000_0000 | 1)
    found = list(arch_mod.ARM64_16K_47.kernel_mappings(tables, 0x4000_0000))
    assert [(item[1], item[6]) for item in found] == [(None, arch_mod.BLOCK_NOT_ALLOWED)]


def test_no_clean_kernel_gives_not_compared_and_still_lists_writable_and_executable():
    tables, root = arm64_image(text_second=0)
    section, rows = arm64_check(tables, root, expected=None)
    assert not of(rows, pageperms.DIFFERS) and not of(rows, pageperms.AS_EXPECTED)
    found = of(rows, pageperms.WRITABLE_EXECUTABLE)
    assert len(found) == 1 and found[0]["virtual_start"] == hex(TEXT + PAGE)
    assert "no clean kernel was given" in found[0]["reason"]
    others = of(rows, pageperms.NOT_COMPARED)
    assert others and all(row["reason"] == pageperms.NO_CLEAN for row in others)
    assert section["notes"][0] == "No row was compared with a clean build: no clean kernel was given."


def test_an_address_in_no_section_of_the_clean_kernel_is_not_compared():
    tables, root = arm64_image()
    _section, rows = arm64_check(tables, root, expected=expected_at(TEXT)[:1])
    reasons = [row["reason"] for row in of(rows, pageperms.NOT_COMPARED)]
    assert reasons == [pageperms.NOT_IN_CLEAN] * 2  # the read-only data page and the data page


def test_another_mapping_of_the_kernel_image_pages_is_listed_and_not_compared():
    tables, root = arm64_image()
    tables.put(0x1000, 300, 0x5000 | 3)
    tables.put(0x5000, 0, 0x6000 | 3)
    tables.put(0x6000, 0, TEXT_PA | 3 | PXN)  # the linear map's copy of the first text page, writable
    tables.put(0x6000, 9, 0x7777_0000 | 3 | PXN)  # an unrelated page: counted, not listed
    section, rows = arm64_check(tables, root)
    other = [row for row in rows if row["reason"] == pageperms.OTHER_MAPPING]
    assert len(other) == 1 and other[0]["result"] == "not compared"
    assert other[0]["virtual_start"] == hex(TOP39 | (300 << 30)) and other[0]["physical_address"] == hex(TEXT_PA)
    assert section["status"] == "none found in what was read" and section["counts"]["not_listed"] == 1


def x86_image(text_bits=0, wx_page=False, upper_bits=RW):
    """Four levels: one text page, one read-only data page under X86_TEXT, and with ``wx_page`` a 2 MiB page
    elsewhere with R/W set and XD clear."""
    tables = Tables()
    pgd, pud, pmd, pte = 0x1000, 0x2000, 0x3000, 0x4000
    tables.put(pgd, 511, pud | 1 | upper_bits)
    tables.put(pud, 510, pmd | 1 | RW)
    tables.put(pmd, 0, pte | 1 | RW)
    tables.put(pte, 0, 0x100_0000 | 1 | text_bits)
    tables.put(pte, 1, 0x100_1000 | 1 | NX)
    if wx_page:
        tables.put(pmd, 7, 0x220_0000 | 1 | RW | PS)
    return tables, pgd


def x86_check(tables, pgd, **kwargs):
    expected = [("kernel text", X86_TEXT, X86_TEXT + PAGE, False, True, cleanref.SYMBOL_BOUNDS_SOURCE),
                ("read-only data", X86_TEXT + PAGE, X86_TEXT + 2 * PAGE, False, False,
                 cleanref.SYMBOL_BOUNDS_SOURCE)]
    return pageperms.check(arch_mod.X86_64, tables, pgd, expected=expected, image=(X86_TEXT, X86_TEXT + 2 * PAGE),
                           image_phys=(0x100_0000, 0x100_2000), **kwargs)


def test_the_x86_64_test_address_sits_where_the_fixture_puts_it():
    assert (X86_TEXT >> 39) & 0x1FF == 511 and (X86_TEXT >> 30) & 0x1FF == 510 and (X86_TEXT >> 21) & 0x1FF == 0


def test_x86_64_planted_writable_and_executable_page_gives_exactly_that_row():
    tables, pgd = x86_image(wx_page=True)
    section, rows = x86_check(tables, pgd)
    found = of(rows, pageperms.WRITABLE_EXECUTABLE)
    assert len(found) == 1
    assert found[0]["virtual_start"] == hex(X86_TEXT + (7 << 21)) and found[0]["physical_address"] == "0x2200000"
    assert found[0]["bytes"] == 2 << 20 and found[0]["level"] == 2 and found[0]["mappings"] == 1
    assert section["status"] == "found an indicator" and not of(rows, pageperms.DIFFERS)


def test_x86_64_text_page_made_writable_differs_from_the_clean_build():
    tables, pgd = x86_image(text_bits=RW)
    section, rows = x86_check(tables, pgd)
    found = of(rows, pageperms.DIFFERS)
    assert len(found) == 1 and found[0]["virtual_start"] == hex(X86_TEXT)
    assert found[0]["physical_address"] == "0x1000000" and "the symbols that bound" in found[0]["reason"]
    assert section["counts"]["differs"] == 1


def test_x86_64_unchanged_image_gives_no_indicator_row():
    tables, pgd = x86_image()
    section, rows = x86_check(tables, pgd)
    assert [row["result"] for row in rows] == ["as expected", "as expected"]
    assert section["status"] == "none found in what was read"


def test_x86_64_page_with_the_write_bit_under_a_read_only_table_is_not_reported_writable():
    tables, pgd = x86_image(text_bits=RW, upper_bits=0)
    _section, rows = x86_check(tables, pgd)
    assert [row["result"] for row in rows] == ["as expected", "as expected"]
    assert all(row["writable"] == "no" for row in rows)


def test_x86_64_no_execute_on_an_upper_table_makes_everything_below_not_executable():
    # "not compared" since a review (B1): text mapped not executable is stricter, not a difference.
    tables, pgd = x86_image(upper_bits=RW | NX)
    _section, rows = x86_check(tables, pgd)
    assert not of(rows, pageperms.DIFFERS)
    found = [row for row in of(rows, pageperms.NOT_COMPARED) if row["section"] == "kernel text"]
    assert len(found) == 1 and found[0]["executable"] == "no"
    assert found[0]["reason"].startswith(pageperms.STRICTER)


def test_x86_64_table_that_points_at_itself_ends_with_unknown_and_the_user_half_is_not_walked():
    tables = Tables()
    pgd, pud = 0x1000, 0x2000
    tables.put(pgd, 3, 0x8000 | 1)  # user half: never read
    tables.put(pgd, 511, pud | 1 | RW)
    tables.put(pud, 0, pud | 1 | RW)
    found = list(memory_mod.kernel_mappings(tables, pgd))
    assert found == [(0xFFFF_FF80_0000_0000, None, 1 << 30, 1, None, None, memory_mod.TABLE_REPEATED)]
    assert 0x8000 not in tables.pages and tables.reads <= 4


def test_x86_64_walk_reads_each_table_of_a_crafted_image_a_bounded_number_of_times():
    tables = Tables()
    pgd, pud, pmd, pte = 0x1000, 0x2000, 0x3000, 0x4000
    for index in range(512):
        tables.put(pgd, index, pud | 1)
        tables.put(pud, index, pmd | 1)
        tables.put(pmd, index, pte | 1)
        tables.put(pte, index, (0x10_0000 + index * PAGE) | 1)
    found = list(memory_mod.kernel_mappings(tables, pgd))
    assert sum(1 for item in found if item[1] is not None) == 512
    assert sum(1 for item in found if item[1] is None) == 255 + 511 + 511
    assert tables.reads <= 8


def test_layouts_without_a_kernel_walk_are_refused_by_name():
    for arch, name in ((arch_mod.ARM32, "arm32"), (arch_mod.ARM32_LPAE, "32-bit ARM (LPAE)"),
                       (arch_mod.UNKNOWN, "unknown"), (arch_mod.ARM64, "virtual-address size not decided")):
        section, rows = pageperms.check(arch, Tables(), 0x1000)
        assert rows == [] and section["status"] == "unknown" and name in section["reason"], arch


def test_an_empty_kernel_half_is_unknown_never_none_found():
    tables = Tables()
    tables.put(0x1000, 0, 0)
    section, rows = pageperms.check(arch_mod.ARM64_39, tables, 0x1000)
    assert rows == [] and section["status"] == "unknown"
    assert section["reason"] == "no kernel mapping was read"


def test_rows_beyond_the_cap_keep_the_indicator_rows_and_say_so():
    tables, root = arm64_image(wx_block=True)
    section, rows = arm64_check(tables, root, row_cap=1)
    assert [row["result"] for row in rows] == ["writable and executable"]
    assert section["rows_total"] == 4 and "the first 1 are written" in section["notes"][-1]


def test_wording_has_the_five_words_and_no_judgement_words():
    assert pageperms.RESULTS == ("as expected", "writable and executable", "differs from the clean build",
                                 "not compared", "unknown")
    tables, root = arm64_image(text_second=0, wx_block=True)
    section, rows = arm64_check(tables, root)
    assert {row["result"] for row in rows} <= set(pageperms.RESULTS)
    text = " ".join([section["summary"], *section["notes"], *(row["reason"] for row in rows),
                     *pageperms.markdown(section), pageperms.__doc__]).lower()
    for word in JUDGEMENT_WORDS:
        assert word not in text.replace("not proof of compromise", "").replace("an attacker can", ""), word
    assert "This is an indicator to investigate, not proof of compromise." in section["sentences"]
    for row in of(rows, pageperms.WRITABLE_EXECUTABLE) + of(rows, pageperms.DIFFERS):
        assert row["virtual_start"].startswith("0x") and row["physical_address"].startswith("0x")
    assert "not explained" in of(rows, pageperms.WRITABLE_EXECUTABLE)[0]["reason"]


def test_expected_permissions_come_from_section_flags_with_a_vmlinux_and_symbols_with_an_image():
    sections = [SimpleNamespace(name=".text", addr=0x1000, size=0x2000, flags=2 | 4),
                SimpleNamespace(name=".rodata", addr=0x3000, size=0x1000, flags=2),
                SimpleNamespace(name=".data", addr=0x4000, size=0x1000, flags=2 | 1),
                SimpleNamespace(name=".comment", addr=0, size=0x10, flags=0)]
    vmlinux = cleanref.CleanKernel("vmlinux", 0x1000, 0x5000, _elf=SimpleNamespace(sections=sections))
    assert cleanref.expected_permissions(vmlinux) == [
        (".text", 0x1000, 0x3000, False, True, cleanref.SECTION_FLAGS_SOURCE),
        (".rodata", 0x3000, 0x4000, False, False, cleanref.SECTION_FLAGS_SOURCE),
        (".data", 0x4000, 0x5000, True, False, cleanref.SECTION_FLAGS_SOURCE)]
    image = cleanref.CleanKernel("Image", 0x1000, 0x5000, symbols={"_stext": 0x1000, "_etext": 0x3000,
                                                                    "__start_rodata": 0x3000})
    assert cleanref.expected_permissions(image) == [
        ("kernel text (_stext to _etext)", 0x1000, 0x3000, False, True, cleanref.SYMBOL_BOUNDS_SOURCE)]


def stub_capture(tables, root):
    profile = SimpleNamespace(symbols={"_text": TEXT, "_end": TEXT + 4 * PAGE},
                              image_pa=lambda va: va - TEXT + TEXT_PA)
    ctx = SimpleNamespace(arch=arch_mod.ARM64_39, memory=tables, cr3=root)
    pm = SimpleNamespace(shift=12, name=lambda pfn: "kernel_image" if pfn >= TEXT_PA >> 12 else "slab")
    return profile, ctx, pm


def test_run_adds_the_slide_to_the_clean_sections_and_names_the_ram_map_class():
    tables, root = arm64_image(text_second=0)
    profile, ctx, pm = stub_capture(tables, root)
    slide = 0x20_0000
    sections = [SimpleNamespace(name=".text", addr=TEXT - slide, size=2 * PAGE, flags=2 | 4)]
    clean = cleanref.CleanKernel("vmlinux", TEXT - slide, TEXT - slide + 4 * PAGE,
                                 _elf=SimpleNamespace(sections=sections))
    section, rows = pageperms.run(profile, ctx, pm, clean, {"slide": slide})
    assert [row["section"] for row in of(rows, pageperms.DIFFERS)] == [".text"]
    assert rows[0]["ram_map_class"] == "kernel_image" and section["counts"]["as_expected"] == 1


def test_run_without_an_accepted_clean_kernel_compares_nothing_and_says_why():
    tables, root = arm64_image()
    profile, ctx, pm = stub_capture(tables, root)
    clean = cleanref.CleanKernel("Image", None, None)
    section, rows = pageperms.run(profile, ctx, pm, clean, {"slide": None})
    assert rows and all(row["reason"] == pageperms.NOT_ACCEPTED for row in rows)
    section, rows = pageperms.run(profile, ctx, pm)
    assert rows and all(row["reason"] == pageperms.NO_CLEAN for row in rows)
    assert section["status"] == "none found in what was read"


def test_the_check_is_in_the_missing_document_capture_trust_and_the_ram_map_text():
    assert rammap.kernel_checks_missing()["kernel_page_permissions"]["status"] == "unknown"
    assert "kernel_page_permissions" in trust.RESULT_RECORDS
    tables, root = arm64_image(wx_block=True)
    section, _rows = arm64_check(tables, root)
    marks = {"mark": trust.MARK, "marks": {"kernel_page_permissions": ["free_pages_mapped"]}}
    checks = {"kernel_page_permissions": section}
    trust.mark(checks, marks)
    assert section["status"] == "found an indicator"  # a mark never changes the result
    lines = pageperms.markdown(section)
    assert lines[0] == "## Kernel page permissions" and "| writable and executable | 1 |" in lines
    assert f"Capture trust: {trust.MARK}." in lines
    assert pageperms.markdown(rammap.kernel_checks_missing()["kernel_page_permissions"]) == []


def test_ram_map_writes_the_rows_through_csv_safe(tmp_path, monkeypatch):
    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    original = rammap.analyse
    tables, root = arm64_image(wx_block=True)
    _section, rows = arm64_check(tables, root)
    rows[0]["section"] = "=cmd"

    def analyse(*a, **k):
        result = original(*a, **k)
        result["_pageperm_rows"] = rows
        return result

    monkeypatch.setattr(rammap, "analyse", analyse)
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    with open(out / "kernel-page-permissions.csv", newline="", encoding="utf-8") as handle:
        written = list(csv.DictReader(handle))
    assert list(written[0]) == list(pageperms.COLUMNS)
    assert written[0]["section"] == "'=cmd" and written[0]["result"] == "writable and executable"
    assert len(written) == len(rows)
    assert "kernel-page-permissions.csv" in (out / "case_log.jsonl").read_text(encoding="utf-8")


def test_x86_64_table_of_random_words_is_unknown_never_an_indicator():
    """A page-table page freed and reused while a live capture copied it reads as a table of random words (dress
    rehearsal, an earlier session, fault 1). Every leaf of that table is unknown; none is writable and executable."""
    tables, pgd = x86_image()
    words = random.Random(469)
    tables.put(0x3000, 8, 0x5000 | 1 | RW)  # a second leaf table, filled with random words below
    for index in range(512):
        tables.put(0x5000, index, words.getrandbits(64) | 1 | RW)
    tables.put(0x5000, 0, 0x30_0000 | 1 | RW)  # one word that happens to land inside the image
    section, rows = x86_check(tables, pgd, in_memory=lambda pa: pa < 0x4000_0000)  # one GiB in the image
    assert not of(rows, pageperms.WRITABLE_EXECUTABLE) and not of(rows, pageperms.DIFFERS)
    torn = of(rows, "unknown")
    assert torn and all(row["reason"] == pageperms.TORN_TABLE for row in torn)
    assert sum(row["mappings"] for row in torn) == 512  # the whole table, the word inside the image too
    assert torn[0]["virtual_start"] == hex(X86_TEXT + (8 << 21))
    assert section["counts"]["unknown"] == 512 and section["counts"]["torn_tables"] == 1
    assert 0 < section["counts"]["outside_image"] < 512
    assert section["status"] == "none found in what was read"
    assert section["counts"]["as_expected"] == 2  # the text and read-only data pages are still compared
    assert "outside the image" in section["summary"]
    assert section["counts"]["torn_indicator_leaves"] >= 1  # the word inside the image reads writable and executable
    assert "; 512 not judged (" in section["summary"]


def test_a_torn_table_still_counts_a_differing_leaf_it_does_not_judge():
    """The torn-table rule stays, but a real permission change in the same table must not vanish: the writable
    .text page is counted as not judged, and the summary says how many mappings were not judged."""
    tables, root = arm64_image(text_second=0)  # the second text page writable: a real change
    tables.put(0x3000, 10, 0x9_0000_0000 | 3)  # one writable and executable leaf outside the image's memory
    tables.put(0x1000, 2, 0x4000 | 3)
    tables.put(0x4000, 5, 0x9020_0000 | 1 | RO | PXN)  # another table, judged: read-only, not executable
    section, rows = arm64_check(tables, root, in_memory=lambda pa: TEXT_PA <= pa < TEXT_PA + 4 * PAGE)
    assert not of(rows, pageperms.DIFFERS) and section["counts"]["torn_tables"] == 1
    assert section["counts"]["unknown"] == 5 and section["counts"]["torn_indicator_leaves"] == 1
    assert section["summary"].startswith("none found in what was read; 5 not judged (1 of them ")
    section, rows = arm64_check(tables, root, in_memory=lambda pa: True)  # no torn table: the change is found
    assert len(of(rows, pageperms.DIFFERS)) == 1 and section["counts"]["torn_indicator_leaves"] == 0
    assert "not judged" not in section["summary"]


def test_arm64_leaf_outside_the_image_is_unknown_and_other_tables_are_still_judged():
    tables, root = arm64_image(wx_block=True)  # the writable and executable block at 0x9020_0000
    section, rows = arm64_check(tables, root, in_memory=lambda pa: TEXT_PA <= pa < TEXT_PA + 4 * PAGE)
    assert not of(rows, pageperms.WRITABLE_EXECUTABLE)
    torn = of(rows, "unknown")
    assert [(row["physical_address"], row["reason"]) for row in torn] == [("0x90200000", pageperms.TORN_TABLE)]
    assert section["counts"]["outside_image"] == 1 and section["counts"]["torn_tables"] == 1
    assert len(of(rows, pageperms.AS_EXPECTED)) == 2 and section["status"] == "none found in what was read"
    section, rows = arm64_check(tables, root, in_memory=lambda pa: True)  # the same block inside the image
    assert len(of(rows, pageperms.WRITABLE_EXECUTABLE)) == 1 and section["counts"]["outside_image"] == 0


def test_a_leaf_outside_the_image_that_is_not_writable_and_executable_leaves_its_table_judged():
    """A kernel maps device or reserved memory the image does not hold; a paused copy has such mappings (session
    471). Such a leaf is counted; its table is still compared, and a leaf in the kernel image's range is unknown."""
    tables, pgd = x86_image()
    tables.put(0x4000, 5, 0x7000_0000_0000 | 1 | RW | NX)  # device memory: writable, not executable
    tables.put(0x4000, 1, 0x7000_0000_1000 | 1 | NX)  # the read-only data page, now outside the image
    section, rows = x86_check(tables, pgd, in_memory=lambda pa: pa < 0x4000_0000)
    assert section["counts"]["outside_image"] == 2 and section["counts"]["torn_tables"] == 0
    assert section["counts"]["not_listed"] == 1 and section["counts"]["as_expected"] == 1
    assert [(row["result"], row["reason"]) for row in of(rows, "unknown")] == [("unknown", pageperms.OUTSIDE_LEAF)]


def test_run_passes_the_image_ranges_so_a_leaf_outside_them_is_unknown():
    tables, root = arm64_image(wx_block=True)
    profile, ctx, pm = stub_capture(tables, root)
    ctx.memory = SimpleNamespace(table=tables.table, contains=lambda pa: pa < 0x9000_0000)
    section, rows = pageperms.run(profile, ctx, pm)
    assert not of(rows, pageperms.WRITABLE_EXECUTABLE) and section["counts"]["outside_image"] == 1


def test_arm64_vmalloc_page_in_the_unmapped_kernel_header_is_not_compared_and_says_why():
    # Pixel 6a B1, an earlier session: arm64 map_kernel maps the image from _stext, so [_text, _stext) is free for vmalloc.
    tables, root = arm64_image(leaf_text=PXN)  # the first page: writable and not executable
    section, rows = arm64_check(tables, root, unmapped_head=(TEXT, TEXT + PAGE))
    assert not of(rows, pageperms.DIFFERS)
    row = of(rows, pageperms.NOT_COMPARED)[0]
    assert row["virtual_start"] == hex(TEXT) and pageperms.HEAD_UNMAPPED in row["reason"]
    assert section["status"] == "none found in what was read"


def test_arm64_executable_page_in_the_unmapped_header_is_an_indicator_and_not_explained():
    # Review of 13 December 2026, point 6: the image does not map this window, so an executable page
    # there is not part of the kernel image, and no other check compares it. It is reported, never "as expected".
    tables, root = arm64_image()  # the first page is read-only and executable
    section, rows = arm64_check(tables, root, unmapped_head=(TEXT, TEXT + PAGE))
    first = next(row for row in rows if row["virtual_start"] == hex(TEXT))
    assert first["result"] == pageperms.DIFFERS
    assert pageperms.HEAD_EXECUTABLE in first["reason"]
    assert "not part of the kernel image, not explained" in pageperms.HEAD_EXECUTABLE
    assert section["status"] == "found an indicator"


def test_arm64_writable_and_executable_page_in_the_unmapped_header_stays_an_indicator():
    tables, root = arm64_image(leaf_text=0)
    section, rows = arm64_check(tables, root, unmapped_head=(TEXT, TEXT + PAGE))
    assert of(rows, pageperms.DIFFERS)[0]["virtual_start"] == hex(TEXT)
    assert section["counts"]["differs_writable_and_executable"] == 1
    assert section["status"] == "found an indicator"
