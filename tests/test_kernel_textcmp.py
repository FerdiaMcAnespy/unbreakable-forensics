"""Stage 2 of the clean-kernel comparison: the predicted image, relocation, hook shapes and the outputs.

Every input is synthetic (tests/kernel_text_fixture.py). Expected words are
constants written here, each with the instruction it encodes.
"""

from __future__ import annotations

import csv
import struct

import pytest

from unbreakableforensics.kernel import cleanref, textcmp

import kernel_text_fixture as kt


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the minimum count of agreeing names is lowered for these tests."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)

NOP = 0xD503201F       # nop
PACIASP = 0xD503233F   # paciasp
AUTIASP = 0xD50323BF   # autiasp
RET = 0xD65F03C0       # ret
MOVZ_X0_1 = 0xD2800020  # movz x0, #1
DSB_ST = 0xD5033E9F    # dsb st (the alternative's replacement)
LDR_X17_8 = 0x58000051  # ldr x17, #8
BR_X17 = 0xD61F0220    # br x17
BTI_JC = 0xD50324DF    # bti jc
B_TO_MODULE = 0x17372BC0  # b from el0_svc_common (capture 0xffffffc009235200) to 0xffffffc006000100
B_TO_TEXT = 0x17FFFF00    # b from plain_func (capture 0xffffffc009235500) to 0xffffffc009235100
SCS_PUSH = 0xF800865E  # str x30, [x18], #8
BRK_4 = 0xD4200080     # brk #4 (kprobe)

FUNCTIONS = [("func_a", 0x1000, 0x40), ("invoke_syscall", 0x1100, 0x40), ("el0_svc_common", 0x1200, 0x40),
             ("alt_user", 0x1300, 0x40), ("plain_func", 0x1500, 0x40), ("pac_func", 0x1600, 0x40),
             ("literals", 0x1800, 0x40)]


def standard(relocations: bool = True, alternative: bool = True, jump: bool = True) -> kt.Kernel:
    kernel = kt.Kernel(functions=FUNCTIONS)
    for _name, offset, size in FUNCTIONS[:-1]:
        words = [PACIASP] + [NOP] * (size // 4 - 3) + [AUTIASP, RET]
        for i, value in enumerate(words):
            kernel.word(offset + 4 * i, value)
    kernel.word(0x1400, DSB_ST)
    kernel.quad(0x1808, 0x5555)
    kernel.quad(0x1818, 0x6666)
    if relocations:
        kernel.quad(0x1810, kt.TEXT_VA + 0x1200)
        kernel.quad(0x1820, kt.TEXT_VA + 0x1300)
        kernel.rela = [(0x1800, kt.R_AARCH64_RELATIVE, kt.TEXT_VA + 0x1100), (0x1808, kt.R_AARCH64_ABS64, 0x77)]
        kernel.relr = [kt.TEXT_VA + 0x1810, 0x5]   # address entry, then a bitmap with bit 2: 0x1818 + 8 = 0x1820
    if alternative:
        kernel.alts = [(0x1300, 0x1400, 5, 4, 4)]
    if jump:
        kernel.jumps = [(0x1504, 0x1520, kernel.after + 0xE00)]
    return kernel


def booted(kernel: kt.Kernel) -> bytearray:
    """The clean bytes (record tables written) with the relocations a boot at kt.SLIDE writes (literal values)."""
    kernel.finish()
    ram = bytearray(kernel.data)
    if kernel.rela:
        struct.pack_into("<Q", ram, 0x1800, 0xFFFFFFC009235100)   # _text + 0x1100 + slide
        struct.pack_into("<Q", ram, 0x1810, 0xFFFFFFC009235200)   # _text + 0x1200 + slide
        struct.pack_into("<Q", ram, 0x1820, 0xFFFFFFC009235300)   # _text + 0x1300 + slide
    return ram


def put(ram: bytearray, offset: int, *words: int) -> None:
    for i, value in enumerate(words):
        struct.pack_into("<I", ram, offset + 4 * i, value)


def compare(tmp_path, kernel, ram, hide=(), extra=(), modules=None, **kwargs):
    clean = kernel.load(tmp_path)
    profile, reader = kt.capture(kernel, ram, hide=hide, extra_symbols=extra)
    try:
        return textcmp.run(clean, profile, reader, modules=[kt.module()] if modules is None else modules,
                           **kwargs)
    finally:
        clean.close()


def words(result) -> dict:
    return result["document"]["regions"][0]["words"]


def rows_by_address(result) -> dict:
    return {row["address"]: row for row in result["rows"]}


def address(offset: int) -> str:
    return f"0x{kt.TEXT_VA + kt.SLIDE + offset:016x}"


# ---- identical and explained ----

def test_identical_text_gives_none_found(tmp_path):
    kernel = standard(relocations=False)
    kernel.finish()
    result = compare(tmp_path, kernel, bytes(kernel.data))
    counts = words(result)
    assert counts["total"] == 0x1800 // 4
    assert counts["identical"] == counts["total"]
    assert counts["not_compared"] == 0
    assert result["rows"] == []
    assert result["section"]["status"] == "none found in what was read"
    assert result["document"]["functions"]["counts"]["identical"] == len(FUNCTIONS) + 1   # and _stext


def test_a_rela_relocated_literal_is_explained(tmp_path):
    kernel = standard()
    kernel.relr = []
    kernel.quad(0x1810, 0)
    kernel.quad(0x1820, 0)
    kernel.finish()
    ram = bytearray(kernel.data)
    struct.pack_into("<Q", ram, 0x1800, 0xFFFFFFC009235100)   # RELA: addend _text + 0x1100, plus the slide
    result = compare(tmp_path, kernel, ram)
    assert words(result)["explained"] == 2
    assert result["document"]["regions"][0]["explained_by_mechanism"] == {"relocation": 2}
    assert result["document"]["mechanisms"]["relocation"]["state"] == "applied"
    assert result["document"]["mechanisms"]["relocation"]["rela_skipped_other_types"] == 1
    assert result["rows"] == []
    assert result["document"]["functions"]["by_name"]["literals"] == "explained"


def test_the_result_keeps_the_clean_and_predicted_images_with_the_relocated_word(tmp_path):
    kernel = standard()
    kernel.relr = []
    kernel.quad(0x1810, 0)
    kernel.quad(0x1820, 0)
    kernel.finish()
    ram = bytearray(kernel.data)
    struct.pack_into("<Q", ram, 0x1800, 0xFFFFFFC009235100)
    images = compare(tmp_path, kernel, ram)["images"]
    word = struct.pack("<Q", 0xFFFFFFC009235100)
    assert len(images["clean"]) == len(images["predicted"]) and word not in images["clean"]
    at = images["predicted"].find(word)
    assert at >= 0 and images["clean"][at:at + 8] != word
    assert [i for i in range(0, len(images["clean"]), 8)
            if images["clean"][i:i + 8] != images["predicted"][i:i + 8]] == [at]


def test_relocation_has_an_explained_word_count_and_the_counts_by_mechanism_add_up(tmp_path):
    kernel = standard()
    kernel.relr = []
    kernel.quad(0x1810, 0)
    kernel.quad(0x1820, 0)
    kernel.finish()
    ram = bytearray(kernel.data)
    struct.pack_into("<Q", ram, 0x1800, 0xFFFFFFC009235100)   # RELA: addend _text + 0x1100, plus the slide
    result = compare(tmp_path, kernel, ram)
    document = result["document"]
    assert document["mechanisms"]["relocation"]["words_explained"] == 2
    assert document["explained_by_mechanism"] == {"relocation": 2}
    assert sum(document["explained_by_mechanism"].values()) == document["words_all_regions"]["explained"]
    named = sum(state.get("words_explained", 0) for state in document["mechanisms"].values())
    assert named == document["words_all_regions"]["explained"]


def test_relr_address_and_bitmap_words_are_explained(tmp_path):
    kernel = standard()
    kernel.rela = []
    kernel.finish()
    ram = bytearray(kernel.data)
    struct.pack_into("<Q", ram, 0x1810, 0xFFFFFFC009235200)   # RELR address entry
    struct.pack_into("<Q", ram, 0x1820, 0xFFFFFFC009235300)   # RELR bitmap bit 2
    result = compare(tmp_path, kernel, ram)
    assert words(result)["explained"] == 2   # the low word of each; the high word 0xffffffc0 does not change
    assert result["document"]["mechanisms"]["relocation"]["relr_places"] == 2
    assert result["rows"] == []


def test_an_unrelocated_differing_word_is_not_explained(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, 0x1818, 0x123A666)   # 0x6666 + slide, but no record names this word
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1818)]
    assert row["result"] == "not explained"
    assert row["kind"] == "changed"
    assert row["hook_shape"] == ""
    assert words(result)["not_explained_changed"] == 1


def test_a_relocation_place_left_clean_is_not_explained_unpatched(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, 0x1800, 0)   # the clean word: the relocation did not happen here
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1800)]
    assert row["result"] == "not explained"
    assert row["kind"] == "unpatched"
    assert words(result)["not_explained_unpatched"] == 2


# ---- hook shapes ----

def test_an_apatch_shaped_hook_at_a_function_start_is_a_possible_inline_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BR_X17, 0x06000040, 0xFFFFFFC0)   # literal 0xffffffc006000040, in fakemod
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "possible inline hook"
    assert row["symbol"] == "invoke_syscall"
    assert row["at_function_start"] == "yes"
    assert row["hook_shape"] == "literal jump (LDR X17, #8; BR X17)"
    assert row["hook_target"] == "0xffffffc006000040"
    assert row["hook_target_class"] == "module fakemod"
    assert result["rows"][0] is row
    assert result["section"]["status"] == "found an indicator"
    assert result["document"]["functions"]["by_name"]["invoke_syscall"] == "possible inline hook"


def test_the_same_hook_after_bti_jc_is_a_possible_inline_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, BTI_JC, LDR_X17_8, BR_X17, 0x06000040, 0xFFFFFFC0)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "literal jump after BTI JC (LDR X17, #8; BR X17)"
    assert row["hook_target"] == "0xffffffc006000040"
    assert row["at_function_start"] == "yes"


def test_a_direct_branch_out_of_text_at_a_function_start_is_a_possible_inline_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1200, B_TO_MODULE)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1200)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "direct branch (B)"
    assert row["hook_target"] == "0xffffffc006000100"
    assert row["hook_target_class"] == "module fakemod"
    assert row["symbol"] == "el0_svc_common"


def test_a_differing_body_word_that_is_no_hook_shape_stays_not_explained(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1508, MOVZ_X0_1)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1508)]
    assert row["result"] == "not explained"
    assert row["symbol"] == "plain_func" and row["symbol_offset"] == "0x8"
    assert row["at_function_start"] == "yes"
    assert row["hook_shape"] == ""
    assert words(result)["possible_inline_hook"] == 0


def test_a_literal_jump_to_ordinary_kernel_text_is_not_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1510, LDR_X17_8, BR_X17, 0x09235100, 0xFFFFFFC0)   # target invoke_syscall, unchanged
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1510)]
    assert row["result"] == "not explained"
    assert row["hook_target"] == "0xffffffc009235100"
    assert row["hook_target_class"] == "kernel text"
    assert "invoke_syscall" in row["mechanism_note"]


def test_a_branch_to_kernel_text_whose_bytes_are_not_explained_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, MOVZ_X0_1)      # the target's own bytes differ
    put(ram, 0x1500, B_TO_TEXT)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1500)]
    assert row["result"] == "possible inline hook"
    assert row["hook_target_class"] == "kernel text, on not-explained bytes"


# ---- not compared and later-stage mechanisms ----

def test_unreadable_capture_pages_are_counted_as_not_compared(tmp_path):
    kernel = standard()
    result = compare(tmp_path, kernel, booted(kernel), hide=[(0x0, 0x1000)])
    counts = words(result)
    assert counts["not_compared"] == 512           # _stext 0x800 to the end of the first page
    assert counts["identical"] + counts["explained"] == counts["total"] - 512
    region = result["document"]["regions"][0]
    assert region["pages_not_in_capture"] == 1
    row = rows_by_address(result)[address(0x800)]
    assert row["result"] == "not compared" and row["length"] == 0x800
    assert result["section"]["status"] == "none found in what was read"
    assert "512 words in 1 page not compared" in result["section"]["summary"]


def test_a_difference_at_an_alternative_site_without_its_records_is_not_explained_with_the_reason(tmp_path):
    # Stage 3: the capture names neither applied_alternatives nor cpu_hwcaps, so the site cannot be decided.
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1300)]
    assert row["result"] == "not explained (alternatives: record unavailable)"
    assert "applied_alternatives is not among the capture's symbols" in row["mechanism_note"]
    assert row["hook_shape"] == ""
    assert words(result)["not_explained_mechanism_could_not_decide"] == 1
    mechanisms = result["document"]["mechanisms"]
    assert mechanisms["alternatives"]["state"].startswith("record unavailable")
    assert mechanisms["alternatives"]["sites_in_text"] == 1
    assert mechanisms["alternatives"]["words_differing_at_sites"] == 1
    assert result["section"]["status"] == "unknown"
    assert "alternatives" in result["section"]["reason"]


def test_a_hook_shape_at_a_jump_label_site_is_still_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1504, LDR_X17_8, BR_X17, 0x06000040, 0xFFFFFFC0)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "possible inline hook"
    assert "jump labels" in row["mechanism_note"]


def test_the_dynamic_scs_form_is_record_unavailable_when_its_key_cannot_be_read(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1600, SCS_PUSH)
    result = compare(tmp_path, kernel, ram, extra=[("dynamic_scs_enabled", kt.TEXT_VA + kt.SLIDE + 0x7000)])
    row = rows_by_address(result)[address(0x1600)]
    assert row["result"] == "not explained (dynamic SCS: record unavailable)"
    assert "dynamic_scs_enabled could not be read" in row["mechanism_note"]


def test_the_dynamic_scs_form_is_plain_not_explained_when_the_kernel_has_none(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1600, SCS_PUSH)
    result = compare(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1600)]["result"] == "not explained"
    assert result["document"]["mechanisms"]["dynamic SCS"]["state"].startswith("not built")


def test_a_kprobe_breakpoint_whose_probe_records_cannot_be_placed_is_record_unavailable(tmp_path):
    # Stage 4 models kprobes; here the profile gives no struct kprobe offsets, so the table cannot be walked.
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    result = compare(tmp_path, kernel, ram, extra=[("kprobe_table", kt.TEXT_VA + kt.SLIDE + 0x7100),
                                                   ("register_kprobe", kt.TEXT_VA + kt.SLIDE + 0x7200)])
    row = rows_by_address(result)[address(0x1604)]
    assert row["result"] == "not explained (kprobes: record unavailable)"
    assert "the offset of hlist_head.first is not in the BTF" in row["mechanism_note"]
    assert result["section"]["status"] == "unknown"


def test_without_relocation_tables_a_slide_sized_difference_is_noted_not_explained(tmp_path, monkeypatch):
    # Removing four of the toy kernel's 21 symbols drops the agreeing share below 90%; on a real kernel
    # four names out of tens of thousands would not, so the share is lowered for this test only.
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.5)
    kernel = standard()
    clean = kernel.load(tmp_path)
    for name in ("__rela_start", "__rela_end", "__relr_start", "__relr_end"):
        clean.symbols.pop(name)
    profile, reader = kt.capture(kernel, booted(kernel))
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    assert result["document"]["mechanisms"]["relocation"]["state"].startswith("record unavailable")
    row = rows_by_address(result)[address(0x1810)]
    assert row["result"] == "not explained"
    assert "differs by exactly the slide; relocation table not available" in row["mechanism_note"]


# ---- refusal ----

def test_a_reference_that_failed_verification_is_refused(tmp_path):
    kernel = standard()
    clean = kernel.load(tmp_path)
    profile, reader = kt.capture(kernel, booted(kernel))
    profile.banner = b"Linux version 9.9.9 (other)\n\0"
    try:
        result = textcmp.run(clean, profile, reader)
        with pytest.raises(textcmp.TextCompareError):
            textcmp.compare(clean, result["checks"], kt.SLIDE, reader)
    finally:
        clean.close()
    assert result["section"]["status"] == "unknown"
    assert "not this capture's build" in result["section"]["reason"]
    assert result["rows"] == []
    assert result["document"]["verification"]["result"] == "refused"


def test_compare_refuses_without_a_slide(tmp_path):
    kernel = standard()
    clean = kernel.load(tmp_path)
    profile, reader = kt.capture(kernel, booted(kernel))
    try:
        with pytest.raises(textcmp.TextCompareError):
            textcmp.compare(clean, [], None, reader)
    finally:
        clean.close()


# ---- output ----

def test_word_counts_add_up_to_the_region(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BR_X17, 0x06000040, 0xFFFFFFC0)
    put(ram, 0x1300, DSB_ST)
    put(ram, 0x1508, MOVZ_X0_1)
    result = compare(tmp_path, kernel, ram, hide=[(0x0, 0x1000)])
    counts = words(result)
    parts = [v for k, v in counts.items() if k != "total"]
    assert sum(parts) == counts["total"]


def test_hex_fields_are_capped_at_64_bytes_and_length_covers_the_run(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1000, *([MOVZ_X0_1] * 40))
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1000)]
    assert row["length"] == 160
    assert len(row["ram_hex"]) == 128 and len(row["clean_hex"]) == 128 and len(row["predicted_hex"]) == 128


def test_the_differences_are_capped_at_5000_rows_with_exact_counts(tmp_path):
    kernel = kt.Kernel(text_size=0x10000)
    kernel.finish()
    ram = bytearray(kernel.data)
    for offset in range(kt.STEXT, kt.STEXT + 0x10000, 8):
        put(ram, offset, MOVZ_X0_1)
    put(ram, kt.STEXT + 0xFFF0, LDR_X17_8, BR_X17, 0x06000040, 0xFFFFFFC0)
    result = compare(tmp_path, kernel, ram)
    document = result["document"]
    assert textcmp.ROW_CAP == 5000
    assert document["rows_total"] == 8191   # 8,192 single words; the hook joins two into one run
    assert document["rows_written"] == 5000
    assert document["truncated"] is True
    assert document["row_cap"] == 5000
    assert result["rows"][0]["result"] == "possible inline hook"
    out = tmp_path / "out"
    out.mkdir()
    written = textcmp.write_outputs(result, out)
    with open(written["kernel-text-differences.csv"], newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 5000
    assert list(rows[0]) == list(textcmp.COLUMNS)


def test_the_kernel_checks_section_lists_each_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BR_X17, 0x06000040, 0xFFFFFFC0)
    result = compare(tmp_path, kernel, ram)
    section = result["section"]
    assert section["status"] == "found an indicator"
    assert [i["symbol"] for i in section["indicators"]] == ["invoke_syscall"]
    assert textcmp.NOT_PROOF in section["sentences"]


# ---- the page-table copy (KernelReader over a fake memory and page-table context) ----

PHYS = 0x40000000
ALIAS = 0x100000   # where a remapped page's copy lives, after the image


class FlatMemory:
    def __init__(self, data):
        self.data = data

    def read(self, address, length):
        offset = address - PHYS
        if offset < 0 or offset + length > len(self.data):
            raise ValueError("not in the image")
        return bytes(self.data[offset:offset + length])


class PageTables:
    """Maps the kernel image linearly; ``moved`` maps one text page to ALIAS instead; ``unmapped`` maps none."""

    def __init__(self, memory, base, moved=None, unmapped=None):
        self.memory, self.base, self.moved, self.unmapped = memory, base, moved, unmapped

    def kva(self, va):
        page = va - va % 4096
        if self.unmapped is not None and page == self.base + self.unmapped:
            return None
        if self.moved is not None and page == self.base + self.moved:
            return PHYS + ALIAS + (va - page)
        return PHYS + (va - self.base)

    def read_kva(self, va, length):
        try:
            return self.memory.read(self.kva(va), length)
        except ValueError:
            return None


def page_table_capture(kernel, ram, moved=None, alias=None, unmapped=None):
    from unbreakableforensics.kernel.kread import KernelReader

    kernel.finish()
    profile, _reader = kt.capture(kernel, ram)
    base = kt.TEXT_VA + kt.SLIDE
    data = bytearray(ALIAS + 4096)
    data[:len(ram)] = ram
    if alias is not None:
        data[ALIAS:ALIAS + 4096] = alias
    memory = FlatMemory(data)
    profile.memory = memory
    profile.image_pa = lambda va: PHYS + (va - base)
    return profile, KernelReader(profile, PageTables(memory, base, moved, unmapped))


def test_with_page_tables_each_row_gives_the_physical_address_and_the_copies_agree(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1508, MOVZ_X0_1)
    clean = kernel.load(tmp_path)
    profile, reader = page_table_capture(kernel, ram)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    row = rows_by_address(result)[address(0x1508)]
    assert row["physical_address"] == "0x40001508"
    assert row["page_table_copy_differs"] == "no"
    assert result["document"]["regions"][0]["page_table_check"] == "made"


def test_a_text_page_the_page_tables_map_elsewhere_is_an_indicator(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    alias = bytearray(ram[0x1000:0x2000])
    struct.pack_into("<I", alias, 0x508, MOVZ_X0_1)   # the copy that executes differs at plain_func + 8
    clean = kernel.load(tmp_path)
    profile, reader = page_table_capture(kernel, ram, moved=0x1000, alias=alias)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    assert result["document"]["regions"][0]["pages_mapped_elsewhere"] == 1
    assert result["section"]["status"] == "found an indicator"
    page = rows_by_address(result)[address(0x1000)]
    assert page["result"] == "page tables map this kernel text page elsewhere"
    assert page["page_table_copy_differs"] == "yes"
    changed = [r for r in result["rows"] if r["address"] == address(0x1508)]
    assert changed and changed[0]["result"] == "not explained"


# ---- review fixes: pages, targets, scanning and shapes ----

LITERAL = (0x06000040, 0xFFFFFFC0)   # 0xffffffc006000040, in fakemod
MOVZ_X16_40 = 0xD2800810          # movz x16, #0x40
MOVK_X16_0600_16 = 0xF2A0C010     # movk x16, #0x600, lsl #16
MOVK_X16_FFC0_32 = 0xF2DFF810     # movk x16, #0xffc0, lsl #32
MOVK_X16_FFFF_48 = 0xF2FFFFF0     # movk x16, #0xffff, lsl #48
BR_X16 = 0xD61F0200               # br x16
RET_X16 = 0xD65F0200              # ret x16
LDR_X17_12 = 0x58000071           # ldr x17, #12
LDR_X17_16 = 0x58000091           # ldr x17, #16
LDR_X17_20 = 0x580000B1           # ldr x17, #20
BRAAZ_X17 = 0xD61F0A3F            # braaz x17
BLRAA_X17_X1 = 0xD73F0A21         # blraa x17, x1
ADRP_X16_MODULE = 0xF0FE6E50      # adrp x16 at capture 0xffffffc009235100, page 0xffffffc006000000
ADRP_X16_SAME_PAGE = 0x90000010   # adrp x16, the page of the instruction itself
B_1204_TO_MODULE = 0x17372BBF     # b from capture 0xffffffc009235204 to 0xffffffc006000100
B_150C_TO_MODULE = 0x17372AFD     # b from capture 0xffffffc00923550c to 0xffffffc006000100
B_1510_TO_MODULE = 0x17372AFC     # b from capture 0xffffffc009235510 to 0xffffffc006000100
B_1504_TO_1100 = 0x17FFFEFF       # b from capture 0xffffffc009235504 to 0xffffffc009235100 (invoke_syscall)
B_1504_TO_1300 = 0x17FFFF7F       # b from capture 0xffffffc009235504 to 0xffffffc009235300 (alt_user)
BL_1504_TO_1600 = 0x9400003F      # bl from capture 0xffffffc009235504 to 0xffffffc009235600 (pac_func)
MODULE_LITERAL_TARGET = "0xffffffc006000040"


def test_a_hook_in_the_second_text_page_is_found_when_stext_is_not_page_aligned(tmp_path):
    kernel = standard(jump=False)
    ram = booted(kernel)
    put(ram, 0x1900, LDR_X17_8, BR_X17, *LITERAL)   # text offset 0x1100, in the second virtual page of text
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1900)]
    assert row["result"] == "possible inline hook"
    assert row["hook_target"] == MODULE_LITERAL_TARGET


def test_a_hook_straddling_a_page_boundary_is_found(tmp_path):
    kernel = kt.Kernel(text_size=0x2800, functions=FUNCTIONS)
    kernel.finish()
    ram = bytearray(kernel.data)
    put(ram, 0x1FF8, LDR_X17_8, BR_X17, *LITERAL)   # the literal is on the next page
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1FF8)]
    assert row["result"] == "possible inline hook"
    assert row["length"] == 16


def test_a_hook_whose_literal_is_on_an_unread_page_is_not_shape_tested(tmp_path):
    kernel = kt.Kernel(text_size=0x2800, functions=FUNCTIONS)
    kernel.finish()
    ram = bytearray(kernel.data)
    put(ram, 0x1FF8, LDR_X17_8, BR_X17, *LITERAL)
    result = compare(tmp_path, kernel, ram, hide=[(0x2000, 0x3000)])
    row = rows_by_address(result)[address(0x1FF8)]
    assert row["result"] == "not explained"
    assert row["hook_shape"] == ""


def test_a_target_on_an_unread_text_page_is_not_called_ordinary_text(tmp_path):
    kernel = kt.Kernel(text_size=0x3800, functions=FUNCTIONS)
    kernel.finish()
    ram = bytearray(kernel.data)
    put(ram, 0x1100, LDR_X17_8, BR_X17, 0x09237000, 0xFFFFFFC0)   # target capture _text + 0x3000, not read
    result = compare(tmp_path, kernel, ram, hide=[(0x3000, 0x4000)])
    row = rows_by_address(result)[address(0x1100)]
    assert row["hook_target"] == "0xffffffc009237000"
    assert row["hook_target_class"] == "kernel text, not compared"
    assert row["result"] == "possible inline hook"
    assert "ordinary" not in row["mechanism_note"]


def test_a_target_whose_second_word_is_not_explained_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1104, MOVZ_X0_1)      # invoke_syscall + 4 differs; its first word does not
    put(ram, 0x1500, B_TO_TEXT)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1500)]
    assert row["result"] == "possible inline hook"
    assert row["hook_target_class"] == "kernel text, on not-explained bytes"


def test_a_branch_to_ordinary_text_does_not_stop_the_scan_of_its_run(tmp_path):
    kernel = standard(jump=False)
    ram = booted(kernel)
    put(ram, 0x1504, B_1504_TO_1100, LDR_X17_8, BR_X17, *LITERAL)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "literal jump (LDR X17, #8; BR X17)"
    assert row["hook_target"] == MODULE_LITERAL_TARGET
    assert "invoke_syscall" in row["mechanism_note"]


def test_an_enabled_jump_label_to_an_undecided_alternative_is_explained_and_no_hook(tmp_path):
    # Stage 3: the jump label's own branch to its target is explained even when the target's bytes are not.
    kernel = standard()
    kernel.jumps = [(0x1504, 0x1300, kernel.after + 0xE00)]
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)            # the alternative applied; its records are not in the capture
    put(ram, 0x1504, B_1504_TO_1300)    # the jump label enabled
    struct.pack_into("<i", ram, kernel.after + 0xE00, 1)   # and its key reads as enabled
    result = compare(tmp_path, kernel, ram)
    rows = rows_by_address(result)
    assert address(0x1504) not in rows
    assert rows[address(0x1300)]["result"] == "not explained (alternatives: record unavailable)"
    assert result["document"]["regions"][0]["explained_by_mechanism"]["jump labels"] == 1
    assert words(result)["possible_inline_hook"] == 0
    assert result["section"]["status"] == "unknown"


def test_a_bl_at_a_verified_jump_label_site_to_undecided_bytes_is_a_possible_hook(tmp_path):
    # Stage 3: a jump label only ever holds NOP or B to its target, so a BL there is not its prediction, and its
    # target's bytes (an SCS form whose records cannot be read) are not explained either.
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1600, SCS_PUSH)          # pac_func's PACIASP rewritten to the SCS push
    put(ram, 0x1504, BL_1504_TO_1600)
    result = compare(tmp_path, kernel, ram, extra=[("dynamic_scs_enabled", kt.TEXT_VA + kt.SLIDE + 0x7000)])
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "possible inline hook"
    assert row["hook_target_class"] == "kernel text, at a site of dynamic SCS (record unavailable)"
    assert "jump labels" in row["mechanism_note"]
    assert result["section"]["status"] == "found an indicator"


def test_without_relocation_tables_a_slid_pointer_that_reads_as_b_is_not_a_direct_branch(tmp_path, monkeypatch):
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.5)
    slide = 0x0C000000
    kernel = standard(relocations=False)
    kernel.quad(0x1040, kt.TEXT_VA + 0x1200)
    clean = kernel.load(tmp_path)
    for name in ("__rela_start", "__rela_end", "__relr_start", "__relr_end"):
        clean.symbols.pop(name)
    ram = bytearray(kernel.data)
    struct.pack_into("<Q", ram, 0x1040, 0xFFFFFFC014001200)   # low word 0x14001200 also encodes a B
    put(ram, 0x1508, MOVZ_X0_1)
    profile, reader = kt.capture(kernel, ram, slide=slide)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    rows = {row["address"]: row for row in result["rows"]}
    row = rows[f"0x{kt.TEXT_VA + slide + 0x1040:016x}"]
    assert row["result"] == "not explained"
    assert row["hook_shape"] == ""
    assert "differs by exactly the slide" in row["mechanism_note"]
    other = rows[f"0x{kt.TEXT_VA + slide + 0x1508:016x}"]
    assert "differs by exactly the slide" not in other["mechanism_note"]
    assert words(result)["possible_inline_hook"] == 0


def test_bti_jc_then_a_direct_branch_out_of_text_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1200, BTI_JC, B_1204_TO_MODULE)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1200)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "direct branch after BTI JC (B)"
    assert row["hook_target"] == "0xffffffc006000100"


def test_a_changed_word_then_a_direct_branch_out_of_text_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1508, MOVZ_X0_1, B_150C_TO_MODULE)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1508)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "direct branch (B)"
    assert row["hook_target"] == "0xffffffc006000100"


def test_a_direct_branch_as_the_third_word_of_a_run_stays_not_explained(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1508, MOVZ_X0_1, MOVZ_X0_1, B_1510_TO_MODULE)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1508)]
    assert row["result"] == "not explained"
    assert row["hook_shape"] == ""


def test_a_literal_jump_at_offset_12_is_a_possible_hook_and_absorbs_the_next_run(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_12, BR_X17, NOP, *LITERAL)   # the NOP equals the clean word, so two runs
    result = compare(tmp_path, kernel, ram)
    rows = rows_by_address(result)
    row = rows[address(0x1100)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "literal jump (LDR X17, #12; BR X17)"
    assert row["hook_target"] == MODULE_LITERAL_TARGET
    assert row["length"] == 20
    assert address(0x110C) not in rows


def test_a_literal_jump_at_offset_16_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_16, BR_X17, NOP, NOP, *LITERAL)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "literal jump (LDR X17, #16; BR X17)"
    assert row["hook_target"] == MODULE_LITERAL_TARGET


def test_a_literal_load_at_offset_20_is_no_hook_shape(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_20, BR_X17, NOP, NOP, NOP, *LITERAL)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "not explained"
    assert row["hook_shape"] == ""


def test_a_literal_jump_through_braaz_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BRAAZ_X17, *LITERAL)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "literal jump (LDR X17, #8; BRAAZ X17)"


def test_a_literal_jump_through_blraa_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BLRAA_X17_X1, *LITERAL)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "literal jump (LDR X17, #8; BLRAA X17)"


def test_a_literal_load_into_another_register_than_the_branch_is_no_hook_shape(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BR_X16, *LITERAL)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "not explained"
    assert row["hook_shape"] == ""


def test_an_address_built_with_movz_and_movk_then_br_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, MOVZ_X16_40, MOVK_X16_0600_16, MOVK_X16_FFC0_32, MOVK_X16_FFFF_48, BR_X16)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "built address (MOVZ/MOVK X16; BR X16)"
    assert row["hook_target"] == MODULE_LITERAL_TARGET


def test_an_address_built_with_movz_and_movk_then_ret_is_no_hook_shape(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, MOVZ_X16_40, MOVK_X16_0600_16, MOVK_X16_FFC0_32, MOVK_X16_FFFF_48, RET_X16)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "not explained"
    assert row["hook_shape"] == ""


def test_adrp_alone_then_br_to_a_page_outside_text_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, ADRP_X16_MODULE, BR_X16)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "built address (ADRP X16; BR X16)"
    assert row["hook_target"] == "0xffffffc006000000"


def test_adrp_alone_then_br_to_a_page_of_ordinary_text_stays_not_explained(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, ADRP_X16_SAME_PAGE, BR_X16)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "not explained"
    assert row["hook_target"] == "0xffffffc009235000"


def test_at_function_start_describes_the_shape_not_the_run(tmp_path):
    kernel = standard(jump=False)
    ram = booted(kernel)
    put(ram, 0x1500, MOVZ_X0_1, MOVZ_X0_1, MOVZ_X0_1, MOVZ_X0_1, LDR_X17_8, BR_X17, *LITERAL)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1500)]
    assert row["result"] == "possible inline hook"
    assert row["at_function_start"] == "no"


def test_a_hook_at_a_jump_label_site_is_one_row_covering_the_whole_shape(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1504, LDR_X17_8, BR_X17, *LITERAL)
    result = compare(tmp_path, kernel, ram)
    rows = rows_by_address(result)
    assert rows[address(0x1504)]["length"] == 16
    assert address(0x1508) not in rows
    assert words(result)["possible_inline_hook"] == 4


def test_a_function_with_a_hook_and_a_plain_difference_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BR_X17, *LITERAL)
    put(ram, 0x1130, MOVZ_X0_1)
    result = compare(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1130)]["result"] == "not explained"
    assert result["document"]["functions"]["by_name"]["invoke_syscall"] == "possible inline hook"


def test_two_consecutive_relr_bitmaps_each_cover_63_words(tmp_path):
    kernel = kt.Kernel(functions=FUNCTIONS)
    kernel.quad(0x1000, kt.TEXT_VA + 0x1100)
    kernel.quad(0x1008, kt.TEXT_VA + 0x1200)
    kernel.quad(0x1200, kt.TEXT_VA + 0x1300)   # 0x1008 + 8 * 63: bit 1 of the second bitmap
    kernel.relr = [kt.TEXT_VA + 0x1000, 0x3, 0x3]
    kernel.finish()
    ram = bytearray(kernel.data)
    struct.pack_into("<Q", ram, 0x1000, 0xFFFFFFC009235100)
    struct.pack_into("<Q", ram, 0x1008, 0xFFFFFFC009235200)
    struct.pack_into("<Q", ram, 0x1200, 0xFFFFFFC009235300)
    result = compare(tmp_path, kernel, ram)
    assert words(result)["explained"] == 3
    assert result["rows"] == []
    assert result["document"]["mechanisms"]["relocation"]["relr_places"] == 3


def test_with_page_tables_a_remapped_page_gives_the_physical_address_of_the_bytes_compared(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    alias = bytearray(ram[0x1000:0x2000])
    struct.pack_into("<I", alias, 0x508, MOVZ_X0_1)
    clean = kernel.load(tmp_path)
    profile, reader = page_table_capture(kernel, ram, moved=0x1000, alias=alias)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    changed = [r for r in result["rows"] if r["address"] == address(0x1508)]
    assert [r["physical_address"] for r in changed] == ["0x40100508"]
    page = [r for r in result["rows"] if r["result"] == "page tables map this kernel text page elsewhere"][0]
    assert page["physical_address"] == "0x40100000"
    assert "0x40001000" in page["mechanism_note"]


def test_a_hook_in_the_image_copy_of_a_remapped_page_is_reported_as_well(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    alias = bytearray(ram[0x1000:0x2000])    # the copy that executes is clean
    put(ram, 0x1100, LDR_X17_8, BR_X17, *LITERAL)   # the kernel image copy holds a hook
    clean = kernel.load(tmp_path)
    profile, reader = page_table_capture(kernel, ram, moved=0x1000, alias=alias)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    hooks = [r for r in result["rows"] if r["result"] == "possible inline hook"]
    assert len(hooks) == 1
    assert hooks[0]["address"] == address(0x1100)
    assert hooks[0]["physical_address"] == "0x40001100"
    assert "kernel image copy" in hooks[0]["mechanism_note"]
    assert words(result)["possible_inline_hook"] == 0     # the counts are of the copy that executes
    assert result["document"]["regions"][0]["image_copy"]["possible_inline_hooks"] == 1
    assert result["section"]["status"] == "found an indicator"
    assert "kernel image copy" in result["section"]["summary"]


def test_a_text_page_the_page_tables_do_not_map_gets_a_row_and_no_none_found(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    clean = kernel.load(tmp_path)
    profile, reader = page_table_capture(kernel, ram, unmapped=0x1000)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    assert result["document"]["regions"][0]["pages_not_mapped_by_page_tables"] == 1
    row = rows_by_address(result)[address(0x1000)]
    assert row["result"] == "not mapped by the page tables"
    assert row["length"] == 0x1000
    assert row["physical_address"] == "0x40001000"
    assert result["section"]["status"] == "unknown"
    assert "not mapped by the page tables" in result["section"]["summary"]


B_1500_TO_1600 = 0x14000040       # b from capture 0xffffffc009235500 to 0xffffffc009235600 (pac_func)
B_1514_TO_MODULE = 0x17372AFB     # b from capture 0xffffffc009235514 to 0xffffffc006000100
BRAB_X17_X0 = 0xD71F0E20          # brab x17, x0
BR_X17_AFTER_ADRP = 0xD61F0220    # br x17


def test_a_plain_branch_to_bytes_left_to_a_later_mechanism_is_a_possible_hook(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1600, SCS_PUSH)          # pac_func's first word, at a dynamic SCS site
    put(ram, 0x1500, B_1500_TO_1600)    # not at any mechanism's site
    result = compare(tmp_path, kernel, ram, extra=[("dynamic_scs_enabled", kt.TEXT_VA + kt.SLIDE + 0x7000)])
    row = rows_by_address(result)[address(0x1500)]
    assert row["result"] == "possible inline hook"
    assert row["hook_target_class"] == "kernel text, at a site of dynamic SCS (record unavailable)"


def test_bti_then_a_direct_branch_late_in_a_run_stays_not_explained(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1508, MOVZ_X0_1, MOVZ_X0_1, BTI_JC, B_1514_TO_MODULE)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1508)]
    assert row["result"] == "not explained"
    assert row["hook_shape"] == ""


def test_a_literal_jump_through_brab_names_key_b(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BRAB_X17_X0, *LITERAL)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "possible inline hook"
    assert row["hook_shape"] == "literal jump (LDR X17, #8; BRAB X17)"


def test_adrp_alone_then_ret_is_no_hook_shape(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, ADRP_X16_MODULE, RET_X16)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "not explained"
    assert row["hook_shape"] == ""


def test_adrp_alone_then_br_through_another_register_is_no_hook_shape(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, ADRP_X16_MODULE, BR_X17_AFTER_ADRP)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "not explained"
    assert row["hook_shape"] == ""


def test_an_unmapped_text_page_is_in_the_summary_when_a_hook_is_found(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BR_X17, *LITERAL)
    clean = kernel.load(tmp_path)
    profile, reader = page_table_capture(kernel, ram, unmapped=0x0)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    assert result["section"]["status"] == "found an indicator"
    assert "1 text page not mapped by the page tables" in result["section"]["summary"]


def test_a_function_on_an_unread_page_is_not_compared_not_identical(tmp_path):
    kernel = standard()
    result = compare(tmp_path, kernel, booted(kernel), hide=[(0x1000, 0x2000)])
    functions = result["document"]["functions"]
    assert functions["by_name"]["func_a"] == "not compared"
    assert functions["counts"]["not compared"] == len(FUNCTIONS)


def test_a_relocation_left_clean_in_the_image_copy_of_a_remapped_page_is_unpatched(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    alias = bytearray(ram[0x1000:0x2000])    # the copy that executes is relocated
    struct.pack_into("<Q", ram, 0x1800, 0)   # the kernel image copy keeps the clean word
    clean = kernel.load(tmp_path)
    profile, reader = page_table_capture(kernel, ram, moved=0x1000, alias=alias)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    rows = [r for r in result["rows"] if r["address"] == address(0x1800)]
    assert [(r["kind"], r["physical_address"]) for r in rows] == [("unpatched", "0x40001800")]
    assert result["document"]["regions"][0]["image_copy"]["words_differing_from_the_prediction"] == 2
    assert words(result)["not_explained_unpatched"] == 0
