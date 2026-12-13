"""The alternative callback kvm_update_va_mask, on synthetic kernels only.

The callback rewrites the five words of kern_hyp_va from tag_lsb, tag_val and va_mask
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kvm/va_layout.c, lines 112 to 186). Every
expected word below was assembled with llvm-mc 18.1.3 (``llvm-mc -triple=aarch64 -show-encoding``), not taken
from the code under test. The fixture is a 39-bit kernel.
"""

from __future__ import annotations

from unbreakableforensics.kernel import altcallbacks

import kernel_text_fixture as kt
from test_kernel_textcmp import NOP, address, booted, put, rows_by_address
from test_kernel_textcmp_stage4 import (ALT_CAP, bitmaps, by_mechanism, callback_kernel, mechanism, record, run,
                                        small_symbol_floor, status)

__all__ = ["small_symbol_floor"]      # the fixture this module borrows

SITE = 0x1340
# kern_hyp_va as compiled, with x5 as the register (kvm_mmu.h lines 65 to 73)
AND_X5_1 = 0x924000A5            # and x5, x5, #1
ROR_X5_1 = 0x93C504A5            # ror x5, x5, #1
ADD_X5_0 = 0x910000A5            # add x5, x5, #0
ADD_X5_0_LSL12 = 0x914000A5      # add x5, x5, #0, lsl #12
ROR_X5_63 = 0x93C5FCA5           # ror x5, x5, #63
COMPILED = [AND_X5_1, ROR_X5_1, ADD_X5_0, ADD_X5_0_LSL12, ROR_X5_63]
# tag_lsb 36, tag_val 5 (bit 38 of tag_val << 36 is hyp_va_msb), va_mask 2^36 - 1
AND_X5_36 = 0x92408CA5           # and x5, x5, #0xfffffffff
ROR_X5_36 = 0x93C590A5           # ror x5, x5, #36
ADD_X5_5 = 0x910014A5            # add x5, x5, #5
ADD_X5_4 = 0x910010A5            # add x5, x5, #4 (one bit from #5)
ROR_X5_28 = 0x93C570A5           # ror x5, x5, #28
ROR_X5_37 = 0x93C594A5           # ror x5, x5, #37 (one bit from #36)
PATCHED_36_5 = [AND_X5_36, ROR_X5_36, ADD_X5_5, ADD_X5_0, ROR_X5_28]
# tag_lsb 24, tag_val 0x52a5 (bit 14 is hyp_va_msb on a 39-bit kernel), va_mask 2^24 - 1
AND_X5_24 = 0x92405CA5           # and x5, x5, #0xffffff
ROR_X5_24 = 0x93C560A5           # ror x5, x5, #24
ADD_X5_2A5 = 0x910A94A5          # add x5, x5, #0x2a5
ADD_X5_5_LSL12 = 0x914014A5      # add x5, x5, #5, lsl #12
ROR_X5_40 = 0x93C5A0A5           # ror x5, x5, #40
PATCHED_24_52A5 = [AND_X5_24, ROR_X5_24, ADD_X5_2A5, ADD_X5_5_LSL12, ROR_X5_40]
# tag_lsb 38, tag_val 0, va_mask 2^38 - 1
AND_X5_38 = 0x924094A5           # and x5, x5, #0x3fffffffff


def va_kernel(words=COMPILED):
    return callback_kernel("kvm_update_va_mask", SITE, len(words), words)


def layout(ram, kernel, tag_lsb=36, tag_val=5, va_mask=(1 << 36) - 1):
    bitmaps(ram, kernel, 1 << ALT_CAP)
    record(ram, kernel, "tag_lsb", tag_lsb, 1)
    record(ram, kernel, "tag_val", tag_val)
    record(ram, kernel, "va_mask", va_mask)


def site_rows(result):
    """The rows that start inside the site, by their offset from it (a row is a run of differing words)."""
    rows = rows_by_address(result)
    return {offset: rows[address(SITE + offset)] for offset in range(0, 20, 4) if address(SITE + offset) in rows}


def spans(result):
    """(offset from the site, length in bytes) of every row that starts inside the site."""
    return [(offset, row["length"]) for offset, row in sorted(site_rows(result).items())]


# ---- the words, checked against the assembler ----

def test_the_five_words_are_the_assembled_ones_for_a_small_tag():
    assert altcallbacks.va_mask_words(COMPILED, 36, 5) == PATCHED_36_5


def test_a_tag_with_bits_above_eleven_gets_the_shifted_add():
    assert altcallbacks.va_mask_words(COMPILED, 24, 0x52A5) == PATCHED_24_52A5


def test_a_tag_with_no_bits_above_eleven_loses_the_shift_of_the_compiled_word():
    assert altcallbacks.va_mask_words(COMPILED, 36, 5)[3] == ADD_X5_0
    assert ADD_X5_0 != ADD_X5_0_LSL12


def test_a_zero_tag_leaves_the_mask_and_four_nops():
    assert altcallbacks.va_mask_words(COMPILED, 38, 0) == [AND_X5_38, NOP, NOP, NOP, NOP]


def test_each_word_keeps_its_own_two_registers():
    # x30 from x29 in every word; tag_lsb 47 and tag_val 0xffffff are outside a 39-bit layout but exercise
    # every field of the encodings
    originals = [0x924003BE, 0x93DD07BE, 0x910003BE, 0x914003BE, 0x93DDFFBE]
    assert altcallbacks.va_mask_words(originals, 47, 0xFFFFFF) == [
        0x9240BBBE,              # and x30, x29, #0x7fffffffffff
        0x93DDBFBE,              # ror x30, x29, #47
        0x913FFFBE,              # add x30, x29, #0xfff
        0x917FFFBE,              # add x30, x29, #0xfff, lsl #12
        0x93DD47BE,              # ror x30, x29, #17
    ]


# ---- through the comparison ----

def test_the_computed_words_are_explained(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, *PATCHED_36_5)
    layout(ram, kernel)
    result = run(tmp_path, kernel, ram)
    assert site_rows(result) == {}
    assert by_mechanism(result)["alternatives"] == 5
    assert mechanism(result, "alternatives")["callbacks"] == {"kvm_update_va_mask": 1}
    assert status(result) == "none found in what was read"


def test_the_shifted_add_is_explained(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, *PATCHED_24_52A5)
    layout(ram, kernel, tag_lsb=24, tag_val=0x52A5, va_mask=(1 << 24) - 1)
    result = run(tmp_path, kernel, ram)
    assert site_rows(result) == {}
    assert by_mechanism(result)["alternatives"] == 5


def test_one_bit_wrong_in_the_tag_is_not_explained(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, AND_X5_36, ROR_X5_36, ADD_X5_4, ADD_X5_0, ROR_X5_28)
    layout(ram, kernel)
    result = run(tmp_path, kernel, ram)
    rows = site_rows(result)
    assert spans(result) == [(8, 4)]
    assert rows[8]["result"] == "not explained"
    assert "kvm_update_va_mask" in rows[8]["mechanism_note"]
    # every mechanism decided its sites, so a word that is not the predicted one is an indicator, not "unknown"
    assert status(result) == "found an indicator"


def test_one_bit_wrong_in_the_rotation_is_not_explained(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, AND_X5_36, ROR_X5_37, ADD_X5_5, ADD_X5_0, ROR_X5_28)
    layout(ram, kernel)
    result = run(tmp_path, kernel, ram)
    rows = site_rows(result)
    assert spans(result) == [(4, 4)]
    assert rows[4]["result"] == "not explained"


def test_the_compiled_shift_left_in_place_is_not_explained(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, AND_X5_36, ROR_X5_36, ADD_X5_5, ADD_X5_0_LSL12, ROR_X5_28)
    layout(ram, kernel)
    result = run(tmp_path, kernel, ram)
    rows = site_rows(result)
    assert spans(result) == [(12, 4)]
    assert rows[12]["kind"] == "unpatched"


def test_five_nops_are_not_explained_when_the_layout_was_computed(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, NOP, NOP, NOP, NOP, NOP)
    layout(ram, kernel)
    result = run(tmp_path, kernel, ram)
    rows = site_rows(result)
    assert spans(result) == [(0, 20)]
    assert rows[0]["result"] == "not explained"


def test_a_zero_tag_explains_the_mask_and_four_nops(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, AND_X5_38, NOP, NOP, NOP, NOP)
    layout(ram, kernel, tag_lsb=38, tag_val=0, va_mask=(1 << 38) - 1)
    result = run(tmp_path, kernel, ram)
    assert site_rows(result) == {}
    assert by_mechanism(result)["alternatives"] == 5


def test_a_zero_tag_does_not_explain_a_rotation(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, AND_X5_38, 0x93C598A5, NOP, NOP, NOP)       # ror x5, x5, #38
    layout(ram, kernel, tag_lsb=38, tag_val=0, va_mask=(1 << 38) - 1)
    result = run(tmp_path, kernel, ram)
    assert spans(result) == [(4, 4)]


def test_layout_records_of_zero_explain_five_nops(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, NOP, NOP, NOP, NOP, NOP)
    layout(ram, kernel, tag_lsb=0, tag_val=0, va_mask=0)
    result = run(tmp_path, kernel, ram)
    assert site_rows(result) == {}
    assert by_mechanism(result)["alternatives"] == 5
    outcomes = mechanism(result, "alternatives")["callback_outcomes"]["kvm_update_va_mask"]
    assert "kvm_compute_layout did not run" in next(iter(outcomes))


def test_layout_records_of_zero_do_not_explain_computed_words(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, *PATCHED_36_5)
    layout(ram, kernel, tag_lsb=0, tag_val=0, va_mask=0)
    result = run(tmp_path, kernel, ram)
    rows = site_rows(result)
    assert spans(result) == [(0, 20)]
    assert rows[0]["result"] == "not explained"


def test_without_tag_val_the_site_is_record_unavailable(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, *PATCHED_36_5)
    layout(ram, kernel)
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"tag_val"}
    result = run(tmp_path, kernel, ram, names=names)
    rows = site_rows(result)
    assert spans(result) == [(0, 20)]
    assert rows[0]["result"] == "not explained (alternatives: record unavailable)"
    assert "tag_val is not among the capture's symbols" in rows[0]["mechanism_note"]
    assert status(result) == "unknown"


def test_a_layout_record_listed_twice_is_not_read(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, *PATCHED_36_5)
    layout(ram, kernel)
    result = run(tmp_path, kernel, ram, extra=[("va_mask", kt.capture_va(0x1F00))])
    row = site_rows(result)[0]
    assert row["result"] == "not explained (alternatives: record unavailable)"
    assert "va_mask is listed more than once" in row["mechanism_note"]


def test_a_va_mask_that_does_not_match_tag_lsb_is_conditions_disagree(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, *PATCHED_36_5)
    layout(ram, kernel, va_mask=(1 << 35) - 1)
    result = run(tmp_path, kernel, ram)
    row = site_rows(result)[0]
    assert row["result"] == "not explained (alternatives: conditions disagree)"
    assert "va_mask" in row["mechanism_note"]


def test_a_tag_that_reaches_past_the_address_size_is_conditions_disagree(tmp_path):
    kernel = va_kernel()
    ram = booted(kernel)
    put(ram, SITE, AND_X5_36, ROR_X5_36, 0x910024A5, ADD_X5_0, ROR_X5_28)     # add x5, x5, #9
    layout(ram, kernel, tag_val=9)
    result = run(tmp_path, kernel, ram)
    assert site_rows(result)[0]["result"] == "not explained (alternatives: conditions disagree)"


def test_a_site_that_is_not_five_words_is_record_unavailable(tmp_path):
    kernel = va_kernel(COMPILED[:4])
    ram = booted(kernel)
    put(ram, SITE, AND_X5_36, ROR_X5_36, ADD_X5_5, ADD_X5_0)
    layout(ram, kernel)
    result = run(tmp_path, kernel, ram)
    row = site_rows(result)[0]
    assert row["result"] == "not explained (alternatives: record unavailable)"
    assert "BUGs unless there are 5" in row["mechanism_note"]
