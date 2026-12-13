"""Stage 3 of the clean-kernel comparison: alternatives, jump labels and dynamic SCS.

Every input is synthetic (tests/kernel_text_fixture.py). Expected words are
constants written here, each with the instruction it encodes; none is made by
the code under test.
"""

from __future__ import annotations

import struct

import pytest

from unbreakableforensics.kernel import cleanref, textcmp

import kernel_text_fixture as kt
from test_kernel_textcmp import (AUTIASP, BR_X17, DSB_ST, LDR_X17_8, MOVZ_X0_1, NOP, PACIASP, SCS_PUSH, address,
                                 booted, put, rows_by_address, standard, words)


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the minimum count of agreeing names is lowered for these tests.

    The capture also names five records that the clean System.map does not (as kallsyms names static data that
    a System.map of a real build would list too); with only 24 shared names that is below the 90% share, so the
    share is lowered here. On a real kernel five names out of tens of thousands would not matter.
    """
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.5)


SCS_POP = 0xF85F8E5E         # ldr x30, [x18, #-8], pre-indexed with write-back (patch-scs.c SCS_POP)
LITERAL = (0x06000040, 0xFFFFFFC0)   # the 64-bit literal 0xffffffc006000040, inside fakemod
BL_1410_TO_1100 = 0x97FFFF3C  # bl from 0x1410 to 0x1100 (the replacement as compiled)
BL_1310_TO_1100 = 0x97FFFF7C  # bl from 0x1310 to 0x1100 (the replacement re-encoded at the original site)
B_1420_TO_1428 = 0x14000002   # b .+8: from 0x1420 to 0x1428, exactly repl + alt_len
B_1320_TO_1428 = 0x14000042   # b from 0x1320 to 0x1428 (what a re-encoding would give)
B_1420_TO_142C = 0x14000003   # b .+12: from 0x1420 to 0x142c, one word past repl + alt_len
B_1320_TO_142C = 0x14000043   # b from 0x1320 to 0x142c (re-encoded at the original site)
ADRP_X0_PLUS_1 = 0xB0000000   # adrp x0, .+1 page (immlo 1)
ADRP_X0_PLUS_2 = 0xD0000000   # adrp x0, .+2 pages (immlo 2)
B_1504_TO_1520 = 0x14000007   # b from 0x1504 to 0x1520 (the jump label's branch)
B_1508_TO_1100 = 0x17FFFEFE   # b from 0x1508 to 0x1100
B_1504_TO_MODULE = 0x17372AFF  # b from capture 0xffffffc009235504 to 0xffffffc006000100 (fakemod)
B_1300_TO_MODULE = 0x17372B80  # b from capture 0xffffffc009235300 to 0xffffffc006000100 (fakemod)
APA_1 = 0x10                  # ID_AA64ISAR1_EL1 with APA (bits 7:4) = 1: address authentication present

ALT_CAP = 5
ALT_CB_BIT = 0x8000


def records(ram: bytearray, kernel: kt.Kernel, applied=None, hwcaps=None, scs_key=None, isar1=None, isar2=None):
    """Write the capture's records at RECORD_BASE; None leaves a record as zero bytes."""
    if applied is not None:
        struct.pack_into("<QQ", ram, kt.record_offset(kernel, "applied_alternatives"), applied, 0)
    if hwcaps is not None:
        struct.pack_into("<QQ", ram, kt.record_offset(kernel, "cpu_hwcaps"), hwcaps, 0)
    if scs_key is not None:
        struct.pack_into("<i", ram, kt.record_offset(kernel, "dynamic_scs_enabled"), scs_key)
    base = kt.record_offset(kernel, "boot_cpu_data")
    if isar1 is not None:
        struct.pack_into("<Q", ram, base + 0x10, isar1)
    if isar2 is not None:
        struct.pack_into("<Q", ram, base + 0x18, isar2)


def run(tmp_path, kernel, ram, symbols=None, offsets=None, extra=()):
    clean = kernel.load(tmp_path)
    extra_symbols = list(kt.record_symbols(kernel) if symbols is None else symbols) + list(extra)
    profile, reader = kt.capture(kernel, ram, extra_symbols=extra_symbols, offsets=offsets)
    try:
        return textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()


def mechanism(result, name):
    return result["document"]["mechanisms"][name]


def by_mechanism(result):
    return result["document"]["regions"][0]["explained_by_mechanism"]


# ---- alternatives ----

def alternative_kernel() -> kt.Kernel:
    return standard(jump=False)


def test_an_applied_alternative_is_explained(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)                      # the replacement copied over the original
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1300) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1
    assert mechanism(result, "alternatives")["state"].startswith("applied")
    assert result["section"]["status"] == "none found in what was read"


def test_from_linux_6_6_the_bitmap_named_system_cpucaps_is_read_in_place_of_cpu_hwcaps(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    symbols = [("system_cpucaps" if name == "cpu_hwcaps" else name, value) for name, value in kt.record_symbols(kernel)]
    result = run(tmp_path, kernel, ram, symbols=symbols)
    assert address(0x1300) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1
    assert mechanism(result, "alternatives")["capability_records"]["cpu_hwcaps_symbol"] == "system_cpucaps"


def test_an_alternative_whose_capability_is_clear_is_identical_when_ram_is_clean(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    records(ram, kernel, applied=0, hwcaps=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert "alternatives" not in by_mechanism(result)
    assert result["section"]["status"] == "none found in what was read"


def test_an_alternative_whose_capability_is_clear_does_not_explain_its_replacement(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    records(ram, kernel, applied=0, hwcaps=0)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1300)]
    assert row["result"] == "not explained"
    assert row["kind"] == "changed"
    assert "capability 5 is clear in applied_alternatives" in row["mechanism_note"]


def test_an_applied_bit_that_cpu_hwcaps_lacks_is_conditions_disagree(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=0)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1300)]
    assert row["result"] == "not explained (alternatives: conditions disagree)"
    assert mechanism(result, "alternatives")["state"].startswith("conditions disagree")
    assert "alternatives" not in by_mechanism(result)
    assert result["section"]["status"] == "unknown"


def test_alternatives_without_the_applied_bitmap_are_record_unavailable(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    result = run(tmp_path, kernel, ram, symbols=[])
    row = rows_by_address(result)[address(0x1300)]
    assert row["result"] == "not explained (alternatives: record unavailable)"
    assert mechanism(result, "alternatives")["state"].startswith("record unavailable")
    assert result["section"]["status"] == "unknown"


def test_a_capability_beyond_the_bitmap_is_record_unavailable_for_that_entry(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1300, 0x1400, 300, 4, 4)]   # bit 300 is past the 32-byte gap to cpu_hwcaps
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    records(ram, kernel, applied=0, hwcaps=0)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1300)]["result"] == \
        "not explained (alternatives: record unavailable)"


def test_an_alternative_branch_out_of_the_replacement_is_re_encoded_and_explained(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1310, 0x1410, ALT_CAP, 4, 4)]
    kernel.word(0x1410, BL_1410_TO_1100)
    ram = booted(kernel)
    put(ram, 0x1310, BL_1310_TO_1100)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1310) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1


def test_an_alternative_branch_copied_without_re_encoding_is_not_explained(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1310, 0x1410, ALT_CAP, 4, 4)]
    kernel.word(0x1410, BL_1410_TO_1100)
    ram = booted(kernel)
    put(ram, 0x1310, BL_1410_TO_1100)             # the replacement's bytes, not re-encoded
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1310)]
    assert row["result"] == "not explained"
    assert row["kind"] == "changed"
    assert row["predicted_hex"] == struct.pack("<I", BL_1310_TO_1100).hex()


def test_a_branch_to_exactly_the_end_of_the_replacement_is_kept_the_inclusive_bound(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1320, 0x1420, ALT_CAP, 8, 8)]
    kernel.word(0x1420, B_1420_TO_1428)
    kernel.word(0x1424, NOP)
    ram = booted(kernel)
    put(ram, 0x1320, B_1420_TO_1428, NOP)          # kept as compiled: the target counts as inside
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1320) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1   # only the first word differs from the clean NOP


def test_a_branch_to_the_end_of_the_replacement_re_encoded_is_not_explained(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1320, 0x1420, ALT_CAP, 8, 8)]
    kernel.word(0x1420, B_1420_TO_1428)
    kernel.word(0x1424, NOP)
    ram = booted(kernel)
    put(ram, 0x1320, B_1320_TO_1428, NOP)          # what a reader with an exclusive bound would predict
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1320)]["result"] == "not explained"


def test_a_branch_one_word_past_the_replacement_is_re_encoded(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1320, 0x1420, ALT_CAP, 8, 8)]
    kernel.word(0x1420, B_1420_TO_142C)
    kernel.word(0x1424, NOP)
    ram = booted(kernel)
    put(ram, 0x1320, B_1320_TO_142C, NOP)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1320) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1


def test_an_alternative_adrp_is_re_encoded_for_the_original_page(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x0900, 0x1F00, ALT_CAP, 4, 4)]   # original in page 0x0, replacement in page 0x1000
    kernel.word(0x1F00, ADRP_X0_PLUS_1)               # target page 0x2000 from the replacement
    ram = booted(kernel)
    put(ram, 0x0900, ADRP_X0_PLUS_2)                  # the same page 0x2000 from the original
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x0900) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1


def test_alt_cb_patch_nops_writes_nops_and_is_explained(tmp_path):
    kernel = alternative_kernel()
    kernel.functions.append(("alt_cb_patch_nops", 0x1700, 0x10))
    kernel.alts = [(0x1340, 0x1700, ALT_CB_BIT | ALT_CAP, 8, 0)]
    kernel.word(0x1340, MOVZ_X0_1)
    kernel.word(0x1344, MOVZ_X0_1)
    ram = booted(kernel)
    put(ram, 0x1340, NOP, NOP)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1340) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 2
    assert mechanism(result, "alternatives")["callbacks"] == {"alt_cb_patch_nops": 1}


def test_an_applied_callback_that_is_not_modelled_is_named_and_not_explained(tmp_path):
    kernel = alternative_kernel()
    kernel.functions.append(("kvm_patch_vector_branch", 0x1700, 0x10))
    kernel.alts = [(0x1340, 0x1700, ALT_CB_BIT | ALT_CAP, 4, 0)]
    ram = booted(kernel)
    put(ram, 0x1340, MOVZ_X0_1)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1340)]
    assert row["result"] == "not explained (alternatives: callback not modelled)"
    assert "kvm_patch_vector_branch" in row["mechanism_note"]
    assert mechanism(result, "alternatives")["callbacks"] == {"kvm_patch_vector_branch": 1}
    assert result["section"]["status"] == "unknown"


def test_a_callback_whose_capability_is_clear_is_predicted_unchanged(tmp_path):
    kernel = alternative_kernel()
    kernel.functions.append(("kvm_update_va_mask", 0x1700, 0x10))
    kernel.alts = [(0x1340, 0x1700, ALT_CB_BIT | ALT_CAP, 4, 0)]
    ram = booted(kernel)
    records(ram, kernel, applied=0, hwcaps=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert result["section"]["status"] == "none found in what was read"


def test_a_hook_at_an_applied_alternative_site_is_still_a_possible_hook(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    put(ram, 0x1300, B_1300_TO_MODULE)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1300)]
    assert row["result"] == "possible inline hook"
    assert row["hook_target_class"] == "module fakemod"
    assert "alternatives" in row["mechanism_note"]


# ---- jump labels ----

def jump_kernel(compiled_branch: bool = False) -> kt.Kernel:
    kernel = standard(alternative=False, jump=False)
    key = kernel.after + 0xE00
    kernel.jumps = [(0x1504, 0x1520, key | (1 if compiled_branch else 0))]
    if compiled_branch:
        kernel.word(0x1504, B_1504_TO_1520)
    return kernel


def set_key(ram, kernel, value: int) -> None:
    struct.pack_into("<i", ram, kernel.after + 0xE00, value)


def test_an_enabled_jump_label_is_explained(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_1520)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["jump labels"] == 1
    state = mechanism(result, "jump labels")
    assert state["state"].startswith("applied")
    assert state["sites_opposite_to_key"] == 0
    assert result["section"]["status"] == "none found in what was read"


def test_a_disabled_jump_label_compiled_as_a_branch_is_explained(tmp_path):
    kernel = jump_kernel(compiled_branch=True)
    ram = booted(kernel)
    set_key(ram, kernel, 1)              # enabled XOR branch bit 1: the NOP is expected
    put(ram, 0x1504, NOP)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["jump labels"] == 1
    assert mechanism(result, "jump labels")["sites_opposite_to_key"] == 0


def test_a_jump_label_opposite_to_its_key_is_not_explained_and_the_timing_is_noted(tmp_path):
    # Decision of 30 November 2026: a site against its key is not explained, even though a capture is not taken
    # in one instant (tests/test_kernel_textcmp_stage3_rules.py has the row's fields).
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 0)
    put(ram, 0x1504, B_1504_TO_1520)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1504)]["result"] == "not explained (jump label disagrees with its key)"
    state = mechanism(result, "jump labels")
    assert state["sites_opposite_to_key"] == 1
    assert "not taken in one instant" in " ".join(state["notes"])
    assert result["section"]["status"] == "unknown"


def test_a_branch_to_another_target_at_a_jump_label_site_is_not_explained(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, 0x14000008)         # b from 0x1504 to 0x1524, not the entry's target 0x1520
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "not explained"
    assert "jump labels" in row["mechanism_note"]


def test_the_jump_label_note_gives_the_target_and_key_slid_like_the_hook_target(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, 0x14000008)         # b from 0x1504 to 0x1524, not the entry's target 0x1520
    result = run(tmp_path, kernel, ram)
    note = rows_by_address(result)[address(0x1504)]["mechanism_note"]
    assert f"target {address(0x1520)}" in note
    assert f"key {kt.TEXT_VA + kt.SLIDE + kernel.jumps[0][2]:#x}" in note
    assert f"target {0x1520 + kt.TEXT_VA:#x}" not in note


def test_a_plain_changed_word_is_not_blamed_on_mechanisms_that_have_no_site_there(tmp_path):
    kernel = standard()
    ram = booted(kernel)
    put(ram, 0x1200, 0x12345678)         # at no alternative, jump label or other site
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1200)]
    assert row["result"] == "not explained" and row["mechanism_note"] == ""
    reason = result["section"]["reason"]
    assert "1 word is not explained" in reason
    assert "at no site of any mechanism" in reason
    assert "at sites of" not in reason
    assert "alternatives" not in reason.split("unresolved")[0] and "jump labels" not in reason.split("unresolved")[0]


def test_a_changed_word_at_a_jump_label_site_names_only_that_mechanism_in_the_reason(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 0)
    put(ram, 0x1504, B_1504_TO_1520)     # the branch although the key says NOP: against its key
    put(ram, 0x1200, 0x12345678)         # and one plain word
    result = run(tmp_path, kernel, ram)
    reason = result["section"]["reason"]
    assert "1 at no site of any mechanism" in reason
    assert "1 at sites of jump labels" in reason
    assert "alternatives" not in reason


def test_a_jump_table_in_the_capture_that_differs_makes_jump_labels_record_unavailable(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_1520)
    struct.pack_into("<i", ram, kernel.after + 0xA00 + 4, 0x1524 - (kernel.after + 0xA04))   # target moved
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "not explained (jump labels: record unavailable)"
    state = mechanism(result, "jump labels")
    assert state["state"].startswith("record unavailable")
    assert state["entries_only_in_the_capture"] == 1
    assert result["section"]["status"] == "unknown"


def test_a_sorted_jump_table_in_the_capture_still_equals_the_clean_set(tmp_path):
    kernel = jump_kernel()
    key = kernel.after + 0xE00
    kernel.jumps = [(0x1504, 0x1520, key), (0x1104, 0x1120, key)]
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_1520)
    put(ram, 0x1104, 0x14000007)         # b from 0x1104 to 0x1120
    base = kernel.after + 0xA00          # the entries swapped as jump_label_swap does: offsets moved by 16
    struct.pack_into("<iiq", ram, base, 0x1104 - base, 0x1120 - (base + 4), key - (base + 8))
    struct.pack_into("<iiq", ram, base + 16, 0x1504 - (base + 16), 0x1520 - (base + 20), key - (base + 24))
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["jump labels"] == 2


def test_an_unreadable_key_allows_both_words(tmp_path):
    kernel = jump_kernel()
    far_key = 0x9000                     # past the capture's bytes
    kernel.jumps = [(0x1504, 0x1520, far_key)]
    ram = booted(kernel)
    put(ram, 0x1504, B_1504_TO_1520)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert mechanism(result, "jump labels")["keys_unread"] == 1


def test_a_hook_at_a_verified_jump_label_site_is_still_a_possible_hook(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_MODULE)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "possible inline hook"
    assert row["hook_target_class"] == "module fakemod"
    assert "jump labels" in row["mechanism_note"]


# ---- dynamic shadow call stack ----

def scs_kernel(*frames, extra: bytes = b"") -> kt.Kernel:
    kernel = standard(alternative=False, jump=False)
    kernel.eh_frames = [("cie", kt.cie())] + list(frames)
    kernel.eh_extra = extra
    return kernel


# pac_func: PACIASP at 0x1600, AUTIASP at 0x1638. Opcodes: augmentation length 0; advance_loc 4 (0x44);
# negate_ra_state (0x2d) patches 0x1600; advance_loc1 0x38 (0x02 0x38) to 0x163c; negate_ra_state patches 0x1638.
PAC_FUNC_FDE = ("fde", 0x1600, 0x40, bytes([0x00, 0x44, 0x2D, 0x02, 0x38, 0x2D]))


def scs_ram(kernel, push_at=(0x1600,), pop_at=(0x1638,)):
    ram = booted(kernel)
    for offset in push_at:
        put(ram, offset, SCS_PUSH)
    for offset in pop_at:
        put(ram, offset, SCS_POP)
    return ram


def test_dynamic_scs_rewrites_are_explained_when_key_and_registers_agree(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel)
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["dynamic SCS"] == 2
    state = mechanism(result, "dynamic SCS")
    assert state["state"].startswith("applied")
    assert state["sites_predicted"] == 2
    assert result["section"]["status"] == "none found in what was read"


def test_dynamic_scs_with_pointer_authentication_leaves_rewrites_not_explained(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel)
    records(ram, kernel, scs_key=0, isar1=APA_1, isar2=0)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1600)]
    assert row["result"] == "not explained"
    assert row["kind"] == "changed"
    assert mechanism(result, "dynamic SCS")["state"].startswith("not applied")
    assert "dynamic SCS" not in by_mechanism(result)


def test_dynamic_scs_key_and_registers_disagreeing_is_not_explained(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel)
    records(ram, kernel, scs_key=1, isar1=APA_1, isar2=0)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1600)]
    assert row["result"] == "not explained (dynamic SCS: conditions disagree)"
    assert mechanism(result, "dynamic SCS")["state"].startswith("conditions disagree")
    assert result["section"]["status"] == "unknown"


def test_dynamic_scs_without_the_id_registers_is_record_unavailable(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel)
    records(ram, kernel, scs_key=1)
    result = run(tmp_path, kernel, ram, offsets={})
    row = rows_by_address(result)[address(0x1600)]
    assert row["result"] == "not explained (dynamic SCS: record unavailable)"
    assert mechanism(result, "dynamic SCS")["state"].startswith("record unavailable")


def test_dynamic_scs_apa3_in_isar2_counts_as_pointer_authentication(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel)
    records(ram, kernel, scs_key=1, isar1=0, isar2=0x1000)   # APA3 (bits 15:12) = 1
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1600)]["result"] == \
        "not explained (dynamic SCS: conditions disagree)"


def test_the_cie_values_are_reset_for_every_frame(tmp_path):
    # The CIE says no augmentation data and a code alignment factor of 4; the kernel ignores both for FDEs.
    # Body: augmentation length 1, one skipped byte, advance_loc 4 (four bytes, not sixteen), negate_ra_state.
    cie = kt.cie(augmentation=b"", code_alignment=4)
    kernel = standard(alternative=False, jump=False)
    kernel.eh_frames = [("cie", cie), ("fde", 0x1600, 0x40, bytes([0x01, 0x2D, 0x44, 0x2D]))]
    ram = scs_ram(kernel, pop_at=())
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["dynamic SCS"] == 1


def test_an_unhandled_opcode_stops_the_whole_replay(tmp_path):
    # First FDE patches 0x1600, then meets DW_CFA_advance_loc4 (0x04), which the kernel's parser does not handle.
    # The second FDE (invoke_syscall at 0x1100) is never reached, so its rewrite is not explained.
    first = ("fde", 0x1600, 0x40, bytes([0x00, 0x44, 0x2D, 0x04, 0x00, 0x00, 0x00, 0x00]))
    second = ("fde", 0x1100, 0x40, bytes([0x00, 0x44, 0x2D]))
    kernel = scs_kernel(first, second)
    ram = scs_ram(kernel, push_at=(0x1600, 0x1100), pop_at=())
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    rows = rows_by_address(result)
    assert address(0x1600) not in rows
    assert rows[address(0x1100)]["result"] == "not explained"
    state = mechanism(result, "dynamic SCS")
    assert "stopped at frame 2" in state["state"]
    assert "0x04" in state["state"]


def test_advance_loc2_moves_the_location(tmp_path):
    # advance_loc2 0x003c (0x03 0x3c 0x00) from 0x1600 to 0x163c, then negate_ra_state patches 0x1638.
    kernel = scs_kernel(("fde", 0x1600, 0x40, bytes([0x00, 0x03, 0x3C, 0x00, 0x2D])))
    ram = scs_ram(kernel, push_at=())
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["dynamic SCS"] == 1


def test_negate_ra_state_after_a_word_that_is_not_pac_changes_nothing(tmp_path):
    # advance_loc 8 (0x48) to 0x1608: the word at 0x1604 is a NOP, so the kernel leaves it.
    kernel = scs_kernel(("fde", 0x1600, 0x40, bytes([0x00, 0x48, 0x2D])))
    ram = booted(kernel)
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert mechanism(result, "dynamic SCS")["sites_predicted"] == 0


def test_skipped_leb128_operands_keep_the_location(tmp_path):
    # def_cfa (0x0c) with two LEB128 operands, the first two bytes long (0x9f 0x00), then def_cfa_offset (0x0e 0x10),
    # then advance_loc 4 and negate_ra_state: 0x1600 is patched.
    kernel = scs_kernel(("fde", 0x1600, 0x40, bytes([0x00, 0x0C, 0x9F, 0x00, 0x10, 0x0E, 0x10, 0x44, 0x2D])))
    ram = scs_ram(kernel, pop_at=())
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["dynamic SCS"] == 1


def test_a_hook_at_a_dynamic_scs_site_is_still_a_possible_hook(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel, push_at=())
    put(ram, 0x1600, LDR_X17_8, BR_X17, *LITERAL)
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1600)]
    assert row["result"] == "possible inline hook"
    assert row["at_function_start"] == "yes"
    assert "dynamic SCS" in row["mechanism_note"]


def test_a_pac_word_left_in_place_where_the_replay_predicts_scs_is_unpatched(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel, push_at=())            # 0x1600 still PACIASP
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1600)]
    assert row["result"] == "not explained"
    assert row["kind"] == "unpatched"
    assert row["clean_hex"] == struct.pack("<I", PACIASP).hex()


def test_the_autiasp_rewrite_alone_is_explained(tmp_path):
    kernel = scs_kernel(("fde", 0x1600, 0x40, bytes([0x00, 0x7C, 0x2D])))   # advance_loc 0x3c to 0x163c
    ram = scs_ram(kernel, push_at=())
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["dynamic SCS"] == 1
    assert struct.unpack_from("<I", kernel.data, 0x1638)[0] == AUTIASP
