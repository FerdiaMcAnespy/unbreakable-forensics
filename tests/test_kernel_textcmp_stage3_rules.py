"""Stage 3 of the clean-kernel comparison: the rules the first review found untested or wrong.

Every input is synthetic (tests/kernel_text_fixture.py). Expected words are
constants written here, each with the instruction it encodes; the encodings
were checked once with llvm-mc and llvm-objdump, never with the code under
test.
"""

from __future__ import annotations

import struct
import time

import pytest

from unbreakableforensics.kernel import cleanref, jumplabels, textcmp

import kernel_text_fixture as kt
from test_kernel_textcmp import AUTIASP, DSB_ST, MOVZ_X0_1, NOP, PACIASP, SCS_PUSH, address, booted, put, \
    rows_by_address, standard, words
from test_kernel_textcmp_stage3 import ALT_CAP, B_1504_TO_1520, PAC_FUNC_FDE, SCS_POP, alternative_kernel, \
    by_mechanism, jump_kernel, mechanism, records, run, scs_kernel, scs_ram, set_key


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny; see the same fixture in test_kernel_textcmp_stage3.py."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.5)


DISAGREES = "not explained (jump label disagrees with its key)"
BL_1504_TO_1520 = 0x94000007   # bl from 0x1504 to 0x1520: the entry's target, but with link
B_MINUS_128_MIB = 0x16000000   # b .-0x8000000: the farthest backward branch, still in range
LDR_X0_LITERAL = 0x58000040    # ldr x0, .+8 (a PC-relative literal load)
CBZ_1410_TO_1100 = 0xB4FFE780  # cbz x0, from 0x1410 to 0x1100
CBZ_1310_TO_1100 = 0xB4FFEF80  # cbz x0, from 0x1310 to 0x1100
CBZ_PLUS_0X10000 = 0xB4080000  # cbz x0, .+0x10000 (an offset that needs more than 14 bits)
CBZ_PLUS_0X10100 = 0xB4080800  # cbz x0, .+0x10100
BEQ_1410_TO_1100 =0x54FFE780  # b.eq, from 0x1410 to 0x1100
BEQ_1310_TO_1100 = 0x54FFEF80  # b.eq, from 0x1310 to 0x1100
TBZ_1410_TO_1100 = 0x3607E780  # tbz w0, #0, from 0x1410 to 0x1100
TBZ_1310_TO_1100 = 0x3607EF80  # tbz w0, #0, from 0x1310 to 0x1100
API_1 = 0x100                  # ID_AA64ISAR1_EL1 with API (bits 11:8) = 1


def run_with(tmp_path, kernel, ram, change=None, hide=()):
    """As run() in the stage 3 tests, with ``change(clean)`` applied to the loaded reference first."""
    clean = kernel.load(tmp_path)
    if change is not None:
        change(clean)
    profile, reader = kt.capture(kernel, ram, hide=hide, extra_symbols=list(kt.record_symbols(kernel)))
    try:
        return textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()


def failing_read(clean, symbol):
    """Make the reference's read of the table at ``symbol`` raise ValueError, as an ELF read error would."""
    original = clean.read
    at = clean.symbols[symbol]

    def read(va, length):
        if va == at:
            raise ValueError("synthetic read failure")
        return original(va, length)

    clean.read = read


# ---- jump labels: a site against its key is not explained ----

def test_a_branch_where_the_key_says_nop_is_not_explained_with_a_row(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 0)
    put(ram, 0x1504, B_1504_TO_1520)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == DISAGREES
    assert row["kind"] == "changed"
    assert row["symbol"] == "plain_func"
    assert row["ram_hex"] == struct.pack("<I", B_1504_TO_1520).hex()
    assert row["predicted_hex"] == struct.pack("<I", NOP).hex()
    key = kt.TEXT_VA + kt.SLIDE + kernel.after + 0xE00
    assert f"key {key:#x}" in row["mechanism_note"]
    assert "enabled 0" in row["mechanism_note"]
    assert "default bit 0" in row["mechanism_note"]
    assert f"word read {B_1504_TO_1520:#010x}" in row["mechanism_note"]
    assert f"word predicted {NOP:#010x}" in row["mechanism_note"]
    assert mechanism(result, "jump labels")["sites_opposite_to_key"] == 1
    assert words(result)["not_explained_jump_label_disagrees_with_key"] == 1
    assert "jump labels" not in by_mechanism(result)
    assert result["section"]["status"] == "unknown"
    assert "1 at jump label sites that disagree with their key" in result["section"]["summary"]


def test_a_nop_where_the_key_says_branch_is_not_explained_unpatched(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)             # enabled, default bit 0: the branch is expected; the clean NOP is left
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == DISAGREES
    assert row["kind"] == "unpatched"
    assert row["predicted_hex"] == struct.pack("<I", B_1504_TO_1520).hex()
    assert result["section"]["status"] == "unknown"


def test_a_compiled_branch_kept_where_the_key_says_nop_is_not_explained(tmp_path):
    kernel = jump_kernel(compiled_branch=True)
    ram = booted(kernel)
    set_key(ram, kernel, 1)             # enabled XOR default bit 1: the NOP is expected; the compiled branch is left
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == DISAGREES
    assert row["kind"] == "unpatched"
    assert "default bit 1" in row["mechanism_note"]


def test_a_branch_where_the_key_says_branch_is_explained_by_jump_labels(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_1520)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["jump labels"] == 1
    assert words(result)["not_explained_jump_label_disagrees_with_key"] == 0
    assert result["section"]["status"] == "none found in what was read"


def test_a_negative_enabled_value_counts_as_enabled(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, -1)            # static_key_count returns 1 for a negative value
    put(ram, 0x1504, B_1504_TO_1520)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["jump labels"] == 1


def test_a_bl_to_the_entry_target_is_not_an_allowed_word(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, BL_1504_TO_1520)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "not explained"
    assert "jump labels" not in by_mechanism(result)


def test_an_unreadable_jump_table_in_the_capture_is_record_unavailable(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_1520)
    table = kernel.after + 0xA00
    result = run_with(tmp_path, kernel, ram, hide=[(table, table + 16)])
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "not explained (jump labels: record unavailable)"
    assert "could not be read" in mechanism(result, "jump labels")["state"]


def test_the_init_bit_in_the_capture_table_is_ignored(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_1520)
    field = kernel.after + 0xA00 + 8
    struct.pack_into("<q", ram, field, struct.unpack_from("<q", ram, field)[0] | 2)   # jump_entry_set_init
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["jump labels"] == 1


def test_a_branch_128_mib_back_is_in_range(tmp_path):
    kernel = jump_kernel()
    key = kernel.after + 0xE00
    kernel.jumps = [(0x1504, 0x1504 - 0x8000000, key)]
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_MINUS_128_MIB)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["jump labels"] == 1


def test_a_branch_128_mib_forward_is_out_of_range_and_not_predicted(tmp_path):
    kernel = jump_kernel()
    key = kernel.after + 0xE00
    kernel.jumps = [(0x1504, 0x1504 + 0x8000000, key)]
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_MINUS_128_MIB)   # what the offset masked to 26 bits without the range check would give
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "possible inline hook"   # its decoded target is outside kernel text
    assert "cannot encode" in row["mechanism_note"]
    assert mechanism(result, "jump labels")["entries_not_predicted"] == 1


def test_a_misaligned_jump_label_target_is_not_predicted(tmp_path):
    kernel = jump_kernel()
    key = kernel.after + 0xE00
    kernel.jumps = [(0x1504, 0x1522, key)]
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_1520)    # 0x1522 >> 2 lands on 0x1520 once masked
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "not explained (jump labels: record unavailable)"


class _Table:
    """A clean kernel stand-in holding only a jump table of ``count`` entries."""

    def __init__(self, count):
        self.raw = b"".join(struct.pack("<iiq", 0x100000 + 4 * i, 0x200000 + 8 * i, 0x300000 + 16 * (i % 3000))
                            for i in range(count))

    def span(self, first, second):
        return 0x1000000, 0x1000000 + len(self.raw)

    def read(self, va, length):
        return self.raw[:length]


class _ZeroRecords:
    def __init__(self, length):
        self.zero = bytes(length)

    def read(self, va, length):
        return self.zero[:length]

    def s32(self, va):
        return 0


def test_a_large_differing_jump_table_is_counted_quickly():
    clean = _Table(50000)
    started = time.monotonic()
    prediction = jumplabels.predict(clean, 0, 0x10000000, 0, _ZeroRecords(len(clean.raw)))
    seconds = time.monotonic() - started
    assert prediction.state["state"].startswith("record unavailable")
    assert prediction.state["entries_only_in_the_capture"] == 50000
    assert prediction.state["entries_only_in_the_clean_file"] == 50000
    assert seconds < 5.0


def test_an_unreadable_clean_jump_table_is_record_unavailable(tmp_path):
    kernel = jump_kernel()
    ram = booted(kernel)
    set_key(ram, kernel, 1)
    put(ram, 0x1504, B_1504_TO_1520)
    result = run_with(tmp_path, kernel, ram, lambda clean: failing_read(clean, "__start___jump_table"))
    state = mechanism(result, "jump labels")
    assert state["state"].startswith("record unavailable")
    assert "could not be read from the reference" in state["state"]
    assert result["section"]["status"] == "unknown"


# ---- alternatives ----

def test_a_capability_in_cpu_hwcaps_but_clear_in_applied_alternatives_is_not_applied(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    records(ram, kernel, applied=0, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1300)]
    assert row["result"] == "not explained"
    assert "capability 5 is clear in applied_alternatives" in row["mechanism_note"]


def test_a_literal_load_in_a_replacement_is_record_unavailable(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1310, 0x1410, ALT_CAP, 4, 4)]
    kernel.word(0x1410, LDR_X0_LITERAL)
    ram = booted(kernel)
    put(ram, 0x1310, LDR_X0_LITERAL)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1310)]["result"] == "not explained (alternatives: record unavailable)"


def test_two_overlapping_applied_sites_are_record_unavailable(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1300, 0x1400, ALT_CAP, 8, 8), (0x1304, 0x1440, ALT_CAP, 4, 4)]
    kernel.word(0x1404, MOVZ_X0_1)
    kernel.word(0x1440, MOVZ_X0_1)
    ram = booted(kernel)
    put(ram, 0x1304, MOVZ_X0_1)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1304)]["result"] == "not explained (alternatives: record unavailable)"


def test_a_site_inside_an_earlier_longer_site_is_overlapping_even_when_not_adjacent(tmp_path):
    # A = [0x1300, 0x1310), B = [0x1304, 0x1308), C = [0x130c, 0x1310): C overlaps A, not B.
    kernel = alternative_kernel()
    kernel.alts = [(0x1300, 0x1400, ALT_CAP, 16, 16), (0x1304, 0x1440, ALT_CAP, 4, 4),
                   (0x130C, 0x1444, ALT_CAP, 4, 4)]
    kernel.word(0x1444, DSB_ST)
    ram = booted(kernel)
    put(ram, 0x130C, DSB_ST)            # C's replacement
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x130C)]["result"] == "not explained (alternatives: record unavailable)"


def test_a_cbz_out_of_the_replacement_is_re_encoded(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1310, 0x1410, ALT_CAP, 4, 4)]
    kernel.word(0x1410, CBZ_1410_TO_1100)
    ram = booted(kernel)
    put(ram, 0x1310, CBZ_1310_TO_1100)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1310) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1


def test_a_cbz_beyond_32_kib_keeps_all_19_bits_of_its_offset(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1310, 0x1410, ALT_CAP, 4, 4)]
    kernel.word(0x1410, CBZ_PLUS_0X10000)
    ram = booted(kernel)
    put(ram, 0x1310, CBZ_PLUS_0X10100)  # the same target, 0x11410, from the original site
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1310) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1


def test_a_b_cond_out_of_the_replacement_is_re_encoded(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1310, 0x1410, ALT_CAP, 4, 4)]
    kernel.word(0x1410, BEQ_1410_TO_1100)
    ram = booted(kernel)
    put(ram, 0x1310, BEQ_1310_TO_1100)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1310) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1


def test_a_tbz_out_of_the_replacement_is_re_encoded(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1310, 0x1410, ALT_CAP, 4, 4)]
    kernel.word(0x1410, TBZ_1410_TO_1100)
    ram = booted(kernel)
    put(ram, 0x1310, TBZ_1310_TO_1100)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1310) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1


def test_bytes_after_the_bitmap_do_not_make_the_conditions_disagree(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    # a neighbouring variable with no kallsyms name of its own, inside the gap to cpu_hwcaps
    struct.pack_into("<Q", ram, kt.record_offset(kernel, "applied_alternatives") + 0x10, 0xDEADBEEF)
    result = run(tmp_path, kernel, ram)
    state = mechanism(result, "alternatives")
    assert state["state"].startswith("applied")
    assert "highest capability number in __alt_instructions (5)" in state["basis"]
    assert address(0x1300) not in rows_by_address(result)


def test_a_disagreeing_bit_up_to_the_highest_capability_is_still_found(tmp_path):
    kernel = alternative_kernel()
    kernel.alts = [(0x1300, 0x1400, ALT_CAP, 4, 4), (0x1340, 0x1400, 9, 4, 4)]
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    records(ram, kernel, applied=(1 << ALT_CAP) | (1 << 9), hwcaps=1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert mechanism(result, "alternatives")["state"].startswith("conditions disagree")
    assert "9" in mechanism(result, "alternatives")["state"]


def test_an_unreadable_clean_alternatives_table_is_record_unavailable(tmp_path):
    kernel = alternative_kernel()
    ram = booted(kernel)
    put(ram, 0x1300, DSB_ST)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP)
    result = run_with(tmp_path, kernel, ram, lambda clean: failing_read(clean, "__alt_instructions"))
    state = mechanism(result, "alternatives")
    assert state["state"].startswith("record unavailable")
    assert "could not be read from the reference" in state["state"]
    assert result["section"]["status"] == "unknown"


# ---- the order: relocation, then dynamic SCS, then alternatives ----

def test_an_alternative_copies_its_replacement_after_the_dynamic_scs_rewrite(tmp_path):
    # The replacement is the PACIASP at 0x1600, which the SCS replay rewrites first; the alternative then copies
    # the rewritten word (the SCS push) to 0x1300, reading it from the model, not from the clean file.
    kernel = scs_kernel(PAC_FUNC_FDE)
    kernel.alts = [(0x1300, 0x1600, ALT_CAP, 4, 4)]
    ram = scs_ram(kernel)
    put(ram, 0x1300, SCS_PUSH)
    records(ram, kernel, applied=1 << ALT_CAP, hwcaps=1 << ALT_CAP, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["alternatives"] == 1
    assert by_mechanism(result)["dynamic SCS"] == 2


# ---- dynamic shadow call stack ----

def test_the_api_field_counts_as_pointer_authentication(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel)
    records(ram, kernel, scs_key=1, isar1=API_1, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1600)]["result"] == "not explained (dynamic SCS: conditions disagree)"


def test_an_augmentation_length_with_bit_7_set_stops_the_replay(tmp_path):
    # Body: augmentation length 0x80 (bit 7 set), then what would patch 0x1600 if the parser went on.
    kernel = scs_kernel(("fde", 0x1600, 0x40, bytes([0x80, 0x44, 0x2D])))
    ram = scs_ram(kernel, pop_at=())
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1600)]["result"] == "not explained"
    assert "bit 7 set" in mechanism(result, "dynamic SCS")["state"]


def test_the_fde_budget_is_its_size_less_twelve(tmp_path):
    # Body: augmentation length 0, advance_loc 4, two DW_CFA_nop. The four bytes after the frame hold a
    # negate_ra_state that a budget four bytes larger would read; the walk then ends (4 or fewer bytes remain).
    kernel = scs_kernel(("fde", 0x1600, 0x40, bytes([0x00, 0x44, 0x00, 0x00])), extra=bytes([0x2D, 0, 0, 0]))
    ram = scs_ram(kernel, pop_at=())
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1600)]["result"] == "not explained"
    assert mechanism(result, "dynamic SCS")["sites_predicted"] == 0


def test_a_frame_of_size_0xffffffff_ends_the_walk(tmp_path):
    # After pac_func's FDE, a frame of size 0xffffffff whose body would patch invoke_syscall (0x1100).
    kernel = scs_kernel(PAC_FUNC_FDE)
    extra_start = kernel.after + kt.EH_FRAME + len(kt.cie()) + 24   # pac_func's FDE is 24 bytes
    at = extra_start + 8                 # the initial_loc field of the extra frame
    frame = struct.pack("<IIiI", 0xFFFFFFFF, 1, 0x1100 - at, 0x40) + bytes([0x00, 0x44, 0x2D, 0x00])
    kernel.eh_extra = frame
    ram = scs_ram(kernel, push_at=(0x1600, 0x1100))
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    rows = rows_by_address(result)
    assert address(0x1600) not in rows
    assert rows[address(0x1100)]["result"] == "not explained"
    assert "0xffffffff" in mechanism(result, "dynamic SCS")["basis"]


def test_dw_cfa_offset_skips_its_multi_byte_leb128(tmp_path):
    # DW_CFA_offset r30 (0x9e) with the two-byte LEB128 0x81 0x01, then advance_loc 4, negate_ra_state.
    kernel = scs_kernel(("fde", 0x1600, 0x40, bytes([0x00, 0x9E, 0x81, 0x01, 0x44, 0x2D])))
    ram = scs_ram(kernel, pop_at=())
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    assert result["rows"] == []
    assert by_mechanism(result)["dynamic SCS"] == 1


def test_a_replay_that_reads_past_the_reference_is_record_unavailable(tmp_path):
    # The last FDE ends with DW_CFA_offset (0x80) whose LEB128 runs on through bytes with bit 7 set past the
    # 256 bytes after __eh_frame_end that the replay is given.
    kernel = scs_kernel(PAC_FUNC_FDE, ("fde", 0x1100, 0x40, bytes([0x00, 0x00, 0x00, 0x80])))
    end = kernel.after + kt.EH_FRAME + len(kernel.eh_frame_bytes())
    kernel.data[end:kernel.after + kt.RECORD_BASE] = b"\xff" * (kernel.after + kt.RECORD_BASE - end)
    ram = scs_ram(kernel)
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    state = mechanism(result, "dynamic SCS")
    assert state["state"].startswith("record unavailable")
    assert "read past" in state["state"]
    assert rows_by_address(result)[address(0x1600)]["result"] == "not explained (dynamic SCS: record unavailable)"


def test_an_unreadable_clean_eh_frame_is_record_unavailable(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel)
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run_with(tmp_path, kernel, ram, lambda clean: failing_read(clean, "__eh_frame_start"))
    state = mechanism(result, "dynamic SCS")
    assert state["state"].startswith("record unavailable")
    assert "could not be read from the reference" in state["state"]
    assert rows_by_address(result)[address(0x1600)]["result"] == "not explained (dynamic SCS: record unavailable)"


def test_the_fixture_words_used_here_are_the_compiled_ones():
    kernel = standard()
    assert struct.unpack_from("<I", kernel.data, 0x1600)[0] == PACIASP
    assert struct.unpack_from("<I", kernel.data, 0x1638)[0] == AUTIASP
    assert SCS_POP == 0xF85F8E5E
