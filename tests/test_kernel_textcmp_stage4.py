"""Stage 4 of the clean-kernel comparison: kprobes, ftrace, alternative callbacks, hypervisor relocations,
.rodata.text and the image head.

Every input is synthetic (tests/kernel_text_fixture.py). Expected words are
constants written here, each with the instruction it encodes (checked against
llvm-mc 18); none is made by the code under test.
"""

from __future__ import annotations

import struct

import pytest

from unbreakableforensics.kernel import cleanref, textcmp

import kernel_text_fixture as kt
from test_kernel_textcmp import (BR_X17, LDR_X17_8, MOVZ_X0_1, NOP, PACIASP, SCS_PUSH, address, booted, put,
                                 rows_by_address, standard)


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the minimum count and share of agreeing names are lowered here.

    The capture names about twenty records that the clean System.map does not (as kallsyms names static data that
    a System.map of a real build would list too); with about twenty-five shared names that is below the 90% share.
    On a real kernel twenty names out of tens of thousands would not matter.
    """
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.3)


BRK_4 = 0xD4200080            # brk #4 (KPROBES_BRK_IMM)
MOV_X9_X30 = 0xAA1E03E9       # mov x9, x30 (ftrace_init_nop)
BL_100C_TO_1900 = 0x9400023D  # bl from 0x100c to 0x1900 (ftrace_caller)
BL_100C_TO_1910 = 0x94000241  # bl from 0x100c to 0x1910 (ftrace_regs_caller)
MOV_X3_32 = 0xD2800403        # mov x3, #32 (the BHB loop count as compiled)
MOV_X3_24 = 0xD2800303        # mov x3, #24
MOV_W0_WA1 = 0x320183E0       # mov w0, #0x80008000 (ARM_SMCCC_ARCH_WORKAROUND_1)
MOV_W0_WA3 = 0x32013BE0       # mov w0, #0x80003fff (ARM_SMCCC_ARCH_WORKAROUND_3)
MOV_W1_WA3 = 0x32013BE1       # mov w1, #0x80003fff
HVC_0 = 0xD4000002            # hvc #0
SMC_0 = 0xD4000003            # smc #0 (insn.h line 408)
B_PLUS_8 = 0x14000002         # b .+8
CLEARBHB = 0xD50322DF         # clrbhb (hint #22)
ISB = 0xD5033FDF              # isb
MOVZ_X1_0 = 0xD2800001        # mov x1, #0
MOVK_X1_0_16 = 0xF2A00001     # movk x1, #0, lsl #16
MOVK_X1_0_32 = 0xF2C00001     # movk x1, #0, lsl #32
MOVK_X1_0_48 = 0xF2E00001     # movk x1, #0, lsl #48
MOVK_X1_7000_16 = 0xF2AE0001  # movk x1, #0x7000, lsl #16
MOVK_X1_FFBF_32 = 0xF2DFF7E1  # movk x1, #0xffbf, lsl #32
MOVK_X1_FFFF_48 = 0xF2FFFFE1  # movk x1, #0xffff, lsl #48
MOVZ_X2_0 = 0xD2800002        # mov x2, #0
MOVZ_X2_C004 = 0xD2980082     # mov x2, #0xc004
MOVK_X2_8444_16 = 0xF2B08882  # movk x2, #0x8444, lsl #16
MOVK_X2_0_16 = 0xF2A00002     # movk x2, #0, lsl #16
MOVK_X2_0_32 = 0xF2C00002     # movk x2, #0, lsl #32
MOVK_X2_0_48 = 0xF2E00002     # movk x2, #0, lsl #48
KIMAGE_VOFFSET = 0xFFFFFFBF70000000
CTR_EL0 = 0x8444C004
LITERAL = (0x06000040, 0xFFFFFFC0)   # the 64-bit literal 0xffffffc006000040, inside fakemod

ALT_CAP = 5
ALT_CB_BIT = 0x8000
CALLBACK_AT = 0x1700          # where the fixture puts the callback function
OFFSETS = {**kt.CPUINFO_OFFSETS, **kt.STAGE4_OFFSETS}
ALT_RECORDS = {"applied_alternatives", "cpu_hwcaps"}


def run(tmp_path, kernel, ram, names=None, extra=(), offsets=None, sizes=None, alt_records=True):
    """Compare with the stage 4 records (all, or only ``names``) and the alternatives bitmaps named."""
    clean = kernel.load(tmp_path)
    symbols = list(kt.record_symbols(kernel, names=ALT_RECORDS)) if alt_records else []
    symbols += list(kt.stage4_symbols(kernel, names)) + list(extra)
    profile, reader = kt.capture(kernel, ram, extra_symbols=symbols, offsets=OFFSETS if offsets is None else offsets,
                                 sizes=kt.STAGE4_SIZES if sizes is None else sizes)
    try:
        return textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()


def bitmaps(ram, kernel, applied=0, hwcaps=None):
    struct.pack_into("<QQ", ram, kt.record_offset(kernel, "applied_alternatives"), applied, 0)
    struct.pack_into("<QQ", ram, kt.record_offset(kernel, "cpu_hwcaps"), applied if hwcaps is None else hwcaps, 0)


def record(ram, kernel, name, value, size=8):
    ram[kt.stage4_offset(kernel, name):kt.stage4_offset(kernel, name) + size] = value.to_bytes(size, "little")


def mechanism(result, name):
    return result["document"]["mechanisms"][name]


def by_mechanism(result):
    return result["document"]["regions"][0]["explained_by_mechanism"]


def status(result):
    return result["section"]["status"]


# ---- kprobes ----

SIMULATE_AT = 0x1780          # where kprobe_kernel puts simulate_b_bl
GOLDEN_RATIO_64 = 0x61C8864680B583EB   # include/linux/hash.h line 39 (v6.1)


def kprobe_kernel():
    kernel = standard(alternative=False, jump=False)
    kernel.functions.append(("simulate_b_bl", SIMULATE_AT, 0x10))
    return kernel


def bucket_of(va):
    """hash_ptr(va, 6) on a 64-bit kernel: va * GOLDEN_RATIO_64 >> 58, modulo 2 ** 64."""
    return (va * GOLDEN_RATIO_64 % (1 << 64)) >> 58


def kprobe(ram, kernel, site, opcode, flags=0, bucket=None, slot=0, next_node=0, ainsn=None):
    """Write a struct kprobe at HEAP + 0x80 * slot (hlist at 0, addr 0x28, opcode 0x48, flags 0x58, ainsn.api
    insn, pstate_cc, handler and restore at 0x60 to 0x78) and link it as the first node of kprobe_table[bucket]
    (by default the bucket hash_ptr gives). ``ainsn`` is (insn, pstate_cc, handler, restore); by default a
    simulated instruction with simulate_b_bl as its handler."""
    node = kt.heap_offset(kernel, 0x80 * slot)
    struct.pack_into("<Q", ram, node, next_node)
    struct.pack_into("<Q", ram, node + 0x28, kt.capture_va(site))
    struct.pack_into("<I", ram, node + 0x48, opcode)
    struct.pack_into("<I", ram, node + 0x58, flags)
    if ainsn is None:
        ainsn = (0, 0, kt.capture_va(SIMULATE_AT), 0)
    struct.pack_into("<QQQQ", ram, node + 0x60, *ainsn)
    if bucket is None:
        bucket = bucket_of(kt.capture_va(site))
    struct.pack_into("<Q", ram, kt.stage4_offset(kernel, "kprobe_table") + 8 * bucket, kt.capture_va(node))
    return kt.capture_va(node)


def test_an_armed_kprobe_whose_saved_opcode_is_the_clean_word_is_explained(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, NOP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1604) not in rows_by_address(result)
    assert by_mechanism(result)["kprobes"] == 1
    state = mechanism(result, "kprobes")
    assert state["state"] == "applied"
    assert state["sites_armed"] == 1
    assert state["kprobes"][0]["symbol"] == "pac_func+0x4"
    assert "hook tables check" in " ".join(state["notes"])
    assert status(result) == "none found in what was read"


def test_a_kprobe_whose_saved_opcode_is_not_the_clean_word_is_not_explained(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, MOVZ_X0_1)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1604)]
    assert row["result"] == "not explained (kprobes: conditions disagree)"
    assert "saved instruction 0xd2800020 is not the clean kernel's 0xd503201f" in row["mechanism_note"]
    assert "hook tables check" in row["mechanism_note"]
    assert "kprobes" not in by_mechanism(result)
    assert status(result) == "unknown"


def test_a_kprobe_saved_opcode_is_checked_against_the_word_after_dynamic_scs(tmp_path):
    # The kernel saves the word it finds at registration, after the SCS rewrite: SCS_PUSH, not the clean PACIASP.
    kernel = kprobe_kernel()
    kernel.eh_frames = [("cie", kt.cie()), ("fde", 0x1600, 0x40, bytes([0x00, 0x44, 0x2D]))]
    ram = booted(kernel)
    put(ram, 0x1600, BRK_4)
    kprobe(ram, kernel, 0x1600, SCS_PUSH)
    struct.pack_into("<i", ram, kt.record_offset(kernel, "dynamic_scs_enabled"), 1)
    names = ALT_RECORDS | {"dynamic_scs_enabled", "boot_cpu_data"}
    clean = kernel.load(tmp_path)
    symbols = list(kt.record_symbols(kernel, names=names)) + list(kt.stage4_symbols(kernel))
    profile, reader = kt.capture(kernel, ram, extra_symbols=symbols, offsets=OFFSETS, sizes=kt.STAGE4_SIZES)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    assert address(0x1600) not in rows_by_address(result)
    assert by_mechanism(result)["kprobes"] == 1
    assert mechanism(result, "kprobes")["kprobes"][0]["saved_opcode"] == "0xf800865e"


def test_a_kprobe_saved_as_the_clean_pac_word_where_scs_rewrote_it_is_not_explained(tmp_path):
    kernel = kprobe_kernel()
    kernel.eh_frames = [("cie", kt.cie()), ("fde", 0x1600, 0x40, bytes([0x00, 0x44, 0x2D]))]
    ram = booted(kernel)
    put(ram, 0x1600, BRK_4)
    kprobe(ram, kernel, 0x1600, PACIASP)
    struct.pack_into("<i", ram, kt.record_offset(kernel, "dynamic_scs_enabled"), 1)
    names = ALT_RECORDS | {"dynamic_scs_enabled", "boot_cpu_data"}
    clean = kernel.load(tmp_path)
    symbols = list(kt.record_symbols(kernel, names=names)) + list(kt.stage4_symbols(kernel))
    profile, reader = kt.capture(kernel, ram, extra_symbols=symbols, offsets=OFFSETS, sizes=kt.STAGE4_SIZES)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    assert rows_by_address(result)[address(0x1600)]["result"] == "not explained (kprobes: conditions disagree)"


def test_a_disabled_kprobe_with_its_breakpoint_in_place_is_conditions_disagree(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, NOP, flags=2)          # KPROBE_FLAG_DISABLED
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1604)]
    assert row["result"] == "not explained (kprobes: conditions disagree)"
    assert "BRK #4 in place but the probe is disarmed" in row["mechanism_note"]


def test_a_gone_kprobe_with_its_breakpoint_in_place_is_conditions_disagree(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, NOP, flags=1)          # KPROBE_FLAG_GONE
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1604)]["result"] == "not explained (kprobes: conditions disagree)"


def test_an_ftrace_kprobe_with_a_breakpoint_is_conditions_disagree(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, NOP, flags=8)          # KPROBE_FLAG_FTRACE: no breakpoint is written
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1604)]["result"] == "not explained (kprobes: conditions disagree)"


def test_all_kprobes_disarmed_makes_a_breakpoint_conditions_disagree(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, NOP)
    record(ram, kernel, "kprobes_all_disarmed", 1, 1)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1604)]
    assert row["result"] == "not explained (kprobes: conditions disagree)"
    assert "kprobes_all_disarmed is set" in row["mechanism_note"]


def test_an_armed_kprobe_with_its_saved_instruction_in_place_is_unpatched_and_disagrees(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    kprobe(ram, kernel, 0x1604, NOP)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1604)]
    assert row["kind"] == "unpatched"
    assert row["result"] == "not explained (kprobes: conditions disagree)"
    assert "armed" in row["mechanism_note"]


def test_a_kprobe_whose_armed_state_cannot_be_read_is_record_unavailable(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, NOP)
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"kprobes_all_disarmed"}
    result = run(tmp_path, kernel, ram, names=names)
    row = rows_by_address(result)[address(0x1604)]
    assert row["result"] == "not explained (kprobes: record unavailable)"
    assert "kprobes_all_disarmed is not among the capture's symbols" in row["mechanism_note"]


def test_a_breakpoint_with_no_probe_in_a_fully_read_table_is_plainly_not_explained(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1608, BRK_4)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1608)]
    assert row["result"] == "not explained"
    assert "with no probe at its address in kprobe_table, which was read in full" in row["mechanism_note"]
    assert mechanism(result, "kprobes")["state"] == "applied"


def test_a_breakpoint_with_part_of_the_table_unreadable_is_record_unavailable(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1608, BRK_4)
    struct.pack_into("<Q", ram, kt.stage4_offset(kernel, "kprobe_table") + 8 * 9, 0xFFFFFF8000001000)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1608)]
    assert row["result"] == "not explained (kprobes: record unavailable)"
    assert mechanism(result, "kprobes")["state"].startswith("record unavailable (part of kprobe_table")


def test_a_breakpoint_with_kprobe_table_only_in_the_reference_is_record_unavailable(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1608, BRK_4)
    clean = kernel.load(tmp_path)
    clean.symbols["kprobe_table"] = kt.TEXT_VA + kernel.after + kt.STAGE4_BASE   # as a System.map would list it
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"kprobe_table"}
    symbols = list(kt.record_symbols(kernel, names=ALT_RECORDS)) + list(kt.stage4_symbols(kernel, names))
    profile, reader = kt.capture(kernel, ram, extra_symbols=symbols, offsets=OFFSETS, sizes=kt.STAGE4_SIZES)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    row = rows_by_address(result)[address(0x1608)]
    assert row["result"] == "not explained (kprobes: record unavailable)"
    assert "kprobe_table is not among the capture's symbols" in row["mechanism_note"]


def test_kprobes_are_not_built_without_a_kprobes_text_symbol_anywhere_and_a_breakpoint_is_not_explained(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1608, BRK_4)
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"kprobe_table", "register_kprobe"}
    result = run(tmp_path, kernel, ram, names=names)
    row = rows_by_address(result)[address(0x1608)]
    assert row["result"] == "not explained"
    assert "a kernel built without kprobes" in row["mechanism_note"]
    assert mechanism(result, "kprobes")["state"].startswith("not built")


def test_a_repeated_kprobe_node_stops_the_walk_as_record_unavailable(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    node = kprobe(ram, kernel, 0x1604, NOP)
    struct.pack_into("<Q", ram, kt.heap_offset(kernel, 0), node)     # the node points to itself
    result = run(tmp_path, kernel, ram)
    assert mechanism(result, "kprobes")["state"].startswith("record unavailable")
    assert "repeats the node" in mechanism(result, "kprobes")["state"]


def test_a_second_kprobe_in_the_same_list_is_read(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    put(ram, 0x1608, BRK_4)
    second = kprobe(ram, kernel, 0x1608, NOP, slot=1)
    kprobe(ram, kernel, 0x1604, NOP, slot=0, next_node=second)
    result = run(tmp_path, kernel, ram)
    assert by_mechanism(result)["kprobes"] == 2
    assert mechanism(result, "kprobes")["kprobes_read"] == 2


def test_a_hook_at_a_kprobe_site_is_a_possible_inline_hook(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, LDR_X17_8, BR_X17, *LITERAL)
    kprobe(ram, kernel, 0x1604, NOP)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1604)]
    assert row["result"] == "possible inline hook"
    assert row["hook_target_class"] == "module fakemod"
    assert "kprobes" in row["mechanism_note"]
    assert status(result) == "found an indicator"


def test_a_kprobe_at_a_jump_label_site_is_conditions_disagree(tmp_path):
    kernel = standard(alternative=False)
    ram = booted(kernel)
    put(ram, 0x1504, BRK_4)
    kprobe(ram, kernel, 0x1504, NOP)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1504)]
    assert row["result"] == "not explained (kprobes: conditions disagree)"
    assert "jump label site" in row["mechanism_note"]


def test_a_kprobe_is_found_from_its_hlist_node_by_the_btf_offset(tmp_path):
    # struct kprobe with its hlist 0x10 bytes in: the list links point at the hlist, not at the struct.
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    probe = kt.heap_offset(kernel, 0)
    struct.pack_into("<Q", ram, probe + 0x10, 0)
    struct.pack_into("<Q", ram, probe + 0x28, kt.capture_va(0x1604))
    struct.pack_into("<I", ram, probe + 0x48, NOP)
    struct.pack_into("<I", ram, probe + 0x58, 0)
    struct.pack_into("<QQQQ", ram, probe + 0x60, 0, 0, kt.capture_va(SIMULATE_AT), 0)
    struct.pack_into("<Q", ram, kt.stage4_offset(kernel, "kprobe_table") + 8 * bucket_of(kt.capture_va(0x1604)),
                     kt.capture_va(probe + 0x10))
    offsets = dict(OFFSETS)
    offsets[("kprobe", "hlist")] = 0x10
    result = run(tmp_path, kernel, ram, offsets=offsets)
    assert by_mechanism(result)["kprobes"] == 1


def test_two_kprobe_records_at_one_address_are_conditions_disagree(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1604, BRK_4)
    second = kprobe(ram, kernel, 0x1604, NOP, slot=1)
    kprobe(ram, kernel, 0x1604, NOP, slot=0, next_node=second)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1604)]["result"] == "not explained (kprobes: conditions disagree)"


# ---- ftrace ----

def ftrace_kernel():
    kernel = standard(alternative=False, jump=False)
    kernel.mcount = [0x1008, 0]                     # one site (first NOP at 0x1008) and a padding entry
    kernel.extra_symbols = [("ftrace_caller", 0x1900), ("ftrace_regs_caller", 0x1910)]
    return kernel


def ftrace_records(ram, kernel, first, flags):
    """ftrace_pages_start -> one ftrace_page at HEAP + 0x100 with one dyn_ftrace at HEAP + 0x200."""
    page = kt.heap_offset(kernel, 0x100)
    recs = kt.heap_offset(kernel, 0x200)
    struct.pack_into("<Q", ram, kt.stage4_offset(kernel, "ftrace_pages_start"), kt.capture_va(page))
    struct.pack_into("<QQI", ram, page, 0, kt.capture_va(recs), 1)
    struct.pack_into("<QQ", ram, recs, kt.capture_va(first + 4), flags)


def test_ftrace_is_not_built_without_its_symbols_and_explains_nothing(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    result = run(tmp_path, kernel, ram)
    assert mechanism(result, "ftrace")["state"].startswith("not built")
    assert rows_by_address(result)[address(0x1008)]["result"] == "not explained"


def test_a_disabled_ftrace_record_explains_the_mov_and_keeps_the_nop(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 0)
    result = run(tmp_path, kernel, ram)
    assert address(0x1008) not in rows_by_address(result)
    assert by_mechanism(result)["ftrace"] == 1
    assert mechanism(result, "ftrace")["state"] == "applied"
    assert status(result) == "none found in what was read"


def test_an_enabled_ftrace_record_explains_the_bl_to_ftrace_caller(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30, BL_100C_TO_1900)
    ftrace_records(ram, kernel, 0x1008, 1 << 31)
    result = run(tmp_path, kernel, ram)
    assert address(0x1008) not in rows_by_address(result)
    assert by_mechanism(result)["ftrace"] == 2
    assert mechanism(result, "ftrace")["records_enabled"] == 1


def test_an_enabled_ftrace_record_with_regs_explains_the_bl_to_ftrace_regs_caller(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30, BL_100C_TO_1910)
    ftrace_records(ram, kernel, 0x1008, (1 << 31) | (1 << 29))
    result = run(tmp_path, kernel, ram)
    assert by_mechanism(result)["ftrace"] == 2


def test_an_enabled_record_calling_the_other_ftrace_entry_is_conditions_disagree(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30, BL_100C_TO_1910)
    ftrace_records(ram, kernel, 0x1008, 1 << 31)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x100C)]["result"] == "not explained (ftrace: conditions disagree)"


def test_a_disabled_ftrace_record_with_its_call_in_place_is_conditions_disagree(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30, BL_100C_TO_1900)
    ftrace_records(ram, kernel, 0x1008, 0)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x100C)]
    assert row["result"] == "not explained (ftrace: conditions disagree)"
    assert "not enabled but the call is in place" in row["mechanism_note"]


def test_an_enabled_ftrace_record_without_its_call_is_unpatched(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 1 << 31)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x100C)]
    assert row["kind"] == "unpatched"
    assert row["result"] == "not explained (ftrace: conditions disagree)"


def test_ftrace_records_that_differ_from_mcount_loc_are_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1010, 0)          # a record the clean __mcount_loc does not have
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1008)]
    assert row["result"] == "not explained (ftrace: record unavailable)"
    assert "1 only in the capture, 1 only in the clean file" in mechanism(result, "ftrace")["state"]


def test_an_mcount_entry_is_read_through_its_rela_addend(tmp_path):
    # Linked with --no-apply-dynamic-relocs, the place holds 0 and the RELA addend holds the site.
    kernel = ftrace_kernel()
    kernel.mcount = [0]
    kernel.rela = kernel.rela + [(kernel.after + kt.MCOUNT, kt.R_AARCH64_RELATIVE, kt.TEXT_VA + 0x1008)]
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 0)
    result = run(tmp_path, kernel, ram)
    assert by_mechanism(result)["ftrace"] == 1


def test_ftrace_without_its_page_list_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"ftrace_pages_start"}
    result = run(tmp_path, kernel, ram, names=names)
    assert rows_by_address(result)[address(0x1008)]["result"] == "not explained (ftrace: record unavailable)"


def test_ftrace_without_ftrace_regs_caller_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    kernel.extra_symbols = [("ftrace_caller", 0x1900)]
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 0)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1008)]["result"] == "not explained (ftrace: record unavailable)"


def test_a_disabled_flag_on_an_ftrace_record_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 1 << 25)    # FTRACE_FL_DISABLED
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1008)]["result"] == "not explained (ftrace: record unavailable)"


def test_an_ftrace_site_whose_clean_words_are_not_two_nops_is_conditions_disagree(tmp_path):
    kernel = ftrace_kernel()
    kernel.mcount = [0x1000]                        # PACIASP then NOP in the clean file: not an ftrace entry
    ram = booted(kernel)
    put(ram, 0x1000, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1000, 0)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1000)]
    assert row["result"] == "not explained (ftrace: conditions disagree)"
    assert "not the two NOPs of an ftrace entry" in row["mechanism_note"]


# ---- alternative callbacks ----

def callback_kernel(name, site, n_words, words=()):
    kernel = standard(alternative=False, jump=False)
    kernel.functions.append((name, CALLBACK_AT, 0x10))
    kernel.alts = [(site, CALLBACK_AT, ALT_CB_BIT | ALT_CAP, 4 * n_words, 0)]
    for i, word in enumerate(words):
        kernel.word(site + 4 * i, word)
    return kernel


def callback_run(tmp_path, kernel, ram, **values):
    bitmaps(ram, kernel, 1 << ALT_CAP)
    for name, value in values.items():
        size = {"max_bhb_k": 1, "smccc_version": 4, "smccc_conduit": 4, "kasan_flag_enabled": 4}.get(name, 8)
        target = "spectre_bhb_loop_affected.max_bhb_k" if name == "max_bhb_k" else name
        record(ram, kernel, target, value, size)
    return run(tmp_path, kernel, ram)


def test_bhb_loop_mitigation_enable_with_bhb_loop_set_is_explained(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_loop_mitigation_enable", 0x1340, 1, [B_PLUS_8])
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=1)
    assert address(0x1340) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1


def test_bhb_loop_mitigation_enable_with_bhb_loop_clear_does_not_explain_a_nop(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_loop_mitigation_enable", 0x1340, 1, [B_PLUS_8])
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=2)
    row = rows_by_address(result)[address(0x1340)]
    assert row["result"] == "not explained"
    assert "BHB_LOOP clear, so unchanged" in row["mechanism_note"]


def test_bhb_fw_mitigation_enabled_with_bhb_fw_set_is_explained(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_fw_mitigation_enabled", 0x1340, 1, [B_PLUS_8])
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=2)
    assert address(0x1340) not in rows_by_address(result)


def test_bhb_fw_mitigation_enabled_with_only_bhb_loop_set_does_not_explain_a_nop(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_fw_mitigation_enabled", 0x1340, 1, [B_PLUS_8])
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=1)
    assert rows_by_address(result)[address(0x1340)]["result"] == "not explained"


def test_bhb_callback_without_system_bhb_mitigations_is_record_unavailable(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_loop_mitigation_enable", 0x1340, 1, [B_PLUS_8])
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"system_bhb_mitigations"}
    result = run(tmp_path, kernel, ram, names=names)
    row = rows_by_address(result)[address(0x1340)]
    assert row["result"] == "not explained (alternatives: record unavailable)"
    assert "system_bhb_mitigations is not among the capture's symbols" in row["mechanism_note"]


def test_clearbhb_without_bhb_insn_becomes_two_nops(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_clearbhb", 0x1340, 2, [CLEARBHB, ISB])
    ram = booted(kernel)
    put(ram, 0x1340, NOP, NOP)
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=1)
    assert address(0x1340) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 2


def test_clearbhb_with_bhb_insn_set_does_not_explain_nops(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_clearbhb", 0x1340, 2, [CLEARBHB, ISB])
    ram = booted(kernel)
    put(ram, 0x1340, NOP, NOP)
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=1 << 3)
    assert rows_by_address(result)[address(0x1340)]["result"] == "not explained"


def test_bhb_loop_iter_writes_the_loop_count_from_max_bhb_k(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_loop_iter", 0x1340, 1, [MOV_X3_32])
    ram = booted(kernel)
    put(ram, 0x1340, MOV_X3_24)
    result = callback_run(tmp_path, kernel, ram, max_bhb_k=24)
    assert address(0x1340) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 1


def test_bhb_loop_iter_left_at_its_compiled_count_is_unpatched(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_loop_iter", 0x1340, 1, [MOV_X3_32])
    ram = booted(kernel)
    result = callback_run(tmp_path, kernel, ram, max_bhb_k=24)
    row = rows_by_address(result)[address(0x1340)]
    assert row["kind"] == "unpatched"
    assert row["result"] == "not explained"


def test_bhb_loop_iter_without_max_bhb_k_is_record_unavailable(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_loop_iter", 0x1340, 1, [MOV_X3_32])
    ram = booted(kernel)
    put(ram, 0x1340, MOV_X3_24)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"spectre_bhb_loop_affected.max_bhb_k"}
    result = run(tmp_path, kernel, ram, names=names)
    row = rows_by_address(result)[address(0x1340)]
    assert row["result"] == "not explained (alternatives: record unavailable)"
    assert "max_bhb_k" in row["mechanism_note"]


def test_bhb_wa3_with_bhb_fw_set_writes_workaround_3_into_the_same_register(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_wa3", 0x1340, 1, [MOV_W0_WA1])
    ram = booted(kernel)
    put(ram, 0x1340, MOV_W0_WA3)
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=2)
    assert address(0x1340) not in rows_by_address(result)


def test_bhb_wa3_keeps_the_register_of_the_original_mov(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_wa3", 0x1340, 1, [0x320183E3])   # mov w3, #0x80008000
    ram = booted(kernel)
    put(ram, 0x1340, 0x32013BE3)                                                # mov w3, #0x80003fff
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=2)
    assert address(0x1340) not in rows_by_address(result)


def test_bhb_wa3_into_another_register_is_not_explained(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_wa3", 0x1340, 1, [MOV_W0_WA1])
    ram = booted(kernel)
    put(ram, 0x1340, MOV_W1_WA3)
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=2)
    assert rows_by_address(result)[address(0x1340)]["result"] == "not explained"


def test_bhb_wa3_with_bhb_fw_clear_does_not_explain_the_workaround_3_word(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_wa3", 0x1340, 1, [MOV_W0_WA1])
    ram = booted(kernel)
    put(ram, 0x1340, MOV_W0_WA3)
    result = callback_run(tmp_path, kernel, ram, system_bhb_mitigations=1)
    assert rows_by_address(result)[address(0x1340)]["result"] == "not explained"


def test_smccc_conduit_hvc_is_explained(tmp_path):
    kernel = callback_kernel("smccc_patch_fw_mitigation_conduit", 0x1340, 1, [NOP])
    ram = booted(kernel)
    put(ram, 0x1340, HVC_0)
    result = callback_run(tmp_path, kernel, ram, smccc_version=0x10001, smccc_conduit=2)
    assert address(0x1340) not in rows_by_address(result)


def test_smccc_conduit_smc_where_the_record_says_hvc_is_not_explained(tmp_path):
    kernel = callback_kernel("smccc_patch_fw_mitigation_conduit", 0x1340, 1, [NOP])
    ram = booted(kernel)
    put(ram, 0x1340, SMC_0)
    result = callback_run(tmp_path, kernel, ram, smccc_version=0x10001, smccc_conduit=2)
    assert rows_by_address(result)[address(0x1340)]["result"] == "not explained"


def test_smccc_conduit_smc_is_explained(tmp_path):
    kernel = callback_kernel("smccc_patch_fw_mitigation_conduit", 0x1340, 1, [NOP])
    ram = booted(kernel)
    put(ram, 0x1340, SMC_0)
    result = callback_run(tmp_path, kernel, ram, smccc_version=0x10002, smccc_conduit=1)
    assert address(0x1340) not in rows_by_address(result)


def test_smccc_before_version_1_1_has_no_conduit(tmp_path):
    kernel = callback_kernel("smccc_patch_fw_mitigation_conduit", 0x1340, 1, [NOP])
    ram = booted(kernel)
    put(ram, 0x1340, HVC_0)
    result = callback_run(tmp_path, kernel, ram, smccc_version=0x10000, smccc_conduit=2)
    row = rows_by_address(result)[address(0x1340)]
    assert row["result"] == "not explained"
    assert "below SMCCC 1.1" in row["mechanism_note"]


def test_smccc_conduit_outside_its_enum_is_conditions_disagree(tmp_path):
    kernel = callback_kernel("smccc_patch_fw_mitigation_conduit", 0x1340, 1, [NOP])
    ram = booted(kernel)
    put(ram, 0x1340, HVC_0)
    result = callback_run(tmp_path, kernel, ram, smccc_version=0x10001, smccc_conduit=5)
    assert rows_by_address(result)[address(0x1340)]["result"] == "not explained (alternatives: conditions disagree)"


def test_kasan_hw_tags_enable_with_the_key_enabled_is_explained(tmp_path):
    kernel = callback_kernel("kasan_hw_tags_enable", 0x1340, 1, [B_PLUS_8])
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    result = callback_run(tmp_path, kernel, ram, kasan_flag_enabled=1)
    assert address(0x1340) not in rows_by_address(result)


def test_kasan_hw_tags_enable_with_the_key_disabled_does_not_explain_a_nop(tmp_path):
    kernel = callback_kernel("kasan_hw_tags_enable", 0x1340, 1, [B_PLUS_8])
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    result = callback_run(tmp_path, kernel, ram, kasan_flag_enabled=0)
    assert rows_by_address(result)[address(0x1340)]["result"] == "not explained"


def test_kvm_get_kimage_voffset_writes_the_value_in_four_moves(tmp_path):
    kernel = callback_kernel("kvm_get_kimage_voffset", 0x1340, 4,
                             [MOVZ_X1_0, MOVK_X1_0_16, MOVK_X1_0_32, MOVK_X1_0_48])
    ram = booted(kernel)
    put(ram, 0x1340, MOVZ_X1_0, MOVK_X1_7000_16, MOVK_X1_FFBF_32, MOVK_X1_FFFF_48)
    result = callback_run(tmp_path, kernel, ram, kimage_voffset=KIMAGE_VOFFSET)
    assert address(0x1340) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 3      # the first word, movz x1, #0, is unchanged


def test_kvm_get_kimage_voffset_with_another_value_is_not_explained(tmp_path):
    kernel = callback_kernel("kvm_get_kimage_voffset", 0x1340, 4,
                             [MOVZ_X1_0, MOVK_X1_0_16, MOVK_X1_0_32, MOVK_X1_0_48])
    ram = booted(kernel)
    put(ram, 0x1340, MOVZ_X1_0, MOVK_X1_7000_16, MOVK_X1_FFBF_32, MOVK_X1_0_48)
    result = callback_run(tmp_path, kernel, ram, kimage_voffset=KIMAGE_VOFFSET)
    assert rows_by_address(result)[address(0x134C)]["kind"] == "unpatched"


def test_kvm_compute_final_ctr_el0_writes_the_sanitised_value(tmp_path):
    kernel = callback_kernel("kvm_compute_final_ctr_el0", 0x1340, 4,
                             [MOVZ_X2_0, MOVK_X2_0_16, MOVK_X2_0_32, MOVK_X2_0_48])
    ram = booted(kernel)
    put(ram, 0x1340, MOVZ_X2_C004, MOVK_X2_8444_16, MOVK_X2_0_32, MOVK_X2_0_48)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    struct.pack_into("<Q", ram, kt.stage4_offset(kernel, "arm64_ftr_reg_ctrel0") + 0x18, CTR_EL0)
    result = run(tmp_path, kernel, ram)
    assert address(0x1340) not in rows_by_address(result)


def test_kvm_compute_final_ctr_el0_with_another_value_is_not_explained(tmp_path):
    kernel = callback_kernel("kvm_compute_final_ctr_el0", 0x1340, 4,
                             [MOVZ_X2_0, MOVK_X2_0_16, MOVK_X2_0_32, MOVK_X2_0_48])
    ram = booted(kernel)
    put(ram, 0x1340, MOVZ_X2_C004, MOVK_X2_8444_16, MOVK_X2_0_32, MOVK_X2_0_48)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    struct.pack_into("<Q", ram, kt.stage4_offset(kernel, "arm64_ftr_reg_ctrel0") + 0x18, CTR_EL0 + 1)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1340)]["result"] == "not explained"


def test_kvm_patch_vector_branch_is_named_as_not_modelled_with_its_reason(tmp_path):
    kernel = callback_kernel("kvm_patch_vector_branch", 0x1340, 4, [NOP, NOP, NOP, NOP])
    ram = booted(kernel)
    put(ram, 0x1340, MOVZ_X0_1)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1340)]
    assert row["result"] == "not explained (alternatives: callback not modelled)"
    assert "kvm_patch_vector_branch is not modelled" in row["mechanism_note"]
    assert "ARM64_SPECTRE_V3A" in row["mechanism_note"]
    assert mechanism(result, "alternatives")["callbacks"] == {"kvm_patch_vector_branch": 1}


def test_a_callback_with_the_wrong_number_of_words_is_record_unavailable(tmp_path):
    kernel = callback_kernel("kvm_get_kimage_voffset", 0x1340, 2, [MOVZ_X1_0, MOVK_X1_0_16])
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    result = callback_run(tmp_path, kernel, ram, kimage_voffset=KIMAGE_VOFFSET)
    row = rows_by_address(result)[address(0x1340)]
    assert row["result"] == "not explained (alternatives: record unavailable)"
    assert "BUGs unless there are 4" in row["mechanism_note"]


# ---- KVM hypervisor relocations ----

HYP_PLACE = 0x1828            # a quad in the literals function
HYP_KIMG = 0xFFFFFFC009235100  # _text + 0x1100 + slide: the place's value after the kernel's relocation
HYP_VOFFSET = KIMAGE_VOFFSET  # the profile's image offset in the fixture (kt.IMAGE_OFFSET)
HYP_MEMSTART = 0x80000000
# a 39-bit kernel: tag_lsb 36, tag_val 5 (bit 2, hyp_va_msb, set: bit 38 of tag_val << 36), va_mask 2^36 - 1;
# (HYP_KIMG - HYP_VOFFSET - HYP_MEMSTART) & ((1 << 36) - 1) = 0x19235100, | (5 << 36) = 0x5019235100
HYP_VALUE = 0x0000005019235100


def hyp_kernel():
    kernel = standard(alternative=False, jump=False)
    kernel.hyp = [HYP_PLACE]
    kernel.rela = kernel.rela + [(HYP_PLACE, kt.R_AARCH64_RELATIVE, kt.TEXT_VA + 0x1100)]
    return kernel


def hyp_records(ram, kernel, tag_lsb=36, tag_val=5, va_mask=(1 << 36) - 1, voffset=HYP_VOFFSET,
                memstart=HYP_MEMSTART):
    record(ram, kernel, "tag_lsb", tag_lsb, 1)
    record(ram, kernel, "tag_val", tag_val)
    record(ram, kernel, "va_mask", va_mask)
    record(ram, kernel, "kimage_voffset", voffset)
    record(ram, kernel, "memstart_addr", memstart)


def test_a_hypervisor_relocation_place_is_explained(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel)
    result = run(tmp_path, kernel, ram)
    assert address(HYP_PLACE) not in rows_by_address(result)
    assert by_mechanism(result)["KVM hypervisor relocations"] == 2
    assert mechanism(result, "KVM hypervisor relocations")["state"] == "applied"
    assert status(result) == "none found in what was read"


def test_a_hypervisor_relocation_place_holding_the_kernel_address_is_not_explained(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_KIMG)
    hyp_records(ram, kernel)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(HYP_PLACE)]
    assert row["result"] == "not explained"
    assert "hypervisor relocation place" in row["mechanism_note"]


def test_hypervisor_layout_records_of_zero_predict_the_place_unchanged(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_KIMG)
    hyp_records(ram, kernel, tag_lsb=0, tag_val=0, va_mask=0)
    result = run(tmp_path, kernel, ram)
    assert address(HYP_PLACE) not in rows_by_address(result)
    assert mechanism(result, "KVM hypervisor relocations")["state"].startswith("not applied")


def test_a_hypervisor_value_with_layout_records_of_zero_is_not_explained(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel, tag_lsb=0, tag_val=0, va_mask=0)
    result = run(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(HYP_PLACE)]["result"] == "not explained"


def test_a_va_mask_that_does_not_match_tag_lsb_is_conditions_disagree(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel, va_mask=(1 << 35) - 1)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(HYP_PLACE)]
    assert row["result"] == "not explained (KVM hypervisor relocations: conditions disagree)"


def test_hypervisor_relocations_without_tag_val_are_record_unavailable(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel)
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"tag_val"}
    result = run(tmp_path, kernel, ram, names=names)
    row = rows_by_address(result)[address(HYP_PLACE)]
    assert row["result"] == "not explained (KVM hypervisor relocations: record unavailable)"
    assert "tag_val is not among the capture's symbols" in row["mechanism_note"]


def test_a_hypervisor_record_listed_twice_in_kallsyms_is_not_read(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel)
    result = run(tmp_path, kernel, ram, extra=[("tag_lsb", kt.capture_va(0x1F00))])
    row = rows_by_address(result)[address(HYP_PLACE)]
    assert row["result"] == "not explained (KVM hypervisor relocations: record unavailable)"
    assert "tag_lsb is listed more than once" in row["mechanism_note"]


def test_hypervisor_relocations_without_the_kernel_relocation_tables_are_record_unavailable(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel)
    clean = kernel.load(tmp_path)
    for name in ("__rela_start", "__rela_end", "__relr_start", "__relr_end"):
        clean.symbols.pop(name)
    symbols = list(kt.record_symbols(kernel, names=ALT_RECORDS)) + list(kt.stage4_symbols(kernel))
    profile, reader = kt.capture(kernel, ram, extra_symbols=symbols, offsets=OFFSETS, sizes=kt.STAGE4_SIZES)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    assert mechanism(result, "KVM hypervisor relocations")["state"].startswith("record unavailable (the kernel's own "
                                                                                "relocation")


def test_hypervisor_relocations_are_not_built_without_their_table(tmp_path):
    kernel = kprobe_kernel()
    clean = kernel.load(tmp_path)
    clean.symbols.pop("__hyp_reloc_begin")
    clean.symbols.pop("__hyp_reloc_end")
    ram = booted(kernel)
    profile, reader = kt.capture(kernel, ram, extra_symbols=kt.stage4_symbols(kernel), offsets=OFFSETS,
                                 sizes=kt.STAGE4_SIZES)
    try:
        result = textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()
    assert mechanism(result, "KVM hypervisor relocations")["state"].startswith("not built")


# ---- .rodata.text and the image head ----

TRAMP = kt.RODATA_TEXT        # from the end of text


def tramp_kernel():
    kernel = kprobe_kernel()
    kernel.rodata_text = [("__entry_tramp_text_start", "__entry_tramp_text_end", TRAMP, 0x40)]
    for i in range(0x10):
        kernel.word(kernel.after + TRAMP + 4 * i, NOP)
    return kernel


def test_the_kpti_trampoline_is_compared_as_code_kept_in_read_only_data(tmp_path):
    kernel = tramp_kernel()
    ram = booted(kernel)
    result = run(tmp_path, kernel, ram)
    regions = result["document"]["regions"]
    assert [r["name"] for r in regions] == ["kernel text", "code kept in read-only data"]
    assert regions[1]["words"]["total"] == 0x10
    assert regions[1]["words"]["identical"] == 0x10
    assert regions[1]["parts"][0]["part"] == "KPTI trampoline"
    assert result["document"]["words_all_regions"]["total"] == regions[0]["words"]["total"] + 0x10


def test_a_changed_word_in_the_kpti_trampoline_is_not_explained(tmp_path):
    kernel = tramp_kernel()
    ram = booted(kernel)
    put(ram, kernel.after + TRAMP + 8, MOVZ_X0_1)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(kernel.after + TRAMP + 8)]
    assert row["region"] == "code kept in read-only data"
    assert row["result"] == "not explained"
    assert result["document"]["regions"][1]["words"]["not_explained_changed"] == 1
    assert status(result) == "found an indicator"


def test_a_hook_in_the_kpti_trampoline_is_a_possible_inline_hook(tmp_path):
    kernel = tramp_kernel()
    ram = booted(kernel)
    put(ram, kernel.after + TRAMP + 8, LDR_X17_8, BR_X17, *LITERAL)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(kernel.after + TRAMP + 8)]
    assert row["result"] == "possible inline hook"
    assert row["region"] == "code kept in read-only data"


def test_an_alternative_callback_in_the_kpti_trampoline_is_explained(tmp_path):
    kernel = tramp_kernel()
    site = kernel.after + TRAMP + 0x10
    kernel.word(site, MOV_X3_32)
    kernel.functions.append(("spectre_bhb_patch_loop_iter", CALLBACK_AT, 0x10))
    kernel.alts = [(site, CALLBACK_AT, ALT_CB_BIT | ALT_CAP, 4, 0)]
    ram = booted(kernel)
    put(ram, site, MOV_X3_24)
    result = callback_run(tmp_path, kernel, ram, max_bhb_k=24)
    assert address(site) not in rows_by_address(result)
    assert result["document"]["regions"][1]["explained_by_mechanism"] == {"alternatives": 1}


def test_without_rodata_text_symbols_the_region_is_not_compared(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    result = run(tmp_path, kernel, ram)
    regions = result["document"]["regions"]
    assert regions[1]["name"] == "code kept in read-only data"
    assert regions[1]["state"].startswith("not compared")


def test_an_identical_image_head_is_stated(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    result = run(tmp_path, kernel, ram)
    assert result["document"]["image_head"]["result"] == "identical (equal to the clean file)"


def test_a_changed_image_head_is_not_compared_and_never_an_indicator(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x0, 0x14000010)     # b .+0x40: a changed start branch, as KernelPatch writes in the Image header
    result = run(tmp_path, kernel, ram)
    head = result["document"]["image_head"]
    assert head["result"] == "not compared (the kernel does not keep this range after boot)"
    assert head["words_differing"] == 1
    assert result["rows"] == []
    assert status(result) == "none found in what was read"
