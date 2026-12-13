"""Stage 4 review fixes: what a kprobe breakpoint leads to, the kprobe-explained words in the summary, the
hypervisor layout bounds, kimage_voffset against the profile's own image offset, the ftrace caveat, and one test
for each unknown-handling path a mutation probe showed untested.

Every input is synthetic (tests/kernel_text_fixture.py); expected words and addresses are constants written here.
"""

from __future__ import annotations

import struct

from unbreakableforensics.kernel import alternatives, hyprelocs, kprobesites, textcmp

import kernel_text_fixture as kt
from test_kernel_textcmp import MOVZ_X0_1, NOP, address, booted, put, rows_by_address, standard
from test_kernel_textcmp_stage4 import (ALT_CB_BIT, ALT_CAP, ALT_RECORDS, BL_100C_TO_1910, BRK_4, HVC_0,
                                        HYP_KIMG, HYP_PLACE, HYP_VALUE, KIMAGE_VOFFSET, MOV_X3_24, MOV_X3_32,
                                        MOV_X9_X30, MOVK_X1_0_16, MOVK_X1_0_32, MOVK_X1_0_48, MOVK_X1_7000_16,
                                        MOVK_X1_FFBF_32, MOVK_X1_FFFF_48, MOVZ_X1_0,
                                        OFFSETS, SIMULATE_AT, B_PLUS_8, bitmaps, bucket_of, by_mechanism,
                                        callback_kernel, ftrace_kernel, ftrace_records, hyp_kernel, hyp_records,
                                        kprobe, kprobe_kernel, mechanism, record, run, small_symbol_floor, status)

assert small_symbol_floor   # the autouse fixture applies here too

BRK_6 = 0xD42000C0            # brk #6 (KPROBES_BRK_SS_IMM): the second word of a kprobe instruction slot
SLOT_OFFSET = 0x5100          # a kprobe instruction slot, from _text: past _end (_text + 0x5000 here)
MODULE_VA = kt.MODULE_BASE + 0x100
STATE_UNAVAILABLE = "not explained (kprobes: record unavailable)"
STATE_DISAGREE = "not explained (kprobes: conditions disagree)"


class ImageCopyReader:
    """A reader whose kernel image copy (image=True) differs from what the page tables map."""

    def __init__(self, mapped, image):
        self.mapped = mapped
        self.image = image

    def read(self, va, length, image=False):
        return (self.image if image else self.mapped).read(va, length)


def run_custom(tmp_path, kernel, ram, names=None, extra=(), hide=(), offsets=None, sizes=None, clean_symbols=None,
               drop_clean=(), image_offset=kt.IMAGE_OFFSET, va_bits=kt.VA_BITS, image_ram=None, alt_records=True,
               clean_duplicates=()):
    """Compare with the stage 4 records, changing the reference's symbols or the capture's reader first."""
    clean = kernel.load(tmp_path)
    clean.symbols.update(clean_symbols or {})
    for name in drop_clean:
        clean.symbols.pop(name)
    clean.duplicates = set(clean.duplicates) | set(clean_duplicates)
    symbols = list(kt.record_symbols(kernel, names=ALT_RECORDS)) if alt_records else []
    symbols += list(kt.stage4_symbols(kernel, names)) + list(extra)
    profile, reader = kt.capture(kernel, ram, hide=hide, extra_symbols=symbols,
                                 offsets=OFFSETS if offsets is None else offsets,
                                 sizes=kt.STAGE4_SIZES if sizes is None else sizes, image_offset=image_offset,
                                 va_bits=va_bits)
    if image_ram is not None:
        _p, image_reader = kt.capture(kernel, image_ram, hide=hide)
        reader = ImageCopyReader(reader, image_reader)
    try:
        return textcmp.run(clean, profile, reader, modules=[kt.module()])
    finally:
        clean.close()


def row_at(result, offset):
    return rows_by_address(result)[address(offset)]


def armed(kernel=None, ainsn=None, opcode=NOP, site=0x1604, **kwargs):
    """A kprobe kernel with an armed probe at ``site`` and BRK #4 there; returns (kernel, ram)."""
    kernel = kernel or kprobe_kernel()
    ram = booted(kernel)
    put(ram, site, BRK_4)
    kprobe(ram, kernel, site, opcode, ainsn=ainsn, **kwargs)
    return kernel, ram


def with_slot(ram, words=(NOP, BRK_6), offset=SLOT_OFFSET):
    """Extend the capture past _end and write an instruction slot there; returns the slot's address."""
    assert len(ram) <= offset
    ram.extend(bytes(offset + 0x100 - len(ram)))
    put(ram, offset, *words)
    return kt.capture_va(offset)


def slot_ainsn(slot, site=0x1604, handler=0, pstate=0, restore=None):
    return (slot, pstate, handler, kt.capture_va(site) + 4 if restore is None else restore)


# ---- 1. what the kprobe breakpoint leads to ----

def test_hash_ptr_is_hash_64_generic_with_six_bits():
    # GOLDEN_RATIO_64 >> 58 is 0x61C8... >> 58 = 24; 2^63 * an odd number is 2^63 modulo 2^64, >> 58 = 32
    assert kprobesites.hash_ptr(0) == 0
    assert kprobesites.hash_ptr(1) == 24
    assert kprobesites.hash_ptr(1 << 63) == 32


def test_the_slot_area_is_vmalloc_start_to_vmalloc_end():
    # 39 bits: MODULES_END = -(1 << 38) + 128 MiB; VMALLOC_END = -(1 << 33) - 256 MiB
    assert kprobesites.slot_area(39) == (0xFFFFFFC008000000, 0xFFFFFFFDF0000000)
    # 48 bits: MODULES_END = -(1 << 47) + 128 MiB; VMALLOC_END = -(1 << 42) - 256 MiB
    assert kprobesites.slot_area(48) == (0xFFFF800008000000, 0xFFFFFBFFF0000000)
    assert kprobesites.slot_area(52) is None
    assert kprobesites.slot_area(None) is None


def test_a_kprobe_in_another_hash_bucket_is_conditions_disagree(tmp_path):
    kernel, ram = armed(bucket=(bucket_of(kt.capture_va(0x1604)) + 1) % 64)
    row = row_at(run(tmp_path, kernel, ram), 0x1604)
    assert row["result"] == STATE_DISAGREE
    assert "hash_ptr puts its address in" in row["mechanism_note"]


def test_a_kprobe_in_kprobes_text_is_conditions_disagree(tmp_path):
    kernel, ram = armed()
    result = run_custom(tmp_path, kernel, ram, clean_symbols={"__kprobes_text_start": kt.TEXT_VA + 0x1600,
                                                              "__kprobes_text_end": kt.TEXT_VA + 0x1640})
    row = row_at(result, 0x1604)
    assert row["result"] == STATE_DISAGREE
    assert "kprobes_text, which the kprobe blacklist covers" in row["mechanism_note"]


def test_a_kprobe_in_the_hyp_idmap_text_is_conditions_disagree(tmp_path):
    kernel, ram = armed()
    result = run_custom(tmp_path, kernel, ram, clean_symbols={"__hyp_idmap_text_start": kt.TEXT_VA + 0x1600,
                                                              "__hyp_idmap_text_end": kt.TEXT_VA + 0x1608})
    row = row_at(result, 0x1604)
    assert row["result"] == STATE_DISAGREE
    assert "hyp_idmap_text" in row["mechanism_note"]


def test_a_kprobe_beside_a_blacklisted_section_is_still_explained(tmp_path):
    kernel, ram = armed()
    result = run_custom(tmp_path, kernel, ram, clean_symbols={"__entry_text_start": kt.TEXT_VA + 0x1500,
                                                              "__entry_text_end": kt.TEXT_VA + 0x1604})
    assert address(0x1604) not in rows_by_address(result)
    assert by_mechanism(result)["kprobes"] == 1


def test_a_kprobe_at_a_cfi_preamble_symbol_is_conditions_disagree(tmp_path):
    kernel = kprobe_kernel()
    kernel.functions.append(("__cfi_handler", 0x17C0, 0x10))
    kernel.word(0x17C0, NOP)
    kernel, ram = armed(kernel, site=0x17C0)
    row = row_at(run(tmp_path, kernel, ram), 0x17C0)
    assert row["result"] == STATE_DISAGREE
    assert "is_cfi_preamble_symbol" in row["mechanism_note"]


def test_a_simulated_kprobe_with_a_return_address_is_conditions_disagree(tmp_path):
    kernel, ram = armed(ainsn=(0, 0, kt.capture_va(SIMULATE_AT), kt.capture_va(0x1700)))
    row = row_at(run(tmp_path, kernel, ram), 0x1604)
    assert row["result"] == STATE_DISAGREE
    assert "ainsn.api.restore must be 0" in row["mechanism_note"]


def test_a_kprobe_with_neither_slot_nor_handler_is_conditions_disagree(tmp_path):
    kernel, ram = armed(ainsn=(0, 0, 0, 0))
    row = row_at(run(tmp_path, kernel, ram), 0x1604)
    assert row["result"] == STATE_DISAGREE
    assert "neither an instruction slot nor a simulation handler" in row["mechanism_note"]


def test_a_simulation_handler_inside_a_function_is_conditions_disagree(tmp_path):
    kernel, ram = armed(ainsn=(0, 0, kt.capture_va(SIMULATE_AT + 4), 0))
    row = row_at(run(tmp_path, kernel, ram), 0x1604)
    assert row["result"] == STATE_DISAGREE
    assert "not the start of a function" in row["mechanism_note"]


def test_a_simulation_handler_that_is_not_a_simulate_function_is_conditions_disagree(tmp_path):
    kernel, ram = armed(ainsn=(0, 0, kt.capture_va(0x1500), 0))
    row = row_at(run(tmp_path, kernel, ram), 0x1604)
    assert row["result"] == STATE_DISAGREE
    assert "plain_func, not a simulate_ function" in row["mechanism_note"]


def test_a_simulation_handler_in_a_module_is_conditions_disagree(tmp_path):
    kernel, ram = armed(ainsn=(0, 0, MODULE_VA, 0))
    row = row_at(run(tmp_path, kernel, ram), 0x1604)
    assert row["result"] == STATE_DISAGREE
    assert "is not in kernel text" in row["mechanism_note"]


def test_a_pstate_check_outside_kernel_text_is_conditions_disagree(tmp_path):
    kernel, ram = armed(ainsn=(0, MODULE_VA, kt.capture_va(SIMULATE_AT), 0))
    row = row_at(run(tmp_path, kernel, ram), 0x1604)
    assert row["result"] == STATE_DISAGREE
    assert "pstate_cc" in row["mechanism_note"]


def test_a_pstate_check_at_a_kernel_function_is_accepted(tmp_path):
    kernel, ram = armed(ainsn=(0, kt.capture_va(0x1500), kt.capture_va(SIMULATE_AT), 0))
    result = run(tmp_path, kernel, ram)
    assert address(0x1604) not in rows_by_address(result)
    assert by_mechanism(result)["kprobes"] == 1


def test_a_kprobe_with_its_instruction_slot_is_explained(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    slot = with_slot(ram)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, NOP, ainsn=slot_ainsn(slot))
    result = run(tmp_path, kernel, ram)
    assert address(0x1604) not in rows_by_address(result)
    assert by_mechanism(result)["kprobes"] == 1
    assert status(result) == "none found in what was read"


def slot_case(tmp_path, words=(NOP, BRK_6), slot=None, handler=0, restore=None, va_bits=kt.VA_BITS):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    written = with_slot(ram, words)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, NOP, ainsn=slot_ainsn(written if slot is None else slot, handler=handler,
                                                    restore=restore))
    return row_at(run_custom(tmp_path, kernel, ram, va_bits=va_bits), 0x1604)


def test_a_slot_that_does_not_hold_the_saved_instruction_and_brk_6_is_conditions_disagree(tmp_path):
    row = slot_case(tmp_path, words=(NOP, NOP))
    assert row["result"] == STATE_DISAGREE
    assert "not the saved instruction 0xd503201f and BRK #6" in row["mechanism_note"]


def test_a_slot_with_another_instruction_is_conditions_disagree(tmp_path):
    row = slot_case(tmp_path, words=(MOVZ_X0_1, BRK_6))
    assert row["result"] == STATE_DISAGREE


def test_a_slot_inside_the_kernel_image_is_conditions_disagree(tmp_path):
    row = slot_case(tmp_path, slot=kt.heap_offset(kprobe_kernel(), 0x300) + kt.TEXT_VA + kt.SLIDE)
    assert row["result"] == STATE_DISAGREE
    assert "inside the kernel image" in row["mechanism_note"]


def test_an_unaligned_slot_is_conditions_disagree(tmp_path):
    row = slot_case(tmp_path, slot=kt.capture_va(SLOT_OFFSET + 4))
    assert row["result"] == STATE_DISAGREE
    assert "not 8-byte aligned" in row["mechanism_note"]


def test_a_slot_in_the_linear_map_is_conditions_disagree(tmp_path):
    row = slot_case(tmp_path, slot=0xFFFFFF8000001000)    # PAGE_OFFSET for 39 bits is 0xffffff8000000000
    assert row["result"] == STATE_DISAGREE
    assert "outside VMALLOC_START .. VMALLOC_END" in row["mechanism_note"]


def test_an_unreadable_slot_is_record_unavailable(tmp_path):
    row = slot_case(tmp_path, slot=kt.capture_va(SLOT_OFFSET + 0x10000))
    assert row["result"] == STATE_UNAVAILABLE
    assert "could not be read" in row["mechanism_note"]


def test_a_slot_with_no_virtual_address_size_is_record_unavailable(tmp_path):
    row = slot_case(tmp_path, va_bits=None)
    assert row["result"] == STATE_UNAVAILABLE
    assert "cannot be bounded" in row["mechanism_note"]


def test_a_slot_whose_return_address_is_not_the_next_word_is_conditions_disagree(tmp_path):
    row = slot_case(tmp_path, restore=kt.capture_va(0x1700))
    assert row["result"] == STATE_DISAGREE
    assert "is not the probe address + 4" in row["mechanism_note"]


def test_a_slot_with_a_handler_too_is_conditions_disagree(tmp_path):
    row = slot_case(tmp_path, handler=kt.capture_va(SIMULATE_AT))
    assert row["result"] == STATE_DISAGREE
    assert "also the handler" in row["mechanism_note"]


def test_a_kprobe_without_ainsn_in_the_btf_is_record_unavailable(tmp_path):
    kernel, ram = armed()
    offsets = {key: value for key, value in OFFSETS.items() if key != ("kprobe", "ainsn.api.handler")}
    row = row_at(run(tmp_path, kernel, ram, offsets=offsets), 0x1604)
    assert row["result"] == STATE_UNAVAILABLE
    assert "kprobe.ainsn.api.handler is not in the BTF" in row["mechanism_note"]


# ---- 2. kprobe-explained words are named in the summary ----

def test_the_summary_and_notes_name_the_words_armed_kprobes_explain(tmp_path):
    kernel, ram = armed()
    result = run(tmp_path, kernel, ram)
    section = result["section"]
    assert section["status"] == "none found in what was read"
    expected = f"1 word explained by armed kprobes (at {address(0x1604)})"
    assert expected in section["summary"]
    assert "hook tables check" in section["summary"]
    assert any(expected in note and "hook tables check" in note for note in section["notes"])
    assert mechanism(result, "kprobes")["explained_addresses"] == [address(0x1604)]


def test_the_summary_says_nothing_of_kprobes_when_none_explain_a_word(tmp_path):
    kernel = kprobe_kernel()
    result = run(tmp_path, kernel, booted(kernel))
    assert "armed kprobes" not in result["section"]["summary"]
    assert not any("armed kprobes" in note for note in result["section"]["notes"])


# ---- 3. the hypervisor layout must be one kvm_compute_layout produces ----

def hyp_case(tmp_path, va_bits=kt.VA_BITS, clean_symbols=None, image_offset=kt.IMAGE_OFFSET, value=HYP_VALUE,
             **layout):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, value)
    hyp_records(ram, kernel, **layout)
    return run_custom(tmp_path, kernel, ram, va_bits=va_bits, clean_symbols=clean_symbols,
                      image_offset=image_offset)


HYP_DISAGREE = "not explained (KVM hypervisor relocations: conditions disagree)"
HYP_UNAVAILABLE = "not explained (KVM hypervisor relocations: record unavailable)"


def test_a_tag_lsb_of_va_bits_is_conditions_disagree(tmp_path):
    result = hyp_case(tmp_path, tag_lsb=39, tag_val=0, va_mask=(1 << 39) - 1)
    assert row_at(result, HYP_PLACE)["result"] == HYP_DISAGREE
    assert "tag_lsb 39 is not between 1 and VA_BITS - 1 (38)" in mechanism(result, "KVM hypervisor relocations")[
        "state"]


def test_a_tag_lsb_of_64_with_a_full_mask_is_conditions_disagree(tmp_path):
    result = hyp_case(tmp_path, tag_lsb=64, tag_val=0, va_mask=(1 << 64) - 1)
    assert row_at(result, HYP_PLACE)["result"] == HYP_DISAGREE


def test_a_tag_lsb_of_0_with_a_tag_is_conditions_disagree(tmp_path):
    result = hyp_case(tmp_path, tag_lsb=0, tag_val=5, va_mask=0)
    assert row_at(result, HYP_PLACE)["result"] == HYP_DISAGREE
    assert "tag_lsb 0" in mechanism(result, "KVM hypervisor relocations")["state"]


def test_a_tag_val_reaching_bit_va_bits_is_conditions_disagree(tmp_path):
    result = hyp_case(tmp_path, tag_val=8)        # 8 << 36 is 1 << 39
    assert row_at(result, HYP_PLACE)["result"] == HYP_DISAGREE
    assert "reaches bit 39 or above" in mechanism(result, "KVM hypervisor relocations")["state"]


def test_a_layout_aimed_at_a_module_address_is_conditions_disagree(tmp_path):
    # tag_val << 36 | low bits would give the module address 0xffffffc006000100
    result = hyp_case(tmp_path, tag_val=kt.MODULE_BASE >> 36, value=MODULE_VA)
    assert row_at(result, HYP_PLACE)["result"] == HYP_DISAGREE


def test_no_accepted_layout_predicts_a_kernel_or_module_address():
    for va_bits in (39, 48):
        for tag_lsb in range(0, 70):
            # the tag that would put the module area's top bits in place is always refused
            aimed = (kt.MODULE_BASE >> tag_lsb) if tag_lsb < 64 else 1
            assert hyprelocs.layout_problem(tag_lsb, aimed, (1 << tag_lsb) - 1, va_bits) != ""
            if not 1 <= tag_lsb < va_bits:
                continue
            for tag_val in (0, 1, (1 << (va_bits - tag_lsb)) - 1):
                assert hyprelocs.layout_problem(tag_lsb, tag_val, (1 << tag_lsb) - 1, va_bits) == ""
                highest = ((1 << tag_lsb) - 1) | (tag_val << tag_lsb)
                assert highest < 1 << va_bits
                assert not highest >> 63
    assert hyprelocs.layout_problem(36, 5, (1 << 36) - 1, None) != ""


def test_the_hyp_va_msb_must_be_the_opposite_of_the_idmap_bit(tmp_path):
    # __hyp_idmap_text_start at _text + 0x1700: physical 0xffffffc009235700 - 0xffffffbf70000000 = 0x99235700,
    # bit 38 clear, so kvm_compute_layout sets bit 38 of tag_val << tag_lsb: bit 2 of tag_val with tag_lsb 36
    symbols = {"__hyp_idmap_text_start": kt.TEXT_VA + 0x1700, "__hyp_idmap_text_end": kt.TEXT_VA + 0x1710}
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    agrees = hyp_case(tmp_path / "a", clean_symbols=symbols)
    assert address(HYP_PLACE) not in rows_by_address(agrees)
    differs = hyp_case(tmp_path / "b", clean_symbols=symbols, tag_val=1,
                       value=0x0000001019235100)   # 1 << 36 | 0x19235100
    assert row_at(differs, HYP_PLACE)["result"] == HYP_DISAGREE
    assert "the same as in the physical address" in mechanism(differs, "KVM hypervisor relocations")["state"]


def test_hypervisor_relocations_without_the_virtual_address_size_are_record_unavailable(tmp_path):
    result = hyp_case(tmp_path, va_bits=None)
    assert row_at(result, HYP_PLACE)["result"] == HYP_UNAVAILABLE


def test_an_odd_memstart_addr_is_conditions_disagree(tmp_path):
    result = hyp_case(tmp_path, memstart=0x80000001)
    assert row_at(result, HYP_PLACE)["result"] == HYP_DISAGREE
    assert "is not a physical offset" in mechanism(result, "KVM hypervisor relocations")["state"]


def test_an_unaligned_hypervisor_relocation_place_is_not_predicted(tmp_path):
    kernel = hyp_kernel()
    kernel.hyp = [HYP_PLACE + 4]
    ram = booted(kernel)
    hyp_records(ram, kernel)
    result = run(tmp_path, kernel, ram)
    assert mechanism(result, "KVM hypervisor relocations")["places_in_compared_ranges"] == 0


def test_hypervisor_relocations_with_only_one_bound_are_record_unavailable(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    hyp_records(ram, kernel)
    result = run_custom(tmp_path, kernel, ram, drop_clean=("__hyp_reloc_end",))
    state = mechanism(result, "KVM hypervisor relocations")
    assert state["state"].startswith("record unavailable (__hyp_reloc_begin .. __hyp_reloc_end")
    assert state["resolved"] is False


def test_an_unreadable_hypervisor_record_is_record_unavailable(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel)
    at = kt.stage4_offset(kernel, "tag_val")
    result = run_custom(tmp_path, kernel, ram, hide=[(at, at + 8)])
    assert row_at(result, HYP_PLACE)["result"] == HYP_UNAVAILABLE
    assert "tag_val could not be read" in row_at(result, HYP_PLACE)["mechanism_note"]


def test_a_hypervisor_record_listed_twice_in_the_reference_is_not_read(tmp_path):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel)
    result = run_custom(tmp_path, kernel, ram, clean_duplicates={"tag_lsb"})
    assert row_at(result, HYP_PLACE)["result"] == HYP_UNAVAILABLE
    assert "tag_lsb is listed more than once" in row_at(result, HYP_PLACE)["mechanism_note"]


# ---- 4. kimage_voffset must be the profile's own image offset ----

def test_a_hypervisor_kimage_voffset_other_than_the_profile_offset_is_conditions_disagree(tmp_path):
    result = hyp_case(tmp_path, voffset=KIMAGE_VOFFSET + 0x1000)
    assert row_at(result, HYP_PLACE)["result"] == HYP_DISAGREE
    assert "is not the kernel image offset" in row_at(result, HYP_PLACE)["mechanism_note"]


def test_hypervisor_relocations_without_the_profile_offset_are_record_unavailable(tmp_path):
    result = hyp_case(tmp_path, image_offset=None)
    assert row_at(result, HYP_PLACE)["result"] == HYP_UNAVAILABLE


def voffset_callback(tmp_path, value, image_offset=kt.IMAGE_OFFSET, names=None, hide=()):
    kernel = callback_kernel("kvm_get_kimage_voffset", 0x1340, 4,
                             [MOVZ_X1_0, MOVK_X1_0_16, MOVK_X1_0_32, MOVK_X1_0_48])
    ram = booted(kernel)
    put(ram, 0x1340, MOVZ_X1_0, MOVK_X1_7000_16, MOVK_X1_FFBF_32, MOVK_X1_FFFF_48)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    record(ram, kernel, "kimage_voffset", value)
    return run_custom(tmp_path, kernel, ram, image_offset=image_offset, names=names, hide=hide)


def test_a_kimage_voffset_callback_with_another_value_than_the_profile_is_conditions_disagree(tmp_path):
    # the words encode 0xffffffbf70000000, as kimage_voffset says, but the profile found 0xffffffbf70001000
    result = voffset_callback(tmp_path, KIMAGE_VOFFSET, image_offset=KIMAGE_VOFFSET + 0x1000)
    row = row_at(result, 0x1344)
    assert row["result"] == "not explained (alternatives: conditions disagree)"
    assert "is not the kernel image offset 0xffffffbf70001000" in row["mechanism_note"]


def test_a_kimage_voffset_callback_without_the_profile_offset_is_record_unavailable(tmp_path):
    result = voffset_callback(tmp_path, KIMAGE_VOFFSET, image_offset=None)
    assert row_at(result, 0x1344)["result"] == "not explained (alternatives: record unavailable)"


def test_an_unreadable_kimage_voffset_is_record_unavailable(tmp_path):
    kernel = kprobe_kernel()
    at = kt.stage4_offset(kernel, "kimage_voffset")
    result = voffset_callback(tmp_path, KIMAGE_VOFFSET, hide=[(at, at + 8)])
    row = row_at(result, 0x1344)
    assert row["result"] == "not explained (alternatives: record unavailable)"
    assert "kimage_voffset could not be read" in row["mechanism_note"]


def test_a_missing_kimage_voffset_is_record_unavailable(tmp_path):
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"kimage_voffset"}
    result = voffset_callback(tmp_path, KIMAGE_VOFFSET, names=names)
    row = row_at(result, 0x1344)
    assert row["result"] == "not explained (alternatives: record unavailable)"
    assert "kimage_voffset is not among the capture's symbols" in row["mechanism_note"]


def test_the_limits_name_the_values_read_with_no_independent_check(tmp_path):
    kernel = kprobe_kernel()
    limits = " ".join(run(tmp_path, kernel, booted(kernel))["document"]["limits"])
    assert "kimage_voffset must equal the kernel image offset the profile found" in limits
    assert "can at most choose a weaker mitigation" in limits


# ---- 6. kprobes are built when a kprobes text symbol is listed ----

def test_kprobes_are_not_built_when_only_the_static_kprobe_table_is_listed(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1608, BRK_4)
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"register_kprobe"}
    result = run(tmp_path, kernel, ram, names=names)
    assert mechanism(result, "kprobes")["state"].startswith("not built (no register_kprobe or "
                                                            "kprobe_breakpoint_handler")


def test_kprobes_are_built_from_kprobe_breakpoint_handler_alone(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    put(ram, 0x1608, BRK_4)
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"register_kprobe"}
    result = run(tmp_path, kernel, ram, names=names,
                 extra=[("kprobe_breakpoint_handler", kt.capture_va(kernel.after + 0x1BA8))])
    assert mechanism(result, "kprobes")["state"] == "applied"


# ---- 7. the ftrace caveat ----

def test_ftrace_states_that_the_ops_list_is_not_read(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30, NOP)
    ftrace_records(ram, kernel, 0x1008, 1 << 31)
    result = run(tmp_path, kernel, ram)
    state = mechanism(result, "ftrace")
    assert any("ftrace_ops_list" in note and "is how ftrace hooking works" in note for note in state["notes"])
    assert "ftrace_ops_list" in row_at(result, 0x100C)["mechanism_note"]


# ---- 5. unknown-handling paths (one test each) ----

def test_a_kprobe_at_the_end_of_text_is_not_in_a_compared_range(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    kprobe(ram, kernel, kernel.etext, NOP)
    assert mechanism(run(tmp_path, kernel, ram), "kprobes")["kprobes_in_compared_ranges"] == 0


def test_an_unaligned_kprobe_address_is_not_a_site(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    kprobe(ram, kernel, 0x1602, NOP)
    state = mechanism(run(tmp_path, kernel, ram), "kprobes")
    assert state["kprobes_read"] == 1
    assert state["kprobes_in_compared_ranges"] == 0


def test_a_kprobe_table_listed_twice_is_not_read(tmp_path):
    kernel, ram = armed()
    result = run(tmp_path, kernel, ram, extra=[("kprobe_table", kt.capture_va(0x1F00))])
    assert mechanism(result, "kprobes")["state"].startswith("record unavailable (kprobe_table is listed more than "
                                                            "once")
    assert row_at(result, 0x1604)["result"] == STATE_UNAVAILABLE


def test_kprobes_are_read_through_the_page_tables_not_the_image_copy(tmp_path):
    kernel, ram = armed()
    image = bytearray(ram)
    struct.pack_into("<I", image, kt.heap_offset(kernel, 0) + 0x48, MOVZ_X0_1)   # a different saved opcode
    result = run_custom(tmp_path, kernel, ram, image_ram=image)
    assert address(0x1604) not in rows_by_address(result)
    assert by_mechanism(result)["kprobes"] == 1


def test_ftrace_pages_are_read_through_the_page_tables_not_the_image_copy(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 0)
    image = bytearray(ram)
    struct.pack_into("<I", image, kt.heap_offset(kernel, 0x100) + 0x10, 0)    # no records in the image copy
    result = run_custom(tmp_path, kernel, ram, image_ram=image)
    assert mechanism(result, "ftrace")["state"] == "applied"


def test_the_kprobe_walk_stops_at_its_limit():
    memory = {0x2000: 0x3000, 0x2008: 0x10, 0x3008: 0x20}     # bucket 0: two probes, addr at 8, no next after
    offsets = {("hlist_head", "first"): 0, ("hlist_node", "next"): 0, ("kprobe", "hlist"): 0,
               ("kprobe", "addr"): 8, ("kprobe", "opcode"): 16, ("kprobe", "flags"): 20}

    def read_u(va, _size):
        if va == 0x1000:
            return 0x2000
        return memory.get(va, 0)

    probes, problems = kprobesites.read_table(read_u, 0x1000, offsets, limit=1)
    assert len(probes) == 1
    assert problems == ["more than 1 kprobes; the walk stopped at kprobe_table[0]"]


def test_an_ftrace_record_with_tramp_en_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 1 << 27)    # FTRACE_FL_TRAMP_EN
    assert row_at(run(tmp_path, kernel, ram), 0x1008)["result"] == "not explained (ftrace: record unavailable)"


def test_an_ftrace_record_with_direct_en_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 1 << 23)    # FTRACE_FL_DIRECT_EN
    assert row_at(run(tmp_path, kernel, ram), 0x1008)["result"] == "not explained (ftrace: record unavailable)"


def test_a_repeated_ftrace_record_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 0)
    page, recs = kt.heap_offset(kernel, 0x100), kt.heap_offset(kernel, 0x200)
    struct.pack_into("<QQI", ram, page, 0, kt.capture_va(recs), 2)
    struct.pack_into("<QQ", ram, recs + 16, kt.capture_va(0x100C), 0)
    result = run(tmp_path, kernel, ram)
    assert row_at(result, 0x1008)["result"] == "not explained (ftrace: record unavailable)"
    assert "1 repeated" in mechanism(result, "ftrace")["state"]


def test_the_ftrace_call_word_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    kernel.extra_symbols = kernel.extra_symbols + [("ftrace_call", 0x1904)]
    ram = booted(kernel)
    put(ram, 0x1904, MOVZ_X0_1)
    ftrace_records(ram, kernel, 0x1008, 0)
    put(ram, 0x1008, MOV_X9_X30)
    row = row_at(run(tmp_path, kernel, ram), 0x1904)
    assert row["result"] == "not explained (ftrace: record unavailable)"
    assert "the tracer function written here is not read" in row["mechanism_note"]


def test_an_unreadable_ftrace_page_list_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    struct.pack_into("<Q", ram, kt.stage4_offset(kernel, "ftrace_pages_start"), 0xFFFFFF8000001000)
    result = run(tmp_path, kernel, ram)
    assert "could not be read" in mechanism(result, "ftrace")["state"]


def test_an_ftrace_page_cut_short_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    page = kernel.after + 0x2000 - 8          # its next pointer is the last word of the capture
    struct.pack_into("<Q", ram, kt.stage4_offset(kernel, "ftrace_pages_start"), kt.capture_va(page))
    result = run(tmp_path, kernel, ram)
    assert mechanism(result, "ftrace")["state"].startswith("record unavailable (the ftrace page at")


def test_a_disabled_ftrace_record_calling_ftrace_regs_caller_is_conditions_disagree(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30, BL_100C_TO_1910)
    ftrace_records(ram, kernel, 0x1008, 0)
    row = row_at(run(tmp_path, kernel, ram), 0x100C)
    assert row["result"] == "not explained (ftrace: conditions disagree)"


def test_ftrace_is_built_when_only_the_capture_names_ftrace_caller(tmp_path):
    kernel = standard(alternative=False, jump=False)
    kernel.extra_symbols = [("ftrace_caller", 0x1900), ("ftrace_regs_caller", 0x1910)]
    ram = booted(kernel)
    state = mechanism(run(tmp_path, kernel, ram), "ftrace")
    assert state["state"].startswith("record unavailable (__start_mcount_loc")


def test_ftrace_is_built_when_only_the_reference_has_mcount_loc(tmp_path):
    kernel = standard(alternative=False, jump=False)
    kernel.mcount = [0x1008, 0]
    ram = booted(kernel)
    state = mechanism(run(tmp_path, kernel, ram), "ftrace")
    assert state["state"].startswith("record unavailable (the reference does not name ftrace_caller")


def test_an_ftrace_entry_out_of_branch_range_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    kernel.extra_symbols = [("ftrace_caller", 0x1900), ("ftrace_regs_caller", 0x9000000)]   # 144 MiB away
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 0)
    row = row_at(run(tmp_path, kernel, ram), 0x1008)
    assert row["result"] == "not explained (ftrace: record unavailable)"
    assert "out of range" in row["mechanism_note"]


def test_ftrace_without_the_size_of_dyn_ftrace_is_record_unavailable(tmp_path):
    kernel = ftrace_kernel()
    ram = booted(kernel)
    put(ram, 0x1008, MOV_X9_X30)
    ftrace_records(ram, kernel, 0x1008, 0)
    result = run(tmp_path, kernel, ram, sizes={})
    assert mechanism(result, "ftrace")["state"] == ("record unavailable (the size of struct dyn_ftrace is not in "
                                                    "the BTF)")


def callback_case(tmp_path, name, words_in_clean, words_in_ram, n_words, values=None, names=None, extra=(),
                  hide_record=None):
    kernel = callback_kernel(name, 0x1340, n_words, words_in_clean)
    ram = booted(kernel)
    put(ram, 0x1340, *words_in_ram)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    for record_name, (value, size) in (values or {}).items():
        record(ram, kernel, record_name, value, size)
    hide = []
    if hide_record:
        at = kt.stage4_offset(kernel, hide_record)
        hide.append((at, at + 8))
    return run_custom(tmp_path, kernel, ram, names=names, extra=extra, hide=hide)


ALT_UNAVAILABLE = "not explained (alternatives: record unavailable)"


def test_an_unreadable_system_bhb_mitigations_is_record_unavailable(tmp_path):
    result = callback_case(tmp_path, "spectre_bhb_patch_loop_mitigation_enable", [B_PLUS_8], [NOP], 1,
                           values={"system_bhb_mitigations": (1, 8)}, hide_record="system_bhb_mitigations")
    row = row_at(result, 0x1340)
    assert row["result"] == ALT_UNAVAILABLE
    assert "system_bhb_mitigations could not be read" in row["mechanism_note"]


def test_a_system_bhb_mitigations_listed_twice_is_not_read(tmp_path):
    result = callback_case(tmp_path, "spectre_bhb_patch_loop_mitigation_enable", [B_PLUS_8], [NOP], 1,
                           values={"system_bhb_mitigations": (1, 8)},
                           extra=[("system_bhb_mitigations", kt.capture_va(0x1F00))])
    row = row_at(result, 0x1340)
    assert row["result"] == ALT_UNAVAILABLE
    assert "system_bhb_mitigations is listed more than once" in row["mechanism_note"]


def test_smccc_with_no_conduit_does_not_explain_an_hvc(tmp_path):
    result = callback_case(tmp_path, "smccc_patch_fw_mitigation_conduit", [NOP], [HVC_0], 1,
                           values={"smccc_version": (0x10001, 4), "smccc_conduit": (0, 4)})
    assert row_at(result, 0x1340)["result"] == "not explained"


def test_an_unreadable_smccc_conduit_is_record_unavailable(tmp_path):
    result = callback_case(tmp_path, "smccc_patch_fw_mitigation_conduit", [NOP], [HVC_0], 1,
                           values={"smccc_version": (0x10001, 4), "smccc_conduit": (2, 4)},
                           hide_record="smccc_conduit")
    row = row_at(result, 0x1340)
    assert row["result"] == ALT_UNAVAILABLE
    assert "smccc_version or smccc_conduit could not be read" in row["mechanism_note"]


def test_an_unreadable_kasan_flag_is_record_unavailable(tmp_path):
    result = callback_case(tmp_path, "kasan_hw_tags_enable", [MOVZ_X0_1], [NOP], 1,
                           values={"kasan_flag_enabled": (1, 4)}, hide_record="kasan_flag_enabled")
    row = row_at(result, 0x1340)
    assert row["result"] == ALT_UNAVAILABLE
    assert "kasan_flag_enabled could not be read" in row["mechanism_note"]


def test_a_missing_kasan_flag_is_record_unavailable(tmp_path):
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"kasan_flag_enabled"}
    result = callback_case(tmp_path, "kasan_hw_tags_enable", [MOVZ_X0_1], [MOVZ_X0_1 + 0x20], 1, names=names)
    row = row_at(result, 0x1340)
    assert row["result"] == ALT_UNAVAILABLE
    assert "kasan_flag_enabled is not listed once" in row["mechanism_note"]


def test_a_missing_ctr_el0_record_is_record_unavailable(tmp_path):
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"arm64_ftr_reg_ctrel0"}
    result = callback_case(tmp_path, "kvm_compute_final_ctr_el0", [MOVZ_X1_0, MOVK_X1_0_16, MOVK_X1_0_32,
                                                                   MOVK_X1_0_48],
                           [MOVZ_X1_0 + 0x20], 4, names=names)
    row = row_at(result, 0x1340)
    assert row["result"] == ALT_UNAVAILABLE
    assert "arm64_ftr_reg_ctrel0 is not listed once" in row["mechanism_note"]


def test_an_unreadable_max_bhb_k_is_record_unavailable(tmp_path):
    result = callback_case(tmp_path, "spectre_bhb_patch_loop_iter", [MOV_X3_32], [MOV_X3_24], 1,
                           values={"spectre_bhb_loop_affected.max_bhb_k": (24, 1)},
                           hide_record="spectre_bhb_loop_affected.max_bhb_k")
    row = row_at(result, 0x1340)
    assert row["result"] == ALT_UNAVAILABLE
    assert "spectre_bhb_loop_affected.max_bhb_k could not be read" in row["mechanism_note"]


def test_max_bhb_k_is_also_read_under_its_plain_name(tmp_path):
    kernel = kprobe_kernel()
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"spectre_bhb_loop_affected.max_bhb_k"}
    at = kt.capture_va(kt.stage4_offset(kernel, "spectre_bhb_loop_affected.max_bhb_k"))
    result = callback_case(tmp_path, "spectre_bhb_patch_loop_iter", [MOV_X3_32], [MOV_X3_24], 1,
                           values={"spectre_bhb_loop_affected.max_bhb_k": (24, 1)}, names=names,
                           extra=[("max_bhb_k", at)])
    assert address(0x1340) not in rows_by_address(result)


def test_a_callback_with_no_symbol_at_its_address_is_named_by_address(tmp_path):
    kernel = standard(alternative=False, jump=False)
    kernel.alts = [(0x1340, 0x1704, ALT_CB_BIT | ALT_CAP, 4, 0)]     # no symbol at 0x1704
    ram = booted(kernel)
    put(ram, 0x1340, MOVZ_X0_1)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    row = row_at(run(tmp_path, kernel, ram), 0x1340)
    assert row["result"] == "not explained (alternatives: callback not modelled)"
    assert "is not a unique symbol of the reference" in row["mechanism_note"]


def test_a_callback_site_running_past_the_compared_range_is_record_unavailable(tmp_path):
    kernel = callback_kernel("spectre_bhb_patch_clearbhb", kprobe_kernel().etext - 4, 2)
    ram = booted(kernel)
    put(ram, kernel.etext - 4, NOP)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    record(ram, kernel, "system_bhb_mitigations", 0)
    row = row_at(run(tmp_path, kernel, ram), kernel.etext - 4)
    assert row["result"] == ALT_UNAVAILABLE
    assert "runs outside the compared range" in row["mechanism_note"]


def test_hypervisor_relocations_are_applied_before_the_alternatives_copy_them(tmp_path):
    # an alternative whose replacement is the hypervisor relocation place copies the relocated value
    kernel = hyp_kernel()
    kernel.alts = [(0x1300, HYP_PLACE, ALT_CAP, 8, 8)]
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    struct.pack_into("<Q", ram, 0x1300, HYP_VALUE)
    hyp_records(ram, kernel)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    result = run(tmp_path, kernel, ram)
    assert address(0x1300) not in rows_by_address(result)
    assert address(HYP_PLACE) not in rows_by_address(result)
    assert HYP_KIMG != HYP_VALUE


def test_a_kprobe_at_a_jump_label_site_whose_table_is_unread_is_conditions_disagree(tmp_path):
    # the capture's __jump_table cannot be read, so jump labels leave the site undecided; it is still a jump label
    # site, which register_kprobe refuses
    kernel = standard(alternative=False)
    kernel.functions.append(("simulate_b_bl", SIMULATE_AT, 0x10))
    ram = booted(kernel)
    put(ram, 0x1504, BRK_4)
    kprobe(ram, kernel, 0x1504, NOP)
    table = kernel.after + 0xA00
    result = run_custom(tmp_path, kernel, ram, hide=[(table, table + 16)])
    row = row_at(result, 0x1504)
    assert "kprobes: conditions disagree" in row["result"]
    assert "jump label site" in row["mechanism_note"]


def test_kprobes_are_built_when_only_the_reference_names_register_kprobe(tmp_path):
    kernel, ram = armed()
    names = {n for n, _o in kt.STAGE4_RECORDS} - {"register_kprobe"}
    result = run_custom(tmp_path, kernel, ram, names=names,
                        clean_symbols={"register_kprobe": kt.TEXT_VA + 0x1790})
    assert mechanism(result, "kprobes")["state"] == "applied"
    assert by_mechanism(result)["kprobes"] == 1


def test_a_kimage_voffset_listed_twice_is_not_read(tmp_path):
    result = hyp_case_extra(tmp_path, extra=[("kimage_voffset", kt.capture_va(0x1F00))])
    row = row_at(result, HYP_PLACE)
    assert row["result"] == HYP_UNAVAILABLE
    assert "kimage_voffset is listed more than once" in row["mechanism_note"]


def hyp_case_extra(tmp_path, extra):
    kernel = hyp_kernel()
    ram = booted(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel)
    return run_custom(tmp_path, kernel, ram, extra=extra)


def test_a_rodata_text_part_starting_before_etext_is_not_compared(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    result = run_custom(tmp_path, kernel, ram, clean_symbols={"__entry_tramp_text_start": kt.TEXT_VA + 0x1F00,
                                                              "__entry_tramp_text_end": kt.TEXT_VA + 0x1F40})
    rodata = [r for r in result["document"]["regions"] if r["name"] == textcmp.RODATA_REGION]
    assert rodata[0]["state"].startswith("not compared")


def test_a_disarmed_kprobe_site_is_not_also_given_the_no_probe_note(tmp_path):
    kernel, ram = armed(flags=2)
    row = row_at(run(tmp_path, kernel, ram), 0x1604)
    assert "BRK #4 in place but the probe is disarmed" in row["mechanism_note"]
    assert "with no probe at its address" not in row["mechanism_note"]


def test_adrp_offset_beyond_2_gib_wraps_as_the_kernel_s32_does():
    # adrp x0, .+0x80000 pages: immhi 0x20000, immlo 0; aarch64_insn_adrp_get_offset returns s32, so 2 GiB
    # wraps to -2 GiB
    assert alternatives.adrp_offset(0x90400000) == -0x80000000
    # adrp x0, .+0x7ffff pages stays positive: 0x7ffff000
    assert alternatives.adrp_offset(0xF03FFFE0) == 0x7FFFF000


def test_the_idmap_physical_address_includes_the_slide(tmp_path):
    # With the image offset 0xffffff8008002700, __hyp_idmap_text_start (link _text + 0x1700) is at physical
    # 0x3fffff000 + the slide 0x1234000 = 0x4001233000: bit 38 set (it would be clear without the slide), so
    # kvm_compute_layout leaves bit 38 of tag_val << tag_lsb clear: tag_val 1 with tag_lsb 36.
    # (HYP_KIMG - 0xffffff8008002700 - HYP_MEMSTART) & (2^36 - 1) = 0xf81232a00, | 1 << 36 = 0x1f81232a00
    offset = 0xFFFFFF8008002700
    symbols = {"__hyp_idmap_text_start": kt.TEXT_VA + 0x1700, "__hyp_idmap_text_end": kt.TEXT_VA + 0x1710}
    result = hyp_case(tmp_path, clean_symbols=symbols, image_offset=offset, voffset=offset, tag_val=1,
                      value=0x0000001F81232A00)
    assert address(HYP_PLACE) not in rows_by_address(result)
    assert by_mechanism(result)["KVM hypervisor relocations"] == 2


def test_a_kprobe_slot_is_read_through_the_page_tables_not_the_image_copy(tmp_path):
    kernel = kprobe_kernel()
    ram = booted(kernel)
    slot = with_slot(ram)
    put(ram, 0x1604, BRK_4)
    kprobe(ram, kernel, 0x1604, NOP, ainsn=slot_ainsn(slot))
    image = bytearray(ram)
    put(image, SLOT_OFFSET, NOP, NOP)          # the image copy is not what the page tables map
    result = run_custom(tmp_path, kernel, ram, image_ram=image)
    assert address(0x1604) not in rows_by_address(result)

