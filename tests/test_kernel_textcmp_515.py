"""Stage 4 of the kernel reference design: the explanation mechanisms on a 5.15-shaped Image reference.

stage 4. Linux v5.15 names no __rela_start or __relr_start (its
linker script defines the absolute __rela_offset and __rela_size, which kallsyms drops), so an Image reference of a
5.15 kernel finds its relocation tables from the 32-bit literals that __relocate_kernel loads; and a 5.15
alternatives table marks a callback by the capability number ARM64_CB_PATCH, not by bit 15.

Every input is synthetic (tests/kernel_text_fixture.py): a toy kernel whose symbols leave out the four linker
symbols of the relocation tables. Expected words are constants written here, each with the instruction it
encodes; none is made by the code under test.
"""

from __future__ import annotations

import struct

import pytest

from unbreakableforensics.kernel import cleanref, textcmp

import kernel_text_fixture as kt
from test_kernel_bootimg_reference import add_own_kallsyms, boot_image_reference, vmlinux_reference
from test_kernel_textcmp import booted, put, rows_by_address, address, standard
from test_kernel_textcmp_stage4 import (ALT_RECORDS, B_PLUS_8, CALLBACK_AT, HYP_PLACE, HYP_VALUE, NOP, OFFSETS,
                                        bitmaps, hyp_records, record)


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the symbol floor and share are lowered, as in the other text tests."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.3)


RELOCATE_AT = 0x1900          # where the toy kernel puts __relocate_kernel
LITERALS_AT = 0x1940          # its literal pool
RET = 0xD65F03C0              # ret
LINKER_NAMES = ("__rela_start", "__rela_end", "__relr_start", "__relr_end")
CB_PATCH = 40                 # ARM64_CB_PATCH (ARM64_NCAPS) of the toy build: above every capability it uses
ALT_CAP = 5


class Kernel515(kt.Kernel):
    """The toy kernel with no __rela_start, __rela_end, __relr_start or __relr_end, as kallsyms at v5.15 lists it."""

    def symbols(self):
        return [row for row in super().symbols() if row[0] not in LINKER_NAMES]


def ldr_w_literal(register: int, pc: int, literal: int) -> int:
    """ldr w<register>, <literal> (LDR literal, 32-bit): 0x18000000 | imm19 << 5 | Rt, imm19 = (literal - pc) / 4."""
    return 0x18000000 | (((literal - pc) // 4) & 0x7FFFF) << 5 | register


def relocate_kernel(kernel, values, registers=(9, 10, 9, 10)):
    """Write __relocate_kernel: one 32-bit literal load per value (into ``registers``), then RET; the pool after it."""
    for i, value in enumerate(values):
        pc = RELOCATE_AT + 4 * i
        kernel.word(pc, ldr_w_literal(registers[i], pc, LITERALS_AT + 4 * i))
        kernel.word(LITERALS_AT + 4 * i, value)
    kernel.word(RELOCATE_AT + 4 * len(values), RET)
    kernel.functions.append(("__relocate_kernel", RELOCATE_AT, 0x40))


def kernel_515(relr=False, function=True, registers=(9, 10, 9, 10), relr_gap=0):
    """standard() with its relocation tables where 5.15 puts them: RELA, then RELR right after it (``relr_gap``
    bytes later in a broken build), found only through __relocate_kernel."""
    kernel = standard(alternative=False, jump=False)
    kernel.__class__ = Kernel515
    kernel.relr = []
    rela_start = kernel.after + 0x400
    rela_size = 24 * len(kernel.rela)
    values = [rela_start, rela_size]
    if relr:
        relr_start = rela_start + rela_size + relr_gap
        kernel.quad(relr_start, kt.TEXT_VA + 0x1810)   # address entry
        kernel.quad(relr_start + 8, 0x5)               # bitmap with bit 2: 0x1818 + 8 = 0x1820
        values += [relr_start, 16]
    else:
        kernel.quad(0x1810, 0)                         # no RELR: those places hold nothing to relocate
        kernel.quad(0x1820, 0)
    if function:
        relocate_kernel(kernel, values, registers)
    return kernel


def booted_515(kernel, relr=False):
    """The capture: the clean bytes with the relocations a boot at kt.SLIDE writes."""
    ram = booted(kernel)
    if not relr:
        struct.pack_into("<Q", ram, 0x1810, 0)
        struct.pack_into("<Q", ram, 0x1820, 0)
    return ram


def level2(tmp_path, kernel):
    """The kernel as a boot image whose own kallsyms tables are the only symbols (level 2, as the OnePlus 11)."""
    kernel.finish()
    add_own_kallsyms(kernel)
    reference = boot_image_reference(tmp_path, kernel)
    assert reference.level == 2 and "__rela_start" not in reference.symbols
    return reference


def run(reference, kernel, ram, extra=()):
    profile, reader = kt.capture(kernel, ram, extra_symbols=list(extra), offsets=OFFSETS, sizes=kt.STAGE4_SIZES)
    try:
        return textcmp.run(reference, profile, reader, modules=[kt.module()])
    finally:
        reference.close()


def relocation(result):
    return result["document"]["mechanisms"]["relocation"]


def by_mechanism(result):
    return result["document"]["regions"][0]["explained_by_mechanism"]


# ---- relocation from the Image's own RELA table ----

def test_a_rela_table_found_from_relocate_kernel_explains_its_places_without_linker_symbols(tmp_path):
    kernel = kernel_515()
    reference = level2(tmp_path, kernel)
    result = run(reference, kernel, booted_515(kernel))
    assert result["document"]["verification"]["result"] == "accepted"
    assert relocation(result)["state"] == "applied"
    assert "__relocate_kernel" in relocation(result)["located_by"]
    assert "head.S at v5.15" in relocation(result)["basis"]
    assert relocation(result)["rela_entries"] == 2 and relocation(result)["rela_places"] == 1
    assert "CONFIG_RELR not set" in " ".join(relocation(result)["notes"])
    assert by_mechanism(result) == {"relocation": 2}
    assert result["rows"] == []


def test_a_relr_table_right_after_rela_is_found_and_both_are_applied(tmp_path):
    kernel = kernel_515(relr=True)
    reference = level2(tmp_path, kernel)
    result = run(reference, kernel, booted_515(kernel, relr=True))
    assert relocation(result)["state"] == "applied"
    assert relocation(result)["relr_entries"] == 2 and relocation(result)["relr_places"] == 2
    assert by_mechanism(result) == {"relocation": 4}   # 0x1800 both words; 0x1810 and 0x1820 their low words
    assert result["rows"] == []


def test_a_level_1_image_is_placed_and_relocated_with_the_rela_table_found_from_relocate_kernel(tmp_path):
    kernel = kernel_515()
    kernel.finish()
    bare = tmp_path / "Image"
    bare.write_bytes(bytes(kernel.data))
    reference = cleanref.load(bare)
    assert reference.symbol_source == "none"
    result = run(reference, kernel, booted_515(kernel))
    assert result["document"]["verification"]["result"] == "accepted"
    assert result["document"]["reference_level"] == 1
    assert relocation(result)["state"] == "applied"
    assert result["rows"] == []


# ---- no table found: unavailable, with the reason ----

def test_without_relocate_kernel_relocation_stays_unavailable_and_the_slid_pointer_is_not_explained(tmp_path):
    kernel = kernel_515(function=False)
    reference = level2(tmp_path, kernel)
    result = run(reference, kernel, booted_515(kernel))
    state = relocation(result)["state"]
    assert state.startswith("record unavailable")
    assert "__relocate_kernel is not among the reference's symbols" in state
    row = rows_by_address(result)[address(0x1800)]
    assert row["result"] == "not explained"
    assert "differs by exactly the slide; relocation table not available" in row["mechanism_note"]
    assert "relocation" not in by_mechanism(result)


def test_relocate_kernel_loading_other_registers_is_not_read_as_the_tables(tmp_path):
    kernel = kernel_515(registers=(9, 11))
    reference = level2(tmp_path, kernel)
    result = run(reference, kernel, booted_515(kernel))
    state = relocation(result)["state"]
    assert state.startswith("record unavailable")
    assert "not w9 and w10" in state
    assert rows_by_address(result)[address(0x1800)]["result"] == "not explained"


def test_a_relr_table_that_does_not_start_where_rela_ends_is_not_used(tmp_path):
    kernel = kernel_515(relr=True, relr_gap=8)
    reference = level2(tmp_path, kernel)
    result = run(reference, kernel, booted_515(kernel, relr=True))
    state = relocation(result)["state"]
    assert state.startswith("record unavailable")
    assert "does not start where RELA ends" in state
    assert "relocation" not in by_mechanism(result)


def test_a_level_1_image_with_no_relocate_kernel_and_no_rela_start_is_refused_with_the_reason(tmp_path):
    kernel = kernel_515(function=False)
    kernel.finish()
    bare = tmp_path / "Image"
    bare.write_bytes(bytes(kernel.data))
    result = run(cleanref.load(bare), kernel, booted_515(kernel))
    assert result["document"]["verification"]["result"] == "refused"
    reason = result["document"]["verification"]["reason"]
    assert "__relocate_kernel" in reason and "link address cannot be found" in reason


# ---- KVM hypervisor relocations, once the kernel's own relocation is applied ----

def test_hypervisor_relocations_run_on_a_515_image_once_its_rela_table_is_found(tmp_path):
    kernel = standard(alternative=False, jump=False)
    kernel.__class__ = Kernel515
    kernel.relr = []
    kernel.quad(0x1810, 0)
    kernel.quad(0x1820, 0)
    kernel.hyp = [HYP_PLACE]
    kernel.rela = kernel.rela + [(HYP_PLACE, kt.R_AARCH64_RELATIVE, kt.TEXT_VA + 0x1100)]
    relocate_kernel(kernel, [kernel.after + 0x400, 24 * len(kernel.rela)])
    reference = level2(tmp_path, kernel)
    ram = booted_515(kernel)
    struct.pack_into("<Q", ram, HYP_PLACE, HYP_VALUE)
    hyp_records(ram, kernel)
    extra = list(kt.record_symbols(kernel, names=ALT_RECORDS)) + list(kt.stage4_symbols(kernel))
    result = run(reference, kernel, ram, extra)
    hyp = result["document"]["mechanisms"]["KVM hypervisor relocations"]
    assert hyp["state"] == "applied"
    assert address(HYP_PLACE) not in rows_by_address(result)
    assert by_mechanism(result)["KVM hypervisor relocations"] == 2


# ---- alternatives: callbacks marked by ARM64_CB_PATCH ----

def alternatives_515(name, entries):
    """A System.map reference kernel whose alternatives table is in the 5.15 form; ``name`` is the callback."""
    kernel = standard(alternative=False, jump=False)
    kernel.functions.append((name, CALLBACK_AT, 0x10))
    kernel.alts = list(entries)
    return kernel


def run_alternatives(tmp_path, kernel, ram):
    extra = list(kt.record_symbols(kernel, names=ALT_RECORDS)) + list(kt.stage4_symbols(kernel))
    return run(kernel.load(tmp_path), kernel, ram, extra)


def test_a_515_callback_marked_by_arm64_cb_patch_runs_although_its_number_is_clear_in_applied_alternatives(tmp_path):
    kernel = alternatives_515("spectre_bhb_patch_fw_mitigation_enabled",
                              [(0x1300, 0x1400, ALT_CAP, 4, 4), (0x1340, CALLBACK_AT, CB_PATCH, 4, 0)])
    kernel.word(0x1400, 0xD5033E9F)    # dsb st, the ordinary entry's replacement
    kernel.word(0x1340, B_PLUS_8)      # b .+8, the callback site as compiled
    ram = booted(kernel)
    put(ram, 0x1300, 0xD5033E9F)       # capability 5 applied: dsb st copied in
    put(ram, 0x1340, NOP)              # the callback, with BHB_FW set: nop
    bitmaps(ram, kernel, 1 << ALT_CAP)  # bit 40 (ARM64_CB_PATCH) is clear, as the kernel leaves it
    record(ram, kernel, "system_bhb_mitigations", 2)
    result = run_alternatives(tmp_path, kernel, ram)
    alts = result["document"]["mechanisms"]["alternatives"]
    assert alts["callback_marking"].startswith("ARM64_CB_PATCH, read as cpufeature 40")
    assert alts["callbacks"] == {"spectre_bhb_patch_fw_mitigation_enabled": 1}
    assert address(0x1340) not in rows_by_address(result)
    assert address(0x1300) not in rows_by_address(result)
    assert by_mechanism(result)["alternatives"] == 2


def test_a_515_callback_whose_records_say_unchanged_does_not_explain_a_nop(tmp_path):
    kernel = alternatives_515("spectre_bhb_patch_fw_mitigation_enabled",
                              [(0x1300, 0x1400, ALT_CAP, 4, 4), (0x1340, CALLBACK_AT, CB_PATCH, 4, 0)])
    kernel.word(0x1340, B_PLUS_8)
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    record(ram, kernel, "system_bhb_mitigations", 1)   # BHB_LOOP only: this callback leaves the site
    result = run_alternatives(tmp_path, kernel, ram)
    assert rows_by_address(result)[address(0x1340)]["result"] == "not explained"


def test_a_515_callback_of_a_name_not_modelled_is_callback_not_modelled(tmp_path):
    kernel = alternatives_515("arm64_update_smccc_conduit",
                              [(0x1300, 0x1400, ALT_CAP, 4, 4), (0x1340, CALLBACK_AT, CB_PATCH, 4, 0)])
    kernel.word(0x1340, B_PLUS_8)
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    result = run_alternatives(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1340)]
    assert row["result"] == "not explained (alternatives: callback not modelled)"
    assert "ARM64_CB_PATCH (40), callback arm64_update_smccc_conduit" in row["mechanism_note"]


def test_a_table_whose_highest_number_also_has_an_ordinary_entry_is_not_read_as_callbacks(tmp_path):
    kernel = alternatives_515("spectre_bhb_patch_fw_mitigation_enabled",
                              [(0x1300, 0x1400, CB_PATCH, 4, 4), (0x1340, CALLBACK_AT, CB_PATCH, 4, 0)])
    kernel.word(0x1340, B_PLUS_8)
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    bitmaps(ram, kernel, 1 << ALT_CAP)
    record(ram, kernel, "system_bhb_mitigations", 2)
    result = run_alternatives(tmp_path, kernel, ram)
    alts = result["document"]["mechanisms"]["alternatives"]
    assert alts["callback_marking"].startswith("no callback entries")
    assert alts["callbacks"] == {}
    assert rows_by_address(result)[address(0x1340)]["result"].startswith("not explained")


# ---- the 6.1 and vmlinux paths are unchanged ----

def test_a_bit_15_callback_table_keeps_the_6_1_rule(tmp_path):
    kernel = alternatives_515("spectre_bhb_patch_fw_mitigation_enabled",
                              [(0x1340, CALLBACK_AT, 0x8000 | ALT_CAP, 4, 0)])
    kernel.word(0x1340, B_PLUS_8)
    ram = booted(kernel)
    put(ram, 0x1340, NOP)
    bitmaps(ram, kernel, 0)    # capability 5 clear: at 6.1 the callback did not run
    record(ram, kernel, "system_bhb_mitigations", 2)
    result = run_alternatives(tmp_path, kernel, ram)
    alts = result["document"]["mechanisms"]["alternatives"]
    assert alts["callback_marking"].startswith("bit 15 of cpufeature")
    row = rows_by_address(result)[address(0x1340)]
    assert row["result"] == "not explained"
    assert "capability 5 is clear in applied_alternatives" in row["mechanism_note"]


def test_a_reference_that_names_its_relocation_tables_is_relocated_by_symbol_as_before(tmp_path):
    kernel = standard()
    relocate_kernel(kernel, [0x1234, 0x7])   # nonsense literals: never read while the symbols name the tables
    result = run(kernel.load(tmp_path), kernel, booted(kernel), kt.record_symbols(kernel))
    assert relocation(result)["state"] == "applied"
    assert "located_by" not in relocation(result)
    assert "head.S at v6.1" in relocation(result)["basis"]
    assert by_mechanism(result)["relocation"] == 4   # 0x1800 both words; 0x1810 and 0x1820 their low words


def test_a_vmlinux_reference_is_relocated_by_symbol_as_before(tmp_path):
    kernel = standard()
    relocate_kernel(kernel, [0x1234, 0x7])   # nonsense literals: never read while the symbols name the tables
    reference = vmlinux_reference(tmp_path, kernel)
    assert reference.kind == "vmlinux"
    result = run(reference, kernel, booted(kernel), kt.record_symbols(kernel))
    assert relocation(result)["state"] == "applied"
    assert "located_by" not in relocation(result)
    assert "head.S at v6.1" in relocation(result)["basis"]
    assert by_mechanism(result)["relocation"] == 4   # 0x1800 both words; 0x1810 and 0x1820 their low words


def test_an_empty_rela_table_and_a_relr_table_after_it_explain_the_relr_places(tmp_path):
    # the shape the OnePlus 11 build was reported to have (order 29): RELR holds the relocations, RELA none
    kernel = standard(alternative=False, jump=False)
    kernel.__class__ = Kernel515
    kernel.rela = []
    kernel.relr = []
    relr_start = kernel.after + 0x400
    kernel.quad(relr_start, kt.TEXT_VA + 0x1810)   # address entry
    kernel.quad(relr_start + 8, 0x5)               # bitmap with bit 2: 0x1818 + 8 = 0x1820
    relocate_kernel(kernel, [relr_start, 0, relr_start, 16])
    reference = level2(tmp_path, kernel)
    ram = booted(kernel)
    struct.pack_into("<Q", ram, 0x1810, 0xFFFFFFC009235200)   # _text + 0x1200 + slide
    struct.pack_into("<Q", ram, 0x1820, 0xFFFFFFC009235300)   # _text + 0x1300 + slide
    result = run(reference, kernel, ram)
    assert relocation(result)["state"] == "applied"
    assert relocation(result)["rela_entries"] == 0 and relocation(result)["relr_places"] == 2
    assert by_mechanism(result) == {"relocation": 2}   # the low word of each place
    assert result["rows"] == []


def test_a_relr_table_that_starts_with_a_bitmap_is_not_used(tmp_path):
    kernel = kernel_515(relr=True)
    relr_start = kernel.after + 0x400 + 24 * len(kernel.rela)
    kernel.quad(relr_start, 0x5)                   # a bitmap where the first address entry must be
    reference = level2(tmp_path, kernel)
    result = run(reference, kernel, booted_515(kernel, relr=True))
    state = relocation(result)["state"]
    assert state.startswith("record unavailable")
    assert "starts with a bitmap" in state
