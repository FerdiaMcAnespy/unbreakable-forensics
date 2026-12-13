"""Relocation on a 5.10-shaped vmlinux reference that names no __rela_start or __relr_start.

Google's 5.10 GKI vmlinux was accepted as a reference, but its fingerprint said "relocation not masked, record
unavailable": Linux v5.10, like v5.15, defines only the absolute __rela_offset, __rela_size,
__relr_offset and __relr_size (https://github.com/torvalds/linux/blob/v5.10/arch/arm64/kernel/vmlinux.lds.S
lines 213 to 226), and __relocate_kernel loads them as 32-bit literals
(https://github.com/torvalds/linux/blob/v5.10/arch/arm64/kernel/head.S lines 853 to 955). A vmlinux also has
the section headers .rela.dyn and .relr.dyn, which are read first and checked against those literals.

Every input is synthetic: the toy kernel of tests/kernel_text_fixture.py written as a vmlinux whose symbol
table leaves out the four linker symbols. Expected values are constants written here.
"""

from __future__ import annotations

import pytest

from unbreakableforensics.kernel import cleanref, fingerprint

import clean_kernel_fixture as fx
import kernel_text_fixture as kt
from test_kernel_textcmp import address, rows_by_address
from test_kernel_textcmp_515 import booted_515, by_mechanism, kernel_515, relocation, run

SHT_PROGBITS, SHT_RELA, SHT_RELR = 1, 4, 19


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the symbol floor and share are lowered, as in the other text tests."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.3)


def tables_of(kernel, relr: bool):
    """Where kernel_515 put the tables, as offsets from _text: RELA, then RELR right after it."""
    rela_start = kernel.after + 0x400
    rela_end = rela_start + 24 * len(kernel.rela)
    return (rela_start, rela_end), ((rela_end, rela_end + 16) if relr else None)


def vmlinux_510(tmp_path, kernel, rela=None, relr=None, rela_type=SHT_RELA):
    """The kernel as a vmlinux with .rela.dyn and .relr.dyn section headers where given (offsets from _text)."""
    kernel.finish()
    data = bytes(kernel.data)
    names = []
    for row in kernel.symbols():
        if row[4] not in names:
            names.append(row[4])
    sections = []
    for name in names:
        if name == ".notes":
            sections.append((name, 7, kernel.after + 0x100, 0x24))
        elif name == ".bss":
            sections.append((name, 8, kernel.image_size, 0x1000))
        else:
            sections.append((name, SHT_PROGBITS, 0, 0x10))
    if rela is not None:
        sections.append((".rela.dyn", rela_type, rela[0], rela[1] - rela[0]))
    if relr is not None:
        sections.append((".relr.dyn", SHT_RELR, relr[0], relr[1] - relr[0]))
    blob = fx.vmlinux(data, symbols=kernel.symbols(), mapping=[], segments=[(0, len(data), kernel.image_size)],
                      sections=sections, text_va=kt.TEXT_VA, file_size=len(data))
    path = tmp_path / "vmlinux"
    path.write_bytes(blob)
    reference = cleanref.load(path)
    assert reference.kind == "vmlinux" and "__rela_start" not in reference.symbols
    return reference


def va(span):
    return None if span is None else (kt.TEXT_VA + span[0], kt.TEXT_VA + span[1])


# ---- the section headers first, checked against __relocate_kernel ----

def test_a_510_vmlinux_is_relocated_from_its_section_headers_which_agree_with_relocate_kernel(tmp_path):
    kernel = kernel_515(relr=True)
    rela, relr = tables_of(kernel, relr=True)
    reference = vmlinux_510(tmp_path, kernel, rela, relr)
    result = run(reference, kernel, booted_515(kernel, relr=True))
    assert result["document"]["verification"]["result"] == "accepted"
    state = relocation(result)
    assert state["state"] == "applied"
    assert state["located_by"].startswith("the vmlinux's own section headers .rela.dyn and .relr.dyn")
    assert state["located_by"].endswith("and __relocate_kernel's 32-bit literals give the same bounds")
    assert "found from its section headers .rela.dyn and .relr.dyn" in state["basis"]
    assert state["rela_entries"] == 2 and state["rela_places"] == 1 and state["relr_places"] == 2
    assert by_mechanism(result) == {"relocation": 4}   # 0x1800 both words; 0x1810 and 0x1820 their low words
    assert result["rows"] == []


def test_the_section_tables_alone_are_used_when_relocate_kernel_is_not_a_symbol(tmp_path):
    kernel = kernel_515(relr=True, function=False)
    rela, relr = tables_of(kernel, relr=True)
    reference = vmlinux_510(tmp_path, kernel, rela, relr)
    result = run(reference, kernel, booted_515(kernel, relr=True))
    state = relocation(result)
    assert state["state"] == "applied"
    assert ("__relocate_kernel's literals were not compared with the section headers: __relocate_kernel is not "
            "among the reference's symbols") in state["notes"]
    assert by_mechanism(result) == {"relocation": 4}


def test_section_headers_that_disagree_with_relocate_kernel_give_no_tables(tmp_path):
    kernel = kernel_515(relr=True)
    rela, relr = tables_of(kernel, relr=True)
    reference = vmlinux_510(tmp_path, kernel, (rela[0], rela[0] + 24), relr)   # one RELA entry fewer than loaded
    result = run(reference, kernel, booted_515(kernel, relr=True))
    state = relocation(result)["state"]
    assert state.startswith("record unavailable")
    assert "the vmlinux's section headers and __relocate_kernel's literals give different tables" in state
    assert rows_by_address(result)[address(0x1800)]["result"] == "not explained"
    assert "relocation" not in by_mechanism(result)


def test_a_510_build_without_relr_has_only_a_rela_section_and_two_literal_loads(tmp_path):
    kernel = kernel_515()
    rela, _relr = tables_of(kernel, relr=False)
    reference = vmlinux_510(tmp_path, kernel, rela)
    result = run(reference, kernel, booted_515(kernel))
    state = relocation(result)
    assert state["state"] == "applied"
    assert "the vmlinux has no .relr.dyn section, so the build has no RELR table (CONFIG_RELR not set)" in \
        state["notes"]
    assert by_mechanism(result) == {"relocation": 2}
    assert result["rows"] == []


# ---- no usable section: __relocate_kernel's literals, as for an Image ----

def test_without_section_headers_the_literals_of_relocate_kernel_in_the_vmlinux_are_used(tmp_path):
    kernel = kernel_515(relr=True)
    reference = vmlinux_510(tmp_path, kernel)
    result = run(reference, kernel, booted_515(kernel, relr=True))
    state = relocation(result)
    assert state["state"] == "applied"
    assert state["located_by"].startswith("the 32-bit literals that __relocate_kernel loads in the vmlinux")
    assert "head.S at v5.10, lines 858, 859, 914 and 915" in state["located_by"]
    assert ("the section headers were not used: the vmlinux has no allocated .rela.dyn or .relr.dyn section"
            in state["notes"])
    assert by_mechanism(result) == {"relocation": 4}
    assert result["rows"] == []


def test_a_rela_section_of_the_wrong_type_is_not_read_and_the_literals_are_used(tmp_path):
    kernel = kernel_515(relr=True)
    rela, relr = tables_of(kernel, relr=True)
    reference = vmlinux_510(tmp_path, kernel, rela, relr, rela_type=SHT_PROGBITS)
    result = run(reference, kernel, booted_515(kernel, relr=True))
    state = relocation(result)
    assert state["state"] == "applied"
    assert "the section headers were not used: the vmlinux's .rela.dyn section has type 0x1, not a RELA table" in \
        state["notes"]


def test_with_neither_a_section_nor_relocate_kernel_relocation_stays_unavailable_with_both_reasons(tmp_path):
    kernel = kernel_515(function=False)
    reference = vmlinux_510(tmp_path, kernel)
    result = run(reference, kernel, booted_515(kernel))
    state = relocation(result)["state"]
    assert state.startswith("record unavailable")
    assert ("the vmlinux has no allocated .rela.dyn or .relr.dyn section; and __relocate_kernel is not among the "
            "reference's symbols") in state
    row = rows_by_address(result)[address(0x1800)]
    assert row["result"] == "not explained"
    assert "differs by exactly the slide; relocation table not available" in row["mechanism_note"]


def test_a_relr_section_that_starts_with_a_bitmap_is_not_used(tmp_path):
    kernel = kernel_515(relr=True, function=False)
    rela, relr = tables_of(kernel, relr=True)
    kernel.quad(relr[0], 0x5)                      # a bitmap where the first address entry must be
    reference = vmlinux_510(tmp_path, kernel, rela, relr)
    result = run(reference, kernel, booted_515(kernel, relr=True))
    state = relocation(result)["state"]
    assert state.startswith("record unavailable")
    assert "the vmlinux's .relr.dyn section starts with a bitmap, not an address" in state


def test_vmlinux_relocation_tables_gives_link_addresses(tmp_path):
    kernel = kernel_515(relr=True)
    rela, relr = tables_of(kernel, relr=True)
    with vmlinux_510(tmp_path, kernel, rela, relr) as reference:
        tables, reason = cleanref.vmlinux_relocation_tables(reference)
    assert reason == ""
    assert (tables["rela"], tables["relr"], tables["source"]) == (va(rela), va(relr), "sections")


# ---- the fingerprint masks relocation on the 5.10 shape ----

def test_the_fingerprint_of_a_510_vmlinux_masks_its_relocation_places(tmp_path):
    kernel = kernel_515(relr=True)
    rela, relr = tables_of(kernel, relr=True)
    with vmlinux_510(tmp_path, kernel, rela, relr) as reference:
        document = fingerprint.make(reference)
    row = document["mechanisms"]["relocation"]
    assert row["state"] == fingerprint.MASKED
    assert "found from its section headers .rela.dyn and .relr.dyn" in row["detail"]
    functions = {f["name"]: f for f in document["functions"]}
    # both words of each 8-byte place
    assert functions["literals"]["masked"] == {"relocation": [0, 4, 0x10, 0x14, 0x20, 0x24]}
