"""Dynamic SCS on a 6.12-shaped vmlinux reference that names no __eh_frame_start.

Google's 6.12 GKI vmlinux (build 16367734) gave "dynamic SCS not masked" in an earlier session: Linux v6.12 names the
bounds of .eh_frame __pi___eh_frame_start and __pi___eh_frame_end
(https://github.com/torvalds/linux/blob/v6.12/arch/arm64/kernel/vmlinux.lds.S lines 127 to 132), where v6.6 named
them __eh_frame_start and __eh_frame_end. The vmlinux's own section header .eh_frame gives the same range, and the
sites are then found as on 6.1 and 6.6.

Every input is synthetic: the toy kernel of tests/kernel_text_fixture.py with one CIE and one FDE (pac_func:
PACIASP at 0x1600, AUTIASP at 0x1638), written as a vmlinux whose symbol table leaves out __eh_frame_start and
__eh_frame_end. Expected values are constants written here.
"""

from __future__ import annotations

import pytest

from unbreakableforensics.kernel import cleanref, fingerprint, textcmp

import clean_kernel_fixture as fx
import kernel_text_fixture as kt
from test_kernel_textcmp_stage3 import PAC_FUNC_FDE, records, scs_kernel, scs_ram

SHT_PROGBITS = 1
SCS = "dynamic SCS"


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the symbol floor and share are lowered, as in the other text tests."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.3)


def eh_span(kernel):
    """Where the fixture put .eh_frame, as offsets from _text."""
    start = kernel.after + kt.EH_FRAME
    return start, start + len(kernel.eh_frame_bytes())


def vmlinux_612(tmp_path, kernel, section=None, pi=None, scs_name="scs_patch_vmlinux"):
    """The kernel as a vmlinux without __eh_frame_start; .eh_frame section and __pi_ symbols where given."""
    kernel.finish()
    data = bytes(kernel.data)
    symbols = [row for row in kernel.symbols() if row[0] not in ("__eh_frame_start", "__eh_frame_end")]
    if scs_name:
        symbols.append((scs_name, 0x1000, "FUNC", 4, ".text"))
    if pi is not None:
        symbols += [("__pi___eh_frame_start", pi[0], "NOTYPE", 0, ".eh_frame"),
                    ("__pi___eh_frame_end", pi[1], "NOTYPE", 0, ".eh_frame")]
    names = []
    for row in symbols:
        if row[4] not in names:
            names.append(row[4])
    sections = []
    for name in names:
        if name == ".notes":
            sections.append((name, 7, kernel.after + 0x100, 0x24))
        elif name == ".bss":
            sections.append((name, 8, kernel.image_size, 0x1000))
        elif name != ".eh_frame":
            sections.append((name, SHT_PROGBITS, 0, 0x10))
    if section is not None:
        sections.append((".eh_frame", SHT_PROGBITS, section[0], section[1] - section[0]))
    elif ".eh_frame" in names:
        # the __pi_ symbols need a section index; an empty SHT_NOBITS header holds no bytes, so it gives no range
        sections.append((".eh_frame", 8, 0, 0))
    blob = fx.vmlinux(data, symbols=symbols, mapping=[], segments=[(0, len(data), kernel.image_size)],
                      sections=sections, text_va=kt.TEXT_VA, file_size=len(data))
    path = tmp_path / "vmlinux"
    path.write_bytes(blob)
    reference = cleanref.load(path)
    assert reference.kind == "vmlinux" and "__eh_frame_start" not in reference.symbols
    return reference


def va(span):
    return kt.TEXT_VA + span[0], kt.TEXT_VA + span[1]


def scs_row(tmp_path, kernel, **kwargs):
    with vmlinux_612(tmp_path, kernel, **kwargs) as reference:
        document = fingerprint.make(reference)
    return document, document["mechanisms"][SCS]


# ---- cleanref.eh_frame_without_symbols ----

def test_the_eh_frame_section_header_gives_the_bounds_when_the_symbols_are_absent(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    span = eh_span(kernel)
    with vmlinux_612(tmp_path, kernel, section=span) as reference:
        bounds, located = cleanref.eh_frame_without_symbols(reference)
    assert bounds == va(span)
    assert located.startswith("the vmlinux's own section header .eh_frame")
    assert "v6.12/arch/arm64/kernel/vmlinux.lds.S lines 127 to 132" in located


def test_the_section_and_the_pi_symbols_agreeing_are_both_named(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    span = eh_span(kernel)
    with vmlinux_612(tmp_path, kernel, section=span, pi=span) as reference:
        bounds, located = cleanref.eh_frame_without_symbols(reference)
    assert bounds == va(span)
    assert located.endswith("and __pi___eh_frame_start .. __pi___eh_frame_end give the same bounds")


def test_the_section_and_the_pi_symbols_disagreeing_give_no_bounds_and_both_ranges(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    span = eh_span(kernel)
    with vmlinux_612(tmp_path, kernel, section=span, pi=(span[0], span[1] + 4)) as reference:
        bounds, reason = cleanref.eh_frame_without_symbols(reference)
    assert bounds is None
    low, high = va(span)
    assert reason == (f"record unavailable: the vmlinux's .eh_frame section header gives {low:#x} .. {high:#x} and "
                      f"__pi___eh_frame_start .. __pi___eh_frame_end give {low:#x} .. {high + 4:#x}, which disagree")


def test_the_pi_symbols_alone_give_the_bounds(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    span = eh_span(kernel)
    with vmlinux_612(tmp_path, kernel, pi=span) as reference:
        bounds, located = cleanref.eh_frame_without_symbols(reference)
    assert bounds == va(span)
    assert located.startswith("__pi___eh_frame_start .. __pi___eh_frame_end, the names Linux v6.12 gives")


def test_an_eh_frame_section_outside_text_to_end_is_not_used(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    span = eh_span(kernel)
    with vmlinux_612(tmp_path, kernel, section=span) as reference:
        reference.end_va = kt.TEXT_VA + span[1] - 4    # _end inside the section: the section runs past it
        bounds, reason = cleanref.eh_frame_without_symbols(reference)
    assert bounds is None
    assert reason.endswith("is not inside _text .. _end")


# ---- the fingerprint ----

def test_the_fingerprint_masks_the_sites_found_from_the_eh_frame_section(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    span = eh_span(kernel)
    document, row = scs_row(tmp_path, kernel, section=span)
    assert row["state"] == fingerprint.MASKED
    assert row["words"] == 2
    low, high = va(span)
    assert f".eh_frame {low:#x} .. {high:#x} found from the vmlinux's own section header .eh_frame" in row["detail"]
    functions = {f["name"]: f for f in document["functions"]}
    # PACIASP at pac_func + 0 and AUTIASP at pac_func + 0x38, as on 6.1 and 6.6
    assert functions["pac_func"]["masked"][SCS] == [0, 0x38]


def test_the_fingerprint_masks_the_same_words_as_the_symbol_path(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    by_symbol = kernel.load(tmp_path)
    try:
        expected = fingerprint.make(by_symbol)
    finally:
        by_symbol.close()
    (tmp_path / "612").mkdir()
    document, _row = scs_row(tmp_path / "612", kernel, section=eh_span(kernel))
    old = {f["name"]: f["masked"][SCS] for f in expected["functions"] if SCS in f["masked"]}
    new = {f["name"]: f["masked"][SCS] for f in document["functions"] if SCS in f["masked"]}
    assert new == old == {"pac_func": [0, 0x38]}
    assert expected["mechanisms"][SCS]["words"] == 2


def test_the_fingerprint_leaves_dynamic_scs_not_masked_when_section_and_symbols_disagree(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    span = eh_span(kernel)
    document, row = scs_row(tmp_path, kernel, section=span, pi=(span[0] + 4, span[1]))
    assert row["state"] == fingerprint.NOT_MASKED
    assert "sites cannot be found: record unavailable: the vmlinux's .eh_frame section header gives" in row["detail"]
    functions = {f["name"]: f for f in document["functions"]}
    assert SCS not in functions["pac_func"]["masked"]


def test_the_fingerprint_without_section_or_symbols_says_why_not_masked(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    _document, row = scs_row(tmp_path, kernel, scs_name="dynamic_scs_enabled")
    assert row["state"] == fingerprint.NOT_MASKED
    assert row["detail"].endswith("and the reference has no allocated .eh_frame section")


def test_a_section_without_any_scs_name_is_still_not_built(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    _document, row = scs_row(tmp_path, kernel, section=eh_span(kernel), scs_name=None)
    assert row["state"] == fingerprint.NOT_BUILT


# ---- the full comparison ----

def test_the_full_comparison_explains_the_rewrite_from_the_eh_frame_section(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    reference = vmlinux_612(tmp_path, kernel, section=eh_span(kernel))
    ram = scs_ram(kernel)
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    profile, reader = kt.capture(kernel, ram, extra_symbols=kt.record_symbols(kernel))
    try:
        result = textcmp.run(reference, profile, reader, modules=[kt.module()])
    finally:
        reference.close()
    state = result["document"]["mechanisms"][SCS]
    assert state["state"].startswith("applied")
    assert state["sites_predicted"] == 2
    assert state["located_by"].startswith("the vmlinux's own section header .eh_frame")
    assert result["document"]["regions"][0]["explained_by_mechanism"][SCS] == 2
    assert result["rows"] == []
