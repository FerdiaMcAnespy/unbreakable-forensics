"""1.19.2: the change shape "pointer authentication removed" on kernel text words that stay not explained.

Every input is synthetic (tests/kernel_text_fixture.py). The clean words are written here with the instruction
each encodes (insn.h at Linux v6.1, lines 51 to 62 and 411: HINT is 0xd503201f with CRm:op2 in bits 11:5); none
is made by the code under test. Nothing here was read from a device.
"""

from __future__ import annotations

import csv
import json
import sqlite3

import pytest

from unbreakableforensics import bundle, runreport
from unbreakableforensics.kernel import cleanref, textcmp

import kernel_text_fixture as kt
from test_kernel_textcmp import (AUTIASP, MOVZ_X0_1, NOP, PACIASP, RET, address, booted, compare, put,
                                 rows_by_address, standard, words)
from test_kernel_textcmp_stage3 import PAC_FUNC_FDE, records, run, scs_kernel, scs_ram

PACIBSP = 0xD503237F   # paciasp's B-key form: HINT #27 (0x1b << 5)
AUTIBSP = 0xD50323FF   # HINT #31 (0x1f << 5)
PACIAZ = 0xD503231F    # HINT #24
AUTIA1716 = 0xD503219F  # HINT #12
XPACLRI = 0xD50320FF   # HINT #7: strips a code, does not sign or authenticate
SHAPE_PACIASP = "pointer authentication removed (NOP where the clean kernel has PACIASP)"
SHAPE_AUTIASP = "pointer authentication removed (NOP where the clean kernel has AUTIASP)"
SCS_PAC_NOTE = "at a dynamic SCS site (PACIASP predicted rewritten): the capture is not the predicted word"


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the minimum count of agreeing names is lowered (as in the stage 3 tests)."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_SHARE", 0.5)


def applied_scs_with_nops(push_nop=True, pop_nop=True):
    """pac_func with the dynamic SCS rewrite applied, and NOP in RAM at its PACIASP and AUTIASP sites."""
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel)
    if push_nop:
        put(ram, 0x1600, NOP)
    if pop_nop:
        put(ram, 0x1638, NOP)
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    return kernel, ram


# ---- the rule ----

def test_the_shape_names_each_pac_and_aut_hint_and_nothing_else():
    assert textcmp.change_shape(PACIASP, NOP) == SHAPE_PACIASP
    assert textcmp.change_shape(AUTIASP, NOP) == SHAPE_AUTIASP
    assert textcmp.change_shape(PACIBSP, NOP).endswith("has PACIBSP)")
    assert textcmp.change_shape(AUTIBSP, NOP).endswith("has AUTIBSP)")
    assert textcmp.change_shape(PACIAZ, NOP).endswith("has PACIAZ)")
    assert textcmp.change_shape(AUTIA1716, NOP).endswith("has AUTIA1716)")
    assert textcmp.change_shape(XPACLRI, NOP) == ""
    assert textcmp.change_shape(RET, NOP) == ""
    assert textcmp.change_shape(PACIASP, MOVZ_X0_1) == ""
    assert len(textcmp.PAC_HINTS) == 12


def test_every_pac_hint_is_a_hint_instruction_with_its_own_value():
    for value in textcmp.PAC_HINTS:
        assert value & 0xFFFFF01F == 0xD503201F
    assert sorted((value >> 5) & 0x7F for value in textcmp.PAC_HINTS) == [8, 10, 12, 14] + list(range(24, 32))


# ---- the comparison ----

def test_a_nop_at_a_paciasp_site_is_labelled_and_stays_not_explained(tmp_path):
    kernel, ram = applied_scs_with_nops(pop_nop=False)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1600)]
    assert row["result"] == "not explained"
    assert row["kind"] == "changed"
    assert row["change_shape"] == SHAPE_PACIASP
    assert row["mechanism_note"] == SCS_PAC_NOTE
    assert row["hook_shape"] == ""
    assert row["at_function_start"] == "yes"


def test_a_nop_at_an_autiasp_site_is_labelled(tmp_path):
    kernel, ram = applied_scs_with_nops(push_nop=False)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1638)]
    assert row["result"] == "not explained"
    assert row["change_shape"] == SHAPE_AUTIASP
    assert row["mechanism_note"].startswith("at a dynamic SCS site (AUTIASP predicted rewritten)")


def test_the_label_does_not_change_which_words_are_explained(tmp_path):
    kernel, ram = applied_scs_with_nops()
    (tmp_path / "nop").mkdir()
    (tmp_path / "movz").mkdir()
    labelled = run(tmp_path / "nop", kernel, ram)
    other_kernel = scs_kernel(PAC_FUNC_FDE)
    other_ram = scs_ram(other_kernel)
    put(other_ram, 0x1600, MOVZ_X0_1)
    put(other_ram, 0x1638, MOVZ_X0_1)
    records(other_ram, other_kernel, scs_key=1, isar1=0, isar2=0)
    unlabelled = run(tmp_path / "movz", other_kernel, other_ram)
    assert words(labelled) == words(unlabelled)
    assert words(labelled)["not_explained_changed"] == 2
    assert "dynamic SCS" not in labelled["document"]["regions"][0]["explained_by_mechanism"]
    assert labelled["section"]["status"] == unlabelled["section"]["status"]


def test_a_nop_at_a_paciasp_site_without_the_scs_rewrite_is_labelled_too(tmp_path):
    kernel = standard(alternative=False, jump=False)
    ram = booted(kernel)
    put(ram, 0x1100, NOP)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1100)]
    assert row["result"] == "not explained"
    assert row["change_shape"] == SHAPE_PACIASP
    assert row["mechanism_note"] == ""


def test_a_nop_at_a_pacibsp_site_names_pacibsp(tmp_path):
    kernel = standard(alternative=False, jump=False)
    kernel.word(0x1500, PACIBSP)
    ram = booted(kernel)
    put(ram, 0x1500, NOP)
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1500)]
    assert row["change_shape"] == "pointer authentication removed (NOP where the clean kernel has PACIBSP)"


def test_a_nop_at_a_site_that_is_not_pac_is_not_labelled(tmp_path):
    kernel = standard(alternative=False, jump=False)
    ram = booted(kernel)
    put(ram, 0x113C, NOP)   # invoke_syscall's RET
    result = compare(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x113C)]
    assert row["result"] == "not explained"
    assert row["change_shape"] == ""
    assert result["document"]["pointer_authentication_removed"]["words"] == 0
    assert "pointer authentication removed" not in result["section"]["summary"]


def test_a_different_word_at_a_pac_site_keeps_the_old_note_and_has_no_shape(tmp_path):
    kernel = scs_kernel(PAC_FUNC_FDE)
    ram = scs_ram(kernel, pop_at=())
    put(ram, 0x1600, MOVZ_X0_1)
    records(ram, kernel, scs_key=1, isar1=0, isar2=0)
    result = run(tmp_path, kernel, ram)
    row = rows_by_address(result)[address(0x1600)]
    assert row["result"] == "not explained"
    assert row["mechanism_note"] == SCS_PAC_NOTE
    assert row["change_shape"] == ""


def test_a_labelled_word_next_to_another_change_is_its_own_row(tmp_path):
    kernel = standard(alternative=False, jump=False)
    ram = booted(kernel)
    put(ram, 0x1100, NOP, MOVZ_X0_1)
    result = compare(tmp_path, kernel, ram)
    rows = rows_by_address(result)
    assert rows[address(0x1100)]["length"] == 4
    assert rows[address(0x1100)]["change_shape"] == SHAPE_PACIASP
    assert rows[address(0x1104)]["change_shape"] == ""


# ---- the summary ----

def test_the_summary_counts_the_words_by_function(tmp_path):
    kernel, ram = applied_scs_with_nops()
    put(ram, 0x1100, NOP)   # invoke_syscall's PACIASP (no FDE there, so no rewrite predicted)
    result = run(tmp_path, kernel, ram)
    pac = result["document"]["pointer_authentication_removed"]
    assert pac["words"] == 3
    assert pac["functions"] == 2
    assert pac["by_function"] == {"invoke_syscall": 1, "pac_func": 2}
    section = result["section"]
    assert section["pointer_authentication_removed"] == {"words": 3, "functions": 2,
                                                        "by_function": {"invoke_syscall": 1, "pac_func": 2}}
    assert ("3 of the not explained words have the shape pointer authentication removed (NOP where the clean "
            "kernel has a PAC or AUT instruction), in 2 functions (invoke_syscall 1, pac_func 2); the tool does "
            "not decide who made the change") in section["summary"]
    assert section["status"] == "found an indicator"
    assert textcmp.PAC_REMOVED_NOTE in section["notes"]
    assert any("does not decide who made the change" in limit for limit in result["document"]["limits"])


def test_kernel_text_files_carry_the_shape(tmp_path):
    kernel, ram = applied_scs_with_nops(pop_nop=False)
    result = run(tmp_path, kernel, ram)
    out = tmp_path / "out"
    out.mkdir()
    textcmp.write_outputs(result, out)
    with open(out / "kernel-text-differences.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert list(rows[0]) == list(textcmp.COLUMNS)
    assert rows[0]["change_shape"] == SHAPE_PACIASP
    document = json.loads((out / "kernel-text.json").read_text(encoding="utf-8"))
    assert document["pointer_authentication_removed"]["by_function"] == {"pac_func": 1}


# ---- bundle, explanation and run report ----

def bundle_rows(tmp_path, csv_columns, rows):
    from test_bundle import make_run as make_bundle_run
    from test_kernel_checks_bundle import CHECKS

    run_dir = make_bundle_run(tmp_path)
    folder = run_dir / "04-ram-map"
    (folder / "kernel-checks.json").write_text(json.dumps(CHECKS), encoding="utf-8")
    with open(folder / "kernel-text-differences.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=csv_columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    bundle.build(run_dir, tmp_path / "bundle")
    db = sqlite3.connect(tmp_path / "bundle" / "viewer.sqlite")
    try:
        db.row_factory = sqlite3.Row
        out = [dict(r) for r in db.execute("SELECT * FROM kernel_text_rows ORDER BY rowid")]
        meta = dict(db.execute("SELECT key, value FROM meta").fetchall())
    finally:
        db.close()
    return out, meta


def test_the_shape_goes_through_the_bundle(tmp_path):
    kernel, ram = applied_scs_with_nops(pop_nop=False)
    result = run(tmp_path, kernel, ram)
    rows, meta = bundle_rows(tmp_path, list(textcmp.COLUMNS), result["rows"])
    assert meta["format"] == "unbreakableforensics-viewer/12"
    assert len(rows) == len(result["rows"])
    by_address = {r["address"]: r for r in rows}
    assert by_address[address(0x1600)]["change_shape"] == SHAPE_PACIASP
    assert by_address[address(0x1600)]["result"] == "not explained"


def test_a_differences_csv_from_before_the_column_bundles_with_no_shape(tmp_path):
    kernel, ram = applied_scs_with_nops(pop_nop=False)
    result = run(tmp_path, kernel, ram)
    old_columns = [c for c in textcmp.COLUMNS if c != "change_shape"]
    rows, _meta = bundle_rows(tmp_path, old_columns, result["rows"])
    assert rows and all(r["change_shape"] == "" for r in rows)


PAC_SECTION = {"status": "unknown", "reason": "synthetic", "summary": "unknown (synthetic)", "indicators": [],
               "pointer_authentication_removed": {"words": 20, "functions": 10,
                                                  "by_function": {"tcp_init_sock": 2, "tcp_v4_connect": 2}}}


def test_the_explanation_names_the_shape_and_says_it_does_not_decide_who(tmp_path):
    from test_kernel_checks_outputs import GOOD, kernel_item

    text = kernel_item(dict(GOOD, kernel_text=PAC_SECTION))["text"]
    assert "Pointer authentication removed: 20 words in 10 functions: tcp_init_sock (2), tcp_v4_connect (2)" in text
    assert "does not decide who made the change" in text
    assert "malware" not in text


def test_the_explanation_has_no_shape_line_when_there_is_none():
    from test_kernel_checks_outputs import GOOD, kernel_item

    text = kernel_item(dict(GOOD, kernel_text=dict(PAC_SECTION, pointer_authentication_removed={"words": 0})))["text"]
    assert "Pointer authentication removed" not in text


def test_the_run_report_kernel_section_shows_the_shape(tmp_path):
    from test_explain import SUMMARY, add_ram_map
    from test_kernel_checks_outputs import GOOD
    from test_process_indicators_outputs import PROCESSES
    from test_runreport import make_run, row

    summary = dict(SUMMARY)
    summary["kernel_checks"] = dict(GOOD, kernel_text=PAC_SECTION)
    run_dir = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), processes=PROCESSES, summary=summary)
    out = run_dir / "report-test"
    runreport.build(run_dir, out)
    page = (out / "run-report.html").read_text(encoding="utf-8")
    assert "Pointer authentication removed: 20 words in 10 functions: tcp_init_sock (2), tcp_v4_connect (2)" in page
    assert "The tool does not decide who made the change or why." in page
