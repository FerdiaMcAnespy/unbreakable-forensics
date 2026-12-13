"""The kernel_checks table in the viewer bundle, from a synthetic kernel-checks.json."""

from __future__ import annotations

import json
import sqlite3

import pytest

from unbreakableforensics import bundle
from unbreakableforensics.kernel import modcheck
from unbreakableforensics.kernel.modules import Module
from unbreakableforensics.kernel.vmalloc import VM_ALLOC, VmArea

from test_bundle import make_run as make_bundle_run

BTF = "a" * 64


def real_modules(extra_baseline=None):
    """The section the tool really writes: one area at no module (a memory indicator) and, with a baseline,
    one module missing from it (a baseline indicator)."""
    modules = [Module("wlan", 0xFFFF800000000000, 0x1000, 0x4000)]
    areas = [VmArea(0x1000, 0x5000, VM_ALLOC, "module_alloc+0x40", [1]),
             VmArea(0x9000, 0xD000, VM_ALLOC, "module_alloc+0x40", [1])]
    return modcheck.check_modules(areas, modules, {"supported": True}, True, extra_baseline, BTF)


CHECKS = {
    "format": "unbreakableforensics-kernel-checks/1",
    "syscall_table": {"status": "found an indicator", "result": "found an indicator", "reason": "",
                      "summary": "found an indicator: native: 2 flagged",
                      "tables": [{"table": "native", "flagged": 2}, {"table": "compat", "flagged": 1}]},
    "selinux": {"status": "enforcing", "result": "enforcing", "reason": ""},
    "hidden_processes": {"status": "unknown", "result": "unknown (no pid table)", "summary": "unknown (no pid table)",
                         "reason": "no pid table", "indicators": []},
    "module_checks": real_modules({"btf_sha256": BTF, "modules": {}}),
}


def read(out):
    db = sqlite3.connect(out / "viewer.sqlite")
    try:
        columns = [c[1] for c in db.execute("PRAGMA table_info(kernel_checks)")]
        rows = db.execute("SELECT check_name, state, detail, indicators, source FROM kernel_checks ORDER BY rowid"
                          ).fetchall()
        meta = dict(db.execute("SELECT key, value FROM meta"))
        sources = dict((r[0], r[1]) for r in db.execute("SELECT path, sha256 FROM sources"))
    finally:
        db.close()
    return columns, rows, meta, sources


def test_the_bundle_fills_kernel_checks_from_the_json(tmp_path):
    run = make_bundle_run(tmp_path)
    path = run / "04-ram-map" / "kernel-checks.json"
    path.write_text(json.dumps(CHECKS), encoding="utf-8")
    bundle.build(run, tmp_path / "out")
    columns, rows, meta, sources = read(tmp_path / "out")
    assert columns == ["check_name", "state", "detail", "indicators", "source", "address", "address_what"]
    assert meta["format"] == bundle.FORMAT == "unbreakableforensics-viewer/12"
    by_name = {r[0]: r for r in rows}
    assert [r[0] for r in rows] == ["syscall_table", "selinux", "hidden_processes", "module_checks",
                                    "permissive_domains", "exception_vectors", "hook_tables"]
    assert by_name["syscall_table"][1] == "found an indicator" and by_name["syscall_table"][3] == 3
    assert by_name["selinux"][1] == "enforcing" and by_name["selinux"][3] == 0
    assert by_name["hidden_processes"][1] == "unknown (no pid table)" and by_name["hidden_processes"][3] is None
    assert by_name["module_checks"][1] == "found an indicator" and by_name["module_checks"][3] == 2
    source = by_name["selinux"][4]
    assert source.endswith("kernel-checks.json") and sources[source] == bundle.sha256(path)


def test_the_bundle_has_a_permissive_domains_row_with_its_count(tmp_path):
    section = {"status": "found an indicator", "reason": "",
               "summary": "found an indicator: 1 permissive domain (evil_t)",
               "indicators": [{"value": 5, "name": "evil_t"}], "notes": []}
    rows = write_checks(tmp_path, json.dumps(dict(CHECKS, permissive_domains=section)))
    row = [r for r in rows if r[0] == "permissive_domains"][0]
    assert row[1] == "found an indicator" and row[3] == 1
    assert "evil_t" in row[2]


def test_an_unknown_permissive_domains_row_has_no_count(tmp_path):
    section = {"status": "unknown", "reason": "selinux_state.policy is null", "indicators": []}
    rows = write_checks(tmp_path, json.dumps(dict(CHECKS, permissive_domains=section)))
    row = [r for r in rows if r[0] == "permissive_domains"][0]
    assert row[1] == "unknown (selinux_state.policy is null)" and row[3] is None


def test_a_root_tool_only_permissive_domains_row_counts_no_indicators(tmp_path):
    section = {"status": "found: root tool domain (by name only; not verified)", "reason": "", "indicators": []}
    rows = write_checks(tmp_path, json.dumps(dict(CHECKS, permissive_domains=section)))
    row = [r for r in rows if r[0] == "permissive_domains"][0]
    assert row[1] == "found: root tool domain (by name only; not verified)" and row[3] == 0


def test_a_bundle_without_kernel_checks_has_an_empty_table(tmp_path):
    run = make_bundle_run(tmp_path)
    bundle.build(run, tmp_path / "out")
    columns, rows, meta, _ = read(tmp_path / "out")
    assert columns and rows == []
    assert meta["format"] == "unbreakableforensics-viewer/12"


def test_module_checks_skip_a_baseline_that_was_not_given():
    section = real_modules(None)
    assert "indicators" not in section
    path_rows = bundle._count_of("module_checks", section, section["status"])
    assert path_rows == 1


def test_module_checks_unknown_overall_has_no_count():
    section = modcheck.check_modules([], [], {"supported": False, "reason": "no areas"}, True)
    assert bundle._count_of("module_checks", section, section["status"]) is None


def write_checks(tmp_path, text):
    run = make_bundle_run(tmp_path)
    (run / "04-ram-map" / "kernel-checks.json").write_text(text, encoding="utf-8")
    bundle.build(run, tmp_path / "out")
    return read(tmp_path / "out")[1]


def test_a_count_that_cannot_be_read_is_unknown_not_zero(tmp_path):
    broken = dict(CHECKS, syscall_table=dict(CHECKS["syscall_table"], tables="not a list"))
    rows = write_checks(tmp_path, json.dumps(broken))
    first = rows[0]
    assert first[3] is None and first[1].startswith("unknown")


def test_an_unreadable_kernel_checks_file_is_unknown(tmp_path):
    rows = write_checks(tmp_path, "{not json")
    assert [r[1] for r in rows] == ["unknown (file unreadable)"] * 7
    assert [r[3] for r in rows] == [None] * 7


def test_notes_stay_in_the_detail_so_a_zero_keeps_its_caveat(tmp_path):
    clean = dict(CHECKS, hidden_processes={"status": "none found in what was read", "reason": "",
                                           "summary": "none found in what was read", "indicators": [],
                                           "notes": ["the PID table could not be read completely"]})
    rows = write_checks(tmp_path, json.dumps(clean))
    hidden = [r for r in rows if r[0] == "hidden_processes"][0]
    assert hidden[3] == 0 and "PID table could not be read completely" in hidden[2]


def test_two_kernel_checks_files_are_refused(tmp_path):
    run = make_bundle_run(tmp_path)
    (run / "04-ram-map" / "kernel-checks.json").write_text(json.dumps(CHECKS), encoding="utf-8")
    (run / "07-other").mkdir()
    (run / "07-other" / "kernel-checks.json").write_text(json.dumps(CHECKS), encoding="utf-8")
    with pytest.raises(bundle.BundleError, match="more than one kernel-checks.json"):
        bundle.build(run, tmp_path / "out")


def test_the_bundle_records_how_many_process_rule_checks_could_not_be_made(tmp_path):
    run = make_bundle_run(tmp_path)
    (run / "04-ram-map" / "kernel-checks.json").write_text(json.dumps(CHECKS), encoding="utf-8")
    bundle.build(run, tmp_path / "out")
    meta = read(tmp_path / "out")[2]
    assert int(meta["process_indicators_unchecked"]) >= 0
    assert "process_indicators_columns_missing" in meta


def test_the_bundle_has_an_exception_vectors_row_with_its_count(tmp_path):
    section = {"status": "found an indicator", "reason": "",
               "summary": "found an indicator: CPU 2 points at 0xffff800010000040 (evil_vectors+0x40 [evil_mod])",
               "indicators": [{"cpu": 2, "part": "per-CPU vector pointer"}],
               "notes": ["VBAR_EL1 itself is a CPU register and is not in a RAM image."]}
    rows = write_checks(tmp_path, json.dumps(dict(CHECKS, exception_vectors=section)))
    row = [r for r in rows if r[0] == "exception_vectors"][0]
    assert row[1] == "found an indicator" and row[3] == 1
    assert "CPU 2" in row[2] and "VBAR_EL1" in row[2]


def test_an_old_kernel_checks_file_has_an_unrecorded_exception_vectors_row(tmp_path):
    rows = write_checks(tmp_path, json.dumps(CHECKS))
    row = [r for r in rows if r[0] == "exception_vectors"][0]
    assert row[1] == "unknown (not recorded)" and row[3] is None
