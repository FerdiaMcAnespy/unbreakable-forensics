"""The kernel hook table check in kernel-checks.json, the viewer bundle, the explanation and the run report."""

import json

from test_explain import RUNS, SUMMARY, add_ram_map
from test_kernel_checks_bundle import CHECKS, write_checks
from test_kernel_checks_outputs import GOOD, kernel_item, run_with
from test_process_indicators_outputs import PROCESSES
from test_runreport import make_run, row

from unbreakableforensics import bundle, runreport
from unbreakableforensics.kernel import hooktables, rammap
from unbreakableforensics.kernel.syscalls import NOT_PROOF

FOUND_SECTION = {
    "status": "found an indicator", "reason": "",
    "summary": "found an indicator (4 of 4 parts checked; 0 unknown): LSM hook file_open (selinux) points at "
               "0xffff8000080f0000, not explained",
    "indicators": [{"part": "LSM hooks", "target": "0xffff8000080f0000", "symbol": "",
                    "where": "not explained", "detail": "file_open (selinux): the hook function is not in text"}],
    "notes": ["synthetic"]}


def test_kernel_checks_records_the_hook_table_check():
    assert rammap.kernel_checks_missing()["hook_tables"]["status"] == "unknown"
    checks, _rows = rammap.kernel_checks(object(), object(), [])
    section = checks["hook_tables"]
    assert section["status"] == "unknown"
    assert "failed" not in section["reason"]
    assert NOT_PROOF in section["sentences"]


def test_an_exception_in_the_hook_table_check_is_recorded_as_unknown(monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(hooktables, "check_hook_tables", broken)
    checks, _rows = rammap.kernel_checks(object(), object(), [])
    assert checks["hook_tables"]["status"] == "unknown"
    assert "RuntimeError" in checks["hook_tables"]["reason"]


def test_ram_map_writes_the_hook_table_section(tmp_path, monkeypatch):
    out = run_with(tmp_path, monkeypatch, dict(GOOD, hook_tables=FOUND_SECTION), [])
    document = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert document["hook_tables"]["status"] == "found an indicator"


def test_the_bundle_has_a_hook_tables_row_with_its_count_and_address(tmp_path):
    assert "hook_tables" in bundle.KERNEL_CHECK_NAMES
    rows = write_checks(tmp_path, json.dumps(dict(CHECKS, hook_tables=FOUND_SECTION)))
    found = [r for r in rows if r[0] == "hook_tables"][0]
    assert found[1] == "found an indicator" and found[3] == 1
    assert "file_open" in found[2] and "synthetic" in found[2]
    address, what = bundle.check_address("hook_tables", FOUND_SECTION, tmp_path)
    assert address == "0xffff8000080f0000"
    assert "LSM hooks" in what


def test_a_null_hook_table_target_names_no_address(tmp_path):
    section = dict(FOUND_SECTION, indicators=[dict(FOUND_SECTION["indicators"][0], target="0x" + "0" * 16)])
    assert bundle.check_address("hook_tables", section, tmp_path) == (None, "")


def test_an_old_kernel_checks_file_has_an_unrecorded_hook_tables_row(tmp_path):
    rows = write_checks(tmp_path, json.dumps(CHECKS))
    found = [r for r in rows if r[0] == "hook_tables"][0]
    assert found[1] == "unknown (not recorded)" and found[3] is None


def test_the_explanation_and_report_show_the_hook_tables(tmp_path):
    checks = dict(GOOD, hook_tables=FOUND_SECTION)
    text = kernel_item(checks)["text"]
    assert "Kernel hook tables: found an indicator (4 of 4 parts checked" in text
    assert "Kernel hook tables: unknown (not recorded)" in kernel_item(GOOD)["text"]
    summary = dict(SUMMARY)
    summary["kernel_checks"] = checks
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), runs=RUNS, processes=PROCESSES, summary=summary)
    out = run / "report-test"
    runreport.build(run, out)
    page = (out / "run-report.html").read_text(encoding="utf-8")
    assert "Kernel hook tables: found an indicator" in page


def test_the_explanation_says_a_kprobe_is_not_an_indicator_by_itself():
    text = kernel_item(dict(GOOD, hook_tables=FOUND_SECTION))["text"]
    assert "A kprobe is not an indicator by itself; tracing uses them." in text
    assert "normal tracing" not in text


def test_without_an_indicator_the_bundle_goes_to_the_first_weaker_flag(tmp_path):
    weak = {"part": "netfilter hooks", "target": "0xffff800008012304", "symbol": "do_sys_open+0x4",
            "where": "kernel text", "detail": "inside kernel text but not at the start of a function"}
    section = dict(FOUND_SECTION, status="none found in what was read", indicators=[], weak_flags=[weak])
    address, what = bundle.check_address("hook_tables", section, tmp_path)
    assert address == "0xffff800008012304"
    assert "weaker flag" in what and "netfilter hooks" in what


def test_an_indicator_comes_before_a_weaker_flag_in_the_bundle(tmp_path):
    weak = {"part": "netfilter hooks", "target": "0xffff800008012304", "where": "kernel text", "detail": "x"}
    section = dict(FOUND_SECTION, weak_flags=[weak])
    assert bundle.check_address("hook_tables", section, tmp_path)[0] == "0xffff8000080f0000"
