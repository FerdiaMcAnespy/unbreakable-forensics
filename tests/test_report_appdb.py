"""The run report's app database section, on synthetic run folders only."""

from __future__ import annotations

import csv
import json

from unbreakableforensics.appdb import CSV_FIELDS

from test_runreport import make_run


def appdb_row(kind="table-row", value="alice | hello from the test phone", address=0xCA092404, **extra):
    base = {
        "address_hex": f"0x{address:x}",
        "file_offset": str(address - 0x80000000),
        "range_index": "3",
        "form": "pages",
        "kind": kind,
        "rowid": "1",
        "value": value,
        "length": "39",
        "matched": "alice | hello...",
    }
    base.update(extra)
    return base


def add_appdb(run, rows, status="completed"):
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    folder = run / "10-appdb"
    record["steps"].append({"key": "appdb", "title": "App database rows", "kind": "command",
                            "status": status, "detail": "", "out": str(folder)})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    if rows is not None:
        folder.mkdir()
        with open(folder / "appdb_candidates.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, restval="")
            writer.writeheader()
            writer.writerows(rows)
        (folder / "appdb_candidates.json").write_text(json.dumps({"integrity": {"unchanged": True}}), encoding="utf-8")


def test_section_shows_rows_in_full_in_the_one_report(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_appdb(run, [appdb_row(), appdb_row(kind="database-header", value="page size 4096, UTF-8 text", rowid="")])
    runreport.build(run, run / "report-out")
    full = (run / "report-out" / "run-report.html").read_text(encoding="utf-8")
    assert "App database rows" in full and "hello from the test phone" in full and "page size 4096" in full
    assert not (run / "report-out" / "run-report-redacted.html").exists()
    data = json.loads((run / "report-out" / "report.json").read_text(encoding="utf-8"))
    assert data["appdb_state"] == "completed, candidates found" and data["appdb_occurrences"] == 2
    assert data["sources"]["appdb_candidates.csv"]


def test_section_reports_zero_not_selected_and_failed(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path / "a")
    add_appdb(run, [])
    out = runreport.build(run, run / "r1")
    assert out["appdb_state"] == "completed, zero candidates"
    run = make_run(tmp_path / "b")
    out = runreport.build(run, run / "r2")
    assert out["appdb_state"] == "not selected"
    run = make_run(tmp_path / "c")
    add_appdb(run, None, status="failed")
    out = runreport.build(run, run / "r3")
    assert out["appdb_state"] == "failed"
    page = (run / "r3" / "run-report.html").read_text(encoding="utf-8")
    assert "App database rows" in page and "failed" in page


def test_unreadable_values_are_folded_away_but_kept(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_appdb(run, [appdb_row(), appdb_row(value="@@@@@@@@@@@@", address=0xCA093000),
                    appdb_row(value="https://www.google.com/search?q=train+times", address=0xCA094000)])
    runreport.build(run, run / "out")
    page = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "not readable (one character repeated), kept here in full" in page
    assert "@@@@@@@@@@@@" in page
    assert page.index("hello from the test phone") < page.index("not readable (")
    assert "What it says" in page and "search on www.google.com for &quot;train times&quot;" in page
