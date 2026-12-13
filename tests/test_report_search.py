"""The run report's search section, on synthetic run folders only."""

from __future__ import annotations

import csv
import json

from unbreakableforensics.report_search import SEARCH

from test_runreport import make_run


def search_row(kind="google-search", value="leeds ram forensics", address=0xCA092404, **extra):
    base = {
        "address_hex": f"0x{address:x}",
        "file_offset": str(address - 0x80000000),
        "range_index": "3",
        "form": "text",
        "kind": kind,
        "engine": "google",
        "value": value,
        "length": "48",
        "matched": "google.co.uk/search?q=leeds...",
    }
    base.update(extra)
    return base


def add_search(run, rows, status="completed"):
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    folder = run / "08-search"
    record["steps"].append({"key": "search", "title": "Search candidates", "kind": "command",
                            "status": status, "detail": "", "out": str(folder)})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    if rows is not None:
        folder.mkdir()
        with open(folder / "search_candidates.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=SEARCH.csv_name and
                                    ["address_hex", "file_offset", "range_index", "form", "kind", "engine",
                                     "value", "length", "matched"])
            writer.writeheader()
            writer.writerows(rows)
        (folder / "search_candidates.json").write_text(json.dumps({"integrity": {"unchanged": True}}), encoding="utf-8")


def test_section_shows_queries_in_full_in_the_one_report(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_search(run, [search_row(), search_row(kind="query-field", value="weather in leeds", engine="")])
    runreport.build(run, run / "report-out")
    full = (run / "report-out" / "run-report.html").read_text(encoding="utf-8")
    assert "Search candidates" in full and "leeds ram forensics" in full and "weather in leeds" in full
    assert not (run / "report-out" / "run-report-redacted.html").exists()
    data = json.loads((run / "report-out" / "report.json").read_text(encoding="utf-8"))
    assert data["search_state"] == "completed, candidates found" and data["search_occurrences"] == 2
    assert data["sources"]["search_candidates.csv"]


def test_section_reports_zero_not_selected_and_failed(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path / "a")
    add_search(run, [])
    out = runreport.build(run, run / "r1")
    assert out["search_state"] == "completed, zero candidates"
    run = make_run(tmp_path / "b")
    out = runreport.build(run, run / "r2")
    assert out["search_state"] == "not selected"
    run = make_run(tmp_path / "c")
    add_search(run, None, status="failed")
    out = runreport.build(run, run / "r3")
    assert out["search_state"] == "failed"
    page = (run / "r3" / "run-report.html").read_text(encoding="utf-8")
    assert "Search candidates" in page and "failed" in page


def test_a_same_named_csv_in_another_folder_is_not_read_by_the_report(tmp_path):
    from unbreakableforensics import runreport
    from unbreakableforensics.integrity import hash_file
    run = make_run(tmp_path)
    add_search(run, [search_row(value="the recorded step")])
    stray = run / "09-search-old"
    stray.mkdir()
    (stray / "search_candidates.csv").write_text(
        "address_hex,file_offset,range_index,form,kind,engine,value,length,matched\n"
        "0xca000000,1,3,text,google-search,google,an older run,10,x\n", encoding="utf-8")
    (stray / "search_candidates.json").write_text(json.dumps({"integrity": {"unchanged": True}}), encoding="utf-8")
    runreport.build(run, run / "report-out")
    full = (run / "report-out" / "run-report.html").read_text(encoding="utf-8")
    assert "the recorded step" in full and "an older run" not in full
    data = json.loads((run / "report-out" / "report.json").read_text(encoding="utf-8"))
    assert data["search_occurrences"] == 1
    recorded = hash_file(run / "08-search" / "search_candidates.csv", ("sha256",))["sha256"]
    assert data["sources"]["search_candidates.csv"] == recorded
