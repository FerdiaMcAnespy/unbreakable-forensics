"""The run report's location section, on synthetic run folders only."""

from __future__ import annotations

import csv
import json

from unbreakableforensics.location import CSV_FIELDS
from unbreakableforensics.report_location import LOCATION

from test_runreport import make_run


def loc_row(kind="location-record", latitude="53.800000", longitude="-1.550000", address=0xCA092404, **extra):
    base = {
        "address_hex": f"0x{address:x}",
        "file_offset": str(address - 0x80000000),
        "range_index": "3",
        "form": "text",
        "kind": kind,
        "provider": "gps",
        "latitude": latitude,
        "longitude": longitude,
        "length": "48",
        "matched": "Location[gps ...",
    }
    base.update(extra)
    return base


def add_location(run, rows, status="completed"):
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    folder = run / "07-location"
    record["steps"].append({"key": "location", "title": "Location candidates", "kind": "command",
                            "status": status, "detail": "", "out": str(folder)})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    if rows is not None:
        folder.mkdir()
        with open(folder / "location_candidates.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=LOCATION.csv_name and CSV_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        (folder / "location_candidates.json").write_text(json.dumps({"integrity": {"unchanged": True}}), encoding="utf-8")


def test_section_shows_coordinates_in_full_in_the_one_report(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_location(run, [loc_row(), loc_row(kind="nmea-fix", provider="GP GGA")])
    runreport.build(run, run / "report-out")
    full = (run / "report-out" / "run-report.html").read_text(encoding="utf-8")
    assert "Location candidates" in full and "53.800000" in full and "-1.550000" in full
    assert not (run / "report-out" / "run-report-redacted.html").exists()
    data = json.loads((run / "report-out" / "report.json").read_text(encoding="utf-8"))
    assert data["location_state"] == "completed, candidates found" and data["location_occurrences"] == 2
    assert data["sources"]["location_candidates.csv"]


def test_section_reports_zero_not_selected_and_failed(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path / "a")
    add_location(run, [])
    out = runreport.build(run, run / "r1")
    assert out["location_state"] == "completed, zero candidates"
    run = make_run(tmp_path / "b")
    out = runreport.build(run, run / "r2")
    assert out["location_state"] == "not selected"
    run = make_run(tmp_path / "c")
    add_location(run, None, status="failed")
    out = runreport.build(run, run / "r3")
    assert out["location_state"] == "failed"
    page = (run / "r3" / "run-report.html").read_text(encoding="utf-8")
    assert "Location candidates" in page and "failed" in page
