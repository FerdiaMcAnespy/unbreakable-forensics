"""The run report's camera section, on synthetic run folders only."""

from __future__ import annotations

import csv
import json

from unbreakableforensics.report_camera import CAMERA

from test_runreport import make_run


def cam_row(kind="camera-path", value="/storage/emulated/0/DCIM/Camera/IMG_20261108_120101.jpg",
            address=0xCA092404, **extra):
    base = {
        "address_hex": f"0x{address:x}",
        "file_offset": str(address - 0x80000000),
        "range_index": "3",
        "form": "text",
        "kind": kind,
        "value": value,
        "length": "52",
        "matched": "/storage/emulated/0/DCIM/Camera/IMG_...",
    }
    base.update(extra)
    return base


def add_camera(run, rows, status="completed"):
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    folder = run / "09-camera"
    record["steps"].append({"key": "camera", "title": "Camera and image candidates", "kind": "command",
                            "status": status, "detail": "", "out": str(folder)})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    if rows is not None:
        folder.mkdir()
        with open(folder / "camera_candidates.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CAMERA.csv_name and
                                    ["address_hex", "file_offset", "range_index", "form", "kind",
                                     "value", "length", "matched"])
            writer.writeheader()
            writer.writerows(rows)
        (folder / "camera_candidates.json").write_text(json.dumps({"integrity": {"unchanged": True}}), encoding="utf-8")


def test_section_shows_paths_in_full_in_the_one_report(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_camera(run, [cam_row(), cam_row(kind="exif-datetime", value="2026:11:08 12:01:01")])
    runreport.build(run, run / "report-out")
    full = (run / "report-out" / "run-report.html").read_text(encoding="utf-8")
    assert "Camera and image candidates" in full and "IMG_20261108_120101.jpg" in full and "2026:11:08 12:01:01" in full
    assert not (run / "report-out" / "run-report-redacted.html").exists()
    data = json.loads((run / "report-out" / "report.json").read_text(encoding="utf-8"))
    assert data["camera_state"] == "completed, candidates found" and data["camera_occurrences"] == 2
    assert data["sources"]["camera_candidates.csv"]


def test_section_reports_zero_not_selected_and_failed(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path / "a")
    add_camera(run, [])
    out = runreport.build(run, run / "r1")
    assert out["camera_state"] == "completed, zero candidates"
    run = make_run(tmp_path / "b")
    out = runreport.build(run, run / "r2")
    assert out["camera_state"] == "not selected"
    run = make_run(tmp_path / "c")
    add_camera(run, None, status="failed")
    out = runreport.build(run, run / "r3")
    assert out["camera_state"] == "failed"
    page = (run / "r3" / "run-report.html").read_text(encoding="utf-8")
    assert "Camera and image candidates" in page and "failed" in page
