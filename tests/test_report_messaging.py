"""The run report's messaging section, on synthetic run folders only."""

from __future__ import annotations

import csv
import json

from unbreakableforensics.report_messaging import MESSAGING

from test_runreport import make_run


def msg_row(kind="whatsapp", value="1234567890" + "@" + "s.whatsapp.net", address=0xCA092404, **extra):
    base = {
        "address_hex": f"0x{address:x}",
        "file_offset": str(address - 0x80000000),
        "range_index": "3",
        "form": "text",
        "kind": kind,
        "value": value,
        "length": "27",
        "matched": "1234567890 at the WhatsApp domain",
    }
    base.update(extra)
    return base


def add_messaging(run, rows, status="completed"):
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    folder = run / "11-messaging"
    record["steps"].append({"key": "messaging", "title": "Messaging app markers", "kind": "command",
                            "status": status, "detail": "", "out": str(folder)})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    if rows is not None:
        folder.mkdir()
        with open(folder / "messaging_candidates.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=MESSAGING.csv_name and
                                    ["address_hex", "file_offset", "range_index", "form", "kind",
                                     "value", "length", "matched"])
            writer.writeheader()
            writer.writerows(rows)
        (folder / "messaging_candidates.json").write_text(json.dumps({"integrity": {"unchanged": True}}), encoding="utf-8")


def test_section_shows_markers_in_full_in_the_one_report(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_messaging(run, [msg_row(), msg_row(kind="telegram", value="t.me/test_channel")])
    runreport.build(run, run / "report-out")
    full = (run / "report-out" / "run-report.html").read_text(encoding="utf-8")
    assert "Messaging app markers" in full and "WhatsApp marker" in full and "t.me/test_channel" in full
    assert not (run / "report-out" / "run-report-redacted.html").exists()
    data = json.loads((run / "report-out" / "report.json").read_text(encoding="utf-8"))
    assert data["messaging_state"] == "completed, candidates found" and data["messaging_occurrences"] == 2
    assert data["sources"]["messaging_candidates.csv"]


def test_section_reports_zero_not_selected_and_failed(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path / "a")
    add_messaging(run, [])
    out = runreport.build(run, run / "r1")
    assert out["messaging_state"] == "completed, zero candidates"
    run = make_run(tmp_path / "b")
    out = runreport.build(run, run / "r2")
    assert out["messaging_state"] == "not selected"
    run = make_run(tmp_path / "c")
    add_messaging(run, None, status="failed")
    out = runreport.build(run, run / "r3")
    assert out["messaging_state"] == "failed"
    page = (run / "r3" / "run-report.html").read_text(encoding="utf-8")
    assert "Messaging app markers" in page and "failed" in page
