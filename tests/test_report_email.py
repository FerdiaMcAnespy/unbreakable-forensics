"""The run report's email section, on synthetic run folders only."""

from __future__ import annotations

import csv
import json
import re

from unbreakableforensics.mail import CSV_FIELDS

from test_report_messaging import add_messaging, msg_row
from test_runreport import make_run

ADDRESS = "uf.test" + "@" + "example.org"


def mail_row(kind="email-address", value=ADDRESS, address=0xCA093404):
    return {"address_hex": f"0x{address:x}", "file_offset": str(address - 0x80000000), "range_index": "3",
            "form": "text", "kind": kind, "value": value, "length": str(len(value)), "matched": value}


def add_email(run, rows, status="completed"):
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    folder = run / "12-email"
    record["steps"].append({"key": "email", "title": "Email candidates", "kind": "command",
                            "status": status, "detail": "", "out": str(folder)})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    if rows is not None:
        folder.mkdir()
        with open(folder / "email_candidates.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        (folder / "email_candidates.json").write_text(json.dumps({"integrity": {"unchanged": True}}), encoding="utf-8")


def test_section_shows_email_in_full_in_the_one_report(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_email(run, [mail_row(), mail_row(kind="mail-header", value="Subject: UFEM-T2R8"),
                    mail_row(kind="mail-app", value="com.google.android.gm")])
    runreport.build(run, run / "report-out")
    full = (run / "report-out" / "run-report.html").read_text(encoding="utf-8")
    assert "Email candidates" in full and "Email header line" in full and ADDRESS in full and "UFEM-T2R8" in full
    assert not (run / "report-out" / "run-report-redacted.html").exists()
    assert "12-email/email_candidates.csv" in full
    data = json.loads((run / "report-out" / "report.json").read_text(encoding="utf-8"))
    assert data["email_state"] == "completed, candidates found" and data["email_occurrences"] == 3
    assert data["sources"]["email_candidates.csv"]


def test_section_reports_zero_not_selected_and_failed(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path / "a")
    add_email(run, [])
    assert runreport.build(run, run / "r1")["email_state"] == "completed, zero candidates"
    run = make_run(tmp_path / "b")
    assert runreport.build(run, run / "r2")["email_state"] == "not selected"
    run = make_run(tmp_path / "c")
    add_email(run, None, status="failed")
    assert runreport.build(run, run / "r3")["email_state"] == "failed"


def test_every_summary_link_reaches_a_section(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_messaging(run, [msg_row()])
    add_email(run, [mail_row()])
    runreport.build(run, run / "out")
    page = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    ids = set(re.findall(r"id='(s-[a-z0-9-]+)'", page))
    targets = set(re.findall(r"href='#(s-[a-z0-9-]+)'", page))
    assert {"s-messaging-app-markers", "s-email-candidates"} <= targets
    assert targets <= ids
