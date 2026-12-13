"""The "SMS conversations" panel, on synthetic run folders only."""

from unbreakableforensics import report_sms_threads

from test_report_appdb import add_appdb, appdb_row
from test_runreport import make_run


def sms(direction, date, body, address=0xCA092000, thread="3", party="'+447700900123"):
    return appdb_row(kind="sms-row", value=f"{direction}: {body}", address=address, direction=direction,
                     party=party, date_utc=date, thread=thread, read="yes", body=body)


ROWS = [
    sms("sent", "2026-11-08 09:01:00 UTC", "Yes, leaving at eight"),
    sms("received", "2026-11-08 09:00:00 UTC", "Are you coming tonight"),
    sms("received", "2026-11-08 09:00:00 UTC", "Are you coming tonight", address=0xCB000000),
    sms("failed to send", "2026-11-08 09:02:00 UTC", "Call me back", thread="4", party="'+447700900456",
        address=0xCC000000),
    appdb_row(),
]


def test_rows_are_grouped_by_thread_oldest_first_and_copies_merged():
    found = report_sms_threads.threads(ROWS)
    assert [t["thread"] for t in found] == ["3", "4"]
    first = found[0]
    assert first["parties"] == ["+447700900123"]
    assert [m["direction"] for m in first["messages"]] == ["received", "sent"]
    assert first["messages"][0]["copies"] == 2
    assert first["messages"][0]["page_neighbours"] == 1
    assert found[1]["messages"][0]["page_neighbours"] == 0


def test_panel_in_the_one_full_report(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_appdb(run, ROWS)
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "SMS conversations" in full and "Thread 3: +447700900123" in full
    assert "Yes, leaving at eight" in full and "failed to send" in full
    assert "1 other SMS row on the same page of memory" in full
    assert not (run / "out" / "run-report-redacted.html").exists()


def test_no_sms_rows_means_no_panel():
    assert report_sms_threads.section([appdb_row()], lambda *a, **k: "panel") == []


def sms_sent_time(direction):
    row = sms(direction, "2026-11-08 09:00:00 UTC", "hello")
    row["date_sent_utc"] = "2026-11-08 08:59:58 UTC"
    return row


def test_no_relation_claim_in_the_sms_panel():
    full = "".join(report_sms_threads.section(ROWS, lambda title, body, **k: body))
    assert "related" not in full.lower() and "recorded together" not in full
    assert "co-location" in full


def test_date_sent_of_a_received_row_is_the_service_centre_time_stamp():
    full = "".join(report_sms_threads.section([sms_sent_time("received")], lambda t, b, **k: b))
    assert "date_sent column (for received SMS, the service centre&#x27;s time stamp) 2026-11-08 08:59:58 UTC" in full
    assert "sent by the other phone" not in full


def test_date_sent_of_a_sent_row_is_shown_neutrally():
    full = "".join(report_sms_threads.section([sms_sent_time("sent")], lambda t, b, **k: b))
    assert "date_sent column 2026-11-08 08:59:58 UTC" in full
    assert "service centre" not in full.replace("The direction", "")
    assert "sent by the other phone" not in full
