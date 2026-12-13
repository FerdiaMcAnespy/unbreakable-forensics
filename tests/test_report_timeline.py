"""The timeline report, on synthetic run folders only."""

from __future__ import annotations

import json

from unbreakableforensics.report_timeline import NO_ZONE, events

from test_report_camera import add_camera, cam_row
from test_runreport import KNOWN, make_run, row


def test_events_take_times_from_sms_exif_and_camera_names_in_order():
    sms = [row(ts="2026-11-08T07:46:13+01:00"), row(ts="2026-11-08T07:46:13+01:00", address=0xCA093000),
           row(ts="not a time")]
    camera = [cam_row(), cam_row(kind="exif-datetime", value="2026:11:07 23:59:58"),
              cam_row(kind="image-path", value="/storage/emulated/0/Pictures/1699452384032.jpg")]
    found = events(sms, camera, "2026-11-08T08:00:00Z")
    assert [(r["shown"], r["source"], r["count"]) for r in found] == [
        ("2026-11-07 23:59:58", "camera", 1),
        ("2026-11-08 07:46:13", "SMS", 2),
        ("2026-11-08 08:00:00", "this tool", 1),
        ("2026-11-08 12:01:01", "camera", 1),
    ]
    assert found[1]["zone"] == "UTC+01:00" and found[1]["value"] == KNOWN and found[1]["first"] == "0xca092404"
    assert found[0]["zone"] == NO_ZONE and found[0]["what"] == "EXIF date and time"
    assert found[3]["what"] == "date in a camera file name" and found[2]["zone"] == "UTC"


def test_build_writes_one_timeline_and_links_it(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path, [row()])
    add_camera(run, [cam_row()])
    summary = runreport.build(run, run / "out")
    full = (run / "out" / "timeline.html").read_text(encoding="utf-8")
    report = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "href='timeline.html'" in report
    assert not (run / "out" / "timeline-redacted.html").exists()
    assert not (run / "out" / "run-report-redacted.html").exists()
    assert "2026-11-08 00:40:57" in full and "2026-11-08 12:01:01" in full and KNOWN in full
    assert "IMG_20261108_120101" in full and "href='run-report.html#s-camera-and-image-candidates'" in full
    assert "Not on the timeline" in full and "default-src 'none'" in full and "http" not in full.split("<body>")[1].replace("http-equiv", "")
    assert summary["timeline_times"] == 2 and "timeline.html" in summary["outputs"]
    data = json.loads((run / "out" / "report.json").read_text(encoding="utf-8"))
    assert data["timeline_times"] == 2


def test_a_run_with_no_times_says_so(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path, [])
    summary = runreport.build(run, run / "out")
    page = (run / "out" / "timeline.html").read_text(encoding="utf-8")
    assert summary["timeline_times"] == 0
    assert "0 distinct times from the run" in page and "capture started" in page


def test_the_summary_lists_distinct_sms_texts(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path, [row(), row(address=0xCA093000), row(text="UFTEST second", address=0xCA094000)])
    runreport.build(run, run / "out")
    page = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    glance = page.split("At a glance")[1].split("</table>")[0]
    assert glance.count(KNOWN) == 1 and "UFTEST second" in glance


def test_times_with_different_zones_are_put_on_one_utc_scale():
    sms = [row(ts="2026-11-08T07:30:00+01:00"), row(ts="2026-11-08T06:45:00Z", address=0xCA093000, text="later")]
    found = events(sms, [], None)
    assert [r["shown"] for r in found] == ["2026-11-08 07:30:00", "2026-11-08 06:45:00"]
    assert found[0]["utc"].strftime("%H:%M") == "06:30" and found[0]["basis"].startswith("exact")


def test_zone_less_times_use_the_phone_offset_when_the_capture_saved_it():
    import datetime
    from unbreakableforensics.report_clock import boot_info
    boot = boot_info({"uptime_seconds": 7200.0, "device_utc": "2026-11-08T12:00:00Z", "utc_offset": "+0100"}, None)
    found = events([], [cam_row(kind="exif-datetime", value="2026:11:08 12:30:00")], None, boot=boot)
    exif = next(r for r in found if r["source"] == "camera")
    assert exif["utc"] == datetime.datetime(2026, 11, 8, 11, 30, tzinfo=datetime.timezone.utc)
    assert "assumed" in exif["basis"] and "UTC+01:00" in exif["basis"] and "summer time" in exif["basis"]
    plain = next(r for r in events([], [cam_row(kind="exif-datetime", value="2026:11:08 12:30:00")], None)
                 if r["source"] == "camera")
    assert plain["utc"].hour == 12 and "placed as if UTC" in plain["basis"]


def test_boot_process_starts_and_location_times_join_the_timeline():
    from unbreakableforensics.report_clock import boot_info
    boot = boot_info({"uptime_seconds": 3600.0, "device_utc": "2026-11-08T01:00:00Z", "utc_offset": "+0000"}, None)
    processes = [{"pid": "1234", "name": "com.example.maps", "start_seconds": "600.5", "kernel_thread": "False"},
                 {"pid": "2", "name": "kthreadd", "start_seconds": "0.0", "kernel_thread": "True"}]
    locations = [{"latitude": "53.8", "longitude": "-1.55", "time_utc": "2026-11-08T00:30:00.000Z",
                  "since_boot_seconds": "", "address_hex": "0x1"},
                 {"latitude": "53.9", "longitude": "-1.6", "time_utc": "", "since_boot_seconds": "1800.000",
                  "address_hex": "0x2"}]
    found = events([], [], "2026-11-08T01:00:02Z", locations, processes, boot)
    assert [(r["source"], r["utc"].strftime("%H:%M:%S")) for r in found] == [
        ("phone boot", "00:00:00"), ("process start", "00:10:00"), ("location", "00:30:00"),
        ("location", "00:30:00"), ("this tool", "01:00:02")]
    assert all("kthreadd" not in r["value"] for r in found)
    assert found[1]["value"] == "com.example.maps (pid 1234)" and "phone's clock" in found[1]["basis"]


def test_a_bounded_boot_time_says_at_or_before():
    from unbreakableforensics.report_clock import boot_info
    boot = boot_info(None, "2026-11-08T01:00:00Z", 900.0)
    found = events([], [], "2026-11-08T01:00:00Z", [], [{"pid": "9", "name": "app", "start_seconds": "900"}], boot)
    booted = next(r for r in found if r["source"] == "phone boot")
    assert booted["what"] == "phone booted at or before this time" and booted["basis"].startswith("at or before")


def test_the_page_groups_by_day_filters_by_source_and_names_processes(tmp_path):
    from unbreakableforensics.report_clock import boot_info
    from unbreakableforensics.report_timeline import render
    boot = boot_info({"uptime_seconds": 7200.0, "device_utc": "2026-11-08T01:00:00Z", "utc_offset": "+0000"}, None)
    found = events([row(ts="2026-11-07T22:00:00Z")], [], "2026-11-08T01:00:00Z", [],
                   [{"pid": "77", "name": "com.example.secret", "start_seconds": "30"}], boot)
    prov = {"case": "SYN-01", "run_id": "processing-1"}
    full = render(prov, found, "run-report.html", {"SMS": "completed"})
    assert "Saturday 07 November 2026 (UTC)" in full and "Sunday 08 November 2026 (UTC)" in full
    assert full.index("Saturday 07 November") < full.index("Sunday 08 November")
    assert "class='tsrc' value='process start'" in full and "class='tsrc' value='phone boot'" in full
    assert "3 h 0 min before</td>" in full and "From the capture" in full and "at the capture" in full
    assert "<td class='small sure' title='from time since boot" in full and ">from boot</td>" in full
    assert "com.example.secret" in full
