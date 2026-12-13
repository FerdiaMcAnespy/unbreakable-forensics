"""The explanation analysis (explain.py) and its report panels, on synthetic run folders only."""

from __future__ import annotations

import csv
import json

import pytest
from datetime import datetime, timezone

from unbreakableforensics import cli, explain, runreport
from unbreakableforensics.report_wifi import PageOwners

from test_report_keyboard import kb_row
from test_runreport import make_run, row

MESSAGES = "com.google.android.apps.messaging"
CAPTURE = datetime(2026, 11, 8, 0, 41, tzinfo=timezone.utc)

RUNS = [["0xca000000", "0xcb000000", "4096", "anon", "4397 .apps.messaging"],
        ["0xcb000000", "0xcb100000", "256", "file", "/system/lib64/libc++.so"],
        ["0xcb100000", "0xcb200000", "256", "file", "/data/data/" + MESSAGES + "/databases/bugle_db"],
        ["0xcb200000", "0xcb300000", "256", "free_buddy", ""],
        ["0xcb300000", "0xcb400000", "256", "page_table", ""]]

PROCESSES = [
    {"pid": "1", "ppid": "0", "name": "/system/bin/init", "uid": "0", "state": "S", "threads": "3",
     "start_seconds": "0.0", "kernel_thread": "0", "resident_pages": "1407", "sockets": "6", "open_files": "24"},
    {"pid": "2", "ppid": "0", "name": "[kthreadd]", "uid": "0", "state": "S", "threads": "1",
     "start_seconds": "0.0", "kernel_thread": "1", "resident_pages": "0", "sockets": "0", "open_files": "0"},
    {"pid": "4397", "ppid": "1", "name": ".apps.messaging", "uid": "10120", "state": "S", "threads": "40",
     "start_seconds": "44.3", "kernel_thread": "0", "resident_pages": "42924", "sockets": "6", "open_files": "131"},
    {"pid": "3320", "ppid": "1", "name": MESSAGES + ":rcs", "uid": "10120", "state": "S", "threads": "30",
     "start_seconds": "40.5", "kernel_thread": "0", "resident_pages": "36509", "sockets": "6", "open_files": "104"},
    {"pid": "9000", "ppid": "1", "name": "com.android.vending:quick_launch", "uid": "10124", "state": "S",
     "threads": "20", "start_seconds": "25656.7", "kernel_thread": "0", "resident_pages": "36328", "sockets": "2",
     "open_files": "101"},
    {"pid": "9100", "ppid": "1", "name": "/system/bin/logd", "uid": "1036", "state": "S", "threads": "5",
     "start_seconds": "35580.0", "kernel_thread": "0", "resident_pages": "500", "sockets": "2", "open_files": "9"},
]

OPEN_FILES = [
    {"pid": "4397", "process": ".apps.messaging", "fd": "40", "kind": "file",
     "name": "/data/user/0/" + MESSAGES + "/databases/bugle_db"},
    {"pid": "4397", "process": ".apps.messaging", "fd": "41", "kind": "file",
     "name": "/data/user/0/" + MESSAGES + "/databases/bugle_db-wal"},
    {"pid": "4397", "process": ".apps.messaging", "fd": "42", "kind": "socket", "name": "socket:[1]"},
]

SUMMARY = {"pages": {"frames": 1000, "explained_frames": 900, "partly_explained_frames": 50, "free_but_mapped": 3},
           "counters": [{"what": "zram storage (zsmalloc)", "difference": -20000},
                        {"what": "Page tables", "difference": -5}],
           "consistency": {"regions_rejected": 7, "replaced_region_tree_nodes_missing": 2,
                           "processes_with_memory": 4, "processes_where_tree_and_object_cache_agree": 4}}


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def add_ram_map(run, runs=RUNS, processes=PROCESSES, open_files=OPEN_FILES, summary=SUMMARY):
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    ram = run / "07-ram-map"
    ram.mkdir()
    with open(ram / "page-runs.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["first_physical_address", "end_physical_address", "pages", "class", "detail"])
        writer.writerows(runs)
    write_csv(ram / "processes.csv", processes)
    write_csv(ram / "open-files.csv", open_files)
    (ram / "ram-map.json").write_text(json.dumps(summary), encoding="utf-8")
    record["steps"].append({"key": "ram-map", "title": "Page-by-page RAM map", "kind": "command",
                            "status": "completed", "out": "C:\\cases\\SYN\\" + run.name + "\\07-ram-map"})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    return run


def owners():
    return PageOwners([(int(a, 16), int(b, 16), c, d) for a, b, _p, c, d in RUNS])


def chance_row(address=0xCB000010):
    return row(text="@" + "D" * 2 + "@" + chr(0x24) * 3, ts="2061-06-10T00:20:00+00:00", address=address)


def test_where_a_candidate_sits_is_judged_from_the_page_owner():
    assert explain.place_of("file", "/system/lib64/libc++.so")["key"] == "code_file"
    assert explain.place_of("file", "/data/user_de/0/com.google.android.gms/app_chimera/m/00000013/[name withheld]")[
        "effect"] == explain.AGAINST
    db = explain.place_of("file", "/data/data/" + MESSAGES + "/databases/bugle_db")
    assert db["key"] == "database_file" and db["effect"] == explain.FOR and db["package"] == MESSAGES
    assert "conversations and messages" in db["why"]
    proc = explain.place_of("anon", "4397 .apps.messaging")
    assert proc["key"] == "process" and proc["pid"] == "4397"
    assert explain.place_of("page_table", "")["effect"] == explain.AGAINST
    assert explain.place_of("free_buddy", "")["key"] == "free"
    assert explain.place_of("", "")["key"] == "unknown"


def test_text_time_and_sender_signs():
    assert explain.text_sign("meet at the cafe at noon")[0] == explain.FOR
    assert explain.text_sign("@" + chr(0x24) + "@@" + chr(0x24) + "@@" + chr(0x24) + "@@")[0] == explain.AGAINST
    assert explain.time_sign("2026-11-01T10:00:00+00:00", CAPTURE)[0] == explain.FOR
    assert explain.time_sign("2061-06-10T00:20:00+00:00", CAPTURE)[0] == explain.AGAINST
    assert explain.time_sign("2010-01-01T00:00:00+00:00", CAPTURE)[0] == explain.AGAINST
    assert explain.time_sign("2021-01-01T00:00:00+00:00", CAPTURE)[0] == explain.NEUTRAL
    assert explain.time_sign("2026-11-01T10:00:00+00:00", None)[0] == explain.NEUTRAL
    assert explain.sender_sign("0x91", "447700900123")[0] == explain.FOR
    assert explain.sender_sign("0xff", "12345")[0] == explain.AGAINST
    assert explain.sender_sign("0xd0", "Bank")[0] == explain.FOR
    assert explain.sender_sign("international", "12")[0] == explain.AGAINST


def test_a_readable_recent_message_in_an_app_is_believable_and_noise_in_code_is_unlikely():
    good = explain.assess("sms", row(address=0xCA092404), owners(), CAPTURE)
    assert good["verdict"] == explain.BELIEVABLE and good["place"]["pid"] == "4397"
    bad = explain.assess("sms", chance_row(), owners(), CAPTURE)
    assert bad["verdict"] == explain.UNLIKELY
    assert any("program, model or font file" in why for effect, why in bad["signs"] if effect == explain.AGAINST)
    # A readable message in a program file is still unlikely: the place alone decides.
    assert explain.assess("sms", row(address=0xCB000020), owners(), CAPTURE)["verdict"] == explain.UNLIKELY
    # Readable, in free memory, with no capture time: the place is explained as left over.
    free = explain.assess("sms", row(address=0xCB200010), owners(), None)
    assert any("left over" in why for _effect, why in free["signs"])
    assert any("capture time is not recorded" in why for _effect, why in free["signs"])


def test_apps_are_put_together_by_user_id_with_their_open_databases():
    found = explain.apps_from(PROCESSES, OPEN_FILES)
    apps = found["apps"]
    assert MESSAGES in apps and apps[MESSAGES]["label"] == "Google Messages"
    assert {p["pid"] for p in apps[MESSAGES]["processes"]} == {"4397", "3320"}
    assert apps[MESSAGES]["databases"] == {"bugle_db": "/data/user/0/" + MESSAGES + "/databases/bugle_db"}
    assert found["pid_to_package"]["4397"] == MESSAGES
    assert "com.android.vending" in apps and "init" not in str(sorted(apps))
    assert explain.uptime_lower_bound(PROCESSES) == 35580.0
    assert explain.duration(35580) == "9 h 53 min"


def test_findings_explain_the_run_in_numbered_plain_sentences():
    result = explain.analyse({"sms": [row(address=0xCA092404), chance_row(), chance_row(0xCB300010)]}, owners(),
                             {"processes": PROCESSES, "open_files": OPEN_FILES, "summary": SUMMARY},
                             "2026-11-08T00:41:00Z")
    assert result["assessments"]["sms"]["counts"] == {"believable": 1, "uncertain": 0, "unlikely": 2}
    items = explain.findings(result)
    titles = [i["title"] for i in items]
    assert titles[0] == "How much of the memory is explained" and items[0]["number"] == 1
    assert "Memory the tool cannot look inside yet" in titles and "Page tables" not in items[1]["text"]
    text = " ".join(i["text"] for i in items)
    assert "at least 9 h 53 min" in text
    assert "Google Messages (" + MESSAGES + ") had bugle_db open" in text
    assert "Of 3 SMS candidates: 1 believable, 0 uncertain, 2 unlikely." in text
    assert "Google Messages (" + MESSAGES + "): SMS 1" in text
    assert "meet at the cafe" in text
    assert all(i["basis"] and i["strength"] for i in items)


def test_values_seen_by_two_finders_are_reported_as_corroborated():
    kb = kb_row(kind="typed", value="meet at the cafe at noon.", address=0xCA100000)
    result = explain.analyse({"sms": [row(text="meet at the cafe at noon.", address=0xCA092404)], "keyboard": [kb]},
                             owners(), {"processes": PROCESSES, "open_files": [], "summary": {}},
                             "2026-11-08T00:41:00Z")
    assert result["corroborated"] == [("meet at the cafe at noon.", ["keyboard", "sms"])]
    assert any(i["title"] == "Values found by more than one finder" for i in explain.findings(result))


def test_the_report_shows_the_findings_assessment_and_apps(tmp_path):
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404), chance_row()]))
    out = run / "report-test"
    summary = runreport.build(run, out)
    assert summary["assessment"] == {"sms": {"believable": 1, "uncertain": 0, "unlikely": 1}}
    assert summary["apps_in_memory"] == 2 and "explained.json" in summary["outputs"]
    assert "How believable the SMS candidates are" in summary["findings"]
    full = (out / "run-report.html").read_text(encoding="utf-8")
    assert full.index("What the tool worked out") < full.index("At a glance")
    assert "How believable the candidates are" in full and "Apps in memory: 2" in full
    assert "SMS: believable candidates (1)" in full and "+ the message text reads as ordinary text" in full
    assert "Google Messages" in full and "bugle_db" in full
    assert not (out / "run-report-redacted.html").exists()
    data = json.loads((out / "explained.json").read_text(encoding="utf-8"))
    assert data["assessments"]["sms"]["counts"]["believable"] == 1
    assert data["findings"][0]["number"] == 1 and data["uptime_at_least_seconds"] == 35580.0


def test_without_a_ram_map_the_report_says_what_it_cannot_work_out(tmp_path):
    run = make_run(tmp_path, [row()])
    summary = runreport.build(run, run / "report-test")
    assert summary["apps_in_memory"] == 0 and summary["findings"][-1] == "No RAM map in this run"
    full = (run / "report-test" / "run-report.html").read_text(encoding="utf-8")
    assert "Apps in memory" not in full
    assert "has no completed RAM map, so the tool cannot say which app" in full


def test_explain_command_prints_the_findings_and_writes_nothing(tmp_path, capsys):
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]))
    before = sorted(p.name for p in run.rglob("*"))
    assert cli.main(["explain", str(run)]) == 0
    out = capsys.readouterr().out
    assert "1. How much of the memory is explained" in out and "Based on:" in out and "Does not show:" in out
    assert "meet at the cafe" in out
    with pytest.raises(SystemExit):
        cli.main(["explain", str(run), "--redacted"])
    capsys.readouterr()
    assert sorted(p.name for p in run.rglob("*")) == before
    assert cli.main(["explain", str(tmp_path / "missing")]) == 2


def test_without_a_ram_map_verdicts_come_from_the_value_alone_and_name_no_place():
    readable = explain.assess("sms", row(address=0xCA092404), None, CAPTURE)
    assert readable["place"]["key"] == "no_map" and readable["place"]["effect"] == explain.NEUTRAL
    # No sign about where the bytes sit is invented when there is no map.
    assert all("sits" not in why for _effect, why in readable["signs"])
    assert len(readable["signs"]) == 3
    assert readable["verdict"] == explain.BELIEVABLE
    chance = explain.assess("sms", chance_row(), None, CAPTURE)
    assert chance["place"]["key"] == "no_map"
    assert chance["verdict"] == explain.UNLIKELY
    assert not any("program, model or font file" in why for _effect, why in chance["signs"])
    # An empty page-owner table counts as no map, not as an address outside the map.
    assert explain.assess("sms", row(), PageOwners([]), CAPTURE)["place"]["key"] == "no_map"


def test_without_a_ram_map_a_value_with_one_sign_against_is_unlikely_and_a_mixed_one_uncertain():
    late = explain.assess("sms", row(ts="2061-06-10T00:20:00+00:00"), None, CAPTURE)
    assert [effect for effect, _why in late["signs"]].count(explain.AGAINST) == 1
    assert late["verdict"] == explain.UNCERTAIN
    no_time = explain.assess("sms", row(), None, None)
    assert no_time["verdict"] == explain.BELIEVABLE
    assert any("capture time is not recorded" in why for _effect, why in no_time["signs"])
    noise = explain.assess("search", {"address_hex": "0xca000000", "value": "@@@@@@@@"}, None, CAPTURE)
    assert noise["verdict"] == explain.UNLIKELY and noise["place"]["key"] == "no_map"


def test_the_report_opens_with_the_ram_map_run_status(tmp_path):
    summary = dict(SUMMARY, run_status={"warnings": ["The capture is partial: LEMON exited with code 2."]})
    run = add_ram_map(make_run(tmp_path, [row()]), summary=summary)
    runreport.build(run, run / "report-test")
    full = (run / "report-test" / "run-report.html").read_text(encoding="utf-8")
    assert "<h2>Read this first</h2>" in full and "LEMON exited with code 2." in full
    assert full.index("Read this first") < full.index("At a glance")


def test_an_older_ram_map_without_run_status_shows_no_box_and_none_without_a_ram_map(tmp_path):
    old = add_ram_map(make_run(tmp_path / "old", [row()]))
    runreport.build(old, old / "report-test")
    assert "Read this first" not in (old / "report-test" / "run-report.html").read_text(encoding="utf-8")
    assert runreport.read_first_html(None) == ""
    assert "Nothing in this run" in runreport.read_first_html([])
