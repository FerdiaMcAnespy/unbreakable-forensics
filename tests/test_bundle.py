"""The viewer bundle (viewer.sqlite), on synthetic run folders only."""

from __future__ import annotations

import csv
import json
import sqlite3

import pytest

from unbreakableforensics import bundle
from unbreakableforensics.cli import main

IMAGE_SHA = "ab" * 32


def write_csv(path, fields, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def make_run(tmp_path, ram_map=True, app_memory=False):
    run = tmp_path / "processing-20261127-120000"
    sms = run / "02-sms"
    write_csv(sms / "sms_candidates.csv", ["address_hex", "address", "file_offset", "range_index", "form", "text"], [
        {"address_hex": "0xca000010", "address": "3388997648", "file_offset": "4112", "range_index": "0",
         "form": "hex", "text": "hello LRSMS"},
        {"address_hex": "0xcb000020", "address": "3405774880", "file_offset": "8224", "range_index": "0",
         "form": "pdu", "text": "cached copy"},
        {"address_hex": "0xcc000000", "address": "3422552064", "file_offset": "9000", "range_index": "0",
         "form": "pdu", "text": "compressed"},
        {"address_hex": "0xdd000000", "address": "3707764736", "file_offset": "9100", "range_index": "1",
         "form": "pdu", "text": "outside"},
    ])
    (sms / "sms_candidates.json").write_text(json.dumps({"integrity": {"before": {"sha256": IMAGE_SHA}}}),
                                             encoding="utf-8")
    write_csv(run / "03-search" / "search_candidates.csv", ["address_hex", "file_offset", "kind", "value"], [
        {"address_hex": "0xca000100", "file_offset": "4352", "kind": "query", "value": "limereport+TOKEN"},
        {"address_hex": "", "file_offset": "", "kind": "query", "value": "no address"},
    ])
    if ram_map:
        rm = run / "04-ram-map"
        write_csv(rm / "page-runs.csv", ["first_physical_address", "end_physical_address", "pages", "class", "detail"], [
            {"first_physical_address": "0xca000000", "end_physical_address": "0xcb000000", "pages": "4096",
             "class": "anon", "detail": "4242 com.android.messaging"},
            {"first_physical_address": "0xcb000000", "end_physical_address": "0xcc000000", "pages": "4096",
             "class": "file", "detail": "/data/data/com.example/a.db"},
            {"first_physical_address": "0xcc000000", "end_physical_address": "0xcd000000", "pages": "4096",
             "class": "zsmalloc", "detail": ""},
        ])
        write_csv(rm / "processes.csv", ["pid", "ppid", "name", "uid", "state", "threads", "kernel_thread"], [
            {"pid": "4242", "ppid": "1", "name": "com.android.messaging", "uid": "10100", "state": "S",
             "threads": "17", "kernel_thread": "False"}])
        write_csv(rm / "regions.csv", ["pid", "process", "start", "end", "permissions", "name"], [
            {"pid": "4242", "process": "com.android.messaging", "start": "0x7000000000", "end": "0x7000100000",
             "permissions": "rw-p", "name": "[anon:scudo]"}])
        (rm / "ram-map.json").write_text(json.dumps({"image_sha256": IMAGE_SHA}), encoding="utf-8")
    if app_memory:
        am = run / "05-app-memory"
        write_csv(am / "values.csv", ["pid", "process", "region", "virtual_address", "physical_address", "kind",
                                       "characters", "text"], [
            {"pid": "777", "process": "com.samsung.android.honeyboard", "region": "[anon:scudo]",
             "virtual_address": "0x7000000010", "physical_address": "0xca000200", "kind": "utf16le",
             "characters": "12", "text": "typed LRMARK"},
            {"pid": "778", "process": "com.example.unknown", "region": "[anon]",
             "virtual_address": "0x7100000000", "physical_address": "0xee000000", "kind": "utf8",
             "characters": "9", "text": "elsewhere"}])
        (am / "app-memory.json").write_text(json.dumps({"image_sha256": IMAGE_SHA}), encoding="utf-8")
    return run


def query(path, sql):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return db.execute(sql).fetchall()
    finally:
        db.close()


def test_labels_and_pids_come_only_from_the_ram_map(tmp_path):
    run = make_run(tmp_path)
    summary = bundle.build(run, tmp_path / "out")
    path = tmp_path / "out" / "viewer.sqlite"
    rows = dict(query(path, "SELECT f.value, p.memory_label || '|' || IFNULL(p.pid, '') || '|' || p.basis "
                            "FROM findings f JOIN provenance p ON p.finding_id = f.id"))
    assert rows["hello LRSMS"] == "physical RAM|4242|RAM map page class"
    assert rows["cached copy"] == "page cache||RAM map page class"
    assert rows["compressed"] == "zram||RAM map page class"
    assert rows["outside"] == "not explained||address outside the RAM map"
    assert rows["no address"] == "not explained||no physical address in the row"
    assert rows["limereport+TOKEN"].startswith("physical RAM|4242")
    assert summary["findings"] == 6
    assert summary["labels"]["not explained"] == 2


def test_meta_sources_and_hash_sidecar(tmp_path):
    run = make_run(tmp_path)
    summary = bundle.build(run, tmp_path / "out")
    path = tmp_path / "out" / "viewer.sqlite"
    meta = dict(query(path, "SELECT key, value FROM meta"))
    assert meta["format"] == "unbreakableforensics-viewer/12"
    assert meta["image_sha256"] == IMAGE_SHA
    assert meta["findings"] == "6"
    kinds = sorted(k for (k,) in query(path, "SELECT kind FROM sources"))
    assert kinds == ["findings", "findings", "page-runs", "processes", "regions"]
    for rel, digest in query(path, "SELECT path, sha256 FROM sources"):
        assert bundle.sha256(run / rel) == digest
    assert (tmp_path / "out" / "viewer.sqlite.sha256").read_text(encoding="ascii").split()[0] == summary["sha256"]
    assert bundle.sha256(path) == summary["sha256"]
    assert not (tmp_path / "out" / "viewer.sqlite.partial").exists()


def test_processes_regions_and_raw_fields_are_kept(tmp_path):
    bundle.build(make_run(tmp_path), tmp_path / "out")
    path = tmp_path / "out" / "viewer.sqlite"
    assert query(path, "SELECT pid, ppid, name, threads FROM processes") == [(4242, 1, "com.android.messaging", 17)]
    assert query(path, "SELECT pid, start, end, permissions FROM regions") == [(4242, 0x7000000000, 0x7000100000, "rw-p")]
    fields = json.loads(query(path, "SELECT fields FROM findings WHERE value = 'hello LRSMS'")[0][0])
    assert fields["form"] == "hex" and fields["file_offset"] == "4112"


def test_without_a_ram_map_every_finding_is_not_explained(tmp_path):
    summary = bundle.build(make_run(tmp_path, ram_map=False), tmp_path / "out")
    assert summary["labels"]["not explained"] == 6
    path = tmp_path / "out" / "viewer.sqlite"
    assert {b for (b,) in query(path, "SELECT basis FROM provenance")} == {"no RAM map in this run"}


def test_the_run_folder_is_not_changed(tmp_path):
    run = make_run(tmp_path)
    before = {p.relative_to(run): bundle.sha256(p) for p in run.rglob("*") if p.is_file()}
    bundle.build(run, tmp_path / "out")
    after = {p.relative_to(run): bundle.sha256(p) for p in run.rglob("*") if p.is_file()}
    assert before == after


def test_a_used_output_folder_is_refused(tmp_path):
    run = make_run(tmp_path)
    bundle.build(run, tmp_path / "out")
    first = bundle.sha256(tmp_path / "out" / "viewer.sqlite")
    with pytest.raises(bundle.BundleError):
        bundle.build(run, tmp_path / "out")
    assert bundle.sha256(tmp_path / "out" / "viewer.sqlite") == first


def test_default_folder_sits_in_the_run_and_later_bundles_skip_it(tmp_path):
    run = make_run(tmp_path)
    first = bundle.build(run)
    assert "viewer-" in first["bundle"]
    second = bundle.build(run, tmp_path / "second")
    assert second["findings"] == first["findings"]


def test_single_pid_only_when_one_process_is_named():
    assert bundle.single_pid("anon", "4242 com.example") == 4242
    assert bundle.single_pid("anon", "4242 com.example and 2 more") is None
    assert bundle.single_pid("file", "4242 com.example") is None
    assert bundle.single_pid("anon", "") is None


def test_memory_labels_for_page_classes():
    assert bundle.memory_label("anon") == "physical RAM"
    assert bundle.memory_label("slab") == "physical RAM"
    assert bundle.memory_label("zsmalloc") == "zram"
    assert bundle.memory_label("file") == "page cache"
    assert bundle.memory_label("not_in_image") == "not in this image"
    assert bundle.memory_label("kernel_other") == "not explained"
    assert bundle.memory_label("") == "not explained"


def test_cli_bundle_command(tmp_path, capsys):
    run = make_run(tmp_path)
    assert main(["bundle", str(run), "--out", str(tmp_path / "cli")]) == 0
    printed = capsys.readouterr().out
    assert "findings: 6 from 5 source files" in printed
    assert (tmp_path / "cli" / "viewer.sqlite").is_file()
    assert main(["bundle", str(run), "--out", str(tmp_path / "cli")]) == 2


def test_temporary_labels_follow_the_page_class(tmp_path):
    summary = bundle.build(make_run(tmp_path), tmp_path / "out")
    path = tmp_path / "out" / "viewer.sqlite"
    rows = dict(query(path, "SELECT f.value, p.temporary FROM findings f JOIN provenance p ON p.finding_id = f.id"))
    assert rows["hello LRSMS"] == "memory only"
    assert rows["compressed"] == "memory only"
    assert rows["cached copy"] == "copy of a file"
    assert rows["outside"] == "unknown"
    assert summary["temporary"]["memory only"] == 3


def test_freed_pages_are_labelled_freed():
    assert bundle.temporary_of("free_buddy") == "freed memory"
    assert bundle.temporary_of("free_unlisted") == "freed memory"
    assert bundle.temporary_of("kernel_other") == "unknown"


def test_app_role_from_the_ram_map_process(tmp_path):
    bundle.build(make_run(tmp_path), tmp_path / "out")
    path = tmp_path / "out" / "viewer.sqlite"
    rows = dict(query(path, "SELECT f.value, p.process || '|' || p.app_role || '|' || p.app "
                            "FROM findings f JOIN provenance p ON p.finding_id = f.id"))
    assert rows["hello LRSMS"] == "com.android.messaging|other|"
    assert rows["cached copy"] == "||"


def test_app_memory_values_keep_their_process_and_virtual_address(tmp_path):
    summary = bundle.build(make_run(tmp_path, app_memory=True), tmp_path / "out")
    path = tmp_path / "out" / "viewer.sqlite"
    got = query(path, "SELECT f.finder, f.virtual_address, p.pid, p.app_role, p.app, p.temporary, p.basis, "
                      "p.memory_label FROM findings f JOIN provenance p ON p.finding_id = f.id "
                      "WHERE f.value = 'typed LRMARK'")
    assert got == [("app-memory", 0x7000000010, 777, "keyboard", "Samsung Keyboard (Honeyboard)", "memory only",
                    "process page tables (app-memory)", "physical RAM")]
    other = query(path, "SELECT p.pid, p.temporary, p.memory_label FROM findings f JOIN provenance p "
                        "ON p.finding_id = f.id WHERE f.value = 'elsewhere'")
    assert other == [(778, "unknown", "not explained")]
    assert summary["roles"]["keyboard"] == 1
    assert summary["findings"] == 8


def test_values_csv_without_app_memory_json_is_not_read(tmp_path):
    run = make_run(tmp_path, app_memory=True)
    (run / "05-app-memory" / "app-memory.json").unlink()
    assert bundle.build(run, tmp_path / "out")["findings"] == 6


def test_assessed_rows_get_the_same_verdict_as_the_report(tmp_path):
    from unbreakableforensics import explain
    from unbreakableforensics.report_wifi import PageOwners

    run = make_run(tmp_path)
    started = "2026-11-27T12:00:00Z"
    (run / "gui-processing.json").write_text(json.dumps({"started_utc": started, "steps": []}), encoding="utf-8")
    late = {"address_hex": "0xca000400", "address": "", "file_offset": "1", "range_index": "0", "form": "pdu",
            "text": "a message sent later", "timestamp": "2027-03-01T10:00:00Z", "sender": "12",
            "sender_type": "0x91"}
    write_csv(run / "02-sms" / "sms_candidates.csv", list(late), [late])
    summary = bundle.build(run, tmp_path / "out")
    rows = query(summary["bundle"], "SELECT f.finder, p.verdict, p.verdict_why FROM findings f "
                                    "JOIN provenance p ON p.finding_id = f.id WHERE f.finder = 'sms'")
    owners = PageOwners([(0xca000000, 0xcb000000, "anon", "4242 com.android.messaging")])
    expected = explain.assess("sms", late, owners, explain.parse_time(started), None)
    assert rows == [("sms", explain.UNLIKELY, explain.why_of(expected))]
    assert expected["verdict"] == explain.UNLIKELY
    assert "after the capture" in rows[0][2]
    meta = dict(query(summary["bundle"], "SELECT key, value FROM meta"))
    assert meta["assessment_time_utc"] == started


def test_rows_the_report_does_not_assess_keep_an_empty_verdict(tmp_path):
    run = make_run(tmp_path, app_memory=True)
    write_csv(run / "06-patterns" / "hits.csv", ["address_hex", "pattern", "value"], [
        {"address_hex": "0xca000300", "pattern": "LRMARK", "value": "LRMARK"}])
    summary = bundle.build(run, tmp_path / "out")
    rows = query(summary["bundle"], "SELECT f.finder, p.verdict, p.verdict_why FROM findings f "
                                    "JOIN provenance p ON p.finding_id = f.id ORDER BY f.id")
    by_finder = {}
    for finder, verdict, why in rows:
        by_finder.setdefault(finder, set()).add((verdict, why))
    assert by_finder["hits"] == {("", "")}
    assert by_finder["app-memory"] == {("", "")}
    assert all(verdict in ("believable", "uncertain", "unlikely") for verdict, _ in by_finder["search"])
    meta = dict(query(summary["bundle"], "SELECT key, value FROM meta"))
    assert meta["assessment_time_utc"] == ""


def test_the_stored_fields_are_still_the_source_row(tmp_path):
    run = make_run(tmp_path)
    summary = bundle.build(run, tmp_path / "out")
    (fields,) = query(summary["bundle"], "SELECT fields FROM findings WHERE finder = 'search' ORDER BY id LIMIT 1")[0]
    assert json.loads(fields) == {"address_hex": "0xca000100", "file_offset": "4352", "kind": "query",
                                  "value": "limereport+TOKEN"}


def test_each_value_keeps_its_plain_words_reading_and_whether_it_reads_as_text(tmp_path):
    run = make_run(tmp_path)
    write_csv(run / "03-search" / "search_candidates.csv", ["address_hex", "file_offset", "kind", "value"], [
        {"address_hex": "0xca000100", "file_offset": "1", "kind": "url",
         "value": "https://www.google.com/search?q=leeds+ram"},
        {"address_hex": "0xca000200", "file_offset": "2", "kind": "query", "value": "@@@@@@@@"},
        {"address_hex": "0xca000300", "file_offset": "3", "kind": "query", "value": ""},
    ])
    summary = bundle.build(run, tmp_path / "out")
    rows = query(summary["bundle"], "SELECT f.value, p.readings, p.unreadable_why FROM findings f "
                                    "JOIN provenance p ON p.finding_id = f.id WHERE f.finder = 'search' ORDER BY f.id")
    assert rows == [
        ("https://www.google.com/search?q=leeds+ram", 'search on www.google.com for "leeds ram"', ""),
        ("@@@@@@@@", "", "one character repeated"),
        ("", "", ""),
    ]


def test_every_sign_behind_a_verdict_is_kept_with_its_effect(tmp_path):
    from unbreakableforensics import explain
    from unbreakableforensics.report_wifi import PageOwners

    run = make_run(tmp_path)
    started = "2026-11-27T12:00:00Z"
    (run / "gui-processing.json").write_text(json.dumps({"started_utc": started, "steps": []}), encoding="utf-8")
    late = {"address_hex": "0xca000400", "address": "", "file_offset": "1", "range_index": "0", "form": "pdu",
            "text": "a message sent later", "timestamp": "2027-03-01T10:00:00Z", "sender": "12",
            "sender_type": "0x91"}
    write_csv(run / "02-sms" / "sms_candidates.csv", list(late), [late])
    write_csv(run / "06-patterns" / "hits.csv", ["address_hex", "pattern", "value"], [
        {"address_hex": "0xca000300", "pattern": "LRMARK", "value": "LRMARK"}])
    summary = bundle.build(run, tmp_path / "out")
    (signs,) = query(summary["bundle"], "SELECT p.verdict_signs FROM findings f "
                                        "JOIN provenance p ON p.finding_id = f.id WHERE f.finder = 'sms'")[0]
    owners = PageOwners([(0xca000000, 0xcb000000, "anon", "4242 com.android.messaging")])
    expected = explain.assess("sms", late, owners, explain.parse_time(started), None)
    assert signs == "\n".join(f"{effect}: {why}" for effect, why in expected["signs"])
    effects = [line.split(": ", 1)[0] for line in signs.splitlines()]
    assert explain.FOR in effects and explain.AGAINST in effects
    # The short reason keeps only the signs against; the new column keeps the signs for as well.
    for_lines = [line for line in signs.splitlines() if line.startswith("for: ")]
    (why,) = query(summary["bundle"], "SELECT p.verdict_why FROM findings f "
                                      "JOIN provenance p ON p.finding_id = f.id WHERE f.finder = 'sms'")[0]
    assert all(line[len("for: "):] not in why for line in for_lines)
    (hit,) = query(summary["bundle"], "SELECT p.verdict_signs FROM findings f "
                                      "JOIN provenance p ON p.finding_id = f.id WHERE f.finder = 'hits'")[0]
    assert hit is None


def test_a_sign_quoting_a_value_with_a_line_break_stays_on_one_line(tmp_path):
    run = make_run(tmp_path)
    write_csv(run / "03-search" / "search_candidates.csv", ["address_hex", "file_offset", "kind", "value"], [
        {"address_hex": "0xca000100", "file_offset": "1", "kind": "query", "value": "<\nredacted\n>"}])
    summary = bundle.build(run, tmp_path / "out")
    (signs,) = query(summary["bundle"], "SELECT p.verdict_signs FROM findings f "
                                        "JOIN provenance p ON p.finding_id = f.id WHERE f.finder = 'search'")[0]
    lines = signs.splitlines()
    assert all(line.split(": ", 1)[0] in ("for", "against", "neutral") for line in lines)
    assert "against: the phone itself wrote a placeholder ('< redacted >')" in signs


def test_two_candidate_files_with_the_same_name_in_different_folders_are_both_kept_apart(tmp_path):
    run = make_run(tmp_path)
    fields = ["address_hex", "file_offset", "kind", "value"]
    write_csv(run / "07-search-again" / "search_candidates.csv", fields, [
        {"address_hex": "0xca000100", "file_offset": "4352", "kind": "query", "value": "limereport+TOKEN"},
        {"address_hex": "0xca000900", "file_offset": "6400", "kind": "query", "value": "second run only"},
        {"address_hex": "0xca000a00", "file_offset": "6656", "kind": "query", "value": "and one more"},
    ])
    summary = bundle.build(run, tmp_path / "out")
    sources = dict(query(summary["bundle"], "SELECT path, rows FROM sources WHERE kind = 'findings'"))
    assert sources["03-search/search_candidates.csv"] == 2
    assert sources["07-search-again/search_candidates.csv"] == 3
    rows = query(summary["bundle"], "SELECT source, row_number, value FROM findings WHERE finder = 'search' "
                                    "ORDER BY id")
    assert rows == [
        ("03-search/search_candidates.csv", 1, "limereport+TOKEN"),
        ("03-search/search_candidates.csv", 2, "no address"),
        ("07-search-again/search_candidates.csv", 1, "limereport+TOKEN"),
        ("07-search-again/search_candidates.csv", 2, "second run only"),
        ("07-search-again/search_candidates.csv", 3, "and one more"),
    ]
    # The same value in both files stays two findings, each traceable to its own file and row.
    hashes = dict(query(summary["bundle"], "SELECT path, sha256 FROM sources WHERE kind = 'findings'"))
    assert hashes["03-search/search_candidates.csv"] != hashes["07-search-again/search_candidates.csv"]
    assert summary["findings"] == 9


def test_a_candidate_file_name_found_in_two_folders_is_reported(tmp_path, capsys):
    run = make_run(tmp_path)
    write_csv(run / "07-search-again" / "search_candidates.csv", ["address_hex", "file_offset", "kind", "value"], [
        {"address_hex": "0xca000900", "file_offset": "6400", "kind": "query", "value": "second run only"}])
    summary = bundle.build(run, tmp_path / "out")
    assert summary["repeated"] == {"search_candidates.csv": ["03-search", "07-search-again"]}
    meta = dict(query(summary["bundle"], "SELECT key, value FROM meta"))
    assert json.loads(meta["repeated_candidate_files"]) == {"search_candidates.csv": ["03-search", "07-search-again"]}
    assert main(["bundle", str(run), "--out", str(tmp_path / "cli")]) == 0
    printed = capsys.readouterr().out
    assert ("note: search_candidates.csv is in 2 folders (03-search, 07-search-again). The bundle keeps every "
            "copy; the run report reads at most one, from the folder its processing record names.") in printed


def test_repeats_name_the_run_folder_and_leave_out_pattern_hits(tmp_path):
    run = make_run(tmp_path)
    write_csv(run / "search_candidates.csv", ["address_hex", "file_offset", "kind", "value"], [
        {"address_hex": "0xca000900", "file_offset": "6400", "kind": "query", "value": "at the top"}])
    for folder in ("06-patterns", "08-patterns, again; copy"):
        write_csv(run / folder / "hits.csv", ["address_hex", "pattern", "value"], [
            {"address_hex": "0xca000300", "pattern": "LRMARK", "value": "LRMARK"}])
    write_csv(run / "09-wifi; old, copy" / "search_candidates.csv", ["address_hex", "file_offset", "kind", "value"], [
        {"address_hex": "0xca000a00", "file_offset": "6656", "kind": "query", "value": "odd folder"}])
    summary = bundle.build(run, tmp_path / "out")
    # hits.csv is not read by the run report at all, so two copies of it are not a repeat to note.
    assert summary["repeated"] == {"search_candidates.csv": ["(run folder)", "03-search", "09-wifi; old, copy"]}
    meta = dict(query(summary["bundle"], "SELECT key, value FROM meta"))
    assert json.loads(meta["repeated_candidate_files"]) == summary["repeated"]


def test_a_run_with_one_folder_per_candidate_file_reports_no_repeats(tmp_path, capsys):
    run = make_run(tmp_path)
    summary = bundle.build(run, tmp_path / "out")
    assert summary["repeated"] == {}
    meta = dict(query(summary["bundle"], "SELECT key, value FROM meta"))
    assert meta["repeated_candidate_files"] == ""
    assert main(["bundle", str(run), "--out", str(tmp_path / "cli")]) == 0
    assert "note:" not in capsys.readouterr().out


def test_a_value_that_looks_like_a_broken_address_does_not_stop_the_bundle(tmp_path):
    run = make_run(tmp_path)
    write_csv(run / "03-search" / "search_candidates.csv", ["address_hex", "file_offset", "kind", "value"], [
        {"address_hex": "0xca000100", "file_offset": "1", "kind": "query", "value": "https://a.b.c:443[x"}])
    summary = bundle.build(run, tmp_path / "out")
    rows = query(summary["bundle"], "SELECT f.value, p.readings FROM findings f "
                                    "JOIN provenance p ON p.finding_id = f.id WHERE f.finder = 'search'")
    assert rows == [("https://a.b.c:443[x", "")]


def test_the_ram_map_run_status_reaches_the_bundle_and_an_older_ram_map_adds_nothing(tmp_path):
    run = make_run(tmp_path)
    summary = bundle.build(run, tmp_path / "old")
    assert "read_first" not in dict(query(summary["bundle"], "SELECT key, value FROM meta"))
    ram_map = next(run.rglob("ram-map.json"))
    ram_map.write_text(json.dumps({"image_sha256": IMAGE_SHA, "run_status": {
        "warnings": ["The capture is partial: LEMON exited with code 2."]}}), encoding="utf-8")
    summary = bundle.build(run, tmp_path / "new")
    meta = dict(query(summary["bundle"], "SELECT key, value FROM meta"))
    assert json.loads(meta["read_first"]) == ["The capture is partial: LEMON exited with code 2."]
