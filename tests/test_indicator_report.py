"""Indicator matches in the run report and the viewer bundle, format /9 (invented values only)."""

from __future__ import annotations

import html as htmllib
import inspect
import json
import re
import sqlite3

from unbreakableforensics import bundle, indicator_match, indicator_text, report_indicators, runreport

from test_bundle import make_run as make_bundle_run
from test_indicator_ram_map import PLANTED_PACKAGE, patterns, run_map, stix_file
from test_runreport import make_run, row

NO_FILE = report_indicators.NO_FILE_LINE
DOMAIN = "invented.example"


def text_row(pid=4400, process="com.invented.browser", matched=DOMAIN, basis="exact host"):
    return {"pid": pid, "process": process, "kind": "domain-name:value", "value": DOMAIN, "basis": basis,
            "where_found": "memory (single-byte text)", "encoding": "single-byte", "matched_text": matched,
            "region": "[anon:scudo:primary]", "region_start": "0x1000", "region_end": "0x2000",
            "virtual_address": "0x1010", "physical_first": "0x5010", "physical_last": "0x501f",
            "crosses_pages": "no", "physical_pages": "0x5000", "processes_mapping_page": 1,
            "collections": "Invented family", "listed": "listed in list.stix2 under Invented family",
            "indicator_file": "list.stix2", "indicator_file_sha256": "ab" * 32,
            "wording": indicator_match.HIT_NOTE + " " + indicator_text.HIT_TEXT_NOTE}


def write_text_doc(folder, rows, gap_pages=0):
    folder.mkdir(parents=True, exist_ok=True)
    document = {
        "format": "unbreakableforensics-indicator-matches/1", "source": "app-memory",
        "header": {"indicator_files": [{"file_name": "list.stix2", "sha256": "ab" * 32, "indicators_loaded": 3}],
                   "refused_files": []},
        "summary": "text summary", "hits": len(rows), "rows": rows,
        "kinds": [{"kind": "domain-name:value", "state": "checked", "reason": "", "indicators": 1},
                  {"kind": "app:id", "state": "not checked", "reason": "matched by ram-map, not by this command",
                   "indicators": 1}],
        "limits": list(indicator_text.LIMITS),
        "gaps": {"gap_pages": gap_pages, "gap_ranges": 1 if gap_pages else 0}}
    (folder / "indicator-matches.json").write_text(json.dumps(document), encoding="utf-8")


def write_refused_doc(folder):
    folder.mkdir(parents=True, exist_ok=True)
    document = {"format": "unbreakableforensics-indicator-matches/1",
                "header": {"indicator_files": [],
                           "refused_files": [{"file_name": "broken.stix2", "code": "not_json",
                                              "reason": "the file is not JSON"}]},
                "summary": "No indicator file could be read, so nothing was matched.", "rows": [], "kinds": [],
                "limits": []}
    (folder / "indicator-matches.json").write_text(json.dumps(document), encoding="utf-8")


def report_run(tmp_path):
    return make_run(tmp_path, [row(address=0xCA092404)])


def build_report(run, name="report-test"):
    out = run / name
    runreport.build(run, out)
    return (out / "run-report.html").read_text(encoding="utf-8")


def with_ram_map_hits(tmp_path, monkeypatch, run):
    listed = stix_file(tmp_path, patterns())
    folder = str(run.relative_to(tmp_path) / "06-indicators")
    run_map(tmp_path, monkeypatch, True, ["--indicators", str(listed)], folder=folder)
    return run / "06-indicators"


def meta_of(path):
    db = sqlite3.connect(path)
    try:
        return dict(db.execute("SELECT key, value FROM meta"))
    finally:
        db.close()


def table_of(path, sql):
    db = sqlite3.connect(path)
    try:
        return db.execute(sql).fetchall()
    finally:
        db.close()


# ---- the report ------------------------------------------------------------------------------

def test_the_report_lists_each_ram_map_hit_with_its_process_kind_and_value(tmp_path, monkeypatch):
    run = report_run(tmp_path)
    with_ram_map_hits(tmp_path, monkeypatch, run)
    html = build_report(run)
    assert "Indicator file matches: 3" in html
    assert PLANTED_PACKAGE in html and "app:id" in html and "package folder in a path" in html
    assert "file:path" in html and "file:name" in html and "Invented family" in html
    assert "com.safe.app" in html and "com.other.app" in html
    assert "An indicator to investigate, not proof." in html


def test_the_report_lists_a_text_hit_with_the_memory_wording(tmp_path):
    run = report_run(tmp_path)
    write_text_doc(run / "06-app-memory", [text_row()])
    html = build_report(run)
    assert "Indicator file matches: 1" in html
    assert DOMAIN in html and "com.invented.browser" in html and "memory (single-byte text)" in html
    assert "An indicator to investigate, not proof." in html
    assert "That does not show who wrote them" in html
    assert "app-memory" in html


def test_a_text_hit_with_the_matched_text_withheld_says_so(tmp_path):
    run = report_run(tmp_path)
    write_text_doc(run / "06-app-memory", [text_row(matched="", basis="subdomain of the indicator")])
    html = build_report(run)
    assert "subdomain of the indicator" in html and report_indicators.VALUES_WITHHELD in html


def test_the_report_without_an_indicator_file_says_so_plainly(tmp_path):
    html = build_report(report_run(tmp_path))
    assert "Indicator file matches: none given" in html
    assert NO_FILE in html
    assert "not a clean result and not a no-hit result" in html
    assert "to investigate, not proof" not in html.split("Indicator file matches: none given")[1].split("</details>")[0]


def test_an_unreadable_indicator_file_is_not_reported_as_a_clean_result(tmp_path):
    run = report_run(tmp_path)
    write_refused_doc(run / "06-indicators")
    html = build_report(run)
    assert report_indicators.UNREADABLE_LINE in html
    assert "broken.stix2" in html and "the file is not JSON" in html
    assert "Indicator file matches: file not read" in html
    assert "Indicator file matches: 0" not in html


def test_a_file_with_no_hit_is_not_called_clean_and_names_the_kinds_not_checked(tmp_path, monkeypatch):
    run = report_run(tmp_path)
    listed = stix_file(tmp_path, patterns())
    folder = str(run.relative_to(tmp_path) / "06-indicators")
    run_map(tmp_path, monkeypatch, False, ["--indicators", str(listed)], folder=folder)
    html = build_report(run)
    assert "Indicator file matches: 0" in html
    assert report_indicators.NO_HITS_LINE in html
    assert "Kinds not checked: 1" in html
    assert "domain-name:value" in html


def test_the_report_states_the_zram_and_gap_limits(tmp_path):
    run = report_run(tmp_path)
    write_text_doc(run / "06-app-memory", [], gap_pages=7)
    html = build_report(run)
    assert "zram is not decompressed" in html
    assert "A page that is not present, or that the image does not hold, is a gap." in html
    assert "7 gap page(s)" in html
    assert "Only the writable regions of each process were read" in html


def test_the_report_says_when_the_other_half_of_the_search_was_not_run(tmp_path, monkeypatch):
    run = report_run(tmp_path)
    with_ram_map_hits(tmp_path, monkeypatch, run)
    html = build_report(run)
    assert report_indicators.NOT_SEARCHED_RAM_MAP in html
    other = report_run(tmp_path / "second")
    write_text_doc(other / "06-app-memory", [text_row()])
    assert htmllib.escape(report_indicators.NOT_SEARCHED_RECORDS) in build_report(other)


def test_the_indicator_section_is_kept_apart_from_the_process_indicators(tmp_path):
    run = report_run(tmp_path)
    write_text_doc(run / "06-app-memory", [text_row()])
    html = build_report(run)
    assert "kept apart from the process indicators" in html


def test_a_report_without_an_indicator_file_differs_only_by_the_one_line(tmp_path, monkeypatch):
    run = report_run(tmp_path)
    shown = build_report(run, "report-a")
    monkeypatch.setattr(report_indicators, "read", lambda folder: None)
    plain = build_report(run, "report-b")
    section = report_indicators.panel({"given": False, "docs": []}, runreport._panel)
    stamp = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
    assert section and section in shown
    assert stamp.sub("T", shown.replace(section, "")) == stamp.sub("T", plain)
    assert NO_FILE not in plain


def test_an_emulator_report_hides_a_hit_that_looks_like_data_from_the_pc(tmp_path):
    run = report_run(tmp_path)
    write_text_doc(run / "06-app-memory", [text_row(), text_row(pid=4401, process="invented-tool.exe")])
    out = run / "report-emulator"
    runreport.build(run, out, emulator=True)
    html = (out / "run-report.html").read_text(encoding="utf-8")
    assert "Indicator file matches: 1" in html
    assert "invented-tool.exe" not in html
    assert "1 hit(s) hidden" in html


# ---- the bundle ------------------------------------------------------------------------------

def bundle_run(tmp_path):
    return make_bundle_run(tmp_path, ram_map=False)


def test_the_bundle_format_is_9_and_the_table_holds_the_hits(tmp_path, monkeypatch):
    run = bundle_run(tmp_path)
    with_ram_map_hits(tmp_path, monkeypatch, run)
    write_text_doc(run / "07-app-memory", [text_row()])
    bundle.build(run, tmp_path / "out")
    path = tmp_path / "out" / "viewer.sqlite"
    meta = meta_of(path)
    assert meta["format"] == bundle.FORMAT == "unbreakableforensics-viewer/12"
    found = table_of(path, "SELECT pid, process, kind, value, origin FROM indicator_matches ORDER BY origin, pid, kind")
    assert (4400, "com.invented.browser", "domain-name:value", DOMAIN, "app-memory") in found
    assert (20, "com.safe.app", "app:id", PLANTED_PACKAGE, "ram-map") in found
    assert len(found) == 4
    assert meta["indicator_state"] == "indicator file given" and meta["indicator_hits"] == "4"
    assert meta["indicator_origins"] == "app-memory,ram-map"
    wording = table_of(path, "SELECT DISTINCT wording FROM indicator_matches")
    assert all(w[0].startswith("An indicator to investigate, not proof.") for w in wording)
    kinds = [r[0] for r in table_of(path, "SELECT kind FROM sources")]
    assert kinds.count("indicator-matches") == 2


def test_the_bundle_keeps_the_limits_and_the_kinds_not_checked(tmp_path, monkeypatch):
    run = bundle_run(tmp_path)
    with_ram_map_hits(tmp_path, monkeypatch, run)
    bundle.build(run, tmp_path / "out")
    meta = meta_of(tmp_path / "out" / "viewer.sqlite")
    assert "zram is not decompressed" in meta["indicator_limits"]
    assert "gap" in meta["indicator_limits"]
    assert "domain-name:value" in meta["indicator_kinds_not_checked"]
    assert "list.stix2" in meta["indicator_files"] and "SHA-256" in meta["indicator_files"]


def test_a_bundle_without_an_indicator_file_has_an_empty_table_and_the_one_state_line(tmp_path):
    run = bundle_run(tmp_path)
    bundle.build(run, tmp_path / "out")
    path = tmp_path / "out" / "viewer.sqlite"
    meta = meta_of(path)
    assert table_of(path, "SELECT COUNT(*) FROM indicator_matches") == [(0,)]
    assert meta["indicator_state"] == report_indicators.STATE_NONE == "no indicator file given"
    assert sorted(k for k in meta if k.startswith("indicator")) == ["indicator_state"]
    assert "indicator-matches" not in [r[0] for r in table_of(path, "SELECT kind FROM sources")]


def test_a_refused_indicator_file_is_recorded_in_the_bundle_and_not_called_a_no_hit(tmp_path):
    run = bundle_run(tmp_path)
    write_refused_doc(run / "06-indicators")
    bundle.build(run, tmp_path / "out")
    meta = meta_of(tmp_path / "out" / "viewer.sqlite")
    assert meta["indicator_state"] == report_indicators.STATE_UNREADABLE
    assert "broken.stix2: the file is not JSON" in meta["indicator_files_refused"]
    assert meta["indicator_hits"] == "0"


def test_an_emulator_bundle_hides_a_hit_that_looks_like_data_from_the_pc(tmp_path):
    run = bundle_run(tmp_path)
    write_text_doc(run / "06-app-memory", [text_row(), text_row(pid=4401, process="invented-tool.exe")])
    summary = bundle.build(run, tmp_path / "out", emulator=True)
    path = tmp_path / "out" / "viewer.sqlite"
    assert table_of(path, "SELECT pid FROM indicator_matches") == [(4400,)]
    assert summary["host_data_hidden"]["indicator-matches"] == 1
    assert "invented-tool.exe" not in json.dumps(table_of(path, "SELECT * FROM indicator_matches"))


def test_the_bundle_does_not_carry_the_indicator_file_itself(tmp_path, monkeypatch):
    run = bundle_run(tmp_path)
    with_ram_map_hits(tmp_path, monkeypatch, run)
    bundle.build(run, tmp_path / "out")
    data = (tmp_path / "out" / "viewer.sqlite").read_bytes()
    assert b"indicator--0001" not in data


def test_the_new_modules_open_no_connection():
    source = inspect.getsource(report_indicators)
    for word in ("socket", "urllib", "http.client", "requests", "subprocess"):
        assert word not in source


def test_a_damaged_matches_file_with_a_kind_that_is_not_text_does_not_stop_the_report(tmp_path):
    folder = tmp_path / "run" / "app-memory"
    write_text_doc(folder, [text_row()])
    path = folder / "indicator-matches.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["kinds"] = [{"kind": {"not": "text"}, "state": "checked"}, {"kind": ["a"], "state": "not checked"}]
    path.write_text(json.dumps(document), encoding="utf-8")
    indicators = report_indicators.read(tmp_path / "run")
    assert isinstance(report_indicators.kinds_not_checked(indicators), list)
    html = report_indicators.panel(indicators, lambda title, body, open_=False, hint="": title + body)
    assert "Indicator file matches: 1" in html
