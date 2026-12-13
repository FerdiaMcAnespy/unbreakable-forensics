"""Plain HTML pages for the report folder's data files (0.25.0), on synthetic run folders only."""

from __future__ import annotations

import json

from unbreakableforensics import report_plain

from test_report_location import add_location
from test_report_positions import add_clock, build, history_rows
from test_runreport import make_run


def test_each_data_file_has_a_plain_page_and_the_report_links_them(tmp_path):
    run = make_run(tmp_path)
    add_location(run, history_rows())
    add_clock(run)
    full = build(run)
    out = run / "out"
    for name in ("report.html", "explained.html", "locations.html"):
        assert (out / name).is_file()
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    for name in ("report.html", "explained.html", "locations.html"):
        assert name in data["outputs"]
    assert "href='report.html'" in full and "href='explained.html'" in full and "href='locations.html'" in full
    summary = (out / "report.html").read_text(encoding="utf-8")
    assert "<h1>Run summary</h1>" in summary and data["tool"] in summary
    explained = (out / "explained.html").read_text(encoding="utf-8")
    assert "<h2>Facts</h2>" in explained and "<h2>Findings</h2>" in explained


def test_the_positions_page_lists_each_position_with_its_time_and_links(tmp_path):
    run = make_run(tmp_path)
    add_location(run, history_rows())
    add_clock(run)
    build(run)
    page = (run / "out" / "locations.html").read_text(encoding="utf-8")
    assert page.count("<tr><td class='num'>") == 3
    assert "2026-11-07 20:00:00 UTC" in page and "53.81000, -1.56000" in page
    assert "https://www.google.com/maps/search/?api=1&amp;query=51.507400%2C-0.127800" in page
    assert "not proof that the phone was there" in page
    assert "<script" not in page and "<iframe" not in page


def test_values_are_escaped_and_long_lists_are_cut_with_a_note():
    rows = [{"value": "<b>x</b>", "n": i} for i in range(report_plain.MAX_ROWS + 5)]
    page = report_plain.page("T", "intro", report_plain.render(rows, "data.json"))
    assert "<b>x</b>" not in page and "&lt;b&gt;x&lt;/b&gt;" in page
    assert page.count("<tr><td>") == report_plain.MAX_ROWS
    assert "First 300 of 305 shown" in page and "data.json" in page


def test_without_a_location_step_there_is_no_positions_page(tmp_path):
    run = make_run(tmp_path)
    build(run)
    assert not (run / "out" / "locations.html").exists()
    assert (run / "out" / "report.html").is_file()
