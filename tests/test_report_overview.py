"""The run report's one-page summary, whole-report search and one row per value (0.14.0), on synthetic runs only."""

from __future__ import annotations

from test_report_search import add_search, search_row
from test_runreport import make_run


def build(tmp_path, rows):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_search(run, rows)
    runreport.build(run, run / "report-out")
    full = (run / "report-out" / "run-report.html").read_text(encoding="utf-8")
    assert not (run / "report-out" / "run-report-redacted.html").exists()
    return full


def test_summary_lists_sections_and_what_was_searched(tmp_path):
    rows = [search_row(), search_row(address=0xCA093000), search_row(kind="youtube-video", value="dQw4w9WgXcQ")]
    full = build(tmp_path, rows)
    assert "<h2>At a glance</h2>" in full
    assert full.index("<h2>At a glance</h2>") < full.index("<h2>Recovered SMS candidates</h2>")
    assert "href='#s-search-candidates'" in full and "id='s-search-candidates'" in full
    assert "<b>What was searched</b>" in full and "<code>leeds ram forensics</code>" in full
    # the video address is not a search text
    what = full[full.index("<b>What was searched</b>"):]
    assert "dQw4w9WgXcQ" not in what[: what.index("</p>")]
    assert "removed from this copy" not in full


def test_one_row_per_value_with_occurrences_folded_in(tmp_path):
    rows = [search_row(), search_row(address=0xCA093000), search_row(value="other query", address=0xCA094000)]
    full = build(tmp_path, rows)
    section = full[full.index("id='s-search-candidates'"):]
    section = section[: section.index("</details>\n") if "</details>\n" in section else len(section)]
    assert section.count("<td class='v'>leeds ram forensics</td>") == 1
    assert "<td class='v'>leeds ram forensics</td><td>2</td>" in full
    assert "0xca092404" in full and "0xca093000" in full
    assert "Stored in the run folder's <code>08-search</code> folder." in full


def test_whole_report_search_box_is_present_and_allowed_by_the_policy(tmp_path):
    full = build(tmp_path, [search_row()])
    assert "id='gq'" in full and "getElementById('gq')" in full
    assert "script-src 'sha256-" in full


def test_video_and_place_links_open_only_on_request_in_the_one_full_report(tmp_path):
    from unbreakableforensics import runreport
    from test_report_location import add_location, loc_row
    run = make_run(tmp_path)
    add_search(run, [search_row(kind="youtube-video", value="dQw4w9WgXcQ")])
    add_location(run, [loc_row(), loc_row(address=0xCA093000), loc_row(latitude="53.801000", longitude="-1.548000")])
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert not (run / "out" / "run-report-redacted.html").exists()
    assert "https://www.youtube.com/watch?v=dQw4w9WgXcQ" in full
    assert "https://www.openstreetmap.org/?mlat=53.800000&amp;mlon=-1.550000" in full
    assert "rel='noopener noreferrer'" in full
    assert "<figure class='pmap'><svg class='allmap'" in full and full.count("<g class='pdot'") == 2
    assert "google.com/maps" in full
    # the page still loads nothing from outside
    assert "default-src 'none'; img-src data:" in full
