"""Pages LEMON wrote in place of memory it did not read (synthetic images only).

LEMON (eurecom-s3/lemon, dump.c) fills a chunk it cannot read with the
16-byte text "LEMON FAIL READ " and a Qualcomm secure page with
"QUALCOMM SECURE ". The survey labels a page made wholly of one of these as
not captured, and nothing else treats it as content.
"""

from __future__ import annotations

import json

from unbreakableforensics import explain, report_rammap, runreport
from unbreakableforensics import survey as sv
from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.search import find_search

from test_report_022 import add_survey, pages
from test_runreport import make_run

P = sv.PAGE
BASE = 0x40000000
LEMON = b"LEMON FAIL READ " * (P // 16)
QUALCOMM = b"QUALCOMM SECURE " * (P // 16)


def _content():
    text = b'synthetic notes for the survey test query="synthetic lookup words" and more plain text\n'
    return (text * (P // len(text) + 1))[:P]


def _image(tmp_path):
    path = tmp_path / "filler.lime"
    write_lime(path, [(BASE, LEMON + QUALCOMM + bytes(P) + _content())])
    return path


def test_filler_pages_have_their_own_classes():
    assert sv.classify_page(LEMON) == sv.LEMON_FAIL
    assert sv.classify_page(QUALCOMM) == sv.QCOM_SECURE
    assert sv.CLASS_LABELS[sv.LEMON_FAIL] == "not captured: LEMON could not read this memory"
    assert sv.CLASS_LABELS[sv.QCOM_SECURE] == "not captured: Qualcomm secure memory (LEMON did not read it)"


def test_survey_counts_each_page_once(tmp_path):
    res = sv.survey_pages(MemoryImage(_image(tmp_path)))
    assert res["pages"] == 4
    assert res["classes"] == {sv.LEMON_FAIL: 1, sv.QCOM_SECURE: 1, sv.ZERO: 1, sv.TEXT: 1}
    assert sv.not_captured_pages(res["classes"]) == 2


def test_half_filler_page_is_not_classed_as_filler():
    half = LEMON[: P // 2] + _content()[: P // 2]
    assert sv.classify_page(half) not in (sv.LEMON_FAIL, sv.QCOM_SECURE)
    shifted = LEMON[1:] + b"L"
    assert sv.classify_page(shifted) not in (sv.LEMON_FAIL, sv.QCOM_SECURE)
    mixed = LEMON[: P // 2] + QUALCOMM[: P // 2]
    assert sv.classify_page(mixed) not in (sv.LEMON_FAIL, sv.QCOM_SECURE)


def test_survey_summary_shows_the_not_captured_count(tmp_path):
    out = tmp_path / "out"
    assert main(["survey", str(_image(tmp_path)), "--out", str(out), "--case", "T1", "--quiet"]) == 0
    md = (out / "survey.md").read_text(encoding="utf-8")
    assert "- Not captured (LEMON filler in place of memory): 2 pages" in md
    assert "| not captured: LEMON could not read this memory | 1 | 25.0% |" in md
    html = (out / "report.html").read_text(encoding="utf-8")
    assert "<b>2</b><span>pages not captured (LEMON filler in place of memory)</span>" in html
    # one content page of four holds data; the filler pages do not count as data
    assert "<b>25.0%</b><span>pages holding data (not empty, filled or not captured)</span>" in html
    header = (out / "blocks.csv").read_text(encoding="utf-8").splitlines()[0].split(",")
    assert "pages_" + sv.LEMON_FAIL in header and "pages_" + sv.QCOM_SECURE in header
    data = json.loads((out / "survey.json").read_text(encoding="utf-8"))
    assert data["pages"]["classes"][sv.LEMON_FAIL] == 1


def test_search_finder_reports_nothing_from_filler_pages(tmp_path):
    found = list(find_search(MemoryImage(_image(tmp_path))))
    assert found
    assert all(BASE + 3 * P <= c.address < BASE + 4 * P for c in found)


def test_run_report_map_reads_the_not_captured_classes(tmp_path):
    assert report_rammap.SURVEY_CLASSES[: len(sv.CLASSES)] == sv.CLASSES
    assert report_rammap.SURVEY_LABELS[sv.LEMON_FAIL] == sv.CLASS_LABELS[sv.LEMON_FAIL]
    assert report_rammap.SURVEY_LABELS[sv.QCOM_SECURE] == sv.CLASS_LABELS[sv.QCOM_SECURE]
    run = add_survey(make_run(tmp_path, rows=[]), [(BASE, sv.LEMON_FAIL)])
    blocks = report_rammap.read_blocks(run / "03-survey" / "blocks.csv")
    assert blocks[0]["classes"] == {sv.LEMON_FAIL: 256}


def test_not_captured_pages_do_not_count_as_explained():
    result = explain.analyse({}, not_captured=100)
    result["summary"] = {"pages": {"frames": 1000, "explained_frames": 900}}
    cards = dict(explain.facts(result))
    assert cards["Memory explained"].startswith("80.0% of")
    assert cards["Not captured (LEMON filler)"] == "100 pages"
    text = explain.findings(result)[0]["text"]
    assert "100 pages hold LEMON's filler" in text and "80.0%" in text


def test_run_report_shows_the_not_captured_count(tmp_path):
    run = make_run(tmp_path, rows=[])
    folder = run / "03-survey"
    folder.mkdir()
    (folder / "survey.json").write_text(json.dumps(
        {"pages": {"pages": 4, "classes": {sv.LEMON_FAIL: 1, sv.QCOM_SECURE: 2, sv.ZERO: 1}}}), encoding="utf-8")
    assert runreport.analyse_run(run)["not_captured"] == 3
    full = pages(run)
    assert "Not captured (LEMON filler)" in full and "3 pages" in full
