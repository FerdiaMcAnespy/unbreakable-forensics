"""Version 0.22.0 report changes, on synthetic run folders only.

Placeholders the phone wrote instead of a value, the believable, uncertain and
unlikely filter, the merged candidate panels, one Limitations panel at the
end, the fact cards, the small memory map and the street map that loads only
on request. None of this is real-phone validation.
"""

from __future__ import annotations

import csv
import re

from unbreakableforensics import explain, report_rammap, runreport

from test_report_keyboard import add_keyboard, kb_row
from test_report_location import add_location, loc_row
from test_report_wifi import RUNS, add_wifi, wifi_row
from test_runreport import make_run, row


def pages(run):
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert not (run / "out" / "run-report-redacted.html").exists()
    return full


def add_survey(run, blocks):
    # make_run's record already holds a completed survey step whose folder is 03-survey.
    folder = run / "03-survey"
    folder.mkdir(exist_ok=True)
    fields = ["block_start_hex", "pages"] + ["pages_" + name for name in report_rammap.SURVEY_CLASSES]
    with open(folder / "blocks.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for start, cls in blocks:
            data = {"block_start_hex": hex(start), "pages": "256"}
            for name in report_rammap.SURVEY_CLASSES:
                data["pages_" + name] = "256" if name == cls else "0"
            writer.writerow(data)
    return run


def test_placeholders_are_recognised_but_real_values_are_not():
    for value in ("<redacted>", "[REDACTED]", "****", "xxxx", "null", " (hidden) "):
        assert explain.is_masked(value), value
    for value in ("S3cure-Pass", "password1", "zephyrine5528", "", "redacted text in a sentence"):
        assert not explain.is_masked(value), value
    sign = explain.masked_sign("<redacted>")
    assert sign[0] == explain.AGAINST and "placeholder" in sign[1]
    assert explain.masked_sign("S3cure-Pass") is None


def test_keyboard_placeholders_are_listed_apart_and_real_values_stay_in_the_table(tmp_path):
    run = make_run(tmp_path)
    add_keyboard(run, [kb_row(), kb_row(value="<redacted>", address=0xCA093000)])
    full = pages(run)
    assert "S3cure-Pass" in full and "<p class='small masked' data-v='unlikely'>1 of these are placeholders" in full
    table = full.split("Keyboard and login candidates</h2>")[1].split("</table>")[0]
    assert "S3cure-Pass" in table and "&lt;redacted&gt;</td>" not in table


def test_every_candidate_row_carries_its_verdict_and_the_filter_is_on_the_page(tmp_path):
    run = add_wifi(make_run(tmp_path, [row()]), [wifi_row()], page_runs=RUNS)
    full = pages(run)
    page = full
    assert "id='gv'" in page and "value='believable'" in page and "value='unlikely'" in page
    assert re.search(r"<tbody class='g'[^>]* data-v='(believable|uncertain|unlikely)", page)
    assert re.search(r"<tbody class='w' data-v='(believable|uncertain|unlikely)", page)
    assert "body[data-show=" in page and "class='vd " in page


def test_sms_and_wifi_candidates_are_each_one_panel(tmp_path):
    run = add_wifi(make_run(tmp_path, [row()]), [wifi_row()], page_runs=RUNS)
    full = pages(run)
    assert full.count("id='s-recovered-sms-candidates'") == 1 and "id='s-all-candidates" not in full
    assert full.count("id='s-wi-fi-network-candidates'") == 1 and "id='s-all-wi-fi-networks" not in full
    sms = full.split("id='s-recovered-sms-candidates'")[1].split("<details class='panel")[0]
    assert "<h3>All candidates: 1 groups, 1 occurrences</h3>" in sms


def test_limitations_are_gathered_in_one_panel_at_the_end(tmp_path):
    run = add_wifi(make_run(tmp_path, [row()]), [wifi_row()], page_runs=RUNS)
    add_keyboard(run, [kb_row()])
    full = pages(run)
    page = full
    assert page.count("id='s-limitations'") == 1
    assert ": limitations</h2>" not in page
    last = page.rindex("<details class='panel")
    assert page.index("id='s-limitations'") > last - 40
    assert "<h3>Wi-Fi</h3>" in page.split("id='s-limitations'")[1]


def test_fact_cards_show_the_headline_figures():
    result = {"capture": "2026-11-07T20:27:53Z", "capture_basis": "processing", "uptime": 3600 * 2 + 60,
              "apps": {"a": {}, "b": {"not_running": True}}, "has_ram_map": True, "processes": 5,
              "summary": {"pages": {"frames": 1000, "explained_frames": 900}},
              "assessments": {"sms": {"counts": {"believable": 1, "uncertain": 2, "unlikely": 3}}}}
    cards = dict(explain.facts(result))
    assert cards["Processing started (UTC; capture time not recorded)"] == "2026-11-07 20:27:53"
    assert cards["Apps in memory"] == "1" and cards["Processes"] == "5"
    assert cards["Memory explained"].startswith("90.0% of")
    assert cards["Believable candidates"] == "1" and cards["Unlikely candidates"] == "3"
    assert "Phone on for at least" in cards


def test_rammap_colours_and_groups_match_the_window():
    import pytest
    pytest.importorskip("tkinter")
    from unbreakableforensics.gui import memmap
    assert report_rammap.SURVEY_CLASSES == memmap.SURVEY_CLASSES
    assert report_rammap.SURVEY_COLOURS == memmap.SURVEY_COLOURS
    assert report_rammap.SURVEY_LABELS == memmap.SURVEY_LABELS
    assert report_rammap.KERNEL_GROUPS == memmap.KERNEL_GROUPS
    assert report_rammap.KERNEL_COLOURS == memmap.KERNEL_COLOURS
    assert report_rammap.FINDING_COLOURS == memmap.FINDING_COLOURS
    assert report_rammap.FINDING_LABELS == memmap.FINDING_LABELS


def test_rammap_counts_kernel_use_and_candidates_per_square():
    mib = 1024 * 1024
    blocks = [{"start": 0xCA000000 + i * mib, "end": 0xCA000000 + (i + 1) * mib,
               "classes": report_rammap.Counter({"text": 256})} for i in range(4)]

    class Owners:
        runs = [(0xCA000000, 0xCA000000 + 2 * mib, "anon", "x"), (0xCA000000 + 2 * mib, 0xCA000000 + 4 * mib, "file", "y")]
    sections = {"sms": [{"address_hex": "0xca000010", "_verdict": "believable"}, {"address_hex": "0x10"}]}
    squares = report_rammap.build(blocks, Owners(), sections)
    cells = squares["cells"]
    assert squares["per_cell"] == 1 and len(cells) == 4
    assert cells[0]["kernel"].most_common(1)[0][0] == "process memory"
    assert cells[3]["kernel"].most_common(1)[0][0] == "file cache"
    assert cells[0]["found"]["sms"] == 1 and cells[0]["believable"] == 1 and not cells[1]["found"]
    page = report_rammap.panel_html(squares, True)
    assert "data-view='k' aria-pressed='true'" in page and page.count("<rect ") == 1 + 3 * 4
    assert "hold a believable one" in page
    assert report_rammap.per_cell(1000) == 4 and report_rammap.build([], None, None) is None
    assert "No memory map" in report_rammap.panel_html(None, False)


def test_the_report_draws_the_small_memory_map_from_the_survey(tmp_path):
    run = add_survey(make_run(tmp_path, [row(address=0xCA092404)]), [(0xCA000000, "text"), (0xCA100000, "empty")])
    full = pages(run)
    page = full
    assert "<div class='rammap'>" in page and "squares of 1 MiB" in page
    assert page.index("class='rammap'") < page.index("id='s-at-a-glance'")


def test_street_map_loads_only_on_request_in_the_one_full_report(tmp_path):
    run = make_run(tmp_path)
    add_location(run, [loc_row(), loc_row(latitude="53.801000", longitude="-1.548000", address=0xCA093000)])
    full = pages(run)
    assert "class='pv' data-p='google'" in full and "class='pv' data-p='osm'" in full
    assert "openstreetmap.org/export/embed.html" in full and "maps.google.com/maps?q=53.800000,-1.550000" in full
    assert "<iframe" not in full.split("</style>")[1].split("<script")[0]
    assert "frame-src https://www.openstreetmap.org https://maps.google.com https://www.google.com" in full
    assert "53.80100" in full
