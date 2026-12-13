"""Known test values in the run report, on synthetic run folders only."""

from __future__ import annotations

import json

from unbreakableforensics import cli, runreport
from unbreakableforensics.gui import core
from unbreakableforensics.report_known import FOUND, FOUND_CASE, NOT_FOUND, check, split_values

from test_report_camera import add_camera, cam_row
from test_runreport import make_run, row


def test_values_are_split_on_semicolons_and_lines_without_blanks_or_repeats():
    assert split_values(" UFA-1 ; UFB-2\nUFA-1;; ") == ["UFA-1", "UFB-2"]
    assert split_values("") == []


def test_check_gives_found_case_and_not_found_with_sections():
    sources = [("SMS", [row(text="note UFWA-K7Q3 here")], "Recovered SMS candidates"),
               ("Camera", [cam_row(value="/storage/emulated/0/DCIM/Camera/ufwa-k7q3.jpg"), cam_row()], "Camera and image candidates"),
               ("Email", [], "Email candidates")]
    found = check(["UFWA-K7Q3", "IMG_20261108", "Zephyrine", "UFNONE-0000"], sources)
    assert [r["result"] for r in found] == [FOUND, FOUND, NOT_FOUND, NOT_FOUND]
    assert found[0]["sections"] == [("SMS", "Recovered SMS candidates", 1)]
    assert found[1]["sections"] == [("Camera", "Camera and image candidates", 1)]
    only_case = check(["ufwa-k7q3 here"], [("SMS", [row(text="note UFWA-K7Q3 HERE")], "Recovered SMS candidates")])
    assert only_case[0]["result"] == FOUND_CASE


def test_the_report_shows_each_known_value_in_full(tmp_path):
    run = make_run(tmp_path, [row(text="UFTEST-K7Q3 hello")])
    add_camera(run, [cam_row()])
    summary = runreport.build(run, run / "out", known_values=["UFTEST-K7Q3", "UFTEST-NONE"])
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    panel = full.split("id='s-known-test-values'")[1].split("</table>")[0]
    assert "UFTEST-K7Q3" in panel and "<b>found</b>" in panel and "href='#s-recovered-sms-candidates'>SMS</a> (1)" in panel
    assert "UFTEST-NONE" in panel and "<b>not found in the candidates</b>" in panel
    assert "1 of 2 known test values" in full and "scan command with --keyword" in full
    assert not (run / "out" / "run-report-redacted.html").exists()
    data = json.loads((run / "out" / "report.json").read_text(encoding="utf-8"))
    assert data["known_values"] == [{"number": 1, "result": FOUND, "sections": {"SMS": 1}},
                                    {"number": 2, "result": NOT_FOUND, "sections": {}}]
    assert "UFTEST-NONE" not in json.dumps(data) and summary["known_values"][0]["result"] == FOUND


def test_no_values_means_no_panel(tmp_path):
    run = make_run(tmp_path, [row()])
    summary = runreport.build(run, run / "out")
    assert "Known test values" not in (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert summary["known_values"] == []


def test_the_report_command_takes_known_values_and_prints_results_without_them(tmp_path, capsys):
    run = make_run(tmp_path, [row(text="UFTEST-K7Q3 hello")])
    assert cli.main(["report", str(run), "--out", str(run / "r"), "--known-value", "UFTEST-K7Q3;UFTEST-NONE",
                     "--known-value", "UFTEST-ALSO"]) == 0
    out = capsys.readouterr().out
    assert "Known test values: 1 of 3 found in the candidates" in out
    assert "value 1: found (SMS 1)" in out and "value 3: not found in the candidates" in out
    assert "UFTEST-NONE" not in out


def test_the_window_passes_known_values_to_the_report_step(tmp_path):
    choices = core.Choices(known_values="UFTEST-A; UFTEST-B")
    plan = core.build_image_plan(tmp_path / "image.lime", tmp_path / "run", "C1", choices)
    argv = plan.step("report").argv
    assert argv[-4:] == ["--known-value", "UFTEST-A", "--known-value", "UFTEST-B"]
    assert choices.record()["known_values_given"] == 2 and "UFTEST-A" not in json.dumps(choices.record())
