"""Page owners of every finder's candidates in the run report, on synthetic run folders only."""

from __future__ import annotations

from unbreakableforensics import runreport
from unbreakableforensics.report_owners import owner_cell, owner_counts
from unbreakableforensics.report_wifi import PageOwners

from test_report_camera import add_camera, cam_row
from test_report_wifi import RUNS, add_wifi, wifi_row
from test_runreport import make_run, row

OWNERS = PageOwners([(0xCA000000, 0xCB000000, "anon", "4242 com.android.systemui"),
                     (0xCB000000, 0xCB001000, "file", "/data/data/com.example/cache/a.jpg")])


def test_owner_counts_and_cell_name_the_most_common_owners_first():
    rows = [cam_row(), cam_row(address=0xCA100000), cam_row(address=0xCB000010), cam_row(address=0x1000)]
    assert owner_counts(rows, OWNERS) == [
        ("process 4242 com.android.systemui (anonymous memory)", 2),
        ("file: /data/data/com.example/cache/a.jpg", 1),
        ("not in the RAM map", 1)]
    assert owner_cell(rows, OWNERS).startswith("process 4242 com.android.systemui (anonymous memory) (2)")


def test_every_finder_gets_owners_and_the_report_adds_them_up(tmp_path):
    run = add_wifi(make_run(tmp_path, [row()]), [wifi_row()], page_runs=RUNS)
    add_camera(run, [cam_row(), cam_row(address=0xCB000010)])
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    camera = full.split("id='s-camera-and-image-candidates'")[1].split("</table>")[0]
    assert "Page owner (not validated)" in camera and "4242 com.android.systemui" in camera
    assert "WifiConfigStore.xml (1)" in camera
    held = full.split("id='s-where-the-findings-are-held'")[1].split("</table>")[0]
    assert "<th>SMS</th><th>Wi-Fi</th><th>Camera</th><th>All</th>" in held
    assert "process 4242 com.android.systemui (anonymous memory)</td><td>1</td><td>1</td><td>1</td><td><b>3</b>" in held
    assert "not validated" in held
    assert not (run / "out" / "run-report-redacted.html").exists()


def test_without_a_ram_map_the_report_says_owners_are_not_known(tmp_path):
    run = make_run(tmp_path, [row()])
    add_camera(run, [cam_row()])
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "no completed RAM map, so the page owners of the findings are not known" in full
    camera = full.split("id='s-camera-and-image-candidates'")[1].split("</table>")[0]
    assert "Page owner (not validated)" not in camera
