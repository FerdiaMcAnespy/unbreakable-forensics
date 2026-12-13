"""The memory map beside the step list: its squares, what it reads, and the hopping figure.

The layout and file-reading tests need no window. The panel tests need a
display: under Xvfb on Linux, and on the Windows runner. CI sets
UF_GUI_REQUIRE_DISPLAY=1 so that these fail rather than skip. Every image and
file here is synthetic, and no test starts a real command for the hex view.
"""

from __future__ import annotations

import gc
import os
import subprocess
import time
from pathlib import Path

import pytest

REQUIRED = os.environ.get("UF_GUI_REQUIRE_DISPLAY") == "1"
if REQUIRED:
    import tkinter as tk
else:
    tk = pytest.importorskip("tkinter")

from unbreakableforensics.gui import app as app_module  # noqa: E402
from unbreakableforensics.gui import core, jobs, memmap  # noqa: E402
from unbreakableforensics.synth_sms import build_sms_fixture  # noqa: E402

MIB = memmap.MIB
# Two ranges like the Android 14 emulator's: a small one below 1 MiB, then 2,558 MiB.
EMULATOR_LIKE = [(0x1000, 0x9F000), (0x100000, 2558 * MIB)]


# --- no window needed --------------------------------------------------------

def test_the_squares_are_a_power_of_two_mib_and_fit_the_limit():
    layout = memmap.Layout(EMULATOR_LIKE)
    assert layout.blocks == 2559
    assert layout.per_cell == 8 and layout.cells == 320 <= memmap.MAX_CELLS
    small = memmap.Layout([(0x40000000, 256 * 1024), (0x48000000, 256 * 1024)])
    assert (small.blocks, small.per_cell, small.cells) == (2, 1, 2)
    assert memmap.Layout([]).cells == 0


def test_addresses_map_to_blocks_like_the_survey_does():
    layout = memmap.Layout(EMULATOR_LIKE)
    assert layout.block_of(0x1000) == 0 and layout.block_of(0x9FFFF) == 0
    assert layout.block_of(0xA0000) is None          # the gap between the ranges is not in the image
    assert layout.block_of(0x100000) == 1 and layout.block_of(0x200000) == 2
    assert layout.cell_of(0x100000 + 7 * MIB) == 1    # blocks 0..7 are square 0, block 8 starts square 1
    assert layout.block_span(1) == (0x100000, 0x200000)
    assert layout.cell_span(0) == (0x1000, 0x100000 + 7 * MIB)
    last = layout.cells - 1
    assert layout.cell_span(last)[1] == 0x100000 + 2558 * MIB
    assert layout.cell_of(0x100000 + 2558 * MIB) is None


def test_check_image_lays_out_the_squares_before_a_run(win, image):
    win.image_path.set(str(image))
    win.check_image()
    assert win.memmap.layout.cells == 2 and "They fill in when the survey runs" in win.memmap.caption.get()
    win.image_path.set(str(image) + ".missing")
    win.check_image()
    assert win.memmap.layout is None      # a failed check clears the map rather than keep another image's
    assert "appears here when a run starts" in win.memmap.caption.get()


def test_survey_progress_fills_only_whole_squares():
    layout = memmap.Layout(EMULATOR_LIKE)
    assert layout.cells_read(0) == 0
    assert layout.cells_read(50) == (2559 // 2) // 8
    assert layout.cells_read(100) == layout.cells
    assert layout.cells_read(250) == layout.cells


def test_page_runs_are_split_at_block_and_range_edges():
    layout = memmap.Layout([(0, 2 * MIB), (4 * MIB, MIB)])
    pieces = list(layout.segments(MIB - 4096, 5 * MIB + 8192))
    assert pieces == [(0, 4096), (1, MIB), (2, MIB)]  # the gap and the part past the end are left out


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8", newline="")
    return path


def test_the_outputs_are_read_into_the_right_squares(tmp_path):
    layout = memmap.Layout([(0x40000000, 2 * MIB), (0x48000000, MIB)])
    blocks = write(tmp_path / "blocks.csv",
                   "block_start_hex,pages,main_class,pages_empty,pages_filled,pages_text,pages_text-utf16,"
                   "pages_compressed,pages_binary,sig_sqlite-db,sig_elf\r\n"
                   "0x40000000,256,empty,200,0,0,0,30,26,0,0\r\n"
                   "0x40100000,256,binary,10,0,6,0,40,200,1,2\r\n"
                   "0x48000000,256,text,0,0,250,0,0,6,0,0\r\n")
    sms = write(tmp_path / "sms_candidates.csv",
                "address_hex,address,text\r\n0x48000200,1207960064,x\r\n0x48000100,1207959808,y\r\n"
                "0x30000000,805306368,outside\r\n")
    hits = write(tmp_path / "hits.csv", "pattern,address_hex,address\r\nemail,0x40100010,1074790416\r\n")
    runs = write(tmp_path / "page-runs.csv",
                 "first_physical_address,end_physical_address,pages,class,detail\r\n"
                 "0x40000000,0x40180000,384,file,\r\n0x40180000,0x40200000,128,anon,\r\n"
                 "0x48000000,0x48100000,256,slab,\r\n0x0,0x40000000,262144,not_in_image,\r\n")
    squares, problems = memmap.collect(layout, {"survey": blocks, "sms": sms, "scan": hits, "ram-map": runs})
    assert problems == []
    assert [square.main_class() for square in squares] == ["empty", "binary", "text"]
    assert squares[1].signatures == {"sqlite-db": 1, "elf": 2}
    assert [square.sms for square in squares] == [0, 0, 2] and squares[2].first_sms == 0x48000100
    assert squares[1].hits == 1 and squares[1].first_hit == 0x40100010
    assert squares[0].kernel == {"file": 256} and squares[1].kernel == {"file": 128, "anon": 128}
    assert [square.kernel_group() for square in squares] == ["file cache", "file cache", "kernel"]
    text = "\n".join(memmap.describe(layout, squares, 2))
    assert "Addresses 0x48000000 to 0x480fffff" in text and "text 98%" in text
    assert "SMS-DELIVER candidates: 2 (first at 0x48000100)" in text
    assert "not proof that a message was received" in text
    assert memmap.hex_address(layout, squares, 2) == (0x48000100, 64)   # the first candidate, with context
    assert memmap.hex_address(layout, squares, 1) == (0x40100010, 64)   # else the first hit
    assert memmap.hex_address(layout, squares, 0) == (0x40000000, 0)    # else the square's first byte


def test_finder_outputs_give_each_square_its_main_finding(tmp_path):
    layout = memmap.Layout([(0x40000000, 2 * MIB), (0x48000000, MIB)])
    head = "address_hex,file_offset,range_index,form,kind,value,length,matched\r\n"
    email = write(tmp_path / "email_candidates.csv", head + "0x40000010,0,0,text,mail-app,x,1,x\r\n"
                  "0x40000020,0,0,text,mail-app,x,1,x\r\n0x48000000,0,1,text,mail-app,x,1,x\r\n"
                  "0x30000000,0,0,text,mail-app,outside,1,x\r\n")
    places = write(tmp_path / "location_candidates.csv", head + "0x48000010,0,1,text,geo-uri,x,1,x\r\n"
                   "0x48000020,0,1,text,geo-uri,x,1,x\r\n")
    sms = write(tmp_path / "sms_candidates.csv", "address_hex,address,text\r\n0x40100000,1074790400,y\r\n")
    squares, problems = memmap.collect(layout, {"email": email, "location": places, "sms": sms})
    assert problems == []
    assert [dict(square.findings) for square in squares] == [{"email": 2}, {"sms": 1}, {"location": 2, "email": 1}]
    assert [square.main_finding() for square in squares] == ["email", "sms", "location"]
    assert "Findings (candidates by step): location 2, email 1" in "\n".join(memmap.describe(layout, squares, 2))
    assert set(memmap.FINDING_COLOURS) == {key for key, *_ in memmap.FINDINGS}
    assert len(set(memmap.FINDING_COLOURS.values())) == len(memmap.FINDINGS)


def test_a_broken_file_is_reported_not_raised(tmp_path):
    layout = memmap.Layout([(0, MIB)])
    bad = tmp_path / "blocks.csv"
    bad.write_bytes(b"block_start_hex,pages_empty\r\n\xff\xfe\x00bad\r\n")
    squares, problems = memmap.collect(layout, {"survey": bad})
    assert len(squares) == 1 and problems and "blocks.csv" in problems[0]


def test_the_grid_uses_bigger_squares_when_there_are_few():
    assert memmap.grid_shape(2)[1] == 36
    columns, pitch = memmap.grid_shape(320)
    assert columns * pitch <= memmap.GRID_W and -(-320 // columns) * pitch <= memmap.GRID_H


def test_the_hopping_figure_is_drawn_from_matching_grids():
    sizes = {(len(rows), len(rows[0])) for rows in memmap.HOPPER.values()}
    assert len(sizes) == 1
    assert {len(row) for rows in memmap.HOPPER.values() for row in rows} == {len(memmap.HOPPER["stand"][0])}
    assert set("".join("".join(rows) for rows in memmap.HOPPER.values())) <= set(memmap.HOPPER_COLOURS) | {"."}


# --- the panel ----------------------------------------------------------------

@pytest.fixture(scope="module")
def image(tmp_path_factory):
    path = tmp_path_factory.mktemp("memmap") / "synthetic.lime"
    build_sms_fixture(path, seed=2026)
    return path


@pytest.fixture()
def win(tmp_path, monkeypatch, gui_root):
    monkeypatch.setenv("UF_GUI_SETTINGS", str(tmp_path / "settings.json"))
    top = tk.Toplevel(gui_root)
    top.geometry("1200x800")
    window = app_module.App(top)
    window.questions = []
    window.answer = False
    window.ask_yes_no = lambda title, message: window.questions.append(message) or window.answer
    window.show_error = lambda title, message: window.questions.append("error: " + message)
    yield window
    window.destroy()
    gc.collect()


# How long a hop may take to land: generous, because the test runs beside other work on the same PC (on
# 5 December 2026 a 1.5 second limit failed while two suites and a CI run shared the machine). The assertions
# after each hop are unchanged; only the wall-clock limit is wider.
LAND_SECONDS = 15.0


def pump(window, seconds: float, until=None) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        window.root.update()
        if until is not None and until():
            return True
        time.sleep(0.02)
    return until() if until is not None else True


def plan_for(image: Path, run_dir: Path) -> core.Plan:
    plan = core.build_image_plan(image, run_dir, "MEMMAP-TEST", core.Choices())
    for step in plan.steps:
        if step.out is not None and step.out.suffix == "":
            step.out.mkdir(parents=True, exist_ok=True)
    return plan


def test_the_panel_waits_for_a_run_and_takes_no_focus(win):
    assert win.memmap.layout is None and "appears here when a run starts" in win.memmap.caption.get()
    assert str(win.memmap.canvas.cget("takefocus")) == "0"
    assert str(win.memmap.kernel_button.cget("state")) == "disabled"


def test_survey_progress_fills_squares_and_the_figure_hops_there(win, image, tmp_path):
    plan = plan_for(image, tmp_path / "run")
    win.plan = plan
    win.memmap.begin(plan)
    assert win.memmap.layout.cells == 2
    assert len(win.memmap.canvas.find_withtag("cell")) == 2
    survey = plan.step("survey")
    win.memmap.step_running(plan, survey)
    assert "read 0 of 2 squares" in win.memmap.caption.get()
    win.memmap.survey_progress(50)
    assert win.memmap.read == 1 and win.memmap.at == 0
    win.memmap.survey_progress(100)
    assert win.memmap.target == 1 and win.memmap._after is not None   # a hop is under way
    assert pump(win, LAND_SECONDS, until=lambda: win.memmap.hop is None), "the hop did not land"
    assert win.memmap.at == 1 and win.memmap._after is None           # nothing scheduled once it lands
    assert "all 2 squares described" in win.memmap.caption.get()
    assert "colours appear when the survey finishes" in win.memmap.caption.get()


def test_with_reduce_motion_the_figure_is_drawn_still(win, image, tmp_path):
    win.reduce_motion.set(True)
    win._motion_changed()
    assert win.memmap.reduce_motion
    plan = plan_for(image, tmp_path / "run")
    win.memmap.begin(plan)
    win.memmap.step_running(plan, plan.step("survey"))
    win.memmap.survey_progress(50)
    win.memmap.survey_progress(100)
    assert win.memmap.at == 1 and win.memmap.hop is None and win.memmap._after is None
    assert win.memmap.canvas.find_withtag("sprite")


def test_finished_outputs_colour_the_squares_and_a_click_shows_details(win, image, tmp_path):
    plan = plan_for(image, tmp_path / "run")
    win.plan = plan
    win.memmap.begin(plan)
    survey, sms = plan.step("survey"), plan.step("sms")
    subprocess.run(core.child_command(survey.argv), check=True, capture_output=True, stdin=subprocess.DEVNULL,
                   env=jobs.child_environment())
    subprocess.run(core.child_command(sms.argv), check=True, capture_output=True, stdin=subprocess.DEVNULL,
                   env=jobs.child_environment())
    survey.status = sms.status = core.DONE
    win.memmap.step_done(plan)
    assert pump(win, 10, until=lambda: {"survey", "sms"} <= win.memmap.loaded)
    assert all(square.classes for square in win.memmap.squares)
    assert [square.sms for square in win.memmap.squares] == [0, 5]   # the fixture's candidates are in range 2
    assert len(win.memmap.canvas.find_withtag("ring")) == 1
    assert "SMS candidates in 1." in win.memmap.caption.get()
    win.memmap.select(1)
    text = win.memmap.details_text.get("1.0", "end")
    assert "Square 2 of 2" in text and "SMS-DELIVER candidates:" in text
    assert "Hex view: 256 bytes at 0x48" in win.memmap.hex_button.cget("text")
    assert "with 64 before" in win.memmap.hex_button.cget("text")
    assert pump(win, LAND_SECONDS, until=lambda: win.memmap.hop is None), "the hop did not land"
    assert win.memmap.at == 1


def test_the_findings_view_colours_squares_by_the_main_finding(win, image, tmp_path):
    plan = plan_for(image, tmp_path / "run")
    win.plan = plan
    win.memmap.begin(plan)
    assert str(win.memmap.findings_button.cget("state")) == "disabled"
    low = win.memmap.layout.cell_span(1)[0]
    step = plan.step("email")
    (step.out / "email_candidates.csv").write_text(
        "address_hex,file_offset,range_index,form,kind,value,length,matched\n"
        f"0x{low + 16:x},0,1,text,mail-app,x,1,x\n", encoding="utf-8")
    step.status = core.DONE
    win.memmap.step_done(plan)
    assert pump(win, 10, until=lambda: "email" in win.memmap.loaded)
    assert str(win.memmap.findings_button.cget("state")) == "normal"
    assert "Findings in 1 squares." in win.memmap.caption.get()
    win.memmap.mode.set("findings")
    win.memmap.redraw()
    fill = [win.memmap.canvas.itemcget(win.memmap.canvas.find_withtag(f"c{cell}")[0], "fill") for cell in (0, 1)]
    assert fill == [memmap.PENDING, memmap.FINDING_COLOURS["email"]]


def test_the_hex_view_asks_first_and_runs_the_page_command(win, image, tmp_path):
    plan = plan_for(image, tmp_path / "run")
    win.plan = plan
    win.memmap.begin(plan)
    calls = []

    def runner(command, **options):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="0x40000000  00 00 00 00  ....\n", stderr="")

    win.memmap.runner = runner
    win.memmap.select(0)
    win.answer = False
    win.memmap.hex_view()
    assert calls == [] and "can include personal data" in win.questions[-1]
    win.answer = True
    before = set(win.root.winfo_children())
    win.memmap.hex_view()
    assert pump(win, 5, until=lambda: set(win.root.winfo_children()) - before - {win.memmap.details})
    command = calls[0]
    assert command[:4] == core.child_command([])[:4] and command[4] == "page"
    assert command[5] == str(image) and "0x40000000" in command and command[-4:] == ["--length", "256", "--before", "0"]
    assert "--overwrite" not in command
    log = win.log_text.get("1.0", "end")
    assert "hex view of 256 bytes at 0x40000000" in log and "nothing written" in log


def test_the_key_lists_every_colour(win):
    key = win.memmap.show_key()
    try:
        texts = [key.winfo_children()[0].itemcget(item, "text") for item in key.winfo_children()[0].find_all()
                 if key.winfo_children()[0].type(item) == "text"]
        for label in list(memmap.SURVEY_LABELS.values()) + list(memmap.KERNEL_COLOURS) + list(memmap.FINDING_LABELS.values()):
            assert label in texts
    finally:
        key.destroy()


def test_the_figure_walks_the_map_again_during_the_pattern_and_sms_searches(win, image, tmp_path):
    plan = plan_for(image, tmp_path / "run")
    win.plan = plan
    win.memmap.begin(plan)
    win.memmap.step_running(plan, plan.step("survey"))
    win.memmap.survey_progress(100)
    assert pump(win, LAND_SECONDS, until=lambda: win.memmap.hop is None), "the hop did not land"
    assert win.memmap.at == 1
    win.memmap.survey_progress(0, "pattern search")
    assert win.memmap.target == 0 and win.memmap.read == 2       # back to the start; squares stay read
    assert "now the pattern search over the whole image, 0%" in win.memmap.caption.get()
    assert pump(win, LAND_SECONDS, until=lambda: win.memmap.hop is None), "the hop did not land"
    win.memmap.survey_progress(100, "SMS search")
    assert win.memmap.target == 1 and "SMS search" in win.memmap.caption.get()
    win.memmap.step_done(plan)
    assert win.memmap.search is None


def test_survey_prints_progress_for_its_searches(tmp_path, capsys):
    from unbreakableforensics.cli import main
    from unbreakableforensics.gui import core as gui_core

    image = tmp_path / "s.lime"
    assert main(["synth", "--seed", "2026", str(image)]) == 0
    capsys.readouterr()
    assert main(["survey", str(image), "--out", str(tmp_path / "out")]) == 0
    lines = capsys.readouterr().err.splitlines()
    labels = [gui_core.parse_progress(line)[0] for line in lines if gui_core.parse_progress(line)]
    assert labels[0] == "describing pages" and "pattern search" in labels and "SMS search" in labels
    assert labels.index("pattern search") < labels.index("SMS search")


def test_a_failed_first_decode_of_the_map_picture_is_tried_once_more(gui_root, monkeypatch):
    real = tk.PhotoImage
    calls = []

    def flaky(*args, **kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            raise tk.TclError("")  # what Tk's PNG decoder raised once on the valid file
        return real(*args, **kwargs)

    monkeypatch.setattr(memmap.tk, "PhotoImage", flaky)
    picture, problem = memmap.load_picture(gui_root, memmap.ASSETS / "hero-dark.png")
    assert problem is None and (picture.width(), picture.height()) == (176, 121)
    assert len(calls) == 2 and all("data" in call and "file" not in call for call in calls)


def test_when_the_map_picture_fails_twice_the_words_stay_and_the_log_warns(win, monkeypatch):
    def broken(*args, **kwargs):
        raise tk.TclError("")

    monkeypatch.setattr(memmap.tk, "PhotoImage", broken)
    win.memmap.hero = None
    win.memmap._draw_empty()
    win.root.update()
    canvas = win.memmap.canvas
    assert win.memmap.hero is False
    assert [canvas.type(item) for item in canvas.find_withtag("note")] == ["text"]
    log = win.log_text.get("1.0", "end")
    assert "warning: the memory map's picture did not load (Tk could not decode it)" in log
