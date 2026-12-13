"""The window's look and animation (decoration only), with and without motion.

Needs a display: under Xvfb on Linux, and on the Windows runner. CI sets
UF_GUI_REQUIRE_DISPLAY=1 so that these fail rather than skip.
"""

from __future__ import annotations

import gc
import os
import time

import pytest

REQUIRED = os.environ.get("UF_GUI_REQUIRE_DISPLAY") == "1"
if REQUIRED:
    import tkinter as tk
else:
    tk = pytest.importorskip("tkinter")

from unbreakableforensics.gui import app as app_module  # noqa: E402
from unbreakableforensics.gui import art  # noqa: E402


@pytest.fixture()
def win(tmp_path, monkeypatch, gui_root):
    monkeypatch.setenv("UF_GUI_SETTINGS", str(tmp_path / "settings.json"))
    top = tk.Toplevel(gui_root)
    top.geometry("1200x800")
    window = app_module.App(top)
    art.attach(window)
    yield window
    window.destroy()
    gc.collect()


def pump(window, seconds: float) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        window.root.update()
        time.sleep(0.02)


def sprite_items(canvas) -> int:
    return len(canvas.find_withtag("sprite"))


def expected_sprite_items(runner) -> int:
    """How many canvas items the sprite should have for the frame now on screen: one picture, or, when the
    pictures did not load, the rectangles of that drawn frame (the two drawn frames differ in count)."""
    if runner.pictures:
        return 1
    scratch = tk.Canvas(runner.track)
    try:
        art.draw_sprite(scratch, 0, 0, runner.frame, tag="count", flip=runner.heading < 0 and runner.mode == "analysis")
        return len(scratch.find_withtag("count"))
    finally:
        scratch.destroy()


def test_the_theme_uses_the_report_palette(win):
    style = win.theme_style
    assert style.lookup("Title.TLabel", "foreground") == art.BRONZE
    assert style.lookup("TLabel", "foreground") == art.IVORY
    assert str(win.root.cget("background")) == art.BG
    assert win.art is not None and not win.art.running


def test_the_sprite_is_drawn_from_its_grid_and_both_frames_match_in_size():
    frames = art.sprite_frames()
    assert len(frames) == 2 and all(len(frame) == len(frames[0]) for frame in frames)
    assert {len(row) for frame in frames for row in frame} == {len(frames[0][0])}
    assert set("".join("".join(frame) for frame in frames)) <= set(art.COLOURS) | {"."}


def test_the_capture_runner_loops_when_there_is_no_real_progress(win):
    win.art.start("capture")
    assert win.art.running
    pump(win, 0.3)
    first = win.art.x
    assert sprite_items(win.art.track) == expected_sprite_items(win.art)
    pump(win, 0.6)
    assert win.art.x != first
    # only the sprite is redrawn, nothing accumulates (the frame may have changed, so count against it)
    assert sprite_items(win.art.track) == expected_sprite_items(win.art)
    win.art.stop()
    assert not win.art.running and win.art._after is None


def test_with_real_progress_the_runner_goes_to_that_point_of_the_track(win):
    win.art.start("capture")
    win.art.set_progress(100)
    pump(win, 0.5)  # let the window lay itself out before the track's width is read

    def target():
        return 8 + win.art._width() - 16 - win.art.sprite_w

    # Up to 15 seconds of wall time, not 3: on 5 December 2026 this failed only while two suites shared the PC
    # The position checked is unchanged.
    end = time.monotonic() + 15
    while abs(win.art.x - target()) >= 9 and time.monotonic() < end:
        pump(win, 0.1)
    assert abs(win.art.x - target()) < 9
    win.art.stop()


def test_during_analysis_the_guardian_patrols_the_track_with_a_lantern(win):
    win.art.start("analysis")
    assert win.art.running and win.art._after is not None
    pump(win, 0.4)
    first = win.art.x
    pump(win, 0.6)
    assert win.art.x != first
    assert sprite_items(win.art.track) > 0 and len(win.art.track.find_withtag("glow")) == 2
    assert not hasattr(win.art, "maze")  # the maze is gone; the memory map has its place
    win.art.stop()
    assert not win.art.running and win.art._after is None and not win.art.track.find_withtag("glow")


def test_the_patrol_turns_at_each_end_of_the_track(win):
    win.art.start("analysis")
    pump(win, 0.3)  # let the window take its size first
    span = win.art._width() - 16 - win.art.sprite_w
    win.art.x = 8 + span - 1
    pump(win, 0.4)
    assert win.art.heading == -1 and win.art.x <= 8 + span
    win.art.x = 9
    pump(win, 0.4)
    assert win.art.heading == 1 and win.art.x >= 8
    win.art.stop()


def test_the_step_pips_show_the_real_step_states(win):
    win.art.set_steps(["completed", "completed with warnings", "running", "failed", "waiting", "not run"])
    pips = [item for item in win.art.track.find_withtag("pips") if win.art.track.type(item) == "oval"]
    assert len(pips) == 6
    fills = [win.art.track.itemcget(item, "fill") for item in pips]
    assert fills == [art.GREEN, art.GREEN, art.AMBER, art.RED, "", art.GREY]
    assert win.art.step_label() == "Step 3 of 6"
    win.art.set_steps(["completed", "completed", "waiting"])
    assert win.art.step_label() == "2 of 3 steps finished"


def test_the_running_step_row_turns_a_spinner_and_the_bar_eases(win):
    tree = win.steps_view
    tree.insert("", "end", iid="survey", text="Survey", values=("waiting", ""))
    win._step_status = {"survey": "waiting"}
    win.art.on_frame = win._animate_frame
    win.art.start("analysis")
    win._spin_key = "survey"
    glyphs = set()
    for _ in range(12):
        pump(win, 0.13)
        glyphs.add(tree.item("survey", "values")[0].rsplit(" ", 1)[-1])
    assert len(glyphs & set(art.SPINNER)) >= 2
    win.progress.configure(mode="determinate", value=0)
    win._bar_target = 80.0
    end = time.monotonic() + 5
    while float(win.progress.cget("value")) == 0 and time.monotonic() < end:  # one frame, however slow the PC
        win.root.update()
        time.sleep(0.01)
    middle = float(win.progress.cget("value"))
    assert 0 < middle < 80
    pump(win, 2.5)
    assert float(win.progress.cget("value")) == 80.0
    win.art.stop()
    tree.delete("survey")


def test_a_completed_run_plays_a_short_flourish_then_stands_still(win):
    win.art.celebrate()
    assert not win.art.running and win.art.flourish > 0 and win.art._after is not None
    pump(win, 0.3)
    assert win.art.track.find_withtag("glow")
    pump(win, 2.0)
    assert not win.art.running and win.art._after is None and win.art.flourish == 0
    assert not win.art.track.find_withtag("glow")


def test_reduce_motion_keeps_analysis_and_the_flourish_still(win):
    win.art.set_reduce_motion(True)
    win.art.start("analysis")
    assert not win.art.running and win.art._after is None
    position = win.art.x
    pump(win, 0.4)
    assert win.art.x == position
    win.art.celebrate()
    assert not win.art.running and win.art._after is None and win.art.flourish == 0
    win.art.set_steps(["running", "waiting"])
    pips = [item for item in win.art.track.find_withtag("pips") if win.art.track.type(item) == "oval"]
    sizes = {tuple(win.art.track.coords(pips[0]))}
    pump(win, 0.6)
    sizes.add(tuple(win.art.track.coords(pips[0])))
    assert len(sizes) == 1  # the running pip does not pulse
    win.art.stop()


def test_reduce_motion_draws_a_still_figure_and_schedules_nothing(win):
    win.art.set_reduce_motion(True)
    win.art.start("capture")
    assert not win.art.running and win.art._after is None
    win.art.set_progress(50)
    span = win.art._width() - 16 - win.art.sprite_w
    assert abs(win.art.x - (8 + span / 2)) < 1
    position = win.art.x
    pump(win, 0.5)
    assert win.art.x == position
    win.art.set_reduce_motion(False)
    assert win.art.running
    win.art.stop()


def test_the_reduce_motion_tick_box_reaches_the_animation(win):
    win.reduce_motion.set(True)
    win._motion_changed()
    assert win.art.reduce_motion
    win.art.start("analysis")
    assert not win.art.running
    win.art.stop()


def test_the_header_is_the_black_bar_with_the_minotaur_mark(win):
    assert win.theme_style.lookup("Bar.TFrame", "background") == art.BAR
    assert str(win.header.cget("style")) == "Bar.TFrame"
    marks = [child for child in win.header.winfo_children() if child.winfo_class() == "Canvas"]
    assert len(marks) == 1 and [marks[0].type(item) for item in marks[0].find_all()] == ["image"]
    assert str(win.update_button.cget("style")) == "Bar.TButton"
    assert not [child for child in win.outer.winfo_children() if child.winfo_class() == "Canvas"]  # no maze border


def test_the_window_itself_takes_the_minotaur_icon_file_on_windows(tmp_path, monkeypatch, gui_root):
    if gui_root.tk.call("tk", "windowingsystem") != "win32":
        pytest.skip("the .ico is a Windows icon")
    monkeypatch.setenv("UF_GUI_SETTINGS", str(tmp_path / "settings.json"))
    top = tk.Toplevel(gui_root)
    calls = []
    real = top.iconbitmap
    top.iconbitmap = lambda *args, **kwargs: calls.append((args, kwargs)) or real(*args, **kwargs)
    window = app_module.App(top)
    try:
        art.attach(window)
        icon = str(art.ASSETS / "unbreakableforensics.ico")
        assert ((), {"default": icon}) in calls  # for the windows opened later
        assert ((icon,), {}) in calls  # and for this one: the default alone leaves its title bar generic
    finally:
        window.destroy()
        gc.collect()


def test_the_empty_memory_map_shows_the_hero_picture(win):
    canvas = win.memmap.canvas
    assert win.memmap.layout is None
    assert [canvas.type(item) for item in canvas.find_withtag("note")] == ["image", "text"]


def test_steps_with_warnings_take_the_not_explained_colour_not_red_or_bone(win):
    assert str(win.steps_view.tag_configure("warnings", "foreground")) == art.NOT_EXPLAINED
    assert art.NOT_EXPLAINED not in (art.RED, art.IVORY, art.GREEN)


def test_the_decorations_take_no_keyboard_focus(win):
    for canvas in (win.art.track, win.memmap.canvas):
        assert str(canvas.cget("takefocus")) == "0"


def test_the_painted_pictures_load_and_are_what_is_drawn(win):
    assert win.art.pictures is not None, "the PNG files in gui/assets did not load"
    assert set(art.PICTURE_NAMES) <= set(win.art.pictures)
    assert (win.art.sprite_w, win.art.sprite_h) == (win.art.pictures["run-a-64"].width(), 64)
    for name in art.PICTURE_NAMES:
        if name.startswith("run-a"):
            twin = win.art.pictures[name.replace("run-a", "run-b")]
            mine = win.art.pictures[name]
            assert (mine.width(), mine.height()) == (twin.width(), twin.height())  # the frames line up
    idle = win.art.track.find_withtag("sprite")
    assert len(idle) == 1 and win.art.track.type(idle[0]) == "image"
    win.art.start("analysis")
    pump(win, 0.2)
    assert [win.art.track.type(item) for item in win.art.track.find_withtag("sprite")] == ["image"]
    win.art.stop()


def test_without_the_pictures_the_pixel_figure_is_used(tmp_path, monkeypatch, gui_root):
    monkeypatch.setenv("UF_GUI_SETTINGS", str(tmp_path / "settings.json"))
    monkeypatch.setattr(art, "ASSETS", tmp_path / "missing")
    top = tk.Toplevel(gui_root)
    window = app_module.App(top)
    art.attach(window)
    try:
        assert window.art.pictures is None and window.art.sprite_w == art.SPRITE_W
        kinds = {window.art.track.type(item) for item in window.art.track.find_withtag("sprite")}
        assert kinds == {"rectangle"}
    finally:
        window.destroy()
        gc.collect()


def test_step_events_reach_the_pips_and_end_the_spinner(win):
    win.steps_view.insert("", "end", iid="sms", text="SMS", values=("waiting", ""))
    win._step_status = {"sms": "waiting", "wifi": "waiting"}
    win.handle({"type": "step", "key": "sms", "status": "running", "detail": ""})
    assert win._spin_key == "sms" and win.art.steps == ["running", "waiting"]
    win.handle({"type": "step", "key": "sms", "status": "completed", "detail": "done"})
    assert win._spin_key is None and win.art.steps == ["completed", "waiting"]
    assert win.steps_view.item("sms", "values")[0].endswith("completed")
    win.steps_view.delete("sms")


def test_tick_boxes_show_a_tick_not_a_cross(win):
    style = win.theme_style
    assert "Tick.indicator" in style.element_names()
    for name in ("TCheckbutton", "Card.TCheckbutton", "Wrap.TCheckbutton"):
        assert "Tick.indicator" in str(style.layout(name)), name
        assert "Checkbutton.indicator" not in str(style.layout(name)), name
    picture = art._box_picture(win.root, art.BRONZE_DARK, art.BRONZE)
    x, y = art._TICK_PIXELS[0]
    assert "#%02x%02x%02x" % tuple(picture.get(x, y)) == art.BRONZE
    assert "#%02x%02x%02x" % tuple(picture.get(0, 0)) == art.BRONZE_DARK


def test_a_disabled_start_takes_the_bar_colour_not_a_button_colour(win):
    background = win.theme_style.lookup("Primary.TButton", "background", ["disabled"])
    assert background == art.PANEL
    assert background != win.theme_style.lookup("TButton", "background")
