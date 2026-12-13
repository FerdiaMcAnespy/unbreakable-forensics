"""Smoke tests of the Tkinter window: build it and run one synthetic job.

These need a display. On Linux CI they run under Xvfb (xvfb-run); where no
display is available they are skipped, not passed. CI sets
UF_GUI_REQUIRE_DISPLAY=1, which turns that skip into a failure. Every image is synthetic and
no test talks to a device.
"""

from __future__ import annotations

import gc
import os
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest

REQUIRED = os.environ.get("UF_GUI_REQUIRE_DISPLAY") == "1"  # set in CI, so a skip cannot hide a failure
if REQUIRED:
    import tkinter as tk
else:
    tk = pytest.importorskip("tkinter")
from tkinter import ttk  # noqa: E402

from unbreakableforensics.gui import app as app_module  # noqa: E402
from unbreakableforensics.gui import core, jobs  # noqa: E402
from unbreakableforensics.synth_sms import build_sms_fixture  # noqa: E402


@pytest.fixture()
def window(tmp_path, monkeypatch, gui_root):
    monkeypatch.setenv("UF_GUI_SETTINGS", str(tmp_path / "settings.json"))
    made = []

    def build(**options):
        window = app_module.App(tk.Toplevel(gui_root), **options)
        window.errors = []
        window.questions = []
        window.show_error = lambda title, message: window.errors.append(message)
        window.show_info = lambda title, message: None
        window.ask_yes_no = lambda title, message: window.questions.append(message) or True
        made.append(window)
        return window

    yield build
    for made_window in made:
        if made_window.job is not None and made_window.job.running:
            made_window.job.force_stop()
            made_window.job.wait(30)
        try:
            made_window.destroy()
        except tk.TclError:
            pass
    gc.collect()  # drop Tk variables here, on the main thread


def pump(window, until, timeout=120.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            window.root.update()
        except tk.TclError:
            return until()
        if until():
            return True
        time.sleep(0.02)
    return False


def destroyed(window) -> bool:
    try:
        return not window.root.winfo_exists()
    except tk.TclError:
        return True


def finished(window) -> bool:
    return window.job is not None and not window.job.running and "Run:" in window.summary_text.get("1.0", "end")


@pytest.fixture(scope="module")
def sms_image(tmp_path_factory):
    path = tmp_path_factory.mktemp("smoke \u00e4") / "sms fixture.lime"
    build_sms_fixture(path, seed=2026)
    return path


def test_the_window_runs_a_synthetic_job_end_to_end(window, tmp_path, sms_image):
    for reduce_motion in (False, True):  # with the animation, then with reduced motion
        folder = tmp_path / ("reduced-motion" if reduce_motion else "animation")
        folder.mkdir()
        _run_synthetic_job(window(reduce_motion=reduce_motion), folder, sms_image)


def _run_synthetic_job(win, folder, sms_image):
    try:
        from unbreakableforensics.gui import art
    except ImportError:
        art = None
    if art is not None:
        art.attach(win)
    out = folder / "out \u00fc"
    out.mkdir()
    win.image_path.set(str(sms_image))
    win.case.set("SMOKE-1")
    win.output.set(str(out))
    plan = win.preflight()
    text = win.preflight_text.get("1.0", "end")
    assert plan is not None and "no device command runs on this route" in text
    assert "sms_candidates.csv" in text  # named before it is written
    assert str(win.start_button.cget("state")) == "normal"
    job = win.start()
    assert job is not None
    assert pump(win, lambda: finished(win)), "the job did not finish"
    summary = win.summary_text.get("1.0", "end")
    assert "Run: Completed" in summary and "not available for this kernel" in summary
    assert win.state_text.get().endswith(core.COMPLETED)
    statuses = [win.steps_view.item(key, "values")[0] for key in win.steps_view.get_children()]
    assert statuses[0].endswith(core.DONE) and statuses[-2].endswith(core.NOT_AVAILABLE)
    assert statuses[-1].endswith(core.DONE)  # the run report, last
    assert win.report_box.cget("values")[0] == "Run report (HTML)"
    tab_labels = [win.results.tab(tab_id, "text") for tab_id in win.results.tabs()]
    assert tab_labels == ["Run summary", "Findings", "Processes"]
    assert "SMS" in win.finding_box.cget("values")
    win.finding_choice.set("SMS")
    win._show_finding()
    sms_views = [child for child in win.finding_area.winfo_children() if isinstance(child, ttk.Treeview)]
    assert sms_views and len(sms_views[0].get_children()) == 5
    win.finding_filter.set("no-such-token-xyz")
    filtered_views = [child for child in win.finding_area.winfo_children() if isinstance(child, ttk.Treeview)]
    assert filtered_views and len(filtered_views[0].get_children()) == 0
    win.finding_filter.set("")
    assert "Survey report (HTML)" in win.report_box.cget("values")
    assert win.errors == []
    assert (plan.run_dir / "gui-run.json").exists()
    if win.art is not None:
        assert not win.art.running
    # the memory map read the survey and the SMS step's outputs from the run folder
    assert pump(win, lambda: {"survey", "sms"} <= win.memmap.loaded, timeout=10)
    assert win.memmap.layout.cells == 2
    assert sum(square.sms for square in win.memmap.squares) == 5
    assert all(square.classes for square in win.memmap.squares)


def test_preflight_refuses_a_missing_image_and_keeps_start_disabled(window, tmp_path):
    win = window()
    win.image_path.set(str(tmp_path / "missing.lime"))
    win.case.set("C1")
    win.output.set(str(tmp_path))
    assert win.preflight() is None
    assert "Cannot start yet" in win.preflight_text.get("1.0", "end")
    assert str(win.start_button.cget("state")) == "disabled"
    assert list(tmp_path.iterdir()) == []


def test_changing_a_choice_after_preflight_needs_a_new_preflight(window, tmp_path, sms_image):
    win = window()
    win.image_path.set(str(sms_image))
    win.case.set("C1")
    win.output.set(str(tmp_path))
    assert win.preflight() is not None
    win.opt_scan.set(True)
    win._invalidate()
    assert win.start() is None and str(win.start_button.cget("state")) == "disabled"


def test_declining_the_sensitive_option_leaves_it_off(window):
    win = window()
    win.ask_yes_no = lambda title, message: False
    win.opt_sensitive.set(True)
    win._sensitive_changed()
    assert win.opt_sensitive.get() is False


SLOW_CHILD = r"""
import subprocess, sys
import unbreakableforensics.cli as cli
from unbreakableforensics.gui import child
def slow_main(argv):
    print("started", flush=True)
    subprocess.run([sys.executable, "-c", "import time; time.sleep(60)"])
    return 0
cli.main = slow_main
sys.exit(child.main(["survey"]))
"""


def test_closing_the_window_during_a_job_asks_then_cancels(window, tmp_path, sms_image):
    def slow_popen(command, **kwargs):
        return subprocess.Popen([sys.executable, "-c", SLOW_CHILD], **kwargs)

    win = window(job_factory=lambda plan, emit: jobs.Job(plan, emit, popen=slow_popen))
    win.image_path.set(str(sms_image))
    win.case.set("C1")
    win.output.set(str(tmp_path))
    assert win.preflight() is not None
    job = win.start()
    assert pump(win, lambda: "started" in win.log_text.get("1.0", "end"), 90)
    win.ask_yes_no = lambda title, message: False
    win.on_close()
    assert job.running and not job.cancel_requested  # "no" keeps the job running
    win.ask_yes_no = lambda title, message: True
    win.on_close()
    assert job.cancel_requested
    assert pump(win, lambda: destroyed(win), 90), "the window did not close after the job stopped"
    assert not job.running and job.state == core.CANCELLED


def test_an_error_in_the_window_reaches_the_user_in_plain_words(window):
    win = window()
    win.root.after(0, lambda: 1 / 0)
    pump(win, lambda: bool(win.errors), 5)
    assert win.errors and "Something went wrong in the window: division by zero" in win.errors[0]
    assert "ZeroDivisionError" in win.log_text.get("1.0", "end")


# --- the device route, with adb and the capture mocked (no real device) ------

class StandInDevices:
    """Replaces the window's adb calls; records what was asked of which device."""

    def __init__(self, listing=None, problem=None):
        from unbreakableforensics.gui import devices
        self.devices = devices
        self.listing = listing if listing is not None else [
            devices.Device("emulator-5554", "device", "sdk_gphone64_x86_64"),
            devices.Device("ABC123", "unauthorized")]
        self.problem_text = problem
        self.asked = []

    def list(self, adb_path):
        self.asked.append(("list", None))
        return list(self.listing), None

    def requirements(self, serial, binary, adb_path):
        self.asked.append(("requirements", serial))
        check = self.devices.RequirementCheck(serial, mem_total_bytes=64 * core.MIB)
        check.items = [self.devices.Requirement("Kernel 5.5 or later", "6.1.23", "met"),
                       self.devices.Requirement("Root", "adb root (uid 0)", "met")]
        return check

    def problem(self, serial, adb_path):
        self.asked.append(("problem", serial))
        return self.problem_text

    def read_kptr(self, serial, adb_path):
        self.asked.append(("read_kptr", serial))
        return "2"


def device_window(window, tmp_path, stand_in, code=0, cover=2):
    from test_gui_devices import device_popen
    win = window(device_api=stand_in,
                 job_factory=lambda plan, emit, **options: jobs.Job(plan, emit, popen=device_popen(cover, code),
                                                                    watch_every=0.2, **options))
    binary = tmp_path / "lemon.x86_64"
    binary.write_bytes(b"stand-in, never run")
    win.source.set("device")
    win._source_changed()
    win.refresh_devices()
    assert pump(win, lambda: bool(win.device_view.get_children()), 30)
    win.lemon_binary.set(str(binary))
    win.case.set("DEV-1")
    win.output.set(str(tmp_path))
    win.opt_sms.set(False)
    return win


def checked(win, serial="emulator-5554"):
    """Select the device and run Check requirements: without it the preflight does not allow Start."""
    win.device_view.selection_set(serial)
    pump(win, lambda: True, 1)
    win.check_requirements()
    assert pump(win, lambda: win.requirement_check is not None, 30)
    return win


def test_the_device_route_lists_checks_confirms_and_analyses_a_stand_in_capture(window, tmp_path):
    stand_in = StandInDevices()
    win = device_window(window, tmp_path, stand_in)
    states = {win.device_view.item(key, "values")[1] for key in win.device_view.get_children()}
    assert states == {"ready", "unauthorised"}
    win.device_view.selection_set("emulator-5554")
    pump(win, lambda: True, 1)
    plan = win.preflight()
    text = win.preflight_text.get("1.0", "end")
    # Without the requirement check the RAM size is unknown, so nothing may start (assurance fixes).
    assert plan is None and "requirements not yet checked" in text and "01-capture" in text
    assert "The requirements are not yet checked: press Check requirements" in text
    assert str(win.start_button.cget("state")) == "disabled"
    assert "space needed is unknown" in text and "copies the LEMON binary" in text
    win.check_requirements()
    assert any("emulator-5554" in question and "cat /proc/meminfo" in question for question in win.questions)
    assert any("dumpsys battery" in question for question in win.questions)
    assert pump(win, lambda: win.requirement_check is not None, 30)
    plan = win.preflight()
    text = win.preflight_text.get("1.0", "end")
    assert plan is not None and "Requirements (from Check requirements)" in text and "need about" in text
    asked = len(win.questions)
    job = win.start()
    assert "sdk_gphone64_x86_64 (emulator-5554)" in win.questions[asked]
    assert "kptr_restrict" in win.questions[asked]
    assert job is not None and pump(win, lambda: finished(win)), "the device job did not finish"
    assert plan.step("capture").status == core.DONE and plan.step("verify").status == core.DONE
    assert plan.step("survey").status == core.DONE and job.state == core.COMPLETED
    assert {serial for kind, serial in stand_in.asked if serial} == {"emulator-5554"}  # never another device
    assert ("read_kptr", "emulator-5554") in stand_in.asked
    assert not win.partial_button.winfo_manager() and win.errors == []
    assert "--serial" in plan.step("capture").argv and "--overwrite" not in plan.step("capture").argv


def test_a_device_that_is_not_ready_cannot_be_started(window, tmp_path):
    win = device_window(window, tmp_path, StandInDevices())
    win.device_view.selection_set("ABC123")
    pump(win, lambda: True, 1)
    assert win.preflight() is None
    text = win.preflight_text.get("1.0", "end")
    assert "unauthorised, not ready" in text and str(win.start_button.cget("state")) == "disabled"


def test_declining_the_device_confirmation_starts_nothing(window, tmp_path):
    win = checked(device_window(window, tmp_path, StandInDevices()))
    plan = win.preflight()
    assert plan is not None
    win.ask_yes_no = lambda title, message: False
    assert win.start() is None and win.job is None and not plan.run_dir.exists()


def test_an_incomplete_capture_is_offered_for_lenient_analysis_only_after_it_stops(window, tmp_path):
    win = checked(device_window(window, tmp_path, StandInDevices(), cover=1))
    plan = win.preflight()
    job = win.start()
    assert job is not None and pump(win, lambda: finished(win))
    assert plan.step("verify").status == core.PARTIAL and job.state == core.FAILED
    assert all(step.status == core.NOT_RUN for step in plan.steps[2:])
    assert win.partial_button.winfo_manager() == "pack"
    assert (plan.run_dir / "01-capture" / "INCOMPLETE.txt").exists()
    partial = win.analyse_partial()
    assert partial is not None and partial.plan.choices.lenient and partial.plan.choices.partial
    assert pump(win, lambda: not partial.running and "Run:" in win.summary_text.get("1.0", "end"))
    assert (plan.run_dir / "gui-run-partial-analysis.json").exists() and (plan.run_dir / "gui-run.json").exists()
    assert "incomplete capture, by your choice" in win.summary_text.get("1.0", "end")


def test_the_measuring_layer_tick_boxes_pass_measure_and_second_pass_to_the_capture(window, tmp_path):
    win = checked(device_window(window, tmp_path, StandInDevices()))
    plan = win.preflight()
    assert plan is not None and "--measure" not in plan.step("capture").argv
    win.measure_box.invoke()
    plan = win.preflight()
    text = win.preflight_text.get("1.0", "end")
    argv = plan.step("capture").argv
    assert "--measure" in argv and "--second-pass" not in argv
    assert "with the measuring layer (--measure)" in text and "acquisition_log.jsonl" in text
    win.measure_box.invoke()
    win.second_pass_box.invoke()
    plan = win.preflight()
    text = win.preflight_text.get("1.0", "end")
    argv = plan.step("capture").argv
    assert "--measure" in argv and "--second-pass" in argv and plan.device["second_pass"] is True
    assert "runs LEMON a second time" in text and win.errors == []
    # The confirmation before Start names the measuring layer and the second pass too, and the identifiers
    # typed in the window reach the command.
    win.examiner.set("EX-042")
    win.exhibit.set("AB/1")
    plan = win.preflight()
    argv = plan.step("capture").argv
    assert argv[argv.index("--case") + 1] == "DEV-1" and argv[argv.index("--examiner") + 1] == "EX-042"
    assert argv[argv.index("--exhibit") + 1] == "AB/1"
    win.ask_yes_no = lambda title, message: win.questions.append(message) and False
    assert win.start() is None
    assert "measuring layer:" in win.questions[-1] and "second pass:" in win.questions[-1]


def test_capture_only_then_processing_the_earlier_capture_in_the_window(window, tmp_path):
    win = device_window(window, tmp_path, StandInDevices())
    win.device_view.selection_set("emulator-5554")
    pump(win, lambda: True, 1)
    win.check_requirements()
    assert pump(win, lambda: win.requirement_check is not None, 30)
    win.capture_only.set(True)
    win._invalidate()  # what the tick box calls: the requirement check still applies
    plan = win.preflight()
    assert plan is not None and [step.key for step in plan.steps] == ["capture", "verify"]
    assert "Capture only" in win.preflight_text.get("1.0", "end")
    job = win.start()
    assert job is not None and pump(win, lambda: finished(win)), "the capture-only job did not finish"
    assert job.state == core.COMPLETED and "Capture: Completed." in win.step_text.get()
    win.source.set("case")
    win._source_changed()
    win.case_folder.set(str(plan.run_dir))
    second = win.preflight()
    text = win.preflight_text.get("1.0", "end")
    assert second is not None and second.route == "case", text
    assert "new processing folder: processing-" in text and "Check the earlier capture" in text
    job = win.start()
    assert job is not None and pump(win, lambda: finished(win)), "the processing job did not finish"
    assert second.step("verify").status == core.DONE and second.step("survey").status == core.DONE
    assert (second.run_dir / "gui-processing.json").is_file() and win.errors == []
    assert "earlier capture" in win.summary_text.get("1.0", "end")


def test_step_rows_do_not_overlap_and_setup_panel_scrolls(window):
    built = window()
    built.root.update_idletasks()
    box = built.lenient_box.master
    cells = {}
    for child in box.grid_slaves():
        info = child.grid_info()
        key = (int(info["row"]), int(info["column"]))
        assert key not in cells, "two controls share grid row and column " + str(key)
        cells[key] = child
    assert len(cells) == len(box.grid_slaves())
    built.root.update()
    region = built.setup_canvas.cget("scrollregion").split()
    assert len(region) == 4


def inside(widget, area) -> bool:
    """The widget is shown at its full requested size, within the area."""
    left, top = widget.winfo_rootx(), widget.winfo_rooty()
    return (widget.winfo_ismapped()
            and widget.winfo_width() >= widget.winfo_reqwidth() and widget.winfo_height() >= widget.winfo_reqheight()
            and left >= area.winfo_rootx() and top >= area.winfo_rooty()
            and left + widget.winfo_width() <= area.winfo_rootx() + area.winfo_width()
            and top + widget.winfo_height() <= area.winfo_rooty() + area.winfo_height())


def sized(built, geometry):
    built.root.geometry(geometry)
    assert pump(built, lambda: built.root.winfo_width() == int(geometry.split("x")[0]), timeout=10)
    for _ in range(5):
        built.root.update()


def test_preflight_and_start_stay_in_view_outside_the_scrolling_settings(window):
    built = window()
    sized(built, "980x640")
    for button in (built.preflight_button, built.start_button):
        assert not str(button).startswith(str(built.setup_canvas))
        assert inside(button, built.root)


def test_run_buttons_fit_at_the_smallest_window(window):
    built = window()
    sized(built, "980x640")
    for button in (built.cancel_button, built.viewer_button, built.open_folder_button, built.open_report_button):
        assert inside(button, built.root), button.cget("text")


def test_status_column_fits_at_the_smallest_window(window):
    built = window()
    sized(built, "980x640")
    shown = built.steps_view.column("#0", "width") + built.steps_view.column("status", "width")
    assert shown <= built.steps_view.winfo_width()


def test_a_greyed_out_start_says_why_beside_it(window, tmp_path, sms_image):
    built = window()
    assert str(built.start_button.cget("state")) == "disabled"
    assert built.start_reason.get() == app_module.START_NEEDS_PREFLIGHT
    built.image_path.set(str(sms_image))
    built.case.set("WHY-1")
    built.output.set(str(tmp_path))
    assert built.preflight() is not None
    assert str(built.start_button.cget("state")) == "normal" and built.start_reason.get() == ""
    built.examiner.set("changed")  # a changed setting asks for a new preflight
    assert built.start_reason.get() == app_module.START_NEEDS_PREFLIGHT


def test_how_to_connect_a_phone_has_a_line_of_its_own_and_is_not_cut(window):
    built = window()
    sized(built, "980x640")
    built.source.set("device")
    built._source_changed()
    built.root.update()
    button = built.connection_help_button
    assert button.grid_info()["row"] != built.requirements_button.master.grid_info()["row"]
    assert button.winfo_width() >= button.winfo_reqwidth()


def test_the_step_table_has_a_scroll_bar(window):
    built = window()
    assert str(built.steps_view.cget("yscrollcommand")) and built.steps_scroll.winfo_manager() == "pack"


def test_on_a_tall_window_the_live_log_gets_all_its_lines(window):
    built = window()
    sized(built, "1400x1000")
    assert built.log_frame.winfo_manager() == "pack"
    assert built.log_text.winfo_height() >= built.log_text.winfo_reqheight()


def test_short_window_hides_the_animation_area_and_a_tall_one_restores_it(window):
    built = window()
    built._set_compact(True)
    assert built.art_frame.winfo_manager() == "" and built.log_frame.winfo_manager() == ""
    built._set_compact(False)
    assert built.art_frame.winfo_manager() == "pack" and built.log_frame.winfo_manager() == "pack"


def test_narrow_window_hides_the_memory_map_until_asked_for(window):
    built = window()
    sized(built, "980x640")
    assert not built.memmap.frame.winfo_ismapped() and inside(built.map_toggle, built.root)
    assert inside(built.log_toggle, built.root)
    built.map_toggle.invoke()
    built.root.update()
    assert built.memmap.frame.winfo_ismapped()


def cut_off(widget, area) -> list:
    """Every shown control under widget that runs past the right edge of area."""
    found = []
    for child in widget.winfo_children():
        if not child.winfo_ismapped():
            continue
        right = child.winfo_rootx() + max(child.winfo_width(), child.winfo_reqwidth())
        if not child.winfo_children() and right > area.winfo_rootx() + area.winfo_width():
            text = child.cget("text") if "text" in child.keys() else str(child)
            found.append(str(text)[:40])
        found += cut_off(child, area)
    return found


def test_setup_text_is_not_cut_off_at_the_smallest_window(window):
    built = window()
    sized(built, "980x640")
    for source in ("image", "device", "case"):
        built.source.set(source)
        built._source_changed()
        for _ in range(5):
            built.root.update()
        assert cut_off(built.setup_canvas, built.setup_canvas) == [], source


def test_findings_tab_shows_no_values_until_a_type_is_chosen(window, tmp_path):
    out = tmp_path / "wifi"
    out.mkdir()
    (out / "wifi_candidates.csv").write_text("address_hex,ssid\n0x1000,MadeUpNetwork\n", encoding="utf-8")
    win = window()
    win.plan = SimpleNamespace(steps=[SimpleNamespace(key="wifi", status=core.DONE, out=out)])

    def tables():
        return [child for child in win.finding_area.winfo_children() if isinstance(child, ttk.Treeview)]

    win._offer_findings()
    assert tuple(win.finding_box.cget("values")) == ("Wi-Fi",) and tables() == []
    win.finding_choice.set("Wi-Fi")
    win._show_finding()
    assert len(tables()) == 1 and len(tables()[0].get_children()) == 1
    win._clear_tables()
    assert tables() == [] and win.finding_choice.get() == "" and str(win.finding_box.cget("state")) == "disabled"


def _finding_window(window, tmp_path):
    out = tmp_path / "wifi"
    out.mkdir()
    (out / "wifi_candidates.csv").write_text("address_hex,file_offset,length,ssid\n0x40001000,1000,4,MadeUpNetwork\n",
                                            encoding="utf-8")
    image = tmp_path / "made.raw"
    image.write_bytes(bytes(i % 256 for i in range(4096)))
    win = window()
    win.plan = SimpleNamespace(steps=[SimpleNamespace(key="wifi", status=core.DONE, out=out)], image=image,
                               choices=SimpleNamespace(fmt="raw"), run_dir=tmp_path)
    win._offer_findings()
    win.finding_choice.set("Wi-Fi")
    win._show_finding()
    view = [child for child in win.finding_area.winfo_children() if isinstance(child, ttk.Treeview)][0]
    view.selection_set("0")
    view.focus("0")
    win.results.select(win.finding_area.master)
    win.root.update()
    return win, view, image


def _double_click(win, view):
    """A double-click on the first row; Enter runs the same binding (checked to be bound)."""
    assert view.bind("<Return>") and view.bind("<Double-1>")
    x, y, _w, h = view.bbox("0")
    for when in (1000, 1050):  # two presses close in time and place are a double-click to Tk
        view.event_generate("<ButtonPress-1>", x=x + 5, y=y + h // 2, time=when)
        view.event_generate("<ButtonRelease-1>", x=x + 5, y=y + h // 2, time=when + 10)
    win.root.update()


def test_double_click_on_a_finding_opens_the_read_only_hex_panel_without_the_viewer(window, tmp_path, monkeypatch):
    from unbreakableforensics.gui import hexpanel, viewer_link

    monkeypatch.setattr(viewer_link, "find_viewer", lambda: None)
    win, view, image = _finding_window(window, tmp_path)
    before = image.read_bytes()
    _double_click(win, view)
    assert len(win.hex_panels) == 1
    text = win.hex_panels[0].hex_text
    start, _ = hexpanel.window_bounds(1000, 4, 4096)
    first = text.tag_ranges("match")[0]
    row = (1000 - start) // 16 + 1
    assert str(first) == f"{row}.{hexpanel.hex_column((1000 - start) % 16)}"
    assert str(text.cget("state")) == "disabled" and image.read_bytes() == before


def test_double_click_on_a_finding_opens_the_viewer_at_its_offset_when_installed(window, tmp_path, monkeypatch):
    from unbreakableforensics.gui import viewer_link

    monkeypatch.setattr(viewer_link, "find_viewer", lambda: tmp_path / "ufviewer")
    win, view, _image = _finding_window(window, tmp_path)
    asked = []
    win.open_viewer = lambda at=None: asked.append(at)
    _double_click(win, view)
    assert asked == [{"offset": 1000, "length": 4, "address_hex": "0x40001000", "range_index": ""}]
    assert win.hex_panels == []


def test_open_in_viewer_makes_the_bundle_and_starts_the_viewer(window, tmp_path, sms_image, monkeypatch):
    from unbreakableforensics.gui import viewer_link

    started = []
    fake = tmp_path / "ufviewer"
    monkeypatch.setattr(viewer_link, "find_viewer", lambda: fake)
    monkeypatch.setattr(viewer_link, "launch", lambda argv: started.append(argv))
    win = window()
    win.open_viewer()
    assert started == [[str(fake)]]  # no run yet: the viewer opens empty
    out = tmp_path / "out"
    out.mkdir()
    win.image_path.set(str(sms_image))
    win.case.set("SMOKE-VIEW")
    win.output.set(str(out))
    plan = win.preflight()
    assert win.start() is not None
    assert str(win.viewer_button.cget("state")) == "disabled"  # not while a run is going
    assert pump(win, lambda: finished(win)), "the job did not finish"
    assert str(win.viewer_button.cget("state")) == "normal"
    win.open_viewer()
    assert pump(win, lambda: len(started) == 2, timeout=30), (win.errors, win.step_text.get())  # say why
    argv = started[1]
    bundle_path = viewer_link.latest_bundle(plan.run_dir)
    assert argv == [str(fake), str(bundle_path), str(plan.image)]
    import sqlite3
    with sqlite3.connect(bundle_path) as db:
        assert db.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 5
    win.open_viewer()  # the second time the same bundle is reused
    assert pump(win, lambda: len(started) == 3, timeout=30)
    assert started[2] == argv
    assert win.errors == []


def test_open_in_viewer_says_when_the_viewer_is_missing(window, monkeypatch):
    from unbreakableforensics.gui import viewer_link

    monkeypatch.setattr(viewer_link, "find_viewer", lambda: None)
    win = window()
    said = []
    win.show_info = lambda title, message: said.append(message)
    win.open_viewer()
    assert said and "UF_VIEWER" in said[0]


def test_the_mouse_wheel_after_a_window_closed_raises_no_error(window):
    # Each window binds the wheel for the whole program; a closed one must ignore it.
    first = window()
    first.root.update()
    first.destroy()
    second = window()
    second.root.update()
    second.setup_canvas.event_generate("<MouseWheel>", delta=120)
    second.root.update()
    assert second.errors == []


def test_step_note_shows_the_recorded_note_else_a_dash():
    assert app_module.step_note(core.DONE, "") == "-"
    assert app_module.step_note(core.STEP_FAILED, "the step refused its input") == "the step refused its input"
    assert app_module.step_note(core.DONE_WARNINGS, "") == "warnings: see the log"
    assert app_module.step_note(core.DONE_WARNINGS, "kept as recorded") == "kept as recorded"


def test_the_step_table_stretches_the_step_column_and_fills_the_note_column(window, tmp_path, sms_image):
    win = window()
    assert str(win.steps_view.column("#0", "stretch")) in ("1", "True")
    assert int(win.steps_view.column("#0", "width")) >= 190
    out = tmp_path / "out"
    out.mkdir()
    win.image_path.set(str(sms_image))
    win.case.set("NOTE-1")
    win.output.set(str(out))
    plan = win.preflight()
    assert plan is not None
    win._start_plan(plan)
    try:
        notes = [win.steps_view.item(key, "values")[1] for key in win.steps_view.get_children()]
        assert notes and all(note == "-" for note in notes)
    finally:
        win.job.force_stop()
        win.job.wait(30)


def test_the_header_badge_is_the_packages_own_version(window):
    import unbreakableforensics as package

    win = window()
    texts = [child.cget("text") for child in win.header.winfo_children() if "text" in child.keys()]
    badge = [text for text in texts if text.startswith(package.TOOL_NAME + " ")]
    assert badge and badge[0].split()[1] == package.__version__
    source = (os.path.dirname(app_module.__file__))
    for name in os.listdir(source):
        if name.endswith(".py"):
            with open(os.path.join(source, name), encoding="utf-8") as handle:
                assert "importlib.metadata" not in handle.read(), name


def test_a_missing_output_folder_is_said_to_be_created_and_start_creates_it(window, tmp_path, sms_image):
    win = window()
    folder = tmp_path / "not yet there"
    win.image_path.set(str(sms_image))
    win.case.set("NEW-1")
    win.output.set(str(folder))
    plan = win.preflight()
    text = win.preflight_text.get("1.0", "end")
    assert plan is not None and str(win.start_button.cget("state")) == "normal"
    assert "will be created" in text and "nothing is overwritten" in text
    assert not folder.exists()
    job = win.start()
    assert job is not None
    try:
        assert folder.is_dir() and plan.run_dir.parent == folder
    finally:
        job.force_stop()
        job.wait(30)


def test_an_output_folder_under_a_file_is_still_refused(window, tmp_path, sms_image):
    win = window()
    a_file = tmp_path / "file.txt"
    a_file.write_text("x")
    win.image_path.set(str(sms_image))
    win.case.set("NEW-2")
    win.output.set(str(a_file / "inside"))
    assert win.preflight() is None
    assert str(win.start_button.cget("state")) == "disabled"
    assert not (a_file / "inside").exists()


def test_the_phone_tools_accept_a_folder_that_will_be_created_only(window, tmp_path):
    win = window()
    win.output.set(str(tmp_path / "later"))
    assert win._output_folder() == tmp_path / "later"
    assert not (tmp_path / "later").exists()
    a_file = tmp_path / "file.txt"
    a_file.write_text("x")
    win.output.set(str(a_file / "inside"))
    assert win._output_folder() is None and win.errors


def test_the_setup_panel_keeps_its_scroll_position_when_its_content_grows(window):
    win = window()
    sized(win, "980x640")
    win.setup_canvas.yview_moveto(0.0)
    win.root.update()
    region = [float(v) for v in win.setup_canvas.cget("scrollregion").split()]
    if region[3] - region[1] <= win.setup_canvas.winfo_height() + 80:
        pytest.skip("the setup panel is not taller than the window here")
    win.setup_canvas.yview_scroll(5, "units")
    win.root.update()
    before = win.setup_canvas.canvasy(0)
    assert before > 0
    win.image_info.set("\n".join("a longer check result line" for _ in range(12)))
    for _ in range(5):
        win.root.update()
    assert abs(win.setup_canvas.canvasy(0) - before) <= 1.0


def _ready_for_preflight(win, tmp_path, sms_image):
    out = tmp_path / "out"
    out.mkdir()
    win.image_path.set(str(sms_image))
    win.case.set("SCR-1")
    win.output.set(str(out))


def test_preflight_leaves_the_scroll_alone_when_its_result_is_in_view(window, tmp_path, sms_image):
    win = window()
    sized(win, "980x640")
    _ready_for_preflight(win, tmp_path, sms_image)
    win.setup_canvas.yview_moveto(1.0)
    win.root.update()
    before = win.setup_canvas.canvasy(0)
    win._preflight_clicked()
    win.root.update()
    assert win.setup_canvas.canvasy(0) == before


def test_preflight_scrolls_only_as_far_as_its_result_when_that_is_out_of_view(window, tmp_path, sms_image):
    win = window()
    sized(win, "980x640")
    _ready_for_preflight(win, tmp_path, sms_image)
    win.setup_canvas.yview_moveto(0.0)
    win.root.update()
    box_top = win.preflight_box.winfo_rooty() - win.preflight_box.master.winfo_rooty()
    if box_top + 40 <= win.setup_canvas.winfo_height():
        pytest.skip("the preflight review is in view without scrolling here")
    win._preflight_clicked()
    win.root.update()
    view_top = win.setup_canvas.canvasy(0)
    box_top = win.preflight_box.winfo_rooty() - win.preflight_box.master.winfo_rooty()  # moved by the check text
    assert view_top > 0
    assert view_top <= box_top <= view_top + win.setup_canvas.winfo_height()


def test_the_preflight_review_grows_to_show_all_of_its_lines(window, tmp_path, sms_image):
    win = window()
    sized(win, "980x640")
    _ready_for_preflight(win, tmp_path, sms_image)
    assert win.preflight() is not None
    win.root.update()
    text = win.preflight_text
    assert int(text.cget("height")) > app_module.PREFLIGHT_LINES
    assert text.bbox("end-1c") is not None  # the last character is laid out inside the widget
    assert "Output folder:" in text.get("1.0", "end") and "Press Start" in text.get("1.0", "end")
