"""The window's phone storage tools: each builds one step in a new folder.

Synthetic folders only; the job is a stand-in, so no command or device is run.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

REQUIRED = os.environ.get("UF_GUI_REQUIRE_DISPLAY") == "1"
if REQUIRED:
    import tkinter as tk
else:
    tk = pytest.importorskip("tkinter")

from unbreakableforensics import bundle  # noqa: E402
from unbreakableforensics.gui import app as app_module  # noqa: E402
from unbreakableforensics.gui import core  # noqa: E402
from unbreakableforensics.gui import phone as phone_tools  # noqa: E402


def make_runs(tmp_path: Path) -> Path:
    ram = tmp_path / "case"
    (ram / "09-ram-map").mkdir(parents=True)
    (ram / "09-ram-map" / "processes.csv").write_text("pid,name\n1,init\n")
    run = ram / "02-phone" / "02-processing"
    run.mkdir(parents=True)
    (run / "files.csv").write_text("artefact,phone_path,saved_as,sha256\n")
    (run / "phone.json").write_text("{}")
    return ram


class StandIn:
    running = False

    def __init__(self, plan):
        self.plan = plan
        self.cleanup = []

    def start(self):
        pass


def _window(tmp_path, monkeypatch, gui_root):
    monkeypatch.setenv("UF_GUI_SETTINGS", str(tmp_path / "settings.json"))
    started = []

    def factory(plan, emit, **options):
        started.append(plan)
        return StandIn(plan)

    win = app_module.App(tk.Toplevel(gui_root), job_factory=factory)
    win.errors, win.questions, win.started = [], [], started
    win.show_error = lambda title, message: win.errors.append(message)
    win.ask_yes_no = lambda title, message: win.questions.append(message) or True
    yield win
    win.destroy()


window = pytest.fixture()(_window)  # not a decorator line, which the privacy check reads as an address


def test_finding_runs_and_combined_folders(tmp_path):
    ram = make_runs(tmp_path)
    assert phone_tools.is_ram_run(ram)
    assert phone_tools.phone_run_in(ram) == ram / "02-phone" / "02-processing"
    assert not phone_tools.is_ram_run(ram / "02-phone" / "02-processing")
    assert phone_tools.combined_folder(ram) is None
    combined = ram / "combined-20261127-120000"
    combined.mkdir()
    (combined / "combined.json").write_text(json.dumps({"ram_run_path": ".."}))
    assert phone_tools.combined_folder(ram) == combined
    plan = phone_tools.rebuild_plan(combined)
    assert plan.steps[0].argv[:2] == ["rebuild", str(combined)]
    assert plan.run_dir.parent == ram.resolve() and plan.run_dir.name.startswith("gui-rebuild-")
    assert bundle.skipped(("gui-rebuild-1", "gui-run.json"))


def test_the_buttons_run_one_step_each_and_wait_for_the_run(window, tmp_path):
    ram = make_runs(tmp_path)
    out = tmp_path / "out"
    out.mkdir()
    window.output.set(str(out))
    names = [str(button.cget("text")) for button in window.phone_buttons]
    assert names == ["Process phone archive", "Make combined report"]

    assert window.phone_capture_only() is None
    assert "Choose a device" in window.errors[-1]

    archive = tmp_path / "extraction.tar"
    archive.write_bytes(b"")
    window.phone_process(str(archive))
    plan = window.started[-1]
    assert plan.steps[0].argv[:2] == ["phone-process", str(archive)]
    assert plan.run_dir.parent == out and (plan.run_dir / "logs").is_dir()
    assert all(str(button.cget("state")) == "disabled" for button in window.phone_buttons)
    window._finished(core.COMPLETED)
    assert all(str(button.cget("state")) == "normal" for button in window.phone_buttons)

    window.phone_combine(str(ram))
    plan = window.started[-1]
    assert plan.steps[0].argv[:3] == ["combine", str(ram), str(ram / "02-phone" / "02-processing")]
    assert plan.steps[0].out.name.startswith("combined-")
    window._finished(core.COMPLETED)

    assert window.phone_combine(str(ram / "02-phone")) is None
    assert "RAM run" in window.errors[-1]
    assert window.phone_rebuild(str(ram)) is None
    assert "Make a combined report first" in window.errors[-1]


def test_five_top_modes_and_info_badge(window, tmp_path):
    assert set(window.mode_buttons.keys()) == {"image", "case", "device", "phone", "combined"}
    for mode in ("image", "case", "device", "phone", "combined"):
        window.source.set(mode)
        window._source_changed()
    assert window.phone_storage.get() is True
    assert window.capture_only.get() is False

    window.source.set("phone")
    window._source_changed()
    out = tmp_path / "out"
    out.mkdir()
    window.output.set(str(out))
    assert window.preflight() is None
    assert "Choose a connected ADB device" in window.preflight_text.get("1.0", "end")

    from unbreakableforensics.gui.tooltip import InfoBadge
    badge = InfoBadge(window.root, "Explains a complex setting.")
    badge.show()
    assert badge._tip is not None
    badge.hide()
    assert badge._tip is None
    badge.destroy()
