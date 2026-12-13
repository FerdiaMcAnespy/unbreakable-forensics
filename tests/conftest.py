"""Shared fixtures. Every image used by the tests is synthetic and built on the fly."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from unbreakableforensics.synth import build_fixture


@pytest.fixture(scope="session")
def fixture_image(tmp_path_factory) -> tuple[Path, dict]:
    """The standard seeded fixture (three ranges, 26 seeds, three images)."""
    folder = tmp_path_factory.mktemp("fixture")
    path = folder / "fixture.lime"
    manifest = build_fixture(path, seed=2026)
    return path, manifest


@pytest.fixture(scope="session")
def decayed_image(tmp_path_factory) -> tuple[Path, dict]:
    folder = tmp_path_factory.mktemp("decayed")
    path = folder / "decayed.lime"
    manifest = build_fixture(path, seed=2026, decay_range=2)
    return path, manifest


class FakeRunner:
    """Stands in for subprocess.run so adb code can be tested without a device.

    ``responses`` maps a substring of the joined argv to (returncode, stdout,
    stderr) or to a callable taking (argv, stdout) and returning that tuple.
    The first matching key wins; unmatched commands succeed with no output.
    """

    def __init__(self, responses: dict | None = None):
        self.responses = dict(responses or {})
        self.calls: list[list[str]] = []

    def __call__(self, argv, stdout=None, stderr=None, timeout=None):
        self.calls.append(list(argv))
        joined = " ".join(argv)
        answer = (0, b"", b"")
        for key, value in self.responses.items():
            if key in joined:
                answer = value(argv, stdout) if callable(value) else value
                break
        code, out, err = answer
        if isinstance(out, str):
            out = out.encode()
        if isinstance(err, str):
            err = err.encode()
        if stdout is not None and stdout is not subprocess.PIPE:
            stdout.write(out)
            out = None
        return subprocess.CompletedProcess(argv, code, out, err)

    def ran(self, fragment: str) -> bool:
        return any(fragment in " ".join(call) for call in self.calls)


@pytest.fixture
def fake_runner():
    return FakeRunner


@pytest.fixture(scope="session")
def gui_root():
    """One hidden Tk root for every window test; each test builds its window in a Toplevel.

    Creating a fresh Tk() for each test sometimes fails on the Windows runner
    ("Can't find a usable init.tcl"), so the root is made once. Where no display
    is available the window tests are skipped, unless UF_GUI_REQUIRE_DISPLAY=1
    (set in CI), which makes that a failure.
    """
    import os
    required = os.environ.get("UF_GUI_REQUIRE_DISPLAY") == "1"
    try:
        import tkinter as tk
        root = tk.Tk()
    except Exception as error:  # ImportError or TclError
        if required:
            pytest.fail(f"UF_GUI_REQUIRE_DISPLAY is set but Tk cannot open a window: {error}")
        pytest.skip(f"no display for Tk: {error}")
    root.withdraw()
    if os.environ.get("UF_HIDE_TEST_WINDOWS") == "1":
        # On a desktop in use, draw every test window transparent and off-screen; it stays mapped, so the tests still run
        plain_init = tk.Toplevel.__init__

        def hidden_init(self, *args, **kwargs):
            plain_init(self, *args, **kwargs)
            self.geometry("+-20000+-20000")
            try:
                self.attributes("-alpha", 0.0)
            except tk.TclError:
                pass

        tk.Toplevel.__init__ = hidden_init
    yield root
    try:
        root.destroy()
    except tk.TclError:
        pass

