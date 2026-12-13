"""Open the Rust evidence viewer (ufviewer) from the window.

The window finds the viewer, makes a viewer bundle for the run folder if it has
none (with ``bundle.build``, which never reads the image or changes a file it
reads), and starts the viewer as a separate program on the bundle and the image.
Nothing here writes to the image.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

VIEWER_NAME = "ufviewer.exe" if sys.platform.startswith("win") else "ufviewer"
BUNDLE_NAME = "viewer.sqlite"


def find_viewer(env=None, executable: str | None = None, which=shutil.which) -> Path | None:
    """Where the viewer is, or None.

    In order: the UF_VIEWER environment variable; the setup wizard's layout, where
    this Python is <install>/runtime/Scripts/python.exe and the viewer is
    <install>/viewer/ufviewer.exe; then the PATH.
    """
    env = os.environ if env is None else env
    given = env.get("UF_VIEWER", "").strip()
    if given:
        path = Path(given)
        return path if path.is_file() else None
    exe = Path(executable or sys.executable)
    for up in (2, 1):
        if len(exe.parents) > up:
            candidate = exe.parents[up] / "viewer" / VIEWER_NAME
            if candidate.is_file():
                return candidate
    found = which("ufviewer")
    return Path(found) if found else None


def latest_bundle(run_dir: Path) -> Path | None:
    """The run's newest bundle that has its .sha256 file, or None.

    A combined-*/viewer.sqlite (RAM and phone storage, from 0.38.0) is chosen
    before a viewer-*/viewer.sqlite (RAM only), because it holds both.
    """
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        return None
    for pattern in ("combined-*", "viewer-*"):
        found = [p / BUNDLE_NAME for p in run_dir.glob(pattern)
                 if (p / BUNDLE_NAME).is_file() and (p / (BUNDLE_NAME + ".sha256")).is_file()]
        if found:
            return max(found, key=lambda p: p.parent.name)
    return None


def bundle_for(run_dir: Path) -> tuple[Path, bool]:
    """The run's bundle and whether it was made now. Reuses the newest one if there is one."""
    existing = latest_bundle(run_dir)
    if existing is not None:
        return existing, False
    from .. import bundle

    summary = bundle.build(Path(run_dir))
    return Path(summary["bundle"]), True


def viewer_command(viewer: Path, bundle_path: Path | None, image: Path | None, at: dict | None = None) -> list[str]:
    """The viewer's command line. With ``at`` (hexpanel.target_of) and the image, the viewer opens its raw
    view at that image file offset with the finding's bytes highlighted (--at, --len)."""
    argv = [os.fspath(viewer)]
    if bundle_path is not None:
        argv.append(os.fspath(bundle_path))
        if image is not None and Path(image).is_file():
            argv.append(os.fspath(image))
            if at is not None:
                argv += ["--at", f"0x{at['offset']:x}", "--len", str(at["length"])]
    return argv


def launch(argv: list[str], popen=subprocess.Popen):
    """Start the viewer as its own program; the window does not wait for it."""
    options = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
               "close_fds": True}
    if sys.platform.startswith("win"):
        options["creationflags"] = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(
            subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        options["start_new_session"] = True
    return popen(argv, **options)
