"""The window's phone storage tools: each is one command, run like any other step.

- Collect phone storage only (``phone-capture``), from the device chosen above.
- Process a phone archive or folder (``phone-process``).
- Make a combined report from a RAM run and a phone run (``combine``).
- Rebuild the phone in an Android Studio emulator (``rebuild``).

Each gets its own new folder for the window's record and logs, so no earlier
record or log is written over. The commands write their results where they
always do (see the phone guide); nothing here reads or changes evidence
itself.
"""

from __future__ import annotations

import time
from pathlib import Path

from . import core
from .. import jsonfile

RECORD = "gui-run.json"


def _stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def _plan(route: str, run_dir: Path, step: core.Step, device: dict | None = None) -> core.Plan:
    return core.Plan(route, "", Path(run_dir), Path(""), core.Choices(), [step], device=device, record_name=RECORD)


def phone_run_in(folder: Path) -> Path | None:
    """The phone run in a folder the window or the commands made, or None.

    Accepts the phone run itself, a phone-capture folder (its 02-processing),
    a window phone folder (02-phone/02-processing or phone-processing) or a
    window device run with phone storage (02-phone/02-processing).
    """
    folder = Path(folder)
    for candidate in (folder, folder / "02-processing", folder / "02-phone" / "02-processing",
                      folder / "phone-processing"):
        if (candidate / "phone.json").is_file() and (candidate / "files.csv").is_file():
            return candidate
    return None


def is_ram_run(folder: Path) -> bool:
    """A RAM run has a report or finder outputs; a combined, phone or rebuild folder is not one."""
    folder = Path(folder)
    if not folder.is_dir() or (folder / "combined.json").is_file() or (folder / "phone.json").is_file():
        return False
    return any(folder.rglob("*_candidates.csv")) or any(folder.rglob("run-report.html")) or \
        any(folder.rglob("processes.csv"))


def combined_folder(path: Path) -> Path | None:
    """The combined folder for a path to it or to its viewer.sqlite, or the newest one inside a RAM run."""
    path = Path(path)
    if path.is_file():
        path = path.parent
    if (path / "combined.json").is_file():
        return path
    found = sorted(p for p in path.glob("combined-*") if (p / "combined.json").is_file())
    return found[-1] if found else None


def capture_plan(serial: str, output: Path, adb_path: str | None = None) -> core.Plan:
    run_dir = Path(output) / f"phone-{_stamp()}"
    out = run_dir / "02-phone"
    argv = ["phone-capture", "--serial", serial, "--out", str(out)]
    if adb_path:
        argv += ["--adb", adb_path]
    step = core.Step("phone", "Collect phone storage (app files, after Kai's reiko_acquisition)", argv, out,
                     writes_values=True)
    return _plan("phone storage", run_dir, step, device={"serial": serial, "adb_path": adb_path or ""})


def process_plan(source: Path, output: Path) -> core.Plan:
    run_dir = Path(output) / f"phone-{_stamp()}"
    out = run_dir / "phone-processing"
    step = core.Step("phone-process", "Read the phone archive into records and a report",
                     ["phone-process", str(source), "--out", str(out)], out, writes_values=True)
    return _plan("phone storage", run_dir, step)


def combine_plan(ram_run: Path, phone_run: Path) -> core.Plan:
    stamp = _stamp()
    ram_run = Path(ram_run)
    out = ram_run / f"combined-{stamp}"
    step = core.Step("combine", "Combined RAM and storage report",
                     ["combine", str(ram_run), str(phone_run), "--out", str(out)], out, writes_values=True)
    return _plan("combine", ram_run / f"gui-combine-{stamp}", step)


def rebuild_plan(combined: Path, install_image: bool = False) -> core.Plan:
    stamp = _stamp()
    combined = Path(combined)
    record = jsonfile.loads((combined / "combined.json").read_text(encoding="utf-8"))
    ram_run = (combined / record.get("ram_run_path", "..")).resolve()
    out = ram_run / f"rebuild-{stamp}"
    argv = ["rebuild", str(combined), "--out", str(out)]
    if install_image:
        argv.append("--install-image")
    step = core.Step("rebuild", "Rebuild the phone in an Android Studio emulator", argv, out)
    return _plan("rebuild", ram_run / f"gui-rebuild-{stamp}", step)


REBUILD_NOTE = ("This makes a new Android Studio emulator with the phone's Android version and RAM size, copies "
                "the collected app files into it and starts it. It is a reconstruction from copies, not the "
                "phone: a RAM image cannot be run in an emulator, so the programs that were running are listed, "
                "not started. It refuses to copy to anything that is not the emulator, and only reads the phone "
                "run and the RAM run. Android Studio, the emulator and a Google APIs system image are needed.")
