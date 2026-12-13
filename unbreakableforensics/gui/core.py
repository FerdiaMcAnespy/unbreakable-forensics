"""Checks, run folders and step lists for the desktop window.

Nothing in this module imports Tkinter, so all of it is tested without a
display. The window asks this module what to run and how to describe it; the
``jobs`` module runs it.

Rules kept here rather than in the window, so the tests can hold them:

- every run gets a new folder ``<output>/<case>-<YYYYMMDD-HHMMSS>``, with one
  numbered subfolder per step, and ``--overwrite`` is never passed;
- the source image is only opened for reading;
- ``--lenient`` is added only when the caller says the examiner chose it;
- values recovered from the image are written only by the steps listed in
  :func:`disclosures`, and the sensitive options only when chosen.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from ..kernel import releases
from ..lime import LimeFormatError, MemoryImage
from ..report_known import split_values

MIB = 1024 * 1024

# --- status words ----------------------------------------------------------

IDLE = "Idle"
PREFLIGHT = "Preflight"
CAPTURING = "Capturing"
VERIFYING = "Verifying"
ANALYSING = "Analysing"
COMPLETED = "Completed"
COMPLETED_WARNINGS = "Completed with warnings"
FAILED = "Failed"
CANCELLED = "Cancelled"
STATES = (IDLE, PREFLIGHT, CAPTURING, VERIFYING, ANALYSING, COMPLETED, COMPLETED_WARNINGS, FAILED, CANCELLED)
FINAL_STATES = (COMPLETED, COMPLETED_WARNINGS, FAILED, CANCELLED)

# Per step.
WAITING = "waiting"
RUNNING = "running"
DONE = "completed"
DONE_WARNINGS = "completed with warnings"
STEP_FAILED = "failed"
NOT_RUN = "not run"
NOT_AVAILABLE = "not available"
STEP_CANCELLED = "cancelled"
PARTIAL = "incomplete"
GOOD_STEP = (DONE, DONE_WARNINGS)

# Exit codes of the command line (cli/common.py).
EXIT_OK, EXIT_FAIL, EXIT_USAGE, EXIT_HASH_CHANGED, EXIT_INTERRUPTED = 0, 1, 2, 3, 130

# The kernel steps print this line when they refuse a kernel they have not been
# checked against. It is the backend's own wording; the window repeats it.
KERNEL_REFUSAL = releases.REFUSAL_LEAD

CASE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
PROGRESS_RE = re.compile(r"^(?P<label>[A-Za-z][A-Za-z ]*): +(?P<percent>\d+(?:\.\d+)?)% \((?P<mib>[\d,]+) MiB")


# --- the source image ------------------------------------------------------

@dataclass
class ImageCheck:
    path: Path
    ok: bool
    size: int | None = None
    format: str | None = None
    address_kind: str | None = None
    ranges: int | None = None
    memory_bytes: int | None = None
    warnings: list[str] = field(default_factory=list)
    error: str | None = None
    lenient: bool = False            # the check was made in lenient mode, by choice
    lenient_possible: bool = False   # strict reading failed but lenient reading works

    def summary(self) -> str:
        if not self.ok:
            text = f"Cannot use this image: {self.error}"
            if self.lenient_possible:
                text += ("\nIt can be read in lenient mode (as a truncated or damaged image). "
                         "That is only done if you choose it, and the choice is recorded.")
            return text
        lines = [
            f"Size: {self.size:,} bytes",
            f"Format: {self.format} (addresses are {self.address_kind})",
            f"Ranges: {self.ranges}, {self.memory_bytes:,} bytes of memory",
        ]
        if self.lenient:
            lines.append("Read in lenient mode (your choice; recorded in the run folder).")
        lines += [f"Warning: {text}" for text in self.warnings]
        return "\n".join(lines)


def check_image(path: str | os.PathLike, fmt: str = "auto", base: int = 0, lenient: bool = False) -> ImageCheck:
    """Read the image's headers only (read-only) and say whether the steps can use it."""
    text = os.fspath(path).strip() if path is not None else ""
    target = Path(text)
    if not text:
        return ImageCheck(target, False, error="no image file has been chosen")
    if not target.exists():
        return ImageCheck(target, False, error="the file does not exist")
    if target.is_dir():
        return ImageCheck(target, False, error="this is a folder, not an image file")
    try:
        with open(target, "rb") as handle:
            handle.read(1)
        size = target.stat().st_size
    except OSError as error:
        return ImageCheck(target, False, error=f"the file cannot be read ({error.strerror or error})")
    if size == 0:
        return ImageCheck(target, False, size=0, error="the file is empty")
    try:
        image = MemoryImage(target, fmt=fmt, base=base, strict=not lenient)
    except (LimeFormatError, ValueError) as error:
        possible = False
        if not lenient and isinstance(error, LimeFormatError):
            try:
                MemoryImage(target, fmt=fmt, base=base, strict=False)
                possible = True
            except (LimeFormatError, ValueError, OSError):
                possible = False
        return ImageCheck(target, False, size=size, error=str(error), lenient_possible=possible)
    except OSError as error:
        return ImageCheck(target, False, size=size, error=f"the file cannot be read ({error.strerror or error})")
    return ImageCheck(target, True, size=size, format=image.format, address_kind=image.address_kind,
                      ranges=len(image.ranges), memory_bytes=image.total_bytes,
                      warnings=list(image.warnings), lenient=lenient)


# --- case and output folder ------------------------------------------------

def check_case(case: str) -> str | None:
    """Return a problem with the case reference, or None if it can be used."""
    if not case:
        return "enter a case reference"
    if not CASE_RE.match(case):
        return ("use 1 to 64 letters, digits, dots, hyphens or underscores, starting with a letter or digit "
                "(it becomes part of a folder name)")
    return None


def run_folder_name(case: str, when: datetime | None = None) -> str:
    """``<case>-<date>-<time>Z`` in UTC. Folders made before 12 December 2026 carry local time and no Z; they
    are not renamed."""
    return f"{case}-{(when or datetime.now(timezone.utc)):%Y%m%d-%H%M%S}Z"


from ..space import analysis_space_needed  # noqa: E402 - the one estimate, shared with the command line


@dataclass
class OutputCheck:
    ok: bool
    run_dir: Path | None
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    free_bytes: int | None = None
    needed_bytes: int = 0
    will_create: bool = False        # the output folder does not exist yet; Start creates it, new and empty


def nearest_existing_folder(folder: Path) -> Path | None:
    """The closest folder that already exists above a path that does not, or None when there is none
    or something in the way is a file."""
    for candidate in folder.parents:
        if candidate.exists():
            return candidate if candidate.is_dir() else None
    return None


def _writable(folder: Path) -> str | None:
    try:
        handle, name = tempfile.mkstemp(prefix=".uf-write-check-", dir=folder)
        os.close(handle)
        os.remove(name)
    except OSError as error:
        return f"the output folder cannot be written to ({error.strerror or error})"
    return None


def check_output(folder: str | os.PathLike, case: str, needed_bytes: int,
                 when: datetime | None = None, disk_usage=shutil.disk_usage) -> OutputCheck:
    """Check the output folder and choose a new run folder inside it (nothing is created yet)."""
    errors: list[str] = []
    notes: list[str] = []
    problem = check_case(case)
    if problem:
        errors.append(f"Case reference: {problem}.")
    text = os.fspath(folder).strip() if folder is not None else ""
    if not text:
        errors.append("Choose an output folder.")
        return OutputCheck(False, None, errors, notes, None, needed_bytes)
    base = Path(text)
    will_create = not base.exists()
    anchor = base
    if will_create:
        anchor = nearest_existing_folder(base)
        if anchor is None:
            errors.append("The output folder does not exist and cannot be created here.")
            return OutputCheck(False, None, errors, notes, None, needed_bytes)
        notes.append("The output folder does not exist. It will be created, new and empty, when you press Start; "
                     "nothing is overwritten.")
    elif not base.is_dir():
        errors.append("The output location is a file, not a folder.")
        return OutputCheck(False, None, errors, notes, None, needed_bytes)
    unwritable = _writable(anchor)
    if unwritable:
        errors.append(unwritable[0].upper() + unwritable[1:] + ".")
    free = None
    try:
        free = disk_usage(anchor).free
    except OSError as error:
        notes.append(f"Free space could not be read ({error.strerror or error}).")
    if free is not None and free < needed_bytes:
        errors.append(f"Not enough free space: {free / MIB:,.0f} MiB free, about {needed_bytes / MIB:,.0f} MiB needed.")
    run_dir = None
    if not problem:
        name = run_folder_name(case, when)
        run_dir = base / name
        number = 2
        while run_dir.exists():
            run_dir = base / f"{name}-{number}"
            number += 1
    return OutputCheck(not errors, run_dir, errors, notes, free, needed_bytes, will_create)


def make_run_folder(run_dir: Path) -> Path:
    """Create the run folder, and the output folder above it if the preflight said it would be created.
    A run folder that already exists is never reused."""
    run_dir.mkdir(parents=True, exist_ok=False)
    (run_dir / "logs").mkdir()
    return run_dir


# --- steps -----------------------------------------------------------------

@dataclass
class Step:
    key: str
    title: str
    argv: list[str]                  # arguments after the program name; empty for a check made by the window
    out: Path | None = None          # the file or folder this step writes
    kind: str = "command"            # "command", "capture" or "verify"
    needs: str | None = None         # run only if this step completed
    kernel: bool = False             # may refuse a kernel it has not been checked against
    writes_values: bool = False      # writes values recovered from the image
    save_stdout: bool = False        # the step has no --out, so the window saves what it prints to ``out``
    always: bool = False             # runs even when an earlier step did not complete (the run report)
    optional: bool = False           # if it does not complete, the later steps still run (phone storage)
    parallel: bool = False           # runs in the background alongside later steps until a step needs it
    status: str = WAITING
    exit_code: int | None = None
    detail: str = ""
    seconds: float | None = None
    warnings: list[str] = field(default_factory=list)

    def record(self) -> dict:
        return {
            "key": self.key, "title": self.title, "kind": self.kind,
            "argv": list(self.argv), "out": str(self.out) if self.out else None,
            "status": self.status, "exit_code": self.exit_code, "detail": self.detail,
            "seconds": None if self.seconds is None else round(self.seconds, 3),
            "warnings": list(self.warnings), "writes_values": self.writes_values,
        }


@dataclass
class Choices:
    sms: bool = True          # the SMS step (writes decoded message text)
    wifi: bool = True         # the Wi-Fi step (writes network names and access-point addresses)
    keyboard: bool = True     # the keyboard and login step (writes typed words, passwords, PINs; candidates)
    location: bool = True     # the location step (writes position candidates)
    search: bool = True      # the search step (writes search and video-address candidates)
    camera: bool = True     # the camera step (writes photo and video path candidates)
    appdb: bool = True      # the app database step (writes decoded SQLite rows)
    messaging: bool = True  # the messaging step (writes WhatsApp, WeChat, Messenger, Telegram and Snapchat markers)
    email: bool = True      # the email step (writes email addresses, header lines and email app markers)
    bluetooth: bool = True  # the Bluetooth step (writes bonded device addresses, names and adapter status)
    cell: bool = True       # the cell-tower step (writes LTE/NR/GSM/WCDMA cell identity records)
    java: bool = True       # the Java objects step (writes clip, notification, keyboard-copy and field records)
    scan: bool = False        # the optional pattern search
    sensitive: bool = False   # write recovered values and paths in survey and ram-map
    lenient: bool = False     # read a truncated or damaged image
    fmt: str = "auto"
    base: int = 0
    partial: bool = False     # analysing an incomplete capture, by explicit choice
    known_message: str = ""   # examiner's known test message, compared in the run report only
    known_values: str = ""    # values planted on the phone, separated by ";", checked in the run report only
    emulator: bool = False    # an emulator capture: results that look like PC data are hidden (hostguard.py)
    clean_kernel: str = ""    # the same build's clean kernel (vmlinux, Image or boot.img) for ram-map --clean-kernel
    indicators: str = ""      # an indicator file (STIX 2.1 or plain list) for ram-map --indicators

    def record(self) -> dict:
        return {"sms": self.sms, "wifi": self.wifi, "keyboard": self.keyboard, "location": self.location, "search": self.search, "camera": self.camera, "appdb": self.appdb, "messaging": self.messaging, "email": self.email, "bluetooth": self.bluetooth, "cell": self.cell, "java": self.java, "scan": self.scan, "sensitive_values": self.sensitive,
                "lenient": self.lenient, "format": self.fmt, "base": self.base,
                "partial_capture_analysis": self.partial, "known_message_given": bool(self.known_message),
                "known_values_given": len(split_values(self.known_values)), "emulator_capture": self.emulator,
                "clean_kernel": Path(self.clean_kernel).name if self.clean_kernel else "",
                "indicator_file": Path(self.indicators).name if self.indicators else ""}


def kernel_input_problems(choices: Choices) -> list[str]:
    """Problems with the optional clean kernel and indicator file, before a run starts."""
    problems = []
    for label, path in (("The clean kernel", choices.clean_kernel), ("The indicator file", choices.indicators)):
        if path and not Path(path).is_file():
            problems.append(f"{label} {path} does not exist or is not a file.")
    return problems


@dataclass
class Plan:
    route: str                 # "image" or "device"
    case: str
    run_dir: Path
    image: Path
    choices: Choices
    steps: list[Step]
    device: dict | None = None
    record_name: str = "gui-run.json"

    def step(self, key: str) -> Step:
        for item in self.steps:
            if item.key == key:
                return item
        raise KeyError(key)


# How each step starts its Python (from 1.0.2). "python -m" puts the current folder first on the import
# path, so a window started inside a source checkout ran that checkout's package under the installed
# version's name (found in the live Pixel 6a test of 30 November 2026). The step now drops that entry
# before importing anything; PYTHONPATH, set by the window to its own package folder, still applies.
CHILD_BOOT = ("import sys; sys.path[:] = [p for p in sys.path if p not in ('', '.')]; import runpy; "
              "runpy.run_module('unbreakableforensics.gui.child', run_name='__main__', alter_sys=True)")


def command_text(argv: list[str]) -> str:
    """How a step's command is written in the processing log: the module and its arguments, not the start-up code."""
    import subprocess

    return "unbreakableforensics.gui.child " + subprocess.list2cmdline([str(a) for a in argv])


def child_command(argv: list[str]) -> list[str]:
    """The child process for one step: no shell, the same Python, unbuffered output, and an import path
    without the current folder."""
    return [sys.executable, "-u", "-c", CHILD_BOOT, *argv]


def _image_args(image: Path, choices: Choices) -> list[str]:
    args = [str(image)]
    if choices.fmt != "auto":
        args += ["--format", choices.fmt]
    if choices.base:
        args += ["--base", hex(choices.base)]
    if choices.lenient:
        args.append("--lenient")
    return args


def analysis_steps(image: Path, run_dir: Path, case: str, choices: Choices, first_number: int = 1,
                   profile_inputs: tuple[Path, Path] | None = None) -> list[Step]:
    """The analysis pipeline, in order, each step writing to its own numbered folder.

    ``profile_inputs`` is ``(kallsyms, btf_symb)`` saved with the capture; when
    given, the profile and RAM map read them (and check them against the image).
    """
    number = [first_number]

    def folder(name: str) -> Path:
        path = run_dir / f"{number[0]:02d}-{name}"
        number[0] += 1
        return path

    common = _image_args(image, choices)
    steps = [
        Step("info", "Hash and read the image", ["info", *common, "--hash"], folder("info") / "info.txt",
             save_stdout=True),
        Step("quality", "Bit-rot sample", ["quality", *common], None),
    ]
    quality_dir = folder("quality")
    steps[1].argv += ["--json", str(quality_dir / "quality.json")]
    steps[1].out = quality_dir / "quality.json"
    survey_dir = folder("survey")
    survey = ["survey", *common, "--out", str(survey_dir), "--case", case]
    if choices.sensitive:
        survey.append("--show-values")
    steps.append(Step("survey", "Whole-image survey", survey, survey_dir, writes_values=choices.sensitive))
    if choices.sms:
        sms_dir = folder("sms")
        steps.append(Step("sms", "SMS-DELIVER candidates", ["sms", *common, "--out", str(sms_dir), "--case", case],
                          sms_dir, writes_values=True))
    if choices.wifi:
        wifi_dir = folder("wifi")
        steps.append(Step("wifi", "Wi-Fi network candidates", ["wifi", *common, "--out", str(wifi_dir), "--case", case],
                          wifi_dir, writes_values=True))
    if choices.keyboard:
        kb_dir = folder("keyboard")
        steps.append(Step("keyboard", "Keyboard and login candidates", ["keyboard", *common, "--out", str(kb_dir), "--case", case],
                          kb_dir, writes_values=True))
    if choices.location:
        loc_dir = folder("location")
        steps.append(Step("location", "Location candidates", ["location", *common, "--out", str(loc_dir), "--case", case],
                          loc_dir, writes_values=True))
    if choices.search:
        search_dir = folder("search")
        steps.append(Step("search", "Search candidates", ["search", *common, "--out", str(search_dir), "--case", case],
                          search_dir, writes_values=True))
    if choices.camera:
        cam_dir = folder("camera")
        steps.append(Step("camera", "Camera and image candidates", ["camera", *common, "--out", str(cam_dir), "--case", case],
                          cam_dir, writes_values=True))
        pic_dir = cam_dir / "pictures"
        steps.append(Step("pictures", "Pictures carved from memory (JPEG and PNG)",
                          ["carve", *common, "--out", str(pic_dir), "--no-partial", "--max-files", "2000"],
                          pic_dir, writes_values=True))
    if choices.appdb:
        appdb_dir = folder("appdb")
        steps.append(Step("appdb", "App database rows", ["appdb", *common, "--out", str(appdb_dir), "--case", case],
                          appdb_dir, writes_values=True))
    if choices.messaging:
        msg_dir = folder("messaging")
        steps.append(Step("messaging", "Messaging app markers", ["messaging", *common, "--out", str(msg_dir), "--case", case],
                          msg_dir, writes_values=True))
    if choices.email:
        email_dir = folder("email")
        steps.append(Step("email", "Email candidates", ["email", *common, "--out", str(email_dir), "--case", case],
                          email_dir, writes_values=True))
    if choices.bluetooth:
        bt_dir = folder("bluetooth")
        steps.append(Step("bluetooth", "Bluetooth candidates", ["bluetooth", *common, "--out", str(bt_dir), "--case", case],
                          bt_dir, writes_values=True))
    if choices.cell:
        cell_dir = folder("cell")
        steps.append(Step("cell", "Cell-tower candidates", ["cell", *common, "--out", str(cell_dir), "--case", case],
                          cell_dir, writes_values=True))
    scan_dir = None
    if choices.scan:
        scan_dir = folder("scan")
        steps.append(Step("scan", "Pattern search (built-in patterns)",
                          ["scan", *common, "--out", str(scan_dir), "--case", case], scan_dir, writes_values=True))
    inputs = ["--kallsyms", str(profile_inputs[0]), "--btf", str(profile_inputs[1])] if profile_inputs else []
    profile_dir = folder("profile")
    steps.append(Step("profile", "Kernel profile", ["profile", *common, "--out", str(profile_dir), *inputs],
                      profile_dir, kernel=True))
    ram_dir = folder("ram-map")
    ram = ["ram-map", *common, "--out", str(ram_dir), "--case", case, *inputs]
    if scan_dir is not None:
        ram += ["--hits", str(scan_dir / "hits.csv")]
    if choices.sensitive:
        ram += ["--show-values", "--show-paths"]
    if choices.clean_kernel:
        ram += ["--clean-kernel", str(choices.clean_kernel)]
    if choices.indicators:
        ram += ["--indicators", str(choices.indicators)]
    steps.append(Step("ram-map", "Page-by-page RAM map", ram, ram_dir, needs="profile", kernel=True,
                      writes_values=choices.sensitive))
    if choices.java:
        java_dir = folder("java")
        steps.append(Step("java", "Java objects: clipboard, notifications, keyboard copies and fields",
                          ["java-objects", *common, "--out", str(java_dir), "--case", case, *inputs], java_dir,
                          needs="profile", kernel=True, writes_values=True))
    report_dir = folder("report")
    report = ["report", str(run_dir), "--out", str(report_dir)]
    if choices.known_message:
        report += ["--known-message", choices.known_message]
    for value in split_values(choices.known_values):
        report += ["--known-value", value]
    steps.append(Step("report", "Run report (HTML)", report, report_dir, writes_values=choices.sms or choices.wifi or choices.keyboard or choices.location or choices.search or choices.camera or choices.appdb or choices.messaging or choices.email or choices.bluetooth or choices.cell or choices.java,
                      always=True))
    return steps


def build_image_plan(image: str | os.PathLike, run_dir: Path, case: str, choices: Choices) -> Plan:
    image = Path(image)
    return Plan("image", case, Path(run_dir), image, choices, analysis_steps(image, Path(run_dir), case, choices))


def disclosures(choices: Choices) -> list[str]:
    """What the chosen steps write that holds values recovered from the image, said before they run."""
    lines = []
    if choices.emulator:
        from ..hostguard import NOTICE
        lines.append(NOTICE + " The finders' own files in the run folder still hold every result; the run "
                     "report, the viewer bundle and this window show only how many were hidden.")
    if choices.sms:
        lines.append("SMS step: sms_candidates.csv and sms_candidates.json hold the decoded message text, "
                     "originating addresses and service-centre numbers; the live log also shows the first "
                     "candidates' text. The backend has no setting that withholds them. The run report "
                     "(run-report.html) also shows the decoded text, addresses and PDUs.")
    if choices.messaging:
        lines.append("Messaging step: messaging_candidates.csv and messaging_candidates.json hold markers that name "
                     "the messaging apps (WhatsApp, WeChat, Facebook Messenger, Telegram and Snapchat): addresses, "
                     "identifiers, file names and package names. These are candidates, not proof a message was sent, "
                     "received or read. The run report shows them in full.")
    if choices.email:
        lines.append("Email step: email_candidates.csv and email_candidates.json hold email addresses, email header "
                     "lines (From, To, Cc and Subject) and email app package names found in memory. These are "
                     "candidates, not proof an email was sent, received or read. The run report shows them "
                     "in full.")
    if choices.bluetooth:
        lines.append("Bluetooth step: bluetooth_candidates.csv and bluetooth_candidates.json hold bonded-device "
                     "addresses, device names and adapter status lines found in memory. Link keys are never read. "
                     "These are candidates, not proof of when the phone paired or connected. The run report "
                     "shows them in full.")
    if choices.cell:
        lines.append("Cell-tower step: cell_candidates.csv and cell_candidates.json hold LTE, NR, GSM and WCDMA "
                     "cell identity records (MCC, MNC, TAC/LAC, cell ID and operator name) found in memory. These "
                     "place the phone within a cell's coverage area at some time, not at a point or confirmed time. "
                     "The run report shows them in full.")
    if choices.appdb:
        lines.append("App database step: appdb_candidates.csv and appdb_candidates.json hold rows decoded from "
                     "SQLite database pages in memory, from any app (messaging apps keep their chats in these "
                     "databases). Rows of Android's own SMS table are marked sent or received from its type column and shown by thread in the report. These are candidates, not proof a message was sent, received or read, or by whom "
                     "or when. The run report shows them in full.")
    if choices.camera:
        lines.append("Camera step: camera_candidates.csv and camera_candidates.json hold photo and video file "
                     "paths and EXIF dates found in camera layouts, and its pictures folder holds the structure-complete JPEG and PNG "
                     "pictures carved from memory (carve.json and the carved folder). These are candidates, not proof "
                     "a photo was taken, viewed or sent, or when. The run report shows them in full, with the "
                     "pictures as thumbnails.")
    if choices.search:
        lines.append("Search step: search_candidates.csv and search_candidates.json hold searches and video "
                     "addresses found in Google and YouTube addresses and labelled query fields. These are "
                     "candidates, not proof of who searched, or when. The run report shows them "
                     "in full.")
    if choices.location:
        lines.append("Location step: location_candidates.csv and location_candidates.json hold positions (latitude "
                     "and longitude) found in NMEA GPS sentences, Android Location records and labelled or JSON "
                     "pairs. These are candidates, not proof the phone was at a place, or of when. The run "
                     "report shows them in full.")
    if choices.keyboard:
        lines.append("Keyboard and login step: keyboard_candidates.csv and keyboard_candidates.json hold typed "
                     "words, suggested words, clipboard text, learned words, key presses, and any password, PIN, "
                     "token or user-name field text found in the known layouts. These are candidates, not confirmed "
                     "values. The run report shows them in full, clipboard text and passwords included.")
    if choices.java:
        lines.append("Java objects step: java_candidates.csv and java_candidates.json hold clipboard records (the "
                     "clip's text, HTML text and set time), notification records (title, text, package and times), "
                     "the keyboard's text copies grouped into sequences, and the target fields the keyboard was "
                     "given (package, hint and password flag), read from the Java objects in each app's memory. "
                     "These are records, not proof of a copy, a paste, a message or a login. The run report shows "
                     "them in full, clipboard text included.")
    if choices.wifi:
        lines.append("Wi-Fi step: wifi_candidates.csv and wifi_candidates.json hold network names, access-point "
                     "addresses (BSSIDs) and, where a Wi-Fi status record holds them, the phone's Wi-Fi MAC and IP "
                     "address. Passwords and keys are never read. The run report shows the names and addresses "
                     "in full.")
    if any((choices.sms, choices.wifi, choices.keyboard, choices.location, choices.search, choices.camera,
            choices.appdb, choices.messaging, choices.email, choices.bluetooth, choices.cell, choices.java)):
        from ..runreport import FULL_REPORT_NOTE
        lines.append("Run report: there is one report, run-report.html, shown in full. " + FULL_REPORT_NOTE)
    if choices.scan:
        lines.append("Pattern search: report.md, hits.csv and the case log hold the values it finds "
                     "(for example email addresses, URLs and phone numbers).")
        lines.append("RAM map with search hits: hits-located.csv keeps the addresses of the hits but not their values.")
    if choices.sensitive:
        lines.append("Sensitive option: the survey report shows example values for each pattern and the RAM map "
                     "shows file paths and recovered values.")
    if not lines:
        lines.append("No step chosen here writes values recovered from the image. Counts, page classes and "
                     "kernel structures are still written.")
    return lines


# --- reading a step's output -----------------------------------------------

def parse_progress(line: str) -> tuple[str, float, int] | None:
    """Return (label, percent, MiB) for a progress line printed by the backend, else None."""
    match = PROGRESS_RE.match(line.strip())
    if not match:
        return None
    return match["label"], float(match["percent"]), int(match["mib"].replace(",", ""))


def classify(step: Step, exit_code: int | None, stdout: list[str], stderr: list[str], cancelled: bool) -> tuple[str, str, list[str]]:
    """Turn a step's exit status and messages into (status, reason, warnings), in the backend's words."""
    lines = stdout + stderr
    warnings = [line.strip()[len("warning:"):].strip() for line in lines if line.strip().lower().startswith("warning:")]
    warnings += [line.strip() for line in stdout if "DOES NOT MATCH" in line]
    errors = [line.strip() for line in stderr if line.strip().startswith("error:")]
    last_error = errors[-1][len("error:"):].strip() if errors else ""
    if cancelled or exit_code == EXIT_INTERRUPTED:
        return STEP_CANCELLED, "cancelled before the step finished", warnings
    if exit_code is None:
        return STEP_FAILED, "the step did not report an exit status", warnings
    if exit_code == EXIT_OK:
        return (DONE_WARNINGS if warnings else DONE), "", warnings
    if step.kernel and exit_code == EXIT_FAIL and any(KERNEL_REFUSAL in line for line in stderr):
        reason = last_error or "the kernel was not recognised"
        refusal = next(line.strip() for line in stderr if KERNEL_REFUSAL in line)
        return NOT_AVAILABLE, f"not available for this kernel: {reason}. {refusal}", warnings
    if exit_code == EXIT_HASH_CHANGED:
        return STEP_FAILED, "the image's hash changed while the step was reading it; the run was stopped", warnings
    if exit_code == EXIT_USAGE:
        return STEP_FAILED, last_error or "the step refused its input (exit status 2)", warnings
    tail = next((line.strip() for line in reversed(stderr) if line.strip()), "")
    reason = last_error or (f"unexpected error: {tail}" if tail else f"exit status {exit_code}")
    return STEP_FAILED, reason, warnings


REPORT_KEY = "report"


def final_state(steps: list[Step], cancelled: bool) -> str:
    """The run's state from its extraction steps; a run report that did not complete only adds a warning."""
    report = [step for step in steps if step.key == REPORT_KEY]
    steps = [step for step in steps if step.key != REPORT_KEY]
    state = _extraction_state(steps, cancelled)
    if state == COMPLETED and report and report[0].status not in GOOD_STEP:
        return COMPLETED_WARNINGS
    return state


def _extraction_state(steps: list[Step], cancelled: bool) -> str:
    if cancelled or any(step.status == STEP_CANCELLED for step in steps):
        return CANCELLED
    if any(step.status in (STEP_FAILED, PARTIAL) for step in steps):
        return FAILED
    if any(step.status == DONE_WARNINGS for step in steps):
        return COMPLETED_WARNINGS
    return COMPLETED


ACQUISITION_KEYS = ("capture", "verify")


def _stage_state(steps: list[Step], cancelled: bool) -> str:
    steps = [step for step in steps if step.key != REPORT_KEY]
    if all(step.status in (NOT_RUN, WAITING) for step in steps):
        return NOT_RUN
    return final_state(steps, cancelled and any(step.status in (STEP_CANCELLED, NOT_RUN) for step in steps))


def stage_states(plan: Plan, cancelled: bool = False) -> dict:
    """The capture and the processing judged separately, so a failed analysis step never marks a capture failed.

    Only the device route has an acquisition stage. A processing run of an
    earlier capture records where that capture's own record is.
    """
    if plan.route.startswith("device") and plan.record_name == "gui-run.json":
        acquisition = [step for step in plan.steps if step.key in ACQUISITION_KEYS]
        processing = [step for step in plan.steps if step.key not in ACQUISITION_KEYS]
        return {"acquisition": _stage_state(acquisition, cancelled) if acquisition else None,
                "processing": _stage_state(processing, cancelled) if processing else "not chosen (capture only)"}
    if plan.route == "case":
        return {"acquisition": "earlier capture; its own record is gui-run.json in the case folder",
                "processing": _stage_state(plan.steps, cancelled)}
    return {"acquisition": None, "processing": _stage_state(plan.steps, cancelled)}


def report_state(plan: Plan) -> str | None:
    """The run report's own status, kept apart from the extraction steps'."""
    step = next((step for step in plan.steps if step.key == REPORT_KEY), None)
    return None if step is None else step.status


def stage_line(plan: Plan, cancelled: bool = False) -> str:
    """One line for the window: the capture's result first, then the processing's."""
    states = stage_states(plan, cancelled)
    acquisition = states["acquisition"]
    if plan.route.startswith("device") and plan.record_name == "gui-run.json" and acquisition:
        return f"Capture: {acquisition}. Processing: {states['processing']}."
    return ""


def open_path(path: str | os.PathLike) -> None:
    """Open a report or folder with the system's own viewer (never inside the window)."""
    import subprocess

    target = os.fspath(path)
    if sys.platform.startswith("win"):
        os.startfile(target)  # noqa: S606 - a local file chosen by the window, not a recovered value
    elif sys.platform == "darwin":
        subprocess.Popen(["open", target])
    else:
        subprocess.Popen(["xdg-open", target], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
