"""The capture route: the steps, the check of what arrived, and what may be left on the device.

The capture itself is the existing ``acquire lemon`` command, run as a child
process like every other step. This module adds no acquisition method. After
the command finishes, :func:`verify_capture` checks its record and the image
before anything is analysed: a file existing is not proof that the capture
worked. A capture that fails these checks is marked incomplete; it is analysed
only if the examiner then chooses lenient analysis, and that choice is recorded.
"""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from ..collect.acquire import DEVICE_DIR, IMAGE_NAME, partial_reasons_of
from ..collect.acquire import device_changes as acquire_changes
from ..integrity import hash_file
from ..lime import LimeFormatError, MemoryImage
from . import core
from .. import jsonfile

STEP_LINE = re.compile(r"^\[[0-9T:\-.+Z]+\] (?P<name>[a-z_\-]+)$")
INCOMPLETE_NOTE = "INCOMPLETE.txt"


def capture_space_needed(mem_total_bytes: int | None) -> int | None:
    """Room for the image (MemTotal plus a quarter, since System RAM is larger than MemTotal) and the analysis."""
    if not mem_total_bytes:
        return None
    image = mem_total_bytes + mem_total_bytes // 4
    return image + core.analysis_space_needed(image)


def device_changes(mode: str, profile_inputs: bool, phone_storage: bool = False, measure: bool = False,
                   second_pass: bool = False) -> list[str]:
    """What the backend and this window do to the device, in order, said before Start: the command's own list
    (collect/acquire.py, which ``acquire lemon`` also prints) and what the window adds."""
    changes = acquire_changes(mode, profile_inputs, measure, second_pass)
    changes.append("after the capture this window reads kptr_restrict once more, to show whether it was restored")
    if phone_storage:
        changes.append("once the RAM capture passes its check, lists which of the phone profile's app files exist "
                       "and streams a tar of them to this PC as root (read only; nothing is written on the phone) "
                       "while RAM analysis runs in parallel, then builds the combined report once both finish")
    return changes


def build_capture_plan(device: dict, binary: str, run_dir: Path, case: str, choices: core.Choices,
                       mode: str = "network", profile_inputs: bool = False, adb_path: str | None = None,
                       capture_only: bool = False, phone_storage: bool = False, measure: bool = False,
                       second_pass: bool = False, examiner: str = "", exhibit: str = "") -> core.Plan:
    """The capture, its check and (unless ``capture_only``) the analysis of the image.

    ``measure`` passes ``--measure`` to ``acquire lemon`` (the measuring layer: the acquisition log
    and the memory counters) and ``second_pass`` also ``--second-pass``, exactly as the command line does; the
    second pass implies the measuring layer.

    With ``capture_only`` the run ends once the capture has passed its check;
    the folder is then processed later with the window's "Earlier capture"
    source, which writes into a new ``processing-...`` folder beside it.
    """
    serial = device["serial"]
    capture_dir = Path(run_dir) / "01-capture"
    argv = ["acquire", "lemon", "--serial", serial, "--binary", str(binary), "--out", str(capture_dir),
            "--mode", mode]
    if adb_path:
        argv += ["--adb", adb_path]
    if profile_inputs:
        argv.append("--profile-inputs")
    measure = measure or second_pass
    if measure:
        argv.append("--measure")
    if second_pass:
        argv.append("--second-pass")
    # The examiner's own identifiers go into acquisition.json and the capture's case log, as on the command line.
    for flag, value in (("--case", case), ("--examiner", examiner), ("--exhibit", exhibit)):
        if value:
            argv += [flag, value]
    capture = core.Step("capture", f"Capture with LEMON ({mode} mode)", argv, capture_dir, kind="capture")
    verify = core.Step("verify", "Check the capture", [], capture_dir, kind="verify", needs="capture")
    image = capture_dir / IMAGE_NAME
    inputs = (capture_dir / "kallsyms", capture_dir / "btf_symb") if profile_inputs else None
    analysis = [] if capture_only else core.analysis_steps(image, Path(run_dir), case, choices, first_number=3,
                                                           profile_inputs=inputs)
    phone = []
    if phone_storage:
        phone_dir = Path(run_dir) / "02-phone"
        phone_argv = ["phone-capture", "--serial", serial, "--out", str(phone_dir)]
        if adb_path:
            phone_argv += ["--adb", adb_path]
        phone.append(core.Step("phone", "Collect phone storage (app files, after Kai's reiko_acquisition)",
                               phone_argv, phone_dir, needs="verify", optional=True, parallel=not capture_only,
                               writes_values=True))
        if not capture_only:
            combined = Path(run_dir) / time.strftime("combined-%Y%m%d-%H%M%S")
            analysis.append(core.Step("combine", "Combined RAM and storage report",
                                      ["combine", str(run_dir), str(phone_dir / "02-processing"), "--out", str(combined)],
                                      combined, needs="phone", optional=True, writes_values=True))
    record = dict(device)
    record.update(mode=mode, binary=str(binary), profile_inputs=profile_inputs, adb_path=adb_path or "",
                  capture_only=capture_only, phone_storage=phone_storage, measure=measure, second_pass=second_pass,
                  examiner=examiner, exhibit=exhibit)
    return core.Plan("device", case, Path(run_dir), image, choices, [capture, verify, *phone, *analysis],
                     device=record)


def build_partial_plan(plan: core.Plan, choices: core.Choices) -> core.Plan:
    """Analysis of an incomplete capture, only by explicit choice: lenient reading, recorded."""
    chosen = core.Choices(sms=choices.sms, wifi=choices.wifi, scan=choices.scan, sensitive=choices.sensitive, lenient=True,
                          known_message=choices.known_message,
                          partial=True)
    inputs = None
    if plan.device and plan.device.get("profile_inputs"):
        folder = Path(plan.image).parent
        if (folder / "kallsyms").is_file() and (folder / "btf_symb").is_file():
            inputs = (folder / "kallsyms", folder / "btf_symb")
    steps = core.analysis_steps(plan.image, plan.run_dir, plan.case, chosen, first_number=3, profile_inputs=inputs)
    return core.Plan("device (incomplete capture)", plan.case, plan.run_dir, plan.image, chosen, steps,
                     device=plan.device, record_name="gui-run-partial-analysis.json")


def steps_seen(lines: list[str]) -> list[str]:
    """The backend's acquisition steps, from the lines it printed ("[utc] name")."""
    names = []
    for line in lines:
        match = STEP_LINE.match(line.strip())
        if match:
            names.append(match["name"])
    return names


def cleanup_left(lines: list[str], status: str, mode: str = "network") -> list[str]:
    """What may still be on or changed on the device after a capture that did not finish normally.

    Only what the backend printed is used. "Sent" is not "confirmed": the
    backend's cleanup commands do not check their own result.
    """
    if status in core.GOOD_STEP:
        return []
    names = set(steps_seen(lines))
    if "binary-pushed" not in names:
        return ["No change to the device was recorded before the capture stopped (the LEMON binary had not been "
                "copied)."]
    items = []
    if "binary-removed" in names:
        items.append(f"A command to remove {DEVICE_DIR}/lemon was sent; this window did not confirm that it was "
                     "removed.")
    else:
        items.append(f"The LEMON binary may still be on the device at {DEVICE_DIR}/lemon (its removal was not "
                     "recorded).")
    if "kptr_restrict-set" in names:
        if "kptr_restrict-restored" in names:
            items.append("A command to restore kptr_restrict was sent; its value was not read back.")
        else:
            items.append("kptr_restrict may still be 0 on the device: it was set to 0 and the restore was not "
                         "recorded.")
    if "lemon-finished" not in names:
        items.append("LEMON may still be running on the device; this window cannot confirm that it stopped.")
    if mode == "disk" and "device-image-removed" not in names:
        items.append(f"In disk mode the image may still be on the device at {DEVICE_DIR}/{IMAGE_NAME}.")
    return items


def _incomplete(folder: Path, reasons: list[str]) -> None:
    lines = ["This capture did not pass the window's checks, so it was not analysed automatically.", ""]
    lines += [f"- {reason}" for reason in reasons]
    lines += ["", "The files here were kept as they arrived. Analysing them needs an explicit choice of lenient "
                  "reading in the window, which is recorded in gui-run-partial-analysis.json."]
    try:
        (folder / INCOMPLETE_NOTE).write_text("\n".join(lines) + "\n", encoding="utf-8")
    except OSError:
        pass


def verify_capture(step: core.Step, plan: core.Plan, progress, log, read_kptr=None):
    """Check the capture's record and image. Returns (status, detail, warnings) for the job."""
    folder = Path(step.out)
    image = folder / IMAGE_NAME
    warnings: list[str] = []
    notes: list[str] = []
    try:
        record = jsonfile.loads((folder / "acquisition.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        reason = f"there is no readable acquisition.json ({error}), so the capture did not finish"
        _incomplete(folder, [reason])
        return core.PARTIAL, reason, warnings
    info = record.get("image") or {}
    if not info.get("sha256") or not image.is_file():
        reason = "acquisition.json does not describe a saved image"
        _incomplete(folder, [reason])
        return core.PARTIAL, reason, warnings
    size = image.stat().st_size
    if size != info.get("bytes"):
        reason = f"the image is {size:,} bytes but acquisition.json records {info.get('bytes')}"
        _incomplete(folder, [reason])
        return core.PARTIAL, reason, warnings
    log("gui", "checking the capture: hashing the image")
    digest = hash_file(image, ("sha256",), progress)["sha256"]
    if digest != info["sha256"]:
        return core.STEP_FAILED, ("the image's SHA-256 does not match the one in acquisition.json; the file changed "
                                  "after the capture"), warnings
    notes.append("SHA-256 matches acquisition.json")
    reasons = []
    try:
        strict = MemoryImage(image, strict=True)
        notes.append(f"strict LiME check passed ({len(strict.ranges)} ranges)")
    except (LimeFormatError, ValueError) as error:
        reasons.append(f"the image does not pass the strict LiME check: {error}")
    coverage = record.get("coverage")
    if not coverage or coverage.get("coverage") is None:
        warnings.append("System RAM coverage could not be worked out (no System RAM ranges were read from /proc/iomem)")
    else:
        share = coverage["coverage"]
        text = (f"System RAM coverage {coverage['covered_bytes']:,} of {coverage['expected_bytes']:,} bytes "
                f"({share})")
        if share >= 1.0:
            notes.append(text)
    lime_warnings = (record.get("lime") or {}).get("warnings") or []
    warnings += [f"LiME: {text}" for text in lime_warnings]
    warnings += list(record.get("warnings") or [])
    steps = {entry.get("step"): entry for entry in record.get("steps") or []}
    # The same rule as `acquire` on the command line: coverage under 1.0, a collector that exited with an
    # error (it may have stopped early even when the image hashes and parses), and the record's own reasons.
    reasons += partial_reasons_of(record)
    original =(steps.get("kptr_restrict-read") or {}).get("value")
    if "kptr_restrict-set" in steps:
        notes.append(f"kptr_restrict was {original} and was set to 0 for the capture; a restore command was sent")
    elif original is not None:
        notes.append(f"kptr_restrict was {original} and was not changed")
    if "kptr_restrict-checked" in steps:
        notes.append(f"kptr_restrict read back by the backend as {steps['kptr_restrict-checked'].get('value')}")
    if read_kptr is not None and original is not None:
        now = read_kptr()
        log("gui", f"kptr_restrict read back by the window: {now if now is not None else 'not readable'}")
        if now is None:
            warnings.append("kptr_restrict could not be read back after the capture")
        elif str(now).strip() != str(original).strip():
            warnings.append(f"kptr_restrict is {now} now; it was {original} before the capture")
        else:
            notes.append(f"kptr_restrict read back by the window as {now}, its value before the capture")
    if reasons:
        _incomplete(folder, reasons)
        return core.PARTIAL, "; ".join(reasons), warnings
    return (core.DONE_WARNINGS if warnings else core.DONE), "; ".join(notes), warnings
