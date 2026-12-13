"""Processing an earlier capture again, without capturing again.

A capture run folder made by the window holds ``01-capture`` (the image,
``acquisition.json`` and, when chosen, the kernel profile inputs) and the run
record ``gui-run.json``. This module checks such a folder and builds a plan
that analyses its image into a new folder ``processing-<YYYYMMDD-HHMMSS>``
inside it, with its own record (``gui-processing.json``), log and step logs.

Rules kept here, so the tests can hold them:

- nothing in ``01-capture`` and no earlier record is written, renamed or
  removed; the image is only opened for reading;
- before any analysis the image is checked against the SHA-256 in
  ``acquisition.json`` (and against ``memory.lime.sha256`` when it is there);
  a mismatch stops the run;
- a capture that does not pass the strict LiME check is not analysed here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from ..collect.acquire import IMAGE_NAME
from ..integrity import hash_file
from ..lime import LimeFormatError, MemoryImage
from . import core
from .. import jsonfile

CAPTURE_DIR = "01-capture"
RECORD_NAME = "gui-processing.json"
PROFILE_INPUTS = ("kallsyms", "btf_symb")


@dataclass
class CaseCheck:
    folder: Path
    ok: bool
    case: str = ""
    image: Path | None = None
    image_bytes: int | None = None
    sha256: str | None = None
    sidecar_sha256: str | None = None
    profile_inputs: list[str] = field(default_factory=list)
    earlier: list[str] = field(default_factory=list)
    error: str | None = None

    def summary(self) -> str:
        if not self.ok:
            return f"Cannot process this folder: {self.error}"
        lines = [f"Case: {self.case}",
                 f"Capture: {CAPTURE_DIR}/{IMAGE_NAME}, {self.image_bytes:,} bytes",
                 f"SHA-256 in acquisition.json: {self.sha256}"]
        if self.sidecar_sha256:
            lines.append("memory.lime.sha256: " + ("matches acquisition.json" if self.sidecar_sha256 == self.sha256
                                                   else "DOES NOT MATCH acquisition.json"))
        lines.append("Kernel profile inputs saved with the capture: "
                     + (", ".join(self.profile_inputs) if self.profile_inputs else "none"))
        if self.earlier:
            lines.append(f"Earlier processing runs in this folder: {len(self.earlier)} (kept as they are)")
        lines.append("The image is hashed again before any analysis; nothing in the capture folder is changed.")
        return "\n".join(lines)


def _read_sidecar(path: Path) -> str | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    word = text.split()[0].lower() if text.split() else ""
    return word if len(word) == 64 and all(c in "0123456789abcdef" for c in word) else None


def check_case_folder(folder: str | os.PathLike) -> CaseCheck:
    """Read (only) the capture run folder and say whether it can be processed."""
    text = os.fspath(folder).strip() if folder is not None else ""
    base = Path(text)
    if not text:
        return CaseCheck(base, False, error="no case folder has been chosen")
    if not base.is_dir():
        return CaseCheck(base, False, error="the folder does not exist")
    capture_dir = base / CAPTURE_DIR
    image = capture_dir / IMAGE_NAME
    try:
        record = jsonfile.loads((capture_dir / "acquisition.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return CaseCheck(base, False, error=f"there is no readable {CAPTURE_DIR}/acquisition.json ({error})")
    info = record.get("image") or {}
    if not info.get("sha256"):
        return CaseCheck(base, False, error="acquisition.json does not record the image's SHA-256")
    if not image.is_file():
        return CaseCheck(base, False, error=f"{CAPTURE_DIR}/{IMAGE_NAME} is not in the folder")
    size = image.stat().st_size
    if size != info.get("bytes"):
        return CaseCheck(base, False, error=f"the image is {size:,} bytes but acquisition.json records "
                                            f"{info.get('bytes')}")
    case = ""
    try:
        case = str(jsonfile.loads((base / "gui-run.json").read_text(encoding="utf-8")).get("case") or "")
    except (OSError, ValueError):
        pass
    if core.check_case(case):
        case = base.name if not core.check_case(base.name) else "case"
    sidecar = _read_sidecar(capture_dir / (IMAGE_NAME + ".sha256"))
    inputs = [name for name in PROFILE_INPUTS if (capture_dir / name).is_file()]
    earlier = sorted(path.name for path in base.glob("processing-*") if path.is_dir())
    check = CaseCheck(base, True, case=case, image=image, image_bytes=size, sha256=str(info["sha256"]).lower(),
                      sidecar_sha256=sidecar, profile_inputs=inputs, earlier=earlier)
    if sidecar and sidecar != check.sha256:
        check.ok = False
        check.error = "memory.lime.sha256 does not match the SHA-256 in acquisition.json"
    return check


def processing_folder(case_folder: Path, when: datetime | None = None) -> Path:
    """A new folder for this processing run; an existing one is never reused."""
    name = f"processing-{(when or datetime.now()):%Y%m%d-%H%M%S}"
    target = case_folder / name
    number = 2
    while target.exists():
        target = case_folder / f"{name}-{number}"
        number += 1
    return target


def build_processing_plan(check: CaseCheck, choices: core.Choices, when: datetime | None = None) -> core.Plan:
    if not check.ok or check.image is None:
        raise ValueError(check.error or "the case folder cannot be processed")
    run_dir = processing_folder(check.folder, when)
    chosen = core.Choices(sms=choices.sms, wifi=choices.wifi, keyboard=choices.keyboard, location=choices.location,
                          search=choices.search, camera=choices.camera, appdb=choices.appdb, messaging=choices.messaging, email=choices.email, bluetooth=choices.bluetooth, cell=choices.cell, scan=choices.scan, sensitive=choices.sensitive, known_message=choices.known_message,
                          known_values=choices.known_values)
    verify = core.Step("verify", "Check the earlier capture", [], check.image.parent, kind="verify")
    folder = check.image.parent
    inputs = ((folder / PROFILE_INPUTS[0], folder / PROFILE_INPUTS[1])
              if all(name in check.profile_inputs for name in PROFILE_INPUTS) else None)
    steps = core.analysis_steps(check.image, run_dir, check.case, chosen, first_number=1, profile_inputs=inputs)
    device = {"case_folder": str(check.folder), "capture_sha256": check.sha256,
              "profile_inputs": list(check.profile_inputs)}
    return core.Plan("case", check.case, run_dir, check.image, chosen, [verify, *steps], device=device,
                     record_name=RECORD_NAME)


def verify_existing(step: core.Step, plan: core.Plan, progress, log):
    """Check an earlier capture before processing it. Reads only; writes nothing next to the capture."""
    folder = Path(step.out)
    image = folder / IMAGE_NAME
    try:
        record = jsonfile.loads((folder / "acquisition.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        return core.STEP_FAILED, f"acquisition.json could not be read ({error})", []
    info = record.get("image") or {}
    expected = str(info.get("sha256") or "").lower()
    if not expected or not image.is_file():
        return core.STEP_FAILED, "acquisition.json does not describe a saved image", []
    size = image.stat().st_size
    if size != info.get("bytes"):
        return core.STEP_FAILED, f"the image is {size:,} bytes but acquisition.json records {info.get('bytes')}", []
    log("gui", "checking the earlier capture: hashing the image")
    digest = hash_file(image, ("sha256",), progress)["sha256"]
    if digest != expected:
        return core.STEP_FAILED, ("the image's SHA-256 does not match the one in acquisition.json; the file changed "
                                  "after the capture, so it was not processed"), []
    notes = ["SHA-256 matches acquisition.json"]
    sidecar = _read_sidecar(folder / (IMAGE_NAME + ".sha256"))
    if sidecar is not None:
        if sidecar != digest:
            return core.STEP_FAILED, "the image's SHA-256 does not match memory.lime.sha256", []
        notes.append("and memory.lime.sha256")
    try:
        strict = MemoryImage(image, strict=True)
    except (LimeFormatError, ValueError) as error:
        return core.PARTIAL, f"the image does not pass the strict LiME check, so it was not processed: {error}", []
    notes.append(f"strict LiME check passed ({len(strict.ranges)} ranges)")
    return core.DONE, "; ".join(notes), []
