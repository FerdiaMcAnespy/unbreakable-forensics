"""phone-capture: copy the profile's app files from a rooted phone over adb into one tar file.

The phone is asked, as root, which of the profile's paths exist; those are
then archived with the phone's own ``tar`` and the archive is streamed
straight to the computer with ``adb exec-out``. Nothing is written on the
phone. (reiko_acquisition, which this follows, writes the archive to
/storage/emulated/0/target first and then pulls it; streaming avoids that
write to the phone's storage.) The archive, its SHA-256 and capture.json
(the adb commands run, their exit codes and the phone's model and Android
version; no serial number) are written under ``01-capture/``, and
phone-process then reads the archive into ``02-processing/``.

After Kai's reiko_acquisition (https://github.com/Kaito-Yuzus/reiko_acquisition,
``src/mobile_extraction.py`` and ``bin/script.sh``).
"""

from __future__ import annotations

import hashlib
import json
import shlex
import tarfile
import time
from pathlib import Path, PurePath

from .. import build_commit, tool_id
from ..caselog import CaseLog
from ..integrity import write_sha256sums
from ..collect.adb import Adb, AdbError
from .profile import Profile, load_profile

PROPS = ("ro.product.manufacturer", "ro.product.model", "ro.build.version.release", "ro.build.version.sdk",
         "ro.build.version.security_patch")


class CaptureError(AdbError):
    pass


def quote_pattern(path: str) -> str:
    """Quote a phone path for sh, leaving any * outside the quotes so the shell expands it."""
    return "*".join(shlex.quote(part) if part else "" for part in path.split("*"))


def resolve_command(paths: list[str]) -> str:
    """A shell loop that prints each of the paths (after * expansion) that exists on the phone."""
    words = " ".join(quote_pattern(p) for p in paths)
    return f'for p in {words}; do [ -e "$p" ] && echo "$p"; done; true'


def tar_command(found: list[str]) -> str:
    return "tar -cf - " + " ".join(shlex.quote(p) for p in found) + " 2>/dev/null"


def scrub(step: dict, serial: str | None) -> dict:
    """An adb history entry without the serial number, the adb folder or the host file path."""
    argv = [str(a) for a in step.get("argv", [])]
    if argv:
        argv[0] = PurePath(argv[0].replace("\\", "/")).name or "adb"
    argv = ["(serial not recorded)" if serial and a == serial else a for a in argv]
    return {**{k: v for k, v in step.items() if k != "stdout_path"}, "argv": argv}


def default_out() -> Path:
    # UTC with a Z from 12 December 2026; folders made before carry local time and no Z, and are not renamed.
    return Path.cwd() / time.strftime("phone-capture-%Y%m%d-%H%M%SZ", time.gmtime())


def capture(adb: Adb, out_dir: str | Path | None = None, profile: Profile | None = None,
            process_after: bool = True, timeout: float = 3600) -> dict:
    profile = profile or load_profile()
    out = Path(out_dir) if out_dir else default_out()
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise CaptureError(f"{out} already exists and is not an empty folder; choose a new folder")
    try:
        if adb.root_style() == "none":
            raise CaptureError("root is not available on this phone, so its app files cannot be read")
        props = adb.getprop()
        listed = adb.shell(resolve_command(profile.all_paths()), root=True, check=False)
    except AdbError as error:
        raise CaptureError(str(error)) from None
    found = []
    for line in listed.text.splitlines():
        line = line.strip()
        if line.startswith("/data/") and ".." not in line.split("/") and line not in found:
            found.append(line)
    if not found:
        raise CaptureError("none of the profile's paths were found on the phone (is it rooted and unlocked?)")
    capture_dir = out / "01-capture"
    capture_dir.mkdir(parents=True, exist_ok=True)
    archive = capture_dir / "phone.tar"
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    try:
        result = adb.exec_out(tar_command(found), archive, root=True, check=False, timeout=timeout)
    except AdbError as error:
        raise CaptureError(str(error)) from None
    digest = hashlib.sha256()
    with open(archive, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    (capture_dir / "phone.tar.sha256").write_text(f"{digest.hexdigest()}  phone.tar\n", encoding="ascii")
    members = 0
    problem = ""
    try:
        with tarfile.open(archive, "r:") as check:
            members = sum(1 for _ in check)
    except (tarfile.TarError, OSError) as error:
        problem = f"the archive could not be read back: {error}"
    # tar's own messages go to /dev/null on the phone, so its exit code is the only sign that it could not read
    # something. The archive is kept and read; which files are missing is not known.
    warnings = [] if result.returncode == 0 else [
        f"tar on the phone exited with code {result.returncode}, so the archive may be missing files that tar "
        "could not read (a file removed or changed while it was read gives this too); which files is not known"]
    record = {
        "format": "unbreakableforensics-phone-capture/1",
        "tool": tool_id(), "commit": build_commit() or "",
        "started_utc": started, "finished_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "root_style": adb.root_style(),
        "device": {k: props.get(k, "") for k in PROPS},
        "profile": {"name": profile.name, "sha256": profile.sha256, "credit": profile.credit},
        "paths_asked": len(profile.all_paths()), "paths_found": found,
        "tar_exit_code": result.returncode, "archive": "phone.tar", "archive_bytes": archive.stat().st_size,
        "archive_sha256": digest.hexdigest(), "archive_members": members, "problem": problem,
        "warnings": warnings,
        "written_on_phone": "nothing (the archive was streamed with adb exec-out)",
        "adb": [scrub(step, adb.serial) for step in adb.history],
    }
    (capture_dir / "capture.json").write_text(json.dumps(record, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    CaseLog(capture_dir).append("phone-capture", archive_sha256=digest.hexdigest(),
                                archive_bytes=record["archive_bytes"], tar_exit_code=result.returncode,
                                problem=problem, warnings=warnings, sha256sums=write_sha256sums(capture_dir))
    if problem:
        raise CaptureError(problem + f" (kept in {archive})")
    record["out"] = str(out)
    if process_after:
        from .process import process
        record["processing"] = process(archive, out / "02-processing", profile)
    return record
