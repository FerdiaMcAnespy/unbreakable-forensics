"""phone-process: take the profile's files out of a phone storage capture and read them.

The capture is a tar archive (``phone.tar`` from ``phone-capture``, or any
``.tar``, ``.tar.gz`` or ``.tgz`` of the phone's ``/data``), or a folder that
holds a copy of it. Archive names are matched to phone paths after removing a
leading ``./`` or ``/`` and one leading folder above ``data/`` (for example
reiko_acquisition's ``Dump/``).

Only regular files that the profile asks for are taken out; links, devices
and names that climb out of the folder are skipped. Each file is written to
``files/`` under the new run folder with its SHA-256, size, owner and time from
the archive in ``files.csv``. The reader output goes to ``records.csv`` and a
summary to ``phone.json``, then ``phone-report.html`` (the one full report)
is written. The capture is never changed, and a run folder that already holds
files is refused.

The approach (archive the phone's /data over adb, take out the listed files,
read their databases and XML) follows Kai's reiko_acquisition
(https://github.com/Kaito-Yuzus/reiko_acquisition, ``src/self_app_extraction.py``).
"""

from __future__ import annotations

import csv
import fnmatch
import hashlib
import json
import re
import tarfile
import time
import zlib
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from .. import build_commit, tool_id
from ..report import csv_safe
from . import readers
from .profile import Artefact, Profile, load_profile
from .. import jsonfile

RECORD_FIELDS = ["id", "artefact", "app", "category", "phone_path", "source", "row", "time_utc", "time_field",
                 "summary", "fields", "match", "sensitive"]
FILE_FIELDS = ["artefact", "phone_path", "saved_as", "bytes", "modified_utc", "uid", "gid", "mode", "sha256"]
WINDOWS_BAD = re.compile(r'[<>:"|?*\\]')


# Bounds on what one archive can make the tool hold or write (open item O5 of the hostile-input review). A tar
# member's size is what it unpacks to, so a small compressed archive can name gigabytes.
MAX_FILE_BYTES = 4 << 30  # one file taken out of the capture
MAX_TAKEN_BYTES = 16 << 30  # every file taken out of one capture together
MAX_NAME_HEADER = 1 << 20  # a GNU long-name or pax header, which the standard library reads whole into memory


class ProcessError(ValueError):
    pass


class HeaderTooLarge(tarfile.TarError):
    """A long-name or pax header above MAX_NAME_HEADER, refused before it is read."""


class _BoundedTarInfo(tarfile.TarInfo):
    """TarInfo that refuses a long-name or pax header above MAX_NAME_HEADER instead of reading it whole.

    shortcut: overrides two private methods of the standard library's tarfile, present in 3.10 to 3.13; recheck
    when a new Python version is supported."""

    def _check_header(self):
        if self.size > MAX_NAME_HEADER:
            raise HeaderTooLarge(f"a long-name or pax header at offset {self.offset:,} is {self.size:,} bytes, above "
                                 f"the limit of {MAX_NAME_HEADER:,} bytes")

    def _proc_gnulong(self, tarfile_):
        self._check_header()
        return super()._proc_gnulong(tarfile_)

    def _proc_pax(self, tarfile_):
        self._check_header()
        return super()._proc_pax(tarfile_)


@dataclass
class Entry:
    phone_path: str
    size: int
    mtime: float
    uid: int | None
    gid: int | None
    mode: int | None
    opener: object  # callable returning a binary file object


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def phone_path_of(name: str, strip: str = "") -> str | None:
    """The absolute phone path for an archive name, or None when it is unsafe or outside /data."""
    name = name.replace("\\", "/")
    while name.startswith("./"):
        name = name[2:]
    name = name.lstrip("/")
    if strip:
        if not name.startswith(strip.strip("/") + "/"):
            return None
        name = name[len(strip.strip("/")) + 1:]
    parts = PurePosixPath(name).parts
    if not parts or any(p in ("..", "") for p in parts):
        return None
    if parts[0] != "data" and len(parts) > 1 and parts[1] == "data":
        parts = parts[1:]  # one folder above data/, such as reiko_acquisition's Dump/
    if parts[0] != "data":
        return None
    return "/" + "/".join(parts)


def index_source(source: Path, strip: str = "") -> tuple[dict[str, Entry], object]:
    """Every regular file in the capture, by phone path, and the open archive (None for a folder)."""
    found: dict[str, Entry] = {}
    if source.is_dir():
        for path in sorted(source.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            phone = phone_path_of(path.relative_to(source).as_posix(), strip)
            if phone:
                info = path.stat()
                found[phone] = Entry(phone, info.st_size, info.st_mtime, None, None, None,
                                     (lambda p=path: open(p, "rb")))
        return found, None
    try:
        archive = tarfile.open(source, "r:*", tarinfo=_BoundedTarInfo)
    except (tarfile.TarError, OSError) as error:
        raise ProcessError(f"{source} is not a tar archive this tool can read ({error})") from None
    try:
        for member in archive:
            if not member.isreg():
                continue
            phone = phone_path_of(member.name, strip)
            if phone:
                found[phone] = Entry(phone, member.size, member.mtime, member.uid, member.gid, member.mode,
                                     (lambda m=member: archive.extractfile(m)))
    except (tarfile.TarError, EOFError, OSError, zlib.error) as error:  # an archive cut short or damaged inside
        archive.close()
        raise ProcessError(f"{source} is a tar archive that cannot be listed to its end "
                           f"({type(error).__name__}: {error})") from None
    return found, archive


def select(artefact: Artefact, index: dict[str, Entry]) -> list[str]:
    """The phone paths the artefact asks for that the capture holds (with SQLite's -wal and -journal)."""
    chosen: list[str] = []
    for pattern in artefact.paths:
        if artefact.kind == "folder":
            prefix = pattern.rstrip("/") + "/"
            chosen += [p for p in index if p.startswith(prefix)]
        elif "*" in pattern:
            chosen += [p for p in index if fnmatch.fnmatchcase(p, pattern)]
        elif pattern in index:
            chosen.append(pattern)
    if artefact.kind == "sqlite":
        for path in list(chosen):
            chosen += [path + s for s in readers.SIDECARS if path + s in index]
    seen: list[str] = []
    for path in sorted(chosen):
        if path not in seen:
            seen.append(path)
    return seen


def saved_name(phone_path: str) -> str:
    return "/".join(WINDOWS_BAD.sub("_", part).rstrip(" .") or "_" for part in phone_path.strip("/").split("/"))


def default_out(source: Path) -> Path:
    base = source if source.is_dir() and not (source / "data").is_dir() else source.parent
    if base.name == "01-capture":
        base = base.parent
    return base / time.strftime("phone-processing-%Y%m%d-%H%M%S")


def process(source: str | Path, out_dir: str | Path | None = None, profile: Profile | None = None,
            strip: str = "", report: bool = True) -> dict:
    source = Path(source)
    if not source.exists():
        raise ProcessError(f"{source} does not exist")
    profile = profile or load_profile()
    out = Path(out_dir) if out_dir else default_out(source)
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise ProcessError(f"{out} already exists and is not an empty folder; choose a new folder")
    source_sha = sha256_file(source) if source.is_file() else ""
    index, archive = index_source(source, strip)
    try:
        return _process(source, out, profile, strip, report, source_sha, index)
    finally:
        if archive is not None:
            archive.close()


def _process(source: Path, out: Path, profile: Profile, strip: str, report: bool, source_sha: str,
             index: dict[str, Entry]) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    files_dir = out / "files"
    files: list[dict] = []
    records: list[readers.Record] = []
    problems: list[str] = []
    notes: list[str] = []
    per_artefact: dict[str, dict] = {}
    taken = 0  # bytes written so far, against MAX_TAKEN_BYTES
    for artefact in profile.artefacts:
        chosen = select(artefact, index)
        state = {"app": artefact.app, "category": artefact.category, "kind": artefact.kind,
                 "files": len(chosen), "records": 0, "note": artefact.note}
        per_artefact[artefact.id] = state
        saved: dict[str, Path] = {}
        for phone in chosen:
            entry = index[phone]
            if entry.size > MAX_FILE_BYTES or taken + entry.size > MAX_TAKEN_BYTES:
                limit = (f"the limit of {MAX_FILE_BYTES:,} bytes for one file" if entry.size > MAX_FILE_BYTES else
                         f"the limit of {MAX_TAKEN_BYTES:,} bytes for all files taken, {taken:,} already taken")
                problems.append(f"{phone}: not taken ({entry.size:,} bytes would pass {limit})")
                continue
            target = files_dir / saved_name(phone)
            digest = hashlib.sha256()
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                with entry.opener() as reader, open(target, "xb") as writer:
                    for block in iter(lambda: reader.read(1 << 20), b""):
                        taken += len(block)
                        digest.update(block)
                        writer.write(block)
            except (OSError, tarfile.TarError, EOFError, zlib.error) as error:
                # two names that Windows cannot tell apart, a name too long for the disk, or a damaged member
                problems.append(f"{phone}: not taken ({type(error).__name__}: {error})")
                continue
            saved[phone] = target
            files.append({"artefact": artefact.id, "phone_path": phone, "saved_as": target.relative_to(out).as_posix(),
                          "bytes": entry.size, "modified_utc": readers.convert_time(entry.mtime, "unix_s"),
                          "uid": "" if entry.uid is None else entry.uid, "gid": "" if entry.gid is None else entry.gid,
                          "mode": "" if entry.mode is None else oct(entry.mode), "sha256": digest.hexdigest()})
        main_files = [p for p in chosen if p in saved and not p.endswith(readers.SIDECARS)]
        for phone in main_files:
            path = saved[phone]
            if artefact.kind == "sqlite":
                name = PurePosixPath(phone).name
                tables = [t for t in artefact.tables if not t.file or t.file == name]
                result = readers.read_sqlite(path, phone, artefact, tables) if tables else readers.ReadResult()
            elif artefact.kind == "xml":
                result = readers.read_xml(path, phone, artefact)
            elif artefact.kind == "ini":
                result = readers.read_ini(path, phone, artefact)
            else:
                continue
            records += result.records
            problems += result.problems
            notes += result.notes
            state["records"] += len(result.records)
        if not chosen:
            state["not_found"] = artefact.paths
    with open(out / "files.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FILE_FIELDS)
        writer.writeheader()
        for row in files:
            writer.writerow({k: csv_safe(str(v)) for k, v in row.items()})
    with open(out / "records.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=RECORD_FIELDS)
        writer.writeheader()
        for number, record in enumerate(records, 1):
            writer.writerow({
                "id": number, "artefact": record.artefact, "app": csv_safe(record.app),
                "category": csv_safe(record.category), "phone_path": csv_safe(record.phone_path),
                "source": csv_safe(record.source), "row": record.row, "time_utc": record.time_utc,
                "time_field": csv_safe(record.time_field), "summary": csv_safe(record.summary),
                "fields": json.dumps(record.fields, ensure_ascii=True, sort_keys=True),
                "match": json.dumps(record.match, ensure_ascii=True, sort_keys=True),
                "sensitive": json.dumps(record.sensitive, ensure_ascii=True)})
    summary = {
        "format": "unbreakableforensics-phone-run/1",
        "tool": tool_id(), "commit": build_commit() or "",
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "source": source.name, "source_kind": "folder" if source.is_dir() else "archive",
        "source_sha256": source_sha, "strip": strip,
        "profile": {"name": profile.name, "file": Path(profile.path).name, "sha256": profile.sha256,
                    "credit": profile.credit},
        "files_in_capture": len(index), "files_taken": len(files), "records": len(records),
        "artefacts": per_artefact, "problems": problems, "notes": notes,
        "files_csv_sha256": sha256_file(out / "files.csv"), "records_csv_sha256": sha256_file(out / "records.csv"),
    }
    (out / "phone.json").write_text(json.dumps(summary, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    if report:
        from . import report as report_mod
        report_mod.write(out)
    summary["out"] = str(out)
    return summary


def read_records(run: Path) -> list[dict]:
    """records.csv of a phone run, with fields, match and sensitive parsed back from JSON."""
    rows = []
    with open(Path(run) / "records.csv", newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            for key in ("fields", "match", "sensitive"):
                try:
                    row[key] = jsonfile.loads(row.get(key) or ("[]" if key == "sensitive" else "{}"))
                except (ValueError, RecursionError):
                    row[key] = [] if key == "sensitive" else {}
                if not isinstance(row[key], list if key == "sensitive" else dict):
                    row[key] = [] if key == "sensitive" else {}  # another JSON type: as if empty
            rows.append(row)
    return rows


def read_files(run: Path) -> list[dict]:
    with open(Path(run) / "files.csv", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def is_phone_run(folder: Path) -> bool:
    try:
        data = jsonfile.loads((Path(folder) / "phone.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return False
    return isinstance(data, dict) and data.get("format") == "unbreakableforensics-phone-run/1"
