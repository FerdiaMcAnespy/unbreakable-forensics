"""Append-only, hash-chained case log (``case_log.jsonl``).

Every command that touches evidence writes one JSON line: what ran, when
(UTC), with which tool version, and the hashes involved. Each entry stores
the SHA-256 of the previous entry, so a deleted or edited line breaks the
chain and ``unbreakableforensics log verify`` reports it.

This is tamper-evident, not tamper-proof: someone could rewrite the whole
chain. Copy the latest ``entry_sha256`` into contemporaneous notes (or an
email to yourself) to anchor it.
"""

from __future__ import annotations

import datetime as _dt
import getpass
import hashlib
import json
import platform
import re
import sys
from pathlib import Path

from . import tool_id
from . import jsonfile

LOG_NAME = "case_log.jsonl"
GENESIS = "0" * 64


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _entry_hash(entry: dict) -> str:
    body = {key: value for key, value in entry.items() if key != "entry_sha256"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def _user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # pragma: no cover - depends on the OS account setup
        return "unknown"


class CaseLog:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)
        self.path = self.folder / LOG_NAME

    def _last(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        last_line = ""
        with open(self.path, "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.strip():
                    last_line = line
        if not last_line:
            return 0, GENESIS
        try:
            entry = jsonfile.loads(last_line)
            return int(entry["seq"]), str(entry["entry_sha256"])
        except (ValueError, RecursionError, KeyError, TypeError, OverflowError):
            raise ValueError(f"{self.path} is damaged: its last line is not a log entry (run log verify); "
                             "nothing was added to it") from None

    def append(self, action: str, **fields) -> dict:
        self.folder.mkdir(parents=True, exist_ok=True)
        seq, previous = self._last()
        entry = {
            "seq": seq + 1,
            "utc": utc_now(),
            "action": action,
            "tool": tool_id(),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "user": _user(),
            "argv": sys.argv[1:],
            **fields,
            "prev_sha256": previous,
        }
        entry["entry_sha256"] = _entry_hash(entry)
        with open(self.path, "a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n")
        return entry


# A home folder in a path, on Windows (either slash), Linux or macOS (finding 13)
_HOME = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\"]+|/home/[^/\"]+|/Users/[^/\"]+", re.IGNORECASE)
WITHHELD = "withheld"
SHARE_WITHHELD = ("user", "examiner")  # who ran it: the Windows user name and the examiner identifier


def _hide_home(value):
    if isinstance(value, str):
        return _HOME.sub("%USERPROFILE%", value)
    if isinstance(value, list):
        return [_hide_home(item) for item in value]
    if isinstance(value, dict):
        return {key: _hide_home(item) for key, item in value.items()}
    return value


def shareable_copy(folder: str | Path, out: str | Path) -> int:
    """Write a copy of a case log made to be shown: the Windows user name and the examiner identifier are withheld
    and every home folder in a path becomes %USERPROFILE%. The full log stays as it is on my PC; it is the evidence. The copy's hashes are the
    original's, so the copy does not verify on its own: it says so in its first line. Returns the entries copied."""
    source = Path(folder)
    if source.is_dir():
        source = source / LOG_NAME
    out = Path(out)
    if out.exists():
        raise FileExistsError(f"{out} already exists; outputs are never overwritten, choose a new file")
    lines = [json.dumps({"shareable_copy_of": LOG_NAME, "withheld": [*SHARE_WITHHELD, "home folders in paths"],
                         "note": "entry hashes are the original log's; verify the original, not this copy"},
                        sort_keys=True, ensure_ascii=True)]
    with open(source, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if line.strip():
                try:
                    entry = jsonfile.loads(line)
                except (ValueError, RecursionError):
                    entry = None
                if not isinstance(entry, dict):
                    raise ValueError(f"{source} is damaged: a line is not a log entry (run log verify)")
                entry = _hide_home(entry)
                for name in SHARE_WITHHELD:
                    if name in entry:
                        entry[name] = WITHHELD
                lines.append(json.dumps(entry, sort_keys=True, ensure_ascii=True))
    with open(out, "x", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(lines) + "\n")
    return len(lines) - 1


def head(path: str | Path) -> str | None:
    """The last entry's ``entry_sha256`` as the log's last line states it (the value to copy into notes), or None
    for a missing, empty or damaged log. It is not checked here: ``verify`` does that."""
    path = Path(path)
    try:
        count, value = CaseLog(path.parent if path.name == LOG_NAME else path)._last()
    except (OSError, ValueError):
        return None
    return value if count else None


def verify(path: str | Path) -> tuple[bool, list[str], int]:
    """Check every entry hash and link. Returns (ok, problems, entry_count)."""
    path = Path(path)
    if path.is_dir():
        path = path / LOG_NAME
    if not path.exists():
        return False, [f"{path} does not exist"], 0
    problems = []
    previous = GENESIS
    expected_seq = 1
    count = 0
    # undecodable bytes are replaced, so a changed byte fails its entry's hash instead of stopping the check
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            count += 1
            try:
                entry = jsonfile.loads(line)
            except (ValueError, RecursionError):  # ValueError also covers a number too long to read
                problems.append(f"line {number}: not valid JSON")
                previous = None
                continue
            if not isinstance(entry, dict):
                problems.append(f"line {number}: not a JSON object")
                previous = None
                continue
            if entry.get("seq") != expected_seq:
                problems.append(f"line {number}: sequence {entry.get('seq')} where {expected_seq} was expected")
            expected_seq = (entry["seq"] if type(entry.get("seq")) is int else expected_seq) + 1
            if previous is not None and entry.get("prev_sha256") != previous:
                problems.append(f"line {number}: prev_sha256 does not match the entry before it")
            if entry.get("entry_sha256") != _entry_hash(entry):
                problems.append(f"line {number}: entry_sha256 does not match the entry contents")
            previous = entry.get("entry_sha256")
    return not problems, problems, count
