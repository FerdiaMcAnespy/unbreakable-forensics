"""The hashed RAM-guided pull (milestone 2.8 of the 3.0.0 roadmap).

Pulls the files of a ``collect-list`` (collect_list.py) from a rooted phone, read-only. For each file the phone
computes its SHA-256 (``sha256sum``), the bytes are streamed to the PC with ``adb exec-out cat`` (nothing is
written on the phone), and the PC hashes what arrived; a file whose two hashes differ is marked so, and nothing is
retried silently. Folders on the list are expanded on the phone with ``find -type f``. Deleted and memory-only
open files cannot be pulled by path and are listed as such. Every command sent is one of a fixed set of
read-only commands (``READ_ONLY``), which a test checks. Standard library only.

With ``direct``, each file is first read with ``dd iflag=direct`` (``O_DIRECT``), which asks the kernel
to read storage past the page cache, using the BusyBox a root tool keeps on the phone (the phone's own toybox ``dd``
has no such flag). Where the phone refuses it (erofs does) the file is read with ``cat`` as
before, and the reason is recorded. An accepted direct read is recorded as accepted, not as proof the cache was
bypassed: some file systems fall back to the cache without an error. The phone's ``sha256sum`` still reads through
the cache, so a direct read that differs from it is reported as such.
"""

from __future__ import annotations

import csv
import hashlib
import re
import shlex
from pathlib import Path

# Where root tools keep a BusyBox whose dd has iflag=direct; only these programs, only as "dd --help" and "dd if=".
DIRECT_TOOLS = ("/data/adb/magisk/busybox", "/data/adb/ap/bin/busybox", "/data/adb/ksu/bin/busybox")
READ_ONLY = ("sha256sum", "cat", "find", "stat") + DIRECT_TOOLS
MAX_FILES = 20_000
MAX_FOLDER_FILES = 2_000
SHA = re.compile(r"^([0-9a-f]{64})\s")
FIELDS = ["phone_path", "from_list_path", "kind", "pid", "local_path", "bytes", "phone_sha256", "pc_sha256", "result",
          "read"]
THROUGH_CACHE = "through the page cache (cat)"
DIRECT = "direct read accepted (dd iflag=direct); that it bypassed the page cache is not shown"
NOT_PULLED = "not pulled: deleted or memory-only, no path to read"
FOLDER_KINDS = ("app install folder", "app data folder", "root tool folder")


def _local_name(phone_path: str) -> str:
    """A file name for the PC that keeps the phone path readable and cannot leave the output folder."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", phone_path.strip("/"))[:180] or "_"
    return f"{hashlib.sha256(phone_path.encode('utf-8', 'surrogateescape')).hexdigest()[:12]}-{cleaned}"


# adb's own messages when the phone is gone, as opposed to a file the phone could not read
GONE = ("device offline", "no devices", "not found", "unauthorized", "device still authorizing", "closed")


class PhoneGone(RuntimeError):
    """adb could not reach the phone; recorded as an adb error, not as a file that could not be read."""


def find_direct(adb) -> tuple[str | None, str]:
    """The first BusyBox on the phone whose dd offers iflag=direct, and a note saying what was found."""
    for tool in DIRECT_TOOLS:
        result = adb.shell(f"{tool} dd --help 2>&1", root=True, check=False)
        if "iflag=" in result.text and "direct" in result.text:
            return tool, f"direct reads with {tool} dd iflag=direct"
    return None, "no dd with iflag=direct was found on the phone: every file was read through the page cache"


def phone_size(adb, path: str) -> int | None:
    result = adb.shell(f"stat -c %s {shlex.quote(path)}", root=True, check=False)
    text = result.text.strip() if result.returncode == 0 else ""
    return int(text) if text.isdigit() else None


def direct_command(tool: str, path: str) -> str:
    return f"{tool} dd if={shlex.quote(path)} bs=1M iflag=direct 2>/dev/null"


def phone_sha256(adb, path: str) -> str | None:
    result = adb.shell(f"sha256sum {shlex.quote(path)}", root=True, check=False)
    if result.returncode != 0:
        said = (getattr(result, "error_text", "") or "").lower()
        if said.startswith("error:") and any(sign in said for sign in GONE):
            raise PhoneGone(said.strip()[:200])
    match = SHA.match(result.text.strip()) if result.returncode == 0 else None
    return match.group(1) if match else None


def expand_folder(adb, folder: str) -> tuple[list[str], str]:
    """The files under a phone folder (at most MAX_FOLDER_FILES), and a note when the list was cut or failed."""
    result = adb.shell(f"find {shlex.quote(folder)} -type f", root=True, check=False)
    files = [line.strip() for line in result.text.splitlines() if line.strip().startswith("/")]
    note = "" if result.returncode == 0 else f"find exited with {result.returncode}"
    if len(files) > MAX_FOLDER_FILES:
        note = f"only the first {MAX_FOLDER_FILES:,} of {len(files):,} files were pulled"
        files = files[:MAX_FOLDER_FILES]
    return files, note


REFUSED = "not pulled: not an absolute path outside /proc, /sys and /dev (a boot partition excepted)"
STOP_AFTER_ERRORS = 5  # adb failures in a row: the phone is taken as gone and the pull stops, keeping its record


def _counts(rows: list[dict]) -> dict:
    return {"files": sum(1 for r in rows if r["local_path"]), "match": sum(1 for r in rows if r["result"] == "match"),
            "differs": sum(1 for r in rows if r["result"].startswith("differs")),
            "not_read": sum(1 for r in rows if r["result"].startswith("not read")),
            "not_pullable": sum(1 for r in rows if r["result"] in (NOT_PULLED, REFUSED)),
            "adb_errors": sum(1 for r in rows if r["result"].startswith("adb error"))}


def _pull_one(adb, path: str, out: Path, record: dict, direct_tool: str | None = None) -> None:
    before = phone_sha256(adb, path)
    if before is None:
        record["result"] = "not read: the phone could not hash it (missing, or not readable even as root)"
        return
    local = out / "files" / _local_name(path)
    record["read"] = THROUGH_CACHE
    result = None
    if direct_tool:
        # adb exec-out does not pass the phone's exit status back (a refused read came back as an empty success on
        # the OnePlus 11), so a direct read counts only when it gave every byte stat reports.
        size = phone_size(adb, path)
        result = adb.exec_out(direct_command(direct_tool, path), local, root=True, check=False)
        got = local.stat().st_size if local.is_file() else 0
        if result.returncode == 0 and size is not None and got == size:
            record["read"] = DIRECT
        else:
            why = ("the phone did not give the file's size" if size is None
                   else f"dd exited with {result.returncode}" if result.returncode
                   else f"it gave {got:,} of {size:,} bytes (refused or cut short)")
            record["read"] = f"{THROUGH_CACHE}: the direct read was not used: {why}"
            result = None
    if result is None:
        result = adb.exec_out(f"cat {shlex.quote(path)}", local, root=True, check=False)
    digest, size = hashlib.sha256(), 0
    with open(local, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
            size += len(block)
    record.update(local_path=f"files/{local.name}", bytes=size, phone_sha256=before, pc_sha256=digest.hexdigest())
    if result.returncode != 0:
        record["result"] = f"cat exited with {result.returncode}"
    else:
        record["result"] = "match" if digest.hexdigest() == before else (
            "differs: the direct read does not match the phone's hash read through the page cache (the file may "
            "have changed, or the cache may differ from storage)" if record["read"] == DIRECT
            else "differs (the file may have changed)")


def pull(adb, list_rows: list[dict], out: Path, direct: bool = False) -> dict:
    """Pull every pullable path of a collect list into ``out/files``. pull.csv gets one row as each file finishes,
    so an adb failure part-way leaves the record of what was done; returns the summary. With ``direct``, each file
    is first read past the page cache where the phone allows it (see the module notes)."""
    from ..collect_list import safe_path

    out.mkdir(parents=True, exist_ok=True)
    (out / "files").mkdir()
    rows, notes = [], []
    handle = open(out / "pull.csv", "w", newline="", encoding="utf-8")
    writer = csv.DictWriter(handle, fieldnames=FIELDS)
    writer.writeheader()

    def keep(record: dict) -> None:
        rows.append(record)
        writer.writerow(record)
        handle.flush()

    def blank(path: str, row: dict, result: str = "") -> dict:
        return {"phone_path": path, "from_list_path": row.get("path", ""), "kind": row.get("kind", ""),
                "pid": row.get("pid", ""), "local_path": "", "bytes": "", "phone_sha256": "", "pc_sha256": "",
                "result": result, "read": ""}

    try:
        direct_tool = None
        if direct:
            direct_tool, note = find_direct(adb)
            notes.append(note)
        targets: list[tuple[str, dict]] = []
        for row in list_rows:
            path, kind = row.get("path", ""), row.get("kind", "")
            if kind.startswith("deleted"):
                keep(blank(path, row, NOT_PULLED))
            elif not safe_path(path):
                keep(blank(path, row, REFUSED))
            elif kind in FOLDER_KINDS:
                try:
                    files, note = expand_folder(adb, path)
                except Exception as error:  # noqa: BLE001 - recorded, the rest of the list still runs
                    files, note = [], f"not expanded: adb error: {type(error).__name__}"
                if note:
                    notes.append(f"{path}: {note}")
                targets += [(found, row) for found in files]
            else:
                targets.append((path, row))
        seen, errors_in_a_row = set(), 0
        for path, row in targets:
            if path in seen:
                continue
            seen.add(path)
            if len(seen) > MAX_FILES:
                notes.append(f"stopped at {MAX_FILES:,} files")
                break
            record = blank(path, row)
            if not safe_path(path):  # a folder on the phone listed it
                record["result"] = REFUSED
                keep(record)
                continue
            try:
                _pull_one(adb, path, out, record, direct_tool)
                errors_in_a_row = 0
            except Exception as error:  # noqa: BLE001 - adb timeout or disconnection: recorded, not lost
                record["result"] = f"adb error: {type(error).__name__}: {str(error)[:200]}"
                errors_in_a_row += 1
            keep(record)
            if errors_in_a_row >= STOP_AFTER_ERRORS:
                notes.append(f"stopped after {STOP_AFTER_ERRORS} adb errors in a row; the phone may be disconnected")
                break
    finally:
        handle.close()
    reads = {}
    for r in rows:
        if r["read"]:
            reads[r["read"]] = reads.get(r["read"], 0) + 1
    return {"counts": _counts(rows), "reads": reads, "notes": notes,
            "written_on_phone": "no write command was sent: only " + ", ".join(READ_ONLY)
            + " were run (bytes streamed with adb exec-out; BusyBox only as 'dd --help' and 'dd if=FILE' with no"
            " output file); reading a file does not change it"}
