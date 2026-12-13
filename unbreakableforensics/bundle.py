"""The viewer bundle: one SQLite file that joins what a run folder already holds.

``unbreakableforensics bundle RUN_FOLDER`` reads the CSV and JSON files that
the processing steps wrote (every ``*_candidates.csv``, ``hits.csv`` and the
RAM map's ``page-runs.csv``, ``processes.csv`` and ``regions.csv``) and writes
``viewer.sqlite`` into a new ``viewer-<date>-<time>`` folder. A separate
read-only viewer opens that file.

It never opens the image and never changes a file it reads. It refuses a
folder that already holds files, writes to a temporary name and then renames,
and records the SHA-256 of every source file it read and of the bundle itself.

Each finding gets a memory label from the RAM map's page class: physical RAM,
zram (compressed swap held in RAM), page cache, not in this image, or not
explained. The label and the process ID are taken only from the RAM map's own
rows; when the run has no RAM map, or the address is outside it, the label is
"not explained" and the basis says why. Nothing is guessed.

For an emulator capture (hostguard.py), a finding row that looks like data
from the PC the emulator ran on is never written into the bundle; meta records
the capture kind and how many rows each finder had hidden, never their values.
"""

from __future__ import annotations

import csv
import functools
import hashlib
import json
import os
import re
import sqlite3
import time
from pathlib import Path

from . import build_commit, hostguard, report_owners, tool_id
from .caselog import CaseLog
from .integrity import write_sha256sums
from .apps import classify
from .csvread import unguard_row
from .report_wifi import PageOwners
from . import jsonfile

# /3 adds phone_files, phone_records and links; /4 adds process_indicators; /5 adds kernel_checks; /6 adds the
# kernel_text check row (only when kernel-checks.json has it), kernel_text_rows, an address on kernel_checks rows
# and the kernel image's kimage_voffset in meta. /7 adds, for the per-process view, the processes columns
# parent_chain, exe_path, start_seconds, age_seconds, uptime_basis, package_guess and open_file_count, and
# the open_files table (one row per open file, from open-files.csv) and the hidden_process_rows table (the
# hidden process check's rows from kernel-checks.json, so the view can show them beside a process). /8 adds the
# kernel_text_rows column change_shape (for example "pointer authentication removed (NOP where the clean kernel
# has PACIASP)"); empty when the kernel-text CSV was written before 1.19.2. /9 adds the indicator_matches table
# (one row per hit in an indicator-matches.json of the run) and the meta rows indicator_state (always),
# indicator_hits, indicator_files, indicator_origins, indicator_kinds_not_checked and indicator_limits (only when
# the run has an indicator-matches.json). /10 adds the code_pages table (one row per changed code
# page in code-pages.csv beside kernel-checks.json, with up to 256 bytes of RAM and of the pulled file or the
# Zygote's page around the change, for the viewer's code view). /11 adds the kernel_page_permissions table (stage
# F5.7: one row per row of kernel-page-permissions.csv beside kernel-checks.json) and, when kernel-checks.json has
# it, the kernel_page_permissions check row. A bundle with a phone run also records meta phone_run_path (added
# after 4.0.0, no format change): the phone run folder relative to the bundle's folder. /12 adds the
# carved_pictures table (one row per complete or structure-complete picture in each carve.json of the run, with
# the saved file relative to the bundle's folder and whether it still has the SHA-256 carve recorded).
FORMAT = "unbreakableforensics-viewer/12"
BUNDLE_NAME = "viewer.sqlite"

PHYSICAL = "physical RAM"
ZRAM = "zram"
PAGE_CACHE = "page cache"
NOT_IN_IMAGE = "not in this image"
NOT_EXPLAINED = "not explained"
LABELS = (PHYSICAL, ZRAM, PAGE_CACHE, NOT_IN_IMAGE, NOT_EXPLAINED)

# Whether the data had a file behind it: data held only in memory is the temporary kind
# (typing, clipboard, open pages, unsent text) that a storage extraction would not hold.
MEMORY_ONLY = "memory only"
FREED = "freed memory"
FILE_COPY = "copy of a file"
UNKNOWN = "unknown"
TEMPORARY = (MEMORY_ONLY, FREED, FILE_COPY, UNKNOWN)
CLASS_TEMPORARY = {
    "anon": MEMORY_ONLY, "zsmalloc": MEMORY_ONLY, "shmem": MEMORY_ONLY, "ksm": MEMORY_ONLY,
    "slab": MEMORY_ONLY, "vmalloc": MEMORY_ONLY, "kernel_compound": MEMORY_ONLY,
    "kernel_user_mapped": MEMORY_ONLY, "page_table": MEMORY_ONLY,
    "free_buddy": FREED, "free_unlisted": FREED,
    "file": FILE_COPY,
}

# The RAM map's page classes (kernel/pages.py) and the memory label each one gets.
CLASS_LABEL = {
    "not_in_image": NOT_IN_IMAGE,
    "struct_page_unreadable": NOT_EXPLAINED,
    "kernel_other": NOT_EXPLAINED,
    "file": PAGE_CACHE,
    "zsmalloc": ZRAM,
}

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE sources (path TEXT PRIMARY KEY, kind TEXT, sha256 TEXT, rows INTEGER);
CREATE TABLE pages (first_physical_address INTEGER, end_physical_address INTEGER, pages INTEGER,
                    class TEXT, detail TEXT, memory_label TEXT);
CREATE TABLE processes (pid INTEGER, ppid INTEGER, name TEXT, uid INTEGER, state TEXT, threads INTEGER,
                        kernel_thread TEXT, source TEXT, parent_chain TEXT, exe_path TEXT, start_seconds REAL,
                        age_seconds REAL, uptime_basis TEXT, package_guess TEXT, open_file_count INTEGER);
CREATE TABLE open_files (pid INTEGER, process TEXT, fd INTEGER, kind TEXT, name TEXT, source TEXT);
CREATE TABLE hidden_process_rows (pid INTEGER, kind TEXT, indicator TEXT, comm TEXT, detail TEXT, timing TEXT,
                                  source TEXT);
CREATE TABLE process_indicators (pid INTEGER, ppid INTEGER, name TEXT, rule TEXT, kind TEXT, strength TEXT,
    what TEXT, baseline TEXT, source TEXT);
CREATE TABLE indicator_matches (pid INTEGER, process TEXT, kind TEXT, value TEXT, basis TEXT, where_found TEXT,
    matched_text TEXT, strength TEXT, note TEXT, collections TEXT, listed TEXT, indicator_file TEXT,
    indicator_file_sha256 TEXT, origin TEXT, region TEXT, virtual_address TEXT, physical_first TEXT,
    processes_mapping_page TEXT, wording TEXT, source TEXT);
CREATE TABLE kernel_checks (check_name TEXT, state TEXT, detail TEXT, indicators INTEGER, source TEXT,
                            address TEXT, address_what TEXT);
CREATE TABLE kernel_text_rows (region TEXT, address TEXT, physical_address INTEGER, length INTEGER, symbol TEXT,
    symbol_offset INTEGER, at_function_start TEXT, result TEXT, kind TEXT, mechanism_note TEXT, clean_hex TEXT,
    predicted_hex TEXT, ram_hex TEXT, ram_sha256 TEXT, hook_shape TEXT, hook_target TEXT, hook_target_class TEXT,
    page_table_copy_differs TEXT, change_shape TEXT, source TEXT);
CREATE TABLE code_pages (pid INTEGER, process TEXT, file TEXT, file_offset INTEGER, address TEXT, state TEXT,
    explanation TEXT, zygote TEXT, arch TEXT, window_offset INTEGER, before_source TEXT, before_hex TEXT,
    after_hex TEXT, source TEXT);
CREATE TABLE kernel_page_permissions (result TEXT, virtual_start TEXT, virtual_end TEXT, physical_address TEXT,
    bytes INTEGER, mappings INTEGER, level INTEGER, writable TEXT, executable TEXT, section TEXT, expected TEXT,
    ram_map_class TEXT, reason TEXT, source TEXT);
CREATE TABLE regions (pid INTEGER, process TEXT, start INTEGER, end INTEGER, permissions TEXT, name TEXT,
                      source TEXT);
CREATE TABLE findings (id INTEGER PRIMARY KEY, finder TEXT, source TEXT, row_number INTEGER,
                       physical_address INTEGER, virtual_address INTEGER, file_offset INTEGER, range_index INTEGER,
                       kind TEXT, value TEXT, fields TEXT);
CREATE TABLE provenance (finding_id INTEGER PRIMARY KEY REFERENCES findings(id), memory_label TEXT,
                         page_class TEXT, page_detail TEXT, pid INTEGER, process TEXT, app_role TEXT, app TEXT,
                         temporary TEXT, basis TEXT, verdict TEXT, verdict_why TEXT,
                         readings TEXT, unreadable_why TEXT, verdict_signs TEXT, database_file TEXT);
CREATE TABLE phone_files (artefact TEXT, phone_path TEXT, saved_as TEXT, bytes INTEGER, modified_utc TEXT,
                          uid TEXT, sha256 TEXT);
CREATE TABLE phone_records (id INTEGER PRIMARY KEY, artefact TEXT, app TEXT, category TEXT, phone_path TEXT,
                            source TEXT, row_number TEXT, time_utc TEXT, time_field TEXT, summary TEXT, fields TEXT,
                            match TEXT, sensitive TEXT);
CREATE TABLE carved_pictures (address INTEGER, file_offset INTEGER, range_index INTEGER, kind TEXT, status TEXT,
                              size INTEGER, sha256 TEXT, saved_as TEXT, file_check TEXT, source TEXT);
CREATE TABLE links (id INTEGER PRIMARY KEY, kind TEXT, label TEXT, value TEXT, status TEXT, how TEXT,
                    ram_count INTEGER, phone_count INTEGER, finding_ids TEXT, phone_record_ids TEXT);
CREATE INDEX findings_address ON findings (physical_address);
CREATE INDEX pages_first ON pages (first_physical_address);
"""


# The finders the report assesses (explain.py). Any other row (pattern hits, app-memory values) is not
# assessed, so its verdict stays empty rather than one the rules were not written for.
ASSESSED = ("sms", "wifi", "keyboard", "location", "search", "camera", "appdb", "messaging", "email",
            "bluetooth", "cell")


# How a candidate file directly in the run folder is named in the repeated-files note.
ROOT_FOLDER = "(run folder)"


class BundleError(ValueError):
    pass


KERNEL_CHECK_NAMES = ("syscall_table", "selinux", "hidden_processes", "module_checks", "permissive_domains",
                      "exception_vectors", "hook_tables")
# Added as a row only when kernel-checks.json has it (ram-map was given a clean kernel), so a bundle made
# without one keeps exactly the seven rows above.
OPTIONAL_CHECK_NAMES = ("kernel_text", "kernel_page_permissions")
HOOK = "possible inline hook"
KERNEL_TEXT_COLUMNS = ("region", "address", "physical_address", "length", "symbol", "symbol_offset",
                       "at_function_start", "result", "kind", "mechanism_note", "clean_hex", "predicted_hex",
                       "ram_hex", "ram_sha256", "hook_shape", "hook_target", "hook_target_class",
                       "page_table_copy_differs", "change_shape")


def _whole(value) -> int | None:
    """A count as an integer, or None when it is not one."""
    try:
        if isinstance(value, bool):
            return None
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _notes_of(section) -> list[str]:
    """Every note a check recorded (its own, its tables' and its parts'), so a zero keeps its caveat."""
    out = []
    if not isinstance(section, dict):
        return out
    for note in section.get("notes") or []:
        out.append(" ".join(str(note).split()))
    for key in ("tables", "memory", "baseline"):
        inner = section.get(key)
        for part in inner if isinstance(inner, list) else [inner]:
            if isinstance(part, dict):
                label = str(part.get("table") or key)
                for note in part.get("notes") or []:
                    out.append(f"{label}: " + " ".join(str(note).split()))
    return out


def _count_of(name: str, section: dict, status: str):
    """The indicator count for one check; None when the check is unknown or the count cannot be read."""
    if status == "unknown" or not status:
        return None
    try:
        if name == "syscall_table":
            tables = section.get("tables")
            if not isinstance(tables, list) or not all(isinstance(t, dict) for t in tables):
                return None
            counts = [_whole(t.get("flagged") or 0) for t in tables]
            return None if None in counts else sum(counts)
        if name == "selinux":
            return 1 if status == "not enforcing" else 0
        if name == "kernel_page_permissions":
            # Every listed indicator row; the check's own indicators list holds at most 200 of them.
            counts = section.get("counts")
            parts = [_whole(counts.get(key)) for key in ("writable_and_executable", "differs")] \
                if isinstance(counts, dict) else [None]
            return None if None in parts else sum(parts)
        if name == "module_checks":
            total = 0
            for key in ("memory", "baseline"):
                part = section.get(key)
                if not isinstance(part, dict):
                    return None
                if part.get("status") in ("unknown", "not given"):
                    continue
                if not isinstance(part.get("indicators"), list):
                    return None
                total += len(part["indicators"])
            return total
        if isinstance(section.get("indicators"), list):
            return len(section["indicators"])
    except (TypeError, ValueError, AttributeError):
        return None
    return None


def kernel_check_rows(path: Path) -> list[tuple]:
    """One (check, state, detail, indicators) row per kernel check in kernel-checks.json.

    indicators is None when the check could not run, so unknown is never shown as zero."""
    try:
        document = jsonfile.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return [(name, "unknown (file unreadable)", "", None) for name in KERNEL_CHECK_NAMES]
    if not isinstance(document, dict):
        return [(name, "unknown (file unreadable)", "", None) for name in KERNEL_CHECK_NAMES]
    out = []
    names = KERNEL_CHECK_NAMES + tuple(n for n in OPTIONAL_CHECK_NAMES if n in document)
    for name in names:
        section = document.get(name)
        if not isinstance(section, dict):
            out.append((name, "unknown (not recorded)", "", None))
            continue
        status = str(section.get("status") or "")
        reason = str(section.get("reason") or "")
        detail = " ".join(str(section.get("summary") or section.get("result") or "").split())
        notes = _notes_of(section)
        if notes:
            detail += ("; " if detail else "") + "notes: " + "; ".join(notes)
        if name == "selinux":
            state = " ".join(str(section.get("result") or status).split())
        elif status == "unknown":
            state = f"unknown ({reason})" if reason else "unknown"
        else:
            state = status
        count = _count_of(name, section, status)
        if count is None and status not in ("unknown", "") and not state.startswith("unknown"):
            state = f"unknown (count unreadable; recorded as {state})"
        out.append((name, state, detail, count))
    return out


def _hex_address(value) -> str | None:
    """A 64-bit address as 0x and 16 lower-case hex digits, or None. Kept as text: a kernel address does not fit
    SQLite's signed 64-bit INTEGER."""
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        whole = value
    else:
        try:
            whole = int(str(value).strip(), 0)
        except (TypeError, ValueError):
            return None
    if not 0 <= whole < 1 << 64:
        return None
    return f"0x{whole:016x}"


WINDOW_HEX = 512  # code-pages.csv holds at most 256 bytes of each side (kernel/codepages.py WINDOW)


def _window_hex(value) -> str:
    """One side's bytes as lower-case hex, or "" when the field is not hex or is longer than the bound."""
    text = str(value or "").strip().lower()
    return text if len(text) <= WINDOW_HEX and len(text) % 2 == 0 and re.fullmatch(r"[0-9a-f]*", text) else ""


def check_address(name: str, section, folder: Path) -> tuple[str | None, str]:
    """The address a check names, for the viewer to go to, and what it is; (None, "") when it names none.

    exception_vectors: the first indicator's target (a CPU's vector pointer or a trampoline word);
    hook_tables: the first indicator's target (an LSM, /proc, netfilter or kprobe pointer), else the first
    weaker flag's;
    syscall_table: the first flagged entry's target in syscall-table.csv beside kernel-checks.json;
    kernel_text: the first possible inline hook."""
    if not isinstance(section, dict):
        return None, ""
    indicators = section.get("indicators") if isinstance(section.get("indicators"), list) else []
    if name == "exception_vectors":
        for item in indicators:
            if isinstance(item, dict) and _hex_address(item.get("target")):
                cpu = item.get("cpu")
                part = str(item.get("part") or "indicator")
                where = f"CPU {cpu}: " if cpu is not None else ""
                return _hex_address(item["target"]), f"{where}target of the {part}"
    elif name == "hook_tables":
        for item in indicators:
            target = _hex_address(item.get("target")) if isinstance(item, dict) else None
            if target and int(target, 16):  # a NULL pointer names no place to go to
                return target, f"target of the first {item.get('part') or 'hook table'} indicator"
        weak = section.get("weak_flags") if isinstance(section.get("weak_flags"), list) else []
        for item in weak:
            target = _hex_address(item.get("target")) if isinstance(item, dict) else None
            if target and int(target, 16):
                return target, f"target of the first {item.get('part') or 'hook table'} weaker flag"
    elif name == "kernel_text":
        for item in indicators:
            if isinstance(item, dict) and item.get("result") == HOOK and _hex_address(item.get("address")):
                symbol = str(item.get("symbol") or "")
                offset = item.get("symbol_offset")
                if symbol and isinstance(offset, int) and not isinstance(offset, bool):
                    at = f" ({symbol}+{offset:#x})"
                else:
                    at = f" ({symbol})" if symbol else ""
                return _hex_address(item["address"]), f"first possible inline hook{at}"
    elif name == "syscall_table":
        table = folder / "syscall-table.csv"
        if table.is_file():
            for row in _rows(table):
                if row.get("flag") == "flagged" and _hex_address(row.get("target")):
                    return (_hex_address(row["target"]),
                            f"{row.get('table') or 'native'} table entry {row.get('index', '')}: its target")
    return None, ""


def run_status_warnings(run_dir: Path) -> list[str] | None:
    """The warnings of the run's one RAM map's run_status, or None (no RAM map, several, or one without it)."""
    found = _files(run_dir, lambda n: n == "ram-map.json", "*.json")
    if len(found) != 1:
        return None
    try:
        status = jsonfile.loads(found[0].read_text(encoding="utf-8")).get("run_status")
    except (OSError, ValueError, AttributeError, RecursionError):
        return None
    if not isinstance(status, dict) or not isinstance(status.get("warnings"), list):
        return None
    return [str(warning) for warning in status["warnings"]]


def kimage_meta(folder: Path, source) -> dict:
    """kimage_voffset as ram-map recorded it (the kernel image's virtual minus physical offset) and, when the
    clean comparison ran, the kernel text bounds it compared. The whole image's bounds (_text to _end) are
    recorded whenever ram-map.json holds both. Nothing is computed from the image here; a value
    that was not recorded is left out."""
    meta = {}
    ram_map = folder / "ram-map.json"
    if ram_map.is_file():
        try:
            document = jsonfile.loads(ram_map.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            document = None
        kernel = document.get("kernel") if isinstance(document, dict) else None
        image = kernel.get("kernel_image") if isinstance(kernel, dict) else None
        value = image.get("virtual_minus_physical") if isinstance(image, dict) else None
        rel = None
        if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1 << 64:
            rel = source(ram_map, "ram-map", 1)
            meta["kimage_voffset"] = f"{value:#x}"
            meta["kimage_voffset_basis"] = f"{rel}: kernel.kernel_image.virtual_minus_physical"
        low = _hex_address(image.get("text_virtual")) if isinstance(image, dict) else None
        high = _hex_address(image.get("end_virtual")) if isinstance(image, dict) else None
        if low and high and int(low, 16) < int(high, 16):
            rel = rel or source(ram_map, "ram-map", 1)
            meta["kernel_image_start"] = f"{int(low, 16):#x}"
            meta["kernel_image_end"] = f"{int(high, 16):#x}"
            meta["kernel_image_bounds_basis"] = (f"{rel}: kernel.kernel_image.text_virtual and end_virtual "
                                                 "(_text and _end)")
    text_json = folder / "kernel-text.json"
    if text_json.is_file():
        try:
            document = jsonfile.loads(text_json.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            document = None
        regions = document.get("regions") if isinstance(document, dict) else None
        region = regions[0] if isinstance(regions, list) and regions and isinstance(regions[0], dict) else {}
        start, end = _hex_address(region.get("start")), _hex_address(region.get("end"))
        if start and end and int(start, 16) < int(end, 16):
            rel = source(text_json, "kernel-text-summary", 1)
            meta["kernel_text_start"] = f"{int(start, 16):#x}"
            meta["kernel_text_end"] = f"{int(end, 16):#x}"
            meta["kernel_text_bounds_basis"] = f"{rel}: regions[0].start and end"
    return meta


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def lossless(value):
    """A value as SQLite can hold it. SQLite's INTEGER is signed 64-bit, and arm64 and x86_64 kernel addresses
    are above 2**63, so an integer outside that range is kept in full as 0x text (as the address columns that
    are already text are written), never dropped and never rounded. Everything else is unchanged."""
    if type(value) is int and not -(1 << 63) <= value < (1 << 63):
        return f"{value:#x}"
    return value


class _Bundle(sqlite3.Connection):
    """The bundle's connection: every value written goes through ``lossless``."""

    def execute(self, sql, parameters=()):
        if isinstance(parameters, (tuple, list)):
            parameters = tuple(lossless(value) for value in parameters)
        return super().execute(sql, parameters)


def number(text) -> int | None:
    """An integer from a CSV cell (decimal or 0x hex); None when empty or not a number."""
    text = str(text or "").strip().lstrip("'")
    if not text:
        return None
    try:
        return int(text, 0)
    except ValueError:
        return None


def _int64(text) -> int | None:
    """A CSV count as an integer SQLite can hold; None when empty, not a number or out of range."""
    value = number(text)
    return value if value is not None and -(1 << 63) <= value < 1 << 63 else None


def memory_label(page_class: str) -> str:
    return CLASS_LABEL.get(page_class, PHYSICAL if page_class else NOT_EXPLAINED)


def temporary_of(page_class: str) -> str:
    return CLASS_TEMPORARY.get(page_class, UNKNOWN)


def single_process(page_class: str, detail: str) -> str:
    """The process name the RAM map gives for anonymous memory, only when it names exactly one process."""
    if single_pid(page_class, detail) is None:
        return ""
    return detail.split(" ", 1)[1]


def single_pid(page_class: str, detail: str) -> int | None:
    """The process ID the RAM map names for anonymous memory, only when it names exactly one process."""
    if page_class != "anon":
        return None
    match = re.fullmatch(r"(\d{1,10}) \S.*", detail or "")
    if not match or re.search(r" and \d+ more$", detail):
        return None
    return int(match.group(1))


EXE_HIDDEN = "hidden: it may hold data from the PC the emulator ran on"
EXE_NOT_RECORDED = "unknown (not recorded: the RAM map was made before the tool read it)"


def _float(value) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def process_details(rows: list[dict], clock: dict | None, open_counts: dict | None) -> list[dict]:
    """The per-process view's values for each processes.csv row (process_view.py).

    The parent chain is the RAM map's own when processes.csv has it, otherwise it is built from the
    ppid column. The age uses the capture's clock record when the run has one, otherwise the newest
    process start (a lower bound). ``open_counts`` maps a PID to its rows in open-files.csv; without
    that file the RAM map's open_files count is used, and without either the count is unknown (None).
    """
    from . import process_view

    built = process_view.chains((row.get("pid"), row.get("ppid")) for row in rows)
    uptime, basis = process_view.uptime_at_capture(clock, [row.get("start_seconds") for row in rows])
    out = []
    for row, chain in zip(rows, built):
        start = _float(row.get("start_seconds"))
        age, _reason = process_view.age(start, uptime, basis)
        pid = number(row.get("pid"))
        if open_counts is not None:
            count = open_counts.get(pid, 0) if pid is not None else None
        else:
            count = number(row.get("open_files"))
        out.append({"parent_chain": row.get("parent_chain") or chain,
                    "exe_path": row.get("exe_path") or EXE_NOT_RECORDED,
                    "start_seconds": start, "age_seconds": age, "uptime_basis": basis,
                    "package_guess": process_view.package_guess(row.get("name", "")),
                    "open_file_count": count})
    return out


def hidden_rows(document) -> list[tuple]:
    """(pid, kind, indicator, comm, detail, timing) for each row of the hidden process check
    (kernel/pidtable.py); empty when kernel-checks.json has none. ``indicator`` is "yes", "no" or ""."""
    section = document.get("hidden_processes") if isinstance(document, dict) else None
    rows = section.get("rows") if isinstance(section, dict) else None
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        flag = row.get("indicator")
        out.append((number(row.get("pid")), str(row.get("kind") or ""),
                    "yes" if flag is True else "no" if flag is False else "",
                    str(row.get("comm") or ""), str(row.get("detail") or ""), str(row.get("timing") or "")))
    return out


def _open_files(db, path: Path, source, shown) -> dict | None:
    """Copy open-files.csv into the open_files table; return the number of rows per PID (None without it).
    The count includes rows an emulator capture's guard leaves out; their names are not copied."""
    if not path.is_file():
        return None
    rows = _rows(path)
    rel = source(path, "open-files", len(rows))
    counts: dict = {}
    for row in rows:
        pid = number(row.get("pid"))
        counts[pid] = counts.get(pid, 0) + 1
    for _index, row in shown("open-files", rows):
        db.execute("INSERT INTO open_files VALUES (?,?,?,?,?,?)",
                   (number(row.get("pid")), row.get("process", ""), number(row.get("fd")), row.get("kind", ""),
                    row.get("name", ""), rel))
    return counts


def _cell(row: dict, name: str) -> str:
    """A text column of an indicator-matches row; empty when the row has no such value."""
    value = row.get(name)
    return "" if value is None else str(value)


def _rows(path: Path) -> list[dict]:
    try:
        with open(path, newline="", encoding="utf-8") as handle:
            return [unguard_row({k: (v or "") for k, v in row.items() if k is not None})
                    for row in csv.DictReader(handle)]
    except (csv.Error, UnicodeDecodeError) as error:
        raise BundleError(f"{path.name} cannot be read as CSV: {error}") from None


SKIP_PREFIXES = ("viewer-", "combined-", "phone-", "rebuild-", "gui-")


def skipped(parts) -> bool:
    """A folder the RAM findings are not read from: bundles, phone storage runs (including the window's
    NN-phone folder) and rebuilds, whose own files could otherwise be taken for RAM results."""
    return any(part.startswith(SKIP_PREFIXES) or re.fullmatch(r"[0-9]{2}-phone", part) for part in parts)


def _files(run_dir: Path, name_test, pattern: str = "*.csv") -> list[Path]:
    found = []
    for path in sorted(run_dir.rglob(pattern)):
        rel = path.relative_to(run_dir)
        if skipped(rel.parts[:-1]):
            continue  # an earlier bundle, a phone run or a rebuild
        if name_test(path.name):
            found.append(path)
    return found


def _image_hashes(run_dir: Path) -> list[str]:
    """Every image SHA-256 the run's JSON records state (integrity.before or image_sha256)."""
    seen = []
    for path in sorted(run_dir.rglob("*.json")):
        if skipped(path.relative_to(run_dir).parts[:-1]):
            continue
        try:
            data = jsonfile.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            continue
        if not isinstance(data, dict):
            continue
        before = (data.get("integrity") or {}).get("before") if isinstance(data.get("integrity"), dict) else None
        for value in ((before or {}).get("sha256") if isinstance(before, dict) else None, data.get("image_sha256")):
            if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) and value not in seen:
                seen.append(value)
    return seen


def default_out(run_dir: Path) -> Path:
    return run_dir / time.strftime("viewer-%Y%m%d-%H%M%S")


def build(run_dir: Path, out_dir: Path | None = None, phone_dir: Path | None = None,
          links_path: str | Path | None = None, emulator: bool = False) -> dict:
    """Write the bundle; return a summary. Raises BundleError for a bad input or output folder.

    With ``phone_dir`` (a phone-process run folder) the phone's files and
    records are added and linked with the RAM findings (see phone/combine.py).
    """
    run_dir = Path(run_dir)
    if not run_dir.is_dir():
        raise BundleError(f"{run_dir} is not a folder")
    links = None
    if phone_dir is not None:
        from .phone.process import is_phone_run
        from .phone.profile import ProfileError, load_links
        phone_dir = Path(phone_dir)
        if not is_phone_run(phone_dir):
            raise BundleError(f"{phone_dir} is not a phone-process run folder (it has no phone.json)")
        try:
            links = load_links(links_path)
        except ProfileError as error:
            raise BundleError(str(error)) from None
    out_dir = Path(out_dir) if out_dir else default_out(run_dir)
    if out_dir.exists() and (not out_dir.is_dir() or any(out_dir.iterdir())):
        raise BundleError(f"{out_dir} already exists and is not an empty folder; choose a new folder")
    guard = hostguard.capture_kind(run_dir, marked=emulator)
    words = hostguard.extra_words() if guard["guarded"] else ()
    hidden: dict[str, int] = {}
    clipboard: dict[str, int] = {}

    def shown(finder: str, rows: list[dict]) -> list[tuple[int, dict]]:
        """(row number in the file, row) for the rows the bundle may hold. An emulator capture's rows that
        look like PC data, and every clipboard row, are counted and left out; the row numbers of the others
        stay those of the file."""
        numbered = list(enumerate(rows, 1))
        if not guard["guarded"]:
            return numbered
        kept = []
        for index, row in numbered:
            reason = hostguard.hide_reason(row, words)
            if reason == hostguard.CLIPBOARD:
                clipboard[finder] = clipboard.get(finder, 0) + 1
            elif reason:
                hidden[finder] = hidden.get(finder, 0) + 1
            else:
                kept.append((index, row))
        return kept

    page_files = _files(run_dir, lambda n: n == "page-runs.csv")
    process_files = _files(run_dir, lambda n: n == "processes.csv")
    region_files = _files(run_dir, lambda n: n == "regions.csv")
    finding_files = _files(run_dir, lambda n: n.endswith("_candidates.csv") or n == "hits.csv")
    value_files = [p for p in _files(run_dir, lambda n: n == "values.csv") if (p.parent / "app-memory.json").is_file()]
    if len(page_files) > 1:
        raise BundleError("the run folder holds more than one page-runs.csv; bundle one run at a time")
    check_files = _files(run_dir, lambda n: n == "kernel-checks.json", "*.json")
    if len(check_files) > 1:
        raise BundleError("the run folder holds more than one kernel-checks.json; bundle one run at a time")
    # The same candidate file name in more than one folder (a step run twice, or a copied folder). Every
    # copy is bundled, but the run report reads at most one: the one in the folder its processing record
    # names. hits.csv is left out, because the run report does not read it at all.
    folders: dict[str, list[str]] = {}
    for path in finding_files:
        if path.name.endswith("_candidates.csv"):
            where = path.parent.relative_to(run_dir).as_posix()
            folders.setdefault(path.name, []).append(ROOT_FOLDER if where == "." else where)
    repeated = {name: sorted(where) for name, where in sorted(folders.items()) if len(where) > 1}

    out_dir.mkdir(parents=True, exist_ok=True)
    final = out_dir / BUNDLE_NAME
    partial = out_dir / (BUNDLE_NAME + ".partial")
    db = sqlite3.connect(partial, factory=_Bundle)
    try:
        db.executescript(SCHEMA)
        sources = []

        def source(path: Path, kind: str, rows: int, base: Path = run_dir, prefix: str = "") -> str:
            rel = prefix + path.relative_to(base).as_posix()
            sources.append((rel, kind, sha256(path), rows))
            return rel

        runs = []
        for path in page_files:
            rows = _rows(path)
            rel = source(path, "page-runs", len(rows))
            for row in rows:
                first, end = number(row.get("first_physical_address")), number(row.get("end_physical_address"))
                if first is None or end is None:
                    continue
                cls, detail = row.get("class", ""), row.get("detail", "")
                runs.append((first, end, cls, detail))
                db.execute("INSERT INTO pages VALUES (?,?,?,?,?,?)",
                           (first, end, number(row.get("pages")), cls, detail, memory_label(cls)))
        owners = PageOwners(runs, page_files[0].name if page_files else "")
        from . import explain, interpret, readable
        from .runreport import clock_of
        started, boot = clock_of(run_dir)
        capture = explain.parse_time(started) if started else None

        unchecked_total, columns_missing = None, ""
        from .runreport import capture_clock
        clock = capture_clock(run_dir)
        for path in process_files:
            rows = _rows(path)
            rel = source(path, "processes", len(rows))
            counts_by_pid = _open_files(db, path.parent / "open-files.csv", source, shown)
            for row, extra in zip(rows, process_details(rows, clock, counts_by_pid)):
                if guard["guarded"] and hostguard.matches(extra["exe_path"], words):
                    extra["exe_path"] = EXE_HIDDEN
                    hidden["processes"] = hidden.get("processes", 0) + 1
                db.execute("INSERT INTO processes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (number(row.get("pid")), number(row.get("ppid")), row.get("name", ""),
                            number(row.get("uid")), row.get("state", ""), number(row.get("threads")),
                            row.get("kernel_thread", ""), rel, extra["parent_chain"], extra["exe_path"],
                            extra["start_seconds"], extra["age_seconds"], extra["uptime_basis"],
                            extra["package_guess"], extra["open_file_count"]))
            from . import process_indicators
            checked = process_indicators.check(rows)
            unchecked_total = sum(checked["unchecked"].values())
            columns_missing = ",".join(checked["columns_missing"])
            for hit in checked["rows"]:
                db.execute("INSERT INTO process_indicators VALUES (?,?,?,?,?,?,?,?,?)",
                           (number(hit["pid"]), number(hit["ppid"]), hit["name"], hit["rule"], hit["kind"],
                            hit["strength"], hit["what"], hit["baseline"], rel))
        kernel_meta = {}
        for path in check_files:
            check_rows = kernel_check_rows(path)
            rel = source(path, "kernel-checks", len(check_rows))
            try:
                document = jsonfile.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError, RecursionError):
                document = None
            for row in check_rows:
                section = document.get(row[0]) if isinstance(document, dict) else None
                address, what = check_address(row[0], section, path.parent)
                db.execute("INSERT INTO kernel_checks VALUES (?,?,?,?,?,?,?)", (*row, rel, address, what or None))
            for item in hidden_rows(document):
                db.execute("INSERT INTO hidden_process_rows VALUES (?,?,?,?,?,?,?)", (*item, rel))
            text_csv = path.parent / "kernel-text-differences.csv"
            if text_csv.is_file():
                rows = _rows(text_csv)
                text_rel = source(text_csv, "kernel-text", len(rows))
                for row in rows:
                    values = []
                    for column in KERNEL_TEXT_COLUMNS:
                        if column in ("address", "hook_target"):
                            values.append(_hex_address(row.get(column)) or "")
                        elif column in ("physical_address", "length", "symbol_offset"):
                            values.append(number(row.get(column)))
                        else:
                            values.append(row.get(column, ""))
                    db.execute("INSERT INTO kernel_text_rows VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (*values, text_rel))
            code_csv = path.parent / "code-pages.csv"
            if code_csv.is_file():
                rows = _rows(code_csv)
                code_rel = source(code_csv, "code-pages", len(rows))
                for row in rows:
                    db.execute("INSERT INTO code_pages VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (number(row.get("pid")), row.get("process", ""), row.get("file", ""),
                                number(row.get("file_offset")), _hex_address(row.get("address")) or "",
                                row.get("state", ""), row.get("explanation", ""), row.get("zygote", ""),
                                row.get("arch", ""), number(row.get("window_offset")), row.get("before_source", ""),
                                _window_hex(row.get("before_hex")), _window_hex(row.get("after_hex")), code_rel))
            perm_csv = path.parent / "kernel-page-permissions.csv"
            if perm_csv.is_file():
                rows = _rows(perm_csv)
                perm_rel = source(perm_csv, "kernel-page-permissions", len(rows))
                for row in rows:
                    db.execute("INSERT INTO kernel_page_permissions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                               (row.get("result", ""), _hex_address(row.get("virtual_start")) or "",
                                _hex_address(row.get("virtual_end")) or "",
                                _hex_address(row.get("physical_address")) or "", _int64(row.get("bytes")),
                                _int64(row.get("mappings")), _int64(row.get("level")), row.get("writable", ""),
                                row.get("executable", ""), row.get("section", ""), row.get("expected", ""),
                                row.get("ram_map_class", ""), row.get("reason", ""), perm_rel))
            kernel_meta = kimage_meta(path.parent, source)
        if not check_files:
            # A RAM map made before the kernel checks still records the kernel image's offset.
            ram_maps = _files(run_dir, lambda n: n == "ram-map.json", "*.json")
            if len(ram_maps) == 1:
                kernel_meta = kimage_meta(ram_maps[0].parent, source)
        for path in region_files:
            rows = _rows(path)
            rel = source(path, "regions", len(rows))
            for row in rows:
                db.execute("INSERT INTO regions VALUES (?,?,?,?,?,?,?)",
                           (number(row.get("pid")), row.get("process", ""), number(row.get("start")),
                            number(row.get("end")), row.get("permissions", ""), row.get("name", ""), rel))

        counts = {label: 0 for label in LABELS}
        temporary = {label: 0 for label in TEMPORARY}
        roles: dict[str, int] = {}
        total = 0

        def add(finder, rel, index, row, address, virtual, value, kind, located):
            verdict = why = ""
            signs = None
            if finder in ASSESSED:
                # The same rules, capture time and boot time as the report, so both give the same verdict.
                result = explain.assess(finder, row, owners, capture, boot)
                verdict, why = result["verdict"], explain.why_of(result)
                # Every sign, for, against and neutral, one per line as "effect: why". NULL when not assessed.
                # A sign can quote the value, so any line break or run of spaces in it becomes one space.
                signs = "\n".join(f"{effect}: {' '.join(text.split())}" for effect, text in result["signs"])
            nonlocal total
            cursor = db.execute(
                "INSERT INTO findings (finder, source, row_number, physical_address, virtual_address, file_offset,"
                " range_index, kind, value, fields) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (finder, rel, index, address, virtual, number(row.get("file_offset")), number(row.get("range_index")),
                 kind, value, json.dumps(row, ensure_ascii=True, sort_keys=True)))
            if located is not None:
                pid, process, basis = located
                found = owners.lookup(address) if owners and address is not None else None
                cls, detail = found if found else ("", "")
                label = memory_label(cls) if found else NOT_EXPLAINED
                temp = temporary_of(cls) if found else UNKNOWN
            elif not owners:
                label, cls, detail, pid, process, basis = NOT_EXPLAINED, "", "", None, "", "no RAM map in this run"
                temp = UNKNOWN
            elif address is None:
                label, cls, detail, pid, process, basis = NOT_EXPLAINED, "", "", None, "", "no physical address in the row"
                temp = UNKNOWN
            else:
                found = owners.lookup(address)
                if found is None:
                    label, cls, detail, pid, process = NOT_EXPLAINED, "", "", None, ""
                    basis, temp = "address outside the RAM map", UNKNOWN
                else:
                    cls, detail = found
                    label, basis = memory_label(cls), "RAM map page class"
                    pid, process, temp = single_pid(cls, detail), single_process(cls, detail), temporary_of(cls)
            role, app = classify(process) if process else ("", "")
            # Mechanical readings of the value itself (interpret.py), one per line, and why it does not read
            # as text (readable.py); neither says the value is genuine.
            # App database rows only: the file the page's own record names, or why not (never a neighbour's).
            db_file = report_owners.database_file({"address": address}, owners) if finder == "appdb" else None
            db.execute("INSERT INTO provenance VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (cursor.lastrowid, label, cls, detail, pid, process, role, app, temp, basis, verdict, why,
                        "\n".join(interpret.readings(value)), readable.reason(value) if value else "", signs,
                        db_file))
            counts[label] += 1
            temporary[temp] += 1
            if role:
                roles[role] = roles.get(role, 0) + 1
            total += 1

        for path in finding_files:
            rows = _rows(path)
            rel = source(path, "findings", len(rows))
            finder = path.stem.removesuffix("_candidates")
            for index, row in shown(finder, rows):
                address = number(row.get("address")) if row.get("address") else number(row.get("address_hex"))
                value = row.get("value") or row.get("text") or row.get("ssid") or row.get("decoded") or ""
                add(finder, rel, index, row, address, None, value,
                    row.get("kind") or row.get("form") or row.get("pattern") or "", None)

        for path in value_files:
            rows = _rows(path)
            rel = source(path, "process-values", len(rows))
            for index, row in shown("app-memory", rows):
                # app-memory read these through the process's own page tables, so the process is known.
                add("app-memory", rel, index, row, number(row.get("physical_address")),
                    number(row.get("virtual_address")), row.get("text", ""), row.get("kind", ""),
                    (number(row.get("pid")), row.get("process", ""), "process page tables (app-memory)"))

        from . import report_indicators
        indicators = report_indicators.read(run_dir)
        indicator_hits = 0
        for doc in indicators["docs"]:
            rel = source(doc["path"], "indicator-matches", len(doc["rows"]))
            for _index, row in shown("indicator-matches", doc["rows"]):
                indicator_hits += 1
                text = functools.partial(_cell, row)
                db.execute("INSERT INTO indicator_matches VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                           (number(row.get("pid")), text("process"), text("kind"), text("value"), text("basis"),
                            text("where_found"), text("matched_text"), text("strength"), text("note"),
                            text("collections"), text("listed"), text("indicator_file"),
                            text("indicator_file_sha256"), doc["origin"], text("region"), text("virtual_address"),
                            text("physical_first"), text("processes_mapping_page"), text("wording"), rel))
        _add_carved(db, run_dir, out_dir, source)
        phone = _add_phone(db, phone_dir, links, source) if phone_dir is not None else {}
        db.executemany("INSERT INTO sources VALUES (?,?,?,?)", sources)
        hashes = _image_hashes(run_dir)
        meta = {
            "format": FORMAT,
            "assessment_time_utc": started or "",
            "tool": tool_id(),
            "commit": build_commit() or "",
            "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "run_folder": run_dir.name,
            "image_sha256": hashes[0] if len(hashes) == 1 else "",
            "image_sha256_all": ",".join(hashes),
            "findings": str(total),
            # JSON, so a folder name with a comma or semicolon in it stays one name. Empty when none.
            "repeated_candidate_files": json.dumps(repeated, ensure_ascii=True, sort_keys=True) if repeated else "",
            # emulator, phone or unknown, and why (hostguard.capture_kind).
            "capture_kind": guard["kind"],
            "capture_kind_basis": guard["basis"],
        }
        if guard["guarded"]:
            # Rows left out per finder, as JSON; the values themselves are not in the bundle.
            meta["host_data_hidden"] = json.dumps(hidden, ensure_ascii=True, sort_keys=True)
            meta["clipboard_hidden"] = json.dumps(clipboard, ensure_ascii=True, sort_keys=True)
            meta["host_data_notice"] = hostguard.NOTICE
        if unchecked_total is not None:
            # How many rule checks could not be made (a process lacked a column or its parent), so a bundle
            # with no process indicators is not read as every rule having passed.
            meta["process_indicators_unchecked"] = str(unchecked_total)
            meta["process_indicators_columns_missing"] = columns_missing
        meta["indicator_state"] = report_indicators.state(indicators)
        if indicators["given"]:
            meta["indicator_hits"] = str(indicator_hits)
            meta["indicator_origins"] = ",".join(report_indicators.origins(indicators))
            meta["indicator_files"] = "\n".join(
                f"{name} (SHA-256 {sha}, {loaded} indicators loaded)"
                for name, sha, loaded in report_indicators.files_read(indicators))
            meta["indicator_files_refused"] = "\n".join(
                f"{name}: {reason}" for name, reason in report_indicators.files_refused(indicators))
            meta["indicator_kinds_not_checked"] = "\n".join(
                f"{kind}: {reason}" for _origin, kind, reason in report_indicators.kinds_not_checked(indicators))
            meta["indicator_limits"] = "\n".join(report_indicators.limits(indicators))
        meta.update(kernel_meta)
        read_first = run_status_warnings(run_dir)
        if read_first is not None:
            # The RAM map's "read this first" sentences (run_status.py), as JSON; absent for a run without one.
            meta["read_first"] = json.dumps(read_first, ensure_ascii=True)
        meta.update({k: str(v) for k, v in phone.get("meta", {}).items()})
        if phone_dir is not None:
            # The phone run relative to the bundle's folder, so the viewer can open the saved copies (files.csv
            # saved_as is relative to the phone run). Empty when it is on another drive.
            try:
                meta["phone_run_path"] = os.path.relpath(phone_dir.resolve(), out_dir.resolve()).replace(os.sep, "/")
            except ValueError:
                meta["phone_run_path"] = ""
        db.executemany("INSERT INTO meta VALUES (?,?)", sorted(meta.items()))
        db.commit()
    except BaseException:
        db.close()
        partial.unlink(missing_ok=True)
        raise
    db.close()
    os.replace(partial, final)
    digest = sha256(final)
    (out_dir / (BUNDLE_NAME + ".sha256")).write_text(f"{digest}  {BUNDLE_NAME}\n", encoding="ascii")
    # SHA256SUMS over the bundle's own two files (a combined report adds its files to this folder afterwards),
    # then one case-log entry that records its hash.
    CaseLog(out_dir).append("bundle", run_folder=run_dir.name, bundle_sha256=digest, findings=total,
                            sha256sums=write_sha256sums(out_dir, [BUNDLE_NAME, BUNDLE_NAME + ".sha256"]))
    return {"bundle": str(final), "sha256": digest, "findings": total, "labels": counts,
            "temporary": temporary, "roles": roles,
            "sources": len(sources), "image_sha256": meta["image_sha256"],
            "image_hashes": len(hashes), "phone": phone.get("summary"), "repeated": repeated,
            "capture_kind": guard["kind"], "capture_kind_basis": guard["basis"],
            "capture_kind_warning": hostguard.unknown_warning(guard),
            "host_data_hidden": hidden if guard["guarded"] else None,
            "clipboard_hidden": clipboard if guard["guarded"] else None}


def _add_carved(db, run_dir: Path, out_dir: Path, source) -> None:
    """The complete and structure-complete pictures each carve.json of the run lists (the ones the run report
    shows), each with its address, size and SHA-256, the saved file relative to the bundle's folder (empty when
    it is missing or on another drive) and whether that file still has the SHA-256 carve recorded. The
    pictures themselves are not copied into the bundle."""
    from . import report_pictures
    for path in _files(run_dir, lambda n: n == "carve.json", "*.json"):
        try:
            summary = jsonfile.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, RecursionError):
            continue
        items = summary.get("items") if isinstance(summary, dict) else None
        if not isinstance(items, list):
            continue
        pictures = [item for item in items if isinstance(item, dict) and item.get("kind") in report_pictures.MIME
                    and item.get("status") in ("complete", "structure complete")]
        rel = source(path, "carve", len(pictures))
        for item in pictures:
            saved, check = "", "no file saved"
            recorded = item.get("path")
            if isinstance(recorded, str) and recorded:
                file = report_pictures.saved_file(path.parent, recorded)
                try:
                    data = file.read_bytes()
                except OSError:
                    check = "file missing"
                else:
                    same = hashlib.sha256(data).hexdigest() == item.get("sha256")
                    check = "SHA-256 matches carve.json" if same else "SHA-256 differs from carve.json"
                    try:
                        saved = os.path.relpath(file.resolve(), out_dir.resolve()).replace(os.sep, "/")
                    except ValueError:
                        saved = ""
            db.execute("INSERT INTO carved_pictures VALUES (?,?,?,?,?,?,?,?,?,?)",
                       (_whole(item.get("address")), _whole(item.get("file_offset")), _whole(item.get("range_index")),
                        str(item.get("kind")), str(item.get("status")), _whole(item.get("size")),
                        str(item.get("sha256") or ""), saved, check, rel))


def _add_phone(db, phone_dir: Path, links, source) -> dict:
    """Copy a phone run's files.csv and records.csv into the bundle and link them with the findings."""
    from .phone import combine
    from .phone.process import read_files, read_records

    try:
        summary = jsonfile.loads((phone_dir / "phone.json").read_text(encoding="utf-8"))
        files = read_files(phone_dir)
        records = read_records(phone_dir)
    except (OSError, ValueError, RecursionError, csv.Error) as error:
        raise BundleError(f"the phone run in {phone_dir.name} cannot be read: {type(error).__name__}: "
                          f"{str(error)[:200]}") from None
    if not isinstance(summary, dict):
        raise BundleError(f"phone.json in {phone_dir.name} is not a JSON object")
    source(phone_dir / "files.csv", "phone-files", len(files), phone_dir, "phone/")
    for row in files:
        db.execute("INSERT INTO phone_files VALUES (?,?,?,?,?,?,?)",
                   (row.get("artefact", ""), row.get("phone_path", ""), row.get("saved_as", ""),
                    number(row.get("bytes")), row.get("modified_utc", ""), row.get("uid", ""), row.get("sha256", "")))
    source(phone_dir / "records.csv", "phone-records", len(records), phone_dir, "phone/")
    source(phone_dir / "phone.json", "phone-run", 1, phone_dir, "phone/")
    for row in records:
        db.execute("INSERT INTO phone_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (number(row.get("id")), row.get("artefact", ""), row.get("app", ""), row.get("category", ""),
                    row.get("phone_path", ""), row.get("source", ""), row.get("row", ""), row.get("time_utc", ""),
                    row.get("time_field", ""), row.get("summary", ""),
                    json.dumps(row["fields"], ensure_ascii=True, sort_keys=True),
                    json.dumps(row["match"], ensure_ascii=True, sort_keys=True),
                    json.dumps(row["sensitive"], ensure_ascii=True)))
    findings = ((fid, finder, jsonfile.loads(fields or "{}"))
                for fid, finder, fields in db.execute("SELECT id, finder, fields FROM findings ORDER BY id").fetchall())
    items = combine.link(((number(r.get("id")), r["match"]) for r in records), findings, links)
    for item in items:
        db.execute("INSERT INTO links (kind, label, value, status, how, ram_count, phone_count, finding_ids,"
                   " phone_record_ids) VALUES (?,?,?,?,?,?,?,?,?)",
                   (item.kind, item.label, item.value, item.status, item.how, item.ram_count, item.phone_count,
                    ",".join(str(i) for i in item.ram_ids), ",".join(str(i) for i in item.phone_ids)))
    found = combine.counts(items)
    meta = {"phone_run_folder": phone_dir.name, "phone_source_sha256": summary.get("source_sha256", ""),
            "phone_profile_sha256": (summary.get("profile") if isinstance(summary.get("profile"), dict) else {}).get("sha256", ""),
            "phone_records": len(records), "phone_files": len(files),
            "links_sha256": links.sha256, "links_partial_min": links.partial_min_length, "links_both": found[combine.BOTH],
            "links_ram_only": found[combine.RAM_ONLY], "links_storage_only": found[combine.STORAGE_ONLY]}
    return {"meta": meta, "summary": {"records": len(records), "files": len(files), "links": found},
            "items": items}


def main_args(args) -> int:
    try:
        summary = build(Path(args.run_folder), Path(args.out) if args.out else None,
                        emulator=bool(getattr(args, "emulator", False)))
    except BundleError as error:
        print(f"error: {error}")
        return 2
    print(f"bundle: {summary['bundle']}")
    print(f"sha256: {summary['sha256']}")
    print(f"findings: {summary['findings']:,} from {summary['sources']} source files")
    for label, count in summary["labels"].items():
        print(f"  {label}: {count:,}")
    for label, count in summary["temporary"].items():
        print(f"  {label}: {count:,}")
    for role, count in sorted(summary["roles"].items()):
        print(f"  {role} app: {count:,}")
    for name, where in summary["repeated"].items():
        print(f"note: {name} is in {len(where)} folders ({', '.join(where)}). The bundle keeps every copy; "
              "the run report reads at most one, from the folder its processing record names.")
    print(f"capture kind: {summary['capture_kind']} ({summary['capture_kind_basis']})")
    if summary.get("capture_kind_warning"):
        print(summary["capture_kind_warning"])
    if summary["host_data_hidden"] is not None:
        print(hostguard.SHORT_NOTICE)
        for finder, count in sorted(summary["clipboard_hidden"].items()):
            print(f"  {finder}: {hostguard.clipboard_line(count)}")
        for finder, count in sorted(summary["host_data_hidden"].items()):
            print(f"  {finder}: {hostguard.hidden_line(count)}")
    if summary["image_hashes"] != 1:
        print(f"image SHA-256: {summary['image_hashes']} different values in the run's records; none recorded as the image")
    return 0
