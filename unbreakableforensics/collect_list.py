"""Files to collect from a phone after a RAM capture (milestone 2.1 of the 3.0.0 roadmap).

Reads a finished RAM map folder and lists, for every process the RAM map flagged, the files worth pulling from
the phone's storage: the program it started from, its open files, its app's install and data folders and its
parents' programs. Open files that are deleted or memory-only (memfd) are always listed, because they can be
code that never stayed on storage (decided 2 December 2026). For a kernel-level finding it adds the boot
partitions and the root tools' folder. Nothing is read from a phone here: the list is what a later pull
(milestone 2.8) would fetch. Given a storage copy's ``files.csv`` (phone/capture.py), each path is marked present,
with its SHA-256, or not present. Standard library only.

A process is flagged when it has a row in process-indicators.csv, a not-labelled row in unbacked-exec.csv, a
row in process-trees.csv, a hidden process check (K7) indicator in kernel-checks.json, or a K7 row in a run the
task list as copied skips, which K7 lists without counting it as an indicator. Being on the list says
only that the RAM map pointed at it; it is not a finding.
"""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

from .kernel.pidtable import SKIPPED_RUN
from . import jsonfile

FIELDS = ["pid", "process", "why_flagged", "kind", "path", "on_storage", "sha256"]
# Only an Android package name may become /data/data/<name>: the process name comes from the phone.
PACKAGE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
# Kernel pseudo file systems: reading a file there can block (/proc/kmsg) or consume data (trace_pipe).
PSEUDO = ("/proc/", "/sys/", "/dev/")


def safe_path(path: str) -> bool:
    """An absolute path with no . or .. part, outside the pseudo file systems (boot partitions excepted)."""
    if not path.startswith("/") or any(part in (".", "..") for part in path.split("/")):
        return False
    if path.startswith("/dev/block/by-name/"):
        return True
    return not path.startswith(PSEUDO)
BOOT_PARTITIONS = ("boot_a", "boot_b", "init_boot_a", "init_boot_b", "vendor_boot_a", "vendor_boot_b")
ROOT_TOOL_FOLDERS = ("/data/adb",)  # Magisk, KernelSU and APatch keep their modules and state here
KERNEL_CHECKS = ("syscall_table", "hook_tables", "exception_vectors", "module_checks", "kernel_text")
NOTE = ("A file on this list is one the RAM map pointed at, not a finding. Deleted and memory-only open files "
        "are listed because they can be code that never stayed on storage; they cannot be pulled by path.")


def _rows(path: Path) -> list[dict]:
    try:
        with open(path, newline="", encoding="utf-8") as handle:
            return list(csv.DictReader(handle))
    except OSError:
        return []


def flagged(ram_dir: Path) -> dict[str, list[str]]:
    """{pid: [why]} for every process the RAM map flagged."""
    why: dict[str, list[str]] = {}

    def add(pid, reason):
        if pid not in (None, ""):
            why.setdefault(str(pid), [])
            if reason not in why[str(pid)]:
                why[str(pid)].append(reason)

    for row in _rows(ram_dir / "process-indicators.csv"):
        add(row.get("pid"), f"process indicator: {row.get('rule', '')}")
    for row in _rows(ram_dir / "unbacked-exec.csv"):
        if not (row.get("known_normal") or "").strip():  # the column names the known normal kind, or is empty
            add(row.get("pid"), "executable memory with no file")
    for row in _rows(ram_dir / "process-trees.csv"):
        add(row.get("pid"), f"process tree: {row.get('rule', '')}")
    try:
        checks = jsonfile.loads((ram_dir / "kernel-checks.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        checks = {}
    hidden = checks.get("hidden_processes") or {}
    for row in hidden.get("indicators") or []:
        add(row.get("pid"), "hidden process check")
    for row in hidden.get("rows") or []:  # listed but not counted as indicators (3.0 review): still worth a look
        if row.get("kind") == SKIPPED_RUN:
            add(row.get("pid"), "hidden process check: in a run the task list as copied skips (not an indicator)")
    return why


def kernel_flagged(ram_dir: Path) -> list[str]:
    """The kernel-level checks that found an indicator."""
    try:
        checks = jsonfile.loads((ram_dir / "kernel-checks.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [name for name in KERNEL_CHECKS if (checks.get(name) or {}).get("status") == "found an indicator"]


def _app_folders(regions: list[dict]) -> list[str]:
    """The /data/app install folders a process maps (up to the package folder)."""
    found = []
    for row in regions:
        name = row.get("name") or ""
        if name.startswith("/data/app/"):
            parts = name.split("/")
            if len(parts) > 4:
                folder = "/".join(parts[:5])
                if folder not in found:
                    found.append(folder)
    return found


def build(ram_dir: Path, storage_files: Path | None = None) -> tuple[list[dict], list[str]]:
    """(rows, notes) for the RAM map folder ``ram_dir``."""
    ram_dir = Path(ram_dir)
    processes = {row.get("pid"): row for row in _rows(ram_dir / "processes.csv")}
    open_files = _rows(ram_dir / "open-files.csv")
    regions = _rows(ram_dir / "regions.csv")
    why = flagged(ram_dir)
    rows: list[dict] = []

    def add(pid, process, reasons, kind, path):
        if path and not any(r["pid"] == pid and r["path"] == path and r["kind"] == kind for r in rows):
            rows.append({"pid": pid, "process": process, "why_flagged": "; ".join(reasons), "kind": kind,
                         "path": path, "on_storage": "", "sha256": ""})

    for pid in sorted(why, key=lambda value: int(value) if value.isdigit() else 0):
        proc = processes.get(pid) or {}
        name, reasons = proc.get("name", ""), why[pid]
        exe = proc.get("exe_path", "")
        if safe_path(exe):
            add(pid, name, reasons, "program", exe)
        for row in open_files:
            if row.get("pid") != pid:
                continue
            path = row.get("name") or ""
            if "(deleted)" in path or path.startswith("/memfd:"):
                add(pid, name, reasons, "deleted or memory-only open file (not pullable by path)", path)
            elif row.get("kind") == "file" and safe_path(path):
                add(pid, name, reasons, "open file", path)
        for folder in _app_folders([r for r in regions if r.get("pid") == pid]):
            if safe_path(folder):
                add(pid, name, reasons, "app install folder", folder)
        package = name.split(":")[0]
        if PACKAGE.match(package) and int(proc.get("uid") or 0) >= 10000:
            add(pid, name, reasons, "app data folder", f"/data/data/{package}")
        for parent_pid in [part.strip() for part in (proc.get("parent_chain") or "").split(">")][1:]:
            parent = processes.get(parent_pid) or {}
            if safe_path(parent.get("exe_path") or ""):
                add(pid, name, reasons, f"parent program (PID {parent_pid})", parent["exe_path"])
    kernel = kernel_flagged(ram_dir)
    if kernel:
        reasons = [f"kernel check: {name}" for name in kernel]
        for partition in BOOT_PARTITIONS:
            add("", "", reasons, "boot partition", f"/dev/block/by-name/{partition}")
        for folder in ROOT_TOOL_FOLDERS:
            add("", "", reasons, "root tool folder", folder)
    notes = [NOTE]
    if storage_files is not None:
        stored = {row.get("path"): row.get("sha256", "") for row in _rows(Path(storage_files))}
        for row in rows:
            if row["kind"].startswith("deleted"):
                row["on_storage"] = "not applicable"
            elif row["path"] in stored:
                row["on_storage"], row["sha256"] = "present", stored[row["path"]]
            else:
                row["on_storage"] = "not present in the storage copy"
        notes.append(f"Matched against the storage copy's file list {Path(storage_files).name}: a path not in "
                     "it may still exist on the phone outside what was copied.")
    if not why and not kernel:
        notes.append("The RAM map flagged no process and no kernel check found an indicator, so nothing is listed.")
    return rows, notes


def write(rows: list[dict], notes: list[str], out: Path, record: dict | None = None) -> dict:
    """Write collect-list.csv, collect-list.md and collect-list.json (``record``: tool, commit, inputs) into
    ``out``, which may already hold the case log."""
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "collect-list.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    lines = ["# Files to collect", "", *notes, "", "| PID | Process | Why flagged | Kind | Path | On storage |",
             "|---|---|---|---|---|---|"]
    for row in rows:
        cells = [row["pid"], row["process"], row["why_flagged"], row["kind"], row["path"], row["on_storage"]]
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in cells) + " |")
    (out / "collect-list.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    counts = {"rows": len(rows), "processes": len({row["pid"] for row in rows if row["pid"]})}
    (out / "collect-list.json").write_text(json.dumps(dict(record or {}, counts=counts, notes=notes), indent=2),
                                           encoding="utf-8")
    return counts
