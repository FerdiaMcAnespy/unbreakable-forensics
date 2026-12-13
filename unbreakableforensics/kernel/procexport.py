"""process-export: one process's memory as plain files, for Ghidra or IDA.

This follows the rules of the viewer's kernel-code export (``viewer/src/export.rs``):

- the bytes are exactly as captured, and no byte that was not captured is written;
- a refusal writes nothing;
- the folder is new each time: an existing folder is refused, and there is no overwrite;
- a record beside the bytes names the image (its SHA-256), the tool and the hash of each file.

For one process (chosen by PID) each memory region the kernel lists is read through the process's own page
tables. Every run of present pages that sit next to each other in one region is written as one file,
``runs/<start>-<end>.bin``, so a file's first byte is at its start address and there is no gap inside a file. A
page that is not present (never touched, swapped, compressed in zram, or not mapped) ends the run, and a page whose
physical frame the image does not hold ends it too. Nothing is filled in: ``pages.csv`` says which pages are
missing and why. Present pages are listed one per row; a stretch of missing pages is one row with a page count,
because a reserved region can hold millions of them.

Regions found only as freed objects are listed in ``process.json`` and not exported, because the page tables no
longer describe them. Pages swapped to zram are not decompressed. The kernel half of the address space is not part
of a process export. This is plain run files only; an ELF core file is not written.

Files written: ``runs/*.bin``, ``pages.csv``, ``process.json`` and ``SHA256SUMS`` (written last, over every other
file). The case log entry is added by the command afterwards and is not in ``SHA256SUMS``, because it records the
hash of ``SHA256SUMS`` itself.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import shutil
import time
from pathlib import Path

from . import appmem

PAGE = appmem.PAGE
FORMAT = "unbreakableforensics-process-export/1"
DEFAULT_MAX_BYTES = 4 * 1024 ** 3  # the design's recommended limit on present pages
PAGES_FIELDS = ["virtual_address", "pages", "present", "physical_address", "run_file", "reason"]
REASON_NOT_PRESENT = "not present (not in the page tables: never touched, swapped, in zram, or not mapped)"
REASON_NOT_IN_IMAGE = "present in the page tables, but the image does not hold that physical page"
LIMITS = [
    "Pages swapped to zram are not decompressed and are not in any run file.",
    "A page that is not present is listed as not present and is never filled in; no run file holds zeros for it.",
    "A run ends at a gap and at the end of a memory region, so a file holds the pages of one region only.",
    "Regions found only as freed objects are listed and not exported.",
    "The kernel half of the address space is not part of this export.",
    "The bytes show what was in the process's memory at capture time, not who wrote them or when.",
]


class ExportRefused(ValueError):
    """A named refusal. Nothing was written."""


def _hex(address: int) -> str:
    return f"0x{address:016x}"


def _name(process) -> str:
    return process.argv0 or process.comm


def _plan(process, mappings) -> tuple[list, int]:
    """For each region of the process, ``(region, runs)``, and the total of present pages in all of them."""
    plan = []
    total = 0
    for region in process.regions:
        runs = list(appmem.runs(mappings, region.start, region.end))
        total += sum(len(frames) for _va, frames in runs)
        plan.append((region, runs))
    return plan, total


def _sha(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class _Run:
    """One run file being written: bytes go to a temporary name until the run's end is known."""

    def __init__(self, path: Path, start: int):
        self.path = path
        self.start = start
        self.handle = open(path, "wb")
        self.digest = hashlib.sha256()
        self.rows: list = []

    def add(self, page: bytes, row: dict) -> None:
        self.handle.write(page)
        self.digest.update(page)
        self.rows.append(row)


def _write_region(memory, region, runs, staging: Path, rows: list, files: list) -> int:
    """Write the run files of one region, add its rows to ``rows`` and its files to ``files``; return pages written."""
    written = 0
    cursor = region.start

    def missing(start: int, end: int, reason: str) -> None:
        if end > start:
            rows.append({"virtual_address": _hex(start), "pages": (end - start) // PAGE, "present": "no",
                         "physical_address": "", "run_file": "", "reason": reason})

    def close(run) -> None:
        if run is None:
            return
        run.handle.close()
        count = len(run.rows)
        end = run.start + count * PAGE
        name = f"runs/{_hex(run.start)}-{_hex(end)}.bin"
        os.replace(run.path, staging / name)
        for row in run.rows:
            row["run_file"] = name
        rows.extend(run.rows)
        files.append({"file": name, "start": _hex(run.start), "end": _hex(end), "length": count * PAGE,
                      "pages": count, "sha256": run.digest.hexdigest(), "region_start": _hex(region.start)})

    for run_va, frames in runs:
        missing(cursor, run_va, REASON_NOT_PRESENT)
        run = None
        try:
            for number, pa in enumerate(frames):
                page_va = run_va + number * PAGE
                try:
                    page = memory.read(pa, PAGE)
                except (ValueError, OSError):
                    page = b""
                if len(page) != PAGE:
                    close(run)
                    run = None
                    missing(page_va, page_va + PAGE, REASON_NOT_IN_IMAGE)
                    continue
                if run is None:
                    run = _Run(staging / "runs" / f"run-{len(files):06d}.tmp", page_va)
                run.add(page, {"virtual_address": _hex(page_va), "pages": 1, "present": "yes",
                               "physical_address": _hex(pa), "run_file": "", "reason": ""})
                written += 1
        except BaseException:
            # Close the open run file first: Windows cannot remove a folder holding an open file.
            if run is not None:
                run.handle.close()
            raise
        close(run)
        cursor = run_va + len(frames) * PAGE
    missing(cursor, region.end, REASON_NOT_PRESENT)
    return written


def _rename_folder(source: Path, target: Path, tries: int = 20, pause: float = 0.1) -> None:
    """Rename the finished staging folder to its final name.

    On Windows a folder rename can be refused for a moment (PermissionError) while
    another program, such as a virus scanner or the search indexer, still holds a
    file it has just seen written. Retry for up to ``tries * pause`` seconds, then
    give up with the last error.
    """
    for attempt in range(tries):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == tries - 1:
                raise
            time.sleep(pause)


def write_export(memory, process, mappings, out, info: dict, max_bytes: int = DEFAULT_MAX_BYTES) -> dict:
    """Write one process's export into the new folder ``out``; return the process.json document.

    ``info`` holds ``image_name``, ``image_sha256``, ``image_after`` (a function that returns the image's hash
    record once all reads are done), ``tool``, ``commit``, ``options``, ``kernel`` and ``process_list`` (the
    task-list walk's record).
    Every refusal is raised before anything is written; if a write fails, the half-written folder is removed.
    """
    out = Path(out)
    if max_bytes < PAGE:
        raise ExportRefused("--max-bytes must be at least one page (4096)")
    if out.exists() or out.is_symlink():
        raise ExportRefused(f"the output folder {out} already exists; choose a new folder (there is no --overwrite)")
    staging = out.with_name(out.name + ".partial")
    if staging.exists() or staging.is_symlink():
        raise ExportRefused(f"{staging} exists from an earlier run; nothing was written")
    if not process.mm:
        raise ExportRefused(f"process {process.pid} is a kernel thread with no user memory")
    plan, total = _plan(process, mappings)
    if total * PAGE > max_bytes:
        raise ExportRefused(f"process {process.pid} has {total:,} present pages ({total * PAGE:,} bytes), above the "
                            f"limit of {max_bytes:,} bytes; raise it with --max-bytes if you mean to export that much")
    (staging / "runs").mkdir(parents=True)
    try:
        rows: list = []
        files: list = []
        regions = []
        for region, runs in plan:
            before = len(files)
            present = _write_region(memory, region, runs, staging, rows, files)
            pages_in_region = (region.end - region.start) // PAGE
            regions.append({"start": _hex(region.start), "end": _hex(region.end), "permissions": region.perms,
                            "name": region.name, "backing_file": region.name if region.name.startswith("/") else "",
                            "source": region.source, "pages": pages_in_region, "pages_written": present,
                            "pages_not_written": pages_in_region - present, "run_files": len(files) - before})
        with open(staging / "pages.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=PAGES_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        written = sum(item["pages"] for item in files)
        document = {
            "format": FORMAT,
            "image": {"name": info["image_name"], "sha256": info["image_sha256"], "after": info["image_after"]()},
            "tool": {"id": info["tool"], "commit": info.get("commit")},
            "capture_kind": info.get("capture_kind") or {"kind": "unknown", "basis": "not recorded"},
            "options": info.get("options", {}),
            "kernel": info.get("kernel", {}),
            "process_list": info.get("process_list", {}),
            "process": {"pid": process.pid, "parent_pid": process.ppid, "comm": process.comm, "name": _name(process),
                        "uid": process.uid, "exe_path": process.exe_path, "threads": process.threads,
                        "found_by": process.found_by},
            "regions": regions,
            "freed_regions_not_exported": [{"start": _hex(r.start), "end": _hex(r.end), "permissions": r.perms,
                                            "name": r.name, "source": r.source} for r in process.earlier_regions],
            "runs": files,
            "totals": {"run_files": len(files), "pages_written": written, "bytes_written": written * PAGE,
                       "pages_not_written": sum(r["pages"] for r in regions) - written},
            "limits": LIMITS,
        }
        (staging / "process.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
        names = sorted([item["file"] for item in files] + ["pages.csv", "process.json"])
        lines = "".join(f"{_sha(staging / name)}  {name}\n" for name in names)
        (staging / "SHA256SUMS").write_text(lines, encoding="utf-8", newline="\n")
        _rename_folder(staging, out)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return document


def export_from_image(image, pid: int, out, info: dict, max_bytes: int = DEFAULT_MAX_BYTES, progress=None,
                      kallsyms_text=None, btf_data=None) -> dict:
    """Find process ``pid`` in a ram-map style walk of ``image`` and write its export into the new folder ``out``."""
    from . import files, pages, tasks
    from . import profile as profile_mod
    from .memory import PhysicalMemory
    from .rammap import supported

    def step(message):
        if progress:
            progress(message)

    if Path(out).exists():
        raise ExportRefused(f"the output folder {out} already exists; choose a new folder (there is no --overwrite)")
    memory = PhysicalMemory(image)
    try:
        step("finding the kernel's types and symbols in the capture")
        profile = profile_mod.build(memory, kallsyms_text, btf_data)
        supported(profile)
        step("reading the kernel's page records")
        pm, ctx = pages.classify(profile)
        step("listing processes and their memory regions")
        paths = files.PathResolver(ctx)
        reader = tasks.TaskReader(ctx)
        reader.index_nodes(pm)
        reader.index_vmas(pm)
        processes = reader.processes()
        processes += reader.pid_table_processes(processes, profile)
        tasks.attribute(ctx, processes, pm, paths, reader, with_files=False)
        process = next((p for p in processes if p.pid == pid), None)
        if process is None:
            unlisted = (". " + tasks.walk_sentence(reader.walk)) if tasks.walk_sentence(reader.walk) else ""
            raise ExportRefused(f"no process with PID {pid} in the kernel's process list{unlisted}")
        if not process.mm:
            raise ExportRefused(f"process {pid} is a kernel thread with no user memory")
        pgd = reader.pgd_pa(process)
        if pgd is None:
            raise ExportRefused(f"the page table of process {pid} cannot be read")
        step(f"reading the pages of process {pid} {_name(process)}")
        mappings = sorted(ctx.arch.user_mappings(ctx.memory, pgd))
        info = dict(info, kernel=profile.describe(), process_list=dict(reader.walk or {}))
        return write_export(ctx.memory, process, mappings, out, info, max_bytes)
    finally:
        memory.close()
