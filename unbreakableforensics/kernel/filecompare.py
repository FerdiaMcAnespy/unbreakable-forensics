"""Code in RAM against the phone's own files.

For every executable, private, file-backed region, each resident page that is the file's own page-cache page is
compared with the same 4 KiB of that file as pulled from the phone (milestone 2.8, ``pull``). A difference means
the cached code is not what the pull read.

What this can and cannot show (the review of the plan, 5 December 2026): the pull reads each file with
``sha256sum`` and ``cat``, and both go through the phone's own page cache. So a page that was changed in RAM and was
still cached when the pull ran reads back changed, and the comparison says "match". What it does show is the page
cache at capture time against the phone kernel's view of the file when it was pulled, minutes later. A kernel
rootkit can filter any read on a live phone. Each compared file records how it was read.

Only pages that are up to date and neither dirty nor under writeback are compared (page flags from the BTF's
``enum pageflags``); the last page only up to the file's size; a file whose size in the kernel's inode differs from
the pulled length is skipped as changed since the capture. Each difference says how many bytes differ, and carries
the capture trust mark. Standard library only.
"""

from __future__ import annotations

import bisect
import csv
import struct
from pathlib import Path

from .codepages import PAGE, VM_EXEC, VM_SHARED, Offsets, _optional, _page
from .pages import record_va

THROUGH_CACHE = "through the phone's page cache (sha256sum and cat)"
MATCH, DIFFERS = "match", "differs"
DIRTY = "not compared: the cached page is dirty or under writeback (a code file's page being written is listed)"
MAX_ROWS = 5000


def pulled_files(pull_dir: Path) -> tuple[dict[str, dict], list[str]]:
    """{phone path: {"local": Path, "bytes": int, "read": str}} for files the pull read consistently, and notes."""
    notes, found = [], {}
    table = pull_dir / "pull.csv"
    if not table.is_file():
        return {}, [f"{pull_dir.name} has no pull.csv"]
    with open(table, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if row.get("result") != "match" or not row.get("local_path"):
                continue  # a file that changed between hash and copy, or was not read, is not a reference
            local = pull_dir / row["local_path"]
            if local.is_file():
                # A pull made before the direct read has no "read" column: it read through the cache.
                found[row["phone_path"]] = {"local": local, "bytes": local.stat().st_size,
                                            "read": row.get("read") or THROUGH_CACHE}
    if not found:
        notes.append("no file in the pull was read consistently (result 'match')")
    return found, notes


def compare(ctx, processes, reader, pulled: dict[str, dict]) -> tuple[dict, list[dict]]:
    """(check section, rows): each cached code page of a pulled file against the file's bytes."""
    o = Offsets(ctx.p)
    i_size = _optional(ctx.p, "inode", "i_size")
    try:
        flags = ctx.p.enum("pageflags")
    except Exception:  # noqa: BLE001 - recorded as unknown
        flags = {}
    needed = [name for name in ("PG_uptodate", "PG_dirty", "PG_writeback") if name not in flags]
    missing = o.missing + (["inode.i_size"] if i_size is None else []) + needed
    if missing or o.f_inode is None:
        reason = "the profile has no " + ", ".join(missing or ["file.f_inode"])
        return {"status": "unknown", "summary": f"unknown ({reason})", "reason": reason, "counts": {}}, []
    uptodate, dirty, writeback = (1 << flags[name] for name in ("PG_uptodate", "PG_dirty", "PG_writeback"))
    counts = {"files": 0, "pages_compared": 0, "match": 0, "differs": 0, "not_up_to_date": 0, "dirty_or_writeback": 0,
              "skipped_size_changed": 0, "not_cached_page": 0}
    rows, done, sizes_checked = [], set(), {}
    for process in processes:
        if not process.mm:
            continue
        regions = [r for r in process.regions if r.vma and r.flags & VM_EXEC and not r.flags & VM_SHARED
                   and r.name in pulled]
        details = []
        for region in regions:
            data = ctx.read_kva(region.vma, max(o.vm_pgoff, o.vm_file) + 8)
            if data is None:
                continue
            file = struct.unpack_from("<Q", data, o.vm_file)[0]
            inode = ctx.u64(file + o.f_inode) if file else None
            if not inode:
                continue
            if region.name not in sizes_checked:
                size = ctx.u64(inode + i_size)
                same = size == pulled[region.name]["bytes"]
                sizes_checked[region.name] = same
                counts["files"] += 1
                if not same:
                    counts["skipped_size_changed"] += 1
            if sizes_checked[region.name]:
                details.append((region, struct.unpack_from("<Q", data, o.vm_pgoff)[0], ctx.u64(file + o.f_mapping)))
        if not details:
            continue
        details.sort(key=lambda item: item[0].start)
        starts = [item[0].start for item in details]
        pgd_pa = reader.pgd_pa(process)
        if pgd_pa is None:
            continue
        frame = ctx.frame  # page frames of the kernel's own size
        for va, pa, size in ctx.arch.user_mappings(ctx.memory, pgd_pa):
            for step in range(0, size, frame):
                address = va + step
                at = bisect.bisect_right(starts, address) - 1
                if at < 0 or details[at][0].end <= address:
                    continue
                region, pgoff, file_mapping = details[at]
                index = pgoff + ((address - region.start) >> ctx.shift)
                if (region.name, index) in done:
                    continue  # the same cached page is mapped by many processes; compare it once
                done.add((region.name, index))
                pfn = (pa + step) >> ctx.shift
                record = _page(ctx, o, pfn)
                if record is None or record[0] != file_mapping or record[1] != index:
                    counts["not_cached_page"] += 1  # a private copy, another file's page, or unreadable (V4.2)
                    continue
                raw = ctx.read_kva(record_va(ctx, pfn), 8)
                page_flags = struct.unpack_from("<Q", raw, 0)[0] if raw else 0
                if not page_flags & uptodate:
                    counts["not_up_to_date"] += 1
                    continue
                if page_flags & (dirty | writeback):
                    counts["dirty_or_writeback"] += 1
                    if len(rows) < MAX_ROWS:
                        rows.append({"pid": process.pid, "process": process.comm, "file": region.name,
                                     "file_offset": index * frame, "result": DIRTY, "bytes_differing": "",
                                     "read": pulled[region.name]["read"],
                                     "flags": ("dirty " if page_flags & dirty else "")
                                     + ("writeback" if page_flags & writeback else "")})
                    continue
                reference = pulled[region.name]
                with open(reference["local"], "rb") as handle:
                    handle.seek(index * frame)
                    expected = handle.read(frame)
                try:
                    actual = ctx.memory.read(pa + step, len(expected))
                except ValueError:
                    continue
                counts["pages_compared"] += 1
                differing = sum(1 for a, b in zip(actual, expected) if a != b) + abs(len(actual) - len(expected))
                result = MATCH if not differing else DIFFERS
                counts["match" if result == MATCH else "differs"] += 1
                if result == DIFFERS and len(rows) < MAX_ROWS:
                    rows.append({"pid": process.pid, "process": process.comm, "file": region.name,
                                 "file_offset": index * frame, "result": result, "bytes_differing": differing,
                                 "read": reference["read"], "flags": ""})
    status = "found an indicator" if counts["differs"] else "none found in what was read"
    summary = (f"{status}: {counts['pages_compared']:,} cached code pages of {counts['files']:,} pulled files compared: "
               f"{counts['match']:,} match, {counts['differs']:,} differ; files read "
               + "; ".join(sorted({p["read"] for p in pulled.values()}) or {THROUGH_CACHE}))
    return {"status": status, "summary": summary, "result": summary, "reason": "", "counts": counts,
            "indicators": [{"pid": r["pid"], "process": r["process"], "file_offset": r["file_offset"],
                            "bytes_differing": r["bytes_differing"], "result": "not explained"}
                           for r in rows if r["result"] == DIFFERS][:200],
            "notes": ["A page that matches proves little when the file was read through the phone's page cache: a "
                      "changed page still cached reads back changed.",
                      "A kernel rootkit can filter any read on a live phone.",
                      "Files whose size in the kernel differs from the pulled length are skipped as changed since "
                      "the capture."]}, rows


def csv_rows(rows: list[dict], show_paths: bool):
    from .rammap import disclose_path

    yield ["pid", "process", "file", "file_offset", "result", "bytes_differing", "page_flags", "read", "functions"]
    for row in rows:
        yield [row["pid"], row["process"], disclose_path(row["file"], show_paths), row["file_offset"], row["result"],
               row["bytes_differing"], row.get("flags", ""), row["read"], row.get("functions", "")]
