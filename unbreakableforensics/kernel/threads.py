"""Every thread, with where its code was running.

For each thread of each process: its ID, name, state, start time, and the memory region its saved user program
counter falls in (kernel/unbacked.py reads the counter from the registers saved at the top of the thread's kernel
stack). The counter is where the thread was when it last entered the kernel; a thread running on a CPU during the
capture may have moved on. A thread's start routine is kept in user-space thread data, not in a kernel record, so
it is not read (the plan dropped it after the review). Threads running in executable memory that no file backs
are the unbacked_exec check's indicators; this table lists every thread so they can be read in context.
Standard library only.
"""

from __future__ import annotations

import bisect
import collections

from .tasks import _state
from .unbacked import SavedPc

FIELDS = ["pid", "tid", "thread", "state", "start_seconds", "pc_region", "pc_region_kind", "pc_read"]
MAX_ROWS = 200_000


def rows(reader, processes, disclose) -> tuple[list[dict], dict]:
    """(one row per thread, a summary)."""
    ctx, o = reader.ctx, reader.o
    pcs = SavedPc(ctx)
    found: list[dict] = []
    kinds: collections.Counter = collections.Counter()
    seen: set[int] = set()
    for process in processes:
        if not getattr(process, "task", 0) or process.task in seen:
            continue
        regions = sorted(process.regions, key=lambda r: r.start)
        starts = [r.start for r in regions]
        for task in reader.thread_tasks(process.task):
            if task in seen:
                continue
            seen.add(task)
            raw = ctx.read_kva(task + o["comm"], 16) or b""
            boot = reader._int(task + o["start_boottime"], "<Q")
            pc, why = pcs.read(task)
            region_name, region_kind = "", ""
            if pc is not None:
                at = bisect.bisect_right(starts, pc) - 1
                if at >= 0 and regions[at].end > pc:
                    region = regions[at]
                    region_kind = "file" if region.name.startswith("/") else "memory with no file"
                    region_name = disclose(region.name) if region.name.startswith("/") else (region.name or "[anon]")
                else:
                    region_kind = "no region recorded"
            kinds[region_kind or "not read"] += 1
            if len(found) < MAX_ROWS:
                found.append({"pid": process.pid, "tid": reader._int(task + o["pid"]),
                              "thread": raw.split(b"\0")[0].decode("utf-8", "replace"),
                              "state": _state(reader._int(task + o["state"], "<I"), reader._int(task + o["exit_state"])),
                              "start_seconds": round(boot / 1e9, 3) if boot is not None else "",
                              "pc_region": region_name, "pc_region_kind": region_kind, "pc_read": why or "read"})
    summary = {"threads": len(seen), "by_where_the_pc_is": dict(kinds.most_common()),
               "note": "the saved program counter is where a thread was when it last entered the kernel"}
    return found, summary


def csv_rows(found: list[dict]):
    yield FIELDS
    for row in found:
        yield [row[name] for name in FIELDS]
