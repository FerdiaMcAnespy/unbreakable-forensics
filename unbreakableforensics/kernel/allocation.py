"""allocation: how the kernel gave physical RAM to one app.

For one process, chosen by PID or by name, the physical frames that its present pages occupy are read from its own
page tables with the same walk as ``app-memory`` and ``process-export`` (``appmem.runs`` over each region the kernel
lists). A frame mapped at more than one virtual address is counted once. The measure is:

- how many frames, how many runs of physically consecutive frames and how long each run is;
- the share of the app's frames that lie next to another of its own frames (a frame in a run of two or more);
- the same figures for 100 (``--draws``) seeded random spreads of the same number of frames over the same System RAM
  ranges (the image's own ranges), as a baseline: each figure's mean and its 5th and 95th percentiles over the draws.
  The seed is recorded so the baseline can be drawn again. This is a measurement of the spread of random placement,
  not a significance test;
- each of these for all the app's frames, for its private frames and, apart, for its shared file-cache frames (page
  class ``file`` in the kernel's page record), each group against its own random baseline;
- the kernel's page class (``pages.classify``, from ``struct page``) of the app's own frames and of the frames
  physically next to them that are not the app's: counts by class only, never contents.

Neighbouring frames are a measurement, not an association: see ``NOTE``.
"""

from __future__ import annotations

import bisect
import collections
import csv
import json
import random
import statistics
from pathlib import Path

from . import appmem

PAGE = appmem.PAGE
FORMAT = "unbreakableforensics-allocation/2"
DEFAULT_SEED = 2026
DEFAULT_DRAWS = 100
SHARED_CLASS = "file"  # file-backed page cache in pages.classify's first pass (shmem included)
STATISTICS = ("runs", "longest_run", "pages_beside_own", "share_beside_own")
PERCENTILES = "5th and 95th percentiles over the draws (statistics.quantiles, inclusive method)"
CSV_FIELDS = ["group", "section", "item", "app", "random_mean", "random_p5", "random_p95"]
NOTE = ("Neighbouring frames are a measurement, not an association. The kernel hands out free page frames from "
        "anywhere in RAM and moves and compresses them, so a frame physically next to one of this app's frames says "
        "nothing about who wrote it or about any link between the two. Each frame's class comes from the kernel's own "
        "page record (struct page), never from its position. The random baseline shows what the same number of "
        "frames spread at random over the same RAM ranges would give, as the mean and the 5th to 95th percentile range of "
        "seeded draws. That range is a measurement of how random placement varies, not a significance test, and no "
        "p-value is given. Shared file-cache frames are counted apart from the app's private frames, because the "
        "page cache is filled by file reads rather than by the app's own allocations. This describes where the "
        "app's pages lie; it does not test the rule that nothing is associated by proximity: the random baseline is "
        "spread evenly over all of RAM, while the kernel hands out memory in blocks, so an app sits above it "
        "whatever the rule, and the owner of a neighbouring frame is not read.")
LIMITS = [
    "Only pages present in the process's page tables are counted; swapped, zram and untouched pages are not.",
    "Shared file-cache frames (page class file, for example a library's code) are counted for this process although "
    "other processes may map them too; they are also given apart from the private frames.",
    "Private means every frame of the app that is not in the file cache; shmem is in the file cache at this pass.",
    "The page classes are those of pages.classify, before ram-map's later refinements (vmalloc and kernel pages "
    "mapped into a process stay in their first class).",
    "The System RAM ranges are the image's own ranges; for a raw image that is one range.",
]


class AllocationRefused(ValueError):
    """A named refusal."""


def app_frames(process, mappings, shift: int = 12) -> list[int]:
    """Sorted unique page frame numbers of the process's present pages, region by region. ``shift`` is the page
    map's (14 for 16 KiB frames): appmem.runs yields 4 KiB pieces, so a frame is counted once."""
    frames = set()
    for region in process.regions:
        for _va, addresses in appmem.runs(mappings, region.start, region.end):
            frames.update(address >> shift for address in addresses)
    return sorted(frames)


def measure(frames) -> dict:
    """Runs of physically consecutive frames and the share of frames beside another of the same set."""
    frames = sorted(set(frames))
    lengths: collections.Counter = collections.Counter()
    length, previous = 0, None
    for frame in frames:
        if previous is not None and frame == previous + 1:
            length += 1
        else:
            if length:
                lengths[length] += 1
            length = 1
        previous = frame
    if length:
        lengths[length] += 1
    beside = sum(size * count for size, count in lengths.items() if size > 1)
    return {"pages": len(frames), "runs": sum(lengths.values()), "longest_run": max(lengths, default=0),
            "pages_beside_own": beside, "share_beside_own": round(beside / len(frames), 6) if frames else None,
            "run_lengths": {str(size): lengths[size] for size in sorted(lengths)}}


def random_frames(count: int, bounds, seed: int) -> list[int]:
    """``count`` distinct frames drawn at random from the whole frames inside ``bounds`` (``(start, end)`` pairs)."""
    spans = [((low + PAGE - 1) // PAGE, high // PAGE) for low, high in bounds]
    spans = [(first, end) for first, end in spans if end > first]
    starts, total = [], 0
    for first, end in spans:
        starts.append(total)
        total += end - first
    if count > total:
        raise AllocationRefused(f"{count:,} frames do not fit in the {total:,} frames of the image's RAM ranges")
    rng = seed if isinstance(seed, random.Random) else random.Random(seed)
    picks = rng.sample(range(total), count)
    result = []
    for pick in picks:
        index = bisect.bisect_right(starts, pick) - 1
        result.append(spans[index][0] + pick - starts[index])
    return sorted(result)


def baseline(count: int, bounds, seed: int, draws: int) -> dict:
    """``draws`` seeded random spreads of ``count`` frames: each statistic's mean and 5th and 95th percentiles."""
    if draws < 2:
        raise AllocationRefused("--draws must be at least 2, so that percentiles can be given")
    rng = random.Random(seed)
    results = [measure(random_frames(count, bounds, rng)) for _ in range(draws)]
    summary = {}
    for key in STATISTICS:
        values = [result[key] for result in results]
        cuts = statistics.quantiles(values, n=20, method="inclusive")
        summary[key] = {"mean": round(statistics.fmean(values), 6), "p5": round(cuts[0], 6), "p95": round(cuts[-1], 6)}
    sizes = sorted({int(size) for result in results for size in result["run_lengths"]})
    run_lengths = {str(size): round(sum(r["run_lengths"].get(str(size), 0) for r in results) / draws, 6)
                   for size in sizes}
    return {"pages": count, "seed": seed, "draws": draws, "percentiles": PERCENTILES, "statistics": summary,
            "run_lengths_mean": run_lengths}


def split(frames, pm) -> dict:
    """The app's frames as all, private (not file cache) and shared file cache; only ``all`` without page classes."""
    groups = {"all": list(frames)}
    if pm is not None:
        groups["private"] = [frame for frame in frames if pm.name(frame) != SHARED_CLASS]
        groups["shared_file_cache"] = [frame for frame in frames if pm.name(frame) == SHARED_CLASS]
    return groups


def classes(frames, pm) -> dict:
    """The app's own frames and their physical neighbours that are not its own, counted by page class."""
    own = set(frames)
    neighbours = {n for frame in own for n in (frame - 1, frame + 1) if n not in own}
    count = collections.Counter
    return {"own": dict(count(pm.name(f) for f in own).most_common()),
            "neighbours": dict(count(pm.name(n) for n in neighbours).most_common()),
            "neighbour_frames": len(neighbours)}


def build(process, mappings, bounds, pm, seed: int, info: dict, draws: int = DEFAULT_DRAWS, walk=None) -> dict:
    """The allocation document for one process; ``walk`` is the task-list walk's record (``TaskReader.walk``)."""
    from .tasks import walk_sentence

    frames = app_frames(process, mappings, getattr(pm, "shift", 12))
    if not frames:
        raise AllocationRefused(f"process {process.pid} has no present pages in its page tables")
    groups = {name: {"app": measure(group),
                     "random_baseline": baseline(len(group), bounds, seed, draws) if group else None}
              for name, group in split(frames, pm).items()}
    return {
        "format": FORMAT,
        "image": {"name": info["image_name"], "sha256": info["image_sha256"], "after": info["image_after"]()},
        "tool": {"id": info["tool"], "commit": info.get("commit")},
        "options": info.get("options", {}),
        "kernel": info.get("kernel", {}),
        "process": {"pid": process.pid, "parent_pid": process.ppid, "comm": process.comm,
                    "name": process.argv0 or process.comm, "uid": process.uid, "found_by": process.found_by},
        "process_list": dict(walk or {}),
        "process_list_warning": walk_sentence(walk),
        "ram_ranges": [{"start": f"0x{low:x}", "end": f"0x{high:x}"} for low, high in bounds],
        "groups": groups,
        "page_classes": classes(frames, pm) if pm is not None else None,
        "note": NOTE,
        "limits": LIMITS,
    }


def csv_rows(document: dict) -> list[dict]:
    rows = []
    for group, found in document["groups"].items():
        app, base = found["app"], found["random_baseline"] or {}
        rows.append({"group": group, "section": "summary", "item": "pages", "app": app["pages"],
                     "random_mean": base.get("pages", "")})
        for key in STATISTICS:
            spread = base.get("statistics", {}).get(key, {})
            rows.append({"group": group, "section": "summary", "item": key, "app": app[key],
                         "random_mean": spread.get("mean", ""), "random_p5": spread.get("p5", ""),
                         "random_p95": spread.get("p95", "")})
        means = base.get("run_lengths_mean", {})
        for size in sorted(set(app["run_lengths"]) | set(means), key=int):
            rows.append({"group": group, "section": "run_length", "item": size, "app": app["run_lengths"].get(size, 0),
                         "random_mean": means.get(size, 0) if base else ""})
    found = document["page_classes"] or {}
    for section in ("own", "neighbours"):
        for name, count in found.get(section, {}).items():
            rows.append({"group": "all", "section": f"{section}_class", "item": name, "app": count})
    if document.get("process_list_warning"):
        rows.append({"group": "", "section": "warning", "item": document["process_list_warning"]})
    rows.append({"group": "", "section": "note", "item": NOTE})
    return rows


def write(document: dict, out) -> None:
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    with open(out / "allocation.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS, restval="")
        writer.writeheader()
        writer.writerows(csv_rows(document))
    (out / "allocation.json").write_text(json.dumps(document, indent=2), encoding="utf-8")


def pick(processes, pid=None, name=None, walk=None):
    """The one process with memory chosen by ``pid`` or by ``name`` (as ``app-memory --name`` matches)."""
    from .tasks import walk_sentence

    unlisted = (". " + walk_sentence(walk)) if walk_sentence(walk) else ""
    if pid is not None:
        found = [p for p in processes if p.pid == pid]
        if not found:
            raise AllocationRefused(f"no process with PID {pid} in the kernel's process list{unlisted}")
    else:
        found = [p for p in processes if p.mm and appmem.chosen(p, (), (name,))]
        if not found:
            raise AllocationRefused(f"no process with memory matches the name {name!r}{unlisted}")
        if len(found) > 1:
            pids = ", ".join(str(p.pid) for p in found)
            raise AllocationRefused(f"the name {name!r} matches {len(found)} processes (PIDs {pids}); choose one with --pid")
    process = found[0]
    if not process.mm:
        raise AllocationRefused(f"process {process.pid} is a kernel thread with no user memory")
    return process


def from_image(image, info: dict, pid=None, name=None, seed: int = DEFAULT_SEED, progress=None,
               kallsyms_text=None, btf_data=None, draws: int = DEFAULT_DRAWS) -> dict:
    """Walk ``image`` as ram-map does, choose one process and return its allocation document."""
    from . import files, pages, tasks
    from . import profile as profile_mod
    from .memory import PhysicalMemory
    from .rammap import supported

    def step(message):
        if progress:
            progress(message)

    memory = PhysicalMemory(image)
    try:
        step("finding the kernel's types and symbols in the capture")
        profile = profile_mod.build(memory, kallsyms_text, btf_data)
        supported(profile)
        step("reading the kernel's page records")
        pm, ctx = pages.classify(profile)
        step("listing processes and their memory regions")
        reader = tasks.TaskReader(ctx)
        reader.index_nodes(pm)
        reader.index_vmas(pm)
        processes = reader.processes()
        processes += reader.pid_table_processes(processes, profile)
        tasks.attribute(ctx, processes, pm, files.PathResolver(ctx), reader, with_files=False)
        process = pick(processes, pid, name, reader.walk)
        pgd = reader.pgd_pa(process)
        if pgd is None:
            raise AllocationRefused(f"the page table of process {process.pid} cannot be read")
        step(f"reading the page tables of process {process.pid}")
        mappings = sorted(ctx.arch.user_mappings(ctx.memory, pgd))
        info = dict(info, kernel=profile.describe())
        return build(process, mappings, memory.range_bounds(), pm, seed, info, draws, reader.walk)
    finally:
        memory.close()
