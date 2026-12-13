"""Capture trust: kernel records the tool reads twice, and whether the two copies agree.

A live capture copies memory while the phone runs, so two records of the same thing can disagree in one image.
When they do, they were not consistent as copied: change during the capture, tampering or a reading error in the
tool can each cause it, and nothing here tells them apart. So this module only counts, and marks: a mark is
added beside a result and never lowers, hides or re-labels an indicator.

Exact checks should give zero on a paused capture; approximate ones (the kernel's page counters, which leave
out per-CPU deltas and count some pages differently by construction) are recorded as figures only and never
raise a mark on their own. This first part uses figures ram-map already reads; the lists walked both ways come
in a later part. Standard library only.
"""

from __future__ import annotations

FORMAT = "unbreakableforensics-capture-trust/1"
MARK = "built on records that were not consistent as copied (capture-trust.json)"
MEANING = ("two records of the same thing disagree in this image: change during the capture, tampering or a "
           "reading error can each cause it, and this check does not tell them apart")
NO_PAUSED_PHONE = "no paused reference exists for a phone"
# The "busy phone" sentence. Free pages still mapped, as a share of all page frames, on
# the captures measured on 5 December 2026: Pixel 6a 0.026%, Android 13 emulator live capture 0.11%, OnePlus 11
# 4.5%; a paused dump gives 0. The threshold sits between the calm captures and the busy one.
BUSY_SHARE = 0.01
BUSY = ("The phone was busy while it was copied: {count:,} free pages are still mapped by processes, {share:.1%} of "
        "all page frames, against 0.03% to 0.11% on the calm captures measured so far. Results built on the page "
        "records and page tables are less certain than usual; each affected result carries the capture trust mark.")
# Measured in earlier sessions: every exact check gave 0 on the paused QEMU dump of the Android 13
# x86_64 emulator, against 1,112, 3, 5 and 691 on the live LEMON capture of the same emulator. Emulator only.
PAUSED_EMULATOR = ("measured on another capture only: 0 on a paused QEMU dump of an Android 13 x86_64 emulator "
                   "and not a paused copy of this one")
KIND_UNKNOWN = ("not known whether this capture is from an emulator or a phone, so no paused reference is "
                "named")

# Each result and the kernel records it is built on. Every result ram-map gives has an entry (a test checks it),
# so a new result cannot be added without saying what it rests on.
RESULT_RECORDS = {
    "page_map": ("struct page records",),
    "processes": ("task list", "PID table", "process page tables", "struct page records"),
    "hidden_processes": ("task list", "PID table"),
    "process_trees": ("task list",),
    "unbacked_exec": ("process page tables", "process memory regions", "struct page records"),
    "code_changes": ("process page tables", "process memory regions", "struct page records"),
    "writable_executable": ("process memory regions",),
    "linker_environment": ("process page tables",),
    "code_against_files": ("process page tables", "process memory regions", "struct page records"),
    "module_checks": ("module list", "vmalloc areas"),
    "syscall_table": ("system call table",),
    "hook_tables": ("hook tables", "module list"),
    "exception_vectors": ("exception vectors",),
    "selinux": ("SELinux state",),
    "permissive_domains": ("SELinux policy",),
    "kernel_text": ("kernel text", "module list", "vmalloc areas"),
    "kernel_page_permissions": ("kernel page tables", "struct page records"),
    # the channels command's edges (kernel/ipc.py): processes come from the task list and the PID table
    "channels": ("task list", "PID table"),
}

# Each exact check: the records it compares (so which results it feeds) and what it means.
CHECKS = {
    "free_pages_mapped": {
        "records": ("process page tables", "struct page records"),
        "compares": "pages a process's page table maps against the page records that call them free",
        "why": "a consistent kernel never maps a free page into a process; tampering has no reason to do it. The "
               "page records sit together in one array and page tables are spread through memory, so the two "
               "records of this check are usually far apart in the image whatever the cause: here a long distance "
               "says little, and only a short one would",
    },
    "task_list_and_pid_table": {
        "records": ("task list", "PID table"),
        "compares": "tasks in the PID table but not in the task list, and the other way round",
        "why": "the hidden process check (K7) reads both; runs the copied task list skips are counted here too",
    },
    "list_back_links": {
        "records": ("task list", "module list", "vmalloc areas"),
        "compares": "each entry's next pointer in the task, module and vmalloc lists against the back pointer "
                    "of the entry it points to",
        "why": "every list is doubly linked; a careful unlink fixes both directions, so this finds change during "
               "the capture and careless tampering only",
    },
    "vmalloc_pages_and_counter": {
        "records": ("vmalloc areas",),
        "compares": "pages listed in every vmalloc area against the kernel's nr_vmalloc_pages",
        "why": "both are kept by the kernel for the same pages; they were equal on a paused emulator dump",
    },
}


def distance_summary(distances: list[int], image_bytes: int | None, capture_seconds: float | None) -> dict | None:
    """How far apart in the image the two records of each disagreement were, and roughly how far apart in time
    they were copied. LEMON copies memory in ascending physical order, so a record's place in the image stands
    for its copy time: about image offset / image size x capture length. A rough figure only."""
    if not distances:
        return None
    ordered = sorted(distances)
    found = {"disagreements_located": len(ordered), "min_bytes": ordered[0],
             "median_bytes": ordered[len(ordered) // 2], "max_bytes": ordered[-1],
             "same_4k_page": sum(1 for d in ordered if d < 4096)}
    if image_bytes and capture_seconds:
        rate = capture_seconds / image_bytes
        found.update(approx_seconds_min=round(ordered[0] * rate, 3), approx_seconds_max=round(ordered[-1] * rate, 3),
                     note="seconds assume the image was copied at an even rate, in physical order")
    return found


def _counter_row(result: dict, what: str) -> dict | None:
    for row in result.get("counters") or []:
        if row.get("what") == what:
            return row
    return None


def capture_seconds(result: dict) -> float | None:
    """The capture's length from the acquisition record, as the hidden process check recorded it."""
    hidden = (result.get("kernel_checks") or {}).get("hidden_processes") or {}
    found = hidden.get("capture_seconds") if isinstance(hidden, dict) else None
    return found if found is not None else result.get("capture_seconds")


def _measure(result: dict) -> dict[str, dict]:
    """Each exact check's count (None when the figures were not read) and the processes it touches."""
    pages = result.get("pages") or {}
    touched = sorted(row.get("pid") for row in result.get("processes") or []
                     if (row.get("page_classes") or {}).get("free_buddy", 0)
                     or (row.get("page_classes") or {}).get("free_unlisted", 0))
    hidden = (result.get("kernel_checks") or {}).get("hidden_processes") or {}
    counts = hidden.get("counts") if isinstance(hidden, dict) else None
    vmalloc = _counter_row(result, "vmalloc pages")
    lists = result.get("list_links") or {}
    walked = [lists.get(name) for name in ("tasks", "modules", "vmalloc_areas")]
    unreadable = not lists or "error" in lists or any(not w or w.get("back_mismatches") is None for w in walked)
    back = None if unreadable else sum(w["back_mismatches"] for w in walked)
    return {
        "free_pages_mapped": {"count": pages.get("free_but_mapped"), "processes": touched,
                              "distance_in_image": distance_summary(result.get("free_mapped_distances") or [],
                                                                    pages.get("bytes"), capture_seconds(result))},
        "task_list_and_pid_table": {
            # K7's unexplained rows in either direction plus the tasks in skipped runs; tasks K7 explains by the
            # kernel's own rules (exiting, a number held by a group or session) are not disagreements of the copy
            "count": None if not counts else sum(counts.get(key) or 0 for key in
                                                 ("not_in_task_list", "not_in_pid_table", "in_skipped_runs")),
            "processes": [],
            **({"partial": f"the task list was read only in part ({hidden.get('task_list_end')}; "
                           f"{counts.get('task_list_tasks')} tasks read), so this count covers only the part read"}
               if counts and counts.get("task_list_partial") else {})},
        "list_back_links": {"count": back, "processes": [], "lists": lists,
                            "distance_in_image": distance_summary(
                                [d for w in walked if w for d in (w.get("distances") or [])],
                                pages.get("bytes"), capture_seconds(result))},
        "vmalloc_pages_and_counter": {"count": None if vmalloc is None else abs(vmalloc.get("difference") or 0),
                                      "processes": []},
    }


def build(result: dict, kind: str = "unknown", kind_basis: str = "") -> dict:
    """The capture trust table for one ram-map result. Changes nothing in ``result``; see ``mark``.

    ``kind`` is the capture's kind as hostguard names it ("emulator", "phone" or "unknown"), from the capture's own
    records. It decides which paused reference is named; the CPU architecture does not, since an arm64 emulator is
    not a phone and an x86_64 image is not always the measured emulator (review of 9 December 2026, finding 7)."""
    architecture = ((result.get("kernel") or {}).get("architecture")) or ""
    paused = {"emulator": PAUSED_EMULATOR, "phone": NO_PAUSED_PHONE}.get(kind, KIND_UNKNOWN)
    rows, disagreeing = [], []
    for name, measured in _measure(result).items():
        check = CHECKS[name]
        count = measured["count"]
        feeds = sorted(result_name for result_name, records in RESULT_RECORDS.items()
                       if set(records) & set(check["records"]))
        if count:
            disagreeing.append(name)
        rows.append({"check": name, "kind": "exact", "count": count,
                     "state": "not read" if count is None else ("disagree" if count else "agree"),
                     "compares": check["compares"], "why": check["why"], "records": list(check["records"]),
                     "feeds": feeds, "processes": measured["processes"][:200],
                     "processes_total": len(measured["processes"]), "paused_reference": paused,
                     **({"lists": measured["lists"]} if "lists" in measured else {}),
                     **({"partial": measured["partial"]} if "partial" in measured else {}),
                     **({"distance_in_image": measured["distance_in_image"]}
                        if "distance_in_image" in measured else {})})
    approximate = [{"check": f"counter: {row.get('what')}", "kind": "approximate",
                    "difference": row.get("difference"), "kernel_counter": row.get("kernel_counter"),
                    "note": "recorded as a figure only; the kernel's counters are approximate and some rows differ "
                            "by construction, so this never raises a mark on its own"}
                   for row in result.get("counters") or [] if row.get("what") != "vmalloc pages"]
    marks = {}
    for result_name, records in RESULT_RECORDS.items():
        hit = [row["check"] for row in rows if row["state"] == "disagree" and set(records) & set(row["records"])]
        if hit:
            marks[result_name] = hit
    hidden = (result.get("kernel_checks") or {}).get("hidden_processes") or {}
    runs = ((hidden.get("counts") or {}) if isinstance(hidden, dict) else {}).get("in_skipped_runs") or 0
    frames = (result.get("pages") or {}).get("frames") or 0
    free_mapped = (result.get("pages") or {}).get("free_but_mapped") or 0
    busy = {"threshold_share": BUSY_SHARE, "share": round(free_mapped / frames, 6) if frames else None,
            "busy": bool(frames) and free_mapped / frames > BUSY_SHARE}
    return {"format": FORMAT, "meaning": MEANING, "mark": MARK, "architecture": architecture,
            "capture_kind": {"kind": kind, "basis": kind_basis or "not recorded"}, "busy_phone": busy,
            "capture_seconds": capture_seconds(result),
            "checks": rows, "approximate": approximate, "marks": marks,
            "disagreeing": disagreeing, "skipped_run_tasks": runs,
            "not_yet_read": [],
            "rule": "a mark sits beside a result; it never lowers, hides or re-labels an indicator"}


def mark(checks: dict, trust: dict) -> None:
    """Add the trust mark beside each kernel check that is built on a record that disagreed. Status, result,
    indicators and every other field are left exactly as they are."""
    for name, hit in (trust.get("marks") or {}).items():
        section = checks.get(name)
        if isinstance(section, dict):
            section["capture_trust"] = {"mark": trust["mark"], "checks": list(hit)}


def sentences(trust: dict | None) -> list[str]:
    """The "Read this first" lines for a capture trust table: one per exact check that disagreed."""
    if not trust:
        return []
    lines = []
    busy = trust.get("busy_phone") or {}
    if busy.get("busy"):
        count = next((row["count"] for row in trust.get("checks") or [] if row["check"] == "free_pages_mapped"), 0)
        lines.append(BUSY.format(count=count or 0, share=busy["share"]))
    for row in trust.get("checks") or []:
        if row["state"] == "disagree":
            lines.append(f"Capture trust: {row['count']:,} disagreements in {row['check'].replace('_', ' ')} "
                         f"({row['compares']}); {MEANING}. Results built on these records carry a mark: "
                         f"{', '.join(row['feeds'])}.")
    return lines
