"""Writable-and-executable memory, and environment variables that change what the linker loads.

Writable and executable: a region whose flags allow writing and running at once breaks the usual rule that code
is read-only and data is not run, and is how injected code is usually staged. Android's linker refuses writable
and executable load segments for apps targeting API above 26 (bionic linker/linker_phdr.cpp, the review of
the version 4 plan, source B2), so a library mapped that way is worth a look. Every such region is listed; none is
labelled known normal until a source shows it.

Linker environment: Android's dynamic linker reads LD_LIBRARY_PATH and LD_PRELOAD from the environment unless the
program runs with AT_SECURE (bionic linker/linker_main.cpp lines 320 to 329 on the main branch,
https://android.googlesource.com/platform/bionic/+/refs/heads/main/linker/linker_main.cpp). LD_PRELOAD loads the
named libraries into the process before any other, which is how library-injection attacks work. The environment
is read from the process's own memory as it was at exec (mm_struct env_start to env_end); a later change is not
seen. Only these two variables are recorded, never any other value. Standard library only.
"""

from __future__ import annotations

VM_WRITE, VM_EXEC, VM_SHARED = 0x2, 0x4, 0x8
LINKER_VARIABLES = ("LD_PRELOAD", "LD_LIBRARY_PATH")
NOT_EXPLAINED = "not explained: no source yet names this as a normal writable and executable region"
MAX_ROWS = 5000


def wx_regions(processes, show_paths: bool) -> tuple[dict, list[dict]]:
    """(check section, rows): every region that is both writable and executable."""
    from .rammap import disclose_path

    rows, done = [], set()
    for process in processes:
        if not process.mm or process.mm in done:
            continue
        done.add(process.mm)
        for region in process.regions:
            if region.flags & VM_WRITE and region.flags & VM_EXEC:
                rows.append({"pid": process.pid, "process": process.comm,
                             "region": disclose_path(region.name, show_paths) if region.name.startswith("/")
                             else (region.name or "[anon]"),
                             "perms": region.perms, "bytes": region.end - region.start,
                             "file_backed": region.name.startswith("/"), "explanation": NOT_EXPLAINED})
    status = "found an indicator" if rows else "none found in what was read"
    summary = (f"{status}: {len(rows):,} writable and executable regions in "
               f"{len({row['pid'] for row in rows}):,} processes")
    return {"status": status, "summary": summary, "result": summary, "reason": "",
            "indicators": [{"pid": r["pid"], "process": r["process"], "region": r["region"], "perms": r["perms"],
                            "result": r["explanation"]} for r in rows][:200],
            "counts": {"regions": len(rows), "file_backed": sum(1 for r in rows if r["file_backed"])},
            "notes": ["A writable and executable region breaks the rule that code is not changed and data is not run; "
                      "it is where injected code is usually staged. Each is an indicator to investigate."]}, rows[:MAX_ROWS]


def parse(environment: list[str]) -> dict[str, str]:
    """The linker variables in an environment block; a variable given twice keeps its first value, as getenv."""
    found: dict[str, str] = {}
    for entry in environment:
        name, sep, value = entry.partition("=")
        if sep and name in LINKER_VARIABLES and name not in found:
            found[name] = value
    return found


def linker_environment(processes, reader, show_paths: bool) -> tuple[dict, list[dict]]:
    """(check section, rows): LD_PRELOAD and LD_LIBRARY_PATH in each process's environment at exec."""
    from .rammap import disclose_path

    rows, done, read = [], set(), 0
    if reader.o.get("env_start") is None:
        reason = "the profile has no mm_struct.env_start"
        return {"status": "unknown", "summary": f"unknown ({reason})", "result": f"unknown ({reason})",
                "reason": reason, "indicators": [], "counts": {}}, []
    for process in processes:
        if not process.mm or process.mm in done:
            continue
        done.add(process.mm)
        environment = reader.environment(process)
        if environment:
            read += 1
        mapped = {region.name for region in process.regions}
        for name, value in parse(environment).items():
            for item in [part for part in value.replace(" ", ":").split(":") if part]:
                rows.append({"pid": process.pid, "process": process.comm, "variable": name,
                             "value": disclose_path(item, show_paths) if item.startswith("/") else item,
                             "mapped": (item in mapped) if name == "LD_PRELOAD" else "",
                             "indicator": name == "LD_PRELOAD"})
    preload = [row for row in rows if row["indicator"]]
    status = "found an indicator" if preload else "none found in what was read"
    summary = (f"{status}: LD_PRELOAD in {len({r['pid'] for r in preload}):,} processes, LD_LIBRARY_PATH in "
               f"{len({r['pid'] for r in rows if r['variable'] == 'LD_LIBRARY_PATH'}):,}; environment read for "
               f"{read:,} address spaces")
    return {"status": status, "summary": summary, "result": summary, "reason": "",
            "indicators": [{"pid": r["pid"], "process": r["process"], "variable": r["variable"], "value": r["value"],
                            "mapped": r["mapped"], "result": "not explained"} for r in preload][:200],
            "counts": {"processes_read": read, "preload_processes": len({r["pid"] for r in preload}),
                       "library_path_processes": len({r["pid"] for r in rows if r["variable"] == "LD_LIBRARY_PATH"})},
            "notes": ["The environment is the one the process started with; a later setenv or unsetenv is not seen.",
                      "Only LD_PRELOAD and LD_LIBRARY_PATH are recorded; no other environment value is read out."]}, rows


def wx_csv_rows(rows):
    yield ["pid", "process", "region", "perms", "bytes", "file_backed", "explanation"]
    for row in rows:
        yield [row["pid"], row["process"], row["region"], row["perms"], row["bytes"],
               "yes" if row["file_backed"] else "no", row["explanation"]]


def env_csv_rows(rows):
    yield ["pid", "process", "variable", "value", "library_mapped"]
    for row in rows:
        mapped = row["mapped"]
        yield [row["pid"], row["process"], row["variable"], row["value"],
               "" if mapped == "" else ("yes" if mapped else "no")]
