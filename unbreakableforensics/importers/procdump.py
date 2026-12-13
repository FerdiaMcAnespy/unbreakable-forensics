"""Single-app memory dumps made by user-space dumpers, imported as a process export.

Two dumpers are read, from their own source:

- fridump (https://github.com/Nightbringer21/fridump, dumper.py): one file per readable range, named after the
  range's start address and ``_dump.data``. The address is written as text: ``0x...`` for a whole range, and as a
  decimal number for the chunks of a range larger than ``--max-size``. There is no map of names or permissions.
- memfetch 0.05b (https://raw.githubusercontent.com/citypw/lcamtuf-memfetch/master/memfetch.c, lines 36 to 39 and
  286 to 330): an index ``mfetch.lst`` and one file per range, ``map-NNN.bin`` for a range mapped from a file and
  ``mem-NNN.bin`` for the others. Each index entry gives the file name, a "Memory range" line, for a mapped range a
  "MAPPED FROM:" line with the path, and the range's line from ``/proc/PID/maps``. memfetch reads addresses into
  32-bit numbers (``sscanf("%x-%x")`` into ``unsigned int``), so on a 64-bit phone its "Memory range" figures are
  cut short; the addresses are taken from the maps line, which keeps them whole.

The result has the layout of ``process-export`` (``runs/<start>-<end>.bin``, ``process.json``, ``SHA256SUMS``) so
later stages read it the same way. The bytes are copied exactly; nothing is filled in. There is no kernel in such a
dump, so every kernel check, the page map, hidden processes, capture trust and code changed in RAM are "not
analysed: no kernel in this dump". A refusal writes nothing; an existing output folder is refused. Standard
library only.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

FORMAT = "unbreakableforensics-process-export/1"
NOT_ANALYSED = "not analysed: no kernel in this dump (a user-space dumper wrote only the process's memory)"
KERNEL_RESULTS = ("kernel checks", "page map", "hidden processes", "capture trust", "code changed in RAM",
                  "threads", "open files")
MAX_RANGES = 100_000
# each range file is read whole: at most decision 8's export limit in all, which the triage also reads
MAX_BYTES = 4 * 1024 ** 3
FRIDUMP_NAME = re.compile(r"^(0x[0-9a-fA-F]{1,16}|[0-9]{1,20})_dump\.data$")
MAPS_LINE = re.compile(r"^\s*([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+([r-][w-][x-][ps-])")
INDEX_FILE = re.compile(r"^\[(\d{3,})\]\s+((?:map|mem)-\d{3,}\.bin):\s*$")


class ImportRefused(Exception):
    """The folder is not a dump this importer reads, or the output folder exists."""


def detect(folder: Path) -> str | None:
    if (folder / "mfetch.lst").is_file():
        return "memfetch"
    if any(FRIDUMP_NAME.match(p.name) for p in folder.iterdir() if p.is_file()):
        return "fridump"
    return None


def fridump_ranges(folder: Path) -> list[dict]:
    ranges = []
    for path in sorted(folder.iterdir()):
        match = FRIDUMP_NAME.match(path.name) if path.is_file() else None
        if not match:
            continue
        text = match.group(1)
        start = int(text, 16) if text.lower().startswith("0x") else int(text)
        ranges.append({"start": start, "length": path.stat().st_size, "file": path, "permissions": "",
                       "name": "", "note": "fridump records no permissions or names"})
    return ranges


def memfetch_ranges(folder: Path) -> list[dict]:
    """The ranges listed in mfetch.lst, with the full addresses from each entry's maps line."""
    ranges, current = [], None
    for line in (folder / "mfetch.lst").read_text(encoding="utf-8", errors="replace").splitlines():
        entry = INDEX_FILE.match(line.strip())
        if entry:
            current = {"file": folder / entry.group(2), "name": "", "permissions": "", "start": None}
            ranges.append(current)
            continue
        if current is None:
            continue
        stripped = line.strip()
        if stripped.startswith("MAPPED FROM:"):
            current["name"] = stripped.partition(":")[2].strip()
            continue
        maps = MAPS_LINE.match(stripped)
        if maps and current["start"] is None:
            current["start"], current["end"] = int(maps.group(1), 16), int(maps.group(2), 16)
            current["permissions"] = maps.group(3)
    found = []
    for item in ranges:
        if item["start"] is None or not item["file"].is_file():
            continue
        item["length"] = item["file"].stat().st_size
        item["note"] = "" if item["length"] == item["end"] - item["start"] else (
            "the file holds fewer bytes than the range (memfetch stops at the first unreadable page)")
        found.append(item)
    return found


def import_dump(folder, out, tool: str, commit: str | None) -> dict:
    """Write the dump in ``folder`` as a process export in the new folder ``out``; return process.json."""
    folder, out = Path(folder), Path(out)
    if out.exists() or out.is_symlink():
        raise ImportRefused(f"the output folder {out} already exists; choose a new folder (there is no --overwrite)")
    if not folder.is_dir():
        raise ImportRefused(f"{folder} is not a folder")
    dumper = detect(folder)
    if dumper is None:
        raise ImportRefused(f"{folder.name} holds neither mfetch.lst (memfetch) nor *_dump.data files (fridump)")
    ranges = memfetch_ranges(folder) if dumper == "memfetch" else fridump_ranges(folder)
    if not ranges:
        raise ImportRefused(f"no memory range could be read from {folder.name}")
    if any(not 0 <= item["start"] < 1 << 64 for item in ranges):
        raise ImportRefused("a range starts outside a 64-bit address space")
    if len(ranges) > MAX_RANGES:
        raise ImportRefused(f"{len(ranges):,} ranges is above the limit of {MAX_RANGES:,}")
    total = sum(item["length"] for item in ranges)
    if total > MAX_BYTES:
        raise ImportRefused(f"the range files hold {total:,} bytes, above the export limit of {MAX_BYTES:,} "
                            "(dump_too_large)")
    staging = out.with_name(out.name + ".partial")
    if staging.exists():
        raise ImportRefused(f"{staging} exists from an earlier run; nothing was written")
    (staging / "runs").mkdir(parents=True)
    try:
        runs, regions, inputs = [], [], []
        for item in sorted(ranges, key=lambda r: r["start"]):
            data = item["file"].read_bytes()
            end = item["start"] + len(data)
            name = f"runs/{item['start']:#x}-{end:#x}.bin"
            if (staging / name).exists():
                raise ImportRefused(f"two ranges start at {item['start']:#x}; the dump is not consistent")
            (staging / name).write_bytes(data)
            digest = hashlib.sha256(data).hexdigest()
            inputs.append({"file": item["file"].name, "sha256": digest, "bytes": len(data)})
            runs.append({"file": name, "start": f"{item['start']:#x}", "end": f"{end:#x}", "length": len(data),
                         "sha256": digest})
            regions.append({"start": f"{item['start']:#x}", "end": f"{item.get('end', end):#x}",
                            "permissions": item["permissions"], "name": item["name"],
                            "backing_file": item["name"] if item["name"].startswith("/") else "",
                            "source": dumper, "note": item["note"]})
        document = {
            "format": FORMAT,
            "image": None,
            "source": {"kind": "single-app dump", "dumper": dumper, "folder": folder.name, "inputs": inputs},
            "tool": {"id": tool, "commit": commit},
            "process": {"pid": None, "name": "", "note": "the dumper records no process identity"},
            "regions": regions, "runs": runs,
            "totals": {"run_files": len(runs), "bytes_written": sum(r["length"] for r in runs)},
            "not_analysed": {name: NOT_ANALYSED for name in KERNEL_RESULTS},
        }
        (staging / "process.json").write_text(json.dumps(document, indent=2), encoding="utf-8")
        names = sorted([run["file"] for run in runs] + ["process.json"])
        lines = "".join(f"{hashlib.sha256((staging / n).read_bytes()).hexdigest()}  {n}\n" for n in names)
        (staging / "SHA256SUMS").write_text(lines, encoding="utf-8", newline="\n")
        # A virus scanner or the search indexer can hold a file it has just seen written for a moment, so the
        # rename is retried as process-export does.
        from ..kernel.procexport import _rename_folder

        _rename_folder(staging, out)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return document
