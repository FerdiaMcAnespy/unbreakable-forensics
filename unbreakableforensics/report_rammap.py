"""A small map of the whole RAM image for the run report, like the window's memory map.

It reads only what the run already wrote: the survey's ``blocks.csv`` (what
each 1 MiB block of the image holds), the RAM map's page runs (what the
kernel used each page for) and the finders' candidates, with the assessment
explain.py gave each one. It never opens the image.

The squares are the same as the window's: each is a power-of-two number of
MiB, chosen so the whole image fits in at most ``MAX_CELLS`` squares, in the
order the image stores its blocks. Three views colour them:

- Content: the survey's page class that covers most of the square;
- Kernel use: the RAM map's page group that covers most of the square;
- Findings: the finder with the most candidates in the square, with a ring
  where at least one of them was assessed as believable.

A colour is a summary of page counts, not proof of what a person did. The
map holds counts and kinds, no values.
"""

from __future__ import annotations

import bisect
import csv
import html
import math
import re
from collections import Counter
from pathlib import Path

PAGE = 4096
MIB = 1024 * 1024
MAX_CELLS = 320
GRID_W, GRID_H = 180, 144          # the same area as the window's map, in pixels
MAP_BG = "#101214"

# These match the window's map (gui/memmap.py); a test checks that they stay the same.
SURVEY_CLASSES = ("empty", "filled", "text", "text-utf16", "compressed", "binary",
                  "not-captured-lemon", "not-captured-qualcomm")
SURVEY_LABELS = {"empty": "empty (all zero)", "filled": "one repeated byte", "text": "text",
                 "text-utf16": "text (UTF-16LE)", "compressed": "compressed or encrypted",
                 "binary": "other binary",
                 "not-captured-lemon": "not captured: LEMON could not read this memory",
                 "not-captured-qualcomm": "not captured: Qualcomm secure memory (LEMON did not read it)"}
SURVEY_COLOURS = {"empty": "#1b1f23", "filled": "#8a929c", "text": "#2f8a45", "text-utf16": "#7cc79a",
                  "compressed": "#c0584a", "binary": "#4f80b8",
                  "not-captured-lemon": "#8a63b0", "not-captured-qualcomm": "#b8a040"}
KERNEL_GROUPS = {
    "free": ("free_buddy", "free_unlisted"),
    "file cache": ("file", "shmem"),
    "process memory": ("anon", "ksm", "kernel_user_mapped"),
    "compressed swap": ("zsmalloc",),
    "kernel": ("slab", "page_table", "kernel_image", "kernel_compound", "vmalloc", "kernel_other",
               "movable_other"),
    "reserved or other": ("reserved", "offline_or_guard", "struct_page_unreadable"),
}
GROUP_OF = {name: group for group, names in KERNEL_GROUPS.items() for name in names}
KERNEL_COLOURS = {"free": "#5d6670", "file cache": "#4f80b8", "process memory": "#c39457",
                  "compressed swap": "#c0584a", "kernel": "#7cc79a", "reserved or other": "#8a929c"}
FINDING_LABELS = {"sms": "SMS", "wifi": "Wi-Fi", "keyboard": "keyboard and login", "location": "location",
                  "search": "search", "camera": "camera and image", "appdb": "app database",
                  "messaging": "messaging", "email": "email", "bluetooth": "Bluetooth", "cell": "cell towers",
                  "java": "Java objects"}
FINDING_COLOURS = {"sms": "#e07b39", "wifi": "#4fb3bf", "keyboard": "#c08ad8", "location": "#6fbf4f",
                   "search": "#e3c565", "camera": "#d06a8a", "appdb": "#a0703c", "messaging": "#3fa37a",
                   "email": "#5e7fe0", "bluetooth": "#3b82f6", "cell": "#f59e0b",
                   "java": "#9b7fd1"}
RING = "#f0cf5a"
NONE_COLOUR = "#262b30"


def _int(text) -> int | None:
    try:
        text = str(text).strip()
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return None


def esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def read_blocks(path: Path) -> list[dict]:
    """The survey's blocks in image order: start address, pages and page classes."""
    blocks = []
    try:
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                start = _int(row.get("block_start_hex"))
                pages = _int(row.get("pages")) or 0
                if start is None or pages <= 0:
                    continue
                classes = Counter()
                for name in SURVEY_CLASSES:
                    count = _int(row.get(f"pages_{name}")) or 0
                    if count:
                        classes[name] = count
                blocks.append({"start": start, "end": start + pages * PAGE, "classes": classes})
    except (OSError, UnicodeDecodeError, csv.Error):
        return []
    return blocks


def per_cell(blocks: int, max_cells: int = MAX_CELLS) -> int:
    per = 1
    while math.ceil(blocks / per) > max_cells:
        per *= 2
    return per


def grid_shape(cells: int) -> tuple[int, int]:
    """(columns, pitch): the largest squares that fit all the cells in the grid area (as the window does)."""
    for pitch in range(36, 7, -1):
        columns = max(1, GRID_W // pitch)
        if math.ceil(max(cells, 1) / columns) * pitch <= GRID_H:
            return columns, pitch
    return max(1, GRID_W // 8), 8


def build(blocks: list[dict], owners=None, sections: dict | None = None) -> dict | None:
    """The squares: survey classes, kernel groups and candidates per square."""
    if not blocks:
        return None
    per = per_cell(len(blocks))
    count = math.ceil(len(blocks) / per)
    cells = [{"classes": Counter(), "kernel": Counter(), "found": Counter(), "believable": 0,
              "low": None, "high": None} for _ in range(count)]
    order = sorted(range(len(blocks)), key=lambda i: blocks[i]["start"])
    starts = [blocks[i]["start"] for i in order]
    for index, block in enumerate(blocks):
        cell = cells[index // per]
        cell["classes"].update(block["classes"])
        cell["low"] = block["start"] if cell["low"] is None else min(cell["low"], block["start"])
        cell["high"] = block["end"] if cell["high"] is None else max(cell["high"], block["end"])

    def block_at(address: int) -> int | None:
        place = bisect.bisect_right(starts, address) - 1
        if place >= 0:
            index = order[place]
            if address < blocks[index]["end"]:
                return index
        return None

    for run in getattr(owners, "runs", None) or []:
        low, high, cls = run[0], run[1], run[2]
        group = GROUP_OF.get(cls)
        if group is None or high <= low:
            continue
        place = max(0, bisect.bisect_right(starts, low) - 1)
        while place < len(starts) and starts[place] < high:
            block = blocks[order[place]]
            overlap = min(high, block["end"]) - max(low, block["start"])
            if overlap > 0:
                cells[order[place] // per]["kernel"][group] += max(1, overlap // PAGE)
            place += 1
    for key, rows in (sections or {}).items():
        for row in rows or []:
            address = _int(row.get("address_hex"))
            if address is None:
                address = _int(row.get("address"))
            index = None if address is None else block_at(address)
            if index is None:
                continue
            cell = cells[index // per]
            cell["found"][key] += 1
            if row.get("_verdict") == "believable":
                cell["believable"] += 1
    return {"cells": cells, "per_cell": per, "blocks": len(blocks)}


def _shares(counter: Counter, labels: dict, top: int = 3) -> str:
    total = sum(counter.values())
    if not total:
        return "none"
    return ", ".join(f"{labels.get(k, k)} {100 * v / total:.0f}%" for k, v in counter.most_common(top))


def _legend(colours: dict, labels: dict, used: set) -> str:
    return "".join(f"<span class='lg'><i style='background:{c}'></i>{esc(labels.get(k, k))}</span>"
                   for k, c in colours.items() if k in used)


def panel_html(squares: dict | None, has_kernel: bool) -> str:
    """The map as a small SVG with three views and a legend for each. Empty when there is no survey."""
    if not squares:
        return ("<div class='rammap'><p class='small'>No memory map: the survey's blocks.csv is not in this run, "
                "so the report cannot draw the image's squares.</p></div>")
    cells = squares["cells"]
    columns, pitch = grid_shape(len(cells))
    rows = math.ceil(len(cells) / columns)
    width, height = columns * pitch + 2, rows * pitch + 2
    size = f"{squares['per_cell']} MiB"
    views = {"c": [], "k": [], "f": []}
    used = {"c": set(), "k": set(), "f": set()}
    for number, cell in enumerate(cells):
        x, y = 1 + (number % columns) * pitch, 1 + (number // columns) * pitch
        main = cell["classes"].most_common(1)[0][0] if cell["classes"] else None
        group = cell["kernel"].most_common(1)[0][0] if cell["kernel"] else None
        finder = cell["found"].most_common(1)[0][0] if cell["found"] else None
        tip = (f"Square {number + 1:,} of {len(cells):,} ({size}), 0x{cell['low']:x} to 0x{cell['high'] - 1:x}. "
               f"Content: {_shares(cell['classes'], SURVEY_LABELS)}. ")
        tip += f"Kernel use: {_shares(cell['kernel'], {})}. " if has_kernel else "Kernel use: no RAM map. "
        tip += ("Candidates: " + ", ".join(f"{FINDING_LABELS.get(k, k)} {v:,}" for k, v in cell["found"].most_common())
                + (f" ({cell['believable']:,} believable)" if cell["believable"] else "") + "."
                if cell["found"] else "Candidates: none.")
        title = f"<title>{esc(tip)}</title>"
        box = f"x='{x}' y='{y}' width='{pitch - 1}' height='{pitch - 1}'"
        views["c"].append(f"<rect {box} fill='{SURVEY_COLOURS.get(main, NONE_COLOUR)}'>{title}</rect>")
        used["c"].add(main)
        views["k"].append(f"<rect {box} fill='{KERNEL_COLOURS.get(group, NONE_COLOUR)}'>{title}</rect>")
        used["k"].add(group)
        ring = (f" stroke='{RING}' stroke-width='2'" if cell["believable"] else "")
        views["f"].append(f"<rect {box} fill='{FINDING_COLOURS.get(finder, NONE_COLOUR)}'{ring}>{title}</rect>")
        used["f"].add(finder)
    found_cells = sum(1 for c in cells if c["found"])
    believable_cells = sum(1 for c in cells if c["believable"])
    first = "k" if has_kernel else "c"   # the kernel's own records say most, so they come first
    groups = []
    for key, label in (("c", "Content"), ("k", "Kernel use"), ("f", "Findings")):
        if key == "k" and not has_kernel:
            continue
        groups.append(f"<g class='rv' data-view='{key}'{'' if key == first else ' hidden'}>{''.join(views[key])}</g>")
    buttons = "".join(
        f"<button type='button' class='rvb' data-view='{k}' aria-pressed='{'true' if k == first else 'false'}'>{t}</button>"
        for k, t in (("k", "Kernel use"), ("c", "Content"), ("f", "Findings")) if k != "k" or has_kernel)

    def hide(key):
        return "" if key == first else " hidden"
    legends = (f"<div class='rvl' data-view='c'{hide('c')}>{_legend(SURVEY_COLOURS, SURVEY_LABELS, used['c'])}</div>"
               + (f"<div class='rvl' data-view='k'{hide('k')}>{_legend(KERNEL_COLOURS, {}, used['k'])}</div>" if has_kernel else "")
               + f"<div class='rvl' data-view='f'{hide('f')}>{_legend(FINDING_COLOURS, FINDING_LABELS, used['f'])}"
               f"<span class='lg'><i style='background:{NONE_COLOUR};outline:2px solid {RING}'></i>holds a believable candidate</span>"
               f"<span class='lg'><i style='background:{NONE_COLOUR}'></i>no candidate</span></div>")
    return (f"<div class='rammap'><div class='rvbar'>{buttons}</div>"
            f"<svg viewBox='0 0 {width} {height}' width='{width}' height='{height}' role='img' "
            f"aria-label='Map of the memory image, {len(cells):,} squares of {size}'>"
            f"<rect width='{width}' height='{height}' fill='{MAP_BG}'/>{''.join(groups)}</svg>{legends}"
            f"<p class='small'>The whole image in {len(cells):,} squares of {size}, in the order it is stored. "
            f"{found_cells:,} squares hold candidates and {believable_cells:,} hold a believable one. Point at a square for "
            "its details. A colour summarises page counts; it is not proof of what a person did.</p></div>")


def survey_blocks(run_dir: Path, record: dict) -> Path | None:
    """The survey step's blocks.csv, when the step completed."""
    from .runreport import _local

    step = next((s for s in record.get("steps") or [] if s.get("key") == "survey"), None)
    if not step or (step.get("status") or "") not in ("completed", "completed with warnings"):
        return None
    folder = _local(run_dir, step.get("out"))
    path = folder / "blocks.csv" if folder else None
    return path if path and path.is_file() else None


# ---- where the memory went ----
#
# One group per owner the kernel's own page records name: each process by its ID and name, memory more than
# one process maps, the file cache, compressed swap, the kernel, free memory. A group is an owner, never a kind
# of data: the finders' candidates are counted inside the group whose page holds them, never used to size it.
# Pages the records do not explain are their own group. The viewer's treemap (viewer/src/memview.rs) uses the
# same rule; a test checks that the names stay the same.

NOT_EXPLAINED = "not explained"
SHARED = "shared by more than one process"
OWNER_KINDS = {
    "file": "file cache and shared memory", "shmem": "file cache and shared memory",
    "zsmalloc": "compressed swap",
    "free_buddy": "free memory", "free_unlisted": "free memory",
    "slab": "kernel", "page_table": "kernel", "kernel_image": "kernel", "kernel_compound": "kernel",
    "vmalloc": "kernel", "movable_other": "kernel",
    "reserved": "reserved or offline", "offline_or_guard": "reserved or offline",
}
PROCESS_CLASSES = ("anon", "ksm", "kernel_user_mapped")
OWNER_NOTE = ("Each group is an owner the kernel's own page records name (page-runs.csv), sized by the pages it "
              "held when the image was taken. Groups are owners, not kinds of data. Candidates are counted in the "
              "group whose page holds them; that does not show which app wrote them. Pages the records do not "
              "explain are their own group, \"not explained\". A bar summarises page counts; it is not proof of "
              "what a person did.")


def owner_group(cls: str, detail: str) -> str:
    """The owner group of a page run, from the kernel's records only; "not explained" when they name none."""
    from .bundle import single_pid

    if cls in PROCESS_CLASSES:
        if single_pid("anon", detail) is not None:
            return f"process {detail}"
        if re.search(r" and \d+ more$", detail or ""):
            return SHARED
        return NOT_EXPLAINED
    return OWNER_KINDS.get(cls, NOT_EXPLAINED)


def owner_groups(owners, sections: dict | None = None) -> list[dict]:
    """Each owner group with its bytes and the finders' candidates in its pages, the largest first."""
    groups: dict[str, dict] = {}

    def group(name):
        return groups.setdefault(name, {"group": name, "bytes": 0, "found": Counter()})
    for low, high, cls, detail in getattr(owners, "runs", None) or []:
        if high > low:
            group(owner_group(cls, detail))["bytes"] += high - low
    for key, rows in (sections or {}).items():
        for row in rows or []:
            address = _int(row.get("address_hex"))
            if address is None:
                address = _int(row.get("address"))
            if address is None:
                continue
            found = owners.lookup(address) if owners else None
            group(owner_group(*found) if found else NOT_EXPLAINED)["found"][key] += 1
    return sorted(groups.values(), key=lambda g: (-g["bytes"], g["group"]))


def size_text(count: int) -> str:
    for unit, scale in (("GiB", 1 << 30), ("MiB", MIB), ("KiB", 1024)):
        if count >= scale:
            return f"{count / scale:,.1f} {unit}"
    return f"{count:,} bytes"


def owner_panel(owners, sections: dict | None, panel) -> str:
    """View 1 for the run report: one row per owner group, a bar for its share and the candidates in it."""
    title = "Where the memory went"
    hint = "owners from the kernel's page records"
    if not owners:
        return panel(title, "<p>This run has no completed RAM map, so the owners of the memory are not known.</p>",
                     open_=False, hint=hint)
    groups = owner_groups(owners, sections)
    total = sum(g["bytes"] for g in groups) or 1
    body = []
    for g in groups:
        share = 100 * g["bytes"] / total
        found = ", ".join(f"{v:,} {FINDING_LABELS.get(k, k)} candidate{'s' if v != 1 else ''}"
                          for k, v in g["found"].most_common()) or "none"
        body.append(f"<tr class='fv'><td class='v'>{esc(g['group'])}</td><td>{size_text(g['bytes'])}</td>"
                    f"<td><span style='display:inline-block;height:9px;width:{share:.1f}px;"
                    f"background:#c39457'></span> {share:.1f}%</td><td>{esc(found)}</td></tr>")
    return panel(title, f"<p>{esc(OWNER_NOTE)}</p><table class='vt'><thead><tr><th>Owner group</th><th>Size</th>"
                        "<th>Share of the pages the RAM map covers</th><th>Candidates in its pages</th></tr></thead>"
                        f"<tbody>{''.join(body)}</tbody></table>", open_=True, hint=hint)
