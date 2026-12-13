"""The memory map beside the step list: one square for each part of the image.

This panel replaces the little maze that used to sit here. It reads only what
the steps have already written, and the image's headers, so it adds no new
reading of the evidence and changes no step or command-line output.

- When a run starts, the image's ranges give the squares. Each square is a
  power-of-two number of MiB, chosen so that the whole image fits in at most
  ``MAX_CELLS`` squares. On the device route the squares appear once the
  capture is on this PC.
- While the survey runs, the squares it has read are filled in, from the
  percentage the survey itself prints. The colours come only when the survey
  has finished and written ``blocks.csv``: each square takes the page class
  that covers most of its pages there.
- When the SMS step or the pattern search finishes, squares holding a
  candidate or a hit get an amber ring.
- When the RAM map finishes, "Kernel use" colours each square by what the
  kernel's own page records say most of its pages were used for.
- When any finder step finishes (SMS, Wi-Fi, keyboard, location, search,
  camera, app database, messaging or email), "Findings" colours each square
  by the kind of candidate that occurs most in it, from the step's own CSV.
  Squares with no candidate stay dark; the details list every kind's count.
- Hover over a square for a one-line summary; click it for the details, and
  for a hex view of 256 bytes, which runs the ordinary ``page`` command as a
  child process after asking first.

A small pixel minotaur (an original figure in the window's bronze palette)
hops onto the latest square the survey has read, and onto a square you click.
It is decoration: the real state is always in the words beside it. It moves
only while it is hopping, and with Reduce motion it is drawn still.

Classes come from fixed rules (survey) and from the kernel's page records (RAM
map). A square's colour is a summary of page counts, not proof of what a
person did; an SMS candidate is a structural match, not proof that a message
was received.
"""

from __future__ import annotations

import bisect
import csv
import math
import queue
import subprocess
import sys
import threading
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
import tkinter as tk
from tkinter import ttk

from . import core
from .art import AMBER, ASSETS, BG, BRONZE, EDGE, FIELD, IVORY, MAP_BG, PANEL, SECONDARY, load_picture

MIB = 1024 * 1024
PAGE = 4096

MAX_CELLS = 320
GRID_W, GRID_H = 180, 144          # the area the squares fill, in pixels
LEFT, TOP = 4, 26                  # room above the first row for the minotaur's hop
FRAME_MS = 110
HOP_FRAMES = 4
HEX_LENGTH = 256
HEX_BEFORE = 64                    # context shown before a candidate or hit (the page command's default)

SURVEY_CLASSES = ("empty", "filled", "text", "text-utf16", "compressed", "binary",
                  "not-captured-lemon", "not-captured-qualcomm")
SURVEY_LABELS = {"empty": "empty (all zero)", "filled": "one repeated byte", "text": "text",
                 "text-utf16": "text (UTF-16LE)", "compressed": "compressed or encrypted",
                 "binary": "other binary",
                 "not-captured-lemon": "not captured: LEMON could not read this memory",
                 "not-captured-qualcomm": "not captured: Qualcomm secure memory (LEMON did not read it)"}
# Dark-screen colours; the mark inside each square carries the class as well (WCAG 1.4.1).
SURVEY_COLOURS = {"empty": "#1b1f23", "filled": "#8a929c", "text": "#2f8a45", "text-utf16": "#7cc79a",
                  "compressed": "#c0584a", "binary": "#4f80b8",
                  "not-captured-lemon": "#8a63b0", "not-captured-qualcomm": "#b8a040"}
PENDING, READ = FIELD, "#3a4148"   # not read yet; read, colour waiting for the survey to finish

# The RAM map's classes, gathered into a few groups for the colours.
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

# The finder steps whose candidates colour the "Findings" view: step key, CSV, label and colour.
FINDINGS = (
    ("sms", "sms_candidates.csv", "SMS", "#e07b39"),
    ("wifi", "wifi_candidates.csv", "Wi-Fi", "#4fb3bf"),
    ("keyboard", "keyboard_candidates.csv", "keyboard and login", "#c08ad8"),
    ("location", "location_candidates.csv", "location", "#6fbf4f"),
    ("search", "search_candidates.csv", "search", "#e3c565"),
    ("camera", "camera_candidates.csv", "camera and image", "#d06a8a"),
    ("appdb", "appdb_candidates.csv", "app database", "#a0703c"),
    ("messaging", "messaging_candidates.csv", "messaging", "#3fa37a"),
    ("email", "email_candidates.csv", "email", "#5e7fe0"),
    ("bluetooth", "bluetooth_candidates.csv", "Bluetooth", "#3b82f6"),
    ("cell", "cell_candidates.csv", "cell towers", "#f59e0b"),
    ("java", "java_candidates.csv", "Java objects", "#9b7fd1"),
)
FINDING_LABELS = {key: label for key, _file, label, _colour in FINDINGS}
FINDING_COLOURS = {key: colour for key, _file, _label, colour in FINDINGS}
# Data colours, the same as the report's (report_rammap.py), not the window accent.
KERNEL_COLOURS = {"free": "#5d6670", "file cache": "#4f80b8", "process memory": "#c39457",
                  "compressed swap": "#c0584a", "kernel": "#7cc79a", "reserved or other": "#8a929c"}

# The hopping minotaur, front view. H horn, B body, D hooves, E eye, N nose ring, A bronze armour.
HOPPER = {
    "stand": [
        "H........H",
        "HH.BBBB.HH",
        ".HBBBBBBH.",
        "..BEBBEB..",
        "..BBBBBB..",
        "...BNNB...",
        ".AABBBBAA.",
        "B.ABBBBA.B",
        "..BAAAAB..",
        "..BB..BB..",
        "..DD..DD..",
    ],
    "crouch": [
        "..........",
        "H........H",
        "HH.BBBB.HH",
        ".HBBBBBBH.",
        "..BEBBEB..",
        "..BBBBBB..",
        "...BNNB...",
        "BAABBBBAAB",
        "..BAAAAB..",
        ".BB....BB.",
        ".DD....DD.",
    ],
    "air": [
        "H........H",
        "HH.BBBB.HH",
        ".HBBBBBBH.",
        "..BEBBEB..",
        "B.BBBBBB.B",
        "A..BNNB..A",
        ".AABBBBAA.",
        "..ABBBBA..",
        "..BAAAAB..",
        "..BBBBBB..",
        "...DDDD...",
    ],
}
HOPPER_COLOURS = {"H": IVORY, "B": "#b5ad9f", "D": "#6f6a61", "E": AMBER, "N": BRONZE, "A": BRONZE}
HOPPER_PIXEL = 2
HOPPER_W = len(HOPPER["stand"][0]) * HOPPER_PIXEL
HOPPER_H = len(HOPPER["stand"]) * HOPPER_PIXEL

CAPTIONS = {
    "info": "Hashing the image: every byte is read once to fingerprint it.",
    "quality": "Bit-rot sample: reading a sample of pages twice to see whether they change.",
    "sms": "Searching every square for SMS-DELIVER records. Squares holding candidates get an amber ring "
           "when the step finishes.",
    "scan": "Searching every square for the built-in patterns. Squares with hits get an amber ring when the "
            "step finishes.",
    "profile": "Kernel profile: finding the kernel's types and symbols inside the image.",
    "ram-map": "RAM map: reading the kernel's own record of every page. Kernel use colours appear when it "
               "finishes.",
    "capture": "Capturing from the device. The squares appear when the capture is on this PC.",
    "verify": "Checking the capture's hash against the one taken on the device.",
}


# --- the squares, without any window -----------------------------------------

class Layout:
    """How the image's 1 MiB survey blocks are gathered into squares.

    The survey describes each range in 1 MiB blocks starting at the range's
    first address, in the order the ranges are stored, and so does this.
    """

    def __init__(self, ranges: list[tuple[int, int]], max_cells: int = MAX_CELLS):
        self.ranges = []                    # (start, size, first block number)
        first = 0
        for start, size in ranges:
            self.ranges.append((start, size, first))
            first += max(1, math.ceil(size / MIB)) if size > 0 else 0
        self.blocks = first
        per = 1
        while math.ceil(self.blocks / per) > max_cells:
            per *= 2
        self.per_cell = per                 # 1 MiB blocks in one square
        self.cells = math.ceil(self.blocks / per) if self.blocks else 0
        self._sorted = sorted(self.ranges)
        self._starts = [item[0] for item in self._sorted]

    @classmethod
    def from_image(cls, path, fmt: str = "auto", base: int = 0, lenient: bool = False,
                   max_cells: int = MAX_CELLS) -> "Layout":
        from ..lime import MemoryImage
        image = MemoryImage(path, fmt=fmt, base=base, strict=not lenient)
        return cls([(item.start, item.size) for item in image.ranges], max_cells)

    def _range_at(self, address: int):
        place = bisect.bisect_right(self._starts, address) - 1
        if place >= 0:
            start, size, first = self._sorted[place]
            if address < start + size:
                return start, size, first
        return None

    def block_of(self, address: int) -> int | None:
        found = self._range_at(address)
        if found is None:
            return None
        start, _size, first = found
        return first + (address - start) // MIB

    def cell_of(self, address: int) -> int | None:
        block = self.block_of(address)
        return None if block is None else block // self.per_cell

    def block_span(self, block: int) -> tuple[int, int]:
        """First address and the address just past the end of one block."""
        for start, size, first in self.ranges:
            count = max(1, math.ceil(size / MIB))
            if first <= block < first + count:
                low = start + (block - first) * MIB
                return low, min(low + MIB, start + size)
        raise IndexError(block)

    def cell_span(self, cell: int) -> tuple[int, int]:
        first = cell * self.per_cell
        last = min(first + self.per_cell, self.blocks) - 1
        return self.block_span(first)[0], self.block_span(last)[1]

    def cells_read(self, percent: float) -> int:
        """Squares the survey has finished, from the share of the image it reports."""
        blocks = int(self.blocks * max(0.0, min(100.0, percent)) / 100)
        if blocks >= self.blocks:
            return self.cells                 # the last square may hold fewer blocks
        return min(self.cells, blocks // self.per_cell)

    def size_text(self) -> str:
        return f"{self.per_cell} MiB" if self.per_cell >= 1 else "1 MiB"

    def segments(self, low: int, high: int):
        """Split [low, high) into pieces that each lie inside one block of the image."""
        address = low
        while address < high:
            found = self._range_at(address)
            if found is None:
                place = bisect.bisect_right(self._starts, address)
                if place >= len(self._starts) or self._starts[place] >= high:
                    return
                address = self._starts[place]
                continue
            start, size, first = found
            block = first + (address - start) // MIB
            end = min(high, start + size, start + ((address - start) // MIB + 1) * MIB)
            yield block, end - address
            address = end


@dataclass
class Square:
    classes: Counter = field(default_factory=Counter)      # survey page classes
    signatures: Counter = field(default_factory=Counter)
    kernel: Counter = field(default_factory=Counter)       # RAM map classes, in pages
    sms: int = 0
    hits: int = 0
    first_sms: int | None = None
    first_hit: int | None = None
    findings: Counter = field(default_factory=Counter)     # candidates per finder step

    def main_finding(self) -> str | None:
        return self.findings.most_common(1)[0][0] if self.findings else None

    def main_class(self) -> str | None:
        return self.classes.most_common(1)[0][0] if self.classes else None

    def kernel_group(self) -> str | None:
        groups = Counter()
        for name, pages in self.kernel.items():
            group = GROUP_OF.get(name)
            if group:
                groups[group] += pages
        return groups.most_common(1)[0][0] if groups else None


def _int(text) -> int | None:
    try:
        text = str(text).strip()
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except (TypeError, ValueError):
        return None


def read_blocks(path, layout: Layout, squares: list[Square]) -> int:
    """Add the survey's blocks.csv to the squares; returns the rows used."""
    used = 0
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            address = _int(row.get("block_start_hex"))
            cell = None if address is None else layout.cell_of(address)
            if cell is None or cell >= len(squares):
                continue
            square = squares[cell]
            for name in SURVEY_CLASSES:
                pages = _int(row.get(f"pages_{name}")) or 0
                if pages:
                    square.classes[name] += pages
            for key, value in row.items():
                if key and key.startswith("sig_"):
                    count = _int(value) or 0
                    if count:
                        square.signatures[key[4:]] += count
            used += 1
    return used


def read_hits(path, layout: Layout, squares: list[Square], kind: str) -> int:
    """Count SMS candidates (kind "sms") or pattern hits (kind "hits") per square."""
    used = 0
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            address = _int(row.get("address"))
            if address is None:
                address = _int(row.get("address_hex"))
            cell = None if address is None else layout.cell_of(address)
            if cell is None or cell >= len(squares):
                continue
            square = squares[cell]
            if kind == "sms":
                square.sms += 1
                square.findings["sms"] += 1
                square.first_sms = address if square.first_sms is None else min(square.first_sms, address)
            else:
                square.hits += 1
                square.first_hit = address if square.first_hit is None else min(square.first_hit, address)
            used += 1
    return used


def read_findings(path, layout: Layout, squares: list[Square], key: str) -> int:
    """Count one finder step's candidates per square, from the address in each CSV row."""
    used = 0
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            address = _int(row.get("address_hex"))
            cell = None if address is None else layout.cell_of(address)
            if cell is None or cell >= len(squares):
                continue
            squares[cell].findings[key] += 1
            used += 1
    return used


def read_page_runs(path, layout: Layout, squares: list[Square]) -> int:
    """Add the RAM map's page-runs.csv (kernel class of every page) to the squares."""
    used = 0
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            name = row.get("class") or ""
            if name == "not_in_image":
                continue
            low = _int(row.get("first_physical_address"))
            high = _int(row.get("end_physical_address"))
            if low is None or high is None or high <= low:
                continue
            for block, length in layout.segments(low, high):
                cell = block // layout.per_cell
                if cell < len(squares):
                    squares[cell].kernel[name] += max(1, length // PAGE)
            used += 1
    return used


def outputs(plan: core.Plan) -> dict[str, Path]:
    """The finished steps' files that the map can use."""
    wanted = {"survey": "blocks.csv", "scan": "hits.csv", "ram-map": "page-runs.csv"}
    wanted.update({key: name for key, name, _label, _colour in FINDINGS})
    found = {}
    for step in plan.steps:
        name = wanted.get(step.key)
        if name and step.status in core.GOOD_STEP and step.out is not None:
            path = Path(step.out) / name
            if path.is_file():
                found[step.key] = path
    return found


def collect(layout: Layout, files: dict[str, Path]) -> tuple[list[Square], list[str]]:
    """Build the squares from the files; returns them with any problems, in words."""
    squares = [Square() for _ in range(layout.cells)]
    problems = []
    readers = {"survey": lambda p: read_blocks(p, layout, squares),
               "sms": lambda p: read_hits(p, layout, squares, "sms"),
               "scan": lambda p: read_hits(p, layout, squares, "hits"),
               "ram-map": lambda p: read_page_runs(p, layout, squares)}
    for key, _name, _label, _colour in FINDINGS:
        if key not in readers:
            readers[key] = (lambda k: lambda p: read_findings(p, layout, squares, k))(key)
    for key, path in files.items():
        try:
            readers[key](path)
        except (OSError, csv.Error, UnicodeDecodeError) as error:
            problems.append(f"{path.name} could not be read: {error}")
    return squares, problems


def _shares(counter: Counter, labels=None, top: int = 4) -> str:
    total = sum(counter.values())
    if not total:
        return "none"
    parts = []
    for name, count in counter.most_common(top):
        label = labels.get(name, name) if labels else name
        parts.append(f"{label} {100 * count / total:.0f}%")
    return ", ".join(parts)


def describe(layout: Layout, squares: list[Square] | None, cell: int) -> list[str]:
    """The details of one square, in words."""
    low, high = layout.cell_span(cell)
    lines = [f"Square {cell + 1:,} of {layout.cells:,} ({layout.size_text()} each)",
             f"Addresses 0x{low:x} to 0x{high - 1:x}"]
    square = squares[cell] if squares and cell < len(squares) else None
    if square is None:
        lines.append("Content: not known yet (the survey has not finished).")
        return lines
    if square.classes:
        lines.append(f"Content (survey, {sum(square.classes.values()):,} pages): "
                     + _shares(square.classes, SURVEY_LABELS))
    else:
        lines.append("Content: not recorded (the survey did not finish or did not reach this square).")
    if square.signatures:
        lines.append("File signatures: " + ", ".join(f"{name} {count:,}" for name, count
                                                     in square.signatures.most_common(6)))
    if square.sms:
        lines.append(f"SMS-DELIVER candidates: {square.sms:,} (first at 0x{square.first_sms:x})")
    if square.hits:
        lines.append(f"Pattern hits: {square.hits:,} (first at 0x{square.first_hit:x})")
    if square.findings:
        lines.append("Findings (candidates by step): " + ", ".join(
            f"{FINDING_LABELS[key]} {count:,}" for key, count in square.findings.most_common()))
    if square.kernel:
        from ..kernel.pages import LABEL
        lines.append("Kernel use (RAM map, by pages): " + _shares(square.kernel, LABEL, top=3))
    lines.append("Classes come from fixed rules (survey) and the kernel's page records (RAM map). "
                 "A candidate is a structural match, not proof that a message was received.")
    return lines


def hex_address(layout: Layout, squares: list[Square] | None, cell: int) -> tuple[int, int]:
    """(address, bytes before it) for the hex view: the first SMS candidate, else the first hit, each with
    a little context before it; else the square's first byte."""
    square = squares[cell] if squares and cell < len(squares) else None
    if square is not None and square.first_sms is not None:
        return square.first_sms, HEX_BEFORE
    if square is not None and square.first_hit is not None:
        return square.first_hit, HEX_BEFORE
    return layout.cell_span(cell)[0], 0


def hex_words(address: int, before: int) -> str:
    if before:
        return f"{HEX_LENGTH} bytes at 0x{address:x}, with {before} before"
    return f"{HEX_LENGTH} bytes at 0x{address:x}"


def grid_shape(cells: int) -> tuple[int, int]:
    """(columns, pitch): the largest squares that fit all the cells in the grid area."""
    for pitch in range(36, 7, -1):
        columns = max(1, GRID_W // pitch)
        if math.ceil(max(cells, 1) / columns) * pitch <= GRID_H:
            return columns, pitch
    return GRID_W // 8, 8


# --- the panel ----------------------------------------------------------------

class MemoryMap:
    def __init__(self, app, parent, before=None):
        self.app = app
        self.root = app.root
        self.layout: Layout | None = None
        self.squares: list[Square] | None = None
        self.read = 0                 # squares the survey has finished
        self.running_key: str | None = None
        self.selected: int | None = None
        self.mode = tk.StringVar(value="content")
        self.caption = tk.StringVar(value="The memory map appears here when a run starts: one square for each "
                                          "part of the image.")
        self.status = self.caption.get()
        self.problems: list[str] = []
        self.loaded: set[str] = set()
        self._queue: queue.Queue = queue.Queue()
        self._hex_queue: queue.Queue = queue.Queue()
        self._poll = None
        self.runner = subprocess.run   # replaced in tests; nothing else starts a process here
        self.details: tk.Toplevel | None = None
        self.details_text: tk.Text | None = None
        self.hex_button: ttk.Button | None = None
        # the minotaur
        self.reduce_motion = bool(app.prefs.get("reduce_motion"))
        self.at: int | None = None            # the square it stands on
        self.target: int | None = None
        self.hop: list | None = None          # [from_x, from_y, to_x, to_y, frame]
        self.pose = "stand"
        self._after = None
        self.hero: tk.PhotoImage | bool | None = None  # the empty-map picture, loaded on first use

        self.frame = ttk.Frame(parent)
        self.frame.pack(side="right", fill="y", padx=(6, 0), before=before)
        self.canvas = tk.Canvas(self.frame, width=LEFT * 2 + GRID_W, height=TOP + GRID_H + 6, background=MAP_BG,
                                highlightthickness=0, takefocus=0)
        self.canvas.pack(side="top")
        ttk.Label(self.frame, textvariable=self.caption, style="Hint.TLabel", wraplength=LEFT * 2 + GRID_W,
                  justify="left").pack(side="top", fill="x")
        row = ttk.Frame(self.frame)
        row.pack(side="top", fill="x", pady=(2, 0))
        self.content_button = ttk.Radiobutton(row, text="Content", value="content", variable=self.mode,
                                              command=self.redraw)
        self.content_button.pack(side="left")
        self.kernel_button = ttk.Radiobutton(row, text="Kernel use", value="kernel", variable=self.mode,
                                             command=self.redraw, state="disabled")
        self.kernel_button.pack(side="left")
        self.findings_button = ttk.Radiobutton(row, text="Findings", value="findings", variable=self.mode,
                                               command=self.redraw, state="disabled")
        self.findings_button.pack(side="left")
        ttk.Button(row, text="Key", width=4, command=self.show_key).pack(side="right")
        self.canvas.bind("<Motion>", self._hover)
        self.canvas.bind("<Leave>", lambda _e: self.caption.set(self.status))
        self.canvas.bind("<Button-1>", self._click)
        self.columns, self.pitch = grid_shape(0)
        self._draw_empty()

    # --- what the window calls ----------------------------------------------

    def begin(self, plan: core.Plan) -> None:
        """A run is starting: reset, and lay out the squares if the image is already here."""
        self._cancel_poll()
        self.layout, self.squares, self.read, self.selected = None, None, 0, None
        self.loaded, self.problems = set(), []
        self.mode.set("content")
        self.kernel_button.configure(state="disabled")
        self.findings_button.configure(state="disabled")
        self.at = self.target = None
        self.hop = None
        self.search = None
        self._prepare(plan)
        if self.layout is None:
            self._set_status(CAPTIONS["capture"] if plan.route == "device" else
                             "The image's ranges could not be read, so there is no map for this run.")

    def step_running(self, plan: core.Plan, step: core.Step) -> None:
        self.running_key = step.key
        if self.layout is None and step.kind == "command":
            self._prepare(plan)
        if step.key == "survey":
            self._set_status(self._survey_caption())
        elif step.key in CAPTIONS:
            self._set_status(CAPTIONS[step.key])
        elif step.kind in CAPTIONS:
            self._set_status(CAPTIONS[step.kind])
        else:
            self._set_status(f"{step.title}: running.")

    def survey_progress(self, percent: float, label: str = "describing pages") -> None:
        if self.running_key != "survey" or self.layout is None:
            return
        if label != "describing pages":
            # the pattern and SMS searches read the whole image again: the figure walks the map with them
            self.search = (label, percent)
            self.hop_to(max(self.layout.cells_read(percent) - 1, 0))
            self._set_status(self._survey_caption(percent))
            return
        self.search = None
        read = self.layout.cells_read(percent)
        if read != self.read:
            self.read = read
            self.redraw()
            if read:
                self.hop_to(read - 1)
        self._set_status(self._survey_caption(percent))

    def step_done(self, plan: core.Plan) -> None:
        """A step has ended: read whatever new outputs there are, in the background."""
        self.running_key = None
        self.search = None
        self.refresh(plan)

    def finished(self, plan: core.Plan, state: str) -> None:
        self.running_key = None
        self.refresh(plan)
        if self.layout is not None and not self._busy():
            self._set_status(self._summary(state))

    def set_reduce_motion(self, reduce: bool) -> None:
        self.reduce_motion = bool(reduce)
        if self.reduce_motion and self.hop is not None:
            self._land()

    def destroy(self) -> None:
        self._cancel_poll()
        if self._after is not None:
            try:
                self.root.after_cancel(self._after)
            except (tk.TclError, ValueError):
                pass
            self._after = None
        if self.details is not None:
            try:
                self.details.destroy()
            except tk.TclError:
                pass

    # --- reading the outputs --------------------------------------------------

    def preview(self, image, choices: core.Choices) -> None:
        """After Check image: lay out the squares before any run, or clear them if the check failed."""
        if self.running_key is not None or self._busy() or (self.app.job is not None and self.app.job.running):
            return
        self.layout, self.squares, self.read, self.selected = None, None, 0, None
        self.loaded = set()
        self.mode.set("content")
        self.kernel_button.configure(state="disabled")
        self.findings_button.configure(state="disabled")
        self.at = self.target = None
        self.hop = None
        if image is not None:
            self._layout_from(Path(image), choices)
        if self.layout is not None:
            self._set_status(f"{self.layout.cells:,} squares of {self.layout.size_text()}. They fill in when the "
                             "survey runs.")
        else:
            self._set_status("The memory map appears here when a run starts: one square for each part of the "
                             "image.")
            self.redraw()

    def _prepare(self, plan: core.Plan) -> None:
        self._layout_from(Path(plan.image), plan.choices)
        if self.layout is not None:
            self._set_status(f"{self.layout.cells:,} squares of {self.layout.size_text()}. Waiting for the survey.")

    def _layout_from(self, image: Path, choices: core.Choices) -> None:
        if not image.is_file():
            return
        try:
            self.layout = Layout.from_image(image, choices.fmt, choices.base, choices.lenient)
        except (OSError, ValueError) as error:
            self.layout = None
            self.problems.append(f"the image's ranges could not be read: {error}")
            return
        if not self.layout.cells:
            self.layout = None
            return
        self.columns, self.pitch = grid_shape(self.layout.cells)
        self.redraw()

    def _busy(self) -> bool:
        return self._poll is not None

    def refresh(self, plan: core.Plan, wait: bool = False) -> None:
        """Read the finished steps' files into the squares. In a thread unless ``wait``."""
        if self.layout is None:
            self._prepare(plan)
        if self.layout is None:
            return
        files = outputs(plan)
        if set(files) <= self.loaded:
            return
        layout = self.layout

        def work():
            self._queue.put((layout, set(files), *collect(layout, files)))

        if wait:
            work()
            self._take()
            return
        threading.Thread(target=work, name="memory-map", daemon=True).start()
        if self._poll is None:
            self._poll = self.root.after(100, self._check)

    def _check(self) -> None:
        self._poll = None
        if not self._take():
            self._poll = self.root.after(100, self._check)

    def _take(self) -> bool:
        try:
            layout, keys, squares, problems = self._queue.get_nowait()
        except queue.Empty:
            return False
        if layout is not self.layout:
            return True                         # a newer run has started meanwhile
        self.squares, self.loaded = squares, keys
        self.problems += problems
        if "survey" in keys:
            self.read = layout.cells
        if "ram-map" in keys:
            self.kernel_button.configure(state="normal")
        if keys & set(FINDING_LABELS):
            self.findings_button.configure(state="normal")
        for problem in problems:
            self.app.log("memory map: " + problem)
        self.redraw()
        if self.running_key is None:
            self._set_status(self._summary(None))
        return True

    def _cancel_poll(self) -> None:
        if self._poll is not None:
            try:
                self.root.after_cancel(self._poll)
            except (tk.TclError, ValueError):
                pass
            self._poll = None

    # --- words ----------------------------------------------------------------

    def _set_status(self, text: str) -> None:
        self.status = text
        self.caption.set(text)

    def _survey_caption(self, percent: float | None = None) -> str:
        if self.layout is None:
            return "Survey: describing every page. The map appears when the image's ranges can be read."
        search = getattr(self, "search", None)
        if search is not None:
            label, done = search
            return (f"Survey: all {self.layout.cells:,} squares described; now the {label} over the whole image, "
                    f"{done:.0f}%. Colours appear when the survey finishes.")
        if percent is not None and percent >= 100:
            return (f"Survey: all {self.layout.cells:,} squares described. The pattern search and the SMS search "
                    "read the whole image next; colours appear when the survey finishes.")
        done = f"read {self.read:,} of {self.layout.cells:,} squares ({self.layout.size_text()} each)"
        if percent is not None:
            done += f", {percent:.0f}%"
        return f"Survey: {done}. Colours appear when the survey finishes."

    def _summary(self, state: str | None) -> str:
        if self.layout is None:
            return self.status
        parts = [f"{self.layout.cells:,} squares of {self.layout.size_text()}."]
        if "survey" not in self.loaded:
            parts.append("No colours: the survey did not finish.")
        if self.squares is not None:
            if "sms" in self.loaded:
                sms = sum(1 for square in self.squares if square.sms)
                parts.append(f"SMS candidates in {sms:,}." if sms else "No SMS candidates.")
            if "scan" in self.loaded:
                hits = sum(1 for square in self.squares if square.hits)
                parts.append(f"Pattern hits in {hits:,}." if hits else "No pattern hits.")
        if self.squares is not None and self.loaded & set(FINDING_LABELS):
            found = sum(1 for square in self.squares if square.findings)
            parts.append(f"Findings in {found:,} squares." if found else "No findings in any square.")
        if "ram-map" in self.loaded:
            parts.append("Kernel use is ready.")
        parts.append("Click a square for details.")
        return " ".join(parts)

    # --- drawing ----------------------------------------------------------------

    def _draw_empty(self) -> None:
        canvas = self.canvas
        canvas.delete("all")
        if self.hero is None:  # the hero picture fills the empty map; without it, only the words
            picture, problem = load_picture(canvas, ASSETS / "hero-dark.png")
            self.hero = picture or False
            if problem:  # the log is built after the map, so the warning waits until the window is idle
                self.root.after_idle(self._picture_warning, problem)
        if self.hero:
            canvas.create_image(LEFT + GRID_W / 2, TOP - 8, image=self.hero, anchor="n", tags="note")
        canvas.create_text(LEFT + GRID_W / 2, TOP + GRID_H - 8 if self.hero else TOP + GRID_H / 2, text="no image yet",
                           fill=SECONDARY, font=("TkDefaultFont", 8), tags="note")

    def _picture_warning(self, problem: str) -> None:
        try:
            self.app.log(f"warning: the memory map's picture did not load ({problem}); the map shows its words only")
        except (AttributeError, tk.TclError):  # the window closed first
            pass

    def cell_box(self, cell: int) -> tuple[int, int, int, int]:
        column, row = cell % self.columns, cell // self.columns
        x = LEFT + column * self.pitch
        y = TOP + row * self.pitch
        return x, y, x + self.pitch - 1, y + self.pitch - 1

    def cell_at(self, x: float, y: float) -> int | None:
        if self.layout is None:
            return None
        column = int((x - LEFT) // self.pitch)
        row = int((y - TOP) // self.pitch)
        if column < 0 or column >= self.columns or row < 0 or y < TOP:
            return None
        cell = row * self.columns + column
        return cell if cell < self.layout.cells else None

    def colour(self, cell: int) -> tuple[str, str | None]:
        """(fill, the survey class whose mark is drawn) for one square."""
        square = self.squares[cell] if self.squares and cell < len(self.squares) else None
        if self.mode.get() == "kernel" and square is not None:
            group = square.kernel_group()
            return (KERNEL_COLOURS[group], None) if group else (PENDING, None)
        if self.mode.get() == "findings" and square is not None:
            key = square.main_finding()
            return (FINDING_COLOURS[key], None) if key else (PENDING, None)
        if square is not None and square.classes:
            name = square.main_class()
            return SURVEY_COLOURS[name], name
        return (READ if cell < self.read else PENDING), None

    def redraw(self) -> None:
        canvas = self.canvas
        canvas.delete("cell", "mark", "ring", "note", "sel")
        if self.layout is None:
            self._draw_empty()
            return
        for cell in range(self.layout.cells):
            x0, y0, x1, y1 = self.cell_box(cell)
            fill, name = self.colour(cell)
            canvas.create_rectangle(x0, y0, x1 - 1, y1 - 1, fill=fill, outline=EDGE if name == "empty" else "",
                                    tags=("cell", f"c{cell}"))
            if name and self.pitch >= 8:
                self._mark(name, x0, y0, x1 - 1, y1 - 1)
            square = self.squares[cell] if self.squares and cell < len(self.squares) else None
            if square is not None and (square.sms or square.hits):
                canvas.create_rectangle(x0, y0, x1 - 1, y1 - 1, outline=AMBER, width=2, tags="ring")
        if self.selected is not None and self.selected < self.layout.cells:
            x0, y0, x1, y1 = self.cell_box(self.selected)
            canvas.create_rectangle(x0 - 1, y0 - 1, x1, y1, outline=IVORY, width=1, tags="sel")
        self._draw_hopper()

    def _mark(self, name: str, x0, y0, x1, y1) -> None:
        """The small mark that carries the class without colour (docs/design/report-design.md)."""
        canvas, ink = self.canvas, BG if name in ("filled", "text-utf16") else IVORY
        mx, my = (x0 + x1 + 1) / 2, (y0 + y1 + 1) / 2
        size = max(1.0, (x1 - x0) / 6)          # the mark grows with the square
        inset = max(2, round(size))
        if name == "filled":
            canvas.create_rectangle(mx - size, my - size, mx + size, my + size, fill=ink, width=0, tags="mark")
        elif name == "text":
            canvas.create_line(x0 + inset, my, x1 - inset + 1, my, fill=ink, tags="mark")
        elif name == "text-utf16":
            canvas.create_line(x0 + inset, my - size, x1 - inset + 1, my - size, fill=ink, tags="mark")
            canvas.create_line(x0 + inset, my + size, x1 - inset + 1, my + size, fill=ink, tags="mark")
        elif name == "compressed":
            canvas.create_line(x0 + inset, y1 - inset + 1, x1 - inset + 1, y0 + inset, fill=ink, tags="mark")
        elif name == "binary":
            canvas.create_oval(mx - size, my - size, mx + size, my + size, fill=ink, width=0, tags="mark")
        elif name in ("not-captured-lemon", "not-captured-qualcomm"):
            # a cross: LEMON wrote its filler here in place of the memory
            canvas.create_line(x0 + inset, y0 + inset, x1 - inset + 1, y1 - inset + 1, fill=ink, tags="mark")
            canvas.create_line(x0 + inset, y1 - inset + 1, x1 - inset + 1, y0 + inset, fill=ink, tags="mark")
            if name == "not-captured-qualcomm":
                canvas.create_line(x0 + inset, my, x1 - inset + 1, my, fill=ink, tags="mark")

    # --- the minotaur ---------------------------------------------------------

    def _feet(self, cell: int) -> tuple[float, float]:
        x0, y0, x1, _y1 = self.cell_box(cell)
        return (x0 + x1) / 2, y0 + max(2, self.pitch // 3)

    def hop_to(self, cell: int) -> None:
        if self.layout is None or not 0 <= cell < self.layout.cells:
            return
        self.target = cell
        if self.at is None or self.reduce_motion:
            self.at, self.hop, self.pose = cell, None, "stand"
            self._draw_hopper()
            return
        if self.hop is None and cell != self.at:
            self._start_hop()

    def _start_hop(self) -> None:
        fx, fy = self._feet(self.at)
        tx, ty = self._feet(self.target)
        self.hop = [fx, fy, tx, ty, 0]
        self.pose = "crouch"
        self._draw_hopper()
        if self._after is None:
            self._after = self.root.after(FRAME_MS, self._tick)

    def _tick(self) -> None:
        self._after = None
        if self.hop is None:
            return
        self.hop[4] += 1
        if self.hop[4] >= HOP_FRAMES:
            self._land()
            if self.target is not None and self.target != self.at and not self.reduce_motion:
                self._start_hop()
            return
        self.pose = "air"
        self._draw_hopper()
        self._after = self.root.after(FRAME_MS, self._tick)

    def _land(self) -> None:
        if self._after is not None:
            try:
                self.root.after_cancel(self._after)
            except (tk.TclError, ValueError):
                pass
            self._after = None
        self.at = self.target if self.target is not None else self.at
        self.hop, self.pose = None, "stand"
        self._draw_hopper()

    def hopper_position(self) -> tuple[float, float] | None:
        """Where the minotaur's feet are now."""
        if self.hop is not None:
            fx, fy, tx, ty, frame = self.hop
            share = frame / HOP_FRAMES
            lift = math.sin(math.pi * share) * 16
            return fx + (tx - fx) * share, fy + (ty - fy) * share - lift
        if self.at is None or self.layout is None or self.at >= self.layout.cells:
            return None
        return self._feet(self.at)

    def _draw_hopper(self) -> None:
        canvas = self.canvas
        canvas.delete("sprite")
        place = self.hopper_position()
        if place is None:
            return
        x, y = place[0] - HOPPER_W / 2, place[1] - HOPPER_H
        rows = HOPPER[self.pose]
        for row_index, row in enumerate(rows):
            column = 0
            while column < len(row):
                char = row[column]
                if char == ".":
                    column += 1
                    continue
                end = column
                while end + 1 < len(row) and row[end + 1] == char:
                    end += 1
                canvas.create_rectangle(x + column * HOPPER_PIXEL, y + row_index * HOPPER_PIXEL,
                                        x + (end + 1) * HOPPER_PIXEL, y + (row_index + 1) * HOPPER_PIXEL,
                                        fill=HOPPER_COLOURS[char], width=0, tags="sprite")
                column = end + 1

    # --- hover, click, details and hex view -----------------------------------

    def _hover(self, event) -> None:
        cell = self.cell_at(event.x, event.y)
        if cell is None:
            self.caption.set(self.status)
            return
        lines = describe(self.layout, self.squares, cell)
        self.caption.set(lines[1] + ". " + (lines[2] if len(lines) > 2 else ""))

    def _click(self, event) -> None:
        cell = self.cell_at(event.x, event.y)
        if cell is not None:
            self.select(cell)

    def select(self, cell: int) -> None:
        if self.layout is None or not 0 <= cell < self.layout.cells:
            return
        self.selected = cell
        self.redraw()
        if self.running_key != "survey":
            self.hop_to(cell)
        self._show_details(cell)

    def _show_details(self, cell: int) -> None:
        if self.details is None or not self.details.winfo_exists():
            self.details = tk.Toplevel(self.root, background=PANEL)
            self.details.title("Memory map: square details")
            self.details_text = tk.Text(self.details, width=72, height=11, wrap="word", relief="flat",
                                        background=FIELD, foreground=IVORY)
            self.details_text.pack(fill="both", expand=True, padx=6, pady=6)
            bar = ttk.Frame(self.details)
            bar.pack(fill="x", padx=6, pady=(0, 6))
            self.hex_button = ttk.Button(bar, command=self.hex_view)
            self.hex_button.pack(side="left")
            ttk.Button(bar, text="Close", command=self.details.destroy).pack(side="right")
        text = self.details_text
        text.configure(state="normal")
        text.delete("1.0", "end")
        text.insert("1.0", "\n".join(describe(self.layout, self.squares, cell)))
        text.configure(state="disabled")
        self.hex_button.configure(text=f"Hex view: {hex_words(*hex_address(self.layout, self.squares, cell))}...")

    def hex_command(self, address: int, before: int = 0) -> list[str] | None:
        plan = self.app.plan
        if plan is None or not Path(plan.image).is_file():
            return None
        args = [str(plan.image)]
        if plan.choices.fmt != "auto":
            args += ["--format", plan.choices.fmt]
        if plan.choices.base:
            args += ["--base", hex(plan.choices.base)]
        if plan.choices.lenient:
            args.append("--lenient")
        return core.child_command(["page", *args, hex(address), "--length", str(HEX_LENGTH),
                                   "--before", str(before)])

    def hex_view(self) -> None:
        if self.selected is None or self.layout is None:
            return
        address, before = hex_address(self.layout, self.squares, self.selected)
        words = hex_words(address, before)
        command = self.hex_command(address, before)
        if command is None:
            self.app.show_error("Hex view", "The image file is not available, so its bytes cannot be shown.")
            return
        if not self.app.ask_yes_no(
                "Show raw bytes?",
                f"This shows {words} from the image, as hex and as text. They can include personal data. "
                "Nothing is written to the run folder. Show them?"):
            return
        self.app.log(f"memory map: hex view of {words} (the page command; nothing written)")

        def work():
            from .jobs import child_environment
            kwargs = {}
            if sys.platform.startswith("win"):
                kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            try:
                done = self.runner(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                   timeout=60, env=child_environment(), stdin=subprocess.DEVNULL, **kwargs)
                output = done.stdout if done.returncode == 0 else (done.stdout + done.stderr)
            except (OSError, subprocess.SubprocessError) as error:
                output = f"the page command could not run: {error}"
            self._hex_queue.put((address, output))

        threading.Thread(target=work, name="memory-map-hex", daemon=True).start()
        self.root.after(100, self._hex_check)

    def _hex_check(self) -> None:
        try:
            address, output = self._hex_queue.get_nowait()
        except queue.Empty:
            self.root.after(100, self._hex_check)
            return
        self.show_hex(address, output)

    def show_hex(self, address: int, output: str) -> tk.Toplevel:
        window = tk.Toplevel(self.root, background=PANEL)
        window.title(f"Hex view at 0x{address:x}")
        text = tk.Text(window, width=84, height=20, wrap="none", relief="flat", background=FIELD, foreground=IVORY,
                       font=("Courier", 9))
        text.insert("1.0", output)
        text.configure(state="disabled")
        text.pack(fill="both", expand=True, padx=6, pady=6)
        ttk.Button(window, text="Close", command=window.destroy).pack(pady=(0, 6))
        return window

    def show_key(self) -> tk.Toplevel:
        window = tk.Toplevel(self.root, background=PANEL)
        window.title("Memory map: key")
        canvas = tk.Canvas(window, width=440, height=300, background=MAP_BG, highlightthickness=0)
        canvas.pack(padx=6, pady=6)
        y = 10
        canvas.create_text(10, y, anchor="nw", text="Content (survey: the main page class)", fill=BRONZE)
        y += 20
        old_canvas, self.canvas = self.canvas, canvas   # draw the marks on the key
        try:
            for name in SURVEY_CLASSES:
                canvas.create_rectangle(12, y, 24, y + 12, fill=SURVEY_COLOURS[name],
                                        outline=EDGE if name == "empty" else "")
                self._mark(name, 12, y, 24, y + 12)
                canvas.create_text(32, y + 6, anchor="w", text=SURVEY_LABELS[name], fill=IVORY)
                y += 17
        finally:
            self.canvas = old_canvas
        for fill, label in ((PENDING, "not read yet"), (READ, "read; colour comes when the survey finishes")):
            canvas.create_rectangle(12, y, 24, y + 12, fill=fill, outline="")
            canvas.create_text(32, y + 6, anchor="w", text=label, fill=IVORY)
            y += 17
        canvas.create_rectangle(12, y, 24, y + 12, outline=AMBER, width=2)
        canvas.create_text(32, y + 6, anchor="w", text="holds an SMS candidate or a pattern hit", fill=IVORY)
        y += 24
        canvas.create_text(10, y, anchor="nw", text="Kernel use (RAM map: what most pages were used for)",
                           fill=BRONZE)
        y += 20
        for group, fill in KERNEL_COLOURS.items():
            canvas.create_rectangle(12, y, 24, y + 12, fill=fill, outline="")
            canvas.create_text(32, y + 6, anchor="w", text=group, fill=IVORY)
            y += 17
        y += 7
        canvas.create_text(10, y, anchor="nw", text="Findings (the kind of candidate most often in the square)",
                           fill=BRONZE)
        y += 20
        for key, _name, label, fill in FINDINGS:
            canvas.create_rectangle(12, y, 24, y + 12, fill=fill, outline="")
            canvas.create_text(32, y + 6, anchor="w", text=label, fill=IVORY)
            y += 17
        canvas.create_rectangle(12, y, 24, y + 12, fill=PENDING, outline="")
        canvas.create_text(32, y + 6, anchor="w", text="no candidate in this square", fill=IVORY)
        y += 17
        canvas.configure(height=y + 6)
        ttk.Button(window, text="Close", command=window.destroy).pack(pady=(0, 6))
        return window
