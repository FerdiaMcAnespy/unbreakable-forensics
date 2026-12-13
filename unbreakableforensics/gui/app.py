"""The Tkinter window.

Start it with ``unbreakableforensics-gui`` or ``python -m unbreakableforensics.gui``.
The window only collects choices, shows what will happen and shows what the
steps reported. Every capture and analysis step runs as a child process through
``jobs.Job``; this module never parses an image beyond the preflight header
check in ``core.check_image``.
"""

from __future__ import annotations

import queue
import shutil
import sys
import threading
import time
import traceback
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from .. import build_commit, hostguard, lime, tool_id, version_line
from . import capture, core, devices, hexpanel, memmap, processing, results, settings, updater, viewer_link
from . import art as art_mod
from . import phone as phone_tools
from .jobs import Job
from .tooltip import InfoBadge

TITLE = "Unbreakable Forensics"
ICONS = {
    core.WAITING: "\u25cb",          # white circle
    core.RUNNING: "\u25b6",          # play triangle
    core.DONE: "\u2713",             # tick
    core.DONE_WARNINGS: "\u26a0",
    core.STEP_FAILED: "\u2717",      # cross
    core.NOT_RUN: "\u2013",          # dash
    core.NOT_AVAILABLE: "\u2205",    # empty set
    core.STEP_CANCELLED: "\u25a0",   # stop square
    core.PARTIAL: "\u25d1",          # half circle
}
STATE_ICONS = {
    core.IDLE: "\u25cb", core.PREFLIGHT: "\u25ce", core.CAPTURING: "\u25b6", core.VERIFYING: "\u25b6",
    core.ANALYSING: "\u25b6", core.COMPLETED: "\u2713", core.COMPLETED_WARNINGS: "\u26a0",
    core.FAILED: "\u2717", core.CANCELLED: "\u25a0",
}
LOG_LINES = 3000
COMPACT_HEIGHT = 900  # pixels; below this the window uses its short layout (the full one needs about this much)
NARROW_WIDTH = 1200  # pixels; below this the memory map is hidden until asked for
WRAP = 360  # pixels; text in the setup column wraps here
PHONE_TOOLS_HINT = ("Process an existing phone-storage archive or combine an earlier RAM run with a phone run. "
                    "To rebuild a phone in the emulator after capture, open the combined report in the Rust viewer.")
PHONE_CAPTURE_NOTE = ("This copies app files from the chosen phone over ADB with root (after Kai's "
                      "reiko_acquisition), into a new phone-... folder in the output folder, then reads them. "
                      "It does not capture RAM. Continue?")
RUN_MIN_WIDTH = 480  # pixels kept for the run side when the divider moves
FINDINGS_EMPTY = "No findings tables yet. They appear after a run."
SETTING_HELP = {
    "combined": ("Images device RAM first, then runs RAM analysis and phone-storage collection in parallel "
                 "and builds the combined report once both finish."),
    "format": ("Leave on auto to detect LiME headers automatically. Choose raw only for a flat memory dump "
               "with no headers, and enter its starting physical address in hex under Raw base."),
    "lemon": ("Path to the LEMON eBPF binary pushed to the rooted phone to read physical RAM. "
              "The Windows setup wizard bundles LEMON automatically."),
    "transfer": ("Network stream sends RAM over USB (ADB port forwarding) without writing the dump to the phone. "
                 "Device disk writes to phone storage first, then pulls it."),
    "profile": ("Reads /proc/kallsyms and kernel BTF from the phone during capture so the RAM map can "
                "resolve kernel symbols and process structures accurately."),
    "measure": ("Passes --measure to the capture: writes acquisition_log.jsonl with a SHA-256 for each 16 MiB chunk "
                "as the image arrives, and reads the phone's memory counters before and after. "
                "Check it later with acquire verify."),
    "second_pass": ("Passes --second-pass: runs LEMON a second time and hashes a fixed sample of pages from its "
                    "stream, an upper bound on what changed during the capture. No second image is stored. "
                    "Network mode only; about twice the capture time. Turns the measuring layer on."),
    "phone_storage": ("Collects app databases and storage over ADB with root while RAM analysis runs, "
                      "then merges both into a combined report."),
    "capture_only": ("Saves and hashes the raw capture without running the analysis finders yet. "
                     "You can analyse it later via Redo earlier capture."),
    "pattern_scan": ("Scans RAM for built-in patterns (emails, phones, URLs) and writes matched values to the report."),
    "sensitive": ("Includes example values in the survey report and recovered file paths/values in the RAM map. "
                  "Written only to this run's local folder."),
    "lenient": ("Allows reading a truncated or damaged RAM image that failed strict header checks. "
                "The choice is recorded in the run report."),
    "known": ("Optional ground-truth text or semicolon-separated values you planted before imaging. "
              "The report checks whether each value was recovered."),
}



def _commit_suffix() -> str:
    """", commit abc1234" when the setup wizard recorded the build, so two 0.6.0 builds can be told apart."""
    commit = build_commit()
    return f" (commit {commit[:7]})" if commit else ""

PREFLIGHT_LINES = 11      # the review box's least height, in lines
PREFLIGHT_MAX_LINES = 300  # and the most, after which the box itself scrolls
START_NEEDS_PREFLIGHT = "Run Preflight first"  # beside a greyed-out Start: why it cannot be pressed
START_PREFLIGHT_PROBLEM = "Preflight found a problem"
START_RUNNING = "A run is in progress"
NO_NOTE = "-"  # the step table's note column when the step recorded no reason or note


def step_note(status: str, detail: str) -> str:
    """The step table's note: the reason or note the step recorded, else a dash. A step that finished with
    warnings records them in the log, not as a note, so the table says where to look."""
    text = results.plain(detail) if detail else ""
    if text:
        return text
    if status == core.DONE_WARNINGS:
        return "warnings: see the log"
    return NO_NOTE


PAGES_LABEL = "describing pages"  # the survey's first pass; its later passes are the pattern and SMS searches


class DeviceAPI:
    """The adb calls the device route makes. The tests replace this with a stand-in."""

    def list(self, adb_path):
        return devices.list_devices(adb_path)

    def requirements(self, serial, binary, adb_path):
        return devices.check_requirements(serial, binary, adb_path)

    def problem(self, serial, adb_path):
        return devices.device_problem(serial, adb_path)

    def read_kptr(self, serial, adb_path):
        try:
            text = devices.make_adb(adb_path, serial).shell("cat /proc/sys/kernel/kptr_restrict", root=True,
                                                            check=False).text.strip()
        except (devices.AdbError, OSError):
            return None
        return text if text.isdigit() else None


OUTPUT_HINT = "Each run gets a new folder <case>-<date>-<time> inside the output folder; nothing earlier is replaced."
CASE_OUTPUT_HINT = ("Not used for an earlier capture: the case reference comes from its folder, and the results go to "
                    "a new processing-<date>-<time> folder inside it.")


class App:
    """The main window. Dialogs are attributes so the tests can answer them."""

    def __init__(self, root: tk.Tk, job_factory=Job, reduce_motion: bool | None = None, device_api=None):
        self.root = root
        self.job_factory = job_factory
        self.hex_panels: list = []  # read-only hex panels opened from findings (hexpanel.py)
        self.device_api = device_api or DeviceAPI()
        self.device_list: list[devices.Device] = []
        self.requirement_check: devices.RequirementCheck | None = None
        self.device_busy = False
        self.selected_serial: str | None = None
        self.events: queue.Queue = queue.Queue()
        self.job: Job | None = None
        self.plan: core.Plan | None = None
        self.ready_plan: core.Plan | None = None
        self.image_check: core.ImageCheck | None = None
        self.closing = False
        self.started_at: float | None = None
        self.prefs = settings.load()
        if reduce_motion is not None:
            self.prefs["reduce_motion"] = reduce_motion
        self.ask_yes_no = messagebox.askyesno
        self.show_error = messagebox.showerror
        self.show_info = messagebox.showinfo
        self.art = None  # the animation, added by art.attach when available
        self._step_status: dict[str, str] = {}
        self._spin_key: str | None = None      # the running step whose row shows the spinner
        self._bar_target: float | None = None  # the reported progress the bar is easing towards
        root.title(TITLE)
        root.minsize(980, 640)
        root._root().report_callback_exception = self.report_exception  # works for Tk and Toplevel
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._build()
        self._after_id = root.after(100, self._pump)

    # --- layout -------------------------------------------------------------

    def _build(self) -> None:
        root = self.root
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        self.theme_style = style
        style.configure("Wrap.TCheckbutton", wraplength=WRAP)  # long step names wrap instead of being cut off
        outer = ttk.Frame(root, padding=(12, 10, 12, 10), style="Outer.TFrame")
        outer.pack(fill="both", expand=True)
        self.outer = outer
        header = ttk.Frame(outer, style="Outer.TFrame")
        header.pack(fill="x", pady=(0, 6))
        self.header = header
        ttk.Label(header, text=TITLE, style="Title.TLabel").pack(side="left")
        ttk.Label(header, text=f"{tool_id()}{_commit_suffix()}", style="Badge.TLabel").pack(side="left", padx=(10, 0))
        self.update_button = ttk.Button(header, text="Check for updates", style="Small.TButton",
                                        command=self.check_for_updates)
        self.update_button.pack(side="right", padx=(10, 0))
        ttk.Label(header, text="Read-only on memory images", style="Sub.TLabel").pack(side="right")
        body = ttk.Panedwindow(outer, orient="horizontal")
        body.pack(fill="both", expand=True, pady=(4, 0))
        self.body = body
        holder = ttk.Frame(body)
        right = ttk.Frame(body, padding=(10, 0, 0, 0))
        body.add(holder, weight=2)
        body.add(right, weight=3)
        left = self._scrollable(holder)
        self._build_setup(left)
        self._build_run(right)

    def _scrollable(self, holder) -> ttk.Frame:
        """A frame inside a canvas with a vertical scroll bar, so every setup
        control can be reached on a short screen."""
        canvas = tk.Canvas(holder, highlightthickness=0, borderwidth=0, background=art_mod.BG)
        bar = ttk.Scrollbar(holder, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        inner = ttk.Frame(canvas, padding=(0, 0, 8, 0))
        window = canvas.create_window((0, 0), window=inner, anchor="nw")
        def fit(_event):
            # A change in height (a longer check result, say) must not move what the user is looking at,
            # so the pixel offset is kept, not the fraction.
            top = canvas.canvasy(0)
            canvas.configure(scrollregion=canvas.bbox("all"), width=inner.winfo_reqwidth())
            box = canvas.bbox("all")
            height = (box[3] - box[1]) if box else 0
            if top > 0 and height > 0:
                canvas.yview_moveto(top / height)

        inner.bind("<Configure>", fit)
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window, width=e.width))

        def wheel(event):
            # bind_all outlives this window, so a closed window must ignore the wheel.
            if not canvas.winfo_exists() or event.widget.winfo_toplevel() is not canvas.winfo_toplevel():
                return
            x, y = canvas.winfo_pointerxy()
            over = canvas.winfo_containing(x, y)
            if over is None or not str(over).startswith(str(canvas)):
                return
            step = -1 if (getattr(event, "delta", 0) > 0 or getattr(event, "num", 0) == 4) else 1
            canvas.yview_scroll(step, "units")

        canvas.bind_all("<MouseWheel>", wheel, add="+")
        canvas.bind_all("<Button-4>", wheel, add="+")
        canvas.bind_all("<Button-5>", wheel, add="+")
        self.setup_canvas = canvas
        self.setup_scrollbar = bar
        return inner

    def _build_setup(self, parent) -> None:
        self.source = tk.StringVar(value="image")
        box = ttk.LabelFrame(parent, text="1. Source", padding=10)
        box.pack(fill="x")
        self.source_box = box
        box.columnconfigure(0, weight=1)
        source_bar = ttk.Frame(box, style="Card.TFrame")
        source_bar.grid(row=0, column=0, sticky="ew")
        source_bar.columnconfigure(0, weight=1)
        source_bar.columnconfigure(1, weight=1)
        self.mode_buttons = {}
        mode_specs = (
            ("image", "Process existing image", 0, 0),
            ("case", "Redo earlier capture", 0, 1),
            ("device", "Capture device RAM", 1, 0),
            ("phone", "Capture device image", 1, 1),
        )
        for value, label, row_idx, col_idx in mode_specs:
            btn = ttk.Radiobutton(source_bar, text=label, value=value, variable=self.source,
                                  style="Card.TRadiobutton", command=self._source_changed)
            btn.grid(row=row_idx, column=col_idx, sticky="w", padx=(0, 8), pady=2)
            self.mode_buttons[value] = btn
        self.device_radio = self.mode_buttons["device"]
        combined_row = ttk.Frame(source_bar, style="Card.TFrame")
        combined_row.grid(row=2, column=0, columnspan=2, sticky="w", pady=(2, 0))
        combined_btn = ttk.Radiobutton(combined_row, text="Combined full scan (RAM + phone storage + report)",
                                       value="combined", variable=self.source,
                                       style="Card.TRadiobutton", command=self._source_changed)
        combined_btn.pack(side="left")
        InfoBadge(combined_row, SETTING_HELP["combined"]).pack(side="left", padx=(6, 0))
        self.mode_buttons["combined"] = combined_btn
        ttk.Separator(box, orient="horizontal").grid(row=1, column=0, sticky="ew", pady=(8, 8))

        self.image_frame = ttk.Frame(box, style="Card.TFrame")
        self.image_frame.grid(row=3, column=0, sticky="ew")
        self.image_path = tk.StringVar()
        ttk.Label(self.image_frame, text="Image file", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        entry = ttk.Entry(self.image_frame, textvariable=self.image_path, width=18)
        entry.grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(self.image_frame, text="Browse", style="Small.TButton",
                   command=self.browse_image).grid(row=0, column=2)
        ttk.Button(self.image_frame, text="Check", style="Accent.TButton",
                   command=self.check_image).grid(row=0, column=3, padx=(6, 0))
        self.image_frame.columnconfigure(1, weight=1)
        fmt_lbl = ttk.Frame(self.image_frame, style="Card.TFrame")
        fmt_lbl.grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Label(fmt_lbl, text="Format", style="Card.TLabel").pack(side="left")
        InfoBadge(fmt_lbl, SETTING_HELP["format"]).pack(side="left", padx=(4, 0))
        self.fmt = tk.StringVar(value="auto")
        fmt = ttk.Combobox(self.image_frame, textvariable=self.fmt, values=["auto", "lime", "padded", "raw"],
                           state="readonly", width=10)
        fmt.grid(row=1, column=1, sticky="w", padx=6, pady=(6, 0))
        fmt.bind("<<ComboboxSelected>>", lambda _e: self._invalidate())
        self.base = tk.StringVar(value="0")
        ttk.Label(self.image_frame, text="Raw base (hex)", style="CardHint.TLabel").grid(
            row=1, column=2, sticky="e", pady=(6, 0))
        ttk.Entry(self.image_frame, textvariable=self.base, width=10).grid(
            row=1, column=3, sticky="w", padx=(6, 0), pady=(6, 0))
        self.image_info = tk.StringVar(value="No image checked yet.")
        ttk.Label(self.image_frame, textvariable=self.image_info, wraplength=WRAP, justify="left",
                  style="CardHint.TLabel").grid(row=2, column=0, columnspan=4, sticky="w", pady=(6, 0))
        self.device_frame = ttk.Frame(box, style="Card.TFrame")
        self._build_device(self.device_frame)
        self.case_frame = ttk.Frame(box, style="Card.TFrame")
        self._build_case(self.case_frame)

        box = ttk.LabelFrame(parent, text="2. Case and output", padding=10)
        box.pack(fill="x", pady=(10, 0))
        self.case = tk.StringVar()
        self.output = tk.StringVar(value=self.prefs.get("output_folder", ""))
        ttk.Label(box, text="Case reference", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        self.case_entry = ttk.Entry(box, textvariable=self.case, width=24)
        self.case_entry.grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Label(box, text="Output folder", style="Card.TLabel").grid(row=1, column=0, sticky="w", pady=(6, 0))
        self.output_entry = ttk.Entry(box, textvariable=self.output, width=28)
        self.output_entry.grid(row=1, column=1, sticky="ew", padx=6, pady=(6, 0))
        self.output_button = ttk.Button(box, text="Browse...", style="Small.TButton", command=self.browse_output)
        self.output_button.grid(row=1, column=2, pady=(6, 0))
        box.columnconfigure(1, weight=1)
        # The examiner's own identifiers for a capture from a device: passed to acquire lemon as --examiner and
        # --exhibit (with the case reference as --case) and written into acquisition.json and the case log.
        self.examiner = tk.StringVar()
        self.exhibit = tk.StringVar()
        ttk.Label(box, text="Examiner (optional)", style="Card.TLabel").grid(row=2, column=0, sticky="w", pady=(6, 0))
        self.examiner_entry = ttk.Entry(box, textvariable=self.examiner, width=24)
        self.examiner_entry.grid(row=2, column=1, sticky="ew", padx=6, pady=(6, 0))
        ttk.Label(box, text="Exhibit (optional)", style="Card.TLabel").grid(row=3, column=0, sticky="w", pady=(6, 0))
        self.exhibit_entry = ttk.Entry(box, textvariable=self.exhibit, width=24)
        self.exhibit_entry.grid(row=3, column=1, sticky="ew", padx=6, pady=(6, 0))
        for variable in (self.examiner, self.exhibit):
            variable.trace_add("write", lambda *_a: self._invalidate())
        self.output_hint = tk.StringVar(value=OUTPUT_HINT)
        ttk.Label(box, textvariable=self.output_hint, wraplength=WRAP, style="CardHint.TLabel").grid(
            row=4, column=0, columnspan=3, sticky="w", pady=(6, 0))

        box = ttk.LabelFrame(parent, text="3. Finders and disclosure", padding=10)
        box.pack(fill="x", pady=(10, 0))
        box.columnconfigure(0, weight=1)
        self.opt_sms = tk.BooleanVar(value=True)
        self.opt_wifi = tk.BooleanVar(value=True)
        self.opt_keyboard = tk.BooleanVar(value=True)
        self.opt_location = tk.BooleanVar(value=True)
        self.opt_search = tk.BooleanVar(value=True)
        self.opt_camera = tk.BooleanVar(value=True)
        self.opt_appdb = tk.BooleanVar(value=True)
        self.opt_messaging = tk.BooleanVar(value=True)
        self.opt_email = tk.BooleanVar(value=True)
        self.opt_bluetooth = tk.BooleanVar(value=True)
        self.opt_cell = tk.BooleanVar(value=True)
        self.opt_scan = tk.BooleanVar(value=False)
        self.opt_sensitive = tk.BooleanVar(value=False)
        self.opt_lenient = tk.BooleanVar(value=False)

        ttk.Label(box, text="Always run: info, quality, survey, profile, ram-map, HTML report",
                  style="CardHint.TLabel", wraplength=WRAP, justify="left").grid(
            row=0, column=0, sticky="w", pady=(0, 6))
        finder_hdr = ttk.Frame(box, style="Card.TFrame")
        finder_hdr.grid(row=1, column=0, sticky="ew", pady=(0, 4))
        ttk.Label(finder_hdr, text="Optional finders", style="CardSection.TLabel").pack(side="left")
        ttk.Button(finder_hdr, text="None", style="Small.TButton",
                   command=lambda: self._set_all_finders(False)).pack(side="right", padx=(6, 0))
        ttk.Button(finder_hdr, text="All", style="Small.TButton",
                   command=lambda: self._set_all_finders(True)).pack(side="right")

        finder_grid = ttk.Frame(box, style="Card.TFrame")
        finder_grid.grid(row=2, column=0, sticky="ew")
        finder_grid.columnconfigure(0, weight=1)
        finder_grid.columnconfigure(1, weight=1)
        finder_specs = (
            ("SMS messages", self.opt_sms),
            ("Wi-Fi networks", self.opt_wifi),
            ("Bluetooth devices", self.opt_bluetooth),
            ("Cell towers", self.opt_cell),
            ("Keyboard and logins", self.opt_keyboard),
            ("Locations", self.opt_location),
            ("Searches and URLs", self.opt_search),
            ("Camera and photos", self.opt_camera),
            ("App databases (SQLite)", self.opt_appdb),
            ("Messaging apps", self.opt_messaging),
            ("Email artefacts", self.opt_email),
        )
        for idx, (label, var) in enumerate(finder_specs):
            ttk.Checkbutton(finder_grid, text=label, variable=var, style="Card.TCheckbutton",
                            command=self._invalidate).grid(row=idx // 2, column=idx % 2, sticky="w",
                                                           padx=(0, 8), pady=1)

        ttk.Separator(box, orient="horizontal").grid(row=3, column=0, sticky="ew", pady=(8, 6))
        scan_row = ttk.Frame(box, style="Card.TFrame")
        scan_row.grid(row=4, column=0, sticky="ew", pady=1)
        ttk.Checkbutton(scan_row, style="Wrap.TCheckbutton",
                        text="Built-in pattern scan (writes matched values)",
                        variable=self.opt_scan, command=self._invalidate).pack(side="left")
        InfoBadge(scan_row, SETTING_HELP["pattern_scan"]).pack(side="left", padx=(6, 0))

        sens_row = ttk.Frame(box, style="Card.TFrame")
        sens_row.grid(row=5, column=0, sticky="ew", pady=1)
        ttk.Checkbutton(sens_row, style="Wrap.TCheckbutton",
                        text="Write sensitive values (survey examples, RAM map paths and values)",
                        variable=self.opt_sensitive, command=self._sensitive_changed).pack(side="left")
        InfoBadge(sens_row, SETTING_HELP["sensitive"]).pack(side="left", padx=(6, 0))

        len_row = ttk.Frame(box, style="Card.TFrame")
        len_row.grid(row=6, column=0, sticky="ew", pady=1)
        self.lenient_box = ttk.Checkbutton(len_row, style="Wrap.TCheckbutton",
                                           text="Read as a truncated or damaged image (lenient; recorded)",
                                           variable=self.opt_lenient, command=self._lenient_changed,
                                           state="disabled")
        self.lenient_box.pack(side="left")
        InfoBadge(len_row, SETTING_HELP["lenient"]).pack(side="left", padx=(6, 0))

        known = ttk.Frame(box, style="Card.TFrame")
        known.grid(row=7, column=0, sticky="ew", pady=(6, 0))
        known_hdr = ttk.Frame(known, style="Card.TFrame")
        known_hdr.pack(fill="x")
        ttk.Label(known_hdr, text="Known test message (optional; compared in report):",
                  style="CardHint.TLabel", wraplength=WRAP).pack(side="left")
        InfoBadge(known_hdr, SETTING_HELP["known"]).pack(side="left", padx=(6, 0))
        self.known_message = tk.StringVar(value="")
        ttk.Entry(known, textvariable=self.known_message, width=20).pack(fill="x", pady=(2, 0))
        self.known_message.trace_add("write", lambda *_: self._invalidate())
        values = ttk.Frame(box, style="Card.TFrame")
        values.grid(row=8, column=0, sticky="ew", pady=(6, 0))
        ttk.Label(values, text="Known test values (optional; separate with ;):",
                  style="CardHint.TLabel", wraplength=WRAP).pack(anchor="w")
        self.known_values = tk.StringVar(value="")
        ttk.Entry(values, textvariable=self.known_values, width=20).pack(fill="x", pady=(2, 0))
        self.known_values.trace_add("write", lambda *_: self._invalidate())
        self.clean_kernel = tk.StringVar(value="")
        self.indicator_file = tk.StringVar(value="")
        for row_number, (label, variable, title) in enumerate((
                ("Clean kernel (optional; same build, compares kernel code):", self.clean_kernel,
                 "Choose the clean kernel (vmlinux, Image or boot.img)"),
                ("Indicator file (optional; STIX 2.1 or a plain list):", self.indicator_file,
                 "Choose an indicator file")), start=10):
            field = ttk.Frame(box, style="Card.TFrame")
            field.grid(row=row_number, column=0, sticky="ew", pady=(6, 0))
            ttk.Label(field, text=label, style="CardHint.TLabel", wraplength=WRAP).pack(anchor="w")
            line = ttk.Frame(field, style="Card.TFrame")
            line.pack(fill="x", pady=(2, 0))
            ttk.Entry(line, textvariable=variable, width=20).pack(side="left", fill="x", expand=True)
            ttk.Button(line, text="Choose...", style="Small.TButton",
                       command=lambda v=variable, t=title: self._choose_file(v, t)).pack(side="left", padx=(6, 0))
            variable.trace_add("write", lambda *_: self._invalidate())
        emu_row = ttk.Frame(box, style="Card.TFrame")
        emu_row.grid(row=9, column=0, sticky="ew", pady=(6, 0))
        self.opt_emulator = tk.BooleanVar(value=False)
        ttk.Checkbutton(emu_row, style="Wrap.TCheckbutton", text=hostguard.CHOICE_LABEL,
                        variable=self.opt_emulator, command=self._invalidate).pack(side="left")
        InfoBadge(emu_row, hostguard.NOTICE).pack(side="left", padx=(6, 0))

        tools = ttk.LabelFrame(parent, text="4. Combine and archive tools", padding=10)
        tools.pack(fill="x", pady=(10, 0))
        ttk.Label(tools, text=PHONE_TOOLS_HINT, wraplength=WRAP, style="CardHint.TLabel").pack(anchor="w")
        row = ttk.Frame(tools, style="Card.TFrame")
        row.pack(fill="x", pady=(6, 0))
        row.columnconfigure(0, weight=1)
        row.columnconfigure(1, weight=1)
        self.phone_buttons = []
        for index, (text, command) in enumerate((("Process phone archive", self.phone_process),
                                                 ("Make combined report", self.phone_combine))):
            button = ttk.Button(row, text=text, command=command)
            button.grid(row=0, column=index, sticky="ew",
                        padx=(0, 6) if index == 0 else (0, 0), pady=3)
            self.phone_buttons.append(button)

        # Pinned action bar under the scrolling setup cards, so Preflight and Start are always in view.
        actions = ttk.Frame(self.setup_canvas.master, padding=(8, 8, 10, 6), style="ActionBar.TFrame")
        actions.pack(side="bottom", fill="x", before=self.setup_scrollbar)
        self.preflight_button = ttk.Button(actions, text="Preflight", style="Accent.TButton",
                                           command=self._preflight_clicked)
        self.preflight_button.pack(side="left")
        self.start_button = ttk.Button(actions, text="Start", style="Primary.TButton",
                                       command=self.start, state="disabled")
        self.start_button.pack(side="left", padx=(8, 0))
        self.start_reason = tk.StringVar(value=START_NEEDS_PREFLIGHT)  # why Start is greyed out, beside it
        ttk.Label(actions, textvariable=self.start_reason, style="CardHint.TLabel").pack(side="left", padx=(8, 0))
        self.reduce_motion = tk.BooleanVar(value=bool(self.prefs.get("reduce_motion")))
        ttk.Checkbutton(actions, text="Reduce motion", variable=self.reduce_motion,
                        style="Card.TCheckbutton", command=self._motion_changed).pack(side="right")

        box = ttk.LabelFrame(parent, text="Preflight review", padding=8)
        box.pack(fill="both", expand=True, pady=(10, 0))
        self.preflight_box = box
        self.preflight_text = tk.Text(box, width=40, height=PREFLIGHT_LINES, wrap="word", state="disabled", relief="flat")
        self.preflight_text.pack(fill="both", expand=True)

    def _set_all_finders(self, enabled: bool) -> None:
        for var in (self.opt_sms, self.opt_wifi, self.opt_bluetooth, self.opt_cell, self.opt_keyboard,
                    self.opt_location, self.opt_search, self.opt_camera, self.opt_appdb,
                    self.opt_messaging, self.opt_email):
            var.set(enabled)
        self._invalidate()

    def _build_device(self, frame) -> None:
        frame.columnconfigure(1, weight=1)
        self.adb_path = tk.StringVar(value=self.prefs.get("adb_path", ""))
        self.lemon_binary = tk.StringVar(value=self.prefs.get("lemon_binary", ""))
        self.capture_mode = tk.StringVar(value=self.prefs.get("capture_mode", "network") or "network")
        self.profile_inputs = tk.BooleanVar(value=False)

        self.device_mode_note = tk.StringVar(value="")
        ttk.Label(frame, textvariable=self.device_mode_note, wraplength=WRAP, justify="left",
                  style="CardHint.TLabel").grid(row=0, column=0, columnspan=4, sticky="w", pady=(0, 6))

        dev_hdr = ttk.Frame(frame, style="Card.TFrame")
        dev_hdr.grid(row=1, column=0, columnspan=4, sticky="ew")
        ttk.Label(dev_hdr, text="Connected ADB devices", style="CardSection.TLabel").pack(side="left")
        self.requirements_button = ttk.Button(dev_hdr, text="Check requirements", style="Small.TButton",
                                              command=self.check_requirements)
        self.requirements_button.pack(side="right", padx=(6, 0))
        ttk.Button(dev_hdr, text="Refresh devices", style="Accent.TButton",
                   command=self.refresh_devices).pack(side="right")
        # On a line of its own: beside the other two buttons a narrow column cut its label short.
        self.connection_help_button = ttk.Button(frame, text="How to connect a phone", style="Small.TButton",
                                                 command=self.show_connection_help)
        self.connection_help_button.grid(row=2, column=0, columnspan=4, sticky="w", pady=(4, 0))

        view = ttk.Treeview(frame, columns=("model", "state"), show="tree headings", height=4, selectmode="browse")
        view.heading("#0", text="Serial")
        view.heading("model", text="Model")
        view.heading("state", text="State")
        view.column("#0", width=152, stretch=False)
        view.column("model", width=115)
        view.column("state", width=95, stretch=False)
        view.grid(row=3, column=0, columnspan=4, sticky="ew", pady=(6, 4))
        view.bind("<<TreeviewSelect>>", lambda _e: self._selection_changed())
        self.device_view = view

        self.device_info = tk.StringVar(value="No device listed yet. Press Refresh devices.")
        ttk.Label(frame, textvariable=self.device_info, wraplength=WRAP, justify="left",
                  style="CardHint.TLabel").grid(row=4, column=0, columnspan=4, sticky="w", pady=(0, 8))

        ttk.Separator(frame, orient="horizontal").grid(row=5, column=0, columnspan=4, sticky="ew", pady=(0, 8))
        ttk.Label(frame, text="ADB path", style="Card.TLabel").grid(row=6, column=0, sticky="w", pady=(2, 0))
        ttk.Entry(frame, textvariable=self.adb_path, width=20).grid(
            row=6, column=1, columnspan=3, sticky="ew", padx=(6, 0), pady=(2, 0))
        ttk.Label(frame, text="Leave ADB empty to use PATH. Listing queries ADB locally without writing to a phone.",
                  wraplength=WRAP, style="CardHint.TLabel").grid(
            row=7, column=0, columnspan=4, sticky="w", pady=(2, 6))

        ram_box = ttk.Frame(frame, style="Card.TFrame")
        ram_box.grid(row=8, column=0, columnspan=4, sticky="ew")
        ram_box.columnconfigure(1, weight=1)
        self.ram_settings_frame = ram_box

        ttk.Label(ram_box, text="RAM acquisition settings", style="CardSection.TLabel").grid(
            row=0, column=0, columnspan=4, sticky="w", pady=(2, 4))

        lemon_lbl = ttk.Frame(ram_box, style="Card.TFrame")
        lemon_lbl.grid(row=1, column=0, sticky="w", pady=(2, 0))
        ttk.Label(lemon_lbl, text="LEMON binary", style="Card.TLabel").pack(side="left")
        InfoBadge(lemon_lbl, SETTING_HELP["lemon"]).pack(side="left", padx=(4, 0))
        ttk.Entry(ram_box, textvariable=self.lemon_binary, width=20).grid(
            row=1, column=1, columnspan=2, sticky="ew", padx=6, pady=(2, 0))
        ttk.Button(ram_box, text="Browse", style="Small.TButton",
                   command=self.browse_binary).grid(row=1, column=3, pady=(2, 0))

        modes = ttk.Frame(ram_box, style="Card.TFrame")
        modes.grid(row=2, column=0, columnspan=4, sticky="ew", pady=(6, 6))
        ttk.Label(modes, text="Transfer mode:", style="Card.TLabel").pack(side="left", padx=(0, 4))
        InfoBadge(modes, SETTING_HELP["transfer"]).pack(side="left", padx=(0, 8))
        ttk.Radiobutton(modes, text="Network stream", value="network", variable=self.capture_mode,
                        style="Card.TRadiobutton", command=self._device_changed).pack(side="left", padx=(0, 10))
        ttk.Radiobutton(modes, text="Device disk", value="disk", variable=self.capture_mode,
                        style="Card.TRadiobutton", command=self._device_changed).pack(side="left")

        ttk.Separator(ram_box, orient="horizontal").grid(row=3, column=0, columnspan=4, sticky="ew", pady=(2, 6))
        ttk.Label(ram_box, text="Capture pipeline", style="CardSection.TLabel").grid(
            row=4, column=0, columnspan=4, sticky="w", pady=(0, 2))

        prof_row = ttk.Frame(ram_box, style="Card.TFrame")
        prof_row.grid(row=5, column=0, columnspan=4, sticky="ew", pady=1)
        ttk.Checkbutton(prof_row, text="Collect kernel profile inputs (kallsyms and BTF)",
                        variable=self.profile_inputs, command=self._invalidate,
                        style="Wrap.TCheckbutton").pack(side="left")
        InfoBadge(prof_row, SETTING_HELP["profile"]).pack(side="left", padx=(6, 0))

        self.phone_storage = tk.BooleanVar(value=False)
        ps_row = ttk.Frame(ram_box, style="Card.TFrame")
        ps_row.grid(row=6, column=0, columnspan=4, sticky="ew", pady=1)
        self.phone_storage_box = ttk.Checkbutton(ps_row,
                                                 text="Collect phone storage in parallel and build combined report",
                                                 variable=self.phone_storage, command=self._invalidate,
                                                 style="Wrap.TCheckbutton")
        self.phone_storage_box.pack(side="left")
        InfoBadge(ps_row, SETTING_HELP["phone_storage"]).pack(side="left", padx=(6, 0))

        self.capture_only = tk.BooleanVar(value=False)
        co_row = ttk.Frame(ram_box, style="Card.TFrame")
        co_row.grid(row=7, column=0, columnspan=4, sticky="ew", pady=1)
        self.capture_only_box = ttk.Checkbutton(co_row, text="Capture only (skip analysis; process later)",
                                                variable=self.capture_only, style="Card.TCheckbutton",
                                                command=self._invalidate)
        self.capture_only_box.pack(side="left")
        InfoBadge(co_row, SETTING_HELP["capture_only"]).pack(side="left", padx=(6, 0))

        self.measure = tk.BooleanVar(value=False)
        me_row = ttk.Frame(ram_box, style="Card.TFrame")
        me_row.grid(row=8, column=0, columnspan=4, sticky="ew", pady=1)
        self.measure_box = ttk.Checkbutton(me_row, text="Measuring layer (acquisition log and memory counters)",
                                           variable=self.measure, command=self._invalidate,
                                           style="Wrap.TCheckbutton")
        self.measure_box.pack(side="left")
        InfoBadge(me_row, SETTING_HELP["measure"]).pack(side="left", padx=(6, 0))

        self.second_pass = tk.BooleanVar(value=False)
        sp_row = ttk.Frame(ram_box, style="Card.TFrame")
        sp_row.grid(row=9, column=0, columnspan=4, sticky="ew", pady=1)
        self.second_pass_box = ttk.Checkbutton(sp_row, text="Second pass (sample the pages again; twice the time)",
                                               variable=self.second_pass, command=self._invalidate,
                                               style="Wrap.TCheckbutton")
        self.second_pass_box.pack(side="left")
        InfoBadge(sp_row, SETTING_HELP["second_pass"]).pack(side="left", padx=(6, 0))

        for variable in (self.adb_path, self.lemon_binary):
            variable.trace_add("write", lambda *_a: self._device_changed())

    def _build_case(self, frame) -> None:
        frame.columnconfigure(1, weight=1)
        self.case_folder = tk.StringVar()
        ttk.Label(frame, text="Case folder", style="Card.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(frame, textvariable=self.case_folder, width=16).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(frame, text="Browse...", style="Small.TButton", command=self.browse_case).grid(row=0, column=2)
        ttk.Button(frame, text="Check", style="Accent.TButton",
                   command=self.check_case_folder).grid(row=0, column=3, padx=(6, 0))
        ttk.Label(frame, text="Choose a capture run folder (containing 01-capture). Results go to a new "
                              "processing-<date>-<time> folder inside it; the capture is never changed.",
                  wraplength=WRAP, style="CardHint.TLabel").grid(
            row=1, column=0, columnspan=4, sticky="w", pady=(6, 0))
        self.case_info = tk.StringVar(value="No case folder checked yet.")
        ttk.Label(frame, textvariable=self.case_info, wraplength=WRAP, justify="left",
                  style="CardHint.TLabel").grid(row=2, column=0, columnspan=4, sticky="w", pady=(4, 0))
        self.case_folder.trace_add("write", lambda *_a: self._invalidate())

    def _build_run(self, parent) -> None:
        hero = ttk.Frame(parent, style="Hero.TFrame", padding=(12, 10))
        hero.pack(fill="x")
        top = ttk.Frame(hero, style="Hero.TFrame")
        top.pack(fill="x")
        self.state_text = tk.StringVar(value=f"{STATE_ICONS[core.IDLE]} {core.IDLE}")
        self.step_text = tk.StringVar(value="Ready. Configure a source on the left, then click Preflight.")
        self.elapsed_text = tk.StringVar(value="")
        self.state_label = ttk.Label(top, textvariable=self.state_text, style="State.TLabel")
        self.state_label.pack(side="left")
        ttk.Label(top, textvariable=self.elapsed_text, style="Elapsed.TLabel").pack(side="right")
        ttk.Label(hero, textvariable=self.step_text, style="StepNow.TLabel").pack(fill="x", pady=(3, 0))
        self.art_frame = ttk.Frame(hero, style="Hero.TFrame")
        self.art_frame.pack(fill="x", pady=(2, 0))
        self.progress = ttk.Progressbar(hero, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(6, 0))
        self.progress_text = tk.StringVar(value="")
        ttk.Label(hero, textvariable=self.progress_text, style="CardHint.TLabel").pack(fill="x", pady=(2, 0))

        controls = ttk.Frame(parent)
        controls.pack(fill="x", pady=(8, 0))
        self.cancel_button = ttk.Button(controls, text="Cancel", style="Danger.TButton",
                                        command=self.cancel, state="disabled")
        self.cancel_button.pack(side="left")
        self.force_button = ttk.Button(controls, text="Force stop", style="Danger.TButton", command=self.force_stop)
        self.partial_button = ttk.Button(controls, text="Analyse incomplete (lenient)...",
                                         command=self.analyse_partial)
        self.viewer_button = ttk.Button(controls, text="Open in viewer", style="Primary.TButton",
                                        command=self.open_viewer)
        self.viewer_button.pack(side="right")

        outputs = ttk.Frame(parent)
        outputs.pack(fill="x", pady=(5, 0))
        self.report_choice = tk.StringVar()
        self.open_folder_button = ttk.Button(outputs, text="Open folder", command=self.open_folder, state="disabled")
        self.open_folder_button.pack(side="left")
        self.open_report_button = ttk.Button(outputs, text="Open report", style="Accent.TButton",
                                             command=self.open_report, state="disabled")
        self.open_report_button.pack(side="left", padx=(6, 0))
        self.report_box = ttk.Combobox(outputs, textvariable=self.report_choice, state="disabled", width=16)
        self.report_box.pack(side="left", fill="x", expand=True, padx=(6, 0))

        self.mid = ttk.Frame(parent)
        self.mid.pack(fill="x", expand=False, pady=(8, 0))
        # The table and its scroll bar share a frame, so a run with more steps than rows shows that it continues.
        self.steps_box = ttk.Frame(self.mid)
        steps = ttk.Treeview(self.steps_box, columns=("status", "detail"), show="tree headings", height=6)
        steps_scroll = ttk.Scrollbar(self.steps_box, orient="vertical", command=steps.yview)
        steps.configure(yscrollcommand=steps_scroll.set)
        steps_scroll.pack(side="right", fill="y")
        steps.heading("#0", text="Step")
        steps.heading("status", text="Status")
        steps.heading("detail", text="Reason or note")
        steps.column("#0", width=200, minwidth=160, stretch=True)
        steps.column("status", width=105, stretch=False)
        steps.column("detail", width=140, minwidth=90, stretch=True)
        steps.tag_configure("done", foreground=art_mod.GREEN)
        steps.tag_configure("running", foreground=art_mod.AMBER)
        steps.tag_configure("warnings", foreground=art_mod.NOT_EXPLAINED)
        steps.tag_configure("failed", foreground=art_mod.RED)
        steps.tag_configure("muted", foreground=art_mod.SECONDARY)
        steps.pack(side="left", fill="both", expand=True)
        self.steps_box.pack(side="left", fill="both", expand=True)
        self.steps_view = steps
        self.steps_scroll = steps_scroll
        self.memmap = memmap.MemoryMap(self, self.mid, before=self.steps_box)

        self.results = ttk.Notebook(parent)
        self.results.pack(fill="both", expand=True, pady=(6, 0))
        summary = ttk.Frame(self.results)
        self.summary_text = tk.Text(summary, height=6, wrap="word", state="disabled", relief="flat")
        summary_scroll = ttk.Scrollbar(summary, orient="vertical", command=self.summary_text.yview)
        self.summary_text.configure(yscrollcommand=summary_scroll.set)
        summary_scroll.pack(side="right", fill="y")
        self.summary_text.pack(side="left", fill="both", expand=True)
        self.results.add(summary, text="Run summary")

        findings = ttk.Frame(self.results, style="Card.TFrame", padding=6)
        self.results.add(findings, text="Findings")
        picker = ttk.Frame(findings, style="Card.TFrame")
        picker.pack(fill="x", pady=(0, 4))
        ttk.Label(picker, text="Result type", style="Card.TLabel").pack(side="left")
        self.finding_choice = tk.StringVar()
        self.finding_box = ttk.Combobox(picker, textvariable=self.finding_choice, state="disabled", width=20)
        self.finding_box.pack(side="left", padx=(6, 12))
        self.finding_box.bind("<<ComboboxSelected>>", lambda _e: self._show_finding())
        ttk.Label(picker, text="Filter", style="CardHint.TLabel").pack(side="left")
        self.finding_filter = tk.StringVar(value="")
        self.finding_filter_entry = ttk.Entry(picker, textvariable=self.finding_filter, width=20)
        self.finding_filter_entry.pack(side="left", fill="x", expand=True, padx=(6, 4))
        self.finding_filter.trace_add("write", lambda *_: self._show_finding())
        ttk.Button(picker, text="Clear", style="Small.TButton",
                   command=lambda: self.finding_filter.set("")).pack(side="left")
        self.finding_note = tk.StringVar(value=FINDINGS_EMPTY)
        ttk.Label(findings, textvariable=self.finding_note, wraplength=540,
                  style="CardHint.TLabel").pack(anchor="w", pady=(0, 4))
        self.finding_area = ttk.Frame(findings, style="Card.TFrame")
        self.finding_area.pack(fill="both", expand=True)

        self.process_frame = ttk.Frame(self.results, style="Card.TFrame", padding=6)
        self.results.add(self.process_frame, text="Processes")

        log_bar = ttk.Frame(parent)
        # Packed from the bottom ahead of the tables, so a short window never cuts it off.
        log_bar.pack(side="bottom", fill="x", pady=(6, 0), before=self.mid)
        self.log_shown = tk.BooleanVar(value=True)
        self.log_toggle = ttk.Checkbutton(log_bar, text="Show live log", variable=self.log_shown,
                                          command=self._toggle_log)
        self.log_toggle.pack(side="left")
        self.narrow = False
        self.map_shown = tk.BooleanVar(value=False)  # asked for on a narrow window
        self.map_toggle = ttk.Checkbutton(log_bar, text="Show memory map", variable=self.map_shown,
                                          command=self._place_map)
        self.log_frame = ttk.Frame(parent)
        self._toggle_log()
        mono_font = ("Consolas", 9) if sys.platform.startswith("win") else ("Courier", 9)
        self.log_text = tk.Text(self.log_frame, height=6, wrap="none", state="disabled", relief="flat",
                                font=mono_font)
        scroll = ttk.Scrollbar(self.log_frame, command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        self.log_text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.compact = False
        self.root.bind("<Configure>", self._window_resized, add="+")

    def _window_resized(self, event) -> None:
        if event.widget is self.root:
            self._set_compact(event.height < COMPACT_HEIGHT)
            self._set_narrow(event.width < NARROW_WIDTH)
            self.root.after_idle(self._fit_setup)

    def _fit_setup(self) -> None:
        """Move the divider right if the setup column is narrower than its contents,
        as far as the run side allows, then wrap the setup text to the column's width."""
        try:
            self.root.update_idletasks()
            wanted = self.setup_canvas.winfo_children()[0].winfo_reqwidth() + self.setup_scrollbar.winfo_reqwidth()
            allowed = self.body.winfo_width() - RUN_MIN_WIDTH
            target = min(wanted, allowed)
            if self.body.sashpos(0) < target:
                self.body.sashpos(0, target)
            self.root.update_idletasks()
            self._wrap_setup(self.setup_canvas.winfo_width())
        except tk.TclError:
            pass  # the window is closing

    def _wrap_setup(self, width: int) -> None:
        """Wrap every wrapping label and step name in the setup column to fit width pixels.

        Fonts differ between systems, so a fixed wrap length that fits on one can
        run past the edge on another."""
        if width <= 1:
            return
        left = self.setup_canvas.winfo_rootx()
        wrap = max(160, min(WRAP, width - 48))
        self.theme_style.configure("Wrap.TCheckbutton", wraplength=wrap)
        stack = list(self.setup_canvas.winfo_children())
        while stack:
            child = stack.pop()
            stack.extend(child.winfo_children())
            if child.winfo_class() == "TLabel" and int(str(child.cget("wraplength") or 0) or 0) > 0:
                room = width - (child.winfo_rootx() - left) - 16
                child.configure(wraplength=max(160, min(WRAP, room)))
            elif child.winfo_class() == "TEntry":
                child.configure(width=min(int(child.cget("width")), 12))

    def _set_narrow(self, narrow: bool) -> None:
        """On a narrow window the memory map is optional, so the step table keeps its Status column."""
        if narrow == self.narrow:
            return
        self.narrow = narrow
        if narrow:
            self.map_toggle.pack(side="left", padx=(12, 0))
        else:
            self.map_toggle.pack_forget()
        self._place_map()

    def _place_map(self) -> None:
        if self.narrow and not self.map_shown.get():
            self.memmap.frame.pack_forget()
        else:
            self.memmap.frame.pack(side="right", fill="y", padx=(6, 0), before=self.steps_box)

    def _set_compact(self, compact: bool) -> None:
        """On a short window, give the animation's and some of the log's height to the steps and results."""
        if compact == self.compact:
            return
        self.compact = compact
        if compact:
            self.art_frame.pack_forget()
        else:
            self.art_frame.pack(fill="x", before=self.progress)
        self.log_text.configure(height=3 if compact else 6)
        self.log_shown.set(not compact)  # the checkbox opens it again
        self._toggle_log()
        self.summary_text.configure(height=4 if compact else 10)
        self.steps_view.configure(height=5 if compact else 8)

    # --- small helpers ------------------------------------------------------

    @staticmethod
    def _set_text(widget: tk.Text, text: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", text)
        widget.configure(state="disabled")

    def log(self, text: str) -> None:
        widget = self.log_text
        widget.configure(state="normal")
        widget.insert("end", results.plain(text, 2000) + "\n")
        lines = int(widget.index("end-1c").split(".")[0])
        if lines > LOG_LINES:
            widget.delete("1.0", f"{lines - LOG_LINES}.0")
        widget.see("end")
        widget.configure(state="disabled")

    def _toggle_log(self) -> None:
        if self.log_shown.get():
            # Packed ahead of the result tabs, so the tabs, which scroll, give way on a short window, not the log.
            self.log_frame.pack(side="bottom", fill="both", expand=False, before=self.results)
        else:
            self.log_frame.pack_forget()

    def _set_start(self, reason: str) -> None:
        """Start is pressable only with no reason against it; the reason shows beside the greyed-out button."""
        self.start_button.configure(state="disabled" if reason else "normal")
        self.start_reason.set(reason)

    def _invalidate(self) -> None:
        """Any change after a preflight means the preflight must be made again."""
        if self.job is None or not self.job.running:
            self.ready_plan = None
            self._set_start(START_NEEDS_PREFLIGHT)

    def _source_changed(self) -> None:
        mode = self.source.get()
        frames = {"image": self.image_frame, "device": self.device_frame,
                  "phone": self.device_frame, "combined": self.device_frame, "case": self.case_frame}
        active = frames[mode]
        for frame in (self.image_frame, self.device_frame, self.case_frame):
            if frame is not active:
                frame.grid_forget()
        active.grid(row=3, column=0, sticky="ew", pady=(6, 0))
        if mode == "phone":
            self.device_mode_note.set(
                "Capture device image: collects phone storage over ADB with root (no RAM image).")
            self.ram_settings_frame.grid_forget()
        elif mode == "combined":
            self.device_mode_note.set(
                "Combined full scan: images RAM first, then runs RAM analysis and phone-storage "
                "collection in parallel and builds the combined report.")
            self.ram_settings_frame.grid(row=7, column=0, columnspan=4, sticky="ew")
            self.phone_storage.set(True)
            self.capture_only.set(False)
        elif mode == "device":
            self.device_mode_note.set(
                "Capture device RAM: images physical RAM via LEMON and runs the selected finders.")
            self.ram_settings_frame.grid(row=7, column=0, columnspan=4, sticky="ew")
        processing_route = mode == "case"
        for widget in (self.case_entry, self.output_entry, self.output_button):
            widget.configure(state="disabled" if processing_route else "normal")
        self.output_hint.set(CASE_OUTPUT_HINT if processing_route else OUTPUT_HINT)
        self._invalidate()

    def _sensitive_changed(self) -> None:
        if self.opt_sensitive.get():
            agreed = self.ask_yes_no(
                "Write sensitive values?",
                "The survey report will show example values for each pattern, and the RAM map will show file "
                "paths and recovered values. They are written only to this run's folder. Write them?")
            if not agreed:
                self.opt_sensitive.set(False)
        self._invalidate()

    def _lenient_changed(self) -> None:
        if self.opt_lenient.get():
            agreed = self.ask_yes_no(
                "Read in lenient mode?",
                "The image did not pass the strict format check. In lenient mode the steps read what they can "
                "from a truncated or damaged image, and the results may be incomplete. The choice is recorded "
                "in the run folder and shown in the results. Use lenient mode?")
            if not agreed:
                self.opt_lenient.set(False)
        self.check_image()

    def _motion_changed(self) -> None:
        self.prefs["reduce_motion"] = bool(self.reduce_motion.get())
        settings.save(self.prefs)
        if self.art is not None:
            self.art.set_reduce_motion(self.prefs["reduce_motion"])
        self.memmap.set_reduce_motion(self.prefs["reduce_motion"])

    def choices(self) -> core.Choices:
        try:
            base = int(self.base.get().strip() or "0", 16)
        except ValueError:
            base = -1
        return core.Choices(sms=self.opt_sms.get(), wifi=self.opt_wifi.get(), keyboard=self.opt_keyboard.get(),
                            location=self.opt_location.get(), search=self.opt_search.get(), camera=self.opt_camera.get(), appdb=self.opt_appdb.get(), messaging=self.opt_messaging.get(), email=self.opt_email.get(), bluetooth=self.opt_bluetooth.get(), cell=self.opt_cell.get(), scan=self.opt_scan.get(), sensitive=self.opt_sensitive.get(),
                            lenient=self.opt_lenient.get(), fmt=self.fmt.get(), base=base,
                            known_message=self.known_message.get().strip(),
                            known_values=self.known_values.get().strip(), emulator=self.opt_emulator.get(),
                            clean_kernel=self.clean_kernel.get().strip(), indicators=self.indicator_file.get().strip())

    def _choose_file(self, variable, title: str) -> None:
        path = filedialog.askopenfilename(title=title)
        if path:
            variable.set(path)

    # --- actions ------------------------------------------------------------

    def browse_image(self) -> None:
        path = filedialog.askopenfilename(title="Choose a memory image")
        if path:
            self.image_path.set(path)
            self.opt_lenient.set(False)
            self.check_image()

    def browse_output(self) -> None:
        path = filedialog.askdirectory(title="Choose the output folder", mustexist=True)
        if path:
            self.output.set(path)
            self._invalidate()

    def browse_case(self) -> None:
        path = filedialog.askdirectory(title="Choose the case folder of an earlier capture", mustexist=True)
        if path:
            self.case_folder.set(path)
            self.check_case_folder()

    def check_case_folder(self) -> processing.CaseCheck:
        self._invalidate()
        check = processing.check_case_folder(self.case_folder.get())
        self.case_check = check
        self.case_info.set(check.summary())
        self.memmap.preview(check.image if check.ok else None, self.choices())
        return check

    def check_image(self) -> core.ImageCheck:
        self._invalidate()
        choices = self.choices()
        if choices.base < 0:
            check = core.ImageCheck(Path(self.image_path.get()), False, error="the raw base is not a hexadecimal number")
        elif choices.base and choices.fmt != "raw":
            check = core.ImageCheck(Path(self.image_path.get()), False, error="a base address only applies to raw images")
        else:
            check = core.check_image(self.image_path.get(), choices.fmt, choices.base, lenient=choices.lenient)
        self.image_check = check
        self.image_info.set(check.summary())
        self.lenient_box.configure(state="normal" if (check.lenient_possible or self.opt_lenient.get()) else "disabled")
        self.memmap.preview(check.path if check.ok else None, choices)
        return check

    def _preflight_clicked(self) -> None:
        """The button is pinned, so scroll only if the preflight result is out of view."""
        self.preflight()
        self.root.update()  # lets the panel re-measure its scroll region
        self._show_preflight_box()

    def _fit_preflight_text(self) -> None:
        """Give the review as many lines as it needs, so none of it is hidden below the box (the setup
        panel scrolls, the box does not)."""
        box = self.preflight_text
        self.root.update_idletasks()
        counted = box.count("1.0", "end", "displaylines")
        lines = int(counted[0]) if counted else PREFLIGHT_LINES
        box.configure(height=max(PREFLIGHT_LINES, min(lines + 1, PREFLIGHT_MAX_LINES)))

    def _show_preflight_box(self) -> None:
        """Scroll the setup panel just enough to show the top of the preflight review; leave it where it
        is when that is already in view, so the next click lands where the user expects."""
        canvas, box = self.setup_canvas, self.preflight_box
        inner = box.master
        top = box.winfo_rooty() - inner.winfo_rooty()
        view_top, view_height = canvas.canvasy(0), canvas.winfo_height()
        if view_top <= top and top + 40 <= view_top + view_height:
            return
        region = canvas.bbox("all")
        height = (region[3] - region[1]) if region else 0
        if height > 0:
            canvas.yview_moveto(max(0, top - 8) / height)

    def preflight(self) -> core.Plan | None:
        """Check everything, show what will happen, and enable Start only if it can run."""
        if self.job is not None and self.job.running:
            return None
        self._set_state(core.PREFLIGHT)
        mode = self.source.get()
        if mode in ("device", "combined"):
            if mode == "combined":
                self.phone_storage.set(True)
                self.capture_only.set(False)
            lines, plan = self._preflight_device()
        elif mode == "phone":
            lines, plan = self._preflight_phone()
        elif mode == "case":
            lines, plan = self._preflight_case()
        else:
            lines, plan = self._preflight_image()
        self._set_text(self.preflight_text, "\n".join(lines))
        self._fit_preflight_text()
        self.ready_plan = plan
        self._set_start("" if plan else START_PREFLIGHT_PROBLEM)
        self._set_state(core.IDLE)
        return plan

    def _preflight_phone(self):
        lines = ["Source: phone storage capture over ADB with root (no RAM image)"]
        device = self.selected_device()
        problems = []
        if device is None:
            problems.append("Choose a connected ADB device first (press Refresh devices).")
        else:
            lines.append(f"Device: {device.serial} ({device.model or 'unknown model'}, {device.state})")
        out_str = self.output.get().strip()
        folder = Path(out_str) if out_str else None
        if folder is None:
            problems.append("Choose an output folder.")
        elif folder.is_dir():
            lines.append(f"Output folder: {out_str}")
        elif not folder.exists() and core.nearest_existing_folder(folder) is not None:
            lines.append(f"Output folder: {out_str}")
            lines.append("  It does not exist. It will be created, new and empty, when you press Start; "
                         "nothing is overwritten.")
        else:
            problems.append("The output location is a file, or the folder cannot be created there.")
        if problems:
            lines += ["", "Cannot start yet:"] + [f"  - {p}" for p in problems]
            return lines, None
        plan = phone_tools.phone_capture_plan(Path(out_str), device.serial, self.adb_path.get().strip() or None)
        lines += ["", "Steps, in order:"]
        lines += [f"  {number}. {step.title}: unbreakableforensics {step.argv[0]}"
                  for number, step in enumerate(plan.steps, 1)]
        lines += ["", "Press Start to collect and read phone storage."]
        return lines, plan

    def _preflight_image(self):
        lines = []
        check = self.check_image()
        lines.append("Source: existing image (no device command runs on this route)")
        lines.append(f"Image: {check.path}")
        lines += ["  " + line for line in check.summary().splitlines()]
        needed = core.analysis_space_needed(check.size or 0)
        output = core.check_output(self.output.get(), self.case.get().strip(), needed)
        lines.append("")
        lines.append(f"Output folder: {self.output.get() or '(not chosen)'}")
        if output.free_bytes is not None:
            lines.append(f"  free space {output.free_bytes / core.MIB:,.0f} MiB; the steps need about "
                         f"{needed / core.MIB:,.0f} MiB (a conservative estimate)")
        if output.run_dir:
            lines.append(f"  new run folder: {output.run_dir.name}")
        lines += ["  " + note for note in output.notes]
        problems = (([] if check.ok else [f"Image: {check.error}."]) + output.errors
                    + core.kernel_input_problems(self.choices()))
        if problems:
            lines.append("")
            lines.append("Cannot start yet:")
            lines += [f"  - {problem}" for problem in problems]
            return lines, None
        choices = self.choices()
        plan = core.build_image_plan(check.path, output.run_dir, self.case.get().strip(), choices)
        lines += ["", "Steps, in order:"]
        lines += [f"  {number}. {step.title}: unbreakableforensics {step.argv[0]}"
                  for number, step in enumerate(plan.steps, 1)]
        lines += ["", "Recovered values written by these steps:"]
        lines += [f"  - {text}" for text in core.disclosures(choices)]
        lines += ["", "Press Start to run these steps."]
        return lines, plan

    def _preflight_case(self):
        check = self.check_case_folder()
        lines = ["Source: an earlier capture, processed again (no device command runs on this route)",
                 f"Case folder: {check.folder}"]
        lines += ["  " + line for line in check.summary().splitlines()]
        if not check.ok:
            return lines + ["", "Cannot start yet:", f"  - {check.error}."], None
        needed = core.analysis_space_needed(check.image_bytes or 0)
        plan = processing.build_processing_plan(check, self.choices())
        problems = []
        try:
            free = shutil.disk_usage(check.folder).free
        except OSError:
            free = None
        if free is not None:
            lines.append(f"  free space {free / core.MIB:,.0f} MiB; the steps need about {needed / core.MIB:,.0f} MiB "
                         "(a conservative estimate)")
            if free < needed:
                problems.append("Not enough free space in the case folder's drive.")
        lines.append(f"  new processing folder: {plan.run_dir.name}")
        if problems:
            return lines + ["", "Cannot start yet:"] + [f"  - {problem}" for problem in problems], None
        lines += ["", "Steps, in order:"]
        for number, step in enumerate(plan.steps, 1):
            command = f": unbreakableforensics {step.argv[0]}" if step.argv else " (in this window, read only)"
            lines.append(f"  {number}. {step.title}{command}")
        lines += ["", "Recovered values written by these steps:"]
        lines += [f"  - {text}" for text in core.disclosures(plan.choices)]
        lines += ["", "Press Start to run these steps."]
        return lines, plan

    def start(self) -> Job | None:
        plan = self.ready_plan
        if plan is None or (self.job is not None and self.job.running):
            return None
        if plan.run_dir.exists():
            self.show_error(TITLE, "The run folder already exists; press Preflight again for a new one.")
            self._invalidate()
            return None
        options = {}
        if plan.route == "device":
            device = plan.device or {}
            changes = capture.device_changes(device.get("mode", "network"), bool(device.get("profile_inputs")),
                                             bool(device.get("phone_storage")), bool(device.get("measure")),
                                             bool(device.get("second_pass")))
            agreed = self.ask_yes_no(
                "Capture from this device?",
                f"Capture the RAM of {self._device_label(device)} with LEMON ({device.get('mode')} mode)?\n\n"
                "On this device the capture:\n" + "\n".join(f"- {change}" for change in changes)
                + "\n\nOnly this device is used. If it disconnects or changes state, the capture stops.")
            if not agreed:
                return None
            options = self._device_job_options(device)
        elif plan.route == "case":
            options = {"verifier": processing.verify_existing}
        try:
            core.make_run_folder(plan.run_dir)
        except OSError as error:
            self.show_error(TITLE, f"The run folder could not be created: {error}")
            return None
        self.prefs["output_folder"] = self.output.get().strip()
        if plan.route == "device":
            self.prefs.update(adb_path=self.adb_path.get().strip(), lemon_binary=self.lemon_binary.get().strip(),
                              capture_mode=self.capture_mode.get())
        settings.save(self.prefs)
        return self._start_plan(plan, **options)

    def _start_plan(self, plan: core.Plan, **job_options) -> Job:
        self.plan = plan
        self.ready_plan = None
        self._set_start(START_RUNNING)
        self.preflight_button.configure(state="disabled")
        for button in getattr(self, "phone_buttons", []):
            button.configure(state="disabled")
        self.cancel_button.configure(state="normal")
        self.force_button.pack_forget()
        self.partial_button.pack_forget()
        self.open_folder_button.configure(state="normal")
        self.open_report_button.configure(state="disabled")
        self.viewer_button.configure(state="disabled")
        self.report_box.configure(state="disabled", values=[])
        self.steps_view.delete(*self.steps_view.get_children())
        for step in plan.steps:
            self.steps_view.insert("", "end", iid=step.key, text=step.title,
                                   values=(f"{ICONS[core.WAITING]} {core.WAITING}", NO_NOTE))
        self._step_status = {step.key: core.WAITING for step in plan.steps}
        self._spin_key = None
        self._bar_target = None
        if self.art is not None:
            self.art.on_frame = self._animate_frame
            self.art.set_steps(list(self._step_status.values()))
        self._clear_tables()
        self.memmap.begin(plan)
        self._set_text(self.summary_text, "Running...")
        self.started_at = time.monotonic()
        self._tick()
        self.job = self.job_factory(plan, self.events.put, **job_options)
        self.job.start()
        return self.job

    def cancel(self) -> None:
        if self.job is not None and self.job.running:
            self.job.cancel("Cancel pressed")
            self.step_text.set("Cancelling: waiting for the step to stop and clean up...")
            self.cancel_button.configure(state="disabled")

    def force_stop(self) -> None:
        if self.job is not None and self.job.running:
            agreed = self.ask_yes_no(
                "Force stop?",
                "Force stop ends the step at once, so its own cleanup does not run. For a capture this can leave "
                "the LEMON binary on the device and kptr_restrict at 0. Force stop?")
            if agreed:
                self.job.force_stop()

    def open_folder(self) -> None:
        if self.plan is not None:
            core.open_path(self.plan.run_dir)

    def open_viewer(self, at: dict | None = None) -> None:
        """Open the Rust evidence viewer: on this run's bundle (made first if needed) and image, or empty.
        With ``at`` (hexpanel.target_of) the viewer opens its raw view at that finding's bytes."""
        viewer = viewer_link.find_viewer()
        if viewer is None:
            self.show_info(TITLE, "The evidence viewer (ufviewer) was not found. The setup wizard installs it from "
                                  "0.33.0; or set UF_VIEWER to the path of ufviewer.exe.")
            return
        if self.job is not None and self.job.running:
            return
        if self.plan is None or not Path(self.plan.run_dir).is_dir():
            self._start_viewer(viewer_link.viewer_command(viewer, None, None))
            return
        plan = self.plan
        self.viewer_button.configure(state="disabled")
        self.step_text.set("Making the viewer bundle for this run (the image is not read)...")

        def work():
            bundle_path, made = viewer_link.bundle_for(plan.run_dir)
            return viewer_link.viewer_command(viewer, bundle_path, plan.image, at), bundle_path, made

        def run():
            try:
                result = work()
            except Exception as error:  # reported in the window, not raised in a thread
                result = error
            self.events.put({"type": "viewer", "result": result})
        threading.Thread(target=run, daemon=True).start()

    def open_finding(self, target: dict | None, source: str) -> None:
        """Show one finding's raw bytes: in the evidence viewer at its offset if it is installed, else in a
        read-only hex panel. The image is never written."""
        plan = self.plan
        if plan is None or target is None:
            self.show_info(TITLE, "This row records no offset in the image.")
            return
        image = Path(plan.image)
        if not image.exists():
            self.show_info(TITLE, f"The image is not at {image}, so its bytes cannot be shown.")
            return
        fmt = getattr(plan.choices, "fmt", "auto")
        try:
            fmt = lime.detect_format(image) if fmt == "auto" else fmt
        except (OSError, ValueError):
            fmt = "raw"
        if not hexpanel.offsets_are_in_the_file(fmt):
            self.show_info(TITLE, f"In a {fmt} capture the offset is a position in decoded data, not in the "
                                  "file, so the raw bytes cannot be shown here.")
            return
        if viewer_link.find_viewer() is not None:
            self.open_viewer(at=target)
            return
        try:
            self.hex_panels.append(hexpanel.show(self.root, image, target, source))
        except OSError as error:
            self.show_error(TITLE, f"The image could not be read: {error}")

    def _start_viewer(self, argv: list[str]) -> None:
        try:
            viewer_link.launch(argv)
        except OSError as error:
            self.show_error(TITLE, f"The viewer could not start: {error}")
            return
        self.log("viewer: " + " ".join(argv))

    def _viewer_ready(self, result) -> None:
        self.viewer_button.configure(state="normal")
        if isinstance(result, Exception):
            self.step_text.set("")
            self.show_error(TITLE, f"The viewer bundle could not be made: {result}")
            return
        argv, bundle_path, made = result
        self.step_text.set(("Made " if made else "Using ") + f"the viewer bundle {bundle_path}.")
        self._start_viewer(argv)

    def open_report(self) -> None:
        if self.plan is None:
            return
        chosen = self.report_choice.get()
        for label, path in results.reports(self.plan):
            if label == chosen:
                core.open_path(path)
                return

    def on_close(self) -> None:
        if self.job is not None and self.job.running:
            if self.closing:
                return
            agreed = self.ask_yes_no(
                "A job is running",
                "Closing cancels the running step the same way as Cancel, and the window closes when it has "
                "stopped. Cancel the job and close?")
            if not agreed:
                return
            self.closing = True
            self.job.cancel("window closed")
            self.step_text.set("Closing: waiting for the step to stop and clean up...")
            return
        self.destroy()

    def destroy(self) -> None:
        if self.art is not None:
            self.art.stop()
        self.memmap.destroy()
        try:
            self.root.after_cancel(self._after_id)
        except (tk.TclError, ValueError):
            pass
        self.root.destroy()

    def report_exception(self, kind, value, tb) -> None:
        """Errors in the window's own code: a plain message, with the detail in the log."""
        for line in traceback.format_exception(kind, value, tb):
            for part in line.rstrip().splitlines():
                self.log(part)
        self.show_error(TITLE, f"Something went wrong in the window: {value}\nThe technical detail is in the log.")

    # --- phone storage tools -------------------------------------------------

    def _busy(self) -> bool:
        if str(self.cancel_button.cget("state")) == "normal":
            self.show_error("Unbreakable Forensics", "Wait for the current run to finish first.")
            return True
        return False

    def _output_folder(self) -> Path | None:
        folder = self.output.get().strip()
        path = Path(folder) if folder else None
        usable = path is not None and (path.is_dir() or (not path.exists() and core.nearest_existing_folder(path) is not None))
        if not usable:
            self.show_error("Unbreakable Forensics", "Choose an output folder in 2. Case and output first.")
            return None
        return path  # a folder that does not exist yet is created, new and empty, with the run folder

    def _run_tool(self, plan: core.Plan) -> Job | None:
        try:
            core.make_run_folder(plan.run_dir)
        except OSError as error:
            self.show_error("Unbreakable Forensics", f"The folder could not be made: {error}")
            return None
        return self._start_plan(plan)

    def phone_capture_only(self) -> Job | None:
        if self._busy():
            return None
        device = self.selected_device()
        if device is None:
            self.show_error("Unbreakable Forensics", "Choose a device under Device first (Source: device).")
            return None
        output = self._output_folder()
        if output is None:
            return None
        if not self.ask_yes_no("Collect phone storage", PHONE_CAPTURE_NOTE):
            return None
        return self._run_tool(phone_tools.capture_plan(device.serial, output, self.adb_path.get().strip() or None))

    def phone_process(self, source: str | None = None) -> Job | None:
        if self._busy():
            return None
        output = self._output_folder()
        if output is None:
            return None
        if source is None:
            source = filedialog.askopenfilename(title="Choose a phone archive (.tar or .tar.gz); Cancel to choose a folder")
            if not source:
                source = filedialog.askdirectory(title="Choose a phone folder", mustexist=True)
        if not source:
            return None
        return self._run_tool(phone_tools.process_plan(Path(source), output))

    def phone_combine(self, ram_run: str | None = None, phone_run: str | None = None) -> Job | None:
        if self._busy():
            return None
        if ram_run is None:
            ram_run = filedialog.askdirectory(title="Choose the RAM run folder", mustexist=True)
        if not ram_run:
            return None
        if not phone_tools.is_ram_run(Path(ram_run)):
            self.show_error("Unbreakable Forensics", "That folder does not look like a RAM run (no report or "
                            "finder results were found in it).")
            return None
        found = phone_tools.phone_run_in(Path(ram_run))
        if phone_run is None and found is None:
            phone_run = filedialog.askdirectory(title="Choose the phone run folder", mustexist=True)
        chosen = phone_tools.phone_run_in(Path(phone_run)) if phone_run else found
        if chosen is None:
            self.show_error("Unbreakable Forensics", "No phone run (phone.json and files.csv) was found there.")
            return None
        return self._run_tool(phone_tools.combine_plan(Path(ram_run), chosen))

    def phone_rebuild(self, combined: str | None = None) -> Job | None:
        if self._busy():
            return None
        if combined is None and self.plan is not None:
            here = phone_tools.combined_folder(self.plan.run_dir)
            combined = str(here) if here else None
        if combined is None:
            combined = filedialog.askdirectory(title="Choose the combined folder (combined-...)", mustexist=True)
        if not combined:
            return None
        folder = phone_tools.combined_folder(Path(combined))
        if folder is None:
            self.show_error("Unbreakable Forensics", "No combined report was found there. Make a combined "
                            "report first.")
            return None
        if not self.ask_yes_no("Rebuild phone in emulator", phone_tools.REBUILD_NOTE + "\n\nRebuild from "
                               + str(folder) + "?"):
            return None
        return self._run_tool(phone_tools.rebuild_plan(folder))

    # --- the device route ---------------------------------------------------

    @staticmethod
    def _device_label(device: dict) -> str:
        return f"{device.get('model') or device.get('device') or 'unknown model'} ({device.get('serial')})"

    def selected_device(self) -> devices.Device | None:
        chosen = self.device_view.selection()
        for item in self.device_list:
            if chosen and item.serial == chosen[0]:
                return item
        return None

    def _selection_changed(self) -> None:
        chosen = self.device_view.selection()
        serial = chosen[0] if chosen else None
        if serial != self.selected_serial:
            self.selected_serial = serial
            self._device_changed()

    def _device_changed(self) -> None:
        """A different device, binary or mode means the requirement check no longer applies. The tick boxes
        (profile inputs, phone storage, capture only, measuring layer, second pass) only need a new Preflight:
        the check does not depend on them, and from an earlier session a capture cannot start without it."""
        self.requirement_check = None
        self._invalidate()

    def browse_binary(self) -> None:
        path = filedialog.askopenfilename(title="Choose the LEMON binary")
        if path:
            self.lemon_binary.set(path)

    def _in_background(self, kind: str, work) -> None:
        def run():
            try:
                result = work()
            except Exception as error:  # reported in the window, not raised in a thread
                result = error
            self.events.put({"type": kind, "result": result})
        self.device_busy = True
        threading.Thread(target=run, daemon=True).start()

    def refresh_devices(self) -> None:
        if self.device_busy or (self.job is not None and self.job.running):
            return
        self.device_info.set("Asking adb on this PC for its device list...")
        adb_path = self.adb_path.get().strip() or None
        self._in_background("devices", lambda: self.device_api.list(adb_path))

    def _show_devices(self, result) -> None:
        self.device_busy = False
        if isinstance(result, Exception):
            result = ([], f"adb could not list devices: {result}")
        found, problem = result
        previous = self.device_view.selection()
        self.device_view.delete(*self.device_view.get_children())
        self.device_list = list(found)
        for item in self.device_list:
            self.device_view.insert("", "end", iid=item.serial, text=item.serial,
                                    values=(item.model or item.device or "", item.word))
        if previous and self.device_view.exists(previous[0]):
            self.device_view.selection_set(previous[0])
        elif len(self.device_list) == 1:
            self.device_view.selection_set(self.device_list[0].serial)
        self._selection_changed()
        status, _steps = devices.connection_help(self.device_list)
        self._schedule_device_poll(problem is None and not any(item.ready for item in self.device_list))
        if problem:
            self.device_info.set(problem)
        elif not any(item.ready for item in self.device_list):
            self.device_info.set(f"{status} Press \"How to connect a phone\" for the steps; the list refreshes by "
                                 "itself while it waits.")
        else:
            ready = sum(1 for item in self.device_list if item.ready)
            self.device_info.set(f"{len(self.device_list)} listed, {ready} ready. Select one; only that device is "
                                 "used.")

    DEVICE_POLL_MS = 4000
    DEVICE_POLL_LIMIT = 150  # 10 minutes of waiting, then refresh by hand

    def _schedule_device_poll(self, waiting: bool) -> None:
        """While no device is ready, ask adb again every few seconds, for at most ten minutes."""
        self._device_polls = getattr(self, "_device_polls", 0) + 1 if waiting else 0
        if waiting and self._device_polls <= self.DEVICE_POLL_LIMIT and not self.closing:
            self.root.after(self.DEVICE_POLL_MS, self.refresh_devices)

    def show_connection_help(self) -> None:
        status, steps = devices.connection_help(getattr(self, "device_list", []))
        body = "\n".join(f"- {step}" for step in steps) if steps else "Select it in the list."
        self.show_info("How to connect a phone", f"{status}\n\n{body}\n\nNothing on the phone is changed by "
                       "this window until you start a capture, and only the phone you select is used.")

    def check_requirements(self) -> None:
        if self.device_busy or (self.job is not None and self.job.running):
            return
        device = self.selected_device()
        if device is None or not device.ready:
            self.show_error(TITLE, "Select a device that is ready first (Refresh devices).")
            return
        agreed = self.ask_yes_no(
            "Check requirements?",
            f"This runs these read-only commands on {device.label()} only:\n\n"
            + "\n".join(f"- {command.replace('<serial>', device.serial)}" for command in devices.REQUIREMENT_COMMANDS)
            + "\n\nNothing is copied to the device or changed on it. Run them?")
        if not agreed:
            return
        self.device_info.set(f"Checking the requirements on {device.label()}...")
        binary = self.lemon_binary.get().strip() or None
        adb_path = self.adb_path.get().strip() or None
        self._in_background("requirements", lambda: self.device_api.requirements(device.serial, binary, adb_path))

    def _show_requirements(self, result) -> None:
        self.device_busy = False
        if isinstance(result, Exception):
            self.requirement_check = None
            self.device_info.set(f"The requirement check could not run: {result}")
            return
        if result.chosen_binary and not self.lemon_binary.get().strip():
            self.lemon_binary.set(result.chosen_binary)   # before storing the check: a new binary clears it
        self.requirement_check = result
        self.device_info.set("\n".join(result.lines()))
        self._invalidate()

    def _preflight_device(self):
        lines = ["Source: capture from a device with LEMON"]
        problems = []
        adb_path = self.adb_path.get().strip() or None
        found, problem = self.device_api.list(adb_path)
        self._show_devices((found, problem))
        device = self.selected_device()
        if problem:
            problems.append(problem)
        if device is None:
            problems.append("No device is selected.")
            lines.append("Device: none selected")
        else:
            lines.append(f"Device: {device.label()}, {device.word}")
            if not device.ready:
                problems.append(f"The selected device is {device.word}, not ready.")
        mode = self.capture_mode.get()
        second_pass = bool(self.second_pass.get())
        measure = bool(self.measure.get()) or second_pass
        lines.append(f"Method: acquire lemon, {mode} mode"
                     + (", with the kernel profile inputs" if self.profile_inputs.get() else "")
                     + (", with the measuring layer (--measure)" if measure else "")
                     + (" and a second pass (--second-pass)" if second_pass else ""))
        binary = self.lemon_binary.get().strip()
        if not binary:
            problems.append("No LEMON binary is chosen.")
            lines.append("LEMON binary: (not chosen)")
        elif not Path(binary).is_file():
            problems.append("The LEMON binary file does not exist.")
            lines.append(f"LEMON binary: {binary} (not found)")
        else:
            lines.append(f"LEMON binary: {binary}")
        problems += core.kernel_input_problems(self.choices())
        check = self.requirement_check
        if check is not None and device is not None and check.serial != device.serial:
            check = self.requirement_check = None
        if check is None:
            lines.append("Requirements: requirements not yet checked (press Check requirements)")
            # Without the check the phone's RAM size is not known, so the free-space check would pass on nothing.
            problems.append("The requirements are not yet checked: press Check requirements, then Preflight again.")
            needed = None
        else:
            lines.append("Requirements (from Check requirements):")
            lines += ["  " + line for line in check.lines()]
            if check.error:
                problems.append("The requirement check did not finish; check again.")
            problems += [f"Requirement not met: {item.name} ({item.result})." for item in check.blocking]
            needed = capture.capture_space_needed(check.mem_total_bytes)
        output = core.check_output(self.output.get(), self.case.get().strip(), needed or 0)
        lines.append("")
        lines.append(f"Output folder: {self.output.get() or '(not chosen)'}")
        if output.run_dir:
            lines.append(f"  new run folder: {output.run_dir.name}; the capture goes to "
                         f"{output.run_dir.name}/01-capture")
        if output.free_bytes is not None:
            if needed:
                lines.append(f"  free space {output.free_bytes / core.MIB:,.0f} MiB; the capture and analysis need "
                             f"about {needed / core.MIB:,.0f} MiB (a conservative estimate from the device's RAM)")
            else:
                lines.append(f"  free space {output.free_bytes / core.MIB:,.0f} MiB; the space needed is unknown "
                             "until the requirements are checked")
        lines += ["  " + note for note in output.notes]
        problems += output.errors
        lines += ["", "On the device, the capture:"]
        lines += [f"  - {change}" for change in capture.device_changes(mode, self.profile_inputs.get(),
                                                                         self.phone_storage.get(), measure,
                                                                         second_pass)]
        if problems:
            lines += ["", "Cannot start yet:"]
            lines += [f"  - {problem}" for problem in problems]
            return lines, None
        choices = self.choices()
        choices = core.Choices(sms=choices.sms, wifi=choices.wifi, keyboard=choices.keyboard, location=choices.location, search=choices.search, camera=choices.camera, appdb=choices.appdb, messaging=choices.messaging, email=choices.email, bluetooth=choices.bluetooth, cell=choices.cell,
                               scan=choices.scan, sensitive=choices.sensitive,
                               known_message=choices.known_message, known_values=choices.known_values,
                               emulator=choices.emulator or str(device.serial).startswith("emulator-"),
                               clean_kernel=choices.clean_kernel, indicators=choices.indicators)
        capture_only = bool(self.capture_only.get())
        plan = capture.build_capture_plan(device.record(), binary, output.run_dir, self.case.get().strip(), choices,
                                          mode=mode, profile_inputs=self.profile_inputs.get(), adb_path=adb_path,
                                          capture_only=capture_only, phone_storage=self.phone_storage.get(),
                                          measure=measure, second_pass=second_pass,
                                          examiner=self.examiner.get().strip(), exhibit=self.exhibit.get().strip())
        lines += ["", "Steps, in order:"]
        for number, step in enumerate(plan.steps, 1):
            command = f": unbreakableforensics {' '.join(step.argv[:2])}" if step.argv else " (in this window)"
            lines.append(f"  {number}. {step.title}{command}")
        if capture_only:
            lines += ["  Capture only: the run ends after the check. Process it later with the source "
                      "\"Earlier capture (process again)\"; that writes to a new folder and does not change the capture."]
        else:
            lines += ["  Only a capture that passes its check is analysed; an incomplete one is kept and labelled, "
                      "and is analysed only if you choose lenient analysis afterwards.",
                      "  A step of the analysis that fails does not change the capture's own result."]
            lines += ["", "Recovered values written by these steps:"]
            lines += [f"  - {text}" for text in core.disclosures(choices)]
        lines += ["", "Press Start; you will be asked to confirm the device and the changes."]
        return lines, plan

    def _device_job_options(self, device: dict) -> dict:
        serial = device["serial"]
        adb_path = device.get("adb_path") or None
        api = self.device_api

        def verifier(step, plan, progress, log):
            return capture.verify_capture(step, plan, progress, log, read_kptr=lambda: api.read_kptr(serial, adb_path))

        return {"verifier": verifier, "watcher": lambda: api.problem(serial, adb_path)}

    def _partial_possible(self) -> bool:
        plan = self.plan
        if plan is None or plan.route != "device" or self.job is None or self.job.running:
            return False
        by_key = {step.key: step for step in plan.steps}
        capture_step, verify_step = by_key.get("capture"), by_key.get("verify")
        if verify_step is not None and verify_step.status == core.PARTIAL:
            return True
        if capture_step is not None and capture_step.status in (core.STEP_FAILED, core.STEP_CANCELLED):
            try:
                return plan.image.stat().st_size > 0
            except OSError:
                return False
        return False

    def analyse_partial(self) -> Job | None:
        if not self._partial_possible():
            return None
        agreed = self.ask_yes_no(
            "Analyse the incomplete capture?",
            "This capture did not pass its checks. Lenient analysis reads what it can from a truncated or damaged "
            "image; the results may be incomplete and must be labelled so. The choice is recorded in "
            "gui-run-partial-analysis.json. Analyse it in lenient mode?")
        if not agreed:
            return None
        plan = capture.build_partial_plan(self.plan, self.plan.choices)
        return self._start_plan(plan)

    # --- events from the job ------------------------------------------------

    def _set_state(self, state: str) -> None:
        self.state_text.set(f"{STATE_ICONS.get(state, '')} {state}")
        colour = {
            core.COMPLETED: art_mod.GREEN,
            core.COMPLETED_WARNINGS: art_mod.NOT_EXPLAINED,
            core.FAILED: art_mod.RED,
            core.CANCELLED: art_mod.RED,
            core.RUNNING: art_mod.AMBER,
        }.get(state, art_mod.IVORY)
        self.state_label.configure(foreground=colour)

    @staticmethod
    def _step_tag(status: str) -> tuple[str, ...]:
        if status == core.COMPLETED:
            return ("done",)
        if status == core.RUNNING:
            return ("running",)
        if status == core.COMPLETED_WARNINGS:
            return ("warnings",)
        if status in (core.FAILED, core.CANCELLED):
            return ("failed",)
        return ("muted",)

    def _tick(self) -> None:
        if self.job is not None and self.job.running and self.started_at is not None:
            seconds = int(time.monotonic() - self.started_at)
            self.elapsed_text.set(f"elapsed {seconds // 60:d}:{seconds % 60:02d}")
            self.root.after(1000, self._tick)

    def _pump(self) -> None:
        try:
            for _ in range(500):
                event = self.events.get_nowait()
                self.handle(event)
        except queue.Empty:
            pass
        self._after_id = self.root.after(100, self._pump)

    def handle(self, event: dict) -> None:
        kind = event["type"]
        if kind == "devices":
            self._show_devices(event["result"])
        elif kind == "requirements":
            self._show_requirements(event["result"])
        elif kind == "log":
            self.log(event["text"])
        elif kind == "state":
            self._set_state(event["state"])
            if self.art is not None and event["state"] in core.FINAL_STATES:
                self.art.stop()
        elif kind == "step":
            key, status = event["key"], event["status"]
            if self.steps_view.exists(key):
                self.steps_view.item(key, values=(f"{ICONS.get(status, '')} {status}", step_note(status, event["detail"])),
                                     tags=self._step_tag(status))
            steps = self._step_status
            if key in steps:
                steps[key] = status
                if self.art is not None:
                    self.art.set_steps(list(steps.values()))
            if status == core.RUNNING:
                self._spin_key = key
            elif self._spin_key == key:
                self._spin_key = None
            if status == core.RUNNING and self.plan is not None:
                step = self.plan.step(key)
                self.step_text.set(f"Step: {step.title}")
                self._indeterminate("working; this step does not report progress")
                if self.art is not None:
                    self.art.start("capture" if step.kind == "capture" else "analysis")
                self.memmap.step_running(self.plan, step)
            elif status != core.WAITING and self.plan is not None:
                self.memmap.step_done(self.plan)
        elif kind == "progress":
            self.progress.stop()
            if self.art is not None and self.art.running and not self.reduce_motion.get():
                if str(self.progress.cget("mode")) != "determinate":
                    self.progress.configure(mode="determinate", value=0)
                self._bar_target = float(event["percent"])  # eased towards on each animation frame
            else:
                self._bar_target = None
                self.progress.configure(mode="determinate", value=event["percent"])
            self.progress_text.set(f"{event['label']}: {event['percent']:.1f}% (reported by the step)")
            if self.art is not None:
                self.art.set_progress(event["percent"])
            if event.get("key") == "survey":
                self.memmap.survey_progress(event["percent"], event.get("label", PAGES_LABEL))
        elif kind == "activity":
            self._indeterminate("working; this step does not report progress")
        elif kind == "bytes":
            self._indeterminate(f"received on this PC so far: {event['bytes'] / core.MIB:,.0f} MiB "
                                "(the total is not known in advance)")
        elif kind == "cancel-slow":
            self.step_text.set("The step has not stopped yet. Wait, or use Force stop (its cleanup will not run).")
            self.force_button.pack(side="left", padx=6)
        elif kind == "error":
            self.log("problem: " + event["message"])
            self.show_error(TITLE, event["message"])
        elif kind == "finished":
            self._finished(event["state"])
        elif kind == "viewer":
            self._viewer_ready(event["result"])

    def _animate_frame(self, frame: int) -> None:
        """Called by the animation on each frame while a step runs: the spinner and the progress easing."""
        key = self._spin_key
        if key is not None and self.steps_view.exists(key):
            detail = self.steps_view.item(key, "values")
            glyph = art_mod.SPINNER[(frame // 2) % len(art_mod.SPINNER)]
            self.steps_view.item(key, values=(f"{core.RUNNING} {glyph}", detail[1] if len(detail) > 1 else NO_NOTE))
        target = self._bar_target
        if target is not None and str(self.progress.cget("mode")) == "determinate":
            value = float(self.progress.cget("value"))
            step = (target - value) * 0.35
            self.progress.configure(value=target if abs(target - value) < 0.5 else value + step)

    def _indeterminate(self, text: str) -> None:
        if str(self.progress.cget("mode")) != "indeterminate":
            self.progress.configure(mode="indeterminate", value=0)
            if not self.reduce_motion.get():
                self.progress.start(40)
        if self.art is not None:
            self.art.set_progress(None)
        self.progress_text.set(text)

    def _finished(self, state: str) -> None:
        self._bar_target = None
        self._spin_key = None
        self.progress.stop()
        self.progress.configure(mode="determinate", value=100 if state in (core.COMPLETED, core.COMPLETED_WARNINGS) else 0)
        self.progress_text.set("")
        self.cancel_button.configure(state="disabled")
        self.force_button.pack_forget()
        self.preflight_button.configure(state="normal")
        self._set_start(START_NEEDS_PREFLIGHT)
        self.viewer_button.configure(state="normal")
        for button in getattr(self, "phone_buttons", []):
            button.configure(state="normal")
        record = self.plan.record_name if self.plan is not None else "gui-run.json"
        stages = core.stage_line(self.plan) if self.plan is not None else ""
        self.step_text.set(f"Finished: {state}. " + (stages + " " if stages else "")
                           + f"The run record is {record} in the run folder.")
        if self._partial_possible():
            self.partial_button.pack(side="left", padx=6)
        if self.art is not None:
            if state in (core.COMPLETED, core.COMPLETED_WARNINGS) and not self.closing:
                self.art.celebrate()  # a short flourish; nothing with reduce motion
            else:
                self.art.stop()
        self._show_results(state)
        if self.plan is not None:
            self.memmap.finished(self.plan, state)
        if self.closing:
            self.destroy()

    # --- results ------------------------------------------------------------

    def _clear_tables(self) -> None:
        for frame in (self.process_frame, self.finding_area):
            for child in frame.winfo_children():
                child.destroy()
        self.finding_choice.set("")
        self.finding_filter.set("")
        self.finding_box.configure(values=(), state="disabled")
        self.finding_note.set(FINDINGS_EMPTY)

    def _offer_findings(self) -> None:
        """List the finished finders. No value is shown until one is chosen."""
        names = [name for _key, name in results.finding_choices(self.plan)]
        self.finding_choice.set("")
        self.finding_filter.set("")
        for child in self.finding_area.winfo_children():
            child.destroy()
        self.finding_box.configure(values=names, state="readonly" if names else "disabled")
        self.finding_note.set("Choose a result type to show its values. They can include private data, such as "
                              "typed passwords." if names else FINDINGS_EMPTY)

    def _show_finding(self) -> None:
        if self.plan is None:
            return
        keys = {name: key for key, name in results.finding_choices(self.plan)}
        key = keys.get(self.finding_choice.get())
        if key is None:
            return
        self.finding_note.set("Candidates only; a row is not proof of an event."
                              + (" " + hostguard.SHORT_NOTICE if results.guard_of(self.plan)["guarded"] else ""))
        table = results.sms_table(self.plan) if key == "sms" else results.finding_table(self.plan, key)
        needle = self.finding_filter.get().strip().lower()
        if table is not None and needle:
            kept = [index for index, row in enumerate(table["rows"])
                    if any(needle in str(cell).lower() for cell in row)]
            table = dict(table, rows=[table["rows"][i] for i in kept], filtered=True,
                         targets=[table["targets"][i] for i in kept])
        self._table(self.finding_area, table, "No table for this result type.")

    def _table(self, frame, table, note: str) -> None:
        for child in frame.winfo_children():
            child.destroy()
        if table is None:
            ttk.Label(frame, text=note, wraplength=520, style="CardHint.TLabel").pack(anchor="w", padx=4, pady=4)
            return
        shown = len(table["rows"])
        count_line = (f"Matching {shown:,} of {table['total']:,} rows (filtered). The full table is in the run folder."
                      if table.get("filtered")
                      else f"Showing {shown:,} of {table['total']:,} rows. The full table is in the run folder.")
        ttk.Label(frame, text=count_line, wraplength=520, style="CardHint.TLabel").pack(anchor="w", padx=4, pady=(0, 3))
        if table.get("clipboard_hidden"):
            ttk.Label(frame, text=hostguard.clipboard_line(table["clipboard_hidden"]) + ".", wraplength=520,
                      style="CardHint.TLabel").pack(anchor="w", padx=4, pady=(0, 3))
        if table.get("hidden"):
            ttk.Label(frame, text=hostguard.hidden_line(table["hidden"]) + ".", wraplength=520,
                      style="CardHint.TLabel").pack(anchor="w", padx=4, pady=(0, 3))
        view = ttk.Treeview(frame, columns=table["columns"], show="headings", height=5)
        view.tag_configure("odd", background=art_mod.ROW_ALT)
        for column in table["columns"]:
            view.heading(column, text=column)
            view.column(column, width=max(110, min(260, 9 * len(column))), stretch=True)
        for index, row in enumerate(table["rows"]):
            view.insert("", "end", iid=str(index), values=row, tags=("odd",) if index % 2 else ())
        if table.get("targets"):
            # Double-click or Enter on a finding: its raw bytes in the viewer, or the built-in hex panel.
            def opened(_event=None, view=view, table=table):
                chosen = view.focus() or next(iter(view.selection()), "")
                if chosen:
                    self.open_finding(table["targets"][int(chosen)], table.get("source", ""))
            view.bind("<Double-1>", opened)
            view.bind("<Return>", opened)
        scroll = ttk.Scrollbar(frame, orient="horizontal", command=view.xview)
        view.configure(xscrollcommand=scroll.set)
        view.pack(fill="both", expand=True)
        scroll.pack(fill="x")
        for text in table.get("limitations") or []:
            ttk.Label(frame, text="Limitation: " + text, wraplength=560, style="CardHint.TLabel").pack(
                anchor="w", padx=4, pady=(2, 0))

    def _show_results(self, state: str) -> None:
        plan = self.plan
        if plan is None:
            return
        lines = results.run_summary(plan, state)
        for step in plan.steps:
            details = results.step_lines(step) if step.status in core.GOOD_STEP else []
            if details:
                lines.append("")
                lines.append(step.title)
                lines += ["  " + line for line in details]
        if self.job is not None and self.job.cleanup:
            lines += ["", "On the device (not confirmed by this window):"]
            lines += ["  - " + item for item in self.job.cleanup]
        self._set_text(self.summary_text, "\n".join(lines))
        self._offer_findings()
        self._table(self.process_frame, results.process_table(plan),
                    "No process table: the RAM map was not available or did not complete.")
        found = results.reports(plan)
        labels = [label for label, _ in found]
        self.report_box.configure(values=labels, state="readonly" if labels else "disabled")
        if labels:
            self.report_choice.set(labels[0])
            self.open_report_button.configure(state="normal")

    def check_for_updates(self) -> None:
        """On-demand check, only when the user clicks, for a newer published release on the public GitHub page."""
        self.update_button.configure(state="disabled", text="Checking...")

        def worker():
            result = updater.check_latest()
            if not self.closing:
                self.root.after(0, lambda: self._handle_update_check(result))

        threading.Thread(target=worker, daemon=True).start()

    def _handle_update_check(self, result: updater.UpdateCheck) -> None:
        self.update_button.configure(state="normal", text="Check for updates")
        if result.error:
            if result.run_url and self.ask_yes_no(
                "Check for updates",
                f"{result.error}\n\nOpen the repository's releases page in your browser?",
            ):
                updater.open_in_browser(result.run_url)
            return
        if not result.update_available:
            self.show_info(
                "Up to date",
                f"You are already on the latest published release ({result.tag or 'none'}).\n\n"
                f"Release page: {result.run_url}",
            )
            return
        current_short = result.installed_commit[:7] if result.installed_commit else "unknown"
        if not self.ask_yes_no(
            "Update available",
            updater.update_prompt_text(result, f"{tool_id()} ({current_short})"),
        ):
            return
        self.update_button.configure(state="disabled", text="Downloading...")

        def dl_worker():
            try:
                exe = updater.download_installer(result)
                signature = updater.signature_status(exe)
                if not self.closing:
                    self.root.after(0, lambda p=exe, g=signature: self._confirm_and_launch(p, g))
            except Exception as exc:
                err_msg = str(exc)
                if not self.closing:
                    self.root.after(0, lambda m=err_msg: self._finish_update_download(None, m))

        threading.Thread(target=dl_worker, daemon=True).start()

    def _confirm_and_launch(self, exe, signature: str) -> None:
        note = {
            "unsigned": "Windows reports that this installer is not digitally signed.",
            "signed": "Windows reports a valid digital signature.",
        }.get(signature, "The digital signature could not be checked on this PC.")
        if not self.ask_yes_no(
            "Run the installer",
            f"The SHA-256 matches the published hash.\n{note}\n\nRun the setup wizard now?",
        ):
            self._finish_update_download(None, f"Not run. The file was kept at {exe}.")
            return
        try:
            updater.launch_installer(exe, silent=True)
        except Exception as exc:
            self._finish_update_download(None, str(exc))
            return
        self._finish_update_download(str(exe), None)

    def _finish_update_download(self, exe_path: str | None, error: str | None) -> None:
        self.update_button.configure(state="normal", text="Check for updates")
        if error:
            self.show_error("Update download failed", error)
        elif exe_path:
            self.on_close()


APP_USER_MODEL_ID = "UnbreakableForensics.Window"


def set_taskbar_identity() -> bool:
    """On Windows, give the window its own taskbar identity.

    Without this, Windows groups the window under pythonw.exe and shows the
    Python icon on the taskbar. The installer's shortcuts carry the same ID, so
    a pinned shortcut and the running window share one taskbar button.
    """
    if not sys.platform.startswith("win"):
        return False
    try:
        import ctypes
        return ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID) == 0
    except (AttributeError, OSError):
        return False


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("-h", "--help"):
        print("usage: unbreakableforensics-gui\n\nOpens the Unbreakable Forensics window. "
              "Every step runs the unbreakableforensics command line.")
        return 0
    if argv and argv[0] == "--version":
        print(version_line())
        return 0
    set_taskbar_identity()
    try:
        root = tk.Tk()
    except tk.TclError as error:
        print(f"error: the window cannot open here ({error})", file=sys.stderr)
        return 2
    app = App(root)
    try:
        from . import art
        art.attach(app)
    except ImportError:
        pass
    root.mainloop()
    return 0
