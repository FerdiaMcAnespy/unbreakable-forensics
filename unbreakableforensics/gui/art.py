"""The window's look: the dark palette, the header mark and the minotaur.

Everything here is decoration. It reads nothing from the image and changes no
step; the run's real state is always in words (and icons) in the state line
and the step list.

The minotaur is drawn in code (scripts/art/build_art.py and make_sprite.py) and
shipped as small PNG files in ``gui/assets`` that Tk reads without any extra
package. A standing guardian waits on the track; a runner holding the
examiner's lens does the moving, in two stride frames. The only red in the
pictures is the red eye seen through the lens.
If the pictures cannot be loaded, the older pixel figure drawn from the
character grids below is used instead, so the window never depends on them.

- During a capture it runs along a track carrying a RAM stick. If the step
  reports real progress it stands at that point of the track; otherwise it
  loops, and the track says that the total is not known.
- During analysis the guardian patrols the track, back and forth at a walk,
  with a lantern that glows brighter and dimmer. The space beside the step
  list is the memory map (gui/memmap.py), which shows real outputs.
- Under the track, one pip per step shows the run's real step states (done,
  running, failed, waiting) with "Step N of M"; the running pip pulses.
- While a step runs the window can turn a spinner on that step's row and ease
  the progress bar towards the reported value (``on_frame``).
- When a run completes, a short flourish of sparks plays around the guardian.
- It moves only while a step is running or for the flourish. With reduce
  motion it does not move at all: it is drawn once, still, and redrawn only
  when the progress or the step states change.
- Each frame redraws only the sprite (one canvas tag), about eight times a
  second, so the cost is small.

The colours are the dark design system of both programs (Night): the website's
black bands, bone text and one red, kept for threats and failures alone. The
older names (BRONZE, AMBER) stay so the rest of the window needs no change;
they now hold the bone accent.
"""

from __future__ import annotations

from pathlib import Path
import tkinter as tk
from tkinter import font as tkfont

# Night: the dark design system shared with the viewer (contrast measured on PANEL).
BAR = "#050505"          # the top bar and the black canvases, as the website's bands
BG = "#0b0b0c"           # window background
PANEL = "#151516"        # cards, run panel, tables
FIELD = "#1e1e20"        # entries, combo boxes, tick boxes, table headings
HOVER = "#2a2a2c"        # hover and inactive tabs
MAP_BG = BAR             # troughs, the track and the memory map ground
IVORY = "#f1ebe0"        # bone: body text (15.4:1)
SECONDARY = "#9c968c"    # quiet: hints (6.2:1)
BRONZE = IVORY           # the accent is bone: headings, primary button, selection, focus
BRONZE_HOVER = "#ffffff"
BRONZE_DARK = IVORY
AMBER = IVORY            # state line and the running step
NOT_EXPLAINED = "#e8b84a"  # steps with warnings, "not explained" (9.9:1)
GREEN = "#5cc98a"        # found, done (8.8:1)
GREEN_DARK = GREEN
RED = "#ff5a4d"          # failed, threat (5.9:1); red is never used for focus
DANGER_BG = "#2a1214"
DANGER_HOVER = "#3a181b"
GREY = "#77716a"         # disabled text, field borders (3.8:1)
EDGE = "#2a2a2c"         # card borders, dividers
ROW_ALT = "#19191a"
DISPLAY = "Bahnschrift SemiBold Condensed"  # headings; Tk falls back to the body font where it is missing

FRAME_MS = 125
PIXEL = 3
WALK_PX = 3            # the analysis patrol, pixels per frame
FLOURISH_FRAMES = 10   # about 1.25 s
PIP_ROW = 18           # height of the step pip row under the track
SPINNER = ("\u00b7", "\u00b7\u00b7", "\u00b7\u00b7\u00b7", "\u00b7\u00b7")  # dots that pulse after "running"; every font has them
DONE_STATES = ("completed", "completed with warnings")  # gui/core.py DONE, DONE_WARNINGS
FAILED_STATES = ("failed",)
RUNNING_STATES = ("running",)
WAITING_STATES = ("waiting",)

# The minotaur, facing right, carrying a RAM stick. Two leg frames.
# H horn, B body, D dark (hooves, tail), E eye, N nose ring, R board, C chip, G contacts.
_TOP = [
    "............H...H....",
    "............HH.HH....",
    ".............BBB.....",
    ".............BEBB....",
    ".............BBBBN...",
    "........BBBBBBBB.....",
    ".......BBBBBBBBBRRRRR",
    "......DBBBBBBBBBRCRCR",
    "......D.BBBBBBB.GGGGG",
    "........BBBBBBB......",
]
_LEGS = [
    [
        ".......BBB...BBB.....",
        "......BB.......BB....",
        ".....BB.........BB...",
        ".....DD.........DD...",
    ],
    [
        ".........BBBBB.......",
        ".........BB.BB.......",
        "..........BB.BB......",
        "..........DD.DD......",
    ],
]
COLOURS = {"H": IVORY, "B": "#8a5a32", "D": "#4a3120", "E": AMBER, "N": BRONZE, "R": GREEN_DARK,
           "C": BG, "G": AMBER}
SPRITE_W = len(_TOP[0]) * PIXEL
SPRITE_H = (len(_TOP) + len(_LEGS[0])) * PIXEL


def sprite_frames() -> list[list[str]]:
    return [_TOP + legs for legs in _LEGS]


ASSETS = Path(__file__).resolve().parent / "assets"
PICTURE_NAMES = ["guardian-64", "icon-32", "icon-64", "mark-34", "hero-dark"] + [
    f"run-{frame}-{height}{side}" for frame in "ab" for height in (64, 28) for side in ("", "-left")]


def load_picture(master, path: Path) -> tuple[tk.PhotoImage | None, str | None]:
    """A PNG as a Tk picture, or None and the reason. The bytes go to Tk with data=, so Tk does not open
    the file. Tk's PNG decoder was seen to fail, rarely and with an empty error, on these valid files
    , so a failed decode is tried once more before the reason is returned."""
    try:
        data = path.read_bytes()
    except OSError as error:
        return None, str(error)
    problem = ""
    for _attempt in range(2):
        try:
            return tk.PhotoImage(master=master, data=data), None
        except tk.TclError as error:
            problem = str(error) or "Tk could not decode it"
    return None, problem


def load_pictures(master) -> dict[str, tk.PhotoImage] | None:
    """The painted pictures, or None if any is missing or Tk cannot read it."""
    pictures = {}
    for name in PICTURE_NAMES:
        picture, _problem = load_picture(master, ASSETS / f"{name}.png")
        if picture is None:
            return None
        pictures[name] = picture
    return pictures


def draw_sprite(canvas: tk.Canvas, x: float, y: float, frame: int, tag: str = "sprite", flip: bool = False,
                pixel: int = PIXEL) -> None:
    """Draw one frame at (x, y), merging runs of a colour on each row into one rectangle."""
    rows = sprite_frames()[frame % 2]
    width = len(rows[0])
    for row_index, row in enumerate(rows):
        cells = row[::-1] if flip else row
        column = 0
        while column < width:
            char = cells[column]
            if char == ".":
                column += 1
                continue
            end = column
            while end + 1 < width and cells[end + 1] == char:
                end += 1
            canvas.create_rectangle(x + column * pixel, y + row_index * pixel, x + (end + 1) * pixel,
                                    y + (row_index + 1) * pixel, fill=COLOURS[char], width=0, tags=tag)
            column = end + 1


def draw_ram_stick(canvas: tk.Canvas, x: float, y: float, length: int = 22, tag: str = "maze") -> None:
    canvas.create_rectangle(x, y, x + length, y + 7, fill=GREEN_DARK, outline=EDGE, tags=tag)
    for offset in range(3, length - 3, 6):
        canvas.create_rectangle(x + offset, y + 1, x + offset + 3, y + 4, fill=BG, width=0, tags=tag)
    canvas.create_line(x + 1, y + 6, x + length - 1, y + 6, fill=AMBER, tags=tag)


def draw_emblem(canvas: tk.Canvas, scale: float = 0.5, x0: float = 0, y0: float = 0) -> None:
    """The emblem of docs/design/emblem.svg: horns, a shield and a square labyrinth."""
    def p(*points):
        return [x0 + value * scale if index % 2 == 0 else y0 + value * scale for index, value in enumerate(points)]
    canvas.create_polygon(p(19, 24, 11, 22, 6, 15, 7, 5, 11, 12, 15, 16, 23, 18), fill=BRONZE, smooth=True,
                          outline="")
    canvas.create_polygon(p(45, 24, 53, 22, 58, 15, 57, 5, 53, 12, 49, 16, 41, 18), fill=BRONZE, smooth=True,
                          outline="")
    canvas.create_polygon(p(22, 18, 42, 18, 48, 30, 40, 57, 24, 57, 16, 30), fill="", outline=BRONZE,
                          width=max(1, 2 * scale), joinstyle="round")
    canvas.create_line(p(23, 31, 23, 45, 41, 45, 41, 27, 23, 27), fill=BRONZE, width=max(1, 1.4 * scale))
    canvas.create_line(p(27, 35, 27, 41, 37, 41, 37, 31, 27, 31), fill=BRONZE, width=max(1, 1.4 * scale))
    canvas.create_line(p(31, 35, 33, 35, 33, 37, 31, 37), fill=BRONZE, width=max(1, 1.4 * scale))
    canvas.create_oval(p(30.8, 34.8, 33.2, 37.2), fill=BRONZE, outline="")


def apply_theme(app) -> None:
    """Night: near-black panels, bone text and accent, status colours only for status, on the ttk "clam" theme."""
    root = app.root
    style = app.theme_style
    if "clam" in style.theme_names():
        style.theme_use("clam")
    root.configure(background=BG)
    if root.tk.call("tk", "windowingsystem") == "win32":
        base = ("Segoe UI", 10)
    else:
        base = (tkfont.nametofont("TkDefaultFont").actual("family"), 10)
    style.configure(".", background=BG, foreground=IVORY, fieldbackground=FIELD, bordercolor=EDGE,
                    lightcolor=PANEL, darkcolor=BG, troughcolor=MAP_BG, focuscolor=IVORY,
                    selectbackground=IVORY, selectforeground=BG, insertcolor=IVORY, font=base)
    style.map(".", foreground=[("disabled", GREY)])
    style.configure("Outer.TFrame", background=BG)
    style.configure("TFrame", background=BG)
    style.configure("Card.TFrame", background=PANEL)
    style.configure("Hero.TFrame", background=PANEL)
    style.configure("ActionBar.TFrame", background=PANEL)
    style.configure("TLabel", background=BG, foreground=IVORY)
    style.configure("Card.TLabel", background=PANEL, foreground=IVORY)
    style.configure("CardSection.TLabel", background=PANEL, foreground=BRONZE, font=(DISPLAY, 11))
    style.configure("CardHint.TLabel", background=PANEL, foreground=SECONDARY, font=(base[0], 9))
    style.configure("Bar.TFrame", background=BAR)
    style.configure("Bar.TButton", background=BAR, foreground=IVORY, bordercolor="#3a3a3c", padding=(10, 3))
    style.map("Bar.TButton", background=[("active", "#1c1c1d")], bordercolor=[("focus", IVORY)])
    style.configure("Title.TLabel", background=BAR, foreground=BRONZE, font=(DISPLAY, 18))
    style.configure("Sub.TLabel", background=BAR, foreground="#c9c2b6", font=(base[0], 9))
    style.configure("Badge.TLabel", background="#1c1c1d", foreground="#c9c2b6", font=("Consolas", 9), padding=(8, 2))
    style.configure("Hint.TLabel", background=BG, foreground=SECONDARY, font=(base[0], 9))
    style.configure("State.TLabel", background=PANEL, foreground=AMBER, font=(DISPLAY, 16))
    style.configure("Elapsed.TLabel", background=PANEL, foreground=SECONDARY, font=(base[0], 9, "bold"))
    style.configure("StepNow.TLabel", background=PANEL, foreground=IVORY, font=(base[0], 9))
    style.configure("TLabelframe", background=PANEL, bordercolor=EDGE, relief="solid", borderwidth=1)
    style.configure("TLabelframe.Label", background=PANEL, foreground=BRONZE, font=(DISPLAY, 13), padding=(4, 0))
    style.configure("TSeparator", background=EDGE)
    style.configure("TButton", background=FIELD, foreground=IVORY, bordercolor=GREY, padding=(12, 5))
    style.map("TButton", background=[("disabled", PANEL), ("pressed", HOVER), ("active", HOVER)],
              foreground=[("disabled", GREY)], bordercolor=[("disabled", EDGE), ("focus", IVORY)])
    style.configure("Primary.TButton", background=BRONZE, foreground=BG, bordercolor=BRONZE,
                    font=(base[0], 10, "bold"), padding=(16, 6))
    # Disabled, it takes the bar's own colour, so it does not pass for an ordinary button that can be pressed.
    style.map("Primary.TButton", background=[("disabled", PANEL), ("pressed", BRONZE_HOVER), ("active", BRONZE_HOVER)],
              foreground=[("disabled", GREY), ("active", BG)], bordercolor=[("disabled", EDGE), ("focus", GREY)])
    style.configure("Accent.TButton", background=FIELD, foreground=BRONZE, bordercolor=BRONZE,
                    font=(base[0], 10, "bold"), padding=(10, 4))
    style.map("Accent.TButton", background=[("disabled", PANEL), ("pressed", HOVER), ("active", HOVER)],
              foreground=[("disabled", GREY)], bordercolor=[("disabled", EDGE), ("focus", GREY)])
    style.configure("Danger.TButton", background=DANGER_BG, foreground=RED, bordercolor=RED, padding=(10, 4))
    style.map("Danger.TButton", background=[("disabled", PANEL), ("pressed", DANGER_HOVER), ("active", DANGER_HOVER)],
              foreground=[("disabled", GREY)], bordercolor=[("disabled", EDGE), ("focus", IVORY)])
    style.configure("Small.TButton", background=FIELD, foreground=SECONDARY, bordercolor=EDGE,
                    font=(base[0], 9), padding=(7, 2))
    style.map("Small.TButton", background=[("disabled", PANEL), ("active", HOVER)],
              foreground=[("disabled", GREY), ("active", IVORY)])
    _tick_boxes(app)
    for widget in ("TCheckbutton", "TRadiobutton"):
        style.configure(widget, background=BG, foreground=IVORY, indicatorbackground=FIELD,
                        indicatorforeground=AMBER)
        style.map(widget, background=[("active", BG)], indicatorbackground=[("selected", FIELD)],
                  foreground=[("disabled", GREY)])
        style.configure(f"Card.{widget}", background=PANEL, foreground=IVORY, indicatorbackground=FIELD,
                        indicatorforeground=AMBER)
        style.map(f"Card.{widget}", background=[("active", PANEL)], indicatorbackground=[("selected", FIELD)],
                  foreground=[("disabled", GREY)])
    style.configure("Wrap.TCheckbutton", background=PANEL, foreground=IVORY, indicatorbackground=FIELD,
                    indicatorforeground=AMBER)
    style.map("Wrap.TCheckbutton", background=[("active", PANEL)], indicatorbackground=[("selected", FIELD)],
              foreground=[("disabled", GREY)])
    style.configure("TEntry", fieldbackground=FIELD, foreground=IVORY, insertcolor=IVORY, bordercolor=EDGE,
                    padding=(6, 3))
    style.map("TEntry", bordercolor=[("focus", BRONZE)])
    style.configure("TCombobox", fieldbackground=FIELD, foreground=IVORY, arrowcolor=BRONZE, background=FIELD,
                    bordercolor=EDGE, padding=(6, 3))
    style.map("TCombobox", fieldbackground=[("readonly", FIELD), ("disabled", PANEL)],
              foreground=[("readonly", IVORY), ("disabled", GREY)], bordercolor=[("focus", BRONZE)])
    root.option_add("*TCombobox*Listbox.background", FIELD)
    root.option_add("*TCombobox*Listbox.foreground", IVORY)
    root.option_add("*TCombobox*Listbox.selectBackground", IVORY)
    root.option_add("*TCombobox*Listbox.selectForeground", BG)
    style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=IVORY, bordercolor=EDGE,
                    rowheight=28)
    style.map("Treeview", background=[("selected", IVORY)], foreground=[("selected", BG)])
    style.configure("Treeview.Heading", background=FIELD, foreground=BRONZE, bordercolor=EDGE,
                    font=(DISPLAY, 11), relief="flat", padding=(8, 5))
    style.map("Treeview.Heading", background=[("active", HOVER)])
    style.configure("TNotebook", background=BG, bordercolor=EDGE, tabmargins=(2, 4, 2, 0))
    style.configure("TNotebook.Tab", background=HOVER, foreground=SECONDARY, padding=(16, 6), font=(DISPLAY, 11))
    style.map("TNotebook.Tab", background=[("selected", PANEL), ("active", FIELD)],
              foreground=[("selected", BRONZE), ("active", IVORY)])
    style.configure("Horizontal.TProgressbar", background=BRONZE, troughcolor=HOVER, bordercolor=EDGE,
                    lightcolor=BRONZE, darkcolor=BRONZE, thickness=6)
    style.configure("TPanedwindow", background=BG)
    style.configure("TScrollbar", background=FIELD, troughcolor=MAP_BG, arrowcolor=SECONDARY, bordercolor=EDGE)
    for name in ("preflight_text", "summary_text", "log_text"):
        widget = getattr(app, name, None)
        if widget is not None:
            widget.configure(background=PANEL, foreground=IVORY, insertbackground=IVORY,
                             selectbackground=IVORY, selectforeground=BG, highlightthickness=1,
                             highlightbackground=EDGE, highlightcolor=BRONZE, padx=8, pady=6)


TICK_SIZE = 13  # pixels, the side of the tick box
_TICK_PIXELS = ((3, 6), (4, 7), (5, 8), (6, 7), (7, 6), (8, 5), (9, 4), (10, 3))  # the tick's lower edge, drawn two deep
_KEEP = []  # the tick box pictures; Tk draws them only while Python holds them


def _box_picture(master, border: str, mark: str | None) -> tk.PhotoImage:
    picture = tk.PhotoImage(master=master, width=TICK_SIZE, height=TICK_SIZE)
    picture.put(border, to=(0, 0, TICK_SIZE, TICK_SIZE))
    picture.put(FIELD, to=(1, 1, TICK_SIZE - 1, TICK_SIZE - 1))
    if mark:
        for x, y in _TICK_PIXELS:
            picture.put(mark, to=(x, y, x + 1, y + 2))
    _KEEP.append(picture)
    return picture


def _tick_boxes(app) -> None:
    """Check boxes show a tick when on, not the clam theme's cross, which reads as "no"."""
    style = app.theme_style
    root = app.root
    if "Tick.indicator" not in style.element_names():  # one per Tk, shared by every window in it
        style.element_create("Tick.indicator", "image", _box_picture(root, EDGE, None),
                             ("disabled", "selected", _box_picture(root, EDGE, GREY)),
                             ("disabled", _box_picture(root, EDGE, None)),
                             ("selected", _box_picture(root, GREY, IVORY)),
                             border=0, sticky="", padding=(0, 0, 4, 0))
    layout = [("Checkbutton.padding", {"sticky": "nswe", "children": [
        ("Tick.indicator", {"side": "left", "sticky": ""}),
        ("Checkbutton.focus", {"side": "left", "sticky": "w", "children": [
            ("Checkbutton.label", {"sticky": "nswe"})]})]})]
    for name in ("TCheckbutton", "Card.TCheckbutton", "Wrap.TCheckbutton"):
        style.layout(name, layout)


class Art:
    """The animation. ``running`` is True only while a step animates; the finish flourish counts down on its own."""

    def __init__(self, app, reduce_motion: bool = False):
        self.app = app
        self.root = app.root
        self.reduce_motion = reduce_motion
        self.running = False
        self.mode: str | None = None
        self.percent: float | None = None
        self.frame = 0
        self.x = 0.0
        self.heading = 1          # +1 walking right, -1 walking left (analysis patrol)
        self.steps: list[str] = []
        self.flourish = 0         # frames of the finish flourish left to play
        self.on_frame = None      # the window's per-frame hook (spinner, progress easing)
        self._after = None
        self.pictures = load_pictures(self.root)
        if self.pictures:
            self.sprite_w = self.pictures["run-a-64"].width()
            self.sprite_h = self.pictures["run-a-64"].height()
        else:
            self.sprite_w, self.sprite_h = SPRITE_W, SPRITE_H
        self.track = tk.Canvas(app.art_frame, height=self.sprite_h + 14 + PIP_ROW, background=MAP_BG, highlightthickness=0,
                               takefocus=0)
        self.track.pack(fill="x", pady=(4, 0))
        self.track.bind("<Configure>", lambda _e: self._draw_track())
        self._idle()

    # --- static parts -------------------------------------------------------

    def _width(self) -> int:
        return max(int(self.track.winfo_width()), 200)

    def _draw_track(self) -> None:
        canvas = self.track
        canvas.delete("track")
        width = self._width()
        y = self.sprite_h + 8
        canvas.create_line(8, y, width - 8, y, fill=EDGE, width=2, tags="track")
        if self.mode == "capture" and self.percent is not None:
            canvas.create_line(8, y, 8 + (width - 16) * self.percent / 100, y, fill=BRONZE, width=2, tags="track")
        self._draw_pips()
        self._redraw()

    def _draw_pips(self) -> None:
        """One pip per step, coloured by its real state, and "Step N of M"."""
        canvas = self.track
        canvas.delete("pips")
        if not self.steps:
            return
        y = self.sprite_h + 14 + PIP_ROW // 2 - 1
        width = self._width()
        text_w = 120
        gap = min(18, max(6, (width - 24 - text_w) / max(len(self.steps), 1)))
        pulse = 1 if (self.running and not self.reduce_motion and self.frame % 4 < 2) else 0
        for index, status in enumerate(self.steps):
            x = 12 + index * gap
            if status in DONE_STATES:
                fill, outline, r = GREEN, GREEN_DARK, 4
            elif status in FAILED_STATES:
                fill, outline, r = RED, RED, 4
            elif status in RUNNING_STATES:
                fill, outline, r = AMBER, BRONZE, 4 + pulse
            elif status in WAITING_STATES:
                fill, outline, r = "", EDGE, 3
            else:
                fill, outline, r = GREY, GREY, 3
            canvas.create_oval(x - r, y - r, x + r, y + r, fill=fill, outline=outline, tags="pips")
        canvas.create_text(width - 10, y, text=self.step_label(), anchor="e", fill=SECONDARY,
                           font=("TkDefaultFont", 9), tags="pips")

    def step_label(self) -> str:
        if not self.steps:
            return ""
        running = [i for i, s in enumerate(self.steps) if s in RUNNING_STATES]
        if running:
            return f"Step {running[0] + 1} of {len(self.steps)}"
        finished = sum(1 for s in self.steps if s not in WAITING_STATES)
        return f"{finished} of {len(self.steps)} steps finished"

    # --- drawing the sprite -------------------------------------------------

    def _picture(self, canvas: tk.Canvas, name: str, x: float, y: float) -> None:
        canvas.create_image(x, y, image=self.pictures[name], anchor="nw", tags="sprite")

    def _redraw(self) -> None:
        self.track.delete("sprite")
        self.track.delete("glow")
        frame = "ab"[self.frame % 2]
        y = 4
        walking = self.mode == "analysis" and self.running
        if self.mode == "capture" or walking:
            side = "-left" if walking and self.heading < 0 else ""
            if self.pictures:
                self._picture(self.track, f"run-{frame}-64{side}", self.x, y)
            else:
                draw_sprite(self.track, self.x, y, self.frame, flip=bool(side))
            if walking:
                self._lantern(y)
        elif self.pictures:
            self._picture(self.track, "guardian-64", self.x if self.mode == "analysis" else 8, y)
        else:
            draw_sprite(self.track, self.x if self.mode == "analysis" else 8, y, 0)
        if self.flourish:
            self._sparks(y)

    def _lantern(self, y: float) -> None:
        """A small lantern held ahead of the guardian; its glow grows and fades."""
        ahead = self.x + (self.sprite_w + 4 if self.heading > 0 else -10)
        cy = y + self.sprite_h * 0.45
        glow = 5 + (self.frame % 6 if self.frame % 12 < 6 else 6 - self.frame % 6)
        self.track.create_oval(ahead - glow, cy - glow, ahead + glow + 6, cy + glow, fill="", outline=BRONZE_DARK,
                               tags="glow")
        self.track.create_rectangle(ahead, cy - 3, ahead + 6, cy + 4, fill=AMBER, outline=BRONZE, tags="glow")

    def _sparks(self, y: float) -> None:
        """The finish flourish: sparks that spread out around the guardian and fade."""
        cx, cy = 8 + self.sprite_w / 2, y + self.sprite_h / 2
        spread = (FLOURISH_FRAMES - self.flourish + 1) * 4
        colour = AMBER if self.flourish > FLOURISH_FRAMES // 2 else BRONZE
        for dx, dy in ((1, 0), (-1, 0), (0, -1), (0.7, -0.7), (-0.7, -0.7), (0.7, 0.7), (-0.7, 0.7)):
            px, py = cx + dx * (self.sprite_w / 2 + spread), cy + dy * (self.sprite_h / 2 + spread * 0.6)
            self.track.create_line(px - 3, py, px + 3, py, fill=colour, tags="glow")
            self.track.create_line(px, py - 3, px, py + 3, fill=colour, tags="glow")

    def _idle(self) -> None:
        self.mode = None
        self.x = 8
        self.heading = 1
        self._draw_track()

    def _tick(self) -> None:
        self._after = None
        if not self.running and not self.flourish:
            return
        self.frame += 1
        span = self._width() - 16 - self.sprite_w
        if self.flourish:
            self.flourish -= 1
            self._redraw()
            if self.flourish == 0:
                self._idle()
                return
            self._after = self.root.after(FRAME_MS, self._tick)
            return
        if self.mode == "analysis":
            self.x += WALK_PX * self.heading
            if self.x >= 8 + span:
                self.x, self.heading = 8 + span, -1
            elif self.x <= 8:
                self.x, self.heading = 8, 1
        if self.mode == "capture":
            if self.percent is None:
                self.x = 8 + (self.x - 8 + 6) % max(span, 1)
            else:
                target = 8 + span * self.percent / 100
                delta = target - self.x
                stride = max(8.0, abs(delta) * 0.3)  # catches up quickly, then trots
                self.x = target if abs(delta) <= stride else self.x + (stride if delta > 0 else -stride)
        self._redraw()
        if self.frame % 2 == 0:
            self._draw_pips()
        if self.on_frame is not None:
            try:
                self.on_frame(self.frame)
            except tk.TclError:
                pass
        self._after = self.root.after(FRAME_MS, self._tick)

    # --- what the window calls ----------------------------------------------

    def start(self, mode: str) -> None:
        new_mode = "capture" if mode == "capture" else "analysis"
        if new_mode != self.mode:
            self.x, self.heading = 8, 1
        self.mode = new_mode
        self.percent = None
        if self.flourish:
            self.stop()
        self._draw_track()
        if self.reduce_motion:  # with reduce motion nothing moves
            self.running = False
            return
        if not self.running:
            self.running = True
            self._after = self.root.after(FRAME_MS, self._tick)

    def set_steps(self, statuses: list[str]) -> None:
        """The run's real step states, in plan order, for the pips."""
        self.steps = list(statuses)
        self._draw_pips()

    def celebrate(self) -> None:
        """The finish flourish for a completed run: a few sparks, then still. Nothing with reduce motion."""
        self.stop()
        if self.reduce_motion:
            return
        self.flourish = FLOURISH_FRAMES
        self._redraw()
        self._after = self.root.after(FRAME_MS, self._tick)

    def stop(self) -> None:
        self.running = False
        self.flourish = 0
        if self._after is not None:
            try:
                self.root.after_cancel(self._after)
            except (tk.TclError, ValueError):
                pass
            self._after = None
        try:
            self._idle()
        except tk.TclError:
            pass

    def set_progress(self, percent: float | None) -> None:
        self.percent = None if percent is None else max(0.0, min(100.0, float(percent)))
        if self.mode == "capture" and self.percent is not None and self.reduce_motion:
            self.x = 8 + (self._width() - 16 - self.sprite_w) * self.percent / 100
        if self.mode is not None:
            self._draw_track()

    def set_reduce_motion(self, reduce: bool) -> None:
        self.reduce_motion = bool(reduce)
        if self.reduce_motion and (self.running or self.flourish):
            self.running = False
            self.flourish = 0
            if self._after is not None:
                self.root.after_cancel(self._after)
                self._after = None
            self._redraw()
        elif not self.reduce_motion and self.mode in ("capture", "analysis") and not self.running:
            self.running = True
            self._after = self.root.after(FRAME_MS, self._tick)


def attach(app) -> Art:
    """Apply the look to an App and give it its animation (app.art)."""
    apply_theme(app)
    app.header.configure(style="Bar.TFrame", padding=(10, 8))  # the black top bar, as the website's bands
    for child in app.header.winfo_children():
        if child.winfo_class() == "TButton":
            child.configure(style="Bar.TButton")
    emblem = tk.Canvas(app.header, width=34, height=34, background=BAR, highlightthickness=0, takefocus=0)
    emblem.pack(side="left", before=app.header.winfo_children()[0], padx=(0, 8))
    app.art = Art(app, reduce_motion=bool(app.prefs.get("reduce_motion")))
    if app.art.pictures:
        emblem.create_image(17, 17, image=app.art.pictures["mark-34"])
    else:
        draw_emblem(emblem, scale=0.52)
    if app.art.pictures:
        try:
            app.root.iconphoto(True, app.art.pictures["icon-64"], app.art.pictures["icon-32"])
        except tk.TclError:
            pass
    icon = ASSETS / "unbreakableforensics.ico"
    if icon.is_file() and app.root.tk.call("tk", "windowingsystem") == "win32":
        try:  # the .ico holds the large sizes the Windows taskbar asks for
            app.root.iconbitmap(default=str(icon))
            app.root.iconbitmap(str(icon))  # the default alone leaves the main window's title bar on the generic icon
        except tk.TclError:
            pass
    return app.art
