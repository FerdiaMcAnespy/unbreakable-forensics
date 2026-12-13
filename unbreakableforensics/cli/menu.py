"""The startup banner and numbered menu for a bare ``unbreakableforensics`` typed in a terminal.

Each choice asks for its inputs, prints the exact command line, then runs that existing command
through ``cli.main``, so the menu holds no analysis logic of its own. The menu is shown only when
there are no arguments (or only --no-banner) and both stdin and stdout are terminals; scripts,
pipes and the tests get the old behaviour.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

from .. import __version__

TAGLINE = "Analyses Android memory copies. My own capture works only on rooted phones and emulators. It uses no exploits."
GUIDE = "docs/guides/using-the-command-line.md"
GUIDE_URL = "https://github.com/FerdiaMcAnespy/unbreakable-forensics/blob/main/" + GUIDE

# Five rows per letter, all rows of a letter the same width.
FONT = {
    "A": [" ### ", "#   #", "#####", "#   #", "#   #"],
    "B": ["#### ", "#   #", "#### ", "#   #", "#### "],
    "C": [" ####", "#    ", "#    ", "#    ", " ####"],
    "E": ["#####", "#    ", "#### ", "#    ", "#####"],
    "F": ["#####", "#    ", "#### ", "#    ", "#    "],
    "I": ["###", " # ", " # ", " # ", "###"],
    "K": ["#   #", "#  # ", "###  ", "#  # ", "#   #"],
    "L": ["#    ", "#    ", "#    ", "#    ", "#####"],
    "N": ["#   #", "##  #", "# # #", "#  ##", "#   #"],
    "O": [" ### ", "#   #", "#   #", "#   #", " ### "],
    "R": ["#### ", "#   #", "#### ", "#  # ", "#   #"],
    "S": [" ####", "#    ", " ### ", "    #", "#### "],
    "U": ["#   #", "#   #", "#   #", "#   #", " ### "],
}

CHOICES = (
    ("Analyse a memory copy", "signs of malware, and traces"),
    ("Capture from a rooted phone or emulator", "LEMON over adb, no exploits"),
    ("Open the viewer", "browse findings by the raw bytes"),
    ("Check an image", "size, memory ranges and hashes"),
    ("Compare two captures", "what changed between two runs"),
    ("Read the guide", "every command and its options"),
    ("Quit", "leave the menu"),
)

# A bull's head drawn with "#" pixels; two pixel rows make one line of half blocks.
MINOTAUR = (
    "#                    #",
    "##                  ##",
    " ##                ## ",
    "  ###  ########  ###  ",
    "   ################   ",
    "     ############     ",
    "     ##  ####  ##     ",
    "     ############     ",
    "      ##########      ",
    "      ###    ###      ",
    "       ########       ",
    "        ######        ",
)

# Escapes keep the source ASCII: full block, upper half block, lower half block.
BLOCKS = {(True, True): "\u2588", (True, False): "\u2580", (False, True): "\u2584", (False, False): " "}
ASCII_BLOCKS = {"\u2588": "#", "\u2580": '"', "\u2584": ",", " ": " "}
BOX = "\u250c\u2510\u2514\u2518\u2500\u2502"  # corners top-left, top-right, bottom-left, bottom-right, then lines
ASCII_BOX = "++++-|"

# Colour codes for 16-colour and 256-colour terminals. "shade" runs from cream at the top to amber.
PALETTE = {
    16: {"cream": "97", "red": "31", "grey": "90", "shade": ("1;97",)},
    256: {"cream": "38;5;230", "red": "38;5;160", "grey": "38;5;245",
          "shade": ("1;38;5;230", "1;38;5;229", "1;38;5;223", "1;38;5;222", "1;38;5;216", "1;38;5;215")},
}

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def strip_ansi(text: str) -> str:
    return _ANSI.sub("", text)


def _style(text: str, code: str, colour: bool) -> str:
    return f"\x1b[{code}m{text}\x1b[0m" if colour else text


def block_letters(word: str) -> list[str]:
    return [" ".join(FONT[letter][row] for letter in word).rstrip() for row in range(5)]


def half_blocks(rows) -> list[str]:
    """Pairs of "#" pixel rows as one row of full and half blocks."""
    width = max(len(row) for row in rows)
    rows = [row.ljust(width) for row in rows]
    if len(rows) % 2:
        rows.append(" " * width)
    return ["".join(BLOCKS[a == "#", b == "#"] for a, b in zip(top, bottom)).rstrip()
            for top, bottom in zip(rows[::2], rows[1::2])]


def unicode_ok(stream=None) -> bool:
    """Whether the stream's encoding can show the block and box characters."""
    stream = sys.stdout if stream is None else stream
    try:
        (BOX + "".join(BLOCKS.values())).encode(getattr(stream, "encoding", None) or "ascii")
        return True
    except (LookupError, UnicodeError):
        return False


def colour_depth(env=None, platform=None) -> int:
    env = os.environ if env is None else env
    platform = sys.platform if platform is None else platform
    if (platform.startswith("win") or "256color" in env.get("TERM", "")
            or env.get("COLORTERM", "") in ("truecolor", "24bit")):
        return 256  # Windows 10 consoles with ANSI mode on take 256 colours
    return 16


def status_line(adb, viewer) -> str:
    return "   ".join((f"Version {__version__}",
                       "adb found" if adb else "adb not found (needed only to capture)",
                       "viewer found" if viewer else "viewer not found (needed only to open it)"))


def banner_text(colour: bool, fancy: bool = False, depth: int = 16, status: str = "") -> str:
    colours = PALETTE[depth]
    name = []
    for word in ("UNBREAKABLE", "FORENSICS"):
        name += (half_blocks(block_letters(word)) if fancy else block_letters(word)) + [""]
    name.pop()
    head = half_blocks(MINOTAUR)
    if not fancy:
        head = ["".join(ASCII_BLOCKS[c] for c in row) for row in head]
    width = max(len(row) for row in name)
    indent = " " * ((width - len(MINOTAUR[0])) // 2)
    lines = [_style(indent + row, colours["cream"], colour) for row in head] + [""]
    shades = colours["shade"]
    lines += [_style(row, shades[i * len(shades) // len(name)], colour) if row else row for i, row in enumerate(name)]
    lines.append(_style((BOX[4] if fancy else ASCII_BOX[4]) * width, colours["red"], colour))
    if not status:
        lines.append(_style(f"Unbreakable Forensics {__version__}", "1;" + colours["cream"], colour))
    lines.append(_style(TAGLINE, colours["cream"], colour))
    if status:  # the status line starts with the version
        lines.append(_style(status, colours["grey"], colour))
    return "\n".join(lines)


def menu_box(colour: bool, fancy: bool = False, depth: int = 16) -> list[str]:
    colours = PALETTE[depth]
    tl, tr, bl, br, h, v = BOX if fancy else ASCII_BOX
    label_width = max(len(label) for label, _ in CHOICES)
    hint_width = max(len(hint) for _, hint in CHOICES)
    inner = 1 + 1 + 2 + label_width + 2 + hint_width + 1
    lines = [tl + h * inner + tr]
    for number, (label, hint) in enumerate(CHOICES, 1):
        lines.append(f"{v} {_style(str(number), '1;' + colours['red'], colour)}  {label.ljust(label_width)}  "
                     f"{_style(hint.ljust(hint_width), colours['grey'], colour)} {v}")
    lines.append(bl + h * inner + br)
    return lines


def interactive(stdin=None, stdout=None) -> bool:
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    try:
        return bool(stdin.isatty() and stdout.isatty())
    except (AttributeError, ValueError):
        return False


def enable_windows_vt() -> bool:
    """Turn on ANSI escape handling in a Windows 10 or later console; False when it cannot."""
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(mode.value & 4 or kernel32.SetConsoleMode(handle, mode.value | 4))  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
    except Exception:  # not Windows, or no console: no colour
        return False


def use_colour(stream=None, env=None, platform=None, enable_vt=enable_windows_vt) -> bool:
    stream = sys.stdout if stream is None else stream
    env = os.environ if env is None else env
    platform = sys.platform if platform is None else platform
    if not interactive(stream, stream) or env.get("NO_COLOR"):
        return False
    return enable_vt() if platform.startswith("win") else True


def shown(argv: list[str]) -> str:
    return subprocess.list2cmdline(argv) if sys.platform.startswith("win") else shlex.join(argv)


def run_command(argv: list[str]) -> int:
    """Run one existing command in this process, with sys.argv set so its case log records it."""
    from . import main

    saved = sys.argv
    sys.argv = [saved[0] if saved else "unbreakableforensics", *argv]
    try:
        return main(argv)
    except SystemExit as stop:
        return stop.code if isinstance(stop.code, int) else (0 if stop.code is None else 2)
    finally:
        sys.argv = saved


def _find_viewer():
    from ..gui.viewer_link import find_viewer

    return find_viewer()


def _find_adb():
    from ..collect.adb import AdbError, find_adb

    try:
        return find_adb()
    except AdbError:
        return None


def _launch(argv: list[str]):
    from ..gui.viewer_link import launch

    return launch(argv)


class _Stop(Exception):
    """An input problem already explained to the user; back to the menu."""


def run_menu(show_banner: bool = True, ask=input, out=print, run=run_command, launch=_launch, colour=None,
             find_viewer=_find_viewer, fancy=None, depth=None, find_adb=_find_adb) -> int:
    colour = use_colour() if colour is None else colour
    fancy = unicode_ok() if fancy is None else fancy
    depth = colour_depth() if depth is None else depth

    def problem(what: str, fix: str) -> None:
        out(_style("Problem:", "1;31", colour) + " " + what)
        out("Try: " + fix)
        raise _Stop

    def text(label: str, default: str = "") -> str:
        answer = ask(f"{label}" + (f" [{default}]" if default else "") + ": ").strip().strip('"').strip("'")
        return answer or default

    def existing_file(label: str) -> str:
        path = text(label)
        if not path or not Path(path).is_file():
            problem(f'there is no file at "{path}".',
                    "check the spelling, or drag the file into this window to paste its full path.")
        return path

    def existing_folder(label: str) -> str:
        path = text(label)
        if not path or not Path(path).is_dir():
            problem(f'there is no folder at "{path}".',
                    "check the spelling, or drag the folder into this window to paste its full path.")
        return path

    def new_folder(label: str, default: str) -> str:
        path = text(label, default)
        folder = Path(path)
        if folder.exists() and (not folder.is_dir() or any(folder.iterdir())):
            problem(f'"{path}" already holds files, and results are never written over.',
                    "give a new folder name, or press Enter for the suggested one.")
        return path

    def execute(argv: list[str]) -> None:
        out("Running: unbreakableforensics " + shown(argv))
        status = run(argv)
        if status:
            problem(f"the command stopped with exit status {status}.",
                    f"read the message above. To see every option, run: unbreakableforensics {argv[0]} --help")

    stamp = time.strftime("%Y%m%d-%H%M%S")

    def analyse():
        image = existing_file("Memory copy (image file)")
        execute(["survey", image, "--out", new_folder("New folder for the results", f"survey-{Path(image).stem}-{stamp}")])

    def capture():
        binary = existing_file("LEMON program for the phone's processor")
        folder = new_folder("New folder for the capture", f"capture-{stamp}")
        serial = text("Device serial from 'adb devices' (Enter if only one is connected)")
        argv = ["acquire", "lemon", "--binary", binary, "--out", folder] + (["--serial", serial] if serial else [])
        out("This runs LEMON on the phone or emulator over adb and copies its memory to this PC.")
        if text("Continue? Type y for yes", "n").lower() not in ("y", "yes"):
            out("Nothing was run.")
            return
        execute(argv)

    def viewer():
        program = find_viewer()
        if program is None:
            problem("the viewer (ufviewer) was not found.",
                    "install it with the setup wizard, or set UF_VIEWER to the full path of ufviewer.")
        from ..gui.viewer_link import latest_bundle, viewer_command

        run_dir = existing_folder("Run folder")
        image = text("Memory copy (image file), or Enter to open without it")
        bundle = latest_bundle(Path(run_dir))
        if bundle is None:
            execute(["bundle", run_dir])
            bundle = latest_bundle(Path(run_dir))
            if bundle is None:
                return
        argv = viewer_command(program, bundle, Path(image) if image else None)
        out("Running: " + shown(argv))
        launch(argv)

    def check():
        execute(["info", existing_file("Memory copy (image file)"), "--hash"])

    def compare():
        first = existing_folder("First run folder")
        second = existing_folder("Second run folder")
        execute(["compare-runs", first, second, "--out", new_folder("New folder for the differences", f"compare-{stamp}")])

    def guide():
        execute(["--help"])
        out(f"The full guide is {GUIDE} in the project folder, and online at {GUIDE_URL}")

    jobs = (analyse, capture, viewer, check, compare, guide)
    if show_banner:
        out(banner_text(colour, fancy, depth, status_line(find_adb(), find_viewer())))
    try:
        while True:
            out("")
            for line in menu_box(colour, fancy, depth):
                out(line)
            choice = ask(f"Choose 1 to {len(CHOICES)}: ").strip()
            if choice == str(len(CHOICES)):
                return 0
            try:
                if not choice.isdigit() or not 1 <= int(choice) < len(CHOICES):
                    problem(f'"{choice}" is not one of the choices.',
                            f"type a number from 1 to {len(CHOICES)} and press Enter.")
                jobs[int(choice) - 1]()
            except _Stop:
                pass
    except EOFError:
        out("")
        return 0
    except KeyboardInterrupt:
        out("")
        return 130
