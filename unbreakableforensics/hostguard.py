"""The host-data guard: results from an emulator capture that may hold data from the PC are hidden.

An Android emulator runs on a PC, and some of the PC's data reaches the
emulator's memory: text copied on the PC (clipboard sharing), the adb public
key (a base64 key followed by user@host), the PC's graphics card name in the
emulator's OpenGL renderer strings, Windows paths of the PC's user folders,
files pushed or dragged in, and the name of the capture tool on the PC. PC
data is out of scope for this project (decision of 1 December 2026), so for an
emulator capture the run report, the viewer bundle and the window's results
leave out every result that looks like PC data and show only how many were
left out in each section. A phone capture is shown in full: nothing here
applies to it.

The finders' own CSV and JSON files are not changed, so nothing is lost; only
what is shown and what goes into the bundle is filtered.

How an emulator capture is recognised (``capture_kind``), in this order:

1. marked by the examiner: the window's "This is an emulator capture" box
   (recorded in the run record's choices as ``emulator_capture``), the
   ``--emulator`` option of ``report``, ``bundle`` and ``explain``, or a file
   ``capture-kind.json`` holding ``{"kind": "emulator"}`` in the run folder or
   its case folder;
2. the capture's own records: the adb serial in the window's run record starts
   with ``emulator-``, or acquisition.json's identity has ro.kernel.qemu = 1 or
   names an emulator build (sdk_gphone, emu64, ranchu, goldfish, generic_x86);
3. a phone: acquisition.json has an identity record with none of those signs;
4. otherwise unknown. An unknown capture is not filtered unless the examiner
   marks it as an emulator, because hiding results without a reason would
   change a phone's report. From 1.19.3 an unknown capture gets a warning
   (``unknown_warning``) that nothing was hidden and how to mark it, stronger
   when a profile or RAM map in the folder, or the recorded kernel, names
   x86_64, the architecture of the Android emulator on a PC. The warning
   changes nothing that is hidden.

The patterns are generic: no personal value is written in this file. Extra
words to hide (for example the PC's user name) can be listed, one per line, in
a local file that is never part of the repository: ``hidden-words.txt`` in the
same folder as the window's settings (on Windows the UnbreakableForensics
folder under %APPDATA%, otherwise ~/.config/unbreakableforensics), or the file
named by the environment variable ``UF_HIDDEN_WORDS``. It is read only when it
is there, and only for emulator captures. Lines starting with # are comments;
words shorter than three characters are ignored.

Clipboard results are always hidden on an emulator capture, whatever they
hold, because clipboard sharing puts text copied on the PC into the emulator's
clipboard and copied text has no fixed shape (``is_clipboard``): the keyboard
finder's rows of kind ``clipboard`` (labels clipLabel and clipData, and
Android's own ClipData record from 1.18.0, multi-line and up to 4,096 bytes)
and any other row a finder marks as clipboard. They are counted apart from the rows
hidden by a pattern.

A pattern match is a reason to hide a row, not a finding that the row came
from the PC. Dragged-in files have no fixed shape, so they are hidden only when
they also match a pattern or an extra word.
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path
from . import jsonfile

EMULATOR = "emulator"
PHONE = "phone"
UNKNOWN = "unknown"

MARK_FILE = "capture-kind.json"
CHOICE_KEY = "emulator_capture"
WORDS_FILE = "hidden-words.txt"
WORDS_ENV = "UF_HIDDEN_WORDS"
MIN_WORD = 3

NOTICE = ("This is an emulator capture. An emulator on your PC can pick up data from the PC, such as text you "
          "copied (clipboard sharing), the adb key, the graphics card name and file paths. Every clipboard result "
          "is hidden, and so are other results that look like PC data. Turn clipboard sharing off before "
          "capturing an emulator.")
SHORT_NOTICE = ("Emulator capture: every clipboard result and results that look like data from your PC are "
                "hidden. Turn clipboard sharing off before capturing an emulator.")
NOT_FILTERED = ("The guard reads text only: carved pictures, the survey report and the pattern search's own "
                "report are not filtered, and copied text outside a clipboard result or a dragged-in file is "
                "hidden only when it matches a pattern or an extra word. The finders' own files in the run "
                "folder are unchanged.")
CLIPBOARD = "clipboard"
CLIPBOARD_LABELS = ("cliplabel", "clipdata")
CHOICE_LABEL = "This is an emulator capture (hide results that look like data from this PC)"

# Signs in acquisition.json's identity that the device is the Android emulator (lower case).
EMULATOR_SIGNS = ("sdk_gphone", "emu64", "ranchu", "goldfish", "generic_x86")
IDENTITY_FIELDS = ("Model", "Device code name", "Build fingerprint", "Manufacturer", "Brand")

PATTERNS = (
    # A drive letter, then Users and a folder name, with one or two backslashes or a forward slash; any case.
    ("Windows user folder path", re.compile(r"(?i)(?<![a-z0-9])[a-z]:(?:\\{1,2}|/)users(?:\\{1,2}|/)[^\\/\s\"'<>|:*?]+")),
    # \Users\name without the drive letter. Android paths never use backslashes.
    ("Windows user folder path", re.compile(r"(?i)\\{1,2}users\\{1,2}[^\\/\s\"'<>|:*?]+")),
    # A macOS home folder. Written exactly, so Android's /data/system/users/0 is not matched.
    ("PC user folder path", re.compile(r"(?<![\w.-])/Users/[A-Za-z0-9._-]+")),
    # Any other Windows path with at least one folder: D:\captures\...
    ("Windows path", re.compile(r"(?<![A-Za-z0-9])[A-Z]:\\{1,2}[^\\/:*?\"<>|\r\n]{1,64}\\")),
    # adb public key: base64 of the 524-byte RSA key structure, which starts with 64 (QAAAA), then user@host.
    ("adb public key", re.compile(r"QAAAA[A-Za-z0-9+/]{200,}={0,2}")),
    # Windows programs, such as the capture tool limereport.exe, adb.exe or emulator.exe.
    ("Windows program name", re.compile(r"(?i)(?<![a-z0-9])[a-z0-9_.-]{1,64}\.exe(?![a-z0-9])")),
    # The emulator's OpenGL renderer strings name the PC's graphics card; phones have Adreno, Mali or PowerVR.
    ("PC graphics card name", re.compile(r"(?i)android emulator opengl es translator|\bangle \(|"
                                         r"\b(?:geforce|quadro|radeon|nvidia|gtx ?\d{3,4}|rtx ?\d{4}|"
                                         r"intel(?:\(r\))? (?:uhd|hd|iris|arc)\b)")),
)


def pattern_names() -> list[str]:
    """Each pattern's name once, in order."""
    names = []
    for name, _ in PATTERNS:
        if name not in names:
            names.append(name)
    return names


def _plain(text: str) -> str:
    """The text with NUL characters and written-out NUL escapes removed, so UTF-16 text matches too."""
    return text.replace("\x00", "").replace("\\x00", "").replace("\\u0000", "")


def matches(text, words=()) -> list[str]:
    """The names of the patterns (and "extra word") that the text matches; empty when none does."""
    if not text:
        return []
    text = _plain(str(text))
    found = []
    for name, pattern in PATTERNS:
        if name not in found and pattern.search(text):
            found.append(name)
    if words:
        lowered = text.lower()
        if any(word in lowered for word in words):
            found.append("extra word")
    return found


def row_matches(row: dict, words=()) -> list[str]:
    """The patterns any cell of a result row matches. Keys starting with _ are the report's own."""
    text = "\n".join(str(value) for key, value in row.items()
                     if not str(key).startswith("_") and isinstance(value, (str, int, float)) and value != "")
    return matches(text, words)


def words_path() -> Path:
    """Where the examiner's own extra words are read from (the file may not exist)."""
    override = os.environ.get(WORDS_ENV)
    if override:
        return Path(override)
    if sys.platform.startswith("win") and os.environ.get("APPDATA"):
        return Path(os.environ["APPDATA"]) / "UnbreakableForensics" / WORDS_FILE
    return Path.home() / ".config" / "unbreakableforensics" / WORDS_FILE


def extra_words(path: Path | None = None) -> tuple[str, ...]:
    """The extra words, lower case; empty when the file is not there or cannot be read."""
    path = Path(path) if path is not None else words_path()
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return ()
    words = []
    for line in text.splitlines():
        word = line.strip().lower()
        if len(word) >= MIN_WORD and not word.startswith("#") and word not in words:
            words.append(word)
    return tuple(words)


def _read_json(path: Path):
    try:
        return jsonfile.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None


def identity_kind(identity) -> tuple[str, str]:
    """(kind, basis) from acquisition.json's identity record."""
    if not isinstance(identity, dict):
        return UNKNOWN, "no device identity was recorded at capture"
    props = identity.get("properties") if isinstance(identity.get("properties"), dict) else {}
    if str(props.get("Emulator") or "").strip() == "1":
        return EMULATOR, "the device reported ro.kernel.qemu = 1 at capture"
    texts = [str(props.get(field) or "") for field in IDENTITY_FIELDS] + [str(identity.get("kernel") or "")]
    for sign in EMULATOR_SIGNS:
        if any(sign in text.lower() for text in texts):
            return EMULATOR, f"the device identity recorded at capture names an emulator build ({sign})"
    if any(value for value in props.values()):
        return PHONE, "the device identity recorded at capture has no sign of an emulator"
    return UNKNOWN, "the device identity recorded at capture is empty"


def _marked(folders, record: dict | None) -> str:
    """Why the examiner marked this capture as an emulator, or "" when it is not marked."""
    choices = (record or {}).get("choices") if isinstance((record or {}).get("choices"), dict) else {}
    if choices.get(CHOICE_KEY) is True:
        return "marked as an emulator capture in the window"
    for folder in folders:
        data = _read_json(folder / MARK_FILE)
        if isinstance(data, dict) and str(data.get("kind") or "").strip().lower() == EMULATOR:
            return f"marked as an emulator capture in {MARK_FILE}"
    return ""


def _x86_64_sign(folders, acquisition) -> str:
    """Where the capture's own records name x86_64, or "": acquisition.json's kernel line, or the kernel
    architecture in a profile.json or ram-map.json in the folders or one level below them."""
    identity = (acquisition or {}).get("identity") if isinstance(acquisition, dict) else None
    if isinstance(identity, dict) and "x86_64" in str(identity.get("kernel") or ""):
        return "the kernel recorded at capture is x86_64"
    for folder in folders:
        for name in ("profile.json", "ram-map.json"):
            candidates = [folder / name]
            try:
                candidates += sorted(child / name for child in folder.iterdir() if child.is_dir())
            except OSError:
                pass
            for path in candidates:
                data = _read_json(path) if path.is_file() else None
                kernel = data.get("kernel") if isinstance(data, dict) else None
                if isinstance(kernel, dict) and kernel.get("architecture") == "x86_64":
                    return f"{path.parent.name}/{name} names the x86_64 architecture"
    return ""


def unknown_warning(decided: dict) -> str:
    """The warning for a capture whose kind is unknown: nothing was hidden, and how to mark an emulator
    capture. "" for an emulator or a phone capture. It does not change what is hidden."""
    if not isinstance(decided, dict) or decided.get("kind") != UNKNOWN:
        return ""
    text = ("Capture kind unknown: the tool could not tell whether this capture is from an emulator or a phone, "
            "so nothing was hidden.")
    if decided.get("x86_64"):
        text += (f" {decided['x86_64'][0].upper()}{decided['x86_64'][1:]}, and the Android emulator on a PC is "
                 "x86_64, so this may be an emulator capture holding data from the PC.")
    return text + (f" If it is an emulator capture, put a file {MARK_FILE} holding {{\"kind\": \"emulator\"}} in "
                   "the run folder or its case folder (or use --emulator) and write the report or bundle again "
                   "into a new folder.")


def capture_kind(run_dir, record_name: str | None = None, record: dict | None = None, marked: bool = False,
                 mark_reason: str = "marked with --emulator") -> dict:
    """Whether the run folder's capture is an emulator, a phone or unknown, why, and whether the guard applies.

    ``record_name`` and ``record`` are the run's processing record (runreport.find_record); they are
    read here when not given. ``marked`` is the --emulator option (or the window's own mark), and
    ``mark_reason`` says which."""
    run_dir = Path(run_dir)
    if record is None:
        from .runreport import find_record
        try:
            found = find_record(run_dir)
        except ValueError:
            found = None
        if found:
            record_name, record = found
    record = record if isinstance(record, dict) else {}
    case_dir = run_dir.parent if record_name == "gui-processing.json" else run_dir
    folders = [run_dir] + ([case_dir] if case_dir != run_dir else [])
    acquisition = None
    for path in (case_dir / "01-capture" / "acquisition.json", run_dir / "acquisition.json"):
        acquisition = _read_json(path)
        if isinstance(acquisition, dict):
            break
    kind, basis = identity_kind((acquisition or {}).get("identity") if isinstance(acquisition, dict) else None)
    serial = str(((record.get("device") or {}) if isinstance(record.get("device"), dict) else {}).get("serial") or "")
    if kind != EMULATOR and serial.startswith("emulator-"):
        kind, basis = EMULATOR, "the adb serial recorded for the capture names an emulator"
    mark = mark_reason if marked else _marked(folders, record)
    if mark:
        basis = mark + (f"; {basis}" if kind == EMULATOR else "")
        kind = EMULATOR
    decided = {"kind": kind, "basis": basis, "guarded": kind == EMULATOR}
    if kind == UNKNOWN:
        decided["x86_64"] = _x86_64_sign(folders, acquisition)
    return decided


def is_clipboard(row: dict) -> bool:
    """Whether a result row is clipboard content: kind ``clipboard`` (the keyboard finder's clipLabel and
    clipData rows), or a label naming the clipboard's text. A setting that only mentions the clipboard is not."""
    if not isinstance(row, dict):
        return False
    kind = str(row.get("kind") or "").strip().lower()
    label = str(row.get("label") or "").strip().lower()
    return kind == CLIPBOARD or label in CLIPBOARD_LABELS


def hide_reason(row: dict, words=()) -> str:
    """Why an emulator capture's row is hidden: "clipboard", "pattern", or "" when it is shown."""
    if is_clipboard(row):
        return CLIPBOARD
    return "pattern" if isinstance(row, dict) and row_matches(row, words) else ""


def hide_rows(rows, words=()) -> tuple[list, int, dict, int]:
    """(rows to show, how many a pattern hid, those counted by pattern name, how many clipboard rows were hidden)."""
    kept, hidden, by_pattern, clipboard = [], 0, {}, 0
    for row in rows or []:
        if is_clipboard(row):
            clipboard += 1
            continue
        found = row_matches(row, words) if isinstance(row, dict) else []
        if found:
            hidden += 1
            for name in found:
                by_pattern[name] = by_pattern.get(name, 0) + 1
        else:
            kept.append(row)
    return kept, hidden, by_pattern, clipboard


def hidden_line(count: int) -> str:
    """The one line a section shows in place of its hidden rows."""
    if count == 1:
        return "1 result hidden: it may hold data from the PC the emulator ran on"
    return f"{count:,} results hidden: they may hold data from the PC the emulator ran on"


def clipboard_line(count: int) -> str:
    """The line a section shows in place of its clipboard rows."""
    if count == 1:
        return "1 clipboard result hidden: on an emulator it may be text copied on the PC"
    return f"{count:,} clipboard results hidden: on an emulator they may be text copied on the PC"
