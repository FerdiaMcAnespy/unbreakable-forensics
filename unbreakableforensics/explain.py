"""Work out what a run's saved outputs show, and say it in plain words.

The finders each list candidates: byte patterns that pass their checks. The
RAM map lists what the kernel's own records say about every page, process and
open file. On their own, neither says much to a reader. This module puts them
together, without opening the image again:

* every candidate gets an assessment (believable, uncertain or unlikely), from
  independent signs: where it sits (a program file, an app's memory, a
  database file, free memory), whether its text reads as ordinary text, and,
  for SMS, whether its time stamp and sender address are ones phones use;
* the RAM map's processes and open files become a list of apps, with what each
  had open and which candidates sit in its memory;
* the results become numbered findings, each with what it is based on, how
  strong that basis is, and what it does not show.

An assessment is a reasoned sorting of candidates, not proof. A believable
candidate passed every check here; it can still be a copy, an old value or a
coincidence. An unlikely one can still be real. Nothing here is validated
against an answer key or another tool.
"""

from __future__ import annotations

import csv
import re
from datetime import datetime, timedelta, timezone
from importlib import resources
from pathlib import Path, PureWindowsPath

from .csvread import unguard_cell
from . import jsonfile

BELIEVABLE = "believable"
UNCERTAIN = "uncertain"
UNLIKELY = "unlikely"
VERDICTS = (BELIEVABLE, UNCERTAIN, UNLIKELY)

FOR, AGAINST, NEUTRAL = "for", "against", "neutral"

STRENGTH_KERNEL = "read from the kernel's own records (profile checks passed; not validated against another tool)"
STRENGTH_SIGNS = "several independent signs, combined by fixed rules"
STRENGTH_COUNT = "a count of this run's outputs"
STRENGTH_INPUT = "the examiner's own input, compared with this run's outputs"

ASSESSMENT_NOTE = ("An assessment sorts candidates by fixed rules: where the bytes sit, whether the text reads as "
                   "ordinary text and, for SMS, whether the time stamp and sender address are ones phones use. "
                   "Believable means every check agreed, not that the value is proven; unlikely means at least one "
                   "strong sign of a chance match, not that it is certainly false.")

# Files whose bytes are program code, compiled code, models or fonts. Random-looking data in them often passes
# a finder's checks by chance, so a candidate there is very likely a coincidence.
CODE_FILE = re.compile(r"(\.(apk|odex|vdex|oat|art|so|dex|jar|tflite|ttf|otf|ttc|bin|model|zip|apex|capex)$)|"
                       r"(/app_chimera/)|(/dalvik-cache/)|(/framework/)|(/lib(64)?/)|(/fonts/)|(/oat/)",
                       re.IGNORECASE)
DATABASE_FILE = re.compile(r"(\.(db|sqlite|sqlite3)(-wal|-shm|-journal)?$)|(/databases/)|(_db(-wal|-shm)?$)",
                           re.IGNORECASE)
MEDIA_FILE = re.compile(r"\.(jpe?g|png|webp|heic|gif|mp4|3gp|mov)$", re.IGNORECASE)
APP_DATA = re.compile(r"^/data/(?:data|user(?:_de)?/\d+)/([A-Za-z][\w.]*)(?:/|$)")
APP_CODE = re.compile(r"^/data/app/(?:~~[^/]*/)?([A-Za-z][\w.]*)-[^/]*/")
SHARED_STORAGE = re.compile(r"^/(?:storage/emulated/\d+|sdcard|data/media/\d+)/")

KERNEL_AGAINST = {"page_table": "a page table", "kernel_image": "the kernel's own code and data",
                  "reserved": "memory reserved by the firmware"}
KERNEL_NEUTRAL = {"slab": "a kernel object cache", "kernel_compound": "a kernel multi-page allocation",
                  "kernel_other": "a kernel page not explained yet", "kernel_user_mapped": "a kernel buffer shared "
                  "with a process (for example Binder)", "vmalloc": "kernel virtual memory"}

ORDINARY = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,'?-:;()/&%+\"\n_#=*")


def _load_names() -> dict:
    try:
        text = resources.files("unbreakableforensics").joinpath("data/apps.json").read_text(encoding="utf-8")
        data = jsonfile.loads(text)
    except (OSError, ValueError):
        return {"apps": {}, "databases": {}}
    return {"apps": data.get("apps") or {}, "databases": data.get("databases") or {}}


NAMES = _load_names()


def app_label(package: str) -> tuple[str, str]:
    """A package's plain name and category; the package itself when it is not in the list."""
    found = NAMES["apps"].get(package)
    return (found[0], found[1]) if found else (package, "")


def database_base(path: str) -> str:
    """A database file's name without the folder and the -wal, -shm or -journal ending."""
    name = path.replace("\\", "/").rsplit("/", 1)[-1]
    return re.sub(r"-(wal|shm|journal)$", "", name)


def database_meaning(path: str) -> str:
    return NAMES["databases"].get(database_base(path), "")


def package_of_path(path: str) -> str:
    """The app a file belongs to, from its folder, or an empty string."""
    for pattern in (APP_DATA, APP_CODE):
        found = pattern.match(path or "")
        if found:
            return found.group(1)
    return ""


def package_of_process(name: str) -> str:
    """An app process's package: its name without a :suffix (an empty string for other processes)."""
    name = (name or "").strip()
    if not name or name.startswith(("/", "[", ".")) or "." not in name:
        return ""
    return name.split(":", 1)[0]


# ---------------------------------------------------------------- where a candidate sits

def place_of(cls: str, detail: str) -> dict:
    """What the page holding a candidate was used for, and what that says about the candidate.

    Returns a dict with ``key`` (a short name), ``plain`` (for the reader), ``effect`` (for, against or
    neutral), ``why`` and ``package`` (the app it belongs to, when known)."""
    detail = detail or ""
    if not cls:
        return {"key": "unknown", "plain": "not in the RAM map", "effect": NEUTRAL, "package": "",
                "why": "the RAM map does not cover this address"}
    if cls == "file":
        package = package_of_path(detail)
        folder = detail.rsplit("/", 1)[0] + "/" if "/" in detail else detail
        if CODE_FILE.search(detail) or CODE_FILE.search(folder):
            return {"key": "code_file", "plain": "a program, model or font file in the file cache", "effect": AGAINST,
                    "package": package, "why": "it sits inside a program, model or font file, where random-looking "
                    "bytes often pass the checks by chance"}
        if DATABASE_FILE.search(detail):
            meaning = database_meaning(detail)
            return {"key": "database_file", "plain": "an app database file in the file cache", "effect": FOR,
                    "package": package, "why": "it sits in a database file" + (f" ({meaning})" if meaning else "")
                    + ", where apps store records"}
        if MEDIA_FILE.search(detail):
            return {"key": "media_file", "plain": "a picture or video file in the file cache", "effect": NEUTRAL,
                    "package": package, "why": "it sits in a picture or video file"}
        return {"key": "other_file", "plain": "another file in the file cache", "effect": NEUTRAL, "package": package,
                "why": "it sits in a data file in the file cache"}
    if cls == "anon":
        pid, _, name = detail.partition(" ")
        package = package_of_process(name)
        if not pid.isdigit():
            return {"key": "unmapped_anon", "plain": "process memory no longer mapped", "effect": NEUTRAL,
                    "package": "", "why": "it sits in process memory that no process maps any more"}
        return {"key": "process", "plain": "a process's own memory", "effect": NEUTRAL, "package": package,
                "pid": pid, "process": name, "why": "it sits in a process's own working memory"}
    if cls in ("free_buddy", "free_unlisted"):
        return {"key": "free", "plain": "free memory", "effect": NEUTRAL, "package": "",
                "why": "it sits in free memory, so it is left over from data that was freed earlier"}
    if cls in KERNEL_AGAINST:
        return {"key": "kernel_structure", "plain": KERNEL_AGAINST[cls], "effect": AGAINST, "package": "",
                "why": f"it sits in {KERNEL_AGAINST[cls]}, which does not hold app data"}
    if cls in KERNEL_NEUTRAL:
        return {"key": "kernel", "plain": KERNEL_NEUTRAL[cls], "effect": NEUTRAL, "package": "",
                "why": f"it sits in {KERNEL_NEUTRAL[cls]}"}
    if cls == "shmem":
        return {"key": "shared", "plain": "shared memory", "effect": NEUTRAL, "package": "",
                "why": "it sits in memory shared between processes"}
    if cls == "movable_other":
        return {"key": "compressed", "plain": "compressed swap or other movable memory", "effect": NEUTRAL,
                "package": "", "why": "it sits in movable kernel memory (for example compressed swap)"}
    return {"key": "other", "plain": cls, "effect": NEUTRAL, "package": "", "why": f"it sits in a page of class {cls}"}


def place_of_row(row: dict, owners) -> dict:
    if not owners:
        return {"key": "no_map", "plain": "page owner not known (no RAM map)", "effect": NEUTRAL, "package": "",
                "why": ""}
    address = None
    for key in ("address_hex", "address"):
        if row.get(key) not in (None, ""):
            address = row.get(key)
            break
    try:
        found = owners.lookup(int(str(address), 0)) if address is not None else None
    except ValueError:
        found = None
    cls, detail = found if found else ("", "")
    return place_of(cls, detail)


# ---------------------------------------------------------------- signs from the value itself

def readable(text: str) -> tuple[float, int]:
    """The share of ordinary characters (letters, digits, spaces, common marks) and the number of words."""
    if not text:
        return 0.0, 0
    text = re.sub(r"\\x[0-9a-fA-F]{2}", "\x00", text)
    share = sum(1 for ch in text if ch in ORDINARY) / len(text)
    words = len(re.findall(r"[A-Za-z]{3,}", text))
    return share, words


def text_sign(text: str, what: str = "text") -> tuple[str, str]:
    share, words = readable(text or "")
    if not text:
        return NEUTRAL, f"no {what} to read"
    letters = sum(1 for ch in text if ch.isalpha())
    if share >= 0.85 and words >= 1 and letters >= 3:
        return FOR, f"the {what} reads as ordinary text"
    if share < 0.6:
        return AGAINST, f"the {what} is mostly symbols ({share:.0%} ordinary characters), as random bytes look when decoded"
    if words == 0 and len(text) < 4:
        return AGAINST, f"the {what} is too short to read ({len(text)} characters)"
    return NEUTRAL, f"the {what} is only partly readable ({share:.0%} ordinary characters)"


# Words an app or Android writes in place of a secret it will not log or keep, such as token=<redacted>.
MASKED = re.compile(r"^\s*[<\[({]?\s*(redacted|removed|hidden|masked|private|filtered|censored|omitted|"
                    r"sensitive|secret|null|none|empty|undefined|password|pii)\s*[>\])}]?\s*$|^\s*[*x\u2022.#-]{3,}\s*$",
                    re.IGNORECASE)


def is_masked(value: str) -> bool:
    """True when the value is a placeholder the phone wrote instead of the real value (redacted, ****, xxxx)."""
    return bool(value) and bool(MASKED.match(str(value)))


def masked_sign(value: str) -> tuple[str, str] | None:
    if is_masked(value):
        return AGAINST, (f"the phone itself wrote a placeholder ('{value.strip()[:20]}') instead of the value, "
                         "so the real value is not in this occurrence")
    return None


def parse_time(value: str):
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        found = datetime.fromisoformat(text)
    except ValueError:
        return None
    return found if found.tzinfo else found.replace(tzinfo=timezone.utc)


def time_sign(stamp: str, capture) -> tuple[str, str]:
    when = parse_time(stamp)
    if when is None:
        return NEUTRAL, "no readable time stamp"
    if capture is None:
        return NEUTRAL, "the capture time is not recorded, so the time stamp cannot be checked"
    if when > capture + timedelta(days=1):
        return AGAINST, f"the time stamp ({when.date()}) is after the capture"
    if when < capture - timedelta(days=10 * 365):
        return AGAINST, f"the time stamp ({when.date()}) is more than ten years before the capture"
    if when < capture - timedelta(days=3 * 365):
        return NEUTRAL, f"the time stamp ({when.date()}) is three to ten years before the capture"
    return FOR, f"the time stamp ({when.date()}) is in the three years before the capture"


SENDER_TYPES_TEXT = {"international", "national", "unknown", "alphanumeric", "subscriber", "network"}


def sender_sign(kind: str, sender: str) -> tuple[str, str]:
    kind = (kind or "").strip().lower()
    digits = re.sub(r"\D", "", sender or "")
    alphanumeric = False
    if kind.startswith("0x"):
        try:
            value = int(kind, 16)
        except ValueError:
            return NEUTRAL, "the sender address type is not readable"
        ton, npi = (value >> 4) & 7, value & 15
        if not value & 0x80 or ton > 5 or (ton != 5 and npi not in (0, 1)):
            return AGAINST, f"the sender address type ({kind}) is one phone networks do not use"
        alphanumeric = ton == 5
    elif kind and kind not in SENDER_TYPES_TEXT:
        return NEUTRAL, f"the sender address type ({kind}) is not one this check knows"
    else:
        alphanumeric = kind == "alphanumeric"
    if alphanumeric:
        return (FOR, "the sender is a name (alphanumeric), as companies use") if sender else \
            (NEUTRAL, "the sender name is empty")
    if 3 <= len(digits) <= 15:
        return FOR, f"the sender has {len(digits)} digits, a usable phone number length"
    return AGAINST, f"the sender has {len(digits)} digits, not a phone number length"


def location_sign(row: dict) -> tuple[str, str]:
    try:
        lat, lon = float(unguard_cell(row.get("latitude"))), float(unguard_cell(row.get("longitude")))
    except (TypeError, ValueError):
        return NEUTRAL, "no readable coordinates"
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return AGAINST, "the coordinates are outside the Earth's range"
    if abs(lat) < 0.01 and abs(lon) < 0.01:
        return AGAINST, "the coordinates are 0, 0, a common empty value"
    if row.get("kind") == "location-object":
        return NEUTRAL, "the coordinates are binary numbers, which always carry many decimal places"
    places = max(len(str(unguard_cell(row.get("latitude"))).partition(".")[2]),
                 len(str(unguard_cell(row.get("longitude"))).partition(".")[2]))
    if places >= 4:
        return FOR, f"the coordinates have {places} decimal places, as a position fix does"
    return NEUTRAL, "the coordinates are coarse"


LATE_SECONDS = 300          # a record time this far after the capture start cannot be from before it
AGREE_SECONDS = 600         # a record's time and its time since boot agree with the boot time within this
DISAGREE_SECONDS = 86400    # and disagree beyond this (a clock change in between can explain less)


def location_time_signs(row: dict, capture, boot: dict | None) -> list[tuple[str, str]]:
    """Signs from a position's own times: its recorded time and its time since boot, against the capture
    start and the phone's boot time (``report_clock.boot_info``)."""
    signs = []
    when = parse_time(row.get("time_utc") or "")
    try:
        since = float(unguard_cell(row.get("since_boot_seconds")) or "")
    except ValueError:
        since = None
    booted = (boot or {}).get("boot")
    if when is not None and capture is not None:
        if (when - capture).total_seconds() > LATE_SECONDS:
            signs.append((AGAINST, "its recorded time is after the capture started"))
        elif (capture - when).days > 3653:
            signs.append((AGAINST, "its recorded time is more than ten years before the capture"))
    exact = bool((boot or {}).get("exact"))     # a lower-bound boot time cannot show a time since boot is too long
    if since is not None and booted is not None and capture is not None and exact:
        if (booted + timedelta(seconds=since) - capture).total_seconds() > LATE_SECONDS:
            signs.append((AGAINST, "its time since boot is longer than the phone had been on at the capture"))
    if when is not None and since is not None and booted is not None and exact:
        gap = abs((when - (booted + timedelta(seconds=since))).total_seconds())
        if gap <= AGREE_SECONDS:
            signs.append((FOR, "its recorded time and its time since boot agree with the phone's boot time"))
        elif gap > DISAGREE_SECONDS:
            signs.append((AGAINST, "its recorded time and its time since boot do not agree with the phone's boot time"))
    return signs


# ---------------------------------------------------------------- one candidate

VALUE_FIELD = {"sms": "text", "wifi": "ssid", "location": None}


def value_of(section: str, row: dict) -> str:
    if section == "location":
        if row.get("latitude") and row.get("longitude"):
            return f"{row.get('latitude')}, {row.get('longitude')}"
        return ""
    return str(row.get(VALUE_FIELD.get(section, "value")) or "")


def assess(section: str, row: dict, owners=None, capture=None, boot: dict | None = None) -> dict:
    """One candidate's verdict and the signs behind it."""
    place = place_of_row(row, owners)
    signs = []
    if place.get("why"):
        signs.append((place["effect"], place["why"]))
    if section == "sms":
        signs.append(text_sign(row.get("text") or "", "message text"))
        signs.append(time_sign(row.get("timestamp") or "", capture))
        signs.append(sender_sign(row.get("sender_type") or "", row.get("sender") or ""))
    elif section == "wifi":
        signs.append(text_sign(row.get("ssid") or "", "network name"))
    elif section == "location":
        signs.append(location_sign(row))
        signs.extend(location_time_signs(row, capture, boot))
    elif section == "camera":
        pass   # camera values are paths and EXIF dates, judged by where they sit only
    else:
        value = str(row.get("value") or "")
        signs.append(masked_sign(value) or text_sign(value, "value"))
    fors = sum(1 for effect, _ in signs if effect == FOR)
    against = sum(1 for effect, _ in signs if effect == AGAINST)
    if place["key"] in ("code_file", "kernel_structure") or against >= 2 or (against and not fors):
        verdict = UNLIKELY
    elif not against and fors >= 2:
        verdict = BELIEVABLE
    else:
        verdict = UNCERTAIN
    return {"verdict": verdict, "signs": signs, "place": place, "masked": section not in ("sms", "wifi", "location", "camera") and is_masked(str(row.get("value") or ""))}


def why_of(result: dict) -> str:
    """The signs behind a verdict, as the report shows them: the signs against an unlikely candidate, the
    signs for a believable one, and what kept an uncertain one from either."""
    wanted = {UNLIKELY: (AGAINST,), BELIEVABLE: (FOR,), UNCERTAIN: (AGAINST, NEUTRAL)}[result["verdict"]]
    return "; ".join(why for effect, why in result["signs"] if effect in wanted)


# ---------------------------------------------------------------- the RAM map's apps

def _read_csv(path: Path) -> list[dict]:
    try:
        with open(path, newline="", encoding="utf-8") as handle:
            return list(csv.DictReader(handle))
    except (OSError, UnicodeDecodeError, csv.Error):
        return []


def _int(value, default=0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _float(value):
    try:
        return float(str(value).strip())
    except (TypeError, ValueError):
        return None


def ram_map_folder(run_dir: Path, record: dict) -> Path | None:
    step = next((s for s in record.get("steps") or [] if s.get("key") == "ram-map"), None)
    if not step or (step.get("status") or "") not in ("completed", "completed with warnings"):
        return None
    out = step.get("out")
    if not out:
        return None
    name = PureWindowsPath(out).name if "\\" in out else Path(out).name
    folder = Path(run_dir) / name
    return folder if folder.is_dir() else None


def survey_not_captured(run_dir: Path, record: dict) -> int | None:
    """Pages the survey found to be LEMON's filler in place of memory; None without a finished survey."""
    from .survey import not_captured_pages

    step = next((s for s in record.get("steps") or [] if s.get("key") == "survey"), None)
    if not step or (step.get("status") or "") not in ("completed", "completed with warnings") or not step.get("out"):
        return None
    out = step["out"]
    name = PureWindowsPath(out).name if "\\" in out else Path(out).name
    try:
        data = jsonfile.loads((Path(run_dir) / name / "survey.json").read_text(encoding="utf-8"))
        classes = data["pages"]["classes"]
        return not_captured_pages(classes) if isinstance(classes, dict) else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def read_ram_map(folder: Path | None) -> dict:
    """The RAM map's processes, open files and summary; empty lists when the run has none."""
    if folder is None:
        return {"processes": [], "open_files": [], "summary": {}, "folder": None}
    summary = {}
    try:
        summary = jsonfile.loads((folder / "ram-map.json").read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        summary = {}
    return {"processes": _read_csv(folder / "processes.csv"), "open_files": _read_csv(folder / "open-files.csv"),
            "summary": summary if isinstance(summary, dict) else {}, "folder": folder}


def apps_from(processes: list[dict], open_files: list[dict]) -> dict:
    """App packages in memory, built from the RAM map's processes and their open files.

    App processes share a user ID per package (10000 and up), so the processes of one app (for example
    ``com.google.android.apps.messaging`` and ``...:rcs``) are put together by user ID; a truncated name such
    as ``.apps.messaging`` is joined to its package that way too."""
    by_uid: dict[int, list[dict]] = {}
    for proc in processes:
        if str(proc.get("kernel_thread")) in ("1", "True", "true"):
            continue
        if not package_of_process(proc.get("name") or "") and not (proc.get("name") or "").startswith("."):
            continue
        by_uid.setdefault(_int(proc.get("uid"), -1), []).append(proc)
    apps: dict[str, dict] = {}
    pid_to_package: dict[str, str] = {}
    for uid, procs in by_uid.items():
        names = [package_of_process(p.get("name") or "") for p in procs]
        names = [n for n in names if n and not n.startswith(".")]
        groups: dict[str, list[dict]] = {}
        if uid >= 10000 and names:
            main = min(set(names), key=lambda n: (len(n), n))
            groups[main] = procs
        else:
            for proc in procs:
                name = package_of_process(proc.get("name") or "")
                if name and not name.startswith("."):
                    groups.setdefault(name, []).append(proc)
        for package, members in groups.items():
            label, category = app_label(package)
            starts = [s for s in (_float(p.get("start_seconds")) for p in members) if s is not None]
            app = apps.setdefault(package, {"package": package, "label": label, "category": category, "uid": uid,
                                            "processes": [], "first_start": None, "last_start": None,
                                            "resident_pages": 0, "sockets": 0, "open_files": 0,
                                            "databases": {}, "findings": {}, "believable": {}})
            for proc in members:
                app["processes"].append({"pid": str(proc.get("pid")), "name": proc.get("name") or "",
                                         "start_seconds": _float(proc.get("start_seconds"))})
                pid_to_package[str(proc.get("pid"))] = package
                app["resident_pages"] += _int(proc.get("resident_pages"))
                app["sockets"] += _int(proc.get("sockets"))
                app["open_files"] += _int(proc.get("open_files"))
            if starts:
                app["first_start"] = min(starts + ([app["first_start"]] if app["first_start"] is not None else []))
                app["last_start"] = max(starts + ([app["last_start"]] if app["last_start"] is not None else []))
    for item in open_files:
        package = pid_to_package.get(str(item.get("pid")))
        name = item.get("name") or ""
        if package and (item.get("kind") or "") == "file" and DATABASE_FILE.search(name):
            apps[package]["databases"].setdefault(database_base(name), name)
    return {"apps": apps, "pid_to_package": pid_to_package}


def uptime_lower_bound(processes: list[dict]) -> float | None:
    """Seconds since boot of the newest process start: the phone had been on at least this long."""
    starts = [s for s in (_float(p.get("start_seconds")) for p in processes) if s is not None]
    return max(starts) if starts else None


def duration(seconds: float) -> str:
    seconds = int(max(0, seconds))
    days, rest = divmod(seconds, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days} d {hours} h {minutes} min"
    if hours:
        return f"{hours} h {minutes} min"
    if minutes:
        return f"{minutes} min {secs} s"
    return f"{secs} s"


# ---------------------------------------------------------------- the whole run

SECTION_TITLES = {"sms": "SMS", "wifi": "Wi-Fi", "keyboard": "Keyboard and login", "location": "Location",
                  "search": "Search", "camera": "Camera and image", "appdb": "App database",
                  "messaging": "Messaging app", "email": "Email"}


def analyse(sections: dict, owners=None, ram: dict | None = None, capture_started: str | None = None,
            known_results: list | None = None, capture_basis: str = "capture", boot: dict | None = None,
            not_captured: int | None = None) -> dict:
    """Assess every candidate and work out the run's findings.

    ``sections`` maps a finder key (sms, wifi, ...) to its rows. ``not_captured`` is the survey's count of
    pages LEMON filled in place of memory it did not read; they are not counted as explained. Returns a dict with ``assessments`` (per
    section: counts, reasons and the believable candidates), ``apps`` and the data the findings are made from;
    ``findings(result)`` turns it into sentences."""
    ram = ram or {"processes": [], "open_files": [], "summary": {}}
    capture = parse_time(capture_started) if capture_started else None
    inventory = apps_from(ram.get("processes") or [], ram.get("open_files") or [])
    apps = inventory["apps"]
    assessments = {}
    by_value: dict[str, set] = {}
    for section, rows in sections.items():
        rows = rows or []
        counts = {v: 0 for v in VERDICTS}
        reasons: dict[str, dict[str, int]] = {v: {} for v in VERDICTS}
        places: dict[str, int] = {}
        believable, uncertain = [], []
        masked = 0
        for row in rows:
            result = assess(section, row, owners, capture, boot)
            verdict = result["verdict"]
            row["_verdict"] = verdict          # read by the report's tables and filter; not written to any CSV
            row["_why"] = why_of(result)
            if result["masked"]:
                row["_masked"] = "1"
                masked += 1
            counts[verdict] += 1
            places[result["place"]["plain"]] = places.get(result["place"]["plain"], 0) + 1
            for effect, why in result["signs"]:
                if (verdict == UNLIKELY and effect == AGAINST) or (verdict == BELIEVABLE and effect == FOR) \
                        or (verdict == UNCERTAIN and effect != FOR):
                    general = re.sub(r"\([^)]*\)", "(...)", why)
                    reasons[verdict][general] = reasons[verdict].get(general, 0) + 1
            package = inventory["pid_to_package"].get(result["place"].get("pid") or "") or result["place"].get("package")
            if package:
                if package not in apps:
                    label, category = app_label(package)
                    apps[package] = {"package": package, "label": label, "category": category, "uid": None,
                                     "processes": [], "first_start": None, "last_start": None, "resident_pages": 0,
                                     "sockets": 0, "open_files": 0, "databases": {}, "findings": {},
                                     "believable": {}, "not_running": True}
                apps[package]["findings"][section] = apps[package]["findings"].get(section, 0) + 1
                if verdict == BELIEVABLE:
                    apps[package]["believable"][section] = apps[package]["believable"].get(section, 0) + 1
            value = value_of(section, row)
            entry = {"row": row, "value": value, "verdict": verdict, "signs": result["signs"],
                     "place": result["place"], "package": package}
            if verdict == BELIEVABLE:
                believable.append(entry)
            elif verdict == UNCERTAIN:
                uncertain.append(entry)
            if value and verdict != UNLIKELY and len(value) >= 4:
                by_value.setdefault(value.strip().lower(), set()).add(section)
        assessments[section] = {"total": len(rows), "counts": counts, "reasons": reasons, "places": places,
                                "believable": believable, "uncertain": uncertain, "masked": masked}
    corroborated = sorted(((value, sorted(found)) for value, found in by_value.items() if len(found) >= 2),
                          key=lambda item: (-len(item[1]), item[0]))
    from . import process_indicators

    process_checks = process_indicators.check(ram.get("processes") or [])
    return {"assessments": assessments, "apps": apps, "uptime": uptime_lower_bound(ram.get("processes") or []),
            "process_checks": process_checks,
            "summary": ram.get("summary") or {}, "processes": len(ram.get("processes") or []),
            "corroborated": corroborated, "known": known_results or [], "capture": capture_started, "capture_basis": capture_basis,
            "has_ram_map": bool(ram.get("processes")), "not_captured": not_captured}


def _explained(pages: dict, not_captured: int | None) -> int:
    """Pages the kernel's records explain, less any LEMON filled in place of memory.

    The survey counts filler pages and the RAM map explains pages, but neither says which filler page the
    kernel explained, so every filler page is taken off: the figure is then a lower bound, never an
    overstatement."""
    return max(0, (pages.get("explained_frames") or 0) - (not_captured or 0))


def _name(app: dict) -> str:
    return app["label"] if app["label"] == app["package"] else f"{app['label']} ({app['package']})"


def _top(counter: dict, limit: int = 3) -> list[tuple[str, int]]:
    return sorted(counter.items(), key=lambda item: (-item[1], item[0]))[:limit]


def process_label(hit: dict) -> str:
    """A process as a finding or panel names it: its name."""
    return hit.get("name") or "an unnamed process"


def _process_finding(checks: dict) -> dict:
    from .process_indicators import RULES

    indicators = [h for h in checks["rows"] if h["kind"] == "indicator"]
    labels = [h for h in checks["rows"] if h["kind"] == "label"]
    by_rule: dict[str, int] = {}
    for hit in indicators:
        by_rule[hit["rule"]] = by_rule.get(hit["rule"], 0) + 1
    wording = {r["key"]: r["wording"] for r in RULES}
    if indicators:
        text = (f"{len(indicators):,} process findings matched the rules for root or credential indicators: "
                + "; ".join(f"{n:,} for {key.replace('_', ' ')}" for key, n in sorted(by_rule.items())) + ".")
        shown = []
        for hit in indicators[:3]:
            shown.append(f"{process_label(hit)}: {wording[hit['rule']].rstrip('.').lower()}")
        text += " For example, " + "; ".join(shown) + "."
    else:
        text = "No process matched the rules for root or credential indicators."
    if labels:
        text += (f" {len(labels):,} further matches belong to known root tools such as Magisk or su; they are "
                 "labelled, not counted as indicators.")
    if checks.get("columns_missing"):
        text += (" The RAM map was made before the tool read effective user IDs and capabilities, so only the "
                 "parent rules were checked.")
    text += (" This is an indicator to look into, not proof of compromise. A rooted test phone is expected to "
             "trigger some of these rules.")
    return {"title": "Processes with root or credential indicators", "text": text,
            "basis": "processes.csv user IDs, credentials, capabilities and parents", "strength": STRENGTH_SIGNS,
            "not_shown": "That the phone was compromised."}


KERNEL_TEXT_TITLE = "Kernel code (clean comparison)"
KERNEL_TEXT_CAVEAT = ("The kernel code comparison checks the kernel's code in the capture word by word against a clean "
                      "copy of the same build. A possible inline hook is a shape, not proof that anything hooked the "
                      "kernel, and unknown is expected wherever the records of a mechanism the kernel applies to its "
                      "own code (alternatives, jump labels, dynamic SCS, ftrace, kprobes and hypervisor relocations) "
                      "cannot be read from the capture, or an alternative callback is not modelled.")


def kernel_text_line(checks: dict) -> tuple[str, str]:
    """The kernel_text result and its caveat; the caveat is empty when no clean kernel was compared."""
    section = checks.get("kernel_text")
    if not isinstance(section, dict):
        return f"{KERNEL_TEXT_TITLE}: not compared (no clean kernel was given)", ""
    summary = section.get("summary") or f"unknown ({section.get('reason') or 'not recorded'})"
    return f"{KERNEL_TEXT_TITLE}: {summary}", KERNEL_TEXT_CAVEAT


PAC_REMOVED_CAVEAT = ("Pointer authentication removed is a shape: a NOP where the clean kernel has a PAC or AUT "
                      "instruction. The kernel's own records do not explain it, and it weakens pointer "
                      "authentication there; the words stay not explained. The tool does not decide who made the "
                      "change or why.")


def kernel_pac_line(checks: dict) -> str:
    """The pointer authentication removed count by function, or "" when the comparison found none."""
    section = checks.get("kernel_text")
    pac = section.get("pointer_authentication_removed") if isinstance(section, dict) else None
    if not isinstance(pac, dict) or not pac.get("words"):
        return ""
    by_function = pac.get("by_function") if isinstance(pac.get("by_function"), dict) else {}
    shown = ", ".join(f"{name} ({count})" for name, count in by_function.items())
    words = pac["words"]
    functions = pac.get("functions", len(by_function))
    return (f"Pointer authentication removed: {words} word{'s' if words != 1 else ''} in {functions} "
            f"function{'s' if functions != 1 else ''}" + (f": {shown}" if shown else ""))


def _kernel_finding(checks: dict) -> dict:
    syscall = checks.get("syscall_table") or {}
    selinux = checks.get("selinux") or {}
    table = syscall.get("summary") or f"unknown ({syscall.get('reason') or 'not recorded'})"
    mode = selinux.get("result") or f"unknown ({selinux.get('reason') or 'not recorded'})"
    hidden = (checks.get("hidden_processes") or {}).get("summary") or "unknown (not recorded)"
    modules = (checks.get("module_checks") or {}).get("summary") or "unknown (not recorded)"
    permissive = (checks.get("permissive_domains") or {}).get("summary") or "unknown (not recorded)"
    vectors = (checks.get("exception_vectors") or {}).get("summary") or "unknown (not recorded)"
    hook_tables = (checks.get("hook_tables") or {}).get("summary") or "unknown (not recorded)"
    code, code_caveat = kernel_text_line(checks)
    pac_line = kernel_pac_line(checks)
    if pac_line:
        code_caveat = f"{pac_line}. {PAC_REMOVED_CAVEAT} {code_caveat}"
    text = (f"System call table: {table}. SELinux: {mode}. Hidden processes: {hidden}. Modules: {modules}. "
            f"Permissive SELinux domains: {permissive}. Exception vectors: {vectors}. Kernel hook tables: {hook_tables}. {code}. A permissive domain is a part of the policy whose "
            "rules are logged but not enforced; root tools such as Magisk and KernelSU add their own. "
            "The system call table lists where the kernel jumps "
            "for each request an app makes; an entry pointing outside the kernel's own code is something to look "
            "into. SELinux is the kernel's access control, and a phone running it in permissive mode is not "
            "enforcing its rules. The hidden process check compares the kernel's table of process numbers with "
            "its list of tasks; a process in only one of them is not explained. The module checks look for "
            "module memory with no module and, when a baseline from the same build is given, for modules it does "
            "not list. The exception vector check reads where each processor's exception vectors were recorded to be and the addresses the kernel's entry trampoline loads; anything that is not one of the kernel's own vector tables is not explained. The register itself is not in a capture. "
            "The hook table check reads the security module hook lists, the operations behind the /proc root, the "
            "netfilter hooks and the registered kprobes; a hook that leads outside the kernel's own code or a "
            "listed module, or a table that does not match how the kernel builds it, is not explained. A hook that "
            "lands part-way into a kernel function is a weaker flag. A kprobe is not an indicator by itself; "
            "tracing uses them. "
            + (code_caveat + " " if code_caveat else "") + "This is an indicator to investigate, not proof of compromise. The capture was "
            "taken through the captured system's own kernel; a rootkit could have hidden from it.")
    return {"title": "Kernel integrity checks", "text": text,
            "basis": "kernel-checks.json (system call table, SELinux state, process table, modules, exception vectors, hook tables and, with a clean kernel, kernel code read from the capture)",
            "strength": STRENGTH_SIGNS,
            "not_shown": "That the phone is clean or that it was compromised. The capture went through the "
                         "captured system's own kernel, which a rootkit could have hidden from."}


def findings(result: dict) -> list[dict]:
    """Numbered findings in plain words. Each has a title, text, basis, strength and what it does not show."""
    out = []
    summary = result.get("summary") or {}
    pages = summary.get("pages") or {}
    apps = [a for a in result["apps"].values() if not a.get("not_running")]

    if pages.get("frames"):
        frames = pages["frames"]
        not_captured = result.get("not_captured") or 0
        explained = _explained(pages, not_captured)
        partly = pages.get("partly_explained_frames") or 0
        filler = (f" {not_captured:,} pages hold LEMON's filler in place of memory it did not read (survey), so they "
                  "are not counted as explained." if not_captured else "")
        out.append({
            "title": "How much of the memory is explained",
            "text": f"The kernel's own records say what {explained / frames:.1%} of the {frames:,} pages of memory "
                    f"({frames * 4096 / 2 ** 30:.1f} GiB) were used for, and give a kind but not a purpose for "
                    f"another {partly / frames:.1%}.{filler} Every finding below is placed against this map.",
            "basis": "ram-map.json (page records)", "strength": STRENGTH_KERNEL,
            "not_shown": "The map is of the moment of capture. It has not been checked against another tool."})
        gaps = [c for c in summary.get("counters") or [] if isinstance(c.get("difference"), int)
                and c.get("difference") < -10000]
        if gaps:
            bits = [f"{c['what']} ({-c['difference'] * 4096 / 2 ** 20:,.0f} MiB the kernel counts but the map does "
                    "not place)" for c in gaps]
            out.append({
                "title": "Memory the tool cannot look inside yet",
                "text": "The kernel's counters show memory that this run did not account for: " + "; ".join(bits)
                        + ". Anything held only there, for example app data swapped out to compressed memory, is "
                          "missed by every finder, so an absent value is not proof it was never on the phone.",
                "basis": "ram-map.json (kernel counters against page records)", "strength": STRENGTH_KERNEL,
                "not_shown": "What is in that memory."})

    if result.get("uptime"):
        out.append({
            "title": "How long the phone had been on",
            "text": f"The newest process had started {duration(result['uptime'])} after the phone booted, so the "
                    f"phone had been on for at least {duration(result['uptime'])} when it was captured.",
            "basis": "processes.csv (start time of each process, since boot)", "strength": STRENGTH_KERNEL,
            "not_shown": "The boot time on the clock; this is a lower bound only."})

    checks = result.get("process_checks")
    if checks is not None and result.get("processes"):
        out.append(_process_finding(checks))

    kernel = (result.get("summary") or {}).get("kernel_checks")
    if isinstance(kernel, dict):
        out.append(_kernel_finding(kernel))

    if apps:
        running = sorted(apps, key=lambda a: -a["resident_pages"])
        count_proc = sum(len(a["processes"]) for a in apps)
        top = "; ".join(f"{_name(a)}: {a['resident_pages'] * 4096 / 2 ** 20:,.0f} MiB" for a in running[:6])
        categories = {}
        for app in apps:
            if app["category"] and app["category"] not in ("system",):
                categories.setdefault(app["category"], []).append(app)
        cat_text = "; ".join(f"{cat}: " + ", ".join(a["label"] for a in items)
                             for cat, items in sorted(categories.items()))
        out.append({
            "title": "Which apps were in memory",
            "text": f"{len(apps):,} apps had {count_proc:,} processes running. The ones holding the most memory: "
                    f"{top}." + (f" By kind: {cat_text}." if cat_text else ""),
            "basis": "processes.csv, grouped by app user ID", "strength": STRENGTH_KERNEL,
            "not_shown": "That someone used these apps: Android keeps many apps running in the background."})
        uptime = result.get("uptime") or 0
        recent = sorted((a for a in apps if a["last_start"] is not None and a["last_start"] > 600),
                        key=lambda a: -a["last_start"])[:5]
        if recent:
            bits = [f"{_name(a)} (at least {duration(uptime - a['last_start'])} before the capture)"
                    for a in recent]
            out.append({
                "title": "Apps started most recently",
                "text": "The app processes started last, more than ten minutes after the phone booted: " + "; ".join(bits) + ".",
                "basis": "processes.csv (start times)", "strength": STRENGTH_KERNEL,
                "not_shown": "That a person opened them: Android also starts apps for notifications, updates and "
                             "background jobs. The times are counted back from the newest process, so they are "
                             "lower bounds."})
        with_db = [a for a in apps if any(database_meaning(p) for p in a["databases"].values())]
        if with_db:
            bits = []
            for app in sorted(with_db, key=lambda a: a["label"]):
                meant = sorted({database_meaning(p) for p in app["databases"].values() if database_meaning(p)})
                files = sorted(b for b, p in app["databases"].items() if database_meaning(p))
                bits.append(f"{_name(app)} had {', '.join(files)} open (" + "; ".join(meant) + ")")
            out.append({
                "title": "Personal-data databases open",
                "text": "These apps were holding databases whose purpose is known: " + ". ".join(bits) + ".",
                "basis": "open-files.csv (each process's open files)", "strength": STRENGTH_KERNEL,
                "not_shown": "What the databases contain, or that anyone read them; an app keeps its database open "
                             "while it runs."})

    for section, data in result["assessments"].items():
        if not data["total"]:
            continue
        title = SECTION_TITLES.get(section, section)
        counts = data["counts"]
        text = (f"Of {data['total']:,} {title} candidates: {counts[BELIEVABLE]:,} believable, "
                f"{counts[UNCERTAIN]:,} uncertain, {counts[UNLIKELY]:,} unlikely.")
        why_unlikely = _top(data["reasons"][UNLIKELY], 2)
        if why_unlikely:
            text += " Most of the unlikely ones: " + "; ".join(f"{why} ({n:,})" for why, n in why_unlikely) + "."
        if counts[BELIEVABLE]:
            where = {}
            for entry in data["believable"]:
                app = result["apps"].get(entry["package"]) if entry["package"] else None
                label = _name(app) if app else entry["place"]["plain"]
                where[label] = where.get(label, 0) + 1
            text += " The believable ones sit in: " + "; ".join(f"{k} ({v:,})" for k, v in _top(where, 4)) + "."
            values = list(dict.fromkeys(e["value"] for e in data["believable"] if e["value"]))[:3]
            if values:
                text += " For example: " + "; ".join(values[:3]) + "."
        elif section == "sms":
            text += (" No candidate passed every check, so this run has no believable SMS. A real message can "
                     "still be in memory the finder does not read, or in a form it does not recognise.")
        if data.get("masked"):
            text += (f" {data['masked']:,} of them are placeholders such as <redacted> or **** that Android or an app "
                     "wrote instead of the value: they show that a login, password or token field was handled, "
                     "not what it held.")
        out.append({"title": f"How believable the {title} candidates are", "text": text,
                    "basis": f"{section}_candidates.csv with the RAM map's page owners", "strength": STRENGTH_SIGNS,
                    "not_shown": "Proof either way. " + ASSESSMENT_NOTE})

    held = [a for a in result["apps"].values() if a["believable"]]
    if held:
        bits = []
        for app in sorted(held, key=lambda a: -sum(a["believable"].values()))[:6]:
            kinds = ", ".join(f"{SECTION_TITLES.get(s, s)} {n:,}" for s, n in sorted(app["believable"].items()))
            bits.append(f"{_name(app)}: {kinds}")
        out.append({
            "title": "Which apps hold the believable findings",
            "text": "Believable candidates by the app whose memory or files hold them: " + "; ".join(bits) + ".",
            "basis": "page-runs.csv (page owners) and processes.csv", "strength": STRENGTH_SIGNS,
            "not_shown": "Which app wrote the bytes: a copy can sit in the keyboard, the notification shade or "
                         "the system interface."})

    if result["corroborated"]:
        examples = result["corroborated"][:5]
        text = (f"{len(result['corroborated']):,} values were found by two or more finders, which makes a chance "
                "match less likely")
        text += ": " + "; ".join(f"{v} ({', '.join(SECTION_TITLES.get(s, s) for s in found)})"
                                 for v, found in examples)
        out.append({"title": "Values found by more than one finder", "text": text + ".",
                    "basis": "every finder's candidates that are not unlikely, compared by value",
                    "strength": STRENGTH_SIGNS,
                    "not_shown": "That the finders saw independent copies: two finders can read the same bytes."})

    if result["known"]:
        found = [r for r in result["known"] if r.get("result") == "found"]
        out.append({
            "title": "Known test values",
            "text": f"{len(found):,} of the {len(result['known']):,} known test values entered for this report were found in "
                    "the candidates." + ("" if len(found) == len(result["known"]) else
                                         " A value not found may be in memory the finders do not read."),
            "basis": "the known values entered for this report", "strength": STRENGTH_INPUT,
            "not_shown": "When the values were stored, or that the tool would find unplanted values as well."})

    consistency = summary.get("consistency") or {}
    if consistency:
        moved = consistency.get("replaced_region_tree_nodes_missing") or 0
        rejected = consistency.get("regions_rejected") or 0
        free_mapped = pages.get("free_but_mapped") or 0
        agree = consistency.get("processes_where_tree_and_object_cache_agree")
        total = consistency.get("processes_with_memory")
        out.append({
            "title": "Signs that memory changed during the capture",
            "text": f"The phone kept running while it was copied: {free_mapped:,} free pages were still mapped by a "
                    f"process, {rejected:,} memory regions failed their checks and {moved:,} region records had been "
                    "replaced without a readable successor"
                    + (f"; for {agree:,} of {total:,} processes the two records of their memory agree"
                       if total and consistency.get("region_objects_indexed") != 0 else "")
                    + ". This is expected of a live capture, and it is why a few values can sit in pages whose "
                      "owner had already changed.",
            "basis": "ram-map.json (consistency checks)", "strength": STRENGTH_KERNEL,
            "not_shown": "Which values were affected."})
    if not result.get("has_ram_map"):
        out.append({"title": "No RAM map in this run",
                    "text": "This run has no completed RAM map, so the tool cannot say which app or file holds each "
                            "candidate, which apps were running or how long the phone had been on. The candidates "
                            "are assessed on their own content only. Process the capture again with the kernel "
                            "profile inputs to get these.",
                    "basis": "the run's record", "strength": STRENGTH_COUNT, "not_shown": ""})
    for number, item in enumerate(out, 1):
        item["number"] = number
    return out


def facts(result: dict) -> list[tuple[str, str]]:
    """The run's headline figures as (label, value) pairs, for the report's cards and the explain command."""
    out = []
    if result.get("capture"):
        label = "Capture started (UTC)" if result.get("capture_basis", "capture") == "capture" else \
            "Processing started (UTC; capture time not recorded)"
        out.append((label, str(result["capture"]).replace("T", " ").replace("Z", "")))
    if result.get("uptime"):
        out.append(("Phone on for at least", duration(result["uptime"])))
    apps = [a for a in result["apps"].values() if not a.get("not_running")]
    if result.get("has_ram_map"):
        out.append(("Apps in memory", f"{len(apps):,}"))
        out.append(("Processes", f"{result.get('processes') or 0:,}"))
    pages = (result.get("summary") or {}).get("pages") or {}
    if pages.get("frames"):
        out.append(("Memory explained", f"{_explained(pages, result.get('not_captured')) / pages['frames']:.1%} of "
                                        f"{pages['frames'] * 4096 / 2 ** 30:.1f} GiB"))
        gaps = sum(-c["difference"] for c in (result.get("summary") or {}).get("counters") or []
                   if isinstance(c.get("difference"), int) and c["difference"] < -10000)
        if gaps:
            out.append(("Not looked inside yet", f"{gaps * 4096 / 2 ** 20:,.0f} MiB"))
    if result.get("not_captured"):
        out.append(("Not captured (LEMON filler)", f"{result['not_captured']:,} pages"))
    totals = {v: 0 for v in VERDICTS}
    for data in result["assessments"].values():
        for verdict in VERDICTS:
            totals[verdict] += data["counts"][verdict]
    if any(totals.values()):
        out.append(("Believable candidates", f"{totals[BELIEVABLE]:,}"))
        out.append(("Uncertain candidates", f"{totals[UNCERTAIN]:,}"))
        out.append(("Unlikely candidates", f"{totals[UNLIKELY]:,}"))
    return out


def to_json(result: dict) -> dict:
    """The analysis as plain data for explained.json (values included; as sensitive as run-report.html)."""
    def entry(e):
        return {"value": e["value"], "verdict": e["verdict"], "place": e["place"]["plain"],
                "app": e["package"], "address": e["row"].get("address_hex") or e["row"].get("address"),
                "signs": [{"effect": eff, "why": why} for eff, why in e["signs"]]}
    return {
        "note": ASSESSMENT_NOTE,
        "assessments": {s: {"total": d["total"], "counts": d["counts"], "places": d["places"],
                            "reasons": d["reasons"], "believable": [entry(e) for e in d["believable"]],
                            "uncertain": [entry(e) for e in d["uncertain"][:200]],
                            "masked_placeholders": d.get("masked", 0)}
                        for s, d in result["assessments"].items()},
        "apps": [{k: v for k, v in a.items()} for a in sorted(result["apps"].values(), key=lambda a: a["package"])],
        "uptime_at_least_seconds": result.get("uptime"),
        "facts": [{"label": k, "value": v} for k, v in facts(result)],
        "corroborated": [{"value": v, "sections": s} for v, s in result["corroborated"]],
        "findings": findings(result),
    }
