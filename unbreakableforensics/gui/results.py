"""Short summaries of what each step wrote, for the results view.

The window never loads an image or a whole table: tables are cut to their
first rows, and every value read from an output file is shown as plain,
escaped text (control characters become ``\\xNN``; nothing is rendered as markup
and no link is followed). Labels follow the backend's own field names.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .. import hostguard
from . import core, hexpanel
from .. import jsonfile

TABLE_ROWS = 200
CELL_LIMIT = 300

SMS_COLUMNS = [
    ("address_hex", "Address"),
    ("form", "Form"),
    ("sender", "Originating address (TP-OA)"),
    ("timestamp", "Service-centre time stamp"),
    ("smsc", "Service centre"),
    ("smsc_basis", "Service centre basis"),
    ("alphabet", "Alphabet"),
    ("text", "Decoded text"),
]
SMS_STATUS = "candidate (structural checks passed)"
# All finders shown in the unified Findings tab; each writes <key>_candidates.csv.
FINDING_NAMES = {"sms": "SMS", "wifi": "Wi-Fi", "bluetooth": "Bluetooth", "cell": "Cell towers",
                 "keyboard": "Keyboard and login", "location": "Location", "search": "Search",
                 "camera": "Camera and image", "appdb": "App database", "messaging": "Messaging", "email": "Email",
                 "java": "Java objects"}
FINDING_HIDDEN = {"file_offset", "range_index"}  # kept in the file; left out to save width
FINDING_STATUS = "candidate (not proof of an event)"
PROCESS_COLUMNS = ["pid", "ppid", "name", "uid", "state", "threads", "resident_pages", "only_this_process", "open_files"]


def plain(value, limit: int = CELL_LIMIT) -> str:
    """Show any recovered value as printable text, escaping everything else."""
    text = "" if value is None else str(value)
    out = []
    for char in text:
        if char.isprintable() and char not in "\u2028\u2029":
            out.append(char)
        elif char in "\t":
            out.append(" ")
        else:
            code = ord(char)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}")
    shown = "".join(out)
    return shown if len(shown) <= limit else shown[: limit - 3] + "..."


def _json(path: Path) -> dict | None:
    try:
        return jsonfile.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def read_rows(path: Path, columns: list[str], limit: int = TABLE_ROWS) -> tuple[list[list[str]], int]:
    """The first ``limit`` rows of a CSV file (only the named columns), and how many rows it has."""
    rows, total, _hidden, _clipboard = read_rows_counted(path, columns, None, limit)
    return rows, total


def read_rows_counted(path: Path, columns: list[str], words, limit: int = TABLE_ROWS, targets: list | None = None):
    """(first rows, rows shown in all, rows a pattern hid, clipboard rows hidden). With ``words`` not None
    (an emulator capture), every clipboard row and rows that look like data from the PC (hostguard.py) are
    left out and only counted; None hides nothing. With ``targets`` a list, each shown row's place in the
    image (hexpanel.target_of, or None) is appended to it, in step with the rows."""
    rows: list[list[str]] = []
    total = hidden = clipboard = 0
    try:
        with open(path, newline="", encoding="utf-8", errors="replace") as handle:
            for row in csv.DictReader(handle):
                reason = hostguard.hide_reason({k: v for k, v in row.items() if k}, words) if words is not None else ""
                if reason == hostguard.CLIPBOARD:
                    clipboard += 1
                    continue
                if reason:
                    hidden += 1
                    continue
                total += 1
                if len(rows) < limit:
                    rows.append([plain(row.get(name, "")) for name in columns])
                    if targets is not None:
                        targets.append(hexpanel.target_of(row))
    except (OSError, csv.Error):
        return [], 0, 0, 0
    return rows, total, hidden, clipboard


def guard_of(plan: core.Plan) -> dict:
    """Whether the plan's capture is an emulator's (hostguard.capture_kind): the box in the window, the adb
    serial, or the capture's own records."""
    device = getattr(plan, "device", None)
    serial = str(device.get("serial") or "") if isinstance(device, dict) else ""
    by_choice = bool(getattr(getattr(plan, "choices", None), "emulator", False))
    marked = by_choice or serial.startswith("emulator-")
    reason = ("marked as an emulator capture in the window" if by_choice
              else "the adb serial recorded for the capture names an emulator")
    run_dir = getattr(plan, "run_dir", None)
    if run_dir is None:
        return {"kind": hostguard.EMULATOR if marked else hostguard.UNKNOWN,
                "basis": reason if marked else "no run folder", "guarded": marked}
    return hostguard.capture_kind(run_dir, marked=marked, mark_reason=reason)


def _guarded_rows(path: Path, columns: list[str], plan: core.Plan,
                  targets: list | None = None) -> tuple[list[list[str]], int, int, int]:
    words = hostguard.extra_words() if guard_of(plan)["guarded"] else None
    return read_rows_counted(path, columns, words, targets=targets)


def step_lines(step: core.Step) -> list[str]:
    """What a finished step reported, mostly in counts, from the files it wrote."""
    lines: list[str] = []
    if step.status not in core.GOOD_STEP:
        return [plain(step.detail)] if step.detail else []
    out = step.out
    if step.key == "info" and out and out.exists():
        for line in out.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith(("Size:", "Format:", "Ranges:", "SHA-256:", "MD5:", "warning:", "Sidecar")):
                lines.append(plain(line))
    elif step.key == "quality" and out:
        data = _json(out)
        if data:
            lines.append(plain(data.get("verdict", "")))
            lines.append(f"pages examined: {data.get('pages_examined')}, flags: {plain(json.dumps(data.get('flag_counts', {})))}")
    elif step.key == "survey" and out:
        data = _json(out / "survey.json")
        if data:
            pages = data.get("pages", {})
            lines.append(f"{pages.get('pages', 0):,} pages described")
            for name, count in sorted((pages.get("classes") or {}).items(), key=lambda item: -item[1]):
                lines.append(f"  {plain(name)}: {count:,} pages")
            sms = data.get("sms") or {}
            if sms:
                lines.append(f"SMS-DELIVER candidates (counted in the survey): {sms.get('total', 0):,}")
            hits = sum(entry.get("hits", 0) for entry in data.get("patterns") or [])
            lines.append(f"pattern hits (counted in the survey): {hits:,}")
    elif step.key == "sms" and out:
        data = _json(out / "sms_candidates.json")
        if data:
            lines.append(f"SMS-DELIVER candidates: {data.get('candidates', 0):,} ({SMS_STATUS})")
            for form, count in sorted((data.get("by_form") or {}).items()):
                lines.append(f"  {plain(form)}: {count:,}")
    elif step.key == "wifi" and out:
        data = _json(out / "wifi_candidates.json")
        if data:
            lines.append(f"Wi-Fi candidates: {data.get('candidates', 0):,} for {len(data.get('networks') or []):,} "
                         "network name(s) (candidates, not proof of a connection)")
            for kind, count in (data.get("by_kind") or {}).items():
                lines.append(f"  {plain(kind)}: {count:,}")
    elif step.key == "scan" and out:
        data = _json(out / "report.json")
        if data:
            summary = data.get("summary") or {}
            lines.append(f"hits: {summary.get('total_hits', 0):,} (the values are in report.md and hits.csv)")
            for name, entry in sorted((summary.get("patterns") or {}).items()):
                lines.append(f"  {plain(name)}: {entry.get('hits', 0):,} hits, {entry.get('unique_values', 0):,} unique")
    elif step.key == "profile" and out:
        data = _json(out / "profile.json")
        if data:
            lines.append(f"kernel release: {plain(data.get('kernel_release', 'unknown'))}")
            checks = (data.get("kernel") or {}).get("checks") or []
            passed = sum(1 for check in checks if check.get("passed"))
            lines.append(f"profile checks passed: {passed} of {len(checks)}")
    elif step.key == "ram-map" and out:
        data = _json(out / "ram-map.json")
        if data:
            pages = data.get("pages") or {}
            lines.append(f"{pages.get('frames', 0):,} pages: {pages.get('explained_frames', 0):,} explained, "
                         f"{pages.get('partly_explained_frames', 0):,} partly explained, "
                         f"{pages.get('not_explained_frames', 0):,} not explained")
            lines.append(f"processes: {len(data.get('processes') or []):,}")
    if step.warnings:
        lines += [f"warning: {plain(text)}" for text in step.warnings[:20]]
    return lines


def reports(plan: core.Plan) -> list[tuple[str, Path]]:
    """Reports the steps wrote, for the Open report buttons (only files that exist)."""
    found = []
    wanted = [("report", "run-report.html", "Run report (HTML)"),
              ("survey", "report.html", "Survey report (HTML)"), ("survey", "survey.md", "Survey summary"),
              ("scan", "report.md", "Pattern search report"), ("profile", "profile.md", "Kernel profile report"),
              ("ram-map", "ram-map.md", "RAM map report")]
    keys = {step.key: step for step in plan.steps}
    for key, name, label in wanted:
        step = keys.get(key)
        if step and step.out and step.status in core.GOOD_STEP and (step.out / name).is_file():
            found.append((label, step.out / name))
    return found


def sms_table(plan: core.Plan):
    keys = {step.key: step for step in plan.steps}
    step = keys.get("sms")
    if not step or step.status not in core.GOOD_STEP or not step.out:
        return None
    targets: list = []
    rows, total, hidden, clipboard = _guarded_rows(step.out / "sms_candidates.csv", [name for name, _ in SMS_COLUMNS],
                                                   plan, targets)
    data = _json(step.out / "sms_candidates.json") or {}
    return {"columns": [label for _, label in SMS_COLUMNS] + ["Status"],
            "rows": [row + [SMS_STATUS] for row in rows], "total": total, "hidden": hidden,
            "clipboard_hidden": clipboard, "targets": targets, "source": "sms_candidates.csv",
            "limitations": [plain(text, 600) for text in data.get("limitations") or []]}


def _finding_file(plan: core.Plan, key: str) -> Path | None:
    """The finished step's candidate CSV for one finder, or None."""
    for step in plan.steps:
        if step.key == key and key in FINDING_NAMES and step.status in core.GOOD_STEP and step.out:
            path = step.out / f"{key}_candidates.csv"
            return path if path.is_file() else None
    return None


def finding_choices(plan: core.Plan) -> list[tuple[str, str]]:
    """(step key, name) for each finder with a table to show."""
    return [(key, name) for key, name in FINDING_NAMES.items() if _finding_file(plan, key)]


def finding_table(plan: core.Plan, key: str):
    path = _finding_file(plan, key)
    if path is None:
        return None
    try:
        with open(path, newline="", encoding="utf-8", errors="replace") as handle:
            header = next(csv.reader(handle), [])
    except (OSError, csv.Error):
        return None
    columns = [name for name in header if name not in FINDING_HIDDEN]
    targets: list = []
    rows, total, hidden, clipboard = _guarded_rows(path, columns, plan, targets)
    data = _json(path.with_suffix(".json")) or {}
    return {"columns": [plain(name, 60) for name in columns] + ["Status"],
            "rows": [row + [FINDING_STATUS] for row in rows], "total": total, "hidden": hidden,
            "clipboard_hidden": clipboard, "targets": targets, "source": path.name,
            "limitations": [plain(text, 600) for text in data.get("limitations") or []]}


def process_table(plan: core.Plan):
    keys = {step.key: step for step in plan.steps}
    step = keys.get("ram-map")
    if not step or step.status not in core.GOOD_STEP or not step.out:
        return None
    rows, total = read_rows(step.out / "processes.csv", PROCESS_COLUMNS)
    return {"columns": PROCESS_COLUMNS, "rows": rows, "total": total}


def read_first(plan: core.Plan) -> list[str] | None:
    """The RAM map's "read this first" sentences (run_status.py), or None when the run has no finished RAM map or
    one written before the record existed."""
    step = next((step for step in plan.steps if step.key == "ram-map"), None)
    if not step or not step.out or step.status not in core.GOOD_STEP:
        return None
    status = (_json(step.out / "ram-map.json") or {}).get("run_status")
    if not isinstance(status, dict) or not isinstance(status.get("warnings"), list):
        return None
    return [plain(str(warning), 400) for warning in status["warnings"]]


def run_summary(plan: core.Plan, state: str) -> list[str]:
    lines = [f"Run: {state}", f"Folder: {plan.run_dir}"]
    stages = core.stage_line(plan)
    if stages:
        lines.append(stages)
    first = read_first(plan)
    if first is not None:
        from ..run_status import CLEAR

        lines.append("Read this first:")
        lines += [f"  - {warning}" for warning in first] or [f"  {CLEAR}"]
    if plan.route == "case":
        lines.append("Processing of an earlier capture; the capture folder and its records were not changed.")
    if plan.choices.lenient:
        lines.append("Read in lenient mode by your choice (recorded in the run record).")
    if plan.choices.partial:
        lines.append("This analysis is of an incomplete capture, by your choice.")
    guard = guard_of(plan)
    if guard["guarded"]:
        lines.append(hostguard.NOTICE)
        lines.append(f"Treated as an emulator capture because: {guard['basis']}.")
    for step in plan.steps:
        line = f"{step.title}: {step.status}"
        if step.detail:
            line += f" - {plain(step.detail, 400)}"
        lines.append(line)
    return lines
