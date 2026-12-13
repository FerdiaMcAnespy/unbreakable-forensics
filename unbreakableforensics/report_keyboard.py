"""The run report's keyboard and login section.

Reads only what the run already wrote: the keyboard step's
``keyboard_candidates.csv`` and ``keyboard_candidates.json``. It never opens
the image.

Login values (passwords, PINs, tokens and user names) and clipboard text are
shown in full: there is one full report, kept on the examiner's PC.
"""

from __future__ import annotations

import csv
import html
from pathlib import Path

from .explain import is_masked
from .keyboard import KINDS, LABEL_FOR_KIND

STATE_NOT_SELECTED = "not selected"
STATE_ZERO = "completed, zero candidates"
STATE_FOUND = "completed, candidates found"
STATE_FAILED = "failed"
STATE_INCOMPLETE = "cancelled or incomplete"
STATE_UNREADABLE = "output missing or unreadable"
GOOD = ("completed", "completed with warnings")
MAX_OCCURRENCES = 500  # per kind on the page; every occurrence stays in keyboard_candidates.csv

KEYBOARD_LIMITATION = (
    "A keyboard or login candidate is text in a layout the tool recognises. It does not prove what was typed, "
    "when, or that a login or screen lock was ever used."
)


def _local(run_dir: Path, target) -> Path | None:
    # The run report's own rule: the recorded folder's name inside this run folder, so a relative
    # or moved run folder still finds its step output.
    from .runreport import _local as local

    return local(run_dir, target) if isinstance(target, str) else None


def _read_json(path: Path):
    try:
        return __import__("json").loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def read_keyboard(run_dir: Path, record: dict) -> dict:
    """The keyboard step's rows and summary, with a plain state, as read_sms does for SMS."""
    steps = {s.get("key"): s for s in record.get("steps") or []}
    step = steps.get("keyboard")
    result = {"state": STATE_NOT_SELECTED, "rows": [], "folder": None, "summary": None, "note": "",
              "csv_sha256": None, "step_status": None}
    if step is None:
        return result
    status = step.get("status") or ""
    result["step_status"] = status
    folder = _local(run_dir, step.get("out"))
    result["folder"] = folder
    if status == "failed":
        result.update(state=STATE_FAILED, note=step.get("detail") or "")
        return result
    if status not in GOOD:
        result.update(state=STATE_INCOMPLETE, note=f"step status: {status}. {step.get('detail') or ''}".strip())
        return result
    csv_path = folder / "keyboard_candidates.csv" if folder else None
    summary = _read_json(folder / "keyboard_candidates.json") if folder else None
    if csv_path is None or not csv_path.is_file() or not isinstance(summary, dict):
        result.update(state=STATE_UNREADABLE)
        return result
    try:
        with open(csv_path, encoding="utf-8", newline="") as handle:
            rows = [dict(row) for row in csv.DictReader(handle)]
    except OSError:
        result.update(state=STATE_UNREADABLE)
        return result
    result["rows"] = rows
    result["summary"] = summary
    result["state"] = STATE_FOUND if rows else STATE_ZERO
    try:
        from .integrity import hash_file
        result["csv_sha256"] = hash_file(csv_path, ("sha256",))["sha256"]
    except OSError:
        pass
    return result


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def section(kb: dict, owners, panel, links: dict | None = None) -> tuple[list[str], int]:
    """The keyboard and login panel's HTML, and the number of distinct values found."""
    from .report_extra import source_files, value_table  # report_extra imports this module
    if kb["state"] == STATE_NOT_SELECTED:
        return [], 0
    out: list[str] = []
    body: list[str] = []
    if kb["state"] == STATE_FAILED:
        body.append(f"<p>Keyboard step: <span class='state'>{_esc(STATE_FAILED)}</span>. {_esc(kb['note'])}</p>")
    elif kb["state"] == STATE_INCOMPLETE:
        body.append(f"<p>Keyboard step: <span class='state'>{_esc(STATE_INCOMPLETE)}</span>. {_esc(kb['note'])}</p>")
    elif kb["state"] == STATE_UNREADABLE:
        body.append(f"<p>Keyboard step: <span class='state'>{_esc(STATE_UNREADABLE)}</span>. "
                    "The step's CSV or JSON could not be read.</p>")
    elif kb["state"] == STATE_ZERO:
        body.append(f"<p>Keyboard step: <span class='state'>{_esc(STATE_ZERO)}</span>. "
                    "No text in the known keyboard or login layouts was found in the image.</p>")
    else:
        rows = kb["rows"]
        by_kind: dict[str, list] = {}
        for row in rows:
            by_kind.setdefault(row.get("kind") or "", []).append(row)
        body.append(f"<p>Keyboard step: <span class='state'>{_esc(STATE_FOUND)}</span>. "
                    f"{len(rows):,} candidate occurrence{'s' if len(rows) != 1 else ''} in "
                    f"{len(by_kind)} kind{'s' if len(by_kind) != 1 else ''}.</p>")
        for kind in KINDS:
            found = by_kind.get(kind)
            if not found:
                continue
            label = LABEL_FOR_KIND.get(kind, kind)
            values: dict[str, list] = {}
            for row in found:
                key = row.get("value") or ""
                values.setdefault(key, []).append(row)
            masked = [r for r in found if is_masked(r.get("value") or "")]
            real = [r for r in found if not is_masked(r.get("value") or "")]
            body.append(f"<p><b>{_esc(label)}</b>: {len(found):,} occurrence{'s' if len(found) != 1 else ''}, "
                        f"{len(values):,} distinct value{'s' if len(values) != 1 else ''}.</p>")
            if masked:
                words = sorted({(r.get("value") or "").strip() for r in masked})
                body.append(f"<p class='small masked' data-v='unlikely'>{len(masked):,} of these are placeholders the phone wrote "
                            f"instead of the value ({_esc(', '.join(words[:6]))}). Android and apps write these "
                            "when they log or pass on a secret without keeping it, so they show that this kind of "
                            "field was handled, not what it held. They are left out of the table below; every one "
                            "is still in keyboard_candidates.csv.</p>")
            if real:
                body.append(value_table(real, "value", owners=owners))
        body.append("<p class='small'>When: RAM keeps the typed text but not, in these layouts, the time it was "
                    "typed, so no time is shown. A time stamp found near a value would be a guess, and the tool "
                    "does not make it.</p>")
        body.append(source_files(kb, links))
    out.append(panel("Keyboard and login candidates", "".join(body), open_=True,
                     hint="typed words, suggestions, clipboard, learned words, key presses, password and PIN fields"))
    return out, sum(1 for r in kb.get("rows") or [] if r.get("value"))
