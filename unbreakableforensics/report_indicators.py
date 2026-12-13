"""The indicator section of the run report, and the reader the bundle shares with it.

Milestone 2.5a, slice 6. The
section reads the indicator-matches.json files that ram-map --indicators and app-memory
--indicators wrote into the run folder. It never opens the image, a capture or the network, and
it does not read the indicator file itself.

Three things are kept apart: a run with no indicator file (a plain line, never a clean result), a
run whose file could not be read, and a run with a file and no hits (not a clean result either).
A match is shown apart from the rule-based process indicators, because one comes from a published
list and the other from the kernel's records.
"""

from __future__ import annotations

from pathlib import Path

from . import hostguard, indicator_match, indicator_outputs, indicator_text
from . import jsonfile

FILE_NAME = "indicator-matches.json"
FORMAT_PREFIX = "unbreakableforensics-indicator-matches/"
ORIGIN_RAM_MAP = "ram-map"
ORIGIN_APP_MEMORY = "app-memory"
MAX_BYTES = 256 * 1024 * 1024
MAX_SHOWN = 200   # hit rows listed in the report; the CSV next to the JSON holds every one

STATE_NONE = "no indicator file given"
STATE_GIVEN = "indicator file given"
STATE_UNREADABLE = "indicator file given but none could be read"

NO_FILE_LINE = ("No indicator file was given for this run, so no indicator check was made. That is not a clean "
                "result and not a no-hit result: nothing was compared with any list.")
UNREADABLE_LINE = ("An indicator file was given, but none of the files could be read, so nothing was matched. "
                   "That is not a clean result and not a no-hit result.")
NO_HITS_LINE = ("No indicator from the file matched what the tool could read. That is not a clean result: the "
                "kinds listed below were not checked, zram is not decompressed, pages the image does not hold "
                "are gaps, and a list only knows what its authors published.")
NOT_SEARCHED_RAM_MAP = ("Text in memory (domain names and IPv4 addresses) was not searched in this run: it has "
                        "no app-memory run with an indicator file.")
NOT_SEARCHED_RECORDS = ("The kernel's per-process records (package, process name, file path and file name) were "
                        "not matched in this run: it has no ram-map run with an indicator file.")
NO_ASSOCIATION = ("A hit is not tied to any other finding because the two are near each other in memory. A match "
                  "on a name alone says so, because a process chooses its own name.")
FIXED_LIMITS = (indicator_outputs.LIMITS[0], indicator_outputs.LIMITS[1])
HIDDEN_WORDING = "hit(s) hidden: they may hold data from the PC the emulator ran on"
VALUES_WITHHELD = "(not recorded: values withheld)"


def _skipped(parts) -> bool:
    from .bundle import skipped
    return skipped(parts)


def _load(path: Path):
    try:
        if path.stat().st_size > MAX_BYTES:
            return None
        document = jsonfile.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or not str(document.get("format") or "").startswith(FORMAT_PREFIX):
        return None
    return document


def _dicts(value) -> list:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _whole(value) -> int:
    """A count from a document; 0 when it is not a whole number."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _strings(value) -> list:
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def read(run_dir) -> dict:
    """Every indicator-matches.json under the run folder, as {"given": bool, "docs": [...]}.

    A file that is not an indicator-matches document is ignored. Each doc holds the origin (ram-map or
    app-memory), the path and its folder-relative name, the document's own summary, hit rows, indicator
    files read, files refused, the kind states, the limits and (app-memory) the gap counts."""
    run_dir = Path(run_dir)
    docs = []
    for path in sorted(run_dir.rglob(FILE_NAME)):
        rel = path.relative_to(run_dir)
        if _skipped(rel.parts[:-1]):
            continue
        document = _load(path)
        if document is None:
            continue
        header = document.get("header") if isinstance(document.get("header"), dict) else {}
        docs.append({
            "origin": ORIGIN_APP_MEMORY if document.get("source") == ORIGIN_APP_MEMORY else ORIGIN_RAM_MAP,
            "path": path, "rel": rel.as_posix(),
            "summary": str(document.get("summary") or ""),
            "rows": _dicts(document.get("rows")),
            "files": _dicts(header.get("indicator_files")),
            "refused": _dicts(header.get("refused_files")),
            "kinds": _dicts(document.get("kinds")),
            "limits": _strings(document.get("limits")),
            "gaps": document.get("gaps") if isinstance(document.get("gaps"), dict) else {},
            "hidden": 0,
        })
    return {"given": bool(docs), "docs": docs}


def hide_for_emulator(indicators: dict, words=()) -> dict:
    """On an emulator capture, take out of each document's rows the ones that look like data from the PC
    (hostguard.py) and count them. Changes the documents in place and returns the same dict."""
    for doc in indicators["docs"]:
        kept, hidden, _found, clips = hostguard.hide_rows(doc["rows"], words)
        doc["rows"] = kept
        doc["hidden"] = hidden + clips
    return indicators


def state(indicators: dict | None) -> str:
    if not indicators or not indicators["given"]:
        return STATE_NONE
    return STATE_GIVEN if any(doc["files"] for doc in indicators["docs"]) else STATE_UNREADABLE


def hit_count(indicators: dict | None) -> int:
    return sum(len(doc["rows"]) for doc in indicators["docs"]) if indicators else 0


def kinds_not_checked(indicators: dict | None) -> list:
    """(origin, kind, reason) for each kind no document in the run checked. A kind that one document checked
    (domains and addresses, by app-memory) is not listed because another document did not."""
    if not indicators:
        return []
    checked = {str(k.get("kind") or "") for doc in indicators["docs"] for k in doc["kinds"] if k.get("state") == "checked"}
    out, seen = [], set()
    for doc in indicators["docs"]:
        for item in doc["kinds"]:
            kind = str(item.get("kind") or "")
            if item.get("state") == "not checked" and kind not in checked and kind not in seen:
                seen.add(kind)
                out.append((doc["origin"], kind, str(item.get("reason") or "")))
    return out


def limits(indicators: dict | None) -> list:
    """The limits sentences: the two fixed ones, then each document's own, once."""
    out = list(FIXED_LIMITS)
    for doc in (indicators or {"docs": []})["docs"]:
        for text in doc["limits"]:
            if text not in out:
                out.append(text)
    return out


def files_read(indicators: dict | None) -> list:
    """(file name, SHA-256, indicators loaded) for each indicator file the run read, once per file."""
    out, seen = [], set()
    for doc in (indicators or {"docs": []})["docs"]:
        for item in doc["files"]:
            key = (str(item.get("file_name") or ""), str(item.get("sha256") or ""))
            if key not in seen:
                seen.add(key)
                out.append((key[0], key[1], item.get("indicators_loaded")))
    return out


def files_refused(indicators: dict | None) -> list:
    out, seen = [], set()
    for doc in (indicators or {"docs": []})["docs"]:
        for item in doc["refused"]:
            key = (str(item.get("file_name") or ""), str(item.get("reason") or ""))
            if key not in seen:
                seen.add(key)
                out.append(key)
    return out


def origins(indicators: dict | None) -> list:
    return sorted({doc["origin"] for doc in (indicators or {"docs": []})["docs"]})


def shown_text(row: dict) -> str:
    """The matched text of a hit row, or why it is not recorded."""
    text = str(row.get("matched_text") or "")
    return text if text else VALUES_WITHHELD


def _esc(value) -> str:
    from .report_explain import esc
    return esc(value)


def _row(origin: str, row: dict) -> str:
    where = str(row.get("where_found") or "")
    return ("<tr class='fv'><td class='v'>" + _esc(row.get("process") or "unknown") + "</td><td>"
            + _esc(row.get("pid")) + "</td><td>" + _esc(row.get("kind")) + "</td><td class='v'>"
            + _esc(row.get("value")) + "</td><td>" + _esc(row.get("basis")) + "</td><td class='small'>"
            + _esc(where) + "</td><td class='small'>" + _esc(shown_text(row)) + "</td><td class='small'>"
            + _esc(row.get("collections") or "none named") + "</td><td class='small'>"
            + _esc(row.get("note") or "") + "</td><td class='small'>" + _esc(origin) + "</td></tr>")


def panel(indicators: dict | None, panel_fn) -> str:
    """The report's indicator section as one panel. None (a caller that did not read the run) gives nothing."""
    if indicators is None:
        return ""
    present = state(indicators)
    if present == STATE_NONE:
        return panel_fn("Indicator file matches: none given", "<p>" + _esc(NO_FILE_LINE) + "</p>",
                        open_=False, hint="no indicator file was given")
    refused = files_refused(indicators)
    body = []
    if present == STATE_UNREADABLE:
        body.append("<p>" + _esc(UNREADABLE_LINE) + "</p>")
    for name, reason in refused:
        body.append("<p class='small'>Refused: " + _esc(name) + ": " + _esc(reason) + ".</p>")
    count = hit_count(indicators)
    rows = [(doc["origin"], row) for doc in indicators["docs"] for row in doc["rows"]]
    if present == STATE_GIVEN:
        names = files_read(indicators)
        body.append("<p>Indicator file(s) read: " + "; ".join(
            _esc(f"{name} (SHA-256 {sha[:16]}..., {loaded} indicators loaded)" if sha else name)
            for name, sha, loaded in names) + ".</p>")
        if count:
            body.append("<p><b>" + _esc(indicator_match.HIT_NOTE) + "</b></p>")
            if any(origin == ORIGIN_APP_MEMORY for origin, _ in rows):
                body.append("<p>" + _esc(indicator_text.HIT_TEXT_NOTE) + "</p>")
            body.append("<p class='small'>" + _esc(NO_ASSOCIATION) + "</p>")
            body.append("<table class='vt'><thead><tr><th>Process</th><th>PID</th><th>Kind</th>"
                        "<th>Listed value</th><th>Basis</th><th>Where found</th><th>Matched text</th>"
                        "<th>Listed under</th><th>Note</th><th>Run</th></tr></thead><tbody>"
                        + "".join(_row(origin, row) for origin, row in rows[:MAX_SHOWN]) + "</tbody></table>")
            if len(rows) > MAX_SHOWN:
                body.append(f"<p class='small'>The first {MAX_SHOWN} of {len(rows):,} are listed; all are in "
                            "indicator-matches.csv.</p>")
        else:
            body.append("<p>" + _esc(NO_HITS_LINE) + "</p>")
    hidden = sum(doc["hidden"] for doc in indicators["docs"])
    if hidden:
        body.append(f"<p class='small'>{hidden:,} {_esc(HIDDEN_WORDING)}.</p>")
    got = origins(indicators)
    if present == STATE_GIVEN:
        if ORIGIN_APP_MEMORY not in got:
            body.append("<p class='small'>" + _esc(NOT_SEARCHED_RAM_MAP) + "</p>")
        if ORIGIN_RAM_MAP not in got:
            body.append("<p class='small'>" + _esc(NOT_SEARCHED_RECORDS) + "</p>")
    not_checked = kinds_not_checked(indicators)
    if present == STATE_GIVEN:
        gap_pages = sum(_whole(doc["gaps"].get("gap_pages")) for doc in indicators["docs"])
        if gap_pages:
            body.append(f"<p class='small'>The text search had {gap_pages:,} gap page(s): pages that were not "
                        "present, not in the image or in zram. Nothing was joined across a gap.</p>")
        body.append(f"<p class='small'>Kinds not checked: {len(not_checked)}.</p>")
        if not_checked:
            body.append("<ul class='small'>" + "".join(
                f"<li>{_esc(kind)}: {_esc(reason)}</li>" for _origin, kind, reason in not_checked) + "</ul>")
    body.append("<p class='small'>Limits of this check:</p><ul class='small'>"
                + "".join(f"<li>{_esc(text)}</li>" for text in limits(indicators)) + "</ul>")
    body.append("<p class='small'>These matches come from a published list and are kept apart from the "
                "process indicators above, which come from the kernel's own records.</p>")
    title = f"Indicator file matches: {count:,}" if present == STATE_GIVEN else "Indicator file matches: file not read"
    return panel_fn(title, "".join(body), open_=bool(count), hint="to investigate, not proof")
