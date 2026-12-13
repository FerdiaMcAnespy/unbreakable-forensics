"""phone-report.html for a phone-process run.

The page is built only from the run's phone.json, files.csv and records.csv;
the capture is not read again. It holds no script and loads nothing from
outside. It shows everything read from the phone in full, including the
passwords and keys the profile marks (for example Wi-Fi PreSharedKey and
WEPKeys), each labelled as a password or key. There is one full report and no
redacted copy (decided 1 December 2026): it stays on the examiner's PC, and
only reports made from synthetic images are shown to anyone else.
"""

from __future__ import annotations

import os
from pathlib import Path

from ..runreport import FULL_REPORT_NOTE, STYLE, MAZE, _favicon, _guardian, _panel, esc, strip_formula_guard
from . import process as process_mod
from .. import jsonfile

SHOWN = 500   # rows per artefact on the page; records.csv holds every row
SECRET = "password or key"   # the label beside a value the profile marks as a password or key
CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; form-action 'none'; base-uri 'none'"


def _page(title: str, intro: str, body: str) -> str:
    return ("<\x21DOCTYPE html><html lang='en-GB'><head><meta charset='utf-8'>"
            f"<meta http-equiv='Content-Security-Policy' content=\"{CSP}\">"
            "<meta name='referrer' content='no-referrer'>"
            f"<title>{esc(title)}</title>{_favicon()}<style>{STYLE.replace('MAZE', MAZE)}</style></head><body>"
            f"<header>{_guardian()}<div><h1>Unbreakable Forensics: {esc(title)}</h1><p>{esc(intro)}</p></div></header>"
            f"<main>{body}</main><footer>Built by Unbreakable Forensics from this run's saved outputs. "
            "Phone storage collection follows Kai's reiko_acquisition (github.com/Kaito-Yuzus/reiko_acquisition).</footer>"
            "</body></html>")


def _cards(pairs) -> str:
    return "<div class='cards'>" + "".join(
        f"<div class='card'><div class='k'>{esc(k)}</div><div class='n'>{esc(v)}</div></div>" for k, v in pairs) + "</div>"


def _shown(value: str) -> str:
    return esc(strip_formula_guard(value or ""))


def _field(name: str, value, sensitive: set) -> str:
    """A field's value in full. Passwords and keys (the profile's sensitive fields) are shown too, labelled."""
    if name in sensitive and value not in (None, ""):
        return f"{esc(value)} <span class='small'>({SECRET})</span>"
    return esc(value)


def _artefact_table(rows: list[dict]) -> str:
    head = "<tr><th>#</th><th>Time (UTC)</th><th>From</th><th>Summary</th><th>Fields</th></tr>"
    body = []
    for row in rows[:SHOWN]:
        fields = row["fields"] if isinstance(row["fields"], dict) else {}
        sensitive = set(row.get("sensitive") or [])
        cells = "".join(f"<dt>{esc(k)}</dt><dd>{_field(k, v, sensitive)}</dd>" for k, v in fields.items())
        source = f"{esc(row['phone_path'])} {esc(row['source'])} row {esc(row['row'])}"
        body.append(f"<tr><td>{esc(row['id'])}</td><td class='ts'>{esc(row['time_utc']) or 'none'}</td>"
                    f"<td class='small'>{source}</td><td class='v'>{_shown(row['summary'])}</td>"
                    f"<td><details><summary>{len(fields)} fields</summary><dl>{cells}</dl></details></td></tr>")
    more = (f"<p class='small'>The first {SHOWN:,} of {len(rows):,} rows are shown; records.csv holds all of them.</p>"
            if len(rows) > SHOWN else "")
    return f"<div class='scroll'><table class='vt'><thead>{head}</thead><tbody>{''.join(body)}</tbody></table></div>{more}"


def render(run: Path) -> str:
    run = Path(run)
    summary = jsonfile.loads((run / "phone.json").read_text(encoding="utf-8"))
    files = process_mod.read_files(run)
    records = process_mod.read_records(run)
    artefacts = summary.get("artefacts", {})
    found = sum(1 for a in artefacts.values() if a.get("files"))
    title = "phone storage report"
    intro = (f"Profile {summary['profile']['name']}, {summary['files_taken']:,} files taken from "
             f"{summary['source']} ({summary['source_kind']}). Times are UTC.")
    body = [_cards([("Files in the capture", f"{summary['files_in_capture']:,}"),
                    ("Files taken", f"{summary['files_taken']:,}"),
                    ("Records read", f"{summary['records']:,}"),
                    ("Artefacts found", f"{found} of {len(artefacts)}"),
                    ("Problems", f"{len(summary.get('problems', [])):,}")])]
    body.append(f"<p class='banner notice'><b>Full report: keep it on this PC.</b> {esc(FULL_REPORT_NOTE)}</p>")
    body.append("<p class='banner'>These records come from the phone's saved storage files. A file that is absent "
                "here was not in the capture: it may not exist on this phone, the app may store it elsewhere, or "
                "the capture did not include it. Nothing on this page says that anything was deleted.</p>")
    overview = ["<table><thead><tr><th>Artefact</th><th>App</th><th>Category</th><th>Files</th><th>Records</th>"
                "<th>Note</th></tr></thead><tbody>"]
    for name, state in artefacts.items():
        cls = "ok" if state.get("records") else ("warn" if state.get("files") else "no")
        overview.append(f"<tr><td>{esc(name)}</td><td>{esc(state.get('app'))}</td><td>{esc(state.get('category'))}</td>"
                        f"<td class='{cls}'>{state.get('files', 0):,}</td><td class='{cls}'>{state.get('records', 0):,}</td>"
                        f"<td class='small'>{esc(state.get('note') or ('not in the capture' if not state.get('files') else ''))}</td></tr>")
    overview.append("</tbody></table>")
    body.append(_panel("What was looked for", "".join(overview), hint="from the phone profile"))
    by_artefact: dict[str, list[dict]] = {}
    for row in records:
        by_artefact.setdefault(row["artefact"], []).append(row)
    for name, rows in by_artefact.items():
        state = artefacts.get(name, {})
        body.append(_panel(f"{state.get('app', name)}: {name}", _artefact_table(rows), open_=False,
                           hint=f"{len(rows):,} records"))
    file_rows = "".join(
        f"<tr><td>{esc(f['artefact'])}</td><td class='small'>{esc(f['phone_path'])}</td>"
        f"<td>{esc(f['bytes'])}</td><td class='ts'>{esc(f['modified_utc'])}</td><td>{esc(f['uid'])}</td>"
        f"<td class='hex'>{esc(f['sha256'])}</td></tr>" for f in files)
    body.append(_panel("Files taken from the capture",
                       "<div class='scroll'><table><thead><tr><th>Artefact</th><th>Phone path</th><th>Bytes</th>"
                       "<th>Modified (UTC)</th><th>Owner</th><th>SHA-256</th></tr></thead>"
                       f"<tbody>{file_rows}</tbody></table></div>", open_=False, hint=f"{len(files):,} files"))
    problems = summary.get("problems", []) + summary.get("notes", [])
    lim = ("<ul>" + "".join(f"<li>{esc(p)}</li>" for p in problems) + "</ul>") if problems else "<p>None recorded.</p>"
    lim += ("<p class='small'>Records are read from the files as saved; SQLite files are read from a copy with their "
            "-wal and -journal files, so the original copy in files/ is not changed. Rows that an app has removed "
            "but that remain in free pages are not read by this version.</p>")
    body.append(_panel("Problems and limits", lim, cls="lim"))
    prov = [("Tool", summary.get("tool")), ("Commit", summary.get("commit") or "not recorded"),
            ("Created (UTC)", summary.get("created_utc")), ("Source SHA-256", summary.get("source_sha256") or "folder"),
            ("Profile", f"{summary['profile']['file']} sha256 {summary['profile']['sha256']}"),
            ("files.csv SHA-256", summary.get("files_csv_sha256")), ("records.csv SHA-256", summary.get("records_csv_sha256")),
            ("Credit", summary["profile"].get("credit"))]
    body.append(_panel("Where this came from", "<dl>" + "".join(
        f"<dt>{esc(k)}</dt><dd>{esc(v)}</dd>" for k, v in prov) + "</dl>", open_=False))
    return _page(title, intro, "".join(body))


def _atomic(path: Path, text: str) -> None:
    temp = path.with_suffix(path.suffix + ".part")
    temp.write_text(text, encoding="utf-8")
    os.replace(temp, path)


def write(run: Path) -> list[Path]:
    run = Path(run)
    out = [run / "phone-report.html"]
    _atomic(out[0], render(run))
    return out
