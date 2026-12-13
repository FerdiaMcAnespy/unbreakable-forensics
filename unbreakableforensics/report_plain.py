"""Plain HTML copies of the report folder's data files (from 0.25.0).

``report.json``, ``explained.json`` and ``locations.geojson`` are written for
other programs. These pages show the same content in a browser: keys become
headings and labelled rows, and lists of records become tables. Nothing is
loaded from outside the page, and nothing is added that the data file does not
hold. Long lists are cut to ``MAX_ROWS`` rows with a note; the data file keeps
every row. The pages hold the same values as their data files, so they are as
sensitive as the full run report.
"""

from __future__ import annotations

import html
import json
from urllib.parse import quote
from . import jsonfile

MAX_ROWS = 300
MAX_DEPTH = 6

CSS = """
body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f5f1ea;color:#222;line-height:1.45}
main{max-width:1100px;margin:0 auto;padding:24px}
h1{font-size:1.5em;margin:0 0 6px}h2{font-size:1.2em;margin:26px 0 8px;border-bottom:2px solid #c9b896;padding-bottom:3px}
h3{font-size:1.02em;margin:16px 0 6px}
.note{background:#fffbe8;border-left:4px solid #c9a227;padding:8px 12px;margin:12px 0}
.small{font-size:.88em;color:#555}
table{border-collapse:collapse;margin:6px 0 12px;background:#fff;font-size:.92em}
th,td{border:1px solid #d8cfbf;padding:4px 8px;text-align:left;vertical-align:top}
th{background:#efe6d4}tr:nth-child(even) td{background:#fbf8f2}
table.kv th{width:16em;font-weight:600}
td.num{text-align:right;font-variant-numeric:tabular-nums}
code{font-family:Consolas,monospace;font-size:.95em}
ul{margin:4px 0 10px 20px;padding:0}
"""


def _label(key: str) -> str:
    text = str(key).replace("_", " ").strip()
    return text[:1].upper() + text[1:]


def _scalar(value) -> str:
    if value is None:
        return "<span class='small'>none</span>"
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return html.escape(f"{value:,.6g}" if abs(value) >= 1e6 else f"{value:g}")
    if isinstance(value, int):
        return html.escape(f"{value:,}")
    return html.escape(str(value))


def _is_scalar(value) -> bool:
    return value is None or isinstance(value, (str, int, float, bool))


def _cut_note(shown: int, total: int, source: str) -> str:
    if shown >= total:
        return ""
    return (f"<p class='small'>First {shown:,} of {total:,} shown; every row is in "
            f"<code>{html.escape(source)}</code>.</p>")


def _table(rows: list, source: str, depth: int) -> str:
    keys: list = []
    for row in rows:
        for key in row:
            if key not in keys:
                keys.append(key)
    shown = rows[:MAX_ROWS]
    out = ["<table><tr>" + "".join(f"<th>{html.escape(_label(k))}</th>" for k in keys) + "</tr>"]
    for row in shown:
        cells = []
        for key in keys:
            value = row.get(key)
            cls = " class='num'" if isinstance(value, (int, float)) and not isinstance(value, bool) else ""
            cells.append(f"<td{cls}>{render(value, source, depth + 1)}</td>")
        out.append("<tr>" + "".join(cells) + "</tr>")
    out.append("</table>")
    return "".join(out) + _cut_note(len(shown), len(rows), source)


def render(value, source: str, depth: int = 0) -> str:
    """HTML for any JSON value: labelled rows for objects, tables for lists of objects."""
    if _is_scalar(value):
        return _scalar(value)
    if depth >= MAX_DEPTH:
        return f"<code>{html.escape(json.dumps(value)[:200])}</code>"
    if isinstance(value, dict):
        if not value:
            return "<span class='small'>none</span>"
        rows = "".join(f"<tr><th>{html.escape(_label(k))}</th><td>{render(v, source, depth + 1)}</td></tr>"
                       for k, v in value.items())
        return f"<table class='kv'>{rows}</table>"
    if not value:
        return "<span class='small'>none</span>"
    if all(isinstance(item, dict) for item in value):
        return _table(value, source, depth)
    shown = value[:MAX_ROWS]
    items = "".join(f"<li>{render(item, source, depth + 1)}</li>" for item in shown)
    return f"<ul>{items}</ul>" + _cut_note(len(shown), len(value), source)


def _sections(data: dict, source: str) -> str:
    """Top-level keys as headings; a top-level ``note`` or ``limitation`` is shown as a note."""
    out = []
    singles = []

    def flush():
        if singles:
            out.append("<table class='kv'>" + "".join(singles) + "</table>")
            singles.clear()

    for key, value in data.items():
        if key in ("note", "limitation") and isinstance(value, str):
            flush()
            out.append(f"<p class='note'>{html.escape(value)}</p>")
            continue
        if _is_scalar(value):
            singles.append(f"<tr><th>{html.escape(_label(key))}</th><td>{_scalar(value)}</td></tr>")
            continue
        flush()
        out.append(f"<h2>{html.escape(_label(key))}</h2>")
        if isinstance(value, dict) and all(isinstance(v, dict) for v in value.values()) and value:
            for sub, inner in value.items():
                out.append(f"<h3>{html.escape(_label(sub))}</h3>{render(inner, source, 2)}")
        else:
            out.append(render(value, source, 1))
    flush()
    return "".join(out)


def page(title: str, intro: str, body: str) -> str:
    return ("<\x21DOCTYPE html><html lang='en-GB'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>{html.escape(title)}</title><style>{CSS}</style></head><body><main>"
            f"<h1>{html.escape(title)}</h1><p class='small'>{intro}</p>{body}</main></body></html>\n")


def summary_page(summary: dict) -> str:
    """``report.html`` from ``report.json``."""
    return page("Run summary", "The same content as <code>report.json</code>: what was run, each step's state "
                "and counts, the assessment totals and the files written. Open <code>run-report.html</code> for the "
                "full report.", _sections(summary, "report.json"))


def explained_page(analysis_json: dict) -> str:
    """``explained.html`` from ``explained.json``."""
    data = dict(analysis_json)
    order = ["note", "facts", "findings", "corroborated", "assessments", "apps"]
    ordered = {k: data[k] for k in order if k in data}
    ordered.update({k: v for k, v in data.items() if k not in ordered})
    return page("What the tool worked out (data)", "The same content as <code>explained.json</code>: the fact "
                "cards, the numbered findings, the assessment of every finder and the apps in memory. Believable, "
                "uncertain and unlikely are labels from fixed rules, not proof.", _sections(ordered, "explained.json"))


def _seconds(value) -> str:
    value = float(value)
    return f"{value:.1f} s" if value < 100 else f"{value:,.0f} s"


def locations_page(geojson_text: str) -> str:
    """``locations.html`` from ``locations.geojson``: one row per position, with plain links to the map services."""
    features = jsonfile.loads(geojson_text).get("features") or []
    rows = []
    for feature in features:
        lon, lat = feature["geometry"]["coordinates"]
        props = feature.get("properties") or {}
        here = quote(f"{lat:.6f},{lon:.6f}")
        links = (f"<a href='https://www.google.com/maps/search/?api=1&amp;query={here}' rel='noreferrer'>Google Maps</a> | "
                 f"<a href='https://www.openstreetmap.org/?mlat={lat:.6f}&amp;mlon={lon:.6f}#map=17/{lat:.6f}/{lon:.6f}' "
                 f"rel='noreferrer'>OpenStreetMap</a>")
        boot = props.get("since_boot_seconds") or []
        rows.append("<tr>"
                    f"<td class='num'>{_scalar(props.get('number'))}</td>"
                    f"<td>{_scalar((props.get('first_time_utc') or '').replace('T', ' ').replace('Z', ' UTC') or None)}</td>"
                    f"<td><code>{lat:.5f}, {lon:.5f}</code></td>"
                    f"<td>{html.escape(', '.join(props.get('recorded_by') or []))}</td>"
                    f"<td class='num'>{_scalar(props.get('occurrences'))}</td>"
                    f"<td>{html.escape(', '.join(_seconds(s) for s in boot)) or _scalar(None)}</td>"
                    f"<td>{links}</td></tr>")
    if rows:
        body = ("<table><tr><th>No.</th><th>Time recorded (UTC)</th><th>Position (latitude, longitude)</th>"
                "<th>Recorded by</th><th>Occurrences</th><th>Time since boot</th><th>Open in</th></tr>"
                + "".join(rows) + "</table>")
    else:
        body = "<p>No positions were left after the assessment.</p>"
    note = ("<p class='note'>Each position is a candidate from a memory image, not proof that the phone was there or "
            "when. Positions assessed as unlikely are not listed. The links open the map service only when selected, "
            "and send it the position.</p>")
    return page("Positions", "The same positions as <code>locations.kml</code> and <code>locations.geojson</code>, "
                "numbered as in the run report.", note + body)
