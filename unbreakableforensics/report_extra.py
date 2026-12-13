"""Generic run-report sections for the candidate finders beyond SMS and Wi-Fi.

Each of these finders (location, search, camera) has the same shape: a step
folder holding ``<name>_candidates.csv`` and ``<name>_candidates.json``, rows
with a ``kind`` and usually a ``value``, and a list of limitations. This
module reads and renders them all from one place; each finder holds only its
configuration. Nothing here opens the image.

Every value is shown in full: there is one full report, kept on the
examiner's PC.
"""

from __future__ import annotations

import csv
import html
import re
from dataclasses import dataclass
from pathlib import Path

from .csvread import unguard_number
from .report_keyboard import (
    STATE_FAILED,
    STATE_INCOMPLETE,
    STATE_NOT_SELECTED,
    STATE_UNREADABLE,
    STATE_ZERO,
)
from .report_owners import database_file_cell, owner_cell
from . import jsonfile

GOOD = ("completed", "completed with warnings")


@dataclass(frozen=True)
class ExtraConfig:
    key: str                      # the step key, for example "location"
    title: str                    # the panel title, for example "Location candidates"
    csv_name: str                 # for example "location_candidates.csv"
    json_name: str
    limit_line: str               # one-line statement of what a candidate is not
    kind_labels: dict             # kind to a plain-words label
    limitations: list
    value_field: str | tuple | None = "value"   # None: counts only; a tuple joins those fields
    top_values: int = 8
    numeric_fields: tuple = ()    # number fields read back without the CSV writer's formula guard


def _local(run_dir: Path, target) -> Path | None:
    # The run report's own rule: the recorded folder's name inside this run folder, so a relative
    # or moved run folder still finds its step output.
    from .runreport import _local as local

    return local(run_dir, target) if isinstance(target, str) else None


def read_extra(run_dir: Path, record: dict, cfg: ExtraConfig) -> dict:
    """The step's rows and summary, with a plain state, as read_sms does for SMS."""
    steps = {s.get("key"): s for s in record.get("steps") or []}
    step = steps.get(cfg.key)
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
    csv_path = folder / cfg.csv_name if folder else None
    summary = None
    if folder and (folder / cfg.json_name).is_file():
        try:
            summary = jsonfile.loads((folder / cfg.json_name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            summary = None
    if csv_path is None or not csv_path.is_file() or not isinstance(summary, dict):
        result.update(state=STATE_UNREADABLE)
        return result
    try:
        with open(csv_path, encoding="utf-8", newline="") as handle:
            rows = [dict(row) for row in csv.DictReader(handle)]
    except OSError:
        result.update(state=STATE_UNREADABLE)
        return result
    for row in rows:
        for name in cfg.numeric_fields:
            if row.get(name):
                row[name] = unguard_number(row[name])
    result["rows"] = rows
    result["summary"] = summary
    result["state"] = "completed, candidates found" if rows else STATE_ZERO
    try:
        from .integrity import hash_file
        result["csv_sha256"] = hash_file(csv_path, ("sha256",))["sha256"]
    except OSError:
        pass
    return result


def _esc(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)


def source_files(data: dict, links: dict | None) -> str:
    """Links to the step's own files, and the folder they are stored in."""
    link_bits = [f"<a href='{html.escape(href, quote=True)}'>{_esc(label)}</a>" for label, href in (links or {}).items()]
    folder = data.get("folder")
    where = (f" Stored in the run folder's <code>{_esc(Path(folder).name)}</code> folder." if folder else "")
    if not link_bits and not where:
        return ""
    return "<p class='small'>Source files: " + (" | ".join(link_bits) or "none linked") + "." + where + "</p>"


MAX_VALUES = 500      # distinct values listed per kind; the CSV keeps every row
MAX_PLACES = 40       # occurrences listed under one value


def value_key(row: dict, fields) -> str:
    fields = fields if isinstance(fields, tuple) else (fields,)
    return ", ".join(str(row.get(f) or "") for f in fields)


def value_groups(rows: list, fields) -> list:
    """(value, rows) pairs, most occurrences first, then by value."""
    values: dict[str, list] = {}
    for row in rows:
        values.setdefault(value_key(row, fields), []).append(row)
    return sorted(values.items(), key=lambda item: (-len(item[1]), item[0]))


YOUTUBE_ID = re.compile(r"[A-Za-z0-9_-]{11}")


def outside_link(key: str, row: dict) -> str | None:
    """An address on an outside website for this value, opened only if the examiner selects it.
    The report itself never loads anything from outside (its content policy blocks it)."""
    if key == "search" and row.get("kind") == "youtube-video":
        value = (row.get("value") or "").strip()
        match = YOUTUBE_ID.search(value.rsplit("=", 1)[-1].rsplit("/", 1)[-1])
        return f"https://www.youtube.com/watch?v={match.group(0)}" if match else None
    if key == "location":
        try:
            lat, lon = float(row.get("latitude") or ""), float(row.get("longitude") or "")
        except ValueError:
            return None
        if -90 <= lat <= 90 and -180 <= lon <= 180:
            return f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=16/{lat:.6f}/{lon:.6f}"
    return None


LINK_LABEL = {"search": "open the video on YouTube", "location": "open on OpenStreetMap"}


OSM_EMBED = "https://www.openstreetmap.org/export/embed.html"


def street_map_url(south: float, west: float, north: float, east: float, marker=None) -> str:
    """OpenStreetMap's embeddable map of a box, loaded only when the examiner asks for it."""
    url = f"{OSM_EMBED}?bbox={west:.5f}%2C{south:.5f}%2C{east:.5f}%2C{north:.5f}&layer=mapnik"
    if marker:
        url += f"&marker={marker[0]:.6f}%2C{marker[1]:.6f}"
    return url


def point_map(rows: list) -> str:
    """An offline plot of the positions (grid, scale bar and labels; nothing loaded from outside), and a
    button that loads an OpenStreetMap street map only when the examiner selects it."""
    points = []
    for row in rows:
        try:
            lat, lon = float(row.get("latitude") or ""), float(row.get("longitude") or "")
        except ValueError:
            continue
        if -90 <= lat <= 90 and -180 <= lon <= 180:
            points.append((lat, lon))
    if not points:
        return ""
    import math

    lats, lons = [p[0] for p in points], [p[1] for p in points]
    mid = (min(lats) + max(lats)) / 2
    shrink = max(math.cos(math.radians(mid)), 0.05)
    pad = 0.003
    south, north = min(lats) - pad, max(lats) + pad
    west, east = min(lons) - pad / shrink, max(lons) + pad / shrink
    # Keep the box square on the ground, so distances look right.
    tall, wide = north - south, (east - west) * shrink
    if tall > wide:
        grow = (tall - wide) / shrink / 2
        west, east = west - grow, east + grow
    else:
        grow = (wide - tall) / 2
        south, north = south - grow, north + grow
    w = h = 300
    left, top, size = 34, 22, 240

    def xy(lat, lon):
        return left + (lon - west) / (east - west) * size, top + (north - lat) / (north - south) * size
    counts: dict = {}
    for p in points:
        key = (round(p[0], 5), round(p[1], 5))
        counts[key] = counts.get(key, 0) + 1
    grid = "".join(f"<line x1='{left + i * size / 4:.1f}' y1='{top}' x2='{left + i * size / 4:.1f}' y2='{top + size}' "
                   f"stroke='#eadfcb'/><line x1='{left}' y1='{top + i * size / 4:.1f}' x2='{left + size}' "
                   f"y2='{top + i * size / 4:.1f}' stroke='#eadfcb'/>" for i in range(1, 4))
    metres = (east - west) * 111320 * shrink
    step = next((m for m in (50, 100, 200, 250, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000)
                 if m >= metres / 4), 200000)
    bar = step / metres * size
    label_step = f"{step // 1000:,} km" if step >= 1000 else f"{step} m"
    dots = []
    for (a, b), n in sorted(counts.items(), key=lambda item: -item[1]):
        x, y = xy(a, b)
        dots.append(f"<line x1='{x - 12:.1f}' y1='{y:.1f}' x2='{x + 12:.1f}' y2='{y:.1f}' stroke='#b03a2e' stroke-width='1'/>"
                    f"<line x1='{x:.1f}' y1='{y - 12:.1f}' x2='{x:.1f}' y2='{y + 12:.1f}' stroke='#b03a2e' stroke-width='1'/>"
                    f"<circle cx='{x:.1f}' cy='{y:.1f}' r='{min(4 + n, 10)}' fill='#b03a2e' fill-opacity='0.8' "
                    f"stroke='#fffdf8' stroke-width='1.5'><title>{a:.5f}, {b:.5f} ({n} occurrence{'s' if n != 1 else ''})"
                    f"</title></circle>")
        if len(counts) <= 6:
            anchor_end = x > left + size * 0.6
            dots.append(f"<text x='{x + (-8 if anchor_end else 8):.1f}' y='{y - 8:.1f}' font-size='11' fill='#3b2716' "
                        f"text-anchor='{'end' if anchor_end else 'start'}'>{a:.5f}, {b:.5f}</text>")
    svg = (f"<svg viewBox='0 0 {w} {h}' width='{w}' height='{h}' role='img' aria-label='Plot of the position candidates'>"
           f"<rect width='{w}' height='{h}' fill='#f7f1e6' stroke='#d6c4a3'/>"
           f"<rect x='{left}' y='{top}' width='{size}' height='{size}' fill='#fffdf8' stroke='#d6c4a3'/>{grid}"
           f"{''.join(dots)}"
           f"<text x='{left}' y='14' font-size='10.5' fill='#5c4a36'>north {north:.4f}</text>"
           f"<text x='{left + size}' y='14' font-size='10.5' fill='#5c4a36' text-anchor='end'>N up</text>"
           f"<text x='{left}' y='{top + size + 14}' font-size='10.5' fill='#5c4a36'>west {west:.4f}</text>"
           f"<text x='{left + size}' y='{top + size + 14}' font-size='10.5' fill='#5c4a36' text-anchor='end'>east {east:.4f}</text>"
           f"<line x1='{left}' y1='{top + size + 26}' x2='{left + bar:.1f}' y2='{top + size + 26}' stroke='#3b2716' stroke-width='3'/>"
           f"<text x='{left + bar + 6:.1f}' y='{top + size + 30}' font-size='10.5' fill='#3b2716'>{label_step}</text>"
           "</svg>")
    marker = points[0] if len(counts) == 1 else None
    url = street_map_url(south, west, north, east, marker)
    return (f"<figure class='pmap'><div class='pmaps'>{svg}<div class='osm' data-src='{html.escape(url, quote=True)}'>"
            "<button type='button' class='osmb'>Show a street map here</button>"
            "<p class='small'>Selecting it loads map pictures of this area from OpenStreetMap, which sends the area "
            "to OpenStreetMap. Nothing is loaded until you select it.</p></div></div>"
            "<figcaption class='small'>Each dot is a position candidate, drawn to scale on latitude and longitude "
            "(north at the top). Point at a dot for its value and count. A position in memory is not proof the "
            "phone was there, or of when.</figcaption></figure>")


def value_table(rows: list, fields, value_head: str = "Value", key: str = "", owners=None) -> str:
    """One row per distinct value with its occurrence count; the occurrences
    (address, file offset, LiME range, form) fold out under it."""
    groups = value_groups(rows, fields)
    shown = groups[:MAX_VALUES]
    from .report_explain import verdict_attr, verdict_cell, viewer_at
    assessed = any(r.get("_verdict") for r in rows)
    files = key == "appdb" and bool(owners)
    from .interpret import readings
    worked = {value: readings(value) for value, _found in shown}
    explained = any(worked.values())
    out = [f"<table class='vt'><thead><tr><th>{_esc(value_head)}</th>"
           + ("<th title='a mechanical decoding of the value: site and search words, times, numbers'>What it says</th>"
              if explained else "")
           + "<th>Occurrences</th>"
           + ("<th title='believable, uncertain or unlikely, by fixed rules; hover for the reasons'>Assessment</th>"
              if assessed else "")
           + "<th>Where in the image</th>"
           + ("<th title='page owner from the RAM map, not validated'>Page owner (not validated)</th>" if owners else "")
           + ("<th title='the file the kernel page record names for the page of each occurrence; never the file "
              "of a neighbouring page'>File the page belongs to (kernel page record)</th>" if files else "")
           + "</tr></thead><tbody>"]
    for value, found in shown:
        cell = value or "(empty)"
        places = "".join(
            f"<li><code>{_esc(r.get('address_hex'))}</code> {viewer_at(r)}, "
            f"range {_esc(r.get('range_index'))}, {_esc(r.get('form'))}{_where(r)}</li>" for r in found[:MAX_PLACES])
        more = (f"<li>and {len(found) - MAX_PLACES:,} more in the CSV</li>" if len(found) > MAX_PLACES else "")
        first = found[0]
        href = outside_link(key, first)
        if href:
            cell_html = (f"{_esc(cell)} <a class='out' href='{html.escape(href, quote=True)}' target='_blank' "
                         f"rel='noopener noreferrer'>{_esc(LINK_LABEL.get(key, 'open'))}</a>")
        else:
            cell_html = _esc(cell)
        said = "" if not explained else ("<td class='small'>" + "<br>".join(_esc(item) for item in worked[value])
                                         + "</td>")
        out.append(f"<tr class='fv'{verdict_attr(found)}><td class='v'>{cell_html}</td>{said}<td>{len(found):,}</td>"
                   + (f"<td>{verdict_cell(found)}</td>" if assessed else "") + "<td>"
                   f"<details class='occ'><summary>first at <code>{_esc(first.get('address_hex'))}</code></summary>"
                   f"<ul class='places'>{places}{more}</ul></details></td>"
                   + (f"<td class='small'>{owner_cell(found, owners)}</td>" if owners else "")
                   + (f"<td class='small'>{database_file_cell(found, owners)}</td>" if files else "")
                   + "</tr>")
    out.append("</tbody></table>")
    if len(groups) > MAX_VALUES:
        out.append(f"<p class='small'>The {MAX_VALUES:,} values with the most occurrences are listed; "
                   f"{len(groups) - MAX_VALUES:,} more are in the CSV.</p>")
    return "".join(out)


def _where(row: dict) -> str:
    """The process, PID and confidence of a row that records them (the Java objects step)."""
    if not row.get("confidence"):
        return ""
    process = (f"{_esc(row.get('process'))} (PID {_esc(row.get('pid'))})" if row.get("process")
               else "no process maps the page")
    return f", {process}, {_esc(row.get('region'))}, confidence {_esc(row.get('confidence'))}"


def highlights(rows: list, fields, count: int = 3) -> list:
    return [value for value, _ in value_groups(rows, fields)[:count] if value]


def extra_section(data: dict, cfg: ExtraConfig, panel, links: dict | None = None,
                  owners=None, lead: str = "") -> tuple[list[str], int]:
    """The panel's HTML, and the number of occurrences found. ``lead`` is shown above the per-kind tables."""
    if data["state"] == STATE_NOT_SELECTED:
        return [], 0
    body: list[str] = []
    if data["state"] == STATE_FAILED:
        body.append(f"<p>{_esc(cfg.title.split()[0])} step: <span class='state'>{_esc(STATE_FAILED)}</span>. {_esc(data['note'])}</p>")
    elif data["state"] == STATE_INCOMPLETE:
        body.append(f"<p>{_esc(cfg.title.split()[0])} step: <span class='state'>{_esc(STATE_INCOMPLETE)}</span>. {_esc(data['note'])}</p>")
    elif data["state"] == STATE_UNREADABLE:
        body.append(f"<p>{_esc(cfg.title.split()[0])} step: <span class='state'>{_esc(STATE_UNREADABLE)}</span>. "
                    "The step's CSV or JSON could not be read.</p>")
    elif data["state"] == STATE_ZERO:
        body.append(f"<p>{_esc(cfg.title.split()[0])} step: <span class='state'>{_esc(STATE_ZERO)}</span>. "
                    "No candidate in the known layouts was found in the image.</p>")
    else:
        rows = data["rows"]
        by_kind: dict[str, list] = {}
        for row in rows:
            by_kind.setdefault(row.get("kind") or "", []).append(row)
        body.append(f"<p>{_esc(cfg.title.split()[0])} step: <span class='state'>completed, candidates found</span>. "
                    f"{len(rows):,} candidate occurrence{'s' if len(rows) != 1 else ''} in "
                    f"{len(by_kind)} kind{'s' if len(by_kind) != 1 else ''}. {_esc(cfg.limit_line)}</p>")
        body.append(lead)
        if lead:
            body.append("<h3>By layout</h3>")
        for kind, label in cfg.kind_labels.items():
            found = by_kind.get(kind)
            if not found:
                continue
            distinct = len(value_groups(found, cfg.value_field)) if cfg.value_field else 0
            body.append(f"<p><b>{_esc(label)}</b>: {len(found):,} occurrence{'s' if len(found) != 1 else ''}"
                        + (f", {distinct:,} distinct value{'s' if distinct != 1 else ''}" if cfg.value_field else "")
                        + ".</p>")
            if cfg.value_field:
                if cfg.key == "location" and not lead:
                    body.append(point_map(found))
                from .readable import reason
                clear = [r for r in found if not reason(value_key(r, cfg.value_field))]
                noise = [r for r in found if reason(value_key(r, cfg.value_field))]
                if clear:
                    body.append(value_table(clear, cfg.value_field, key=cfg.key, owners=owners))
                if noise:
                    why = sorted({reason(value_key(r, cfg.value_field)) for r in noise})
                    body.append(f"<details class='noise'><summary>{len(noise):,} occurrence{'s' if len(noise) != 1 else ''} "
                                f"not readable ({_esc(', '.join(why))}), kept here in full</summary>"
                                + value_table(noise, cfg.value_field, key=cfg.key, owners=owners) + "</details>")
        body.append(source_files(data, links))
    out = [panel(cfg.title, "".join(body), open_=True,
                 hint="candidates, not proof; the limitations are at the end of the report")]
    return out, len(data.get("rows") or [])
