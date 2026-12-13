"""combine RAM_RUN PHONE_RUN: one bundle and one report from a RAM run and a phone storage run.

It writes, in a new ``combined-<date>-<time>`` folder:

* ``viewer.sqlite`` (bundle format /3: the RAM findings, the phone's files
  and records, and the links between them) for the viewer's "Phone storage"
  and "RAM and storage" tabs;
* ``links.csv``: each linked value, its status and how many RAM findings and
  storage records hold it;
* ``combined-report.html``, built from the bundle only: the one full report,
  with every linked value, process name and path shown. It stays on the
  examiner's PC (decided 1 December 2026);
* with ``--indicators``, ``storage-indicators.csv`` and ``.json``: the
  indicator file over the storage copy and the RAM tables, linked both ways
  (storage_indicators.py).

Neither run folder is changed. The phone side follows Kai's reiko_acquisition
(https://github.com/Kaito-Yuzus/reiko_acquisition).
"""

from __future__ import annotations

import csv
import json
import os
import sqlite3
import time
from pathlib import Path

from .. import bundle
from ..report import csv_safe
from ..runreport import FULL_REPORT_NOTE, esc
from . import combine
from .report import _atomic, _cards, _page, _panel

SHOWN = 1000
LINK_FIELDS = ["kind", "label", "value", "status", "how", "ram_count", "phone_count", "finding_ids", "phone_record_ids"]


def default_out(ram_run: Path) -> Path:
    return Path(ram_run) / time.strftime("combined-%Y%m%d-%H%M%S")


def _meta(db) -> dict:
    return dict(db.execute("SELECT key, value FROM meta").fetchall())


def _finding_text(db, ids: str) -> str:
    if not ids:
        return ""
    numbers = [int(i) for i in ids.split(",")[:5] if i.isdigit()]
    rows = db.execute(f"SELECT f.id, f.finder, f.physical_address, p.memory_label, p.process FROM findings f "
                      f"LEFT JOIN provenance p ON p.finding_id = f.id WHERE f.id IN ({','.join('?' * len(numbers))})",
                      numbers).fetchall()
    parts = []
    for fid, finder, address, label, process in rows:
        where = f"0x{address:x}" if isinstance(address, int) else "no address"
        who = f", {process}" if process else ""
        parts.append(f"#{fid} {finder} at {where} ({label or 'not explained'}{who})")
    return "; ".join(parts)


def _record_text(db, ids: str) -> str:
    if not ids:
        return ""
    numbers = [int(i) for i in ids.split(",")[:5] if i.isdigit()]
    rows = db.execute(f"SELECT id, app, phone_path, source, row_number, time_utc FROM phone_records "
                      f"WHERE id IN ({','.join('?' * len(numbers))})", numbers).fetchall()
    return "; ".join(f"#{rid} {app}: {esc(path)} {esc(src)} row {esc(row)}"
                     + (f", {esc(t)}" if t else "") for rid, app, path, src, row, t in rows)


def _indicator_panel(document: dict) -> str:
    """The storage-indicator rows (storage_indicators.run): every hit with its source and its link, and what was not read."""
    rows = document.get("rows") or []
    table = ["<p class='banner'>" + esc(document.get("summary", "")) + " Each row is an indicator to investigate, "
             "not proof.</p>",
             "<div class='scroll'><table class='vt'><thead><tr><th>Side</th><th>Kind</th><th>Value</th><th>Found in</th>"
             "<th>Link</th><th>Listed</th></tr></thead><tbody>"]
    for row in rows[:SHOWN]:
        table.append(f"<tr><td>{esc(row.get('side', ''))}</td><td>{esc(row.get('kind', ''))}</td>"
                     f"<td class='v'>{esc(row.get('value', ''))}</td><td class='small'>{esc(row.get('source', ''))}</td>"
                     f"<td class='small'>{esc(row.get('link', ''))}</td><td class='small'>{esc(row.get('listed', ''))}</td></tr>")
    table.append("</tbody></table></div>")
    if len(rows) > SHOWN:
        table.append(f"<p class='small'>The first {SHOWN:,} of {len(rows):,} are shown; storage-indicators.csv holds "
                     "all of them.</p>")
    not_read = document.get("not_read") or []
    if not_read:
        table.append("<p class='small'>Not read:</p><ul class='small'>" + "".join(f"<li>{esc(n)}</li>" for n in not_read)
                     + "</ul>")
    return _panel("Indicators in RAM and on storage", "".join(table), hint=f"{len(rows):,} rows")


def render(bundle_path: Path, indicators: dict | None = None) -> str:
    db = sqlite3.connect(f"file:{bundle_path}?mode=ro", uri=True)
    try:
        meta = _meta(db)
        found = {s: db.execute("SELECT COUNT(*) FROM links WHERE status = ?", (s,)).fetchone()[0]
                 for s in combine.STATUSES}
        title = "RAM and phone storage report"
        intro = (f"RAM run {meta.get('run_folder', '')} with phone run {meta.get('phone_run_folder', '')}. "
                 "Built from viewer.sqlite in this folder; neither run was read again.")
        body = [_cards([("RAM findings", f"{int(meta.get('findings', 0)):,}"),
                        ("Phone records", f"{int(meta.get('phone_records', 0)):,}"),
                        ("In RAM and on storage", f"{found[combine.BOTH]:,}"),
                        ("In RAM only", f"{found[combine.RAM_ONLY]:,}"),
                        ("On storage only", f"{found[combine.STORAGE_ONLY]:,}")])]
        body.append(f"<p class='banner notice'><b>Full report: keep it on this PC.</b> {esc(FULL_REPORT_NOTE)}</p>")
        body.append("<p class='banner'>A value counts as the same when it is equal after the matching rule for its "
                    "kind (letters folded, spaces joined, phone numbers by their last ten digits, Wi-Fi names without "
                    "quotes, web addresses without the scheme). A partial match is a RAM text of at least "
                    f"{esc(meta.get('links_partial_min', '12'))} characters found inside a stored value, or the "
                    "reverse. \"In RAM only\" means the value was not in the storage files that were collected: it "
                    "may have been deleted, never saved, kept in a file that was not collected, or the RAM "
                    "candidate may be false. This report does not say that anything was deleted.</p>")
        for status in combine.STATUSES:
            rows = db.execute("SELECT kind, label, value, how, ram_count, phone_count, finding_ids, phone_record_ids "
                              "FROM links WHERE status = ? ORDER BY kind, value LIMIT ?", (status, SHOWN)).fetchall()
            table = ["<div class='scroll'><table class='vt'><thead><tr><th>Kind</th><th>Value</th><th>Match</th>"
                     "<th>RAM</th><th>Storage</th><th>Where in RAM (first five)</th><th>Where on storage (first five)</th>"
                     "</tr></thead><tbody>"]
            for kind, label, value, how, ram_count, phone_count, fids, rids in rows:
                table.append(f"<tr><td>{esc(label)}</td><td class='v'>{esc(value)}</td><td>{esc(how)}</td>"
                             f"<td>{ram_count:,}</td><td>{phone_count:,}</td>"
                             f"<td class='small'>{esc(_finding_text(db, fids))}</td>"
                             f"<td class='small'>{_record_text(db, rids)}</td></tr>")
            table.append("</tbody></table></div>")
            if found[status] > SHOWN:
                table.append(f"<p class='small'>The first {SHOWN:,} of {found[status]:,} are shown; links.csv "
                             "and the viewer hold all of them.</p>")
            name = {combine.BOTH: "In RAM and on storage", combine.RAM_ONLY: "In RAM only",
                    combine.STORAGE_ONLY: "On storage only"}[status]
            body.append(_panel(name, "".join(table), open_=status != combine.STORAGE_ONLY,
                               hint=f"{found[status]:,} values" + (": " + status[len('in RAM only '):]
                                                                    if status == combine.RAM_ONLY else "")))
        if indicators is not None:
            body.append(_indicator_panel(indicators))
        prov = [(k, meta.get(k, "")) for k in ("tool", "commit", "created_utc", "format", "run_folder", "image_sha256",
                                                "phone_run_folder", "phone_source_sha256", "phone_profile_sha256",
                                                "links_sha256")]
        prov.append(("viewer.sqlite SHA-256", (bundle_path.parent / (bundle_path.name + ".sha256")).read_text(
            encoding="ascii").split()[0] if (bundle_path.parent / (bundle_path.name + ".sha256")).is_file() else ""))
        body.append(_panel("Where this came from", "<dl>" + "".join(
            f"<dt>{esc(k)}</dt><dd>{esc(v) or 'not recorded'}</dd>" for k, v in prov) + "</dl>", open_=False))
        return _page(title, intro, "".join(body))
    finally:
        db.close()


def _rel(target: Path, start: Path) -> str:
    """A path relative to the combined folder (so the folder can be moved with its runs), with / separators."""
    try:
        return os.path.relpath(Path(target).resolve(), Path(start).resolve()).replace(os.sep, "/")
    except ValueError:  # another drive on Windows
        return str(Path(target).resolve())


def build(ram_run: str | Path, phone_run: str | Path, out_dir: str | Path | None = None,
          links_path: str | Path | None = None, indicators: list | None = None) -> dict:
    ram_run, phone_run = Path(ram_run), Path(phone_run)
    out = Path(out_dir) if out_dir else default_out(ram_run)
    summary = bundle.build(ram_run, out, phone_dir=phone_run, links_path=links_path)
    path = Path(summary["bundle"])
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        rows = db.execute(f"SELECT {', '.join(LINK_FIELDS)} FROM links ORDER BY id").fetchall()
    finally:
        db.close()
    with open(out / "links.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(LINK_FIELDS)
        for row in rows:
            writer.writerow([csv_safe(str(v)) for v in row])
    document = None
    if indicators:
        from . import storage_indicators

        document = storage_indicators.run(ram_run, phone_run, indicators)
        storage_indicators.write(document, out)
        summary["indicators"] = document
    _atomic(out / "combined-report.html", render(path, document))
    summary["out"] = str(out)
    (out / "combined.json").write_text(json.dumps({
        "format": "unbreakableforensics-combined/1", "ram_run": ram_run.name, "phone_run": phone_run.name,
        "ram_run_path": _rel(ram_run, out), "phone_run_path": _rel(phone_run, out),
        "bundle_sha256": summary["sha256"], "links": summary["phone"]["links"],
        "storage_indicators": summary["indicators"]["summary"] if indicators else "not run"}, indent=2) + "\n", encoding="utf-8")
    return summary
