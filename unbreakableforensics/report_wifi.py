"""The run report's Wi-Fi section and the page-owner lookup from the RAM map.

Both read only what the run already wrote: the Wi-Fi step's
``wifi_candidates.csv`` and ``wifi_candidates.json``, and the RAM map's
``page-runs.csv``. Neither opens the image.

The page owner is the RAM map's description of the page an occurrence sits
in (for anonymous memory, the process ID and name the kernel lists as
mapping it). It has not been validated against another tool, and the report
says so wherever it is shown.
"""

from __future__ import annotations

import bisect
import csv
import html
from pathlib import Path

from .wifi import MEANING, networks

STATE_NOT_SELECTED = "not selected"
STATE_ZERO = "completed, zero candidates"
STATE_FOUND = "completed, candidates found"
STATE_FAILED = "failed"
STATE_INCOMPLETE = "cancelled or incomplete"
STATE_UNREADABLE = "output missing or unreadable"
GOOD = ("completed", "completed with warnings")
OWNER_NOTE = "page owner from the RAM map, not validated"
MAX_OCCURRENCES = 500  # per network on the page; every occurrence stays in wifi_candidates.csv
WIFI_LIMITATION = ("A Wi-Fi candidate is a network name or access-point address found in a layout the tool "
                   "recognises. It is not proof that the phone connected to that network, or of when; a saved "
                   "network name shows only that the network was saved.")
KIND_LABELS = {
    "wifi-status": "Wi-Fi status record",
    "scan-result": "scan result",
    "signal-poll": "signal check",
    "quick-settings": "quick-settings label",
    "saved-network": "saved network",
    "supplicant-associate": "join attempt (wpa_supplicant)",
    "supplicant-connected": "connection completed (wpa_supplicant)",
    "beacon": "802.11 beacon",
}


def esc(value) -> str:
    from .runreport import esc as _esc

    return _esc(value)


def _local(run_dir: Path, out: str | None) -> Path | None:
    from .runreport import _local as local

    return local(run_dir, out)


def _sha256(path: Path) -> str | None:
    from .runreport import _sha256 as sha

    return sha(path)


def _read_json(path: Path):
    from .runreport import _read_json as read

    return read(path)


def read_wifi(run_dir: Path, record: dict) -> dict:
    """The Wi-Fi step's rows and summary, with a plain state, as read_sms does for SMS."""
    steps = {s.get("key"): s for s in record.get("steps") or []}
    step = steps.get("wifi")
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
    csv_path = folder / "wifi_candidates.csv" if folder else None
    summary = _read_json(folder / "wifi_candidates.json") if folder else None
    if csv_path is None or not csv_path.is_file() or not isinstance(summary, dict):
        result.update(state=STATE_UNREADABLE, note="wifi_candidates.csv or wifi_candidates.json is missing or unreadable")
        return result
    try:
        with open(csv_path, newline="", encoding="utf-8") as handle:
            rows = []
            for number, row in enumerate(csv.DictReader(handle), 1):
                row = {k: (v or "") for k, v in row.items() if k is not None}
                row["_n"] = number
                rows.append(row)
    except (OSError, UnicodeDecodeError, csv.Error) as error:
        result.update(state=STATE_UNREADABLE, note=f"wifi_candidates.csv could not be read ({error})")
        return result
    result.update(rows=rows, summary=summary, csv_sha256=_sha256(csv_path), state=STATE_FOUND if rows else STATE_ZERO)
    stated = summary.get("candidates")
    if isinstance(stated, int) and stated != len(rows):
        result["note"] = (f"wifi_candidates.json says {stated:,} candidates but wifi_candidates.csv has "
                          f"{len(rows):,} rows; the section shows the CSV")
    return result


class PageOwners:
    """Look up which page run of the RAM map holds a physical address."""

    def __init__(self, runs: list[tuple[int, int, str, str]], source: str = "", sha256: str | None = None):
        runs = sorted(runs)
        self.starts = [r[0] for r in runs]
        self.runs = runs
        self.source = source
        self.sha256 = sha256

    def __bool__(self) -> bool:
        return bool(self.runs)

    def lookup(self, address: int) -> tuple[str, str] | None:
        index = bisect.bisect_right(self.starts, address) - 1
        if index < 0:
            return None
        start, end, cls, detail = self.runs[index]
        return (cls, detail) if start <= address < end else None

    def describe(self, address) -> str:
        try:
            found = self.lookup(int(str(address), 0))
        except ValueError:
            return ""
        if found is None:
            return "not in the RAM map" if self.runs else ""
        cls, detail = found
        if detail == "":
            return cls
        if cls == "anon":
            return f"process {detail} (anonymous memory)"
        return f"{cls}: {detail}"


def read_owners(run_dir: Path, record: dict) -> PageOwners:
    """The RAM map's page runs, if the run has them; an empty lookup otherwise."""
    step = next((s for s in record.get("steps") or [] if s.get("key") == "ram-map"), None)
    folder = _local(run_dir, step.get("out")) if step else None
    path = folder / "page-runs.csv" if folder else None
    if path is None or not path.is_file() or (step.get("status") or "") not in GOOD:
        return PageOwners([])
    runs = []
    try:
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                try:
                    runs.append((int(row["first_physical_address"], 0), int(row["end_physical_address"], 0),
                                 row.get("class") or "", row.get("detail") or ""))
                except (KeyError, TypeError, ValueError):
                    continue
    except (OSError, UnicodeDecodeError, csv.Error):
        return PageOwners([])
    return PageOwners(runs, f"page-runs.csv in {folder.name}", _sha256(path))


def _value(row: dict, name: str) -> str:
    return esc(row.get(name))


def _counts(mapping: dict, labels: dict | None = None) -> str:
    return ", ".join(f"{esc((labels or {}).get(k, k))} {v:,}" for k, v in mapping.items())


def section(wifi: dict, owners: PageOwners, panel, links: dict | None = None) -> tuple[list[str], int]:
    """HTML panels for the Wi-Fi step, and the number of network names. ``panel`` is runreport._panel."""
    rows = wifi["rows"]
    groups = networks(rows) if rows else []
    out = []
    body = [f"<p>Wi-Fi step: <span class='state'>{esc(wifi['state'])}</span></p>"]
    if wifi.get("note"):
        body.append(f"<p class='small'>{esc(wifi['note'])}</p>")
    if wifi["state"] in (STATE_FOUND, STATE_ZERO):
        by_kind: dict[str, int] = {}
        for row in rows:
            by_kind[row.get("kind") or ""] = by_kind.get(row.get("kind") or "", 0) + 1
        body.append(f"<p>{len(rows):,} candidate occurrences for {len(groups):,} network name"
                    f"{'s' if len(groups) != 1 else ''} (by layout: {_counts(by_kind, KIND_LABELS) or 'none'}). "
                    "Rows are grouped by network name; a line that names only an access point is grouped by its "
                    "address. Each layout says something different, and none proves a connection at a given "
                    "time:</p><ul class='small'>"
                    + "".join(f"<li><b>{esc(KIND_LABELS[k])}</b>: {esc(MEANING[k])}.</li>" for k in KIND_LABELS)
                    + "</ul>")
        if owners:
            body.append(f"<p class='small'>Processes are the {esc(OWNER_NOTE)}: the RAM map says which process "
                        "or cache held the page each occurrence is in.</p>")
        else:
            body.append("<p class='small'>No RAM map was available for this run, so occurrences are not linked "
                        "to processes.</p>")
        link_bits = [f"<a href='{html.escape(href, quote=True)}'>{esc(label)}</a>"
                     for label, href in (links or {}).items()]
        if link_bits:
            body.append("<p>Source files: " + " | ".join(link_bits) + "</p>")
    if not groups:
        out.append(panel("Wi-Fi network candidates", "".join(body), open_=True))
        return out, 0
    from .report_explain import verdict_attr, verdict_cell, viewer_at
    body.append(f"<h3>Networks: {len(groups):,} name{'s' if len(groups) != 1 else ''}, {len(rows):,} occurrences</h3>")
    table = ["<div class='controls'><input type='search' id='wq' placeholder='Search the Wi-Fi table' "
             "aria-label='Search the Wi-Fi table'><span id='wshown' class='small'></span></div>",
             "<div class='scroll'><table class='cand wifi'><thead><tr>"
             "<th title='the network name (SSID) as stored' style='width:16%'>Network name (SSID)</th>"
             "<th title='access-point MAC addresses seen with this name'>Access points (BSSID)</th>"
             "<th title='what the layouts found suggest; none is proof of a connection at a time'>What was found</th>"
             "<th title='occurrences in the image, by layout'>Occurrences</th>"
             "<th title='believable, uncertain or unlikely, by fixed rules; hover for the reasons'>Assessment</th>"
             f"<th title='{esc(OWNER_NOTE)}'>Processes (page owner, not validated)</th></tr></thead>"]
    for index, group in enumerate(groups):
        name = esc(group["ssid"]) or "<span class='small'>no name in these lines</span>"
        aps = "<br>".join(f"{esc(b)} ({n:,})" for b, n in group["bssids"].items()) or "none recorded"
        procs: dict[str, int] = {}
        if owners:
            for row in group["rows"]:
                label = owners.describe(row.get("address")) or "not in the RAM map"
                row["_owner"] = label
                procs[label] = procs.get(label, 0) + 1
        top = sorted(procs.items(), key=lambda item: -item[1])
        proc_text = "<br>".join(f"{esc(k)} ({v:,})" for k, v in top[:5]) + \
            (f"<div class='small'>and {len(top) - 5:,} more</div>" if len(top) > 5 else "") if top else "not available"
        states = f"<div class='small'>supplicant states: {_counts(group['states'])}</div>" if group["states"] else ""
        found = "<ul class='small'>" + "".join(f"<li>{esc(line)}</li>" for line in group["indicators"]) + "</ul>"
        occ = []
        for row in group["rows"][:MAX_OCCURRENCES]:
            radio = " ".join(x for x in (
                f"{row.get('frequency_mhz')} MHz" if row.get("frequency_mhz") else "",
                f"channel {row.get('channel')}" if row.get("channel") else "",
                f"{row.get('level_dbm')} dBm" if row.get("level_dbm") else "") if x)
            saved = "; ".join(x for x in (row.get("security") or "",
                                          f"HasEverConnected={row.get('ever_connected')}" if row.get("ever_connected") else "") if x)
            phone = " / ".join(x for x in (_value(row, "device_mac"), _value(row, "ip")) if x)
            occ.append(
                "<tr>" + f"<td class='v'>{esc(row.get('address_hex'))}</td><td>{viewer_at(row)}</td>"
                f"<td>{esc(row.get('range_index'))}</td>"
                f"<td>{esc(KIND_LABELS.get(row.get('kind'), row.get('kind')))}<div class='small'>{esc(row.get('form'))}</div></td>"
                f"<td class='mac'>{_value(row, 'bssid')}</td><td>{esc(row.get('state'))}</td>"
                f"<td>{esc(saved)}</td><td>{esc(radio)}</td><td class='v'>{phone}</td>"
                f"<td>{esc(row.get('_owner', ''))}</td><td>{esc(row.get('_n'))}</td>"
                f"<td><details><summary>matched</summary><div class='hex'>{_value(row, 'matched')}</div>"
                "</details></td></tr>")
        more = (f"<p class='small'>The first {MAX_OCCURRENCES:,} of {len(group['rows']):,} are shown; every occurrence "
                "is in wifi_candidates.csv.</p>" if len(group["rows"]) > MAX_OCCURRENCES else "")
        table.append(
            f"<tbody class='w'{verdict_attr(group['rows'])}>"
            f"<tr><td class='v'>{name}</td><td class='mac'>{aps}</td><td>{found}{states}</td>"
            f"<td>{len(group['rows']):,}<div class='small'>{_counts(group['kinds'], KIND_LABELS)}</div></td>"
            f"<td>{verdict_cell(group['rows'])}</td>"
            f"<td class='small'>{proc_text}</td></tr>"
            f"<tr class='occrow'><td colspan='6'><details class='occ'><summary>All {len(group['rows']):,} "
            f"occurrence{'s' if len(group['rows']) != 1 else ''} of this network</summary>{more}<table><thead><tr>"
            "<th>Physical address</th><th>File offset</th><th>LiME range</th><th>Layout and form</th>"
            "<th>BSSID</th><th>Supplicant state</th><th>Security, saved state</th><th>Radio</th>"
            "<th>Phone Wi-Fi MAC / IP (as stated)</th>"
            f"<th title='{esc(OWNER_NOTE)}'>Page owner (not validated)</th><th>CSV row</th><th>Matched text</th>"
            f"</tr></thead><tbody>{''.join(occ)}</tbody></table></details></td></tr></tbody>")
    table.append("</table></div>")
    out.append(panel("Wi-Fi network candidates", "".join(body) + "".join(table), open_=True,
                     hint=f"{len(groups):,} names, {len(rows):,} occurrences; candidates, not proof"))
    return out, len(groups)
