"""The "Phone" panel at the top of the run report (from 0.26.0).

It shows what the phone reported about itself just before the capture
(``identity`` in ``acquisition.json``): model, build number, Android version,
security patch, serial number, kernel, and each SIM's ICCID, phone number and
IMSI from Android's own SIM table. Each SIM value is also looked for in every
finder's candidates, so the report says whether it is in the memory image in a
layout a finder reads.

The serial number, ICCID, phone number and IMSI identify the phone, the SIM
and its owner. The report shows them in full; it is the one report and stays
on the examiner's PC. Captures made before 0.26.0 have no ``identity``, and
the panel says so.
"""

from __future__ import annotations

import html

from . import report_known
from .collect.identity import SIM_COLUMNS, SIM_LABELS

SEARCHED = ("icc_id", "number", "imsi")
NOTE = ("These are what the phone's system reported just before the capture, not values recovered from the image. "
        "Android's SIM table keeps every SIM the phone has seen; a slot of -1 means that SIM is not in the phone now. MCC and MNC are the "
        "country and network codes.")


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def number_forms(value: str) -> list[str]:
    """A phone number as written, and without a leading + or with the UK 44 written as 0."""
    forms = [value]
    digits = value.replace(" ", "")
    for form in (digits, digits.lstrip("+")):
        if form not in forms:
            forms.append(form)
    if digits.startswith("+44"):
        forms.append("0" + digits[3:])
    return [f for f in forms if len(f.lstrip("+")) >= 6]


def check(identity: dict | None, sources: list) -> list[dict]:
    """For each SIM's ICCID, number and IMSI: is it in any finder's candidates (any form for a number)?"""
    results = []
    for slot, sim in enumerate((identity or {}).get("sims") or [], 1):
        for column in SEARCHED:
            value = sim.get(column)
            if not value:
                continue
            forms = number_forms(value) if column == "number" else [value]
            found = [r for r in report_known.check(forms, sources) if r["result"] == report_known.FOUND]
            sections = {}
            for r in found:
                for label, title, count in r["sections"]:
                    sections[(label, title)] = max(sections.get((label, title), 0), count)
            results.append({"sim": slot, "what": SIM_LABELS[column], "value": value,
                            "sections": [(label, title, count) for (label, title), count in sections.items()]})
    return results


def panel_html(identity: dict | None, found: list[dict], panel, anchor) -> str:
    if not identity:
        body = ("<p>Not recorded. Captures made before 0.26.0 did not read the phone's model, build or SIM "
                "details. A new capture records them.</p>")
        return panel("Phone", body, open_=True, hint="not recorded")
    rows = []
    for label, value in (identity.get("properties") or {}).items():
        if value is None:
            continue
        rows.append(f"<tr><th>{esc(label)}</th><td class='v'>{esc(value)}</td></tr>")
    if identity.get("kernel"):
        rows.append(f"<tr><th>Kernel</th><td class='v'>{esc(identity['kernel'])}</td></tr>")
    body = ["<table class='vt kv'><tbody>" + "".join(rows) + "</tbody></table>"]
    sims = identity.get("sims") or []
    if sims:
        columns = [c for c in SIM_COLUMNS if any(s.get(c) for s in sims)]
        head = "".join(f"<th>{esc(SIM_LABELS[c])}</th>" for c in columns)
        lines = []
        for sim in sims:
            cells = []
            for c in columns:
                cells.append(f"<td class='v'>{esc(sim.get(c) or '')}</td>")
            lines.append("<tr>" + "".join(cells) + "</tr>")
        body.append("<h3>SIM cards</h3><div style='overflow-x:auto'><table class='vt'><thead><tr>" + head
                    + "</tr></thead><tbody>" + "".join(lines) + "</tbody></table></div>")
    if found:
        lines = []
        for r in found:
            shown = f"{r['what']} of SIM {r['sim']} ({r['value']})"
            where = "; ".join(f"<a href='#{anchor(title)}'>{esc(label)}</a> ({count:,})"
                              for label, title, count in r["sections"]) or "not in the candidates"
            lines.append(f"<tr><td class='v'>{esc(shown)}</td><td>{where}</td></tr>")
        body.append("<h3>Are they in the memory image?</h3><table class='vt'><thead><tr><th>Value</th>"
                    "<th>Found in (occurrences)</th></tr></thead><tbody>" + "".join(lines) + "</tbody></table>"
                    f"<p class='small'>{esc(report_known.LIMITATION)}</p>")
    for note in identity.get("notes") or []:
        body.append(f"<p class='small'>{esc(note)}</p>")
    body.append(f"<p class='small'>{esc(NOTE)}</p>")
    model = (identity.get("properties") or {}).get("Model") or "phone"
    return panel("Phone", "".join(body), open_=True, hint=model)
