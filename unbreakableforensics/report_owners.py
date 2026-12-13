"""Which processes and files hold the findings, from the RAM map's page owners.

The RAM map's ``page-runs.csv`` says, for each run of physical pages, what the
kernel's own page records say the pages were used for: a process's anonymous
memory (with its process ID and name), a file in the page cache (with its
path), compressed swap, the kernel, or free. This module looks up the page
owner of every occurrence each finder found and adds them up, per value and
across the whole report.

A page owner is the kernel's record of who held that page when the image was
taken. It is not validated against another tool, it does not show which app
wrote the bytes, and a copy in one process may have come from another.
"""

from __future__ import annotations

import html

from .report_wifi import OWNER_NOTE

MAX_OWNERS = 40       # rows in the summary table
TOP_PER_VALUE = 3     # owners named in a value's cell

LIMITATION = ("A page owner is the kernel's record, in the RAM map, of which process or file held that page when the "
              "image was taken. It is not validated, it does not show which app wrote the bytes, and a copy held "
              "by one process may have come from another (for example a keyboard, a notification or the system "
              "interface).")


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def address_of(row: dict):
    """The occurrence's physical address, whichever field the finder used."""
    for key in ("address_hex", "address"):
        value = row.get(key)
        if value not in (None, ""):
            return value
    return None


def owner_counts(rows: list, owners) -> list[tuple[str, int]]:
    """Each page owner of these occurrences with its count, the most first."""
    counts: dict[str, int] = {}
    for row in rows:
        address = address_of(row)
        if address is None:
            continue
        label = owners.describe(address) or "not in the RAM map"
        counts[label] = counts.get(label, 0) + 1
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


NOT_EXPLAINED = "not explained"
NO_PATH = "file with no path"   # what the RAM map writes for a file cache page whose path it could not read


def database_file(row: dict, owners) -> str:
    """The file the kernel's page record names for this row's page, or why it is not explained.

    Only a file cache page names a file, and only the one file its own page record gives. A page the
    records do not cover, an anonymous page, a free page or any other kind of page is "not explained";
    the nearest file is never used."""
    if not owners:
        return f"{NOT_EXPLAINED} (no RAM map in this run)"
    address = address_of(row)
    try:
        found = owners.lookup(int(str(address), 0)) if address is not None else None
    except ValueError:
        address = None
        found = None
    if address is None:
        return f"{NOT_EXPLAINED} (no physical address in the row)"
    if found is None:
        return f"{NOT_EXPLAINED} (the kernel's page records do not cover this page)"
    cls, detail = found
    if cls == "file":
        if detail and detail != NO_PATH:
            return detail
        return f"{NOT_EXPLAINED} (file cache page with no path recorded)"
    if cls == "anon":
        if detail and detail[0].isdigit():
            return f"{NOT_EXPLAINED} (anonymous memory of {detail})"
        return f"{NOT_EXPLAINED} (anonymous memory, {detail or 'no process recorded'})"
    if cls.startswith("free"):
        return f"{NOT_EXPLAINED} (free page)"
    return f"{NOT_EXPLAINED} ({cls or 'unknown'} page, not file cache)"


def database_file_cell(rows: list, owners) -> str:
    """A value's database files, one per occurrence's own page, with counts."""
    counts: dict[str, int] = {}
    for row in rows:
        name = row.get("_database_file") or database_file(row, owners)
        counts[name] = counts.get(name, 0) + 1
    found = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    bits = [f"{esc(label)} ({count:,})" for label, count in found[:TOP_PER_VALUE]]
    if len(found) > TOP_PER_VALUE:
        bits.append(f"and {len(found) - TOP_PER_VALUE:,} more")
    return "; ".join(bits)


def owner_cell(rows: list, owners) -> str:
    """A value's page owners, for a table cell: the top few with their counts."""
    found = owner_counts(rows, owners)
    if not found:
        return ""
    bits = [f"{esc(label)} ({count:,})" for label, count in found[:TOP_PER_VALUE]]
    if len(found) > TOP_PER_VALUE:
        bits.append(f"and {len(found) - TOP_PER_VALUE:,} more")
    return "; ".join(bits)


def summary_panel(sources: list[tuple[str, list]], owners, panel) -> str:
    """One row per page owner, with each finder's occurrence count in it."""
    sources = [(label, rows) for label, rows in sources if rows]
    if not sources:
        return ""
    title = "Where the findings are held"
    hint = "page owners from the RAM map, not validated"
    if not owners:
        return panel(title, "<p>This run has no completed RAM map, so the page owners of the findings are not "
                            "known. Process the capture with the kernel profile inputs to see them.</p>",
                     open_=False, hint=hint)
    table: dict[str, dict[str, int]] = {}
    for label, rows in sources:
        for owner, count in owner_counts(rows, owners):
            table.setdefault(owner, {})[label] = count
    ordered = sorted(table.items(), key=lambda item: (-sum(item[1].values()), item[0]))
    head = "".join(f"<th>{esc(label)}</th>" for label, _ in sources)
    body = []
    for owner, by in ordered[:MAX_OWNERS]:
        cells = "".join(f"<td>{by.get(label, 0):,}</td>" for label, _ in sources)
        body.append(f"<tr class='fv'><td class='v'>{esc(owner)}</td>{cells}<td><b>{sum(by.values()):,}</b></td></tr>")
    parts = [f"<p>Occurrences of each finder's candidates by the page owner of the page they are in "
             f"({len(table):,} owners). {esc(LIMITATION)}</p>",
             f"<table class='vt'><thead><tr><th title='{esc(OWNER_NOTE)}'>Page owner (not validated)</th>{head}"
             f"<th>All</th></tr></thead><tbody>{''.join(body)}</tbody></table>"]
    if len(ordered) > MAX_OWNERS:
        parts.append(f"<p class='small'>The {MAX_OWNERS} owners with the most occurrences are listed; "
                     f"{len(ordered) - MAX_OWNERS:,} more hold fewer.</p>")
    return panel(title, "".join(parts), open_=True, hint=hint)
