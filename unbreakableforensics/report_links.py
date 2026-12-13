"""The run report's panel of shared values and shared pages (from 0.29.0).

Two things are drawn from the finders' saved rows; nothing here opens the image:

- the same phone number, email address or website found by more than one
  finder (for example a number in an SMS row and in a WhatsApp marker);
- findings from different finders on the same 4 KiB page of physical memory.

A shared value says only that it was found more than once. A shared page says
only where the findings sit: slab pages, reused pages and the page cache mix
unrelated data, so sharing a page does not show that findings are related or
were recorded together.
"""

from __future__ import annotations

import html

from .interpret import entities
from .readable import readable

PAGE = 4096
MAX_ROWS = 60
NOTE = ("A shared value means it was found by more than one finder. That does not show that the findings "
        "belong to one conversation, one person or one moment.")
PAGE_NOTE = ("These findings sit on the same 4 KiB page of physical memory. "
             "Sharing a page does not show that they are related or were recorded together.")


def _value(row: dict) -> str:
    return " ".join(str(row.get(k) or "") for k in ("value", "party", "body", "text", "sender") if row.get(k))


def _page(row: dict) -> int | None:
    try:
        return int(str(row.get("address_hex") or ""), 16) // PAGE * PAGE
    except ValueError:
        return None


def connections(sources: dict) -> dict:
    """``sources`` maps a finder's title to its rows. Returns shared values and co-located pages."""
    by_entity: dict = {}
    by_page: dict = {}
    for title, rows in sources.items():
        for row in rows or []:
            value = _value(row)
            for entity in entities(value):
                by_entity.setdefault(entity, {}).setdefault(title, 0)
                by_entity[entity][title] += 1
            page = _page(row)
            if page is not None and value and readable(value):
                by_page.setdefault(page, {}).setdefault(title, []).append(value)
    shared = sorted(((e, f) for e, f in by_entity.items() if len(f) > 1), key=lambda item: (-len(item[1]), item[0]))
    pages = sorted(((p, f) for p, f in by_page.items() if len(f) > 1), key=lambda item: item[0])
    return {"values": shared, "pages": pages}


def section(sources: dict, panel) -> list[str]:
    found = connections(sources)
    if not found["values"] and not found["pages"]:
        return []
    esc = html.escape
    parts = [f"<p>{esc(NOTE)}</p>"] if found["values"] else []
    if found["values"]:
        parts.append("<h3>The same value in more than one finder</h3><table><tr><th>Value</th><th>Found by</th></tr>")
        for (kind, value), finders in found["values"][:MAX_ROWS]:
            shown = f"{kind}: {value}"
            where = ", ".join(f"{t} ({n})" for t, n in sorted(finders.items()))
            parts.append(f"<tr><td>{esc(shown)}</td><td>{esc(where)}</td></tr>")
        parts.append("</table>")
    if found["pages"]:
        parts.append(f"<h3>Findings that share a memory page</h3><p>{esc(PAGE_NOTE)}</p><table><tr><th>Page</th><th>What is on it</th></tr>")
        for page, finders in found["pages"][:MAX_ROWS]:
            items = "<br>".join(f"{esc(t)}: " + esc("; ".join(dict.fromkeys(v))[:200])
                                for t, v in sorted(finders.items()))
            parts.append(f"<tr><td><code>{page:#x}</code></td><td>{items}</td></tr>")
        parts.append("</table>")
    return [panel("Findings that share a memory page", "".join(parts),
                  hint="the same value in different finders, or the same 4 KiB page")]
