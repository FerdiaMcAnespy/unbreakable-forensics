"""Known test values: does each value the examiner planted appear in the candidates?

The examiner gives the values they put on the phone before the capture (a
message text, a search, a note). For each one, this module looks through every
finder's candidate rows (every field: text, value, matched bytes) and says
"found" with the sections and counts, "found, letter case differs", or "not
found in the candidates".

Not found in the candidates does not mean the value is not in memory: the
finders only read the layouts they know, and the pattern search's hits and the
image itself are not searched here. ``scan --keyword`` searches the whole
image for a value.
"""

from __future__ import annotations

import html

FOUND = "found"
FOUND_CASE = "found, letter case differs"
NOT_FOUND = "not found in the candidates"

LIMITATION = ("A value found here is in a candidate's decoded text or matched bytes; that shows the value is in the "
              "image in a layout a finder recognises, not who typed, sent or received it, or when. A value not found "
              "here may still be in memory in a layout no finder reads, in another encoding, or split across pages; "
              "the pattern search's hits and the image itself are not searched. To search the whole image for a "
              "value, run the scan command with --keyword.")


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def split_values(text: str) -> list[str]:
    """Values typed in one box, separated by semicolons or new lines, blanks and repeats dropped."""
    seen, values = set(), []
    for part in text.replace("\n", ";").split(";"):
        value = part.strip()
        if value and value not in seen:
            seen.add(value)
            values.append(value)
    return values


def _row_text(row: dict) -> str:
    # Keys starting with an underscore are the report's own notes (such as the page's file), not the row's value.
    return "\n".join(str(v) for k, v in row.items() if isinstance(v, str) and not k.startswith("_"))


def check(values: list[str], sources: list[tuple[str, list, str]]) -> list[dict]:
    """For each value, the result and the count in each section (``label``, ``rows``, section ``title``)."""
    texts = [(label, title, [_row_text(r) for r in rows]) for label, rows, title in sources if rows]
    results = []
    for number, value in enumerate(values, 1):
        folded = value.casefold()
        exact, case = [], []
        for label, title, rows in texts:
            hits = sum(1 for t in rows if value in t)
            near = sum(1 for t in rows if value not in t and folded in t.casefold())
            if hits:
                exact.append((label, title, hits))
            if near:
                case.append((label, title, near))
        result = FOUND if exact else FOUND_CASE if case else NOT_FOUND
        results.append({"number": number, "value": value, "result": result,
                        "sections": exact or case})
    return results


def panel_html(results: list[dict], panel, anchor) -> str:
    if not results:
        return ""
    found = sum(1 for r in results if r["result"] != NOT_FOUND)
    rows = []
    for r in results:
        where = "; ".join(f"<a href='#{anchor(title)}'>{esc(label)}</a> ({count:,})"
                          for label, title, count in r["sections"]) or "none"
        css = "ok" if r["result"] == FOUND else "warn" if r["result"] == FOUND_CASE else "no"
        rows.append(f"<tr class='fv'><td class='v'>{esc(r['value'])}</td><td class='{css}'><b>{esc(r['result'])}</b></td>"
                    f"<td>{where}</td></tr>")
    body = (f"<p>{found:,} of {len(results):,} known test values entered for this report are in the candidates. "
            "The counts are candidate occurrences holding the value.</p>"
            "<table class='vt'><thead><tr><th>Known value (examiner input)</th><th>Result</th>"
            "<th>Where (occurrences)</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
            + f"<p class='small'>{esc(LIMITATION)}</p>")
    return panel("Known test values", body, open_=True, hint=f"{found} of {len(results)} found")
