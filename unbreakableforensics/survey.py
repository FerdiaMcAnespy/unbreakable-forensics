"""Whole-image survey: describe every page, find known structures, count artefacts.

A RAM image has no index, so this does not say what every byte *is*. It says
what every 4 KiB page *looks like* (fixed, stated rules), where known file and
data structures start (signatures, which are leads rather than proof), and how
many recognisable artefacts there are (the built-in patterns and the SMS
decoder). Plan and limits: ````.

By default no values or text from the image are written to the report, only
counts and addresses, because an image can hold the examiner's own text (the
emulator images hold text copied from the host computer).
"""

from __future__ import annotations

import html
import re
import zlib
from collections import Counter
from dataclasses import dataclass

from .lime import MemoryImage

PAGE = 4096
BLOCK = 1024 * 1024
CHUNK = 16 * 1024 * 1024  # a multiple of PAGE and BLOCK, so pages stay aligned to their range
OVERLAP = 64  # longer than the longest signature

# Page classes, in the order they are tested.
ZERO, FILL, TEXT, TEXT16, COMPRESSED, BINARY = "empty", "filled", "text", "text-utf16", "compressed", "binary"
# Pages LEMON wrote in place of memory it did not read. LEMON's dump.c fills such a
# chunk with a repeated 16-byte text: "LEMON FAIL READ " when a read fails and
# "QUALCOMM SECURE " for a Qualcomm secure page (page.private == 0xEEEEEEEE). They
# are tested before text. Only a whole page of one text, from its first byte, is
# put here; a page that holds the text in part keeps its ordinary class.
LEMON_FAIL, QCOM_SECURE = "not-captured-lemon", "not-captured-qualcomm"
# New classes go at the end, so the older blocks.csv columns keep their places.
CLASSES = (ZERO, FILL, TEXT, TEXT16, COMPRESSED, BINARY, LEMON_FAIL, QCOM_SECURE)
NOT_CAPTURED = (LEMON_FAIL, QCOM_SECURE)
FILLER_TEXT = {LEMON_FAIL: b"LEMON FAIL READ ", QCOM_SECURE: b"QUALCOMM SECURE "}
_FILLER = {text: (cls, text * (PAGE // len(text))) for cls, text in FILLER_TEXT.items()}
CLASS_LABELS = {
    ZERO: "Empty (all zero bytes)",
    FILL: "Filled (one repeated byte)",
    TEXT: "Text (8-bit: ASCII or UTF-8)",
    TEXT16: "Text (UTF-16LE)",
    COMPRESSED: "Compressed or encrypted",
    BINARY: "Other binary (code, structures, data)",
    LEMON_FAIL: "not captured: LEMON could not read this memory",
    QCOM_SECURE: "not captured: Qualcomm secure memory (LEMON did not read it)",
}
CLASS_COLOURS = {
    ZERO: "#e8ecf1",
    FILL: "#c9d2dc",
    TEXT: "#2f7d4f",
    TEXT16: "#7cc49a",
    COMPRESSED: "#b5473a",
    BINARY: "#3b6ea8",
    LEMON_FAIL: "#7a5a96",
    QCOM_SECURE: "#a08a3c",
}
TEXT_SHARE = 0.85  # share of printable bytes for a text page
COMPRESSED_RATIO = 0.95  # zlib level 1 output at least this share of the input

_PRINTABLE = bytes(range(0x20, 0x7F)) + b"\t\n\r"
_HIGH = bytes(range(0x80, 0x100))  # UTF-8 continuation and lead bytes count as text

_CONTROL = bytes(b for b in range(0x80) if b not in _PRINTABLE)
TEXT_ASCII_SHARE = 0.6  # random data is about 37% printable ASCII, so it cannot pass


def classify_page(page: bytes) -> str:
    """One class for one page, by fixed rules (see CLASS_LABELS)."""
    if not page.strip(b"\x00"):
        return ZERO
    if not page.strip(page[:1]):
        return FILL
    filler = _FILLER.get(page[:16])
    if filler is not None and page == filler[1]:
        return filler[0]
    n = len(page)
    if len(page.translate(None, _PRINTABLE + _HIGH)) <= n * (1 - TEXT_SHARE) and len(page.translate(None, _HIGH + _CONTROL)) >= n * TEXT_ASCII_SHARE:
        return TEXT
    odd, even = page[1::2], page[0::2]
    if odd.count(0) >= len(odd) * TEXT_SHARE and len(even.translate(None, _PRINTABLE)) <= len(even) * (1 - TEXT_SHARE):
        return TEXT16
    if len(zlib.compress(page, 1)) >= n * COMPRESSED_RATIO:
        return COMPRESSED
    return BINARY


@dataclass(frozen=True)
class Signature:
    name: str
    magic: bytes
    meaning: str
    at_page_start: bool = False


SIGNATURES = (
    Signature("sqlite-db", b"SQLite format 3\x00", "SQLite database file header (first page of a database)"),
    Signature("zip", b"PK\x03\x04", "ZIP entry (also APK and JAR files)"),
    Signature("png", b"\x89PNG\r\n\x1a\n", "PNG image"),
    Signature("jpeg", b"\xff\xd8\xff", "JPEG image start"),
    Signature("gzip", b"\x1f\x8b\x08", "gzip stream"),
    Signature("dex", b"dex\n0", "Android DEX bytecode file"),
    Signature("xml", b"<?xml ", "XML declaration (text XML)"),
    Signature("http", b"HTTP/1.1 ", "HTTP response line"),
    Signature("pem", b"-----BEGIN ", "PEM block (certificate or key)"),
    Signature("elf", b"\x7fELF", "ELF executable or library, at a page start", at_page_start=True),
    Signature("android-binary-xml", b"\x03\x00\x08\x00", "Android binary XML, at a page start", at_page_start=True),
)
SQLITE_PAGE = "sqlite-page"
SQLITE_PAGE_MEANING = "Possible SQLite b-tree page (page header checks only), at a page start"
FIRST_ADDRESSES = 5


def not_captured_pages(classes: dict) -> int:
    """Pages LEMON filled in place of memory it did not read (see NOT_CAPTURED)."""
    return sum(classes.get(c, 0) for c in NOT_CAPTURED)


def _no_data(classes: dict) -> int:
    """Pages that hold no data from the phone: empty, filled or not captured."""
    return classes.get(ZERO, 0) + classes.get(FILL, 0) + not_captured_pages(classes)


def looks_like_sqlite_page(page: bytes) -> bool:
    """A loose check of a SQLite b-tree page header at the start of a 4 KiB page.

    Page types 2, 5, 10 and 13 (SQLite file format, b-tree pages); a cell
    count from 1 to 1,000; a cell-content start after the cell pointer array
    and inside the page; and the cell pointers inside the page. Page 1 of a
    database starts with the file header instead, which is the ``sqlite-db``
    signature.
    """
    if len(page) < 12 or page[0] not in (2, 5, 10, 13):
        return False
    header = 12 if page[0] in (2, 5) else 8
    cells = int.from_bytes(page[3:5], "big")
    content = int.from_bytes(page[5:7], "big") or 65536
    if not 1 <= cells <= 1000 or page[7] > 60:
        return False
    pointers_end = header + 2 * cells
    if not pointers_end <= content <= len(page):
        return False
    for i in range(cells):
        pointer = int.from_bytes(page[header + 2 * i : header + 2 * i + 2], "big")
        if not content <= pointer < len(page):
            return False
    return True


def _new_counts() -> dict:
    return {
        "classes": Counter(),
        "signatures": {s.name: {"count": 0, "first": []} for s in SIGNATURES} | {SQLITE_PAGE: {"count": 0, "first": []}},
    }


def _note(entry: dict, address: int) -> None:
    entry["count"] += 1
    if len(entry["first"]) < FIRST_ADDRESSES:
        entry["first"].append(address)


def survey_pages(image: MemoryImage, chunk_size: int = CHUNK, progress=None) -> dict:
    """Steps 1, 2 and 5 of the plan: page classes, signatures and the 1 MiB block map."""
    if chunk_size % BLOCK:
        raise ValueError("chunk_size must be a multiple of 1 MiB")
    totals = _new_counts()
    blocks = []
    ranges = []
    done = 0
    total = image.total_bytes
    for item in image.ranges:
        ranges.append({"index": item.index, "start": item.start, "end": item.end, "size": item.size, "classes": Counter()})
    by_index = {r["index"]: r for r in ranges}
    for chunk in image.iter_chunks(chunk_size, OVERLAP):
        data = chunk.data
        own = data[chunk.own_start : chunk.own_end]
        base = chunk.address + chunk.own_start
        rng = by_index[chunk.mem_range.index]
        for block_at in range(0, len(own), BLOCK):
            block = own[block_at : block_at + BLOCK]
            classes = Counter()
            signatures = Counter()
            for page_at in range(0, len(block), PAGE):
                page = block[page_at : page_at + PAGE]
                address = base + block_at + page_at
                cls = classify_page(page)
                classes[cls] += 1
                for sig in SIGNATURES:
                    if sig.at_page_start and page.startswith(sig.magic):
                        _note(totals["signatures"][sig.name], address)
                        signatures[sig.name] += 1
                if cls == BINARY and looks_like_sqlite_page(page):
                    _note(totals["signatures"][SQLITE_PAGE], address)
                    signatures[SQLITE_PAGE] += 1
            # signatures anywhere: matches that start inside this block
            lo = chunk.own_start + block_at
            hi = lo + len(block)
            for sig in SIGNATURES:
                if sig.at_page_start:
                    continue
                at = data.find(sig.magic, lo)
                while at != -1 and at < hi:
                    _note(totals["signatures"][sig.name], chunk.address + at)
                    signatures[sig.name] += 1
                    at = data.find(sig.magic, at + 1)
            totals["classes"].update(classes)
            rng["classes"].update(classes)
            main = max(CLASSES, key=lambda c: (classes[c], -CLASSES.index(c)))
            blocks.append({"start": base + block_at, "pages": sum(classes.values()), "classes": dict(classes), "main": main, "signatures": dict(signatures)})
        done += len(own)
        if progress:
            progress(done, total)
    return {"pages": sum(totals["classes"].values()), "classes": dict(totals["classes"]), "signatures": totals["signatures"], "ranges": ranges, "blocks": blocks}


UNIQUE_CAP = 100_000  # distinct values kept per pattern; beyond it the count is a lower bound


def survey_patterns(image: MemoryImage, show_values: bool = False, examples: int = 3, progress=None) -> list[dict]:
    """Step 3: built-in pattern hits by pattern, as ``scan`` finds them."""
    from .patterns import builtin_patterns
    from .scanner import ENCODINGS, scan

    patterns = builtin_patterns()
    rows: dict[str, dict] = {}
    for p in patterns:
        rows[p.name] = {"pattern": p.name, "category": p.category, "description": p.description, "hits": 0, "unique": set(), "unique_capped": False, "encodings": Counter(), "first": [], "examples": []}
    for hit in scan(image, patterns, ENCODINGS, progress=progress):
        row = rows[hit.pattern]
        row["hits"] += 1
        row["encodings"][hit.encoding] += 1
        if len(row["first"]) < FIRST_ADDRESSES:
            row["first"].append(hit.address)
        value = hit.decoded or hit.value
        if value not in row["unique"]:
            if len(row["unique"]) < UNIQUE_CAP:
                row["unique"].add(value)
            else:
                row["unique_capped"] = True
        if show_values and len(row["examples"]) < examples and value not in row["examples"]:
            row["examples"].append(value)
    out = []
    for row in rows.values():
        row["unique"] = len(row["unique"])
        row["encodings"] = dict(row["encodings"])
        out.append(row)
    return sorted(out, key=lambda r: (-r["hits"], r["pattern"]))


def survey_sms(image: MemoryImage, show_values: bool = False, examples: int = 5, progress=None) -> dict:
    """Step 4: structurally valid SMS-DELIVER PDUs, by form."""
    from .sms_pdu import find_deliver

    forms = Counter()
    first = []
    shown = []
    for c in find_deliver(image, progress=progress):
        forms[c.form] += 1
        if len(first) < FIRST_ADDRESSES:
            first.append(c.address)
        if show_values and len(shown) < examples:
            shown.append({"address": c.address, "form": c.form, "sender": c.pdu.sender, "timestamp": c.pdu.timestamp})
    return {"total": sum(forms.values()), "forms": dict(forms), "first": first, "examples": shown}


# --- report -----------------------------------------------------------------


def _pct(part: int, whole: int) -> str:
    return f"{100 * part / whole:.1f}%" if whole else "0%"


def _size(n: int) -> str:
    for unit in ("bytes", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n:,} {unit}" if unit == "bytes" else f"{n:,.1f} {unit}"
        n /= 1024
    return str(n)


def _unique(row: dict) -> str:
    """The distinct-value count, marked as a lower bound when the cap was reached."""
    if row.get("unique_capped"):
        return f"at least {row['unique']:,} (limit reached)"
    return f"{row['unique']:,}"


def _addresses(values) -> str:
    return ", ".join(f"{a:#x}" for a in values) or "none"


def survey_markdown(result: dict) -> str:
    pages = result["pages"]["pages"]
    lines = [
        f"# Memory survey: {result['case'] or result['image_name']}",
        "",
        f"- Tool: {result['tool']}",
        f"- Image: `{result['image_name']}`, {result['image_size']:,} bytes, {len(result['pages']['ranges'])} ranges, {pages:,} pages of 4 KiB",
        f"- SHA-256: `{result['image_sha256']}`" + (" (unchanged)" if result["integrity"]["unchanged"] else " (CHANGED during the run)"),
        f"- Time: {result['seconds']:.1f} s. Values shown: {'yes' if result['show_values'] else 'no (counts and addresses only)'}",
        f"- Not captured (LEMON filler in place of memory): {not_captured_pages(result['pages']['classes']):,} pages",
        "",
        "## What the pages look like",
        "",
        "| Class | Pages | Share |",
        "|---|---|---|",
    ]
    for c in CLASSES:
        n = result["pages"]["classes"].get(c, 0)
        lines.append(f"| {CLASS_LABELS[c]} | {n:,} | {_pct(n, pages)} |")
    lines += ["", "## Known structures", "", "| Structure | Count | First addresses |", "|---|---|---|"]
    for name, meaning, entry in _signature_rows(result):
        lines.append(f"| {meaning} (`{name}`) | {entry['count']:,} | {_addresses(entry['first'])} |")
    if result.get("patterns") is not None:
        lines += ["", "## Artefact indicators (built-in patterns)", "", "| Pattern | Category | Hits | Unique | First addresses |", "|---|---|---|---|---|"]
        for r in result["patterns"]:
            lines.append(f"| `{r['pattern']}` | {r['category']} | {r['hits']:,} | {_unique(r)} | {_addresses(r['first'])} |")
    if result.get("sms") is not None:
        s = result["sms"]
        lines += ["", "## SMS", "", f"{s['total']:,} structurally valid SMS-DELIVER PDUs: " + (", ".join(f"{k} {v:,}" for k, v in sorted(s["forms"].items())) or "none") + "."]
    lines += ["", "## Limits", ""] + [f"- {x}" for x in LIMITS] + [""]
    return "\n".join(lines)


LIMITS = (
    "A page class says what the bytes look like under fixed rules, not what they are: text pages can be code or tables, and compressed and encrypted data look the same.",
    "A signature is a lead, not proof: short ones (JPEG, gzip, ZIP) match by chance in random data, and the SQLite page check is labelled 'possible'.",
    "Nothing here is attributed to an app or a process; that needs kernel structures, which this tool does not parse.",
    "A page is counted as not captured only when the whole page is LEMON's filler text ('LEMON FAIL READ ' or 'QUALCOMM SECURE ', repeated). A page that holds the text in part keeps its ordinary class, with no claim. LiME writes zeros for memory it does not read, so those pages are counted as empty; the image does not say which empty pages were not read.",
    "Pages are counted from the start of each memory range. A structure that crosses a page edge is counted where it starts.",
    "Pattern and SMS counts are as `unbreakableforensics scan` and `unbreakableforensics sms` give them, with the same limits (docs/BASELINE.md).",
)


def _signature_rows(result: dict):
    meanings = {s.name: s.meaning for s in SIGNATURES} | {SQLITE_PAGE: SQLITE_PAGE_MEANING}
    entries = result["pages"]["signatures"]
    return sorted(((name, meanings[name], entry) for name, entry in entries.items()), key=lambda r: (-r[2]["count"], r[0]))


def _map_svg(blocks: list[dict], columns: int = 64, cell: int = 11) -> str:
    rows = (len(blocks) + columns - 1) // columns
    width, height = columns * cell, max(rows, 1) * cell
    parts = [f'<svg class="map" viewBox="0 0 {width} {height}" width="100%" role="img" aria-label="Memory map, one square per 1 MiB block">']
    for i, b in enumerate(blocks):
        x, y = (i % columns) * cell, (i // columns) * cell
        share = ", ".join(f"{CLASS_LABELS[c].split(' (')[0].lower()} {_pct(n, b['pages'])}" for c, n in sorted(b["classes"].items(), key=lambda kv: -kv[1]))
        parts.append(
            f'<rect x="{x}" y="{y}" width="{cell - 1}" height="{cell - 1}" fill="{CLASS_COLOURS[b["main"]]}"><title>{b["start"]:#x}: {html.escape(share)}</title></rect>'
        )
    parts.append("</svg>")
    return "".join(parts)


CSS = """
:root{--ink:#1d2733;--muted:#5b6876;--line:#d9e0e7;--bg:#f6f8fa;--card:#fff;--accent:#1f3a5f}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,'Segoe UI',Roboto,Arial,sans-serif;color:var(--ink);background:var(--bg)}
header{background:var(--accent);color:#fff;padding:28px 40px}header h1{margin:0 0 4px;font-size:26px}header p{margin:0;opacity:.85}
main{max-width:1100px;margin:0 auto;padding:24px 40px 60px}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:20px 24px;margin:0 0 20px}
h2{font-size:18px;margin:0 0 12px;color:var(--accent)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:0 0 20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:22px}.card span{color:var(--muted);font-size:13px}
.swatch{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:6px;vertical-align:-1px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:#eef2f6;font-weight:600}td.n{text-align:right;font-variant-numeric:tabular-nums}
code{font:13px ui-monospace,Consolas,'Courier New',monospace;background:#eef2f6;padding:1px 4px;border-radius:4px;word-break:break-all}
.bar{display:flex;height:22px;border-radius:6px;overflow:hidden;margin:6px 0 14px}
.legend{display:flex;flex-wrap:wrap;gap:6px 18px;font-size:13px;color:var(--muted);margin-top:10px}
.note{color:var(--muted);font-size:13px}.ok{color:#2f7d4f;font-weight:600}.bad{color:#b5473a;font-weight:600}
ul{margin:6px 0 0 18px;padding:0}
@media print{body{background:#fff}section,.card{break-inside:avoid;border-color:#bbb}header{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""


def _favicon_link() -> str:
    """The minotaur icon as an embedded data URI, so the report stays one file."""
    try:
        from importlib.resources import files

        data = (files("unbreakableforensics.gui") / "assets" / "icon-32.png").read_bytes()
    except (OSError, ModuleNotFoundError):
        return ""
    import base64

    return f"<link rel='icon' type='image/png' href='data:image/png;base64,{base64.b64encode(data).decode('ascii')}'>"


def survey_html(result: dict) -> str:
    e = html.escape
    pages = result["pages"]["pages"]
    classes = result["pages"]["classes"]
    title = result["case"] or result["image_name"]
    unchanged = result["integrity"]["unchanged"]
    out = [
        "<!DOCTYPE html><html lang='en-GB'><head><meta charset='utf-8'>",
        f"<title>Memory survey: {e(title)}</title><meta name='viewport' content='width=device-width,initial-scale=1'>{_favicon_link()}",
        f"<style>{CSS}</style></head><body>",
        f"<header><h1>Memory survey: {e(title)}</h1><p>{e(result['tool'])} &middot; {e(result['created_utc'])}</p></header><main>",
        "<div class='cards'>",
        f"<div class='card'><b>{e(_size(result['image_size']))}</b><span>image size, {len(result['pages']['ranges'])} memory ranges</span></div>",
        f"<div class='card'><b>{pages:,}</b><span>pages of 4 KiB described</span></div>",
        f"<div class='card'><b>{_pct(pages - _no_data(classes), pages)}</b><span>pages holding data (not empty, filled or not captured)</span></div>",
        f"<div class='card'><b>{not_captured_pages(classes):,}</b><span>pages not captured (LEMON filler in place of memory)</span></div>",
    ]
    if result.get("patterns") is not None:
        out.append(f"<div class='card'><b>{sum(r['hits'] for r in result['patterns']):,}</b><span>artefact-pattern hits</span></div>")
    if result.get("sms") is not None:
        out.append(f"<div class='card'><b>{result['sms']['total']:,}</b><span>SMS-DELIVER candidates</span></div>")
    out.append("</div>")

    # page classes
    out.append("<section><h2>What the pages look like</h2><div class='bar'>")
    for c in CLASSES:
        n = classes.get(c, 0)
        if n:
            out.append(f"<div style='width:{100 * n / pages:.3f}%;background:{CLASS_COLOURS[c]}' title='{e(CLASS_LABELS[c])}: {_pct(n, pages)}'></div>")
    out.append("</div><table><tr><th>Class</th><th>Pages</th><th>Share</th></tr>")
    for c in CLASSES:
        n = classes.get(c, 0)
        out.append(f"<tr><td><span class='swatch' style='background:{CLASS_COLOURS[c]}'></span>{e(CLASS_LABELS[c])}</td><td class='n'>{n:,}</td><td class='n'>{_pct(n, pages)}</td></tr>")
    out.append("</table><p class='note'>Each page is put in the first class that fits: empty, filled, not captured (the whole page is LEMON's filler text), text (at least 85% printable and 60% plain ASCII), UTF-16LE text, compressed or encrypted (zlib saves under 5%), otherwise other binary.</p></section>")

    # map
    out.append("<section><h2>Memory map</h2><p class='note'>One square per 1 MiB block, in address order, left to right; the colour is the block's main page class. Hover over a square for its address and mix.</p>")
    out.append(_map_svg(result["pages"]["blocks"]))
    out.append("<div class='legend'>" + "".join(f"<span><span class='swatch' style='background:{CLASS_COLOURS[c]}'></span>{e(CLASS_LABELS[c])}</span>" for c in CLASSES) + "</div></section>")

    # ranges
    out.append("<section><h2>Memory ranges</h2><table><tr><th>Range</th><th>Physical addresses</th><th>Size</th><th>Holding data</th></tr>")
    for r in result["pages"]["ranges"]:
        n = sum(r["classes"].values())
        data = n - _no_data(r["classes"])
        out.append(f"<tr><td>{r['index']}</td><td><code>{r['start']:#x}</code> to <code>{r['end']:#x}</code></td><td class='n'>{e(_size(r['size']))}</td><td class='n'>{_pct(data, n)}</td></tr>")
    out.append("</table></section>")

    # signatures
    out.append("<section><h2>Known structures</h2><table><tr><th>Structure</th><th>Count</th><th>First addresses</th></tr>")
    for name, meaning, entry in _signature_rows(result):
        out.append(f"<tr><td>{e(meaning)} <span class='note'>({e(name)})</span></td><td class='n'>{entry['count']:,}</td><td><code>{e(_addresses(entry['first']))}</code></td></tr>")
    out.append("</table><p class='note'>A signature is where a known format starts. It is a lead to check with <code>unbreakableforensics page</code>, not proof.</p></section>")

    if result.get("patterns") is not None:
        out.append("<section><h2>Artefact indicators</h2><table><tr><th>Pattern</th><th>Category</th><th>Hits</th><th>Unique values</th><th>First addresses</th>")
        if result["show_values"]:
            out.append("<th>Example values</th>")
        out.append("</tr>")
        for r in result["patterns"]:
            out.append(f"<tr><td><code>{e(r['pattern'])}</code></td><td>{e(r['category'])}</td><td class='n'>{r['hits']:,}</td><td class='n'>{e(_unique(r))}</td><td><code>{e(_addresses(r['first']))}</code></td>")
            if result["show_values"]:
                out.append("<td>" + "<br>".join(f"<code>{e(v[:120])}</code>" for v in r["examples"]) + "</td>")
            out.append("</tr>")
        out.append("</table></section>")
    if result.get("sms") is not None:
        s = result["sms"]
        out.append("<section><h2>SMS</h2>")
        out.append(f"<p>{s['total']:,} structurally valid SMS-DELIVER PDUs" + (": " + ", ".join(f"{e(k)} {v:,}" for k, v in sorted(s["forms"].items())) if s["forms"] else "") + f". First addresses: <code>{e(_addresses(s['first']))}</code>.</p>")
        if result["show_values"] and s["examples"]:
            out.append("<table><tr><th>Address</th><th>Form</th><th>Sender</th><th>Time stamp</th></tr>")
            for x in s["examples"]:
                out.append(f"<tr><td><code>{x['address']:#x}</code></td><td>{e(x['form'])}</td><td>{e(str(x['sender']))}</td><td>{e(str(x['timestamp']))}</td></tr>")
            out.append("</table>")
        out.append("<p class='note'>Use <code>unbreakableforensics sms</code> for the full list.</p></section>")

    # integrity and limits
    status = "<span class='ok'>unchanged</span>" if unchanged else "<span class='bad'>CHANGED during the run</span>"
    out.append("<section><h2>Integrity and method</h2><table>")
    out.append(f"<tr><th>Image</th><td><code>{e(result['image_name'])}</code>, {result['image_size']:,} bytes</td></tr>")
    out.append(f"<tr><th>SHA-256 before and after</th><td><code>{e(result['image_sha256'])}</code> ({status})</td></tr>")
    out.append(f"<tr><th>Tool</th><td>{e(result['tool'])}</td></tr><tr><th>Run time</th><td>{result['seconds']:.1f} s</td></tr>")
    out.append(f"<tr><th>Values from the image</th><td>{'shown (--show-values)' if result['show_values'] else 'not shown: counts and addresses only'}</td></tr></table>")
    out.append("<h2 style='margin-top:18px'>Limits</h2><ul>" + "".join("<li>" + re.sub(r"`([^`]+)`", r"<code>\1</code>", e(x)) + "</li>" for x in LIMITS) + "</ul></section>")
    out.append("</main></body></html>")
    return "".join(out)


def blocks_csv_rows(result: dict):
    names = [s.name for s in SIGNATURES] + [SQLITE_PAGE]
    header = ["block_start_hex", "pages", "main_class"] + [f"pages_{c}" for c in CLASSES] + [f"sig_{n}" for n in names]
    yield header
    for b in result["pages"]["blocks"]:
        yield [f"{b['start']:#x}", b["pages"], b["main"]] + [b["classes"].get(c, 0) for c in CLASSES] + [b["signatures"].get(n, 0) for n in names]
