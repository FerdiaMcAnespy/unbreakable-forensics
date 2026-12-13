"""A read-only hex panel for one finding, used when the evidence viewer is not installed.

A double-click (or Enter) on a finding in the window's tables shows about 512 bytes of the image around
the offset the finder recorded, in the same row layout as the viewer (offset, hex in two groups of eight,
ASCII), with the finding's bytes highlighted. The image is opened with ``open(path, "rb")`` and only the
window is read; nothing is ever written to it.

The offset is the finder's ``file_offset``: a position in the image file for raw, LiME and ELF core
images. For the decoded formats (Qualcomm sets, region-file folders, AVML, compressed kdump and LiME written
with compress=1) it is a position in decoded data, not in any file, so the panel refuses those.
"""

from __future__ import annotations

import os
from pathlib import Path

WINDOW = 512
ROW = 16
HEX_COLUMN = 14       # after the 12-digit offset and two spaces
ASCII_COLUMN = 65     # after the hex (49 characters), a space and "|"
DECODED_FORMATS = ("qualcomm", "avml", "kdump", "regions", "lime-zlib", "emusnap")


def _number(value) -> int | None:
    text = str(value or "").strip()
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text)
    except ValueError:
        return None


def _pdu_length(row: dict) -> int | None:
    """An SMS row has no length column: its PDU's length in the form it was found in."""
    pdu = str(row.get("pdu_hex") or "").strip()
    if not pdu:
        return None
    per_digit = {"binary": 0.5, "hex-text": 1, "hex-text-utf16le": 2}.get(str(row.get("form") or ""), 0.5)
    return int(len(pdu) * per_digit) or None


def target_of(row: dict) -> dict | None:
    """Where a finding's bytes start in the image and how many to highlight (1 when the row does not say)."""
    offset = _number(row.get("file_offset"))
    if offset is None or offset < 0:
        return None
    length = _number(row.get("length"))
    if not length or length < 1:
        length = _pdu_length(row) or 1
    return {"offset": offset, "length": length, "address_hex": str(row.get("address_hex") or ""),
            "range_index": str(row.get("range_index") or "")}


def offsets_are_in_the_file(fmt: str) -> bool:
    return fmt not in DECODED_FORMATS


def window_bounds(offset: int, length: int, size: int, window: int = WINDOW) -> tuple[int, int] | None:
    """The row-aligned window [start, end) of about ``window`` bytes with the finding near its middle."""
    if offset < 0 or offset >= size:
        return None
    centre = offset + min(length, window) // 2
    start = max(0, centre - window // 2) // ROW * ROW
    end = min(size, start + window)
    start = max(0, end - window) // ROW * ROW if end - start < window else start
    return start, end


def read_window(image, offset: int, length: int, window: int = WINDOW) -> tuple[int, bytes]:
    """(window start, bytes) read from the image, opened read-only."""
    with open(image, "rb") as handle:
        bounds = window_bounds(offset, length, os.fstat(handle.fileno()).st_size, window)
        if bounds is None:
            return offset, b""
        handle.seek(bounds[0])
        return bounds[0], handle.read(bounds[1] - bounds[0])


def hex_column(k: int) -> int:
    """The text column of byte ``k`` (0-15) of a row's hex part."""
    return HEX_COLUMN + 3 * k + (1 if k >= 8 else 0)


def format_lines(start: int, data: bytes) -> list[str]:
    """Rows as the viewer shows them: ``offset  hex hex ... |ascii|``."""
    lines = []
    for at in range(0, len(data), ROW):
        chunk = data[at:at + ROW]
        cells = [f"{b:02x} " for b in chunk] + ["   "] * (ROW - len(chunk))
        hex_part = "".join(cells[:8]) + " " + "".join(cells[8:])
        text = "".join(chr(b) if 0x20 <= b < 0x7f else "." for b in chunk)
        lines.append(f"{start + at:012x}  {hex_part} |{text}|")
    return lines


def highlight_spans(start: int, offset: int, length: int, end: int | None = None) -> list[tuple[int, int, int]]:
    """(row, first column, end column) for the matched bytes, hex then ASCII for each row they cover."""
    first = max(offset, start)
    last = offset + max(length, 1) - 1
    if end is not None:
        last = min(last, end - 1)
    spans = []
    at = first
    while at <= last:
        row = (at - start) // ROW
        k0 = (at - start) % ROW
        k1 = min(ROW - 1, k0 + (last - at))
        spans.append((row, hex_column(k0), hex_column(k1) + 2))
        spans.append((row, ASCII_COLUMN + k0, ASCII_COLUMN + k1 + 1))
        at += k1 - k0 + 1
    return spans


def heading(target: dict, image_name: str, source: str) -> list[str]:
    """What the panel says above the bytes: the offset in hex and decimal, and where else to look."""
    offset, length = target["offset"], target["length"]
    lines = [f"Image file offset 0x{offset:x} ({offset}), {length} byte{'s' if length != 1 else ''} highlighted, "
             f"in {image_name}. Read-only; the image is not changed."]
    where = []
    physical = _number(target.get("address_hex"))
    if physical is not None:
        where.append(f"physical address 0x{physical:x}, physical page 0x{physical & ~0xfff:x}")
    if target.get("range_index"):
        where.append(f"LiME range {target['range_index']}")
    where.append(f"row in {source}")
    lines.append("Where to look: " + "; ".join(where) + ". The viewer adds the process, memory region and file.")
    return lines


def show(parent, image, target: dict, source: str):
    """Open the panel as its own read-only window. Returns the Toplevel."""
    import tkinter as tk

    start, data = read_window(image, target["offset"], target["length"])
    window = tk.Toplevel(parent)
    window.title(f"Raw bytes at 0x{target['offset']:x}")
    for line in heading(target, Path(image).name, source):
        tk.Label(window, text=line, anchor="w", justify="left", wraplength=640).pack(fill="x", padx=6, pady=(4, 0))
    text = tk.Text(window, width=82, height=min(34, max(4, len(data) // ROW + 1)), font=("Courier", 10),
                   wrap="none")
    text.insert("1.0", "\n".join(format_lines(start, data)) if data else "The offset is past the end of the image.")
    text.tag_configure("match", background="#ffd75e", foreground="#000000")
    for row, col0, col1 in highlight_spans(start, target["offset"], target["length"], start + len(data)):
        text.tag_add("match", f"{row + 1}.{col0}", f"{row + 1}.{col1}")
    text.configure(state="disabled")
    text.pack(fill="both", expand=True, padx=6, pady=6)
    if data:
        text.see(f"{(target['offset'] - start) // ROW + 1}.0")
    window.hex_text = text
    return window
