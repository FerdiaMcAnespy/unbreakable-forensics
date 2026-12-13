"""Write a copy of a memory image in a layout other readers accept.

``raw``
    The data of every range, in address order, with no headers and no gaps.
    ``ranges.csv`` says where each range starts in the output, so physical
    addresses can still be worked out.
``padded``
    Zeros from physical address 0 up to each range, so a file offset equals a
    physical address. On phones whose RAM starts high (for example at
    0x80000000) this file is much larger than the image.

The image is only read. Every byte written comes from one range's data or is
a zero filling a gap; the LiME headers are not copied into the output but are
listed, with their offsets, in ``ranges.csv``.
"""

from __future__ import annotations

import csv
import hashlib
import os
import shutil
from pathlib import Path

from .lime import MemoryImage

LAYOUTS = ("raw", "padded")
BLOCK = 8 * 1024 * 1024
RANGE_FIELDS = ["index", "start", "end", "size", "lime_header_offset", "lime_data_offset", "output_offset"]
NAMES = {"raw": "memory.raw", "padded": "memory.padded"}


def plan(image: MemoryImage, layout: str) -> tuple[list[dict], int]:
    """Rows for ranges.csv and the size of the output file."""
    if layout not in LAYOUTS:
        raise ValueError(f"layout must be one of {', '.join(LAYOUTS)}")
    rows = []
    at = 0
    for r in sorted(image.ranges, key=lambda item: item.start):
        if layout == "padded":
            if r.start < at:
                raise ValueError(f"range {r.index} overlaps the range before it; a padded copy is not possible")
            at = r.start
        rows.append(
            {
                "index": r.index,
                "start": f"0x{r.start:x}",
                "end": f"0x{r.end:x}",
                "size": r.size,
                "lime_header_offset": "" if r.header_offset is None else r.header_offset,
                "lime_data_offset": r.data_offset,
                "output_offset": at,
            }
        )
        at += r.size
    return rows, at


def export(image: MemoryImage, out: Path, layout: str = "raw", progress=None) -> dict:
    """Write the copy and ranges.csv into ``out``; return a summary with the copy's SHA-256."""
    rows, total = plan(image, layout)
    out.mkdir(parents=True, exist_ok=True)
    free = shutil.disk_usage(out).free
    if total > free:
        raise ValueError(f"the {layout} copy needs {total} bytes but only {free} are free in {out}")
    target = out / NAMES[layout]
    if target.exists():
        raise ValueError(f"{target} already exists; choose a new --out folder")
    digest = hashlib.sha256()
    zeros = bytes(BLOCK)
    written = 0
    ordered = sorted(image.ranges, key=lambda item: item.start)
    with image.open_data() as src, open(target, "wb") as dst:
        for r, row in zip(ordered, rows):
            gap = row["output_offset"] - written
            while gap > 0:
                piece = zeros[: min(gap, BLOCK)]
                dst.write(piece)
                digest.update(piece)
                gap -= len(piece)
                written += len(piece)
            src.seek(r.data_offset)
            left = r.size
            while left > 0:
                data = src.read(min(left, BLOCK))
                if not data:
                    raise ValueError(f"range {r.index} is cut short in the image")
                dst.write(data)
                digest.update(data)
                left -= len(data)
                written += len(data)
                if progress:
                    progress(written, total)
    with open(out / "ranges.csv", "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=RANGE_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    if os.path.getsize(target) != total:
        raise ValueError(f"{target} is {os.path.getsize(target)} bytes, expected {total}")
    return {"layout": layout, "file": str(target), "bytes": total, "sha256": digest.hexdigest(), "ranges": len(rows), "ranges_csv": str(out / "ranges.csv")}
