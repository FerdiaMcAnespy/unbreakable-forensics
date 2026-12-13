"""Run-report section for the pictures carved from memory.

The processing run's ``pictures`` step runs the ``carve`` command into a
``pictures`` folder inside the camera step's folder. ``carve.json`` lists every
JPEG and PNG header it tried, with a status (complete for PNG, structure complete for JPEG, truncated or invalid),
size and SHA-256, and the complete and structure-complete ones are saved under ``carved``. This
module reads that record and shows each complete picture as a thumbnail in the
report, with its address, size, dimensions, page owner and whether the
saved file still has the SHA-256 that carve recorded. Nothing here opens the
image.

The pictures are shown as ``data:`` URIs, so the page still loads nothing
from outside itself. There is one full report, kept on the examiner's PC.
"""

from __future__ import annotations

import base64
import hashlib
import html
import os
import struct
from pathlib import Path, PurePosixPath, PureWindowsPath

from .report_keyboard import (
    STATE_FAILED,
    STATE_INCOMPLETE,
    STATE_NOT_SELECTED,
    STATE_UNREADABLE,
    STATE_ZERO,
)
from . import jsonfile

KEY = "pictures"
TITLE = "Pictures carved from memory"
GOOD = ("completed", "completed with warnings")
MAX_SHOWN = 60                    # pictures shown as thumbnails
MAX_EACH = 2 * 1024 * 1024        # a larger picture is listed, not embedded
MAX_TOTAL = 40 * 1024 * 1024      # all embedded pictures together
MIME = {"jpeg": "image/jpeg", "png": "image/png"}

LIMITATIONS = [
    "A picture carved from RAM is a candidate. It does not show that the phone took, viewed, sent or received it, "
    "or when; apps keep icons, thumbnails, web images and previews in memory too.",
    "Memory holds no file name for a carved picture. Each is named by the address it was carved from. Photo file "
    "names and EXIF dates found in memory are in the camera section, and are not linked to these pictures.",
    "Complete means the structure checks passed (a PNG ends with IEND; a JPEG reaches its end marker). It does not "
    "show that every byte is the original, because memory pages that look contiguous may not be.",
    "Truncated and partial pictures are counted but not shown here; with partial files kept, they are in the carved "
    "folder.",
    f"At most {MAX_SHOWN} pictures are shown, each up to {MAX_EACH // 1048576} MiB and {MAX_TOTAL // 1048576} MiB in "
    "all; the rest are listed with a link to the saved file.",
]


def esc(value) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _step_folder(run_dir: Path, out: str | None) -> Path | None:
    """The step's folder inside this run folder: the last two parts of the recorded path."""
    if not out:
        return None
    pure = PureWindowsPath(out) if "\\" in out else PurePosixPath(out)
    parts = pure.parts[-2:]
    return run_dir.joinpath(*parts) if parts else None


def dimensions(data: bytes, kind: str) -> tuple[int, int] | None:
    """Width and height from a PNG IHDR or a JPEG start-of-frame marker."""
    if kind == "png":
        if len(data) >= 24 and data[12:16] == b"IHDR":
            return struct.unpack(">II", data[16:24])
        return None
    position = 2
    while position + 9 < len(data):
        if data[position] != 0xFF:
            return None
        marker = data[position + 1]
        if marker == 0xFF:
            position += 1
            continue
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            position += 2
            continue
        length = struct.unpack(">H", data[position + 2:position + 4])[0]
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            height, width = struct.unpack(">HH", data[position + 5:position + 9])
            return width, height
        position += 2 + length
    return None


def saved_file(folder: Path, recorded: str) -> Path:
    """Where carve saved a picture, inside this pictures folder: the recorded path's file name under carved."""
    name = PureWindowsPath(recorded).name if "\\" in recorded else PurePosixPath(recorded).name
    return folder / "carved" / name


def read(run_dir: Path, record: dict) -> dict:
    """The carve record and the complete pictures, with a plain state."""
    steps = {s.get("key"): s for s in record.get("steps") or []}
    step = steps.get(KEY)
    result = {"state": STATE_NOT_SELECTED, "items": [], "pictures": [], "folder": None, "counts": {},
              "note": "", "json_sha256": None}
    if step is None:
        return result
    status = step.get("status") or ""
    folder = _step_folder(Path(run_dir), step.get("out"))
    result["folder"] = folder
    if status == "failed":
        result.update(state=STATE_FAILED, note=step.get("detail") or "")
        return result
    if status not in GOOD:
        result.update(state=STATE_INCOMPLETE, note=f"step status: {status}. {step.get('detail') or ''}".strip())
        return result
    path = folder / "carve.json" if folder else None
    try:
        raw = path.read_bytes() if path else b""
        summary = jsonfile.loads(raw.decode("utf-8"))
    except (OSError, ValueError):
        summary = None
    if not isinstance(summary, dict) or not isinstance(summary.get("items"), list):
        result.update(state=STATE_UNREADABLE)
        return result
    result["json_sha256"] = hashlib.sha256(raw).hexdigest()
    items = [i for i in summary["items"] if isinstance(i, dict) and i.get("kind") in MIME]
    result["items"] = items
    result["counts"] = summary.get("counts") or {}
    result["limit"] = summary.get("max_files") if summary.get("file_limit_reached") else None
    result["per_kind"] = bool(summary.get("max_files_is_per_kind"))
    result["not_saved"] = summary.get("files_not_saved") or {}
    pictures = []
    for item in items:
        if item.get("status") not in ("complete", "structure complete") or not item.get("path"):
            continue
        saved = saved_file(folder, item["path"])
        try:
            data = saved.read_bytes()
        except OSError:
            data = None
        pictures.append({"item": item, "file": saved, "data": data,
                         "matches": data is not None and hashlib.sha256(data).hexdigest() == item.get("sha256"),
                         "size": dimensions(data, item["kind"]) if data else None})
    # Largest first: photos are larger than the icons and previews that fill memory.
    pictures.sort(key=lambda pic: (-(pic["item"].get("size") or 0), pic["item"].get("address") or 0))
    result["pictures"] = pictures
    result["state"] = "completed, candidates found" if pictures else STATE_ZERO
    return result


def section(pics: dict, panel, out_dir: Path, owners=None) -> list[str]:
    """The section's HTML, or nothing when the step was not chosen."""
    if pics["state"] == STATE_NOT_SELECTED:
        return []
    body = [f"<p>Pictures step: <span class='state'>{esc(pics['state'])}</span></p>"]
    if pics.get("note"):
        body.append(f"<p class='small'>{esc(pics['note'])}</p>")
    counts = pics.get("counts") or {}
    if counts:
        body.append("<p>Headers tried, by status: " + esc("; ".join(
            f"{kind} " + ", ".join(f"{status} {number:,}" for status, number in sorted(by.items()))
            for kind, by in sorted(counts.items()) if kind in MIME)) + ".</p>")
    if pics.get("limit") and pics.get("per_kind"):
        unsaved = "; ".join(f"{kind} {number:,}" for kind, number in sorted(pics.get("not_saved", {}).items()))
        body.append(f"<p class='small'>carve saved at most {pics['limit']:,} files of each kind (one copy of each, "
                    f"complete files first, then the largest); the rest are listed in carve.json but not saved "
                    f"({esc(unsaved)}).</p>")
    elif pics.get("limit"):
        body.append(f"<p class='small'>carve stopped saving at its limit of {pics['limit']:,} files, so pictures "
                    "after that point in memory were not saved and are not here.</p>")
    pictures = pics.get("pictures") or []
    if pictures:
        shown, total, figures, listed = 0, 0, [], []
        for pic in pictures:
            item, data = pic["item"], pic["data"]
            address = item.get("address")
            label = f"{address:#x}" if isinstance(address, int) else esc(address)
            rel = os.path.relpath(pic["file"], out_dir).replace(os.sep, "/")
            dims = f"{pic['size'][0]:,} x {pic['size'][1]:,} pixels" if pic["size"] else "size not read"
            check = ("SHA-256 matches carve.json" if pic["matches"] else
                     "file missing" if data is None else "SHA-256 differs from carve.json")
            owner = owners.describe(address) if owners and isinstance(address, int) else ""
            caption = (f"<b>{esc(pic['file'].name)}</b><br>{esc(item['kind'].upper())}, {item.get('size') or 0:,} bytes, "
                       f"{esc(dims)}<br>at {esc(label)}" + (f"<br>page owner: {esc(owner)}" if owner else "")
                       + f"<br><span class='small'>{esc(check)}</span>")
            fits = data is not None and pic["matches"] and len(data) <= MAX_EACH and total + len(data) <= MAX_TOTAL
            if fits and shown < MAX_SHOWN:
                uri = f"data:{MIME[item['kind']]};base64," + base64.b64encode(data).decode("ascii")
                figures.append(f"<figure class='pic'>"
                               f"<a href='{esc(rel)}'><img src='{uri}' alt='picture carved at {esc(label)}'></a>"
                               f"<figcaption>{caption}</figcaption></figure>")
                shown += 1
                total += len(data)
            else:
                listed.append(f"<tr><td><a href='{esc(rel)}'>{esc(pic['file'].name)}</a></td><td>{esc(item['kind'])}</td>"
                              f"<td>{item.get('size') or 0:,}</td><td>{esc(dims)}</td><td>{esc(check)}</td></tr>")
        body.append(f"<p>{len(pictures):,} structure-complete pictures (the file structure reads through to its end marker; "
                    "this does not show the pages were contiguous or that the picture is intact); {shown:,} shown below, largest first. "
                    "Select a picture to open the saved file.</p>")
        body.append("<div class='pics'>" + "".join(figures) + "</div>")
        if listed:
            body.append(f"<p>{len(listed):,} more, listed and not shown (over the size limits, or the saved file "
                        "is missing or changed):</p><table><thead><tr><th>File</th><th>Kind</th><th>Bytes</th>"
                        "<th>Dimensions</th><th>Check</th></tr></thead><tbody>" + "".join(listed) + "</tbody></table>")
    folder = pics.get("folder")
    if folder is not None:
        rel = os.path.relpath(folder, out_dir).replace(os.sep, "/")
        body.append(f"<p>Source files: <a href='{esc(rel)}/carve.json'>carve.json</a> | "
                    f"<a href='{esc(rel)}/carved/'>carved folder</a> (stored in {esc(folder.parent.name)}/{esc(folder.name)})</p>")
    body.append("<p class='small'>The limitations of carved pictures are listed at the end of the report.</p>")
    return [panel(TITLE, "".join(body), open_=True, hint="structure-complete JPEG and PNG pictures, as thumbnails")]
