"""Camera and image candidates in a memory image.

This module reports the photos and videos the phone knew about, as candidates
only: nothing here proves a photo was taken, viewed or sent, or when. Each
candidate names the layout it came from, and the run report adds its page
owner where the run has a RAM map.

Layouts looked for (8-bit and UTF-16LE text):

- a camera file path (``/storage/emulated/0/DCIM/...`` or
  ``/storage/emulated/0/Pictures/...``) whose file name starts with a camera
  prefix and digits, as Android names camera output (``IMG_20261108_120101``,
  ``PXL_20261108_120101789``, ``VID_``, ``Screenshot_``, ``PANO_``);
- another image or video path under shared storage whose file name holds a
  date-like run of digits (``1699452384032.jpg``), as apps name cached and
  downloaded images;
- an EXIF date and time (``2026:11:08 12:01:01`` followed by a null), with the
  month, day, hour, minute and second checked. This is the form cameras write
  into a photo's metadata (``DateTimeOriginal`` and friends), and a valid one
  in memory is usually a photo's own record.

The images themselves are carved by the ``carve`` command with structure
checks; this module only reads text.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Iterator

from .lime import MemoryImage

FORMS = ("text", "text-utf16le")

KINDS = ("camera-path", "image-path", "exif-datetime")

LABEL_FOR_KIND = {
    "camera-path": "camera file path",
    "image-path": "other image or video path",
    "exif-datetime": "EXIF date and time",
}

EXT = rb"(?:jpe?g|png|heic|webp|mp4|3gp|gif|dng)"
CAMERA_PATH = re.compile(
    rb"/storage/emulated/0/(?:DCIM|Pictures)(?:/[A-Za-z0-9_ ./()-]{1,60})?/"
    rb"(?:IMG|PXL|VID|MMCIM|DSC|Screenshot|Snapshot|PANO|GIF)_?\d[A-Za-z0-9_.-]*\." + EXT
)
IMAGE_PATH = re.compile(
    rb"/storage/emulated/0/[A-Za-z0-9_ ./()-]{1,70}/[A-Za-z0-9_.-]*\d{8,}[A-Za-z0-9_.-]*\." + EXT
)
EXIF_DT = re.compile(rb"(?P<dt>\d{4}:\d{2}:\d{2} \d{2}:\d{2}:\d{2})\x00")

MAX_TEXT = 200
CSV_FIELDS = ["address_hex", "file_offset", "range_index", "form", "kind", "value", "length", "matched"]

LIMITATIONS = [
    "A candidate is a file path or a date in a known layout. It does not prove a photo was taken, viewed or sent, or when.",
    "Only the layouts listed in the module description are recognised. Other apps, other camera apps and cloud backups may store photos in ways that are missed.",
    "A path can survive in memory long after its file is gone, and a path in a cache or a backup list is indistinguishable from a photo on the phone.",
    "The EXIF date is the form cameras write into metadata; in memory it can also come from any other record that holds a date in that form.",
    "The images themselves are not read here; the carve command carves them from the image with structure checks.",
    "The same path or date usually appears many times, in different buffers and processes. Counts are occurrences in the image, not photos.",
    "Candidates are not attributed to a process by this command. The run report adds the page owner from the RAM map where one exists, and that attribution has not been validated.",
]


@dataclass
class CameraCandidate:
    address: int
    file_offset: int
    range_index: int
    form: str
    kind: str
    value: str = ""
    length: int = 0
    matched: str = ""

    def row(self) -> dict:
        row = asdict(self)
        return {"address_hex": f"{self.address:#x}", **{key: row[key] for key in CSV_FIELDS if key != "address_hex"}}


def escape(text: str) -> str:
    """Matched text as one printable line: control characters as \\xNN."""
    return "".join(ch if 0x20 <= ord(ch) < 0x7F or ord(ch) >= 0xA0 else f"\\x{ord(ch):02x}" for ch in text)


def _valid_datetime(text: str) -> bool:
    """A real calendar date and time, in a plausible photo year."""
    try:
        datetime.strptime(text, "%Y:%m:%d %H:%M:%S")
    except ValueError:
        return False
    return 1980 <= int(text[0:4]) <= 2035


def _scan_text(chunk, data: bytes) -> Iterator[CameraCandidate]:
    for match in CAMERA_PATH.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        yield _candidate(chunk, start, "camera-path", match)
    for match in IMAGE_PATH.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        if CAMERA_PATH.match(data[start : match.end()]):
            continue
        yield _candidate(chunk, start, "image-path", match)
    for match in EXIF_DT.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        text = match.group("dt").decode("ascii")
        if _valid_datetime(text) is False:
            continue
        yield _candidate(chunk, start, "exif-datetime", match, value=text)


def _candidate(chunk, start: int, kind: str, match: re.Match, value: str | None = None) -> CameraCandidate:
    address = chunk.address + start
    text = value if value is not None else match.group(0).decode("utf-8", errors="replace")
    return CameraCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "text", kind, text,
                           len(match.group(0)), escape(match.group(0)[:MAX_TEXT].decode("utf-8", errors="replace")))


def _utf16_window(data: bytes, start: int, chars: int) -> bytes:
    out = bytearray()
    end = min(len(data) - 1, start + 2 * chars)
    for pos in range(start, end, 2):
        if data[pos + 1] != 0:
            break
        out.append(data[pos])
    return bytes(out)


def _interleaved(word: str) -> bytes:
    return b"".join(bytes([ord(ch)]) + b"\x00" for ch in word)


# an EXIF year is any four digits, so the date anchor is a digit pattern, not a fixed year
_UTF16_ANCHORS = re.compile(
    b"(" + re.escape(_interleaved("/storage/emulated/0/DCIM")) + b"|" + re.escape(_interleaved("/storage/emulated/0/Pictures"))
    + b"|(?:[0-9]\x00){4}:\x00)"
)


def _scan_utf16(chunk, data: bytes) -> Iterator[CameraCandidate]:
    for anchor in _UTF16_ANCHORS.finditer(data):
        start = anchor.start()
        if chunk.owns(start) is False:
            continue
        window = _utf16_window(data, start, 4 * MAX_TEXT)
        for pattern, kind in ((CAMERA_PATH, "camera-path"), (IMAGE_PATH, "image-path"), (EXIF_DT, "exif-datetime")):
            match = pattern.search(window)
            if match is None:
                continue
            if kind == "exif-datetime":
                text = match.group("dt").decode("ascii")
                if _valid_datetime(text) is False:
                    continue
                yield _candidate(chunk, start, kind, match, value=text)
            else:
                if kind == "image-path" and CAMERA_PATH.match(window[match.start() : match.end()]):
                    continue
                yield _candidate(chunk, start, kind, match)
            break


def find_camera(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = 16 * 1024 * 1024,
    overlap: int = 64 * 1024,
    progress=None,
) -> Iterator[CameraCandidate]:
    """Yield each camera and image candidate once, in image order per form within each chunk."""
    unknown = [f for f in forms if f not in FORMS]
    if unknown:
        raise ValueError(f"unknown form(s) {unknown}; choose from {FORMS}")
    total, done = image.total_bytes, 0
    for chunk in image.iter_chunks(chunk_size, overlap):
        data = chunk.data
        if "text" in forms:
            yield from _scan_text(chunk, data)
        if "text-utf16le" in forms:
            yield from _scan_utf16(chunk, data)
        done += chunk.own_end - chunk.own_start
        if progress:
            progress(done, total)
