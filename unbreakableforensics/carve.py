"""Structure-checked carving of JPEG and PNG images, plus header-only detections.

Carving from RAM is harder than carving from disk: a file that was cached in
memory is often split across physical pages that are not next to each other.
So the carver only calls a file "complete" when its internal structure checks
out (PNG chunk CRCs up to IEND; JPEG markers through to EOI, which is called "structure complete" because scan data accepts almost any bytes), and reports
anything that starts well but runs off the end of a range or the size limit
as "truncated". SQLite, PDF and ZIP headers are listed but not carved.

From 6.1, three changes. A JPEG whose scan data breaks on a
marker that cannot be there (the next physical page holds another file's
bytes) is kept as "partial": its bytes up to the 4 KiB page boundary before the
break are saved, and the rest is not claimed. Each kind has its own file limit,
and every head is listed whether or not its file is saved: within a kind, the
same bytes are saved once (later copies say "same bytes as" the first), and
complete files are saved first, largest first, so small PNG icons can no
longer use up the limit before a JPEG is reached. And ``rebuild_pictures`` puts
a picture file back together from its file-cache pages in the order the
kernel recorded (``page->index``), given the pages ``kernel/filepictures.py``
gathers; a file missing pages is "partial", with its page coverage, and its
gaps are zeros.

Commercial tools such as BlueBear LACE go much further (fragment
reassembly, thumbnails, classification); this module is a measured baseline.
"""

from __future__ import annotations

import zlib
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from .integrity import sha256_bytes
from .lime import MemoryImage

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SIGNATURE = b"\xff\xd8\xff"
CARVE_SIGNATURES = {"jpeg": JPEG_SIGNATURE, "png": PNG_SIGNATURE}
DETECT_SIGNATURES = {"sqlite": b"SQLite format 3\x00", "pdf": b"%PDF-", "zip": b"PK\x03\x04"}
EXTENSIONS = {"jpeg": "jpg", "png": "png"}
FIRST_WINDOW = 64 * 1024
DEFAULT_MAX_SIZE = 20 * 1024 * 1024
PAGE = 4096  # the page boundary a broken JPEG is cut at (4 KiB pages on the phones and emulators tested)


@dataclass(frozen=True)
class Carved:
    kind: str
    address: int
    file_offset: int
    range_index: int
    status: str  # complete (PNG), structure complete (JPEG), truncated, partial (JPEG), invalid or detected
    size: int | None
    sha256: str | None
    path: str | None
    reason: str

    def as_dict(self) -> dict:
        return asdict(self)


def parse_png(buf: bytes) -> tuple[str, int | None, str]:
    """Return ("ok", end, ""), ("short", None, why) or ("invalid", None, why)."""
    if not buf.startswith(PNG_SIGNATURE):
        return "invalid", None, "no PNG signature"
    size = len(buf)
    index = len(PNG_SIGNATURE)
    first = True
    while True:
        if index + 8 > size:
            return "short", None, "ended inside a chunk header"
        length = int.from_bytes(buf[index : index + 4], "big")
        kind = buf[index + 4 : index + 8]
        if length > 0x7FFFFFFF or not all(65 <= c <= 90 or 97 <= c <= 122 for c in kind):
            return "invalid", None, f"bad chunk header at +{index}"
        if first and kind != b"IHDR":
            return "invalid", None, "first chunk is not IHDR"
        end = index + 12 + length
        if end > size:
            return "short", None, f"ended inside the {kind.decode()} chunk"
        stored = int.from_bytes(buf[end - 4 : end], "big")
        if zlib.crc32(buf[index + 4 : end - 4]) != stored:
            return "invalid", None, f"CRC mismatch in the {kind.decode()} chunk at +{index}"
        if kind == b"IEND":
            return "ok", end, ""
        index = end
        first = False


def parse_jpeg(buf: bytes) -> tuple[str, int | None, str]:
    """Walk JPEG marker segments and scan data until EOI.

    ("broken", offset, why) when a frame and a scan were read and a later byte cannot be a marker: the
    headers and the start of the scan data are good and the bytes from ``offset`` are not this picture's."""
    if not buf.startswith(JPEG_SIGNATURE):
        return "invalid", None, "no JPEG SOI marker"
    size = len(buf)
    index = 2
    seen_frame = False
    seen_scan = False
    while True:
        bad = "broken" if seen_scan else "invalid"
        if index + 2 > size:
            return "short", None, "ended between markers"
        if buf[index] != 0xFF:
            return bad, index if seen_scan else None, f"expected a marker at +{index}"
        marker = buf[index + 1]
        if marker == 0xFF:  # fill byte
            index += 1
            continue
        if marker == 0xD9:  # EOI
            if seen_scan and seen_frame:
                return "ok", index + 2, ""
            return "invalid", None, "EOI before any image data"
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            index += 2
            continue
        if marker < 0xC0 or marker == 0xD8:  # 0x02-0xBF are reserved, so random bytes fail fast
            return bad, index if seen_scan else None, f"unexpected marker 0x{marker:02x} at +{index}"
        if index + 4 > size:
            return "short", None, "ended inside a segment header"
        length = (buf[index + 2] << 8) | buf[index + 3]
        if length < 2:
            return bad, index if seen_scan else None, f"bad segment length at +{index}"
        if index + 2 + length > size:
            return "short", None, f"ended inside segment 0x{marker:02x}"
        if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
            seen_frame = True
        if marker == 0xDA:  # start of scan; entropy-coded data follows
            if not seen_frame:
                return "invalid", None, "scan data before a frame header"
            seen_scan = True
            cursor = index + 2 + length
            while True:
                cursor = buf.find(b"\xff", cursor)
                if cursor == -1 or cursor + 1 >= size:
                    return "short", None, "ended inside scan data"
                following = buf[cursor + 1]
                if following == 0xFF:
                    cursor += 1
                elif following == 0x00 or 0xD0 <= following <= 0xD7:
                    cursor += 2
                else:
                    index = cursor
                    break
            continue
        index += 2 + length


PARSERS = {"png": parse_png, "jpeg": parse_jpeg}
# A JPEG is only "structure complete": its markers walked through to the end marker, but scan data accepts
# almost any bytes, so pages that are not contiguous in the original file can still pass. Readers of the
# status accept both words (older carve.json files say "complete" for JPEG).
COMPLETE_WORD = {"png": "complete", "jpeg": "structure complete"}
COMPLETE_STATES = ("complete", "structure complete")


def _carve_one(image: MemoryImage, kind: str, address: int, max_size: int) -> tuple[str, bytes, str]:
    found = image.find_range(address)
    available = found.end - address + 1
    window = min(FIRST_WINDOW, available, max_size)
    while True:
        buf = image.read(address, window)
        state, end, reason = PARSERS[kind](buf)
        if state == "ok":
            return COMPLETE_WORD[kind], buf[:end], ""
        if state == "broken":
            cut = (address + end) // PAGE * PAGE - address
            cut = cut if cut > 0 else end
            return "partial", buf[:cut], (f"scan data broken: {reason}; kept the first {cut:,} bytes, to the page "
                                          "boundary before the break; the rest is not claimed")
        if state == "invalid":
            return "invalid", b"", reason
        if window >= available:
            return "truncated", buf, f"{reason}; reached the end of memory range {found.index}"
        if window >= max_size:
            return "truncated", buf, f"{reason}; no end found within {max_size:,} bytes"
        window = min(window * 4, available, max_size)


def carve(
    image: MemoryImage,
    out_dir: str | Path | None = None,
    kinds: tuple[str, ...] = ("jpeg", "png"),
    detect: tuple[str, ...] = ("sqlite", "pdf", "zip"),
    max_size: int = DEFAULT_MAX_SIZE,
    max_files: int = 1000,
    keep_partial: bool = True,
    chunk_size: int = 16 * 1024 * 1024,
) -> dict:
    """Carve images and list other file headers. Returns a JSON-ready summary.

    ``max_files`` is per kind. Every head is listed; files are saved once per distinct content, complete
    ones first and then the largest."""
    for kind in kinds:
        if kind not in CARVE_SIGNATURES:
            raise ValueError(f"cannot carve {kind!r}; choose from {', '.join(CARVE_SIGNATURES)}")
    target = Path(out_dir) if out_dir else None
    if target:
        target.mkdir(parents=True, exist_ok=True)
    signatures = {k: CARVE_SIGNATURES[k] for k in kinds}
    signatures.update({k: DETECT_SIGNATURES[k] for k in detect})
    longest = max(len(sig) for sig in signatures.values())
    results: list[Carved] = []
    invalid = {kind: 0 for kind in kinds}
    for chunk in image.iter_chunks(chunk_size, overlap=longest):
        data = chunk.data
        for kind, signature in signatures.items():
            position = data.find(signature, chunk.own_start)
            while position != -1 and position < chunk.own_end:
                address = chunk.address + position
                offset = chunk.mem_range.to_offset(address)
                if kind in DETECT_SIGNATURES:
                    results.append(Carved(kind, address, offset, chunk.mem_range.index, "detected", None, None, None, "header only"))
                else:
                    status, content, reason = _carve_one(image, kind, address, max_size)
                    if status == "invalid":
                        invalid[kind] += 1
                    else:
                        results.append(Carved(kind, address, offset, chunk.mem_range.index, status, len(content),
                                              sha256_bytes(content), None, reason))
                position = data.find(signature, position + 1)
    results.sort(key=lambda item: item.address)
    results, not_saved = _save(image, results, target, kinds, max_size, max_files, keep_partial)
    counts: dict[str, dict[str, int]] = {}
    for item in results:
        counts.setdefault(item.kind, {}).setdefault(item.status, 0)
        counts[item.kind][item.status] += 1
    for kind, number in invalid.items():
        if number:
            counts.setdefault(kind, {})["invalid"] = number
    return {
        "kinds": list(kinds),
        "detect": list(detect),
        "max_size": max_size,
        "max_files": max_files,
        "max_files_is_per_kind": True,
        "file_limit_reached": bool(not_saved),
        "files_not_saved": not_saved,
        "counts": counts,
        "items": [item.as_dict() for item in results],
    }


def _save(image, results, target, kinds, max_size, max_files, keep_partial):
    """Mark later copies of the same bytes, then save each kind's files, complete first, then largest."""
    first: dict[tuple[str, str], int] = {}
    marked: list[Carved] = []
    for item in results:
        key = (item.kind, item.sha256)
        if item.sha256 and key in first:
            same = f"same bytes as {first[key]:#x}"
            item = replace(item, reason=f"{item.reason}; {same}" if item.reason else same)
        elif item.sha256:
            first[key] = item.address
        marked.append(item)
    if target is None:
        return marked, {}
    not_saved: dict[str, int] = {}
    paths: dict[int, str] = {}
    for kind in kinds:
        wanted = [item for item in marked if item.kind == kind and first.get((kind, item.sha256)) == item.address
                  and (item.status in COMPLETE_STATES or keep_partial)]
        wanted.sort(key=lambda item: (item.status not in COMPLETE_STATES, -(item.size or 0), item.address))
        if len(wanted) > max_files:
            not_saved[kind] = len(wanted) - max_files
        for item in wanted[:max_files]:
            _, content, _ = _carve_one(image, kind, item.address, max_size)
            suffix = "" if item.status in COMPLETE_STATES else ".partial"
            path = target / f"{item.address:#014x}_{kind}.{EXTENSIONS[kind]}{suffix}"
            path.write_bytes(content)
            paths[item.address] = str(path)
    return [replace(item, path=paths[item.address]) if item.address in paths else item for item in marked], not_saved


SIGNATURE_NAMES = (("JPEG", JPEG_SIGNATURE), ("PNG", PNG_SIGNATURE), ("GIF", b"GIF8"), ("WebP", b"RIFF"))


def _missing_text(missing: list[int]) -> str:
    """Page numbers as ranges: 1, 3-7."""
    parts, start = [], None
    for n, page in enumerate(missing):
        if start is None:
            start = page
        if n + 1 == len(missing) or missing[n + 1] != page + 1:
            parts.append(str(start) if start == page else f"{start}-{page}")
            start = None
    return ", ".join(parts)


def rebuild_pictures(image: MemoryImage, files: list[dict], out_dir: str | Path | None, page_size: int = PAGE,
                     show_names: bool = True, max_size: int = DEFAULT_MAX_SIZE) -> list[dict]:
    """Put each file back together from its file-cache pages, in the order of the kernel's page index.

    ``files`` holds {path, inode, size, pages: {page index: physical address}}. A page the kernel did not keep
    is zeros in the copy and is listed as missing; what it held is unknown. The order is the kernel's own record,
    not a guess, but a page freed and reused while the capture was taken can still hold other bytes."""
    target = Path(out_dir) if out_dir else None
    if target:
        target.mkdir(parents=True, exist_ok=True)
    rows = []
    for item in files:
        pages = item["pages"]
        size = item.get("size")
        note = ""
        if not isinstance(size, int) or size <= 0:
            size = (max(pages) + 1) * page_size if pages else 0
            note = "file size not read; taken from the last page in memory"
        if size > max_size:
            note = f"file size {size:,} bytes; only the first {max_size:,} bytes rebuilt"
            size = max_size
        total = (size + page_size - 1) // page_size
        kept = {index: address for index, address in pages.items() if 0 <= index < total}
        copy = bytearray(size)
        for index, address in kept.items():
            piece = image.read(address, page_size)[: max(0, size - index * page_size)]
            copy[index * page_size : index * page_size + len(piece)] = piece
        missing = [index for index in range(total) if index not in kept]
        whole = bool(total) and not missing
        if 0 not in kept:
            first_page = "not in memory"
        else:
            named = [name for name, sig in SIGNATURE_NAMES if copy.startswith(sig)]
            first_page = f"starts with a {named[0]} signature" if named else "does not start with a picture signature"
        structure = ""
        for name, kind in (("JPEG", "jpeg"), ("PNG", "png")):
            if whole and copy.startswith(CARVE_SIGNATURES[kind]):
                state, end, why = PARSERS[kind](bytes(copy))
                structure = COMPLETE_WORD[kind] if state == "ok" else f"{state}: {why}"
        path = item.get("path") or ""
        base = path.rsplit("/", 1)[-1] if path and show_names else ("file" + path[path.rfind("."):] if "." in path else "inode")
        saved = ""
        if target and kept:
            file = target / (f"{item['inode']}_{base}" + ("" if whole else ".partial"))
            file.write_bytes(copy)
            saved = str(file)
        rows.append({"path": path, "inode": item.get("inode"), "size": size, "status": "whole" if whole else "partial",
                     "pages_present": f"{len(kept)} of {total}", "missing_pages": _missing_text(missing),
                     "page_map": "; ".join(f"{index}@{kept[index]:#x}" for index in sorted(kept)),
                     "first_page": first_page, "structure": structure, "sha256": sha256_bytes(bytes(copy)),
                     "pages_not_this_file": item.get("mismatched", 0), "file": saved, "note": note})
    return rows
