"""Build synthetic LiME images with a ground-truth manifest.

A synthetic image is a test fixture, not evidence. It lets the parser be
scored exactly: every seed is a known value at a known physical address, in
a known encoding. All identifiers are reserved or fictional:

* domains from RFC 2606 (example.org, example.net)
* IPv4 addresses from RFC 5737 documentation ranges (198.51.100.0/24, 203.0.113.0/24)
* UK numbers from Ofcom's drama range 07700 900000-900999
* MAC addresses with the locally administered bit set (02:4c:52 = "LR")

Background pages are a deterministic mix of zero pages, random pages (like
compressed or encrypted data) and identifier-like text, so the same seed
always produces the same bytes.
"""

from __future__ import annotations

import base64
import json
import random
import struct
import zlib
from pathlib import Path

from . import tool_id
from .integrity import hash_file, sha256_bytes, write_sidecar
from .lime import write_lime

PAGE = 4096
FIXTURE_RANGES = ((0x80000000, 0x40000), (0x80100000, 0x30000), (0x88000000, 0x20000))
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
SCHEMA = "limereport-manifest/1"

VOCABULARY = (
    "android app activity intent window surface binder service provider content layout view texture "
    "buffer thread looper handler message package manager resources string settings chrome webview "
    "render frame session cache bitmap drawable keyboard input method notification channel launcher "
    "system server zygote dalvik heap class object java lang util kotlin coroutines okhttp protobuf "
    "sqlite database cursor query update insert google gms location telephony bluetooth wifi audio"
).split()

# 16x16 baseline JPEG made with Pillow 13 (quality 80): a colour gradient.
FIXTURE_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAYEBQYFBAYGBQYHBwYIChAKCgkJChQODwwQFxQYGBcU"
    "FhYaHSUfGhsjHBYWICwgIyYnKSopGR8tMC0oMCUoKSj/2wBDAQcHBwoIChMKChMoGhYaKCgoKCgo"
    "KCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCgoKCj/wAARCAAQABADASIA"
    "AhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQA"
    "AAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3"
    "ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWm"
    "p6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEA"
    "AwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSEx"
    "BhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElK"
    "U1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3"
    "uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDyrSfD"
    "v3fk/Suz0nw70+T9K7HSfDv3fk/Suz0nw7935P0rXHZ5vqLhXiP4dT//2Q=="
)


def _png_chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def make_png(width: int, height: int, rng: random.Random | None = None, text: str | None = None) -> bytes:
    """A valid RGB PNG: a gradient, or random noise when ``rng`` is given."""
    rows = bytearray()
    for y in range(height):
        rows.append(0)  # filter type 0
        for x in range(width):
            if rng is None:
                rows += bytes(((x * 255) // max(width - 1, 1), (y * 255) // max(height - 1, 1), 96))
            else:
                rows += rng.randbytes(3)
    chunks = [_png_chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))]
    if text:
        chunks.append(_png_chunk(b"tEXt", b"Comment\x00" + text.encode("latin-1")))
    chunks.append(_png_chunk(b"IDAT", zlib.compress(bytes(rows), 9)))
    chunks.append(_png_chunk(b"IEND", b""))
    return b"\x89PNG\r\n\x1a\n" + b"".join(chunks)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


class _Tokens:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.used: set[str] = set()

    def __call__(self, length: int = 8) -> str:
        while True:
            token = "".join(ALPHABET[self.rng.randrange(len(ALPHABET))] for _ in range(length))
            if token not in self.used:
                self.used.add(token)
                return token

    def number(self, low: int, high: int) -> int:
        return low + self.rng.randrange(high - low + 1)


def seed_value(pattern: str | None, encoding: str, tokens: _Tokens) -> tuple[str, str | None]:
    """Return (value, decoded) for one seed of the given detector pattern."""
    tok = tokens()
    low = tok.lower()
    if pattern == "url":
        return f"https://www.example.org/limereport/{low}", None
    if pattern == "google_search":
        return f"https://www.google.com/search?q=limereport+{low}", f"limereport {low}"
    if pattern == "email":
        return f"lr.{low}@example.net", None
    if pattern == "ipv4":
        prefix = "198.51.100" if encoding == "ascii" else "203.0.113"
        return f"{prefix}.{tokens.number(1, 254)}", None
    if pattern == "mac":
        a, b, c = (tokens.number(0, 255) for _ in range(3))
        return f"02:4c:52:{a:02x}:{b:02x}:{c:02x}", None
    if pattern == "wifi_ssid":
        return f'ssid="LR-Lab-{tok}"', f"LR-Lab-{tok}"
    if pattern == "phone_uk_mobile":
        return f"07700 900{tokens.number(0, 999):03d}", None
    if pattern == "phone_e164":
        return f"+447700900{tokens.number(0, 999):03d}", None
    if pattern == "jwt":
        header = _b64url(b'{"alg":"none","typ":"JWT"}')
        payload = _b64url(json.dumps({"sub": f"lr-{low}"}, separators=(",", ":")).encode())
        return f"{header}.{payload}.", None
    if pattern == "json_secret_field":
        return f'"password":"lr-{low}-77!"', f"lr-{low}-77!"  # privacy-check: allow
    if pattern == "samsung_honeyboard":
        return f"IIFO[[lr typed {low}", None
    if pattern is None:
        return f"LRMARK-{tok}", None
    raise ValueError(f"no synthetic seed generator for pattern {pattern!r}")


SEED_PATTERNS = (
    "url",
    "google_search",
    "email",
    "ipv4",
    "mac",
    "wifi_ssid",
    "phone_uk_mobile",
    "phone_e164",
    "jwt",
    "json_secret_field",
    "samsung_honeyboard",
    None,  # free-text keyword marker, found by keyword search
)


def _text_page(rng: random.Random) -> bytearray:
    page = bytearray(PAGE)
    position = 0
    while position < PAGE - 64:
        parts = [VOCABULARY[rng.randrange(len(VOCABULARY))] for _ in range(1 + rng.randrange(4))]
        word = (".", "/", "_")[rng.randrange(3)].join(parts)
        if rng.randrange(4) == 0:
            encoded = word.encode("utf-16-le") + b"\x00\x00"
        else:
            encoded = word.encode("ascii") + (b"\x00", b" ", b"\n")[rng.randrange(3)]
        page[position : position + len(encoded)] = encoded
        position += len(encoded) + rng.randrange(8)
    return page


def _background(rng: random.Random, size: int, reserved: set[int]) -> tuple[bytearray, list[str]]:
    data = bytearray(size)
    kinds = []
    for page in range(size // PAGE):
        roll = rng.randrange(100)
        if page in reserved or roll < 40:
            kinds.append("zero")
        elif roll < 65:
            data[page * PAGE : (page + 1) * PAGE] = rng.randbytes(PAGE)
            kinds.append("random")
        else:
            data[page * PAGE : (page + 1) * PAGE] = _text_page(rng)
            kinds.append("text")
    return data, kinds


def build_fixture(
    path: str | Path,
    seed: int = 2026,
    blank: bool = False,
    decay_range: int | None = None,
    ranges: tuple[tuple[int, int], ...] = FIXTURE_RANGES,
    sidecar: bool = True,
) -> dict:
    """Write a fixture image and ``<image>.manifest.json``; return the manifest."""
    path = Path(path)
    if len(ranges) < 2:
        raise ValueError("a fixture needs at least two ranges")
    for _start, size in ranges:
        if size % PAGE or size < 16 * PAGE:
            raise ValueError("fixture ranges must be page multiples of at least 16 pages")
    background_rng = random.Random(seed)
    seed_rng = random.Random(seed + 1)
    tokens = _Tokens(seed_rng)

    # Pages kept for fixed items: range 0 pages 1-4 hold seeds that cross the
    # 8 KiB and 16 KiB chunk edges used by the small-chunk test; page 6 and 8
    # hold the complete images; the last page of range 0 and the first page
    # of range 1 hold a PNG split across two ranges.
    first_pages = ranges[0][1] // PAGE
    reserved = {0: {1, 2, 3, 4, 6, 8, first_pages - 1}, 1: {0}}
    buffers = []
    page_kinds = []
    for index, (_start, size) in enumerate(ranges):
        data, kinds = _background(background_rng, size, reserved.get(index, set()))
        buffers.append(data)
        page_kinds.append(kinds)

    artefacts: list[dict] = []
    images: list[dict] = []
    decoys: list[dict] = []
    used_pages = {(0, page) for page in reserved[0]} | {(1, page) for page in reserved[1]}

    def place(index: int, offset: int, encoded: bytes) -> int:
        buffers[index][offset : offset + len(encoded)] = encoded
        return ranges[index][0] + offset

    def add(pattern, encoding, value, decoded, index, offset, note=""):
        encoded = value.encode("ascii") if encoding == "ascii" else value.encode("utf-16-le")
        guard = b"\x00" if encoding == "ascii" else b"\x00\x00"
        address = place(index, offset - len(guard), guard + encoded + guard) + len(guard)
        artefacts.append(
            {
                "id": f"S{len(artefacts) + 1:02d}",
                "pattern": pattern,
                "category": "keyword" if pattern is None else pattern,
                "value": value,
                "decoded": decoded,
                "encoding": encoding,
                "address": address,
                "length": len(encoded),
                "range_index": index,
                "planted": True,
                "method": "synthetic",
                "note": note,
            }
        )

    if not blank:
        free = [
            (index, page)
            for index in range(len(ranges))
            for page, kind in enumerate(page_kinds[index])
            if kind != "random" and (index, page) not in used_pages
        ]
        order = list(range(len(free)))
        for position in range(len(order) - 1, 0, -1):  # Fisher-Yates with randrange only
            other = seed_rng.randrange(position + 1)
            order[position], order[other] = order[other], order[position]
        slots = [free[i] for i in order]
        needed = 2 * len(SEED_PATTERNS)
        if len(slots) < needed:
            raise ValueError("fixture ranges are too small for the seeds")
        slot = iter(slots)
        for pattern in SEED_PATTERNS:
            for encoding in ("ascii", "utf-16le"):
                value, decoded = seed_value(pattern, encoding, tokens)
                index, page = next(slot)
                width = len(value) * (1 if encoding == "ascii" else 2) + 8
                offset = page * PAGE + 16 + seed_rng.randrange(PAGE - width - 32)
                add(pattern, encoding, value, decoded, index, offset)

        # Seeds that cross the chunk edges used by the small-chunk test.
        value, _ = seed_value("url", "ascii", tokens)
        add("url", "ascii", value, None, 0, 0x2000 - 12, "crosses the 8 KiB chunk edge")
        value, _ = seed_value("email", "utf-16le", tokens)
        add("email", "utf-16le", value, None, 0, 0x4000 - 9, "crosses the 16 KiB chunk edge at an odd offset")

        png = make_png(24, 24, text="limereport fixture")
        address = place(0, 6 * PAGE + 0x80, png)
        images.append({"id": "I01", "kind": "png", "address": address, "size": len(png), "sha256": sha256_bytes(png), "expected": "complete"})
        address = place(0, 8 * PAGE + 0x40, FIXTURE_JPEG)
        images.append(
            {"id": "I02", "kind": "jpeg", "address": address, "size": len(FIXTURE_JPEG), "sha256": sha256_bytes(FIXTURE_JPEG), "expected": "complete"}
        )
        split = make_png(32, 32, rng=random.Random(seed + 2))
        head = (len(split) * 3) // 5
        address = place(0, ranges[0][1] - head, split[:head])
        place(1, 0, split[head:])
        images.append(
            {
                "id": "I03",
                "kind": "png",
                "address": address,
                "size": len(split),
                "sha256": sha256_bytes(split),
                "expected": "truncated",
                "note": f"first {head} bytes end range 0; the rest starts range 1 (fragmented)",
            }
        )

        for pattern in ("url", "email", "google_search", None):
            value, _ = seed_value(pattern, "ascii", tokens)
            decoys.append({"id": f"D{len(decoys) + 1:02d}", "pattern": pattern, "category": "keyword" if pattern is None else pattern, "value": value})

    decayed = []
    if decay_range is not None:
        decay_rng = random.Random(seed + 3)
        data = buffers[decay_range]
        mask = bytes(a | b | c for a, b, c in zip(decay_rng.randbytes(len(data)), decay_rng.randbytes(len(data)), decay_rng.randbytes(len(data)), strict=True))
        buffers[decay_range] = bytearray(x | y for x, y in zip(data, mask, strict=True))
        decayed.append(decay_range)
        for item in artefacts:
            if item["range_index"] == decay_range:
                item["note"] = (item["note"] + "; " if item["note"] else "") + "inside the decayed range"

    path.parent.mkdir(parents=True, exist_ok=True)
    write_lime(path, [(start, bytes(buffers[i])) for i, (start, _size) in enumerate(ranges)])
    hashes = hash_file(path, ("sha256", "md5"))
    if sidecar:
        write_sidecar(path, "sha256", hashes["sha256"])
    manifest = {
        "schema": SCHEMA,
        "kind": "synthetic",
        "trial": f"SYN-{seed}" + ("-blank" if blank else "") + (f"-decay{decay_range}" if decay_range is not None else ""),
        "generator": tool_id(),
        "seed": seed,
        "image": path.name,
        "image_sha256": hashes["sha256"],
        "ranges": [{"start": start, "end": start + size - 1, "size": size} for start, size in ranges],
        "artefacts": artefacts,
        "decoys": decoys,
        "images": images,
        "decayed_ranges": decayed,
        "conditions": {"device": "synthetic", "blank": blank},
    }
    manifest_path = Path(f"{path}.manifest.json")
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def to_padded(lime_path: str | Path, out_path: str | Path) -> None:
    """Rewrite a LiME image as LiME's padded format (zero-filled from address 0)."""
    from .lime import MemoryImage

    image = MemoryImage(lime_path)
    with open(out_path, "wb") as out:
        position = 0
        for item in sorted(image.ranges, key=lambda r: r.start):
            if item.start < position:
                raise ValueError("overlapping ranges cannot be padded")
            out.write(bytes(item.start - position))
            out.write(image.read(item.start, item.size))
            position = item.end + 1


def to_raw(lime_path: str | Path, out_path: str | Path) -> None:
    """Rewrite a LiME image as LiME's raw format (ranges concatenated)."""
    from .lime import MemoryImage

    image = MemoryImage(lime_path)
    with open(out_path, "wb") as out:
        for item in image.ranges:
            out.write(image.read(item.start, item.size))
