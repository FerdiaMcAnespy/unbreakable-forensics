"""Search a memory image for patterns in 8-bit text, UTF-16LE text and packed SMS text.

8-bit search runs each regex over the raw bytes (this also covers UTF-8).

UTF-16LE search matters on Android because Java and Kotlin strings are
UTF-16 in memory. The scanner finds runs of printable characters that are
each followed by a zero byte, drops the zero bytes, and runs the same regexes
over the result. Addresses and lengths are mapped back to the image, so a
UTF-16 hit reports where the first character really is. Literal keywords are
also searched as UTF-16LE byte strings directly, which covers non-ASCII text.

Three opt-in encodings apply to literal keywords only (see ``gsm7``):
``gsm7`` finds a keyword packed as GSM 7-bit septets at any of the 8 bit
offsets, ``gsm7-hex`` finds the same packed octets written as hexadecimal
8-bit text, as Android writes a received PDU to the telephony provider's
``raw`` table, and ``gsm7-hex-utf16le`` finds that hexadecimal text as a
UTF-16LE string. Each candidate is checked bit for bit before it is
reported. These searches are case-sensitive even with ``--ignore-case``.
"""

from __future__ import annotations

import re
import time
from collections import Counter
from dataclasses import asdict, dataclass
from functools import lru_cache
from typing import Callable, Iterable, Iterator

from . import gsm7
from .lime import DEFAULT_CHUNK, DEFAULT_OVERLAP, Chunk, MemoryImage
from .patterns import Pattern

ENCODINGS = ("ascii", "utf-16le")  # the default
PACKED_ENCODINGS = ("gsm7", "gsm7-hex", "gsm7-hex-utf16le")  # literal keywords only, opt-in
AVAILABLE_ENCODINGS = ENCODINGS + PACKED_ENCODINGS
_HEX_WIDTH = {"gsm7-hex": 1, "gsm7-hex-utf16le": 2}
MIN_UTF16_RUN = 4
UTF16_RUN = re.compile(rb"(?:[\x09\x20-\x7e]\x00){%d,}" % MIN_UTF16_RUN)


@dataclass(frozen=True)
class Hit:
    pattern: str
    category: str
    encoding: str  # "ascii" (8-bit, includes UTF-8), "utf-16le", or one of PACKED_ENCODINGS
    address: int  # physical address, or file offset for raw images
    file_offset: int
    length: int  # bytes in the image
    value: str
    decoded: str | None
    range_index: int
    # For gsm7 hits: the bit (0-7) of the first octet where the keyword's first
    # septet starts. The first and last octets may also hold other data.
    bit_offset: int | None = None

    def as_dict(self) -> dict:
        return asdict(self)


def printable(text: str, limit: int = 300) -> str:
    """Escape control characters so a value is safe to print or tabulate."""
    out = []
    for char in text:
        code = ord(char)
        if code < 0x20 or 0x7F <= code < 0xA0:
            out.append(f"\\x{code:02x}")
        else:
            out.append(char)
    shown = "".join(out)
    return shown if len(shown) <= limit else shown[: limit - 3] + "..."


def _hit(
    pattern: Pattern, encoding: str, chunk: Chunk, start: int, end: int, value: str, decoded: str | None, bit_offset: int | None = None
) -> Hit:
    address = chunk.address + start
    return Hit(
        pattern=pattern.name,
        category=pattern.category,
        encoding=encoding,
        address=address,
        file_offset=chunk.mem_range.to_offset(address),
        length=end - start,
        value=value,
        decoded=decoded,
        range_index=chunk.mem_range.index,
        bit_offset=bit_offset,
    )


@lru_cache(maxsize=4096)
def _wide_literal(literal: str, flags: int) -> re.Pattern:
    return re.compile(re.escape(literal.encode("utf-16-le")), flags)


@lru_cache(maxsize=1024)
def _packed_forms(literal: str) -> tuple[tuple[gsm7.PackedVariant, bytes, tuple[bytes, ...], tuple[bytes, ...]], ...]:
    """Each bit-offset variant of a keyword with the byte strings to look for.

    The hexadecimal needles are the core octets written in upper case and in
    lower case, because software writes a hexadecimal string in one case
    (Android's ``HexDump.toHexString`` uses upper case). Hexadecimal text
    that mixes cases inside one keyword is not matched.
    """
    forms = []
    for variant in gsm7.packed_variants(literal):
        lower = variant.core.hex()
        cases = tuple(dict.fromkeys((lower.upper(), lower)))  # one needle if the core has no letters
        forms.append((variant, variant.core, tuple(c.encode("ascii") for c in cases), tuple(c.encode("utf-16-le") for c in cases)))
    return tuple(forms)


def _find_all(data: bytes, needle: bytes) -> Iterator[int]:
    """Every start of ``needle`` in ``data``, overlapping ones included."""
    position = data.find(needle)
    while position != -1:
        yield position
        position = data.find(needle, position + 1)


def packed_search_skipped(patterns: Iterable[Pattern]) -> dict[str, str]:
    """Keywords that the gsm7 encodings cannot search, with the reason."""
    skipped = {}
    for pattern in patterns:
        if pattern.literal is not None:
            reason = gsm7.why_not_searchable(pattern.literal)
            if reason:
                skipped[pattern.name] = reason
    return skipped


def _scan_packed(chunk: Chunk, patterns: list[Pattern], encodings: tuple[str, ...]) -> Iterator[Hit]:
    data = chunk.data
    for pattern in patterns:
        if pattern.literal is None:
            continue
        for variant, core, hex8, hex16 in _packed_forms(pattern.literal):
            if "gsm7" in encodings:
                for position in _find_all(data, core):
                    start = position - variant.lead
                    if chunk.owns(start) and variant.matches(data, start):
                        yield _hit(pattern, "gsm7", chunk, start, start + variant.span, pattern.literal, None, variant.bit_offset)
            for encoding, needles in (("gsm7-hex", hex8), ("gsm7-hex-utf16le", hex16)):
                if encoding not in encodings:
                    continue
                width = _HEX_WIDTH[encoding]
                for needle in needles:
                    for position in _find_all(data, needle):
                        start = position - 2 * width * variant.lead
                        if not chunk.owns(start):
                            continue
                        octets = gsm7.hex_text_octets(data, start, variant.span, width)
                        if octets is not None and variant.matches(octets, 0):
                            end = start + 2 * width * variant.span
                            yield _hit(pattern, encoding, chunk, start, end, pattern.literal, None, variant.bit_offset)


def scan_chunk(chunk: Chunk, patterns: list[Pattern], encodings: Iterable[str] = ENCODINGS) -> Iterator[Hit]:
    encodings = tuple(encodings)
    data = chunk.data
    if "ascii" in encodings:
        for pattern in patterns:
            for match in pattern.regex.finditer(data):
                if chunk.owns(match.start()):
                    value = match.group(0).decode("utf-8", "backslashreplace")
                    yield _hit(pattern, "ascii", chunk, match.start(), match.end(), value, pattern.decode(match))
    if "utf-16le" in encodings:
        regex_patterns = [p for p in patterns if p.literal is None]
        if regex_patterns:
            for run in UTF16_RUN.finditer(data):
                if run.end() <= chunk.own_start or run.start() >= chunk.own_end:
                    continue
                text = run.group(0)[0::2]
                for pattern in regex_patterns:
                    for match in pattern.regex.finditer(text):
                        start = run.start() + 2 * match.start()
                        if chunk.owns(start):
                            end = run.start() + 2 * match.end()
                            value = match.group(0).decode("ascii")
                            yield _hit(pattern, "utf-16le", chunk, start, end, value, pattern.decode(match))
        for pattern in patterns:
            if pattern.literal is None:
                continue
            for match in _wide_literal(pattern.literal, pattern.regex.flags).finditer(data):
                if chunk.owns(match.start()):
                    value = match.group(0).decode("utf-16-le", "backslashreplace")
                    yield _hit(pattern, "utf-16le", chunk, match.start(), match.end(), value, None)
    if any(e in encodings for e in PACKED_ENCODINGS):
        yield from _scan_packed(chunk, patterns, encodings)


def scan(
    image: MemoryImage,
    patterns: list[Pattern],
    encodings: Iterable[str] = ENCODINGS,
    chunk_size: int = DEFAULT_CHUNK,
    overlap: int = DEFAULT_OVERLAP,
    progress: Callable[[int, int], None] | None = None,
) -> Iterator[Hit]:
    """Yield every hit once, range by range and chunk by chunk."""
    encodings = tuple(encodings)
    unknown = [e for e in encodings if e not in AVAILABLE_ENCODINGS]
    if unknown:
        raise ValueError(f"unknown encoding(s) {unknown}; choose from {AVAILABLE_ENCODINGS}")
    total = image.total_bytes
    done = 0
    for chunk in image.iter_chunks(chunk_size, overlap):
        yield from scan_chunk(chunk, patterns, encodings)
        done += chunk.own_end - chunk.own_start
        if progress:
            progress(done, total)


class HitSummary:
    """Running totals, so hits can be streamed to CSV without keeping them all."""

    def __init__(self, max_unique_per_pattern: int = 50_000):
        self.max_unique = max_unique_per_pattern
        self.patterns: dict[str, dict] = {}
        self.total = 0

    def add(self, hit: Hit) -> None:
        self.total += 1
        entry = self.patterns.setdefault(
            hit.pattern,
            {"category": hit.category, "count": 0, "encodings": Counter(), "values": {}, "unique_truncated": False},
        )
        entry["count"] += 1
        entry["encodings"][hit.encoding] += 1
        key = hit.decoded if hit.decoded is not None else hit.value
        value = entry["values"].get(key)
        if value is None:
            if len(entry["values"]) >= self.max_unique:
                entry["unique_truncated"] = True
                return
            entry["values"][key] = {
                "value": hit.value,
                "decoded": hit.decoded,
                "count": 1,
                "encodings": {hit.encoding},
                "first_address": hit.address,
                "first_length": hit.length,
                "first_encoding": hit.encoding,
                "first_bit_offset": hit.bit_offset,
            }
        else:
            value["count"] += 1
            value["encodings"].add(hit.encoding)

    def top(self, pattern: str, limit: int = 20) -> list[dict]:
        entry = self.patterns.get(pattern)
        if not entry:
            return []
        ordered = sorted(entry["values"].values(), key=lambda v: (-v["count"], v["first_address"]))
        return [dict(v, encodings=sorted(v["encodings"])) for v in ordered[:limit]]

    def as_dict(self, top_limit: int = 20) -> dict:
        return {
            "total_hits": self.total,
            "patterns": {
                name: {
                    "category": entry["category"],
                    "hits": entry["count"],
                    "unique_values": len(entry["values"]),
                    "unique_truncated": entry["unique_truncated"],
                    "by_encoding": dict(entry["encodings"]),
                    "top_values": self.top(name, top_limit),
                }
                for name, entry in sorted(self.patterns.items())
            },
        }


class Progress:
    """Prints progress to a stream at most every few seconds."""

    def __init__(self, label: str, stream, interval: float = 2.0):
        self.label = label
        self.stream = stream
        self.interval = interval
        self.started = time.monotonic()
        self.last = 0.0

    def __call__(self, done: int, total: int) -> None:
        now = time.monotonic()
        if done < total and now - self.last < self.interval:
            return
        self.last = now
        elapsed = max(now - self.started, 1e-6)
        rate = done / elapsed / (1024 * 1024)
        percent = 100.0 * done / total if total else 100.0
        print(f"{self.label}: {percent:5.1f}% ({done / 1048576:,.0f} MiB, {rate:,.1f} MiB/s)", file=self.stream)
