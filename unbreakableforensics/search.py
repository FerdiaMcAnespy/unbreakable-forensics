"""Search candidates in a memory image.

This module reports what the phone searched for, as candidates only: nothing
here proves who typed the search, or when. Each candidate names the layout it
came from, and the run report adds its page owner where the run has a RAM map.

Layouts looked for (8-bit and UTF-16LE text):

- a Google search address (``google.<tld>/search?...q=QUERY``), the query
  taken up to the next parameter, fragment, quote, square or curly bracket,
  at sign or space (a JSON-escaped ampersand also ends it), from ``q=`` and
  not from ``oq=``. The value is also cut at a following web address, at a
  number glued to a word and followed by a slash, at an unbalanced round
  bracket, and where it is the same text twice (each half at least 8 bytes). A letter run joined straight
  on cannot be told from the query and is kept. Android Intent templates
  (``q=%1$s#Intent;...``) and Intent fragments are rejected;
- a YouTube search address (``youtube.com/results?search_query=QUERY``);
- a YouTube video address (``youtube.com/watch?v=ID`` or ``youtu.be/ID``),
  where the ID is exactly 11 letters, digits, hyphens or underscores;
- a labelled query field (``query="..."``, ``"query":"..."`` or
  ``searchQuery="..."``) with a quoted value.

The query is shown percent-decoded (``%41`` as ``A``, ``+`` as a space) where
the encoding is valid. Queries that are only placeholders (``%s``, ``{0}``) or
that are mostly not printable text are rejected. A search engine page can hold
a suggestion or a history entry as easily as a search that was made, and these
layouts do not say which.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Iterator

from .lime import MemoryImage

FORMS = ("text", "text-utf16le")

KINDS = ("google-search", "youtube-search", "youtube-video", "query-field")

LABEL_FOR_KIND = {
    "google-search": "Google search",
    "youtube-search": "YouTube search",
    "youtube-video": "YouTube video address",
    "query-field": "labelled query field",
}

# URL queries are percent-encoded, so ASCII: the match stops at any control or
# non-ASCII byte as well as at a parameter, quote or space.
GOOGLE = re.compile(
    rb"google\.[a-z.]{2,10}/search\?(?:[^\"' <>#\x00]{0,400}?(?:&amp;|&|\\u0026|\\x26))??"
    rb"q=(?P<q>[^&#\"' <>\[\]{}@\\\x00\x01-\x1f\x7f-\xff]{2,300})"
)
YT_SEARCH = re.compile(rb"youtube\.com/results\?search_query=(?P<q>[^&\" <\x00\x01-\x1f\x7f-\xff]{2,300})")
YT_VIDEO = re.compile(rb"(?:www\.youtube\.com/watch\?v=|youtu\.be/)(?P<vid>[A-Za-z0-9_-]{11})(?:[^A-Za-z0-9_-]|\Z)")
QUERY_FIELD = re.compile(rb"(?:query|searchQuery)=\"(?P<q>[^\"\x00]{2,300})\"|\"(?:query|searchQuery)\"\s*:\s*\"(?P<jq>(?:[^\"\\\x00]|\\[^\x00]){2,300})\"")

# Text that cannot belong to a URL query value, looked for after the regular expression has matched:
# the start of a following web address, a number glued to a word and followed by a slash (Google
# writes a slash in a query as %2F), an unbalanced round bracket, and a second copy of the value.
FOLLOWING_ADDRESS = re.compile(rb"https?(?::|%3[Aa])(?://|%2[Ff]%2[Ff])", re.I)
NUMBER_THEN_SLASH = re.compile(rb"(?<=[A-Za-z])[0-9]+/")
# A value is cut to one copy only when each half is at least this long, so short real queries
# that repeat (such as "papa" or "bonbon") are kept whole.
MIN_REPEAT = 8


def _trim_google(raw: bytes) -> bytes:
    """Cut a Google query value where what follows cannot be part of the query.

    A letter run joined straight on cannot be told from the query, so it is kept.
    """
    for pattern in (FOLLOWING_ADDRESS, NUMBER_THEN_SLASH):
        found = pattern.search(raw)
        if found is not None and found.start() >= 2:
            raw = raw[: found.start()]
    depth = 0
    for index, byte in enumerate(raw):
        if byte == 0x28:
            depth += 1
        elif byte == 0x29:
            if depth == 0:
                if index >= 2:
                    raw = raw[:index]
                break
            depth -= 1
    half, odd = divmod(len(raw), 2)
    if odd == 0 and half >= MIN_REPEAT and raw[:half] == raw[half:]:
        raw = raw[:half]
    return raw


# a JSON string value escapes a quote, a backslash and a slash with a backslash
JSON_ESCAPE = re.compile(rb'\\(["\\/])')

PLACEHOLDER = re.compile(r"^(?:[%?*]{1,3}|\{[^}]{0,4}\}|%[sdf]|%\d+\$[sdf])$")

MAX_TEXT = 300
CSV_FIELDS = ["address_hex", "file_offset", "range_index", "form", "kind", "engine", "value", "length", "matched"]

LIMITATIONS = [
    "A candidate is a search string in a known layout. It does not prove who searched, or when the search was made.",
    "Only the layouts listed in the module description are recognised. Other apps, other search engines, address-bar records and browser histories may store searches in ways that are missed.",
    "A suggestion, a history entry and a made search look the same in these layouts.",
    "Queries that are only placeholders or format templates (``%1$s``), that carry Android Intent fragments, or that are mostly not printable text are rejected, which can also reject a real query.",
    "Bare search text with none of these layouts around it is not reported, because nothing shows that it was a search.",
    "The same query usually appears many times, in different buffers and processes. Counts are occurrences in the image, not searches.",
    "Candidates are not attributed to a process by this command. The run report adds the page owner from the RAM map where one exists, and that attribution has not been validated.",
]


@dataclass
class SearchCandidate:
    address: int
    file_offset: int
    range_index: int
    form: str
    kind: str
    engine: str = ""
    value: str = ""
    length: int = 0
    matched: str = ""

    def row(self) -> dict:
        row = asdict(self)
        return {"address_hex": f"{self.address:#x}", **{key: row[key] for key in CSV_FIELDS if key != "address_hex"}}


def escape(text: str) -> str:
    """Matched text as one printable line: control characters as \\xNN."""
    return "".join(ch if 0x20 <= ord(ch) < 0x7F or ord(ch) >= 0xA0 else f"\\x{ord(ch):02x}" for ch in text)


def _unquote(raw: bytes) -> str:
    """Percent-decode a query for display; a bad encoding is left as it is."""
    out = bytearray()
    i = 0
    while i < len(raw):
        byte = raw[i]
        if byte == 0x2B:  # "+"
            out.append(0x20)
            i += 1
        elif byte == 0x25 and i + 2 < len(raw):
            try:
                out.append(int(raw[i + 1 : i + 3].decode("ascii"), 16))
                i += 3
            except ValueError:
                out.append(byte)
                i += 1
        else:
            out.append(byte)
            i += 1
    return out.decode("utf-8", errors="replace")


INTENT_BITS = re.compile(r"%\d*\$?[sdf]|#Intent|;end")


def _acceptable(query: str) -> bool:
    if not query or PLACEHOLDER.match(query):
        return False
    if INTENT_BITS.search(query):
        return False
    if ";" in query and "=" in query:
        return False
    printable = sum(1 for ch in query if ch.isprintable() and ch != "\ufffd")
    return printable >= len(query) * 0.8 and len(query) >= 2


def _text_candidate(kind: str, engine: str, raw: bytes, length: int) -> dict | None:
    if kind == "google-search":
        raw = _trim_google(raw)
    value = _unquote(raw)
    if _acceptable(value) is False:
        return None
    return {"kind": kind, "engine": engine, "value": value, "length": length}


def _scan_text(chunk, data: bytes) -> Iterator[SearchCandidate]:
    for match in GOOGLE.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        fields = _text_candidate("google-search", "google", match.group("q"), match.end() - start)
        if fields is None:
            continue
        yield _candidate(chunk, start, "text", fields, data[start : match.end()])
    for match in YT_SEARCH.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        fields = _text_candidate("youtube-search", "youtube", match.group("q"), match.end() - start)
        if fields is None:
            continue
        yield _candidate(chunk, start, "text", fields, data[start : match.end()])
    for match in YT_VIDEO.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        fields = {"kind": "youtube-video", "engine": "youtube", "value": match.group("vid").decode("ascii"), "length": match.end() - start}
        yield _candidate(chunk, start, "text", fields, data[start : match.end()])
    for match in QUERY_FIELD.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        raw = match.group("q")
        if raw is None:
            raw = JSON_ESCAPE.sub(rb"\1", match.group("jq"))
        fields = _text_candidate("query-field", "", raw, match.end() - start)
        if fields is None:
            continue
        yield _candidate(chunk, start, "text", fields, data[start : match.end()])


def _candidate(chunk, start: int, form: str, fields: dict, matched: bytes) -> SearchCandidate:
    address = chunk.address + start
    return SearchCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, form,
                          matched=escape(matched[:MAX_TEXT].decode("utf-8", errors="replace")), **fields)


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


_UTF16_ANCHORS = re.compile(
    b"(" + re.escape(_interleaved("google.")) + b"|" + re.escape(_interleaved("youtube.")) + b"|" + re.escape(_interleaved("query")) + b")"
)


def _scan_utf16(chunk, data: bytes) -> Iterator[SearchCandidate]:
    for anchor in _UTF16_ANCHORS.finditer(data):
        start = anchor.start()
        if chunk.owns(start) is False:
            continue
        window = _utf16_window(data, start, 4 * MAX_TEXT)
        for pattern, kind, engine in ((GOOGLE, "google-search", "google"), (YT_SEARCH, "youtube-search", "youtube"),
                                     (YT_VIDEO, "youtube-video", "youtube"), (QUERY_FIELD, "query-field", "")):
            match = pattern.search(window)
            if match is None:
                continue
            raw = None
            if pattern is YT_VIDEO:
                fields = {"kind": kind, "engine": engine, "value": match.group("vid").decode("ascii"),
                          "length": len(match.group(0))}
            else:
                for name in ("q", "jq", "vid"):
                    if match.group(name) is not None:
                        raw = match.group(name)
                        if name == "jq":
                            raw = JSON_ESCAPE.sub(rb"\1", raw)
                        break
                if raw is None:
                    continue
                fields = _text_candidate(kind, engine, raw, len(match.group(0)))
                if fields is None:
                    continue
            yield _candidate(chunk, start, "text-utf16le", fields, match.group(0))
            break


def find_search(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = 16 * 1024 * 1024,
    overlap: int = 64 * 1024,
    progress=None,
) -> Iterator[SearchCandidate]:
    """Yield each search candidate once, in image order per form within each chunk."""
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
