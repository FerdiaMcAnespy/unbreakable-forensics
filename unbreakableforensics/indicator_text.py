"""Text matcher: domain names and IPv4 addresses as whole tokens in memory bytes.

Milestone 2.5a, slice 4. This module works on
bytes and indicator files only. It never opens an image, a capture or the network.

Method, one pass over each buffer and no regular expression:

1. The buffer is lower-cased and every byte that cannot be part of a token is turned into a space
   (bytes.translate, in C). A token byte is a letter, a digit, a hyphen or a dot. An underscore
   and any byte of 0x80 or above are kept as a marker byte that no indicator can hold, so text
   written against a host name ("a_example.org") makes a different token and is not a hit.
2. bytes.split() cuts the buffer into tokens. Only tokens that hold a dot are looked at.
3. Each token is looked up in a set of the indicator values, then each parent of the token is.
   A token is never searched once per indicator, so the time does not grow with the list.

UTF-16LE text is read the same way after the buffer is cut into its two byte streams (even and
odd offsets): a character counts only where its other byte is zero, so Latin-1 text written as
UTF-16LE is found at either alignment.

Rules (the design's):
- exact host: the whole token equals the value. A dotted run of labels is a token; leading and
  trailing dots (sentence ends, ellipses) are not part of it.
- subdomain of the indicator: a parent of the token equals the value.
- the value inside a longer word is not a hit: "notexample.org" and "example.org.uk" do not
  match "example.org".
- IPv4: a token of exactly four decimal numbers from 0 to 255, compared as numbers. A longer
  dotted run of digits is not an address and is not compared.
- A label that starts or ends with a hyphen, or holds a marker byte, makes the token invalid and
  it is dropped. Names are compared as written; no punycode conversion.
- Bytes of 0x80 or above at the start of a token are a boundary, not part of it, when they do not
  end a whole UTF-8 character: a tagged heap pointer's top byte (0xb4 on Android) stored just
  before a string does not hide the name (Pixel 6a ground truth). Bytes that end a
  UTF-8 letter stay part of the word, and a high byte after a letter or digit is still a marker.
- Two dots in a row end a token; each side is its own token.
"""

from __future__ import annotations

from dataclasses import dataclass, field

HIT_TEXT_NOTE = ("Bytes with this value were in memory this process maps at the capture. That does not show who "
                 "wrote them, when, or that the name was ever contacted.")

TEXT_KINDS = ("domain-name:value", "ipv4-addr:value")
ENCODINGS = ("single-byte", "UTF-16LE")

BASIS_EXACT = "exact host"
BASIS_SUBDOMAIN = "subdomain of the indicator"
BASIS_IPV4 = "IPv4 address"

LIMITS = (
    "Only the writable regions of each process were read; a value held only in a read-only file mapping "
    "(an app's code or resources) is not found unless the app copied it into its own memory.",
    "zram is not decompressed: a page swapped to zram is a gap for this check, so text held only there is not "
    "found.",
    "A page that is not present, or that the image does not hold, is a gap. Nothing is joined across a gap, and "
    "a name split by a gap is not found.",
    "Kernel threads have no memory of their own and are not searched.",
    "Whole tokens only: a value inside a longer word is not a hit, and a name written in another form "
    "(punycode, escaped, split by other characters, compressed or encrypted) is not found.",
    "Only single-byte text (ASCII and UTF-8) and UTF-16LE text were searched.",
    "A page that several processes map is reported under each of them: the process is who maps the page, "
    "not who wrote to it.",
)

NOT_CHECKED_HERE = "matched against the kernel's records by ram-map --indicators, not by this command"
NOT_CHECKED_REASONS = {
    "app:id": NOT_CHECKED_HERE,
    "process:name": NOT_CHECKED_HERE,
    "file:path": NOT_CHECKED_HERE,
    "file:name": NOT_CHECKED_HERE,
    "url:value": "text kinds beyond domains and addresses are not built",
    "email-addr:value": "text kinds beyond domains and addresses are not built",
    "android-property:name": "the property area is a read-only mapping the tool does not read",
    "configuration-profile:id": "an iOS record; not applicable to Android",
    "file:hashes.md5": "the tool computes no MD5 of files",
    "file:hashes.sha1": "the tool computes no SHA-1 of files",
    "file:hashes.sha256": "matched only against files pulled from phone storage; nothing is hashed from RAM",
    "app:cert.md5": "an app's signing certificate is not decoded from RAM",
    "app:cert.sha1": "an app's signing certificate is not decoded from RAM",
    "app:cert.sha256": "an app's signing certificate is not decoded from RAM",
}
NOT_CHECKED_DEFAULT = "this kind is not matched"

NO_HIT_TEMPLATE = ("No indicator from this file matched what the tool could read. That is not a clean result: "
                   "{gaps} page(s) were gaps (not present or not in the image), zram is not decompressed, "
                   "{n} kinds were not checked, only writable regions were read, and a list only knows what its "
                   "authors published.")

_TOKEN_BYTES = (b"abcdefghijklmnopqrstuvwxyz0123456789-.")
_MARK = ord("_")


def _table() -> bytes:
    table = bytearray(b" " * 256)
    for byte in _TOKEN_BYTES:
        table[byte] = byte
    for byte in range(ord("A"), ord("Z") + 1):
        table[byte] = byte + 32
    table[_MARK] = _MARK
    for byte in range(0x80, 0x100):
        table[byte] = _MARK
    return bytes(table)


_TRANSLATE = _table()
# For the high byte of a UTF-16LE character: 0xFF where it is zero, else 0.
_HIGH_ZERO = bytes([0xFF]) + bytes(255)


@dataclass(frozen=True)
class TextHit:
    """One indicator found at one place in one buffer. ``offset`` is the byte offset of the token's first byte."""
    kind: str
    value: str
    basis: str
    encoding: str
    offset: int
    token: str
    indicator_file: str
    indicator_file_sha256: str
    collections: tuple
    listed: str


@dataclass
class TextIndex:
    """The indicator values the text matcher looks up. Built once per run."""
    domains: dict = field(default_factory=dict)   # lower-case value -> [(Indicator, IndicatorFile)]
    addresses: dict = field(default_factory=dict)  # "a.b.c.d" in plain numbers -> [(Indicator, IndicatorFile)]
    counts: dict = field(default_factory=dict)     # kind -> indicators of that kind in all files

    def __bool__(self) -> bool:
        return bool(self.domains or self.addresses)


def canonical_ipv4(text: str) -> str:
    """The address as four plain numbers, or an empty string when it is not four numbers from 0 to 255."""
    parts = text.split(".")
    if len(parts) != 4:
        return ""
    numbers = []
    for part in parts:
        if not (part.isascii() and part.isdigit()) or len(part) > 3 or int(part) > 255:
            return ""
        numbers.append(str(int(part)))
    return ".".join(numbers)


def build_index(indicator_files) -> TextIndex:
    """The lookup sets from parsed indicator files, with every kind counted."""
    index = TextIndex()
    for ifile in indicator_files:
        for ind in ifile.indicators:
            index.counts[ind.kind] = index.counts.get(ind.kind, 0) + 1
            if ind.kind == "domain-name:value":
                index.domains.setdefault(ind.value.lower().rstrip("."), []).append((ind, ifile))
            elif ind.kind == "ipv4-addr:value":
                key = canonical_ipv4(ind.value)
                if key:
                    index.addresses.setdefault(key, []).append((ind, ifile))
    return index


def kind_states(index: TextIndex) -> list:
    """Each kind in the files, checked or not checked here with the reason, and its indicator count."""
    states = []
    for kind in sorted(index.counts):
        if kind in TEXT_KINDS:
            states.append({"kind": kind, "state": "checked", "reason": "", "indicators": index.counts[kind]})
        else:
            states.append({"kind": kind, "state": "not checked",
                           "reason": NOT_CHECKED_REASONS.get(kind, NOT_CHECKED_DEFAULT),
                           "indicators": index.counts[kind]})
    return states


def _listed(ind, ifile) -> str:
    if ind.collections:
        return "listed in %s under %s" % (ifile.file_name, "; ".join(ind.collections))
    return "listed in %s (no collection named)" % ifile.file_name


def _hit(item, basis, encoding, offset, token) -> TextHit:
    ind, ifile = item
    return TextHit(kind=ind.kind, value=ind.value, basis=basis, encoding=encoding, offset=offset, token=token,
                   indicator_file=ifile.file_name, indicator_file_sha256=ifile.sha256,
                   collections=tuple(ind.collections), listed=_listed(ind, ifile))


def _runs(raw: bytes):
    """Yield (start, labels) for each run of labels joined by single dots inside one raw token.

    Leading and trailing dots are not part of a run and two dots in a row end it. A run with an
    invalid label (empty after a hyphen trim, a hyphen at either end, or a marker byte) is dropped."""
    labels = raw.split(b".")
    position = 0
    run, run_start, bad = [], 0, False
    for label in labels + [b""]:
        if label:
            if not run:
                run_start = position
            run.append(label)
            if label[:1] == b"-" or label[-1:] == b"-" or _MARK in label:
                bad = True
        else:
            if run and not bad:
                yield run_start, run
            run, bad = [], False
        position += len(label) + 1


def _check_run(index: TextIndex, labels: list, encoding: str, offset: int, hits: list) -> None:
    if len(labels) < 2:
        return
    text = [label.decode("ascii") for label in labels]
    if all(label.isdigit() for label in text):
        if len(text) == 4 and index.addresses:
            key = canonical_ipv4(".".join(text))
            for item in index.addresses.get(key, ()) if key else ():
                hits.append(_hit(item, BASIS_IPV4, encoding, offset, ".".join(text)))
        return
    if not index.domains:
        return
    token = ".".join(text)
    for item in index.domains.get(token, ()):
        hits.append(_hit(item, BASIS_EXACT, encoding, offset, token))
    for first in range(1, len(text) - 1):
        parent = ".".join(text[first:])
        for item in index.domains.get(parent, ()):
            hits.append(_hit(item, BASIS_SUBDOMAIN, encoding, offset, token))


def _ends_utf8_character(head: bytes) -> bool:
    """True when the bytes end with a whole UTF-8 character of two to four bytes."""
    for width in (2, 3, 4):
        if len(head) >= width:
            try:
                head[-width:].decode("utf-8")
                return True
            except UnicodeDecodeError:
                pass
    return False


def _high_lead(raw: bytes, data: bytes, at: int) -> int:
    """How many bytes at the start of a raw token are a boundary rather than part of it: the run of bytes of 0x80
    or above it starts with, when that run does not end with a whole UTF-8 character (a pointer's tag byte just
    before a string, say). A run that ends a UTF-8 letter stays part of the word, so "cafe" with an accent
    written before a name is still one word and not a hit."""
    count = 0
    while count < len(raw) and data[at + count] >= 0x80:
        count += 1
    if not count or count == len(raw) or _ends_utf8_character(data[at:at + count]):
        return 0
    return count


def _scan_stream(stream: bytes, index: TextIndex, encoding: str, base: int, step: int, hits: list,
                 data: bytes | None = None) -> None:
    """Look through one translated byte stream. Stream position p is buffer offset base + step * p. ``data`` is
    the untranslated buffer of a single-byte stream, used to tell a stray high byte from a UTF-8 letter."""
    cursor = 0
    for raw in stream.split():
        if b"." not in raw:
            continue
        at = stream.find(raw, cursor)
        cursor = at + len(raw)
        lead = _high_lead(raw, data, at) if data is not None else 0
        raw, at = raw[lead:], at + lead
        for run_start, labels in _runs(raw):
            _check_run(index, labels, encoding, base + step * (at + run_start), hits)


def _utf16_stream(data: bytes, parity: int) -> bytes:
    """The token stream of UTF-16LE text starting at byte ``parity``: a character whose high byte is not
    zero is a space, so the stream reads as the single-byte text of the characters that are Latin-1."""
    low = data[parity::2].translate(_TRANSLATE)
    high = data[parity + 1::2]
    if len(high) < len(low):
        low = low[:len(high)]
    if not high:
        return b""
    keep = high.translate(_HIGH_ZERO)
    width = len(low)
    as_low = int.from_bytes(low, "little")
    as_keep = int.from_bytes(keep, "little")
    spaces = int.from_bytes(b" " * width, "little")
    out = (as_low & as_keep) | (spaces ^ (spaces & as_keep))
    return out.to_bytes(width, "little")


def scan(data: bytes, index: TextIndex, utf16: bool = True) -> list:
    """Every text hit in one buffer, sorted by offset, encoding, kind and value."""
    hits: list = []
    if not index or not data:
        return hits
    _scan_stream(data.translate(_TRANSLATE), index, ENCODINGS[0], 0, 1, hits, data)
    if utf16:
        for parity in (0, 1):
            _scan_stream(_utf16_stream(data, parity), index, ENCODINGS[1], parity, 2, hits)
    hits.sort(key=lambda h: (h.offset, h.encoding, h.kind, h.value, h.basis, h.indicator_file))
    return hits
