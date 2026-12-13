"""Messaging app candidates in a memory image.

This module reports markers that name a messaging app, as candidates only:
nothing here proves a message was sent, received or read, or by whom, or
when. The five apps asked for are covered: WhatsApp, WeChat, Facebook
Messenger, Telegram and Snapchat.

Markers looked for (8-bit and UTF-16LE text), from what each app is known to
write into memory and onto storage:

- WhatsApp: an address of a chat partner (digits followed by the WhatsApp
  domain), a group address (two digit runs joined by a hyphen and the group
  domain), and the names of its database files;
- Telegram: the app's package name, ``t.me`` share addresses and the name of
  its message cache database;
- WeChat: ``wxid_`` user identifiers, the names of its encrypted databases
  and their folder;
- Facebook Messenger: the app's package name and its threads database;
- Snapchat: the app's package name and its web addresses.

The apps' messages themselves live in their databases, which the ``appdb``
step reads row by row; that step cannot name the app, and a marker near a
row is not proof the row belongs to that app. Markers can be cached or long
stale, and each app version can change them.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Iterator

from .lime import MemoryImage

FORMS = ("text", "text-utf16le")

KINDS = ("whatsapp", "telegram", "wechat", "messenger", "snapchat")

LABEL_FOR_KIND = {
    "whatsapp": "WhatsApp marker",
    "telegram": "Telegram marker",
    "wechat": "WeChat marker",
    "messenger": "Facebook Messenger marker",
    "snapchat": "Snapchat marker",
}

WA_AT = b"@"          # kept apart so no full address is written in this file
WA_DOMAIN = b"s\\.whatsapp\\.net"
WA_GROUP_DOMAIN = b"g\\.us"
# Each marker must start a word, so "about.me/john" is not a Telegram link and "kiwa.db" is not WhatsApp's.
START = rb"(?<![A-Za-z0-9_])"
PATTERNS = [
    (re.compile(START + rb"[0-9]{6,15}" + WA_AT + WA_DOMAIN), "whatsapp"),
    (re.compile(START + rb"[0-9]{6,15}-[0-9]{6,15}" + WA_AT + WA_GROUP_DOMAIN), "whatsapp"),
    (re.compile(START + rb"(?:msgstore|wa)\.db\b"), "whatsapp"),
    (re.compile(START + rb"org\.telegram\.messenger\b"), "telegram"),
    (re.compile(START + rb"t\.me/[A-Za-z0-9_]{2,40}"), "telegram"),
    (re.compile(START + rb"cache4\.db\b"), "telegram"),
    (re.compile(START + rb"wxid_[A-Za-z0-9_-]{4,30}"), "wechat"),
    (re.compile(START + rb"EnMicroMsg\.db\b"), "wechat"),
    (re.compile(START + rb"MicroMsg/[A-Za-z0-9_.-]{1,30}\.db\b"), "wechat"),
    (re.compile(START + rb"com\.facebook\.orca\b"), "messenger"),
    (re.compile(START + rb"threads_db2\b"), "messenger"),
    (re.compile(START + rb"com\.snapchat\.android\b"), "snapchat"),
    (re.compile(START + rb"snapchat\.com/[A-Za-z0-9_.-]{1,40}"), "snapchat"),
]

MAX_TEXT = 200
CSV_FIELDS = ["address_hex", "file_offset", "range_index", "form", "kind", "value", "length", "matched"]

LIMITATIONS = [
    "A marker shows the app was in memory, not that a message was sent, received or read, or by whom, or when.",
    "Markers are addresses, identifiers, file names and package names. They can be cached, backed up or long stale, and a marker from a deleted account or app can remain in memory.",
    "The apps' messages live in their databases, which the app database step reads row by row. That step cannot name the app, and a marker near a row is not proof the row belongs to that app.",
    "WhatsApp's and WeChat's database files are encrypted on storage; the markers here do not read those files, and nothing here proves an encrypted database was decrypted.",
    "Each app version can change its markers, so a result applies only to the version tested.",
    "The same marker usually appears many times, in different buffers and processes. Counts are occurrences, not messages.",
    "Candidates are not attributed to a process by this command. The run report adds the page owner from the RAM map where one exists, and that attribution has not been validated.",
    "A marker must start a word, so about.me/ is not a Telegram link and kiwa.db is not WhatsApp's. A real marker straight after a letter, digit or underscore byte (for example a length byte) is missed.",
]


@dataclass
class MessagingCandidate:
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


def _acceptable(value: str) -> bool:
    if not value:
        return False
    printable = sum(1 for ch in value if ch.isprintable() and ch != "\ufffd")
    return printable >= len(value) * 0.8


def _scan_text(chunk, data: bytes) -> Iterator[MessagingCandidate]:
    for pattern, kind in PATTERNS:
        for match in pattern.finditer(data):
            start = match.start()
            if chunk.owns(start) is False:
                continue
            raw = match.group(0)
            value = raw.decode("utf-8", errors="replace")
            if _acceptable(value) is False:
                continue
            yield _candidate(chunk, start, "text", kind, value, len(raw))


def _candidate(chunk, start: int, form: str, kind: str, value: str, length: int) -> MessagingCandidate:
    address = chunk.address + start
    return MessagingCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, form,
                              kind, value, length, escape(value[:MAX_TEXT]))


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
    b"(" + b"|".join(re.escape(_interleaved(w)) for w in ("whatsapp", "telegram", "wxid_", "orca", "snapchat", "msgstore", "t.me/")) + b")"
)


def _utf16_back(data: bytes, anchor_start: int, chars: int) -> bytes:
    """The ASCII UTF-16 text immediately before an anchor, backwards."""
    out = bytearray()
    pos = anchor_start - 2
    while pos >= 0 and anchor_start - pos <= 2 * chars and data[pos + 1] == 0:
        out.insert(0, data[pos])
        pos -= 2
    return bytes(out)


def _scan_utf16(chunk, data: bytes) -> Iterator[MessagingCandidate]:
    for anchor in _UTF16_ANCHORS.finditer(data):
        if chunk.owns(anchor.start()) is False:
            continue
        # the window reaches a little before the anchor, so a marker that begins
        # before its anchor word (digits before a domain, for example) is seen
        back = _utf16_back(data, anchor.start(), 64)
        window = back + _utf16_window(data, anchor.start(), 4 * MAX_TEXT)
        for pattern, kind in PATTERNS:
            match = pattern.search(window)
            if match is None or kind is None:
                continue
            start = anchor.start() - 2 * (len(back) - match.start())
            if chunk.owns(start) is False:
                continue
            raw = match.group(0)
            value = raw.decode("utf-8", errors="replace")
            if _acceptable(value) is False:
                continue
            yield _candidate(chunk, start, "text-utf16le", kind, value, 2 * len(raw))
            break


def find_messaging(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = 16 * 1024 * 1024,
    overlap: int = 64 * 1024,
    progress=None,
) -> Iterator[MessagingCandidate]:
    """Yield each messaging marker once, in image order per form within each chunk."""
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
