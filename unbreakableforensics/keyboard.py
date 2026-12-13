"""Keyboard and login candidates in a memory image.

The keyboard on the user's Pixel is Gboard (``com.google.android.inputmethod.latin``).
This module reports what the keyboard and the login screens of apps and browsers
leave behind, as candidates only: nothing here proves what was typed, when, or that
a login worked. Each candidate names the layout it came from, and the run report adds
its page owner where the run has a RAM map.

Keyboard layouts looked for (8-bit and UTF-16LE text):

- the word being typed (``typedWord=example``), with a separator after it;
- the last word before the cursor (``lastWord=example``);
- words the keyboard suggested (``suggestions=first,second,third``);
- the clipboard's text (``clipLabel=`` / ``clipData=``), in full: it may run over
  several lines and up to CLIP_MAX (4,096) bytes, and a longer clip is cut there;
- the clipboard's text as Android itself writes a clip in full, ``{T:text}`` inside a
  ``ClipData { ... }`` record (the unredacted form of ``ClipData.Item.toShortString``
  in AOSP, frameworks/base/core/java/android/content/ClipData.java), also up to
  CLIP_MAX bytes and over several lines. Android's default ``toString`` writes
  only ``T(length)``, which holds no text and is not reported;
- words the keyboard learned (``dictionaryWord=example``);
- key-press records (``key=event``, ``eventKey``) with a single letter or digit.

Login layouts looked for (8-bit and UTF-16LE text):

- a password field being filled (``password=``, ``pwd=``, ``pass=``) with at least
  4 printable characters and no placeholders such as ``%s`` or ``?``;
- a user name or email address field (``user=``, ``username=``, ``login=``, ``email=``)
  with at least 4 printable characters and no placeholders;
- the phone's screen-lock PIN (``pin=``, ``passcode=``, ``lockscreenPIN=``) with 4 to 8
  digits;
- a token or session (``token=``, ``session=``) with at least 8 characters, mostly
  letters and digits.

Values that look like code, placeholders or binary noise are rejected: a lone ``?``,
``%s`` or a ``key =`` line from a source file is not a login, and a handful of
stray bytes is not a password. This can also reject a real value that happens to
match, so nothing found is ever treated as confirmed.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Iterator

from .lime import MemoryImage

FORMS = ("text", "text-utf16le")

KINDS = (
    "typed-word",
    "last-word",
    "suggestion",
    "clipboard",
    "learned-word",
    "key-event",
    "password",
    "username",
    "pin",
    "token",
)

KNOWN_LABELS = {
    "typedWord": "typed-word",
    "lastWord": "last-word",
    "suggestions": "suggestion",
    "clipLabel": "clipboard",
    "clipData": "clipboard",
    "dictionaryWord": "learned-word",
    "user": "username",
    "username": "username",
    "login": "username",
    "email": "username",
    "password": "password",
    "pwd": "password",
    "pass": "password",
    "pin": "pin",
    "passcode": "pin",
    "lockscreenPIN": "pin",
    "token": "token",
    "session": "token",
}

LABEL_FOR_KIND = {
    "typed-word": "typed word",
    "last-word": "last word before the cursor",
    "suggestion": "suggested words",
    "clipboard": "clipboard text",
    "learned-word": "word the keyboard learned",
    "key-event": "key press",
    "password": "password field",
    "username": "user name or email field",
    "pin": "screen-lock PIN",
    "token": "token or session",
}

# A label, then ":" or "=", then a quoted or tagged value.
_LABELS8 = b"typedWord|lastWord|suggestions|dictionaryWord|user|username|login|email|password|pwd|pass|pin|passcode|lockscreenPIN|token|session"
# The label must start a word, so "bypass=" is not a password and "spin=" is not a PIN.
_LAYOUT = re.compile(
    rb"(?<![A-Za-z0-9_])(?P<label>" + _LABELS8 + rb")\s*[:=]\s*"
    rb'(?:"(?P<quoted>[^"\x00\x01\x02\x03\x04\x05\x06\x07\x08\t\n\x0b\x0c\r\x0e\x0f]{1,200})"'
    rb"|<(?P<tagged>[^<>\x00]{1,200})>)"
)


# Clipboard text is kept whole: up to CLIP_MAX bytes (4,096 characters of plain text), and line breaks and tabs
# are allowed. Other control characters and NUL still end it, because they are not text. A longer clip is kept as
# its first CLIP_MAX bytes.
CLIP_MAX = 4096
_CLIP_TEXT = rb"[^\x00-\x08\x0b\x0c\x0e-\x1f\x7f"
_CLIP_LAYOUT = re.compile(
    rb"(?<![A-Za-z0-9_])(?P<label>clipLabel|clipData)\s*[:=]\s*"
    rb'(?:"(?:(?P<quoted>' + _CLIP_TEXT + rb'"]{1,4095})"|(?P<long>' + _CLIP_TEXT + rb'"]{4096}))'
    rb"|<(?P<tagged>" + _CLIP_TEXT + rb"<>]{1,4096})>)"
)
# Android's own text form of a clip with its content shown (redactContent false): ClipData { <types> ["label"]
# ... {T:<text>} }. Only the first text item of the record is read. A clip with no end within CLIP_MAX bytes is
# kept as its first CLIP_MAX bytes (the group "long"), so a long clip is cut, not lost. Source:
# https://android.googlesource.com/platform/frameworks/base/+/refs/heads/main/core/java/android/content/ClipData.java
_AOSP_CLIP = re.compile(
    rb"(?P<label>ClipData) \{ [^{}\x00]{0,512}?\{T:"
    rb"(?:(?P<quoted>" + _CLIP_TEXT + rb"]{1,4096}?)\}(?= \{| \})|(?P<long>" + _CLIP_TEXT + rb"]{4096}))"
)
CLIP_WINDOW = CLIP_MAX + 600   # UTF-16LE characters read after a clipboard anchor


KEY_EVENT = re.compile(rb'(?P<prefix>key\s*=\s*event|eventKey)\s*[=:]\s*(?P<char>[A-Za-z0-9])(?:[^A-Za-z0-9]|\Z)')

PLACEHOLDER = re.compile(r"^(?:[%?*]{1,3}|\{[^}]{0,3}\}|-\{.*\}-|=\s*|\?)$")

MAX_TEXT = 256
CSV_FIELDS = ["address_hex", "file_offset", "range_index", "form", "kind", "label", "value", "length", "matched"]

LIMITATIONS = [
    "A candidate is text in a known layout. It does not prove what was typed, when, or that a login or screen lock was ever used.",
    "Only the layouts listed in the module description are recognised. Other keyboards, other Android versions, vendor changes and app updates may store text in ways that are missed.",
    "Passwords, PINs and tokens are candidates, not confirmed values. The keyboard and apps may write masked or placeholder text in these layouts, and values that look like code or placeholders are rejected, which can also reject a real value.",
    "Passwords, keys and clipboard text are shown in full in the run report, which is the one full report and stays on the examiner's PC. On an emulator capture every clipboard result is hidden.",
    "Clipboard text is read up to 4,096 bytes (4,096 characters of plain text) and may run over several lines; a longer clip is cut at 4,096 bytes, and a clip with a NUL or another control character other than a line break or tab ends there. In Android's own ClipData text only the first text item ({T:...}) of a record is read, and only where Android wrote the text in full.",
    "Bare text with none of these layouts around it is not reported, because nothing shows that the keyboard or a login screen wrote it.",
    "The same word, password or PIN usually appears many times, in different buffers and processes. Counts are occurrences in the image, not uses.",
    "Candidates are not attributed to a process by this command. The run report adds the page owner from the RAM map where one exists, and that attribution has not been validated.",
    "Login fields are reported wherever they appear, so a password match may come from a web page, an app or the system itself. The kind does not say which.",
    "A label must start a word, so bypass= or spin= is not a login. A real label straight after a letter, digit or underscore byte (for example a length byte) is missed.",
]


@dataclass
class KeyboardCandidate:
    address: int
    file_offset: int
    range_index: int
    form: str
    kind: str
    label: str = ""
    value: str = ""
    length: int = 0
    matched: str = ""

    def row(self) -> dict:
        row = asdict(self)
        return {"address_hex": f"{self.address:#x}", **{key: row[key] for key in CSV_FIELDS if key != "address_hex"}}


def _clean(raw: bytes) -> str:
    """A value in text form, already known to be quoted or tagged."""
    text = raw.decode("utf-8", errors="replace")
    if len(text) >= 2 and text.startswith("<") and text.endswith(">"):
        text = text[1:-1]
    return text.strip()


def _acceptable(kind: str, value: str) -> bool:
    """Reject values that are clearly code, placeholders or noise."""
    if not value or PLACEHOLDER.match(value):
        return False
    if value.startswith("%") or value.startswith("{0}") or value.count("%") > 1:
        return False
    printable = sum(1 for ch in value if ch.isprintable() or (kind == "clipboard" and ch in "\n\r\t"))
    if printable < len(value) * 0.8:
        return False
    if kind in ("password", "username"):
        return len(value) >= 4
    if kind == "pin":
        return 4 <= len(value) <= 8 and value.isdigit()
    if kind == "token":
        alnum = sum(1 for ch in value if ch.isalnum())
        return len(value) >= 8 and alnum >= len(value) * 0.8
    return len(value) >= 2


def _text_candidate(match: re.Match) -> dict | None:
    label = match.group("label").decode("ascii")
    kind = "clipboard" if label == "ClipData" else KNOWN_LABELS.get(label)
    if kind is None:
        return None
    groups = match.groupdict()
    raw = next((groups[name] for name in ("quoted", "tagged", "long") if groups.get(name) is not None), None)
    if raw is None:
        return None
    value = _clean(raw)
    if _acceptable(kind, value) is False:
        return None
    return {"label": label, "kind": kind, "value": value, "length": len(raw)}


def _layouts(data: bytes) -> Iterator[re.Match]:
    yield from _LAYOUT.finditer(data)
    yield from _CLIP_LAYOUT.finditer(data)
    yield from _AOSP_CLIP.finditer(data)


def _scan(chunk, data: bytes) -> Iterator[KeyboardCandidate]:
    for match in _layouts(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        fields = _text_candidate(match)
        if fields is None:
            continue
        address = chunk.address + start
        yield KeyboardCandidate(
            address,
            chunk.mem_range.to_offset(address),
            chunk.mem_range.index,
            "text",
            matched=match.group(0)[:MAX_TEXT].decode("utf-8", errors="replace"),
            **fields,
        )
    for match in KEY_EVENT.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        address = chunk.address + start
        yield KeyboardCandidate(
            address,
            chunk.mem_range.to_offset(address),
            chunk.mem_range.index,
            "text",
            "key-event",
            match.group("prefix").decode("ascii", errors="replace"),
            match.group("char").decode("ascii"),
            len(match.group(0)),
            match.group(0)[:MAX_TEXT].decode("utf-8", errors="replace"),
        )


def _utf16_window(data: bytes, start: int, chars: int) -> bytes:
    """UTF-16LE text from ``start`` as 8-bit text."""
    out = bytearray()
    end = min(len(data) - 1, start + 2 * chars)
    for pos in range(start, end, 2):
        if data[pos + 1] != 0:
            break
        out.append(data[pos])
    return bytes(out)


_LABELS = "typedWord|lastWord|suggestions|clipLabel|clipData|dictionaryWord|user|username|login|email|password|pwd|pass|pin|passcode|lockscreenPIN|token|session".split("|")
_UTF16_LABELS = b"|".join(b"".join(bytes([c]) + b"\x00" for c in lab.encode()) for lab in _LABELS)
_UTF16_LAYOUT = re.compile(rb"(?<![A-Za-z0-9_]\x00)(?P<label>" + _UTF16_LABELS + rb")\x00?[:=]\x00\x22"
                           rb"|(?P<aosp>C\x00l\x00i\x00p\x00D\x00a\x00t\x00a\x00 \x00\{\x00 \x00)")
_CLIP_ANCHORS = ("clipLabel", "clipData")


def _scan_utf16(chunk, data: bytes) -> Iterator[KeyboardCandidate]:
    for anchor in _UTF16_LAYOUT.finditer(data):
        start = anchor.start()
        if chunk.owns(start) is False:
            continue
        label = (anchor.group("label") or b"")[::2].decode("ascii", errors="replace")
        if anchor.group("aosp"):
            match = _AOSP_CLIP.match(_utf16_window(data, start, CLIP_WINDOW))
        elif label in _CLIP_ANCHORS:
            match = _CLIP_LAYOUT.match(_utf16_window(data, start, CLIP_WINDOW))
        else:
            match = _LAYOUT.match(_utf16_window(data, start, MAX_TEXT))
        if match is None:
            continue
        fields = _text_candidate(match)
        if fields is None:
            continue
        address = chunk.address + start
        yield KeyboardCandidate(
            address,
            chunk.mem_range.to_offset(address),
            chunk.mem_range.index,
            "text-utf16le",
            matched=match.group(0)[:MAX_TEXT].decode("utf-8", errors="replace"),
            **fields,
        )


def find_keyboard(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = 16 * 1024 * 1024,
    overlap: int = 64 * 1024,
    progress=None,
) -> Iterator[KeyboardCandidate]:
    """Yield each keyboard and login candidate once, in image order per form within each chunk."""
    unknown = [f for f in forms if f not in FORMS]
    if unknown:
        raise ValueError(f"unknown form(s) {unknown}; choose from {FORMS}")
    total, done = image.total_bytes, 0
    for chunk in image.iter_chunks(chunk_size, overlap):
        data = chunk.data
        if "text" in forms:
            yield from _scan(chunk, data)
        if "text-utf16le" in forms:
            yield from _scan_utf16(chunk, data)
        done += chunk.own_end - chunk.own_start
        if progress:
            progress(done, total)
