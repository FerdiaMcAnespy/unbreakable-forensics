"""Email candidates in a memory image.

This module reports text that looks like email, as candidates only: nothing
here proves an email was sent, received or read, or by whom, or when, or that
an address belongs to the phone's user.

Four kinds are looked for, in 8-bit and UTF-16LE text:

- ``email-address``: text shaped like an email address (a local part, the at
  sign and a domain with a dot). Addresses whose last label is a file
  extension (an image or code file name with an at sign, for example),
  Android system module names and the WhatsApp and similar chat-address
  domains are left out, because those are not email;
- ``page-title``: the same shape of address inside a web page or account
  title, such as ``ADDRESS - Google Search``, ``Inbox (3) - ADDRESS - Gmail``
  or ``Choose an account - ADDRESS``, and a line ``Subject: TEXT - Google
  Search`` (a search page title, not a header). A title shows which account a page was
  for, not that an email exists, so it is kept apart from ``email-address``;
- ``mail-header``: a line that begins ``From:``, ``To:``, ``Cc:`` or
  ``Subject:`` straight after a line break, as an email header does. The
  address lines must hold an at sign, and phone-call (SIP) headers, which
  look the same, are left out;
- ``mail-app``: the package name of a common Android email app (Gmail,
  Outlook, Proton Mail, Yahoo Mail and Samsung Email).

An address seen in memory may come from a web page, a contact list, an
account setting, an advert or an app's own code, not from an email.
"""

from __future__ import annotations

import re
from typing import Iterator

from .lime import MemoryImage
from .messaging import MessagingCandidate as MailCandidate
from .messaging import _acceptable, _candidate, _interleaved, _utf16_back, _utf16_window

FORMS = ("text", "text-utf16le")

KINDS = ("email-address", "page-title", "mail-header", "mail-app")

LABEL_FOR_KIND = {
    "email-address": "Email address",
    "page-title": "Address in a web page or account title (not an email)",
    "mail-header": "Email header line",
    "mail-app": "Email app marker",
}

AT = b"@"  # kept apart so no full address is written in this file

LOCAL = rb"[A-Za-z0-9._%+-]"
DOMAIN = rb"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,12}"
ADDRESS = re.compile(LOCAL + rb"{1,64}" + AT + DOMAIN)
# a cheap anchor: the at sign and the first domain label, then a dot
ANCHOR = re.compile(AT + rb"[A-Za-z0-9-]{1,63}\.")

NOT_EMAIL_ENDINGS = frozenset({
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "svg", "ico", "so", "xml", "js", "css", "html", "htm",
    "json", "txt", "apk", "dex", "kt", "java", "class", "jar", "odex", "vdex", "oat", "art", "db", "log",
    "gz", "zip", "dat", "bin", "pb", "proto", "mp3", "mp4", "ttf", "otf",
    "apex", "capex", "droidguard",  # Android system module and component names, seen on the emulator
})
NOT_EMAIL_DOMAINS = frozenset({"s.whatsapp.net", "g.us", "c.us", "broadcast", "lid"})

# an address in a page or account title: a title ending after it, or a title lead-in before it
TITLE_AFTER = re.compile(rb" - (?:Google Search|Google Accounts?|Gmail)(?![A-Za-z])")
TITLE_BEFORE = re.compile(rb"(?:Choose an account|Sign in|Inbox \(\d{1,6}\)|Sent Mail|Drafts|Starred) - \Z")

MAX_LOCAL = 64

# a Subject line that is really a page title: the title text, then the title ending
SUBJECT_TITLE = re.compile(rb"Subject: [\x20-\x7e]+? - (?:Google Search|Google Accounts?|Gmail)\Z")

HEADER = re.compile(rb"\n((?:From|To|Cc|Subject): [\x20-\x7e]{1,200})")

APP_PACKAGES = (
    b"com.google.android.gm",
    b"com.microsoft.office.outlook",
    b"ch.protonmail.android",
    b"com.yahoo.mobile.client.android.mail",
    b"com.samsung.android.email.provider",
)
APP = re.compile(rb"(?:" + b"|".join(re.escape(p) for p in APP_PACKAGES) + rb")(?=[^A-Za-z0-9_]|\Z)")

MAX_TEXT = 200
CSV_FIELDS = ["address_hex", "file_offset", "range_index", "form", "kind", "value", "length", "matched"]

LIMITATIONS = [
    "An email address in memory shows only that the text was in memory, not that an email was sent, received or read, or by whom, or when.",
    "Addresses also come from web pages, contact lists, account settings, adverts and app code, and an address is not proof it belongs to the phone's user.",
    "A header line (From, To, Cc or Subject after a line break) can belong to an email, a draft, a notification or other text laid out the same way.",
    "An email app's package name shows the app was referred to in memory, not that it was used.",
    "An address inside a page or account title (\"ADDRESS - Google Search\", \"Inbox (3) - ADDRESS - Gmail\", \"Choose an account - ADDRESS\") is reported as a page title, not as an email address, but only for the title shapes listed in the module description. The same address in another title is still reported as an email address.",
    "Text shaped like an address is left out as not a plausible address when its local part is longer than 64 octets (RFC 5321 section 4.5.3.1.1). Text glued on from neighbouring memory within that limit cannot be told from a real address and is still reported.",
    "Addresses ending in a file extension, Android system module names, chat-address domains and phone-call (SIP) header lines are left out on purpose, so a real email of that shape would be missed.",
    "The same value usually appears many times, in different buffers and processes. Counts are occurrences, not emails.",
    "Candidates are not attributed to a process by this command. The run report adds the page owner from the RAM map where one exists, and that attribution has not been validated.",
]

_LOCAL_CHARS = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-")


def is_email(value: str) -> bool:
    """True for an address shape that is kept (not a file name or chat address)."""
    if AT.decode() not in value:
        return False
    local, _, domain = value.rpartition(AT.decode())
    domain = domain.lower()
    if not local or local.startswith(".") or local.endswith(".") or ".." in local:
        return False
    if not is_plausible_local(local):
        return False
    if domain in NOT_EMAIL_DOMAINS or domain.rsplit(".", 1)[-1] in NOT_EMAIL_ENDINGS:
        return False
    return not any(part.startswith("-") or part.endswith("-") for part in domain.split("."))


def is_plausible_local(local: str) -> bool:
    """False for a local part that is not a plausible address.

    RFC 5321 section 4.5.3.1.1 (https://www.rfc-editor.org/rfc/rfc5321#section-4.5.3.1.1) gives 64
    octets as the longest local part. A rejection means "not a plausible address", not that the
    text was made up. Text glued on from neighbouring memory within that limit cannot be told from a
    real local part, so it is kept: leaving out real addresses would be worse.
    """
    return len(local) <= MAX_LOCAL


def _not_mail_header(raw: bytes) -> bool:
    """True for an address line with no address, or a phone-call (SIP) header."""
    if raw[:3] in (b"Fro", b"To:", b"Cc:"):
        return AT not in raw or b"sip:" in raw.lower()
    return False


def _header_kind(raw: bytes) -> str:
    """``page-title`` for ``Subject: TEXT - Google Search`` (a web page title), else ``mail-header``."""
    return "page-title" if SUBJECT_TITLE.match(raw) else "mail-header"


def _address_at(data: bytes, at: int) -> tuple[int, bytes] | None:
    """The address around the at sign at ``at``, as (start, bytes), or None."""
    start = at
    while start > 0 and at - start < 64 and data[start - 1] in _LOCAL_CHARS:
        start -= 1
    if start == at:
        return None
    if start > 0 and data[start - 1] in _LOCAL_CHARS:
        return None  # the run of local-part characters is longer than 64, so this is not one address
    match = ADDRESS.match(data, start, min(len(data), at + 1 + 64 * 8))
    if match is None:
        return None
    return start, match.group(0)


def _kind_for(data: bytes, start: int, end: int) -> str:
    """``page-title`` when the address sits in a known page or account title, else ``email-address``."""
    if TITLE_AFTER.match(data, end) or TITLE_BEFORE.search(data[max(0, start - 40) : start]):
        return "page-title"
    return "email-address"


def _keep(chunk, start: int, raw: bytes) -> str | None:
    if chunk.owns(start) is False:
        return None
    value = raw.decode("utf-8", errors="replace")
    if _acceptable(value) is False:
        return None
    return value


def _scan_text(chunk, data: bytes) -> Iterator[MailCandidate]:
    for anchor in ANCHOR.finditer(data):
        found = _address_at(data, anchor.start())
        if found is None:
            continue
        start, raw = found
        value = _keep(chunk, start, raw)
        if value is not None and is_email(value):
            yield _candidate(chunk, start, "text", _kind_for(data, start, start + len(raw)), value, len(raw))
    for match in HEADER.finditer(data):
        raw = match.group(1).rstrip(b"\r ")
        if _not_mail_header(raw):
            continue
        value = _keep(chunk, match.start(1), raw)
        if value is not None:
            yield _candidate(chunk, match.start(1), "text", _header_kind(raw), value, len(raw))
    for match in APP.finditer(data):
        value = _keep(chunk, match.start(), match.group(0))
        if value is not None:
            yield _candidate(chunk, match.start(), "text", "mail-app", value, len(match.group(0)))


_UTF16_ANCHORS = re.compile(
    re.escape(_interleaved("@")) + rb"(?:[A-Za-z0-9-]\x00){1,63}\.\x00"
    + b"|" + re.escape(_interleaved("\n")) + b"(?:" + b"|".join(re.escape(_interleaved(w)) for w in ("From: ", "To: ", "Cc: ", "Subject: ")) + b")"
    + b"|" + b"|".join(re.escape(_interleaved(p.decode())) for p in APP_PACKAGES)
)


def _scan_utf16(chunk, data: bytes) -> Iterator[MailCandidate]:
    for anchor in _UTF16_ANCHORS.finditer(data):
        if chunk.owns(anchor.start()) is False:
            continue
        back = _utf16_back(data, anchor.start(), 65)
        window = back + _utf16_window(data, anchor.start(), 4 * MAX_TEXT)
        base = anchor.start() - 2 * len(back)
        if data[anchor.start()] == 0x40:  # at sign
            found = _address_at(window, len(back))
            if found is None:
                continue
            offset, raw = found
            start = base + 2 * offset
            value = _keep(chunk, start, raw)
            if value is not None and is_email(value):
                kind = _kind_for(window, offset, offset + len(raw))
                yield _candidate(chunk, start, "text-utf16le", kind, value, 2 * len(raw))
            continue
        if data[anchor.start()] == 0x0A:
            match = HEADER.match(window, len(back))
            if match is None:
                continue
            raw = match.group(1).rstrip(b"\r ")
            if _not_mail_header(raw):
                continue
            start = base + 2 * match.start(1)
            value = _keep(chunk, start, raw)
            if value is not None:
                yield _candidate(chunk, start, "text-utf16le", _header_kind(raw), value, 2 * len(raw))
            continue
        match = APP.match(window, len(back))
        if match is None:
            continue
        value = _keep(chunk, anchor.start(), match.group(0))
        if value is not None:
            yield _candidate(chunk, anchor.start(), "text-utf16le", "mail-app", value, 2 * len(match.group(0)))


def find_mail(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = 16 * 1024 * 1024,
    overlap: int = 64 * 1024,
    progress=None,
) -> Iterator[MailCandidate]:
    """Yield each email candidate once, in image order per kind and form within each chunk."""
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
