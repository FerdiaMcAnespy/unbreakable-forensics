"""Work out what a recovered value says (from 0.29.0).

A finder reports the bytes it matched. This module turns common shapes into
plain words, so the report can say what is inside a candidate: a web address
becomes its site and any search words; a Unix time becomes a UTC date; a phone
number becomes its international form; ``key=value`` and JSON-style pairs are
listed. Each reading is a mechanical decoding of the value's own text. It
does not check that the value is genuine or say who made it.
"""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import re
from urllib.parse import parse_qs, unquote, unquote_plus, urlsplit
from . import jsonfile

URL = re.compile(r"(?:https?://|www\.)[^\s\"'<>|]{3,300}")
PHONE = re.compile(r"(?:^|(?<=[^\w+]))(\+?\d[\d ]{8,15}\d)(?=\W|$)")
EPOCH = re.compile(r"(?:^|(?<=\D))(1[5-9]\d{8}(?:\d{3})?)(?=\D|$)")   # 2017 to 2033, seconds or milliseconds
PAIR = re.compile(r"\"?([A-Za-z_][A-Za-z0-9_]{1,30})\"?\s*[:=]\s*\"([^\"]{1,120})\"")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,120}\.[A-Za-z]{2,12}")
QUERY_KEYS = ("q", "query", "search_query", "p", "text", "keyword")
# Jumbled shapes (from 1.0.0): each must make up the whole value, so a reading never guesses at part of it.
HEX_TEXT = re.compile(r"(?:[0-9A-Fa-f]{2}){4,}")
BASE64 = re.compile(r"[A-Za-z0-9+/_-]{12,}={0,2}")
PERCENT = re.compile(r".*%[0-9A-Fa-f]{2}.*")
ESCAPED_UTF16 = re.compile(r"(?:[\x20-\x7e]\\x00){3,}")
JWT = re.compile(r"(eyJ[A-Za-z0-9_-]{8,})\.(eyJ[A-Za-z0-9_-]{8,})\.[A-Za-z0-9_-]*")
WEBKIT = re.compile(r"(?:^|(?<=\D))(13[0-9]{15})(?=\D|$)")   # microseconds since 1601: 2012 to 2044
UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-([1-8])[0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}")
MAC = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")
UUID_VERSIONS = {"1": "version 1, which holds a time and a machine address", "4": "version 4, random",
                 "3": "version 3, made from a name", "5": "version 5, made from a name",
                 "7": "version 7, which holds a time"}


def utc(number: int) -> str | None:
    seconds = number / 1000 if number > 10 ** 11 else number
    try:
        return dt.datetime.fromtimestamp(seconds, tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return None


def phone(text: str) -> str | None:
    """A number read in +44 form, or None. A 07 number is an assumed UK reading, not a fact."""
    digits = re.sub(r"\D", "", text)
    if text.strip().startswith("+") and 10 <= len(digits) <= 15:
        return "+" + digits
    if digits.startswith("07") and len(digits) == 11:
        return "+44" + digits[1:]
    if digits.startswith("447") and len(digits) == 12:
        return "+" + digits
    return None


ASSUMED_UK = "assumed UK (+44) from the 07 prefix"


def phone_form(text: str) -> tuple[str, str] | None:
    """(form, number): "international" for a number written with +, "national" for digits with no +."""
    digits = re.sub(r"\D", "", text)
    if text.strip().startswith("+") and 10 <= len(digits) <= 15:
        return "international", "+" + digits
    if digits.startswith("07") and len(digits) == 11:
        return "national", digits
    if digits.startswith("447") and len(digits) == 12:
        return "international", "+" + digits   # already carries the country code; only the + is missing
    return None


def url_parts(url: str) -> dict:
    full = url if "://" in url else "https://" + url
    try:
        parts = urlsplit(full)
    except ValueError:
        # Text recovered from memory can look like an address and still not parse, for example with an
        # unbalanced "[" (read as an IPv6 host). It is not read as an address; nothing else is lost.
        return {"site": "", "path": "", "words": ""}
    site = (parts.hostname or "").lower()
    query = parse_qs(parts.query)
    words = next((unquote_plus(query[k][0]) for k in QUERY_KEYS if query.get(k)), "")
    if site.endswith("google.com") and parts.path == "/url" and query.get("q"):
        return {"site": site, "kind": "Google result link (a click-through address)", "target": query["q"][0]}
    return {"site": site, "path": parts.path or "/", "words": words}


def _text_of(raw: bytes) -> tuple[str, str] | None:
    """(encoding name, text) when the bytes read as ordinary text in UTF-8 or UTF-16LE, else None."""
    for encoding in ("utf-8", "utf-16-le"):
        if encoding == "utf-16-le" and (len(raw) % 2 or raw[1::2].count(0) * 4 < len(raw) * 1.5):
            continue   # UTF-16LE text of Latin letters has a zero in nearly every second byte
        try:
            text = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        # Letters count only from Latin scripts, so bytes that decode by chance to scattered letters
        # of other scripts (a path read as base64, for example) are not taken for text.
        if len(text) >= 3 and all(ch.isprintable() or ch in "\t\n\r" for ch in text) \
                and sum((ch.isalpha() and ord(ch) < 0x250) or ch == " " for ch in text) >= 0.6 * len(text):
            return ("text" if encoding == "utf-8" else "UTF-16 text"), text
    return None


def jumbled(text: str) -> list[str]:
    """Readings of a whole value that is encoded text or a known identifier (from 1.0.0)."""
    value = text.strip()
    out: list[str] = []
    # Digits alone are left to the number readings: "41424344" is more likely a number than "ABCD".
    if HEX_TEXT.fullmatch(value) and re.search(r"[A-Fa-f]", value):
        decoded = _text_of(bytes.fromhex(value))
        if decoded:
            out.append(f'hexadecimal for the {decoded[0]} "{decoded[1]}"')
        return out
    token = JWT.fullmatch(value)
    if token:
        try:
            header = jsonfile.loads(_b64(token.group(1)))
            claims = jsonfile.loads(_b64(token.group(2)))
        except (ValueError, binascii.Error):
            header = claims = None
        if isinstance(header, dict) and isinstance(claims, dict):
            out.append(f"a JSON Web Token (a login or session token), signed with {header.get('alg', 'an unknown method')}; "
                       f"fields: {', '.join(sorted(str(k) for k in claims)[:10])}")
            if type(claims.get("exp")) is int and utc(claims["exp"]):   # not true or false
                out.append(f"it expires {utc(claims['exp'])}")
            return out
    if BASE64.fullmatch(value) and not value.isalpha() and len(value.rstrip("=")) % 4 != 1:
        try:
            decoded = _text_of(_b64(value))
        except (ValueError, binascii.Error):
            decoded = None
        if decoded and decoded[0] == "text":
            out.append(f'base64 for the text "{decoded[1]}"')
            return out
    # Not a web address (its own reading covers it), and the decoded text must read as text: a format
    # string such as %02d decodes to control characters.
    if PERCENT.fullmatch(value) and "://" not in value and not value.lower().startswith("www."):
        decoded = unquote(value, errors="strict") if _percent_ok(value) else ""
        if decoded and decoded != value and _text_of(decoded.encode("utf-8")):
            out.append(f'percent-encoded text "{decoded}"')
            return out
    if ESCAPED_UTF16.fullmatch(value):
        out.append(f'UTF-16 text "{value.replace(chr(92) + "x00", "")}"')
        return out
    uuid = UUID.fullmatch(value)
    if uuid:
        out.append(f"a UUID (an identifier; {UUID_VERSIONS.get(uuid.group(1), 'version ' + uuid.group(1))})")
        return out
    if MAC.fullmatch(value):
        out.append(f"a hardware (MAC) address {value.lower()}")
    return out


def _b64(text: str) -> bytes:
    """Standard or URL-safe base64, with or without padding."""
    body = text.rstrip("=").replace("-", "+").replace("_", "/")
    return base64.b64decode(body + "=" * (-len(body) % 4), validate=True)


def _percent_ok(text: str) -> bool:
    try:
        unquote(text, errors="strict")
    except UnicodeDecodeError:
        return False
    return True


def webkit_utc(number: int) -> str | None:
    """A WebKit (Chrome) time, microseconds since 1601-01-01, as UTC."""
    try:
        when = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=number)
    except OverflowError:
        return None
    return when.strftime("%Y-%m-%d %H:%M:%S UTC")


def readings(value: str) -> list[str]:
    """Plain-words readings of the value, most specific first; empty when nothing is recognised."""
    text = value or ""
    out: list[str] = jumbled(text)
    for match in URL.finditer(text):
        info = url_parts(match.group(0))
        if info.get("target"):
            out.append(f"{info['kind']} to {info['target']}")
        elif info.get("words"):
            out.append(f"search on {info['site']} for \"{info['words']}\"")
        elif info["site"]:
            out.append(f"web address on {info['site']} ({info['path'][:60]})")
    for match in EMAIL.finditer(text):
        out.append(f"email address {match.group(0).lower()}")
    for match in PHONE.finditer(text):
        number = phone(match.group(1))
        if number:
            assumed = phone_form(match.group(1))
            note = f" ({ASSUMED_UK})" if assumed and assumed[0] == "national" else ""
            out.append(f"phone number {number}{note}")
    for match in EPOCH.finditer(text):
        when = utc(int(match.group(1)))
        if when:
            out.append(f"{match.group(1)} read as a time: {when}")
    for match in WEBKIT.finditer(text):
        when = webkit_utc(int(match.group(1)))
        if when:
            out.append(f"{match.group(1)} read as a WebKit time: {when}")
    for key, item in PAIR.findall(text)[:6]:
        out.append(f"{key}: {item}")
    seen: list[str] = []
    for item in out:
        if item not in seen:
            seen.append(item)
    return seen[:8]


def entities(value: str) -> list[tuple[str, str]]:
    """The (type, normalised value) pairs used to link findings: phone numbers, emails and sites."""
    text = value or ""
    found = []
    for match in PHONE.finditer(text):
        form = phone_form(match.group(1))
        if form:
            # Never convert one side by assumption to make a link: a number is linked only to the same
            # form (international with international, national with the same national digits).
            found.append(("phone number" if form[0] == "international" else "phone number (national form)", form[1]))
    for match in EMAIL.finditer(text):
        found.append(("email address", match.group(0).lower()))
    for match in URL.finditer(text):
        site = url_parts(match.group(0)).get("site")
        if site:
            found.append(("website", site[4:] if site.startswith("www.") else site))
    return list(dict.fromkeys(found))
