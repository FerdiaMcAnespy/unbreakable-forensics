"""Build the labelled synthetic corpus that each finder's accuracy is measured on.

The corpus is one small LiME image per finder, with a manifest (``limereport-manifest/1``)
that says what is in it and where. It is a test fixture, not evidence. Each image holds:

* planted: valid artefacts at known physical addresses, in every encoding built here;
* split: one valid artefact across a page edge whose next page is the next physical page;
* near misses: the same kind of artefact with one field made invalid (a wrong length, an
  impossible date, a coordinate out of range), and one artefact cut at the end of a memory
  range, where the next page is not the next physical page. A finder should not report these;
* decoys: values made the same way and never planted;
* background: ``synth.py``'s mix of zero, random and identifier-like pages.

Keeping the two sides apart. The same author wrote this builder and the finders, so the
builder is written from each format's published description (SOURCES below) and does not
import any finder: ``tests/test_corpus.py`` checks its imports. That reduces the risk that
the corpus flatters the finders; it does not remove it. Where a layout has no published
description (the keyboard labels, the binary Location object, the app markers) the builder
follows the tool's own guide, and SOURCES says so.

Every artefact sits on an otherwise empty page, so the corpus does not measure artefacts
glued to neighbouring text. Near misses are planted as 8-bit text or binary only. All
identifiers are reserved or made up: example domains (RFC 2606), documentation IPv4 ranges
(RFC 5737), Ofcom's drama numbers 07700 900000 to 900999 and locally administered MAC
addresses, as in ``synth.py``.

The expected value of each artefact is written in the form the scorer compares
(``score.FINDERS``): for example ``sender|time stamp|text`` for a received SMS-DELIVER PDU
and ``latitude,longitude`` to six decimal places for a position.
"""

from __future__ import annotations

import json
import random
import struct
from pathlib import Path

from . import tool_id
from .integrity import hash_file, sha256_bytes, write_sidecar
from .lime import write_lime
from .synth import FIXTURE_JPEG, PAGE, SCHEMA, _background, _Tokens, make_png, seed_value

RANGE_STARTS = (0x80000000, 0x90000000)  # two ranges that are not next to each other
LEAD_PAGES = 8  # background pages before the first artefact
TAIL_PAGES = 8  # background pages after the last artefact, before the page kept for the cut artefact
SECOND_RANGE_PAGES = 16
TEXT = ("ascii", "utf-16le")
BINARY = ("binary",)

_AOSP = "https://android.googlesource.com/platform/"
SOURCES = {
    "sms": [
        "SMS-DELIVER field layout, address and time-stamp semi-octets (3GPP TS 23.040, as summarised): "
        "https://en.wikipedia.org/wiki/GSM_03.40",
    ],
    "wifi": [
        "WifiInfo.toString(): " + _AOSP + "packages/modules/Wifi/+/refs/heads/android14-release/framework/java/android/net/wifi/WifiInfo.java",
        "802.11 element numbers, the 32-octet SSID limit and the beacon body (struct ieee80211_mgmt): "
        "https://raw.githubusercontent.com/torvalds/linux/master/include/linux/ieee80211.h",
    ],
    "bluetooth": [
        "bt_config.conf sections as config_save writes them: " + _AOSP + "packages/modules/Bluetooth/+/refs/heads/android14-release/system/osi/src/config.cc",
    ],
    "cell": [
        "CellIdentityLte.toString() and its value ranges: " + _AOSP + "frameworks/base/+/refs/heads/android14-release/telephony/java/android/telephony/CellIdentityLte.java",
    ],
    "keyboard": [
        "ClipData.toShortString with content shown: " + _AOSP + "frameworks/base/+/refs/heads/android14-release/core/java/android/content/ClipData.java",
        "ClipDescription.toShortString: " + _AOSP + "frameworks/base/+/refs/heads/android14-release/core/java/android/content/ClipDescription.java",
        "The typedWord, password and pin labels have no published description; they follow the tool's own guide (docs/guides/using-the-command-line.md).",
    ],
    "location": [
        "NMEA GGA and RMC sentences and the checksum: https://gpsd.gitlab.io/gpsd/NMEA.html",
        "Location.toString() and the fields of the class: " + _AOSP + "frameworks/base/+/refs/heads/android14-release/location/java/android/location/Location.java",
        "The geo address: https://www.rfc-editor.org/rfc/rfc5870.txt",
        "The binary object's slot order has no published description; it follows the tool's own guide.",
    ],
    "search": [
        "Query component and percent-encoding: https://www.rfc-editor.org/rfc/rfc3986.txt",
        "The google.<tld>/search?q= address form has no published description; it follows the tool's own guide.",
    ],
    "camera": [
        "The DateTime form \"YYYY:MM:DD HH:MM:SS\" plus a null, 20 bytes: https://www.media.mit.edu/pia/Research/deepview/exif.html",
        "The DCIM and Pictures folders of shared storage: https://developer.android.com/training/data-storage/shared/media",
    ],
    "appdb": [
        "Database header, table leaf pages, cells, records and varints: https://www.sqlite.org/fileformat2.html",
    ],
    "messaging": [
        "t.me links: https://core.telegram.org/api/links",
        "Package name org.telegram.messenger: https://play.google.com/store/apps/details?id=org.telegram.messenger",
        "Package name com.snapchat.android: https://play.google.com/store/apps/details?id=com.snapchat.android",
        "Package name com.facebook.orca: https://play.google.com/store/apps/details?id=com.facebook.orca",
    ],
    "email": [
        "Header fields and the dot-atom local part: https://www.rfc-editor.org/rfc/rfc5322.txt",
        "The 64-octet local-part limit (section 4.5.3.1.1): https://www.rfc-editor.org/rfc/rfc5321.txt",
    ],
    "carve": [
        "PNG signature, chunks and CRCs: https://www.w3.org/TR/png/",
        "The JPEG is synth.py's fixed 16x16 picture; its near miss only removes the end marker (ITU-T T.81): https://www.w3.org/Graphics/JPEG/itu-t81.pdf",
    ],
    "patterns": [
        "Valid values are made by synth.seed_value, from the sources named in data/patterns.json.",
        "IPv4 octets: https://www.rfc-editor.org/rfc/rfc791.txt",
        "The three parts of a JWT: https://www.rfc-editor.org/rfc/rfc7519.txt",
    ],
}


def _valid(layout: str, body, value, lead: int = 0, encodings: tuple[str, ...] = TEXT, align: int = 1) -> dict:
    """One valid artefact. ``lead`` is how many characters (or bytes) come before the documented layout starts."""
    return {"layout": layout, "body": body, "values": value if isinstance(value, list) else [value], "lead": lead,
            "encodings": encodings, "align": align}


def _near(layout: str, invalid: str, body, cut: bool = False) -> dict:
    """One near miss. ``cut`` places it at the very end of the first range."""
    return {"layout": layout, "invalid": invalid, "body": body, "cut": cut}


def _mac(tokens: _Tokens) -> str:
    return "02:4c:52:" + ":".join(f"{tokens.number(0, 255):02x}" for _ in range(3))


# --- received SMS (SMS-DELIVER) ------------------------------------------------------------------


def _semi(digits: str) -> bytes:
    """Decimal digits as swapped semi-octets, with an F filler for an odd count."""
    padded = digits + ("F" if len(digits) % 2 else "")
    return bytes(int(padded[i + 1] + padded[i], 16) for i in range(0, len(padded), 2))


def _pack7(text: str) -> bytes:
    """GSM 7-bit packing for letters, digits and spaces, whose codes equal ASCII."""
    out, acc, bits = bytearray(), 0, 0
    for char in text:
        acc |= ord(char) << bits
        bits += 7
        while bits >= 8:
            out.append(acc & 0xFF)
            acc >>= 8
            bits -= 8
    if bits:
        out.append(acc & 0xFF)
    return bytes(out)


def _deliver(sender: str, centre: str, when: tuple, text: str, mti: int = 0, udl: int | None = None) -> bytes:
    """Service-centre information, then an SMS-DELIVER TPDU with a GSM 7-bit text and a UTC time stamp."""
    centre_field = _semi(centre)
    stamp = bytes(int(f"{value:02d}"[::-1], 16) for value in when) + b"\x00"
    return (bytes([len(centre_field) + 1, 0x91]) + centre_field + bytes([0x04 | mti, len(sender), 0x91]) + _semi(sender)
            + b"\x00\x00" + stamp + bytes([len(text) if udl is None else udl]) + _pack7(text))


def _sms(tokens: _Tokens, rng: random.Random) -> dict:
    def message():
        sender = f"447700900{tokens.number(0, 999):03d}"
        when = (26, 1 + rng.randrange(12), 1 + rng.randrange(28), rng.randrange(24), rng.randrange(60), rng.randrange(60))
        text = f"LRSMS {tokens()} received test"
        value = f"+{sender}|20{when[0]:02d}-{when[1]:02d}-{when[2]:02d}T{when[3]:02d}:{when[4]:02d}:{when[5]:02d}+00:00|{text}"
        return sender, when, text, value

    centre = "447700900999"
    valid, near = [], []
    sender, when, text, value = message()
    valid.append(_valid("pdu octets", _deliver(sender, centre, when, text), value, encodings=BINARY))
    sender, when, text, value = message()
    valid.append(_valid("pdu as hexadecimal text", _deliver(sender, centre, when, text).hex().upper(), value))
    sender, when, text, _ = message()
    near.append(_near("pdu octets", "month 13 in the time stamp", _deliver(sender, centre, (when[0], 13) + when[2:], text)))
    sender, when, _, _ = message()
    long_text = "LRSMS " + tokens() + " " + "x" * 146
    near.append(_near("pdu as hexadecimal text", "user data length of 161 septets", _deliver(sender, centre, when, long_text).hex().upper()))
    sender, when, text, _ = message()
    near.append(_near("pdu octets", "message type 01, which is not SMS-DELIVER", _deliver(sender, centre, when, text, mti=1)))
    sender, when, text, _ = message()
    whole = _deliver(sender, centre, when, text)
    near.append(_near("pdu octets", "cut inside the user data at the end of the range", whole[: len(whole) - 12], cut=True))
    return {"valid": valid, "near": near, "decoys": [f"LRSMS {tokens()} received test" for _ in range(2)]}


# --- Wi-Fi ----------------------------------------------------------------------------------------


def _wifi_status(ssid: str, bssid: str, host: int) -> str:
    return (f'SSID: "{ssid}", BSSID: {bssid}, MAC: 02:00:00:00:00:00, IP: /198.51.100.{host}, Security type: 2, '
            "Supplicant state: COMPLETED, Wi-Fi standard: 5, RSSI: -55, Link speed: 433Mbps, Tx Link speed: 433Mbps, "
            "Max Supported Tx Link speed: 866Mbps, Rx Link speed: 433Mbps, Max Supported Rx Link speed: 866Mbps, "
            "Frequency: 5180MHz, Net ID: 1, Metered hint: false, score: 60")


def _beacon(ssid: bytes, ssid_length: int | None = None) -> bytes:
    """A beacon body: time stamp, interval and capability, then SSID, supported rates, DS parameter and TIM."""
    fixed = struct.pack("<QHH", 0x0000012345678181, 100, 0x0411)
    size = len(ssid) if ssid_length is None else ssid_length
    return (fixed + bytes([0, size]) + ssid + bytes([1, 8, 0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24])
            + bytes([3, 1, 6]) + bytes([5, 4, 0, 1, 0, 0]))


def _wifi(tokens: _Tokens, rng: random.Random) -> dict:
    def name() -> str:
        return f"LR-Lab-{tokens()}"

    valid, near = [], []
    ssid = name()
    valid.append(_valid("WifiInfo text", _wifi_status(ssid, _mac(tokens), tokens.number(1, 254)), ssid))
    ssid = name()
    valid.append(_valid("beacon body", _beacon(ssid.encode("ascii")), ssid, lead=12, encodings=BINARY))
    near.append(_near("WifiInfo text", "network name of 33 characters", _wifi_status(name() + "x" * 18, _mac(tokens), 7)))
    near.append(_near("WifiInfo text", "access-point address of five octets", _wifi_status(name(), _mac(tokens)[:14], 7)))
    near.append(_near("beacon body", "SSID element length of 33", _beacon((name() + "x" * 18).encode("ascii"))))
    whole = _wifi_status(name(), _mac(tokens), 7)
    near.append(_near("WifiInfo text", "cut inside the network name at the end of the range", whole[:18], cut=True))
    return {"valid": valid, "near": near, "decoys": [name() for _ in range(2)]}


# --- Bluetooth ------------------------------------------------------------------------------------


def _bt_section(address: str, name: str, name_first: bool = True) -> str:
    entries = [f"Name = {name}", "DevClass = 2360324", "DevType = 1", "AddrType = 0"]
    if not name_first:
        entries.insert(0, "Timestamp = 1794225661")
    return f"[{address}]\n" + "\n".join(entries) + "\n\n"


def _bluetooth(tokens: _Tokens, rng: random.Random) -> dict:
    def name() -> str:
        return f"LR-Buds-{tokens()}"

    valid, near = [], []
    address, device = _mac(tokens), name()
    valid.append(_valid("bt_config section, Name first", _bt_section(address, device), f"{address}|{device}"))
    address, device = _mac(tokens), name()
    valid.append(_valid("bt_config section, Name second", _bt_section(address, device, name_first=False), f"{address}|{device}"))
    near.append(_near("bt_config section", "device address of five octets", _bt_section(_mac(tokens)[:14], name())))
    near.append(_near("bt_config section", "device address with a letter that is not hexadecimal", _bt_section("02:4c:5g" + _mac(tokens)[8:], name())))
    near.append(_near("bt_config section", "cut inside the device address at the end of the range", _bt_section(_mac(tokens), name())[:12], cut=True))
    return {"valid": valid, "near": near, "decoys": [name() for _ in range(2)]}


# --- cell identities ------------------------------------------------------------------------------


def _cell_lte(ci: int, tac: int, mcc: str, operator: str, closed: bool = True) -> str:
    return (f"CellIdentityLte:{{ mCi={ci} mPci=123 mTac={tac} mEarfcn=1850 mBands=[3] mBandwidth=20000 mMcc={mcc} mMnc=01 "
            f"mAlphaLong={operator} mAlphaShort=LRT mAdditionalPlmns={{}} mCsgInfo=null" + ("}" if closed else ""))


def _cell(tokens: _Tokens, rng: random.Random) -> dict:
    def numbers() -> tuple[int, int]:
        return tokens.number(1000000, 268435455), tokens.number(1, 65535)

    valid, near = [], []
    ci, tac = numbers()
    valid.append(_valid("CellIdentityLte text", _cell_lte(ci, tac, "001", f"LR Test {tokens()}"), f"LTE|001|01|{tac}|{ci}"))
    ci, tac = numbers()
    near.append(_near("CellIdentityLte text", "negative cell identity", _cell_lte(-ci, tac, "001", "LR Test")))
    ci, tac = numbers()
    near.append(_near("CellIdentityLte text", "country code of two digits", _cell_lte(ci, tac, "01", "LR Test")))
    ci, tac = numbers()
    near.append(_near("CellIdentityLte text", "cut before the closing brace at the end of the range", _cell_lte(ci, tac, "001", "LR Test", closed=False)[:40], cut=True))
    return {"valid": valid, "near": near, "decoys": [str(numbers()[0]) for _ in range(2)]}


# --- keyboard and login text ----------------------------------------------------------------------


def _keyboard(tokens: _Tokens, rng: random.Random) -> dict:
    valid, near = [], []
    word = "lr" + tokens().lower()
    valid.append(_valid("typedWord label", f'typedWord="{word}"', f"typed-word|{word}"))
    secret = f"lr-{tokens().lower()}-77"
    valid.append(_valid("password label", f'password="{secret}"', f"password|{secret}"))
    pin = f"{tokens.number(100000, 999999)}"
    valid.append(_valid("pin label", f'pin="{pin}"', f"pin|{pin}"))
    clip = f"LRMARK-{tokens()} clip text"
    valid.append(_valid("ClipData text, content shown", f"ClipData {{ text/plain {{T:{clip}}} }}", f"clipboard|{clip}"))
    near.append(_near("pin label", "PIN of two digits", 'pin="12"'))
    near.append(_near("pin label", "PIN with letters", 'pin="12ab56"'))
    near.append(_near("password label", "format placeholder as the value", 'password="%s"'))
    near.append(_near("ClipData text, content hidden", "length only, no text", "ClipData { text/plain {T(21)} }"))
    near.append(_near("typedWord label", "cut before the closing quote at the end of the range", f'typedWord="lr{tokens().lower()}', cut=True))
    return {"valid": valid, "near": near, "decoys": ["lr" + tokens().lower() for _ in range(2)]}


# --- locations ------------------------------------------------------------------------------------


def _nmea(body: str) -> str:
    checksum = 0
    for char in body:
        checksum ^= ord(char)
    return f"${body}*{checksum:02X}\r\n"


def _location(tokens: _Tokens, rng: random.Random) -> dict:
    def decimal(limit: int) -> str:
        """Signed degrees with five decimals, away from zero and from whole degrees."""
        sign = "-" if rng.randrange(2) else ""
        return f"{sign}{1 + rng.randrange(limit - 1)}.{10000 + rng.randrange(80000)}"

    def pair() -> tuple[str, str, str]:
        lat, lon = decimal(60), decimal(170)
        return lat, lon, f"{float(lat):.6f},{float(lon):.6f}"

    def minutes() -> tuple[str, str, str, str, str]:
        """NMEA latitude and longitude fields, their hemispheres and the decimal value."""
        lat_deg, lon_deg = 1 + rng.randrange(59), 1 + rng.randrange(169)
        lat_min = f"{1 + rng.randrange(58):02d}.{rng.randrange(10000):04d}"
        lon_min = f"{1 + rng.randrange(58):02d}.{rng.randrange(10000):04d}"
        ns, ew = "NS"[rng.randrange(2)], "EW"[rng.randrange(2)]
        lat = (lat_deg + float(lat_min) / 60.0) * (-1 if ns == "S" else 1)
        lon = (lon_deg + float(lon_min) / 60.0) * (-1 if ew == "W" else 1)
        return f"{lat_deg:02d}{lat_min}", ns, f"{lon_deg:03d}{lon_min}", ew, f"{lat:.6f},{lon:.6f}"

    def gga(lat: str, ns: str, lon: str, ew: str, quality: int = 1) -> str:
        return _nmea(f"GPGGA,120101.00,{lat},{ns},{lon},{ew},{quality},08,0.9,45.0,M,47.0,M,,")

    valid, near = [], []
    lat, ns, lon, ew, value = minutes()
    valid.append(_valid("NMEA GGA sentence", gga(lat, ns, lon, ew), value))
    lat, ns, lon, ew, value = minutes()
    valid.append(_valid("NMEA RMC sentence", _nmea(f"GNRMC,120101.00,A,{lat},{ns},{lon},{ew},0.5,84.4,081126,,,A"), value))
    lat, lon, value = pair()
    valid.append(_valid("Location text with accuracy", f"Location[gps {float(lat):.6f},{float(lon):.6f} hAcc=12.0 et=+1h2m3s4ms alt=45.0 vel=0.0]", value))
    lat, lon, value = pair()
    valid.append(_valid("Location text without accuracy", f"Location[network {float(lat):.6f},{float(lon):.6f} et=+1h2m3s4ms]", value))
    lat, lon, value = pair()
    valid.append(_valid("geo address", f"geo:{lat},{lon}", value))
    lat, lon, value = pair()
    # 2026-11-08 12:01:01 UTC in milliseconds and 1 h 2 min 3.004 s since boot in nanoseconds
    heap = struct.pack("<qqdddd", 3723004000000, 1794225661000, 45.0, 0.0, float(lat), float(lon))
    valid.append(_valid("Location object slots", heap, value, encodings=BINARY, align=8))
    lat, ns, lon, ew, _ = minutes()
    near.append(_near("NMEA GGA sentence", "fix quality 0, no fix", gga(lat, ns, lon, ew, quality=0)))
    lat, ns, lon, ew, _ = minutes()
    near.append(_near("NMEA GGA sentence", "latitude of 91 degrees", gga("91" + lat[2:], ns, lon, ew)))
    lat, lon, _ = pair()
    near.append(_near("Location text with accuracy", "latitude of 95 degrees", f"Location[gps 95.{lat.split('.')[1]}0,{float(lon):.6f} hAcc=12.0 et=+1h2m3s4ms]"))
    lat, lon, _ = pair()
    near.append(_near("geo address", "longitude of -191 degrees", f"geo:{lat},-191.{lon.split('.')[1]}"))
    lat, lon, _ = pair()
    near.append(_near("Location text with accuracy", "cut inside the latitude at the end of the range", f"Location[gps {lat[:-3]}", cut=True))
    return {"valid": valid, "near": near, "decoys": [pair()[2] for _ in range(2)]}


# --- searches -------------------------------------------------------------------------------------


def _search(tokens: _Tokens, rng: random.Random) -> dict:
    valid, near = [], []
    low = tokens().lower()
    valid.append(_valid("Google search address", f"https://www.google.com/search?q=limereport%20{low}&hl=en", f"limereport {low}", lead=12))
    low = tokens().lower()
    valid.append(_valid("Google search address, query not first", f"https://www.google.co.uk/search?client=ms-android&q=lr%2F{low}%3Fx", f"lr/{low}?x", lead=12))
    near.append(_near("Google search address", "only an oq parameter, no q", f"https://www.google.com/search?oq=limereport%20{tokens().lower()}&hl=en"))
    near.append(_near("Google search address", "maps path, not the search path", f"https://www.google.com/maps?q=limereport%20{tokens().lower()}"))
    near.append(_near("Google search address", "cut before the query value at the end of the range", "https://www.google.com/search?q", cut=True))
    return {"valid": valid, "near": near, "decoys": [f"limereport {tokens().lower()}" for _ in range(2)]}


# --- camera paths ---------------------------------------------------------------------------------


def _camera(tokens: _Tokens, rng: random.Random) -> dict:
    def stamp() -> tuple[int, int, int, int, int]:
        return 1 + rng.randrange(12), 1 + rng.randrange(28), rng.randrange(24), rng.randrange(60), rng.randrange(60)

    def path() -> str:
        month, day, hour, minute, second = stamp()
        return f"/storage/emulated/0/DCIM/Camera/IMG_2026{month:02d}{day:02d}_{hour:02d}{minute:02d}{second:02d}.jpg"

    def exif(month: int | None = None, hour: int | None = None) -> str:
        m, day, h, minute, second = stamp()
        return f"2026:{m if month is None else month:02d}:{day:02d} {h if hour is None else hour:02d}:{minute:02d}:{second:02d}"

    valid, near = [], []
    name = path()
    valid.append(_valid("camera file path", name, name))
    when = exif()
    valid.append(_valid("EXIF date and time", when + "\x00", when))
    near.append(_near("EXIF date and time", "month 13", exif(month=13) + "\x00"))
    near.append(_near("EXIF date and time", "hour 25", exif(hour=25) + "\x00"))
    near.append(_near("EXIF date and time", "no null after the seconds", exif() + "Z"))
    near.append(_near("camera file path", "cut before the file extension at the end of the range", path()[:-8], cut=True))
    return {"valid": valid, "near": near, "decoys": [path() for _ in range(2)]}


# --- app database rows (SQLite) -------------------------------------------------------------------


def _varint(value: int) -> bytes:
    out = [value & 0x7F]
    value >>= 7
    while value:
        out.append(0x80 | (value & 0x7F))
        value >>= 7
    return bytes(reversed(out))


def _record(values: list, declared_text: int | None = None) -> bytes:
    """A SQLite record. ``declared_text`` overstates the length of every text column in the header (a near miss)."""
    types, bodies = [], []
    for value in values:
        if value is None:
            types.append(0)
        elif isinstance(value, int):
            types.append(1)
            bodies.append(struct.pack(">b", value))
        else:
            raw = value.encode("utf-8")
            types.append(13 + 2 * (len(raw) if declared_text is None else declared_text))
            bodies.append(raw)
    header = b"".join(_varint(t) for t in types)
    return _varint(len(header) + 1) + header + b"".join(bodies)


def _leaf_page(rows: list[tuple[int, bytes]], first_pointer: int | None = None) -> bytes:
    """A 4,096-byte table b-tree leaf page: header, cell pointer array, and the cells at the end of the page."""
    page = bytearray(PAGE)
    position, pointers = PAGE, []
    for rowid, payload in rows:
        cell = _varint(len(payload)) + _varint(rowid) + payload
        position -= len(cell)
        page[position : position + len(cell)] = cell
        pointers.append(position)
    if first_pointer is not None:
        pointers[0] = first_pointer
    struct.pack_into(">BHHHB", page, 0, 0x0D, 0, len(rows), position, 0)
    for index, pointer in enumerate(pointers):
        struct.pack_into(">H", page, 8 + 2 * index, pointer)
    return bytes(page)


def _database_header(page_size: int = PAGE) -> bytes:
    """Page 1 of a database: the 100-byte header, then an empty table leaf page header."""
    page = bytearray(PAGE)
    page[0:16] = b"SQLite format 3\x00"
    struct.pack_into(">HBBBBBB", page, 16, page_size, 1, 1, 0, 64, 32, 32)
    struct.pack_into(">12I", page, 24, 1, 1, 0, 0, 1, 4, 0, 0, 1, 0, 0, 0)  # text encoding 1 (UTF-8) at offset 56
    struct.pack_into(">II", page, 92, 1, 3045000)
    struct.pack_into(">BHHHB", page, 100, 0x0D, 0, 0, page_size, 0)
    return bytes(page)


def _appdb(tokens: _Tokens, rng: random.Random) -> dict:
    def rows(count: int = 3) -> tuple[list[tuple[int, list]], list[str]]:
        first = tokens.number(1, 900)
        made = [(first + i, [None, f"LRMARK-{tokens()}", f"note {tokens().lower()}", 7]) for i in range(count)]
        return made, [f"{rowid}|{values[1]} | {values[2]}" for rowid, values in made]

    valid, near = [], []
    made, values = rows()
    valid.append(_valid("table leaf page", _leaf_page([(rowid, _record(v)) for rowid, v in made]), values, encodings=BINARY))
    valid.append(_valid("database header page", _database_header(), "database-header", encodings=BINARY))
    made, _ = rows()
    near.append(_near("table leaf page", "a record whose columns are longer than its payload",
                      _leaf_page([(rowid, _record(v, declared_text=200)) for rowid, v in made])))
    made, _ = rows()
    near.append(_near("table leaf page", "a cell pointer inside the page header", _leaf_page([(rowid, _record(v)) for rowid, v in made], first_pointer=4)))
    near.append(_near("database header page", "page size 3000, not a power of two", _database_header(3000)))
    made, _ = rows()
    near.append(_near("table leaf page", "first half only at the end of the range, cells missing",
                      _leaf_page([(rowid, _record(v)) for rowid, v in made])[: PAGE // 2], cut=True))
    return {"valid": valid, "near": near, "decoys": [f"LRMARK-{tokens()}" for _ in range(2)]}


# --- messaging markers ----------------------------------------------------------------------------


def _messaging(tokens: _Tokens, rng: random.Random) -> dict:
    def folder(package: str) -> str:
        return f"/data/data/{package}/cache/lr{tokens().lower()}"

    valid, near = [], []
    valid.append(_valid("Telegram package name", folder("org.telegram.messenger"), "telegram|org.telegram.messenger", lead=11))
    link = f"t.me/lr_{tokens().lower()}"
    valid.append(_valid("Telegram share address", f"https://{link}", f"telegram|{link}", lead=8))
    valid.append(_valid("Snapchat package name", folder("com.snapchat.android"), "snapchat|com.snapchat.android", lead=11))
    valid.append(_valid("Messenger package name", folder("com.facebook.orca"), "messenger|com.facebook.orca", lead=11))
    near.append(_near("Telegram package name", "another package whose name starts the same", folder("org.telegram.messengerbeta")))
    near.append(_near("Telegram share address", "another site whose name ends in t.me", f"https://about.me/lr_{tokens().lower()}"))
    near.append(_near("Snapchat package name", "cut inside the package name at the end of the range", "/data/data/com.snapchat.andr", cut=True))
    return {"valid": valid, "near": near, "decoys": [f"t.me/lr_{tokens().lower()}" for _ in range(2)]}


# --- email ----------------------------------------------------------------------------------------


def _email(tokens: _Tokens, rng: random.Random) -> dict:
    def address() -> str:
        return f"lr.{tokens().lower()}@example.net"

    valid, near = [], []
    value = address()
    valid.append(_valid("email address", value, f"email-address|{value}"))
    subject = f"Subject: LRMARK-{tokens()} weekly report"
    valid.append(_valid("Subject header line", f"\r\n{subject}\r\n", f"mail-header|{subject}", lead=2))
    near.append(_near("email address", "local part of 65 characters", "a" * 57 + tokens().lower() + "@example.net"))
    near.append(_near("email address", "two dots together in the local part", f"lr..{tokens().lower()}@example.net"))
    near.append(_near("email address", "cut inside the domain at the end of the range", address()[:-7], cut=True))
    return {"valid": valid, "near": near, "decoys": [address() for _ in range(2)]}


# --- carved pictures ------------------------------------------------------------------------------


def _carve(tokens: _Tokens, rng: random.Random) -> dict:
    def png() -> bytes:
        return make_png(24, 24, rng=rng)

    valid, near = [], []
    picture = png()
    valid.append(_valid("PNG picture", picture, sha256_bytes(picture), encodings=BINARY))
    valid.append(_valid("JPEG picture", FIXTURE_JPEG, sha256_bytes(FIXTURE_JPEG), encodings=BINARY))
    picture = bytearray(png())
    data_at = picture.index(b"IDAT") + 10
    picture[data_at] ^= 0xFF
    near.append(_near("PNG picture", "one byte changed inside the IDAT chunk, so its CRC is wrong", bytes(picture)))
    near.append(_near("JPEG picture", "end marker removed", FIXTURE_JPEG[:-2]))
    picture = png()
    near.append(_near("PNG picture", "cut before the IEND chunk at the end of the range", picture[: len(picture) - 12], cut=True))
    return {"valid": valid, "near": near, "decoys": [sha256_bytes(png()) for _ in range(2)]}


# --- built-in patterns ----------------------------------------------------------------------------


def _patterns(tokens: _Tokens, rng: random.Random) -> dict:
    valid, near = [], []
    for pattern in ("url", "email", "ipv4", "mac", "wifi_ssid", "phone_e164", "jwt", "json_secret_field"):
        for encoding in TEXT:
            value, _decoded = seed_value(pattern, encoding, tokens)
            valid.append(_valid(pattern, value, f"{pattern}|{value}", encodings=(encoding,)))
    near.append(_near("ipv4", "last octet 256", "198.51.100.256"))
    near.append(_near("mac", "five groups", _mac(tokens)[:14]))
    header, payload, _signature = seed_value("jwt", "ascii", tokens)[0].split(".")
    near.append(_near("jwt", "two parts, no second dot", f"{header}.{payload}"))
    near.append(_near("phone_e164", "sixteen digits", f"+447700900{tokens.number(0, 999):03d}4567"))
    near.append(_near("json_secret_field", "cut before the closing quote at the end of the range", seed_value("json_secret_field", "ascii", tokens)[0][:-4], cut=True))
    return {"valid": valid, "near": near, "decoys": [seed_value(pattern, "ascii", tokens)[0] for pattern in ("url", "email")]}


SPECS = {
    "sms": _sms,
    "wifi": _wifi,
    "bluetooth": _bluetooth,
    "cell": _cell,
    "keyboard": _keyboard,
    "location": _location,
    "search": _search,
    "camera": _camera,
    "appdb": _appdb,
    "messaging": _messaging,
    "email": _email,
    "carve": _carve,
    "patterns": _patterns,
}
FINDER_NAMES = tuple(SPECS)


def _bytes(body, encoding: str) -> bytes:
    if isinstance(body, bytes):
        return body
    return body.encode("utf-16-le") if encoding == "utf-16le" else body.encode("latin-1")


def build_finder_image(path: str | Path, finder: str, seed: int = 2026, sidecar: bool = True) -> dict:
    """Write one finder's image and ``<image>.manifest.json``; return the manifest."""
    if finder not in SPECS:
        raise ValueError(f"unknown finder {finder!r}; choose from {', '.join(SPECS)}")
    path = Path(path)
    index = FINDER_NAMES.index(finder)
    rng = random.Random(seed * 100 + index)
    tokens = _Tokens(rng)
    first = SPECS[finder](tokens, rng)
    second = SPECS[finder](tokens, rng)  # a second, different set: its first valid artefact is the split one

    plan = [("planted", entry, encoding) for entry in first["valid"] for encoding in entry["encodings"]]
    plan.append(("split", second["valid"][0], second["valid"][0]["encodings"][0]))
    for entry in first["near"]:
        plan.append(("near-miss", entry, "binary" if isinstance(entry["body"], bytes) else "ascii"))

    slots = sum(1 for _role, entry, _encoding in plan if not entry.get("cut"))
    pages = LEAD_PAGES + 2 * slots + TAIL_PAGES + 1
    sizes = (pages * PAGE, SECOND_RANGE_PAGES * PAGE)
    reserved = set(range(LEAD_PAGES, LEAD_PAGES + 2 * slots)) | {pages - 1}
    background = random.Random(seed * 100 + index + 50)
    buffers = [_background(background, sizes[0], reserved)[0], _background(background, sizes[1], set())[0]]

    artefacts: list[dict] = []
    slot = 0
    for role, entry, encoding in plan:
        blob = _bytes(entry["body"], encoding)
        if len(blob) > 2 * PAGE:
            raise ValueError("an artefact is larger than its two pages")
        align = entry.get("align", 1)
        if entry.get("cut"):
            offset = sizes[0] - len(blob)
        else:
            page = LEAD_PAGES + 2 * slot
            slot += 1
            if role == "split":
                offset = (page + 1) * PAGE - len(blob) // 2
            elif len(blob) > PAGE - 256:
                offset = page * PAGE
            else:
                offset = page * PAGE + 64 + rng.randrange(PAGE - 128 - len(blob))
            offset -= offset % align
        buffers[0][offset : offset + len(blob)] = blob
        lead = entry.get("lead", 0) * (2 if encoding == "utf-16le" else 1)
        note = {"planted": "", "split": "crosses a page edge; the next page is the next physical page",
                "near-miss": "not a valid artefact: a finder should not report it"}[role]
        for value in entry.get("values", [None]):
            artefacts.append(
                {
                    "id": f"{finder}-{len(artefacts) + 1:02d}",
                    "finder": finder,
                    "category": finder,
                    "pattern": None,
                    "role": role,
                    "layout": entry["layout"],
                    "encoding": encoding,
                    "value": value,
                    "address": RANGE_STARTS[0] + offset + lead,
                    "start": RANGE_STARTS[0] + offset,
                    "length": len(blob),
                    "range_index": 0,
                    "planted": role != "near-miss",  # false: in the image, but not a valid artefact
                    "invalid": entry.get("invalid", ""),
                    "method": "synthetic",
                    "note": note,
                }
            )

    path.parent.mkdir(parents=True, exist_ok=True)
    write_lime(path, [(RANGE_STARTS[i], bytes(buffers[i])) for i in range(2)])
    digest = hash_file(path, ("sha256",))["sha256"]
    if sidecar:
        write_sidecar(path, "sha256", digest)
    manifest = {
        "schema": SCHEMA,
        "kind": "synthetic",
        "trial": f"ACC-{seed}-{finder}",
        "generator": tool_id(),
        "seed": seed,
        "finder": finder,
        "image": path.name,
        "image_sha256": digest,
        "ranges": [{"start": RANGE_STARTS[i], "end": RANGE_STARTS[i] + sizes[i] - 1, "size": sizes[i]} for i in range(2)],
        "artefacts": artefacts,
        "decoys": [{"id": f"{finder}-D{i + 1}", "finder": finder, "category": finder, "pattern": None, "value": value}
                   for i, value in enumerate(first["decoys"])],
        "images": [],
        "decayed_ranges": [],
        "sources": SOURCES[finder],
        "conditions": {"device": "synthetic", "corpus": "accuracy"},
    }
    Path(f"{path}.manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def build_corpus(folder: str | Path, seed: int = 2026, finders: tuple[str, ...] = FINDER_NAMES) -> dict[str, dict]:
    """Write ``<finder>.lime`` and its manifest for each finder into ``folder``; return the manifests by finder."""
    folder = Path(folder)
    return {finder: build_finder_image(folder / f"{finder}.lime", finder, seed) for finder in finders}


def labels(manifests: dict[str, dict]) -> dict:
    """The corpus labels without anything that depends on the tool version: what the test fixture holds.

    Values are given as SHA-256 digests, so the committed fixture holds no address-like text."""
    def digest(value) -> str | None:
        return None if value is None else sha256_bytes(value.encode("utf-8"))

    keys = ("id", "role", "layout", "encoding", "address", "start", "length", "invalid")
    return {finder: {"image_sha256": manifest["image_sha256"],
                     "artefacts": [{**{key: item[key] for key in keys}, "value_sha256": digest(item["value"])}
                                   for item in manifest["artefacts"]],
                     "decoys_sha256": [digest(item["value"]) for item in manifest["decoys"]]}
            for finder, manifest in manifests.items()}
