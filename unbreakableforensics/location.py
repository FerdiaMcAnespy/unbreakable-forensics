"""Location candidates in a memory image.

This module reports where the phone recorded a position, as candidates only:
nothing here proves the phone was at that place, or when. Each candidate names
the layout it came from, and the run report adds its page owner where the run
has a RAM map.

Layouts looked for (8-bit and UTF-16LE text):

- NMEA sentences from the GPS receiver (``$GPGGA`` / ``$GPRMC`` and their
  GN/GL/GA variants) with a valid fix: GGA needs fix quality 1 to 8, RMC needs
  status ``A``. Degrees and minutes are checked (minutes below 60, latitude
  0 to 90, longitude 0 to 180) and turned into signed decimal degrees.
- Android's own ``Location`` record as text, both the older form
  (``Location[gps 53.8,-1.5 acc=``) and the Android 12 and later form
  (``Location[fused 53.8,-1.5 hAcc=12 et=+1h2m3s4ms``, or with ``et=``
  straight after the longitude when the position has no accuracy), which the framework
  writes into logs, dumpsys output and bug reports. An ``et=+`` value nearby is
  kept as the time since boot when the position was recorded.
- an E7 pair (``"latitudeE7": 538000000`` with ``longitudeE7`` nearby), as
  Google location history and timeline records store positions, with a
  ``timestampMs`` or ISO ``timestamp`` nearby kept as the recorded time.
- a map link: a Google Maps address with ``@lat,lon,15z`` or the place form (an exclamation mark, ``3d``, the latitude, another, ``4d``, the longitude),
  a map query parameter (``q``, ``ll``, ``query``, ``center``, ``destination``,
  ``daddr`` or ``saddr``) holding ``lat,lon``, or a ``geo:lat,lon`` address.
  At least three decimal places are needed.
- a labelled pair (``latitude=53.8`` with ``longitude=-1.5`` within 300 bytes
  after it, quotes optional), as apps and web pages write it.
- a JSON pair (``"lat": 53.8, "lng": -1.5`` or the long forms), as location
  APIs reply.

Binary form (``binary``): an ``android.location.Location`` object as the
Android runtime lays it out on the heap. This is a heuristic, not a parser, and
it has not been validated on a real phone. It looks for, in consecutive
8-aligned 8-byte slots, the time since boot in nanoseconds, the wall-clock time
in milliseconds (2015 to 2035), two further slots (altitude and time
uncertainty), then the latitude and longitude as doubles. The order follows
the runtime's field layout (64-bit integers, then doubles, each sorted by
name). Both coordinates must be at least 0.001 from zero and 0.0001 from a
whole degree, and must differ from each other: constants and other fields
make those patterns far more often than a fix does.

Values outside the valid ranges (latitude -90 to 90, longitude -180 to 180)
are rejected, and so are pairs that are only placeholders. Coordinates can
still be wrong by design: a cached or guessed position is indistinguishable
from a measured one in these layouts.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Iterator

from .lime import MemoryImage

FORMS = ("text", "text-utf16le", "binary")

KINDS = ("nmea-fix", "location-record", "labelled-pair", "json-pair", "e7-pair", "map-link", "location-object")

LABEL_FOR_KIND = {
    "nmea-fix": "NMEA GPS fix",
    "location-record": "Android Location record",
    "labelled-pair": "labelled latitude and longitude pair",
    "json-pair": "JSON latitude and longitude pair",
    "e7-pair": "E7 latitude and longitude pair (location history layout)",
    "map-link": "map link or geo address",
    "location-object": "Location object in app memory (binary heuristic)",
}

NMEA = re.compile(rb"\$(?P<talker>GP|GN|GL|GA)(?P<stype>GGA|RMC)(?P<rest>[^\r\n\x00]{24,110})")
LOCATION_REC = re.compile(rb"Location\[(?P<prov>[a-z]{2,15}) (?P<lat>-?\d{1,2}\.\d{1,9}),(?P<lon>-?\d{1,3}\.\d{1,9})(?: h?acc=| hAcc=|\]|(?= et=))")
ELAPSED = re.compile(rb"et=\+(?P<v>(?:\d+d)?(?:\d+h)?(?:\d+m(?=[^s]|$))?(?:\d+s)?(?:\d+ms)?)")
E7_LAT = re.compile(rb"[\"']?latitudeE7[\"']?\s*[:=]\s*(?P<lat>-?\d{1,10})")
E7_LON = re.compile(rb"[\"']?longitudeE7[\"']?\s*[:=]\s*(?P<lon>-?\d{1,10})")
E7_MS = re.compile(rb"[\"']?timestampMs[\"']?\s*[:=]\s*[\"']?(?P<ms>1\d{12})")
E7_ISO = re.compile(rb"[\"']?timestamp[\"']?\s*[:=]\s*[\"'](?P<iso>20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z)")
_D = rb"(?P<lat>-?\d{1,2}\.\d{3,9})"
_E = rb"(?P<lon>-?\d{1,3}\.\d{3,9})"
MAP_LINKS = (
    ("google maps @", re.compile(rb"/@" + _D + rb"," + _E + rb",\d{1,2}(?:\.\d+)?z")),
    ("google maps place", re.compile(rb"\x213d" + _D + rb"\x214d" + _E)),
    ("map query", re.compile(rb"[?&](?:q|ll|query|center|destination|daddr|saddr)=" + _D + rb"(?:,|%2C|%2c)" + _E)),
    ("geo address", re.compile(rb"geo:" + _D + rb"," + _E)),
)
EPOCH_MS = re.compile(rb"[\x4a-\xdd]\x01\x00\x00")
LAT_LABEL = re.compile(rb"(?P<key>mLatitude|latitude)\s*[:=]\s*\"?(?P<lat>-?\d{1,3}(?:\.\d{1,9})?)\"?")
LON_LABEL = re.compile(rb"(?:mLongitude|longitude)\s*[:=]\s*\"?(-?\d{1,3}(?:\.\d{1,9})?)\"?")
JSON_PAIR = re.compile(rb"\"(?:latitude|lat)\"\s*:\s*(?P<lat>-?\d{1,3}\.\d{1,9})\s*,\s*\"(?:longitude|lng|lon)\"\s*:\s*(?P<lon>-?\d{1,3}\.\d{1,9})")

LAT_DMS = re.compile(rb"^(\d{2})(\d{2}\.\d+)$")
LON_DMS = re.compile(rb"^(\d{3})(\d{2}\.\d+)$")

MAX_TEXT = 160
PAIR_WINDOW = 300
TIME_WINDOW = 300
CSV_FIELDS = ["address_hex", "file_offset", "range_index", "form", "kind", "provider", "latitude", "longitude", "length", "matched",
              "time_utc", "since_boot_seconds"]

LIMITATIONS = [
    "A candidate is a position in a known layout. It does not prove the phone was at that place, or when the record was written.",
    "Only the layouts listed in the module description are recognised. Other apps, other Android versions and vendor changes may store positions in ways that are missed.",
    "A cached, network-guessed or last-known position is indistinguishable from a measured one in these layouts.",
    "NMEA sentences are accepted only with a valid fix (GGA quality 1 to 8, RMC status A), so sentences recorded while the receiver had no fix are not reported.",
    "Bare coordinates with none of these layouts around them are not reported, because nothing shows that they are a position.",
    "The same position usually appears many times, in different buffers and processes. Counts are occurrences in the image, not visits.",
    "A recorded time (time_utc) comes from a timestamp inside the same JSON record as the position (the braces that hold it); with no such record found it is left empty. since_boot_seconds is the phone's time since boot when the position was recorded. Neither proves when the phone was at the place.",
    "The binary Location object layout is a heuristic built from the Android runtime's field order. It has not been validated on a real phone, so treat these candidates as leads to check.",
    "Map links and geo addresses may be places the user looked at or was sent, not places the phone was.",
    "Candidates are not attributed to a process by this command. The run report adds the page owner from the RAM map where one exists, and that attribution has not been validated.",
]


@dataclass
class LocationCandidate:
    address: int
    file_offset: int
    range_index: int
    form: str
    kind: str
    provider: str = ""
    latitude: str = ""
    longitude: str = ""
    length: int = 0
    matched: str = ""
    time_utc: str = ""
    since_boot_seconds: str = ""

    def row(self) -> dict:
        row = asdict(self)
        return {"address_hex": f"{self.address:#x}", **{key: row[key] for key in CSV_FIELDS if key != "address_hex"}}


def escape(text: str) -> str:
    """Matched text as one printable line: control characters as \\xNN."""
    return "".join(ch if 0x20 <= ord(ch) < 0x7F or ord(ch) >= 0xA0 else f"\\x{ord(ch):02x}" for ch in text)


def _valid(lat: float, lon: float) -> bool:
    return -90.0 <= lat <= 90.0 and -180.0 <= lon <= 180.0


def _dms_to_decimal(raw: bytes, is_lat: bool) -> float | None:
    match = (LAT_DMS if is_lat else LON_DMS).match(raw)
    if match is None:
        return None
    degrees = int(match.group(1))
    minutes = float(match.group(2))
    limit = 90 if is_lat else 180
    if degrees > limit or minutes >= 60.0:
        return None
    return degrees + minutes / 60.0


def _fmt(value: float) -> str:
    return f"{value:.6f}"


def _nmea_candidate(match: re.Match) -> dict | None:
    rest = match.group("rest")
    f = rest.split(b",")
    stype = match.group("stype")
    if stype == b"GGA":
        if len(f) < 9:
            return None
        quality = f[6]
        if quality not in (b"1", b"2", b"3", b"4", b"5", b"6", b"7", b"8"):
            return None
        lat_raw, ns, lon_raw, ew = f[2], f[3], f[4], f[5]
    else:
        if len(f) < 10 or f[2] != b"A":
            return None
        lat_raw, ns, lon_raw, ew = f[3], f[4], f[5], f[6]
    lat = _dms_to_decimal(lat_raw, True)
    lon = _dms_to_decimal(lon_raw, False)
    if lat is None or lon is None or ns not in (b"N", b"S") or ew not in (b"E", b"W"):
        return None
    if ns == b"S":
        lat = -lat
    if ew == b"W":
        lon = -lon
    if _valid(lat, lon) is False:
        return None
    return {
        "kind": "nmea-fix",
        "provider": match.group("talker").decode("ascii") + " " + stype.decode("ascii"),
        "latitude": _fmt(lat),
        "longitude": _fmt(lon),
        "length": len(match.group(0)),
    }


def _pair(lat_text: str, lon_text: str, kind: str, length: int, provider: str = "") -> dict | None:
    try:
        lat = float(lat_text)
        lon = float(lon_text)
    except ValueError:
        return None
    if _valid(lat, lon) is False:
        return None
    return {"kind": kind, "provider": provider, "latitude": _fmt(lat), "longitude": _fmt(lon), "length": length}


def parse_elapsed(text: str) -> str:
    """Android's ``et=+1d2h3m4s567ms`` as seconds (three decimals), or "" if it is not that form."""
    match = re.fullmatch(r"(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?(?:(\d+)ms)?", text or "")
    if match is None or not any(match.groups()):
        return ""
    d, h, m, sec, ms = (int(g or 0) for g in match.groups())
    return f"{d * 86400 + h * 3600 + m * 60 + sec + ms / 1000:.3f}"


def _iso_from_ms(ms: int) -> str:
    import datetime
    when = datetime.datetime.fromtimestamp(ms / 1000, tz=datetime.timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def _record_bounds(data: bytes, start: int, end: int) -> tuple[int, int] | None:
    """The JSON object holding bytes start..end: its opening brace before them and its closing brace after them,
    nested objects skipped, each within TIME_WINDOW bytes; None when either brace is not found there."""
    depth, opening = 0, None
    for at in range(start - 1, max(-1, start - 1 - TIME_WINDOW), -1):
        if data[at] == 0x7D:
            depth += 1
        elif data[at] == 0x7B:
            if depth == 0:
                opening = at
                break
            depth -= 1
    depth, closing = 0, None
    for at in range(end, min(len(data), end + TIME_WINDOW)):
        if data[at] == 0x7B:
            depth += 1
        elif data[at] == 0x7D:
            if depth == 0:
                closing = at + 1
                break
            depth -= 1
    return None if opening is None or closing is None else (opening, closing)


def _near_time(data: bytes, start: int, end: int) -> str:
    """A timestamp in the same record as a pair: ``timestampMs`` or an ISO ``timestamp`` inside the JSON object that
    holds the pair. Nothing from outside that object is used, and with no object found the time stays empty (no
    association by proximity; review, 9 December 2026)."""
    bounds = _record_bounds(data, start, end)
    if bounds is None:
        return ""
    window = data[bounds[0]:bounds[1]]
    found = E7_MS.search(window)
    if found is not None:
        ms = int(found.group("ms"))
        if MIN_MS <= ms <= MAX_MS:
            return _iso_from_ms(ms)
    found = E7_ISO.search(window)
    if found is not None:
        return found.group("iso").decode("ascii")
    return ""


MIN_MS = 1420070400000  # 2015-01-01
MAX_MS = 2082758400000  # 2036-01-01
MAX_ELAPSED_NS = 20 * 365 * 86400 * 10**9


def _e7(lat_text: bytes, lon_text: bytes, length: int) -> dict | None:
    lat, lon = int(lat_text) / 1e7, int(lon_text) / 1e7
    if _valid(lat, lon) is False or (lat == 0 and lon == 0):
        return None
    return {"kind": "e7-pair", "provider": "", "latitude": _fmt(lat), "longitude": _fmt(lon), "length": length}


def _text_extra(data: bytes) -> Iterator[tuple[int, dict, bytes]]:
    """E7 pairs and map links: (start, fields, matched bytes)."""
    for match in E7_LAT.finditer(data):
        window = data[match.end():match.end() + PAIR_WINDOW]
        lon = E7_LON.search(window)
        if lon is None:
            continue
        fields = _e7(match.group("lat"), lon.group("lon"), match.end() + lon.end() - match.start())
        if fields is None:
            continue
        fields["time_utc"] = _near_time(data, match.start(), match.end() + lon.end())
        yield match.start(), fields, data[match.start():match.end() + lon.end()]
    for provider, pattern in MAP_LINKS:
        for match in pattern.finditer(data):
            fields = _pair(match.group("lat").decode("ascii"), match.group("lon").decode("ascii"), "map-link",
                           len(match.group(0)), provider)
            if fields is None or (float(fields["latitude"]) == 0 and float(fields["longitude"]) == 0):
                continue
            yield match.start(), fields, match.group(0)


NEAR_WHOLE = 1e-4   # a coordinate this close to a whole degree is far more often a constant than a fix


def _binary_plausible(lat: float, lon: float) -> bool:
    """Doubles read as a position: refuse the patterns that constants and other fields make.

    Rejected: either coordinate within 0.001 of zero, either within NEAR_WHOLE of a whole degree
    (12.000002, 2.00001), and a latitude equal to its longitude to six decimal places (18.00647, 18.00647).
    A real fix can be rejected too, rarely; the text layouts do not use these rules."""
    if abs(lat) < 1e-3 or abs(lon) < 1e-3:
        return False
    if abs(lat - round(lat)) < NEAR_WHOLE or abs(lon - round(lon)) < NEAR_WHOLE:
        return False
    return abs(lat - lon) >= 1e-6


def _scan_binary(chunk, data: bytes) -> Iterator[LocationCandidate]:
    import struct
    base = chunk.address
    for match in EPOCH_MS.finditer(data):
        t = match.start() - 4
        if t < 8 or (base + t) % 8 or t + 40 > len(data) or chunk.owns(t) is False:
            continue
        ms = struct.unpack_from("<q", data, t)[0]
        if not MIN_MS <= ms <= MAX_MS:
            continue
        elapsed = struct.unpack_from("<q", data, t - 8)[0]
        if not 10**9 <= elapsed <= MAX_ELAPSED_NS:
            continue
        lat, lon = struct.unpack_from("<dd", data, t + 24)
        if not (lat == lat and lon == lon) or _valid(lat, lon) is False:
            continue
        if not _binary_plausible(lat, lon):
            continue
        start = t - 8
        address = base + start
        yield LocationCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "binary",
                                "location-object", "", _fmt(lat), _fmt(lon), 48, data[start:start + 48].hex(),
                                _iso_from_ms(ms), f"{elapsed / 1e9:.3f}")


def _elapsed_after(data: bytes, end: int) -> str:
    if data[end - 1:end] == b"]":
        return ""
    window = data[end:end + 120]
    stop = window.find(b"]")
    found = ELAPSED.search(window if stop < 0 else window[:stop])
    return parse_elapsed(found.group("v").decode("ascii")) if found else ""


def _scan_text(chunk, data: bytes) -> Iterator[LocationCandidate]:
    for match in NMEA.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        fields = _nmea_candidate(match)
        if fields is None:
            continue
        address = chunk.address + start
        yield LocationCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "text",
                                matched=escape(match.group(0)[:MAX_TEXT].decode("utf-8", errors="replace")), **fields)
    for match in LOCATION_REC.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        fields = _pair(match.group("lat").decode("ascii"), match.group("lon").decode("ascii"), "location-record",
                       len(match.group(0)), match.group("prov").decode("ascii"))
        if fields is None:
            continue
        fields["since_boot_seconds"] = _elapsed_after(data, match.end())
        address = chunk.address + start
        yield LocationCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "text",
                                matched=escape(match.group(0)[:MAX_TEXT].decode("utf-8", errors="replace")), **fields)
    for start, fields, raw in _text_extra(data):
        if chunk.owns(start) is False:
            continue
        address = chunk.address + start
        yield LocationCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "text",
                                matched=escape(raw[:MAX_TEXT].decode("utf-8", errors="replace")), **fields)
    for match in JSON_PAIR.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        fields = _pair(match.group("lat").decode("ascii"), match.group("lon").decode("ascii"), "json-pair",
                       len(match.group(0)))
        if fields is None:
            continue
        address = chunk.address + start
        yield LocationCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "text",
                                matched=escape(match.group(0)[:MAX_TEXT].decode("utf-8", errors="replace")), **fields)
    for match in LAT_LABEL.finditer(data):
        start = match.start()
        if chunk.owns(start) is False:
            continue
        window = data[match.end():match.end() + PAIR_WINDOW]
        lon = LON_LABEL.search(window)
        if lon is None:
            continue
        fields = _pair(match.group("lat").decode("ascii"), lon.group(1).decode("ascii"), "labelled-pair",
                       match.end() + lon.end() - start)
        if fields is None:
            continue
        address = chunk.address + start
        yield LocationCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "text",
                                matched=escape(data[start:match.end()][:MAX_TEXT].decode("utf-8", errors="replace")), **fields)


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
    b"(" + re.escape(_interleaved("Location[")) + b"|" + re.escape(_interleaved("latitude"))
    + b"|" + re.escape(b'"\x00l\x00a\x00t\x00"\x00') + b"|" + re.escape(_interleaved("geo:"))
    + b"|" + re.escape(_interleaved("maps")) + b"|" + re.escape(_interleaved("\x213d"))
    + b"|" + re.escape(_interleaved("$G")) + b"[PNLA]\x00" + b")"
)


def _scan_utf16(chunk, data: bytes) -> Iterator[LocationCandidate]:
    for anchor in _UTF16_ANCHORS.finditer(data):
        start = anchor.start()
        if chunk.owns(start) is False:
            continue
        window = _utf16_window(data, start, 2 * MAX_TEXT)
        if window.startswith(b"$"):
            match = NMEA.match(window)
            fields = _nmea_candidate(match) if match else None
            if fields is not None:
                fields["length"] *= 2
                address = chunk.address + start
                yield LocationCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "text-utf16le",
                                        matched=escape(match.group(0)[:MAX_TEXT].decode("utf-8", errors="replace")), **fields)
            continue
        extra = next(iter(_text_extra(window)), None)
        if extra is not None and extra[0] < 2 * MAX_TEXT:
            address = chunk.address + start
            yield LocationCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "text-utf16le",
                                    matched=escape(extra[2][:MAX_TEXT].decode("utf-8", errors="replace")), **extra[1])
            continue
        for pattern in (LOCATION_REC, JSON_PAIR, LAT_LABEL):
            match = pattern.search(window)
            if match is None:
                continue
            fields = None
            if pattern is LOCATION_REC:
                fields = _pair(match.group("lat").decode("ascii"), match.group("lon").decode("ascii"), "location-record",
                               len(match.group(0)), match.group("prov").decode("ascii"))
                if fields is not None:
                    fields["since_boot_seconds"] = _elapsed_after(window, match.end())
            elif pattern is JSON_PAIR:
                fields = _pair(match.group("lat").decode("ascii"), match.group("lon").decode("ascii"), "json-pair",
                               len(match.group(0)))
            else:
                lon = LON_LABEL.search(window[match.end():match.end() + PAIR_WINDOW])
                if lon is None:
                    continue
                fields = _pair(match.group("lat").decode("ascii"), lon.group(1).decode("ascii"), "labelled-pair",
                               match.end() + lon.end())
            if fields is None:
                continue
            address = chunk.address + start
            yield LocationCandidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "text-utf16le",
                                    matched=escape(match.group(0)[:MAX_TEXT].decode("utf-8", errors="replace")), **fields)
            break


def find_location(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = 16 * 1024 * 1024,
    overlap: int = 64 * 1024,
    progress=None,
) -> Iterator[LocationCandidate]:
    """Yield each location candidate once, in image order per form within each chunk."""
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
        if "binary" in forms:
            yield from _scan_binary(chunk, data)
        done += chunk.own_end - chunk.own_start
        if progress:
            progress(done, total)
