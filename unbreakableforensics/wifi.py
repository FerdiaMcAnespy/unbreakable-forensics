"""Find Wi-Fi network names (SSIDs) and access-point addresses (BSSIDs) in a memory image.

Each recogniser matches one text or binary layout that Android, its Wi-Fi
service or wpa_supplicant is known to produce. The layouts below were
checked against an Android 14 emulator image (pilot P1 sandbox copy, network
"AndroidWifi") or are documented in AOSP source:

* ``wifi-status``: ``WifiInfo.toString()``, ``SSID: "name", BSSID: aa:bb:..,
  MAC: .., IP: /.., Security type: n, Supplicant state: STATE``;
* ``scan-result``: ``ScanResult.toString()``, ``SSID: name, BSSID: ..,
  capabilities: [..], level: n, frequency: n``;
* ``signal-poll``: ``network update SIGNAL_POLL "name" ID: n RSSI n``;
* ``quick-settings``: the System UI label ``qsDescription="name"``;
* ``saved-network``: WifiConfigStore XML, ``<string name="SSID">&quot;name&quot;</string>``,
  with ``ConfigKey`` (security type) and ``HasEverConnected`` from the same block;
* ``supplicant-associate`` and ``supplicant-connected``: wpa_supplicant log lines
  ``Trying to associate with .. (SSID='name' freq=n MHz)`` and
  ``CTRL-EVENT-CONNECTED - Connection to .. completed``;
* ``beacon``: an 802.11 SSID element followed by a supported-rates element
  (and, if present, the channel), as in beacon and probe-response frames.

Text layouts are searched as 8-bit text (ASCII, or Latin-1 as ART stores
compressed Java strings) and as UTF-16LE. Passwords and keys are never read:
the saved-network recogniser looks only at the SSID, ConfigKey and
HasEverConnected entries, and the matched text kept for each candidate stops
at the end of the recognised layout.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Callable, Iterator

from .lime import DEFAULT_CHUNK, DEFAULT_OVERLAP, MemoryImage

FORMS = ("text", "text-utf16le", "binary")
KINDS = (
    "wifi-status",
    "scan-result",
    "signal-poll",
    "quick-settings",
    "saved-network",
    "supplicant-associate",
    "supplicant-connected",
    "beacon",
)
CSV_FIELDS = [
    "address_hex",
    "address",
    "file_offset",
    "range_index",
    "form",
    "kind",
    "ssid",
    "bssid",
    "state",
    "security",
    "frequency_mhz",
    "channel",
    "level_dbm",
    "ever_connected",
    "device_mac",
    "ip",
    "length",
    "matched",
]
# What each kind suggests, in the report's words. None of them is proof of a connection at a given time.
MEANING = {
    "wifi-status": "the Wi-Fi service's record of its current network (WifiInfo); its supplicant state says whether it was connected when written",
    "scan-result": "the network was in range during a scan, which is not a connection",
    "signal-poll": "the Wi-Fi service measured the signal of the network it was using",
    "quick-settings": "the network name as shown in the quick-settings panel",
    "saved-network": "an entry in the saved-network store (WifiConfigStore)",
    "supplicant-associate": "wpa_supplicant tried to join this network",
    "supplicant-connected": "wpa_supplicant reported a completed connection to this access point; the line holds no name",
    "beacon": "a beacon or probe response from the access point: the network was in range, which is not a connection",
}
LIMITATIONS = [
    "A candidate is a byte sequence that matches a known layout. It is not proof that this phone connected to the network, or of when.",
    "A saved network (WifiConfigStore entry) shows the network was saved on the phone. HasEverConnected=true says the Wi-Fi service had recorded a connection at some time, not when.",
    "Scan results and beacons show a network was in range of the phone at some time. They are not connections.",
    "Only the layouts listed in the module description are recognised. Other apps, other Android versions and vendor Wi-Fi stacks may store network names in ways that are missed.",
    "UTF-16LE text is searched only for characters up to U+00FF, so a network name with other characters is missed in that form. Hidden networks (empty SSID) are not reported.",
    "In beacons, network names that are not valid UTF-8 are not reported, because stray bytes in a beacon-like layout are far more likely than such a name. A real network with such a name would be missed in that layout.",
    "Bare copies of a network name, with none of these layouts around them, are not reported, because nothing shows that they are Wi-Fi names.",
    "Passwords and keys are never extracted. The matched text kept for each candidate is only the recognised layout.",
    "Candidates are not attributed to a process by this command. The run report adds the page owner from the RAM map where one exists, and that attribution has not been validated.",
    "The same network usually appears many times, in different buffers and processes. Counts are occurrences in the image, not connections.",
]

MAC = rb"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}"
_TEXT_CHAR = rb"[^\"\x00-\x1f\x7f]"
PATTERNS: dict[str, bytes] = {
    "wifi-status": rb'SSID: "(?P<ssid>' + _TEXT_CHAR + rb'{1,32}?)", BSSID: (?P<bssid>' + MAC + rb")"
    rb"(?:, MAC: (?P<device_mac>" + MAC + rb"))?"
    rb"(?:, IP: /?(?P<ip>[0-9]{1,3}(?:\.[0-9]{1,3}){3}))?"
    rb"(?:, Security type: (?P<security>-?[0-9]{1,3}))?"
    rb"(?:, Supplicant state: (?P<state>[A-Z_]{4,24}))?",
    "scan-result": rb"SSID: (?P<ssid>[^,\"\x00-\x1f\x7f]{1,32}?), BSSID: (?P<bssid>" + MAC + rb")"
    rb", capabilities: (?P<security>[\x20-\x2b\x2d-\x7e]{0,160}), level: (?P<level>-?[0-9]{1,3}), frequency: (?P<frequency>[0-9]{4})",
    "signal-poll": rb'network update SIGNAL_POLL "(?P<ssid>' + _TEXT_CHAR + rb'{1,32}?)"(?: ID: -?[0-9]{1,12})?(?: RSSI (?P<level>-?[0-9]{1,3}))?',
    "quick-settings": rb'qsDescription="(?P<ssid>' + _TEXT_CHAR + rb'{1,32}?)"',
    "saved-network": rb'<string name="SSID">&quot;(?P<ssid>[^&<\x00-\x1f]{1,32}?)&quot;</string>',
    "supplicant-associate": rb"Trying to associate with (?:SSID '(?P<ssid2>[^'\x00-\x1f]{1,32})'|(?P<bssid>" + MAC + rb") \(SSID='(?P<ssid>[^'\x00-\x1f]{1,32}?)' freq=(?P<frequency>[0-9]{4}) MHz\))",
    "supplicant-connected": rb"CTRL-EVENT-CONNECTED - Connection to (?P<bssid>" + MAC + rb") completed",
}
TEXT_KINDS = tuple(PATTERNS)
ANCHORS = {kind: re.match(rb"[A-Za-z_ <=\-]+", pattern).group(0) for kind, pattern in PATTERNS.items()}
COMPILED = {kind: re.compile(pattern) for kind, pattern in PATTERNS.items()}
# One search per form for all text layouts: the alternation of their fixed starts.
ANCHOR_TEXT = re.compile(b"|".join(re.escape(a) for a in sorted(set(ANCHORS.values()), key=len, reverse=True)))
ANCHOR_UTF16 = re.compile(
    b"|".join(re.escape(a.decode("ascii").encode("utf-16le")) for a in sorted(set(ANCHORS.values()), key=len, reverse=True))
)
MAX_TEXT = 512  # longest text layout, in characters
SAVED_BLOCK = 6144  # how far after a saved SSID to look for its ConfigKey and HasEverConnected (bytes of 8-bit text)
CONFIG_KEY = re.compile(rb'<string name="ConfigKey">&quot;[^<]{0,96}&quot;(?P<security>[A-Z0-9_]{2,24})</string>')
EVER = re.compile(rb'<boolean name="HasEverConnected" value="(?P<value>true|false)" ?/>')
BLOCK_END = re.compile(rb"</WifiConfiguration>|</Network>")

# 802.11 supported-rates values (500 kb/s units), with or without the "basic rate" bit.
_RATES = (2, 3, 4, 6, 9, 11, 12, 18, 22, 24, 27, 36, 44, 48, 54, 66, 72, 96, 108)
RATE_BYTES = frozenset(_RATES) | frozenset(r | 0x80 for r in _RATES)
_RATE_CLASS = b"".join(re.escape(bytes([b])) for b in sorted(RATE_BYTES))
# Elements that commonly follow the rates in a beacon: DS parameter, TIM, country, BSS load, ERP, HT capabilities,
# RSN, extended rates, HT operation, RM capabilities, extended capabilities, VHT, vendor-specific, extension.
NEXT_ELEMENTS = frozenset([0x03, 0x05, 0x07, 0x0B, 0x2A, 0x2D, 0x30, 0x32, 0x3D, 0x46, 0x7F, 0xBF, 0xDD, 0xFF])
BEACON_RATES = re.compile(b"\\x01(?P<n>[\\x04-\\x0c])(?P<rates>[" + _RATE_CLASS + b"]{4,12})", re.DOTALL)


@dataclass(frozen=True)
class WifiCandidate:
    address: int
    file_offset: int
    range_index: int
    form: str
    kind: str
    ssid: str = ""
    bssid: str = ""
    state: str = ""
    security: str = ""
    frequency_mhz: str = ""
    channel: str = ""
    level_dbm: str = ""
    ever_connected: str = ""
    device_mac: str = ""
    ip: str = ""
    length: int = 0
    matched: str = ""

    def row(self) -> dict:
        row = asdict(self)
        return {"address_hex": f"{self.address:#x}", **{key: row[key] for key in CSV_FIELDS if key != "address_hex"}}


def _decode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def valid_ssid(raw: bytes, utf8: bool = False) -> bool:
    """1-32 octets, no control characters, not only spaces.

    With ``utf8`` (used for beacons), the name must also be valid UTF-8. The
    standard allows any octets, but in a binary beacon-like layout a name that
    is not valid UTF-8 (such as one stray byte 0xC0) is far more likely to be
    unrelated bytes. Text layouts are already anchored by their labels, and
    UTF-16LE text arrives here as 8-bit text, so they keep the plain check.
    """
    if not 1 <= len(raw) <= 32 or raw.strip(b" ") == b"":
        return False
    if all(b >= 0x20 and b != 0x7F for b in raw) is False:
        return False
    if utf8:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return False
        return all(ord(ch) >= 0x20 and not 0x7F <= ord(ch) < 0xA0 for ch in text)
    return True


def channel_frequency(channel: int) -> int | None:
    if 1 <= channel <= 13:
        return 2407 + 5 * channel
    if channel == 14:
        return 2484
    if 32 <= channel <= 177:
        return 5000 + 5 * channel
    return None


def escape(text: str) -> str:
    """Matched text as one printable line: control characters as \\xNN."""
    return "".join(ch if 0x20 <= ord(ch) < 0x7F or ord(ch) >= 0xA0 else f"\\x{ord(ch):02x}" for ch in text)


def _text_candidate(kind: str, match: re.Match, block: bytes, at: int) -> dict | None:
    """Fields from one text match; ``block`` is the 8-bit text the match was made in, ``at`` its end."""
    groups = {k: v for k, v in match.groupdict().items() if v is not None}
    ssid_raw = groups.get("ssid") or groups.get("ssid2") or b""
    if kind != "supplicant-connected" and not valid_ssid(ssid_raw):
        return None
    fields = {
        "ssid": _decode(ssid_raw),
        "bssid": groups.get("bssid", b"").decode("ascii").lower(),
        "state": groups.get("state", b"").decode("ascii"),
        "security": _decode(groups.get("security", b"")),
        "frequency_mhz": groups.get("frequency", b"").decode("ascii"),
        "level_dbm": groups.get("level", b"").decode("ascii"),
        "device_mac": groups.get("device_mac", b"").decode("ascii").lower(),
        "ip": groups.get("ip", b"").decode("ascii"),
    }
    if kind == "saved-network":
        rest = block[at : at + SAVED_BLOCK]
        end = BLOCK_END.search(rest)
        if end:
            rest = rest[: end.start()]
        key = CONFIG_KEY.search(rest)
        if key:
            fields["security"] = key.group("security").decode("ascii")
        ever = EVER.search(rest)
        if ever:
            fields["ever_connected"] = ever.group("value").decode("ascii")
    return fields


def _scan_text(chunk, data: bytes) -> Iterator[WifiCandidate]:
    for anchor in ANCHOR_TEXT.finditer(data):
        start = anchor.start()
        if chunk.owns(start) is False:
            continue
        for kind, pattern in COMPILED.items():
            if data.startswith(ANCHORS[kind], start) is False:
                continue
            match = pattern.match(data, start, start + MAX_TEXT)
            if match is None:
                continue
            fields = _text_candidate(kind, match, data, match.end())
            if fields is None:
                continue
            address = chunk.address + start
            yield WifiCandidate(
                address,
                chunk.mem_range.to_offset(address),
                chunk.mem_range.index,
                "text",
                kind,
                length=match.end() - start,
                matched=escape(_decode(match.group(0))),
                **fields,
            )
            break


def _utf16_window(data: bytes, start: int, chars: int) -> bytes:
    """UTF-16LE text from ``start`` as 8-bit text, stopping at the first character above U+00FF."""
    out = bytearray()
    end = min(len(data) - 1, start + 2 * chars)
    for pos in range(start, end, 2):
        if data[pos + 1] != 0:
            break
        out.append(data[pos])
    return bytes(out)


def _scan_utf16(chunk, data: bytes) -> Iterator[WifiCandidate]:
    for anchor in ANCHOR_UTF16.finditer(data):
        start = anchor.start()
        if chunk.owns(start) is False:
            continue
        window = _utf16_window(data, start, MAX_TEXT)
        for kind, pattern in COMPILED.items():
            if window.startswith(ANCHORS[kind]) is False:
                continue
            match = pattern.match(window)
            if match is None:
                continue
            block = window
            if kind == "saved-network":
                block = _utf16_window(data, start, MAX_TEXT + SAVED_BLOCK)
            fields = _text_candidate(kind, match, block, match.end())
            if fields is None:
                continue
            address = chunk.address + start
            yield WifiCandidate(
                address,
                chunk.mem_range.to_offset(address),
                chunk.mem_range.index,
                "text-utf16le",
                kind,
                length=2 * match.end(),
                matched=escape(_decode(match.group(0))),
                **fields,
            )
            break


def _scan_beacons(chunk, data: bytes) -> Iterator[WifiCandidate]:
    for match in BEACON_RATES.finditer(data):
        rates_at = match.start()
        count = match.group("n")[0]
        if len(match.group("rates")) < count:
            continue
        best = None
        for size in range(32, 0, -1):
            ssid_at = rates_at - size
            if ssid_at - 2 < 0 or data[ssid_at - 2] != 0 or data[ssid_at - 1] != size:
                continue
            raw = data[ssid_at:rates_at]
            if valid_ssid(raw, utf8=True):
                best = (ssid_at - 2, raw)
                break
        if best is None or chunk.owns(best[0]) is False:
            continue
        start, raw = best
        end = rates_at + 2 + count
        channel = ""
        frequency = ""
        if data[end : end + 2] == b"\x03\x01" and end + 2 < len(data):
            number = data[end + 2]
            mhz = channel_frequency(number)
            if mhz:
                channel, frequency = str(number), str(mhz)
                end += 3
        if end + 2 > len(data) or data[end] not in NEXT_ELEMENTS:
            continue  # a beacon carries further elements after these; a lone pair is too weak
        address = chunk.address + start
        yield WifiCandidate(
            address,
            chunk.mem_range.to_offset(address),
            chunk.mem_range.index,
            "binary",
            "beacon",
            ssid=_decode(raw),
            channel=channel,
            frequency_mhz=frequency,
            length=end - start,
            matched=data[start:end].hex(),
        )


def find_wifi(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = DEFAULT_CHUNK,
    overlap: int = DEFAULT_OVERLAP,
    progress: Callable[[int, int], None] | None = None,
) -> Iterator[WifiCandidate]:
    """Yield each Wi-Fi candidate once, in image order per form within each chunk."""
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
            yield from _scan_beacons(chunk, data)
        done += chunk.own_end - chunk.own_start
        if progress:
            progress(done, total)


def networks(rows: list[dict]) -> list[dict]:
    """Group candidate rows by network name; rows with no name (supplicant-connected) are grouped by BSSID."""
    groups: dict[tuple[str, str], dict] = {}
    for row in rows:
        key = ("ssid", row["ssid"]) if row.get("ssid") else ("bssid", row.get("bssid", ""))
        group = groups.setdefault(key, {"ssid": row.get("ssid", ""), "bssids": {}, "kinds": {}, "states": {}, "rows": [], "ever_connected": set()})
        group["rows"].append(row)
        group["kinds"][row["kind"]] = group["kinds"].get(row["kind"], 0) + 1
        if row.get("bssid"):
            group["bssids"][row["bssid"]] = group["bssids"].get(row["bssid"], 0) + 1
        if row.get("state"):
            group["states"][row["state"]] = group["states"].get(row["state"], 0) + 1
        if row.get("ever_connected"):
            group["ever_connected"].add(row["ever_connected"])
    out = list(groups.values())
    for group in out:
        group["ever_connected"] = sorted(group["ever_connected"])
        group["indicators"] = indicators(group)
    out.sort(key=lambda g: (-len(g["indicators"]), -len(g["rows"]), g["ssid"]))
    return out


def indicators(group: dict) -> list[str]:
    """Plain statements of what the candidates for one network suggest. None is proof of a connection at a time."""
    kinds, found = group["kinds"], []
    if group["states"].get("COMPLETED"):
        found.append("a Wi-Fi status record with supplicant state COMPLETED (connected when that record was written)")
    if kinds.get("signal-poll"):
        found.append("signal checks of this network by the Wi-Fi service")
    if kinds.get("quick-settings"):
        found.append("the name shown in the quick-settings panel")
    if "true" in group["ever_connected"]:
        found.append("a saved network with HasEverConnected=true")
    elif kinds.get("saved-network"):
        found.append("a saved network (no record of a connection found with it)")
    if kinds.get("supplicant-associate"):
        found.append("wpa_supplicant tried to join it")
    if kinds.get("supplicant-connected"):
        found.append("wpa_supplicant reported a completed connection to this access point")
    if kinds.get("scan-result") or kinds.get("beacon"):
        found.append("seen in range (scan results or beacons), which is not a connection")
    return found
