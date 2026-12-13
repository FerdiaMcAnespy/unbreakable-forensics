"""Find Bluetooth devices (addresses and names) in a memory image.

Each recogniser matches one text layout that Android, its Bluetooth
service or its stack is known to produce. The layouts below are
documented in AOSP source:

* ``bonded-dump``: the ``dumpsys bluetooth_manager`` output of
  BluetoothManagerService, which prints ``Bonded devices:`` and then
  one line per device, ``address [TYPE] name`` with a type of BR/EDR,
  LE or DUAL (``???`` when unknown), and the ``Bluetooth Status``
  header above the adapter's own ``address:`` and ``name:`` lines;
* ``adapter-status``: the same dump's ``Bluetooth Status`` block
  (enabled, state, the adapter's address, the adapter's name);
* ``config-device``: the Bluetooth stack's bonded-device store
  (bt_config.conf, written by osi config.cc as INI-style sections
  ``[aa:bb:..]`` holding ``Name = x``, ``Aliase = y`` and
  ``DevClass = n`` entries), whether the file's page cache or a copy
  in the daemon holds it;
* ``config-adapter``: the ``[Adapter]`` section of the same store,
  which holds the phone's own Bluetooth name.

Text layouts are searched as 8-bit text and as UTF-16LE. Link keys,
PIN lengths and every other entry in the bonded-device store are
never read: the config recognisers look only at the section header,
``Name``, ``Aliase``, ``DevClass`` and ``Address`` entries, and the
matched text kept for each candidate stops at the end of the
recognised layout.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Callable, Iterator

from .lime import DEFAULT_CHUNK, DEFAULT_OVERLAP, MemoryImage

FORMS = ("text", "text-utf16le")
KINDS = (
    "bonded-dump",
    "adapter-status",
    "config-device",
    "config-adapter",
)
LABEL_FOR_KIND = {
    "bonded-dump": "Bonded device (service dump)",
    "adapter-status": "Adapter status (service dump)",
    "config-device": "Bonded device (bt_config.conf)",
    "config-adapter": "Adapter name (bt_config.conf)",
}
CSV_FIELDS = [
    "address_hex",
    "file_offset",
    "range_index",
    "form",
    "kind",
    "value",
    "device_address",
    "device_type",
    "device_class",
    "alias",
    "adapter_address",
    "enabled",
    "state",
    "length",
    "matched",
]
# What each kind suggests, in the report's words. None of them is proof of a connection at a given time.
MEANING = {
    "bonded-dump": "a service dump's list of the phone's bonded (paired) devices; the pairing was recorded by the Bluetooth service at some time, and the dump text can sit in memory long after it was written",
    "adapter-status": "a service dump's record of the phone's own Bluetooth adapter: enabled, state, address and name",
    "config-device": "an entry in the Bluetooth stack's bonded-device store (bt_config.conf); the device was bonded at some time",
    "config-adapter": "the phone's own Bluetooth name, as stored in the adapter section of the bonded-device store",
}
LIMITATIONS = [
    "A candidate is a byte sequence that matches a known layout. It is not proof that this phone paired with the device, or of when.",
    "A bonded-device entry or dump line shows the pairing was recorded by the Bluetooth service or stack at some time. It says nothing about any later connection.",
    "The bonded-device store and dumpsys output can be stale: an entry can remain after the device is removed or forgotten, and dump text can remain in memory after the state it describes has changed.",
    "Only the layouts listed in the module description are recognised. Other apps, other Android versions and vendor Bluetooth stacks may store devices in ways that are missed.",
    "UTF-16LE text is searched only for characters up to U+00FF, so a device name with other characters is missed in that form.",
    "Link keys, PIN lengths and every other entry in the bonded-device store are never extracted. The matched text kept for each candidate is only the recognised layout.",
    "Bare copies of a device name or address, with none of these layouts around them, are not reported, because nothing shows that they are Bluetooth devices.",
    "Candidates are not attributed to a process by this command. The run report adds the page owner from the RAM map where one exists, and that attribution has not been validated.",
    "The same device usually appears many times, in different buffers and processes. Counts are occurrences in the image, not pairings.",
]

MAC = rb"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}"
_TEXT_CHAR = rb"[^\r\n\x00]"
# BluetoothManagerService.dump() prints "Bonded devices:" then one line per device:
# " " + address + " [" + DEVICE_TYPE_NAMES[type] + "] " + name, with types BR/EDR, LE, DUAL (??? when unknown).
BOND_HEADER = re.compile(rb"Bonded devices:")
LINE_FEED = re.compile(rb"\r?\n")
DEVICE_LINE = re.compile(rb"[ \t]+(?P<address>" + MAC + rb") \[(?P<type>BR/EDR|LE|DUAL|\?\?\?)\] ?(?P<name>[^\r\n]{0,248})")
# The same dump's header block for the phone's own adapter.
ADAPTER_STATUS = re.compile(
    rb"Bluetooth Status\r?\n"
    rb" enabled: (?P<enabled>true|false)\r?\n"
    rb" state: (?P<state>[A-Za-z ]{2,24})\r?\n"
    rb" address: (?P<adapter_address>" + MAC + rb")\r?\n"
    rb" name: ?(?P<name>[^\r\n]{0,248})"
)
# osi config.cc writes each section as "[name]" followed by "key = value" lines and a blank line.
# section_t::Set appends a new key after the section's existing entries and config_save writes them in that order,
# so Name need not be the first entry: other "key = value" lines of the same section (no blank line) may come first.
_ENTRIES_BEFORE = rb"(?P<before>(?:[A-Za-z0-9_.-]{1,64} = " + _TEXT_CHAR + rb"{0,1024}\r?\n){0,64})"
_NAME_ENTRY = rb"(?P<entry>Name = (?P<name>" + _TEXT_CHAR + rb"{1,248}))"
CONFIG_DEVICE = re.compile(rb"(?P<header>\[(?P<address>" + MAC + rb")\]\r?\n)" + _ENTRIES_BEFORE + _NAME_ENTRY)
CONFIG_ADAPTER = re.compile(rb"(?P<header>\[Adapter\]\r?\n)" + _ENTRIES_BEFORE + _NAME_ENTRY)
# Entries read from the same section, before or after its Name line and before the section ends.
ALIAS = re.compile(rb"Aliase = (?P<alias>" + _TEXT_CHAR + rb"{1,248})")
DEV_CLASS = re.compile(rb"DevClass = (?P<devclass>-?[0-9]{1,10})")
ADAPTER_ADDRESS = re.compile(rb"Address = (?P<address>" + MAC + rb")")
SECTION = 2048  # how far after a section header to look for the section's other entries (bytes of 8-bit text)
MAX_TEXT = 1024  # longest text layout, in characters


@dataclass(frozen=True)
class BluetoothCandidate:
    address: int
    file_offset: int
    range_index: int
    form: str
    kind: str
    value: str = ""
    device_address: str = ""
    device_type: str = ""
    device_class: str = ""
    alias: str = ""
    adapter_address: str = ""
    enabled: str = ""
    state: str = ""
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


def valid_name(raw: bytes) -> bool:
    """1-248 octets, no control characters, not only spaces."""
    if not 1 <= len(raw) <= 248 or raw.strip(b" ") == b"":
        return False
    return all(b >= 0x20 and b != 0x7F for b in raw)


def escape(text: str) -> str:
    """Matched text as one printable line: control characters as \\xNN."""
    return "".join(ch if 0x20 <= ord(ch) < 0x7F or ord(ch) >= 0xA0 else f"\\x{ord(ch):02x}" for ch in text)


def _matched(match: re.Match) -> str:
    """The section header and its Name line; entries between them (a link key, perhaps) are never kept."""
    gap = b"...\n" if match.group("before") else b""
    return escape(_decode(match.group("header") + gap + match.group("entry")))


def _section_fields(data: bytes, at: int) -> dict:
    """``Aliase`` and ``DevClass`` entries from the section that starts at ``at``, or ``Address`` from the adapter section."""
    rest = data[at : at + SECTION]
    end = rest.find(b"\n\n")
    if end >= 0:
        rest = rest[:end]
    fields: dict = {}
    alias = ALIAS.search(rest)
    if alias:
        fields["alias"] = _decode(alias.group("alias"))
    dev_class = DEV_CLASS.search(rest)
    if dev_class:
        fields["device_class"] = dev_class.group("devclass").decode("ascii")
    adapter = ADAPTER_ADDRESS.search(rest)
    if adapter:
        fields["adapter_address"] = adapter.group("address").decode("ascii").lower()
    return fields


def _scan_text(chunk, data: bytes) -> Iterator[BluetoothCandidate]:
    for match in ADAPTER_STATUS.finditer(data):
        if chunk.owns(match.start()) is False:
            continue
        name_raw = match.group("name")
        if not valid_name(name_raw):
            continue
        address = chunk.address + match.start()
        yield BluetoothCandidate(
            address,
            chunk.mem_range.to_offset(address),
            chunk.mem_range.index,
            "text",
            "adapter-status",
            value=_decode(name_raw),
            adapter_address=match.group("adapter_address").decode("ascii").lower(),
            enabled=match.group("enabled").decode("ascii"),
            state=match.group("state").decode("ascii"),
            length=match.end() - match.start(),
            matched=escape(_decode(match.group(0))),
        )
    for pattern, kind in ((CONFIG_DEVICE, "config-device"), (CONFIG_ADAPTER, "config-adapter")):
        for match in pattern.finditer(data):
            if chunk.owns(match.start()) is False:
                continue
            if not valid_name(match.group("name")):
                continue
            fields = _section_fields(data, match.start())
            address = chunk.address + match.start()
            value = _decode(match.group("name"))
            device_address = match.group("address").decode("ascii").lower() if kind == "config-device" else ""
            yield BluetoothCandidate(
                address,
                chunk.mem_range.to_offset(address),
                chunk.mem_range.index,
                "text",
                kind,
                value=value or device_address,
                device_address=device_address,
                length=match.end() - match.start(),
                matched=_matched(match),
                **fields,
            )
    for header in BOND_HEADER.finditer(data):
        pos = header.end()
        while True:
            line_feed = LINE_FEED.match(data, pos)
            if line_feed is None:
                break
            line = DEVICE_LINE.match(data, line_feed.end())
            if line is None:
                break
            start = line_feed.end()
            if chunk.owns(start) is False:
                break
            name_raw = line.group("name")
            if name_raw and not valid_name(name_raw):
                break
            address = chunk.address + start
            yield BluetoothCandidate(
                address,
                chunk.mem_range.to_offset(address),
                chunk.mem_range.index,
                "text",
                "bonded-dump",
                value=_decode(name_raw) or line.group("address").decode("ascii").lower(),
                device_address=line.group("address").decode("ascii").lower(),
                device_type=line.group("type").decode("ascii"),
                length=line.end() - start,
                matched=escape(_decode(line.group(0))),
            )
            pos = line.end()


def _utf16_window(data: bytes, start: int, chars: int) -> bytes:
    """UTF-16LE text from ``start`` as 8-bit text, stopping at the first character above U+00FF."""
    out = bytearray()
    end = min(len(data) - 1, start + 2 * chars)
    for pos in range(start, end, 2):
        if data[pos + 1] != 0:
            break
        out.append(data[pos])
    return bytes(out)


def _scan_utf16(chunk, data: bytes) -> Iterator[BluetoothCandidate]:
    labels = [b"Bluetooth Status", b"Bonded devices:"]
    positions = {m.start() for label in labels for m in re.finditer(re.escape(label.decode("ascii").encode("utf-16le")), data)}
    # Anchor bt_config.conf UTF-16LE sections on the 14-byte "Name = " marker rather than a 2-byte "[".
    name_u16 = "Name = ".encode("utf-16le")
    for m in re.finditer(re.escape(name_u16), data):
        back = max(0, m.start() - 2 * (MAX_TEXT - 256))  # the Name line stays inside the window read from the header
        bracket = data.rfind(b"[\x00", back, m.start())
        if bracket >= 0 and (m.start() - bracket) % 2 == 0:
            positions.add(bracket)
    found: dict[tuple[int, str], BluetoothCandidate] = {}
    for start in sorted(positions):
        if chunk.owns(start) is False:
            continue
        window = _utf16_window(data, start, MAX_TEXT)
        # Find each layout again in the window, then double its measured span, as wifi.py does.
        for match in ADAPTER_STATUS.finditer(window):
            if not valid_name(match.group("name")):
                continue
            address = chunk.address + start + 2 * match.start()
            found.setdefault((address, "adapter-status"), BluetoothCandidate(
                address,
                chunk.mem_range.to_offset(address),
                chunk.mem_range.index,
                "text-utf16le",
                "adapter-status",
                value=_decode(match.group("name")),
                adapter_address=match.group("adapter_address").decode("ascii").lower(),
                enabled=match.group("enabled").decode("ascii"),
                state=match.group("state").decode("ascii"),
                length=2 * (match.end() - match.start()),
                matched=escape(_decode(match.group(0))),
            ))
        for pattern, kind in ((CONFIG_DEVICE, "config-device"), (CONFIG_ADAPTER, "config-adapter")):
            for match in pattern.finditer(window):
                if not valid_name(match.group("name")):
                    continue
                block = _utf16_window(data, start + 2 * match.start(), MAX_TEXT + SECTION)
                fields = _section_fields(block, 0)
                address = chunk.address + start + 2 * match.start()
                device_address = match.group("address").decode("ascii").lower() if kind == "config-device" else ""
                value = _decode(match.group("name"))
                found.setdefault((address, kind), BluetoothCandidate(
                    address,
                    chunk.mem_range.to_offset(address),
                    chunk.mem_range.index,
                    "text-utf16le",
                    kind,
                    value=value or device_address,
                    device_address=device_address,
                    length=2 * (match.end() - match.start()),
                    matched=_matched(match),
                    **fields,
                ))
        pos = window.find(b"Bonded devices:")
        if pos >= 0:
            after = pos + len(b"Bonded devices:")
            while True:
                line_feed = LINE_FEED.match(window, after)
                if line_feed is None:
                    break
                line = DEVICE_LINE.match(window, line_feed.end())
                if line is None:
                    break
                line_start = line_feed.end()
                name_raw = line.group("name")
                if name_raw and not valid_name(name_raw):
                    break
                address = chunk.address + start + 2 * line_start
                found.setdefault((address, "bonded-dump"), BluetoothCandidate(
                    address,
                    chunk.mem_range.to_offset(address),
                    chunk.mem_range.index,
                    "text-utf16le",
                    "bonded-dump",
                    value=_decode(name_raw) or line.group("address").decode("ascii").lower(),
                    device_address=line.group("address").decode("ascii").lower(),
                    device_type=line.group("type").decode("ascii"),
                    length=2 * (line.end() - line_start),
                    matched=escape(_decode(line.group(0))),
                ))
                after = line.end()
    for candidate in sorted(found.values(), key=lambda c: c.address):
        yield candidate


def find_bluetooth(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = DEFAULT_CHUNK,
    overlap: int = DEFAULT_OVERLAP,
    progress: Callable[[int, int], None] | None = None,
) -> Iterator[BluetoothCandidate]:
    """Yield each Bluetooth candidate once, in image order per form within each chunk."""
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


def devices(rows: list[dict]) -> list[dict]:
    """Group candidate rows by device (address, then name); adapter records are grouped by adapter address."""
    groups: dict[tuple[str, str], dict] = {}
    for row in rows:
        if row["kind"] in ("adapter-status", "config-adapter"):
            key = ("adapter", row.get("adapter_address") or row.get("value", ""))
            group = groups.setdefault(key, {"device_address": "", "adapter_address": row.get("adapter_address", ""), "names": {}, "kinds": {}, "rows": []})
        else:
            key = ("device", row.get("device_address", ""))
            group = groups.setdefault(key, {"device_address": row.get("device_address", ""), "adapter_address": "", "names": {}, "kinds": {}, "rows": []})
        group["rows"].append(row)
        group["kinds"][row["kind"]] = group["kinds"].get(row["kind"], 0) + 1
        name = row.get("value", "")
        if name:
            group["names"][name] = group["names"].get(name, 0) + 1
    out = list(groups.values())
    for group in out:
        group["names"] = dict(sorted(group["names"].items()))
        group["indicators"] = indicators(group)
    out.sort(key=lambda g: (-len(g["indicators"]), -len(g["rows"]), g["device_address"] or g["adapter_address"]))
    return out


def indicators(group: dict) -> list[str]:
    """Plain statements of what the candidates for one device suggest. None is proof of a connection at a time."""
    kinds, found = group["kinds"], []
    if kinds.get("config-device"):
        found.append("an entry in the bonded-device store (the pairing was recorded by the stack at some time)")
    if kinds.get("bonded-dump"):
        found.append("a service dump listing it as a bonded (paired) device")
    if kinds.get("adapter-status") or kinds.get("config-adapter"):
        found.append("a record of the phone's own Bluetooth adapter")
    return found
