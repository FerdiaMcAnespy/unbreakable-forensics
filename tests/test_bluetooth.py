"""Bluetooth candidate search on synthetic images.

Every name and address here is invented. Device addresses use the
locally administered 02: prefix, and no real pairing is implied.
"""

import json

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.bluetooth import CSV_FIELDS, devices, find_bluetooth, indicators, valid_name

BASE = 0x30000000
BUDS = "02:b1:4d:5e:f6:01"
WATCH = "02:b1:4d:5e:f6:02"
ADAPTER = "02:70:00:00:00:21"
LINK_KEY = "A1B2C3D4E5F60718293A4B5C6D7E8F90"  # invented; must never appear in an output

DUMP = (
    "Bluetooth Status\n"
    " enabled: true\n"
    " state: ON\n"
    f" address: {ADAPTER}\n"
    " name: Labyrinth Phone\n"
    "\n"
    "Bonded devices:\n"
    f" {BUDS} [BR/EDR] Labyrinth Buds\n"
    f" {WATCH} [DUAL] \n"
)
CONFIG = (
    "Info\n"
    " File generated something\n"
    "\n"
    f"[{BUDS}]\n"
    "Name = Labyrinth Buds\n"
    "Aliase = My Buds\n"
    "DevClass = 5871259\n"
    f"LinkKey = {LINK_KEY}\n"
    "LinkKeyType = 4\n"
    "\n"
)
ADAPTER_CONFIG = f"[Adapter]\nName = Labyrinth Phone\nAddress = {ADAPTER}\n\n"


def image_of(tmp_path, pieces, size=0x40000, name="bluetooth.lime"):
    import random

    rng = random.Random(7)
    data = bytearray(rng.randbytes(size))
    places = {}
    at = 0x1000
    for label, blob in pieces:
        data[at : at + len(blob)] = blob
        places[label] = BASE + at
        at += len(blob) + 0x800
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path), places


def by_kind(found):
    out = {}
    for c in found:
        out.setdefault(c.kind, []).append(c)
    return out


def test_text_layouts(tmp_path):
    image, places = image_of(tmp_path, [("dump", DUMP.encode("ascii")), ("config", CONFIG.encode("ascii")), ("adapter", ADAPTER_CONFIG.encode("ascii"))])
    kinds = by_kind(find_bluetooth(image, ("text",)))
    status = kinds["adapter-status"][0]
    assert status.address == places["dump"]
    assert (status.value, status.adapter_address, status.enabled, status.state) == ("Labyrinth Phone", ADAPTER, "true", "ON")
    bonded = sorted(kinds["bonded-dump"], key=lambda c: c.device_address)
    assert [(c.device_address, c.device_type, c.value) for c in bonded] == [(BUDS, "BR/EDR", "Labyrinth Buds"), (WATCH, "DUAL", WATCH)]
    assert bonded[0].address == places["dump"] + DUMP.index(BUDS) - 1  # the line starts with its space
    config = kinds["config-device"][0]
    assert (config.device_address, config.value, config.alias, config.device_class) == (BUDS, "Labyrinth Buds", "My Buds", "5871259")
    assert config.address == places["config"] + CONFIG.index("[" + BUDS + "]")
    adapter = kinds["config-adapter"][0]
    assert (adapter.value, adapter.adapter_address) == ("Labyrinth Phone", ADAPTER)
    assert sum(len(v) for v in kinds.values()) == 5


def test_link_key_is_never_read(tmp_path):
    image, _ = image_of(tmp_path, [("config", CONFIG.encode("ascii"))])
    assert all(LINK_KEY not in json.dumps(c.row()) for c in find_bluetooth(image))


def test_utf16le_layouts(tmp_path):
    image, places = image_of(tmp_path, [("dump", DUMP.encode("utf-16le")), ("config", CONFIG.encode("utf-16le"))])
    found = list(find_bluetooth(image, ("text-utf16le",)))
    assert sorted(c.kind for c in found) == ["adapter-status", "bonded-dump", "bonded-dump", "config-device"]
    status = [c for c in found if c.kind == "adapter-status"][0]
    assert (status.form, status.value, status.adapter_address) == ("text-utf16le", "Labyrinth Phone", ADAPTER)
    assert status.address == places["dump"]
    buds = [c for c in found if c.kind == "bonded-dump" and c.device_address == BUDS][0]
    assert buds.value == "Labyrinth Buds"
    config = [c for c in found if c.kind == "config-device"][0]
    assert (config.value, config.alias, config.device_class) == ("Labyrinth Buds", "My Buds", "5871259")
    assert list(find_bluetooth(image, ("text",))) == []


def test_decoys_are_not_reported(tmp_path):
    decoys = [
        ("bare", b"Name = Labyrinth Buds\n"),
        ("no-name", b"[" + BUDS.encode() + b"]\nDevClass = 5871259\n\n"),
        ("spaces", b"[" + BUDS.encode() + b"]\nName =    \n\n"),
        ("stray-line", b"Bonded devices:\nnot a device line\n"),
        ("wrong-type", b"Bonded devices:\n " + BUDS.encode() + b" [WEIRD] Labyrinth Buds\n"),
        ("ini-other", b"[Adapter]\nVersion = 2\n\n"),
        ("lonely-status", b"Bluetooth Status\n enabled: true\n state: ON\n"),
    ]
    image, _ = image_of(tmp_path, decoys)
    assert list(find_bluetooth(image)) == []


def test_match_across_a_chunk_edge_is_reported_once(tmp_path):
    data = bytearray(2 * 1024 * 1024)
    edge = 1024 * 1024 - 20
    blob = DUMP.encode("ascii")
    data[edge : edge + len(blob)] = blob
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    found = list(find_bluetooth(MemoryImage(path), ("text",), chunk_size=1024 * 1024, overlap=64 * 1024))
    assert sorted((c.kind, c.value or c.device_address) for c in found) == [
        ("adapter-status", "Labyrinth Phone"),
        ("bonded-dump", WATCH),  # no name, so its value is the address
        ("bonded-dump", "Labyrinth Buds"),
    ]


def test_helpers():
    assert valid_name(b" Labyrinth Buds ") and valid_name(b"x" * 248)
    assert valid_name(b"") is False and valid_name(b"   ") is False and valid_name(b"x" * 249) is False
    assert valid_name(b"bad\x01name") is False and valid_name(b"bad\x7fname") is False
    with pytest.raises(ValueError):
        list(find_bluetooth(None, ("nonsense",)))


def test_devices_group_by_address_and_say_what_each_kind_shows():
    rows = [
        {"kind": "config-device", "device_address": BUDS, "adapter_address": "", "value": "Labyrinth Buds"},
        {"kind": "bonded-dump", "device_address": BUDS, "adapter_address": "", "value": "Labyrinth Buds"},
        {"kind": "bonded-dump", "device_address": WATCH, "adapter_address": "", "value": ""},
        {"kind": "adapter-status", "device_address": "", "adapter_address": ADAPTER, "value": "Labyrinth Phone"},
    ]
    groups = devices(rows)
    buds = next(g for g in groups if g["device_address"] == BUDS)
    assert buds["names"] == {"Labyrinth Buds": 2} and buds["kinds"] == {"config-device": 1, "bonded-dump": 1}
    assert any("bonded-device store" in line for line in buds["indicators"])
    watch = next(g for g in groups if g["device_address"] == WATCH)
    assert watch["indicators"] == ["a service dump listing it as a bonded (paired) device"]
    adapter = next(g for g in groups if g["adapter_address"] == ADAPTER)
    assert adapter["indicators"] == ["a record of the phone's own Bluetooth adapter"]
    assert indicators({"kinds": {"config-adapter": 1}}) == ["a record of the phone's own Bluetooth adapter"]


def test_cli_writes_outputs_and_keeps_the_image(tmp_path, capsys):
    image, _ = image_of(tmp_path, [("dump", DUMP.encode("ascii")), ("config", CONFIG.encode("ascii"))])
    out = tmp_path / "case"
    assert main(["bluetooth", str(image.path), "--out", str(out), "--case", "T-BT", "--quiet"]) == 0
    result = json.loads((out / "bluetooth_candidates.json").read_text(encoding="utf-8"))
    assert result["integrity"]["unchanged"] is True and result["candidates"] == 4
    assert result["by_kind"] == {"adapter-status": 1, "bonded-dump": 2, "config-device": 1}
    header = (out / "bluetooth_candidates.csv").read_text(encoding="utf-8").splitlines()[0]
    assert header.split(",") == CSV_FIELDS
    assert LINK_KEY not in (out / "bluetooth_candidates.csv").read_text(encoding="utf-8")
    assert "device(s)" in capsys.readouterr().out
    # A second run into the same folder is refused, so earlier outputs are kept.
    before = (out / "bluetooth_candidates.json").read_bytes()
    assert main(["bluetooth", str(image.path), "--out", str(out), "--quiet"]) != 0
    assert (out / "bluetooth_candidates.json").read_bytes() == before


def test_a_section_whose_name_is_not_its_first_entry_is_found_without_its_other_entries(tmp_path):
    # config.cc keeps entries in the order they were set and writes them in that order
    section = f"[{BUDS}]\nTimestamp = 1794225661\nLinkKey = {LINK_KEY}\nDevClass = 5871259\nName = Labyrinth Buds\nAliase = My Buds\n\n"
    adapter = f"[Adapter]\nAddress = {ADAPTER}\nName = Labyrinth Phone\n\n"
    image, places = image_of(tmp_path, [("t", section.encode()), ("a", adapter.encode()),
                                        ("u", section.encode("utf-16-le")), ("blank", f"[{WATCH}]\nDevType = 1\n\nName = Other\n\n".encode())])
    found = list(find_bluetooth(image))
    assert [(c.form, c.kind, c.address, c.value) for c in found] == [
        ("text", "config-device", places["t"], "Labyrinth Buds"),
        ("text", "config-adapter", places["a"], "Labyrinth Phone"),
        ("text-utf16le", "config-device", places["u"], "Labyrinth Buds"),
    ]
    assert found[0].device_address == BUDS and found[0].device_class == "5871259" and found[0].alias == "My Buds"
    assert found[2].device_class == "5871259" and found[2].length == 2 * found[0].length
    assert found[1].adapter_address == ADAPTER
    # the entries between the header and the Name line are not kept
    assert found[0].matched == f"[{BUDS}]\\x0a...\\x0aName = Labyrinth Buds"
    assert all(LINK_KEY not in c.matched and "Timestamp" not in c.matched for c in found)
