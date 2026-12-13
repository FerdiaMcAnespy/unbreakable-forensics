"""Wi-Fi candidate search on synthetic images.

Every name and address here is invented. BSSIDs use the locally administered
02: prefix, and the IP address is built from parts so that no address appears
in the source as one string.
"""

import json
import random

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.wifi import CSV_FIELDS, channel_frequency, find_wifi, indicators, networks, valid_ssid

BASE = 0x30000000
AP1 = "02:a1:b2:c3:d4:01"
AP2 = "02:a1:b2:c3:d4:02"
OWN = "02:5e:00:00:00:99"
IP = ".".join(["192", "0", "2", "44"])  # TEST-NET-1 documentation range
SECRET = "ThisIsNotAKey-7731"

STATUS = f'SSID: "Labyrinth-Lab", BSSID: {AP1}, MAC: {OWN}, IP: /{IP}, Security type: 2, Supplicant state: COMPLETED, Wi-Fi standard: 11ac'
SCAN = f"SSID: Cafe Theseus, BSSID: {AP2}, capabilities: [WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS], level: -71, frequency: 5180, timestamp: 1"
POLL = 'network update SIGNAL_POLL "Labyrinth-Lab" ID: 2135320004 RSSI -50 txSpeed 433'
QS = 'qsDescription="Labyrinth-Lab",isTransient=false'
ASSOC = f"wlan0: Trying to associate with {AP2} (SSID='Cafe Theseus' freq=5180 MHz)"
CONNECTED = f"wlan0: CTRL-EVENT-CONNECTED - Connection to {AP1} completed [id=0 id_str=]"
FORMAT_STRING = "CTRL-EVENT-CONNECTED - Connection to %02x:%02x:%02x:%02x:%02x:%02x completed [id=%d]"
SAVED = (
    "<Network>\n<WifiConfiguration>\n"
    '<string name="ConfigKey">&quot;Knossos Home&quot;WPA_PSK</string>\n'
    '<string name="SSID">&quot;Knossos Home&quot;</string>\n'
    f'<string name="PreSharedKey">&quot;{SECRET}&quot;</string>\n'
    '<boolean name="HasEverConnected" value="true" />\n'
    "</WifiConfiguration>\n</Network>\n"
    "<Network>\n<WifiConfiguration>\n"
    '<string name="SSID">&quot;Ariadne Guest&quot;</string>\n'
    '<boolean name="HasEverConnected" value="false" />\n'
    "</WifiConfiguration>\n</Network>\n"
)


def beacon(ssid: bytes, channel: int | None = 6, follow: int = 0x07) -> bytes:
    rates = bytes([0x82, 0x84, 0x8B, 0x96, 0x24, 0x30, 0x48, 0x6C])
    body = b"\x00" + bytes([len(ssid)]) + ssid + b"\x01" + bytes([len(rates)]) + rates
    if channel is not None:
        body += b"\x03\x01" + bytes([channel])
    return body + bytes([follow, 0x06]) + b"GB\x20\x01\x0d\x14"


def image_of(tmp_path, pieces, size=0x40000, name="wifi.lime"):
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


def test_text_layouts_8bit(tmp_path):
    pieces = [(k, v.encode("latin-1")) for k, v in [("status", STATUS), ("scan", SCAN), ("poll", POLL), ("qs", QS), ("assoc", ASSOC), ("connected", CONNECTED)]]
    image, places = image_of(tmp_path, pieces)
    kinds = by_kind(find_wifi(image, ("text",)))
    status = kinds["wifi-status"][0]
    assert status.address == places["status"] + 0 and status.form == "text"
    assert (status.ssid, status.bssid, status.device_mac, status.ip, status.security, status.state) == ("Labyrinth-Lab", AP1, OWN, IP, "2", "COMPLETED")
    scan = kinds["scan-result"][0]
    assert (scan.ssid, scan.bssid, scan.level_dbm, scan.frequency_mhz) == ("Cafe Theseus", AP2, "-71", "5180")
    assert "WPA2-PSK" in scan.security
    assert kinds["signal-poll"][0].ssid == "Labyrinth-Lab" and kinds["signal-poll"][0].level_dbm == "-50"
    assert kinds["quick-settings"][0].ssid == "Labyrinth-Lab"
    assoc = kinds["supplicant-associate"][0]
    assert (assoc.ssid, assoc.bssid, assoc.frequency_mhz) == ("Cafe Theseus", AP2, "5180")
    assert kinds["supplicant-connected"][0].bssid == AP1 and kinds["supplicant-connected"][0].ssid == ""
    assert sum(len(v) for v in kinds.values()) == 6


def test_text_layouts_utf16le(tmp_path):
    image, places = image_of(tmp_path, [("status", STATUS.encode("utf-16le")), ("qs", QS.encode("utf-16le"))])
    found = list(find_wifi(image, ("text-utf16le",)))
    assert [(c.kind, c.form, c.ssid) for c in found] == [("wifi-status", "text-utf16le", "Labyrinth-Lab"), ("quick-settings", "text-utf16le", "Labyrinth-Lab")]
    assert found[0].address == places["status"] and found[0].length == 2 * len(STATUS.split(", Wi-Fi standard")[0])
    assert list(find_wifi(image, ("text",))) == []


def test_saved_networks_read_ever_connected_per_block_and_never_the_key(tmp_path):
    image, _ = image_of(tmp_path, [("saved", SAVED.encode("ascii")), ("saved16", SAVED.encode("utf-16le"))])
    found = [c for c in find_wifi(image) if c.kind == "saved-network"]
    assert [(c.form, c.ssid, c.security, c.ever_connected) for c in found] == [
        ("text", "Knossos Home", "", "true"),
        ("text", "Ariadne Guest", "", "false"),
        ("text-utf16le", "Knossos Home", "", "true"),
        ("text-utf16le", "Ariadne Guest", "", "false"),
    ]
    assert all(SECRET not in json.dumps(c.row()) for c in find_wifi(image))


def test_saved_network_config_key_after_the_ssid_gives_security(tmp_path):
    block = '<string name="SSID">&quot;Minos Hall&quot;</string>\n<string name="ConfigKey">&quot;Minos Hall&quot;SAE</string>\n</WifiConfiguration>'
    image, _ = image_of(tmp_path, [("saved", block.encode("ascii"))])
    (found,) = list(find_wifi(image))
    assert (found.ssid, found.security, found.ever_connected) == ("Minos Hall", "SAE", "")


def test_beacon_element_with_channel(tmp_path):
    image, places = image_of(tmp_path, [("beacon", beacon(b"Labyrinth-Lab"))])
    (found,) = [c for c in find_wifi(image, ("binary",))]
    assert (found.kind, found.ssid, found.channel, found.frequency_mhz) == ("beacon", "Labyrinth-Lab", "6", "2437")
    assert found.address == places["beacon"] and found.matched.startswith("000d")


def test_decoys_are_not_reported(tmp_path):
    decoys = [
        ("format", FORMAT_STRING.encode("ascii")),
        ("control", b'qsDescription="Bad\x01Name"'),
        ("spaces", b'qsDescription="   "'),
        ("toolong", b'qsDescription="' + b"A" * 33 + b'"'),
        ("unknown", b"SSID: <unknown ssid>, BSSID: 02:00:00:00:00:00, MAC: 02:00:00:00:00:00, Supplicant state: DISCONNECTED"),
        ("lonely-beacon", beacon(b"Echo", channel=None, follow=0x99)),
        ("control-beacon", beacon(b"Ec\x02o")),
        ("stray-byte-beacon", beacon(b"\xc0")),
        ("c1-control-beacon", beacon("Ec\u0085o".encode("utf-8"))),
    ]
    image, _ = image_of(tmp_path, decoys)
    assert list(find_wifi(image)) == []


def test_match_across_a_chunk_edge_is_reported_once(tmp_path):
    data = bytearray(2 * 1024 * 1024)
    edge = 1024 * 1024 - 20
    blob = STATUS.encode("ascii")
    data[edge : edge + len(blob)] = blob
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    found = list(find_wifi(MemoryImage(path), ("text",), chunk_size=1024 * 1024, overlap=64 * 1024))
    assert [(c.address, c.ssid) for c in found] == [(BASE + edge, "Labyrinth-Lab")]


def test_helpers():
    assert valid_ssid(b"x") and valid_ssid("Caf\u00e9".encode("utf-8"))
    assert valid_ssid(b"\xc0") and valid_ssid(b"\xc0", utf8=True) is False
    assert valid_ssid("Caf\u00e9".encode("utf-8"), utf8=True)
    assert valid_ssid(b"") is False and valid_ssid(b"a" * 33) is False and valid_ssid(b"a\x00b") is False
    assert channel_frequency(1) == 2412 and channel_frequency(14) == 2484 and channel_frequency(36) == 5180
    assert channel_frequency(0) is None and channel_frequency(200) is None
    with pytest.raises(ValueError):
        list(find_wifi(None, ("nonsense",)))


def test_networks_group_by_name_and_say_what_each_kind_shows():
    rows = [
        {"kind": "wifi-status", "ssid": "Labyrinth-Lab", "bssid": AP1, "state": "COMPLETED", "ever_connected": ""},
        {"kind": "signal-poll", "ssid": "Labyrinth-Lab", "bssid": "", "state": "", "ever_connected": ""},
        {"kind": "beacon", "ssid": "Cafe Theseus", "bssid": "", "state": "", "ever_connected": ""},
        {"kind": "supplicant-connected", "ssid": "", "bssid": AP1, "state": "", "ever_connected": ""},
    ]
    groups = networks(rows)
    assert [g["ssid"] for g in groups][0] == "Labyrinth-Lab"
    lab = groups[0]
    assert lab["bssids"] == {AP1: 1} and lab["kinds"] == {"wifi-status": 1, "signal-poll": 1}
    assert any("COMPLETED" in line for line in lab["indicators"])
    cafe = next(g for g in groups if g["ssid"] == "Cafe Theseus")
    assert cafe["indicators"] == ["seen in range (scan results or beacons), which is not a connection"]
    nameless = next(g for g in groups if g["ssid"] == "")
    assert nameless["bssids"] == {AP1: 1}
    assert indicators({"kinds": {"saved-network": 1}, "states": {}, "ever_connected": ["false"]}) == ["a saved network (no record of a connection found with it)"]


def test_cli_writes_outputs_and_keeps_the_image(tmp_path, capsys):
    image, _ = image_of(tmp_path, [("status", STATUS.encode("ascii")), ("beacon", beacon(b"Labyrinth-Lab")), ("saved", SAVED.encode("ascii"))])
    out = tmp_path / "case"
    assert main(["wifi", str(image.path), "--out", str(out), "--case", "T-WIFI", "--quiet"]) == 0
    result = json.loads((out / "wifi_candidates.json").read_text(encoding="utf-8"))
    assert result["integrity"]["unchanged"] is True and result["candidates"] == 4
    assert result["by_kind"] == {"wifi-status": 1, "saved-network": 2, "beacon": 1}
    assert [n["ssid"] for n in result["networks"]][0] == "Labyrinth-Lab"
    header = (out / "wifi_candidates.csv").read_text(encoding="utf-8").splitlines()[0]
    assert header.split(",") == CSV_FIELDS
    assert SECRET not in (out / "wifi_candidates.csv").read_text(encoding="utf-8")
    assert "network name(s)" in capsys.readouterr().out
    # A second run into the same folder is refused, so earlier outputs are kept.
    before = (out / "wifi_candidates.json").read_bytes()
    assert main(["wifi", str(image.path), "--out", str(out), "--quiet"]) != 0
    assert (out / "wifi_candidates.json").read_bytes() == before
