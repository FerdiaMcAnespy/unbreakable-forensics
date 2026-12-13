"""Location candidates on synthetic images."""

import json
import random

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.location import (
    CSV_FIELDS,
    KINDS,
    LIMITATIONS,
    _dms_to_decimal,
    _fmt,
    find_location,
)

BASE = 0x30000000

# Leeds, about: 53.80 decimal, -1.55 decimal.
GGA = "$GPGGA,120000.00,5348.0000,N,00133.0000,W,1,08,0.9,50.0,M,0.0,M,,"
RMC = "$GNRMC,120000.00,A,5348.0000,N,00133.0000,W,0.5,0.0,081126,,,A"
LOC_REC = "Location[gps 53.800000,-1.550000 acc=20 et=+1h30m0s]"
LABELLED = 'latitude="53.8" longitude="-1.55"'
JSONP = '{"lat": 53.8, "lng": -1.55}'

KNOWN = [GGA, RMC, LOC_REC, LABELLED, JSONP]

# Sentences and pairs that must not be reported.
DECOYS = [
    "$GPGGA,120000.00,5348.0000,N,00133.0000,W,0,08,0.9,50.0,M,0.0,M,,",   # no fix (quality 0)
    "$GPRMC,120000.00,V,5348.0000,N,00133.0000,W,0.5,0.0,081126,,,A",      # void status
    "$GPGGA,120000.00,9348.0000,N,00133.0000,W,1,08,0.9,50.0,M,0.0,M,,",   # latitude over 90
    "$GPGGA,120000.00,5360.0000,N,00133.0000,W,1,08,0.9,50.0,M,0.0,M,,",   # 60 minutes
    "$GPGGA,120000.00,5348.0000,Q,00133.0000,W,1,08,0.9,50.0,M,0.0,M,,",   # bad hemisphere
    "latitude=200.0 longitude=200.0",                                        # out of range
    "latitude=53.8",                                                        # no longitude near it
    '{"lat": 53.8}',                                                        # JSON with no longitude
    "Location[gps 53.800000,-1.550000",                                     # no acc anchor
    "latitude=%s longitude=%d",                                              # placeholders
]


def fixture(tmp_path, pieces, size=0x40000, name="location.lime"):
    rng = random.Random(17)
    data = bytearray(rng.randbytes(size))
    at = 0x1000
    for label, blob in pieces:
        data[at : at + len(blob)] = blob.encode("utf-8") if isinstance(blob, str) else blob
        at += len(blob) + 0x800
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path)


def by_kind(found):
    out = {}
    for c in found:
        out.setdefault(c.kind, []).append(c)
    return out


def test_every_layout_is_found(tmp_path):
    image = fixture(tmp_path, [(f"p{i}", text) for i, text in enumerate(KNOWN)])
    kinds = by_kind(list(find_location(image, ("text",))))
    assert {c.latitude for c in kinds["nmea-fix"]} == {_fmt(53.8)}
    assert {c.longitude for c in kinds["nmea-fix"]} == {_fmt(-1.55)}
    assert kinds["nmea-fix"][0].provider == "GP GGA"
    assert [(c.latitude, c.longitude, c.provider) for c in kinds["location-record"]] == [("53.800000", "-1.550000", "gps")]
    assert {c.latitude for c in kinds["labelled-pair"]} == {"53.800000"}
    assert {c.latitude for c in kinds["json-pair"]} == {"53.800000"}


def test_degree_minute_conversion():
    assert _dms_to_decimal(b"5348.0000", True) == 53.8
    assert _dms_to_decimal(b"00133.0000", False) == 1.55
    assert _dms_to_decimal(b"5360.0000", True) is None
    assert _dms_to_decimal(b"9300.0000", True) is None
    assert _dms_to_decimal(b"18100.0000", False) is None


def test_decoys_are_rejected(tmp_path):
    image = fixture(tmp_path, [(f"d{i}", text) for i, text in enumerate(DECOYS)])
    assert list(find_location(image, ("text",))) == []


def test_utf16le_layout_is_found(tmp_path):
    image = fixture(tmp_path, [("rec", LOC_REC.encode("utf-16-le")), ("pair", LABELLED.encode("utf-16-le"))])
    found = list(find_location(image, ("text-utf16le",)))
    assert sorted((c.kind, c.latitude) for c in found) == [("labelled-pair", "53.800000"), ("location-record", "53.800000")]


def test_match_across_a_chunk_edge_is_reported_once(tmp_path):
    data = bytearray(2 * 1024 * 1024)
    edge = 1024 * 1024 - 40
    blob = LOC_REC.encode("utf-8")
    data[edge : edge + len(blob)] = blob
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    found = list(find_location(MemoryImage(path), ("text",), chunk_size=1024 * 1024, overlap=64 * 1024))
    assert [(c.address, c.kind) for c in found] == [(BASE + edge, "location-record")]


def test_bad_forms_are_rejected():
    with pytest.raises(ValueError):
        list(find_location(None, ("pdu",)))


def test_cli_writes_outputs_and_keeps_the_image(tmp_path, capsys):
    image = fixture(tmp_path, [("a", LOC_REC), ("d", DECOYS[0])])
    path = image.path
    assert main(["location", path, "--out", str(tmp_path / "run"), "--quiet"]) == 0
    data = json.loads((tmp_path / "run" / "location_candidates.json").read_text(encoding="utf-8"))
    assert data["candidates"] == 1 and data["by_kind"] == {"location-record": 1}
    assert data["limitations"] == LIMITATIONS and set(KINDS) <= set(KINDS)
    assert data["integrity"]["unchanged"] is True
    rows = (tmp_path / "run" / "location_candidates.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].split(",")[:5] == CSV_FIELDS[:5]
    out = capsys.readouterr().out
    assert "location candidates" in out and "Wrote" in out
    with pytest.raises(SystemExit):
        main(["location", path, "--out", str(tmp_path / "run2"), "--forms", "pdu"])


def test_a_location_record_with_no_accuracy_is_found(tmp_path):
    # Location.toString() writes hAcc= only when the location has an accuracy; et= then follows the longitude
    record = "Location[network 53.800000,-1.500000 et=+1h2m3s4ms]"
    image = fixture(tmp_path, [("t", record), ("u", record.encode("utf-16-le")), ("other", "Location[network 53.800000,-1.500000 xx=1]")])
    found = list(find_location(image, ("text", "text-utf16le")))
    assert [(c.form, c.kind, c.provider, c.latitude, c.longitude, c.since_boot_seconds) for c in found] == [
        ("text", "location-record", "network", "53.800000", "-1.500000", "3723.004"),
        ("text-utf16le", "location-record", "network", "53.800000", "-1.500000", "3723.004"),
    ]
    assert found[0].address == BASE + 0x1000


def test_nmea_sentences_as_utf16le_text_are_found(tmp_path):
    gga = "$GPGGA,120101.00,5348.0000,N,00130.0000,W,1,08,0.9,45.0,M,47.0,M,,*46\r\n"
    rmc = "$GNRMC,120101.00,A,5348.0000,N,00130.0000,W,0.5,84.4,081126,,,A*68\r\n"
    no_fix = gga.replace(",W,1,", ",W,0,")
    image = fixture(tmp_path, [("gga", gga.encode("utf-16-le")), ("rmc", rmc.encode("utf-16-le")), ("no", no_fix.encode("utf-16-le"))])
    found = list(find_location(image, ("text-utf16le",)))
    assert [(c.kind, c.provider, c.latitude, c.longitude) for c in found] == [
        ("nmea-fix", "GP GGA", "53.800000", "-1.500000"), ("nmea-fix", "GN RMC", "53.800000", "-1.500000")]
    assert found[0].address == BASE + 0x1000 and found[0].length == 2 * len(gga.rstrip("\r\n"))
    assert found[0].matched == gga.rstrip("\r\n")
