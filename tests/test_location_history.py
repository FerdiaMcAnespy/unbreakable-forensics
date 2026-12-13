"""Location history layouts added in 0.23.0, on synthetic images."""

import struct

from unbreakableforensics.location import find_location, parse_elapsed

from test_location import by_kind, fixture

BANG = chr(33)  # the exclamation mark in a Google Maps place address


def utf16(text):
    return text.encode("utf-16-le")


def test_android_12_location_record_keeps_the_time_since_boot(tmp_path):
    rec = "Location[fused 53.801234,-1.551234 hAcc=12.5 et=+1d2h3m4s567ms alt=40.0]"
    found = by_kind(list(find_location(fixture(tmp_path, [("a", rec)]), ("text",))))
    [c] = found["location-record"]
    assert (c.provider, c.latitude, c.longitude) == ("fused", "53.801234", "-1.551234")
    assert c.since_boot_seconds == "93784.567"


def test_closing_bracket_is_also_accepted_and_et_after_it_is_ignored(tmp_path):
    rec = "Location[gps 53.801234,-1.551234] et=+5s"
    [c] = by_kind(list(find_location(fixture(tmp_path, [("a", rec)]), ("text",))))["location-record"]
    assert c.since_boot_seconds == ""


def test_parse_elapsed_forms():
    assert parse_elapsed("2h0m5s") == "7205.000"
    assert parse_elapsed("250ms") == "0.250"
    assert parse_elapsed("") == ""
    assert parse_elapsed("abc") == ""


def test_e7_pair_with_millisecond_timestamp(tmp_path):
    rec = '{"timestampMs": "1794139200000", "latitudeE7": 538012340, "longitudeE7": -15512340, "accuracy": 20}'
    [c] = by_kind(list(find_location(fixture(tmp_path, [("a", rec)]), ("text",))))["e7-pair"]
    assert (c.latitude, c.longitude) == ("53.801234", "-1.551234")
    assert c.time_utc == "2026-11-08T12:00:00.000Z"


def test_e7_pair_with_iso_timestamp(tmp_path):
    rec = '{"latitudeE7": 538012340, "longitudeE7": -15512340, "timestamp": "2026-11-08T09:30:00.123Z"}'
    [c] = by_kind(list(find_location(fixture(tmp_path, [("a", rec)]), ("text",))))["e7-pair"]
    assert c.time_utc == "2026-11-08T09:30:00.123Z"


def test_each_e7_pair_takes_the_time_of_its_own_record_only(tmp_path):
    # review, 9 December 2026: the time came from anywhere within 300 bytes, so the second record of a list
    # took the first record's time
    first = '{"timestampMs": "1794139200000", "latitudeE7": 538012340, "longitudeE7": -15512340, "accuracy": 20}'
    second = '{"timestampMs": "1794142800000", "latitudeE7": 538022340, "longitudeE7": -15522340, "accuracy": 20}'
    found = by_kind(list(find_location(fixture(tmp_path, [("a", "[" + first + "," + second + "]")]), ("text",))))
    times = {c.latitude: c.time_utc for c in found["e7-pair"]}
    assert times == {"53.801234": "2026-11-08T12:00:00.000Z", "53.802234": "2026-11-08T13:00:00.000Z"}


def test_an_e7_pair_outside_any_record_gets_no_time_from_text_beside_it(tmp_path):
    pad = " " * 320
    bare = pad + '"latitudeE7": 538012340, "longitudeE7": -15512340, "timestampMs": "1794139200000"' + pad
    [c] = by_kind(list(find_location(fixture(tmp_path, [("a", bare)]), ("text",))))["e7-pair"]
    assert c.time_utc == ""


def test_e7_pair_out_of_range_or_zero_is_rejected(tmp_path):
    pieces = [("a", '"latitudeE7": 1900000000, "longitudeE7": 10'), ("b", '"latitudeE7": 0, "longitudeE7": 0')]
    assert "e7-pair" not in by_kind(list(find_location(fixture(tmp_path, pieces), ("text",))))


def test_every_map_link_form_is_found(tmp_path):
    links = [
        "https://www.google.com/maps/place/Somewhere/@53.801234,-1.551234,15z/data=",
        "https://www.google.com/maps/place/data=" + BANG + "3d53.802345" + BANG + "4d-1.552345",
        "https://maps.google.com/?q=53.803456,-1.553456",
        "https://www.google.com/maps/dir/?api=1&destination=53.804567%2C-1.554567",
        "geo:53.805678,-1.555678?z=16",
    ]
    found = by_kind(list(find_location(fixture(tmp_path, [(str(i), x) for i, x in enumerate(links)]), ("text",))))
    got = sorted((c.latitude, c.provider) for c in found["map-link"])
    assert got == [("53.801234", "google maps @"), ("53.802345", "google maps place"), ("53.803456", "map query"),
                   ("53.804567", "map query"), ("53.805678", "geo address")]


def test_map_links_need_three_decimals(tmp_path):
    pieces = [("a", "geo:53.8,-1.5"), ("b", "https://maps.google.com/?q=53.80,-1.55")]
    assert "map-link" not in by_kind(list(find_location(fixture(tmp_path, pieces), ("text",))))


def test_utf16_map_link_and_e7_pair(tmp_path):
    pieces = [("a", utf16("geo:53.805678,-1.555678")), ("b", utf16('"latitudeE7": 538012340, "longitudeE7": -15512340'))]
    found = by_kind(list(find_location(fixture(tmp_path, pieces), ("text-utf16le",))))
    assert [c.latitude for c in found["map-link"]] == ["53.805678"]
    assert [c.latitude for c in found["e7-pair"]] == ["53.801234"]
    assert all(c.form == "text-utf16le" for c in found["map-link"] + found["e7-pair"])


def location_object(lat, lon, ms=1794139200000, elapsed_ns=3723 * 10**9):
    return struct.pack("<qqddd d", elapsed_ns, ms, 40.0, 1.5e6, lat, lon)


def test_binary_location_object_is_found_with_both_times(tmp_path):
    blob = location_object(53.801234, -1.551234)
    image = fixture(tmp_path, [("a", blob)])
    [c] = by_kind(list(find_location(image, ("binary",))))["location-object"]
    assert (c.latitude, c.longitude, c.form) == ("53.801234", "-1.551234", "binary")
    assert c.time_utc == "2026-11-08T12:00:00.000Z" and c.since_boot_seconds == "3723.000"
    assert c.address % 8 == 0 and c.matched == blob.hex()


def test_binary_decoys_are_rejected(tmp_path):
    pieces = [
        ("whole degrees", location_object(53.0, -1.0)),
        ("out of range", location_object(95.123, -1.5)),
        ("time too old", location_object(53.801234, -1.551234, ms=1262304000000)),
        ("elapsed zero", location_object(53.801234, -1.551234, elapsed_ns=0)),
        ("near zero", location_object(0.0001, 0.0002)),
    ]
    assert "location-object" not in by_kind(list(find_location(fixture(tmp_path, pieces), ("binary",))))


def test_binary_object_off_alignment_is_not_reported(tmp_path):
    blob = b"\x00\x00\x00" + location_object(53.801234, -1.551234)
    assert "location-object" not in by_kind(list(find_location(fixture(tmp_path, [("a", blob)]), ("binary",))))


def test_binary_patterns_seen_on_the_emulator_are_rejected(tmp_path):
    # Shapes taken from the EMU-GUI-02 report's false positions (0.23.0): near whole degrees, and equal pairs.
    pieces = [
        ("near whole", location_object(12.000000, 12.000002)),
        ("near whole lon", location_object(2.25049, 2.00006)),
        ("equal pair", location_object(18.006470, 18.006470)),
    ]
    assert "location-object" not in by_kind(list(find_location(fixture(tmp_path, pieces), ("binary",))))
    kept = fixture(tmp_path, [("a", location_object(53.349800, -6.260300))], name="kept.lime")
    [c] = by_kind(list(find_location(kept, ("binary",))))["location-object"]
    assert (c.latitude, c.longitude) == ("53.349800", "-6.260300")
