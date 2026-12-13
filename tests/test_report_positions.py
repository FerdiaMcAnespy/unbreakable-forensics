"""Every position on one map and in one list (0.23.0), on synthetic run folders only."""

from __future__ import annotations

import datetime
import json

from unbreakableforensics import report_clock, report_positions, runreport

from test_report_location import add_location, loc_row
from test_runreport import make_run


def add_clock(run, uptime=3600.0, device_utc="2026-11-08T00:41:00Z", offset="+0000"):
    path = run.parent / "01-capture" / "acquisition.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["clock"] = {"uptime_seconds": uptime, "utc_offset": offset, "device_utc": device_utc,
                     "host_utc": "2026-11-08T00:41:01Z"}
    path.write_text(json.dumps(data), encoding="utf-8")


def history_rows():
    return [
        loc_row(kind="e7-pair", latitude="53.810000", longitude="-1.560000", address=0xCA094000,
                time_utc="2026-11-07T20:00:00.000Z"),
        loc_row(latitude="53.800000", longitude="-1.550000", since_boot_seconds="1800.000"),
        loc_row(latitude="53.800000", longitude="-1.550000", address=0xCA093000, since_boot_seconds="1800.000"),
        loc_row(kind="map-link", provider="geo address", latitude="51.507400", longitude="-0.127800", address=0xCA095000),
    ]


def build(run):
    runreport.build(run, run / "out")
    assert not (run / "out" / "run-report-redacted.html").exists()
    return (run / "out" / "run-report.html").read_text(encoding="utf-8")


def test_every_position_is_on_one_map_numbered_oldest_first(tmp_path):
    run = make_run(tmp_path)
    add_location(run, history_rows())
    add_clock(run)
    full = build(run)
    assert "Every position recorded" in full and "3 distinct positions" in full
    assert full.count("<g class='pdot'") == 3 and "<svg class='allmap'" in full
    order = [full.index(f"<button type='button' class='psel' data-n='{n}'>{n}</button></td><td class='v'>{p}")
             for n, p in ((1, "53.81000, -1.56000"), (2, "53.80000, -1.55000"), (3, "51.50740, -0.12780"))]
    assert order == sorted(order)
    # boot at 23:41 the evening before, so 1800 s since boot is 00:11
    assert "2026-11-08 00:11:00 UTC <span class='small'>(from time since boot)</span>" in full
    assert "2026-11-07 20:00:00 UTC" in full and "30 min 0 s" in full
    assert "none in the record" in full
    assert "https://www.google.com/maps/search/?api=1&amp;query=51.507400%2C-0.127800" in full


def test_kml_and_geojson_hold_every_position_and_the_report_links_them(tmp_path):
    run = make_run(tmp_path)
    add_location(run, history_rows())
    full = build(run)
    kml = (run / "out" / "locations.kml").read_text(encoding="utf-8")
    assert kml.count("<Placemark>") == 3 and "<coordinates>-0.127800,51.507400,0</coordinates>" in kml
    assert "<when>2026-11-07T20:00:00Z</when>" in kml
    geo = json.loads((run / "out" / "locations.geojson").read_text(encoding="utf-8"))
    assert [f["properties"]["number"] for f in geo["features"]] == [1, 2, 3]
    assert geo["features"][0]["geometry"]["coordinates"] == [-1.56, 53.81]
    assert "href='locations.kml'" in full
    data = json.loads((run / "out" / "report.json").read_text(encoding="utf-8"))
    assert "locations.kml" in data["outputs"] and "locations.geojson" in data["outputs"]


def test_without_a_clock_record_times_since_boot_stay_durations(tmp_path):
    run = make_run(tmp_path)
    add_location(run, history_rows())
    full = build(run)
    assert "no record of the phone's clock" in full and "(from time since boot)" not in full
    assert "30 min 0 s" in full


def test_the_map_projection_keeps_every_dot_inside_the_plot():
    rows = [loc_row(latitude=str(lat), longitude=str(lon)) for lat, lon in ((53.8, -1.55), (51.5074, -0.1278),
                                                                             (55.9533, -3.1883), (50.3755, -4.1427))]
    positions = report_positions.collect(rows)
    zoom, xy = report_positions.projection(positions)
    assert 0 < zoom < 17
    for p in positions:
        x, y = xy(p["lat"], p["lon"])
        assert 0 < x < report_positions.W and 0 < y < report_positions.H
    single = report_positions.collect([loc_row()])
    assert report_positions.projection(single)[0] == 17


def test_boot_time_from_the_clock_or_as_a_bound():
    exact = report_clock.boot_info({"uptime_seconds": 60.0, "device_utc": "2026-11-08T12:01:00Z", "utc_offset": "+0100"},
                                   "2026-11-08T12:01:05Z", 10.0)
    assert exact["boot"] == datetime.datetime(2026, 11, 8, 12, 0, tzinfo=datetime.timezone.utc) and exact["exact"]
    assert exact["offset"] == datetime.timedelta(hours=1) and exact["clock_source"] == "the phone's clock"
    bound = report_clock.boot_info(None, "2026-11-08T12:00:00Z", 600.0)
    assert bound["boot"] == datetime.datetime(2026, 11, 8, 11, 50, tzinfo=datetime.timezone.utc)
    assert bound["exact"] is False and "at or before" in bound["basis"]
    assert report_clock.boot_info(None, None, None)["boot"] is None
    host = report_clock.boot_info({"uptime_seconds": 1.0, "host_utc": "2026-11-08T00:00:01Z"}, None)
    assert host["clock_source"] == "this PC's clock"


def test_time_parsing_with_zones_and_assumed_offsets():
    utc = datetime.timezone.utc
    assert report_clock.parse_time("2026-11-08T12:00:00+01:00") == datetime.datetime(2026, 11, 8, 11, 0, tzinfo=utc)
    assert report_clock.parse_time("2026-11-08 12:00:00") is None
    assumed = report_clock.parse_time("2026-11-08 12:00:00", datetime.timedelta(hours=-5))
    assert assumed == datetime.datetime(2026, 11, 8, 17, 0, tzinfo=utc)
    assert report_clock.parse_time("2026-13-08T12:00:00Z") is None
    assert report_clock.parse_offset("-0330") == -datetime.timedelta(hours=3, minutes=30)


def test_negative_coordinates_written_with_the_formula_guard_are_read_back(tmp_path):
    # The CSV writer stores -6.2603 as '-6.2603; 0.23.0 dropped such positions from the map and the analysis.
    run = make_run(tmp_path)
    add_location(run, [loc_row(latitude="53.349800", longitude="'-6.260300"),
                       loc_row(latitude="'-33.856800", longitude="151.215300", address=0xCA093000)])
    full = build(run)
    assert "2 distinct positions" in full and "53.34980, -6.26030" in full and "-33.85680, 151.21530" in full
    kml = (run / "out" / "locations.kml").read_text(encoding="utf-8")
    assert "<coordinates>-6.260300,53.349800,0</coordinates>" in kml
    data = json.loads((run / "out" / "explained.json").read_text(encoding="utf-8"))
    assert "no readable coordinates" not in json.dumps(data["assessments"]["location"])


def test_each_time_is_beside_its_position_on_the_map_and_in_the_list(tmp_path):
    run = make_run(tmp_path)
    add_location(run, history_rows())
    add_clock(run)
    full = build(run)
    assert "<b>When and where</b>" in full and "<ol class='plistw'>" in full
    assert "07 Nov 2026 20:00 UTC" in full and "08 Nov 2026 00:11 UTC" in full and ">07 Nov 2026 20:00</text>" in full
    assert full.count("<text class='ptime'") == 3 and "id='ptimes' checked" in full
    assert full.index("When and where") < full.index("Street map of position")


def test_positions_with_impossible_times_are_left_off_the_map_and_the_files(tmp_path):
    run = make_run(tmp_path)
    add_clock(run)   # boot 2026-11-07 23:41 UTC; the capture started 2026-11-08 00:41 UTC
    add_location(run, [
        loc_row(kind="location-object", latitude="53.349800", longitude="'-6.260300",
                time_utc="2026-11-08T00:11:00.000Z", since_boot_seconds="1800.000"),          # agrees with boot
        loc_row(kind="location-object", latitude="10.352640", longitude="10.290140", address=0xCA093000,
                time_utc="2026-11-22T01:04:38.000Z", since_boot_seconds="1126058.821"),     # after the capture
        loc_row(kind="location-object", latitude="2.883020", longitude="0.422880", address=0xCA094000,
                time_utc="2015-10-01T17:48:13.000Z", since_boot_seconds="1375.005"),        # disagrees with boot
    ])
    full = build(run)
    assert "1 distinct position " in full and "2 more positions whose every occurrence was assessed as unlikely" in full
    assert full.count("<g class='pdot'") == 1 and "53.34980, -6.26030" in full
    kml = (run / "out" / "locations.kml").read_text(encoding="utf-8")
    assert kml.count("<Placemark>") == 1
    data = json.loads((run / "out" / "explained.json").read_text(encoding="utf-8"))
    reasons = json.dumps(data["assessments"]["location"]["reasons"])
    assert "its recorded time is after the capture started" in reasons
    assert "do not agree with the phone's boot time" in reasons
    assert data["assessments"]["location"]["counts"]["unlikely"] == 2
    timeline = (run / "out" / "timeline.html").read_text(encoding="utf-8")
    assert "2026-11-22" not in timeline and "2015-10-01" not in timeline and "53.349800" in timeline
