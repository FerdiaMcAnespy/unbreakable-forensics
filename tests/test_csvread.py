"""Guarded negative numbers read back by the bundle and explain, on synthetic rows only."""

from __future__ import annotations

import csv
import json
import sqlite3

from unbreakableforensics import bundle, csvread, explain
from unbreakableforensics.cell import CSV_FIELDS as CELL_FIELDS
from unbreakableforensics.location import CSV_FIELDS as LOCATION_FIELDS
from unbreakableforensics.report import csv_safe
from unbreakableforensics.report_extra import unguard_number

from unbreakableforensics.report_wifi import PageOwners

from test_bundle import make_run


def write_guarded(path, fields, rows):
    """Write rows the way the finders do, every cell through csv_safe."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: csv_safe(str(value)) for key, value in row.items()})


def location_row(latitude, longitude):
    return {"address_hex": "0xca000500", "file_offset": "1280", "range_index": "0", "form": "text",
            "kind": "location-record", "provider": "gps", "latitude": latitude, "longitude": longitude,
            "length": "48", "matched": "Location[gps ...", "time_utc": "", "since_boot_seconds": "-12.5"}


def cell_row(mcc, tac):
    return {"address_hex": "0xca000600", "file_offset": "1536", "range_index": "0", "form": "text",
            "kind": "cell-lte", "value": "CellIdentityLte", "radio": "lte", "mcc": mcc, "mnc": "-1",
            "tac_lac": tac, "cell_id": "-1", "pci_psc": "-1", "operator": "", "length": "40", "matched": "x"}


def stored_values(summary, sql):
    db = sqlite3.connect(f"file:{summary['bundle']}?mode=ro", uri=True)
    try:
        return db.execute(sql).fetchall()
    finally:
        db.close()


def test_the_writer_guards_a_negative_number_and_the_helper_gives_it_back():
    assert csv_safe("-0.141234") == "'-0.141234"
    assert csvread.unguard_cell("'-0.141234") == "-0.141234"
    assert csvread.unguard_cell("51.501234") == "51.501234"


def test_a_text_cell_starting_with_a_formula_prefix_keeps_its_guard():
    assert csvread.unguard_cell("'=1+1") == "'=1+1"
    assert csvread.unguard_cell("'-hello") == "'-hello"
    assert csvread.unguard_cell("'@SUM(A1)") == "'@SUM(A1)"
    assert unguard_number("'=1+1") == "'=1+1"


def test_only_the_numeric_fields_of_a_row_are_unguarded():
    row = {"latitude": "'-0.5", "value": "'-0.5", "matched": "'=1+1"}
    assert csvread.unguard_row(row) == {"latitude": "-0.5", "value": "'-0.5", "matched": "'=1+1"}


def test_explain_reads_a_guarded_western_position_as_the_report_does():
    guarded = location_row("51.501234", "'-0.141234")
    plain = location_row("51.501234", "-0.141234")
    assert explain.location_sign(guarded) == explain.location_sign(plain)
    assert explain.location_sign(guarded)[0] == explain.FOR
    southern = location_row("'-33.868800", "151.209300")
    assert explain.location_sign(southern)[0] == explain.FOR
    assert explain.assess("location", guarded) == explain.assess("location", plain)


def test_explain_still_calls_unreadable_coordinates_uncertain():
    assert explain.location_sign(location_row("'-north", "1.5")) == (explain.NEUTRAL, "no readable coordinates")


def test_a_guarded_time_since_boot_is_read_as_a_number():
    guarded = location_row("51.501234", "'-0.141234")
    guarded["since_boot_seconds"] = "'-12.5"
    plain = dict(guarded, since_boot_seconds="-12.5")
    assert explain.location_time_signs(guarded, None, None) == explain.location_time_signs(plain, None, None)


def test_the_bundle_gives_a_london_position_the_same_verdict_as_the_report(tmp_path):
    run = make_run(tmp_path)
    started = "2026-11-27T12:00:00Z"
    (run / "gui-processing.json").write_text(json.dumps({"started_utc": started, "steps": []}), encoding="utf-8")
    row = location_row("51.501234", "-0.141234")
    write_guarded(run / "07-location" / "location_candidates.csv", LOCATION_FIELDS, [row])
    summary = bundle.build(run, tmp_path / "out")
    got = stored_values(summary, "SELECT p.verdict, p.verdict_why FROM findings f "
                                 "JOIN provenance p ON p.finding_id = f.id WHERE f.finder = 'location'")
    owners = PageOwners([(0xca000000, 0xcb000000, "anon", "4242 com.android.messaging")])
    expected = explain.assess("location", row, owners, explain.parse_time(started), None)
    assert got == [(expected["verdict"], explain.why_of(expected))]
    assert "no readable coordinates" not in got[0][1]


def test_the_bundle_reads_a_western_and_a_southern_position(tmp_path):
    run = make_run(tmp_path)
    rows = [location_row("-33.868800", "151.209300"), location_row("40.712800", "-74.006000")]
    write_guarded(run / "07-location" / "location_candidates.csv", LOCATION_FIELDS, rows)
    summary = bundle.build(run, tmp_path / "out")
    why = [w for (w,) in stored_values(summary, "SELECT p.verdict_why FROM findings f JOIN provenance p "
                                                "ON p.finding_id = f.id WHERE f.finder = 'location'")]
    assert len(why) == 2
    assert all("no readable coordinates" not in text for text in why)


def test_the_bundle_keeps_the_guard_on_a_text_cell(tmp_path):
    run = make_run(tmp_path)
    write_guarded(run / "03-search" / "search_candidates.csv", ["address_hex", "file_offset", "kind", "value"],
                  [{"address_hex": "0xca000100", "file_offset": "4352", "kind": "query", "value": "-5"},
                   {"address_hex": "0xca000110", "file_offset": "4368", "kind": "query", "value": "=1+1"}])
    summary = bundle.build(run, tmp_path / "out")
    values = {v for (v,) in stored_values(summary, "SELECT value FROM findings WHERE finder = 'search'")}
    assert "'=1+1" in values
    assert "'-5" in values


def test_signed_cell_numbers_are_read_back_through_the_bundle_reader(tmp_path):
    path = tmp_path / "cell_candidates.csv"
    write_guarded(path, CELL_FIELDS, [cell_row("-1", "-1")])
    row = bundle._rows(path)[0]
    assert (row["mcc"], row["mnc"], row["tac_lac"], row["cell_id"], row["pci_psc"]) == ("-1",) * 5
    assert row["matched"] == "x"
