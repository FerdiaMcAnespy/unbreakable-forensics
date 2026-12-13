"""The phone's identity read before a capture and shown at the top of the report (0.26.0); synthetic only."""

from __future__ import annotations

import json

import pytest

from unbreakableforensics import runreport
from unbreakableforensics.collect.acquire import acquire_lemon
from unbreakableforensics.collect.adb import Adb
from unbreakableforensics.collect.identity import parse_siminfo, read_identity, sim_command

from test_acquire import rooted_device
from test_report_location import add_location, loc_row
from test_runreport import make_run

# Made-up values: an Ofcom drama number and test ICCID and IMSI forms, not a real SIM.
NUMBER = "+447700900123"
ICCID = "8944000000000000017"
IMSI = "234150000000017"
SERIAL = "TESTSERIAL0001"
GETPROP = ("[ro.product.manufacturer]: [Google]\n[ro.product.model]: [Pixel 6a]\n"
           "[ro.build.display.id]: [BP2A.250705.008]\n[ro.build.version.release]: [16]\n"
           "[ro.build.version.security_patch]: [2025-07-05]\n[ro.serialno]: [" + SERIAL + "]\n"
           "[gsm.version.baseband]: [g5123b-test]\n[gsm.sim.state]: [LOADED]\n")
SIMINFO = ("Row: 0 sim_id=0, icc_id=" + ICCID + ", number=" + NUMBER + ", imsi=" + IMSI
           + ", display_name=Test, Carrier, carrier_name=TestNet, mcc_string=234, mnc_string=15\n"
           "Row: 1 sim_id=-1, icc_id=8944000000000000025, number=NULL, imsi=NULL, display_name=Old, "
           "carrier_name=, mcc_string=234, mnc_string=10\n")


def binary_file(tmp_path):
    path = tmp_path / "lemon.core.aarch64"
    path.write_bytes(b"\x7fELF fake collector")
    return path


binary = pytest.fixture(name="binary")(binary_file)


def phone_responses():
    return {"shell getprop": (0, GETPROP, ""), "uname -a": (0, "Linux localhost 6.1.124-android14 aarch64\n", ""),
            "content query": (0, SIMINFO, "")}


def test_the_sim_table_is_parsed_with_commas_inside_values_and_null_as_none():
    rows = parse_siminfo(SIMINFO)
    assert len(rows) == 2
    assert rows[0]["icc_id"] == ICCID and rows[0]["number"] == NUMBER and rows[0]["imsi"] == IMSI
    assert rows[0]["display_name"] == "Test, Carrier"
    assert rows[1]["number"] is None and rows[1]["imsi"] is None and rows[1]["carrier_name"] is None
    assert "--projection sim_id:icc_id:number:imsi" in sim_command()


def test_identity_is_read_and_older_android_without_imsi_is_retried(fake_runner):
    runner = fake_runner({"imsi": (0, "Error while accessing provider: no such column: imsi\n", ""),
                          "content query": (0, "Row: 0 sim_id=0, icc_id=" + ICCID + ", number=NULL\n", ""),
                          "shell getprop": (0, GETPROP, ""), "shell id -u": (0, "0\n", "")})
    identity = read_identity(Adb(runner=runner), root=True)
    assert identity["properties"]["Model"] == "Pixel 6a"
    assert identity["properties"]["Build number"] == "BP2A.250705.008"
    assert identity["sims"] == [{"sim_id": "0", "icc_id": ICCID, "number": None}]
    assert any("no IMSI column" in n for n in identity["notes"])
    assert any("no phone number" in n for n in identity["notes"])


def test_without_root_the_sim_table_is_not_read(fake_runner):
    runner = fake_runner({"shell getprop": (0, GETPROP, "")})
    identity = read_identity(Adb(runner=runner), root=False)
    assert identity["sims"] == [] and not runner.ran("content query")
    assert any("not rooted" in n for n in identity["notes"])


def test_a_capture_records_the_identity_before_staging_the_collector(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    runner = fake_runner({**phone_responses(), **rooted_device(path.read_bytes())})
    record = acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", echo=lambda line: None)
    assert record["identity"]["properties"]["Serial number"] == SERIAL
    assert record["identity"]["sims"][0]["imsi"] == IMSI
    saved = json.loads((tmp_path / "acq" / "acquisition.json").read_text(encoding="utf-8"))
    assert saved["identity"]["sims"][0]["icc_id"] == ICCID
    sim_call = next(i for i, c in enumerate(runner.calls) if "content query" in " ".join(c))
    push_call = next(i for i, c in enumerate(runner.calls) if "push" in c)
    assert sim_call < push_call
    assert [s for s in record["steps"] if s["step"] == "device-identity"][0]["sims"] == 2


def add_identity(run):
    path = run.parent / "01-capture" / "acquisition.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["identity"] = {"properties": {"Manufacturer": "Google", "Model": "Pixel 6a",
                                       "Build number": "BP2A.250705.008", "Serial number": SERIAL},
                        "kernel": "Linux localhost 6.1.124-android14 aarch64",
                        "sims": parse_siminfo(SIMINFO), "notes": []}
    path.write_text(json.dumps(data), encoding="utf-8")


def test_the_phone_panel_is_at_the_top_and_shows_the_identifiers_in_full(tmp_path):
    run = make_run(tmp_path)
    add_identity(run)
    # The national form of the number and the ICCID sit in candidates; the IMSI does not.
    add_location(run, [loc_row(latitude="53.800000", longitude="-1.550000", matched="tel 07700900123 sim " + ICCID)])
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert full.index("<h2>Phone</h2>") < full.index("What the tool worked out")
    for value in ("Pixel 6a", "BP2A.250705.008", SERIAL, ICCID, NUMBER, IMSI, "6.1.124-android14"):
        assert value in full
    assert "Are they in the memory image?" in full
    assert "ICCID of SIM 1 (" + ICCID + ")" in full and "Phone number of SIM 1 (" + NUMBER + ")" in full
    imsi_row = full[full.index("IMSI of SIM 1"):]
    assert imsi_row[:imsi_row.index("</tr>")].count("not in the candidates") == 1
    assert "Test, Carrier" in full and "[redacted in this copy]" not in full
    assert not (run / "out" / "run-report-redacted.html").exists()
    data = json.loads((run / "out" / "report.json").read_text(encoding="utf-8"))
    assert data["phone_recorded"] is True and data["phone_model"] == "Pixel 6a"
    assert ICCID not in json.dumps(data) and IMSI not in json.dumps(data)


def test_a_capture_from_before_the_identity_read_says_not_recorded(tmp_path):
    run = make_run(tmp_path)
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "<h2>Phone</h2>" in full and "Captures made before 0.26.0" in full
