"""Unit tests for the cell-tower finder (synthetic data only)."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from unbreakableforensics.cell import find_cells, towers
from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime

LTE_SAMPLE = (
    b"CellIdentityLte:{ mCi=12345678 mPci=101 mTac=4321 mEarfcn=1300 "
    b"mBands=[3] mBandwidth=20000 mMcc=234 mMnc=15 mAlphaLong=TestNet "
    b"mAlphaShort=Test mAdditionalPlmns=[] mCsgInfo=null}"
)
NR_SAMPLE = (
    b"CellIdentityNr:{ mPci = 202 mTac = 9876 mNrArfcn = 632000 "
    b"mBands = [78] mMcc = 234 mMnc = 30 mNci = 9876543210 "
    b"mAlphaLong = Test5G mAlphaShort = T5G mAdditionalPlmns = [] }"
)
GSM_SAMPLE = (
    b"CellIdentityGsm:{ mLac=555 mCid=6666 mArfcn=120 mBsic=0x1a "
    b"mMcc=234 mMnc=10 mAlphaLong=Test2G mAlphaShort=T2G mAdditionalPlmns=[]}"
)
WCDMA_SAMPLE = (
    b"CellIdentityWcdma:{ mLac=777 mCid=88888 mPsc=333 mUarfcn=10700 "
    b"mMcc=234 mMnc=20 mAlphaLong=Test3G mAlphaShort=T3G mAdditionalPlmns=[] mCsgInfo=null}"
)
EMPTY_PLACEHOLDER = (
    b"CellIdentityLte:{ mCi=2147483647 mPci=2147483647 mTac=2147483647 "
    b"mEarfcn=2147483647 mBands=[] mBandwidth=2147483647 mMcc=null mMnc=null "
    b"mAlphaLong=null mAlphaShort=null mAdditionalPlmns=[] mCsgInfo=null}"
)


def _image(tmp_path: Path, payload: bytes, name: str = "sample.lime") -> Path:
    path = tmp_path / name
    write_lime(path, [(0x40000000, payload)])
    return path


def test_find_all_four_radios_text(tmp_path: Path):
    payload = b"\x00" * 64 + LTE_SAMPLE + b"\n" + NR_SAMPLE + b"\n" + GSM_SAMPLE + b"\n" + WCDMA_SAMPLE + b"\x00" * 64
    path = _image(tmp_path, payload)
    found = list(find_cells(MemoryImage(path), forms=("text",)))
    assert [c.kind for c in found] == ["cell-lte", "cell-nr", "cell-gsm", "cell-wcdma"]
    assert found[0].mcc == "234" and found[0].mnc == "15" and found[0].cell_id == "12345678" and found[0].tac_lac == "4321"
    assert found[0].operator == "TestNet"
    assert found[1].mcc == "234" and found[1].mnc == "30" and found[1].cell_id == "9876543210" and found[1].tac_lac == "9876"
    assert found[2].cell_id == "6666" and found[2].tac_lac == "555"
    assert found[3].cell_id == "88888" and found[3].pci_psc == "333"


def test_find_utf16le_records(tmp_path: Path):
    payload = b"\x00" * 32 + LTE_SAMPLE.decode("ascii").encode("utf-16le") + b"\x00" * 16 + NR_SAMPLE.decode("ascii").encode("utf-16le") + b"\x00" * 32
    path = _image(tmp_path, payload)
    found = list(find_cells(MemoryImage(path), forms=("text-utf16le",)))
    assert len(found) == 2
    assert all(c.form == "text-utf16le" for c in found)
    assert found[0].cell_id == "12345678"
    assert found[1].cell_id == "9876543210"


def test_placeholder_max_value_rejected(tmp_path: Path):
    path = _image(tmp_path, b"\x00" * 16 + EMPTY_PLACEHOLDER + b"\x00" * 16)
    found = list(find_cells(MemoryImage(path)))
    assert found == []


def test_chunk_boundary_record_not_missed_or_duplicated(tmp_path: Path):
    # Place LTE_SAMPLE straddling a 4096-byte chunk boundary.
    payload = b"\x00" * 4050 + LTE_SAMPLE + b"\x00" * 512
    path = _image(tmp_path, payload)
    found = list(find_cells(MemoryImage(path), chunk_size=4096, overlap=256))
    assert len(found) == 1
    assert found[0].cell_id == "12345678"


def test_towers_grouping(tmp_path: Path):
    payload = LTE_SAMPLE + b"\x00" * 32 + LTE_SAMPLE + b"\x00" * 32 + GSM_SAMPLE
    path = _image(tmp_path, payload)
    found = list(find_cells(MemoryImage(path)))
    grouped = towers(found)
    assert len(grouped) == 2
    assert grouped[0]["radio"] == "LTE" and grouped[0]["count"] == 2
    assert grouped[1]["radio"] == "GSM" and grouped[1]["count"] == 1


def test_cli_cell_writes_csv_and_json_and_refuses_overwrite(tmp_path: Path):
    path = _image(tmp_path, b"\x00" * 32 + LTE_SAMPLE + b"\x00" * 32)
    out = tmp_path / "cell-out"
    rc = main(["cell", str(path), "--out", str(out), "--case", "CELL-TEST", "--quiet"])
    assert rc == 0
    rows = list(csv.DictReader((out / "cell_candidates.csv").open(encoding="utf-8")))
    assert len(rows) == 1
    assert rows[0]["kind"] == "cell-lte"
    assert rows[0]["cell_id"] == "12345678"
    summary = json.loads((out / "cell_candidates.json").read_text(encoding="utf-8"))
    assert summary["candidates"] == 1
    assert summary["integrity"]["unchanged"] is True
    # Running again into the same folder without overwrite must fail.
    rc2 = main(["cell", str(path), "--out", str(out), "--quiet"])
    assert rc2 != 0


def test_runreport_shows_bluetooth_and_cell_in_full(tmp_path: Path):
    from unbreakableforensics import runreport
    from unbreakableforensics.gui import core, jobs

    bt_sample = b"Bonded devices:\n 11:22:33:44:55:66 [DUAL] LabHeadset\n"
    path = _image(tmp_path, b"\x00" * 32 + LTE_SAMPLE + b"\n" + bt_sample + b"\x00" * 32)
    run_dir = tmp_path / "run"
    choices = core.Choices(sms=False, wifi=False, keyboard=False, location=False, search=False,
                           camera=False, appdb=False, messaging=False, email=False,
                           bluetooth=True, cell=True)
    plan = core.build_image_plan(path, run_dir, "BT-CELL-01", choices)
    job = jobs.Job(plan, lambda _: None)
    job.start()
    job.wait()
    assert job.state == core.COMPLETED
    report_dir = plan.step("report").out
    full_html = (report_dir / "run-report.html").read_text(encoding="utf-8")
    assert "Bluetooth candidates" in full_html
    assert "Cell-tower candidates" in full_html
    assert "LabHeadset" in full_html
    assert "12345678" in full_html
    assert not (report_dir / "run-report-redacted.html").exists()
    summary = json.loads((report_dir / "report.json").read_text(encoding="utf-8"))
    assert summary["bluetooth_occurrences"] == 1
    assert summary["cell_occurrences"] == 1
    assert runreport.KB_NOT_SELECTED not in (summary["bluetooth_state"], summary["cell_state"])



TWO_DIGIT_MCC = LTE_SAMPLE.replace(b"mMcc=234", b"mMcc=23")


def test_a_code_android_cannot_write_goes_to_the_failed_check_list_not_the_cell_identities(tmp_path: Path):
    # CellIdentity's constructor keeps a country code only when it is three digits and writes "null" otherwise,
    # so toString() never writes two digits. A "null" code with a valid cell identity stays reported.
    four_digit_mcc = LTE_SAMPLE.replace(b"mMcc=234", b"mMcc=2345")
    one_digit_mnc = NR_SAMPLE.replace(b"mMnc = 30", b"mMnc = 3")
    unknown_mcc = LTE_SAMPLE.replace(b"mMcc=234", b"mMcc=null")
    payload = b"\x00" * 16 + b"\n".join([TWO_DIGIT_MCC, four_digit_mcc, one_digit_mnc, unknown_mcc]) + b"\x00" * 16
    utf16_at = 0x40000000 + len(payload)
    payload += TWO_DIGIT_MCC.decode("ascii").encode("utf-16le") + b"\x00" * 16
    image = MemoryImage(_image(tmp_path, payload))
    failed: list = []
    found = list(find_cells(image, failed=failed))
    assert [(c.form, c.mcc, c.mnc, c.cell_id) for c in found] == [("text", "", "15", "12345678")]
    assert found[0].value == "LTE MCC=? MNC=15 TAC=4321 CI=12345678 (TestNet)"
    assert [(row["form"], row["kind"], row["reason"]) for row in failed] == [
        ("text", "cell-lte", "country code has 2 digits; Android writes 3 digits or null"),
        ("text", "cell-lte", "country code has 4 digits; Android writes 3 digits or null"),
        ("text", "cell-nr", "network code has 1 digit; Android writes 2 or 3 digits or null"),
        ("text-utf16le", "cell-lte", "country code has 2 digits; Android writes 3 digits or null"),
    ]
    assert failed[0]["address_hex"] == f"0x{0x40000000 + 16:016x}" and failed[0]["matched"] == TWO_DIGIT_MCC.decode("ascii")
    assert failed[0]["length"] == len(TWO_DIGIT_MCC)
    assert failed[3]["address_hex"] == f"0x{utf16_at:016x}" and failed[3]["length"] == 2 * len(TWO_DIGIT_MCC)
    # without a list to fill, the same records are simply not cell identities
    assert list(find_cells(image)) == found


def test_cli_cell_writes_the_failed_check_list_apart_from_the_cell_identities(tmp_path: Path):
    formula = LTE_SAMPLE.replace(b"mMcc=234", b"mMcc=23").replace(b"TestNet", b"=1+1")
    path = _image(tmp_path, b"\x00" * 32 + LTE_SAMPLE + b"\n" + formula + b"\x00" * 32)
    out = tmp_path / "cell-out"
    assert main(["cell", str(path), "--out", str(out), "--quiet"]) == 0
    rows = list(csv.DictReader((out / "cell_candidates.csv").open(encoding="utf-8", newline="")))
    assert [row["mcc"] for row in rows] == ["234"]
    failed = list(csv.DictReader((out / "cell_failed_checks.csv").open(encoding="utf-8", newline="")))
    assert [(row["kind"], row["reason"]) for row in failed] == [("cell-lte", "country code has 2 digits; Android writes 3 digits or null")]
    assert "mMcc=23 " in failed[0]["matched"] and int(failed[0]["address_hex"], 16) == 0x40000000 + 32 + len(LTE_SAMPLE) + 1
    summary = json.loads((out / "cell_candidates.json").read_text(encoding="utf-8"))
    assert summary["candidates"] == 1 and len(summary["towers"]) == 1
    assert [row["reason"] for row in summary["failed_checks"]] == [failed[0]["reason"]]
    assert summary["outputs"]["failed_checks_csv"].endswith("cell_failed_checks.csv")


def test_runreport_lists_failed_checks_under_the_cell_section_and_not_as_cell_identities(tmp_path: Path):
    from unbreakableforensics.gui import core, jobs

    path = _image(tmp_path, b"\x00" * 32 + LTE_SAMPLE + b"\n" + TWO_DIGIT_MCC.replace(b"12345678", b"87654321") + b"\x00" * 32)
    choices = core.Choices(sms=False, wifi=False, keyboard=False, location=False, search=False, camera=False, appdb=False,
                           messaging=False, email=False, bluetooth=False, cell=True)
    plan = core.build_image_plan(path, tmp_path / "run", "CELL-FAILED-01", choices)
    job = jobs.Job(plan, lambda _: None)
    job.start()
    job.wait()
    assert job.state == core.COMPLETED
    report_dir = plan.step("report").out
    full_html = (report_dir / "run-report.html").read_text(encoding="utf-8")
    assert "Looked like a cell record but failed a check" in full_html
    assert "country code has 2 digits; Android writes 3 digits or null" in full_html
    assert "mCi=87654321" in full_html and "CI=87654321" not in full_html.replace("mCi=87654321", "")
    assert json.loads((report_dir / "report.json").read_text(encoding="utf-8"))["cell_occurrences"] == 1


def test_a_failed_check_that_looks_like_pc_data_is_hidden_on_an_emulator_capture(tmp_path: Path):
    """Version 6 review, B4: the failed-check list passes the PC-data guard with the rest of the cell section."""
    from unbreakableforensics import runreport

    planted = "C:" + chr(92) + "Us" + "ers" + chr(92) + "ab"  # built from parts
    rows = [{"address_hex": "0x10", "form": "utf8", "kind": "lte", "reason": "country code", "matched": planted},
            {"address_hex": "0x20", "form": "utf8", "kind": "lte", "reason": "country code", "matched": "mCi=1"}]
    cell = {"rows": [], "summary": {"failed_checks": [dict(row) for row in rows]}}
    guard = runreport.guard_sections(tmp_path, None, {}, True, [("Cell towers", cell)])
    html = runreport._cell_failed_checks(cell)
    assert planted not in html and "mCi=1" in html
    assert guard["hidden"] == {"Cell towers": 1} and guard["total"] == 1
    phone = {"rows": [], "summary": {"failed_checks": [dict(row) for row in rows]}}
    (tmp_path / "acquisition.json").write_text(json.dumps({"identity": {"properties": {"Model": "Synthetic"}}}),
                                               encoding="utf-8")
    assert runreport.guard_sections(tmp_path, None, {}, False, [("Cell towers", phone)])["total"] == 0
    assert planted in runreport._cell_failed_checks(phone)
