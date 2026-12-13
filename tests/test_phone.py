"""Phone storage capture, processing and the combined report, on synthetic files only.

No phone is used: adb is the FakeRunner from conftest.py, and the archives are
built here from made-up databases and settings files (phone numbers in the
07700 900 range Ofcom keeps for drama). A passing test here says the code
reads these synthetic files as intended; it is not a test on a real phone.
"""

from __future__ import annotations

import io
import json
import sqlite3
import tarfile
import xml.etree.ElementTree as ET

import pytest

from unbreakableforensics import bundle
from unbreakableforensics.cli import main
from unbreakableforensics.phone import abx, capture, combine, combined_report, process, readers
from unbreakableforensics.phone.profile import ProfileError, load_links, load_profile, parse_profile

SMS_DB = "data/data/com.android.providers.telephony/databases/mmssms.db"
WIFI = "data/misc/apexdata/com.android.wifi/WifiConfigStore.xml"
SETTINGS = "data/system/users/0/settings_secure.xml"
BT = "data/misc/bluedroid/bt_config.conf"
WIFI_XML = ("<?xml version='1.0' encoding='utf-8'?><WifiConfigStoreData><NetworkList><Network>"
            "<WifiConfiguration><string name=\"SSID\">&quot;SyntheticNet&quot;</string>"
            "<string name=\"PreSharedKey\">&quot;synthetic-key&quot;</string></WifiConfiguration>"
            "</Network></NetworkList></WifiConfigStoreData>")


def sms_db(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.execute("CREATE TABLE sms (_id INTEGER, thread_id INTEGER, address TEXT, date INTEGER, date_sent INTEGER,"
               " type INTEGER, read INTEGER, body TEXT)")
    db.executemany("INSERT INTO sms VALUES (?,?,?,?,?,?,?,?)", rows)
    db.commit()
    db.close()


ROWS = [(1, 1, "+447700900111", 1793524500000, 0, 1, 1, "Running late, see you at the station"),
        (2, 1, "+447700900111", 1793524590000, 0, 2, 1, "Ok"),
        (3, 2, "+447700900333", 1793600000000, 0, 1, 1, "Only kept on storage")]


def phone_tree(root):
    """A folder laid out like the phone's /data, with an SMS database, Wi-Fi, ABX settings and Bluetooth."""
    sms_db(root / SMS_DB, ROWS)
    (root / WIFI).parent.mkdir(parents=True, exist_ok=True)
    (root / WIFI).write_text(WIFI_XML, encoding="utf-8")
    element = ET.fromstring('<settings version="1"><setting id="7" name="bluetooth_name" value="Synthetic phone"'
                            ' package="android" defaultSysSet="true"/></settings>')
    (root / SETTINGS).parent.mkdir(parents=True, exist_ok=True)
    (root / SETTINGS).write_bytes(abx.encode(element))
    (root / BT).parent.mkdir(parents=True, exist_ok=True)
    (root / BT).write_text("[Adapter]\nName = Synthetic phone\n[00:00:5e:00:53:01]\nName = Synthetic headset\n",
                           encoding="utf-8")
    return root


def reiko_archive(tmp_path):
    """extraction.tar.gz as reiko_acquisition's script.sh makes it: every name under Dump/data/."""
    src = phone_tree(tmp_path / "src")
    archive = tmp_path / "extraction.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(src / "data", arcname="Dump/data")
    return archive


# --- profile ------------------------------------------------------------------

def test_the_installed_profile_and_links_load_and_credit_kai():
    profile = load_profile()
    links = load_links()
    ids = [a.id for a in profile.artefacts]
    assert "sms" in ids and "wifi" in ids and "chrome" in ids and "whatsapp" in ids
    assert "Kaito-Yuzus/reiko_acquisition" in profile.credit
    assert len(profile.sha256) == 64
    assert set(links.kinds) == {"text", "word", "phone", "search", "url", "wifi", "email"}
    assert links.partial_min_length == 12


def test_a_profile_path_that_climbs_out_or_is_relative_is_refused():
    base = {"format": "unbreakableforensics-phone-profile/1", "name": "t", "artefacts": [
        {"id": "x", "app": "x", "category": "x", "kind": "file", "paths": ["/data/../etc/passwd"]}]}
    with pytest.raises(ProfileError):
        parse_profile(base)
    base["artefacts"][0]["paths"] = ["data/x"]
    with pytest.raises(ProfileError):
        parse_profile(base)
    base["artefacts"][0]["paths"] = ["/data/*/x"]
    with pytest.raises(ProfileError):
        parse_profile(base)


def test_cli_lists_the_profile(capsys):
    assert main(["phone-profile"]) == 0
    out = capsys.readouterr().out
    assert "sms" in out and "links: 7 kinds" in out and "reiko_acquisition" in out


# --- archive names --------------------------------------------------------------

def test_archive_names_become_phone_paths_and_unsafe_names_are_dropped():
    assert process.phone_path_of("Dump/data/misc/a") == "/data/misc/a"
    assert process.phone_path_of("./data/misc/a") == "/data/misc/a"
    assert process.phone_path_of("/data/misc/a") == "/data/misc/a"
    assert process.phone_path_of("data/../../etc/passwd") is None
    assert process.phone_path_of("system/build.prop") is None
    assert process.phone_path_of("case1/data/misc/a", strip="case1") == "/data/misc/a"
    assert process.phone_path_of("other/data/misc/a", strip="case1") is None
    assert process.saved_name("/data/data/a/b:c?.db") == "data/data/a/b_c_.db"


# --- readers --------------------------------------------------------------------

def test_binary_xml_round_trips_and_typed_values_are_text():
    element = ET.fromstring('<a n="7" big="9999999999" on="true" s="text"><b>inner</b></a>')
    back = abx.read(abx.encode(element))
    assert back.tag == "a" and back.get("n") == "7" and back.get("big") == "9999999999"
    assert back.get("on") == "true" and back.get("s") == "text"
    assert back.find("b").text == "inner"
    with pytest.raises(abx.AbxError):
        abx.read(b"ABX\x00\x22")


def test_xml_with_a_doctype_is_refused():
    with pytest.raises(ValueError):
        readers.parse_xml(b"<?xml version='1.0'?><\x21DOCTYPE x [<\x21ENTITY e 'boom'>]><x>&e;</x>")


def test_times_are_converted_from_each_android_form():
    assert readers.convert_time(1793524500000, "unix_ms") == "2026-11-01T09:15:00.000Z"
    assert readers.convert_time(1793524500, "unix_s") == "2026-11-01T09:15:00Z"
    # WebKit time: microseconds since 1601 (Chrome)
    assert readers.convert_time((1793524500 + 11644473600) * 1000000, "webkit_us") == "2026-11-01T09:15:00.000Z"
    assert readers.convert_time(0, "unix_ms") == ""
    assert readers.convert_time("not a number", "unix_ms") == ""


def test_sqlite_is_read_from_a_copy_with_its_write_ahead_log(tmp_path):
    db_path = tmp_path / "mmssms.db"
    sms_db(db_path, ROWS[:1])
    keep = sqlite3.connect(db_path)
    keep.execute("PRAGMA journal_mode=WAL")
    keep.execute("PRAGMA wal_autocheckpoint=0")
    keep.execute("INSERT INTO sms VALUES (9, 1, '+447700900111', 1793524600000, 0, 1, 1, 'only in the WAL')")
    keep.commit()
    assert (tmp_path / "mmssms.db-wal").stat().st_size > 0
    before = db_path.read_bytes(), (tmp_path / "mmssms.db-wal").read_bytes()
    artefact = next(a for a in load_profile().artefacts if a.id == "sms")
    result = readers.read_sqlite(db_path, "/" + SMS_DB, artefact, artefact.tables)
    after = db_path.read_bytes(), (tmp_path / "mmssms.db-wal").read_bytes()
    keep.close()
    bodies = [r.fields["body"] for r in result.records]
    assert "only in the WAL" in bodies
    assert after == before


# --- phone-process --------------------------------------------------------------

def test_a_reiko_style_archive_is_processed_into_records_files_and_reports(tmp_path):
    archive = reiko_archive(tmp_path)
    summary = process.process(archive, tmp_path / "run")
    run = tmp_path / "run"
    assert summary["files_taken"] == 4 and summary["problems"] == []
    assert any("ABX" in n for n in summary["notes"])
    records = process.read_records(run)
    by = {}
    for r in records:
        by.setdefault(r["artefact"], []).append(r)
    assert [r["fields"]["body"] for r in by["sms"]] == [row[7] for row in ROWS]
    assert by["sms"][0]["time_utc"] == "2026-11-01T09:15:00.000Z"
    assert by["sms"][0]["fields"]["type (meaning)"] == "received (inbox)"
    assert by["sms"][0]["match"] == {"phone": ["+447700900111"], "text": ["Running late, see you at the station"]}
    assert by["wifi"][0]["match"] == {"wifi": ['"SyntheticNet"']}
    assert by["wifi"][0]["sensitive"] == ["PreSharedKey"]
    assert by["device-settings"][0]["fields"]["value"] == "Synthetic phone"
    assert [r["fields"]["Name"] for r in by["bluetooth"]] == ["Synthetic phone", "Synthetic headset"]
    files = process.read_files(run)
    saved = run / files[0]["saved_as"]
    assert saved.is_file() and process.sha256_file(saved) == files[0]["sha256"]
    meta = json.loads((run / "phone.json").read_text(encoding="utf-8"))
    assert meta["source_sha256"] == process.sha256_file(archive)
    assert meta["artefacts"]["whatsapp"]["files"] == 0 and "not_found" in meta["artefacts"]["whatsapp"]
    full = (run / "phone-report.html").read_text(encoding="utf-8")
    assert "Running late" in full and not (run / "phone-report-redacted.html").exists()
    assert "&quot;synthetic-key&quot; <span class='small'>(password or key)</span>" in full
    assert "Keep it on this PC" in full
    assert "<script" not in full and "was deleted" not in full.replace("that anything was deleted", "")
    assert "reiko_acquisition" in full


def test_a_folder_copy_is_read_and_a_used_output_folder_is_refused(tmp_path):
    src = phone_tree(tmp_path / "copy")
    summary = process.process(src, tmp_path / "run")
    assert summary["files_taken"] == 4 and summary["source_kind"] == "folder"
    with pytest.raises(process.ProcessError):
        process.process(src, tmp_path / "run")


def test_links_and_odd_members_in_an_archive_are_not_taken(tmp_path):
    archive = tmp_path / "odd.tar"
    with tarfile.open(archive, "w") as tar:
        link = tarfile.TarInfo("data/misc/bluedroid/bt_config.conf")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        tar.addfile(link)
        climb = tarfile.TarInfo("data/../../outside.txt")
        data = b"x"
        climb.size = len(data)
        tar.addfile(climb, io.BytesIO(data))
    summary = process.process(archive, tmp_path / "run")
    assert summary["files_taken"] == 0
    assert not (tmp_path / "outside.txt").exists()


def test_cli_phone_process(tmp_path, capsys):
    archive = reiko_archive(tmp_path)
    assert main(["phone-process", str(archive), "--out", str(tmp_path / "run")]) == 0
    assert "4 taken" in capsys.readouterr().out
    assert main(["phone-process", str(tmp_path / "missing.tar")]) == 2


# --- phone-capture --------------------------------------------------------------

def _tar_bytes(tmp_path):
    src = phone_tree(tmp_path / "device")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        tar.add(src / "data", arcname="data")
    return buffer.getvalue()


def test_capture_streams_a_root_tar_and_writes_nothing_on_the_phone(tmp_path, fake_runner):
    from unbreakableforensics.collect.adb import Adb
    data = _tar_bytes(tmp_path)
    found = "\n".join("/" + p for p in (SMS_DB, WIFI, SETTINGS, BT)) + "\n"
    runner = fake_runner({
        "shell id -u": (0, "0\n", ""),
        "getprop": (0, "[ro.product.model]: [Synthetic]\n[ro.build.version.release]: [16]\n"
                       "[ro.serialno]: [SYNTHSERIAL]\n", ""),
        "for p in": (0, found, ""),
        "exec-out": (0, data, ""),
    })
    adb = Adb(serial="SYNTHSERIAL", adb_path="/home/someone/platform-tools/adb", runner=runner)
    record = capture.capture(adb, tmp_path / "cap")
    cap = tmp_path / "cap" / "01-capture"
    assert (cap / "phone.tar").read_bytes() == data
    assert record["archive_members"] > 0 and record["paths_found"][0] == "/" + SMS_DB
    assert record["processing"]["records"] >= 6
    text = (cap / "capture.json").read_text(encoding="utf-8")
    assert "SYNTHSERIAL" not in text and "/home/someone" not in text
    assert json.loads(text)["device"]["ro.product.model"] == "Synthetic"
    assert (cap / "phone.tar.sha256").read_text(encoding="ascii").startswith(record["archive_sha256"])
    assert not any("push" in c or "/sdcard" in " ".join(c) or "/storage" in " ".join(c) for c in runner.calls)
    tar_call = next(c for c in runner.calls if "exec-out" in c)
    assert tar_call[-1].startswith("tar -cf - ")  # adb shell is already uid 0 here, so no su
    assert "/data/misc/bluedroid/bt_config.conf" in tar_call[-1]


def test_capture_without_root_stops_before_copying(tmp_path, fake_runner):
    from unbreakableforensics.collect.adb import Adb
    runner = fake_runner({"id -u": (0, "2000\n", "")})
    with pytest.raises(capture.CaptureError):
        capture.capture(Adb(adb_path="adb", runner=runner), tmp_path / "cap")
    assert not any("exec-out" in c for c in runner.calls)


def test_shell_quoting_keeps_globs_and_spaces_safe():
    assert capture.quote_pattern("/data/a b/msgstore*.crypt14") == "'/data/a b/msgstore'*.crypt14"
    command = capture.resolve_command(["/data/x y", "/data/z"])
    assert command.startswith("for p in '/data/x y' /data/z;")
    assert capture.tar_command(["/data/x y"]) == "tar -cf - '/data/x y' 2>/dev/null"


def test_cli_phone_capture_dry_run_prints_the_commands(capsys):
    assert main(["phone-capture", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "for p in" in out and "tar -cf -" in out


# --- combine --------------------------------------------------------------------

def _ram_run(tmp_path):
    import csv
    run = tmp_path / "processing-20261127-120000"
    sms = run / "02-sms"
    sms.mkdir(parents=True)
    with open(sms / "sms_candidates.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["address", "file_offset", "form", "sender", "text"])
        writer.writeheader()
        writer.writerow({"address": "4096", "file_offset": "32", "form": "deliver", "sender": "+447700900111",
                         "text": "Running late, see you at the station"})
        writer.writerow({"address": "8192", "file_offset": "64", "form": "deliver", "sender": "+447700900222",
                         "text": "Bring the parcel"})
    vals = run / "06-app-memory"
    vals.mkdir()
    with open(vals / "values.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["pid", "process", "physical_address", "virtual_address",
                                                    "kind", "text"])
        writer.writeheader()
        writer.writerow({"pid": "4242", "process": "com.google.android.apps.messaging", "physical_address": "0x3000",
                         "virtual_address": "0x7000", "kind": "utf16le", "text": "see you at the station"})
    (vals / "app-memory.json").write_text("{}", encoding="utf-8")
    return run


def test_normalising_rules():
    assert combine.normalise("+44 7700 900111", "phone") == combine.normalise("07700900111", "phone")
    assert combine.normalise('"SyntheticNet"', "ssid") == "SyntheticNet"
    assert combine.normalise("https://www.Example.org/a/", "url") == "example.org/a"
    assert combine.normalise("  Hello   THERE ", "text") == "hello there"
    assert combine.normalise("'=cmd", "exact") == "=cmd"


def test_combined_bundle_links_and_never_says_deleted(tmp_path):
    phone = tmp_path / "phone"
    process.process(reiko_archive(tmp_path), phone)
    run = _ram_run(tmp_path)
    summary = combined_report.build(run, phone, tmp_path / "combined")
    out = tmp_path / "combined"
    db = sqlite3.connect(out / "viewer.sqlite")
    meta = dict(db.execute("SELECT key, value FROM meta"))
    assert meta["format"] == "unbreakableforensics-viewer/12" == bundle.FORMAT
    assert meta["phone_run_path"] == "../phone"  # the viewer opens saved copies through it
    saved = db.execute("SELECT saved_as FROM phone_files LIMIT 1").fetchone()[0]
    assert (out / meta["phone_run_path"] / saved).is_file()
    links = {(k, v): (s, h, rc, pc) for k, v, s, h, rc, pc in
             db.execute("SELECT kind, value, status, how, ram_count, phone_count FROM links")}
    assert links[("text", "Running late, see you at the station")] == (combine.BOTH, "exact and partial", 2, 1)
    assert links[("phone", "+447700900111")][0] == combine.BOTH
    assert links[("text", "Bring the parcel")][0] == combine.RAM_ONLY
    assert links[("phone", "+447700900222")][0] == combine.RAM_ONLY
    assert links[("text", "Only kept on storage")][0] == combine.STORAGE_ONLY
    assert links[("wifi", "SyntheticNet")][0] == combine.STORAGE_ONLY
    assert db.execute("SELECT COUNT(*) FROM phone_records").fetchone()[0] == 7
    assert summary["phone"]["links"][combine.BOTH] == 2
    db.close()
    full = (out / "combined-report.html").read_text(encoding="utf-8")
    assert "Bring the parcel" in full and not (out / "combined-report-redacted.html").exists()
    page = full
    assert "may have been deleted" in page
    assert "was deleted" not in page.replace("that anything was deleted", "")
    rows = (out / "links.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].startswith("kind,label,value,status") and len(rows) == 1 + len(links)
    assert json.loads((out / "combined.json").read_text(encoding="utf-8"))["bundle_sha256"] == summary["sha256"]


def test_a_bundle_without_a_phone_run_has_empty_phone_tables(tmp_path):
    run = _ram_run(tmp_path)
    bundle.build(run, tmp_path / "v")
    db = sqlite3.connect(tmp_path / "v" / "viewer.sqlite")
    assert db.execute("SELECT COUNT(*) FROM links").fetchone()[0] == 0
    assert db.execute("SELECT COUNT(*) FROM phone_records").fetchone()[0] == 0
    db.close()


def test_cli_combine_refuses_a_folder_that_is_not_a_phone_run(tmp_path, capsys):
    run = _ram_run(tmp_path)
    assert main(["combine", str(run), str(tmp_path)]) == 2
    assert "not a phone-process run" in capsys.readouterr().out
    phone = tmp_path / "phone"
    process.process(reiko_archive(tmp_path), phone)
    assert main(["combine", str(run), str(phone), "--out", str(tmp_path / "c")]) == 0
    assert "in RAM and on storage" in capsys.readouterr().out
