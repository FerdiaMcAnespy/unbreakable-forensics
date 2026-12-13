"""The host-data guard for emulator captures. Made-up values only.

The PC paths are put together at run time, so the source holds no path that
looks like a real user folder.
"""

from __future__ import annotations

import csv
import hashlib
import json
from types import SimpleNamespace

import pytest

from unbreakableforensics import bundle, cli, hostguard, runreport
from unbreakableforensics.gui import core, results

from test_bundle import make_run as make_bundle_run
from test_bundle import query, write_csv
from test_report_keyboard import add_keyboard, kb_row
from test_runreport import make_run, row

BS = "\\"
USER = "exampleuser"
WIN_PATH = "C:" + BS + "Users" + BS + USER + BS + "Documents" + BS + "notes.txt"
WIN_PATH_ESCAPED = "C:" + BS * 2 + "Users" + BS * 2 + USER + BS * 2 + "Desktop"
WIN_PATH_FORWARD = "c:/users/" + USER + "/Downloads"
MAC_PATH = "/" + "Users" + "/" + USER + "/Library"
ADB_KEY = "QAAAA" + "Ab3+" * 170 + "= " + USER + "@" + "examplepc"
RENDERER = "Android Emulator OpenGL ES Translator (NVIDIA GeForce RTX 3060/PCIe/SSE2)"


@pytest.fixture(autouse=True)
def no_words_file(tmp_path, monkeypatch):
    """The examiner's own words file is never read by these tests."""
    monkeypatch.setenv(hostguard.WORDS_ENV, str(tmp_path / "no-words-here.txt"))


def utf16(text):
    return text.encode("utf-16-le").decode("latin-1")


# --- the patterns -------------------------------------------------------------------------------

def test_a_windows_user_folder_path_is_matched_in_each_written_form():
    assert hostguard.matches(WIN_PATH) == ["Windows user folder path", "Windows path"]
    assert "Windows user folder path" in hostguard.matches("path=" + WIN_PATH_ESCAPED)
    assert "Windows user folder path" in hostguard.matches(WIN_PATH_FORWARD)
    assert "Windows user folder path" in hostguard.matches(BS + "Users" + BS + USER)


def test_a_windows_user_folder_path_in_utf16_text_is_matched():
    assert "Windows user folder path" in hostguard.matches(utf16(WIN_PATH))
    assert "Windows user folder path" in hostguard.matches(WIN_PATH.replace(BS, BS + "x00" + BS))


def test_android_paths_are_not_windows_or_pc_paths():
    for value in ("/data/system/users/0/settings_secure.xml", "/storage/emulated/0/Download/a.pdf",
                  "/data/user/0/com.example/files", "content://media/external/images"):
        assert hostguard.matches(value) == [], value


def test_a_pc_home_folder_path_is_matched_but_the_android_users_folder_is_not():
    assert hostguard.matches(MAC_PATH) == ["PC user folder path"]
    assert hostguard.matches("/data/system/users/0") == []


def test_another_windows_path_is_matched():
    assert hostguard.matches("D:" + BS + "captures" + BS + "run1") == ["Windows path"]
    assert hostguard.matches("ratio 3:2 and a:b") == []


def test_an_adb_public_key_is_matched_and_short_base64_is_not():
    assert hostguard.matches(ADB_KEY) == ["adb public key"]
    assert hostguard.matches("QAAAA" + "Ab3+" * 10) == []
    assert hostguard.matches("AAAA" * 200) == []


def test_pc_program_names_are_matched_and_the_planted_markers_are_not():
    assert hostguard.matches("limereport.exe --serial x") == ["Windows program name"]
    assert hostguard.matches("started adb.exe") == ["Windows program name"]
    for value in ("limereport+TOKEN", "?limereport=TOKEN", "LRMARK", "LRSMS", "com.android.exec"):
        assert hostguard.matches(value) == [], value


def test_a_pc_graphics_card_is_matched_and_phone_gpus_are_not():
    assert hostguard.matches(RENDERER) == ["PC graphics card name"]
    assert hostguard.matches("ANGLE (Intel, Intel(R) UHD Graphics 630)") == ["PC graphics card name"]
    assert hostguard.matches("AMD Radeon RX 6600") == ["PC graphics card name"]
    for value in ("Adreno (TM) 642L", "Mali-G78 MP20", "PowerVR Rogue GE8320", "Google SwiftShader"):
        assert hostguard.matches(value) == [], value


def test_row_matches_reads_every_cell_but_not_the_reports_own_keys():
    assert hostguard.row_matches({"value": "hello", "text": WIN_PATH}) == ["Windows user folder path", "Windows path"]
    assert hostguard.row_matches({"value": "hello", "_note": WIN_PATH}) == []


def test_extra_words_are_read_only_from_the_local_file_when_it_is_there(tmp_path):
    words = tmp_path / "words.txt"
    assert hostguard.extra_words(words) == ()
    words.write_text("# my own words\nab\nExampleUser\n\nexampleuser\n", encoding="utf-8")
    assert hostguard.extra_words(words) == ("exampleuser",)
    assert hostguard.matches("note by EXAMPLEUSER today", ("exampleuser",)) == ["extra word"]
    assert hostguard.matches("note by nobody", ("exampleuser",)) == []


def test_the_words_file_location_follows_the_environment_variable(tmp_path, monkeypatch):
    monkeypatch.setenv(hostguard.WORDS_ENV, str(tmp_path / "mine.txt"))
    assert hostguard.words_path() == tmp_path / "mine.txt"


def test_hide_rows_keeps_order_and_counts_by_pattern():
    rows = [{"v": "a"}, {"v": WIN_PATH}, {"v": "b"}, {"v": ADB_KEY}]
    kept, hidden, found, clipboard = hostguard.hide_rows(rows)
    assert kept == [{"v": "a"}, {"v": "b"}] and hidden == 2
    assert found == {"Windows user folder path": 1, "Windows path": 1, "adb public key": 1}
    assert hostguard.hidden_line(1) == "1 result hidden: it may hold data from the PC the emulator ran on"
    assert hostguard.hidden_line(12).startswith("12 results hidden:")


# --- telling an emulator capture from a phone ---------------------------------------------------

def test_identity_with_qemu_or_an_emulator_build_is_an_emulator():
    assert hostguard.identity_kind({"properties": {"Emulator": "1"}})[0] == hostguard.EMULATOR
    kind, basis = hostguard.identity_kind({"properties": {"Build fingerprint": "google/sdk_gphone64_x86_64/emu64xa:14"}})
    assert kind == hostguard.EMULATOR and "sdk_gphone" in basis


def test_identity_of_a_phone_is_a_phone_and_no_identity_is_unknown():
    assert hostguard.identity_kind({"properties": {"Model": "Pixel 6a", "Emulator": None}})[0] == hostguard.PHONE
    assert hostguard.identity_kind(None)[0] == hostguard.UNKNOWN
    assert hostguard.identity_kind({"properties": {"Model": None}})[0] == hostguard.UNKNOWN


def set_identity(run, properties):
    path = run.parent / "01-capture" / "acquisition.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["identity"] = {"properties": properties, "kernel": None, "sims": [], "notes": []}
    path.write_text(json.dumps(data), encoding="utf-8")


def test_an_unknown_capture_is_not_guarded_unless_marked(tmp_path):
    run = make_run(tmp_path, [row()])
    decided = hostguard.capture_kind(run)
    assert decided["kind"] == hostguard.UNKNOWN and decided["guarded"] is False
    marked = hostguard.capture_kind(run, marked=True)
    assert marked["kind"] == hostguard.EMULATOR and marked["guarded"] and "--emulator" in marked["basis"]


def test_the_mark_file_in_the_case_folder_marks_an_emulator(tmp_path):
    run = make_run(tmp_path, [row()])
    (run.parent / hostguard.MARK_FILE).write_text('{"kind": "emulator"}', encoding="utf-8")
    decided = hostguard.capture_kind(run)
    assert decided["guarded"] and hostguard.MARK_FILE in decided["basis"]


def test_the_window_choice_and_the_adb_serial_mark_an_emulator(tmp_path):
    run = make_run(tmp_path, [row()])
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    record["choices"][hostguard.CHOICE_KEY] = True
    assert hostguard.capture_kind(run, "gui-processing.json", record)["guarded"]
    by_serial = hostguard.capture_kind(run, "gui-run.json", {"device": {"serial": "emulator-5554"}})
    assert by_serial["guarded"] and "serial" in by_serial["basis"]


def test_a_phone_identity_is_not_guarded(tmp_path):
    run = make_run(tmp_path, [row()])
    set_identity(run, {"Model": "Pixel 6a", "Emulator": None})
    decided = hostguard.capture_kind(run)
    assert decided["kind"] == hostguard.PHONE and decided["guarded"] is False


def test_an_unknown_capture_gets_a_warning_that_nothing_was_hidden(tmp_path):
    run = make_run(tmp_path, [row()])
    decided = hostguard.capture_kind(run)
    warning = hostguard.unknown_warning(decided)
    assert "nothing was hidden" in warning and hostguard.MARK_FILE in warning and '{"kind": "emulator"}' in warning
    assert "x86_64" not in warning
    assert decided["guarded"] is False


def test_an_unknown_capture_whose_ram_map_names_x86_64_gets_the_stronger_warning(tmp_path):
    run = make_run(tmp_path, [row()])
    (run / "07-ram-map").mkdir(exist_ok=True)
    (run / "07-ram-map" / "ram-map.json").write_text(json.dumps({"kernel": {"architecture": "x86_64"}}),
                                                     encoding="utf-8")
    decided = hostguard.capture_kind(run)
    assert decided["kind"] == hostguard.UNKNOWN and decided["guarded"] is False
    warning = hostguard.unknown_warning(decided)
    assert "x86_64" in warning and "may be an emulator capture" in warning and "nothing was hidden" in warning


def test_an_unknown_capture_whose_profile_names_arm64_gets_only_the_plain_warning(tmp_path):
    run = make_run(tmp_path, [row()])
    (run / "05-profile").mkdir(exist_ok=True)
    (run / "05-profile" / "profile.json").write_text(json.dumps({"kernel": {"architecture": "arm64"}}),
                                                     encoding="utf-8")
    warning = hostguard.unknown_warning(hostguard.capture_kind(run))
    assert "nothing was hidden" in warning and "x86_64" not in warning


def test_a_phone_or_an_emulator_capture_gets_no_unknown_warning(tmp_path):
    run = make_run(tmp_path, [row()])
    assert hostguard.unknown_warning(hostguard.capture_kind(run, marked=True)) == ""
    set_identity(run, {"Model": "Pixel 6a"})
    assert hostguard.unknown_warning(hostguard.capture_kind(run)) == ""


def test_the_warning_does_not_change_what_an_unknown_report_shows(tmp_path, capsys):
    run = make_run(tmp_path, [row(text="LRSMS kept message"), row(text="copied " + WIN_PATH, address=0xCA092504)])
    assert cli.main(["report", str(run), "--out", str(run / "r")]) == 0
    captured = capsys.readouterr()
    assert "nothing was hidden" in captured.out and hostguard.MARK_FILE in captured.out
    full = (run / "r" / "run-report.html").read_text(encoding="utf-8")
    assert USER in full and "results hidden" not in full


def test_the_bundle_and_explain_commands_print_the_unknown_warning(tmp_path, capsys):
    run = make_bundle_run(tmp_path)
    add_pc_rows(run)
    assert cli.main(["bundle", str(run), "--out", str(tmp_path / "b")]) == 0
    assert "nothing was hidden" in capsys.readouterr().out
    assert len(query(tmp_path / "b" / bundle.BUNDLE_NAME, "SELECT id FROM findings WHERE finder = 'email'")) == 3
    report_run = make_run(tmp_path / "second", [row(text="LRSMS kept message")])
    assert cli.main(["explain", str(report_run)]) == 0
    assert "nothing was hidden" in capsys.readouterr().out


# --- the run report -----------------------------------------------------------------------------

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def emulator_run(tmp_path):
    run = make_run(tmp_path, [row(text="LRSMS kept message"), row(text="copied " + WIN_PATH, address=0xCA092504),
                              row(text=ADB_KEY, address=0xCA092604)])
    set_identity(run, {"Model": "sdk_gphone64_x86_64", "Emulator": "1"})
    return run


def test_an_emulator_report_hides_matching_rows_and_shows_counts(tmp_path):
    run = emulator_run(tmp_path)
    before = sha(run / "04-sms" / "sms_candidates.csv")
    summary = runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert not (run / "out" / "run-report-redacted.html").exists()
    page = full
    assert "This is an emulator capture." in page and "Turn clipboard sharing off" in page
    assert "SMS: 2 results hidden: they may hold data from the PC the emulator ran on" in page
    assert USER not in page and ADB_KEY[:40] not in page
    assert "LRSMS kept message" in full
    assert summary["capture_kind"] == hostguard.EMULATOR and summary["host_data_hidden"] == {"SMS": 2}
    assert summary["occurrences"] == 1
    for name in ("report.json", "report.html", "explained.json", "explained.html", "timeline.html"):
        assert USER not in (run / "out" / name).read_text(encoding="utf-8"), name
    assert sha(run / "04-sms" / "sms_candidates.csv") == before


def test_a_phone_report_shows_every_row_and_no_notice(tmp_path):
    run = make_run(tmp_path, [row(text="LRSMS kept message"), row(text="copied " + WIN_PATH, address=0xCA092504)])
    set_identity(run, {"Model": "Pixel 6a"})
    summary = runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "This is an emulator capture." not in full and "results hidden" not in full
    assert "LRSMS kept message" in full and USER in full
    assert summary["capture_kind"] == hostguard.PHONE and summary["host_data_hidden"] is None
    assert summary["occurrences"] == 2


def test_an_emulator_report_with_nothing_to_hide_says_so(tmp_path):
    run = make_run(tmp_path, [row(text="LRSMS kept message")])
    summary = runreport.build(run, run / "out", emulator=True)
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "No result was clipboard content or looked like PC data, so nothing was hidden." in full
    assert summary["host_data_hidden"] == {}


def test_the_report_command_takes_emulator_and_prints_the_counts(tmp_path, capsys):
    run = make_run(tmp_path, [row(text="LRSMS kept"), row(text=RENDERER, address=0xCA092504)])
    assert cli.main(["report", str(run), "--out", str(run / "r"), "--emulator"]) == 0
    out = capsys.readouterr().out
    assert "Capture kind: emulator (marked with --emulator)" in out
    assert "SMS: 1 result hidden" in out and "GeForce" not in out


def test_the_explain_command_hides_rows_of_an_emulator_capture(tmp_path, capsys):
    run = emulator_run(tmp_path)
    assert cli.main(["explain", str(run)]) == 0
    out = capsys.readouterr().out
    assert "This is an emulator capture." in out and "SMS: 2 results hidden" in out and USER not in out


# --- the viewer bundle --------------------------------------------------------------------------

def add_pc_rows(run):
    write_csv(run / "06-email" / "email_candidates.csv", ["address_hex", "file_offset", "kind", "value"], [
        {"address_hex": "0xca000300", "file_offset": "1", "kind": "path", "value": WIN_PATH},
        {"address_hex": "0xca000400", "file_offset": "2", "kind": "renderer", "value": RENDERER},
        {"address_hex": "0xca000500", "file_offset": "3", "kind": "header", "value": "Subject: LRMARK"}])


def test_an_emulator_bundle_holds_no_hidden_row(tmp_path):
    run = make_bundle_run(tmp_path, app_memory=True)
    add_pc_rows(run)
    (run / hostguard.MARK_FILE).write_text('{"kind": "emulator"}', encoding="utf-8")
    summary = bundle.build(run, tmp_path / "b")
    path = tmp_path / "b" / bundle.BUNDLE_NAME
    assert summary["capture_kind"] == hostguard.EMULATOR and summary["host_data_hidden"] == {"email": 2}
    values = [v for (v,) in query(path, "SELECT value FROM findings")]
    assert "Subject: LRMARK" in values and "limereport+TOKEN" in values
    raw = path.read_bytes()
    assert USER.encode() not in raw and b"GeForce" not in raw
    meta = dict(query(path, "SELECT key, value FROM meta"))
    assert meta["capture_kind"] == hostguard.EMULATOR and json.loads(meta["host_data_hidden"]) == {"email": 2}
    assert meta["host_data_notice"] == hostguard.NOTICE
    rows = query(path, "SELECT row_number FROM findings WHERE finder = 'email'")
    assert rows == [(3,)]


def test_a_bundle_that_is_not_an_emulator_keeps_every_row(tmp_path):
    run = make_bundle_run(tmp_path)
    add_pc_rows(run)
    summary = bundle.build(run, tmp_path / "b")
    path = tmp_path / "b" / bundle.BUNDLE_NAME
    assert summary["capture_kind"] == hostguard.UNKNOWN and summary["host_data_hidden"] is None
    assert len(query(path, "SELECT id FROM findings WHERE finder = 'email'")) == 3
    meta = dict(query(path, "SELECT key, value FROM meta"))
    assert "host_data_hidden" not in meta and meta["capture_kind"] == hostguard.UNKNOWN


def test_the_bundle_command_takes_emulator(tmp_path, capsys):
    run = make_bundle_run(tmp_path)
    add_pc_rows(run)
    assert cli.main(["bundle", str(run), "--out", str(tmp_path / "b"), "--emulator"]) == 0
    out = capsys.readouterr().out
    assert "capture kind: emulator" in out and "email: 2 results hidden" in out


# --- the window ---------------------------------------------------------------------------------

def gui_plan(tmp_path, emulator):
    out = tmp_path / "run" / "wifi"
    out.mkdir(parents=True)
    with open(out / "wifi_candidates.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(["address_hex", "file_offset", "range_index", "form", "ssid"])
        writer.writerow(["0x40000000", "0", "0", "text", "MadeUpNetwork"])
        writer.writerow(["0x40000100", "0", "0", "text", WIN_PATH])
    step = SimpleNamespace(key="wifi", status=core.DONE, out=out, title="Wi-Fi", detail="", warnings=[])
    return SimpleNamespace(steps=[step], run_dir=tmp_path / "run", device=None, route="image",
                           choices=core.Choices(emulator=emulator))


def test_the_window_hides_matching_rows_of_an_emulator_capture(tmp_path):
    table = results.finding_table(gui_plan(tmp_path, True), "wifi")
    assert [r[2] for r in table["rows"]] == ["MadeUpNetwork"]
    assert table["total"] == 1 and table["hidden"] == 1
    lines = results.run_summary(gui_plan(tmp_path / "again", True), "Completed")
    assert hostguard.NOTICE in lines
    assert "Treated as an emulator capture because: marked as an emulator capture in the window." in lines


def test_the_window_shows_every_row_of_a_capture_not_marked(tmp_path):
    table = results.finding_table(gui_plan(tmp_path, False), "wifi")
    assert len(table["rows"]) == 2 and table["hidden"] == 0


def test_the_choice_is_recorded_and_disclosed():
    choices = core.Choices(emulator=True)
    assert choices.record()[hostguard.CHOICE_KEY] is True
    assert any(line.startswith(hostguard.NOTICE) for line in core.disclosures(choices))
    assert core.Choices().record()[hostguard.CHOICE_KEY] is False


# --- clipboard results are always hidden on an emulator -----------------------------------------

def clip_row(value="meeting notes for tuesday", label="clipData", address=0xCA092704):
    return kb_row(kind="clipboard", value=value, address=address, label=label, matched=f'{label}="{value}"')


def test_clipboard_rows_are_recognised_by_kind_or_label_and_settings_are_not():
    assert hostguard.is_clipboard(clip_row())
    assert hostguard.is_clipboard({"kind": "", "label": "clipLabel", "value": "x"})
    assert hostguard.is_clipboard({"kind": "Clipboard", "value": "x"})
    assert not hostguard.is_clipboard({"kind": "setting", "value": "clipboard_primary_timestamp=1700000000"})
    assert not hostguard.is_clipboard(kb_row())


def test_the_keyboard_finders_new_clipboard_rows_are_all_clipboard_rows(tmp_path):
    from test_keyboard import fixture
    from unbreakableforensics.keyboard import find_keyboard
    pieces = [("a", 'ClipData { text/plain {T:copied on the PC} }'), ("b", 'clipData="two\nlines"'),
              ("c", 'clipLabel="' + "x" * 5000 + '"')]
    image, _ = fixture(tmp_path, pieces, size=0x80000)
    rows = [c.row() for c in find_keyboard(image, ("text",))]
    assert sorted(r["label"] for r in rows) == ["ClipData", "clipData", "clipLabel"]
    assert all(hostguard.is_clipboard(r) for r in rows)
    kept, hidden, _found, clipboard = hostguard.hide_rows(rows)
    assert kept == [] and clipboard == 3 and hidden == 0


def test_hide_reason_puts_clipboard_before_any_pattern():
    assert hostguard.hide_reason(clip_row(value=WIN_PATH)) == hostguard.CLIPBOARD
    assert hostguard.hide_reason({"value": WIN_PATH}) == "pattern"
    assert hostguard.hide_reason({"value": "hello"}) == ""


def test_hide_rows_hides_every_clipboard_row_and_counts_it_apart():
    rows = [clip_row(), {"v": "a"}, clip_row(value=WIN_PATH), {"v": ADB_KEY}]
    kept, hidden, found, clipboard = hostguard.hide_rows(rows)
    assert kept == [{"v": "a"}] and clipboard == 2 and hidden == 1 and found == {"adb public key": 1}
    assert hostguard.clipboard_line(1) == "1 clipboard result hidden: on an emulator it may be text copied on the PC"
    assert hostguard.clipboard_line(4) == "4 clipboard results hidden: on an emulator they may be text copied on the PC"


def test_the_notices_say_clipboard_results_are_always_hidden():
    assert "Every clipboard result is hidden" in hostguard.NOTICE
    assert "every clipboard result" in hostguard.SHORT_NOTICE


def test_an_emulator_report_hides_every_clipboard_row_with_its_own_count(tmp_path):
    run = make_run(tmp_path, [row(text="LRSMS kept message")])
    add_keyboard(run, [clip_row(), clip_row(value="second copied text", address=0xCA092804), kb_row()])
    summary = runreport.build(run, run / "out", emulator=True)
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert ("Keyboard and login: 2 clipboard results hidden: on an emulator they may be text copied on the PC"
            in full)
    assert "meeting notes for tuesday" not in full and "second copied text" not in full
    assert "S3cure-Pass" in full
    assert summary["clipboard_hidden"] == {"Keyboard and login": 2} and summary["host_data_hidden"] == {}
    assert summary["keyboard_occurrences"] == 1
    assert "meeting notes" not in (run / "out" / "explained.json").read_text(encoding="utf-8")


def test_a_phone_report_keeps_its_clipboard_rows(tmp_path):
    run = make_run(tmp_path, [row(text="LRSMS kept message")])
    set_identity(run, {"Model": "Pixel 6a"})
    add_keyboard(run, [clip_row(), kb_row()])
    summary = runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "meeting notes for tuesday" in full and "clipboard results hidden" not in full
    assert summary["clipboard_hidden"] is None and summary["keyboard_occurrences"] == 2


def test_an_emulator_bundle_holds_no_clipboard_row(tmp_path):
    run = make_bundle_run(tmp_path)
    write_csv(run / "07-keyboard" / "keyboard_candidates.csv", list(clip_row()), [clip_row(), kb_row()])
    summary = bundle.build(run, tmp_path / "b", emulator=True)
    path = tmp_path / "b" / bundle.BUNDLE_NAME
    assert summary["clipboard_hidden"] == {"keyboard": 1}
    assert query(path, "SELECT kind FROM findings WHERE finder = 'keyboard'") == [("password",)]
    assert b"meeting notes for tuesday" not in path.read_bytes()
    meta = dict(query(path, "SELECT key, value FROM meta"))
    assert json.loads(meta["clipboard_hidden"]) == {"keyboard": 1}


def test_a_bundle_that_is_not_an_emulator_keeps_its_clipboard_rows(tmp_path):
    run = make_bundle_run(tmp_path)
    write_csv(run / "07-keyboard" / "keyboard_candidates.csv", list(clip_row()), [clip_row(), kb_row()])
    summary = bundle.build(run, tmp_path / "b")
    assert summary["clipboard_hidden"] is None
    kinds = query(tmp_path / "b" / bundle.BUNDLE_NAME, "SELECT kind FROM findings WHERE finder = 'keyboard'")
    assert sorted(kinds) == [("clipboard",), ("password",)]


def test_the_window_hides_clipboard_rows_of_an_emulator_capture(tmp_path):
    out = tmp_path / "run" / "keyboard"
    write_csv(out / "keyboard_candidates.csv", list(clip_row()), [clip_row(), kb_row()])
    step = SimpleNamespace(key="keyboard", status=core.DONE, out=out, title="Keyboard", detail="", warnings=[])
    plan = SimpleNamespace(steps=[step], run_dir=tmp_path / "run", device=None, route="image",
                           choices=core.Choices(emulator=True))
    table = results.finding_table(plan, "keyboard")
    assert table["total"] == 1 and table["clipboard_hidden"] == 1 and table["hidden"] == 0
    plan.choices = core.Choices(emulator=False)
    assert results.finding_table(plan, "keyboard")["total"] == 2
