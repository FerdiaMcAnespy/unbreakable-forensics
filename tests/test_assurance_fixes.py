"""The assurance fixes of 12 December 2026, on synthetic data and a fake device only."""

from __future__ import annotations

import errno
import json
from collections import namedtuple
from pathlib import Path

import pytest

from test_acquire import rooted_device
from unbreakableforensics import PROTOTYPE_BANNER, build_commit, caselog, cli, integrity, run_status, space, tool_id
from unbreakableforensics.collect import acquire
from unbreakableforensics.collect.acquire import acquire_lemon, partial_reasons_of
from unbreakableforensics.collect.adb import Adb

Usage = namedtuple("Usage", "total used free")
QUIET = {"echo": lambda line: None}
LEMON_RUN = f"-n {acquire.LOOPBACK} -p"  # the collector's command line on the fake device


@pytest.fixture
def binary(tmp_path):
    path = tmp_path / "lemon.core.aarch64"
    path.write_bytes(b"\x7fELF fake collector")
    return path


def entries(folder: Path) -> list[dict]:
    return [json.loads(line) for line in (folder / caselog.LOG_NAME).read_text(encoding="utf-8").splitlines()]


def full_disk(monkeypatch, free: int = 1024) -> None:
    monkeypatch.setattr(space.shutil, "disk_usage", lambda folder: Usage(10 ** 12, 10 ** 12 - free, free))


# --- 1. free space -------------------------------------------------------------

def test_a_capture_is_refused_before_the_binary_is_pushed_when_the_image_would_not_fit(
        fake_runner, fixture_image, binary, tmp_path, monkeypatch):
    runner = fake_runner(rooted_device(fixture_image[0].read_bytes()))
    full_disk(monkeypatch)
    out = tmp_path / "acq"
    with pytest.raises(ValueError, match="refused before anything was copied to the phone: not enough free space"):
        acquire_lemon(Adb(runner=runner), binary, out, **QUIET)
    assert not runner.ran("push") and not runner.ran(LEMON_RUN) and not (out / "memory.lime").exists()
    record = json.loads((out / "acquisition.json").read_text(encoding="utf-8"))
    assert record["failed"] is True and "an estimate" in record["partial_reasons"][0]
    assert record["free_space"]["needed_bytes"] == space.capture_space_needed(0x40000 + 0x30000 + 0x20000)


def test_free_space_that_cannot_be_worked_out_is_a_warning_not_a_refusal(fake_runner, fixture_image, binary, tmp_path,
                                                                         monkeypatch):
    responses = rooted_device(fixture_image[0].read_bytes())
    responses["cat /proc/iomem"] = (0, "", "")
    full_disk(monkeypatch)
    record = acquire_lemon(Adb(runner=fake_runner(responses)), binary, tmp_path / "acq", **QUIET)
    assert any("free space was not checked" in warning for warning in record["warnings"])


def test_disk_mode_is_refused_when_the_phone_has_no_room_for_the_image(fake_runner, binary, tmp_path):
    responses = rooted_device(b"")
    responses["df -k /data/local/tmp"] = (0, "Filesystem 1K-blocks Used Available Use% Mounted on\n"
                                             "/dev/block/dm-5 1000 900 100 90% /data\n", "")
    runner = fake_runner(responses)
    with pytest.raises(ValueError, match="disk mode writes the image to the phone's storage"):
        acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", mode="disk", **QUIET)
    assert not runner.ran("push") and not runner.ran("-d /data/local/tmp/memory.lime")


def test_the_phones_free_space_is_read_from_the_available_column():
    text = "Filesystem 1K-blocks Used Available Use% Mounted on\n/dev/block/dm-5 1000 900 100 90% /data\n"
    assert acquire.parse_df_available(text) == 100 * 1024
    assert acquire.parse_df_available("df: not found\n") is None and acquire.parse_df_available("") is None


def test_an_analysis_output_folder_is_refused_with_the_estimate_stated(tmp_path, fixture_image, monkeypatch):
    from unbreakableforensics.cli.common import _check_out

    assert _check_out(tmp_path / "out", image=fixture_image[0]) == tmp_path / "out"
    full_disk(monkeypatch)
    with pytest.raises(ValueError, match="64 MiB plus a tenth of the image's size"):
        _check_out(tmp_path / "out", image=fixture_image[0])


def test_free_space_that_cannot_be_read_is_unknown(tmp_path):
    def broken(folder):
        raise OSError("no such drive")

    assert space.free_bytes(tmp_path / "new" / "deeper", broken) is None
    assert space.free_space_problem(tmp_path, 10 ** 15, "a test", broken) is None


# --- 2. a failed or interrupted capture leaves its record ----------------------

def test_an_interrupted_capture_leaves_a_record_a_case_log_entry_and_the_adb_history(fake_runner, binary, tmp_path):
    def interrupted(argv, stdout):
        raise KeyboardInterrupt

    responses = rooted_device(b"")
    responses[LEMON_RUN] = interrupted
    runner = fake_runner(responses)
    out = tmp_path / "acq"
    with pytest.raises(KeyboardInterrupt):
        acquire_lemon(Adb(serial="SYNTHSERIAL", runner=runner), binary, out, **QUIET)
    record = json.loads((out / "acquisition.json").read_text(encoding="utf-8"))
    assert record["failed"] is True and "interrupted (Ctrl-C or Cancel)" in partial_reasons_of(record)[0]
    assert runner.ran("echo 2 > /proc/sys/kernel/kptr_restrict") and runner.ran("rm -f /data/local/tmp/lemon")
    log = entries(out)
    assert [entry["action"] for entry in log] == ["acquire-start", "acquire-failed"]
    assert log[1]["adb_history"] and "interrupted" in log[1]["reason"]
    assert "SYNTHSERIAL" not in json.dumps(log[1]["adb_history"]) + json.dumps(record["adb_history"])
    assert caselog.verify(out)[0]


def test_a_capture_that_stops_on_an_error_says_why_and_raises_it(fake_runner, binary, tmp_path):
    from unbreakableforensics.collect.adb import AdbError

    out = tmp_path / "acq"
    with pytest.raises(AdbError, match="no image data arrived"):
        acquire_lemon(Adb(runner=fake_runner(rooted_device(b"", send=False))), binary, out, connect_grace=0.2, **QUIET)
    record = json.loads((out / "acquisition.json").read_text(encoding="utf-8"))
    assert record["failed"] is True and record["image_bytes_on_disk"] == 0
    assert any("no image data arrived" in reason for reason in record["partial_reasons"])
    assert entries(out)[-1]["action"] == "acquire-failed"


def test_a_full_disk_is_said_plainly():
    reason = acquire.failure_reason(OSError(errno.ENOSPC, "No space left on device"))
    assert reason.startswith("the disk that holds the image on this PC is full")
    assert "SERIAL1" not in acquire.failure_reason(RuntimeError("device SERIAL1 went away"), "SERIAL1")


def test_a_dry_run_that_fails_writes_nothing(fake_runner, tmp_path):
    out = tmp_path / "acq"
    shared: dict = {}
    acquire.record_failure(Adb(dry_run=True, runner=fake_runner()), shared, KeyboardInterrupt())
    assert not out.exists()


# --- 3. stream hash against file hash -------------------------------------------

def test_a_saved_file_that_differs_from_the_stream_makes_the_capture_partial(fake_runner, fixture_image, binary,
                                                                              tmp_path, monkeypatch):
    real = acquire.hash_file

    def changed(path, algorithms=("sha256", "md5"), progress=None):
        hashes = real(path, algorithms, progress)
        if Path(path).name == "memory.lime":
            hashes["sha256"] = "0" * 64  # as if the file on disk were not what arrived
        return hashes

    monkeypatch.setattr(acquire, "hash_file", changed)
    record = acquire_lemon(Adb(runner=fake_runner(rooted_device(fixture_image[0].read_bytes()))), binary,
                           tmp_path / "acq", **QUIET)
    assert acquire.STREAM_HASH_DIFFERS in partial_reasons_of(record)


# --- 4. case, examiner and exhibit ----------------------------------------------

def test_case_examiner_and_exhibit_are_recorded_and_the_examiner_is_withheld_from_a_shared_log(
        fake_runner, fixture_image, binary, tmp_path):
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(runner=fake_runner(rooted_device(fixture_image[0].read_bytes()))), binary, out,
                           case="SYN-7", examiner="EX-042", exhibit="AB/1", **QUIET)
    saved = json.loads((out / "acquisition.json").read_text(encoding="utf-8"))
    assert (saved["case"], saved["examiner"], saved["exhibit"]) == ("SYN-7", "EX-042", "AB/1") and record == saved
    start = entries(out)[0]
    assert (start["case"], start["examiner"], start["exhibit"]) == ("SYN-7", "EX-042", "AB/1")
    shared = tmp_path / "shared.jsonl"
    caselog.shareable_copy(out, shared)
    text = shared.read_text(encoding="utf-8")
    assert "EX-042" not in text and "SYN-7" in text and "AB/1" in text


def test_the_command_takes_the_three_identifiers():
    args = cli.build_parser().parse_args(["acquire", "lemon", "--binary", "b", "--out", "o", "--case", "C",
                                          "--examiner", "E", "--exhibit", "X"])
    assert (args.case, args.examiner, args.exhibit) == ("C", "E", "X")


def test_the_window_passes_the_identifiers_to_the_capture_command(tmp_path):
    from unbreakableforensics.gui import capture, core

    plan = capture.build_capture_plan({"serial": "emulator-5554"}, "lemon", tmp_path / "run", "C1", core.Choices(),
                                      examiner="EX-042", exhibit="AB/1")
    argv = plan.step("capture").argv
    assert argv[argv.index("--case") + 1] == "C1" and argv[argv.index("--examiner") + 1] == "EX-042"
    assert argv[argv.index("--exhibit") + 1] == "AB/1" and plan.device["examiner"] == "EX-042"


def test_the_run_report_carries_the_identifiers_and_the_capture_tool(tmp_path):
    from unbreakableforensics import runreport

    capture = tmp_path / "01-capture"
    capture.mkdir()
    (capture / "acquisition.json").write_text(json.dumps(
        {"tool": "unbreakableforensics 9.9.9", "commit": "abc", "case": "SYN-7", "examiner": "EX-042",
         "exhibit": "AB/1"}), encoding="utf-8")
    prov = runreport.provenance(tmp_path, "gui-run.json", {}, {})
    assert (prov["capture_case"], prov["capture_examiner"], prov["capture_exhibit"]) == ("SYN-7", "EX-042", "AB/1")
    assert prov["acquisition_tool"] == "unbreakableforensics 9.9.9, commit abc"


# --- 5. SHA256SUMS and a case-log entry ------------------------------------------

def test_sha256sums_lists_every_file_but_itself_and_the_case_log_and_is_never_replaced(tmp_path):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_bytes(b"a")
    (tmp_path / "sub" / "b.txt").write_bytes(b"b")
    (tmp_path / caselog.LOG_NAME).write_bytes(b"")
    digest = integrity.write_sha256sums(tmp_path)
    text = (tmp_path / "SHA256SUMS").read_text(encoding="utf-8")
    assert text == (f"{integrity.sha256_bytes(b'a')}  a.txt\n{integrity.sha256_bytes(b'b')}  sub/b.txt\n")
    assert digest == integrity.hash_file(tmp_path / "SHA256SUMS", ("sha256",))["sha256"]
    with pytest.raises(FileExistsError):
        integrity.write_sha256sums(tmp_path)


def test_the_run_report_folder_gets_sha256sums_a_case_log_entry_and_the_prototype_banner(tmp_path):
    from test_runreport import build, make_run, row

    _summary, page, out = build(make_run(tmp_path, [row()]))
    assert PROTOTYPE_BANNER in page and page.index(PROTOTYPE_BANNER) < page.index("<main>")
    listed = {line.split("  ", 1)[1] for line in (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines()}
    assert {"run-report.html", "report.json", "timeline.html"} <= listed and "SHA256SUMS" not in listed
    entry = entries(out)[-1]
    assert entry["action"] == "report"
    assert entry["sha256sums"] == integrity.hash_file(out / "SHA256SUMS", ("sha256",))["sha256"]


def test_the_bundle_folder_gets_sha256sums_and_a_case_log_entry(tmp_path):
    from test_bundle import make_run
    from unbreakableforensics import bundle

    summary = bundle.build(make_run(tmp_path), tmp_path / "viewer")
    sums = (tmp_path / "viewer" / "SHA256SUMS").read_text(encoding="utf-8")
    assert sums.splitlines()[0] == f"{summary['sha256']}  viewer.sqlite" and "viewer.sqlite.sha256" in sums
    entry = entries(tmp_path / "viewer")[-1]
    assert entry["action"] == "bundle" and entry["bundle_sha256"] == summary["sha256"]
    assert entry["sha256sums"] == integrity.hash_file(tmp_path / "viewer" / "SHA256SUMS", ("sha256",))["sha256"]


def phone_runner(tmp_path, fake_runner, tar_exit: int):
    from test_phone import BT, SETTINGS, SMS_DB, WIFI, _tar_bytes

    found = "\n".join("/" + p for p in (SMS_DB, WIFI, SETTINGS, BT)) + "\n"
    return fake_runner({"shell id -u": (0, "0\n", ""), "getprop": (0, "[ro.product.model]: [Synthetic]\n", ""),
                        "for p in": (0, found, ""), "exec-out": (tar_exit, _tar_bytes(tmp_path), "")})


def test_the_phone_storage_capture_gets_sha256sums_and_a_case_log_entry(tmp_path, fake_runner):
    from unbreakableforensics.phone import capture

    record = capture.capture(Adb(runner=phone_runner(tmp_path, fake_runner, 0)), tmp_path / "cap",
                             process_after=False)
    folder = tmp_path / "cap" / "01-capture"
    sums = (folder / "SHA256SUMS").read_text(encoding="utf-8")
    assert f"{record['archive_sha256']}  phone.tar" in sums and "capture.json" in sums
    entry = entries(folder)[-1]
    assert entry["action"] == "phone-capture" and entry["archive_sha256"] == record["archive_sha256"]
    assert record["warnings"] == [] and entry["tar_exit_code"] == 0


def test_a_non_zero_tar_exit_in_the_phone_storage_capture_is_stated(tmp_path, fake_runner, capsys):
    from unbreakableforensics.phone import capture

    record = capture.capture(Adb(runner=phone_runner(tmp_path, fake_runner, 1)), tmp_path / "cap",
                             process_after=False)
    assert len(record["warnings"]) == 1 and "tar on the phone exited with code 1" in record["warnings"][0]
    folder = tmp_path / "cap" / "01-capture"
    assert json.loads((folder / "capture.json").read_text(encoding="utf-8"))["warnings"] == record["warnings"]
    assert entries(folder)[-1]["warnings"] == record["warnings"]


# --- 6. one case log for the window's run ---------------------------------------

def test_the_window_writes_one_case_log_line_per_step_with_each_folders_log_head(tmp_path):
    from test_gui_jobs import run_plan, scripted, two_steps

    plan = two_steps(tmp_path)
    script = ("import sys; from unbreakableforensics.caselog import CaseLog; "
              f"CaseLog({str(plan.step('survey').out)!r}).append('survey'); sys.exit(0)")
    run_plan(plan, scripted({"survey": script, "sms": "import sys; sys.exit(1)"}))
    log = entries(plan.run_dir)
    assert [(entry["action"], entry["step"], entry["exit_code"]) for entry in log] == [
        ("gui-step", "survey", 0), ("gui-step", "sms", 1)]
    assert log[0]["output"] == str(plan.step("survey").out)
    assert log[0]["output_log_head"] == caselog.head(plan.step("survey").out) and log[0]["output_log_head"]
    assert log[1]["output_log_head"] is None
    assert caselog.verify(plan.run_dir)[0] and caselog.verify(plan.step("survey").out)[0]


# --- 7. a record that is not this image's ----------------------------------------

def test_a_record_with_another_sha256_is_its_own_state_in_read_this_first(tmp_path):
    (tmp_path / "acquisition.json").write_text(json.dumps({"image": {"sha256": "aa"}}), encoding="utf-8")
    image = tmp_path / "memory.lime"
    assert cli.kernel_cmds._acquisition_record_differs(image, "aa") is None
    assert cli.kernel_cmds._acquisition_record_differs(image, "bb") == "aa"
    assert cli.kernel_cmds._acquisition_record_differs(tmp_path / "missing" / "memory.lime", "bb") is None
    (tmp_path / "acquisition.json").write_text(json.dumps({"failed": True}), encoding="utf-8")
    assert cli.kernel_cmds._acquisition_record_differs(image, "bb") == "no image SHA-256"
    status = run_status.build(None, {}, (), "aa")
    assert status["capture"]["record_state"] == "differs" and status["capture"]["record"] is False
    assert status["warnings"][0] == run_status.RECORD_DIFFERS.format(recorded="aa")
    assert run_status.NO_RECORD not in status["warnings"]
    assert run_status.markdown(status)[2] == "- " + status["warnings"][0]
    assert run_status.build(None, {})["capture"]["record_state"] == "none"
    assert run_status.build({}, {})["capture"]["record_state"] == "matches"


# --- 8. tool version and commit ---------------------------------------------------

def test_the_acquisition_record_names_the_tool_and_the_commit(fake_runner, fixture_image, binary, tmp_path):
    record = acquire_lemon(Adb(runner=fake_runner(rooted_device(fixture_image[0].read_bytes()))), binary,
                           tmp_path / "acq", **QUIET)
    assert record["tool"] == tool_id() and record["commit"] == build_commit()


def test_the_package_names_the_project_by_its_current_title():
    import unbreakableforensics

    assert "Finding Signs of" in unbreakableforensics.__doc__ and "Python-Based RAM Parser" not in unbreakableforensics.__doc__


# --- 9. the clock difference and the battery -------------------------------------

def test_the_clock_difference_is_device_minus_host_and_unknown_stays_unknown():
    assert acquire.clock_difference("2026-12-12T10:05:00Z", "2026-12-12T10:00:00Z") == 300
    assert acquire.clock_difference("2026-12-12T09:59:58Z", "2026-12-12T10:00:00Z") == -2
    assert acquire.clock_difference(None, "2026-12-12T10:00:00Z") is None
    clock = acquire.parse_clock("12.5 1\n+0000\n2026-12-12T10:05:00Z\n", "2026-12-12T10:00:00Z")
    assert clock["device_minus_host_seconds"] == 300


def test_a_clock_difference_over_the_threshold_is_in_read_this_first():
    record = {"clock": {"device_utc": "2026-12-12T10:05:00Z", "host_utc": "2026-12-12T10:00:00Z"}}
    status = run_status.build(record, {})
    assert status["capture"]["device_minus_host_seconds"] == 300
    assert any("300 seconds ahead of this PC's" in warning and "60" in warning for warning in status["warnings"])
    record["clock"]["device_utc"] = "2026-12-12T09:58:00Z"
    assert any("120 seconds behind this PC's" in warning for warning in run_status.build(record, {})["warnings"])
    record["clock"]["device_utc"] = "2026-12-12T10:00:59Z"
    assert not any("clock" in warning for warning in run_status.build(record, {})["warnings"])
    assert not any("clock" in warning for warning in run_status.build({"clock": {}}, {})["warnings"])


BATTERY = ("Current Battery Service state:\n  AC powered: false\n  USB powered: {usb}\n  Wireless powered: false\n"
           "  status: 2\n  level: {level}\n  scale: 100\n")


def test_the_battery_level_and_power_state_are_read():
    assert acquire.parse_battery(BATTERY.format(usb="true", level=85)) == {"level_percent": 85, "on_power": True}
    low = acquire.parse_battery(BATTERY.format(usb="false", level=12))
    assert low == {"level_percent": 12, "on_power": False} and "12%" in acquire.battery_warning(low)
    assert acquire.battery_warning(acquire.parse_battery(BATTERY.format(usb="true", level=12))) is None
    unknown = acquire.parse_battery("")
    assert unknown == {"level_percent": None, "on_power": None} and acquire.battery_warning(unknown) is None


def test_the_capture_records_the_battery_and_says_so_beforehand(fake_runner, fixture_image, binary, tmp_path):
    responses = rooted_device(fixture_image[0].read_bytes())
    responses["dumpsys battery"] = (0, BATTERY.format(usb="false", level=12), "")
    record = acquire_lemon(Adb(runner=fake_runner(responses)), binary, tmp_path / "acq", **QUIET)
    assert record["battery"] == {"level_percent": 12, "on_power": False}
    assert any("battery is at 12%" in warning for warning in record["warnings"])
    assert any("dumpsys battery" in change for change in acquire.device_changes("network", False))


def test_check_requirements_reads_the_battery_as_a_warning_only(fake_runner, tmp_path):
    from unbreakableforensics.gui import devices

    lemon = tmp_path / "lemon.x86_64"
    lemon.write_bytes(b"\x7fELF")
    responses = {"getprop": (0, "[ro.product.model]: [sdk]\n", ""), "uname -r -m": (0, "6.1.23-android14 x86_64\n", ""),
                 "id -u": (0, "0\n", ""), "/proc/meminfo": (0, "MemTotal: 2014528 kB\n", ""),
                 "dumpsys battery": (0, BATTERY.format(usb="false", level=12), "")}
    check = devices.check_requirements("emulator-5554", str(lemon), runner=fake_runner(responses))
    item = next(item for item in check.items if item.name == "Battery")
    assert item.status == "warning" and item.result == "12%, not on power" and not check.blocking
    assert any("dumpsys battery" in command for command in devices.REQUIREMENT_COMMANDS)
    responses["dumpsys battery"] = (0, "", "")
    check = devices.check_requirements("emulator-5554", str(lemon), runner=fake_runner(responses))
    assert next(item for item in check.items if item.name == "Battery").status == "unknown"


# --- 10. the same image read twice gives the same bytes --------------------------

def test_the_sms_command_run_twice_on_one_image_writes_the_same_csv_bytes(tmp_path, capsys):
    """Reproducibility: sms_candidates.csv is compared whole, byte for byte. sms_candidates.json is not compared,
    because it holds generated_utc and the command line (with the output folder), which differ by design."""
    from unbreakableforensics.synth_sms import build_sms_fixture

    image = tmp_path / "sms.lime"
    build_sms_fixture(image, seed=2026)
    for name in ("first", "second"):
        assert cli.main(["sms", str(image), "--out", str(tmp_path / name)]) == 0
    first = (tmp_path / "first" / "sms_candidates.csv").read_bytes()
    assert len(first.splitlines()) > 1 and first == (tmp_path / "second" / "sms_candidates.csv").read_bytes()
    summary = json.loads((tmp_path / "first" / "sms_candidates.json").read_text(encoding="utf-8"))
    assert summary["tool"] == tool_id() and summary["commit"] == build_commit()


# --- also -------------------------------------------------------------------------

def test_log_verify_prints_the_last_hash_and_fails_on_another_expected_hash(tmp_path, capsys):
    caselog.CaseLog(tmp_path).append("note", text="one")
    last = caselog.CaseLog(tmp_path).append("note", text="two")["entry_sha256"]
    assert caselog.head(tmp_path) == last and caselog.head(tmp_path / "missing") is None
    assert cli.main(["log", "verify", str(tmp_path)]) == 0
    assert f"last entry SHA-256: {last}" in capsys.readouterr().out
    assert cli.main(["log", "verify", str(tmp_path), last.upper()]) == 0
    assert "matches the expected" in capsys.readouterr().out
    assert cli.main(["log", "verify", str(tmp_path), "0" * 64]) == 1
    assert "DOES NOT MATCH" in capsys.readouterr().out


def test_a_hash_sidecar_is_never_replaced(tmp_path):
    image = tmp_path / "memory.lime"
    integrity.write_sidecar(image, "sha256", "ab" * 32)
    with pytest.raises(FileExistsError):
        integrity.write_sidecar(image, "sha256", "cd" * 32)
    assert integrity.read_sidecar(tmp_path / "memory.lime.sha256", "sha256") == "ab" * 32


def test_a_folder_with_a_leftover_sidecar_is_refused_before_the_device_is_touched(fake_runner, binary, tmp_path):
    out = tmp_path / "acq"
    out.mkdir()
    (out / "memory.lime.sha256").write_text("ab" * 32 + "\n", encoding="ascii")
    runner = fake_runner(rooted_device(b""))
    with pytest.raises(ValueError, match="already holds memory.lime.sha256"):
        acquire_lemon(Adb(runner=runner), binary, out, **QUIET)
    assert runner.calls == [] and not (out / "acquisition.json").exists()


def test_acquire_prints_what_it_does_to_the_device_before_it_starts(tmp_path, capsys):
    code = cli.main(["acquire", "lemon", "--dry-run", "--binary", str(tmp_path / "lemon"), "--out",
                     str(tmp_path / "acq"), "--second-pass"])
    out = capsys.readouterr().out
    assert code == 0 and out.startswith("On the device, this capture:\n  - reads /proc/iomem")
    assert "measuring layer:" in out and "second pass:" in out and "this window" not in out
    assert out.index("second pass:") < out.index("get-state")


def test_the_windows_list_adds_its_own_read_back_to_the_commands_list():
    from unbreakableforensics.gui import capture

    own = acquire.device_changes("network", True, True, True)
    shown = capture.device_changes("network", True, False, True, True)
    assert shown[:len(own)] == own and "this window reads kptr_restrict" in shown[-1]


def test_new_run_folder_names_are_utc_with_a_z(tmp_path, monkeypatch):
    import re

    from unbreakableforensics.gui import core
    from unbreakableforensics.phone import capture

    assert re.fullmatch(r"C1-\d{8}-\d{6}Z", core.run_folder_name("C1"))
    monkeypatch.chdir(tmp_path)
    assert re.fullmatch(r"phone-capture-\d{8}-\d{6}Z", capture.default_out().name)
