"""The window's device route, with adb and the capture backend mocked.

Nothing here talks to a real device or emulator. Three kinds of mock, kept apart:

- FakeRunner (tests/conftest.py) stands in for subprocess.run inside the adb
  code, for the device list and the requirement check;
- a stand-in capture step writes a synthetic LiME image and acquisition.json,
  as `acquire lemon` would, so the capture check and the analysis that follows
  run for real on a synthetic image;
- on Linux, the real `acquire lemon` backend runs against a fake `adb` script,
  to show that Cancel lets the backend's own cleanup run.
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import pytest

from unbreakableforensics.collect.acquire import compare_with_iomem
from unbreakableforensics.gui import capture, core, devices, jobs
from unbreakableforensics.integrity import hash_file
from unbreakableforensics.lime import MemoryImage, write_lime

LISTING = textwrap.dedent("""\
    List of devices attached
    emulator-5554          device product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64xa transport_id:1
    ABC123                 unauthorized usb:1-1 transport_id:2
    DEF456                 offline transport_id:3
    GHI789                 no permissions (missing udev rules?); see [http://developer.android.com/tools/device.html]
    """)
SERIAL = "emulator-5554"
DEVICE = {"serial": SERIAL, "state": "device", "model": "sdk_gphone64_x86_64"}


# --- device list -------------------------------------------------------------

def test_the_device_list_shows_serial_model_and_state_in_words(fake_runner):
    found, error = devices.list_devices(runner=fake_runner({"devices -l": (0, LISTING, "")}))
    assert error is None
    assert [(d.serial, d.word) for d in found] == [
        (SERIAL, "ready"), ("ABC123", "unauthorised"), ("DEF456", "offline"), ("GHI789", "no permission to use it")]
    assert found[0].model == "sdk_gphone64_x86_64" and found[0].ready and not found[1].ready


def test_adb_that_cannot_run_is_explained_not_raised(fake_runner):
    def missing(argv, stdout):
        raise FileNotFoundError("adb")

    runner = fake_runner({"devices": missing})
    found, error = devices.list_devices(runner=runner)
    assert found == [] and "adb could not list devices" in error


def test_a_device_that_disappears_or_changes_state_stops_the_capture(fake_runner):
    listing = fake_runner({"devices -l": (0, LISTING, "")})
    assert devices.device_problem(SERIAL, runner=listing) is None
    assert "disconnected" in devices.device_problem("ZZZ999", runner=listing)
    assert "offline" in devices.device_problem("DEF456", runner=listing)
    assert "no other device is used" in devices.device_problem("ZZZ999", runner=listing)


# --- requirement check -------------------------------------------------------

def requirement_runner(fake_runner, uname="6.1.23-android14 x86_64", uid="0"):
    return fake_runner({
        "getprop": (0, "[ro.product.model]: [sdk_gphone64_x86_64]\n[ro.build.version.release]: [14]\n", ""),
        "uname -r -m": (0, uname + "\n", ""),
        "id -u": (0, uid + "\n", ""),
        "/proc/meminfo": (0, "MemTotal:        2014528 kB\nMemFree: 1 kB\n", ""),
    })


def test_every_requirement_command_names_the_chosen_device(fake_runner, tmp_path):
    binary = tmp_path / "lemon.x86_64"
    binary.write_bytes(b"\x7fELF")
    runner = requirement_runner(fake_runner)
    check = devices.check_requirements(SERIAL, str(binary), runner=runner)
    assert runner.calls and all(call[1:3] == ["-s", SERIAL] for call in runner.calls)
    assert not check.blocking and check.mem_total_bytes == 2014528 * 1024
    assert check.properties["ro.product.model"] == "sdk_gphone64_x86_64"
    text = "\n".join(check.lines())
    assert "Kernel 5.5 or later: 6.1.23-android14 (met)" in text and "adb root (uid 0)" in text
    assert "does not show that LEMON will work" in text
    # The check only reads: nothing is pushed, written or changed.
    joined = [" ".join(call) for call in runner.calls]
    assert not any(word in line for line in joined for word in ("push", "echo", "rm ", "reverse"))


def test_an_old_kernel_no_root_and_a_missing_binary_are_reported(fake_runner, tmp_path):
    runner = requirement_runner(fake_runner, uname="4.19.1 aarch64", uid="2000")
    check = devices.check_requirements(SERIAL, str(tmp_path / "missing"), runner=runner)
    names = {item.name for item in check.blocking}
    assert names == {"Kernel 5.5 or later", "Root", "LEMON binary"}


def test_a_binary_whose_name_does_not_match_the_cpu_is_flagged(fake_runner, tmp_path):
    binary = tmp_path / "lemon.x86_64"
    binary.write_bytes(b"\x7fELF")
    check = devices.check_requirements(SERIAL, str(binary), runner=requirement_runner(fake_runner, "6.1.0 aarch64"))
    item = next(item for item in check.items if item.name.startswith("LEMON binary"))
    assert item.status == "unknown" and "aarch64" in item.result


# --- the capture plan --------------------------------------------------------

def test_the_capture_plan_uses_the_existing_backend_and_names_the_device(tmp_path):
    plan = capture.build_capture_plan(DEVICE, "C:/tools/lemon x86_64", tmp_path / "run", "C1", core.Choices(),
                                      mode="network", profile_inputs=True, adb_path="C:/adb/adb.exe")
    argv = plan.step("capture").argv
    assert argv[:2] == ["acquire", "lemon"]
    assert argv[argv.index("--serial") + 1] == SERIAL and argv[argv.index("--adb") + 1] == "C:/adb/adb.exe"
    assert argv[argv.index("--out") + 1] == str(tmp_path / "run" / "01-capture")
    assert "--profile-inputs" in argv
    every = [arg for step in plan.steps for arg in step.argv]
    for flag in ("--overwrite", "--keep-on-device", "--leave-kptr-restrict", "--dry-run", "--lenient"):
        assert flag not in every
    assert [step.key for step in plan.steps][:3] == ["capture", "verify", "info"]
    assert plan.step("info").out.parent.name == "03-info"
    assert plan.image == tmp_path / "run" / "01-capture" / "memory.lime"
    assert plan.device["serial"] == SERIAL and plan.route == "device"


def test_phone_storage_is_collected_after_the_ram_capture_and_combined_at_the_end(tmp_path):
    run = tmp_path / "run"
    plan = capture.build_capture_plan(DEVICE, "C:/tools/lemon", run, "C1", core.Choices(), adb_path="C:/adb/adb.exe",
                                      phone_storage=True)
    keys = [step.key for step in plan.steps]
    assert keys[:3] == ["capture", "verify", "phone"] and keys[-1] == "combine"
    phone = plan.step("phone")
    assert phone.argv[:3] == ["phone-capture", "--serial", SERIAL] and phone.out == run / "02-phone"
    assert phone.optional and phone.needs == "verify" and "--adb" in phone.argv
    combine = plan.step("combine")
    assert combine.argv[1:3] == [str(run), str(run / "02-phone" / "02-processing")]
    assert combine.needs == "phone" and combine.out.name.startswith("combined-")
    assert plan.device["phone_storage"] is True
    assert "nothing is written on the phone" in " ".join(capture.device_changes("network", False, True))
    only = capture.build_capture_plan(DEVICE, "C:/tools/lemon", run, "C1", core.Choices(), capture_only=True,
                                      phone_storage=True)
    assert [step.key for step in only.steps] == ["capture", "verify", "phone"]
    plain = capture.build_capture_plan(DEVICE, "C:/tools/lemon", run, "C1", core.Choices())
    assert "phone" not in [step.key for step in plain.steps]


def test_the_measuring_layer_reaches_the_capture_command_as_on_the_command_line(tmp_path):
    """Version 6 review, item 7.3: the window's tick boxes pass --measure and --second-pass to acquire lemon."""
    from unbreakableforensics import cli

    plain = capture.build_capture_plan(DEVICE, "C:/tools/lemon", tmp_path / "a", "C1", core.Choices())
    assert "--measure" not in plain.step("capture").argv and "--second-pass" not in plain.step("capture").argv
    assert plain.device["measure"] is False and "measuring layer" not in " ".join(capture.device_changes("network", False))
    measured = capture.build_capture_plan(DEVICE, "C:/tools/lemon", tmp_path / "b", "C1", core.Choices(), measure=True)
    argv = measured.step("capture").argv
    assert "--measure" in argv and "--second-pass" not in argv and measured.device["measure"] is True
    both = capture.build_capture_plan(DEVICE, "C:/tools/lemon", tmp_path / "c", "C1", core.Choices(),
                                      second_pass=True)
    argv = both.step("capture").argv
    assert "--measure" in argv and "--second-pass" in argv and both.device["second_pass"] is True
    parsed = cli.build_parser().parse_args(argv)  # the real command accepts exactly what the window passes
    assert parsed.measure is True and parsed.second_pass is True
    said = " ".join(capture.device_changes("network", False, False, True, True))
    assert "acquisition_log.jsonl" in said and "runs LEMON a second time" in said
    assert "not run in disk mode" in " ".join(capture.device_changes("disk", False, False, True, True))


def test_the_device_changes_are_listed_before_start():
    text = " ".join(capture.device_changes("network", True))
    assert "/data/local/tmp/lemon" in text and "kptr_restrict" in text and "reverse" in text and "kallsyms" in text
    assert "storage" in " ".join(capture.device_changes("disk", False))


def test_the_clock_read_is_disclosed_as_read_only():
    for mode in ("network", "disk"):
        text = " ".join(capture.device_changes(mode, False))
        assert "time since boot" in text and "UTC offset" in text and "read only" in text


def test_the_space_needed_for_a_capture_is_only_known_after_the_check():
    assert capture.capture_space_needed(None) is None
    assert capture.capture_space_needed(2 * 2**30) > 2 * 2**30


# --- checking what arrived ---------------------------------------------------

RAM = [(0x40000000, 0x4003FFFF), (0x48000000, 0x4803FFFF)]


def fake_capture(folder: Path, cover: int = 2, damage: str = "", warnings=(), kptr_set=True, checked=None) -> Path:
    """A synthetic LiME image and acquisition.json laid out as `acquire lemon` leaves them."""
    folder.mkdir(parents=True, exist_ok=True)
    image = folder / "memory.lime"
    ranges = [(start, bytes([index + 1]) * (end - start + 1)) for index, (start, end) in enumerate(RAM[:cover])]
    write_lime(image, ranges)
    lime = MemoryImage(image, strict=True)
    record = {
        "mode": "network",
        "steps": [{"step": "kptr_restrict-read", "value": "2"}],
        "warnings": list(warnings),
        "image": {"path": str(image), "bytes": image.stat().st_size, **hash_file(image, ("sha256", "md5"))},
        "lime": {"ranges": len(lime.ranges), "total_bytes": lime.total_bytes, "warnings": []},
        "coverage": compare_with_iomem(lime, RAM),
    }
    if kptr_set:
        record["steps"] += [{"step": "kptr_restrict-set", "value": "0"}, {"step": "kptr_restrict-restored", "value": "2"}]
    if checked is not None:
        record["steps"].append({"step": "kptr_restrict-checked", "value": checked})
    (folder / "acquisition.json").write_text(json.dumps(record), encoding="utf-8")
    if damage == "truncate":
        data = image.read_bytes()[:-1000]
        image.write_bytes(data)
        record["image"].update(bytes=len(data), **hash_file(image, ("sha256", "md5")))
        (folder / "acquisition.json").write_text(json.dumps(record), encoding="utf-8")
    elif damage == "changed":
        with open(image, "r+b") as handle:
            handle.seek(100)
            handle.write(b"\xff")
    return image


def verify(folder, read_kptr=None):
    step = core.Step("verify", "Check the capture", [], folder, kind="verify")
    plan = core.Plan("device", "C1", folder.parent, folder / "memory.lime", core.Choices(), [step])
    return capture.verify_capture(step, plan, lambda done, total: None, lambda stream, text: None, read_kptr)


def test_a_complete_capture_passes_the_check(tmp_path):
    fake_capture(tmp_path / "01-capture")
    status, detail, warnings = verify(tmp_path / "01-capture", read_kptr=lambda: "2")
    assert status == core.DONE and warnings == []
    assert "SHA-256 matches acquisition.json" in detail and "strict LiME check passed (2 ranges)" in detail
    assert "System RAM coverage 524,288 of 524,288 bytes (1.0)" in detail
    assert "read back by the window as 2" in detail


def test_missing_ranges_mark_the_capture_incomplete(tmp_path):
    fake_capture(tmp_path / "01-capture", cover=1)
    status, detail, _ = verify(tmp_path / "01-capture")
    assert status == core.PARTIAL and "ranges not complete: 0x48000000-0x4803ffff" in detail
    assert "not analysed automatically" in (tmp_path / "01-capture" / "INCOMPLETE.txt").read_text(encoding="utf-8")


def test_a_truncated_image_is_incomplete_and_a_changed_one_fails(tmp_path):
    fake_capture(tmp_path / "a", damage="truncate")
    assert verify(tmp_path / "a")[0] == core.PARTIAL
    fake_capture(tmp_path / "b", damage="changed")
    status, detail, _ = verify(tmp_path / "b")
    assert status == core.STEP_FAILED and "does not match" in detail


def test_a_file_without_its_record_is_not_proof_of_a_capture(tmp_path):
    folder = tmp_path / "01-capture"
    folder.mkdir()
    write_lime(folder / "memory.lime", [(0, b"\x00" * 4096)])
    status, detail, _ = verify(folder)
    assert status == core.PARTIAL and "acquisition.json" in detail


def test_backend_warnings_and_a_kptr_restrict_mismatch_are_shown(tmp_path):
    fake_capture(tmp_path / "01-capture", warnings=["hash of the stream as received differs"])
    status, _, warnings = verify(tmp_path / "01-capture", read_kptr=lambda: "0")
    assert status == core.DONE_WARNINGS
    assert "hash of the stream as received differs" in warnings
    assert "kptr_restrict is 0 now; it was 2 before the capture" in warnings


def add_to_record(folder: Path, **fields) -> None:
    path = folder / "acquisition.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    for key, value in fields.items():
        if key == "steps":
            record["steps"] += value
        else:
            record[key] = value
    path.write_text(json.dumps(record), encoding="utf-8")


def test_a_non_zero_lemon_exit_makes_an_otherwise_good_capture_partial(tmp_path):
    folder = tmp_path / "01-capture"
    fake_capture(folder)
    add_to_record(folder, steps=[{"step": "lemon-finished", "returncode": 1}])
    status, detail, _ = verify(folder, read_kptr=lambda: "2")
    assert status == core.PARTIAL
    assert "LEMON exited with code 1" in detail
    assert "LEMON exited with code 1" in (folder / "INCOMPLETE.txt").read_text(encoding="utf-8")


def test_a_zero_lemon_exit_leaves_a_good_capture_done(tmp_path):
    folder = tmp_path / "01-capture"
    fake_capture(folder)
    add_to_record(folder, steps=[{"step": "lemon-finished", "returncode": 0}], lemon_returncode=0)
    status, _, _ = verify(folder, read_kptr=lambda: "2")
    assert status == core.DONE


def test_a_device_copy_kept_after_a_hash_mismatch_makes_the_capture_partial(tmp_path):
    folder = tmp_path / "01-capture"
    fake_capture(folder)
    reason = "the device copy was kept: its SHA-256 differs from the pulled file's"
    add_to_record(folder, partial_reasons=[reason])
    status, detail, _ = verify(folder, read_kptr=lambda: "2")
    assert status == core.PARTIAL and reason in detail


def test_what_may_be_left_on_the_device_comes_from_the_backends_own_lines():
    lines = ["[2026-11-06T09:00:00Z] device-state", "[2026-11-06T09:00:01Z] binary-pushed",
             "[2026-11-06T09:00:02Z] kptr_restrict-set", "[2026-11-06T09:00:03Z] reverse-forward"]
    left = " ".join(capture.cleanup_left(lines, core.STEP_CANCELLED))
    assert "may still be on the device" in left and "may still be 0" in left and "may still be running" in left
    cleaned = lines + ["[2026-11-06T09:00:09Z] kptr_restrict-restored", "[2026-11-06T09:00:10Z] binary-removed"]
    left = " ".join(capture.cleanup_left(cleaned, core.STEP_CANCELLED))
    assert "was sent; this window did not confirm" in left and "not read back" in left
    assert capture.cleanup_left(cleaned, core.DONE) == []
    assert "No change to the device" in capture.cleanup_left(lines[:1], core.STEP_FAILED)[0]


# --- the device route through the job runner ---------------------------------

STAND_IN_CAPTURE = r"""
import json, sys
from pathlib import Path
sys.path.insert(0, {tests!r})
from test_gui_devices import fake_capture
out = Path(sys.argv[sys.argv.index("--out") + 1])
print("[2026-11-06T09:00:00Z] device-state", flush=True)
print("[2026-11-06T09:00:01Z] binary-pushed", flush=True)
fake_capture(out, cover={cover})
print("[2026-11-06T09:00:05Z] lemon-finished", flush=True)
print("[2026-11-06T09:00:06Z] kptr_restrict-restored", flush=True)
print("[2026-11-06T09:00:07Z] binary-removed", flush=True)
sys.exit({code})
"""


def device_popen(cover=2, code=0):
    script = STAND_IN_CAPTURE.format(tests=str(Path(__file__).parent), cover=cover, code=code)

    def popen(command, **kwargs):
        if command[4] == "acquire":
            return subprocess.Popen([sys.executable, "-c", script, *command[4:]], **kwargs)
        return subprocess.Popen(command, **kwargs)

    return popen


def device_job(tmp_path, popen, watcher=None, **choices):
    plan = capture.build_capture_plan(DEVICE, str(tmp_path / "lemon.x86_64"), tmp_path / "run", "C1",
                                      core.Choices(sms=False, **choices))
    core.make_run_folder(plan.run_dir)
    events = []

    def verifier(step, plan_, progress, log):
        return capture.verify_capture(step, plan_, progress, log, read_kptr=lambda: "2")

    job = jobs.Job(plan, events.append, popen=popen, verifier=verifier, watcher=watcher, watch_every=0.2)
    job.start()
    assert job.wait(180)
    return plan, job, events


def test_a_capture_that_passes_its_checks_is_analysed_automatically(tmp_path):
    plan, job, events = device_job(tmp_path, device_popen())
    assert plan.step("capture").status == core.DONE and plan.step("verify").status == core.DONE
    assert plan.step("info").status == core.DONE and plan.step("survey").status == core.DONE
    assert plan.step("profile").status == core.NOT_AVAILABLE  # synthetic: no kernel
    assert job.state == core.COMPLETED
    states = [event["state"] for event in events if event["type"] == "state"]
    assert states[:3] == [core.CAPTURING, core.VERIFYING, core.ANALYSING]
    assert any(event["type"] == "bytes" for event in events)
    assert job.cleanup == []


def test_a_failed_capture_blocks_the_analysis(tmp_path):
    plan, job, _ = device_job(tmp_path, device_popen(code=2))
    assert plan.step("capture").status == core.STEP_FAILED
    assert all(step.status == core.NOT_RUN for step in plan.steps[1:])
    assert job.state == core.FAILED
    assert any("was sent; this window did not confirm" in item for item in job.cleanup)


def test_an_incomplete_capture_is_analysed_only_by_explicit_choice(tmp_path):
    plan, job, _ = device_job(tmp_path, device_popen(cover=1))
    assert plan.step("verify").status == core.PARTIAL
    assert all(step.status == core.NOT_RUN for step in plan.steps[2:])
    assert job.state == core.FAILED and not (plan.run_dir / "03-info").exists()
    partial = capture.build_partial_plan(plan, core.Choices(sms=False))
    assert all("--lenient" in step.argv for step in partial.steps if step.key != "report")
    events = []
    second = jobs.Job(partial, events.append)
    second.start()
    assert second.wait(180)
    assert partial.step("survey").status in core.GOOD_STEP
    record = json.loads((plan.run_dir / "gui-run-partial-analysis.json").read_text(encoding="utf-8"))
    assert record["choices"]["lenient"] is True and record["choices"]["partial_capture_analysis"] is True
    assert json.loads((plan.run_dir / "gui-run.json").read_text(encoding="utf-8"))["state"] == core.FAILED


SLOW_CAPTURE = r"""
import time
print("[2026-11-06T09:00:00Z] device-state", flush=True)
print("[2026-11-06T09:00:01Z] binary-pushed", flush=True)
print("[2026-11-06T09:00:02Z] kptr_restrict-set", flush=True)
print("[2026-11-06T09:00:03Z] reverse-forward", flush=True)
try:
    time.sleep(60)
except KeyboardInterrupt:
    print("[2026-11-06T09:00:09Z] kptr_restrict-restored", flush=True)
    print("[2026-11-06T09:00:10Z] binary-removed", flush=True)
    raise SystemExit(130)
"""


def test_losing_the_selected_device_stops_the_capture(tmp_path):
    calls = []

    def watcher():
        calls.append(1)
        return None if len(calls) < 2 else f"The selected device {SERIAL} is disconnected. The capture was stopped."

    def popen(command, **kwargs):
        script = ("import sys, threading, _thread\n"
                  "threading.Thread(target=lambda: (sys.stdin.readline(), _thread.interrupt_main()), daemon=True).start()\n"
                  + SLOW_CAPTURE)
        return subprocess.Popen([sys.executable, "-c", script], **kwargs)

    plan, job, events = device_job(tmp_path, popen, watcher=watcher)
    assert plan.step("capture").status == core.STEP_CANCELLED and job.state == core.CANCELLED
    assert any(event["type"] == "error" and "disconnected" in event["message"] for event in events)
    assert all(step.status == core.NOT_RUN for step in plan.steps[1:])
    assert "LEMON may still be running on the device; this window cannot confirm that it stopped." in job.cleanup


FAKE_ADB = r"""#!{python}
import pathlib, sys, time
args = sys.argv[1:]
log = pathlib.Path({log!r})
with log.open("a", encoding="utf-8") as handle:
    handle.write(" ".join(args) + "\n")
if args[:2] == ["-s", "emulator-5554"]:
    args = args[2:]
joined = " ".join(args)
answers = {{
    "get-state": "device",
    "uname -r -m": "6.1.23 x86_64",
    "id -u": "0",
    "/proc/iomem": "40000000-4003ffff : System RAM",
    "cat /proc/sys/kernel/kptr_restrict": "2",
}}
if "/data/local/tmp/lemon -n" in joined:
    time.sleep(60)  # LEMON "running" until it is stopped
for key, value in answers.items():
    if key in joined:
        print(value)
        break
"""


@pytest.mark.skipif(sys.platform.startswith("win"), reason="the fake adb is a Python script with a #! line")
def test_cancel_lets_the_real_backend_restore_kptr_restrict_and_remove_lemon(tmp_path):
    log = tmp_path / "adb-calls.txt"
    adb = tmp_path / "adb"
    adb.write_text(FAKE_ADB.format(python=sys.executable, log=str(log)), encoding="utf-8")
    adb.chmod(0o755)
    binary = tmp_path / "lemon.x86_64"
    binary.write_bytes(b"\x7fELF fake")
    plan = capture.build_capture_plan(DEVICE, str(binary), tmp_path / "run", "C1", core.Choices(sms=False),
                                      adb_path=str(adb))
    core.make_run_folder(plan.run_dir)
    events = []
    job = jobs.Job(plan, events.append, verifier=lambda *a: (core.DONE, "", []))
    job.start()
    end = time.monotonic() + 60
    while time.monotonic() < end and not (log.exists() and "lemon -n" in log.read_text(encoding="utf-8")):
        time.sleep(0.1)
    time.sleep(0.5)  # the fake LEMON is now "running"
    job.cancel()
    assert job.wait(60)
    calls = log.read_text(encoding="utf-8")
    assert "echo 2 > /proc/sys/kernel/kptr_restrict" in calls  # restored by the backend's finally block
    assert "rm -f /data/local/tmp/lemon" in calls
    assert all(line.startswith("-s emulator-5554") for line in calls.splitlines())
    assert plan.step("capture").status == core.STEP_CANCELLED and job.state == core.CANCELLED
    left = " ".join(job.cleanup)
    assert "A command to restore kptr_restrict was sent" in left and "may still be running" in left


def test_the_included_lemon_is_used_when_none_is_chosen(fake_runner, tmp_path, monkeypatch):
    import hashlib
    from unbreakableforensics import lemon_bundle
    data = b"\x7fELF included"
    (tmp_path / "lemon.core.x86_64").write_bytes(data)
    monkeypatch.setitem(lemon_bundle.FILES, "lemon.core.x86_64", ("x86_64", hashlib.sha256(data).hexdigest()))
    monkeypatch.setenv("UF_LEMON_DIR", str(tmp_path))
    check = devices.check_requirements(SERIAL, None, runner=requirement_runner(fake_runner))
    assert check.chosen_binary == str(tmp_path / "lemon.core.x86_64")
    assert any("included lemon.core.x86_64" in item.result for item in check.items)


def test_a_kernel_other_than_6_1_is_warned_about_before_the_capture_but_not_blocked(fake_runner, tmp_path):
    binary = tmp_path / "lemon.aarch64"
    binary.write_bytes(b"\x7fELF")
    check = devices.check_requirements(SERIAL, str(binary), runner=requirement_runner(fake_runner, "6.13.1-android17 aarch64"))
    item = next(item for item in check.items if item.name == devices.RAM_MAP_ITEM)
    assert item.status == "warning"
    assert "6.13.1-android17" in item.result and "will refuse" in item.result
    # The capture itself only needs 5.5 or later, so the warning does not block it.
    assert not check.blocking
    assert f"{devices.RAM_MAP_ITEM}: " in "\n".join(check.lines()) and "(warning)" in "\n".join(check.lines())


def test_a_6_1_kernel_meets_the_ram_map_and_an_unreadable_one_is_unknown(fake_runner, tmp_path):
    binary = tmp_path / "lemon.x86_64"
    binary.write_bytes(b"\x7fELF")
    good = devices.check_requirements(SERIAL, str(binary), runner=requirement_runner(fake_runner))
    assert next(i for i in good.items if i.name == devices.RAM_MAP_ITEM).status == "met"
    newer = devices.check_requirements(SERIAL, str(binary), runner=requirement_runner(fake_runner, "6.10.2 x86_64"))
    assert next(i for i in newer.items if i.name == devices.RAM_MAP_ITEM).status == "warning"
    odd = devices.check_requirements(SERIAL, str(binary), runner=requirement_runner(fake_runner, "unknown x86_64"))
    assert next(i for i in odd.items if i.name == devices.RAM_MAP_ITEM).status == "unknown"
    arm = devices.check_requirements(SERIAL, str(binary), runner=requirement_runner(fake_runner, "6.1.75 aarch64"))
    arm_item = next(i for i in arm.items if i.name == devices.RAM_MAP_ITEM)
    # Both 39-bit and 48-bit arm64 addresses are handled, so uname is enough to say met.
    assert arm_item.status == "met" and "arm64" in arm_item.result
    five = devices.check_requirements(SERIAL, str(binary), runner=requirement_runner(fake_runner, "5.15.123-android13 aarch64"))
    assert next(i for i in five.items if i.name == devices.RAM_MAP_ITEM).status == "met"
    six = devices.check_requirements(SERIAL, str(binary), runner=requirement_runner(fake_runner, "6.6.30 aarch64"))
    six_item = next(i for i in six.items if i.name == devices.RAM_MAP_ITEM)
    assert six_item.status == "warning" and "experimental, synthetic only" in six_item.result
    other = devices.check_requirements(SERIAL, str(binary), runner=requirement_runner(fake_runner, "6.1.75 armv7l"))
    assert next(i for i in other.items if i.name == devices.RAM_MAP_ITEM).status == "warning"
