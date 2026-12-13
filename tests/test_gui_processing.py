"""Capture only, and processing an earlier capture again, without a device.

All images here are synthetic (``fake_capture`` from ``test_gui_devices``, a
small LiME file and an ``acquisition.json`` laid out as ``acquire lemon``
leaves them). The capture step is a stand-in script; no test runs adb or
talks to a device or emulator. Nothing here is validation on a real phone.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from test_gui_devices import DEVICE, device_popen, fake_capture

from unbreakableforensics.gui import capture, core, jobs, processing, results


def tree_hashes(folder: Path) -> dict:
    return {str(path.relative_to(folder)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(folder.rglob("*")) if path.is_file()}


def run(plan, **options):
    core.make_run_folder(plan.run_dir)
    events = []
    job = jobs.Job(plan, events.append, **options)
    job.start()
    assert job.wait(180), "the job did not finish"
    return job, events


def verifier(step, plan, progress, log):
    return capture.verify_capture(step, plan, progress, log, read_kptr=lambda: "2")


def capture_case(tmp_path, capture_only=True, popen=None, profile_inputs=True):
    plan = capture.build_capture_plan(DEVICE, str(tmp_path / "lemon.aarch64"), tmp_path / "case", "C1",
                                      core.Choices(sms=False), capture_only=capture_only)
    job, _ = run(plan, popen=popen or device_popen(), verifier=verifier)
    folder = plan.run_dir / "01-capture"
    digest = json.loads((folder / "acquisition.json").read_text(encoding="utf-8"))["image"]["sha256"]
    (folder / "memory.lime.sha256").write_text(digest + "  memory.lime\n", encoding="ascii")  # as acquire writes it
    if profile_inputs:  # as --profile-inputs leaves them; contents are placeholders, not a real kernel's
        (plan.run_dir / "01-capture" / "kallsyms").write_text("ffffffc008000000 T _text\n", encoding="ascii")
        (plan.run_dir / "01-capture" / "btf_symb").write_bytes(b"\x9f\xeb\x01\x00")
    return plan, job


# --- capture only --------------------------------------------------------------

def test_capture_only_stops_after_the_check_and_says_so(tmp_path):
    plan, job = capture_case(tmp_path)
    assert [step.key for step in plan.steps] == ["capture", "verify"]
    assert job.state == core.COMPLETED
    record = json.loads((plan.run_dir / "gui-run.json").read_text(encoding="utf-8"))
    assert record["stages"] == {"acquisition": core.COMPLETED, "processing": "not chosen (capture only)"}
    assert record["device"]["capture_only"] is True
    assert not any(path.name.startswith("03-") for path in plan.run_dir.iterdir())
    assert core.stage_line(plan) == "Capture: Completed. Processing: not chosen (capture only)."


def test_a_failed_analysis_step_does_not_mark_the_capture_failed(tmp_path):
    base = device_popen()

    def popen(command, **kwargs):  # the kernel profile crashes; everything else is real
        if command[4] == "profile":
            return subprocess.Popen([sys.executable, "-c", "import sys; print('error: disk full', file=sys.stderr); "
                                     "sys.exit(1)"], **kwargs)
        return base(command, **kwargs)

    plan, job = capture_case(tmp_path, capture_only=False, popen=popen, profile_inputs=False)
    assert plan.step("profile").status == core.STEP_FAILED
    assert job.state == core.FAILED  # the run as a whole, as before
    record = json.loads((plan.run_dir / "gui-run.json").read_text(encoding="utf-8"))
    assert record["stages"]["acquisition"] == core.COMPLETED
    assert record["stages"]["processing"] == core.FAILED
    assert (plan.run_dir / "01-capture" / "memory.lime").is_file()
    assert "Capture: Completed. Processing: Failed." in results.run_summary(plan, job.state)


# --- checking an earlier capture's folder ---------------------------------------

def test_the_case_folder_check_reads_the_capture_record(tmp_path):
    plan, _ = capture_case(tmp_path)
    check = processing.check_case_folder(plan.run_dir)
    assert check.ok, check.error
    assert check.case == "C1" and check.image == plan.run_dir / "01-capture" / "memory.lime"
    assert check.profile_inputs == ["kallsyms", "btf_symb"]
    assert check.sidecar_sha256 == check.sha256
    assert "matches acquisition.json" in check.summary()


def test_folders_that_cannot_be_processed_say_why(tmp_path):
    assert "no case folder" in processing.check_case_folder("").error
    assert "does not exist" in processing.check_case_folder(tmp_path / "nothing").error
    (tmp_path / "empty").mkdir()
    assert "acquisition.json" in processing.check_case_folder(tmp_path / "empty").error
    fake_capture(tmp_path / "short" / "01-capture", damage="truncate")
    with open(tmp_path / "short" / "01-capture" / "memory.lime", "ab") as handle:
        handle.write(b"\x00")
    assert "bytes but acquisition.json records" in processing.check_case_folder(tmp_path / "short").error
    fake_capture(tmp_path / "side" / "01-capture")
    (tmp_path / "side" / "01-capture" / "memory.lime.sha256").write_text("0" * 64 + "\n", encoding="ascii")
    assert "memory.lime.sha256 does not match" in processing.check_case_folder(tmp_path / "side").error


def test_each_processing_run_gets_a_new_folder(tmp_path):
    when = datetime(2026, 11, 7, 18, 0, 0)
    first = processing.processing_folder(tmp_path, when)
    first.mkdir()
    second = processing.processing_folder(tmp_path, when)
    assert first.name == "processing-20261107-180000" and second.name == "processing-20261107-180000-2"


# --- processing an earlier capture ----------------------------------------------

def test_processing_an_earlier_capture_leaves_it_unchanged(tmp_path):
    plan, _ = capture_case(tmp_path)
    before = tree_hashes(plan.run_dir)
    check = processing.check_case_folder(plan.run_dir)
    second = processing.build_processing_plan(check, core.Choices(sms=True))
    assert second.run_dir.parent == plan.run_dir and second.run_dir.name.startswith("processing-")
    assert [step.key for step in second.steps][:2] == ["verify", "info"]
    assert all(step.out is None or second.run_dir in step.out.parents or step.key == "verify"
               for step in second.steps)
    job, events = run(second, verifier=processing.verify_existing)
    assert second.step("verify").status == core.DONE
    assert "SHA-256 matches acquisition.json; and memory.lime.sha256" in second.step("verify").detail
    assert second.step("survey").status == core.DONE and second.step("sms").status == core.DONE
    assert second.step("profile").status == core.NOT_AVAILABLE  # synthetic: no kernel
    assert job.state == core.COMPLETED
    # The capture folder and the capture's record are byte for byte as they were.
    after = {name: digest for name, digest in tree_hashes(plan.run_dir).items()
             if not name.startswith("processing-")}
    assert after == before
    record = json.loads((second.run_dir / "gui-processing.json").read_text(encoding="utf-8"))
    assert record["route"] == "case" and record["state"] == core.COMPLETED
    assert record["device"]["capture_sha256"] == check.sha256
    assert record["stages"]["processing"] == core.COMPLETED
    assert (second.run_dir / "gui-processing-log.txt").is_file()
    assert (second.run_dir / "logs" / "02-info.stdout.txt").is_file()
    assert all("--overwrite" not in step["argv"] for step in record["steps"])


def test_a_second_processing_run_keeps_the_first(tmp_path):
    plan, _ = capture_case(tmp_path)
    check = processing.check_case_folder(plan.run_dir)
    first = processing.build_processing_plan(check, core.Choices(sms=False), when=datetime(2026, 11, 7, 18, 0, 0))
    run(first, verifier=processing.verify_existing)
    kept = tree_hashes(first.run_dir)
    again = processing.check_case_folder(plan.run_dir)
    assert again.earlier == [first.run_dir.name]
    second = processing.build_processing_plan(again, core.Choices(sms=False), when=datetime(2026, 11, 7, 18, 0, 0))
    assert second.run_dir != first.run_dir
    run(second, verifier=processing.verify_existing)
    assert tree_hashes(first.run_dir) == kept


def test_a_changed_image_is_not_processed(tmp_path):
    plan, _ = capture_case(tmp_path, profile_inputs=False)
    image = plan.run_dir / "01-capture" / "memory.lime"
    check = processing.check_case_folder(plan.run_dir)
    with open(image, "r+b") as handle:
        handle.seek(100)
        handle.write(b"\xfe")
    second = processing.build_processing_plan(check, core.Choices(sms=False))
    job, _ = run(second, verifier=processing.verify_existing)
    assert second.step("verify").status == core.STEP_FAILED and "does not match" in second.step("verify").detail
    assert all(step.status == core.NOT_RUN for step in second.steps[1:])
    assert job.state == core.FAILED
    assert not (plan.run_dir / "01-capture" / "INCOMPLETE.txt").exists()


def test_processing_passes_the_saved_kernel_files_to_profile_and_ram_map(tmp_path):
    plan, _ = capture_case(tmp_path)
    check = processing.check_case_folder(plan.run_dir)
    steps = {s.key: s for s in processing.build_processing_plan(check, core.Choices(sms=False)).steps}
    folder = plan.run_dir / "01-capture"
    for key in ("profile", "ram-map"):
        argv = steps[key].argv
        assert argv[argv.index("--kallsyms") + 1] == str(folder / "kallsyms")
        assert argv[argv.index("--btf") + 1] == str(folder / "btf_symb")
    (tmp_path / "bare").mkdir()
    bare, _ = capture_case(tmp_path / "bare", profile_inputs=False)
    steps = {s.key: s for s in processing.build_processing_plan(
        processing.check_case_folder(bare.run_dir), core.Choices(sms=False)).steps}
    assert "--kallsyms" not in steps["profile"].argv and "--btf" not in steps["ram-map"].argv
