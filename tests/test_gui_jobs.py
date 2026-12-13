"""Running the window's jobs without a display.

Two kinds of test, kept apart:

- real child processes running the real command line on synthetic images
  (the existing-image route end to end);
- stand-in child processes (small Python scripts) for exit statuses, warnings,
  cancellation and Force stop, so the job runner's rules are tested on their own.

No test here runs adb or talks to a device or emulator.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from unbreakableforensics.gui import core, jobs, results
from unbreakableforensics.synth import build_fixture
from unbreakableforensics.synth_sms import build_sms_fixture


def run_plan(plan, popen=subprocess.Popen, timeout=120, **options):
    events = []
    core.make_run_folder(plan.run_dir)
    job = jobs.Job(plan, events.append, popen=popen, **options)
    job.start()
    assert job.wait(timeout), "the job did not finish"
    return job, events


def image_plan(tmp_path, image, **choices):
    output = core.check_output(tmp_path, "C1", 0)
    return core.build_image_plan(image, output.run_dir, "C1", core.Choices(**choices))


@pytest.fixture(scope="module")
def sms_image(tmp_path_factory) -> Path:
    folder = tmp_path_factory.mktemp("sms \u00e4 folder")
    path = folder / "sms im\u00e4ge.lime"
    build_sms_fixture(path, seed=2026)
    return path


# --- real child processes on synthetic images --------------------------------

def test_the_existing_image_route_runs_end_to_end_on_a_synthetic_image(tmp_path, sms_image):
    out = tmp_path / "out \u00fc"
    out.mkdir()
    plan = image_plan(out, sms_image, scan=True)
    before = sms_image.read_bytes()
    job, events = run_plan(plan)
    statuses = {step.key: step.status for step in plan.steps}
    assert statuses == {"info": core.DONE, "quality": core.DONE, "survey": core.DONE, "sms": core.DONE,
                        "wifi": core.DONE, "keyboard": core.DONE, "location": core.DONE, "search": core.DONE, "camera": core.DONE, "pictures": core.DONE, "appdb": core.DONE, "messaging": core.DONE, "email": core.DONE, "bluetooth": core.DONE, "cell": core.DONE, "scan": core.DONE,
                        "profile": core.NOT_AVAILABLE, "ram-map": core.NOT_AVAILABLE, "java": core.NOT_AVAILABLE, "report": core.DONE}
    # A synthetic image has no kernel: that is "not available", not a failed run.
    assert job.state == core.COMPLETED
    assert "not available for this kernel" in plan.step("profile").detail
    assert sms_image.read_bytes() == before
    states = [event["state"] for event in events if event["type"] == "state"]
    assert states[0] == core.ANALYSING and states[-1] == core.COMPLETED
    record = json.loads((plan.run_dir / "gui-run.json").read_text(encoding="utf-8"))
    assert record["state"] == core.COMPLETED and record["route"] == "image"
    assert [step["status"] for step in record["steps"]] == [step.status for step in plan.steps]
    assert all("--overwrite" not in step["argv"] for step in record["steps"])
    assert record["disclosed_before_start"] == core.disclosures(plan.choices)
    assert (plan.run_dir / "01-info" / "info.txt").read_text(encoding="utf-8").count("SHA-256:") == 1
    assert (plan.run_dir / "logs" / "03-survey.stderr.txt").exists()
    sms = results.sms_table(plan)
    assert sms["total"] == 5 and sms["rows"][0][-1] == "candidate (structural checks passed)"
    assert "Originating address (TP-OA)" in sms["columns"] and sms["limitations"]
    labels = [label for label, _ in results.reports(plan)]
    assert "Survey report (HTML)" in labels and "Pattern search report" in labels
    assert labels[0] == "Run report (HTML)" and not any("redacted" in label for label in labels)
    page = (plan.step("report").out / "run-report.html").read_text(encoding="utf-8")
    assert "completed, candidates found" in page and "5 candidate occurrences" in page
    assert any("SMS-DELIVER candidates: 5" in line for line in results.step_lines(plan.step("sms")))


def test_progress_comes_only_from_what_the_steps_report(tmp_path):
    image = tmp_path / "fixture.lime"
    build_fixture(image, seed=11)
    plan = image_plan(tmp_path, image, sms=False, wifi=False, keyboard=False, location=False, search=False, camera=False, appdb=False, messaging=False, email=False, bluetooth=False, cell=False)
    _, events = run_plan(plan)
    progress = [event for event in events if event["type"] == "progress"]
    assert progress and {event["key"] for event in progress} <= {"info", "quality", "survey", "profile", "ram-map"}
    assert all(0 <= event["percent"] <= 100 for event in progress)
    # Every step that runs starts with "no known total" until it prints progress itself;
    # the RAM map does not run on a synthetic image, because there is no kernel profile.
    # The run report is the fifth step that runs.
    assert sum(1 for event in events if event["type"] == "activity") == 5


def test_a_damaged_image_is_read_in_lenient_mode_only_by_choice(tmp_path):
    image = tmp_path / "fixture.lime"
    build_fixture(image, seed=12)
    damaged = tmp_path / "damaged.lime"
    damaged.write_bytes(image.read_bytes()[:-5000])
    assert core.check_image(damaged).lenient_possible
    plan = image_plan(tmp_path, damaged, sms=False, lenient=True)
    job, _ = run_plan(plan)
    assert plan.step("survey").status in core.GOOD_STEP
    assert all("--lenient" in step.argv for step in plan.steps if step.key != "report")
    record = json.loads((plan.run_dir / "gui-run.json").read_text(encoding="utf-8"))
    assert record["choices"]["lenient"] is True
    assert any("Read in lenient mode" in line for line in results.run_summary(plan, job.state))


def test_a_step_refusing_an_existing_output_stops_the_run(tmp_path, sms_image):
    plan = image_plan(tmp_path, sms_image)
    survey = plan.step("survey").out
    core.make_run_folder(plan.run_dir)
    survey.mkdir()
    (survey / "earlier.txt").write_text("an earlier output", encoding="utf-8")
    events = []
    job = jobs.Job(plan, events.append)
    job.start()
    job.wait(120)
    assert plan.step("survey").status == core.STEP_FAILED and "already holds files" in plan.step("survey").detail
    assert [plan.step(key).status for key in ("sms", "profile", "ram-map")] == [core.NOT_RUN] * 3
    assert job.state == core.FAILED
    assert (survey / "earlier.txt").read_text(encoding="utf-8") == "an earlier output"


# --- stand-in child processes ------------------------------------------------

def scripted(scripts: dict):
    """A popen that runs a small Python script instead of each named step."""
    def popen(command, **kwargs):
        step = command[4]
        return subprocess.Popen([sys.executable, "-c", scripts.get(step, "pass")], **kwargs)
    return popen


def two_steps(tmp_path):
    run = tmp_path / "run"
    steps = [core.Step("survey", "Whole-image survey", ["survey"], run / "01-survey"),
             core.Step("sms", "SMS-DELIVER candidates", ["sms"], run / "02-sms")]
    return core.Plan("image", "C1", run, tmp_path / "image.lime", core.Choices(), steps)


def test_warnings_give_completed_with_warnings(tmp_path):
    plan = two_steps(tmp_path)
    job, _ = run_plan(plan, scripted({"survey": "print('warning: padded format: zero-filled gaps')"}))
    assert plan.step("survey").status == core.DONE_WARNINGS
    assert plan.step("survey").warnings == ["padded format: zero-filled gaps"]
    assert job.state == core.COMPLETED_WARNINGS


def test_a_changed_image_hash_fails_the_run(tmp_path):
    plan = two_steps(tmp_path)
    script = "import sys; print('ERROR: the image hash changed during the run', file=sys.stderr); sys.exit(3)"
    job, _ = run_plan(plan, scripted({"survey": script}))
    assert plan.step("survey").status == core.STEP_FAILED and "hash changed" in plan.step("survey").detail
    assert plan.step("sms").status == core.NOT_RUN and job.state == core.FAILED


def test_an_unexpected_crash_in_a_step_is_reported_in_plain_words(tmp_path):
    plan = two_steps(tmp_path)
    job, _ = run_plan(plan, scripted({"survey": "raise KeyError('pages')"}))
    assert plan.step("survey").status == core.STEP_FAILED
    assert plan.step("survey").detail.startswith("unexpected error: KeyError")


def test_an_exception_in_the_runner_reaches_the_user(tmp_path):
    plan = two_steps(tmp_path)

    def broken(command, **kwargs):
        raise RuntimeError("the runner broke")

    job, events = run_plan(plan, broken)
    errors = [event["message"] for event in events if event["type"] == "error"]
    assert errors and "the runner broke" in errors[0]
    assert job.state == core.FAILED
    log = (plan.run_dir / "gui-run-log.txt").read_text(encoding="utf-8")
    assert "Traceback" in log and "RuntimeError" in log


def test_a_step_that_cannot_start_fails_cleanly(tmp_path):
    plan = two_steps(tmp_path)

    def missing(command, **kwargs):
        raise FileNotFoundError(2, "No such file", "python")

    job, _ = run_plan(plan, missing)
    assert plan.step("survey").status == core.STEP_FAILED and "could not be started" in plan.step("survey").detail
    assert job.state == core.FAILED


# The real wrapper (gui.child) around a stand-in command: it starts a long
# subprocess (standing in for adb) and has a finally block (standing in for the
# backend's cleanup). Cancel must stop the subprocess and still run the cleanup.
CHILD_WITH_CLEANUP = r"""
import subprocess, sys, pathlib
import unbreakableforensics.cli as cli
from unbreakableforensics.gui import child
marker = pathlib.Path(sys.argv[1])
def slow_main(argv):
    try:
        print("started", flush=True)
        subprocess.run([sys.executable, "-c", "import time; time.sleep(60)"])
        return 0
    finally:
        marker.write_text("cleanup ran", encoding="utf-8")
cli.main = slow_main
sys.exit(child.main(["survey"]))
"""


def wait_for(predicate, timeout=30.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return False


def test_cancel_stops_the_step_and_lets_its_cleanup_run(tmp_path):
    plan = two_steps(tmp_path)
    marker = tmp_path / "cleanup.txt"

    def popen(command, **kwargs):
        return subprocess.Popen([sys.executable, "-c", CHILD_WITH_CLEANUP, str(marker)], **kwargs)

    events = []
    core.make_run_folder(plan.run_dir)
    job = jobs.Job(plan, events.append, popen=popen)
    job.start()
    assert wait_for(lambda: any(e["type"] == "log" and e["text"] == "started" for e in events))
    clock = time.monotonic()
    job.cancel()
    assert job.wait(30)
    assert time.monotonic() - clock < 20  # the 60 s subprocess was stopped
    assert marker.read_text(encoding="utf-8") == "cleanup ran"
    assert plan.step("survey").status == core.STEP_CANCELLED and plan.step("survey").exit_code == 130
    assert plan.step("sms").status == core.NOT_RUN
    assert job.state == core.CANCELLED
    record = json.loads((plan.run_dir / "gui-run.json").read_text(encoding="utf-8"))
    assert record["state"] == core.CANCELLED and any("cancelled" in note for note in record["notes"])


# Cancel arriving while a command is half-way through starting: the process
# exists but the wrapper has not yet remembered it. Seen on a Windows PC, where
# the stand-in above took about 20 s to stop. The start is slowed here so that
# Cancel always lands in that gap.
CHILD_CANCELLED_WHILE_STARTING = r"""
import subprocess, sys, pathlib, time
import unbreakableforensics.cli as cli
from unbreakableforensics.gui import child
marker = pathlib.Path(sys.argv[1])
real_start = subprocess.Popen._execute_child
def slow_start(self, *args, **kwargs):
    real_start(self, *args, **kwargs)
    print("starting", flush=True)
    time.sleep(3)
subprocess.Popen._execute_child = slow_start
def slow_main(argv):
    try:
        subprocess.run([sys.executable, "-c", "import time; time.sleep(60)"])
        return 0
    finally:
        marker.write_text("cleanup ran", encoding="utf-8")
cli.main = slow_main
sys.exit(child.main(["survey"]))
"""


def test_cancel_while_a_command_is_starting_still_stops_it_quickly(tmp_path):
    plan = two_steps(tmp_path)
    marker = tmp_path / "cleanup.txt"

    def popen(command, **kwargs):
        return subprocess.Popen([sys.executable, "-c", CHILD_CANCELLED_WHILE_STARTING, str(marker)], **kwargs)

    events = []
    core.make_run_folder(plan.run_dir)
    job = jobs.Job(plan, events.append, popen=popen)
    job.start()
    assert wait_for(lambda: any(e["type"] == "log" and e["text"] == "starting" for e in events))
    clock = time.monotonic()
    job.cancel()
    assert job.wait(30)
    assert time.monotonic() - clock < 15  # 3 s of slowed start, then stopped at once
    assert marker.read_text(encoding="utf-8") == "cleanup ran"
    assert plan.step("survey").status == core.STEP_CANCELLED and plan.step("survey").exit_code == 130
    assert job.state == core.CANCELLED


IGNORES_CANCEL = "import time\nprint('started', flush=True)\nwhile True:\n    time.sleep(0.1)\n"


def test_a_step_that_ignores_cancel_can_be_force_stopped(tmp_path):
    plan = two_steps(tmp_path)
    events = []
    core.make_run_folder(plan.run_dir)
    job = jobs.Job(plan, events.append, popen=scripted({"survey": IGNORES_CANCEL}), cancel_grace=0.5)
    job.start()
    assert wait_for(lambda: any(e["type"] == "log" and e["text"] == "started" for e in events))
    job.cancel()
    assert wait_for(lambda: any(e["type"] == "cancel-slow" for e in events), 15)
    assert job.running
    job.force_stop()
    assert job.wait(15)
    assert plan.step("survey").status == core.STEP_CANCELLED and job.state == core.CANCELLED
    assert any("force stop" in note for note in job.notes)


def test_only_lines_the_step_printed_are_logged_and_saved(tmp_path):
    plan = two_steps(tmp_path)
    script = "import sys\nprint('caf\\u00e9 \\u0436 \\x1b[31m')\nprint('hashing:  50.0% (1 MiB, 2.0 MiB/s)', file=sys.stderr)"
    job, events = run_plan(plan, scripted({"survey": script}))
    assert {"type": "progress", "key": "survey", "label": "hashing", "percent": 50.0} in events
    saved = (plan.run_dir / "logs" / "01-survey.stdout.txt").read_text(encoding="utf-8")
    assert "caf\u00e9 \u0436" in saved


def test_parallel_phone_step_overlaps_ram_analysis_and_combine_waits_for_both(tmp_path):
    run_dir = tmp_path / "run"
    marker_dir = tmp_path / "markers"
    marker_dir.mkdir()
    plan = core.Plan(
        "device", "TEST", run_dir, tmp_path / "memory.lime", core.Choices(),
        [
            core.Step("phone", "Phone storage", ["phone"], run_dir / "02-phone", optional=True, parallel=True),
            core.Step("ram", "RAM analysis", ["ram"], run_dir / "03-ram"),
            core.Step("combine", "Combined report", ["combine"], run_dir / "combined", needs="phone", optional=True),
        ],
    )
    m = repr(str(marker_dir))
    phone_script = (
        f"import pathlib, time\n"
        f"d = pathlib.Path({m})\n"
        f"(d / 'phone_started').write_text('1', encoding='utf-8')\n"
        f"deadline = time.monotonic() + 5.0\n"
        f"while not (d / 'ram_started').exists() and time.monotonic() < deadline:\n"
        f"    time.sleep(0.05)\n"
        f"if (d / 'ram_started').exists():\n"
        f"    (d / 'overlapped').write_text('yes', encoding='utf-8')\n"
        f"(d / 'phone_done').write_text('1', encoding='utf-8')\n"
    )
    ram_script = (
        f"import pathlib, time\n"
        f"d = pathlib.Path({m})\n"
        f"deadline = time.monotonic() + 5.0\n"
        f"while not (d / 'phone_started').exists() and time.monotonic() < deadline:\n"
        f"    time.sleep(0.05)\n"
        f"(d / 'ram_started').write_text('1', encoding='utf-8')\n"
        f"(d / 'ram_done').write_text('1', encoding='utf-8')\n"
    )
    combine_script = (
        f"import pathlib, sys\n"
        f"d = pathlib.Path({m})\n"
        f"assert (d / 'phone_done').exists() and (d / 'ram_done').exists()\n"
        f"(d / 'combined').write_text('ok', encoding='utf-8')\n"
    )
    job, _ = run_plan(plan, scripted({"phone": phone_script, "ram": ram_script, "combine": combine_script}))
    assert job.state == core.COMPLETED
    assert plan.step("phone").status == core.DONE
    assert plan.step("ram").status == core.DONE
    assert plan.step("combine").status == core.DONE
    assert (marker_dir / "overlapped").exists()
    assert (marker_dir / "combined").read_text(encoding="utf-8") == "ok"


def test_combine_is_skipped_when_parallel_phone_step_fails(tmp_path):
    run_dir = tmp_path / "run"
    plan = core.Plan(
        "device", "TEST", run_dir, tmp_path / "memory.lime", core.Choices(),
        [
            core.Step("phone", "Phone storage", ["phone"], run_dir / "02-phone", optional=True, parallel=True),
            core.Step("ram", "RAM analysis", ["ram"], run_dir / "03-ram"),
            core.Step("combine", "Combined report", ["combine"], run_dir / "combined", needs="phone", optional=True),
        ],
    )
    job, _ = run_plan(plan, scripted({"phone": "import sys\nsys.exit(1)", "ram": "", "combine": ""}))
    assert plan.step("ram").status == core.DONE
    assert plan.step("phone").status == core.STEP_FAILED
    assert plan.step("combine").status == core.NOT_RUN


def test_capture_plan_marks_phone_parallel_only_when_analysing(tmp_path):
    from unbreakableforensics.gui import capture
    device = {"serial": "EMU1", "model": "Pixel 6a"}
    full_plan = capture.build_capture_plan(device, "lemon", tmp_path / "full", "CASE", core.Choices(),
                                           phone_storage=True, capture_only=False)
    assert full_plan.step("phone").parallel is True
    assert full_plan.step("combine").needs == "phone"
    cap_only = capture.build_capture_plan(device, "lemon", tmp_path / "cap", "CASE", core.Choices(),
                                          phone_storage=True, capture_only=True)
    assert cap_only.step("phone").parallel is False
    assert all(step.key != "combine" for step in cap_only.steps)



def _shadow_folder(tmp_path):
    """A folder holding a fake unbreakableforensics package, like a source checkout of another version."""
    shadow = tmp_path / "checkout"
    (shadow / "unbreakableforensics").mkdir(parents=True)
    (shadow / "unbreakableforensics" / "__init__.py").write_text("raise SystemExit('SHADOW PACKAGE')\n",
                                                                  encoding="ascii")
    return shadow


def test_a_step_does_not_import_a_package_from_the_folder_it_runs_in(tmp_path):
    import subprocess

    from unbreakableforensics import __version__
    from unbreakableforensics.gui import core, jobs

    shadow = _shadow_folder(tmp_path)
    done = subprocess.run(core.child_command(["--version"]), cwd=shadow, env=jobs.child_environment(),
                          capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=60)
    out = done.stdout + done.stderr
    assert "SHADOW PACKAGE" not in out
    assert __version__ in out


def test_a_step_refuses_to_run_a_package_other_than_the_windows(tmp_path):
    import subprocess

    from unbreakableforensics.gui import core, jobs

    env = jobs.child_environment()
    env["UF_EXPECTED_PACKAGE"] = str(tmp_path / "somewhere-else")
    done = subprocess.run(core.child_command(["--version"]), env=env, capture_output=True, text=True,
                          stdin=subprocess.DEVNULL, timeout=60)
    assert done.returncode == 2
    assert "is not the window's own package" in done.stderr
