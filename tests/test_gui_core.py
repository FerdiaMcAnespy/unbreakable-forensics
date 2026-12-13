"""Headless tests of the window's controller (no Tkinter, no display, no device).

Every image here is synthetic. These tests hold the rules the window must keep:
new run folders, no --overwrite, safe output unless chosen, lenient reading only
by choice, and clear refusals for images and folders that cannot be used.
"""

from __future__ import annotations

import json
import os
import sys
from collections import namedtuple
from datetime import datetime
from pathlib import Path

import pytest

from unbreakableforensics.gui import core, results, settings
from unbreakableforensics.lime import write_lime
from unbreakableforensics.synth import build_fixture

WHEN = datetime(2026, 11, 6, 9, 30, 5)
ANALYSIS_COMMANDS = {"info", "quality", "survey", "sms", "wifi", "keyboard", "location", "search", "camera", "appdb", "messaging", "email", "bluetooth", "cell", "scan", "profile", "ram-map", "carve", "java-objects"}


@pytest.fixture()
def small_image(tmp_path) -> Path:
    path = tmp_path / "small.lime"
    write_lime(path, [(0x1000, b"\x00" * 4096 + b"A" * 4096)])
    return path


# --- run folders and case references ---------------------------------------

def test_run_folder_is_named_after_the_case_and_time():
    assert core.run_folder_name("CASE-1", WHEN) == "CASE-1-20261106-093005Z"  # UTC, with a Z


def test_an_existing_run_folder_is_never_reused(tmp_path):
    first = core.check_output(tmp_path, "C1", 0, when=WHEN)
    core.make_run_folder(first.run_dir)
    second = core.check_output(tmp_path, "C1", 0, when=WHEN)
    assert second.run_dir.name == "C1-20261106-093005Z-2"
    core.make_run_folder(second.run_dir)
    assert core.check_output(tmp_path, "C1", 0, when=WHEN).run_dir.name == "C1-20261106-093005Z-3"
    with pytest.raises(FileExistsError):
        core.make_run_folder(first.run_dir)


def test_case_references_that_cannot_be_folder_names_are_refused():
    for case in ["", "a b", "../up", "-start", "x" * 65, "caf\u00e9", "a/b", "a\\b"]:
        assert core.check_case(case), case


def test_ordinary_case_references_are_accepted():
    for case in ["C1", "EMU-P3", "case_2026.11", "A" * 64]:
        assert core.check_case(case) is None, case


# --- the source image --------------------------------------------------------

def test_a_missing_image_is_refused(tmp_path):
    check = core.check_image(tmp_path / "nope.lime")
    assert not check.ok and "does not exist" in check.error


def test_no_image_chosen_is_refused():
    assert "no image" in core.check_image("").error


def test_a_folder_is_not_an_image(tmp_path):
    assert "folder" in core.check_image(tmp_path).error


def test_an_empty_file_is_refused(tmp_path):
    path = tmp_path / "empty.lime"
    path.write_bytes(b"")
    assert "empty" in core.check_image(path).error


@pytest.mark.skipif(sys.platform.startswith("win") or (hasattr(os, "geteuid") and os.geteuid() == 0),
                    reason="file permissions cannot be withheld here")
def test_an_unreadable_image_is_refused(small_image):
    small_image.chmod(0)
    try:
        check = core.check_image(small_image)
    finally:
        small_image.chmod(0o600)
    assert not check.ok and "cannot be read" in check.error


def test_a_malformed_lime_header_is_refused_and_lenient_reading_is_only_offered(tmp_path, small_image):
    damaged = tmp_path / "damaged.lime"
    damaged.write_bytes(small_image.read_bytes()[:-100])  # the last range is cut short
    check = core.check_image(damaged)
    assert not check.ok and check.lenient_possible
    assert "lenient mode" in check.summary() and "only done if you choose it" in check.summary()
    chosen = core.check_image(damaged, lenient=True)
    assert chosen.ok and chosen.lenient and "lenient mode" in chosen.summary()


def test_a_good_image_reports_size_format_and_ranges(small_image):
    check = core.check_image(small_image)
    assert check.ok and check.format == "lime" and check.ranges == 1 and check.memory_bytes == 8192
    assert "Format: lime" in check.summary()


def test_the_image_check_does_not_change_the_image(small_image):
    before = (small_image.read_bytes(), small_image.stat().st_mtime_ns)
    core.check_image(small_image)
    assert (small_image.read_bytes(), small_image.stat().st_mtime_ns) == before


def test_paths_with_spaces_and_non_ascii_characters_work(tmp_path):
    folder = tmp_path / "out folder \u00fc\u00df \u0436"
    folder.mkdir()
    image = folder / "im\u00e4ge \u00f1.lime"
    write_lime(image, [(0, b"\x00" * 4096)])
    assert core.check_image(image).ok
    output = core.check_output(folder, "C1", 0, when=WHEN)
    assert output.ok and output.run_dir.parent == folder
    plan = core.build_image_plan(image, output.run_dir, "C1", core.Choices())
    assert all(str(image) == step.argv[1] for step in plan.steps if step.key != "report")
    assert plan.step("report").argv[1] == str(output.run_dir)


# --- the output folder -------------------------------------------------------

def test_output_folder_problems_are_explained(tmp_path):
    assert "Choose an output folder" in core.check_output("", "C1", 0).errors[0]
    a_file = tmp_path / "file.txt"
    a_file.write_text("x")
    assert "is a file" in core.check_output(a_file, "C1", 0).errors[0]
    assert "cannot be created" in core.check_output(a_file / "inside", "C1", 0).errors[0]


def test_a_missing_output_folder_is_to_be_created_not_refused(tmp_path):
    folder = tmp_path / "new output"
    check = core.check_output(folder, "C1", 0, when=WHEN)
    assert check.ok and check.will_create and check.run_dir.parent == folder
    assert any("will be created" in note and "nothing is overwritten" in note for note in check.notes)
    assert not folder.exists()  # the preflight creates nothing
    core.make_run_folder(check.run_dir)
    assert check.run_dir.is_dir() and (check.run_dir / "logs").is_dir()
    assert [path.name for path in folder.iterdir()] == [check.run_dir.name]


def test_an_existing_output_folder_is_not_marked_to_be_created(tmp_path):
    assert core.check_output(tmp_path, "C1", 0, when=WHEN).will_create is False


def test_a_run_folder_that_exists_is_never_reused(tmp_path):
    run = tmp_path / "run"
    core.make_run_folder(run)
    try:
        core.make_run_folder(run)
    except FileExistsError:
        pass
    else:
        raise AssertionError("an existing run folder was reused")


def test_an_unwritable_output_folder_is_refused(tmp_path, monkeypatch):
    def refuse(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(core.tempfile, "mkstemp", refuse)
    check = core.check_output(tmp_path, "C1", 0)
    assert not check.ok and any("cannot be written" in error for error in check.errors)


def test_low_disk_space_is_refused(tmp_path):
    usage = namedtuple("usage", "total used free")
    check = core.check_output(tmp_path, "C1", 500 * core.MIB, disk_usage=lambda _p: usage(0, 0, 10 * core.MIB))
    assert not check.ok and any("Not enough free space" in error for error in check.errors)
    enough = core.check_output(tmp_path, "C1", 5 * core.MIB, disk_usage=lambda _p: usage(0, 0, 10 * core.MIB))
    assert enough.ok and enough.free_bytes == 10 * core.MIB


def test_the_output_check_creates_nothing(tmp_path):
    core.check_output(tmp_path, "C1", 0)
    assert list(tmp_path.iterdir()) == []


# --- the steps ---------------------------------------------------------------

def plan_for(tmp_path, **choices):
    return core.build_image_plan(tmp_path / "image.lime", tmp_path / "run", "C1", core.Choices(**choices))


def test_the_default_pipeline_is_in_order_and_safe(tmp_path):
    plan = plan_for(tmp_path)
    assert [step.key for step in plan.steps] == [
        "info", "quality", "survey", "sms", "wifi", "keyboard", "location", "search", "camera", "pictures", "appdb", "messaging", "email", "bluetooth", "cell", "profile", "ram-map", "java", "report"]
    assert plan.step("report").always and plan.step("report").argv[:2] == ["report", str(tmp_path / "run")]
    assert plan.step("ram-map").needs == "profile"
    every = [arg for step in plan.steps for arg in step.argv]
    assert "--overwrite" not in every
    assert "--show-values" not in every and "--show-paths" not in every and "--lenient" not in every
    assert plan.step("info").argv[-1] == "--hash"


def test_no_step_on_the_image_route_talks_to_a_device(tmp_path):
    plan = plan_for(tmp_path, scan=True, sensitive=True)
    assert {step.argv[0] for step in plan.steps} <= ANALYSIS_COMMANDS | {"report"}
    every = " ".join(arg for step in plan.steps for arg in step.argv)
    assert "acquire" not in every and "adb" not in every and "--serial" not in every
    assert all(step.kind == "command" for step in plan.steps)


def test_each_step_writes_to_its_own_numbered_folder(tmp_path):
    plan = plan_for(tmp_path, scan=True)
    folders = [step.out if step.out.suffix == "" else step.out.parent for step in plan.steps]
    assert len(set(folders)) == len(folders)
    # The carved pictures go inside the camera step's folder, so the numbers do not move.
    assert plan.step("pictures").out == tmp_path / "run" / "09-camera" / "pictures"
    assert plan.step("pictures").argv[0] == "carve" and "--no-partial" in plan.step("pictures").argv
    folders = [folder for folder in folders if folder.name != "pictures"]
    assert [folder.name for folder in folders] == ["01-info", "02-quality", "03-survey", "04-sms", "05-wifi",
                                                   "06-keyboard", "07-location", "08-search", "09-camera", "10-appdb", "11-messaging", "12-email", "13-bluetooth", "14-cell", "15-scan", "16-profile", "17-ram-map", "18-java", "19-report"]
    assert all(folder.parent == tmp_path / "run" for folder in folders)


def test_the_sensitive_option_adds_only_the_value_flags(tmp_path):
    plan = plan_for(tmp_path, sensitive=True)
    assert "--show-values" in plan.step("survey").argv
    assert {"--show-values", "--show-paths"} <= set(plan.step("ram-map").argv)
    assert plan.step("survey").writes_values and plan.step("ram-map").writes_values


def test_the_pattern_search_feeds_its_hits_to_the_ram_map(tmp_path):
    plan = plan_for(tmp_path, scan=True)
    ram = plan.step("ram-map").argv
    assert ram[ram.index("--hits") + 1] == str(plan.step("scan").out / "hits.csv")


def test_skipping_the_sms_step_keeps_the_numbering_consistent(tmp_path):
    plan = plan_for(tmp_path, sms=False, wifi=False, keyboard=False, location=False, search=False, camera=False, appdb=False, messaging=False, email=False, bluetooth=False, cell=False, scan=True)
    assert plan.step("scan").out.name == "04-scan"
    ram = plan.step("ram-map").argv
    assert ram[ram.index("--hits") + 1].endswith(os.path.join("04-scan", "hits.csv"))


def test_lenient_reading_is_passed_only_when_chosen(tmp_path):
    # The run report reads the run's saved outputs, never the image, so it has no reading options.
    assert all("--lenient" in step.argv for step in plan_for(tmp_path, lenient=True).steps if step.key != "report")
    assert plan_for(tmp_path, lenient=True).choices.record()["lenient"] is True


def test_format_and_base_are_passed_through(tmp_path):
    plan = plan_for(tmp_path, fmt="raw", base=0x40000000)
    argv = plan.step("survey").argv
    assert argv[argv.index("--format") + 1] == "raw" and argv[argv.index("--base") + 1] == "0x40000000"


def test_outputs_that_hold_recovered_values_are_named_before_they_are_written():
    safe = core.disclosures(core.Choices(sms=False, wifi=False, keyboard=False, location=False, search=False, camera=False, appdb=False, messaging=False, email=False, bluetooth=False, cell=False, java=False))
    assert len(safe) == 1 and "No step chosen here writes values" in safe[0]
    text = " ".join(core.disclosures(core.Choices(sms=True, wifi=True, keyboard=True, location=True, search=True, camera=True, appdb=True, messaging=True, email=True, scan=True, sensitive=True)))
    assert "wifi_candidates.csv" in text and "Passwords and keys are never read" in text
    assert "sms_candidates.csv" in text and "hits.csv" in text and "report.md" in text and "file paths" in text


def test_the_disclosures_say_there_is_one_full_report_kept_on_the_pc():
    text = " ".join(core.disclosures(core.Choices(keyboard=True)))
    assert "there is one report, run-report.html, shown in full" in text and "Keep it on this PC" in text
    assert "clipboard text and passwords included" in text and "redacted" not in text
    none = " ".join(core.disclosures(core.Choices(sms=False, wifi=False, keyboard=False, location=False, search=False,
                                                  camera=False, appdb=False, messaging=False, email=False,
                                                  bluetooth=False, cell=False, java=False)))
    assert "Keep it on this PC" not in none


def test_the_camera_disclosure_calls_the_carved_pictures_structure_complete():
    text = " ".join(core.disclosures(core.Choices(camera=True)))
    assert "the structure-complete JPEG and PNG pictures" in text
    assert "the complete JPEG" not in text


def test_the_child_runs_the_same_python_without_a_shell(tmp_path):
    command = core.child_command(["info", "x y.lime", "--hash"])
    assert command[:4] == [sys.executable, "-u", "-c", core.CHILD_BOOT]
    assert "unbreakableforensics.gui.child" in core.CHILD_BOOT
    assert command[4:] == ["info", "x y.lime", "--hash"]


# --- reading what a step printed --------------------------------------------

def test_progress_is_read_only_from_the_backends_own_lines():
    assert core.parse_progress("hashing:  42.5% (1,024 MiB, 300.0 MiB/s)") == ("hashing", 42.5, 1024)
    assert core.parse_progress("describing pages: 100.0% (2 MiB, 9.9 MiB/s)")[0] == "describing pages"
    for line in ("wrote report.html", "42%", "error: 50% (x)", "[2026-11-06T09:00:00Z] lemon-finished"):
        assert core.parse_progress(line) is None


def step(key="survey", kernel=False):
    return core.Step(key, key, [key], kernel=kernel)


def test_exit_status_is_turned_into_plain_words():
    assert core.classify(step(), 0, ["done"], [], False)[0] == core.DONE
    status, _, warnings = core.classify(step(), 0, ["warning: padded format"], [], False)
    assert status == core.DONE_WARNINGS and warnings == ["padded format"]
    assert core.classify(step(), 0, ["Sidecar x.sha256: DOES NOT MATCH"], [], False)[0] == core.DONE_WARNINGS
    status, reason, _ = core.classify(step(), 2, [], ["error: --out folder x already holds files"], False)
    assert status == core.STEP_FAILED and reason.startswith("--out folder")
    assert "hash changed" in core.classify(step(), 3, [], ["ERROR: the image hash changed"], False)[1]
    assert core.classify(step(), 130, [], ["interrupted"], False)[0] == core.STEP_CANCELLED
    assert core.classify(step(), 1, [], [], True)[0] == core.STEP_CANCELLED
    status, reason, _ = core.classify(step(), 1, [], ["Traceback", "KeyError: 'x'"], False)
    assert status == core.STEP_FAILED and "KeyError" in reason


def test_a_kernel_the_backend_refuses_is_not_available_not_a_failure():
    stderr = ["error: no complete kallsyms table found",
              "the kernel analysis supports Linux 6.1 on x86_64 so far (the Android 14 emulator); ..."]
    status, reason, _ = core.classify(step("profile", kernel=True), 1, [], stderr, False)
    assert status == core.NOT_AVAILABLE
    assert reason.startswith("not available for this kernel: no complete kallsyms table found")
    # The same exit status from a step that is not a kernel step is a failure.
    assert core.classify(step("survey"), 1, [], stderr, False)[0] == core.STEP_FAILED


def test_the_final_state_follows_the_steps():
    def steps(*statuses):
        return [core.Step(str(i), "", [], status=s) for i, s in enumerate(statuses)]

    assert core.final_state(steps(core.DONE, core.NOT_AVAILABLE, core.NOT_AVAILABLE), False) == core.COMPLETED
    assert core.final_state(steps(core.DONE, core.DONE_WARNINGS), False) == core.COMPLETED_WARNINGS
    assert core.final_state(steps(core.DONE, core.STEP_FAILED, core.NOT_RUN), False) == core.FAILED
    assert core.final_state(steps(core.DONE, core.PARTIAL), False) == core.FAILED
    assert core.final_state(steps(core.DONE, core.STEP_CANCELLED), False) == core.CANCELLED
    assert core.final_state(steps(core.DONE), True) == core.CANCELLED


# --- results and settings ----------------------------------------------------

def test_recovered_values_are_shown_as_plain_escaped_text():
    assert results.plain("ok\x00\x1b[31m\u2028<b>x</b>") == "ok\\x00\\x1b[31m\\u2028<b>x</b>"
    assert results.plain("x" * 500, 20).endswith("...") and len(results.plain("x" * 500, 20)) == 20
    assert results.plain("caf\u00e9 \U0001f600") == "caf\u00e9 \U0001f600"


def test_large_tables_are_cut_to_their_first_rows(tmp_path):
    table = tmp_path / "t.csv"
    table.write_text("a,b\n" + "".join(f"{i},x\n" for i in range(1000)), encoding="utf-8")
    rows, total = results.read_rows(table, ["a"], limit=5)
    assert total == 1000 and rows == [["0"], ["1"], ["2"], ["3"], ["4"]]


def test_settings_keep_only_safe_preferences(tmp_path, monkeypatch):
    path = tmp_path / "settings" / "gui-settings.json"
    monkeypatch.setenv("UF_GUI_SETTINGS", str(path))
    settings.save({"output_folder": "D:/cases", "reduce_motion": True, "serial": "emulator-5554",
                   "image": "D:/cases/memory.lime", "recent_text": "secret", "capture_mode": "nonsense"})
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert set(stored) == set(settings.ALLOWED)
    assert stored["output_folder"] == "D:/cases" and stored["reduce_motion"] is True
    assert stored["capture_mode"] == "network"
    assert settings.load()["reduce_motion"] is True
    path.write_text("not json", encoding="utf-8")
    assert settings.load() == settings.DEFAULTS


def test_the_space_estimate_grows_with_the_image():
    assert core.analysis_space_needed(0) == 64 * core.MIB
    assert core.analysis_space_needed(2048 * core.MIB) > core.analysis_space_needed(1024 * core.MIB)


def test_a_seeded_fixture_passes_the_image_check(tmp_path):
    path = tmp_path / "fixture.lime"
    build_fixture(path, seed=7)
    check = core.check_image(path)
    assert check.ok and check.ranges == 3


def test_the_log_names_the_step_module_not_the_start_up_code():
    text = core.command_text(["info", "x y.lime", "--hash"])
    assert text == 'unbreakableforensics.gui.child info "x y.lime" --hash'
    assert "sys.path" not in text
