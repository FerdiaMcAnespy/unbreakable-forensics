"""The capture's length read from the acquisition.json beside an image (cli._capture_seconds)."""
import json

from unbreakableforensics import cli


def write_record(folder, sha256, started="2026-12-04T10:00:00Z", finished="2026-12-04T10:04:00Z"):
    (folder / "acquisition.json").write_text(json.dumps(
        {"image": {"sha256": sha256}, "started_utc": started, "finished_utc": finished}), encoding="utf-8")
    return folder / "memory.lime"


def test_the_capture_length_comes_from_the_matching_record(tmp_path):
    assert cli._capture_seconds(write_record(tmp_path, "aa"), "aa") == 240


def test_a_record_for_another_image_gives_no_length(tmp_path):
    assert cli._capture_seconds(write_record(tmp_path, "aa"), "bb") is None


def test_no_record_or_a_damaged_one_gives_no_length(tmp_path):
    assert cli._capture_seconds(tmp_path / "memory.lime", "aa") is None
    (tmp_path / "acquisition.json").write_text("{", encoding="utf-8")
    assert cli._capture_seconds(tmp_path / "memory.lime", "aa") is None
    write_record(tmp_path, "aa", finished="not a time")
    assert cli._capture_seconds(tmp_path / "memory.lime", "aa") is None


def test_a_finish_before_the_start_gives_no_length(tmp_path):
    assert cli._capture_seconds(write_record(tmp_path, "aa", finished="2026-12-04T09:00:00Z"), "aa") is None


def write_clock(folder, sha256, uptime):
    (folder / "acquisition.json").write_text(json.dumps(
        {"image": {"sha256": sha256}, "clock": {"uptime_seconds": uptime}}), encoding="utf-8")
    return folder / "memory.lime"


def test_the_time_since_boot_at_the_start_comes_from_the_matching_clock_record(tmp_path):
    from unbreakableforensics.cli import kernel_cmds

    assert kernel_cmds._capture_started(write_clock(tmp_path, "aa", 132.82), "aa") == 132.82
    assert kernel_cmds._capture_started(write_clock(tmp_path, "aa", 132.82), "bb") is None
    assert kernel_cmds._capture_started(write_clock(tmp_path, "aa", "132"), "aa") is None
    assert kernel_cmds._capture_started(write_clock(tmp_path, "aa", True), "aa") is None
    assert kernel_cmds._capture_started(write_clock(tmp_path, "aa", 0), "aa") is None
