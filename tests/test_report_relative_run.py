"""A run started with a relative run folder records relative step folders.

The run report read those as the run folder joined to the recorded path, a folder that is not
there, and called a completed step that found nothing "output missing or unreadable". Synthetic
run folders only.
"""

from __future__ import annotations

import json
from pathlib import Path

from unbreakableforensics.report_bluetooth import BLUETOOTH
from unbreakableforensics.report_cell import CELL
from unbreakableforensics.report_extra import read_extra
from unbreakableforensics.report_keyboard import STATE_UNREADABLE, STATE_ZERO, read_keyboard


def _step(run: Path, key: str, folder: str, csv_name: str, json_name: str) -> dict:
    out = run / folder
    out.mkdir(parents=True)
    (out / csv_name).write_text("address_hex,kind,value\n", encoding="utf-8")
    (out / json_name).write_text(json.dumps({"candidates": 0}), encoding="utf-8")
    # The window typed "rel" as the run folder, so the record holds a relative Windows path.
    return {"key": key, "status": "completed", "out": "rel\\run\\" + folder}


def test_a_completed_bluetooth_step_with_nothing_found_in_a_relative_run_is_zero_not_missing(tmp_path):
    run = tmp_path / "rel" / "run"
    record = {"steps": [_step(run, "bluetooth", "13-bluetooth", BLUETOOTH.csv_name, BLUETOOTH.json_name)]}
    assert read_extra(run, record, BLUETOOTH)["state"] == STATE_ZERO


def test_a_completed_cell_step_with_nothing_found_in_a_relative_run_is_zero_not_missing(tmp_path):
    run = tmp_path / "rel" / "run"
    record = {"steps": [_step(run, "cell", "14-cell", CELL.csv_name, CELL.json_name)]}
    assert read_extra(run, record, CELL)["state"] == STATE_ZERO


def test_a_completed_keyboard_step_with_nothing_found_in_a_relative_run_is_zero_not_missing(tmp_path):
    run = tmp_path / "rel" / "run"
    record = {"steps": [_step(run, "keyboard", "06-keyboard", "keyboard_candidates.csv", "keyboard_candidates.json")]}
    assert read_keyboard(run, record)["state"] == STATE_ZERO


def test_a_relative_run_whose_output_is_really_gone_stays_missing_or_unreadable(tmp_path):
    run = tmp_path / "rel" / "run"
    record = {"steps": [_step(run, "bluetooth", "13-bluetooth", BLUETOOTH.csv_name, BLUETOOTH.json_name)]}
    (run / "13-bluetooth" / BLUETOOTH.csv_name).unlink()
    assert read_extra(run, record, BLUETOOTH)["state"] == STATE_UNREADABLE


def test_a_relative_run_whose_summary_is_corrupt_stays_missing_or_unreadable(tmp_path):
    run = tmp_path / "rel" / "run"
    record = {"steps": [_step(run, "cell", "14-cell", CELL.csv_name, CELL.json_name)]}
    (run / "14-cell" / CELL.json_name).write_text("{not json", encoding="utf-8")
    assert read_extra(run, record, CELL)["state"] == STATE_UNREADABLE
