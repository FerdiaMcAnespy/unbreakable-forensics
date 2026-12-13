"""The run report's keyboard and login section, on synthetic run folders only."""

from __future__ import annotations

import json

from test_runreport import make_run


def kb_row(kind="password", value="S3cure-Pass", address=0xCA092404, **extra):
    base = {
        "address_hex": f"0x{address:x}",
        "file_offset": str(address - 0x80000000),
        "range_index": "3",
        "form": "text",
        "kind": kind,
        "label": "password",
        "value": value,
        "length": str(len(value)),
        "matched": f'password="{value}"',
    }
    base.update(extra)
    return base


def add_keyboard(run, rows, status="completed"):
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    folder = run / "06-keyboard"
    record["steps"].append({"key": "keyboard", "title": "Keyboard and login candidates", "kind": "command",
                            "status": status, "detail": "", "out": str(folder)})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    if rows is not None:
        folder.mkdir()
        import csv
        fields = ["address_hex", "file_offset", "range_index", "form", "kind", "label", "value", "length", "matched"]
        with open(folder / "keyboard_candidates.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=fields)
            writer.writeheader()
            writer.writerows(rows)
        (folder / "keyboard_candidates.json").write_text(json.dumps({"integrity": {"unchanged": True}}), encoding="utf-8")


def panel(title, body, open_=False, cls="", hint=""):
    return f"<details class='panel {cls}' {'open' if open_ else ''}><summary>{title}</summary>{body}</details>"


def test_section_shows_passwords_and_pins_in_full_in_the_one_report(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_keyboard(run, [kb_row(), kb_row(kind="pin", value="1357", label="pin")])
    runreport.build(run, run / "report-out")
    full = (run / "report-out" / "run-report.html").read_text(encoding="utf-8")
    assert "Keyboard and login candidates" in full and "S3cure-Pass" in full and "1357" in full
    assert "redacted in this copy" not in full and "removed from this copy" not in full
    assert not (run / "report-out" / "run-report-redacted.html").exists()
    data = json.loads((run / "report-out" / "report.json").read_text(encoding="utf-8"))
    assert data["keyboard_state"] == "completed, candidates found" and data["keyboard_occurrences"] == 2


def test_section_reports_zero_and_not_selected(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path / "a")
    add_keyboard(run, [])
    out = runreport.build(run, run / "r1")
    assert out["keyboard_state"] == "completed, zero candidates"
    run = make_run(tmp_path / "b")
    out = runreport.build(run, run / "r2")
    assert out["keyboard_state"] == "not selected"
    page = (run / "r2" / "run-report.html").read_text(encoding="utf-8")
    assert "Keyboard and login candidates" not in page


def test_section_reports_a_failed_step(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path)
    add_keyboard(run, None, status="failed")
    out = runreport.build(run, run / "r")
    assert out["keyboard_state"] == "failed"
    page = (run / "r" / "run-report.html").read_text(encoding="utf-8")
    assert "failed" in page and "Keyboard step" in page
