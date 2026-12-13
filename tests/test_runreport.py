"""The run report: built from a run folder's saved outputs, on synthetic folders only."""

from __future__ import annotations

import csv
import html
import hashlib
import json
import re
import time
from pathlib import Path

import pytest

from unbreakableforensics import __version__, cli, runreport
from unbreakableforensics.sms_pdu import CSV_FIELDS

KNOWN = "LRSMS T1E2S3T4 meet at the cafe at noon."
TPDU = "0405" + "a1" + "21430000" + "62118004755000" + "0b" + "c8329bfd06"  # synthetic bytes, not decoded here
SMSC = "07" + "91" + "00" * 6   # length 7: type octet and six digit octets (all zero, synthetic)
SENDER = "1" + "2345"            # a short synthetic number


def row(text=KNOWN, tpdu=TPDU, form="binary", smsc_basis="", prefix="", sender=SENDER, ts="2026-11-08T00:40:57+00:00",
        address=0xCA092404, ref="", total="", part="", smsc=""):
    return {"address_hex": f"0x{address:x}", "address": str(address), "file_offset": str(address - 0x80000000),
            "range_index": "3", "form": form, "smsc": smsc, "smsc_basis": smsc_basis, "sender": sender,
            "sender_type": "international", "timestamp": ts, "alphabet": "gsm7", "concat_ref": ref,
            "concat_total": total, "concat_part": part, "text": text, "pdu_hex": prefix + tpdu}


def make_run(tmp_path: Path, rows=None, sms_status="completed", with_sms=True, record_tool="unbreakableforensics 0.6.0",
             windows_paths=True) -> Path:
    case = tmp_path / "SYN-01-20261108-000000"
    capture = case / "01-capture"
    capture.mkdir(parents=True)
    (capture / "acquisition.json").write_text(json.dumps(
        {"started_utc": "2026-11-08T00:41:00Z", "image": {"sha256": "ab" * 32, "bytes": 4096}}), encoding="utf-8")
    (case / "gui-run.json").write_text(json.dumps({"tool": "unbreakableforensics 0.6.0", "steps": []}), encoding="utf-8")
    run = case / "processing-20261108-010000"
    run.mkdir()
    sms_dir = run / "04-sms"

    def out(path: Path) -> str:
        return "C:\\cases\\SYN\\" + run.name + "\\" + path.name if windows_paths else str(path)

    steps = [{"key": "verify", "title": "Check the earlier capture", "kind": "verify", "status": "completed",
              "detail": "SHA-256 matches acquisition.json", "out": str(capture)},
             {"key": "survey", "title": "Whole-image survey", "kind": "command", "status": "completed",
              "out": out(run / "03-survey")}]
    if with_sms:
        steps.append({"key": "sms", "title": "SMS-DELIVER candidates", "kind": "command", "status": sms_status,
                      "detail": "exit code 1" if sms_status == "failed" else "", "out": out(sms_dir)})
    record = {"tool": record_tool, "route": "case", "case": "SYN-01", "image": "C:\\cases\\SYN\\01-capture\\memory.lime",
              "choices": {"sms": with_sms}, "disclosed_before_start": ["SMS step: decoded text"],
              "started_utc": "2026-11-08T01:00:00Z", "finished_utc": "2026-11-08T01:05:00Z", "state": "Completed",
              "steps": steps}
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    if rows is not None:
        sms_dir.mkdir()
        with open(sms_dir / "sms_candidates.csv", "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        (sms_dir / "sms_candidates.json").write_text(json.dumps(
            {"tool": "unbreakableforensics 0.6.0", "generated_utc": "2026-11-08T01:02:00Z", "candidates": len(rows),
             "image": {"file_size": 4096, "range_count": 11},
             "integrity": {"before": {"sha256": "ab" * 32}, "unchanged": True},
             "limitations": ["A candidate is a byte sequence that passes structural checks."]}), encoding="utf-8")
    return run


def snapshot(folder: Path) -> dict:
    return {str(p.relative_to(folder)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(folder.rglob("*")) if p.is_file()}


def build(run: Path, **kwargs):
    out = run / "report-test"
    summary = runreport.build(run, out, **kwargs)
    assert not (out / "run-report-redacted.html").exists()
    return summary, (out / "run-report.html").read_text(encoding="utf-8"), out


# --- what the page shows ------------------------------------------------------

def test_the_known_message_is_shown_and_found_exactly(tmp_path):
    run = make_run(tmp_path, [row()])
    summary, page, _ = build(run, known=KNOWN)
    assert summary["sms_state"] == runreport.SMS_FOUND and summary["occurrences"] == 1
    assert "LRSMS T1E2S3T4 meet at the cafe at noon." in page
    assert "exact match" in page and "not verified receipt" in page
    assert "verified receipt" not in page.replace("not verified receipt", "")
    assert html.escape(runreport.CANDIDATE_LIMITATION) in page
    assert "id='q'" in page  # the search box


def test_binary_and_hex_text_copies_of_one_message_form_one_group(tmp_path):
    rows = [row(address=0xCA092404),
            row(form="hex-text", prefix=SMSC, smsc_basis="inferred", smsc="000000000000", address=0xCA100000),
            row(form="hex-text", prefix="00", smsc_basis="inferred (empty field)", address=0xCA200000)]
    summary, page, _ = build(make_run(tmp_path, rows))
    assert summary["occurrences"] == 3 and summary["groups"] == 1
    assert "All 3 occurrences of this message data" in page
    for address in ("0xca092404", "0xca100000", "0xca200000"):
        assert address in page


def test_the_same_text_with_other_metadata_is_never_merged(tmp_path):
    other_ts = TPDU.replace("62118004755000", "62118004755100")
    other_sender = TPDU.replace("21430000", "21430010")
    rows = [row(), row(tpdu=other_ts, ts="2026-11-08T00:40:58+00:00"), row(tpdu=other_sender, sender="1" + "2346")]
    summary, _, _ = build(make_run(tmp_path, rows))
    assert summary["groups"] == 3


def test_a_row_without_a_readable_pdu_stays_alone(tmp_path):
    rows = [row(tpdu="zz"), row(tpdu="zz")]
    assert build(make_run(tmp_path, rows))[0]["groups"] == 2


MULTIPART = [(["1", "2"], "complete"), (["1"], "incomplete (missing part 2)"), (["1", "2", "2b"], "ambiguous")]


def test_multipart_sets_are_complete_incomplete_or_ambiguous(tmp_path):
    for n, (parts, expected) in enumerate(MULTIPART):
        check_multipart(tmp_path / str(n), parts, expected)


def check_multipart(tmp_path, parts, expected):
    rows = []
    for n, part in enumerate(parts):
        number = part.rstrip("b")
        rows.append(row(text=f"part {part}", tpdu=TPDU + f"{n:02x}", ref="7", total="2", part=number))
    _, page, _ = build(make_run(tmp_path, rows))
    assert expected in page
    assert page.count("<tbody class='g'") == len(parts)  # each part kept as its own group


STATES = [("completed", runreport.SMS_ZERO), ("failed", runreport.SMS_FAILED),
          ("cancelled", runreport.SMS_INCOMPLETE), ("incomplete", runreport.SMS_INCOMPLETE)]


def test_each_sms_state_is_said_and_never_shown_as_zero_by_mistake(tmp_path):
    for status, state in STATES:
        check_state(tmp_path / status, status, state)


def check_state(tmp_path, status, state):
    run = make_run(tmp_path, [] if status == "completed" else None, sms_status=status)
    summary, page, _ = build(run)
    assert summary["sms_state"] == state and state in page
    if state != runreport.SMS_ZERO:
        assert "zero" not in page.lower()


def test_a_missing_output_and_an_unselected_step_are_their_own_states(tmp_path):
    missing = make_run(tmp_path / "a", None)
    assert build(missing)[0]["sms_state"] == runreport.SMS_UNREADABLE
    unselected = make_run(tmp_path / "b", None, with_sms=False)
    assert build(unselected)[0]["sms_state"] == runreport.SMS_NOT_SELECTED


# --- safe rendering -------------------------------------------------------------

def test_markup_scripts_and_urls_in_recovered_text_stay_inert(tmp_path):
    hostile = ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "javascript:alert(1)",
               "https://example.invalid/x", "</textarea><svg onload=alert(1)>", "' onmouseover='x"]
    rows = [row(text=t, tpdu=TPDU + f"{n:02x}") for n, t in enumerate(hostile)]
    _, page, _ = build(make_run(tmp_path, rows), known="<b>known</b>")
    for bad in ("<script>alert", "<img src=x", "<svg onload", "</textarea>", "<b>known"):
        assert bad not in page
    assert page.count("<script>") == 1  # only the page's own script
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page and "https://example.invalid/x" in page
    assert "default-src 'none'" in page
    assert not re.search(r"(src|href)=['\"](https?:|//)", page)


def test_unicode_quoting_newlines_and_control_characters_are_shown_safely(tmp_path):
    texts = ["caf\u00e9 \u0436 \u4f60\u597d", "a, \"quoted\", b", "line one\nline two", "bell\x07 esc\x1b",
             "rtl \u202e override", "'=SUM(A1)"]
    rows = [row(text=t, tpdu=TPDU + f"{n:02x}") for n, t in enumerate(texts)]
    _, page, _ = build(make_run(tmp_path, rows), known="=SUM(A1)")
    assert "caf\u00e9 \u0436 \u4f60\u597d" in page
    assert "a, &quot;quoted&quot;, b" in page
    assert "line one\\nline two" in page
    assert "bell\\x07 esc\\x1b" in page and "\x07" not in page and "\x1b" not in page
    # Python 3.10's csv module cannot write a NUL, so that case is checked on the function itself.
    assert runreport.visible("nul\x00") == "nul\\x00"
    assert "\\u202e" in page and "\u202e" not in page
    assert "added by the tool&#x27;s CSV writer" in page or "added by the tool's CSV writer" in page
    assert "exact match" in page  # the formula guard is taken off before comparing


def test_exact_partial_and_normalised_matches_are_kept_apart():
    assert runreport.compare(KNOWN, KNOWN) == "exact match"
    assert runreport.compare(KNOWN, "xx " + KNOWN) == "exact text inside a longer candidate"
    assert runreport.compare(KNOWN, "LRSMS T1E2S3T4") == "candidate is an exact part of the known message"
    assert runreport.compare(KNOWN, KNOWN.upper()).startswith("normalised match")
    assert runreport.compare(KNOWN, "x " + KNOWN.lower()) == "normalised partial match"
    assert runreport.compare(KNOWN, "nothing alike") == ""


# --- one full report ----------------------------------------------------------

def test_the_one_report_shows_every_recovered_value_and_no_redacted_copy_is_written(tmp_path):
    secret_text = "SECRET-MESSAGE-TEXT-771"
    secret_sender = "9" + "87654"
    rows = [row(text=secret_text, sender=secret_sender, form="hex-text", prefix=SMSC, smsc_basis="inferred",
                smsc="4" + "41234")]
    _, page, out = build(make_run(tmp_path, rows), known="SECRET-KNOWN-882",
                         annotation={"examiner": "EX1", "text": "SECRET-NOTE-993"})
    for value in (secret_text, secret_sender, "4" + "41234", "SECRET-KNOWN-882", "SECRET-NOTE-993", TPDU, SMSC):
        assert value in page
    assert "0xca092404" in page and "redacted in this copy" not in page
    assert "Keep it on this PC" in page and runreport.FULL_REPORT_NOTE in page
    assert sorted(p.name for p in out.glob("*redacted*")) == []
    assert not hasattr(runreport, "REDACTED")


# --- scale, originals, links and provenance ------------------------------------

def test_a_large_result_set_is_shown_in_full(tmp_path):
    rows = [row(text=f"msg {n}", tpdu=TPDU + f"{n:06x}", address=0x90000000 + n) for n in range(5000)]
    clock = time.monotonic()
    summary, page, _ = build(make_run(tmp_path, rows))
    assert time.monotonic() - clock < 30
    assert summary["groups"] == 5000 and page.count("<tbody class='g'") == 5000
    assert "msg 4999" in page


def test_the_run_folder_is_never_changed_and_never_overwritten(tmp_path):
    run = make_run(tmp_path, [row()])
    before = snapshot(run)
    _, _, out = build(run)
    after = {k: v for k, v in snapshot(run).items() if not k.startswith(out.name)}
    assert after == before
    with pytest.raises(FileExistsError):
        runreport.build(run, out)
    assert not list(out.glob("*.tmp"))


def test_links_and_provenance_for_an_earlier_capture_run_written_by_0_6_0(tmp_path):
    run = make_run(tmp_path, [row()])
    (run / "03-survey").mkdir()
    (run / "03-survey" / "report.html").write_text("<html></html>", encoding="utf-8")
    _, page, out = build(run)
    assert "href='../04-sms/sms_candidates.csv'" in page and "href='../04-sms/sms_candidates.json'" in page
    assert "href='../03-survey/report.html'" in page
    assert (out / "../04-sms/sms_candidates.csv").resolve().is_file()
    assert "ab" * 32 in page and "memory.lime" in page and "SHA-256 matches acquisition.json" in page
    assert "SYN-01" in page and run.name in page and "4,096" in page


def test_acquisition_processing_and_report_versions_are_kept_distinct(tmp_path):
    run = make_run(tmp_path, [row()], record_tool="unbreakableforensics 0.6.0")
    _, page, out = build(run)
    assert f"unbreakableforensics {__version__}" in page
    assert re.search(r"Processing version</dt><dd>unbreakableforensics 0\.6\.0", page)
    assert re.search(r"Acquisition recorded by</dt><dd>unbreakableforensics 0\.6\.0", page)
    assert re.search(rf"Report version</dt><dd>unbreakableforensics {re.escape(__version__)}", page)
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert report["tool"] == f"unbreakableforensics {__version__}" and report["sources"]["sms_candidates.csv"]


def test_an_examiner_annotation_is_stored_apart_and_only_for_this_report(tmp_path):
    run = make_run(tmp_path, [row()])
    _, page, out = build(run, known=KNOWN, annotation={"examiner": "EX1", "text": "I sent this message"})
    notes = json.loads((out / "annotations.json").read_text(encoding="utf-8"))
    assert notes[0]["examiner"] == "EX1" and notes[0]["recorded_utc"] and "this report only" in notes[0]["applies_to"]
    assert "Examiner annotation" in page and "not a result of the tool" in page
    second = run / "report-two"
    runreport.build(run, second)
    assert not (second / "annotations.json").exists()
    assert "Examiner annotation" not in (second / "run-report.html").read_text(encoding="utf-8")


def test_a_report_failure_leaves_the_sms_output_untouched(tmp_path, capsys):
    run = make_run(tmp_path, [row()])
    before = snapshot(run / "04-sms")
    (run / "taken").mkdir()
    (run / "taken" / "x").write_text("x", encoding="utf-8")
    code = cli.main(["report", str(run), "--out", str(run / "taken")])
    assert code == 1 and "was not written" in capsys.readouterr().err
    assert snapshot(run / "04-sms") == before


def test_the_command_writes_a_new_folder_by_default(tmp_path, capsys):
    run = make_run(tmp_path, [row()])
    assert cli.main(["report", str(run)]) == 0
    folders = list(run.glob("report-*"))
    assert len(folders) == 1 and (folders[0] / "run-report.html").is_file()
    assert not (folders[0] / "run-report-redacted.html").exists()
    out = capsys.readouterr().out
    assert "Redacted copy" not in out and runreport.FULL_REPORT_NOTE in out
    assert "1 occurrences in 1 groups" in out
    assert "structure-complete pictures" in out and " complete pictures" not in out


def test_the_minotaur_art_is_embedded_and_loads_nothing_from_outside(tmp_path):
    _, page, _ = build(make_run(tmp_path, [row()]))
    text = page
    assert "alt='Minotaur guardian'" in text and "src='data:image/png;base64," in text
    assert "data:image/svg+xml," in text  # the labyrinth background, inline
    assert not re.search(r"url\(['\"]?(https?:|//)", text)


def test_the_big_sections_fold_away_and_the_page_explains_itself(tmp_path):
    _, page, _ = build(make_run(tmp_path, [row(), row(text="other", tpdu=TPDU + "01")]), known=KNOWN)
    text = page
    assert "<details class='panel ' id='s-recovered-sms-candidates' open><summary><h2>Recovered SMS candidates</h2>" in text
    assert "<h3>All candidates: 2 groups, 2 occurrences</h3>" in text
    assert "<details class='panel ' id='s-provenance-where-these-results-came-from'><summary><h2>Provenance" in text  # folded at first
    assert "<details class='panel ' id='s-how-to-read-this-report'><summary><h2>How to read this report</h2>" in text
    assert "id='openall'" in text and "id='closeall'" in text
    assert "does not mean the message arrived more than once" in text
    assert "<div class='k'>Occurrences</div><div class='n'>2</div>" in page


# --- run folders made by the command line (from 1.0.3) ---------------------------

def make_cli_run(tmp_path: Path, rows) -> Path:
    """A run folder as the command-line steps leave it: step folders only, no gui-processing.json."""
    run = make_run(tmp_path, rows)
    (run / "gui-processing.json").unlink()
    return run


def test_a_command_line_run_folder_gets_a_report(tmp_path):
    run = make_cli_run(tmp_path, [row()])
    summary, page, _ = build(run, known=KNOWN)
    assert summary["record"] == runreport.FOLDER_RECORD
    assert summary["sms_state"] == runreport.SMS_FOUND and summary["occurrences"] == 1
    assert "LRSMS T1E2S3T4 meet at the cafe at noon." in page
    assert html.escape(runreport.FOLDER_ROUTE) in page


def test_a_command_line_run_folder_says_the_step_status_was_not_recorded(tmp_path):
    record = runreport.folder_record(make_cli_run(tmp_path, [row()]))
    assert [s["key"] for s in record["steps"]] == ["sms"]
    assert record["steps"][0]["out"] == "04-sms"
    assert "exit status was not recorded" in record["steps"][0]["detail"]
    assert record["tool"] == "unbreakableforensics 0.6.0"


def test_a_folder_with_one_step_twice_is_refused_not_guessed(tmp_path):
    run = make_cli_run(tmp_path, [row()])
    copy = run / "04-sms-again"
    copy.mkdir()
    for name in ("sms_candidates.csv", "sms_candidates.json"):
        (copy / name).write_bytes((run / "04-sms" / name).read_bytes())
    with pytest.raises(ValueError, match="more than one folder"):
        runreport.build(run, run / "report-test")


def test_a_folder_with_no_record_and_no_step_files_is_still_refused(tmp_path):
    run = make_cli_run(tmp_path, None)
    with pytest.raises(ValueError, match="no gui-processing.json, gui-run.json or step output files"):
        runreport.build(run, run / "report-test")


def test_a_processing_record_still_wins_over_the_folder_contents(tmp_path):
    run = make_run(tmp_path, [row()])
    assert runreport.find_record(run)[0] == "gui-processing.json"


def test_a_damaged_processing_record_is_refused_not_replaced(tmp_path):
    run = make_run(tmp_path, [row()])
    (run / "gui-processing.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="could not be read"):
        runreport.build(run, run / "report-test")


def test_a_command_line_survey_folder_is_read(tmp_path):
    run = make_cli_run(tmp_path, [row()])
    (run / "03-survey").mkdir()
    (run / "03-survey" / "survey.json").write_text("{}", encoding="utf-8")
    keys = [s["key"] for s in runreport.folder_record(run)["steps"]]
    assert keys == ["sms", "survey"]


def test_command_line_steps_have_titles_and_say_their_status_was_not_recorded(tmp_path):
    run = make_cli_run(tmp_path, [row()])
    summary, page, _ = build(run)
    assert "SMS-DELIVER candidates" in page
    assert html.escape(runreport.FOLDER_STATUS) in page
    assert ": completed." not in page


def test_a_run_folder_that_cannot_be_listed_gives_the_friendly_error(tmp_path, monkeypatch):
    run = make_cli_run(tmp_path, [row()])
    real = type(run).iterdir

    def refuse(self):
        if self == run:
            raise PermissionError("denied")
        return real(self)

    monkeypatch.setattr(type(run), "iterdir", refuse)
    with pytest.raises(ValueError, match="could not be listed"):
        runreport.folder_record(run)
