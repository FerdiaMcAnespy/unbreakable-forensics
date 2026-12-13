"""The "read this first" record (unbreakableforensics/run_status.py)."""
from unbreakableforensics import run_status
from unbreakableforensics.kernel import releases

WHOLE = {"partial_reasons": [], "lemon_returncode": 0, "coverage": {"coverage": 1.0}}


def test_a_whole_capture_on_a_phone_checked_release_is_clear():
    status = run_status.build(WHOLE, {"process_list": {"complete": True},
                                      "release_support": releases.support("6.1.124")})
    assert status["clear"] is True and status["warnings"] == []
    assert run_status.markdown(status) == ["## Read this first", "", run_status.CLEAR, ""]


def test_no_record_beside_the_image_is_said():
    status = run_status.build(None, {"process_list": {"complete": True}})
    assert status["warnings"] == [run_status.NO_RECORD] and status["capture"]["record"] is False


def test_each_limit_becomes_one_sentence():
    record = dict(WHOLE, lemon_returncode=2)
    result = {"process_list": {"complete": False, "listed": 313, "reason": "a next pointer could not be read"},
              "release_support": releases.support("6.6.50"),
              "kernel_checks": {"module_checks": {"status": "unknown", "internal_error": {"type": "KeyError"}},
                                "hidden_processes": {"counts": {"in_skipped_runs": 995, "skipped_runs": 5}}}}
    warnings = run_status.build(record, result)["warnings"]
    assert warnings[0] == "The capture is partial: LEMON exited with code 2, so the image may be incomplete."
    assert "could not be read to its end" in warnings[1]
    assert "Linux 6.6.50 is accepted as experimental, synthetic only" in warnings[2]
    assert warnings[3].startswith("The kernel check module_checks stopped on an internal error")
    assert warnings[4].startswith("995 tasks in 5 runs of processes")
    assert run_status.markdown(run_status.build(record, result))[2].startswith("- The capture is partial")


def test_no_status_gives_no_report_lines():
    assert run_status.markdown(None) == []


def test_the_acquisition_record_is_used_only_when_it_names_this_image(tmp_path):
    import json
    from unbreakableforensics import cli
    (tmp_path / "acquisition.json").write_text(json.dumps({"image": {"sha256": "aa"}}), encoding="utf-8")
    assert cli._acquisition_record(tmp_path / "memory.lime", "aa") == {"image": {"sha256": "aa"}}
    assert cli._acquisition_record(tmp_path / "memory.lime", "bb") is None
    assert cli._acquisition_record(tmp_path / "missing" / "memory.lime", "aa") is None


def test_the_3_0_review_gaps_each_become_a_sentence():
    result = {"process_list": {"complete": True},
              "release_support": releases.support("5.15.119-android13-8", "x86_64"),
              "kernel_checks": {
                  "hook_tables": {"status": "none found in what was read", "layout_verified": False},
                  "exception_vectors": {"status": "unknown", "layout_verified": False},
                  "kernel_text": {"status": "none found", "reference_level": 2},
                  "hidden_processes": {"partial": True, "counts": {"in_skipped_runs": 0}}}}
    warnings = run_status.build(WHOLE, result, ["the last range runs past the end of the file"])["warnings"]
    text = " ".join(warnings)
    assert warnings[0] == "The image was read leniently: the last range runs past the end of the file."
    assert "checked on an arm64 phone" in text and "this capture is x86_64" in text
    assert "hook-table layouts were read against the Linux 6.1 source only" in text
    assert "exception-vector" not in text  # an unknown result is already unknown
    assert "level 2 reference" in text
    assert "The hidden process check is partial" in text


def test_a_phone_checked_release_on_its_own_architecture_adds_nothing():
    support = releases.support("6.1.124", "arm64")
    assert support["architecture_checked"] is True
    assert run_status.build(WHOLE, {"process_list": {"complete": True}, "release_support": support})["clear"]
    assert releases.support("6.6.50", "x86_64")["architecture_checked"] is False


def test_the_skipped_run_sentence_says_a_deliberate_unlink_looks_the_same():
    result = {"process_list": {"complete": True},
              "kernel_checks": {"hidden_processes": {"counts": {"in_skipped_runs": 3, "skipped_runs": 1}}}}
    assert "unlinked from the list on purpose would look the same" in run_status.build(WHOLE, result)["warnings"][0]
