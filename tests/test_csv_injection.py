"""Gap B9: every CSV export neutralises formula prefixes (OWASP CSV injection)."""

import csv

from unbreakableforensics.report import csv_safe
from unbreakableforensics.rules import write_hits_csv
from unbreakableforensics.score import RESULT_FIELDS, append_results_csv


def test_csv_safe_full_width_and_line_feed():
    for prefix in ("\uff1d", "\uff0b", "\uff0d", "\uff20"):
        assert csv_safe(prefix + "SUM(A1)").startswith("'")
    assert csv_safe("\n=1") == "\\x0a=1"  # control characters are escaped, so no live LF leads the cell
    assert csv_safe("07700900858") == "07700900858"


def _hit(value):
    return {"message": "M1", "kind": "sender", "value": value, "encoding": "ascii", "address": 0x1000,
            "page": 1, "offset_s": None, "full_number": "", "number_class": "", "same_page_as_token": False}


def test_rules_hits_csv_is_protected(tmp_path):
    path = tmp_path / "rules_hits.csv"
    write_hits_csv({"hits": [_hit('=HYPERLINK("x")'), _hit("+447700900123"), _hit("\uff1d1+1")]}, path)
    rows = list(csv.DictReader(open(path, encoding="utf-8", newline="")))
    assert [r["value"] for r in rows] == ["'=HYPERLINK(\"x\")", "'+447700900123", "'\uff1d1+1"]


def test_score_results_csv_is_protected(tmp_path):
    artefact = {"id": "=A1", "category": "@cat", "planted_encoding": "ascii", "found": True,
                "count_ascii": 1, "count_utf16le": 0, "found_token": None, "at_expected_address": None,
                "pattern": "-cmd", "pattern_found": None, "pattern_exact": None}
    result = {"trial": "+T1", "kind": "synthetic", "conditions": {}, "artefacts": [artefact]}
    path = tmp_path / "results.csv"
    append_results_csv(result, path, image_sha256="ab")
    row = next(csv.DictReader(open(path, encoding="utf-8", newline="")))
    assert set(row) == set(RESULT_FIELDS)
    assert (row["trial"], row["artefact_id"], row["category"], row["pattern"]) == ("'+T1", "'=A1", "'@cat", "'-cmd")
    assert row["found"] == "1" and row["count_ascii"] == "1"
