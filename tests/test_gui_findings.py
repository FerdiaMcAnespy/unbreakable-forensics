"""The Findings tab: one table for each other finder. Made-up rows only."""

from __future__ import annotations

from types import SimpleNamespace

from unbreakableforensics.gui import core, results


def made_plan(tmp_path, status=core.DONE, rows=1):
    out = tmp_path / "wifi"
    out.mkdir()
    lines = ["address_hex,file_offset,range_index,form,ssid"]
    lines += ["0x40000000,0,0,text,MadeUpNetwork\x07"] * rows
    (out / "wifi_candidates.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (out / "wifi_candidates.json").write_text('{"limitations": ["made-up limit"]}', encoding="utf-8")
    return SimpleNamespace(steps=[SimpleNamespace(key="wifi", status=status, out=out)])


def test_choices_list_only_finished_finders_with_a_table(tmp_path):
    assert results.finding_choices(made_plan(tmp_path)) == [("wifi", "Wi-Fi")]


def test_choices_leave_out_a_step_that_did_not_finish(tmp_path):
    assert results.finding_choices(made_plan(tmp_path, status=core.WAITING)) == []


def test_table_uses_the_file_columns_escapes_values_and_labels_candidates(tmp_path):
    table = results.finding_table(made_plan(tmp_path), "wifi")
    assert table["columns"] == ["address_hex", "form", "ssid", "Status"]
    assert table["rows"] == [["0x40000000", "text", "MadeUpNetwork\\x07", results.FINDING_STATUS]]
    assert table["total"] == 1 and table["limitations"] == ["made-up limit"]


def test_table_is_cut_to_the_first_rows(tmp_path):
    table = results.finding_table(made_plan(tmp_path, rows=results.TABLE_ROWS + 5), "wifi")
    assert len(table["rows"]) == results.TABLE_ROWS and table["total"] == results.TABLE_ROWS + 5


def test_table_for_an_unknown_type_is_none(tmp_path):
    assert results.finding_table(made_plan(tmp_path), "email") is None


def test_table_carries_each_row_place_in_the_image(tmp_path):
    table = results.finding_table(made_plan(tmp_path, rows=2), "wifi")
    assert table["targets"] == [{"offset": 0, "length": 1, "address_hex": "0x40000000", "range_index": "0"}] * 2
    assert table["source"] == "wifi_candidates.csv"
