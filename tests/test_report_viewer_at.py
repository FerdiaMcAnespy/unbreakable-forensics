"""Each finding in the run report states its image offset and a command that opens the viewer there.
Synthetic rows only."""

from __future__ import annotations

from unbreakableforensics import report_explain
from unbreakableforensics.report_extra import value_table

from test_runreport import build, make_run, row


def test_the_cell_gives_the_offset_in_hex_and_decimal_and_a_viewer_command():
    cell = report_explain.viewer_at({"file_offset": "1000", "length": "4"})
    assert "0x3e8" in cell and "(1000)" in cell
    assert "ufviewer viewer.sqlite memory.lime --at 0x3e8 --len 4" in cell
    assert "<a " not in cell  # a command to copy, not a link


def test_a_row_without_an_offset_says_so():
    assert "no image offset" in report_explain.viewer_at({"address_hex": "0x1"})


def test_the_value_table_lists_the_viewer_command_for_each_occurrence():
    rows = [{"address_hex": "0x40001000", "file_offset": "16", "range_index": "0", "form": "text",
             "value": "made-up", "length": "7"}]
    assert "--at 0x10 --len 7" in value_table(rows, "value")


def test_the_sms_occurrences_carry_the_viewer_command(tmp_path):
    _summary, page, _ = build(make_run(tmp_path, [row(address=0x80001000)]))
    assert "--at 0x1000 --len " in page and "(4096)" in page
