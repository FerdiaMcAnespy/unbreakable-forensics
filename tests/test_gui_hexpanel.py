"""The built-in hex panel: offset maths and formatting on a synthetic image. No window is opened."""

from __future__ import annotations

from unbreakableforensics.gui import hexpanel


def made_image(tmp_path, size=4096):
    path = tmp_path / "made.raw"
    path.write_bytes(bytes(i % 256 for i in range(size)))
    return path


def test_target_reads_offset_and_length_from_a_row():
    target = hexpanel.target_of({"file_offset": "1000", "length": "6", "address_hex": "0x40001000"})
    assert target == {"offset": 1000, "length": 6, "address_hex": "0x40001000", "range_index": ""}


def test_target_takes_a_hex_offset_and_an_sms_pdu_length():
    target = hexpanel.target_of({"file_offset": "0x20", "form": "binary", "pdu_hex": "00112233"})
    assert target["offset"] == 0x20 and target["length"] == 4
    hex_text = hexpanel.target_of({"file_offset": "0", "form": "hex-text", "pdu_hex": "00112233"})
    assert hex_text["length"] == 8


def test_target_without_a_length_highlights_one_byte():
    assert hexpanel.target_of({"file_offset": "7"})["length"] == 1


def test_target_is_none_without_a_usable_offset():
    assert hexpanel.target_of({"address_hex": "0x1"}) is None
    assert hexpanel.target_of({"file_offset": "x"}) is None
    assert hexpanel.target_of({"file_offset": "-4"}) is None


def test_window_is_row_aligned_and_puts_the_offset_near_the_middle():
    start, end = hexpanel.window_bounds(1000, 4, 4096)
    assert start % 16 == 0 and end - start == hexpanel.WINDOW
    assert start <= 1000 < end and 1000 - start >= 200


def test_window_is_clipped_at_both_ends_of_the_image():
    assert hexpanel.window_bounds(3, 1, 4096) == (0, hexpanel.WINDOW)
    start, end = hexpanel.window_bounds(4090, 1, 4096)
    assert end == 4096 and start <= 4090
    assert hexpanel.window_bounds(4096, 1, 4096) is None


def test_read_window_on_a_synthetic_image(tmp_path):
    path = made_image(tmp_path)
    start, data = hexpanel.read_window(path, 1000, 4)
    assert len(data) == hexpanel.WINDOW and data[1000 - start] == 1000 % 256
    assert path.read_bytes() == bytes(i % 256 for i in range(4096))  # never changed


def test_lines_match_the_viewer_row_layout():
    lines = hexpanel.format_lines(0x10, b"AB" + bytes(14) + b"\x7fz")
    assert lines[0] == ("000000000010  41 42 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |AB..............|")
    assert lines[1].startswith("000000000020  7f 7a ") and lines[1].endswith("|.z|")
    assert lines[1].index("|") == hexpanel.ASCII_COLUMN - 1


def test_spans_cover_the_match_in_hex_and_ascii_across_rows():
    spans = hexpanel.highlight_spans(0, 14, 4)
    assert spans == [
        (0, hexpanel.hex_column(14), hexpanel.hex_column(15) + 2),
        (0, hexpanel.ASCII_COLUMN + 14, hexpanel.ASCII_COLUMN + 16),
        (1, hexpanel.hex_column(0), hexpanel.hex_column(1) + 2),
        (1, hexpanel.ASCII_COLUMN, hexpanel.ASCII_COLUMN + 2),
    ]
    line = hexpanel.format_lines(0, bytes(range(32)))[0]
    assert line[hexpanel.hex_column(14):hexpanel.hex_column(15) + 2] == "0e 0f"


def test_spans_stop_at_the_end_of_the_window():
    assert hexpanel.highlight_spans(0, 30, 10, end=32) == [
        (1, hexpanel.hex_column(14), hexpanel.hex_column(15) + 2),
        (1, hexpanel.ASCII_COLUMN + 14, hexpanel.ASCII_COLUMN + 16),
    ]


def test_heading_gives_hex_and_decimal_and_where_to_look():
    lines = hexpanel.heading({"offset": 1000, "length": 4, "address_hex": "0x40001234", "range_index": "2"},
                             "made.raw", "wifi_candidates.csv")
    text = "\n".join(lines)
    assert "0x3e8 (1000)" in text and "4 bytes" in text and "made.raw" in text
    assert "physical address 0x40001234" in text and "physical page 0x40001000" in text
    assert "LiME range 2" in text and "wifi_candidates.csv" in text


def test_decoded_formats_have_no_file_offsets():
    assert not hexpanel.offsets_are_in_the_file("avml")
    assert hexpanel.offsets_are_in_the_file("lime") and hexpanel.offsets_are_in_the_file("raw")
