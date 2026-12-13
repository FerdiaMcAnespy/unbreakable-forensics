"""tools/measure_gsm7_noise.py searches as the scanner does and counts what it should."""

from __future__ import annotations

import importlib.util
import random
from pathlib import Path

from unbreakableforensics import gsm7
from unbreakableforensics.lime import Chunk, MemoryImage, write_lime

TOOL = Path(__file__).resolve().parents[1] / "tools" / "measure_gsm7_noise.py"


def load_tool():
    spec = importlib.util.spec_from_file_location("measure_gsm7_noise", TOOL)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def plant(data: bytearray, position: int, septets: list[int], bit_offset: int) -> None:
    """Write ``septets`` packed from ``bit_offset`` at ``position``, keeping the bits around them."""
    bits = 7 * len(septets)
    span = (bit_offset + bits + 7) // 8
    value = int.from_bytes(data[position : position + span], "little")
    mask = ((1 << bits) - 1) << bit_offset
    packed = sum(septet << (7 * index) for index, septet in enumerate(septets))
    value = (value & ~mask) | (packed << bit_offset)
    data[position : position + span] = value.to_bytes(span, "little")


def test_the_variants_are_the_scanners_for_a_keyword_it_accepts():
    tool = load_tool()
    assert tool.variants("Riverside") == gsm7.packed_variants("Riverside")


def test_short_keywords_are_measured_without_changing_min_septets():
    tool = load_tool()
    assert gsm7.MIN_SEPTETS == 8 and gsm7.packed_variants("cafe") == []
    assert [variant.bit_offset for variant in tool.variants("cafe")] == list(range(8))


def test_a_planted_keyword_is_counted_once_at_each_bit_offset():
    tool = load_tool()
    data = bytearray(random.Random(1).randbytes(4096))
    for bit_offset in range(8):
        plant(data, 256 * (bit_offset + 1), gsm7.encode("cafe"), bit_offset)
    whole = Chunk(None, 0, bytes(data), 0, len(data))
    for variant in tool.variants("cafe"):
        cores, verified = tool.count_matches(whole, variant)
        assert verified == 1 and cores >= verified


def test_rows_report_counts_and_the_chance_expectation():
    tool = load_tool()
    rows = tool.measure([tool.random_chunk(1 << 16, 2)], range(4, 6), 2, seed=3, random_bytes=1 << 16)
    assert [row["septets"] for row in rows] == [4, 5]
    for row in rows:
        assert len(row["keywords"]) == 2 and all(len(gsm7.encode(text)) == row["septets"] for text in row["keywords"])
        assert row["verified_matches"] <= row["core_matches"]
        assert row["expected_verified"] > 0
        assert row["expected_per_keyword_per_gib"] == 2**33 / 2 ** row["bits_fixed"]


def test_a_keyword_across_a_chunk_edge_in_an_image_is_counted_once(tmp_path):
    tool = load_tool()
    data = bytearray(16384)  # zeros, which no keyword of letters, digits and spaces matches
    plant(data, 4094, gsm7.encode("cafe"), 3)  # octets 4094 to 4097, across the chunk edge at 4096
    path = tmp_path / "edge.lime"
    write_lime(path, [(0x1000000, bytes(data))])
    variant = tool.variants("cafe")[3]
    per_chunk = [tool.count_matches(chunk, variant)[1] for chunk in MemoryImage(path).iter_chunks(4096, 64)]
    assert per_chunk == [1, 0, 0, 0]  # the second chunk sees it too, but does not own its start
    rows = tool.measure(MemoryImage(path).iter_chunks(4096, 64), [4], 1, seed=5)
    assert rows[0]["expected_verified"] is None


def test_the_command_line_reads_an_image_without_printing_its_path(tmp_path, capsys):
    tool = load_tool()
    path = tmp_path / "private-name.lime"
    write_lime(path, [(0x1000000, bytes(8192))])
    assert tool.main(["--image", str(path), "--keywords", "1", "--min-septets", "4", "--max-septets", "5"]) == 0
    out = capsys.readouterr().out
    assert "private-name" not in out and str(tmp_path) not in out
    assert "| 4 | 28 | 1 |" in out and "memory is not random" in out
    assert tool.main(["--image", str(tmp_path / "missing.lime")]) == 2
    assert str(tmp_path) not in capsys.readouterr().err
