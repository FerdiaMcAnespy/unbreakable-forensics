"""Raw and padded copies of synthetic LiME images."""

import csv
import hashlib
import json
import random

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.export import export, plan
from unbreakableforensics.lime import MemoryImage, write_lime

RANGES = [(0x1000, 0x3000), (0x10000, 0x2000), (0x40000, 0x1800)]


def fixture(tmp_path):
    rng = random.Random(11)
    parts = [(start, rng.randbytes(size)) for start, size in RANGES]
    path = tmp_path / "three.lime"
    write_lime(path, parts)
    return path, parts


def test_raw_copy_is_the_ranges_back_to_back(tmp_path):
    path, parts = fixture(tmp_path)
    done = export(MemoryImage(path), tmp_path / "out", "raw")
    data = (tmp_path / "out" / "memory.raw").read_bytes()
    assert data == b"".join(blob for _, blob in parts)
    assert done["sha256"] == hashlib.sha256(data).hexdigest() and done["bytes"] == len(data)
    rows = list(csv.DictReader(open(tmp_path / "out" / "ranges.csv", encoding="utf-8")))
    assert [int(r["output_offset"]) for r in rows] == [0, 0x3000, 0x5000]
    for row, (start, blob) in zip(rows, parts):
        assert int(row["start"], 16) == start and int(row["size"]) == len(blob)
        at = int(row["output_offset"])
        assert data[at : at + len(blob)] == blob
        assert row["lime_header_offset"] == str(int(row["lime_data_offset"]) - 32)


def test_padded_copy_puts_each_byte_at_its_physical_address(tmp_path):
    path, parts = fixture(tmp_path)
    export(MemoryImage(path), tmp_path / "out", "padded")
    data = (tmp_path / "out" / "memory.padded").read_bytes()
    assert len(data) == 0x40000 + 0x1800
    covered = bytearray(len(data))
    for start, blob in parts:
        assert data[start : start + len(blob)] == blob
        covered[start : start + len(blob)] = b"\x01" * len(blob)
    assert all(b == 0 for b, c in zip(data, covered) if c == 0)


def test_plan_rejects_unknown_layouts_and_existing_copies(tmp_path):
    path, _ = fixture(tmp_path)
    with pytest.raises(ValueError):
        plan(MemoryImage(path), "zip")
    export(MemoryImage(path), tmp_path / "out", "raw")
    with pytest.raises(ValueError):
        export(MemoryImage(path), tmp_path / "out", "raw")


def test_cli_export_keeps_the_image_and_logs_hashes(tmp_path, capsys):
    path, parts = fixture(tmp_path)
    before = hashlib.sha256(path.read_bytes()).hexdigest()
    assert main(["export", str(path), "--out", str(tmp_path / "run"), "--quiet"]) == 0
    assert hashlib.sha256(path.read_bytes()).hexdigest() == before
    result = json.loads((tmp_path / "run" / "export.json").read_text(encoding="utf-8"))
    assert result["integrity"]["unchanged"] is True and result["output"]["ranges"] == 3
    assert result["output"]["sha256"] == hashlib.sha256((tmp_path / "run" / "memory.raw").read_bytes()).hexdigest()
    assert "SHA-256 of the copy" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        main(["export", str(path), "--out", str(tmp_path / "run2"), "--layout", "zip"])
