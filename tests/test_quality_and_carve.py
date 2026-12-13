import random
import struct
import zlib

import pytest

from unbreakableforensics.carve import carve, parse_jpeg, parse_png
from unbreakableforensics.integrity import sha256_bytes
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.quality import assess, page_stats, sample_pages
from unbreakableforensics.synth import FIXTURE_JPEG, make_png


def test_page_stats_flags():
    assert "all-zero" in page_stats(bytes(4096)).flags
    ff = page_stats(b"\xff" * 4096)
    assert {"mostly-ff", "high-set-bits"} <= set(ff.flags)
    noise = page_stats(random.Random(5).randbytes(4096))
    assert "high-entropy" in noise.flags
    assert "high-set-bits" not in noise.flags and "mostly-ff" not in noise.flags


def test_sampling_is_deterministic_and_covers_range_edges(fixture_image):
    image = MemoryImage(fixture_image[0])
    first = sample_pages(image, samples=16, seed=3)
    assert first == sample_pages(image, samples=16, seed=3)
    addresses = {address for _, address in first}
    for item in image.ranges:
        assert item.start in addresses
        assert item.start + (item.size // 4096 - 1) * 4096 in addresses


def test_quality_clean_versus_decayed(fixture_image, decayed_image):
    clean = assess(MemoryImage(fixture_image[0]))
    assert clean["bitrot_pages"] == 0
    decayed = assess(MemoryImage(decayed_image[0]))
    flagged = {page["range_index"] for page in decayed["flagged_pages"]}
    assert flagged == {2}
    assert "Bit-rot" in decayed["verdict"]
    full = assess(MemoryImage(decayed_image[0]), full=True)
    assert full["mode"] == "full" and full["pages_examined"] == MemoryImage(decayed_image[0]).total_bytes // 4096


def test_parse_png_states():
    png = make_png(8, 8, text="t")
    assert parse_png(png) == ("ok", len(png), "")
    assert parse_png(png + b"trailing")[1] == len(png)
    assert parse_png(png[:-5])[0] == "short"
    broken = bytearray(png)
    broken[40] ^= 0xFF  # inside a chunk, so its CRC no longer matches
    assert parse_png(bytes(broken))[0] == "invalid"
    assert parse_png(b"\x89PNG\r\n\x1a\n" + struct.pack(">I", 0) + b"IEND" + struct.pack(">I", zlib.crc32(b"IEND")))[0] == "invalid"


def test_parse_jpeg_states():
    assert parse_jpeg(FIXTURE_JPEG) == ("ok", len(FIXTURE_JPEG), "")
    assert parse_jpeg(FIXTURE_JPEG[:-2])[0] == "short"
    assert parse_jpeg(b"\xff\xd8\xff\xd9")[0] == "invalid"  # EOI before any image data
    assert parse_jpeg(b"\xff\xd8\xff\xe0\x00\x01")[0] == "invalid"  # bad segment length
    assert parse_jpeg(b"\xff\xd8\xffjunk")[0] == "invalid"
    assert parse_jpeg(b"\xff\xd8\xff\x02\x00\x04ab")[0] == "invalid"  # 0x02-0xBF are reserved markers
    assert parse_jpeg(b"\xff\xd8\xff\xd8\x00\x04ab")[0] == "invalid"  # a second SOI


def test_carving_the_fixture(fixture_image, tmp_path):
    path, manifest = fixture_image
    result = carve(MemoryImage(path), tmp_path / "out")
    by_address = {item["address"]: item for item in result["items"]}
    for planted in manifest["images"]:
        got = by_address[planted["address"]]
        if planted["expected"] == "complete":
            assert got["status"] == ("complete" if got["kind"] == "png" else "structure complete")
            assert got["sha256"] == planted["sha256"]
            with open(got["path"], "rb") as handle:
                assert sha256_bytes(handle.read()) == planted["sha256"]
        else:
            assert got["status"] == "truncated"
            assert "end of memory range 0" in got["reason"]
            assert got["path"].endswith(".partial")


def test_carve_options(tmp_path):
    png = make_png(4, 4)
    data = bytearray(64 * 1024)
    data[100 : 100 + len(png)] = png
    data[5000 : 5000 + len(png) // 2] = png[: len(png) // 2]
    data[9000:9016] = b"SQLite format 3\x00"
    data[12000:12003] = b"\xff\xd8\xff"  # a false JPEG start
    other = make_png(5, 5)
    data[20000 : 20000 + len(other)] = other  # a second, different picture, so a limit of one leaves one unsaved
    path = tmp_path / "c.lime"
    write_lime(path, [(0, bytes(data))])
    image = MemoryImage(path)
    result = carve(image, tmp_path / "out", keep_partial=False)
    statuses = sorted((i["kind"], i["status"]) for i in result["items"])
    assert ("png", "complete") in statuses
    assert ("sqlite", "detected") in statuses
    assert result["counts"]["jpeg"]["invalid"] == 1
    assert not list((tmp_path / "out").glob("*.partial"))
    limited = carve(image, tmp_path / "limited", max_files=1)
    assert limited["file_limit_reached"] is True
    assert limited["files_not_saved"] == {"png": 1}
    with pytest.raises(ValueError):
        carve(image, None, kinds=("gif",))


def test_a_walked_jpeg_is_called_structure_complete_and_a_png_stays_complete(tmp_path):
    png = make_png(8, 8)
    data = bytearray(b"\x00" * 16384)
    data[100 : 100 + len(png)] = png
    data[4096 : 4096 + len(FIXTURE_JPEG)] = FIXTURE_JPEG
    path = tmp_path / "s.lime"
    write_lime(path, [(0, bytes(data))])
    result = carve(MemoryImage(path), tmp_path / "out")
    by_kind = {i["kind"]: i["status"] for i in result["items"]}
    assert by_kind["jpeg"] == "structure complete"
    assert by_kind["png"] == "complete"
    saved = [p.name for p in (tmp_path / "out").iterdir()]
    assert not any(name.endswith(".partial") for name in saved) and len(saved) == 2
