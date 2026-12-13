import struct

import pytest

from unbreakableforensics.lime import (
    HEADER,
    HEADER_SIZE,
    LIME_MAGIC,
    LIME_MAGIC_BYTES,
    LimeFormatError,
    MemoryImage,
    detect_format,
    read_lime_headers,
    write_lime,
)


def header(start, end, magic=LIME_MAGIC, version=1, reserved=bytes(8)):
    return HEADER.pack(magic, version, start, end, reserved)


def test_header_layout_matches_lime_h():
    # lime.h: packed struct of two u32, two u64 and 8 reserved bytes = 32 bytes.
    assert HEADER_SIZE == 32
    assert LIME_MAGIC_BYTES == b"EMiL"
    raw = header(0x1000, 0x1FFF)
    assert raw[:4] == b"EMiL"
    assert struct.unpack_from("<I", raw, 4)[0] == 1
    assert struct.unpack_from("<Q", raw, 8)[0] == 0x1000
    assert struct.unpack_from("<Q", raw, 16)[0] == 0x1FFF


def test_round_trip_two_ranges(tmp_path):
    path = tmp_path / "two.lime"
    write_lime(path, [(0x1000, b"A" * 16), (0x8000, b"B" * 32)])
    image = MemoryImage(path)
    assert image.format == "lime"
    assert [(r.start, r.end, r.size) for r in image.ranges] == [(0x1000, 0x100F, 16), (0x8000, 0x801F, 32)]
    assert image.ranges[0].data_offset == 32
    assert image.ranges[1].header_offset == 32 + 16
    assert image.read(0x8000, 4) == b"BBBB"
    assert image.read(0x100E, 100) == b"AA"  # clipped at the range end
    assert image.offset_of(0x8001) == 32 + 16 + 32 + 1
    assert image.address_of_offset(32 + 16 + 32 + 1) == 0x8001
    assert image.address_of_offset(40 + 16) is None  # inside the second header
    assert image.find_range(0x2000) is None
    with pytest.raises(ValueError):
        image.read(0x2000, 1)
    assert image.total_bytes == 48
    assert not image.warnings


def test_detect_format_refuses_to_guess(tmp_path):
    raw = tmp_path / "dump.raw"
    raw.write_bytes(b"\x00" * 64)
    with pytest.raises(LimeFormatError, match="--format raw"):
        detect_format(raw)
    empty = tmp_path / "empty.lime"
    empty.write_bytes(b"")
    with pytest.raises(LimeFormatError, match="empty"):
        MemoryImage(empty)


def test_truncated_data_strict_and_lenient(tmp_path):
    path = tmp_path / "cut.lime"
    path.write_bytes(header(0x1000, 0x1FFF) + b"x" * 0x100)
    with pytest.raises(LimeFormatError, match="truncated"):
        MemoryImage(path)
    image = MemoryImage(path, strict=False)
    assert image.ranges[0].end == 0x10FF
    assert any("truncated" in w for w in image.warnings)


def test_truncated_header_after_range(tmp_path):
    path = tmp_path / "cut_header.lime"
    path.write_bytes(header(0, 15) + b"y" * 16 + b"EMiL\x01")
    with pytest.raises(LimeFormatError, match="truncated header"):
        read_lime_headers(path)
    ranges, warnings = read_lime_headers(path, strict=False)
    assert len(ranges) == 1 and "ignored" in warnings[0]


def test_bad_magic_after_first_range(tmp_path):
    path = tmp_path / "bad.lime"
    path.write_bytes(header(0, 15) + b"z" * 16 + header(0x100, 0x10F, magic=0xDEADBEEF) + b"q" * 16)
    with pytest.raises(LimeFormatError, match="bad LiME magic"):
        MemoryImage(path)
    image = MemoryImage(path, strict=False)
    assert len(image.ranges) == 1
    assert "parsing stopped" in image.warnings[0]


def test_version_reserved_and_order_warnings(tmp_path):
    path = tmp_path / "odd.lime"
    path.write_bytes(header(0x100, 0x10F, version=2) + b"a" * 16 + header(0x80, 0x8F, reserved=b"\x01" * 8) + b"b" * 16)
    image = MemoryImage(path)
    text = " ".join(image.warnings)
    assert "version 2" in text and "reserved" in text and "not after" in text
    assert image.find_range(0x85).index == 1  # lookup works on unsorted ranges


def test_overlapping_ranges_are_refused_as_the_elf_reader_does(tmp_path):
    path = tmp_path / "overlap.lime"
    path.write_bytes(header(0x100, 0x10F) + b"a" * 16 + header(0x108, 0x117) + b"b" * 16)
    with pytest.raises(LimeFormatError, match="two LiME ranges overlap at 0x108"):
        MemoryImage(path)
    with pytest.raises(LimeFormatError, match="overlap"):
        MemoryImage(path, strict=False)  # --lenient does not take an address with two answers


def test_end_before_start_is_an_error(tmp_path):
    path = tmp_path / "backwards.lime"
    path.write_bytes(header(0x200, 0x100) + b"a" * 16)
    with pytest.raises(LimeFormatError, match="before start"):
        MemoryImage(path)


def test_padded_and_raw_layouts(tmp_path):
    padded = tmp_path / "p.padded"
    padded.write_bytes(bytes(0x100) + b"HELLO")
    image = MemoryImage(padded, fmt="padded")
    assert image.address_kind == "physical"
    assert image.read(0x100, 5) == b"HELLO"
    raw = tmp_path / "r.raw"
    raw.write_bytes(b"0123456789")
    image = MemoryImage(raw, fmt="raw", base=0x4000)
    assert image.ranges[0].start == 0x4000
    assert image.read(0x4003, 2) == b"34"
    assert image.address_kind == "file offset + base"
    with pytest.raises(ValueError):
        MemoryImage(padded, fmt="padded", base=1)
    with pytest.raises(ValueError):
        MemoryImage(padded, fmt="nonsense")


def test_base_is_rejected_for_lime(tmp_path):
    path = tmp_path / "a.lime"
    write_lime(path, [(0, b"a" * 16)])
    with pytest.raises(ValueError, match="raw"):
        MemoryImage(path, base=0x10)


def test_chunks_own_every_byte_exactly_once(tmp_path):
    path = tmp_path / "c.lime"
    first = bytes(range(256)) * 2
    second = bytes(reversed(range(256)))
    write_lime(path, [(0x10000, first), (0x90000, second)])
    image = MemoryImage(path)
    for chunk_size, overlap in [(7, 3), (16, 0), (64, 8), (1 << 20, 64)]:
        seen = []
        for chunk in image.iter_chunks(chunk_size, overlap):
            owned = chunk.data[chunk.own_start : chunk.own_end]
            start = chunk.address + chunk.own_start
            seen.append((start, owned))
            assert chunk.own_start <= overlap, (chunk_size, overlap)
            assert len(chunk.data) - chunk.own_end <= overlap, (chunk_size, overlap)
        rebuilt = {}
        for start, data in seen:
            for i, b in enumerate(data):
                assert start + i not in rebuilt, (chunk_size, overlap)
                rebuilt[start + i] = b
        assert bytes(rebuilt[0x10000 + i] for i in range(len(first))) == first, (chunk_size, overlap)
        assert bytes(rebuilt[0x90000 + i] for i in range(len(second))) == second, (chunk_size, overlap)


def test_chunk_arguments_are_checked(tmp_path):
    path = tmp_path / "c.lime"
    write_lime(path, [(0, b"a" * 16)])
    image = MemoryImage(path)
    with pytest.raises(ValueError):
        list(image.iter_chunks(0))
    with pytest.raises(ValueError):
        list(image.iter_chunks(8, -1))


def test_describe_is_json_ready(tmp_path):
    import json

    path = tmp_path / "d.lime"
    write_lime(path, [(0x1000, b"a" * 16)])
    described = MemoryImage(path).describe()
    assert json.loads(json.dumps(described))["ranges"][0]["start"] == 0x1000
