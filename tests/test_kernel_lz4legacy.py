"""The LZ4 legacy frame decoder (hand-built inputs; no real kernel files)."""

from __future__ import annotations

import struct

import pytest

from unbreakableforensics.kernel import lz4legacy

import clean_kernel_fixture as fx

MAGIC = struct.pack("<I", 0x184C2102)


def frame(*blocks: bytes) -> bytes:
    return MAGIC + b"".join(struct.pack("<I", len(b)) + b for b in blocks)


def test_a_stream_of_literal_only_blocks_decodes():
    data = bytes(range(256)) * (32 * 1024) + b"tail of the image"   # one full 8 MiB block and a short one
    assert len(data) == (8 << 20) + 17
    assert lz4legacy.decompress(fx.lz4_legacy(data)) == data


def test_a_block_with_an_overlapping_match_decodes():
    assert lz4legacy.decompress(frame(fx.MATCH_BLOCK)) == fx.MATCH_BLOCK_DECODED


def test_a_match_length_with_extension_bytes_decodes():
    # token 0x1F: 1 literal "z", match length 15 + 4 + 6 = 25 at offset 1; then 5 literals
    block = bytes([0x1F]) + b"z" + bytes([0x01, 0x00, 6]) + bytes([0x50]) + b"12345"
    assert lz4legacy.decompress(frame(block)) == b"z" * 26 + b"12345"


def test_a_match_offset_of_zero_is_rejected():
    block = bytes([0x44]) + b"abcd" + bytes([0x00, 0x00]) + bytes([0x50]) + b"xyzzy"
    with pytest.raises(lz4legacy.Lz4Error, match="offset 0"):
        lz4legacy.decompress(frame(block))


def test_a_match_offset_before_the_start_of_the_output_is_rejected():
    block = bytes([0x44]) + b"abcd" + bytes([0x05, 0x00]) + bytes([0x50]) + b"xyzzy"
    with pytest.raises(lz4legacy.Lz4Error, match="before the start"):
        lz4legacy.decompress(frame(block))


def test_a_truncated_block_is_rejected():
    whole = frame(fx.MATCH_BLOCK)
    with pytest.raises(lz4legacy.Lz4Error, match="past the end"):
        lz4legacy.decompress(whole[:-3])


def test_a_truncated_offset_field_is_rejected():
    block = bytes([0x44]) + b"abcd" + bytes([0x04])   # one byte of the two-byte offset
    with pytest.raises(lz4legacy.Lz4Error, match="offset"):
        lz4legacy.decompress(frame(block))


def test_a_partial_block_size_field_is_rejected():
    with pytest.raises(lz4legacy.Lz4Error, match="block size"):
        lz4legacy.decompress(frame(fx.MATCH_BLOCK) + b"\x01\x00")


def test_a_wrong_magic_number_is_rejected():
    with pytest.raises(lz4legacy.Lz4Error, match="magic"):
        lz4legacy.decompress(struct.pack("<I", 0x184D2204) + bytes(16))


def test_an_over_long_literal_length_is_rejected():
    # token 0xF0 then 255, 255, 10: 535 literals, but only 3 bytes follow
    block = bytes([0xF0, 255, 255, 10]) + b"abc"
    with pytest.raises(lz4legacy.Lz4Error, match="literal length 535"):
        lz4legacy.decompress(frame(block))


def test_a_length_run_that_never_ends_is_rejected():
    block = bytes([0xF0]) + bytes([255]) * 40
    with pytest.raises(lz4legacy.Lz4Error, match="length"):
        lz4legacy.decompress(frame(block))


def test_a_block_that_decodes_to_more_than_8_mib_is_rejected():
    # 1 literal, then one match at offset 1 of 15 + 4 + (8 MiB - 19) = 8 MiB bytes, then 5 literals
    extra = (8 << 20) - 19
    ext = bytes([255]) * (extra // 255) + bytes([extra % 255])
    block = bytes([0x1F]) + b"a" + bytes([0x01, 0x00]) + ext + bytes([0x50]) + b"12345"
    with pytest.raises(lz4legacy.Lz4Error, match="8 MiB"):
        lz4legacy.decompress(frame(block))


def test_output_above_the_limit_is_rejected():
    with pytest.raises(lz4legacy.Lz4Error, match="limit"):
        lz4legacy.decompress(fx.lz4_legacy(bytes(5000)), limit=4096)


def test_a_short_block_that_is_not_the_last_is_rejected():
    with pytest.raises(lz4legacy.Lz4Error, match="not the last"):
        lz4legacy.decompress(frame(fx.MATCH_BLOCK, fx.MATCH_BLOCK))


def test_a_legacy_magic_after_a_frame_starts_a_concatenated_frame_that_must_be_well_formed():
    # lz4_Frame_format.md (v1.10.0, lines 391 to 393): another frame magic number ends the legacy
    # frame, which makes concatenated legacy frames possible; the next frame is read, not skipped
    with pytest.raises(lz4legacy.Lz4Error, match="block size 0"):
        lz4legacy.decompress(frame(fx.MATCH_BLOCK) + MAGIC + bytes(8))


def test_concatenated_legacy_frames_decode_to_their_concatenation():
    first = fx.lz4_legacy(b"first frame " * 10)
    second = fx.lz4_legacy(b"second frame " * 10)
    assert lz4legacy.decompress(first + second) == b"first frame " * 10 + b"second frame " * 10


def test_each_concatenated_frame_may_end_with_a_short_block():
    assert lz4legacy.decompress(frame(fx.MATCH_BLOCK) + frame(fx.MATCH_BLOCK)) == fx.MATCH_BLOCK_DECODED * 2


def test_a_modern_lz4_frame_after_the_legacy_frame_is_refused_by_name():
    data = frame(fx.MATCH_BLOCK) + struct.pack("<I", 0x184D2204) + bytes(16)
    with pytest.raises(lz4legacy.Lz4Error, match="LZ4 frame of another kind"):
        lz4legacy.decompress(data)


def test_a_device_tree_appended_after_the_frame_is_refused_with_its_own_message():
    dtb = bytes.fromhex("d00dfeed") + struct.pack(">I", 64) + bytes(56)
    with pytest.raises(lz4legacy.Lz4Error, match="after the end of the LZ4 legacy frame.*device tree"):
        lz4legacy.decompress(frame(fx.MATCH_BLOCK) + dtb)


def test_other_trailing_data_after_the_frame_is_refused_as_not_lz4():
    with pytest.raises(lz4legacy.Lz4Error, match="after the end of the LZ4 legacy frame"):
        lz4legacy.decompress(frame(fx.MATCH_BLOCK) + b"\xff\xff\xff\xff trailing bytes")


def test_a_block_that_ends_on_a_match_is_rejected():
    # the block format requires the last sequence to hold literals only
    block = bytes([0x40]) + b"abcd" + bytes([0x04, 0x00])
    with pytest.raises(lz4legacy.Lz4Error, match="token was expected"):
        lz4legacy.decode_block(block)


def test_a_match_offset_of_65535_decodes():
    block = (bytes([0xF0]) + bytes([255]) * 256 + bytes([65535 - 15 - 255 * 256]) + bytes(range(256)) * 255
             + bytes(range(255)) + bytes([0xFF, 0xFF]) + bytes([0x50]) + b"12345")
    literals = bytes(range(256)) * 255 + bytes(range(255))
    assert len(literals) == 65535
    assert lz4legacy.decode_block(block) == literals + literals[:4] + b"12345"


def test_a_match_offset_equal_to_the_output_length_decodes():
    block = bytes([0x10]) + b"a" + bytes([0x01, 0x00]) + bytes([0x50]) + b"12345"
    assert lz4legacy.decode_block(block) == b"aaaaa12345"


def test_a_compressed_multi_block_frame_with_matches_across_the_8_mib_boundary_decodes():
    period = bytes((i * 37 + 11) % 251 for i in range(4093))   # a period that does not divide 8 MiB
    data = (period * ((8 << 20) // len(period) + 40))[:(8 << 20) + 100_000]
    compressed = fx.lz4_legacy_compressed(data)
    assert len(compressed) < len(data) // 100    # matches, not literals, carry the data
    assert lz4legacy.decompress(compressed) == data


def test_a_block_whose_match_reaches_into_the_previous_block_is_rejected():
    full = fx.lz4_literal_block(bytes(8 << 20))
    second = bytes([0x00]) + bytes([0x01, 0x00]) + bytes([0x50]) + b"12345"   # no literals, offset 1
    with pytest.raises(lz4legacy.Lz4Error, match="before the start"):
        lz4legacy.decompress(frame(full, second))
