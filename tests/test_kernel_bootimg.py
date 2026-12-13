"""Boot image, compression and arm64 Image header detection (synthetic files only)."""

from __future__ import annotations

import gzip
import struct

import pytest

from unbreakableforensics.kernel import bootimg

import clean_kernel_fixture as fx


def image() -> bytes:
    return bytes(fx.layout())


def test_a_version_4_boot_image_gives_the_kernel_payload():
    payload = b"payload bytes"
    header = bootimg.parse_boot_header(fx.boot_image(payload, version=4))
    assert header.version == 4 and header.kernel_size == len(payload)
    assert bootimg.boot_kernel(fx.boot_image(payload, version=4)) == payload


def test_a_version_3_boot_image_gives_the_kernel_payload():
    payload = b"other payload"
    assert bootimg.boot_kernel(fx.boot_image(payload, version=3)) == payload


def test_a_version_2_boot_image_is_refused_with_the_reason():
    with pytest.raises(bootimg.BootImageError, match="header version 2"):
        bootimg.boot_kernel(fx.boot_image(b"x", version=2))


def test_a_kernel_size_past_the_end_of_the_file_is_refused():
    with pytest.raises(bootimg.BootImageError, match="kernel_size"):
        bootimg.boot_kernel(fx.boot_image(b"x" * 10, version=4, kernel_size=10_000))


def test_the_arm64_image_header_is_read():
    header = bootimg.parse_image_header(image())
    assert header.image_size == fx.IMAGE_SIZE and header.text_offset == 0
    assert header.page_size == "4K" and header.physical_placement_anywhere


def test_an_image_header_with_the_big_endian_flag_is_refused():
    with pytest.raises(bootimg.BootImageError, match="big-endian"):
        bootimg.parse_image_header(bytes(fx.layout(flags=0b1011)))


def test_a_boot_image_holding_lz4_is_unwrapped_to_the_image():
    data, steps = bootimg.unwrap(fx.boot_image(fx.lz4_legacy(image())))
    assert data == image()
    assert steps == ["boot image header version 4", "LZ4 legacy frame", "arm64 Image"]


def test_a_boot_image_holding_a_raw_image_is_unwrapped():
    data, steps = bootimg.unwrap(fx.boot_image(image(), version=3))
    assert data == image()
    assert steps == ["boot image header version 3", "arm64 Image"]


def test_a_gzip_image_is_unwrapped():
    data, steps = bootimg.unwrap(gzip.compress(image()))
    assert data == image() and steps == ["gzip", "arm64 Image"]


def test_a_gzip_stream_larger_than_the_limit_is_refused():
    with pytest.raises(bootimg.BootImageError, match="limit"):
        bootimg.unwrap(gzip.compress(bytes(10_000)), limit=4096)


def test_a_raw_image_is_recognised():
    data, steps = bootimg.unwrap(image())
    assert data == image() and steps == ["arm64 Image"]


def test_an_unknown_file_is_refused():
    with pytest.raises(bootimg.BootImageError, match="not recognised"):
        bootimg.unwrap(b"PK\x03\x04" + bytes(100))


def test_an_elf_file_is_named_as_elf_by_detection():
    assert bootimg.detect(b"\x7fELF" + bytes(60)) == "elf"


def test_a_boot_image_inside_a_boot_image_is_refused():
    inner = fx.boot_image(image())
    with pytest.raises(bootimg.BootImageError, match="boot image"):
        bootimg.unwrap(fx.boot_image(inner))


def test_a_boot_image_whose_lz4_payload_is_damaged_is_refused():
    payload = bytearray(fx.lz4_legacy(image()))
    struct.pack_into("<I", payload, 4, len(payload) + 100)   # block size beyond the payload
    with pytest.raises(bootimg.BootImageError, match="LZ4"):
        bootimg.unwrap(fx.boot_image(bytes(payload)))


def test_a_raw_image_larger_than_the_limit_is_refused():
    with pytest.raises(bootimg.BootImageError, match="limit"):
        bootimg.unwrap(image() + bytes(10_000), limit=8192)


def test_a_boot_image_kernel_larger_than_the_limit_is_refused():
    with pytest.raises(bootimg.BootImageError, match="kernel_size .* limit"):
        bootimg.unwrap(fx.boot_image(image() + bytes(10_000)), limit=8192)


def test_an_image_size_above_the_limit_is_refused():
    with pytest.raises(bootimg.BootImageError, match="image_size .* limit"):
        bootimg.unwrap(bytes(fx.layout(image_size=1 << 40)))


def test_a_version_3_header_size_other_than_1580_is_refused():
    with pytest.raises(bootimg.BootImageError, match="header_size 1584"):
        bootimg.boot_kernel(fx.boot_image(b"x", version=3, header_size=1584))


def test_a_version_4_header_size_other_than_1584_is_refused():
    with pytest.raises(bootimg.BootImageError, match="header_size 4096"):
        bootimg.boot_kernel(fx.boot_image(b"x", version=4, header_size=4096))


def test_a_truncated_gzip_stream_is_refused():
    data = gzip.compress(image())
    with pytest.raises(bootimg.BootImageError, match="gzip"):
        bootimg.unwrap(data[:len(data) // 2])


def test_a_gzip_stream_with_trailing_data_is_refused():
    with pytest.raises(bootimg.BootImageError, match="gzip"):
        bootimg.unwrap(gzip.compress(image()) + bytes.fromhex("d00dfeed") + bytes(60))
