"""Picture recovery from 6.1: broken JPEG scan data, a file limit per kind, duplicates and file-cache rebuilds.

Synthetic images only; they check the logic, not what a phone holds.
"""

import random

from unbreakableforensics.carve import carve, parse_jpeg, rebuild_pictures
from unbreakableforensics.integrity import sha256_bytes
from unbreakableforensics.kernel import filepictures
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.synth import FIXTURE_JPEG, make_png

PAGE = 4096
SOS = FIXTURE_JPEG.find(b"\xff\xda")


def long_jpeg(scan_bytes):
    """FIXTURE_JPEG's headers with a long run of scan data and no end marker."""
    header_end = SOS + 2 + int.from_bytes(FIXTURE_JPEG[SOS + 2 : SOS + 4], "big")
    return FIXTURE_JPEG[:header_end] + b"\x11" * (scan_bytes - header_end)


def image_of(tmp_path, data, name="r.lime"):
    path = tmp_path / name
    write_lime(path, [(0, bytes(data))])
    return MemoryImage(path)


def test_a_bad_marker_inside_scan_data_is_broken_not_invalid():
    data = long_jpeg(2 * PAGE) + b"\x00" * 100 + b"\xff\x3b" + b"\x00" * 100
    state, end, reason = parse_jpeg(data)
    assert state == "broken"
    assert end == 2 * PAGE + 100
    assert "0x3b" in reason


def test_a_bad_marker_before_any_scan_data_stays_invalid():
    assert parse_jpeg(b"\xff\xd8\xff\xe0\x00\x04ab\xff\x3b")[0] == "invalid"


def test_a_head_whose_next_page_is_unrelated_is_kept_as_partial_to_the_page_boundary(tmp_path):
    data = bytearray(8 * PAGE)
    head = long_jpeg(2 * PAGE)
    data[PAGE : PAGE + len(head)] = head
    data[3 * PAGE + 50 : 3 * PAGE + 52] = b"\xff\x3b"  # another file's bytes in the next frame
    result = carve(image_of(tmp_path, data), tmp_path / "out", kinds=("jpeg",), detect=())
    item = [i for i in result["items"] if i["address"] == PAGE][0]
    assert item["status"] == "partial"
    assert item["size"] == 2 * PAGE
    assert item["sha256"] == sha256_bytes(head)
    assert item["path"].endswith(".jpg.partial")


def test_each_kind_has_its_own_file_limit_so_pngs_cannot_use_up_jpeg_s(tmp_path):
    data = bytearray(64 * 1024)
    for n, at in enumerate((0x1000, 0x3000, 0x5000)):
        png = make_png(4 + n, 4 + n, text=str(n))
        data[at : at + len(png)] = png
    data[0x8000 : 0x8000 + len(FIXTURE_JPEG)] = FIXTURE_JPEG
    result = carve(image_of(tmp_path, data), tmp_path / "out", max_files=2, detect=())
    saved = [i for i in result["items"] if i["path"]]
    assert [i["kind"] for i in saved].count("jpeg") == 1
    assert [i["kind"] for i in saved].count("png") == 2
    assert len([i for i in result["items"] if i["kind"] == "png"]) == 3  # still listed
    assert result["file_limit_reached"] is True
    assert result["files_not_saved"] == {"png": 1}
    unsaved = [i for i in result["items"] if i["kind"] == "png" and not i["path"]][0]
    assert unsaved["size"] == min(i["size"] for i in result["items"] if i["kind"] == "png")


def test_the_same_bytes_twice_are_saved_once(tmp_path):
    png = make_png(6, 6)
    data = bytearray(32 * 1024)
    data[0x1000 : 0x1000 + len(png)] = png
    data[0x4000 : 0x4000 + len(png)] = png
    result = carve(image_of(tmp_path, data), tmp_path / "out", detect=())
    first, second = result["items"]
    assert first["path"] and second["path"] is None
    assert second["reason"] == f"same bytes as {0x1000:#x}"
    assert len(list((tmp_path / "out").iterdir())) == 1


def scattered(tmp_path, original, frames):
    """An image whose frames hold the file's pages at the given frame numbers (index -> frame)."""
    data = bytearray(random.Random(9).randbytes(16 * PAGE))
    for index, frame in frames.items():
        piece = original[index * PAGE : (index + 1) * PAGE]
        data[frame * PAGE : frame * PAGE + len(piece)] = piece
    return image_of(tmp_path, data, "pages.lime")


def test_a_file_s_pages_are_put_back_in_page_order_from_the_kernel_s_index(tmp_path):
    original = long_jpeg(3 * PAGE - 300) + b"\xff\xd9"
    frames = {2: 5, 0: 11, 1: 3}
    image = scattered(tmp_path, original, frames)
    files = [{"path": "/data/media/0/Pictures/list.jpg", "inode": 77, "size": len(original),
              "pages": {index: frame * PAGE for index, frame in frames.items()}}]
    rows = rebuild_pictures(image, files, tmp_path / "out")
    assert rows[0]["status"] == "whole"
    assert rows[0]["pages_present"] == "3 of 3"
    assert rows[0]["sha256"] == sha256_bytes(original)
    assert rows[0]["page_map"] == f"0@{11 * PAGE:#x}; 1@{3 * PAGE:#x}; 2@{5 * PAGE:#x}"
    assert (tmp_path / "out" / "77_list.jpg").read_bytes() == original


def test_a_file_with_a_missing_page_is_partial_with_its_coverage_and_zeros_in_the_gap(tmp_path):
    original = long_jpeg(3 * PAGE)
    image = scattered(tmp_path, original, {0: 4, 2: 8})
    files = [{"path": "", "inode": 78, "size": len(original), "pages": {0: 4 * PAGE, 2: 8 * PAGE}}]
    rows = rebuild_pictures(image, files, tmp_path / "out")
    assert rows[0]["status"] == "partial"
    assert rows[0]["pages_present"] == "2 of 3"
    assert rows[0]["missing_pages"] == "1"
    saved = (tmp_path / "out" / "78_inode.partial").read_bytes()
    assert saved[PAGE : 2 * PAGE] == bytes(PAGE)
    assert saved[:PAGE] == original[:PAGE]
    assert rows[0]["first_page"] == "starts with a JPEG signature"


class FakeProfile:
    def offset(self, struct_name, field):
        assert (struct_name, field) == ("address_space", "host")
        return 0


class FakeCtx:
    p = FakeProfile()
    frame = PAGE

    def u64(self, address):
        return {0x5000: 0x9000, 0x6000: 0xA000}.get(address)


class FakePaths:
    def inode_summary(self, inode):
        return {0x9000: {"device": "dm-1", "inode": 77, "size": 9000, "path": "/data/media/0/DCIM/a.jpg"},
                0xA000: {"device": "dm-1", "inode": 78, "size": 4096, "path": "/system/lib64/libc.so"}}[inode]


class FakePageMap:
    first_pfn = 0
    mapping_of = {20: 0x5000, 21: 0x5000, 30: 0x6000, 22: 0x5000}


def test_only_picture_files_are_gathered_with_each_page_s_index_from_its_record():
    index = {20: (0x5000, 1), 21: (0x5000, 0), 22: (0x7000, 2), 30: (0x6000, 0)}
    files = filepictures.gather(FakePageMap(), FakeCtx(), FakePaths(), index.get)
    assert files == [{"path": "/data/media/0/DCIM/a.jpg", "inode": 77, "size": 9000,
                      "pages": {1: 20 * PAGE, 0: 21 * PAGE}, "mismatched": 1}]
