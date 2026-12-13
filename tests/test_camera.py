"""Camera and image candidates on synthetic images."""

import json

import pytest

from unbreakableforensics.camera import KINDS, LIMITATIONS, _valid_datetime, find_camera
from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime

BASE = 0x30000000

CAM_PATH = "/storage/emulated/0/DCIM/Camera/IMG_20261108_120101.jpg"
PXL_PATH = "/storage/emulated/0/DCIM/PXL_20261108_120101789.jpg"
SHOT_PATH = "/storage/emulated/0/Pictures/Screenshots/Screenshot_20261108-120101.png"
IMG_PATH = "/storage/emulated/0/Download/photo1699452384032.jpg"
EXIF = b"2026:11:08 12:01:01\x00"

KNOWN = [CAM_PATH, PXL_PATH, SHOT_PATH, IMG_PATH, EXIF]

# Paths and dates that must not be reported.
DECOYS = [
    "/storage/emulated/0/DCIM/Camera/IMG_20261108_120101.txt",   # not an image or video extension
    "/storage/emulated/0/DCIM/Camera/photo.jpg",                # no prefix and no date-like digits
    "/storage/emulated/0/Documents/notes.txt",                  # not under shared storage images
    b"2026:13:08 12:01:01\x00",                                # month 13
    b"2026:11:08 25:01:01\x00",                                 # hour 25
    b"1975:11:08 12:01:01\x00",                                # year outside 1980 to 2035
]


def fixture(tmp_path, pieces, size=0x40000, name="camera.lime"):
    import random

    rng = random.Random(17)
    data = bytearray(rng.randbytes(size))
    at = 0x1000
    for label, blob in pieces:
        data[at : at + len(blob)] = blob.encode("utf-8") if isinstance(blob, str) else blob
        data[at + len(blob)] = 0
        at += len(blob) + 0x800
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path)


def by_kind(found):
    out = {}
    for c in found:
        out.setdefault(c.kind, []).append(c)
    return out


def test_every_layout_is_found(tmp_path):
    image = fixture(tmp_path, [(f"p{i}", text) for i, text in enumerate(KNOWN)])
    kinds = by_kind(list(find_camera(image, ("text",))))
    assert sorted(c.value for c in kinds["camera-path"]) == sorted([CAM_PATH, PXL_PATH, SHOT_PATH])
    assert [c.value for c in kinds["image-path"]] == [IMG_PATH]
    assert [c.value for c in kinds["exif-datetime"]] == ["2026:11:08 12:01:01"]
    assert all(c.form == "text" for found in kinds.values() for c in found)


def test_a_camera_path_is_reported_once_not_twice(tmp_path):
    image = fixture(tmp_path, [("cam", CAM_PATH)])
    found = list(find_camera(image, ("text",)))
    assert [(c.kind, c.value) for c in found] == [("camera-path", CAM_PATH)]


def test_datetime_validation():
    assert _valid_datetime("2026:11:08 12:01:01") is True
    assert _valid_datetime("2026:02:30 12:01:01") is False
    assert _valid_datetime("2026:11:08 12:60:01") is False
    assert _valid_datetime("2026:11:08 12:01:60") is False


def test_decoys_are_rejected(tmp_path):
    image = fixture(tmp_path, [(f"d{i}", text) for i, text in enumerate(DECOYS)])
    assert list(find_camera(image, ("text",))) == []


def test_utf16le_layout_is_found(tmp_path):
    image = fixture(tmp_path, [("cam", CAM_PATH.encode("utf-16-le")), ("exif", EXIF.decode("ascii").encode("utf-16-le") + b"\x00")])
    found = list(find_camera(image, ("text-utf16le",)))
    assert sorted((c.kind, c.value) for c in found) == [
        ("camera-path", CAM_PATH),
        ("exif-datetime", "2026:11:08 12:01:01"),
    ]


def test_match_across_a_chunk_edge_is_reported_once(tmp_path):
    data = bytearray(2 * 1024 * 1024)
    edge = 1024 * 1024 - 40
    blob = CAM_PATH.encode("utf-8")
    data[edge : edge + len(blob)] = blob
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    found = list(find_camera(MemoryImage(path), ("text",), chunk_size=1024 * 1024, overlap=64 * 1024))
    assert [(c.address, c.kind) for c in found] == [(BASE + edge, "camera-path")]


def test_bad_forms_are_rejected():
    with pytest.raises(ValueError):
        list(find_camera(None, ("binary",)))


def test_cli_writes_outputs_and_keeps_the_image(tmp_path, capsys):
    image = fixture(tmp_path, [("a", CAM_PATH), ("d", DECOYS[0])])
    path = image.path
    assert main(["camera", path, "--out", str(tmp_path / "run"), "--quiet"]) == 0
    data = json.loads((tmp_path / "run" / "camera_candidates.json").read_text(encoding="utf-8"))
    assert data["candidates"] == 1 and data["by_kind"] == {"camera-path": 1}
    assert data["limitations"] == LIMITATIONS and set(KINDS) <= set(KINDS)
    assert data["integrity"]["unchanged"] is True
    rows = (tmp_path / "run" / "camera_candidates.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].split(",")[:5] == ["address_hex", "file_offset", "range_index", "form", "kind"]
    out = capsys.readouterr().out
    assert "camera candidates" in out and "Wrote" in out
    with pytest.raises(SystemExit):
        main(["camera", path, "--out", str(tmp_path / "run"), "--forms", "binary"])
