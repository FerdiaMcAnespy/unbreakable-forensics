"""The run report's carved pictures section, on synthetic images and run folders only."""

from __future__ import annotations

import json
import struct
import zlib

from unbreakableforensics.carve import carve
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.report_pictures import dimensions

from test_report_camera import add_camera, cam_row
from test_runreport import make_run, row


def png(width: int, height: int) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + b"\x80\x40\x20" * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def add_pictures(run, tmp_path, pictures, status="completed"):
    """Carve a synthetic image holding the given PNGs into the camera step's pictures folder."""
    record = json.loads((run / "gui-processing.json").read_text(encoding="utf-8"))
    folder = run / "09-camera" / "pictures"
    record["steps"].append({"key": "pictures", "title": "Pictures carved from memory", "kind": "command",
                            "status": status, "detail": "", "out": str(folder)})
    (run / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    image = tmp_path / "pics.lime"
    body = b"".join(b"\x00" * 512 + p for p in pictures) + b"\x00" * 512
    write_lime(image, [(0x10000, body)])
    result = carve(MemoryImage(image), folder / "carved", keep_partial=False)
    (folder / "carve.json").write_text(json.dumps(result), encoding="utf-8")
    return result


def test_dimensions_are_read_from_png_and_jpeg_headers():
    assert dimensions(png(3, 2), "png") == (3, 2)
    jpeg = b"\xff\xd8\xff\xe0\x00\x04ab\xff\xc0\x00\x0b\x08\x00\x07\x00\x05\x01\x01\x11\x00\xff\xd9"
    assert dimensions(jpeg, "jpeg") == (5, 7)
    assert dimensions(b"\xff\xd8\x00", "jpeg") is None and dimensions(b"short", "png") is None


def test_carved_pictures_are_thumbnails_in_the_one_full_report(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path, [row()])
    add_camera(run, [cam_row()])
    add_pictures(run, tmp_path, [png(3, 2), png(4, 4)])
    summary = runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert summary["pictures_state"] == "completed, candidates found" and summary["pictures_complete"] == 2
    assert full.count("alt='picture carved at") == 2
    assert "3 x 2 pixels" in full and "SHA-256 matches carve.json" in full
    assert "href='../09-camera/pictures/carved/0x0000000" in full and "09-camera/pictures/carve.json" in full
    assert not (run / "out" / "run-report-redacted.html").exists()
    assert summary["sources"]["carve.json"]


def test_a_changed_saved_picture_is_listed_and_not_shown(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path, [row()])
    add_camera(run, [cam_row()])
    result = add_pictures(run, tmp_path, [png(3, 2)])
    saved = run / "09-camera" / "pictures" / "carved" / result["items"][0]["path"].replace("\\", "/").split("/")[-1]
    saved.write_bytes(saved.read_bytes() + b"x")
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "alt='picture carved at" not in full and "SHA-256 differs from carve.json" in full


def test_no_pictures_step_means_no_section_and_a_failed_step_says_so(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path, [row()])
    summary = runreport.build(run, run / "out")
    assert "Pictures carved from memory" not in (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert summary["pictures_complete"] == 0
    other = make_run(tmp_path / "b", [row()])
    record = json.loads((other / "gui-processing.json").read_text(encoding="utf-8"))
    record["steps"].append({"key": "pictures", "status": "failed", "detail": "carve stopped", "out": str(other / "09-camera" / "pictures")})
    (other / "gui-processing.json").write_text(json.dumps(record), encoding="utf-8")
    runreport.build(other, other / "out")
    page = (other / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "Pictures carved from memory" in page and "carve stopped" in page


def test_pictures_are_largest_first_and_the_file_limit_is_said(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path, [row()])
    add_camera(run, [cam_row()])
    result = add_pictures(run, tmp_path, [png(2, 2), png(90, 90)])
    path = run / "09-camera" / "pictures" / "carve.json"
    result.update(file_limit_reached=True, max_files=2)
    result.pop("max_files_is_per_kind")  # a carve.json from before 6.1, with one limit for all kinds
    path.write_text(json.dumps(result), encoding="utf-8")
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert full.index("90 x 90 pixels") < full.index("2 x 2 pixels")
    assert "carve stopped saving at its limit of 2 files" in full


def test_a_per_kind_file_limit_is_said_with_the_number_not_saved(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path, [row()])
    add_camera(run, [cam_row()])
    result = add_pictures(run, tmp_path, [png(2, 2), png(90, 90)])
    path = run / "09-camera" / "pictures" / "carve.json"
    result.update(file_limit_reached=True, max_files=2, files_not_saved={"png": 7})
    path.write_text(json.dumps(result), encoding="utf-8")
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "carve saved at most 2 files of each kind" in full and "png 7" in full


def test_report_says_structure_complete_for_carved_pictures(tmp_path):
    from unbreakableforensics import runreport
    run = make_run(tmp_path, [row()])
    add_camera(run, [cam_row()])
    add_pictures(run, tmp_path, [png(3, 2)])
    runreport.build(run, run / "out")
    full = (run / "out" / "run-report.html").read_text(encoding="utf-8")
    assert "1 structure-complete pictures" in full
    assert "does not show the pages were contiguous" in full
