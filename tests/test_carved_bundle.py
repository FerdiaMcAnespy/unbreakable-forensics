"""Bundle format /12: the pictures carved from memory in the viewer bundle, on synthetic images only."""

from __future__ import annotations

import json
import sqlite3

from unbreakableforensics import bundle
from unbreakableforensics.carve import carve
from unbreakableforensics.lime import MemoryImage, write_lime

from test_report_pictures import png


def carved_run(tmp_path, pictures):
    """A run folder whose camera step's pictures folder holds carve.json and the carved files."""
    run = tmp_path / "run"
    folder = run / "09-camera" / "pictures"
    image = tmp_path / "pics.lime"
    body = b"".join(b"\x00" * 512 + p for p in pictures) + b"\x00" * 512
    write_lime(image, [(0x10000, body)])
    result = carve(MemoryImage(image), folder / "carved", keep_partial=False)
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "carve.json").write_text(json.dumps(result), encoding="utf-8")
    return run, result


def rows(path):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return db.execute("SELECT address, file_offset, kind, status, size, sha256, saved_as, file_check, source "
                          "FROM carved_pictures ORDER BY address").fetchall()
    finally:
        db.close()


def test_carved_pictures_are_in_the_bundle_with_their_saved_files(tmp_path):
    run, result = carved_run(tmp_path, [png(3, 2), png(4, 4)])
    bundle.build(run, run / "viewer-x")
    found = rows(run / "viewer-x" / "viewer.sqlite")
    items = [i for i in result["items"] if i["status"] == "complete"]
    assert len(found) == 2 == len(items)
    for row, item in zip(found, items):
        assert row[:6] == (item["address"], item["file_offset"], "png", "complete", item["size"], item["sha256"])
        assert row[6].startswith("../09-camera/pictures/carved/0x") and row[6].endswith("_png.png")
        assert (run / "viewer-x" / row[6]).is_file()
        assert row[7] == "SHA-256 matches carve.json"
        assert row[8] == "09-camera/pictures/carve.json"
    db = sqlite3.connect(run / "viewer-x" / "viewer.sqlite")
    assert db.execute("SELECT kind, rows FROM sources WHERE path LIKE '%carve.json'").fetchall() == [("carve", 2)]
    assert dict(db.execute("SELECT key, value FROM meta"))["format"] == "unbreakableforensics-viewer/12"
    db.close()


def test_a_changed_or_missing_saved_picture_is_said(tmp_path):
    run, result = carved_run(tmp_path, [png(3, 2), png(4, 4)])
    carved = run / "09-camera" / "pictures" / "carved"
    first, second = sorted(carved.iterdir())
    first.write_bytes(first.read_bytes() + b"x")
    second.unlink()
    bundle.build(run, tmp_path / "out")
    checks = [row[7] for row in rows(tmp_path / "out" / "viewer.sqlite")]
    assert checks == ["SHA-256 differs from carve.json", "file missing"]
    assert rows(tmp_path / "out" / "viewer.sqlite")[1][6] == ""


def test_truncated_pictures_and_header_only_detections_are_left_out(tmp_path):
    run = tmp_path / "run"
    folder = run / "pictures"
    folder.mkdir(parents=True)
    items = [{"kind": "png", "address": 4096, "status": "truncated", "size": 10, "sha256": "a", "path": None},
             {"kind": "sqlite", "address": 8192, "status": "detected", "size": None, "sha256": None, "path": None},
             {"kind": "jpeg", "address": 12288, "status": "structure complete", "size": 20, "sha256": "b",
              "path": None, "file_offset": 40}]
    (folder / "carve.json").write_text(json.dumps({"items": items}), encoding="utf-8")
    bundle.build(run, tmp_path / "out")
    assert rows(tmp_path / "out" / "viewer.sqlite") == [
        (12288, 40, "jpeg", "structure complete", 20, "b", "", "no file saved", "pictures/carve.json")]


def test_a_run_without_carving_has_an_empty_table(tmp_path):
    run = tmp_path / "run"
    run.mkdir()
    bundle.build(run, tmp_path / "out")
    assert rows(tmp_path / "out" / "viewer.sqlite") == []
