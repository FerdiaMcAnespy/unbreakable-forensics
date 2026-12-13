"""Opening the Rust viewer from the window. Synthetic run folders only."""

import os
import sys
from pathlib import Path

from unbreakableforensics.gui import viewer_link


def _touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")
    return path


def test_the_installed_layout_is_found_from_the_runtime_python(tmp_path):
    viewer = _touch(tmp_path / "viewer" / viewer_link.VIEWER_NAME)
    python = tmp_path / "runtime" / "Scripts" / "python.exe"
    assert viewer_link.find_viewer(env={}, executable=str(python), which=lambda name: None) == viewer


def test_uf_viewer_wins_and_a_wrong_path_is_none(tmp_path):
    given = _touch(tmp_path / "elsewhere" / "ufviewer")
    assert viewer_link.find_viewer(env={"UF_VIEWER": str(given)}, which=lambda name: None) == given
    missing = str(tmp_path / "missing")
    assert viewer_link.find_viewer(env={"UF_VIEWER": missing}, which=lambda name: "/bin/ufviewer") is None


def test_the_path_is_used_last_and_nothing_found_is_none(tmp_path):
    exe = str(tmp_path / "py" / "bin" / "python")
    on_path = str(tmp_path / "ufviewer")
    assert viewer_link.find_viewer(env={}, executable=exe, which=lambda name: on_path) == Path(on_path)
    assert viewer_link.find_viewer(env={}, executable=exe, which=lambda name: None) is None


def test_the_newest_complete_bundle_is_reused(tmp_path):
    old = tmp_path / "viewer-20261101-090000"
    new = tmp_path / "viewer-20261102-090000"
    half = tmp_path / "viewer-20261103-090000"
    for folder in (old, new):
        _touch(folder / "viewer.sqlite")
        _touch(folder / "viewer.sqlite.sha256")
    _touch(half / "viewer.sqlite")
    assert viewer_link.latest_bundle(tmp_path) == new / "viewer.sqlite"
    assert viewer_link.bundle_for(tmp_path) == (new / "viewer.sqlite", False)
    assert viewer_link.latest_bundle(tmp_path / "none") is None


def test_a_combined_bundle_is_opened_before_a_ram_only_one(tmp_path):
    for name in ("viewer-20261128-090000", "combined-20261127-090000"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "viewer.sqlite").write_bytes(b"x")
        (tmp_path / name / "viewer.sqlite.sha256").write_text("x")
    assert viewer_link.latest_bundle(tmp_path).parent.name == "combined-20261127-090000"


def test_a_bundle_is_made_when_the_run_has_none(tmp_path):
    sms = tmp_path / "02-sms"
    sms.mkdir()
    (sms / "sms_candidates.csv").write_text("physical_address,sender,text\n0x1000,+447700900111,hello\n",
                                            encoding="ascii")
    path, made = viewer_link.bundle_for(tmp_path)
    assert made
    assert path.name == "viewer.sqlite" and path.is_file()
    assert (path.parent / "viewer.sqlite.sha256").is_file()
    assert viewer_link.bundle_for(tmp_path) == (path, False)


def test_the_command_has_the_image_only_when_it_exists(tmp_path):
    viewer = tmp_path / "ufviewer"
    bundle = tmp_path / "viewer.sqlite"
    image = _touch(tmp_path / "capture.lime")
    assert viewer_link.viewer_command(viewer, None, image) == [os.fspath(viewer)]
    assert viewer_link.viewer_command(viewer, bundle, image) == [os.fspath(viewer), os.fspath(bundle),
                                                                  os.fspath(image)]
    assert viewer_link.viewer_command(viewer, bundle, tmp_path / "gone.lime") == [os.fspath(viewer),
                                                                                  os.fspath(bundle)]


def test_launch_does_not_wait_and_detaches(tmp_path):
    seen = {}

    def popen(argv, **options):
        seen["argv"] = argv
        seen["options"] = options
        return "process"

    assert viewer_link.launch(["ufviewer", "b.sqlite"], popen=popen) == "process"
    assert seen["argv"] == ["ufviewer", "b.sqlite"]
    if sys.platform.startswith("win"):
        assert seen["options"]["creationflags"]
    else:
        assert seen["options"]["start_new_session"] is True


def test_the_command_opens_the_viewer_at_a_finding_only_with_the_image(tmp_path):
    viewer = tmp_path / "ufviewer"
    bundle = tmp_path / "viewer.sqlite"
    image = _touch(tmp_path / "capture.lime")
    at = {"offset": 0x1f0, "length": 6}
    assert viewer_link.viewer_command(viewer, bundle, image, at)[-4:] == ["--at", "0x1f0", "--len", "6"]
    assert "--at" not in viewer_link.viewer_command(viewer, bundle, tmp_path / "gone.lime", at)
