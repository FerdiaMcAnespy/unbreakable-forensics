"""The local installer build: LEMON files are only accepted with the recorded hashes."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from unbreakableforensics import lemon_bundle

SCRIPT = Path(__file__).resolve().parents[1] / "installer" / "windows" / "build_local.py"
spec = importlib.util.spec_from_file_location("build_local", SCRIPT)
build_local = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build_local)


def test_a_lemon_file_with_the_wrong_hash_is_refused_and_not_saved(tmp_path):
    with pytest.raises(build_local.BuildError, match="has SHA-256"):
        build_local.fetch_lemon(tmp_path / "lemon", fetch=lambda url: b"not the release file")
    assert not any((tmp_path / "lemon").glob("lemon.*"))


def test_files_already_there_with_the_right_hash_are_not_fetched_again(tmp_path, monkeypatch):
    bodies = {name: name.encode() for name in lemon_bundle.FILES}
    import hashlib
    monkeypatch.setattr(lemon_bundle, "FILES", {name: ("x", hashlib.sha256(body).hexdigest())
                                               for name, body in bodies.items()})
    asked = []

    def fetch(url):
        asked.append(url)
        return bodies.get(url.rsplit("/", 1)[-1], b"extra")

    folder = build_local.fetch_lemon(tmp_path / "lemon", fetch=fetch)
    assert len(asked) == 6
    build_local.fetch_lemon(folder, fetch=fetch)
    assert len(asked) == 6
    readme = (folder / "README.txt").read_text()
    assert all(name in readme for name in bodies) and "GNU General Public License version 2" in readme


def test_a_wrong_explicit_inno_setup_path_is_an_error(tmp_path):
    with pytest.raises(build_local.BuildError, match="Inno Setup"):
        build_local.find_iscc(str(tmp_path / "ISCC.exe"))


def test_no_inno_setup_anywhere_is_an_error(tmp_path, monkeypatch):
    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(build_local, "iscc_places", lambda: (empty / "ISCC.exe",))
    with pytest.raises(build_local.BuildError, match="Inno Setup"):
        build_local.find_iscc(None)


def test_inno_setup_is_found_in_the_per_user_install(tmp_path, monkeypatch):
    place = tmp_path / "Programs" / "Inno Setup 6"
    place.mkdir(parents=True)
    iscc = place / "ISCC.exe"
    iscc.write_bytes(b"MZ")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert build_local.find_iscc(None) == iscc


# The all-in-one package: bundled programs given as local files, checked against
# the pinned lines of docs/packaging/bundled-programs.md before anything is unpacked.

def make_zip(path, names):
    with zipfile.ZipFile(path, "w") as zipped:
        for name in names:
            zipped.writestr(name, "x")
    return path


def make_tar(path, names):
    with tarfile.open(path, "w:gz") as tarred:
        for name in names:
            info = tarfile.TarInfo(name)
            info.size = 1
            tarred.addfile(info, io.BytesIO(b"x"))
    return path


def pins_for(*paths):
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


def four_archives(tmp_path):
    return {"python": make_tar(tmp_path / "python.tar.gz", ["python/python.exe", "python/tcl/tk.tcl"]),
            "java": make_zip(tmp_path / "jdk.zip", ["jdk-25/bin/java.exe"]),
            "ghidra": make_zip(tmp_path / "ghidra.zip", ["ghidra_12.2/LICENSE"]),
            "jadx": make_zip(tmp_path / "jadx.zip", ["LICENSE", "bin/jadx.bat"])}


def test_the_bundled_programs_document_pins_the_four_archives():
    pins = build_local.pinned_hashes(build_local.PINNED_DOC.read_text(encoding="utf-8"))
    assert pins["OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.1_2.zip"] == "849d380ab0a64d9098e7d3a2de28beb73841c3b255c8284f019ccd8748c5eb5b"  # privacy-check: allow
    assert pins["ghidra_12.2_PUBLIC_20261016.zip"] == "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"
    assert pins["jadx-1.5.7.zip"] == "1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3"
    assert pins["cpython-3.13.18+20261211-x86_64-pc-windows-msvc-install_only.tar.gz"] == "b2beeb6595d743546592a04c476f80b0f840073c04f281993b07499f7c80fa9e"
    assert pins["OpenJDK25U-jdk-sources_25.0.5.1_2.tar.gz"] == "3fb4af3a690f6c0f47462f3f813a8f09dc4a237f0c6ab462a764f15bc15313a7"  # privacy-check: allow
    assert len(pins) == 5


def test_the_bundled_java_needs_its_checked_source(tmp_path):
    with pytest.raises(build_local.BuildError, match="--java-source"):
        build_local.java_source(None, True, {})
    assert build_local.java_source(None, False, {}) is None
    source = make_tar(tmp_path / "jdk-sources.tar.gz", ["src/README"])
    with pytest.raises(build_local.BuildError, match="has SHA-256"):
        build_local.java_source(str(source), True, {"jdk-sources.tar.gz": "0" * 64})
    assert build_local.java_source(str(source), True, pins_for(source)) == source.resolve()


def test_a_bundled_archive_with_the_wrong_hash_is_refused(tmp_path):
    archive = make_zip(tmp_path / "jadx.zip", ["LICENSE"])
    with pytest.raises(build_local.BuildError, match="has SHA-256"):
        build_local.check_bundled(archive, {"jadx.zip": "0" * 64})


def test_a_bundled_archive_that_is_not_pinned_is_refused(tmp_path):
    archive = make_zip(tmp_path / "other.zip", ["LICENSE"])
    with pytest.raises(build_local.BuildError, match="not pinned"):
        build_local.check_bundled(archive, {})


def test_a_missing_bundled_archive_is_refused(tmp_path):
    with pytest.raises(build_local.BuildError, match="no file"):
        build_local.check_bundled(tmp_path / "jadx.zip", {"jadx.zip": "0" * 64})


def test_no_bundled_programs_keeps_the_build_as_before(tmp_path):
    given = {name: None for name in build_local.BUNDLED}
    assert build_local.bundled_defines(given, tmp_path, {}) == []


def test_some_but_not_all_bundled_programs_is_refused_and_names_the_missing(tmp_path):
    archives = four_archives(tmp_path)
    given = {"python": None, "java": archives["java"], "ghidra": archives["ghidra"], "jadx": None}
    with pytest.raises(build_local.BuildError, match="missing: --python, --jadx"):
        build_local.bundled_defines(given, tmp_path / "work", pins_for(*archives.values()))
    assert not (tmp_path / "work").exists()


def test_one_wrong_hash_stops_the_build_before_anything_is_unpacked(tmp_path):
    archives = four_archives(tmp_path)
    pins = pins_for(*archives.values())
    pins["jadx.zip"] = "0" * 64
    with pytest.raises(build_local.BuildError, match="jadx.zip has SHA-256"):
        build_local.bundled_defines(archives, tmp_path / "work", pins)
    assert not (tmp_path / "work").exists()


def test_four_good_archives_are_unpacked_and_passed_to_inno_setup(tmp_path):
    archives = four_archives(tmp_path)
    work = tmp_path / "work"
    defines = build_local.bundled_defines(archives, work, pins_for(*archives.values()))
    assert defines == [f"/DPythonDir={work / 'bundled' / 'python' / 'python'}",
                       f"/DJavaDir={work / 'bundled' / 'java' / 'jdk-25'}",
                       f"/DGhidraDir={work / 'bundled' / 'ghidra' / 'ghidra_12.2'}",
                       f"/DJadxDir={work / 'bundled' / 'jadx'}"]
    assert (work / "bundled" / "python" / "python" / "tcl" / "tk.tcl").is_file()
    assert (work / "bundled" / "jadx" / "bin" / "jadx.bat").is_file()


def test_the_command_line_stops_on_a_missing_program_before_building(tmp_path, monkeypatch, capsys):
    archives = four_archives(tmp_path)
    monkeypatch.setattr(build_local, "build_wheel", lambda out: pytest.fail("the wheel was built"))
    code = build_local.main(["--work", str(tmp_path / "work"), "--java", str(archives["java"])])
    assert code == 1
    assert "missing: --python, --ghidra, --jadx" in capsys.readouterr().err


def test_an_existing_unpack_folder_is_not_written_over(tmp_path):
    archive = make_zip(tmp_path / "jadx.zip", ["LICENSE"])
    (tmp_path / "out").mkdir()
    with pytest.raises(build_local.BuildError, match="already exists"):
        build_local.unpack(archive, tmp_path / "out")


def test_a_tar_member_that_climbs_out_is_refused_before_anything_is_written(tmp_path):
    archive = make_tar(tmp_path / "python.tar.gz", ["python/python.exe", "python/../../escaped.txt"])
    with pytest.raises(build_local.BuildError, match="unsafe member"):
        build_local.unpack(archive, tmp_path / "out")
    assert not (tmp_path / "escaped.txt").exists() and not (tmp_path / "out").exists()


def test_a_tar_link_is_refused(tmp_path):
    archive = tmp_path / "python.tar.gz"
    with tarfile.open(archive, "w:gz") as tarred:
        link = tarfile.TarInfo("python/link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../outside"
        tarred.addfile(link)
    with pytest.raises(build_local.BuildError, match="unsafe member"):
        build_local.unpack(archive, tmp_path / "out")


def test_an_archive_of_another_kind_is_refused(tmp_path):
    archive = tmp_path / "python.7z"
    archive.write_bytes(b"7z")
    with pytest.raises(build_local.BuildError, match="neither"):
        build_local.unpack(archive, tmp_path / "out")


def test_the_viewer_zip_holds_the_viewer_licence_and_credits(tmp_path):
    viewer = tmp_path / "ufviewer.exe"
    viewer.write_bytes(b"viewer bytes")
    out = build_local.viewer_zip(viewer, tmp_path / "dist", "9.9.9")
    assert out.name == "UnbreakableForensics-Viewer-9.9.9.zip"
    with zipfile.ZipFile(out) as zipped:
        assert sorted(zipped.namelist()) == ["CREDITS.md", "LICENSE", "ufviewer.exe"]
        assert zipped.read("ufviewer.exe") == b"viewer bytes"


def test_the_light_name_is_not_one_the_updater_downloads():
    from unbreakableforensics.gui import updater
    assert not updater.SETUP_NAME.fullmatch(f"{build_local.LIGHT_NAME}-6.1.0-abcdef0.exe")


def test_light_without_the_viewer_stops_before_building(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(build_local, "build_wheel", lambda out: pytest.fail("the wheel was built"))
    assert build_local.main(["--work", str(tmp_path / "work"), "--light"]) == 1
    assert "--light needs --viewer" in capsys.readouterr().err


def test_light_with_a_bundled_program_stops_before_building(tmp_path, monkeypatch, capsys):
    archives = four_archives(tmp_path)
    monkeypatch.setattr(build_local, "build_wheel", lambda out: pytest.fail("the wheel was built"))
    code = build_local.main(["--work", str(tmp_path / "work"), "--light", "--viewer", str(archives["java"]),
                             "--java", str(archives["java"])])
    assert code == 1
    assert "--light needs --viewer and none of" in capsys.readouterr().err


def test_the_viewer_build_remaps_the_source_folder_and_cargo_home():
    flags = build_local.viewer_rustflags(Path("C:/some where/src"), Path("C:/some where/.cargo")).split("\x1f")
    assert flags == ["--remap-path-prefix=" + str(Path("C:/some where/src")) + "=uf",
                     "--remap-path-prefix=" + str(Path("C:/some where/.cargo")) + "=cargo",
                     "-Clink-arg=/PDBALTPATH:%_PDB%"]


def test_the_viewer_is_built_locked_in_release_with_the_remapped_flags(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "cargo"))
    monkeypatch.setenv("RUSTFLAGS", "-Cdebuginfo=2")

    def run(command, cwd, env, check):
        seen.update(command=command, cwd=cwd, env=env)
    out = build_local.build_viewer(tmp_path, run=run)
    assert seen["command"] == ["cargo", "build", "--release", "--locked"]
    assert seen["cwd"] == tmp_path / "viewer"
    assert "RUSTFLAGS" not in seen["env"]
    assert seen["env"]["CARGO_ENCODED_RUSTFLAGS"] == build_local.viewer_rustflags(tmp_path, tmp_path / "cargo")
    assert out == tmp_path / "viewer" / "target" / "release" / "ufviewer.exe"


def test_viewer_and_build_viewer_together_stop_before_building(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(build_local, "build_wheel", lambda out: pytest.fail("the wheel was built"))
    code = build_local.main(["--work", str(tmp_path / "work"), "--light", "--build-viewer", "--viewer", "x.exe"])
    assert code == 1
    assert "not both" in capsys.readouterr().err
