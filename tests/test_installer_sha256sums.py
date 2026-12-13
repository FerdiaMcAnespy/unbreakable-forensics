"""The build writes SHA256SUMS in the form the window's updater reads."""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import pytest

from unbreakableforensics.gui import updater

SCRIPT = Path(__file__).resolve().parents[1] / "installer" / "windows" / "write_sha256sums.py"
spec = importlib.util.spec_from_file_location("write_sha256sums", SCRIPT)
sums = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sums)


def test_the_written_hash_file_is_accepted_by_the_updater(tmp_path):
    setup = tmp_path / "UnbreakableForensics-Setup-1.8.2.exe"
    setup.write_bytes(b"setup wizard bytes")
    out = sums.write_sums(tmp_path)
    want = hashlib.sha256(b"setup wizard bytes").hexdigest()
    assert out.read_text(encoding="ascii") == f"{want}  {setup.name}\n"
    assert updater.verify_installer_hash(setup) == want


def test_a_changed_setup_wizard_is_refused_after_the_hash_is_written(tmp_path):
    setup = tmp_path / "UnbreakableForensics-Setup-1.8.2.exe"
    setup.write_bytes(b"original")
    sums.write_sums(tmp_path)
    setup.write_bytes(b"changed")
    with pytest.raises(updater.InstallerRefused):
        updater.verify_installer_hash(setup)


def test_no_setup_wizard_is_an_error_and_writes_nothing(tmp_path, capsys):
    assert sums.main([str(tmp_path)]) == 1
    assert "found 0" in capsys.readouterr().err
    assert not (tmp_path / "SHA256SUMS").exists()


def test_two_setup_wizards_are_an_error_and_write_nothing(tmp_path):
    (tmp_path / "UnbreakableForensics-Setup-1.8.1.exe").write_bytes(b"a")
    (tmp_path / "UnbreakableForensics-Setup-1.8.2.exe").write_bytes(b"b")
    with pytest.raises(sums.HashError, match="found 2"):
        sums.write_sums(tmp_path)
    assert not (tmp_path / "SHA256SUMS").exists()


def test_the_command_prints_the_line_it_wrote(tmp_path, capsys):
    (tmp_path / "UnbreakableForensics-Setup-1.8.2.exe").write_bytes(b"x")
    assert sums.main([str(tmp_path)]) == 0
    assert capsys.readouterr().out == (tmp_path / "SHA256SUMS").read_text(encoding="ascii")


def test_the_other_release_files_get_lines_and_the_setup_still_verifies(tmp_path):
    setup = tmp_path / "UnbreakableForensics-Setup-6.1.0-abcdef0.exe"
    setup.write_bytes(b"full")
    others = ["UnbreakableForensics-Light-Setup-6.1.0-abcdef0.exe", "UnbreakableForensics-Viewer-6.1.0.zip",
              "lemon-v2.0-source.zip", "OpenJDK25U-jdk-sources_25.0.5_2.tar.gz"]
    for name in others:
        (tmp_path / name).write_bytes(name.encode())
    (tmp_path / "notes.txt").write_bytes(b"not a release file")
    lines = sums.write_sums(tmp_path).read_text(encoding="ascii").splitlines()
    assert lines[0] == f"{hashlib.sha256(b'full').hexdigest()}  {setup.name}"
    assert sorted(line.split("  ")[1] for line in lines[1:]) == sorted(others)
    assert updater.verify_installer_hash(setup) == hashlib.sha256(b"full").hexdigest()
