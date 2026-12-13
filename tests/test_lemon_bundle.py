"""The included LEMON files: hash checks and choosing one for the CPU."""

import hashlib

from unbreakableforensics import lemon_bundle


def _fake(tmp_path, monkeypatch, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    cpu = lemon_bundle.FILES[name][0]
    monkeypatch.setitem(lemon_bundle.FILES, name, (cpu, hashlib.sha256(data).hexdigest()))
    return path


def test_matching_file_is_chosen_for_its_cpu(tmp_path, monkeypatch):
    path = _fake(tmp_path, monkeypatch, "lemon.core.aarch64", b"arm build")
    assert lemon_bundle.default_for("aarch64", tmp_path) == path
    assert lemon_bundle.default_for("x86_64", tmp_path) is None


def test_changed_file_is_refused(tmp_path, monkeypatch):
    path = _fake(tmp_path, monkeypatch, "lemon.core.x86_64", b"x86 build")
    path.write_bytes(b"changed")
    assert lemon_bundle.default_for("x86_64", tmp_path) is None
    rows = dict(lemon_bundle.status(tmp_path))
    assert "DIFFERS" in rows["lemon.core.x86_64"]
    assert rows["lemon.core.aarch64"] == "not installed"


def test_unknown_cpu_and_missing_folder(tmp_path, monkeypatch):
    monkeypatch.setenv("UF_LEMON_DIR", str(tmp_path / "none"))
    assert lemon_bundle.folder() == tmp_path / "none"
    assert lemon_bundle.default_for("aarch64") is None
    assert lemon_bundle.default_for("mips") is None
    assert lemon_bundle.verified("other") is None


def test_release_hashes_are_recorded():
    assert len(lemon_bundle.FILES) == 4
    for _cpu, digest in lemon_bundle.FILES.values():
        assert len(digest) == 64
