"""ram-map with and without a clean kernel reference (synthetic inputs; the analysis itself is stubbed)."""

from __future__ import annotations

import csv
import json

import pytest

from unbreakableforensics import cli
from unbreakableforensics.kernel import cleanref, rammap
from unbreakableforensics.lime import write_lime

import kernel_text_fixture as kt
from test_kernel_textcmp import BR_X17, LDR_X17_8, booted, put, standard
from test_process_indicators_outputs import stub_ram_map


@pytest.fixture(autouse=True)
def small_symbol_floor(monkeypatch):
    """The synthetic kernel is tiny, so the minimum count of agreeing names is lowered for these tests."""
    monkeypatch.setattr(cleanref, "MIN_SYMBOL_NAMES", 10)


def recording_stub(monkeypatch, seen, kernel=None, ram=None, banner=None):
    """Stub ram-map's analysis; given a kernel, call the clean-kernel step as analyse would."""
    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    stubbed = rammap.analyse

    def analyse(*a, **k):
        seen.append(dict(k))
        result = dict(stubbed(*a, **k))
        if "kernel_text" in k:
            profile, reader = kt.capture(kernel, ram)
            if banner is not None:
                profile.banner = banner
            section, full = rammap.run_kernel_text(k["kernel_text"], profile, reader, [kt.module()], [])
            result["kernel_checks"] = dict(rammap.kernel_checks_missing(), kernel_text=section)
            result["_kernel_text"] = full
        return result

    monkeypatch.setattr(rammap, "analyse", analyse)


def image(tmp_path):
    path = tmp_path / "plain.lime"
    write_lime(path, [(0x100000, bytes(4096))])
    return path


def test_ram_map_without_clean_options_is_unchanged(tmp_path, monkeypatch):
    seen = []
    recording_stub(monkeypatch, seen)
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image(tmp_path)), "--out", str(out), "--quiet"]) == 0
    assert "kernel_text" not in seen[0]
    assert not (out / "kernel-text.json").exists()
    assert not (out / "kernel-text-differences.csv").exists()
    document = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert "kernel_text" not in document
    assert "clean_kernel" not in json.loads((out / "ram-map.json").read_text(encoding="utf-8"))


def test_ram_map_with_a_clean_kernel_writes_the_comparison(tmp_path, monkeypatch):
    kernel = standard()
    kernel.finish()
    ram = booted(kernel)
    put(ram, 0x1100, LDR_X17_8, BR_X17, 0x06000040, 0xFFFFFFC0)
    refs = tmp_path / "refs"
    refs.mkdir()
    kernel.load(refs).close()
    seen = []
    recording_stub(monkeypatch, seen, kernel, ram)
    out = tmp_path / "map"
    code = cli.main(["ram-map", str(image(tmp_path)), "--out", str(out), "--quiet",
                     "--clean-kernel", str(refs / "Image"), "--clean-system-map", str(refs / "System.map")])
    assert code == 0
    checks = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert checks["kernel_text"]["status"] == "found an indicator"
    text = json.loads((out / "kernel-text.json").read_text(encoding="utf-8"))
    assert text["format"] == "unbreakableforensics-kernel-text/1"
    assert text["verification"]["result"] == "accepted"
    with open(out / "kernel-text-differences.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert rows[0]["result"] == "possible inline hook"
    ram_map = json.loads((out / "ram-map.json").read_text(encoding="utf-8"))
    assert ram_map["clean_kernel"]["result"] == "accepted"
    log = (out / "case_log.jsonl").read_text(encoding="utf-8")
    assert "clean-kernel-inputs" in log and "kernel-text.json" in log


def test_ram_map_with_a_refused_clean_kernel_records_unknown_and_no_rows(tmp_path, monkeypatch):
    kernel = standard()
    kernel.finish()
    refs = tmp_path / "refs"
    refs.mkdir()
    kernel.load(refs).close()
    seen = []
    recording_stub(monkeypatch, seen, kernel, booted(kernel), banner=b"Linux version 9.9.9 (other)\n\0")
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image(tmp_path)), "--out", str(out), "--quiet",
                     "--clean-kernel", str(refs / "Image"), "--clean-system-map", str(refs / "System.map")]) == 0
    checks = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert checks["kernel_text"]["status"] == "unknown"
    assert "banner" in checks["kernel_text"]["reason"]
    with open(out / "kernel-text-differences.csv", newline="", encoding="utf-8") as handle:
        assert list(csv.DictReader(handle)) == []


def test_a_clean_system_map_without_a_clean_kernel_is_a_usage_error(tmp_path, monkeypatch, capsys):
    seen = []
    recording_stub(monkeypatch, seen)
    path = tmp_path / "System.map"
    path.write_text("", encoding="ascii")
    code = cli.main(["ram-map", str(image(tmp_path)), "--out", str(tmp_path / "map"), "--quiet",
                     "--clean-system-map", str(path)])
    assert code == cli.EXIT_USAGE
    assert "--clean-kernel" in capsys.readouterr().err
    assert seen == []


def test_an_exception_in_the_kernel_text_step_is_recorded_as_unknown():
    def broken(*a, **k):
        raise RuntimeError("boom")

    section, full = rammap.run_kernel_text(broken, None, None, [], [])
    assert section["status"] == "unknown"
    assert "RuntimeError" in section["reason"]
    assert full is None


def test_ram_map_refuses_a_vmlinux_given_as_clean_image(tmp_path, monkeypatch, capsys):
    import clean_kernel_fixture as fx

    seen = []
    recording_stub(monkeypatch, seen)
    vmlinux = tmp_path / "vmlinux"
    vmlinux.write_bytes(fx.vmlinux())
    code = cli.main(["ram-map", str(image(tmp_path)), "--out", str(tmp_path / "map"), "--quiet",
                     "--clean-kernel", str(vmlinux), "--clean-image", str(vmlinux)])
    assert code == cli.EXIT_USAGE
    assert "--clean-image is a vmlinux" in capsys.readouterr().err
    assert seen == []
