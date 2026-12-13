import json
import subprocess

import pytest

from unbreakableforensics.collect.adb import Adb, AdbError, find_adb
from unbreakableforensics.collect.device_context import ANSWER_KEY, collect_context, parse_getprop, parse_iomem_system_ram

GETPROP = "[ro.product.model]: [Pixel 6a]\n[ro.build.version.release]: [14]\n[ro.kernel.qemu]: []\nnoise line\n"
IOMEM = """00000000-00000fff : reserved
80000000-8003ffff : System RAM
  80010000-8001ffff : Kernel code
80100000-8012ffff : System RAM
90000000-9000ffff : pcie
88000000-8801ffff : System RAM
"""


ROOT_STYLES = [
    ({"shell id -u": (0, "0\n", "")}, "uid0", "cat /proc/iomem"),
    ({"shell id -u": (0, "2000\n", ""), "su -c": (0, "0\n", "")}, "su-c", "su -c 'cat /proc/iomem'"),
    ({"shell id -u": (0, "2000\n", ""), "su -c": (1, "", "not found"), "su 0 id": (0, "0\n", "")}, "su0", "su 0 sh -c 'cat /proc/iomem'"),
]


def test_root_styles(fake_runner):
    for responses, style, wrapped in ROOT_STYLES:
        runner = fake_runner(responses)
        adb = Adb(serial="EMU", runner=runner)
        assert adb.root_style() == style, style
        assert adb.wrap_root("cat /proc/iomem") == wrapped, style
        assert runner.calls[0][:3] == ["adb", "-s", "EMU"], style


def test_no_root_is_a_clear_error(fake_runner):
    adb = Adb(runner=fake_runner({"id -u": (0, "2000\n", "")}))
    assert adb.root_style() == "none"
    with pytest.raises(AdbError, match="Google APIs"):
        adb.shell("cat /proc/iomem", root=True)


def test_dry_run_runs_nothing(fake_runner):
    printed = []
    runner = fake_runner()
    adb = Adb(dry_run=True, runner=runner, echo=printed.append)
    adb.shell("getprop")
    assert runner.calls == [] and printed == ["[dry run] adb shell getprop"]
    assert adb.history[0]["dry_run"] is True


def test_failures_become_adb_errors(fake_runner, tmp_path):
    adb = Adb(runner=fake_runner({"bad": (1, "", "no such file")}))
    with pytest.raises(AdbError, match="no such file"):
        adb.shell("bad command")
    assert adb.shell("bad command", check=False).returncode == 1

    def missing(*args, **kwargs):
        raise FileNotFoundError

    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired("adb", 1)

    with pytest.raises(AdbError, match="Platform-Tools"):
        Adb(runner=missing).shell("id")
    with pytest.raises(AdbError, match="timed out"):
        Adb(runner=slow).shell("id")
    with pytest.raises(AdbError):
        find_adb(str(tmp_path / "nope" / "adb.exe"))


def test_exec_out_writes_binary_to_a_file(fake_runner, tmp_path):
    adb = Adb(runner=fake_runner({"exec-out": (0, b"\x00\x01BTF", b"")}))
    target = tmp_path / "btf_symb"
    adb.exec_out("cat /sys/kernel/btf/vmlinux", target)
    assert target.read_bytes() == b"\x00\x01BTF"
    assert adb.history[-1]["stdout_path"] == str(target)


def test_devices_and_getprop(fake_runner):
    listing = "List of devices attached\nemulator-5554 device product:sdk model:sdk_gphone64 transport_id:1\nXYZ unauthorized\n\n"
    adb = Adb(runner=fake_runner({"devices": (0, listing, ""), "getprop": (0, GETPROP, "")}))
    devices = adb.devices()
    assert devices[0]["serial"] == "emulator-5554" and devices[0]["model"] == "sdk_gphone64"
    assert devices[1]["state"] == "unauthorized"
    assert adb.getprop()["ro.product.model"] == "Pixel 6a"


def test_parsers():
    props = parse_getprop(GETPROP)
    assert props == {"ro.product.model": "Pixel 6a", "ro.build.version.release": "14", "ro.kernel.qemu": ""}
    assert parse_iomem_system_ram(IOMEM) == [(0x80000000, 0x8003FFFF), (0x80100000, 0x8012FFFF), (0x88000000, 0x8801FFFF)]


def test_collect_context(fake_runner, tmp_path):
    import datetime as dt

    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    runner = fake_runner(
        {
            "getprop": (0, GETPROP, ""),
            "date -u": (0, now + "\n", ""),
            "ps -A": (0, "PID PPID USER NAME\n1 0 root init\n2 0 root kthreadd\n", ""),
            "uname -a": (0, "Linux localhost 5.10.198-android13 aarch64\n", ""),
            "shell id -u": (0, "0\n", ""),
            "/proc/iomem": (0, IOMEM, ""),
        }
    )
    summary = collect_context(Adb(runner=runner), tmp_path, root=True)
    assert summary["device"]["ro.product.model"] == "Pixel 6a"
    assert summary["process_count"] == 2
    assert abs(summary["device_clock_offset_seconds"]) < 5
    assert summary["iomem_system_ram"][0] == [0x80000000, 0x8003FFFF]
    saved = json.loads((tmp_path / "context.json").read_text(encoding="utf-8"))
    assert all("sha256" in c or "error" in c for c in saved["commands"])
    assert (tmp_path / "getprop.txt").read_text(encoding="utf-8") == GETPROP


def test_answer_key_needs_root_and_saves_each_list(fake_runner, tmp_path):
    runner = fake_runner({
        "shell id -u": (0, "0\n", ""),
        "wc -l /proc/": (0, "  12 /proc/1/maps\n  30 /proc/2/maps\n  42 total\n", ""),
    })
    with pytest.raises(ValueError):
        collect_context(Adb(runner=runner), tmp_path / "no-root", answer_key=True)
    summary = collect_context(Adb(runner=runner), tmp_path / "key", root=True, answer_key=True)
    assert summary["answer_key"] == [name for name, _ in ANSWER_KEY]
    assert {"buddyinfo", "vmstat", "slabinfo"} <= set(summary["answer_key"])
    assert (tmp_path / "key" / "region_counts.txt").read_text(encoding="utf-8").endswith("42 total\n")
    saved = json.loads((tmp_path / "key" / "context.json").read_text(encoding="utf-8"))
    assert {c["name"] for c in saved["commands"] if c.get("root")} >= {name for name, _ in ANSWER_KEY}
    assert collect_context(Adb(runner=runner), tmp_path / "plain", root=True)["answer_key"] is None


def test_answer_key_without_root_is_refused_before_anything_runs(tmp_path, capsys):
    from unbreakableforensics.cli import main

    assert main(["device", "context", "--out", str(tmp_path / "key"), "--answer-key"]) == 2
    assert "--answer-key needs --root" in capsys.readouterr().err
    assert not (tmp_path / "key").exists()
