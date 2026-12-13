"""LEMON acquisition against a fake rooted device (no phone, no adb, no LEMON)."""

import hashlib
import json
import socket
import struct
import subprocess
import time

import pytest

from unbreakableforensics.caselog import verify
from unbreakableforensics.collect.acquire import StreamReceiver, acquire_lemon, compare_with_iomem
from unbreakableforensics.collect.adb import Adb, AdbError
from unbreakableforensics.lime import MemoryImage

IOMEM = "80000000-8003ffff : System RAM\n80100000-8012ffff : System RAM\n88000000-8801ffff : System RAM\n"


def rooted_device(image_bytes: bytes, send: bool = True):
    def lemon(argv, stdout):
        command = argv[-1]
        port = int(command.rsplit(" ", 1)[1])
        if send:
            with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                connection.sendall(image_bytes)
            return (0, "Dump completed\n", "")
        return (1, "", "failed to load eBPF program\n")

    return {
        "get-state": (0, "device\n", ""),
        "uname -r -m": (0, "5.10.198-android13 aarch64\n", ""),
        "shell id -u": (0, "0\n", ""),
        "cat /proc/iomem": (0, IOMEM, ""),
        "cat /proc/sys/kernel/kptr_restrict": (0, "2\n", ""),
        "-n 127.0.0.1 -p": lemon,
    }


@pytest.fixture
def binary(tmp_path):
    path = tmp_path / "lemon.core.aarch64"
    path.write_bytes(b"\x7fELF fake collector")
    return path


def test_network_acquisition_end_to_end(fake_runner, fixture_image, binary, tmp_path):
    path, manifest = fixture_image
    runner = fake_runner(rooted_device(path.read_bytes()))
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(runner=runner), binary, out, echo=lambda line: None)
    assert record["image"]["sha256"] == manifest["image_sha256"]
    assert record["transfer"]["sha256"] == manifest["image_sha256"]
    assert record["coverage"]["coverage"] == 1.0
    assert record["warnings"] == []
    assert runner.ran("echo 0 > /proc/sys/kernel/kptr_restrict")
    assert runner.ran("echo 2 > /proc/sys/kernel/kptr_restrict")
    assert runner.ran("reverse --remove")
    assert runner.ran("rm -f /data/local/tmp/lemon")
    assert (out / "acquisition.json").exists() and (out / "memory.lime.sha256").exists()
    ok, problems, count = verify(out)
    assert ok and count == 2, problems
    order = [s["step"] for s in record["steps"]]
    assert order.index("kptr_restrict-set") < order.index("lemon-finished") < order.index("kptr_restrict-restored")


def test_a_capture_from_a_temporary_boot_is_recorded_as_declared(fake_runner, fixture_image, binary, tmp_path):
    from unbreakableforensics.collect.acquire import ROOT_NOT_DECLARED, ROOT_TEMPORARY_BOOT

    path, _manifest = fixture_image
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(runner=fake_runner(rooted_device(path.read_bytes()))), binary, out,
                           temporary_boot=True, echo=lambda line: None)
    assert record["root_route"] == ROOT_TEMPORARY_BOOT
    assert "declared by the examiner" in ROOT_TEMPORARY_BOOT
    assert json.loads((out / "acquisition.json").read_text(encoding="utf-8"))["root_route"] == ROOT_TEMPORARY_BOOT
    first = json.loads((out / "case_log.jsonl").read_text(encoding="utf-8").splitlines()[0])
    assert first["root_route"] == ROOT_TEMPORARY_BOOT
    ok, problems, _count = verify(out)
    assert ok, problems
    plain = acquire_lemon(Adb(runner=fake_runner(rooted_device(path.read_bytes()))), binary, tmp_path / "acq2",
                          echo=lambda line: None)
    assert plain["root_route"] == ROOT_NOT_DECLARED


def test_the_acquire_command_passes_the_temporary_boot_flag():
    from unbreakableforensics.cli import build_parser

    args = build_parser().parse_args(["acquire", "lemon", "--binary", "lemon", "--out", "case", "--temporary-boot"])
    assert args.temporary_boot is True
    assert build_parser().parse_args(["acquire", "lemon", "--binary", "lemon", "--out", "case"]).temporary_boot is False


KALLSYMS = b"ffffffff81000000 T _text\n"
BTF = b"\x9f\xeb\x01\x00\x18\x00\x00\x00\n\x0a\x00\x01"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def profile_responses(path, kallsyms=KALLSYMS, btf=BTF, pulled_btf=None, pulled_kallsyms=None):
    """A phone that holds the given files; the bytes that arrive on pull can differ (a corrupting terminal)."""
    phone = {"uf_kallsyms": kallsyms, "uf_btf_symb": btf}
    arrived = {"uf_kallsyms": pulled_kallsyms if pulled_kallsyms is not None else kallsyms,
               "uf_btf_symb": pulled_btf if pulled_btf is not None else btf}

    def pull(argv, stdout):
        remote = argv[-2]
        for key, data in arrived.items():
            if remote.endswith(key):
                with open(argv[-1], "wb") as handle:
                    handle.write(data)
                return (0, "1 file pulled\n", "")
        return (1, "", "no such file")

    responses = {"pull": pull}
    for key, data in phone.items():
        responses[f"sha256sum /data/local/tmp/{key}"] = (0, f"{sha(data)}  /data/local/tmp/{key}\n", "")
    responses.update(rooted_device(path.read_bytes()))
    return responses


def test_profile_inputs_are_saved_after_the_dump_and_kptr_restrict_is_read_again(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    responses = profile_responses(path)
    out = tmp_path / "acq"
    runner = fake_runner(responses)
    record = acquire_lemon(Adb(runner=runner), binary, out, profile_inputs=True, echo=lambda line: None)
    order = [s["step"] for s in record["steps"]]
    assert order.index("lemon-finished") < order.index("kallsyms-saved") < order.index("kptr_restrict-checked")
    assert (out / "kallsyms").read_bytes() == KALLSYMS
    assert (out / "btf_symb").read_bytes() == BTF
    assert record["warnings"] == []
    assert record["profile_inputs"]["btf_symb"]["device_sha256"] == sha(BTF)
    assert record["profile_inputs"]["btf_symb"]["local_sha256"] == sha(BTF)
    assert record["profile_inputs"]["btf_symb"]["match"] is True
    assert record["profile_inputs"]["kallsyms"]["device_sha256"] == sha(KALLSYMS)
    saved = json.loads((out / "acquisition.json").read_text(encoding="utf-8"))
    assert saved["profile_inputs"]["btf_symb"]["device_sha256"] == sha(BTF)

    reads = iter(["2\n", "0\n"])  # the second read finds the value was not put back
    responses["cat /proc/sys/kernel/kptr_restrict"] = lambda argv, stdout: (0, next(reads), "")
    record = acquire_lemon(Adb(runner=fake_runner(responses)), binary, tmp_path / "acq2", profile_inputs=True,
                           echo=lambda line: None)
    assert any("kptr_restrict is 0 after saving the profile inputs; it was 2 before" in w for w in record["warnings"])


def test_profile_inputs_never_travel_through_a_terminal(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    runner = fake_runner(profile_responses(path))
    acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", profile_inputs=True, echo=lambda line: None)
    assert runner.ran("cat /sys/kernel/btf/vmlinux > /data/local/tmp/uf_btf_symb")
    assert runner.ran("pull /data/local/tmp/uf_btf_symb")
    assert runner.ran("pull /data/local/tmp/uf_kallsyms")
    for call in runner.calls:
        if "/sys/kernel/btf/vmlinux" in " ".join(call):
            assert "shell" in call and "exec-out" not in call
            assert "> /data/local/tmp/uf_btf_symb" in " ".join(call)
    assert runner.ran("rm -f /data/local/tmp/uf_btf_symb")
    assert runner.ran("echo 2 > /proc/sys/kernel/kptr_restrict")


def test_a_btf_with_crlf_translation_is_refused_and_not_repaired(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    corrupted = BTF.replace(b"\n", b"\r\n")
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(runner=fake_runner(profile_responses(path, pulled_btf=corrupted))), binary, out,
                           profile_inputs=True, echo=lambda line: None)
    assert not (out / "btf_symb").exists()
    assert (out / "btf_symb.rejected").read_bytes() == corrupted  # kept as it arrived, never changed
    entry = record["profile_inputs"]["btf_symb"]
    assert entry["accepted"] is False and entry["match"] is False
    assert entry["device_sha256"] == sha(BTF) and entry["local_sha256"] == sha(corrupted)
    assert any("btf_symb was not used" in w and "LF became CRLF" in w and "pseudo-terminal" in w
               for w in record["warnings"])
    assert record["partial_reasons"]
    assert (out / "kallsyms").read_bytes() == KALLSYMS  # the intact file is still saved


def test_a_btf_that_differs_without_crlf_is_also_refused(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(runner=fake_runner(profile_responses(path, pulled_btf=BTF[:-1]))), binary, out,
                           profile_inputs=True, echo=lambda line: None)
    assert not (out / "btf_symb").exists()
    assert any("the bytes changed on the way" in w for w in record["warnings"])


def test_a_hash_that_cannot_be_taken_on_the_phone_means_the_copy_is_not_used(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    responses = profile_responses(path)
    responses["sha256sum /data/local/tmp/uf_btf_symb"] = (1, "", "not found")
    responses["toybox sha256sum /data/local/tmp/uf_btf_symb"] = (1, "", "not found")
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(runner=fake_runner(responses)), binary, out, profile_inputs=True, echo=lambda line: None)
    assert not (out / "btf_symb").exists()
    assert any("could not be computed on the phone" in w for w in record["warnings"])


def test_a_profile_input_on_the_phone_is_removed_even_when_a_step_raises(fake_runner, fixture_image, binary, tmp_path,
                                                                           monkeypatch):
    from unbreakableforensics.collect import acquire as acquire_mod

    def broken_hash_check(adb, remote, local):
        raise RuntimeError("stub: the hash step failed")

    monkeypatch.setattr(acquire_mod, "device_hash_check", broken_hash_check)
    path, _ = fixture_image
    runner = fake_runner(profile_responses(path))
    with pytest.raises(RuntimeError, match="stub"):
        acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", profile_inputs=True, echo=lambda line: None)
    assert runner.ran("pull /data/local/tmp/uf_kallsyms")
    assert runner.ran("rm -f /data/local/tmp/uf_kallsyms")
    removals = [i for i, call in enumerate(runner.calls) if "rm -f /data/local/tmp/uf_kallsyms" in " ".join(call)]
    pulls = [i for i, call in enumerate(runner.calls) if "pull /data/local/tmp/uf_kallsyms" in " ".join(call)]
    assert removals and pulls and removals[-1] > pulls[0]


def test_a_crlf_warning_does_not_state_the_cause_as_fact(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    corrupted = BTF.replace(b"\n", b"\r\n")
    record = acquire_lemon(Adb(runner=fake_runner(profile_responses(path, pulled_btf=corrupted))), binary,
                           tmp_path / "acq", profile_inputs=True, echo=lambda line: None)
    warning = next(w for w in record["warnings"] if "btf_symb was not used" in w)
    assert "CRLF was seen with APatch's su; the cause is not tested" in warning
    assert "APatch's su did" not in warning


def test_kallsyms_saved_with_crlf_still_reads(fake_runner, fixture_image, binary, tmp_path):
    from unbreakableforensics.kernel.kallsyms import parse_text

    path, _ = fixture_image
    crlf = b"ffffffff81000000 T _text\r\nffffffff81000040 t other\r\n"
    table = parse_text(crlf.decode("ascii"))
    assert [s.name for s in table.symbols] == ["_text", "other"]
    out = tmp_path / "acq"
    record = acquire_lemon(Adb(runner=fake_runner(profile_responses(path, kallsyms=crlf))), binary, out,
                           profile_inputs=True, echo=lambda line: None)
    assert (out / "kallsyms").read_bytes() == crlf  # a faithful copy of the phone's file is accepted as it is
    assert record["profile_inputs"]["kallsyms"]["match"] is True


def test_failed_collector_is_reported_and_cleaned_up(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    runner = fake_runner(rooted_device(path.read_bytes(), send=False))
    with pytest.raises(AdbError, match="no image data arrived"):
        acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", echo=lambda line: None, connect_grace=0.5)
    assert runner.ran("echo 2 > /proc/sys/kernel/kptr_restrict")
    assert runner.ran("rm -f /data/local/tmp/lemon")
    assert runner.ran("reverse --remove")


def test_a_cannot_bind_listener_failure_suggests_restarting_the_adb_server(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    responses = rooted_device(path.read_bytes())
    responses["reverse tcp:"] = (1, "", "adb: error: cannot bind listener: Address already in use\n")
    runner = fake_runner(responses)
    with pytest.raises(AdbError) as caught:
        acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", echo=lambda line: None, connect_grace=0.5)
    message = str(caught.value)
    assert "adb kill-server" in message and "adb start-server" in message
    assert "no RAM was read" in message
    assert not runner.ran("kill-server")
    assert not runner.ran("tmp/lemon -n")


def test_the_cannot_bind_listener_match_ignores_case(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    responses = rooted_device(path.read_bytes())
    responses["reverse tcp:"] = (1, "", "ADB: Error: Cannot Bind Listener\n")
    runner = fake_runner(responses)
    with pytest.raises(AdbError, match="adb kill-server"):
        acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", echo=lambda line: None, connect_grace=0.5)


def test_another_adb_reverse_failure_gets_no_restart_hint_and_still_fails(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    responses = rooted_device(path.read_bytes())
    responses["reverse tcp:"] = (1, "", "adb: error: closed\n")
    runner = fake_runner(responses)
    with pytest.raises(AdbError) as caught:
        acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", echo=lambda line: None, connect_grace=0.5)
    message = str(caught.value)
    assert "closed" in message
    assert "kill-server" not in message and "no RAM was read" not in message
    assert not runner.ran("tmp/lemon -n")


def test_disk_mode_warns_and_removes_the_device_copy(fake_runner, fixture_image, binary, tmp_path):
    path, manifest = fixture_image
    responses = {"sha256sum /data/local/tmp/memory.lime":
                 (0, f"{manifest['image_sha256']}  /data/local/tmp/memory.lime\n", ""),
                 **rooted_device(b"")}

    def pull(argv, stdout):
        with open(argv[-1], "wb") as handle:
            handle.write(path.read_bytes())
        return (0, "1 file pulled\n", "")

    responses["pull"] = pull
    runner = fake_runner(responses)
    record = acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", mode="disk", echo=lambda line: None)
    assert record["image"]["sha256"] == manifest["image_sha256"]
    assert any("disk mode" in w for w in record["warnings"])
    assert runner.ran("rm -f /data/local/tmp/memory.lime")


def test_refuses_without_root(fake_runner, binary, tmp_path):
    runner = fake_runner({"get-state": (0, "device\n", ""), "id -u": (0, "2000\n", "")})
    with pytest.raises(AdbError, match="root is required"):
        acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", echo=lambda line: None)
    assert not runner.ran("push")


def test_an_earlier_image_or_record_is_never_replaced(fake_runner, binary, tmp_path):
    # A case folder may already hold the trial manifest, which is how the trial
    # protocol works. An earlier image or acquisition record stops the run
    # before anything is sent to the device, in a dry run too.
    for name in ("memory.lime", "acquisition.json"):
        out = tmp_path / name.replace(".", "-")
        out.mkdir()
        (out / "EMU-01.seed.json").write_text("{}", encoding="utf-8")
        earlier = out / name
        earlier.write_bytes(b"earlier capture")
        runner = fake_runner({"get-state": (0, "device\n", "")})
        with pytest.raises(ValueError, match="already holds"):
            acquire_lemon(Adb(runner=runner), binary, out, echo=lambda line: None)
        assert runner.calls == []
        with pytest.raises(ValueError, match="already holds"):
            acquire_lemon(Adb(dry_run=True, echo=lambda line: None), binary, out, echo=lambda line: None)
        assert earlier.read_bytes() == b"earlier capture"
        assert sorted(path.name for path in out.iterdir()) == sorted(["EMU-01.seed.json", name])


def test_dry_run_prints_every_step(binary, tmp_path):
    printed = []
    record = acquire_lemon(Adb(dry_run=True, echo=printed.append), binary, tmp_path / "acq", echo=printed.append)
    text = "\n".join(printed)
    assert record["dry_run"] is True
    for fragment in ("adb push", "echo 0 > /proc/sys/kernel/kptr_restrict", "adb reverse", "-n 127.0.0.1 -p", "echo 2 >", "rm -f"):
        assert fragment in text, fragment


def test_receiver_gives_up_cleanly(tmp_path):
    receiver = StreamReceiver(tmp_path / "x.lime", accept_timeout=30)
    receiver.start()
    receiver.stop_waiting()
    receiver.join(timeout=5)
    assert not receiver.is_alive() and "stopped waiting" in receiver.error


def test_receiver_records_a_reset_connection(tmp_path):
    receiver = StreamReceiver(tmp_path / "x.lime", accept_timeout=30)
    receiver.start()
    client = socket.create_connection(receiver.server.getsockname())
    client.sendall(b"L" * 5000)
    time.sleep(0.3)
    client.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))  # close with a reset
    client.close()
    receiver.join(timeout=10)
    assert not receiver.is_alive()
    assert receiver.result is not None
    if receiver.error is not None:  # some systems report the reset as an orderly end
        assert receiver.error.startswith("stream stopped after")


def test_receiver_records_a_write_that_fails(tmp_path):
    receiver = StreamReceiver(tmp_path, accept_timeout=30)  # a folder, so opening it for writing fails
    receiver.start()
    client = socket.create_connection(receiver.server.getsockname())
    client.sendall(b"L" * 100)
    client.close()
    receiver.join(timeout=10)
    assert not receiver.is_alive()
    assert receiver.error.startswith("stream stopped after 0 bytes")
    assert receiver.result["bytes"] == 0


def test_coverage_reports_missing_ranges(fixture_image):
    image = MemoryImage(fixture_image[0])
    coverage = compare_with_iomem(image, [(0x80000000, 0x8003FFFF), (0x90000000, 0x9000FFFF)])
    assert coverage["ranges"][0]["complete"] and not coverage["ranges"][1]["complete"]
    assert coverage["coverage"] == round(0x40000 / (0x40000 + 0x10000), 6)


def test_adb_starts_without_a_console_window_on_windows(monkeypatch):
    from unbreakableforensics.collect import adb as adb_mod

    calls = []

    def fake_run(argv, **kwargs):
        calls.append(kwargs)
        return subprocess.CompletedProcess(argv, 0, b"List of devices attached\n", b"")

    monkeypatch.setattr(adb_mod.sys, "platform", "win32")
    monkeypatch.setattr(adb_mod.subprocess, "run", fake_run)
    adb_mod.Adb(adb_path="adb").run("devices")
    assert calls[0]["creationflags"] == getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    assert calls[0]["stdin"] == subprocess.DEVNULL


def test_adb_adds_nothing_off_windows(monkeypatch):
    from unbreakableforensics.collect import adb as adb_mod

    calls = []
    monkeypatch.setattr(adb_mod.sys, "platform", "linux")
    monkeypatch.setattr(adb_mod.subprocess, "run", lambda argv, **kw: calls.append(kw) or
                        subprocess.CompletedProcess(argv, 0, b"", b""))
    adb_mod.Adb(adb_path="adb").run("devices")
    assert "creationflags" not in calls[0]


def test_the_phone_clock_is_read_before_the_collector_is_staged(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    responses = {"cat /proc/uptime": (0, "3723.45 7000.10\n+0000\n2026-11-08T12:00:00Z\n", ""),
                 **rooted_device(path.read_bytes())}
    runner = fake_runner(responses)
    record = acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", echo=lambda line: None)
    clock = record["clock"]
    assert (clock["uptime_seconds"], clock["utc_offset"], clock["device_utc"]) == (3723.45, "+0000", "2026-11-08T12:00:00Z")
    assert clock["host_utc"]
    saved = json.loads((tmp_path / "acq" / "acquisition.json").read_text(encoding="utf-8"))
    assert saved["clock"]["uptime_seconds"] == 3723.45
    clock_call = next(i for i, c in enumerate(runner.calls) if "cat /proc/uptime" in " ".join(c))
    push_call = next(i for i, c in enumerate(runner.calls) if "push" in c)
    assert clock_call < push_call
    assert all("su" not in c for c in runner.calls[clock_call])


def test_an_unreadable_clock_is_recorded_as_unknown():
    from unbreakableforensics.collect.acquire import parse_clock
    assert parse_clock("", "2026-11-08T12:00:00Z") == {"uptime_seconds": None, "utc_offset": None, "device_utc": None,
                                                       "host_utc": "2026-11-08T12:00:00Z",
                                                       "device_minus_host_seconds": None}
    odd = parse_clock("not a number\n+01\nyesterday\n", "h")
    assert (odd["uptime_seconds"], odd["utc_offset"], odd["device_utc"]) == (None, None, None)
    summer = parse_clock("12.5 1.0\n+0100\n2026-07-01T10:00:00Z\n", "h")
    assert (summer["uptime_seconds"], summer["utc_offset"]) == (12.5, "+0100")


def disk_device(image_bytes: bytes, device_hash=None):
    """A rooted fake device for disk mode: pull writes image_bytes; device_hash answers the hash command."""
    responses = {}
    if device_hash is not None:
        responses.update(device_hash)
    responses.update(rooted_device(b""))

    def pull(argv, stdout):
        with open(argv[-1], "wb") as handle:
            handle.write(image_bytes)
        return (0, "1 file pulled\n", "")

    responses["pull"] = pull
    return responses


def test_disk_mode_deletes_the_device_copy_only_after_the_hashes_match(fake_runner, fixture_image, binary, tmp_path):
    path, manifest = fixture_image
    digest = manifest["image_sha256"]
    responses = disk_device(path.read_bytes(), {
        "sha256sum /data/local/tmp/memory.lime": (0, f"{digest}  /data/local/tmp/memory.lime\n", "")})
    runner = fake_runner(responses)
    record = acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", mode="disk", echo=lambda line: None)
    check = record["device_hash"]
    assert check["device_sha256"] == digest and check["local_sha256"] == digest
    assert check["command"] == "sha256sum" and check["match"] is True
    hash_call = next(i for i, c in enumerate(runner.calls) if "sha256sum /data/local/tmp/memory.lime" in " ".join(c))
    rm_call = next(i for i, c in enumerate(runner.calls) if "rm -f /data/local/tmp/memory.lime" in " ".join(c))
    assert hash_call < rm_call
    assert "device-image-removed" in [s["step"] for s in record["steps"]]
    assert not record.get("partial_reasons")
    saved = json.loads((tmp_path / "acq" / "acquisition.json").read_text(encoding="utf-8"))
    assert saved["device_hash"]["device_sha256"] == digest


def test_disk_mode_keeps_the_device_copy_when_the_hashes_differ(fake_runner, fixture_image, binary, tmp_path):
    path, manifest = fixture_image
    other = "0" * 64
    responses = disk_device(path.read_bytes(), {
        "sha256sum /data/local/tmp/memory.lime": (0, f"{other}  /data/local/tmp/memory.lime\n", "")})
    runner = fake_runner(responses)
    record = acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", mode="disk", echo=lambda line: None)
    assert not runner.ran("rm -f /data/local/tmp/memory.lime")
    assert record["device_hash"]["device_sha256"] == other
    assert record["device_hash"]["local_sha256"] == manifest["image_sha256"]
    assert record["device_hash"]["match"] is False
    assert any("device copy was kept" in w and "differs" in w for w in record["warnings"])
    assert record["partial_reasons"]
    assert "device-image-kept" in [s["step"] for s in record["steps"]]


def test_disk_mode_keeps_the_device_copy_when_it_cannot_be_hashed(fake_runner, fixture_image, binary, tmp_path):
    path, manifest = fixture_image
    responses = disk_device(path.read_bytes(), {
        "sha256sum": (127, "", "sha256sum: inaccessible or not found\n")})
    runner = fake_runner(responses)
    record = acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", mode="disk", echo=lambda line: None)
    assert runner.ran("toybox sha256sum /data/local/tmp/memory.lime")
    assert not runner.ran("rm -f /data/local/tmp/memory.lime")
    check = record["device_hash"]
    assert check["device_sha256"] is None and check["command"] is None and check["match"] is None
    assert check["local_sha256"] == manifest["image_sha256"]
    assert any("device copy was kept" in w and "could not be computed" in w for w in record["warnings"])
    assert record["partial_reasons"]


def test_disk_mode_falls_back_to_toybox_and_records_it(fake_runner, fixture_image, binary, tmp_path):
    path, manifest = fixture_image
    digest = manifest["image_sha256"]
    responses = disk_device(path.read_bytes(), {
        "toybox sha256sum": (0, f"{digest}  /data/local/tmp/memory.lime\n", ""),
        "sha256sum": (127, "", "not found\n")})
    runner = fake_runner(responses)
    record = acquire_lemon(Adb(runner=runner), binary, tmp_path / "acq", mode="disk", echo=lambda line: None)
    assert record["device_hash"]["command"] == "toybox sha256sum" and record["device_hash"]["match"] is True
    assert runner.ran("rm -f /data/local/tmp/memory.lime")


def test_a_non_zero_lemon_exit_adds_a_warning(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    responses = disk_device(path.read_bytes(), {"-d /data/local/tmp/memory.lime": (3, "", "partial dump\n")})
    record = acquire_lemon(Adb(runner=fake_runner(responses)), binary, tmp_path / "acq", mode="disk",
                           echo=lambda line: None)
    assert record["lemon_returncode"] == 3
    assert any("LEMON exited with code 3" in w for w in record["warnings"])


def test_a_zero_lemon_exit_adds_no_exit_warning(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    record = acquire_lemon(Adb(runner=fake_runner(rooted_device(path.read_bytes()))), binary, tmp_path / "acq",
                           echo=lambda line: None)
    assert record["lemon_returncode"] == 0
    assert not any("LEMON exited" in w for w in record["warnings"])


def test_the_serial_number_is_not_recorded_in_the_adb_history(fake_runner, fixture_image, binary, tmp_path):
    path, _ = fixture_image
    serial = "SERIAL0123456789"
    runner = fake_runner(rooted_device(path.read_bytes()))
    record = acquire_lemon(Adb(serial=serial, runner=runner), binary, tmp_path / "acq", echo=lambda line: None)
    assert runner.ran(serial)  # adb was still told which device to use
    assert serial not in json.dumps(record["adb_history"])
    assert any("(serial not recorded)" in entry["argv"] for entry in record["adb_history"])
    saved = json.loads((tmp_path / "acq" / "acquisition.json").read_text(encoding="utf-8"))
    assert serial not in json.dumps(saved["adb_history"])


def test_the_profile_reader_names_crlf_as_the_likely_cause_of_a_bad_btf_file():
    import struct

    from unbreakableforensics.kernel import profile as profile_mod

    header = struct.pack("<HBBI", 0xEB9F, 1, 0, 24) + struct.pack("<IIII", 0, 8, 8, 4)
    good = header + b"\x00" * 8 + b"\x00abc"
    corrupted = good.replace(b"\x00\x00\x00\x00", b"\r\n\x00\x00", 1) + b"\r\n"
    with pytest.raises(profile_mod.ProfileError, match="CRLF"):
        profile_mod._btf_file_candidates(None, corrupted)


def _record(**extra):
    record = {"partial_reasons": [], "lemon_returncode": 0, "warnings": [], "steps": [],
              "coverage": {"coverage": 1.0, "covered_bytes": 100, "expected_bytes": 100, "ranges": []}}
    record.update(extra)
    return record


def test_a_whole_capture_has_no_partial_reasons():
    from unbreakableforensics.collect.acquire import partial_reasons_of

    assert partial_reasons_of(_record()) == []


def test_partial_reasons_come_from_the_record_the_collector_and_the_coverage():
    from unbreakableforensics.collect.acquire import partial_reasons_of

    record = _record(partial_reasons=["stream: stream stopped after 5,000 bytes"], lemon_returncode=3,
                     coverage={"coverage": 0.5, "covered_bytes": 50, "expected_bytes": 100,
                               "ranges": [{"start": 0x48000000, "end": 0x4803FFFF, "complete": False}]})
    reasons = partial_reasons_of(record)
    assert reasons[0] == "stream: stream stopped after 5,000 bytes"
    assert any("LEMON exited with code 3" in r for r in reasons)
    assert any("ranges not complete: 0x48000000-0x4803ffff" in r for r in reasons)


def test_an_older_record_gives_the_collector_code_only_as_a_step():
    from unbreakableforensics.collect.acquire import partial_reasons_of

    record = _record(steps=[{"step": "lemon-finished", "returncode": 1}])
    del record["lemon_returncode"]
    assert any("LEMON exited with code 1" in r for r in partial_reasons_of(record))


def test_acquire_returns_its_own_exit_code_for_a_partial_capture(monkeypatch, capsys, tmp_path):
    from unbreakableforensics import cli
    from unbreakableforensics.collect import acquire as acquire_mod

    image = {"path": str(tmp_path / "memory.lime"), "bytes": 10, "sha256": "0" * 64}
    monkeypatch.setattr(acquire_mod, "acquire_lemon", lambda *a, **k: _record(image=image, lemon_returncode=2))
    assert cli.main(["acquire", "lemon", "--binary", "lemon.core.aarch64", "--out", str(tmp_path / "acq")]) == cli.EXIT_PARTIAL
    assert "partial: LEMON exited with code 2" in capsys.readouterr().out
    monkeypatch.setattr(acquire_mod, "acquire_lemon", lambda *a, **k: _record(image=image))
    assert cli.main(["acquire", "lemon", "--binary", "lemon.core.aarch64", "--out", str(tmp_path / "acq2")]) == cli.EXIT_OK
