"""rebuild: every test uses made-up runs and a stand-in for the SDK's programs. No emulator is started."""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from unbreakableforensics import rebuild

SMS = "/data/data/com.android.providers.telephony/databases/mmssms.db"
WIFI = "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml"
SETTINGS = "/data/system/users/0/settings_secure.xml"
CHAT = "/data/data/com.whatsapp/databases/msgstore.db"


def make_runs(tmp_path: Path, sdk_level: str = "36") -> Path:
    ram = tmp_path / "case"
    (ram / "01-capture").mkdir(parents=True)
    (ram / "01-capture" / "acquisition.json").write_text(json.dumps({"coverage": {"expected_bytes": 6 << 30}}))
    (ram / "09-ram-map").mkdir()
    (ram / "09-ram-map" / "processes.csv").write_text(
        "pid,ppid,name,uid,state,threads,kernel_thread\n1,0,init,0,S,1,no\n2,0,kthreadd,0,S,1,yes\n"
        "900,1,com.whatsapp,10150,S,40,no\n")
    phone = ram / "02-phone"
    (phone / "01-capture").mkdir(parents=True)
    (phone / "01-capture" / "capture.json").write_text(json.dumps({"device": {
        "ro.product.model": "Pixel 6a", "ro.build.version.release": "16", "ro.build.version.sdk": sdk_level}}))
    run = phone / "02-processing"
    rows = []
    for path, body in ((SMS, b"sqlite"), (WIFI, b"<xml/>"), (SETTINGS, b"<x/>"), (CHAT, b"chat")):
        saved = "files" + path
        (run / saved).parent.mkdir(parents=True, exist_ok=True)
        (run / saved).write_bytes(body)
        rows.append({"artefact": "a", "phone_path": path, "saved_as": saved, "sha256": hashlib.sha256(body).hexdigest()})
    with open(run / "files.csv", "w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=["artefact", "phone_path", "saved_as", "sha256"])
        writer.writeheader()
        writer.writerows(rows)
    (run / "phone.json").write_text("{}")
    combined = ram / "combined-20261127-120000"
    combined.mkdir()
    (combined / "combined.json").write_text(json.dumps({"ram_run_path": "..", "phone_run_path": "../02-phone/02-processing"}))
    return combined


def make_sdk(tmp_path: Path, image: bool = True) -> rebuild.Sdk:
    root = tmp_path / "sdk"
    for part in ("platform-tools/adb", "emulator/emulator", "cmdline-tools/latest/bin/avdmanager",
                 "cmdline-tools/latest/bin/sdkmanager"):
        (root / part).parent.mkdir(parents=True, exist_ok=True)
        (root / part).write_text("")
    if image:
        rebuild.image_folder(root, 36, rebuild.host_abi()).mkdir(parents=True)
    return rebuild.Sdk(root, root / "platform-tools/adb", root / "emulator/emulator",
                       root / "cmdline-tools/latest/bin/sdkmanager", root / "cmdline-tools/latest/bin/avdmanager")


class FakeSdk:
    def __init__(self, qemu: str = "1"):
        self.calls: list[list[str]] = []
        self.started: list[list[str]] = []
        self.qemu = qemu

    def run(self, argv, timeout=None, input_text=""):
        self.calls.append(list(argv))
        joined = " ".join(argv)
        out = ""
        if "list device" in joined:
            out = "pixel\npixel_6a\n"
        elif "create avd" in joined:
            folder = Path(argv[argv.index("-p") + 1])
            folder.mkdir(parents=True)
            (folder / "config.ini").write_text("hw.ramSize=1536\nhw.lcd.density=420\n")
        elif "sys.boot_completed" in joined:
            out = "1"
        elif "ro.kernel.qemu" in joined:
            out = self.qemu
        elif joined.endswith("id -u"):
            out = "0"
        elif "pm list packages" in joined:
            out = "package:com.android.providers.telephony\npackage:com.android.settings\n"
        return subprocess.CompletedProcess(argv, 0, out.encode(), b"")

    def start(self, argv, log_path):
        self.started.append(list(argv))

    def ran(self, fragment: str) -> bool:
        return any(fragment in " ".join(call) for call in self.calls)


def run_rebuild(tmp_path, fake, **kwargs):
    combined = make_runs(tmp_path)
    return combined, rebuild.rebuild(combined, sdk=make_sdk(tmp_path), run=fake.run, start=fake.start,
                                     sleep=lambda s: None, echo=lambda s: None, **kwargs)


def test_the_emulator_matches_the_phone_and_only_installed_apps_get_their_files(tmp_path):
    fake = FakeSdk()
    combined, record = run_rebuild(tmp_path, fake)
    out = Path(record["out"])
    assert out.parent == combined.parent and out.name.startswith("rebuild-")
    assert record["emulator"]["system_image"] == f"system-images;android-36;google_apis;{rebuild.host_abi()}"
    assert record["emulator"]["ram_mb"] == 6144
    assert "hw.ramSize=6144" in (out / "avd" / "config.ini").read_text()
    assert fake.ran("-d pixel_6a")
    assert fake.started and "-no-snapshot" in fake.started[0]
    copied = {item["phone_path"] for item in record["copied"]}
    assert copied == {SMS, WIFI}
    reasons = {item["phone_path"]: item["reason"] for item in record["not_copied"]}
    assert "not installed" in reasons[CHAT] and "system file" in reasons[SETTINGS]
    assert all(len(item["sha256"]) == 64 for item in record["copied"])
    assert fake.ran(f"cp {rebuild.TMP}/0 {SMS}") and fake.ran("am force-stop com.android.providers.telephony")
    assert fake.ran("reboot")
    running = (out / "running-at-capture.csv").read_text()
    assert "com.whatsapp" in running and "kthreadd" not in running
    assert "not the phone" in (out / "README-REBUILD.txt").read_text()
    saved = json.loads((out / "rebuild.json").read_text())
    assert saved["format"] == rebuild.FORMAT and "serial" not in json.dumps(saved["phone"])


def test_nothing_is_copied_to_a_device_that_is_not_an_emulator(tmp_path):
    fake = FakeSdk(qemu="")
    with pytest.raises(rebuild.RebuildError, match="not report itself as an emulator"):
        run_rebuild(tmp_path, fake)
    assert not fake.ran(" push ") and not fake.ran(f"cp {rebuild.TMP}")


def test_a_missing_system_image_is_explained_and_only_installed_when_asked(tmp_path):
    combined = make_runs(tmp_path)
    fake = FakeSdk()
    sdk = make_sdk(tmp_path, image=False)
    with pytest.raises(rebuild.RebuildError, match="--install-image"):
        rebuild.rebuild(combined, sdk=sdk, run=fake.run, start=fake.start, sleep=lambda s: None, echo=lambda s: None)
    assert not fake.calls
    rebuild.rebuild(combined, sdk=sdk, run=fake.run, start=fake.start, sleep=lambda s: None, echo=lambda s: None,
                    install_image=True, out_dir=combined.parent / "rebuild-second")
    assert fake.calls[0][-1].startswith("system-images;android-36;google_apis;")


def test_a_dry_run_prints_commands_and_writes_nothing(tmp_path):
    combined = make_runs(tmp_path)
    shown: list[str] = []
    fake = FakeSdk()
    record = rebuild.rebuild(combined, sdk=make_sdk(tmp_path), dry_run=True, run=fake.run, start=fake.start,
                             sleep=lambda s: None, echo=shown.append)
    assert not fake.calls and not fake.started
    assert not Path(record["out"]).exists()
    assert any("create avd" in line for line in shown) and any(" push " in line for line in shown)


def test_sizes_packages_and_sdk_places():
    assert rebuild.ram_mb(None) == 4096 and rebuild.ram_mb(12 << 30) == 8192 and rebuild.ram_mb(1 << 30) == 2048
    assert rebuild.ram_mb(6 << 30, override=3000) == 3000
    assert rebuild.package_of("/data/user_de/0/com.android.providers.telephony/databases/x.db") == \
        "com.android.providers.telephony"
    assert rebuild.package_of(WIFI) is None
    assert rebuild.owner_folder(SMS) == "/data/data/com.android.providers.telephony"
    assert rebuild.device_id("Pixel 6a", ["pixel", "pixel_6a"]) == "pixel_6a"
    assert rebuild.device_id("CPH2449", ["pixel", "pixel_6a"]) == "pixel"
    assert rebuild.host_abi("AMD64") == "x86_64" and rebuild.host_abi("aarch64") == "arm64-v8a"
    roots = rebuild.sdk_roots({"LOCALAPPDATA": "C:/Users/x/AppData/Local", "HOME": "/home/x"})
    assert Path("C:/Users/x/AppData/Local/Android/Sdk") in roots
    from unbreakableforensics import bundle
    assert bundle.skipped(("02-phone", "files")) and bundle.skipped(("rebuild-20261127-120000",))
    assert not bundle.skipped(("02-sms",)) and not bundle.skipped(("12-phoneish",))


def test_an_old_combined_folder_or_unknown_android_version_asks_for_more(tmp_path):
    combined = make_runs(tmp_path, sdk_level="")
    with pytest.raises(rebuild.RebuildError, match="--api"):
        rebuild.targets(*rebuild.locate(combined))
    (combined / "combined.json").write_text(json.dumps({"ram_run": "case"}))
    with pytest.raises(rebuild.RebuildError, match="--phone"):
        rebuild.locate(combined)
    ram, phone = rebuild.locate(combined / "viewer.sqlite", combined.parent / "02-phone" / "02-processing")
    assert ram == combined.parent.resolve() and rebuild.targets(ram, phone, api=35)["api"] == 35


def test_a_copy_that_does_not_match_its_hash_is_not_used(tmp_path):
    combined = make_runs(tmp_path)
    phone = combined.parent / "02-phone" / "02-processing"
    (phone / "files" / SMS.lstrip("/")).write_bytes(b"changed")
    copy, skipped = rebuild.plan_files(phone, {"com.android.providers.telephony"})
    assert SMS not in {c["phone_path"] for c in copy}
    assert any("SHA-256" in s["reason"] for s in skipped if s["phone_path"] == SMS)
