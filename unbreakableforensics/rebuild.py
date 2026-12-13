"""rebuild: set up an Android Studio emulator that looks like the captured phone and load copies of its files.

This is a reconstruction for viewing, not the phone. A RAM image cannot be
loaded into an emulator: the phone's processor, kernel and hardware differ
from the emulator's, so the programs that were running cannot be started
again from it. What this does:

1. reads the phone's Android version and model (phone-capture's
   ``capture.json``) and its RAM size (the RAM capture's ``acquisition.json``);
2. finds the Android SDK that Android Studio installed, and the matching
   ``google_apis`` system image (which allows ``adb root``);
3. creates a new emulator (AVD) with that Android version and RAM size, in
   the rebuild folder, and starts it;
4. checks that the device it is about to write to is that emulator, and
   refuses anything else, so the real phone is never written to;
5. copies the collected app files from the phone run into the same places on
   the emulator, for the apps the emulator has, and restarts it;
6. writes ``rebuild.json`` (what was done, with the SHA-256 of every file
   copied), ``running-at-capture.csv`` (the processes the RAM map found) and
   ``README-REBUILD.txt``.

The phone run and the RAM run are only read. Files are copied from the
phone run's ``files/`` folder, never moved.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable

from . import build_commit, tool_id
from .collect.acquire import DEVICE_DIR
from . import jsonfile

FORMAT = "unbreakableforensics-rebuild/1"
TAG = "google_apis"
DEFAULT_RAM_MB = 4096
MAX_RAM_MB = 8192
FIRST_PORT = 5584
TMP = f"{DEVICE_DIR}/uf-rebuild"  # the same staging folder the LEMON capture uses
LABEL = ("A reconstruction from copies, made by Unbreakable Forensics. This emulator is not the phone: it has the "
         "phone's Android version and RAM size and copies of some of its app files. Nothing from the RAM image "
         "is running in it.")
# System files that are safe to copy into a new emulator. Others (settings,
# accounts, package lists) could stop it from starting.
SYSTEM_RESTORE = (
    "/data/misc/apexdata/com.android.wifi/WifiConfigStore.xml",
    "/data/misc_ce/0/apexdata/com.android.wifi/WifiConfigStore.xml",
    "/data/misc/wifi/WifiConfigStore.xml",
    "/data/misc/bluedroid/bt_config.conf",
)


class RebuildError(RuntimeError):
    """The SDK, the system image or the emulator is missing, or the target is not an emulator."""


def _exe(name: str, windows_suffix: str) -> str:
    return name + windows_suffix if sys.platform.startswith("win") else name


@dataclass
class Sdk:
    root: Path
    adb: Path
    emulator: Path
    sdkmanager: Path | None
    avdmanager: Path | None


def sdk_roots(env=None) -> list[Path]:
    """Where Android Studio puts the SDK, in the order they are tried."""
    env = os.environ if env is None else env
    roots = [env.get("ANDROID_SDK_ROOT"), env.get("ANDROID_HOME")]
    if env.get("LOCALAPPDATA"):
        roots.append(str(Path(env["LOCALAPPDATA"]) / "Android" / "Sdk"))
    home = Path(env.get("USERPROFILE") or env.get("HOME") or Path.home())
    roots += [str(home / "Android" / "Sdk"), str(home / "Library" / "Android" / "sdk")]
    return [Path(r) for r in roots if r]


def _tool(root: Path, name: str) -> Path | None:
    script = _exe(name, ".bat")
    for folder in (root / "cmdline-tools" / "latest" / "bin", root / "tools" / "bin"):
        if (folder / script).is_file():
            return folder / script
    tools = root / "cmdline-tools"
    if tools.is_dir():
        for folder in sorted(tools.iterdir(), reverse=True):
            if (folder / "bin" / script).is_file():
                return folder / "bin" / script
    return None


def find_sdk(explicit: str | None = None, env=None) -> Sdk:
    roots = [Path(explicit)] if explicit else sdk_roots(env)
    for root in roots:
        adb = root / "platform-tools" / _exe("adb", ".exe")
        emulator = root / "emulator" / _exe("emulator", ".exe")
        if adb.is_file() and emulator.is_file():
            return Sdk(root, adb, emulator, _tool(root, "sdkmanager"), _tool(root, "avdmanager"))
    where = explicit or ", ".join(str(r) for r in roots)
    raise RebuildError(f"no Android SDK with platform-tools and the emulator was found ({where}). Install Android "
                       "Studio, then in its SDK Manager install Android Emulator, Android SDK Platform-Tools and "
                       "Android SDK Command-line Tools, or pass --sdk with the SDK folder.")


def host_abi(machine: str | None = None) -> str:
    machine = (machine or platform.machine()).lower()
    return "arm64-v8a" if machine in ("arm64", "aarch64", "armv8") else "x86_64"


def image_package(api: int, abi: str) -> str:
    return f"system-images;android-{api};{TAG};{abi}"


def image_folder(sdk_root: Path, api: int, abi: str) -> Path:
    return Path(sdk_root) / "system-images" / f"android-{api}" / TAG / abi


def ram_mb(ram_bytes: int | None, override: int | None = None) -> int:
    """The emulator's RAM: the phone's, in MiB, rounded to 512, at least 2048 and at most 8192 unless given."""
    if override:
        return int(override)
    if not ram_bytes:
        return DEFAULT_RAM_MB
    mb = int(round(ram_bytes / (1 << 20) / 512.0)) * 512
    return max(2048, min(MAX_RAM_MB, mb))


def device_id(model: str, available: list[str]) -> str:
    """The emulator hardware profile closest to the phone's model ("Pixel 6a" gives pixel_6a), else "pixel"."""
    wanted = "_".join(model.lower().split())
    if wanted and wanted in available:
        return wanted
    return "pixel" if "pixel" in available or not available else available[0]


def _read_json(path: Path) -> dict:
    try:
        data = jsonfile.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def locate(source: str | Path, phone: str | Path | None = None) -> tuple[Path, Path]:
    """(RAM run, phone run) from a combined folder, its viewer.sqlite, or a RAM run with ``phone``."""
    source = Path(source)
    if source.is_file() or source.suffix == ".sqlite":
        source = source.parent
    combined = _read_json(source / "combined.json")
    if combined:
        ram_run = (source / combined.get("ram_run_path", "..")).resolve()
        if phone is None:
            given = combined.get("phone_run_path")
            if not given:
                raise RebuildError("combined.json does not say where the phone run is (made before 0.38.0); "
                                   "pass --phone with the phone run folder")
            phone = (source / given).resolve()
    else:
        ram_run = source
    if phone is None:
        raise RebuildError(f"{source} is not a combined folder; pass --phone with the phone run folder")
    phone = Path(phone)
    if not (phone / "phone.json").is_file() or not (phone / "files.csv").is_file():
        raise RebuildError(f"{phone} is not a phone run (it has no phone.json and files.csv)")
    return ram_run, phone


def targets(ram_run: Path, phone_run: Path, api: int | None = None) -> dict:
    """What the emulator should be like: Android version, model and RAM size, with where each came from."""
    capture = _read_json(phone_run.parent / "01-capture" / "capture.json")
    device = capture.get("device") or {}
    found = {"release": device.get("ro.build.version.release", ""), "model": device.get("ro.product.model", ""),
             "manufacturer": device.get("ro.product.manufacturer", ""), "api": None, "api_from": "",
             "ram_bytes": None, "ram_from": ""}
    if api:
        found.update(api=int(api), api_from="--api")
    elif str(device.get("ro.build.version.sdk", "")).isdigit():
        found.update(api=int(device["ro.build.version.sdk"]), api_from="phone capture.json")
    for record in sorted(Path(ram_run).rglob("acquisition.json")):
        expected = (_read_json(record).get("coverage") or {}).get("expected_bytes")
        if isinstance(expected, int) and expected > 0:
            found.update(ram_bytes=expected, ram_from=str(record.relative_to(ram_run)))
            break
    if found["api"] is None:
        raise RebuildError("the phone's Android API level is not known (no capture.json beside the phone run); "
                           "pass --api, for example --api 36 for Android 16")
    return found


def processes(ram_run: Path) -> list[dict]:
    """The user-space processes the RAM map found, from the newest processes.csv."""
    files = [p for p in Path(ram_run).rglob("processes.csv")
             if not any(part.startswith(("viewer-", "combined-", "rebuild-")) for part in p.relative_to(ram_run).parts)]
    if not files:
        return []
    rows = []
    with open(sorted(files)[-1], newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if row.get("kernel_thread", "no") != "yes":
                rows.append({k: row.get(k, "") for k in ("pid", "ppid", "name", "uid", "state", "threads")})
    return rows


def package_of(phone_path: str) -> str | None:
    """The app package a /data path belongs to, or None for a system file."""
    parts = PurePosixPath(phone_path).parts
    if len(parts) > 3 and parts[1] == "data" and parts[2] == "data":
        return parts[3]
    if len(parts) > 4 and parts[1] == "data" and parts[2] in ("user", "user_de") and parts[3].isdigit():
        return parts[4]
    return None


def owner_folder(phone_path: str) -> str | None:
    parts = PurePosixPath(phone_path).parts
    if package_of(phone_path) is None:
        return None
    return str(PurePosixPath(*parts[:4])) if parts[2] == "data" else str(PurePosixPath(*parts[:5]))


def plan_files(phone_run: Path, installed: set[str]) -> tuple[list[dict], list[dict]]:
    """(files to copy, files left out with the reason)."""
    copy, skipped = [], []
    with open(phone_run / "files.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    for row in rows:
        path = row.get("phone_path", "")
        saved = row.get("saved_as", "")
        local = phone_run / saved if saved else None
        item = {"phone_path": path, "artefact": row.get("artefact", ""), "local": str(local) if local else ""}
        package = package_of(path)
        if not path.startswith("/data/") or ".." in PurePosixPath(path).parts:
            skipped.append({**item, "reason": "not a /data path"})
        elif local is None or not local.is_file() or ".." in Path(saved).parts:
            skipped.append({**item, "reason": "the copy is not in the phone run"})
        elif row.get("sha256") and sha256(local) != row["sha256"]:
            skipped.append({**item, "reason": "the copy's SHA-256 does not match files.csv, so it was not used"})
        elif package is None:
            if path in SYSTEM_RESTORE:
                copy.append({**item, "package": ""})
            else:
                skipped.append({**item, "reason": "system file, not copied (it could stop the emulator starting)"})
        elif package not in installed:
            skipped.append({**item, "reason": f"{package} is not installed on the emulator; install the app, "
                                              "then run rebuild again"})
        else:
            copy.append({**item, "package": package})
    return copy, skipped


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


Runner = Callable[..., subprocess.CompletedProcess]


def _run(argv: list[str], timeout: float | None = 600, input_text: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(argv, input=input_text.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout)


def _start(argv: list[str], log_path: Path):
    log = open(log_path, "ab")
    options = {"stdin": subprocess.DEVNULL, "stdout": log, "stderr": subprocess.STDOUT, "close_fds": True}
    if sys.platform.startswith("win"):
        options["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        options["start_new_session"] = True
    return subprocess.Popen(argv, **options)


@dataclass
class Rebuild:
    sdk: Sdk
    out: Path
    dry_run: bool = False
    run: Runner = _run
    start: Callable = _start
    sleep: Callable[[float], None] = time.sleep
    echo: Callable[[str], None] = print
    boot_timeout: float = 900
    history: list[dict] = field(default_factory=list)
    serial: str = ""

    def cmd(self, argv: list[str], check: bool = True, timeout: float | None = 600, input_text: str = "") -> str:
        argv = [str(a) for a in argv]
        shown = " ".join(shlex.quote(a) for a in argv)
        if self.dry_run:
            self.echo("[dry run] " + shown)
            self.history.append({"argv": argv, "dry_run": True})
            return ""
        try:
            proc = self.run(argv, timeout=timeout, input_text=input_text)
        except FileNotFoundError:
            raise RebuildError(f"could not run {argv[0]}") from None
        except subprocess.TimeoutExpired:
            raise RebuildError(f"timed out: {shown}") from None
        out = (proc.stdout or b"").decode("utf-8", "replace")
        self.history.append({"argv": argv, "returncode": proc.returncode})
        if check and proc.returncode != 0:
            err = (proc.stderr or b"").decode("utf-8", "replace").strip()
            raise RebuildError(f"{shown} exited with {proc.returncode}\n{err or out.strip()}")
        return out

    def adb(self, *args: str, check: bool = True, timeout: float | None = 600) -> str:
        return self.cmd([self.sdk.adb, "-s", self.serial, *args], check=check, timeout=timeout)

    def root_shell(self, command: str, check: bool = True) -> str:
        return self.adb("shell", command, check=check)

    # --- steps --------------------------------------------------------------

    def ensure_image(self, api: int, abi: str, install: bool) -> str:
        package = image_package(api, abi)
        if self.dry_run or image_folder(self.sdk.root, api, abi).is_dir():
            return package
        if not install:
            raise RebuildError(f"the system image {package} is not installed. Install it in Android Studio's SDK "
                               "Manager (SDK Platforms, show package details, \"Google APIs\" image), or run "
                               "rebuild again with --install-image")
        if self.sdk.sdkmanager is None:
            raise RebuildError("Android SDK Command-line Tools are not installed, so the image cannot be installed "
                               "from here; install it in Android Studio's SDK Manager")
        self.echo(f"installing {package} with sdkmanager (its licences must already be accepted)")
        self.cmd([self.sdk.sdkmanager, package], timeout=3600)
        return package

    def create_avd(self, name: str, package: str, model: str, ram: int) -> Path:
        if self.sdk.avdmanager is None and not self.dry_run:
            raise RebuildError("Android SDK Command-line Tools (avdmanager) are not installed; install them in "
                               "Android Studio's SDK Manager, SDK Tools tab")
        manager = self.sdk.avdmanager or Path("avdmanager")
        listing = self.cmd([manager, "list", "device", "-c"], check=False)
        hardware = device_id(model, [line.strip() for line in listing.splitlines() if line.strip()])
        folder = self.out / "avd"
        self.cmd([manager, "create", "avd", "-n", name, "-k", package, "-d", hardware, "-p", folder],
                 input_text="no\n")
        if not self.dry_run:
            config = folder / "config.ini"
            lines = [line for line in config.read_text(encoding="utf-8").splitlines()
                     if not line.startswith(("hw.ramSize", "disk.dataPartition.size", "hw.keyboard"))]
            lines += [f"hw.ramSize={ram}", "disk.dataPartition.size=8G", "hw.keyboard=yes"]
            config.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return folder

    def free_port(self) -> int:
        listed = self.cmd([self.sdk.adb, "devices"], check=False)
        used = {line.split()[0] for line in listed.splitlines() if line.startswith("emulator-")}
        for port in range(FIRST_PORT, 5600, 2):
            if f"emulator-{port}" not in used:
                return port
        raise RebuildError("no free emulator port between 5584 and 5598; close another emulator")

    def boot(self, name: str) -> None:
        port = self.free_port()
        self.serial = f"emulator-{port}"
        argv = [str(self.sdk.emulator), "-avd", name, "-port", str(port), "-no-snapshot", "-no-boot-anim"]
        if self.dry_run:
            self.echo("[dry run] " + " ".join(shlex.quote(a) for a in argv))
        else:
            self.start(argv, self.out / "emulator.log")
        self.history.append({"argv": argv, "started": True})
        self.wait_for_boot()

    def wait_for_boot(self) -> None:
        self.adb("wait-for-device", timeout=self.boot_timeout)
        if self.dry_run:
            return
        waited = 0.0
        while waited < self.boot_timeout:
            if self.adb("shell", "getprop sys.boot_completed", check=False).strip() == "1":
                return
            self.sleep(5)
            waited += 5
        raise RebuildError(f"the emulator did not finish starting within {int(self.boot_timeout)} s; see emulator.log")

    def make_root(self) -> None:
        self.adb("root", check=False)
        self.sleep(3)
        self.adb("wait-for-device", timeout=self.boot_timeout)

    def check_emulator(self) -> None:
        """Refuse to write unless the device is this emulator. The real phone is never written to."""
        if self.dry_run:
            return
        qemu = self.adb("shell", "getprop ro.kernel.qemu; getprop ro.boot.qemu", check=False).split()
        if not self.serial.startswith("emulator-") or "1" not in qemu:
            raise RebuildError(f"{self.serial} does not report itself as an emulator; nothing was copied")
        if self.adb("shell", "id -u", check=False).strip() != "0":
            raise RebuildError("adb root did not work on the emulator; use a Google APIs image, not Google Play")

    def installed(self) -> set[str]:
        listing = self.adb("shell", "pm list packages", check=False)
        return {line.split(":", 1)[1].strip() for line in listing.splitlines() if line.startswith("package:")}

    def copy(self, items: list[dict]) -> list[dict]:
        done = []
        self.root_shell(f"rm -rf {TMP} && mkdir -p {TMP}")
        for package in sorted({i["package"] for i in items if i["package"]}):
            self.root_shell(f"am force-stop {shlex.quote(package)}", check=False)
        names = {i["phone_path"] for i in items}
        for number, item in enumerate(items):
            local = Path(item["local"])
            dest = item["phone_path"]
            staged = f"{TMP}/{number}"
            self.adb("push", str(local), staged)
            owner = owner_folder(dest)
            parent = shlex.quote(str(PurePosixPath(dest).parent))
            quoted = shlex.quote(dest)
            stale = []
            if PurePosixPath(dest).suffix.lower() not in (".xml", ".conf", ".bak", ".txt", ".json"):
                stale = [s for s in (dest + "-wal", dest + "-shm", dest + "-journal") if s not in names]
            steps = [f"mkdir -p {parent}"]
            steps += [f"rm -f {shlex.quote(s)}" for s in stale]
            steps.append(f"cp {staged} {quoted}")
            if owner:
                ids = f"$(stat -c %u:%g {shlex.quote(owner)})"
                steps += [f"chown {ids} {parent} {quoted}", f"chmod 660 {quoted}"]
            else:
                steps += [f"chown $(stat -c %u:%g {parent}) {quoted}", f"chmod 600 {quoted}"]
            steps.append(f"restorecon {parent} {quoted} 2>/dev/null; true")
            self.root_shell(" && ".join(steps))
            done.append({"phone_path": dest, "artefact": item["artefact"], "package": item["package"],
                         "sha256": "" if self.dry_run else sha256(local)})
        self.root_shell(f"rm -rf {TMP}", check=False)
        return done

    def restart(self) -> None:
        self.adb("reboot", check=False)
        self.sleep(5)
        self.wait_for_boot()


def default_out(ram_run: Path) -> Path:
    return Path(ram_run) / time.strftime("rebuild-%Y%m%d-%H%M%S")


def rebuild(source: str | Path, phone: str | Path | None = None, out_dir: str | Path | None = None,
            sdk_path: str | None = None, api: int | None = None, ram_override: int | None = None,
            install_image: bool = False, dry_run: bool = False, sdk: Sdk | None = None, **hooks) -> dict:
    ram_run, phone_run = locate(source, phone)
    wanted = targets(ram_run, phone_run, api)
    sdk = sdk or find_sdk(sdk_path)
    out = Path(out_dir) if out_dir else default_out(ram_run)
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise RebuildError(f"{out} already exists and is not an empty folder; choose a new folder")
    if not dry_run:
        out.mkdir(parents=True, exist_ok=True)
    job = Rebuild(sdk, out, dry_run=dry_run, **hooks)
    abi = host_abi()
    ram = ram_mb(wanted["ram_bytes"], ram_override)
    name = "UF-rebuild-" + out.name.replace("rebuild-", "")
    package = job.ensure_image(wanted["api"], abi, install_image)
    job.create_avd(name, package, wanted["model"], ram)
    job.boot(name)
    job.make_root()
    job.check_emulator()
    installed = set() if dry_run else job.installed()
    items, skipped = plan_files(phone_run, installed)
    if dry_run:
        items, skipped = plan_files(phone_run, {i for i in (package_of(r["phone_path"]) for r in _files(phone_run)) if i})
    copied = job.copy(items)
    job.restart()
    running = processes(ram_run)
    record = {
        "format": FORMAT, "tool": tool_id(), "commit": build_commit() or "",
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "label": LABEL,
        "ram_run": ram_run.name, "phone_run": phone_run.name,
        "phone": {k: wanted[k] for k in ("manufacturer", "model", "release", "api", "api_from", "ram_bytes", "ram_from")},
        "emulator": {"avd": name, "avd_folder": "avd", "system_image": package, "abi": abi, "ram_mb": ram,
                     "serial": job.serial},
        "copied": copied, "not_copied": [{k: v for k, v in s.items() if k != "local"} for s in skipped],
        "running_at_capture": len(running),
        "commands": [{**h, "argv": [Path(h["argv"][0]).name, *h["argv"][1:]]} for h in job.history],
        "dry_run": dry_run,
    }
    if not dry_run:
        _write(out, record, running)
    return {**record, "out": str(out)}


def _files(phone_run: Path) -> list[dict]:
    with open(phone_run / "files.csv", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def _write(out: Path, record: dict, running: list[dict]) -> None:
    (out / "rebuild.json").write_text(json.dumps(record, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    with open(out / "running-at-capture.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["pid", "ppid", "name", "uid", "state", "threads"])
        writer.writeheader()
        writer.writerows(running)
    lines = [LABEL, "", f"Emulator: {record['emulator']['avd']} ({record['emulator']['system_image']}, "
             f"{record['emulator']['ram_mb']} MiB RAM). Open it from Android Studio's Device Manager, or it is "
             "already running.", "",
             f"Files copied into it: {len(record['copied'])}. Not copied: {len(record['not_copied'])} "
             "(see rebuild.json for each reason).", "",
             f"Processes running at the capture, from the RAM map: {record['running_at_capture']} "
             "(running-at-capture.csv). They are listed, not started: a RAM image cannot be run in an emulator.", "",
             "An app may change or replace a copied database when it opens it, for example to upgrade it to its "
             "own version. The phone run's files are the evidence; the emulator is only for viewing."]
    (out / "README-REBUILD.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
