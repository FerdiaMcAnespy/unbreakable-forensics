"""The device list and the requirement check for the capture route.

Listing devices runs ``adb devices -l`` on this PC, which asks the local adb
server; it sends nothing to a device. The requirement check does run commands
on the chosen device, always with ``-s <serial>``, and only when the examiner
presses Check requirements; the window lists them first (see
:data:`REQUIREMENT_COMMANDS`). Nothing here roots, unlocks or changes a device.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from ..collect.acquire import BATTERY_COMMAND, battery_warning, parse_battery
from ..collect.adb import Adb, AdbError
from .. import lemon_bundle
from ..kernel import profile as profile_mod
from ..kernel import releases

STATE_WORDS = {
    "device": "ready",
    "unauthorized": "unauthorised",
    "offline": "offline",
    "recovery": "in recovery mode",
    "sideload": "in sideload mode",
    "bootloader": "in the bootloader",
    "no": "no permission to use it",
    "authorizing": "waiting for authorisation",
    "connecting": "connecting",
}
DISCONNECTED = "disconnected"
MIN_KERNEL = (5, 5)
# The RAM map (kernel/rammap.py) refuses any release that kernel/releases.py does not accept; this check asks
# the same table.
RAM_MAP_ITEM = "RAM map: " + releases.accepted().replace(" and ", " or ")

# What Check requirements runs on the chosen device, shown before it runs.
REQUIREMENT_COMMANDS = [
    "adb -s <serial> shell getprop (model, Android version, CPU type)",
    "adb -s <serial> shell uname -r -m (kernel version and architecture)",
    "adb -s <serial> shell id -u, then su -c 'id -u' or su 0 id -u if needed (is root available? "
    "On a phone with Magisk this can show a root prompt on the screen)",
    "adb -s <serial> shell cat /proc/meminfo (RAM size, for the free-space check)",
    "adb -s <serial> shell dumpsys battery (battery level and whether the phone is on power; a warning only)",
]


@dataclass
class Device:
    serial: str
    state: str
    model: str = ""
    product: str = ""
    device: str = ""
    transport_id: str = ""

    @property
    def word(self) -> str:
        return STATE_WORDS.get(self.state, f"not usable ({self.state})")

    @property
    def ready(self) -> bool:
        return self.state == "device"

    def label(self) -> str:
        return f"{self.model or self.device or 'unknown model'} ({self.serial})"

    def record(self) -> dict:
        return {"serial": self.serial, "state": self.state, "model": self.model, "product": self.product,
                "device": self.device}


# Turning on USB debugging is done on the phone, by the person holding it: Android takes no command from a PC
# until it is on and the PC's key is accepted, so no program can switch it on from outside (that would need an
# exploit, which this tool does not use). These steps are shown in the window, chosen by what adb sees.
DEVELOPER_OPTIONS_PATHS = (
    ("Google Pixel and most phones", "Settings > About phone > Build number"),
    ("Samsung", "Settings > About phone > Software information > Build number"),
    ("OnePlus", "Settings > About device > Version > Build number"),
    ("Xiaomi, Redmi and POCO", "Settings > About phone > OS version (or MIUI version)"),
    ("Motorola", "Settings > About phone > Build number"),
)
TURN_ON_STEPS = (
    "Unlock the phone.",
    "Turn on Developer options: open the path for your phone below and tap that line seven times, entering the "
    "phone's PIN if asked, until it says you are a developer.",
    "Open Settings > System > Developer options (on Samsung, Settings > Developer options) and turn on USB "
    "debugging.",
    "Connect the phone to this PC with a cable that carries data (some cables only charge).",
    "On the phone, accept \"Allow USB debugging?\". Tick \"Always allow from this computer\" only on a PC you "
    "trust.",
    "The window refreshes the device list by itself; the phone appears as ready when it is done.",
)
ACCEPT_STEPS = (
    "Unlock the phone and look for \"Allow USB debugging?\"; accept it.",
    "If no prompt shows: unplug and reconnect the cable. If it still does not show, open Developer options, tap "
    "\"Revoke USB debugging authorisations\", then reconnect.",
)
OFFLINE_STEPS = (
    "Unplug the phone, wait a few seconds and reconnect it.",
    "If it stays offline, turn USB debugging off and on again in Developer options.",
)
NOT_SEEN_STEPS = (
    "Windows may need the phone maker's USB driver (for a Pixel, Google's USB driver) before adb can see it.",
    "Pull down the notification shade on the phone and set the USB mode to \"File transfer\" if it says "
    "\"Charging only\".",
    "Try another USB port or cable.",
)


def connection_help(devices: list) -> tuple[str, list[str]]:
    """(a one-line status, the steps to show) for the devices adb lists. Nothing here runs on any phone."""
    if any(device.ready for device in devices):
        return "A device is ready.", []
    states = {device.state for device in devices}
    if "unauthorized" in states or "authorizing" in states:
        return ("The phone is connected but has not accepted this PC yet.", list(ACCEPT_STEPS))
    if "offline" in states:
        return "The phone is connected but offline.", list(OFFLINE_STEPS)
    if devices:
        return (f"The phone is connected in a mode that cannot be used ({', '.join(sorted(states))}). Start it "
                "normally and unlock it.", list(TURN_ON_STEPS))
    paths = [f"{maker}: {path}" for maker, path in DEVELOPER_OPTIONS_PATHS]
    return ("No phone is visible to adb. USB debugging has to be turned on on the phone itself:",
            list(TURN_ON_STEPS) + paths + ["If it is on and the phone is connected but still not listed:"]
            + list(NOT_SEEN_STEPS))


def make_adb(adb_path: str | None = None, serial: str | None = None, runner=None) -> Adb:
    return Adb(serial=serial, adb_path=adb_path or None, runner=runner)


def list_devices(adb_path: str | None = None, runner=None) -> tuple[list[Device], str | None]:
    """The devices adb can see, and a problem in plain words if adb could not be asked."""
    try:
        listed = make_adb(adb_path, None, runner).devices()
    except AdbError as error:
        return [], f"adb could not list devices: {error}"
    except OSError as error:
        return [], f"adb could not be started: {error}"
    found = []
    for entry in listed:
        found.append(Device(entry.get("serial", ""), entry.get("state", ""), entry.get("model", ""),
                            entry.get("product", ""), entry.get("device", ""), entry.get("transport_id", "")))
    return found, None


def device_problem(serial: str, adb_path: str | None = None, runner=None) -> str | None:
    """None while the chosen device is listed and ready; otherwise why the capture must stop."""
    found, error = list_devices(adb_path, runner)
    if error:
        return f"The selected device {serial} could not be checked ({error}). The capture was stopped."
    for item in found:
        if item.serial == serial:
            if item.ready:
                return None
            return (f"The selected device {serial} is now {item.word}. The capture was stopped; "
                    "no other device is used.")
    return (f"The selected device {serial} is {DISCONNECTED}. The capture was stopped; no other device is used.")


@dataclass
class Requirement:
    name: str
    result: str
    status: str  # "met", "not met", "unknown", or "warning" (shown, but does not block the capture)

    def line(self) -> str:
        return f"{self.name}: {self.result} ({self.status})"


@dataclass
class RequirementCheck:
    serial: str
    items: list[Requirement] = field(default_factory=list)
    properties: dict = field(default_factory=dict)
    mem_total_bytes: int | None = None
    error: str | None = None
    chosen_binary: str | None = None   # the included LEMON file picked for this CPU when none was chosen

    @property
    def blocking(self) -> list[Requirement]:
        return [item for item in self.items if item.status == "not met"]

    def lines(self) -> list[str]:
        if self.error:
            return [f"The check could not finish: {self.error}"]
        lines = [item.line() for item in self.items]
        lines.append("Passing these checks does not show that LEMON will work on this device; "
                     "it needs eBPF features that this check cannot test.")
        return lines


def kernel_version(release: str) -> tuple[int, int] | None:
    match = re.match(r"(\d+)\.(\d+)", release or "")
    return (int(match[1]), int(match[2])) if match else None


def check_requirements(serial: str, binary: str | None, adb_path: str | None = None, runner=None) -> RequirementCheck:
    """Run the commands in REQUIREMENT_COMMANDS on this one device and say what they show."""
    check = RequirementCheck(serial)
    adb = make_adb(adb_path, serial, runner)
    try:
        props = adb.getprop()
        check.properties = {key: props.get(key, "") for key in
                            ("ro.product.model", "ro.build.version.release", "ro.build.version.sdk",
                             "ro.product.cpu.abi", "ro.kernel.qemu", "ro.boot.qemu")}
        uname = adb.shell("uname -r -m", check=False).text.strip()
        root = adb.root_style()
        meminfo = adb.shell("cat /proc/meminfo", check=False).text
        battery = parse_battery(adb.shell(BATTERY_COMMAND, check=False).text)
    except AdbError as error:
        check.error = str(error)
        return check
    parts = uname.split()
    release = parts[0] if parts else ""
    machine = parts[1] if len(parts) > 1 else ""
    version = kernel_version(release)
    if version is None:
        check.items.append(Requirement("Kernel 5.5 or later", f"could not read the version ({uname or 'no output'})",
                                       "unknown"))
    else:
        check.items.append(Requirement("Kernel 5.5 or later", release,
                                       "met" if version >= MIN_KERNEL else "not met"))
    # LEMON needs 5.5 or later, but the RAM map has only been checked against Linux 6.1 and 5.15 and refuses
    # any other kernel, so say so before the capture rather than after it.
    missing = ("so the process list and page owners will be missing, and the app-memory command will refuse it "
               "too. The capture and the other finders still work")
    if version is None:
        check.items.append(Requirement(RAM_MAP_ITEM, f"could not read the version ({uname or 'no output'})",
                                       "unknown"))
    elif profile_mod.expected_regions_shape(release) is None:
        check.items.append(Requirement(
            RAM_MAP_ITEM, f"{release}; the RAM map will refuse this kernel, because it has only been "
            f"checked against {releases.accepted()}, {missing}", "warning"))
    elif releases.find(release)[2] == releases.SYNTHETIC and machine in ("x86_64", "aarch64"):
        check.items.append(Requirement(
            RAM_MAP_ITEM, f"{release}; the RAM map accepts this kernel as {releases.SYNTHETIC}: no capture of this "
            "release has been checked, so read its results as untested", "warning"))
    elif machine == "x86_64":
        check.items.append(Requirement(RAM_MAP_ITEM, f"{release} on x86_64", "met"))
    elif machine == "aarch64":
        # Both 39-bit and 48-bit arm64 addresses are handled; the region layout is checked on the capture.
        check.items.append(Requirement(RAM_MAP_ITEM, f"{release} on arm64", "met"))
    else:
        check.items.append(Requirement(
            RAM_MAP_ITEM, f"{release} on {machine or 'an unknown CPU'}; the RAM map has been checked on x86_64 "
            f"and arm64 only (32-bit ARM and 32-bit x86 kernels are read as experimental, on synthetic data), "
            f"{missing}", "warning"))
    root_words = {"uid0": "adb root (uid 0)", "su-c": "su -c (for example Magisk)", "su0": "su 0 (AOSP su)"}
    check.items.append(Requirement("Root", root_words.get(root, "not available"), "met" if root in root_words else "not met"))
    if not binary:
        bundled = lemon_bundle.default_for(machine)
        if bundled is not None:
            binary = str(bundled)
            check.chosen_binary = binary
            check.items.append(Requirement("LEMON binary", f"the included {bundled.name} (from the LEMON v2.0 "
                                           "release; SHA-256 checked)", "met"))
    name = Path(binary).name.lower() if binary else ""
    if not binary:
        check.items.append(Requirement("LEMON binary", "not chosen", "not met"))
    elif not Path(binary).is_file():
        check.items.append(Requirement("LEMON binary", "the file does not exist", "not met"))
    elif machine == "aarch64" and not any(tag in name for tag in ("aarch64", "arm64")):
        check.items.append(Requirement("LEMON binary for this CPU", f"device is {machine}; the file name does not "
                                       "say aarch64 or arm64", "unknown"))
    elif machine == "x86_64" and not any(tag in name for tag in ("x86_64", "x64", "amd64")):
        check.items.append(Requirement("LEMON binary for this CPU", f"device is {machine}; the file name does not "
                                       "say x86_64", "unknown"))
    else:
        check.items.append(Requirement("LEMON binary for this CPU", f"device is {machine or 'unknown'}; file "
                                       f"{Path(binary).name}", "met" if machine else "unknown"))
    match = re.search(r"^MemTotal:\s+(\d+)\s+kB", meminfo, re.M)
    if match:
        check.mem_total_bytes = int(match[1]) * 1024
        check.items.append(Requirement("RAM size", f"{check.mem_total_bytes / 2**30:.1f} GiB (MemTotal)", "met"))
    else:
        check.items.append(Requirement("RAM size", "could not be read", "unknown"))
    # A warning, never a block: the examiner decides whether to charge the phone first.
    if battery["level_percent"] is None:
        check.items.append(Requirement("Battery", "could not be read", "unknown"))
    else:
        power = {True: "on power", False: "not on power", None: "power state not read"}[battery["on_power"]]
        check.items.append(Requirement("Battery", f"{battery['level_percent']}%, {power}",
                                       "warning" if battery_warning(battery) else "met"))
    return check
