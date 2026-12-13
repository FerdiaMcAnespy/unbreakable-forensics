"""Collect volatile context from a device with shell-level (uid 2000) commands.

This is the same privilege level that Shizuku gives to apps (Shizuku runs
its server as the ADB shell user unless the device is rooted). It cannot
read other apps' memory or data, but it records the state that explains a
RAM image: device build, kernel banner, uptime, clock offset, running
processes, focused window and the active keyboard.

Every command starts a process on the device and so changes memory a
little. The experiment protocol decides whether context is collected before
or after acquisition, and the order is recorded.
"""

from __future__ import annotations

import datetime as _dt
import json
from pathlib import Path

from ..caselog import utc_now
from ..integrity import sha256_bytes
from .adb import Adb, AdbError

MINIMAL = (
    ("getprop", "getprop"),
    ("uname", "uname -a"),
    ("proc_version", "cat /proc/version"),
    ("uptime", "cat /proc/uptime"),
    ("device_date_utc", "date -u +%Y-%m-%dT%H:%M:%SZ"),
    ("id", "id"),
    ("selinux", "getenforce"),
    ("meminfo", "cat /proc/meminfo"),
    ("processes", "ps -A -o PID,PPID,USER,NAME"),
    ("focus", "dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'"),
    ("input_method", "settings get secure default_input_method"),
)
FULL_EXTRA = (
    ("packages", "pm list packages -f"),
    ("activities", "dumpsys activity activities"),
    ("recents", "dumpsys activity recents"),
    ("logcat_tail", "logcat -d -t 500"),
)
ROOT_EXTRA = (
    ("iomem", "cat /proc/iomem"),
    ("kptr_restrict", "cat /proc/sys/kernel/kptr_restrict"),
)
# Read after a capture, as root, to check what ram-map reconstructs from the image
# against what the running system itself reported. Processes can start or end
# between the capture and these commands, so small differences are expected.
ANSWER_KEY = (
    ("processes_detail", "ps -A -o PID,PPID,USER,VSZ,RSS,S,NAME"),
    ("threads", "ps -A -T -o PID,TID,NAME"),
    ("region_counts", "wc -l /proc/[0-9]*/maps"),
    ("net_tcp", "cat /proc/net/tcp /proc/net/tcp6"),
    ("net_udp", "cat /proc/net/udp /proc/net/udp6"),
    ("net_unix", "cat /proc/net/unix"),
    ("buddyinfo", "cat /proc/buddyinfo"),
    ("vmstat", "cat /proc/vmstat"),
    ("slabinfo", "cat /proc/slabinfo"),
    ("vmallocinfo", "cat /proc/vmallocinfo"),
    ("modules", "cat /proc/modules"),
)
SUMMARY_PROPS = (
    "ro.product.manufacturer",
    "ro.product.model",
    "ro.product.device",
    "ro.build.fingerprint",
    "ro.build.version.release",
    "ro.build.version.sdk",
    "ro.build.version.security_patch",
    "ro.build.type",
    "ro.boot.verifiedbootstate",
    "ro.boot.flash.locked",
    "ro.debuggable",
    "ro.product.cpu.abilist",
    "ro.kernel.qemu",
)


def parse_getprop(text: str) -> dict[str, str]:
    properties = {}
    for line in text.splitlines():
        if line.startswith("[") and "]: [" in line:
            key, _, value = line.partition("]: [")
            properties[key[1:]] = value.rstrip("]")
    return properties


def parse_iomem_system_ram(text: str) -> list[tuple[int, int]]:
    """Top-level 'System RAM' ranges from /proc/iomem (addresses need root)."""
    ranges = []
    for line in text.splitlines():
        if line.startswith(" ") or ":" not in line:
            continue
        span, _, name = line.partition(":")
        if name.strip() != "System RAM" or "-" not in span:
            continue
        low, _, high = span.strip().partition("-")
        try:
            ranges.append((int(low, 16), int(high, 16)))
        except ValueError:
            continue
    return ranges


def _parse_utc(text: str) -> _dt.datetime | None:
    try:
        return _dt.datetime.strptime(text.strip(), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc)
    except ValueError:
        return None


def collect_context(adb: Adb, out_dir: str | Path, full: bool = False, root: bool = False,
                    answer_key: bool = False) -> dict:
    """Run the context commands, save each output with its hash, and return a summary.

    ``answer_key`` (needs ``root``) also saves the process, thread, region,
    network, page-allocator, page-counter, slab, vmalloc and module lists that a ram-map of
    the same boot can be checked against.
    """
    if answer_key and not root:
        raise ValueError("the answer key needs root (add --root)")
    folder = Path(out_dir)
    folder.mkdir(parents=True, exist_ok=True)
    commands = list(MINIMAL) + (list(FULL_EXTRA) if full else [])
    records = []
    outputs: dict[str, str] = {}
    host_before = _dt.datetime.now(_dt.timezone.utc)
    host_at_date = None
    for name, command in commands:
        result = adb.shell(command, check=False, timeout=180)
        outputs[name] = result.text
        path = folder / f"{name}.txt"
        path.write_bytes(result.stdout)
        records.append({"name": name, "command": command, "root": False, "file": path.name, "sha256": sha256_bytes(result.stdout), **result.record()})
        if name == "device_date_utc":
            host_at_date = _dt.datetime.now(_dt.timezone.utc)
    if root:
        for name, command in list(ROOT_EXTRA) + (list(ANSWER_KEY) if answer_key else []):
            try:
                result = adb.shell(command, root=True, check=False, timeout=180)
            except AdbError as error:
                records.append({"name": name, "command": command, "root": True, "error": str(error)})
                continue
            outputs[name] = result.text
            path = folder / f"{name}.txt"
            path.write_bytes(result.stdout)
            records.append({"name": name, "command": command, "root": True, "file": path.name, "sha256": sha256_bytes(result.stdout), **result.record()})
    host_after = _dt.datetime.now(_dt.timezone.utc)

    properties = parse_getprop(outputs.get("getprop", ""))
    device_time = _parse_utc(outputs.get("device_date_utc", ""))
    offset = None
    if device_time is not None and host_at_date is not None:
        offset = round((device_time - host_at_date).total_seconds(), 1)
    process_lines = [line for line in outputs.get("processes", "").splitlines()[1:] if line.strip()]
    summary = {
        "collected_utc": utc_now(),
        "host_utc_before": host_before.isoformat(timespec="seconds"),
        "host_utc_after": host_after.isoformat(timespec="seconds"),
        "device_clock_offset_seconds": offset,
        "device": {key: properties.get(key) for key in SUMMARY_PROPS},
        "kernel": outputs.get("uname", "").strip(),
        "kernel_banner": outputs.get("proc_version", "").strip(),
        "uptime_seconds": (outputs.get("uptime", "").split() or [None])[0],
        "shell_identity": outputs.get("id", "").strip(),
        "selinux": outputs.get("selinux", "").strip(),
        "input_method": outputs.get("input_method", "").strip(),
        "focus": outputs.get("focus", "").strip(),
        "process_count": len(process_lines),
        "is_emulator": properties.get("ro.kernel.qemu") == "1" or "emulator" in properties.get("ro.product.model", "").lower(),
        "iomem_system_ram": [list(span) for span in parse_iomem_system_ram(outputs.get("iomem", ""))] if root else None,
        "answer_key": [name for name, _ in ANSWER_KEY if name in outputs] if answer_key else None,
        "footprint_note": "each command starts a process on the device; record whether this ran before or after acquisition",
        "commands": records,
    }
    (folder / "context.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary
