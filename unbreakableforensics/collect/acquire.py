"""Drive a LEMON acquisition over ADB and verify what arrives.

LEMON (eurecom-s3/lemon) is an eBPF memory dumper that writes LiME format.
It needs root and kernel 5.5 or later, and works on GKI Pixel kernels where a
LiME kernel module cannot be loaded. Usage from its README:

    ./lemon.MODE.ARCH -d memory_on_disk.dump
    ./lemon.MODE.ARCH -n TARGET_IP -p TARGET_PORT   (receiver: nc -l -p TARGET_PORT)

Network mode is preferred here: ``adb reverse`` forwards a device port to a
listener on this PC, so the dump is never written to the phone's storage,
and the stream is hashed as it arrives. The LEMON paper (DFRWS EU 2026)
also found network acquisition more consistent than disk mode.

The order of steps is fixed and recorded, because every step changes RAM.
"""

from __future__ import annotations

import datetime as _dt
import errno
import hashlib
import json
import os
import re
import socket
import threading
import time
from pathlib import Path

from .. import build_commit, space, tool_id
from ..caselog import CaseLog, utc_now
from ..integrity import hash_file, write_sidecar
from ..lime import LimeFormatError, MemoryImage
from ..phone.capture import scrub
from . import acqlog, smear
from .adb import Adb, AdbError
from .device_context import parse_iomem_system_ram
from .identity import read_identity

DEVICE_DIR = "/data/local/tmp"
IMAGE_NAME = "memory.lime"
LOOPBACK = "127.0.0.1"  # this PC, through adb reverse; privacy-check: allow
ADB_BIND_HINT = ("adb could not bind its port forward, so no RAM was read. Restarting the adb server may help: "
                 "run 'adb kill-server', then 'adb start-server', and try again.")


DISK_FULL = "the disk that holds the image on this PC is full"
STREAM_HASH_DIFFERS = ("the SHA-256 of the stream as it arrived differs from the SHA-256 of the saved file, so the "
                       "file on disk is not what was received")


class StreamReceiver(threading.Thread):
    """Accept one TCP connection on localhost and write it to a file while hashing it."""

    def __init__(self, path: str | Path | None, port: int = 0, host: str = LOOPBACK, accept_timeout: float = 180.0,
                 idle_timeout: float = 300.0, observer=None):
        super().__init__(daemon=True)
        # The measuring layer: with no path nothing is stored; an observer is shown every block.
        self.path = Path(path) if path is not None else None
        self.observer = observer
        self.observer_error: str | None = None
        self.accept_timeout = accept_timeout
        self.idle_timeout = idle_timeout
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.bind((host, port))
        self.server.listen(1)
        self.server.settimeout(0.25)  # short polls, so stop_waiting() works on every OS
        self.port = self.server.getsockname()[1]
        self.accepted = threading.Event()
        self._give_up = threading.Event()
        self.result: dict | None = None
        self.error: str | None = None

    def stop_waiting(self) -> None:
        """Give up on a connection that has not arrived (for example, LEMON failed to start)."""
        self._give_up.set()

    def _accept(self):
        deadline = time.monotonic() + self.accept_timeout
        while not self._give_up.is_set():
            try:
                return self.server.accept()
            except socket.timeout:
                if time.monotonic() >= deadline:
                    self.error = f"no connection within {self.accept_timeout:.0f} s"
                    return None
        self.error = "stopped waiting: no connection arrived before the collector exited"
        return None

    def run(self) -> None:
        sha256 = hashlib.sha256()
        md5 = hashlib.md5()
        size = 0
        try:
            accepted = self._accept()
        finally:
            if self.error:
                self.server.close()
        if accepted is None:
            return
        connection, peer = accepted
        self.accepted.set()
        started = time.monotonic()
        try:
            connection.settimeout(self.idle_timeout)
            with connection, open(self.path if self.path is not None else os.devnull, "wb") as out:
                while True:
                    block = connection.recv(1 << 20)
                    if not block:
                        break
                    out.write(block)
                    sha256.update(block)
                    md5.update(block)
                    size += len(block)
                    if self.observer is not None:
                        try:
                            self.observer.update(block)
                        except Exception as error:  # measuring must never stop the image being saved
                            self.observer_error = f"{type(error).__name__}: {error}"
                            self.observer = None
        except socket.timeout:
            self.error = f"stream stalled for {self.idle_timeout:.0f} s after {size:,} bytes"
        except OSError as error:  # a reset connection or a failed write must not end the thread silently
            if error.errno == errno.ENOSPC:
                self.error = f"{DISK_FULL}; the stream stopped after {size:,} bytes"
            else:
                self.error = f"stream stopped after {size:,} bytes: {type(error).__name__}: {error}"
        finally:
            self.server.close()
        seconds = time.monotonic() - started
        self.result = {
            "bytes": size,
            "sha256": sha256.hexdigest(),
            "md5": md5.hexdigest(),
            "seconds": round(seconds, 3),
            "mib_per_second": round(size / max(seconds, 1e-6) / 1048576, 2),
            "peer": f"{peer[0]}:{peer[1]}",
        }


def partial_reasons_of(record: dict) -> list[str]:
    """Why a capture is partial, from its acquisition record alone: one rule for the command line and the window.

    The record's own partial reasons (a stream that stopped, a saved file whose hash differs from the stream's, a
    capture that failed or was interrupted), a collector that exited with an error, and System RAM coverage
    under 1.0.
    An empty list means none of these was seen, not that the image is proven whole (the window also hashes and
    checks it).
    """
    reasons = [str(reason) for reason in record.get("partial_reasons") or []]
    steps = {entry.get("step"): entry for entry in record.get("steps") or []}
    # Older records hold the collector's exit code only as a step.
    code = record.get("lemon_returncode", (steps.get("lemon-finished") or {}).get("returncode"))
    if code not in (None, 0):
        reasons.append(f"LEMON exited with code {code}, so the image may be incomplete")
    coverage = record.get("coverage") or {}
    if coverage.get("coverage") is not None and coverage["coverage"] < 1.0:
        missing = [f"{row['start']:#x}-{row['end']:#x}" for row in coverage.get("ranges", []) if not row.get("complete")]
        reasons.append(f"System RAM coverage {coverage.get('covered_bytes', 0):,} of {coverage.get('expected_bytes', 0):,} "
                       f"bytes ({coverage['coverage']}); ranges not complete: " + ", ".join(missing[:10]))
    return reasons


def compare_with_iomem(image: MemoryImage, iomem: list[tuple[int, int]]) -> dict:
    """How much of the kernel's System RAM list made it into the image."""
    rows = []
    covered_total = 0
    expected_total = 0
    for start, end in iomem:
        size = end - start + 1
        expected_total += size
        covered = 0
        for item in image.ranges:
            low = max(start, item.start)
            high = min(end, item.end)
            if low <= high:
                covered += high - low + 1
        covered_total += covered
        rows.append({"start": start, "end": end, "size": size, "covered": covered, "complete": covered == size})
    return {
        "iomem_ranges": len(iomem),
        "image_ranges": len(image.ranges),
        "expected_bytes": expected_total,
        "covered_bytes": covered_total,
        "coverage": round(covered_total / expected_total, 6) if expected_total else None,
        "ranges": rows,
    }


CLOCK_COMMAND = "cat /proc/uptime; date +%z; date -u +%Y-%m-%dT%H:%M:%SZ"
UTC_OFFSET = re.compile(r"^[+-]\d{4}$")
DEVICE_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def parse_clock(text: str, host_utc: str) -> dict:
    """Uptime, UTC offset and UTC time from CLOCK_COMMAND's three lines; a value that does not parse is None."""
    lines = [line.strip() for line in (text or "").splitlines() if line.strip()]
    uptime = None
    if lines:
        try:
            uptime = round(float(lines[0].split()[0]), 2)
        except (ValueError, IndexError):
            uptime = None
    offset = next((line for line in lines[1:] if UTC_OFFSET.match(line)), None)
    device = next((line for line in lines[1:] if DEVICE_UTC.match(line)), None)
    return {"uptime_seconds": uptime, "utc_offset": offset, "device_utc": device, "host_utc": host_utc,
            "device_minus_host_seconds": clock_difference(device, host_utc)}


def clock_difference(device_utc: str | None, host_utc: str | None) -> int | None:
    """The phone's UTC time minus this PC's, in whole seconds; None when either is unknown. The PC's time is
    read just after the phone answers, so a second or two of the figure is the adb round trip."""
    try:
        times = [_dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ") for value in (device_utc, host_utc)]
    except (TypeError, ValueError):
        return None
    return int((times[0] - times[1]).total_seconds())


BATTERY_COMMAND = "dumpsys battery"
BATTERY_LOW = 30  # per cent; under this, and not on power, a long capture may not finish


def parse_battery(text: str) -> dict:
    """Battery level in per cent and whether the phone is on power, from ``dumpsys battery``; a value that was
    not read is None."""
    found = {}
    powered = None
    for line in (text or "").splitlines():
        name, _, value = line.strip().partition(":")
        value = value.strip()
        if name.endswith(" powered") and value in ("true", "false"):
            powered = bool(powered) or value == "true"
        elif name in ("level", "scale") and value.isdigit():
            found[name] = int(value)
    level = found.get("level")
    if level is not None and found.get("scale"):
        level = level * 100 // found["scale"]
    return {"level_percent": level, "on_power": powered}


def battery_warning(battery: dict) -> str | None:
    """A sentence for a low battery that is not on power; None otherwise (a level that was not read is unknown,
    not a warning)."""
    level = battery.get("level_percent")
    if level is not None and level < BATTERY_LOW and not battery.get("on_power"):
        return (f"the battery is at {level}% and the phone is not on power; under {BATTERY_LOW}% a long capture "
                "may not finish")
    return None


def parse_df_available(text: str) -> int | None:
    """Free bytes from the last line of ``df -k`` (the Available column, in 1 KiB blocks); None when not read."""
    lines = [line.split() for line in (text or "").splitlines() if line.strip()]
    if len(lines) < 2 or len(lines[-1]) < 4 or not lines[-1][3].isdigit():
        return None
    return int(lines[-1][3]) * 1024


def device_changes(mode: str, profile_inputs: bool, measure: bool = False, second_pass: bool = False) -> list[str]:
    """What ``acquire lemon`` does to the device, in the order it does it, said before the capture starts: the
    command prints it, and the window shows it (with its own additions, gui/capture.py) before Start."""
    changes = [
        "reads /proc/iomem and kptr_restrict as root; if kptr_restrict is not 0 it sets it to 0 for the capture "
        "and sends a command to restore it afterwards",
    ]
    if mode == "disk":
        changes.append(f"disk mode: reads the free space of {DEVICE_DIR} with df as root, and refuses when the "
                       "image would not fit")
    changes.append("reads the phone's time since boot, UTC offset and clock just before the capture (read only)")
    changes.append("reads the phone's model, build, serial number and, as root, Android's SIM table (ICCID, phone "
                   "number, IMSI) just before the capture (read only); they go in the full report only")
    changes.append(f"reads the battery level and whether the phone is on power with {BATTERY_COMMAND} just before "
                   "the capture (read only)")
    changes.append(f"copies the LEMON binary to {DEVICE_DIR}/lemon and removes it afterwards")
    if mode == "network":
        changes.append("adds an adb reverse port forward for the image stream and removes it afterwards")
    else:
        changes.append(f"disk mode: LEMON writes the image to {DEVICE_DIR}/{IMAGE_NAME} on the device's own "
                       "storage, which is copied to this PC and then deleted from the device")
    if measure or second_pass:
        changes.append("measuring layer: reads the phone's memory counters before and after the capture (read "
                       "only); this PC hashes the image in 16 MiB chunks as it arrives and writes "
                       "acquisition_log.jsonl beside it")
    if second_pass and mode == "network":
        changes.append("second pass: runs LEMON a second time straight after the first and hashes a fixed sample "
                       "of pages from its stream (no second image is stored); about twice the capture time")
    elif second_pass:
        changes.append("second pass: not run in disk mode (it needs network mode); the log says so")
    if profile_inputs:
        changes.append("reads /proc/kallsyms and the kernel's BTF after the capture (kptr_restrict is set to 0 and "
                       "back in the same command)")
    return changes


SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
DEVICE_HASH_COMMANDS = ("sha256sum", "toybox sha256sum")


def device_hash_check(adb: Adb, remote: str, local: Path) -> dict:
    """SHA-256 of the device copy (as root, sha256sum then toybox sha256sum) beside that of the pulled file.

    ``command`` is the one that gave a hash, or None; ``match`` is None when either hash is unknown.
    """
    check = {"command": None, "device_sha256": None, "local_sha256": None, "match": None, "tried": []}
    for command in DEVICE_HASH_COMMANDS:
        check["tried"].append(command)
        result = adb.shell(f"{command} {remote}", root=True, check=False)
        words = result.text.split()
        digest = words[0].lower() if words else ""
        if result.returncode == 0 and SHA256_HEX.match(digest):
            check["command"], check["device_sha256"] = command, digest
            break
    if local.is_file():
        check["local_sha256"] = hash_file(local, ("sha256",))["sha256"]
    if check["device_sha256"] is not None and check["local_sha256"] is not None:
        check["match"] = check["device_sha256"] == check["local_sha256"]
    return check


def profile_input_problem(name: str, target: Path, check: dict) -> str:
    """Why a saved kallsyms or btf_symb copy is not used, naming the likely cause."""
    if check["device_sha256"] is None:
        return (f"{name} was not used: its SHA-256 could not be computed on the phone, so the copy cannot be "
                "checked against the phone's file")
    data = target.read_bytes()
    text = f"{name} was not used: its SHA-256 here differs from the SHA-256 of the file on the phone"
    if b"\r\n" in data and hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest() == check["device_sha256"]:
        return (text + "; every LF became CRLF on the way, which a pseudo-terminal given to the command by su "
                "would do (CRLF was seen with APatch's su; the cause is not tested). The file was kept as "
                + name + ".rejected and is not repaired")
    return text + "; the bytes changed on the way. The file was kept as " + name + ".rejected and is not repaired"


MEMINFO_FIELDS = ("MemFree", "MemAvailable", "Buffers", "Cached")
COUNTERS_NOTE = ("coarse: whole-phone counters from /proc/meminfo, in kB; everything else running on the phone "
                 "moves them too, so the difference is not the capture's footprint alone")
SECOND_PASS_NOT_ASKED = "not run: the second pass was not asked for"
SECOND_PASS_DISK = ("not measured: the second pass needs network mode (in disk mode it would write a second image "
                    "to the phone's storage)")


def read_counters(adb: Adb) -> dict:
    """Free and file-cache memory from /proc/meminfo in kB; a figure that was not read is None."""
    found = {}
    for line in adb.shell("cat /proc/meminfo", check=False).text.splitlines():
        name, _, rest = line.partition(":")
        words = rest.split()
        if name in MEMINFO_FIELDS and words and words[0].isdigit():
            found[name] = int(words[0])
    return {name: found.get(name) for name in MEMINFO_FIELDS}


def run_second_pass(adb: Adb, remote_binary: str, seed: str, connect_grace: float) -> tuple[smear.StreamSampler, dict]:
    """Run the collector again and hash the sampled pages of its stream as it arrives; no second image is stored."""
    sampler = smear.StreamSampler(seed)
    receiver = StreamReceiver(None, observer=sampler)
    receiver.start()
    info: dict = {"returncode": None, "transfer": None}
    try:
        adb.reverse(receiver.port, receiver.port)
        output = adb.shell(f"{remote_binary} -n {LOOPBACK} -p {receiver.port}", root=True, check=False, timeout=None)
        info["returncode"] = output.returncode
        if not receiver.accepted.wait(timeout=connect_grace):
            receiver.stop_waiting()
        receiver.join()
        info["transfer"] = receiver.result
        info["error"] = receiver.error or receiver.observer_error or sampler.error
    except AdbError:
        receiver.stop_waiting()
        info["error"] = "adb could not set up or run the second pass"  # the adb error text can name the device
    finally:
        adb.reverse_remove(receiver.port)
    return sampler, info


def close_measuring(state: dict, record: dict, image_path: Path, hashes: dict, image: MemoryImage | None,
                    key: bytes | None, sign_key, echo) -> dict:
    """The entries after the last chunk, the closing entry and the summary kept in acquisition.json."""
    mlog: acqlog.AcquisitionLog = state["log"]
    totals = state.get("totals")
    if totals is None:  # disk mode: nothing was hashed as it arrived
        totals = acqlog.hash_file_chunks(image_path, mlog)
        mlog.append("chunks-end", **totals)
    mlog.append("image", name=IMAGE_NAME, bytes=image_path.stat().st_size, sha256=hashes["sha256"], md5=hashes["md5"])
    summary = {"log": acqlog.LOG_NAME, "format": acqlog.FORMAT, **totals,
               "footprint_counters": {"before": state.get("before"), "after": state.get("after"), "note": COUNTERS_NOTE},
               "footprint_from_image": "not measured here: read from the RAM map with 'acquire verify --ram-map'"}
    sampler, info = state.get("sampler"), state.get("second") or {}
    if sampler is None:
        summary["second_pass"] = state.get("second_state") or SECOND_PASS_NOT_ASKED
    elif image is None:
        summary["second_pass"] = "not measured: the saved image did not parse as LiME"
    elif not sampler.pages:
        summary["second_pass"] = "not measured: no sampled page arrived in the second pass" + (
            f" ({info['error']})" if info.get("error") else "")
    else:
        first = smear.first_pass_hashes(image, sampler.seed)
        compared = smear.compare_passes(first, sampler.pages)
        times = state["hasher"].times
        gaps = []
        for address in sorted(set(first) & set(sampler.pages)):
            chunk = image.offset_of(address) // totals["chunk_bytes"]
            second_hash, second_utc, second_clock = sampler.pages[address]
            gap = round(second_clock - times[chunk][1], 3) if chunk < len(times) else None
            if gap is not None:
                gaps.append(gap)
            if first[address] != second_hash:
                mlog.append("page-changed", address=f"{address:#x}", first_sha256=first[address],
                            second_sha256=second_hash, first_chunk=chunk,
                            first_utc=times[chunk][0] if chunk < len(times) else None, second_utc=second_utc,
                            seconds_between=gap)
        compared.pop("changed_addresses")
        compared["seconds_between_reads"] = {"least": min(gaps), "most": max(gaps)} if gaps else None
        compared["second_pass_error"] = info.get("error")
        compared["collector_returncode"] = info.get("returncode")
        mlog.append("second-pass", seed=sampler.seed, second_stream_bytes=sampler.bytes,
                    only_in_first_image_addresses=[f"{a:#x}" for a in sorted(set(first) - set(sampler.pages))],
                    **compared)
        summary["second_pass"] = compared
        echo(f"second pass: {compared['changed']:,} of {compared['sampled_in_both']:,} sampled pages changed between "
             "the two reads (an upper bound on smear in the sample, not the smear itself)")
    mlog.append("timings", started_utc=record["started_utc"],
                steps=[{"step": entry["step"], "utc": entry["utc"]} for entry in record["steps"]])
    seal = mlog.seal(key)
    signature = acqlog.ssh_sign(mlog.path, sign_key) if sign_key else acqlog.NO_SIGNATURE
    summary.update(head_sha256=seal["entry_sha256"], keyed_hash=seal["keyed_hash"], public_key_signature=signature,
                   limits=list(acqlog.LIMITS))
    echo(f"acquisition log: {totals['chunks']:,} chunks, head {seal['entry_sha256']} (copy this into the project records)")
    return summary


ROOT_TEMPORARY_BOOT = ("temporary boot: root from a patched boot image started with fastboot boot, nothing written "
                       "to the phone's flash (declared by the examiner, not checked on the phone)")
ROOT_NOT_DECLARED = "not declared"


def failure_reason(error: BaseException, serial: str | None = None) -> str:
    """Why a capture did not finish, in plain words, without the serial number."""
    if isinstance(error, KeyboardInterrupt):
        return "the capture was interrupted (Ctrl-C or Cancel) before it finished"
    if isinstance(error, OSError) and error.errno == errno.ENOSPC:
        return f"{DISK_FULL}, so the capture stopped before it finished"
    text = f"the capture stopped before it finished: {type(error).__name__}: {error}"
    return text.replace(serial, "(serial not recorded)") if serial else text


def record_failure(adb: Adb, shared: dict, error: BaseException) -> None:
    """Leave a record of a capture that failed or was interrupted: acquisition.json with the reason among its
    partial reasons, and an ``acquire-failed`` case-log entry with the adb call history.

    Nothing is written for a dry run, for a refusal made before the case log was opened, or when
    acquisition.json is already there. A failure to write here (a full disk) is not raised: the caller raises the
    error that stopped the capture."""
    record, folder, log = shared.get("record"), shared.get("folder"), shared.get("log")
    if record is None or log is None or (folder / "acquisition.json").exists():
        return
    reason = failure_reason(error, adb.serial)
    image = folder / IMAGE_NAME
    try:
        on_disk = image.stat().st_size
    except OSError:
        on_disk = 0
    record["failed"] = True
    record["partial_reasons"].append(reason)
    record["finished_utc"] = utc_now()
    # Whatever arrived is kept as it is and is not hashed here: the capture did not finish.
    record["image_bytes_on_disk"] = on_disk
    record["adb_history"] = [scrub(entry, adb.serial) for entry in adb.history]
    try:
        with open(folder / "acquisition.json", "x", encoding="utf-8") as handle:
            handle.write(json.dumps(record, indent=2))
    except OSError:
        pass
    try:
        log.append("acquire-failed", reason=reason, partial_reasons=record["partial_reasons"],
                   image_bytes_on_disk=on_disk, adb_history=record["adb_history"])
    except (OSError, ValueError):
        pass


def acquire_lemon(adb: Adb, binary: str | Path, out_dir: str | Path, *args, **options) -> dict:
    """Run LEMON on the device and bring the image back with hashes and checks (the options are those of
    ``_acquire_lemon``). A capture that fails or is interrupted (an error, Ctrl-C, the window's Cancel) leaves
    its record first (``record_failure``); the error is then raised as before."""
    shared: dict = {}
    try:
        return _acquire_lemon(shared, adb, binary, out_dir, *args, **options)
    except BaseException as error:
        record_failure(adb, shared, error)
        raise


def _acquire_lemon(
    shared: dict,
    adb: Adb,
    binary: str | Path,
    out_dir: str | Path,
    mode: str = "network",
    port: int = 0,
    device_dir: str = DEVICE_DIR,
    profile_inputs: bool = False,
    keep_on_device: bool = False,
    set_kptr_restrict: bool = True,
    echo=print,
    connect_grace: float = 10.0,
    measure: bool = False,
    second_pass: bool = False,
    log_key: str | Path | None = None,
    sign_key: str | Path | None = None,
    temporary_boot: bool = False,
    case: str = "",
    examiner: str = "",
    exhibit: str = "",
) -> dict:
    """Run LEMON on the device and bring the image back with hashes and checks.

    ``case``, ``examiner`` and ``exhibit`` are the examiner's own identifiers, written as given into
    acquisition.json and the case log's acquire-start entry; ``log share`` withholds the examiner.

    ``temporary_boot`` records, as the examiner's declaration, that root came from a patched boot image started
    with ``fastboot boot`` and not written to the phone (docs/guides/using-the-command-line.md, "Capture without installing
    root"). The phone cannot show this, so the tool does not check it.

    ``measure`` adds the measuring layer (the acquisition log with a hash per chunk, and the
    phone's memory counters before and after); ``second_pass`` also runs the collector a second time to hash a
    sample of pages. With both off nothing here differs from before.
    """
    if mode not in ("network", "disk"):
        raise ValueError("mode must be 'network' or 'disk'")
    binary = Path(binary)
    folder = Path(out_dir)
    # An earlier image or acquisition record is never replaced. The folder may
    # already hold other files, such as the trial manifest.
    for earlier in (folder / IMAGE_NAME, folder / (IMAGE_NAME + ".sha256"), folder / "acquisition.json"):
        if earlier.exists():
            raise ValueError(f"{folder} already holds {earlier.name} from an earlier acquisition; choose a new case folder")
    measure = (measure or second_pass) and not adb.dry_run
    if measure and (folder / acqlog.LOG_NAME).exists():
        raise ValueError(f"{folder} already holds {acqlog.LOG_NAME} from an earlier acquisition; choose a new case folder")
    # The key is read (or made) before the device is touched, so a key that cannot be used stops nothing half way.
    key = acqlog.load_key(log_key, folder, create=True) if measure and log_key else None
    if not adb.dry_run:  # a dry run writes nothing, on the device or on this PC
        folder.mkdir(parents=True, exist_ok=True)
    measuring: dict | None = None
    log = None if adb.dry_run else CaseLog(folder)
    image_path = folder / IMAGE_NAME
    remote_binary = f"{device_dir}/lemon"
    remote_image = f"{device_dir}/{IMAGE_NAME}"
    steps: list[dict] = []
    record = {"tool": tool_id(), "commit": build_commit(), "case": case or "", "examiner": examiner or "",
              "exhibit": exhibit or "",
              "started_utc": utc_now(), "mode": mode, "binary": str(binary), "steps": steps, "warnings": [],
              "partial_reasons": [], "root_route": ROOT_TEMPORARY_BOOT if temporary_boot else ROOT_NOT_DECLARED}
    shared.update(record=record, folder=folder, log=log)  # from here a failure leaves its record

    def step(name: str, **fields) -> None:
        entry = {"step": name, "utc": utc_now(), **fields}
        steps.append(entry)
        echo(f"[{entry['utc']}] {name}")

    if not adb.dry_run and not binary.is_file():
        raise AdbError(f"LEMON binary not found: {binary}")
    record["binary_sha256"] = hash_file(binary, ("sha256",))["sha256"] if binary.is_file() else None
    if log:
        log.append("acquire-start", mode=mode, binary=str(binary), binary_sha256=record["binary_sha256"],
                   root_route=record["root_route"], case=record["case"], examiner=record["examiner"],
                   exhibit=record["exhibit"])

    # 1. Preflight: identity, kernel and root, with as few commands as possible.
    state = adb.state()
    step("device-state", state=state)
    if not adb.dry_run and state != "device":
        raise AdbError(f"device state is {state!r}; connect one authorised device first")
    uname = adb.shell("uname -r -m", check=False).text.strip()
    step("kernel", uname=uname)
    if uname and "aarch64" in uname and not any(tag in binary.name.lower() for tag in ("aarch64", "arm64")):
        record["warnings"].append("device is aarch64 but the binary name does not say aarch64/arm64")
    record["root_style"] = adb.root_style()
    step("root-check", style=record["root_style"])
    if record["root_style"] == "none":
        raise AdbError("root is required for LEMON (eBPF and kptr_restrict); see the command-line guide")
    iomem_text = adb.shell("cat /proc/iomem", root=True, check=False).text
    if not adb.dry_run:
        (folder / "iomem.txt").write_text(iomem_text, encoding="utf-8")
    iomem = parse_iomem_system_ram(iomem_text)
    step("iomem", system_ram_ranges=len(iomem))
    # Room for the image, checked before anything is copied to the phone: a disk that fills half way loses
    # the capture, and the phone's RAM has by then been changed for nothing.
    system_ram = sum(end - start + 1 for start, end in iomem)
    device_free = None
    if mode == "disk":
        device_free = parse_df_available(adb.shell(f"df -k {device_dir}", root=True, check=False).text)
    if not adb.dry_run and not system_ram:
        record["warnings"].append("free space was not checked: no System RAM range was read from /proc/iomem, so "
                                  "the size of the image is not known")
    elif not adb.dry_run:
        needed = space.capture_space_needed(system_ram)
        record["free_space"] = {"system_ram_bytes": system_ram, "needed_bytes": needed,
                                "free_bytes": space.free_bytes(folder), "estimate": space.CAPTURE_ESTIMATE}
        step("free-space", **record["free_space"])
        problem = space.free_space_problem(folder, needed, space.CAPTURE_ESTIMATE)
        if problem:
            raise ValueError(f"refused before anything was copied to the phone: {problem}")
        if mode == "disk":
            record["free_space"]["device_free_bytes"] = device_free
            step("device-free-space", device_dir=device_dir, free_bytes=device_free)
            if device_free is None:
                record["warnings"].append(f"the free space of {device_dir} on the phone could not be read (df -k), "
                                          "so whether the image fits on the phone's storage was not checked")
            elif device_free < system_ram + system_ram // 16:
                raise ValueError(
                    "refused before anything was copied to the phone: disk mode writes the image to the phone's "
                    f"storage, and {device_dir} has {device_free / space.MIB:,.0f} MiB free where about "
                    f"{(system_ram + system_ram // 16) / space.MIB:,.0f} MiB is needed (System RAM plus one "
                    "sixteenth); network mode writes nothing to the phone's storage")
    kptr_original = adb.shell("cat /proc/sys/kernel/kptr_restrict", root=True, check=False).text.strip()
    if adb.dry_run:
        kptr_original = "2"  # assumed non-zero, so the dry run shows every step
    step("kptr_restrict-read", value=kptr_original)

    # The phone's clock just before the dump, read-only: seconds since boot, its UTC offset and its UTC time.
    # The report uses them to turn times counted from boot into dates and to read times written without a zone.
    clock_text = adb.shell(CLOCK_COMMAND, check=False).text
    record["clock"] = parse_clock(clock_text, utc_now())
    step("device-clock", **{k: v for k, v in record["clock"].items() if k != "host_utc"})
    record["battery"] = parse_battery(adb.shell(BATTERY_COMMAND, check=False).text)
    step("device-battery", **record["battery"])
    if not adb.dry_run and battery_warning(record["battery"]):
        record["warnings"].append(battery_warning(record["battery"]))
    # Who the phone is, read-only: model, build, serial number and (as root) each SIM's ICCID, number and IMSI.
    record["identity"] = read_identity(adb, root=record["root_style"] != "none")
    step("device-identity", properties=sum(1 for v in record["identity"]["properties"].values() if v),
         sims=len(record["identity"]["sims"]))
    if measure:
        mlog = acqlog.AcquisitionLog(folder / acqlog.LOG_NAME)
        mlog.open_log(
            public_key_signature=("asked for: a detached ssh-keygen signature, made after the log is closed; "
                                  "acquisition.json says whether it was made") if sign_key else acqlog.NO_SIGNATURE,
            acquirer=binary.name, acquirer_sha256=record["binary_sha256"], mode=mode, kernel=uname,
            clock=record["clock"], identifiers="withheld: the serial number and SIM identifiers are not in this log")
        measuring = {"log": mlog, "hasher": acqlog.ChunkHasher(mlog) if mode == "network" else None,
                     "second_state": SECOND_PASS_DISK if second_pass and mode == "disk" else None}
        measuring["before"] = read_counters(adb)
        mlog.append("counters", when="before the collector was staged", meminfo_kb=measuring["before"])

    # 2. Stage the collector.
    adb.push(binary, remote_binary)
    adb.shell(f"chmod 755 {remote_binary}", root=True)
    step("binary-pushed", remote=remote_binary)
    if set_kptr_restrict and kptr_original not in ("", "0"):
        adb.shell("echo 0 > /proc/sys/kernel/kptr_restrict", root=True)
        step("kptr_restrict-set", value="0")

    # 3. Acquire.
    lemon_output = None
    try:
        if mode == "network":
            receiver = StreamReceiver(image_path, port=port, observer=measuring["hasher"] if measuring else None)
            device_port = receiver.port
            if not adb.dry_run:
                receiver.start()
            try:
                try:
                    adb.reverse(device_port, receiver.port)
                except AdbError as error:
                    if "cannot bind listener" in str(error).lower():
                        raise AdbError(f"{error}\n{ADB_BIND_HINT}") from None
                    raise
                step("reverse-forward", device_port=device_port, host_port=receiver.port)
                lemon_output = adb.shell(f"{remote_binary} -n 127.0.0.1 -p {device_port}", root=True, check=False, timeout=None)
                step("lemon-finished", returncode=lemon_output.returncode)
                if not adb.dry_run:
                    # LEMON has exited, so the stream is complete or never started. Wait for the
                    # receiver to drain it before removing the forward (the idle timeout bounds this).
                    if not receiver.accepted.wait(timeout=connect_grace):
                        receiver.stop_waiting()
                    receiver.join()
                    if receiver.error:
                        record["warnings"].append(receiver.error)
                        record["partial_reasons"].append(f"stream: {receiver.error}")
                    elif receiver.result is None:
                        record["partial_reasons"].append("stream: the receiver gave no result")
                    record["transfer"] = receiver.result
                    step("stream-received", bytes=(receiver.result or {}).get("bytes", 0))
                    if measuring:
                        measuring["totals"] = measuring["hasher"].finish()
                        measuring["log"].append("chunks-end", **measuring["totals"],
                                                stream_sha256=(receiver.result or {}).get("sha256"),
                                                observer_error=receiver.observer_error)
                        measuring["after"] = read_counters(adb)
                        measuring["log"].append("counters", when="after the stream was received",
                                                meminfo_kb=measuring["after"])
                        if second_pass and (receiver.error or not receiver.result or receiver.observer_error):
                            measuring["second_state"] = "not measured: the first stream did not arrive whole"
                        elif second_pass:
                            measuring["sampler"], measuring["second"] = run_second_pass(
                                adb, remote_binary, receiver.result["sha256"], connect_grace)
                            step("second-pass-received", bytes=measuring["sampler"].bytes,
                                 sampled_pages=len(measuring["sampler"].pages))
            finally:
                adb.reverse_remove(device_port)
                if adb.dry_run:
                    receiver.server.close()
                elif receiver.is_alive() and not receiver.accepted.is_set():
                    receiver.stop_waiting()  # an earlier step failed; do not leave a listener open
        else:
            record["warnings"].append("disk mode writes the image to the device's storage before copying it")
            lemon_output = adb.shell(f"{remote_binary} -d {remote_image}", root=True, check=False, timeout=None)
            step("lemon-finished", returncode=lemon_output.returncode)
            adb.shell(f"chmod 644 {remote_image}", root=True, check=False)
            adb.pull(remote_image, image_path)
            step("image-pulled", remote=remote_image)
            if measuring:
                measuring["after"] = read_counters(adb)
                measuring["log"].append("counters", when="after the image was pulled", meminfo_kb=measuring["after"])
            if not keep_on_device:
                # The device copy is the only other copy, so it is removed only once its hash,
                # taken on the device, matches the hash of the file that arrived here.
                check = device_hash_check(adb, remote_image, image_path)
                record["device_hash"] = check
                step("device-image-hashed", command=check["command"], device_sha256=check["device_sha256"],
                     local_sha256=check["local_sha256"], match=check["match"])
                if adb.dry_run or check["match"]:
                    adb.shell(f"rm -f {remote_image}", root=True, check=False)
                    step("device-image-removed")
                else:
                    if check["device_sha256"] is None:
                        why = "its SHA-256 could not be computed on the device"
                    elif check["local_sha256"] is None:
                        why = "the pulled file could not be hashed"
                    else:
                        why = "its SHA-256 on the device differs from the SHA-256 of the pulled file"
                    reason = f"the device copy was kept at {remote_image}: {why}"
                    record["warnings"].append(reason)
                    record["partial_reasons"].append(reason)
                    step("device-image-kept", remote=remote_image, reason=why)
    finally:
        if set_kptr_restrict and kptr_original not in ("", "0"):
            adb.shell(f"echo {kptr_original} > /proc/sys/kernel/kptr_restrict", root=True, check=False)
            step("kptr_restrict-restored", value=kptr_original)
        if not keep_on_device:
            adb.shell(f"rm -f {remote_binary}", root=True, check=False)
            step("binary-removed")

    if lemon_output is not None:
        record["lemon_returncode"] = lemon_output.returncode
        if lemon_output.returncode != 0:
            record["warnings"].append(f"LEMON exited with code {lemon_output.returncode}; the image may be "
                                      "incomplete even if it parses (see lemon_stderr.txt)")
    if lemon_output is not None and not adb.dry_run:
        (folder / "lemon_stdout.txt").write_bytes(lemon_output.stdout)
        (folder / "lemon_stderr.txt").write_bytes(lemon_output.stderr)

    # 4. Kernel symbols and BTF for a Volatility profile (after the dump, so they do not disturb it).
    # Each file is written on the phone by the root shell (its output never passes through a terminal),
    # copied with adb pull, and hashed on the phone and here. Output read back through su can be changed
    # on the way: CRLF was seen with APatch's su, and a pseudo-terminal would turn every LF into CRLF and
    # corrupt the binary BTF (the cause is not tested). A copy whose hash differs from the phone's is never
    # used. Each file is written to the phone's storage for a short time (about 27 MB in all on a Pixel 6a)
    # and is removed in a finally, so the removal runs even when a step in between fails.
    if profile_inputs:
        record["profile_inputs"] = {}
        for name, command in (("kallsyms", "cat /proc/kallsyms"), ("btf_symb", "cat /sys/kernel/btf/vmlinux")):
            target = folder / name
            remote = f"{device_dir}/uf_{name}"
            write = f"{command} > {remote}"
            if set_kptr_restrict and name == "kallsyms" and kptr_original not in ("", "0"):
                write = f"echo 0 > /proc/sys/kernel/kptr_restrict; {write}; echo {kptr_original} > /proc/sys/kernel/kptr_restrict"
            try:
                adb.shell(write, root=True, check=False)
                adb.shell(f"chmod 644 {remote}", root=True, check=False)
                try:
                    adb.pull(remote, target)
                except AdbError as error:
                    record["warnings"].append(f"{name} could not be copied from the phone: {error}")
                if target.exists():
                    check = device_hash_check(adb, remote, target)
                    entry = {"bytes": target.stat().st_size, "transfer": "adb pull of a file written on the phone",
                             "device_sha256": check["device_sha256"], "local_sha256": check["local_sha256"],
                             "match": check["match"], "command": check["command"]}
                    if not adb.dry_run and check["match"] is not True:
                        entry["accepted"] = False
                        problem = profile_input_problem(name, target, check)
                        record["warnings"].append(problem)
                        record["partial_reasons"].append(problem)
                        target.replace(target.with_name(name + ".rejected"))
                        step(f"{name}-rejected", reason=problem)
                    else:
                        entry["accepted"] = True
                        step(f"{name}-saved", bytes=entry["bytes"], sha256=check["local_sha256"],
                             device_sha256=check["device_sha256"], match=check["match"])
                    record["profile_inputs"][name] = entry
            finally:
                adb.shell(f"rm -f {remote}", root=True, check=False)
        # The value was put back in the same shell command; read it again to show that it was.
        after = adb.shell("cat /proc/sys/kernel/kptr_restrict", root=True, check=False).text.strip()
        step("kptr_restrict-checked", value=after)
        if not adb.dry_run and after != kptr_original:
            record["warnings"].append(f"kptr_restrict is {after or 'unreadable'} after saving the profile inputs; "
                                      f"it was {kptr_original or 'unreadable'} before")

    # 5. Verify what arrived.
    if adb.dry_run:
        record["finished_utc"] = utc_now()
        record["dry_run"] = True
        return record
    if not image_path.exists() or image_path.stat().st_size == 0:
        raise AdbError("no image data arrived; see lemon_stdout.txt and lemon_stderr.txt")
    hashes = hash_file(image_path, ("sha256", "md5"))
    write_sidecar(image_path, "sha256", hashes["sha256"])
    record["image"] = {"path": str(image_path), "bytes": image_path.stat().st_size, **hashes}
    if record.get("transfer") and record["transfer"]["sha256"] != hashes["sha256"]:
        record["warnings"].append("hash of the stream as received differs from the hash of the saved file")
        record["partial_reasons"].append(STREAM_HASH_DIFFERS)
    image = None
    try:
        image = MemoryImage(image_path, strict=False)
        record["lime"] = {"ranges": len(image.ranges), "total_bytes": image.total_bytes, "warnings": image.warnings}
        if iomem:
            record["coverage"] = compare_with_iomem(image, iomem)
    except LimeFormatError as error:
        record["warnings"].append(f"the image did not parse as LiME: {error}")
    if measuring:
        record["measuring"] = close_measuring(measuring, record, image_path, hashes, image, key, sign_key, echo)
        log.append("acquire-measured", acquisition_log=acqlog.LOG_NAME,
                   acquisition_log_sha256=hash_file(folder / acqlog.LOG_NAME, ("sha256",))["sha256"],
                   **{name: record["measuring"][name] for name in
                      ("chunks", "head_sha256", "keyed_hash", "public_key_signature", "second_pass")})
    record["finished_utc"] = utc_now()
    # The serial number, the adb folder and host file paths are not recorded (as phone-capture does).
    record["adb_history"] = [scrub(entry, adb.serial) for entry in adb.history]
    with open(folder / "acquisition.json", "x", encoding="utf-8") as handle:  # "x": never replaced
        handle.write(json.dumps(record, indent=2))
    log.append(
        "acquire-finish",
        image=str(image_path),
        sha256=hashes["sha256"],
        md5=hashes["md5"],
        bytes=record["image"]["bytes"],
        warnings=record["warnings"],
    )
    return record
