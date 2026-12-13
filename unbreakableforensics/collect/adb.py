"""A small, logged wrapper around the ``adb`` command.

Every call is recorded (argument list, UTC start time, exit code, SHA-256 of
the output) so that the case log can show exactly what was run against the
device. ``dry_run`` prints the commands without running them.
"""

from __future__ import annotations

import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..caselog import utc_now


class AdbError(RuntimeError):
    """adb is missing, the device is unavailable, or a command failed."""


@dataclass
class AdbResult:
    argv: list[str]
    returncode: int
    stdout: bytes
    stderr: bytes
    started_utc: str
    seconds: float
    dry_run: bool = False

    @property
    def text(self) -> str:
        return self.stdout.decode("utf-8", "replace")

    @property
    def error_text(self) -> str:
        return self.stderr.decode("utf-8", "replace")

    def record(self) -> dict:
        return {
            "argv": self.argv,
            "started_utc": self.started_utc,
            "seconds": round(self.seconds, 3),
            "returncode": self.returncode,
            "stdout_bytes": len(self.stdout),
            "stdout_sha256": hashlib.sha256(self.stdout).hexdigest(),
            "stderr": self.error_text[-500:],
            "dry_run": self.dry_run,
        }


def adb_candidates() -> list[Path]:
    """Places adb is usually installed, including the Android Studio default on Windows."""
    found: list[Path] = []
    for variable in ("ADB",):
        if os.environ.get(variable):
            found.append(Path(os.environ[variable]))
    which = shutil.which("adb")
    if which:
        found.append(Path(which))
    executable = "adb.exe" if sys.platform.startswith("win") else "adb"
    roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    if os.environ.get("LOCALAPPDATA"):
        roots.append(str(Path(os.environ["LOCALAPPDATA"]) / "Android" / "Sdk"))
    home = Path.home()
    roots += [str(home / "Android" / "Sdk"), str(home / "Library" / "Android" / "sdk")]
    for root in roots:
        if root:
            found.append(Path(root) / "platform-tools" / executable)
    return found


def find_adb(explicit: str | None = None) -> str:
    if explicit:
        if Path(explicit).is_file():
            return explicit
        raise AdbError(f"adb not found at {explicit}")
    for candidate in adb_candidates():
        if candidate.is_file():
            return str(candidate)
    raise AdbError(
        "adb was not found. Install Android SDK Platform-Tools, or pass --adb with the full path "
        r"(on Windows usually %LOCALAPPDATA%\Android\Sdk\platform-tools\adb.exe)."
    )


Runner = Callable[..., subprocess.CompletedProcess]


def hidden_window() -> dict:
    """On Windows, start adb without a console window of its own.

    adb is a console program. Started from the desktop window, or from a
    command the window runs hidden, Windows would open a new console box for
    every adb call. Elsewhere this adds nothing.
    """
    if sys.platform.startswith("win"):
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000), "stdin": subprocess.DEVNULL}
    return {}


@dataclass
class Adb:
    serial: str | None = None
    adb_path: str | None = None
    dry_run: bool = False
    runner: Runner | None = None
    echo: Callable[[str], None] | None = None
    history: list[dict] = field(default_factory=list)
    _root_style: str | None = None
    _hidden: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.adb_path is None:
            self.adb_path = "adb" if (self.dry_run or self.runner) else find_adb()
        if self.runner is None:
            self.runner = subprocess.run
            self._hidden = hidden_window()

    def argv(self, *args: str) -> list[str]:
        base = [self.adb_path]
        if self.serial:
            base += ["-s", self.serial]
        return base + [str(arg) for arg in args]

    def run(self, *args: str, check: bool = True, timeout: float | None = 120, stdout_path: str | Path | None = None) -> AdbResult:
        argv = self.argv(*args)
        started = utc_now()
        clock = time.monotonic()
        if self.dry_run:
            if self.echo:
                self.echo("[dry run] " + " ".join(shlex.quote(a) for a in argv))
            result = AdbResult(argv, 0, b"", b"", started, 0.0, True)
            self.history.append(result.record())
            return result
        try:
            if stdout_path is not None:
                with open(stdout_path, "wb") as out:
                    proc = self.runner(argv, stdout=out, stderr=subprocess.PIPE, timeout=timeout, **self._hidden)
                stdout = b""  # the caller hashes the file it asked for
            else:
                proc = self.runner(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout, **self._hidden)
                stdout = proc.stdout or b""
        except FileNotFoundError:
            raise AdbError(f"could not run {self.adb_path}; is Platform-Tools installed?") from None
        except subprocess.TimeoutExpired:
            raise AdbError(f"timed out after {timeout} s: {' '.join(argv)}") from None
        result = AdbResult(argv, proc.returncode, stdout, proc.stderr or b"", started, time.monotonic() - clock)
        record = result.record()
        if stdout_path is not None:
            record["stdout_path"] = str(stdout_path)
        self.history.append(record)
        if check and proc.returncode != 0:
            raise AdbError(f"adb exited with {proc.returncode}: {' '.join(argv)}\n{result.error_text.strip()}")
        return result

    # --- device state -------------------------------------------------------

    def state(self) -> str:
        return self.run("get-state", check=False).text.strip() or "unknown"

    def devices(self) -> list[dict]:
        listing = self.run("devices", "-l").text.splitlines()[1:]
        devices = []
        for line in listing:
            parts = line.split()
            if len(parts) >= 2:
                extras = dict(item.split(":", 1) for item in parts[2:] if ":" in item)
                devices.append({"serial": parts[0], "state": parts[1], **extras})
        return devices

    # --- shell and root -----------------------------------------------------

    def root_style(self) -> str:
        """How to run a command as root: 'uid0' (adb root), 'su-c' (Magisk) or 'su0' (AOSP su)."""
        if self._root_style:
            return self._root_style
        if self.dry_run:
            self._root_style = "su-c"
            return self._root_style
        if self.run("shell", "id -u", check=False).text.strip() == "0":
            self._root_style = "uid0"
        elif self.run("shell", "su -c 'id -u'", check=False).text.strip() == "0":
            self._root_style = "su-c"
        elif self.run("shell", "su 0 id -u", check=False).text.strip() == "0":
            self._root_style = "su0"
        else:
            self._root_style = "none"
        return self._root_style

    def wrap_root(self, command: str) -> str:
        style = self.root_style()
        if style == "uid0":
            return command
        if style == "su-c":
            return "su -c " + shlex.quote(command)
        if style == "su0":
            return "su 0 sh -c " + shlex.quote(command)
        raise AdbError(
            "root is not available: 'adb root' did not give uid 0 and su did not work. On an emulator use "
            "a Google APIs (not Google Play) system image; on a phone, root it first (see the command-line guide)."
        )

    def shell(self, command: str, root: bool = False, check: bool = True, timeout: float | None = 120) -> AdbResult:
        return self.run("shell", self.wrap_root(command) if root else command, check=check, timeout=timeout)

    def exec_out(self, command: str, stdout_path: str | Path, root: bool = False, check: bool = True, timeout: float | None = 600) -> AdbResult:
        """Binary-safe copy of a command's output straight to a host file (nothing written on the device)."""
        return self.run("exec-out", self.wrap_root(command) if root else command, check=check, timeout=timeout, stdout_path=stdout_path)

    def getprop(self) -> dict[str, str]:
        properties = {}
        for line in self.shell("getprop", check=False).text.splitlines():
            if line.startswith("[") and "]: [" in line:
                key, _, value = line.partition("]: [")
                properties[key[1:]] = value.rstrip("]")
        return properties

    # --- files and ports ----------------------------------------------------

    def push(self, local: str | Path, remote: str) -> AdbResult:
        return self.run("push", str(local), remote, timeout=600)

    def pull(self, remote: str, local: str | Path, timeout: float | None = None) -> AdbResult:
        return self.run("pull", remote, str(local), timeout=timeout)

    def reverse(self, device_port: int, host_port: int) -> AdbResult:
        return self.run("reverse", f"tcp:{device_port}", f"tcp:{host_port}")

    def reverse_remove(self, device_port: int) -> AdbResult:
        return self.run("reverse", "--remove", f"tcp:{device_port}", check=False)
