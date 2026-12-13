"""What the per-process view shows beyond one row of processes.csv: the chain of parents and each process's age.

Parent chain. Each process names its parent (``task_struct.real_parent``;
the RAM map records the parent's thread group ID, as ``/proc/PID/status``
does). The chain follows those parents upwards and stops at PID 1 (init),
PID 2 (kthreadd) or PID 0 (the first task, ``init_task``, which is its own
parent). It is written as PIDs, nearest parent first, separated by `` > ``,
for example ``700 > 1``. A chain that cannot be followed to the end says why
in its last part, and nothing is guessed:

- ``unknown (parent not read)``: the parent's ID could not be read;
- ``N (not in the process list; its parents are unknown)``: the parent's ID
  N was read, but N is not one of the processes the kernel listed (it may have
  exited, or be hidden), so the chain cannot go on;
- ``loop (back to N)``: following the parents came back to a process already
  in the chain, which a consistent task list never does.

The first task itself has no parent: ``none (the first task)``.

Age. A process's start time is counted from boot
(``task_struct.start_boottime``). Its age at the capture is the time since
boot at the capture minus that start. The time since boot comes from one of
two places, and the basis says which:

- the phone's own time since boot, read just before the capture and saved in
  ``acquisition.json`` (0.23.0 and later captures). The capture itself takes
  time, so a process that started after the read has no age (unknown);
- otherwise, the newest process start in the RAM map, a lower bound on the time
  since boot. Every age is then a lower bound, shown as "at least".

Without either, the age is unknown. The kernel's own clock (the timekeeper) is
not read yet.

Package. The app package a process belongs to is only guessed from its name
(``apps.package_guess``), and is always labelled as guessed.
"""

from __future__ import annotations

from . import apps

CHAIN_FIRST = "none (the first task)"
CHAIN_NOT_READ = "unknown (parent not read)"
CHAIN_MISSING = "{} (not in the process list; its parents are unknown)"
CHAIN_TOO_LONG = "unknown (chain longer than {} parents)"
CHAIN_SEPARATOR = " > "
CHAIN_ENDS = (0, 1, 2)  # the first task, init and kthreadd
MAX_CHAIN = 64

BASIS_CLOCK = "phone clock: time since boot read just before the capture (acquisition.json)"
BASIS_BOUND = "lower bound: counted from the newest process start in the RAM map"
BASIS_UNKNOWN = "unknown: no time since boot at the capture"

AGE_NO_START = "unknown (start time not read)"
AGE_NO_UPTIME = "unknown (time since boot at the capture not known)"
AGE_AFTER_CLOCK = "unknown (started after the phone's clock was read)"

PACKAGE_LABEL = "guessed from the name"


def _pid(value) -> int | None:
    """A PID from a CSV cell or an int; None when it is empty or not a number."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    text = str(value).strip()
    try:
        return int(text)
    except ValueError:
        return None


def chain_for(own_pid: int | None, parent: int | None, parent_of: dict) -> str:
    """The chain of parents of one process.

    ``parent`` is its own parent's ID (None when not read) and ``parent_of``
    maps the ID of every listed process to its parent's ID (None when not read).
    """
    if own_pid == 0:
        return CHAIN_FIRST
    parts: list[str] = []
    seen = {own_pid} if own_pid is not None else set()
    for _ in range(MAX_CHAIN):
        if parent is None:
            parts.append(CHAIN_NOT_READ)
            return CHAIN_SEPARATOR.join(parts)
        if parent in seen:
            parts.append(f"loop (back to {parent})")
            return CHAIN_SEPARATOR.join(parts)
        if parent != 0 and parent not in parent_of:
            parts.append(CHAIN_MISSING.format(parent))
            return CHAIN_SEPARATOR.join(parts)
        parts.append(str(parent))
        if parent in CHAIN_ENDS:
            return CHAIN_SEPARATOR.join(parts)
        seen.add(parent)
        parent = parent_of[parent]
    parts.append(CHAIN_TOO_LONG.format(MAX_CHAIN))
    return CHAIN_SEPARATOR.join(parts)


def chains(pairs) -> list[str]:
    """The chain for each (pid, parent pid) pair, in order. The first row with a PID decides its parent."""
    pairs = [(_pid(pid), _pid(parent)) for pid, parent in pairs]
    parent_of: dict = {}
    for pid, parent in pairs:
        if pid is not None and pid not in parent_of:
            parent_of[pid] = parent
    return [chain_for(pid, parent, parent_of) for pid, parent in pairs]


def chain_pids(text: str) -> list[int]:
    """The PIDs in a chain, nearest parent first (the reasons at the end are left out)."""
    out = []
    for part in (text or "").split(CHAIN_SEPARATOR):
        number = _pid(part)
        if number is not None:
            out.append(number)
    return out


def uptime_at_capture(clock: dict | None, starts) -> tuple[float | None, str]:
    """(time since boot at the capture in seconds, its basis)."""
    uptime = (clock or {}).get("uptime_seconds")
    if isinstance(uptime, (int, float)) and not isinstance(uptime, bool) and uptime >= 0:
        return float(uptime), BASIS_CLOCK
    known = []
    for value in starts or ():
        try:
            known.append(float(value))
        except (TypeError, ValueError):
            continue
    if known:
        return max(known), BASIS_BOUND
    return None, BASIS_UNKNOWN


def age(start, uptime: float | None, basis: str) -> tuple[float | None, str]:
    """(age in seconds or None, why it is unknown or an empty string)."""
    try:
        started = float(start)
    except (TypeError, ValueError):
        return None, AGE_NO_START
    if uptime is None or basis == BASIS_UNKNOWN:
        return None, AGE_NO_UPTIME
    value = uptime - started
    if value < 0:
        return None, AGE_AFTER_CLOCK
    return round(value, 3), ""


def duration(seconds: float | None) -> str:
    """A length of time as a person reads it: 45 s, 12 min 5 s, 3 h 4 min, 2 d 5 h."""
    if seconds is None:
        return ""
    whole = int(seconds)
    days, rest = divmod(whole, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days} d {hours} h"
    if hours:
        return f"{hours} h {minutes} min"
    if minutes:
        return f"{minutes} min {secs} s"
    return f"{secs} s"


def age_text(age_seconds: float | None, reason: str, basis: str) -> str:
    """The age as the report shows it, with "at least" for a lower bound, or why it is unknown."""
    if age_seconds is None:
        return reason or AGE_NO_UPTIME
    text = duration(age_seconds)
    return f"at least {text}" if basis == BASIS_BOUND else text


def package_guess(name: str) -> str:
    """The app package guessed from a process name; empty when the name does not look like one."""
    return apps.package_guess(name)
