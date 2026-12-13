"""Kernel integrity indicator: processes that the PID table holds and the task list does not (or the reverse).

Linux v6.1 and v5.15 keep every process and thread in two places. The task
list links ``task_struct.tasks`` from ``init_task`` (one entry per thread
group leader) with the other threads on ``thread_group``. The PID table is
``init_pid_ns.idr`` (``struct idr``: ``idr_rt`` is an xarray, ``idr_base`` is
added to each index to give the PID number). Each leaf is a ``struct pid``
whose ``tasks[PIDTYPE_PID]`` hlist names the task that owns that number
through ``task_struct.pid_links``. A process unlinked from the task list to
hide it still has its PID table entry, and the reverse also happens when a
process has been removed from the table.

xarray entries: ``(v & 3) == 2`` is an internal entry. Above 4096 it is a
node pointer (``xa_node`` has ``shift`` and 64 ``slots``); at or below 4096 it
is a retry, zero or sibling marker and is skipped. ``(v & 3) == 0`` and
non-zero is a leaf.

Reported, in order: a task in the PID table and not in the task list (not
explained, an indicator); a task in the task list and not in the PID table
(an indicator, except PID 0, the idle tasks); a PID number held only by a
process group or session (not an indicator); a task with ``exit_state`` set
seen in one view only (the process was exiting, not an indicator). Missing
symbols, fields or unreadable memory give "unknown" with the reason.

A thread group whose ``thread_group`` list does not return to its leader (or
has an unreadable pointer) no longer makes the whole check unknown. The
comparison is then partial: the groups are counted, a task reached only
through such a list and missing from the PID table, and a PID table task
whose ``tgid`` is one of those groups' (or cannot be read), "cannot be
judged". Such a task counts neither as hidden nor as not hidden.

The main task list (``tasks``) has the same rule.
When it leads back to an earlier entry, or a next pointer is zero or cannot
be read (it leaves the image), the walk stops there and what was read is
kept. The comparison runs on that part and is marked partial with the reason
and the number of tasks read. A task in the PID table and not in the part
read is listed as NOT_IN_PARTIAL_LIST, never as an indicator: a process
missing from a partial list is not evidence of hiding. A task in the part
read and not in the PID table is judged as before. Only the task limit still
gives "unknown".

A live capture is not atomic. A difference stays an indicator, but is marked
"possibly capture timing (not explained)" when a kernel field supports that
reading: ``PF_EXITING`` is set in the task's ``flags``, or its ``start_time``
is later than that of every task in the other view (so it may have been
created after that view was read). When the capture's length is known (from
the acquisition.json beside the image), the start_time reading counts only
for a task that started no more than that length before the newest task in
either view: a task created after one view was read and before the other
started during the capture, and no task started after the capture ended. An
older one gets a reason saying capture timing cannot account for it. When the
length is not known the reading is not bounded, and the reason says so.
Neither field explains the difference; the mark only says timing is possible.

When the phone's time since boot at the start of the capture is known (the clock record of the acquisition.json
beside the image, read just before the capture), a task whose ``start_time`` is later than that did not exist
when the capture began, so a view read before it was created cannot hold it. ``start_time`` sits in the image,
so a tool that hides a task can write it, and it is not trusted alone (review of 13 December 2026, point 4,
an earlier session). The row is marked TIMING_STARTED ("consistent with capture timing") with
"confidence": "low" only when the capture's length is known, the start falls inside the capture, and
``start_boottime``, which copy_process() sets on the line after ``start_time``, agrees (never below
``start_time``, and inside the capture too). A start after the capture ended is not possible and is marked
STARTED_AFTER_END at normal confidence. Otherwise the row keeps normal confidence and its detail says why the
reading is not trusted. It stays an indicator in every case. ``start_time`` counts monotonic time, which never
runs ahead of the boot clock the phone reports, so the comparison can only miss such a task, never claim one
wrongly (Pixel 6a B5). Linux v6.1 sources relied on:

- ``task_struct.flags``, ``exit_state``, ``thread_group`` and ``start_time``
  (monotonic nanoseconds):
  https://elixir.bootlin.com/linux/v6.1/source/include/linux/sched.h#L761
  https://elixir.bootlin.com/linux/v6.1/source/include/linux/sched.h#L876
  https://elixir.bootlin.com/linux/v6.1/source/include/linux/sched.h#L1005
  https://elixir.bootlin.com/linux/v6.1/source/include/linux/sched.h#L1039
- ``PF_EXITING`` is 0x00000004:
  https://elixir.bootlin.com/linux/v6.1/source/include/linux/sched.h#L1720
- do_exit() sets PF_EXITING through exit_signals() before exit_notify() sets
  exit_state:
  https://elixir.bootlin.com/linux/v6.1/source/kernel/exit.c#L776
  https://elixir.bootlin.com/linux/v6.1/source/kernel/signal.c#L2941
  https://elixir.bootlin.com/linux/v6.1/source/kernel/exit.c#L688
- __unhash_process() removes a task from the PID table and the task lists
  together: https://elixir.bootlin.com/linux/v6.1/source/kernel/exit.c#L75
- copy_process() sets start_time, then adds the task to the task lists and
  the PID table together under tasklist_lock:
  https://elixir.bootlin.com/linux/v6.1/source/kernel/fork.c#L2380
  https://elixir.bootlin.com/linux/v6.1/source/kernel/fork.c#L2455
  https://elixir.bootlin.com/linux/v6.1/source/kernel/fork.c#L2466
  https://elixir.bootlin.com/linux/v6.1/source/kernel/fork.c#L2471

Row fields. Each indicator row (a task in one view only) also records kernel
fields that say how far the task had got in being removed, in ``fields``, and
a ``reason`` that lists those which support capture timing, or "no field
supports capture timing". They do not change the row's kind, its indicator
flag or its timing mark, which stay as above. A tool that unlinks a task with
the same kernel functions leaves the same values, so a reason is never an
explanation. The fields, with Linux v6.1 sources:

- ``pid_links[PIDTYPE_PID].pprev`` equal to ``LIST_POISON2``: detach_pid()
  takes the task off its PID with hlist_del_rcu(), which writes that value,
  and sets ``thread_pid`` to NULL; __unhash_process() does this when a task is
  released (kernel/pid.c lines 346 and 347, kernel/exit.c line 77,
  include/linux/rculist.h line 514).
  https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/pid.c
  https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/exit.c
  https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/rculist.h
- ``tasks.prev`` and ``thread_group.prev`` equal to ``LIST_POISON2``:
  list_del_rcu() (rculist.h line 158), which __unhash_process() applies to
  both (exit.c lines 83 and 87).
- ``LIST_POISON2`` is 0x122 plus ``POISON_POINTER_DELTA``
  (include/linux/poison.h lines 13 and 24), which is
  ``CONFIG_ILLEGAL_POINTER_VALUE``, 0xdead000000000000 on arm64
  (arch/arm64/Kconfig line 306), so 0xdead000000000122.
  https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/poison.h
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/Kconfig
- whether the neighbours on the task's own list (``tasks`` for a group
  leader, ``thread_group`` for another thread) still point at it. For a task
  in the PID table only, they do when it was linked as they were copied; for
  a task in the task list only, one that does not shows the list changed
  while it was copied.
- ``signal->flags`` with ``SIGNAL_GROUP_EXIT`` (0x4, include/linux/sched/
  signal.h line 255) or ``signal->group_exec_task`` set (line 115): the group
  was exiting, or a thread was in exec, where de_thread() swaps the leader's
  PID with exchange_tids() and releases the old leader (fs/exec.c lines 1064,
  1129 and 1156).
  https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/sched/signal.h
  https://raw.githubusercontent.com/torvalds/linux/v6.1/fs/exec.c
- PID reuse: ``thread_pid->numbers[0].nr`` compared with the PID table slot.
  free_pid() removes the number from the table (kernel/pid.c line 152), after
  which it can be given out again.

This is an indicator to investigate, not proof of compromise.
"""

from __future__ import annotations

import struct

from .pages import read_pointer
from .syscalls import FOUND, INSTANT_NOTE, NONE_FOUND, NOT_PROOF, OWN_KERNEL, UNKNOWN

XA_CHUNK_SIZE = 64
XA_INTERNAL_MAX = 4096
MAX_NODES = 200_000
MAX_TASKS = 200_000
# leaves kept by one walk: up to 64 for each of MAX_NODES nodes was about 1.6 GB (open item O3 of the hostile-input
# review); a real PID table holds one leaf per PID in use
MAX_LEAVES = MAX_TASKS
HLIST_NODE = 16  # two pointers on a 64-bit kernel; _hlist_node(ctx) gives it for the kernel at hand


def _ps(ctx) -> int:
    """Bytes in a kernel pointer: 8 unless the context says the kernel is 32-bit."""
    return getattr(ctx, "pointer_size", 8)


def _hlist_node(ctx) -> int:
    return 2 * _ps(ctx)  # struct hlist_node is next and pprev

HELD_BY_GROUP = "PID number held by a process group or session"
EXITING = "process was exiting"
UNREADABLE = "unknown (task unreadable)"
STATE_UNREADABLE = "unknown (unreadable task state)"
NOT_IN_LIST = "in the PID table but not in the task list (not explained)"
SKIPPED_RUN = ("in the PID table, in a run of processes that the task list as copied skips; the run's own links are "
               "intact (not explained)")
NOT_EXPLAINED = "not explained"
SHARED_THREAD_LIST = "its thread list is one another group's walk already reached (not explained)"
RUN_NOTE = ("Clean emulator captures show the same shape: a run of processes whose own "
            "task-list links are intact while the link into the run, as copied, skips it, which a copy taken at "
            "different moments can give. A rootkit that unlinked a block of processes by changing only the two links "
            "around it would look the same, so such a run is not explained either way; a single process unlinked on "
            "its own stays an indicator.")
NOT_IN_TABLE = "in the task list but not in the PID table"
UNCHECKED = "in the task list; the PID table could not be read completely, so this is not checked"
CANNOT_JUDGE = "cannot be judged (its thread group could not be walked completely)"
NOT_IN_PARTIAL_LIST = ("in the PID table; the task list was read only in part, so a process missing from it is not "
                       "evidence of hiding")
LIST_LOOPED = "the task list led back to an earlier entry, not to init_task"
LIST_LEFT_IMAGE = "a next pointer in the task list could not be read (it leaves the image)"
LIST_ZERO = "a next pointer in the task list is zero"
LIST_PARTIAL_ENDS = (LIST_LOOPED, LIST_LEFT_IMAGE, LIST_ZERO)
TIMING = "possibly capture timing (not explained)"
TIMING_STARTED = "consistent with capture timing: it started after the capture began (not explained)"
STARTED_AFTER_END = "not possible: it started after the capture ended (not explained)"
LIVE_CAVEAT = ("A live capture is not atomic: the PID table and the task list were read at different moments, "
               "so a process starting or ending in between can appear in one only.")
PF_EXITING = 0x00000004
# LIST_POISON2 on arm64: 0x122 + POISON_POINTER_DELTA (CONFIG_ILLEGAL_POINTER_VALUE 0xdead000000000000).
LIST_POISON2 = 0xDEAD000000000122
SIGNAL_GROUP_EXIT = 0x00000004
NO_TIMING_FIELD = "no field supports capture timing"
NOT_BOUNDED = "the capture's length is not known, so this reading is not bounded by it"
UNLINK_CAVEAT = ("none of this explains the difference: a tool that unlinks a task with the kernel's own "
                 "functions leaves the same values")
ROW_FIELDS = {"signal": ("task_struct", "signal"), "thread_pid": ("task_struct", "thread_pid"),
              "signal_flags": ("signal_struct", "flags"), "group_exec_task": ("signal_struct", "group_exec_task"),
              "pid_numbers": ("pid", "numbers"), "upid_nr": ("upid", "nr")}
PID_TABLE_FIELDS = {"xa_head": ("pid_namespace", "idr.idr_rt.xa_head"), "idr_base": ("pid_namespace", "idr.idr_base"),
                    "xa_shift": ("xa_node", "shift"), "xa_slots": ("xa_node", "slots"),
                    "pid_tasks": ("pid", "tasks"), "pid_links": ("task_struct", "pid_links")}


def _unknown(reason: str) -> dict:
    return {"status": UNKNOWN, "result": f"unknown ({reason})", "summary": f"unknown ({reason})",
            "reason": reason, "indicators": [], "notes": [], "counts": {},
            "sentences": [NOT_PROOF, OWN_KERNEL]}


def _offsets(p, wanted: dict) -> tuple[dict | None, str]:
    """Offsets for {key: (struct, field)}; (None, reason) for the first one the profile lacks."""
    found = {}
    for key, (struct_name, field_path) in wanted.items():
        try:
            found[key] = p.offset(struct_name, field_path)
        except Exception:  # noqa: BLE001 - a missing field is "unknown", whatever the profile raises
            return None, f"the BTF has no {struct_name}.{field_path}"
    return found, ""


def xa_walk(ctx, head: int, base: int = 0, limit: int = MAX_NODES,
            values: bool = False) -> tuple[list[tuple[int, int]], dict]:
    """Leaves of an xarray from its ``xa_head`` entry: ([(index plus base, entry)], notes).

    Each node is visited once and at most ``limit`` nodes are read, so a cyclic
    or damaged tree ends instead of looping. At most MAX_LEAVES leaves are kept;
    the walk stops at the next one, with ``hit_limit`` and ``leaf_limit`` set.
    With ``values`` a value entry (low bit set, such as a shmem swap entry) is
    kept as a leaf too; otherwise it is counted in ``skipped_entries``.
    """
    p = ctx.p
    shift_off = p.offset("xa_node", "shift")
    slots_off = p.offset("xa_node", "slots")
    notes = {"nodes": 0, "unreadable_nodes": 0, "repeated_nodes": 0, "hit_limit": False, "skipped_entries": 0,
             "leaf_limit": False}
    leaves: list[tuple[int, int]] = []
    if head & 3 == 0 or (values and head & 1):
        if head:
            leaves.append((base, head))
        return leaves, notes
    if head & 3 != 2 or head <= XA_INTERNAL_MAX:
        notes["skipped_entries"] += 1
        return leaves, notes
    visited: set[int] = set()
    stack = [(head - 2, 0)]
    while stack:
        node, prefix = stack.pop()
        if node in visited:
            notes["repeated_nodes"] += 1
            continue
        if len(visited) >= limit:
            notes["hit_limit"] = True
            break
        visited.add(node)
        raw = ctx.read_kva(node + slots_off, XA_CHUNK_SIZE * _ps(ctx))
        shift_raw = ctx.read_kva(node + shift_off, 1)
        if raw is None or shift_raw is None:
            notes["unreadable_nodes"] += 1
            continue
        notes["nodes"] += 1
        shift = shift_raw[0]
        if shift > 63:
            notes["unreadable_nodes"] += 1
            continue
        for slot, entry in enumerate(struct.unpack(f"<{XA_CHUNK_SIZE}{'Q' if _ps(ctx) == 8 else 'I'}", raw)):
            index = prefix | (slot << shift)
            if entry == 0:
                continue
            kind = entry & 3
            if kind == 2:
                if entry <= XA_INTERNAL_MAX:
                    notes["skipped_entries"] += 1  # retry, zero or sibling
                else:
                    stack.append((entry - 2, index))
            elif kind == 0 or (values and entry & 1):
                if len(leaves) >= MAX_LEAVES:
                    notes["hit_limit"] = notes["leaf_limit"] = True
                    stack.clear()
                    break
                leaves.append((index + base, entry))
            else:
                notes["skipped_entries"] += 1  # a value entry, not a pointer
    leaves.sort()
    return leaves, notes


def _read(ctx, address: int, fmt: str):
    size = struct.calcsize(fmt)
    data = ctx.read_kva(address, size)
    return None if data is None else struct.unpack(fmt, data)[0]


def thread_list_offsets(p) -> tuple[dict | None, str]:
    """How a thread group's threads are linked: {"thread_group": the per-task link's offset, and in the "signal" mode
    also "signal" and "thread_head"}, or (None, reason).

    Up to Linux 6.6 ``task_struct.thread_group`` links the threads in a ring through the leader. Linux 6.7 removed
    it; from then the threads hang off ``signal_struct.thread_head`` through ``task_struct.thread_node``, the leader
    included (https://raw.githubusercontent.com/torvalds/linux/v6.12/include/linux/sched/signal.h lines 99 and
    651-652; kernel/fork.c lines 1852-1854 and 2583-2584 at v6.12). The ring is used where the BTF has it, so the
    releases checked on a phone are read as before."""
    ring, _reason = _offsets(p, {"thread_group": ("task_struct", "thread_group")})
    if ring is not None:
        return dict(ring, mode="ring"), ""
    found, reason = _offsets(p, {"thread_group": ("task_struct", "thread_node"), "signal": ("task_struct", "signal"),
                                 "thread_head": ("signal_struct", "thread_head")})
    if found is None:
        return None, f"neither task_struct.thread_group nor the signal thread list is in the BTF ({reason})"
    return dict(found, mode="signal"), ""


def group_head(ctx, leader: int, o: dict):
    """The list head a thread group's threads hang from, or None when the leader's signal pointer is unreadable."""
    if o.get("mode") != "signal":
        return leader + o["thread_group"]
    signal = read_pointer(ctx, leader + o["signal"])
    return signal + o["thread_head"] if signal else None


def read_task_list(ctx, init_task: int, o: dict) -> tuple[dict[int, dict], str, list[dict]]:
    """Every task reachable from ``init_task``, thread groups expanded.

    Returns ({address: row}, how the task list ended, groups not walked). Each
    group not walked is {"leader", "reason", "tasks"}, where tasks are the
    addresses reached only through that group's unclosed list. A small reader
    of its own so that the comparison does not depend on the process reader
    that the rest of ram-map uses.
    """
    found: dict[int, dict] = {}
    broken: list[dict] = []
    owner_of: dict[int, int] = {}  # thread list node -> the leader whose walk reached it first

    def add(task: int) -> None:
        raw = ctx.read_kva(task + o["comm"], 16) or b""
        found[task] = {"pid": _read(ctx, task + o["pid"], "<i"), "tgid": _read(ctx, task + o["tgid"], "<i"),
                       "comm": raw.split(b"\0")[0].decode("utf-8", "replace"),
                       "exit_state": _read(ctx, task + o["exit_state"], "<i")}

    def walk_group(leader: int) -> tuple[str, set[int]]:
        head = group_head(ctx, leader, o)
        if head is None:
            return "unreadable signal pointer", set()
        node = read_pointer(ctx, head)
        seen = {head}
        reached: set[int] = set()
        while True:
            if node is None:
                return "unreadable thread_group pointer", reached
            if node == head:
                return "ok", reached
            if len(found) >= MAX_TASKS:
                return "limit", reached
            if not node or node in seen:
                return "thread_group did not return to its head", reached
            # a thread belongs to one group: a list another leader already walked is not walked again, so leaders
            # sharing one list cost one walk in all (open item O1 of the hostile-input review)
            if owner_of.setdefault(node, leader) != leader:
                return SHARED_THREAD_LIST, reached
            seen.add(node)
            task = node - o["thread_group"]
            if task not in found:
                add(task)
                reached.add(task)
            node = read_pointer(ctx, node)

    def expand(leader: int) -> str:
        problem, reached = walk_group(leader)
        if problem not in ("ok", "limit"):
            broken.append({"leader": leader, "reason": problem, "tasks": reached})
        return problem

    head = init_task + o["tasks"]
    add(init_task)
    if expand(init_task) == "limit":
        return found, "the task limit was reached", broken
    node = read_pointer(ctx, head)
    seen = {head}
    while True:
        if node is None:
            return found, LIST_LEFT_IMAGE, broken
        if node == head:
            break
        if len(found) >= MAX_TASKS:
            return found, "the task limit was reached", broken
        if not node:
            return found, LIST_ZERO, broken
        if node in seen:
            return found, LIST_LOOPED, broken
        following = read_pointer(ctx, node)
        if following is None:  # the entry itself is not in the image: not added as a task
            return found, LIST_LEFT_IMAGE, broken
        seen.add(node)
        leader = node - o["tasks"]
        if leader not in found:
            add(leader)
        if expand(leader) == "limit":
            return found, "the task limit was reached", broken
        node = following
    return found, "back at init_task", broken


def mark_skipped_runs(ctx, o: dict, rows: list[dict]) -> int:
    """Turn PID-table-only rows that belong to a run of two or more processes into SKIPPED_RUN rows; returns the
    number of runs.

    A run is a chain of process leaders seen only in the PID table, each the task list's next of the one before,
    whose next's prev points back at it (so the chain is intact as copied). The threads of a run's processes go
    with it. A leader in no such chain, and its threads, stay indicators."""
    candidates = {int(row["task"], 16): row for row in rows if row["kind"] == NOT_IN_LIST}
    tgid_of = {task: _read(ctx, task + o["tgid"], "<i") for task in candidates}
    leaders = {task for task in candidates if tgid_of[task] is not None
               and tgid_of[task] == _read(ctx, task + o["pid"], "<i")}

    def step(task: int, offset: int):
        value = read_pointer(ctx, task + o["tasks"] + offset)
        return None if value is None else value - o["tasks"]

    following = {}
    for task in leaders:
        after = step(task, 0)
        if after in leaders and step(after, _ps(ctx)) == task:
            following[task] = after
    starts = set(following) - set(following.values())
    runs = 0
    by_tgid: dict = {}
    for task, row in candidates.items():
        by_tgid.setdefault(tgid_of[task], []).append(row)
    for start in starts:
        chain, task, in_chain = [start], start, {start}
        while task in following and following[task] not in in_chain and len(chain) <= len(leaders):
            task = following[task]
            chain.append(task)
            in_chain.add(task)
        if len(chain) < 2:
            continue
        runs += 1
        tgids = {tgid_of[member] for member in chain}
        for tgid in tgids:
            for row in by_tgid.get(tgid, ()):
                row["kind"], row["indicator"] = SKIPPED_RUN, False
                row["run"] = {"run": runs, "processes": len(chain)}
    return runs


def _task_row(kind: str, indicator: bool, number, task: int, info: dict, detail: str = "", timing: str = "") -> dict:
    return {"kind": kind, "indicator": indicator, "pid": number, "task": f"{task:#x}",
            "comm": info.get("comm", ""), "detail": detail, "timing": timing}


def _latest_start(ctx, tasks, offset: int | None):
    """The largest start_time among tasks; None when any cannot be read (so nothing is compared)."""
    if offset is None:
        return None
    latest = 0
    for task in tasks:
        value = _read(ctx, task + offset, "<Q")
        if value is None:
            return None
        latest = max(latest, value)
    return latest


def _timing(ctx, task: int, t: dict, other_latest, other_view: str, window=None) -> tuple[str, str]:
    """(TIMING or "", the kernel fields behind it) for a task seen in one view only."""
    reasons = _timing_reasons(ctx, task, t, other_latest, other_view, window)
    if not reasons:
        return "", ""
    return TIMING, "; ".join(reasons) + "; a live capture is not atomic, but this does not explain the difference"


def _timing_reasons(ctx, task: int, t: dict, other_latest, other_view: str, window=None) -> list[str]:
    """The flags and start_time readings that support the timing mark.

    ``window`` is (newest start_time in either view, the capture's length in seconds), or None when the length
    is not known; the start_time reading then counts unbounded and says so."""
    reasons = []
    if t.get("flags") is not None:
        flags = _read(ctx, task + t["flags"], "<I")
        if flags is not None and flags & PF_EXITING:
            reasons.append("PF_EXITING is set in its flags (it had begun to exit)")
    if t.get("start_time") is not None and other_latest is not None:
        start = _read(ctx, task + t["start_time"], "<Q")
        if start is not None and start > other_latest:
            reading = f"its start_time is later than that of every task in the {other_view}"
            if window is None or window[0] is None:
                reasons.append(reading + " (" + NOT_BOUNDED + ")")
            elif start >= window[0] - int(window[1] * 1e9):
                reasons.append(reading + f" and within the capture's length ({window[1]:g} s) of the newest task")
    return reasons


def _outside_capture(ctx, task: int, t: dict, other_latest, window) -> list[str]:
    """A reason when the start_time reading is later than the other view but too old to be capture timing."""
    if window is None or window[0] is None or t.get("start_time") is None or other_latest is None:
        return []
    start = _read(ctx, task + t["start_time"], "<Q")
    if start is None or start <= other_latest or start >= window[0] - int(window[1] * 1e9):
        return []
    before = (window[0] - start) / 1e9
    return [f"its start_time is {before:,.0f} s before the newest task in either view, longer than the capture "
            f"({window[1]:g} s), so capture timing cannot account for it; the cause is not established"]


def _neighbours_point_at(ctx, node: int):
    """True, False or None: whether the readable neighbours of a list_head point back at it.

    A neighbour that is the node itself (a list of one), NULL or LIST_POISON2 is not counted, nor is a
    neighbour's pointer that is NULL or unreadable."""
    seen = []
    following, previous = read_pointer(ctx, node), read_pointer(ctx, node + _ps(ctx))
    if following and following != node:
        back = read_pointer(ctx, following + _ps(ctx))
        seen.append(back == node if back else None)
    if previous and previous not in (node, LIST_POISON2):
        forward = read_pointer(ctx, previous)
        seen.append(forward == node if forward else None)
    if False in seen:
        return False
    if seen and all(seen):
        return True
    return None


def _row_fields(ctx, task: int, o: dict, f: dict, pid_type: int, in_table_only: bool, number,
                slot_entry) -> tuple[dict, list[str]]:
    """(fields, reasons that support capture timing) for a task seen in one view only.

    ``f`` holds the optional offsets of ROW_FIELDS (None when the BTF lacks one). ``number`` is the PID table
    slot for a task in the table only, and the task's pid for a task in the list only; ``slot_entry`` is the
    struct pid in that slot (None when the slot is empty)."""
    fields: dict = {}
    reasons: list[str] = []
    pprev = read_pointer(ctx, task + o["pid_links"] + pid_type * _hlist_node(ctx) + _ps(ctx))
    fields["pid_link_pprev_poison"] = None if pprev is None else pprev == LIST_POISON2
    if fields["pid_link_pprev_poison"]:
        reasons.append("pid_links[PIDTYPE_PID].pprev is LIST_POISON2, so detach_pid had taken it off its PID, as "
                       "happens when a task is released")
    thread_pid = read_pointer(ctx, task + f["thread_pid"]) if f.get("thread_pid") is not None else None
    fields["thread_pid"] = None if thread_pid is None else f"{thread_pid:#x}"
    if thread_pid == 0:
        reasons.append("thread_pid is NULL, as detach_pid leaves it")
    for key, label in (("tasks", "task list"), ("thread_group", "thread group")):
        prev = read_pointer(ctx, task + o[key] + _ps(ctx))
        fields[f"{key}_prev_poison"] = None if prev is None else prev == LIST_POISON2
        if fields[f"{key}_prev_poison"]:
            reasons.append(f"{key}.prev is LIST_POISON2, so list_del_rcu had taken it off the {label}, as "
                           "__unhash_process does")
    pid, tgid = _read(ctx, task + o["pid"], "<i"), _read(ctx, task + o["tgid"], "<i")
    own = "tasks" if pid is not None and pid == tgid else "thread_group" if pid is not None and tgid else None
    fields["own_list"] = own
    fields["neighbours_point_at_it"] = _neighbours_point_at(ctx, task + o[own]) if own else None
    if in_table_only and fields["neighbours_point_at_it"] is True:
        reasons.append(f"its {own} neighbours still point at it, so it was linked when they were copied")
    if not in_table_only and fields["neighbours_point_at_it"] is False:
        reasons.append(f"a {own} neighbour no longer points at it, so that list changed while it was copied")
    signal = read_pointer(ctx, task + f["signal"]) if f.get("signal") is not None else None
    group_flags = exec_task = None
    if signal:
        if f.get("signal_flags") is not None:
            group_flags = _read(ctx, signal + f["signal_flags"], "<I")
        if f.get("group_exec_task") is not None:
            exec_task = read_pointer(ctx, signal + f["group_exec_task"])
    fields["signal_group_exit"] = None if group_flags is None else bool(group_flags & SIGNAL_GROUP_EXIT)
    fields["group_exec_task"] = None if exec_task is None else (f"{exec_task:#x}" if exec_task else "")
    if fields["signal_group_exit"]:
        reasons.append("SIGNAL_GROUP_EXIT is set in signal->flags, so its thread group was exiting")
    if exec_task:
        reasons.append("signal->group_exec_task is set, so a thread of its group was in exec, which swaps the "
                       "leader's PID and releases the old leader")
    nr = None
    if thread_pid and f.get("pid_numbers") is not None and f.get("upid_nr") is not None:
        nr = _read(ctx, thread_pid + f["pid_numbers"] + f["upid_nr"], "<i")
    fields["thread_pid_nr"] = nr
    reused = None
    if in_table_only:
        fields["pid_table_slot"] = number
        if thread_pid and slot_entry is not None and nr is not None:
            reused = thread_pid != slot_entry or nr != number
        if reused:
            reasons.append(f"its thread_pid holds number {nr}, not the struct pid in PID table slot {number}, "
                           "so the slot's link to it is out of date")
    else:
        fields["pid_table_slot"] = number if slot_entry is not None else None
        if thread_pid and nr is not None:
            reused = slot_entry is not None and slot_entry != thread_pid
        if reused:
            reasons.append(f"PID table slot {number} holds another struct pid, so its number had been freed and "
                           "given out again")
    fields["pid_number_reused"] = reused
    return fields, reasons


def _with_reason(row: dict, fields: dict, reasons: list[str]) -> dict:
    row["fields"] = fields
    row["reason"] = ("; ".join(reasons) + "; " + UNLINK_CAVEAT) if reasons else NO_TIMING_FIELD
    return row


def _pid_types(p) -> tuple[int, int]:
    """(PIDTYPE_PID, PIDTYPE_MAX) from the BTF."""
    try:
        enum = p.enum("pid_type")
        return enum["PIDTYPE_PID"], enum.get("PIDTYPE_MAX", 4)
    except Exception:  # noqa: BLE001 - PIDTYPE_PID is the first value in both releases
        return 0, 4


def map_pid_table(ctx, leaves, o: dict, pid_type: int, type_count: int):
    """Map the PID table's leaves to the tasks that own each number.

    Returns ({task address: PID number}, {PID number: struct pid}, [numbers held only by a process group or
    session], count of numbers with no task at all, count of struct pids that could not be read). Used by
    check_hidden_processes and by TaskReader.pid_table_processes, so both read the table the same way."""
    table: dict[int, int] = {}
    slots: dict[int, int] = {}
    held: list[int] = []
    empty = unreadable = 0
    for number, entry in leaves:
        slots[number] = entry
        first = read_pointer(ctx, entry + o["pid_tasks"] + pid_type * _ps(ctx))
        if first is None:
            unreadable += 1
            continue
        if first:
            table[first - o["pid_links"] - pid_type * _hlist_node(ctx)] = number
            continue
        others = [read_pointer(ctx, entry + o["pid_tasks"] + k * _ps(ctx)) for k in range(type_count) if k != pid_type]
        if any(others):
            held.append(number)
        else:
            empty += 1
    return table, slots, held, empty, unreadable


def read_pid_table(profile, ctx) -> tuple[dict[int, int] | None, str]:
    """({task address: PID number} for every task the PID table names, "") or (None, why it was not read)."""
    p = ctx.p
    init_ns = profile.symbols.get("init_pid_ns")
    if init_ns is None:
        return None, "symbol init_pid_ns is not in the recovered kallsyms"
    o, reason = _offsets(p, PID_TABLE_FIELDS)
    if o is None:
        return None, reason
    head = read_pointer(ctx, init_ns + o["xa_head"])
    base = _read(ctx, init_ns + o["idr_base"], "<I")
    if head is None or base is None:
        return None, "init_pid_ns.idr could not be read"
    leaves, _walk = xa_walk(ctx, head, base)
    return map_pid_table(ctx, leaves, o, *_pid_types(p))[0], ""


def _started_during_capture(ctx, rows: list[dict], offset, boot_offset, capture_started,
                            capture_seconds) -> tuple[int, int]:
    """Mark each indicator row whose task started after the capture began; every other indicator row gets
    normal confidence. Returns (rows marked TIMING_STARTED, rows marked STARTED_AFTER_END).

    start_time is a field in the image, so a tool that hides a task can write it. The low-confidence mark needs
    three things: the capture's length (a start after the capture ended is not possible and is marked
    STARTED_AFTER_END at normal confidence), and start_boottime, which copy_process() sets beside start_time,
    agreeing with it (start_boottime is never below start_time and also falls inside the capture)."""
    marked = after_end = 0
    for row in rows:
        if not row["indicator"]:
            continue
        row["confidence"] = "normal"
        if capture_started is None or offset is None:
            continue
        task = int(row["task"], 16)
        start = _read(ctx, task + offset, "<Q")
        if start is None or start <= capture_started * 1e9:
            continue
        after = start / 1e9 - capture_started
        began = f"it started {after:,.0f} s after the capture began ({capture_started:,.0f} s after boot)"
        if capture_seconds is None:
            note = began + ", but the capture's length is not known, so this is not bounded and not trusted"
        elif after > capture_seconds:
            row.update(timing=STARTED_AFTER_END,
                       detail=(f"its start_time is {after - capture_seconds:,.0f} s after the capture ended "
                               f"({capture_seconds:g} s long), which is not possible for a task in the image, so "
                               "the field is not explained; " + row["detail"]).rstrip("; "))
            after_end += 1
            continue
        else:
            boottime = None if boot_offset is None else _read(ctx, task + boot_offset, "<Q")
            end = (capture_started + capture_seconds) * 1e9
            if boot_offset is None or boottime is None:
                note = began + ", but start_boottime could not be read, so it is not cross-checked and not trusted"
            elif boottime < start or boottime <= capture_started * 1e9 or boottime > end:
                note = began + ", but start_boottime does not support it, so it is not trusted"
            else:
                row.update(timing=TIMING_STARTED, confidence="low",
                           detail=(began + ", and start_boottime agrees, so it did not exist when the capture "
                                   "began and a view read before it was created cannot hold it; "
                                   + row["detail"]).rstrip("; "))
                marked += 1
                continue
        row["detail"] = (note + "; " + row["detail"]).rstrip("; ")
    return marked, after_end


def check_hidden_processes(profile, ctx, capture_seconds: float | None = None,
                           capture_started: float | None = None) -> dict:
    """Compare the PID table with the task list. ``capture_seconds`` is the capture's length, and
    ``capture_started`` the phone's time since boot in seconds when the capture began, when known."""
    p = ctx.p
    init_ns = profile.symbols.get("init_pid_ns")
    if init_ns is None:
        return _unknown("symbol init_pid_ns is not in the recovered kallsyms")
    init_task = profile.symbols.get("init_task")
    if init_task is None:
        return _unknown("symbol init_task is not in the recovered kallsyms")
    o, reason = _offsets(p, {
        **PID_TABLE_FIELDS,
        "tasks": ("task_struct", "tasks"),
        "pid": ("task_struct", "pid"), "tgid": ("task_struct", "tgid"), "comm": ("task_struct", "comm"),
        "exit_state": ("task_struct", "exit_state")})
    if o is None:
        return _unknown(reason)
    links, reason = thread_list_offsets(p)
    if links is None:
        return _unknown(reason)
    o.update(links)
    pid_type, type_count = _pid_types(p)
    head = read_pointer(ctx, init_ns + o["xa_head"])
    base = _read(ctx, init_ns + o["idr_base"], "<I")
    if head is None or base is None:
        return _unknown("init_pid_ns.idr could not be read")
    timing_fields = {}
    timing_missing = []
    for key in ("flags", "start_time"):
        found_offset, missing = _offsets(p, {key: ("task_struct", key)})
        if found_offset is None:
            timing_missing.append(missing)
            timing_fields[key] = None
        else:
            timing_fields[key] = found_offset[key]
    row_offsets = {}
    row_missing = []
    for key, wanted in ROW_FIELDS.items():
        found_offset, missing = _offsets(p, {key: wanted})
        row_offsets[key] = None if found_offset is None else found_offset[key]
        if found_offset is None:
            row_missing.append(missing)
    leaves, walk = xa_walk(ctx, head, base)
    list_tasks, list_end, broken = read_task_list(ctx, init_task, o)
    list_partial = list_end in LIST_PARTIAL_ENDS
    if (list_end != "back at init_task" and not list_partial) or not list_tasks:
        return _unknown(f"the task list could not be read completely: {list_end}")
    table_complete = not (walk["unreadable_nodes"] or walk["hit_limit"])
    partial = bool(broken)
    broken_tasks: set[int] = set()
    broken_ids: set[int] = set()
    group_id_unknown = False
    for group in broken:
        broken_tasks |= group["tasks"]
        leader = list_tasks.get(group["leader"], {})
        ids = {value for value in (leader.get("tgid"), leader.get("pid")) if value is not None}
        if not ids:
            group_id_unknown = True
        broken_ids |= ids

    table, slots, held, empty, unreadable_entries = map_pid_table(ctx, leaves, o, pid_type, type_count)
    if unreadable_entries:
        walk["unreadable_nodes"] += unreadable_entries
        table_complete = False
    rows: list[dict] = [{"kind": HELD_BY_GROUP, "indicator": False, "pid": number, "task": "", "comm": "",
                         "detail": "no task of its own, but a process group or session task uses the number",
                         "timing": ""} for number in held]

    latest_in_list = _latest_start(ctx, list_tasks, timing_fields["start_time"])
    latest_in_table = _latest_start(ctx, table, timing_fields["start_time"])
    newest = None if latest_in_list is None or latest_in_table is None else max(latest_in_list, latest_in_table)
    window = None if capture_seconds is None else (newest, capture_seconds)
    for task, number in sorted(table.items(), key=lambda item: item[1]):
        if task in list_tasks:
            continue
        info = {"comm": ""}
        raw = ctx.read_kva(task + o["comm"], 16)
        if raw is not None:
            info["comm"] = raw.split(b"\0")[0].decode("utf-8", "replace")
        state = _read(ctx, task + o["exit_state"], "<i")
        if raw is None and state is None:
            rows.append(_task_row(UNREADABLE, False, number, task, info,
                                  "the task this PID table entry points to could not be read, so it is not "
                                  "reported as hidden"))
        elif state is None:
            rows.append(_task_row(STATE_UNREADABLE, False, number, task, info,
                                  "the task's name was read but its exit_state could not be, so whether it was "
                                  "exiting is unknown and it is not reported as hidden"))
        elif state:
            rows.append(_task_row(EXITING, False, number, task, info, f"exit_state {state}, seen in the PID table only"))
        elif list_partial:
            rows.append(_task_row(NOT_IN_PARTIAL_LIST, False, number, task, info,
                                  f"in the PID table only; the task list stopped early ({list_end})"))
        elif partial and (group_id_unknown or _read(ctx, task + o["tgid"], "<i") in broken_ids | {None}):
            rows.append(_task_row(CANNOT_JUDGE, False, number, task, info,
                                  "in the PID table only; its thread group (tgid) is one that could not be walked "
                                  "completely, or its tgid could not be read, so whether it is in the task list is "
                                  "unknown"))
        else:
            timing, detail = _timing(ctx, task, timing_fields, latest_in_list, "task list", window)
            fields, reasons = _row_fields(ctx, task, o, row_offsets, pid_type, True, number, slots.get(number))
            reasons = (_timing_reasons(ctx, task, timing_fields, latest_in_list, "task list", window)
                       + _outside_capture(ctx, task, timing_fields, latest_in_list, window) + reasons)
            rows.append(_with_reason(_task_row(NOT_IN_LIST, True, number, task, info, detail, timing),
                                     fields, reasons))
    for task, info in sorted(list_tasks.items(), key=lambda item: (item[1]["pid"] is None, item[1]["pid"] or 0)):
        if task in table:
            continue
        number = info["pid"]
        if number == 0:
            continue  # the idle tasks are not in the PID table
        if info["exit_state"]:
            rows.append(_task_row(EXITING, False, number, task, info,
                                  f"exit_state {info['exit_state']}, seen in the task list only"))
        elif task in broken_tasks:
            rows.append(_task_row(CANNOT_JUDGE, False, number, task, info,
                                  "reached only through a thread_group list that did not close, so whether it "
                                  "is a real member of the task list is unknown"))
        elif not table_complete:
            rows.append(_task_row(UNCHECKED, False, number, task, info))
        else:
            timing, detail = _timing(ctx, task, timing_fields, latest_in_table, "PID table", window)
            fields, reasons = _row_fields(ctx, task, o, row_offsets, pid_type, False, number, slots.get(number))
            reasons = (_timing_reasons(ctx, task, timing_fields, latest_in_table, "PID table", window)
                       + _outside_capture(ctx, task, timing_fields, latest_in_table, window) + reasons)
            rows.append(_with_reason(_task_row(NOT_IN_TABLE, True, number, task, info, detail, timing),
                                     fields, reasons))

    boot_offset = (_offsets(p, {"b": ("task_struct", "start_boottime")})[0] or {}).get("b")
    started, after_end = _started_during_capture(ctx, rows, timing_fields["start_time"], boot_offset,
                                                 capture_started, capture_seconds)
    runs = mark_skipped_runs(ctx, o, rows)
    in_runs = sum(1 for row in rows if row["kind"] == SKIPPED_RUN)
    indicators = [row for row in rows if row["indicator"]]
    hidden = sum(1 for row in indicators if row["kind"] == NOT_IN_LIST)
    unlinked = len(indicators) - hidden
    status = FOUND if indicators else NOT_EXPLAINED if in_runs else NONE_FOUND
    timed = sum(1 for row in indicators if row["timing"] and row["timing"] != STARTED_AFTER_END)
    cannot = sum(1 for row in rows if row["kind"] == CANNOT_JUDGE)
    text = (f"{status}: {hidden} in the PID table but not the task list, {unlinked} in the task list but not the "
            f"PID table")
    if timed:
        text += f" ({timed} of these marked {TIMING}"
        text += (f"; {started} of these started after the capture began, so they are consistent with capture timing "
                 "and the confidence is low)" if started else ")")
    if after_end:
        text += (f" ({after_end} started after the capture ended, which is not possible: "
                 f"{STARTED_AFTER_END})")
    text += f"; {len(table)} PID table tasks and {len(list_tasks)} task list tasks compared"
    if in_runs:
        text += (f"; {in_runs} more task{'' if in_runs == 1 else 's'} in {runs} run{'' if runs == 1 else 's'} of "
                 "processes that the task list as copied skips, with the runs' own links intact (not explained, "
                 "not counted as indicators)")
    unchecked = sum(1 for row in rows if row["kind"] == UNCHECKED)
    if not table_complete:
        text += (f"; partial: the PID table could not be read completely, so {unchecked} task list "
                 f"task{'' if unchecked == 1 else 's'} could not be checked against it and a task hidden from it "
                 "would not be seen")
    not_judged = sum(1 for row in rows if row["kind"] == NOT_IN_PARTIAL_LIST)
    if list_partial:
        text += (f"; partial: the task list was read only in part ({list_end}; {len(list_tasks)} task list tasks "
                 f"read), so the comparison covers only the part read; {not_judged} PID table "
                 f"task{'' if not_judged == 1 else 's'} not in that part {'is' if not_judged == 1 else 'are'} "
                 "listed and not counted as hidden: a process missing from a partial list is not evidence of hiding")
    if partial:
        groups = f"{len(broken)} thread group" + ("" if len(broken) == 1 else "s")
        such = f"{cannot} such task" + ("" if cannot == 1 else "s")
        text += (f"; partial: {groups} could not be walked completely, so a process in one of those groups "
                 f"cannot be judged ({such}, counted neither as hidden nor as not hidden)")
    if indicators:
        text += ". " + LIVE_CAVEAT
    unreadable = sum(1 for row in rows if row["kind"] == UNREADABLE)
    notes = [f"{key.replace('_', ' ')}: {value}" for key, value in walk.items() if value and key != "nodes"]
    if not table_complete:
        notes.append("the PID table could not be read completely")
    if unreadable:
        notes.append(f"{unreadable} PID table entries point at a task that could not be read ({UNREADABLE})")
    state_unreadable = sum(1 for row in rows if row["kind"] == STATE_UNREADABLE)
    if state_unreadable:
        notes.append(f"{state_unreadable} PID table entries point at a task whose exit_state could not be read "
                     f"({STATE_UNREADABLE})")
    if partial:
        reasons = sorted({group["reason"] for group in broken})
        notes.append(f"thread groups not walked completely: {len(broken)} ({'; '.join(reasons)}); a process in "
                     f"one of those groups cannot be judged ({CANNOT_JUDGE})")
        if group_id_unknown:
            notes.append("the leader of a thread group that could not be walked has no readable PID or tgid, so no "
                         "PID table task seen only there can be judged")
    if list_partial:
        notes.append(f"task list read only in part: {list_end}; {len(list_tasks)} tasks read; "
                     f"{not_judged} PID table tasks not in that part ({NOT_IN_PARTIAL_LIST})")
    if in_runs:
        notes.append(RUN_NOTE)
    if timing_missing:
        notes.append("capture timing was not assessed: " + "; ".join(timing_missing))
    elif capture_seconds is None and indicators:
        notes.append("the capture's length is not known (no acquisition.json for this image), so the start_time "
                     "reading behind the timing mark is not bounded by it")
    outside = sum(1 for row in indicators if "capture timing cannot account for it" in row.get("reason", ""))
    if outside:
        notes.append(f"{outside} of the tasks seen in one view only started longer before the newest task than the "
                     f"capture lasted, so capture timing cannot account for them; the cause is not established")
    if row_missing and indicators:
        notes.append("some row fields were not read (recorded as null): " + "; ".join(row_missing))
    notes.append(INSTANT_NOTE)
    return {"status": status, "result": text, "summary": text, "reason": "", "indicators": indicators,
            "rows": rows, "notes": notes, "partial": partial or not table_complete or list_partial,
            "task_list_end": list_end,
            "capture_seconds": capture_seconds, "capture_started_seconds_after_boot": capture_started,
            "counts": {"skipped_runs": runs, "in_skipped_runs": in_runs, "outside_capture_length": outside, "not_checked": unchecked, "pid_table_tasks": len(table), "task_list_tasks": len(list_tasks),
                       "pid_table_nodes": walk["nodes"], "pids_without_tasks": empty,
                       "not_in_task_list": hidden, "not_in_pid_table": unlinked,
                       "held_by_group_or_session": sum(1 for r in rows if r["kind"] == HELD_BY_GROUP),
                       "exiting": sum(1 for r in rows if r["kind"] == EXITING),
                       "task_unreadable": unreadable, "task_state_unreadable": state_unreadable,
                       "thread_groups_not_walked": len(broken), "cannot_be_judged": cannot,
                       "task_list_partial": list_partial, "not_judged_partial_list": not_judged,
                       "possibly_capture_timing": timed, "started_during_capture": started,
                       "started_after_capture_ended": after_end,
                       "with_a_field_supporting_timing": sum(1 for row in indicators
                                                             if row.get("reason", NO_TIMING_FIELD) != NO_TIMING_FIELD)},
            "sentences": [NOT_PROOF, OWN_KERNEL]}
