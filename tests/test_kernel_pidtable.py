"""Tests for the hidden process indicator, on a small synthetic kernel built by the test itself."""

import struct

from unbreakableforensics.kernel import pidtable
from unbreakableforensics.kernel.syscalls import NOT_PROOF, OWN_KERNEL

BASE = 0xFFFF800008000000
NS = BASE + 0x100
INIT_TASK = BASE + 0x1000
TASK_SIZE = 0x100
NODE_SIZE = 0x300
PID_SIZE = 0x40

OFFSETS = {
    ("pid_namespace", "idr.idr_rt.xa_head"): 8, ("pid_namespace", "idr.idr_base"): 16,
    ("xa_node", "shift"): 0, ("xa_node", "slots"): 16,
    ("pid", "tasks"): 8,
    ("task_struct", "tasks"): 0, ("task_struct", "thread_group"): 16, ("task_struct", "pid_links"): 32,
    ("task_struct", "pid"): 100, ("task_struct", "tgid"): 104, ("task_struct", "comm"): 108,
    ("task_struct", "exit_state"): 124, ("task_struct", "flags"): 128, ("task_struct", "start_time"): 136,
    ("task_struct", "start_boottime"): 144,
}


class FakeProfile:
    def __init__(self, offsets, symbols):
        self.offsets = offsets
        self.symbols = symbols

    def offset(self, struct_name, field_path):
        return self.offsets[(struct_name, field_path)]

    def enum(self, name):
        return {"PIDTYPE_PID": 0, "PIDTYPE_TGID": 1, "PIDTYPE_PGID": 2, "PIDTYPE_SID": 3, "PIDTYPE_MAX": 4}


class Kernel:
    """A flat buffer mapped at BASE, with helpers that place tasks, pids and xarray nodes."""

    def __init__(self, offsets=None, symbols=None, base=0):
        self.buffer = bytearray(0x10000)
        wanted = {"init_pid_ns": NS, "init_task": INIT_TASK} if symbols is None else symbols
        self.p = FakeProfile(OFFSETS if offsets is None else offsets, wanted)
        self.next_task = INIT_TASK + TASK_SIZE
        self.next_pid = BASE + 0x3000
        self.next_node = BASE + 0x6000
        self.listed = []
        self.put(INIT_TASK + 16, INIT_TASK + 16, INIT_TASK + 16)
        self.put_int(INIT_TASK + 100, 0)
        self.put_bytes(INIT_TASK + 108, b"swapper\0")
        self.put_int(NS + 16, base, "<I")

    def read_kva(self, va, length):
        pa = va - BASE
        if pa < 0 or pa + length > len(self.buffer):
            return None
        return bytes(self.buffer[pa:pa + length])

    def u64(self, va):
        data = self.read_kva(va, 8)
        return None if data is None else struct.unpack("<Q", data)[0]

    def put(self, va, *values):
        struct.pack_into(f"<{len(values)}Q", self.buffer, va - BASE, *values)

    def put_int(self, va, value, fmt="<i"):
        struct.pack_into(fmt, self.buffer, va - BASE, value)

    def put_bytes(self, va, data):
        self.buffer[va - BASE:va - BASE + len(data)] = data

    def task(self, pid, comm, listed=True, exit_state=0, flags=0, start_time=0, start_boottime=None):
        address = self.next_task
        self.next_task += TASK_SIZE
        self.put_int(address + 100, pid)
        self.put_int(address + 104, pid)
        self.put_int(address + 124, exit_state)
        self.put_int(address + 128, flags, "<I")
        self.put(address + 136, start_time)
        self.put(address + 144, start_time if start_boottime is None else start_boottime)
        self.put_bytes(address + 108, comm.encode() + b"\0")
        self.put(address + 16, address + 16, address + 16)  # thread_group: alone
        if listed:
            self.listed.append(address)
        return address

    def thread(self, leader, pid, comm):
        address = self.task(pid, comm, listed=False)
        self.put_int(address + 104, struct.unpack("<i", self.read_kva(leader + 104, 4))[0])
        head = leader + 16
        first = self.u64(head)
        self.put(head, address + 16)
        self.put(address + 16, first)
        return address

    def pid(self, task=None, others=None):
        address = self.next_pid
        self.next_pid += PID_SIZE
        if task:
            self.put(address + 8, task + 32)
        for kind, other in (others or {}).items():
            self.put(address + 8 + 8 * kind, other + 32)
        return address

    def node(self, shift, slots):
        address = self.next_node
        self.next_node += NODE_SIZE
        self.buffer[address - BASE] = shift
        for index, entry in slots.items():
            self.put(address + 16 + 8 * index, entry)
        return address

    def finish(self, head):
        """Link the listed tasks after init_task and point the namespace at the xarray head."""
        chain = [INIT_TASK] + self.listed
        for here, there in zip(chain, chain[1:] + [INIT_TASK]):
            self.put(here, there)
        self.put(NS + 8, head)
        return self

    def check(self):
        return pidtable.check_hidden_processes(self.p, self)

    @property
    def ctx(self):
        return self


def two_level(kernel, entries):
    """A root node (shift 6) with two child nodes (shift 0); entries are {pid number: struct pid address}."""
    low = {n: e for n, e in entries.items() if n < 64}
    high = {n - 64: e for n, e in entries.items() if n >= 64}
    children = {}
    if low:
        children[0] = kernel.node(0, low) + 2
    if high:
        children[1] = kernel.node(0, high) + 2
    return kernel.node(6, children) + 2


def build(hidden=False, session_only=False, exiting=False, unlinked=False):
    kernel = Kernel()
    init = kernel.task(1, "init")
    app = kernel.task(2, "app")
    entries = {1: kernel.pid(init), 2: kernel.pid(app)}
    kernel.thread(app, 3, "app-thread")
    entries[3] = kernel.pid(kernel.u64(app + 16) - 16)
    if hidden:
        entries[64] = kernel.pid(kernel.task(64, "implant", listed=False))
    if exiting:
        entries[65] = kernel.pid(kernel.task(65, "dying", listed=False, exit_state=16))
    if session_only:
        entries[66] = kernel.pid(None, {3: init})
    if unlinked:
        kernel.task(70, "dropped")  # listed, but no PID table entry
    return kernel.finish(two_level(kernel, entries))


def kinds(result):
    return [(row["kind"], row["pid"]) for row in result["rows"]]


def test_a_clean_kernel_has_no_indicator_and_threads_are_expanded():
    result = build().check()
    assert result["status"] == "none found in what was read"
    assert result["indicators"] == []
    assert result["counts"]["task_list_tasks"] == 4  # idle task, init, app and its thread
    assert NOT_PROOF in result["sentences"] and OWN_KERNEL in result["sentences"]


def test_a_task_in_the_pid_table_but_not_the_task_list_is_an_indicator():
    result = build(hidden=True).check()
    assert result["status"] == "found an indicator"
    assert [(r["kind"], r["pid"], r["comm"]) for r in result["indicators"]] == [(pidtable.NOT_IN_LIST, 64, "implant")]


def test_a_task_in_the_task_list_but_not_the_pid_table_is_an_indicator_but_pid_zero_is_not():
    result = build(unlinked=True).check()
    assert [(r["kind"], r["pid"]) for r in result["indicators"]] == [(pidtable.NOT_IN_TABLE, 70)]
    assert all(pid != 0 for _kind, pid in kinds(result))


def test_a_pid_held_only_by_a_session_task_is_not_an_indicator():
    result = build(session_only=True).check()
    assert result["indicators"] == []
    assert (pidtable.HELD_BY_GROUP, 66) in kinds(result)


def test_an_exiting_task_seen_in_one_view_is_not_an_indicator():
    result = build(exiting=True).check()
    assert result["indicators"] == []
    assert (pidtable.EXITING, 65) in kinds(result)


def test_a_missing_init_pid_ns_is_unknown():
    kernel = build()
    kernel.p.symbols = {"init_task": INIT_TASK}
    result = kernel.check()
    assert result["status"] == "unknown"
    assert result["result"] == "unknown (symbol init_pid_ns is not in the recovered kallsyms)"
    assert OWN_KERNEL in result["sentences"]


def test_a_missing_field_is_unknown():
    kernel = build()
    kernel.p.offsets = {k: v for k, v in OFFSETS.items() if k != ("pid", "tasks")}
    assert kernel.check()["result"] == "unknown (the BTF has no pid.tasks)"


def test_idr_base_is_added_to_each_index():
    kernel = Kernel(base=1000)
    entry = kernel.pid(kernel.task(1000, "first"))
    leaves, notes = pidtable.xa_walk(kernel, kernel.node(0, {0: entry, 5: entry + 0x40}) + 2, 1000)
    assert [number for number, _ in leaves] == [1000, 1005]
    assert notes["nodes"] == 1


def test_value_entries_are_kept_only_when_asked_for():
    kernel = Kernel()
    entry = kernel.pid(None)
    value = (0x1234 << 1) | 1   # a shmem swap entry is an xarray value entry
    node = kernel.node(0, {0: entry, 3: value})
    assert [n for n, _ in pidtable.xa_walk(kernel, node + 2)[0]] == [0]
    assert pidtable.xa_walk(kernel, node + 2, values=True)[0] == [(0, entry), (3, value)]


def test_the_walk_skips_retry_zero_and_sibling_entries_and_stops_on_a_cycle():
    kernel = Kernel()
    entry = kernel.pid(None)
    node = kernel.next_node
    kernel.node(0, {0: entry, 1: (3 << 2) | 2, 2: 2, 3: node + 2})  # sibling, retry, and the node itself
    leaves, notes = pidtable.xa_walk(kernel, node + 2)
    assert [n for n, _ in leaves] == [0]
    assert notes["skipped_entries"] == 2 and notes["repeated_nodes"] == 1


def test_a_pid_table_entry_whose_task_cannot_be_read_is_unknown_not_an_indicator():
    kernel = Kernel()
    init = kernel.task(1, "init")
    far = BASE + 0x40000  # outside the buffer, so nothing can be read there
    entries = {1: kernel.pid(init), 64: kernel.pid(far)}
    result = kernel.finish(two_level(kernel, entries)).check()
    assert result["indicators"] == []
    assert result["status"] == "none found in what was read"
    assert (pidtable.UNREADABLE, 64) in kinds(result)
    assert pidtable.UNREADABLE == "unknown (task unreadable)"
    assert result["counts"]["task_unreadable"] == 1


def test_a_pid_table_task_with_a_readable_name_but_unreadable_state_is_unknown_not_an_indicator():
    kernel = Kernel()
    init = kernel.task(1, "init")
    # A task placed so that comm (offset 108, 16 bytes) is the last thing in the buffer:
    # its name can be read but exit_state (offset 124) lies past the end.
    edge = BASE + len(kernel.buffer) - 124
    kernel.put_bytes(edge + 108, b"implant\0")
    entries = {1: kernel.pid(init), 64: kernel.pid(edge)}
    result = kernel.finish(two_level(kernel, entries)).check()
    assert result["indicators"] == []
    assert result["status"] == "none found in what was read"
    row = next(r for r in result["rows"] if r["pid"] == 64)
    assert row["kind"] == pidtable.STATE_UNREADABLE and row["indicator"] is False
    assert row["comm"] == "implant"
    assert pidtable.STATE_UNREADABLE == "unknown (unreadable task state)"
    assert result["counts"]["not_in_task_list"] == 0
    assert result["counts"]["task_state_unreadable"] == 1


def test_the_result_says_the_capture_was_not_taken_in_one_instant():
    result = build().check()
    note = ("The capture was not taken in one instant; a process starting or ending during it can appear "
            "in one view only.")
    assert note in result["notes"]


def test_an_unreadable_pid_table_node_makes_unlisted_tasks_unchecked_not_indicators():
    kernel = Kernel()
    init = kernel.task(1, "init")
    kernel.task(70, "dropped")  # listed, but no PID table entry that could be read
    far = BASE + 0x40000  # outside the buffer, so the node cannot be read
    root = kernel.node(6, {0: kernel.node(0, {1: kernel.pid(init)}) + 2, 1: far + 2})
    result = kernel.finish(root + 2).check()
    assert result["indicators"] == []
    assert result["status"] == "none found in what was read"
    assert (pidtable.UNCHECKED, 70) in kinds(result)
    assert "the PID table could not be read completely" in result["notes"]


def test_an_incompletely_read_pid_table_makes_the_result_partial_and_says_so_in_the_summary():
    kernel = Kernel()
    init = kernel.task(1, "init")
    kernel.task(70, "dropped")
    far = BASE + 0x40000
    root = kernel.node(6, {0: kernel.node(0, {1: kernel.pid(init)}) + 2, 1: far + 2})
    result = kernel.finish(root + 2).check()
    assert result["partial"] is True
    assert result["counts"]["not_checked"] == 1
    assert "partial: the PID table could not be read completely, so 1 task list task could not be checked" in (
        result["summary"])


def test_a_task_list_that_loops_back_to_an_earlier_entry_gives_a_partial_comparison():
    # Until an earlier session a task list that did not return to init_task made the whole check unknown. What was read
    # is now kept and compared; a process missing from the part read is not an indicator.
    kernel = build(hidden=True)
    last = kernel.listed[-1]
    kernel.put(last, kernel.listed[0])  # the last task links back to init, not to init_task
    result = kernel.check()
    assert result["status"] == "none found in what was read"
    assert result["partial"] is True
    assert result["indicators"] == []
    assert result["counts"]["task_list_tasks"] == 4
    assert result["counts"]["task_list_partial"] is True
    assert result["counts"]["not_judged_partial_list"] == 1
    assert (pidtable.NOT_IN_PARTIAL_LIST, 64) in kinds(result)
    assert pidtable.LIST_LOOPED in result["summary"]
    assert "4 task list tasks read" in result["summary"]
    assert "not evidence of hiding" in result["summary"]


def test_a_task_list_that_leaves_the_image_gives_a_partial_comparison():
    kernel = Kernel()
    init = kernel.task(1, "init")
    app = kernel.task(2, "app")
    late = kernel.task(80, "late")  # listed after app, so the walk never reaches it
    kernel.finish(two_level(kernel, {1: kernel.pid(init), 2: kernel.pid(app), 80: kernel.pid(late)}))
    kernel.put(app, BASE + 0x20000)  # app's next points outside the image
    result = kernel.check()
    assert result["status"] == "none found in what was read"
    assert result["partial"] is True
    assert result["indicators"] == []
    assert result["counts"]["task_list_partial"] is True
    assert result["counts"]["task_list_tasks"] == 3  # idle task, init and app; late was not reached
    assert [(r["kind"], r["pid"]) for r in result["rows"]] == [(pidtable.NOT_IN_PARTIAL_LIST, 80)]
    assert pidtable.LIST_LEFT_IMAGE in result["summary"]


def test_a_task_list_task_not_in_the_pid_table_is_still_an_indicator_when_the_list_is_partial():
    kernel = build(unlinked=True)
    kernel.put(kernel.listed[-1], kernel.listed[0])
    result = kernel.check()
    assert result["partial"] is True
    assert [(r["kind"], r["pid"]) for r in result["indicators"]] == [(pidtable.NOT_IN_TABLE, 70)]


def test_a_thread_group_cycle_gives_a_partial_result_that_names_the_reason():
    # Until 1.8.1 one unclosed thread group made the whole check unknown. The
    # comparison is now partial: the group is counted, nothing in it is judged,
    # and nothing is reported as hidden on its account.
    kernel = build()
    app = kernel.listed[1]
    thread = kernel.u64(app + 16)  # the app's one thread, as its thread_group node
    kernel.put(thread, thread)  # the thread links to itself, never back to the leader
    result = kernel.check()
    assert result["status"] == "none found in what was read"
    assert result["partial"] is True
    assert result["indicators"] == []
    assert result["counts"]["thread_groups_not_walked"] == 1
    assert any("thread_group did not return to its head" in note for note in result["notes"])
    assert "partial" in result["summary"]


def test_a_three_level_pid_table_gives_the_right_pid_numbers():
    kernel = Kernel()
    init = kernel.task(1, "init")
    deep = kernel.task(4161, "deep")
    low_leaf = kernel.node(0, {1: kernel.pid(init)})
    high_leaf = kernel.node(0, {1: kernel.pid(deep)})
    low_mid = kernel.node(6, {0: low_leaf + 2})
    high_mid = kernel.node(6, {1: high_leaf + 2})
    root = kernel.node(12, {0: low_mid + 2, 1: high_mid + 2})
    leaves, notes = pidtable.xa_walk(kernel, root + 2)
    assert [number for number, _ in leaves] == [1, 4161]
    assert 4161 == (1 << 12) | (1 << 6) | 1
    assert notes["nodes"] == 5
    result = kernel.finish(root + 2).check()
    assert result["status"] == "none found in what was read"
    assert result["counts"]["pid_table_tasks"] == 2


def test_an_exiting_task_only_in_the_task_list_is_not_an_indicator():
    kernel = Kernel()
    init = kernel.task(1, "init")
    kernel.task(80, "leaving", exit_state=16)  # listed, no PID table entry
    result = kernel.finish(two_level(kernel, {1: kernel.pid(init)})).check()
    assert result["indicators"] == []
    assert (pidtable.EXITING, 80) in kinds(result)
    rows = [row for row in result["rows"] if row["pid"] == 80]
    assert rows[0]["detail"] == "exit_state 16, seen in the task list only"


def broken_group_kernel(pid_table_thread=True):
    """init (1), app (2) whose one thread (3) links to itself, and other (4)."""
    kernel = Kernel()
    init = kernel.task(1, "init")
    app = kernel.task(2, "app")
    other = kernel.task(4, "other")
    thread = kernel.thread(app, 3, "app-thread")
    kernel.put(thread + 16, thread + 16)  # the thread's thread_group node points at itself
    entries = {1: kernel.pid(init), 2: kernel.pid(app), 4: kernel.pid(other)}
    if pid_table_thread:
        entries[3] = kernel.pid(thread)
    return kernel, entries


def test_a_hidden_task_outside_the_unwalked_group_is_still_an_indicator():
    kernel, entries = broken_group_kernel()
    entries[64] = kernel.pid(kernel.task(64, "implant", listed=False))
    result = kernel.finish(two_level(kernel, entries)).check()
    assert result["status"] == "found an indicator"
    assert [(r["kind"], r["pid"]) for r in result["indicators"]] == [(pidtable.NOT_IN_LIST, 64)]
    assert result["partial"] is True
    assert result["counts"]["thread_groups_not_walked"] == 1
    assert "1 thread group could not be walked completely" in result["summary"]


def test_a_pid_table_task_of_the_unwalked_group_cannot_be_judged():
    kernel, entries = broken_group_kernel()
    lost = kernel.task(5, "app-lost", listed=False)
    kernel.put_int(lost + 104, 2)  # tgid 2: a thread of the group that could not be walked
    entries[5] = kernel.pid(lost)
    result = kernel.finish(two_level(kernel, entries)).check()
    assert result["indicators"] == []
    assert result["status"] == "none found in what was read"
    row = next(r for r in result["rows"] if r["pid"] == 5)
    assert row["kind"] == pidtable.CANNOT_JUDGE and row["indicator"] is False
    assert result["counts"]["not_in_task_list"] == 0
    assert result["counts"]["cannot_be_judged"] == 1


def test_a_task_from_the_unwalked_group_missing_from_the_pid_table_cannot_be_judged():
    kernel, entries = broken_group_kernel(pid_table_thread=False)
    result = kernel.finish(two_level(kernel, entries)).check()
    assert result["indicators"] == []
    row = next(r for r in result["rows"] if r["pid"] == 3)
    assert row["kind"] == pidtable.CANNOT_JUDGE and row["indicator"] is False
    assert result["counts"]["not_in_pid_table"] == 0
    assert result["counts"]["cannot_be_judged"] == 1


def test_a_clean_kernel_is_not_partial():
    result = build().check()
    assert result["partial"] is False
    assert result["counts"]["thread_groups_not_walked"] == 0
    assert result["counts"]["task_list_partial"] is False
    assert "partial" not in result["summary"]


def timing_kernel(list_only_start, table_only=None):
    """init (start 100) and app (start 200) in both views, plus task 70 in the task list only."""
    kernel = Kernel()
    init = kernel.task(1, "init", start_time=100)
    app = kernel.task(2, "app", start_time=200)
    kernel.task(70, "new", start_time=list_only_start)
    entries = {1: kernel.pid(init), 2: kernel.pid(app)}
    if table_only:
        entries[64] = kernel.pid(table_only(kernel))
    return kernel.finish(two_level(kernel, entries))


def test_a_task_list_task_newer_than_every_pid_table_task_is_marked_possibly_capture_timing():
    result = timing_kernel(500).check()
    assert result["status"] == "found an indicator"
    row = result["indicators"][0]
    assert (row["kind"], row["pid"], row["indicator"]) == (pidtable.NOT_IN_TABLE, 70, True)
    assert row["timing"] == pidtable.TIMING
    assert pidtable.TIMING == "possibly capture timing (not explained)"
    assert result["counts"]["not_in_pid_table"] == 1
    assert result["counts"]["possibly_capture_timing"] == 1


def test_a_task_list_task_not_newer_than_every_pid_table_task_is_not_marked():
    result = timing_kernel(150).check()
    row = result["indicators"][0]
    assert row["pid"] == 70 and row["timing"] == ""
    assert result["counts"]["possibly_capture_timing"] == 0


def test_a_pid_table_task_newer_than_every_task_list_task_is_marked_possibly_capture_timing():
    result = timing_kernel(150, lambda k: k.task(64, "fresh", listed=False, start_time=900)).check()
    row = next(r for r in result["indicators"] if r["pid"] == 64)
    assert row["kind"] == pidtable.NOT_IN_LIST and row["indicator"] is True
    assert row["timing"] == pidtable.TIMING
    assert result["counts"]["not_in_task_list"] == 1


def test_pf_exiting_marks_possibly_capture_timing_but_stays_an_indicator():
    result = timing_kernel(150, lambda k: k.task(64, "going", listed=False, flags=0x4, start_time=50)).check()
    row = next(r for r in result["indicators"] if r["pid"] == 64)
    assert row["kind"] == pidtable.NOT_IN_LIST and row["indicator"] is True
    assert row["timing"] == pidtable.TIMING
    assert "PF_EXITING" in row["detail"]


def test_an_unreadable_start_time_in_the_pid_table_prevents_the_timing_mark():
    kernel = Kernel()
    init = kernel.task(1, "init", start_time=100)
    kernel.task(70, "new", start_time=500)
    edge = BASE + len(kernel.buffer) - 124  # comm readable, exit_state and start_time past the end
    kernel.put_bytes(edge + 108, b"edge\0")
    result = kernel.finish(two_level(kernel, {1: kernel.pid(init), 64: kernel.pid(edge)})).check()
    row = next(r for r in result["indicators"] if r["pid"] == 70)
    assert row["timing"] == ""


def test_without_flags_and_start_time_the_check_runs_and_marks_nothing():
    kernel = timing_kernel(500)
    kernel.p.offsets = {k: v for k, v in OFFSETS.items()
                        if k not in (("task_struct", "flags"), ("task_struct", "start_time"))}
    result = kernel.check()
    assert result["status"] == "found an indicator"
    assert result["indicators"][0]["timing"] == ""
    assert any("capture timing was not assessed" in note for note in result["notes"])


def test_the_summary_says_a_live_capture_is_not_atomic_when_a_difference_is_found():
    result = build(hidden=True).check()
    assert pidtable.LIVE_CAVEAT in result["summary"]
    assert "not atomic" in pidtable.LIVE_CAVEAT
    assert pidtable.LIVE_CAVEAT not in build().check()["summary"]


# ---- row fields that classify an indicator row (their reason never changes the kind or the timing mark) ----

ROW_OFFSETS = dict(OFFSETS)
ROW_OFFSETS.update({("task_struct", "signal"): 152, ("task_struct", "thread_pid"): 160,
                    ("signal_struct", "flags"): 0, ("signal_struct", "group_exec_task"): 8,
                    ("pid", "numbers"): 48, ("upid", "nr"): 0})
SIGNALS = BASE + 0xF000


def row_kernel():
    kernel = Kernel(offsets=ROW_OFFSETS)
    init = kernel.task(1, "init")
    entries = {1: kernel.pid(init)}
    kernel.put(init + 160, entries[1])
    kernel.put_int(entries[1] + 48, 1)
    return kernel, entries


def give_pid(kernel, task, number, holder=True):
    """A struct pid with numbers[0].nr = number, set as the task's thread_pid (and naming it when holder)."""
    address = kernel.pid(task if holder else None)
    kernel.put_int(address + 48, number)
    kernel.put(task + 160, address)
    return address


def row_of(result, pid):
    return next(r for r in result["indicators"] if r["pid"] == pid)


def test_a_released_task_in_the_task_list_only_lists_the_poisoned_fields_as_supporting_timing():
    kernel, entries = row_kernel()
    gone = kernel.task(70, "gone")
    kernel.put(gone + 32 + 8, pidtable.LIST_POISON2)  # pid_links[PIDTYPE_PID].pprev
    kernel.put(gone + 8, pidtable.LIST_POISON2)  # tasks.prev
    kernel.put(gone + 24, pidtable.LIST_POISON2)  # thread_group.prev
    result = kernel.finish(two_level(kernel, entries)).check()
    row = row_of(result, 70)
    assert (row["kind"], row["indicator"], row["timing"]) == (pidtable.NOT_IN_TABLE, True, "")
    fields = row["fields"]
    assert fields["pid_link_pprev_poison"] is True and fields["thread_pid"] == "0x0"
    assert fields["tasks_prev_poison"] is True and fields["thread_group_prev_poison"] is True
    assert "pid_links[PIDTYPE_PID].pprev is LIST_POISON2" in row["reason"]
    assert "thread_pid is NULL" in row["reason"]
    assert "tasks.prev is LIST_POISON2" in row["reason"] and "thread_group.prev is LIST_POISON2" in row["reason"]
    assert row["reason"].endswith(pidtable.UNLINK_CAVEAT)
    assert result["counts"]["with_a_field_supporting_timing"] == 1
    assert result["counts"]["possibly_capture_timing"] == 0


def test_list_poison2_is_the_arm64_value():
    assert pidtable.LIST_POISON2 == 0x122 + 0xDEAD000000000000


def test_a_hidden_task_with_no_supporting_field_says_so():
    kernel, entries = row_kernel()
    implant = kernel.task(64, "implant", listed=False)
    entries[64] = give_pid(kernel, implant, 64)
    kernel.put(implant + 152, SIGNALS)
    result = kernel.finish(two_level(kernel, entries)).check()
    row = row_of(result, 64)
    assert (row["kind"], row["indicator"], row["timing"]) == (pidtable.NOT_IN_LIST, True, "")
    assert row["reason"] == pidtable.NO_TIMING_FIELD == "no field supports capture timing"
    fields = row["fields"]
    assert fields["pid_link_pprev_poison"] is False
    assert fields["tasks_prev_poison"] is False and fields["thread_group_prev_poison"] is False
    assert fields["neighbours_point_at_it"] is None
    assert fields["signal_group_exit"] is False and fields["group_exec_task"] == ""
    assert fields["thread_pid_nr"] == 64 and fields["pid_table_slot"] == 64
    assert fields["pid_number_reused"] is False
    assert result["counts"]["with_a_field_supporting_timing"] == 0


def test_a_pid_table_task_whose_task_list_neighbour_still_points_at_it_supports_timing():
    kernel, entries = row_kernel()
    late = kernel.task(64, "late", listed=False)
    entries[64] = give_pid(kernel, late, 64)
    kernel.finish(two_level(kernel, entries))
    kernel.put(late, INIT_TASK)  # tasks.next is the list head
    kernel.put(INIT_TASK + 8, late)  # and the head's prev still points at it
    row = row_of(kernel.check(), 64)
    assert row["kind"] == pidtable.NOT_IN_LIST and row["timing"] == ""
    assert row["fields"]["own_list"] == "tasks" and row["fields"]["neighbours_point_at_it"] is True
    assert "its tasks neighbours still point at it" in row["reason"]


def test_a_task_list_task_whose_neighbour_points_elsewhere_supports_timing():
    kernel, entries = row_kernel()
    init = kernel.listed[0]
    moved = kernel.task(70, "moved")
    kernel.finish(two_level(kernel, entries))
    kernel.put(INIT_TASK + 8, init)  # the head's prev, next after this task, points at another task
    row = row_of(kernel.check(), 70)
    assert row["kind"] == pidtable.NOT_IN_TABLE
    assert row["fields"]["neighbours_point_at_it"] is False
    assert "a tasks neighbour no longer points at it" in row["reason"]
    assert moved == int(row["task"], 16)


def test_a_group_exit_or_exec_in_signal_supports_timing():
    kernel, entries = row_kernel()
    leaving = kernel.task(70, "leaving")
    give_pid(kernel, leaving, 70, holder=False)
    kernel.put(leaving + 152, SIGNALS)
    kernel.put_int(SIGNALS, pidtable.SIGNAL_GROUP_EXIT, "<I")
    kernel.put(SIGNALS + 8, leaving)
    row = row_of(kernel.finish(two_level(kernel, entries)).check(), 70)
    assert row["kind"] == pidtable.NOT_IN_TABLE and row["indicator"] is True
    assert row["fields"]["signal_group_exit"] is True
    assert row["fields"]["group_exec_task"] == f"{leaving:#x}"
    assert "SIGNAL_GROUP_EXIT is set" in row["reason"] and "group_exec_task is set" in row["reason"]


def test_a_task_list_task_whose_pid_number_now_belongs_to_another_struct_pid_is_reuse():
    kernel, entries = row_kernel()
    old = kernel.task(70, "old")
    give_pid(kernel, old, 70, holder=False)
    new = kernel.task(70, "new")
    entries[70] = give_pid(kernel, new, 70)
    row = row_of(kernel.finish(two_level(kernel, entries)).check(), 70)
    assert row["comm"] == "old" and row["kind"] == pidtable.NOT_IN_TABLE
    assert row["fields"]["pid_number_reused"] is True and row["fields"]["pid_table_slot"] == 70
    assert "PID table slot 70 holds another struct pid" in row["reason"]


def test_a_pid_table_task_whose_thread_pid_has_another_number_is_reuse():
    kernel, entries = row_kernel()
    moved = kernel.task(64, "moved", listed=False)
    entries[64] = kernel.pid(moved)
    give_pid(kernel, moved, 65, holder=False)
    row = row_of(kernel.finish(two_level(kernel, entries)).check(), 64)
    assert row["kind"] == pidtable.NOT_IN_LIST
    assert row["fields"]["thread_pid_nr"] == 65 and row["fields"]["pid_number_reused"] is True
    assert "holds number 65, not the struct pid in PID table slot 64" in row["reason"]


def test_the_existing_timing_mark_is_unchanged_and_its_reason_is_listed():
    result = timing_kernel(150, lambda k: k.task(64, "going", listed=False, flags=0x4, start_time=50)).check()
    row = row_of(result, 64)
    assert row["timing"] == pidtable.TIMING and "PF_EXITING" in row["detail"]
    assert row["reason"].startswith("PF_EXITING is set in its flags")
    untimed = row_of(timing_kernel(150).check(), 70)
    assert untimed["timing"] == "" and untimed["reason"] == pidtable.NO_TIMING_FIELD


def test_without_the_row_field_offsets_the_fields_are_null_and_a_note_says_so():
    result = build(hidden=True).check()
    row = row_of(result, 64)
    assert row["fields"]["thread_pid"] is None and row["fields"]["signal_group_exit"] is None
    assert row["fields"]["pid_number_reused"] is None
    assert any(note.startswith("some row fields were not read") for note in result["notes"])
    assert not any(note.startswith("some row fields") for note in build().check()["notes"])


def test_rows_that_are_not_indicators_get_no_reason():
    result = build(exiting=True, session_only=True).check()
    assert all("reason" not in row for row in result["rows"])


def capture_length_kernel():
    """init and app in both views; in the PID table only, "old" (well before the newest task) and "fresh"."""
    kernel = Kernel()
    init = kernel.task(1, "init", start_time=100)
    app = kernel.task(2, "app", start_time=200)
    old = kernel.task(64, "old", listed=False, start_time=300)
    fresh = kernel.task(65, "fresh", listed=False, start_time=10_000 * 10**9)
    entries = {1: kernel.pid(init), 2: kernel.pid(app), 64: kernel.pid(old), 65: kernel.pid(fresh)}
    return kernel.finish(two_level(kernel, entries))


def test_a_known_capture_length_bounds_the_start_time_timing_mark():
    kernel = capture_length_kernel()
    result = pidtable.check_hidden_processes(kernel.p, kernel, capture_seconds=240)
    old = next(r for r in result["indicators"] if r["pid"] == 64)
    fresh = next(r for r in result["indicators"] if r["pid"] == 65)
    assert old["indicator"] is True and old["timing"] == ""
    assert "capture timing cannot account for it" in old["reason"]
    assert "the cause is not established" in old["reason"]
    assert fresh["timing"] == pidtable.TIMING
    assert "within the capture's length (240 s)" in fresh["detail"]
    assert result["capture_seconds"] == 240
    assert result["counts"]["outside_capture_length"] == 1
    assert result["counts"]["possibly_capture_timing"] == 1
    assert any("capture timing cannot account for them" in note for note in result["notes"])


def test_an_unknown_capture_length_keeps_the_mark_and_says_it_is_not_bounded():
    result = capture_length_kernel().check()
    old = next(r for r in result["indicators"] if r["pid"] == 64)
    assert old["timing"] == pidtable.TIMING
    assert pidtable.NOT_BOUNDED in old["detail"]
    assert result["capture_seconds"] is None
    assert result["counts"]["outside_capture_length"] == 0
    assert any("capture's length is not known" in note for note in result["notes"])


def skipped_run_kernel(lone=False):
    """init and app on the task list; r1 and r2 in a run whose own links are intact (r1.prev is app, r2.next is
    init_task) while app.next, as copied, skips them; r1 has a thread. With lone, a process x unlinked on its own."""
    kernel = Kernel()
    init = kernel.task(1, "init")
    app = kernel.task(2, "app")
    r1 = kernel.task(10, "run-one", listed=False)
    r2 = kernel.task(11, "run-two", listed=False)
    thread = kernel.thread(r1, 12, "run-thread")
    entries = {1: kernel.pid(init), 2: kernel.pid(app), 10: kernel.pid(r1), 11: kernel.pid(r2), 12: kernel.pid(thread)}
    if lone:
        entries[20] = kernel.pid(kernel.task(20, "lone", listed=False))
    kernel.finish(two_level(kernel, entries))
    kernel.put(r1, r2, app)            # r1.tasks: next r2, prev app
    kernel.put(r2, INIT_TASK, r1)      # r2.tasks: next init_task, prev r1
    return kernel


def test_a_run_of_skipped_processes_with_intact_links_is_not_explained_rather_than_an_indicator():
    result = skipped_run_kernel().check()
    assert result["status"] == pidtable.NOT_EXPLAINED == "not explained"
    assert result["indicators"] == []
    run = [row for row in result["rows"] if row["kind"] == pidtable.SKIPPED_RUN]
    assert sorted(row["pid"] for row in run) == [10, 11, 12]  # the thread goes with its process
    assert all(row["run"] == {"run": 1, "processes": 2} and row["indicator"] is False for row in run)
    assert result["counts"]["skipped_runs"] == 1 and result["counts"]["in_skipped_runs"] == 3
    assert pidtable.RUN_NOTE in result["notes"]
    assert "3 more tasks in 1 run of processes that the task list as copied skips" in result["summary"]


def test_a_process_unlinked_on_its_own_stays_an_indicator_beside_a_skipped_run():
    result = skipped_run_kernel(lone=True).check()
    assert result["status"] == "found an indicator"
    assert [(row["kind"], row["pid"]) for row in result["indicators"]] == [(pidtable.NOT_IN_LIST, 20)]
    assert result["counts"]["in_skipped_runs"] == 3


def test_a_task_that_started_after_the_capture_began_is_consistent_with_capture_timing_with_low_confidence():
    # Pixel 6a B5, an earlier session: a thread born during the capture is in the PID table and not in the list.
    result = pidtable.check_hidden_processes(capture_length_kernel().p, capture_length_kernel(), capture_seconds=240,
                                             capture_started=9_900)
    fresh = next(r for r in result["indicators"] if r["pid"] == 65)
    old = next(r for r in result["indicators"] if r["pid"] == 64)
    assert fresh["indicator"] is True and fresh["timing"] == pidtable.TIMING_STARTED
    assert fresh["confidence"] == "low"
    assert "100 s after the capture began (9,900 s after boot)" in fresh["detail"]
    assert old["timing"] == "" and old["confidence"] == "normal"
    assert result["status"] == "found an indicator"
    assert result["counts"]["started_during_capture"] == 1
    assert "1 of these started after the capture began" in result["summary"]
    assert "consistent with capture timing" in result["summary"]


def test_a_task_that_started_before_the_capture_keeps_the_possible_mark_only():
    kernel = capture_length_kernel()
    result = pidtable.check_hidden_processes(kernel.p, kernel, capture_seconds=240, capture_started=20_000)
    fresh = next(r for r in result["indicators"] if r["pid"] == 65)
    assert fresh["timing"] == pidtable.TIMING and fresh["confidence"] == "normal"
    assert result["counts"]["started_during_capture"] == 0


def started_kernel(start_seconds, boottime_seconds=None):
    """init and app in both views; "fresh" (pid 65) in the PID table only, started at start_seconds after boot."""
    kernel = Kernel()
    init = kernel.task(1, "init", start_time=100)
    app = kernel.task(2, "app", start_time=200)
    boottime = None if boottime_seconds is None else int(boottime_seconds * 10**9)
    fresh = kernel.task(65, "fresh", listed=False, start_time=int(start_seconds * 10**9), start_boottime=boottime)
    return kernel.finish(two_level(kernel, {1: kernel.pid(init), 2: kernel.pid(app), 65: kernel.pid(fresh)}))


def test_the_started_label_says_consistent_with_and_not_likely():
    assert pidtable.TIMING_STARTED.startswith("consistent with capture timing")
    assert "likely" not in pidtable.TIMING_STARTED


def test_a_task_that_started_after_the_capture_ended_is_not_possible_and_not_explained():
    kernel = started_kernel(10_000)
    result = pidtable.check_hidden_processes(kernel.p, kernel, capture_seconds=240, capture_started=9_000)
    fresh = next(r for r in result["indicators"] if r["pid"] == 65)
    assert fresh["timing"] == pidtable.STARTED_AFTER_END
    assert pidtable.STARTED_AFTER_END == "not possible: it started after the capture ended (not explained)"
    assert fresh["confidence"] == "normal"
    assert "760 s after the capture ended" in fresh["detail"]
    assert result["counts"]["started_after_capture_ended"] == 1
    assert result["counts"]["started_during_capture"] == 0
    assert result["counts"]["possibly_capture_timing"] == 0
    assert "1 started after the capture ended, which is not possible" in result["summary"]


def test_a_start_time_not_matched_by_start_boottime_is_not_trusted():
    # A tool that writes start_time alone leaves start_boottime behind it; the kernel sets both together.
    kernel = started_kernel(9_100, boottime_seconds=50)
    result = pidtable.check_hidden_processes(kernel.p, kernel, capture_seconds=240, capture_started=9_000)
    fresh = next(r for r in result["indicators"] if r["pid"] == 65)
    assert fresh["timing"] != pidtable.TIMING_STARTED
    assert fresh["confidence"] == "normal"
    assert "start_boottime does not support it" in fresh["detail"]
    assert result["counts"]["started_during_capture"] == 0


def test_a_start_inside_the_capture_with_both_clocks_agreeing_is_consistent_with_capture_timing():
    kernel = started_kernel(9_100, boottime_seconds=9_100)
    result = pidtable.check_hidden_processes(kernel.p, kernel, capture_seconds=240, capture_started=9_000)
    fresh = next(r for r in result["indicators"] if r["pid"] == 65)
    assert fresh["timing"] == pidtable.TIMING_STARTED and fresh["confidence"] == "low"
    assert fresh["indicator"] is True


def test_without_start_boottime_in_the_btf_the_start_is_not_cross_checked_and_confidence_stays_normal():
    kernel = started_kernel(9_100)
    kernel.p.offsets = {k: v for k, v in OFFSETS.items() if k != ("task_struct", "start_boottime")}
    result = pidtable.check_hidden_processes(kernel.p, kernel, capture_seconds=240, capture_started=9_000)
    fresh = next(r for r in result["indicators"] if r["pid"] == 65)
    assert fresh["confidence"] == "normal" and fresh["timing"] != pidtable.TIMING_STARTED
    assert "not cross-checked" in fresh["detail"]


def test_without_the_capture_length_a_start_after_the_capture_began_is_not_bounded_and_keeps_normal_confidence():
    kernel = started_kernel(9_100, boottime_seconds=9_100)
    result = pidtable.check_hidden_processes(kernel.p, kernel, capture_started=9_000)
    fresh = next(r for r in result["indicators"] if r["pid"] == 65)
    assert fresh["confidence"] == "normal" and fresh["timing"] != pidtable.TIMING_STARTED
    assert "capture's length is not known" in fresh["detail"]
