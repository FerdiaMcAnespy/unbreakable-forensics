"""The hidden process check and the task reader on a Linux 6.7+ layout: no task_struct.thread_group, threads on
signal_struct.thread_head through task_struct.thread_node (kernel/pidtable.py thread_list_offsets)."""
from unbreakableforensics.kernel import pidtable

from test_kernel_pidtable import BASE, INIT_TASK, OFFSETS, Kernel, kinds, two_level

SIGNAL = 144  # task_struct.signal in this fixture; thread_node sits where thread_group was (16)
OFFSETS_612 = {key: value for key, value in OFFSETS.items() if key != ("task_struct", "thread_group")}
OFFSETS_612.update({("task_struct", "thread_node"): 16, ("task_struct", "signal"): SIGNAL,
                    ("signal_struct", "thread_head"): 0})


class SignalKernel(Kernel):
    """Each process has its own signal_struct (16 bytes, taken from the pid area) whose thread_head lists its tasks."""

    def __init__(self):
        super().__init__(offsets=OFFSETS_612)
        self.own_signal(INIT_TASK)

    def own_signal(self, task):
        signal = self.next_pid
        self.next_pid += 0x40
        self.put(task + SIGNAL, signal)
        self.put(signal, task + 16, task + 16)  # thread_head -> the task's thread_node
        self.put(task + 16, signal, signal)
        return signal

    def task(self, pid, comm, listed=True, exit_state=0, flags=0, start_time=0):
        address = super().task(pid, comm, listed, exit_state, flags, start_time)
        self.own_signal(address)
        return address

    def thread(self, leader, pid, comm):
        address = Kernel.task(self, pid, comm, listed=False)
        self.put_int(address + 104, pid if leader is None else self.ctx.u64(leader + 104) & 0xFFFFFFFF)
        signal = self.u64(leader + SIGNAL)
        self.put(address + SIGNAL, signal)
        last = self.u64(signal + 8)
        self.put(address + 16, signal, last)  # thread_node after the last one
        self.put(last, address + 16)
        self.put(signal + 8, address + 16)
        return address


def build_612(hidden=False):
    kernel = SignalKernel()
    init = kernel.task(1, "init")
    app = kernel.task(2, "app")
    thread = kernel.thread(app, 3, "app-thread")
    entries = {1: kernel.pid(init), 2: kernel.pid(app), 3: kernel.pid(thread)}
    if hidden:
        entries[64] = kernel.pid(kernel.task(64, "implant", listed=False))
    return kernel.finish(two_level(kernel, entries))


def test_without_thread_group_the_threads_are_read_from_the_signal_list():
    links, reason = pidtable.thread_list_offsets(SignalKernel().p)
    assert reason == "" and links == {"thread_group": 16, "signal": SIGNAL, "thread_head": 0, "mode": "signal"}
    result = build_612().check()
    assert result["status"] == "none found in what was read"
    assert result["counts"]["task_list_tasks"] == 4  # idle task, init, app and its thread
    assert result["partial"] is False


def test_on_the_signal_list_a_hidden_process_is_still_an_indicator():
    result = build_612(hidden=True).check()
    assert (pidtable.NOT_IN_LIST, 64) in kinds(result)


def test_a_leader_whose_signal_pointer_is_unreadable_makes_the_result_partial():
    kernel = build_612()
    app = kernel.listed[1]
    kernel.put(app + SIGNAL, 0)
    result = kernel.check()
    assert result["partial"] is True
    assert any("unreadable signal pointer" in note for note in result["notes"])


def test_with_neither_thread_list_the_check_is_unknown():
    offsets = {key: value for key, value in OFFSETS_612.items() if key[1] != "thread_node"}
    kernel = Kernel(offsets=offsets)
    result = kernel.finish(two_level(kernel, {})).check()
    assert result["status"] == "unknown"
    assert "neither task_struct.thread_group nor the signal thread list" in result["reason"]


def test_the_task_reader_lists_a_process_s_threads_from_the_signal_list_leader_first():
    import types

    from unbreakableforensics.kernel.tasks import TaskReader
    kernel = SignalKernel()
    app = kernel.task(2, "app")
    one, two = kernel.thread(app, 3, "t1"), kernel.thread(app, 4, "t2")
    links, _ = pidtable.thread_list_offsets(kernel.p)
    reader = types.SimpleNamespace(ctx=kernel, o=links)
    assert TaskReader.thread_tasks(reader, app) == [app, one, two]
    ring = types.SimpleNamespace(ctx=kernel, o={"mode": "ring", "thread_group": 16})
    assert TaskReader.thread_tasks(ring, INIT_TASK)[0] == INIT_TASK
