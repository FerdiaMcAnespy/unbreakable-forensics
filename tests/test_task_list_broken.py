"""A task list that breaks part way, as on a live capture whose pages were copied at different moments.

The synthetic kernel is the one test_kernel_pidtable builds; these tests set both list pointers (next and prev) by
hand so the list can be cut in the places the real OnePlus and Pixel captures showed: a next pointer that leads back
to an earlier task, a prev pointer that holds the kernel's list poison, and a pointer outside the image.
"""

from test_kernel_pidtable import INIT_TASK, Kernel, two_level

from unbreakableforensics.kernel import tasks

LIST_POISON2 = 0xDEAD000000000122  # include/linux/poison.h, with arm64's POISON_POINTER_DELTA


def reader_for(kernel):
    """A TaskReader over the synthetic kernel; _process is reduced to the pid and the task address."""
    reader = tasks.TaskReader.__new__(tasks.TaskReader)
    reader.ctx, reader.o = kernel, {"tasks": 0, "pid": 100, "tgid": 104}
    reader.stopped_walks = {}
    kernel.p.symbol = kernel.p.symbols.__getitem__
    reader._process = lambda task: tasks.Process(reader._int(task + 100), None, "", None, task, 0)
    return reader


def link(kernel, chain):
    """Point next and prev of each task in ``chain`` at its neighbours, as a whole circular list."""
    for here, there in zip(chain, chain[1:] + chain[:1]):
        kernel.put(here, there)
        kernel.put(there + 8, here)


def five_tasks(kernel):
    return [kernel.task(pid, f"t{pid}", listed=False) for pid in (10, 11, 12, 13, 14)]


def test_a_next_pointer_back_to_an_earlier_task_is_continued_from_the_other_end():
    kernel = Kernel()
    t = five_tasks(kernel)
    link(kernel, [INIT_TASK] + t)
    kernel.put(t[1], t[0])  # t11.next leads back to t10: copied after the list changed
    reader = reader_for(kernel)
    found = reader.processes()
    assert [(p.pid, p.found_by) for p in found] == [
        (0, "task list"), (10, "task list"), (11, "task list"),
        (14, tasks.FOUND_BY_LIST_BACKWARD), (13, tasks.FOUND_BY_LIST_BACKWARD), (12, tasks.FOUND_BY_LIST_BACKWARD)]
    walk = reader.walk
    assert walk["complete"] is False and "led back to an earlier task" in walk["reason"]
    assert walk["listed"] == 6 and walk["backward"] == 3
    assert walk["backward_end"] == "met the forward walk"


def test_a_complete_list_is_not_walked_backwards():
    kernel = Kernel()
    t = five_tasks(kernel)
    link(kernel, [INIT_TASK] + t)
    reader = reader_for(kernel)
    found = reader.processes()
    assert [p.pid for p in found] == [0, 10, 11, 12, 13, 14]
    assert all(p.found_by == "task list" for p in found)
    assert reader.walk == {"complete": True, "listed": 6, "reason": ""}


def test_the_backward_walk_stops_at_the_list_poison_and_says_where():
    kernel = Kernel()
    t = five_tasks(kernel)
    link(kernel, [INIT_TASK] + t)
    kernel.put(t[1], 0)  # t11.next was read as zero
    kernel.put(t[3] + 8, LIST_POISON2)  # t13 was taken off the list: its prev is the poison
    reader = reader_for(kernel)
    found = reader.processes()
    assert [p.pid for p in found] == [0, 10, 11, 14, 13]
    assert "could not be read" in reader.walk["reason"]
    assert reader.walk["backward"] == 2
    assert reader.walk["backward_end"] == "a prev pointer is not a kernel address (0xdead000000000122)"
    assert 12 not in [p.pid for p in found]  # not reached: unknown, never guessed


def test_a_leader_in_the_pid_table_lets_the_list_resume_and_reach_a_task_the_table_lacks():
    kernel = Kernel()
    t = five_tasks(kernel)
    kernel.finish(two_level(kernel, {10: kernel.pid(t[0]), 12: kernel.pid(t[2])}))  # t11, t13, t14 not in it
    link(kernel, [INIT_TASK] + t)
    kernel.put(t[0], 0)  # t10.next was read as zero
    kernel.put(t[4] + 8, LIST_POISON2)  # and the backward walk stops after t14
    reader = reader_for(kernel)
    walked = reader.processes()
    assert [p.pid for p in walked] == [0, 10, 14]
    added = reader.pid_table_processes(walked, kernel.p)
    assert [(p.pid, p.found_by) for p in added] == [(12, tasks.FOUND_BY_PID_TABLE), (13, tasks.FOUND_BY_LIST_RESUMED)]
    assert reader.walk["resumed"] == 1 and reader.walk["from_pid_table"] == 1
    assert 11 not in [p.pid for p in walked + added]  # between two breaks: not reached by any route


def test_resuming_stops_at_a_task_that_is_not_a_thread_group_leader():
    kernel = Kernel()
    t = five_tasks(kernel)
    kernel.put_int(t[3] + 104, 99)  # t13's tgid is not its pid: not a list entry, so the resumed walk stops there
    kernel.finish(two_level(kernel, {12: kernel.pid(t[2])}))
    link(kernel, [INIT_TASK] + t)
    kernel.put(t[0], 0)
    kernel.put(t[4] + 8, LIST_POISON2)
    reader = reader_for(kernel)
    walked = reader.processes()
    added = reader.pid_table_processes(walked, kernel.p)
    assert [(p.pid, p.found_by) for p in added] == [(12, tasks.FOUND_BY_PID_TABLE)]
    assert reader.walk["resumed"] == 0 and reader.walk["resume_ends"] == {"not a thread-group leader": 1}


def test_the_sentence_names_each_route():
    walk = {"complete": False, "listed": 6, "reason": "the task list led back to an earlier task, not to init_task",
            "backward": 3, "backward_end": "met the forward walk", "resumed": 2}
    text = tasks.walk_sentence(walk)
    assert "6 processes were listed from init_task; 3 of them by walking the list backwards" in text
    assert "2 more were reached by following the list on from tasks in the PID table" in text
    assert "is not shown to be absent" in text
