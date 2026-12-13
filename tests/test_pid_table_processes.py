"""Processes that the PID table holds and the task-list walk did not reach (synthetic kernel only)."""

from test_kernel_pidtable import BASE, INIT_TASK, Kernel, two_level

from unbreakableforensics.kernel import pidtable, rammap, tasks


def reader_for(kernel):
    """A TaskReader over the synthetic kernel; _process is reduced to the fields these tests need."""
    reader = tasks.TaskReader.__new__(tasks.TaskReader)
    reader.ctx, reader.o = kernel, {"tasks": 0, "pid": 100, "tgid": 104}
    reader.walk = {"complete": True, "listed": 2, "reason": ""}
    reader._process = lambda task: tasks.Process(reader._int(task + 100), None, "", None, task, 0)
    return reader


def kernel_with_late_app():
    """init (listed), app (listed) and its thread, a late app and its thread (PID table only), an unreadable task."""
    kernel = Kernel()
    init = kernel.task(1, "init")
    app = kernel.task(2, "app")
    app_thread = kernel.thread(app, 3, "app-thread")
    late = kernel.task(64, "late", listed=False)
    late_thread = kernel.thread(late, 65, "late-thread")
    far = BASE + 0x40000  # outside the buffer, so nothing can be read there
    entries = {1: kernel.pid(init), 2: kernel.pid(app), 3: kernel.pid(app_thread), 64: kernel.pid(late),
               65: kernel.pid(late_thread), 66: kernel.pid(far)}
    kernel.finish(two_level(kernel, entries))
    walked = [tasks.Process(0, None, "swapper", None, INIT_TASK, 0), tasks.Process(1, None, "init", None, init, 0),
              tasks.Process(2, None, "app", None, app, 0)]
    return kernel, walked, late


def test_a_pid_table_only_leader_is_listed_and_marked():
    kernel, walked, late = kernel_with_late_app()
    added = reader_for(kernel).pid_table_processes(walked, kernel.p)
    assert [(p.pid, p.task, p.found_by) for p in added] == [(64, late, "PID table only")]
    assert tasks.FOUND_BY_PID_TABLE == "PID table only"
    assert all(p.found_by == "task list" for p in walked)


def test_a_thread_in_the_pid_table_is_not_listed():
    kernel, walked, _late = kernel_with_late_app()
    added = reader_for(kernel).pid_table_processes(walked, kernel.p)
    assert 65 not in [p.pid for p in added] and 3 not in [p.pid for p in added]


def test_an_unreadable_pid_table_task_is_counted_not_listed():
    kernel, walked, _late = kernel_with_late_app()
    reader = reader_for(kernel)
    added = reader.pid_table_processes(walked, kernel.p)
    assert len(added) == 1
    assert reader.walk["from_pid_table"] == 1 and reader.walk["unreadable_pid_table_tasks"] == 1
    assert reader.walk["complete"] is True and reader.walk["listed"] == 2  # the walk's own keys are kept


def test_a_process_in_both_views_is_listed_once():
    kernel, walked, late = kernel_with_late_app()
    walked.append(tasks.Process(64, None, "late", None, late, 0))
    reader = reader_for(kernel)
    assert reader.pid_table_processes(walked, kernel.p) == []
    combined = walked + reader.pid_table_processes(walked, kernel.p)
    assert [p.pid for p in combined].count(64) == 1


def test_an_unreadable_pid_table_leaves_the_counts_unknown():
    kernel, walked, _late = kernel_with_late_app()
    kernel.p.symbols = {"init_task": INIT_TASK}
    reader = reader_for(kernel)
    assert reader.pid_table_processes(walked, kernel.p) == []
    assert reader.walk["from_pid_table"] is None and reader.walk["unreadable_pid_table_tasks"] is None
    assert "init_pid_ns" in reader.walk["pid_table_not_read"]
    assert "was not read" in tasks.pid_table_sentence(reader.walk)


def test_k7_and_the_listing_read_the_same_pid_table():
    kernel, _walked, late = kernel_with_late_app()
    table, reason = pidtable.read_pid_table(kernel.p, kernel)
    assert reason == "" and table[late] == 64 and sorted(table.values()) == [1, 2, 3, 64, 65, 66]
    result = kernel.check()  # K7 still reports the late leader and its thread as in the PID table only
    assert sorted(row["pid"] for row in result["indicators"]) == [64, 65]
    assert all(row["kind"] == pidtable.NOT_IN_LIST for row in result["indicators"])


def test_processes_csv_ends_with_found_by_and_the_report_counts_them():
    added = tasks.Process(64, 1, "late", 10100, 0x2000, 0, found_by=tasks.FOUND_BY_PID_TABLE)
    walked = tasks.Process(2, 1, "app", 10101, 0x1000, 0)
    result = {"processes": [rammap._process_row(p, False, False) for p in (walked, added)]}
    header, first, second = list(rammap.process_rows(result))
    assert header[-1] == "found_by" and first[-1] == "task list" and second[-1] == "PID table only"
    text = tasks.pid_table_sentence({"complete": True, "listed": 2, "from_pid_table": 1,
                                     "unreadable_pid_table_tasks": 0})
    assert text.startswith("1 process came from the kernel's PID table only")
    assert "usually" not in text and "cause is otherwise not established" in text and "K7" in text and "never proof of hiding" in text
    assert tasks.pid_table_sentence({"complete": True, "listed": 2}) == ""
