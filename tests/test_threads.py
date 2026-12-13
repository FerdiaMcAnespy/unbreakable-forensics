"""Every thread and where its saved program counter is (unbreakableforensics/kernel/threads.py)."""
import struct
import types

from unbreakableforensics.kernel import threads
from unbreakableforensics.kernel.tasks import Region

O = {"comm": 0x10, "pid": 0x30, "state": 0x38, "exit_state": 0x40, "start_boottime": 0x48}


class Reader:
    def __init__(self, tasks, groups):
        self.words, self.groups = {}, groups
        self.ctx = types.SimpleNamespace(read_kva=self.read_kva, p=None, arch=None)
        self.o = O
        for task, (tid, name, start_ns) in tasks.items():
            self.words[task + O["pid"]], self.words[task + O["state"]] = tid, 1
            self.words[task + O["exit_state"]], self.words[task + O["start_boottime"]] = 0, start_ns
            self.words[("comm", task)] = name

    def read_kva(self, va, length):
        for (tag, task), name in [(k, v) for k, v in self.words.items() if isinstance(k, tuple)]:
            if va == task + O["comm"]:
                return name.encode() + b"\0" * (length - len(name))
        return None

    def _int(self, va, fmt="<i"):
        return self.words.get(va)

    def thread_tasks(self, task):
        return self.groups[task]


def test_each_thread_gets_its_region_and_threads_are_listed_once(monkeypatch):
    pcs = {0x1000: (0x7000_0010, ""), 0x2000: (0x9000_0000, ""), 0x3000: (None, "unknown (not read)")}

    class Saved:
        def __init__(self, ctx):
            pass

        def read(self, task):
            return pcs[task]

    monkeypatch.setattr(threads, "SavedPc", Saved)
    reader = Reader({0x1000: (700, "main", 5_000_000_000), 0x2000: (701, "worker", 6_000_000_000),
                     0x3000: (702, "binder:700_1", 7_000_000_000)}, {0x1000: [0x1000, 0x2000, 0x3000]})
    app = types.SimpleNamespace(pid=700, task=0x1000, regions=[Region(0x7000_0000, 0x7000_1000, 0x5, "/system/lib64/libc.so"),
                                                              Region(0x9000_0000, 0x9000_1000, 0x7, "")])
    rows, summary = threads.rows(reader, [app, app], disclose=lambda name: name)
    assert [(row["tid"], row["thread"], row["pc_region"], row["pc_region_kind"]) for row in rows] == [
        (700, "main", "/system/lib64/libc.so", "file"),
        (701, "worker", "[anon]", "memory with no file"),
        (702, "binder:700_1", "", "")]
    assert rows[2]["pc_read"] == "unknown (not read)" and rows[0]["start_seconds"] == 5.0
    assert summary["threads"] == 3
    assert summary["by_where_the_pc_is"] == {"file": 1, "memory with no file": 1, "not read": 1}
    assert next(threads.csv_rows(rows)) == threads.FIELDS
