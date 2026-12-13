"""The per-process view: parent chains, the started-from file, ages, and their place in processes.csv, the
bundle and the run report. Every input is synthetic; the kernel structures are laid out by the test."""

from __future__ import annotations

import csv
import json
import sqlite3
import struct

from unbreakableforensics import apps, bundle, cli, hostguard, process_view, runreport
from unbreakableforensics.kernel import files, rammap, tasks
from unbreakableforensics.lime import write_lime

from test_bundle import make_run as make_bundle_run
from test_bundle import write_csv as write_bundle_csv
from test_explain import RUNS, add_ram_map
from test_kernel import OFFSETS, FakeContext, kva
from test_process_indicators_outputs import PROCESSES, ROOTED, stub_ram_map
from test_runreport import make_run, row

# A made-up PC path, built in parts as tests/test_hostguard.py does, so no profile path is written literally.
BS = "\\"
PC_FOLDER = "C:" + BS + "Users" + BS + "someone"

# ---- synthetic kernel layout ------------------------------------------------------------------------------

PATH_OFFSETS = dict(OFFSETS)
PATH_OFFSETS.update({
    ("mm_struct", "exe_file"): 0x130,
    ("file", "f_path"): 0x40, ("path", "mnt"): 0, ("path", "dentry"): 8,
    ("dentry", "d_parent"): 0x18, ("dentry", "d_name"): 0x20, ("qstr", "name"): 8, ("dentry", "d_u.d_alias"): 0x60,
    ("mount", "mnt_parent"): 0x10, ("mount", "mnt_mountpoint"): 0x18, ("mount", "mnt"): 0x20,
    ("vfsmount", "mnt_root"): 0, ("vfsmount", "mnt_sb"): 8,
    ("inode", "i_sb"): 0x28, ("inode", "i_ino"): 0x40, ("inode", "i_size"): 0x50, ("inode", "i_dentry"): 0x60,
    ("super_block", "s_id"): 0x80,
})
T = {name: 8 * index for index, name in enumerate(
    ["tasks", "pid", "tgid", "comm", "mm", "real_parent", "cred", "thread_group", "__state", "exit_state",
     "start_boottime", "files"])}


class PathContext(FakeContext):
    """FakeContext with the C-string reads PathResolver uses."""

    def cstring(self, va, limit=256):
        data = self.read_kva(va, 1)
        if data is None:
            return None
        out = bytearray()
        while len(out) < limit:
            byte = self.read_kva(va + len(out), 1)
            if byte is None or byte == b"\0":
                break
            out += byte
        return out.decode("ascii", "replace")


def context(offsets=None):
    return PathContext(offsets=PATH_OFFSETS if offsets is None else offsets)


def put_task(ctx, at, pid, tgid, parent, comm=b"t", mm=0, start_ns=None):
    ctx.put_bytes(at + T["pid"], struct.pack("<i", pid))
    ctx.put_bytes(at + T["tgid"], struct.pack("<i", tgid))
    ctx.put_bytes(at + T["comm"], comm + b"\0")
    ctx.put(at + T["mm"], mm)
    ctx.put(at + T["real_parent"], parent)
    ctx.put(at + T["thread_group"], at + T["thread_group"])
    if start_ns is not None:
        ctx.put(at + T["start_boottime"], start_ns)


def task_at(index):
    return kva(0x10000 + index * 0x200)


def name_at(ctx, at, text):
    ctx.put_bytes(at, text.encode("ascii") + b"\0")
    return at


def put_dentry(ctx, at, parent, name_va):
    ctx.put(at + 0x18, parent)
    ctx.put(at + 0x20 + 8, name_va)


def exe_layout(ctx, mm):
    """mm->exe_file -> struct file whose f_path is /system/bin/app_process64 on a mount rooted at /."""
    root, system, binary, program = kva(0x60000), kva(0x60100), kva(0x60200), kva(0x60300)
    names = kva(0x61000)
    put_dentry(ctx, root, root, name_at(ctx, names, "/"))
    put_dentry(ctx, system, root, name_at(ctx, names + 0x10, "system"))
    put_dentry(ctx, binary, system, name_at(ctx, names + 0x20, "bin"))
    put_dentry(ctx, program, binary, name_at(ctx, names + 0x30, "app_process64"))
    mount = kva(0x62000)
    vfsmount = mount + 0x20
    ctx.put(vfsmount, root)  # mnt_root
    ctx.put(mount + 0x10, mount)  # mnt_parent: the mount is its own parent (the top)
    exe = kva(0x63000)
    ctx.put(exe + 0x40, vfsmount, program)  # f_path.mnt, f_path.dentry
    ctx.put(mm + 0x130, exe)
    return exe


def test_the_file_system_name_of_an_inode_is_its_super_block_s_id_or_none():
    ctx = context()
    inode, sb = kva(0x64000), kva(0x64100)
    ctx.put(inode + 0x28, sb)
    ctx.put_bytes(sb + 0x80, b"pipefs\0")
    resolver = files.PathResolver(ctx)
    assert resolver.fs_name(inode) == "pipefs"
    assert resolver.fs_name(kva(0x65000)) is None  # no super block pointer


# ---- parent chains -----------------------------------------------------------------------------------------

def test_a_chain_follows_the_parents_up_to_init_and_kthreadd():
    found = process_view.chains([(0, 0), (1, 0), (2, 0), (700, 1), (4242, 700), (50, 2)])
    assert found == [process_view.CHAIN_FIRST, "0", "0", "1", "700 > 1", "2"]


def test_a_loop_in_the_parents_is_named_not_followed_for_ever():
    found = process_view.chains([(900, 901), (901, 900), (902, 902)])
    assert found == ["901 > loop (back to 900)", "900 > loop (back to 901)", "loop (back to 902)"]


def test_a_missing_parent_ends_the_chain_with_its_id_and_unknown_beyond():
    found = process_view.chains([(1, 0), (950, 4000), (951, 950)])
    assert found[1] == "4000 (not in the process list; its parents are unknown)"
    assert found[2] == "950 > 4000 (not in the process list; its parents are unknown)"
    assert process_view.chain_pids(found[2]) == [950]


def test_a_parent_that_was_not_read_is_unknown_not_zero():
    found = process_view.chains([(1, 0), (960, ""), (961, None), (962, 960)])
    assert found[1:] == [process_view.CHAIN_NOT_READ, process_view.CHAIN_NOT_READ,
                         "960 > " + process_view.CHAIN_NOT_READ]


def test_the_kernel_chain_names_the_parent_process_when_a_thread_forked_the_child():
    ctx = context()
    init_task, init, zygote, zygote_thread, app = (task_at(i) for i in range(5))
    put_task(ctx, init_task, 0, 0, init_task, b"swapper/0")
    put_task(ctx, init, 1, 1, init_task, b"init")
    put_task(ctx, zygote, 700, 700, init, b"zygote")
    put_task(ctx, zygote_thread, 702, 700, init, b"worker")  # a thread of zygote, not in the process list
    put_task(ctx, app, 4242, 4242, zygote_thread, b"app")
    reader = tasks.TaskReader(ctx)
    processes = [reader._process(t) for t in (init_task, init, zygote, app)]
    assert processes[3].ppid == 702 and processes[3].parent_tgid == 700
    rows = rammap.add_parent_chains([rammap._process_row(p, False, False) for p in processes])
    assert [r["parent_chain"] for r in rows] == [process_view.CHAIN_FIRST, "0", "1", "700 > 1"]


def test_the_kernel_chain_marks_a_loop_and_a_parent_outside_the_task_list():
    ctx = context()
    first, second, orphan, hidden = (task_at(i) for i in range(4))
    put_task(ctx, first, 900, 900, second)
    put_task(ctx, second, 901, 901, first)
    put_task(ctx, hidden, 4000, 4000, hidden)
    put_task(ctx, orphan, 950, 950, hidden)
    reader = tasks.TaskReader(ctx)
    processes = [reader._process(t) for t in (first, second, orphan)]  # the hidden task is not listed
    rows = rammap.add_parent_chains([rammap._process_row(p, False, False) for p in processes])
    assert rows[0]["parent_chain"] == "901 > loop (back to 900)"
    assert rows[2]["parent_chain"] == "4000 (not in the process list; its parents are unknown)"


def test_the_kernel_chain_is_unknown_when_the_parent_pointer_cannot_be_followed():
    ctx = context()
    task = task_at(0)
    put_task(ctx, task, 1234, 1234, kva(len(ctx.buffer) + 0x1000))
    process = tasks.TaskReader(ctx)._process(task)
    assert process.parent_tgid is None
    rows = rammap.add_parent_chains([rammap._process_row(process, False, False)])
    assert rows[0]["parent_chain"] == process_view.CHAIN_NOT_READ


# ---- the started-from file ---------------------------------------------------------------------------------

def test_the_started_from_file_is_read_from_mm_exe_file_through_its_path():
    ctx = context()
    mm = kva(0x50000)
    exe_layout(ctx, mm)
    task = task_at(0)
    put_task(ctx, task, 4242, 4242, task, mm=mm)
    reader = tasks.TaskReader(ctx)
    process = reader._process(task)
    assert reader.exe_path(process, files.PathResolver(ctx)) == "/system/bin/app_process64"


def test_an_exe_file_pointer_that_cannot_be_followed_is_unknown():
    ctx = context()
    mm = kva(0x50000)
    ctx.put(mm + 0x130, kva(len(ctx.buffer) + 0x4000))
    task = task_at(0)
    put_task(ctx, task, 4242, 4242, task, mm=mm)
    reader = tasks.TaskReader(ctx)
    assert reader.exe_path(reader._process(task), files.PathResolver(ctx)) == tasks.EXE_POINTER


def test_an_exe_file_whose_path_cannot_be_read_is_unknown():
    ctx = context()
    mm, exe = kva(0x50000), kva(0x63000)
    ctx.put(mm + 0x130, exe)  # a file with no dentry in its f_path
    task = task_at(0)
    put_task(ctx, task, 4242, 4242, task, mm=mm)
    reader = tasks.TaskReader(ctx)
    assert reader.exe_path(reader._process(task), files.PathResolver(ctx)) == tasks.EXE_NO_PATH


def test_a_null_exe_file_is_unknown_and_a_kernel_thread_is_not_read():
    ctx = context()
    mm = kva(0x50000)
    user, kernel = task_at(0), task_at(1)
    put_task(ctx, user, 4242, 4242, user, mm=mm)
    put_task(ctx, kernel, 50, 50, user)  # no mm
    reader = tasks.TaskReader(ctx)
    paths = files.PathResolver(ctx)
    assert reader.exe_path(reader._process(user), paths) == tasks.EXE_NO_FILE
    assert reader.exe_path(reader._process(kernel), paths) == tasks.EXE_KERNEL_THREAD


def test_an_exiting_app_with_no_memory_is_not_called_a_kernel_thread():
    flags_at = 0x100  # free in the test task layout
    ctx = context({**PATH_OFFSETS, ("task_struct", "flags"): flags_at})
    user, kthread = task_at(0), task_at(1)
    put_task(ctx, user, 10543, 10543, user)  # no mm: already released while exiting
    ctx.put_bytes(user + flags_at, struct.pack("<I", tasks.PF_EXITING))
    put_task(ctx, kthread, 50, 50, user)
    ctx.put_bytes(kthread + flags_at, struct.pack("<I", tasks.PF_KTHREAD))
    reader = tasks.TaskReader(ctx)
    paths = files.PathResolver(ctx)
    exiting, kernel = reader._process(user), reader._process(kthread)
    assert not exiting.kernel_thread and exiting.exiting
    assert reader.exe_path(exiting, paths) == tasks.EXE_EXITING
    assert kernel.kernel_thread and not kernel.exiting
    assert reader.exe_path(kernel, paths) == tasks.EXE_KERNEL_THREAD


def test_a_profile_without_exe_file_says_it_was_not_read():
    offsets = {key: value for key, value in PATH_OFFSETS.items() if key != ("mm_struct", "exe_file")}
    ctx = context(offsets)
    mm = kva(0x50000)
    task = task_at(0)
    put_task(ctx, task, 4242, 4242, task, mm=mm)
    reader = tasks.TaskReader(ctx)
    assert reader.exe_path(reader._process(task), files.PathResolver(ctx)) == tasks.EXE_NO_FIELD


# ---- ages --------------------------------------------------------------------------------------------------

def test_the_age_from_the_phone_clock_is_exact_to_the_clock_read():
    uptime, basis = process_view.uptime_at_capture({"uptime_seconds": 7200.5}, ["10.0", "7000.0"])
    assert (uptime, basis) == (7200.5, process_view.BASIS_CLOCK)
    assert process_view.age("200.5", uptime, basis) == (7000.0, "")
    assert process_view.age_text(7000.0, "", basis) == "1 h 56 min"


def test_a_process_started_after_the_clock_was_read_has_no_age():
    uptime, basis = process_view.uptime_at_capture({"uptime_seconds": 100.0}, ["150.0"])
    assert process_view.age(150.0, uptime, basis) == (None, process_view.AGE_AFTER_CLOCK)


def test_without_a_clock_the_age_is_a_lower_bound_from_the_newest_start():
    uptime, basis = process_view.uptime_at_capture({"uptime_seconds": None}, ["10.0", "", "3700.0", "x"])
    assert (uptime, basis) == (3700.0, process_view.BASIS_BOUND)
    seconds, reason = process_view.age("100.0", uptime, basis)
    assert (seconds, reason) == (3600.0, "")
    assert process_view.age_text(seconds, reason, basis) == "at least 1 h 0 min"


def test_without_a_clock_or_any_start_the_age_is_unknown():
    uptime, basis = process_view.uptime_at_capture(None, ["", None])
    assert (uptime, basis) == (None, process_view.BASIS_UNKNOWN)
    assert process_view.age("10.0", uptime, basis) == (None, process_view.AGE_NO_UPTIME)
    assert process_view.age("", 50.0, process_view.BASIS_CLOCK) == (None, process_view.AGE_NO_START)


def test_the_package_is_only_guessed_from_a_name_that_looks_like_one():
    assert apps.package_guess("com.android.chrome:sandboxed_process0") == "com.android.chrome"
    assert apps.package_guess("/system/bin/init") == ""
    assert apps.package_guess("kworker/0:1") == ""
    assert apps.package_guess("zygote64") == ""
    assert process_view.PACKAGE_LABEL == "guessed from the name"


# ---- ram-map outputs ---------------------------------------------------------------------------------------

def run_stubbed(tmp_path, monkeypatch, acquisition=None):
    stub_ram_map(monkeypatch, [("com.example.app", 10123)])
    capture = tmp_path / "01-capture"
    capture.mkdir()
    image = capture / "memory.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    if acquisition is not None:
        record = dict(acquisition)
        if record.get("image") == "this image":
            record["image"] = {"sha256": bundle.sha256(image)}
        (capture / "acquisition.json").write_text(json.dumps(record), encoding="utf-8")
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    with open(out / "processes.csv", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def test_processes_csv_has_the_chain_and_the_age_from_the_matching_capture_clock(tmp_path, monkeypatch):
    rows = run_stubbed(tmp_path, monkeypatch, {"image": "this image", "clock": {"uptime_seconds": 61.0}})
    app = rows[1]
    assert app["parent_chain"] == "500 > 1 (not in the process list; its parents are unknown)"
    assert (app["age_seconds"], app["uptime_basis"]) == ("60.0", process_view.BASIS_CLOCK)
    assert "exe_path" in app


def test_an_acquisition_json_for_another_image_is_not_used_for_the_age(tmp_path, monkeypatch):
    rows = run_stubbed(tmp_path, monkeypatch, {"image": {"sha256": "ab" * 32}, "clock": {"uptime_seconds": 61.0}})
    assert (rows[1]["age_seconds"], rows[1]["uptime_basis"]) == ("0.0", process_view.BASIS_BOUND)


# ---- the bundle --------------------------------------------------------------------------------------------

NEW_FIELDS = ["pid", "ppid", "name", "uid", "state", "threads", "kernel_thread", "start_seconds", "parent_chain",
              "exe_path"]


def new_processes(run, exe="/system/bin/app_process64"):
    write_bundle_csv(run / "04-ram-map" / "processes.csv", NEW_FIELDS, [
        {"pid": "1", "ppid": "0", "name": "/system/bin/init", "uid": "0", "state": "S", "threads": "1",
         "kernel_thread": "0", "start_seconds": "0.1", "parent_chain": "0", "exe_path": "/system/bin/init"},
        {"pid": "4242", "ppid": "702", "name": "com.android.messaging", "uid": "10100", "state": "S",
         "threads": "17", "kernel_thread": "0", "start_seconds": "100.0", "parent_chain": "700 > 1",
         "exe_path": exe}])
    write_bundle_csv(run / "04-ram-map" / "open-files.csv", ["pid", "process", "fd", "kind", "name"], [
        {"pid": "4242", "process": "com.android.messaging", "fd": "3", "kind": "file", "name": "/dev/binder"},
        {"pid": "4242", "process": "com.android.messaging", "fd": "9", "kind": "file",
         "name": PC_FOLDER + BS + "x.txt"}])


def read_bundle(path):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    try:
        processes = [dict(r) for r in db.execute("SELECT * FROM processes ORDER BY pid")]
        opened = [dict(r) for r in db.execute("SELECT * FROM open_files ORDER BY fd")]
        meta = {r[0]: r[1] for r in db.execute("SELECT key, value FROM meta")}
    finally:
        db.close()
    return processes, opened, meta


def test_the_bundle_holds_the_per_process_columns_and_open_files(tmp_path):
    run = make_bundle_run(tmp_path)
    new_processes(run)
    bundle.build(run, tmp_path / "out")
    processes, opened, meta = read_bundle(tmp_path / "out" / "viewer.sqlite")
    assert meta["format"] == "unbreakableforensics-viewer/12"
    app = processes[1]
    assert app["parent_chain"] == "700 > 1"  # the RAM map's own chain, from the parent's thread group
    assert app["exe_path"] == "/system/bin/app_process64"
    assert (app["start_seconds"], app["age_seconds"]) == (100.0, 0.0)
    assert app["uptime_basis"] == process_view.BASIS_BOUND
    assert app["package_guess"] == "com.android.messaging"
    assert app["open_file_count"] == 2
    assert processes[0]["open_file_count"] == 0 and processes[0]["package_guess"] == ""
    assert [r["fd"] for r in opened] == [3, 9]


def test_the_bundle_age_uses_the_capture_clock_when_the_run_has_one(tmp_path):
    run = make_bundle_run(tmp_path)
    new_processes(run)
    capture = run / "01-capture"
    capture.mkdir()
    (capture / "acquisition.json").write_text(json.dumps({"clock": {"uptime_seconds": 400.0}}), encoding="utf-8")
    bundle.build(run, tmp_path / "out")
    processes, _opened, _meta = read_bundle(tmp_path / "out" / "viewer.sqlite")
    assert (processes[1]["age_seconds"], processes[1]["uptime_basis"]) == (300.0, process_view.BASIS_CLOCK)


def test_an_old_processes_csv_gets_a_chain_from_ppid_and_says_the_file_was_not_recorded(tmp_path):
    run = make_bundle_run(tmp_path)  # processes.csv without the 1.19.0 columns, and no open-files.csv
    bundle.build(run, tmp_path / "out")
    processes, opened, _meta = read_bundle(tmp_path / "out" / "viewer.sqlite")
    app = processes[0]
    assert app["parent_chain"] == "1 (not in the process list; its parents are unknown)"  # no init row
    assert app["exe_path"] == bundle.EXE_NOT_RECORDED
    assert app["start_seconds"] is None and app["age_seconds"] is None
    assert app["uptime_basis"] == process_view.BASIS_UNKNOWN
    assert app["open_file_count"] is None  # unknown, not zero
    assert opened == []


def test_an_emulator_bundle_hides_a_started_from_path_and_open_file_that_look_like_the_pc(tmp_path):
    run = make_bundle_run(tmp_path)
    new_processes(run, exe=PC_FOLDER + BS + "tool.exe")
    summary = bundle.build(run, tmp_path / "out", emulator=True)
    processes, opened, meta = read_bundle(tmp_path / "out" / "viewer.sqlite")
    assert processes[1]["exe_path"] == bundle.EXE_HIDDEN
    assert processes[0]["exe_path"] == "/system/bin/init"
    assert [r["fd"] for r in opened] == [3]
    assert processes[1]["open_file_count"] == 2  # a count, not the hidden name
    assert summary["host_data_hidden"] == {"processes": 1, "open-files": 1}
    assert "someone" not in json.dumps(meta)


def test_a_phone_bundle_shows_the_started_from_path_in_full(tmp_path):
    run = make_bundle_run(tmp_path)
    new_processes(run, exe="/data/local/tmp/" + PC_FOLDER)
    bundle.build(run, tmp_path / "out")
    processes, _opened, _meta = read_bundle(tmp_path / "out" / "viewer.sqlite")
    assert processes[1]["exe_path"] == "/data/local/tmp/" + PC_FOLDER
    assert hostguard.matches(processes[1]["exe_path"])  # it would be hidden on an emulator capture


# ---- the run report ----------------------------------------------------------------------------------------

def report_processes(exe):
    found = []
    for process in PROCESSES:
        process = dict(process)
        process["parent_chain"] = "500 > 1" if process["name"] == ROOTED else ""
        process["exe_path"] = exe if process["name"] == ROOTED else ""
        found.append(process)
    return found


def test_the_report_process_panel_has_the_chain_file_and_age(tmp_path):
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), runs=RUNS,
                      processes=report_processes("/data/local/tmp/rooter"))
    out = run / "report-test"
    runreport.build(run, out)
    page = (out / "run-report.html").read_text(encoding="utf-8")
    assert "<th>Parent chain</th><th>Started from</th><th>Age</th>" in page
    assert "500 &gt; 1" in page and "/data/local/tmp/rooter" in page
    assert "at least 0 s" in page  # 44.0 s after boot, the newest start: a lower bound
    assert process_view.BASIS_BOUND in page


def test_an_emulator_report_hides_a_started_from_path_that_looks_like_the_pc(tmp_path):
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), runs=RUNS,
                      processes=report_processes(PC_FOLDER + BS + "rooter.exe"))
    out = run / "report-test"
    runreport.build(run, out, emulator=True)
    page = (out / "run-report.html").read_text(encoding="utf-8")
    assert "rooter.exe" not in page and PC_FOLDER not in page
    assert "Started-from paths: 1 result hidden" in page


def test_the_bundle_holds_the_hidden_process_check_rows(tmp_path):
    run = make_bundle_run(tmp_path)
    checks = {"hidden_processes": {"status": "indicators", "summary": "1 indicator",
                                   "rows": [{"kind": "in the task list but not in the PID table", "indicator": True,
                                             "pid": 4242, "task": "0x1", "comm": "app", "detail": "", "timing": ""},
                                            {"kind": "process was exiting", "indicator": False, "pid": None,
                                             "task": "0x2", "comm": "", "detail": "", "timing": ""}]}}
    (run / "04-ram-map" / "kernel-checks.json").write_text(json.dumps(checks), encoding="utf-8")
    bundle.build(run, tmp_path / "out")
    db = sqlite3.connect(f"file:{tmp_path / 'out' / 'viewer.sqlite'}?mode=ro", uri=True)
    try:
        found = db.execute("SELECT pid, kind, indicator, comm FROM hidden_process_rows ORDER BY rowid").fetchall()
    finally:
        db.close()
    assert found == [(4242, "in the task list but not in the PID table", "yes", "app"),
                     (None, "process was exiting", "no", "")]
