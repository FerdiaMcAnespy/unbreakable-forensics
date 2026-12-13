"""Who holds a channel to whom (unbreakableforensics/kernel/ipc.py).

Every structure here is planted by the test in a flat synthetic buffer: file descriptor tables, inodes, UNIX
sockets and Binder's binder_proc, binder_ref and binder_node records, read through a fake BTF profile. The open
files are read with the real TaskReader.open_files. These tests check the reading and the wording; they are not a
substitute for a run on a capture.
"""

from __future__ import annotations

import csv
import json
import re
import struct
import types

from test_kernel import OFFSETS, FakeContext, kva

from unbreakableforensics.cli import main
from unbreakableforensics.kernel import ipc, tasks

IPC_OFFSETS = {
    ("file", "private_data"): 48,
    ("socket", "sk"): 24, ("sock", "__sk_common.skc_family"): 16, ("unix_sock", "peer"): 0x80,
    ("binder_proc", "refs_by_desc"): 0x10, ("binder_proc", "pid"): 0x40,
    ("binder_ref", "data.desc"): 4, ("binder_ref", "rb_node_desc"): 0x10, ("binder_ref", "node"): 0x40,
    ("binder_node", "debug_id"): 0, ("binder_node", "proc"): 0x30,
    ("rb_root", "rb_node"): 0, ("rb_node", "rb_right"): 8, ("rb_node", "rb_left"): 16,
}
REGULAR, FIFO, SOCKET, CHARACTER = 0o100644, 0o010600, 0o140777, 0o020666
FORBIDDEN = re.compile(r"talk|communicat|messag|\bsent\b|exchang", re.I)


class World:
    """A synthetic kernel: processes with planted descriptor tables and the objects they point to."""

    def __init__(self, drop=()):
        offsets = dict(OFFSETS)
        offsets.update(IPC_OFFSETS)
        for key in drop:
            offsets.pop(key)
        self.ctx = FakeContext(offsets=offsets)
        self.reader = tasks.TaskReader(self.ctx)
        self.free = 0x10000
        self.names = {}
        self.file_systems = {}  # inode -> the s_id of its super block; pipefs unless planted
        self.paths = types.SimpleNamespace(f_path=0x60, path_dentry=0, name=lambda dentry: "?",
                                           file_path=lambda file: self.names.get(file),
                                           fs_name=lambda inode: self.file_systems.get(inode, "pipefs"))

    def alloc(self, size=0x100):
        address = kva(self.free)
        self.free += size
        return address

    def inode(self, mode):
        address = self.alloc()
        self.ctx.put_bytes(address, struct.pack("<H", mode))
        return address

    def file(self, inode, name="", private=0):
        address = self.alloc()
        self.ctx.put(address + 32, inode)
        self.ctx.put(address + 48, private)
        self.names[address] = name
        return address

    def process(self, pid, comm, files):
        """``files`` maps fd to a struct file address; the table is read back with TaskReader.open_files."""
        count = max(files) + 1
        array = self.alloc(8 * count)
        for fd, file in files.items():
            self.ctx.put(array + 8 * fd, file)
        fdt = self.alloc()
        self.ctx.put_bytes(fdt, struct.pack("<I", count))
        self.ctx.put(fdt + 8, array)
        files_struct = self.alloc()
        self.ctx.put(files_struct + 32, fdt)
        process = tasks.Process(pid, 1, comm, 10000, self.alloc(), 1, files_struct=files_struct)
        process.open_files = self.reader.open_files(files_struct, self.paths)
        return process

    def unix_socket(self):
        """A struct socket and its struct sock (AF_UNIX); returns (socket, sock)."""
        sock = self.alloc()
        self.ctx.put_bytes(sock + 16, struct.pack("<H", ipc.AF_UNIX))
        socket = self.alloc()
        self.ctx.put(socket + 24, sock)
        return socket, sock

    def binder_proc(self, pid):
        proc = self.alloc()
        self.ctx.put_bytes(proc + 0x40, struct.pack("<i", pid))
        return proc

    def binder_node(self, owner, debug_id):
        node = self.alloc()
        self.ctx.put_bytes(node, struct.pack("<i", debug_id))
        self.ctx.put(node + 0x30, owner)
        return node

    def binder_refs(self, proc, nodes):
        """Plant one binder_ref per node in ``proc``'s refs_by_desc tree: the first is the root, the next its
        left child, the third its right child."""
        refs = []
        for desc, node in enumerate(nodes, start=1):
            ref = self.alloc()
            self.ctx.put_bytes(ref + 4, struct.pack("<I", desc))
            self.ctx.put(ref + 0x40, node)
            refs.append(ref)
        rb = [ref + 0x10 for ref in refs]
        self.ctx.put(proc + 0x10, rb[0])
        if len(rb) > 1:
            self.ctx.put(rb[0] + 16, rb[1])
        if len(rb) > 2:
            self.ctx.put(rb[0] + 8, rb[2])
        return refs


def planted(drop=()):
    """Four processes: 100 and 200 share a pipe and a file, 200 and 300 a memfd, 100 and 300 hold a UNIX socket
    pair, 100 and 200 hold Binder references to each other's nodes (and 100 to one of 300's and one with no
    recorded owner), and 400 shares nothing."""
    w = World(drop)
    pipe = w.inode(FIFO)
    shared_file = w.file(w.inode(REGULAR), "/data/local/tmp/shared.txt")
    memfd = w.inode(REGULAR)
    binder_inode = w.inode(CHARACTER)
    socket_a, sock_a = w.unix_socket()
    socket_b, sock_b = w.unix_socket()
    w.ctx.put(sock_a + 0x80, sock_b)
    w.ctx.put(sock_b + 0x80, sock_a)
    proc_100, proc_200, proc_300 = w.binder_proc(100), w.binder_proc(200), w.binder_proc(300)
    node_100, node_200 = w.binder_node(proc_100, 11), w.binder_node(proc_200, 22)
    node_300, node_gone = w.binder_node(proc_300, 33), w.binder_node(0, 44)
    w.refs_100 = w.binder_refs(proc_100, [node_200, node_gone, node_300])
    w.refs_200 = w.binder_refs(proc_200, [node_100])
    p100 = w.process(100, "writer", {3: w.file(pipe, "pipe"), 4: shared_file,
                                     5: w.file(w.inode(SOCKET), "", socket_a),
                                     6: w.file(binder_inode, "/dev/binderfs/binder", proc_100)})
    p200 = w.process(200, "reader", {3: w.file(pipe, "pipe"), 4: shared_file,
                                     7: w.file(memfd, "/memfd:jit-cache"),
                                     8: w.file(binder_inode, "/dev/binderfs/binder", proc_200)})
    p300 = w.process(300, "helper", {2: w.file(memfd, "/memfd:jit-cache"),
                                     5: w.file(w.inode(SOCKET), "", socket_b)})
    p400 = w.process(400, "loner", {0: w.file(w.inode(REGULAR), "/data/local/tmp/own.txt"),
                                    1: w.file(w.inode(FIFO), "pipe")})
    w.ids = {"pipe": pipe, "shared_file": shared_file, "memfd": memfd, "sock_a": sock_a, "sock_b": sock_b,
             "node_200": node_200, "node_gone": node_gone, "node_300": node_300, "node_100": node_100}
    return w, [p100, p200, p300, p400]


def document(drop=()):
    w, processes = planted(drop)
    return w, ipc.build(w.ctx, processes, {"tool": "test"})


def edges_of(doc, kind):
    return [edge for edge in doc["edges"] if edge["kind"] == kind]


def test_the_open_file_reader_records_each_file_and_inode_address():
    w, processes = planted()
    first = processes[0].open_files[0]
    assert first.fd == 3 and first.kind == "pipe"
    assert first.inode == w.ids["pipe"] and first.file != 0


def test_a_named_pipe_on_a_file_system_is_recorded_by_its_path():
    # Pixel 6a ground truth: a named pipe was written only as "pipe", so a file:path indicator could
    # not match it. A FIFO whose inode is on a real file system (not pipefs) has a path; an anonymous pipe has none.
    w = World()
    fifo, anonymous, unknown = w.inode(FIFO), w.inode(FIFO), w.inode(FIFO)
    w.file_systems[fifo] = "dm-46"
    w.file_systems[unknown] = None
    process = w.process(100, "writer", {3: w.file(fifo, "/data/local/tmp/UFG1/uf-fifo"), 4: w.file(anonymous, "x"),
                                        5: w.file(unknown, "/data/local/tmp/other")})
    assert [(item.fd, item.kind, item.name) for item in process.open_files] == [
        (3, "pipe", "/data/local/tmp/UFG1/uf-fifo"), (4, "pipe", "pipe"), (5, "pipe", "pipe")]


def test_a_pipe_a_file_and_a_memfd_held_by_two_processes_are_edges_with_the_inode_address():
    w, doc = document()
    found = {(e["category"], e["holder_pid"], e["other_pid"]): e for e in edges_of(doc, "same object")}
    assert set(found) == {("pipe", 100, 200), ("file", 100, 200), ("shared memory", 200, 300)}
    assert found[("pipe", 100, 200)]["record_address"] == f"{w.ids['pipe']:#x}"
    assert found[("pipe", 100, 200)]["detail"] == "two struct file records, one inode"
    assert found[("file", 100, 200)]["other_record_address"] == f"{w.ids['shared_file']:#x}"
    assert found[("shared memory", 200, 300)]["holder_fd"] == 7 and found[("shared memory", 200, 300)]["other_fd"] == 2
    assert doc["parts"]["shared_objects"] == {"state": "read", "edges": 3, "widely_held": 0}


def test_a_binder_device_held_by_two_processes_is_not_a_same_object_edge():
    _, doc = document()
    assert not [e for e in edges_of(doc, "same object") if e["category"] == "Binder"]


def test_a_unix_socket_pair_is_one_edge_with_both_socket_addresses():
    w, doc = document()
    pairs = edges_of(doc, "socket pair")
    assert len(pairs) == 1
    edge = pairs[0]
    assert {edge["holder_pid"], edge["other_pid"]} == {100, 300}
    assert {edge["record_address"], edge["other_record_address"]} == {f"{w.ids['sock_a']:#x}", f"{w.ids['sock_b']:#x}"}
    assert doc["parts"]["socket_pairs"]["unix_sockets"] == 2


def test_binder_references_name_the_owning_process_or_leave_it_unknown():
    w, doc = document()
    refs = {edge["record_address"]: edge for edge in edges_of(doc, "binder reference")}
    assert len(refs) == 4
    to_200 = refs[f"{w.refs_100[0]:#x}"]
    assert (to_200["holder_pid"], to_200["other_pid"], to_200["other_process"]) == (100, 200, "reader")
    assert to_200["other_record_address"] == f"{w.ids['node_200']:#x}"
    assert to_200["detail"] == "descriptor 1, node debug id 22"
    gone = refs[f"{w.refs_100[1]:#x}"]
    assert gone["other_pid"] is None and gone["other_process"] == "unknown"
    assert "an owner the node does not record (unknown)" in gone["statement"]
    to_300 = refs[f"{w.refs_100[2]:#x}"]
    assert (to_300["other_pid"], to_300["other_process"]) == (300, "helper")
    back = refs[f"{w.refs_200[0]:#x}"]
    assert (back["holder_pid"], back["other_pid"]) == (200, 100)
    assert doc["parts"]["binder"]["state"] == "read"
    assert doc["parts"]["binder"]["binder_procs"] == 2 and doc["parts"]["binder"]["references_read"] == 4


def test_a_missing_binder_field_is_refused_by_name_and_the_rest_is_still_read():
    _, doc = document(drop=[("binder_ref", "node")])
    assert doc["parts"]["binder"]["state"] == "not read: binder field binder_ref.node missing"
    assert edges_of(doc, "binder reference") == []
    assert len(edges_of(doc, "same object")) == 3 and len(edges_of(doc, "socket pair")) == 1


def test_a_kernel_without_binder_types_is_refused_by_the_first_missing_field():
    drop = [key for key in IPC_OFFSETS if key[0] == "binder_proc"]
    _, doc = document(drop=drop)
    assert doc["parts"]["binder"]["state"] == "not read: binder field binder_proc.refs_by_desc missing"


def test_a_missing_socket_field_is_refused_by_name():
    _, doc = document(drop=[("unix_sock", "peer")])
    assert doc["parts"]["socket_pairs"]["state"] == "not read: socket field unix_sock.peer missing"
    assert edges_of(doc, "socket pair") == []


def test_the_process_that_shares_nothing_is_in_no_edge():
    _, doc = document()
    pids = {edge[key] for edge in doc["edges"] for key in ("holder_pid", "other_pid")}
    assert 400 not in pids
    assert doc["processes_with_open_files"] == 4 and doc["processes_without_edges"] == 1


def test_an_object_held_by_more_processes_than_the_limit_is_listed_once_without_pairs():
    w = World()
    font = w.inode(REGULAR)
    processes = [w.process(500 + i, f"app{i}", {3: w.file(font, "/system/fonts/Roboto.ttf")})
                 for i in range(ipc.MAX_PAIR_HOLDERS + 1)]
    doc = ipc.build(w.ctx, processes, {})
    assert edges_of(doc, "same object") == []
    assert len(doc["widely_held"]) == 1
    assert doc["widely_held"][0]["processes"] == ipc.MAX_PAIR_HOLDERS + 1
    assert doc["widely_held"][0]["record_address"] == f"{font:#x}"


def test_every_edge_holds_or_has_the_same_object_open_and_nothing_says_the_processes_talked(tmp_path):
    _, doc = document()
    for edge in doc["edges"]:
        assert "holds a reference to" in edge["statement"] or "has the same object open as" in edge["statement"]
        assert edge["record_address"].startswith("0x")
    ipc.write(doc, tmp_path)
    for name in ("channels.csv", "channels.json"):
        text = (tmp_path / name).read_text(encoding="utf-8")
        assert not FORBIDDEN.search(text), name
    assert "not that anything passed through it" in (tmp_path / "channels.csv").read_text(encoding="utf-8")


def test_the_outputs_are_a_csv_a_json_and_their_sha256_sums(tmp_path):
    _, doc = document(drop=[("binder_ref", "node")])
    assert ipc.write(doc, tmp_path) == ["channels.csv", "channels.json", "SHA256SUMS"]
    with open(tmp_path / "channels.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert list(rows[0]) == ipc.CSV_FIELDS
    kinds = [row["kind"] for row in rows]
    assert kinds.count("same object") == 3 and kinds.count("socket pair") == 1
    assert "not read" in kinds and kinds[-1] == "note"
    loaded = json.loads((tmp_path / "channels.json").read_text(encoding="utf-8"))
    assert loaded["format"] == ipc.FORMAT
    import hashlib

    sums = dict(line.split("  ")[::-1] for line in (tmp_path / "SHA256SUMS").read_text(encoding="ascii").splitlines())
    assert sums["channels.json"] == hashlib.sha256((tmp_path / "channels.json").read_bytes()).hexdigest()


def test_a_file_name_that_could_identify_someone_is_withheld_unless_asked():
    w = World()
    inode = w.inode(REGULAR)
    processes = [w.process(pid, "app", {3: w.file(inode, "/data/local/tmp/note123456.txt")}) for pid in (1, 2)]
    hidden = ipc.build(w.ctx, processes, {})
    shown = ipc.build(w.ctx, processes, {}, show_paths=True)
    assert hidden["edges"][0]["object"] == "/data/local/tmp/[name withheld]"
    assert shown["edges"][0]["object"] == "/data/local/tmp/note123456.txt"


def test_the_command_writes_the_outputs_and_a_case_log(tmp_path, monkeypatch, capsys):
    from unbreakableforensics import cli

    w, processes = planted()

    class Image:
        path = str(tmp_path / "image.lime")

    (tmp_path / "image.lime").write_bytes(b"synthetic")
    monkeypatch.setattr(cli, "_open", lambda args: Image())
    monkeypatch.setattr(ipc, "from_image", lambda image, info, show_paths, progress, text, data:
                        ipc.build(w.ctx, processes, dict(info, kernel={"kernel": "synthetic"}), show_paths))
    out = tmp_path / "result"
    assert main(["channels", "--out", str(out), "--quiet", str(tmp_path / "image.lime")]) == 0
    loaded = json.loads((out / "channels.json").read_text(encoding="utf-8"))
    assert loaded["image"]["unchanged"] is True and loaded["kernel"] == {"kernel": "synthetic"}
    assert {"channels.csv", "channels.json", "SHA256SUMS", "case_log.jsonl"} <= {p.name for p in out.iterdir()}
    printed = capsys.readouterr().out
    assert "binder: read, 4 edges" in printed
    assert not FORBIDDEN.search(printed)


def test_the_command_refuses_a_folder_that_already_holds_files(tmp_path, capsys):
    out = tmp_path / "result"
    out.mkdir()
    (out / "kept.txt").write_text("earlier run", encoding="utf-8")
    assert main(["channels", "--out", str(out), str(tmp_path / "image.lime")]) != 0
    assert (out / "kept.txt").read_text(encoding="utf-8") == "earlier run"


# --- the experimental label, capture trust and the PC-data guard ---

BS = chr(92)
PC_NAME = "C:" + BS + "Us" + "ers" + BS + "ab"  # built from parts; a comm holds 15 characters
PC_FILE = "/sdcard/Download/" + "adb" + "." + "exe"


def test_an_experimental_kernel_is_labelled_in_the_json_and_in_a_csv_warning_row(tmp_path):
    from unbreakableforensics.kernel import arch

    w, processes = planted()
    doc = ipc.build(w.ctx, processes, {"kernel": {"experimental": arch.EXPERIMENTAL_ARM32}})
    assert [line for line in doc["warnings"] if arch.EXPERIMENTAL_ARM32 in line]
    ipc.write(doc, tmp_path)
    with open(tmp_path / "channels.csv", newline="", encoding="utf-8") as handle:
        warnings = [row["statement"] for row in csv.DictReader(handle) if row["kind"] == "warning"]
    assert any(arch.EXPERIMENTAL_ARM32 in line for line in warnings)
    _, plain = document()
    assert plain["warnings"] == []


def test_a_capture_trust_disagreement_marks_the_channels_and_an_agreement_does_not(tmp_path):
    from unbreakableforensics.kernel import trust

    def table(count):
        counts = {"not_in_task_list": count, "not_in_pid_table": 0, "in_skipped_runs": 0}
        return trust.build({"kernel_checks": {"hidden_processes": {"counts": counts}}}, "emulator", "planted")

    w, processes = planted()
    marked = ipc.build(w.ctx, processes, {}, capture_trust=table(2))
    assert marked["capture_trust"]["marks"]["channels"] == ["task_list_and_pid_table"]
    assert any(trust.MARK in line and "task list and pid table" in line for line in marked["warnings"])
    ipc.write(marked, tmp_path)
    with open(tmp_path / "channels.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert any(row["kind"] == "warning" and trust.MARK in row["statement"] for row in rows)
    assert any(row["kind"] == "note" and "free pages mapped: not read" in row["statement"] for row in rows)
    agreed = ipc.build(w.ctx, processes, {}, capture_trust=table(0))
    assert agreed["warnings"] == [] and "task list and pid table: agree" in agreed["capture_trust_note"]
    _, unassessed = document()
    assert unassessed["capture_trust"] is None and "not assessed" in unassessed["capture_trust_note"]


def pc_world():
    w = World()
    inode = w.inode(REGULAR)
    return w, [w.process(1, PC_NAME, {3: w.file(inode, PC_FILE)}), w.process(2, "app", {4: w.file(inode, PC_FILE)})]


def test_names_that_look_like_pc_data_are_withheld_unless_the_capture_is_a_phone(tmp_path):
    w, processes = pc_world()
    for kind in ("unknown", "emulator"):
        doc = ipc.build(w.ctx, processes, {"capture_kind": {"kind": kind, "basis": "planted"}}, show_paths=True)
        edge = doc["edges"][0]
        assert edge["holder_process"] == ipc.WITHHELD and edge["object"] == ipc.WITHHELD
        assert edge["other_process"] == "app" and "has the same object open as" in edge["statement"]
        assert doc["pc_data_guard"] == {"applied": True, "withheld": 2}
        out = tmp_path / kind
        ipc.write(doc, out)
        for name in ("channels.csv", "channels.json"):
            text = (out / name).read_text(encoding="utf-8")
            assert PC_NAME not in text and json.dumps(PC_NAME)[1:-1] not in text and PC_FILE not in text, name
        assert "2 names withheld" in (out / "channels.csv").read_text(encoding="utf-8")
    phone = ipc.build(w.ctx, processes, {"capture_kind": {"kind": "phone", "basis": "planted"}}, show_paths=True)
    assert phone["edges"][0]["holder_process"] == PC_NAME and phone["edges"][0]["object"] == PC_FILE
    assert phone["pc_data_guard"] == {"applied": False, "withheld": 0}


def test_a_widely_held_object_that_looks_like_pc_data_is_withheld():
    w = World()
    inode = w.inode(REGULAR)
    processes = [w.process(500 + i, f"app{i}", {3: w.file(inode, PC_FILE)}) for i in range(ipc.MAX_PAIR_HOLDERS + 1)]
    doc = ipc.build(w.ctx, processes, {}, show_paths=True)
    assert doc["widely_held"][0]["object"] == ipc.WITHHELD and PC_FILE not in doc["widely_held"][0]["statement"]


def test_the_command_gives_the_capture_kind_and_prints_the_warnings(tmp_path, monkeypatch, capsys):
    from unbreakableforensics import cli
    from unbreakableforensics.kernel import arch

    w, processes = pc_world()

    class Image:
        path = str(tmp_path / "image.lime")

    (tmp_path / "image.lime").write_bytes(b"synthetic")
    monkeypatch.setattr(cli, "_open", lambda args: Image())
    monkeypatch.setattr(ipc, "from_image", lambda image, info, show_paths, progress, text, data:
                        ipc.build(w.ctx, processes, dict(info, kernel={"experimental": arch.EXPERIMENTAL_16K}),
                                  show_paths))
    out = tmp_path / "result"
    assert main(["channels", "--out", str(out), "--quiet", "--show-paths", str(tmp_path / "image.lime")]) == 0
    loaded = json.loads((out / "channels.json").read_text(encoding="utf-8"))
    assert loaded["capture_kind"]["kind"] == "unknown" and loaded["pc_data_guard"]["withheld"] == 2
    printed = capsys.readouterr().out
    assert arch.EXPERIMENTAL_16K in printed and "2 names withheld" in printed and PC_NAME not in printed
