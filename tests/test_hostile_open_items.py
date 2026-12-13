"""The open items O1 to O9 of the hostile-input review of 11 December 2026.

Each test holds hand-built input that ran for a long time, asked for a lot of memory, read outside its folder or
gave a traceback before its fix (docs/reviews/2026-12-11-hostile-input-pass.md). Nothing here opens a capture."""
from __future__ import annotations

import hashlib
import io
import json
import struct
import tarfile
import time
import types

import pytest

from test_hostile_files import _profile, put, summed
from test_hostile_kernel import PO, _Ctx
from unbreakableforensics import compare, jsonfile
from unbreakableforensics.gui import results
from unbreakableforensics.kernel import footprint, modules, pidtable, tasks
from unbreakableforensics.phone import process
from unbreakableforensics.reverse import triage

TASK = 64
TASK_OFFSETS = {"pid": 0, "tgid": 4, "tasks": 8, "thread_group": 24, "comm": 32, "exit_state": 48, "mode": "ring"}


# ---- O1: products of caps over shared lists -----------------------------------------------------------------------

def _shared_thread_list(leaders: int, chain: int) -> _Ctx:
    """init_task, then ``leaders`` group leaders in the task list, each of whose thread list leads into one chain of
    ``chain`` tasks that never returns to any leader."""
    ctx = _Ctx((1 + leaders + chain) * TASK)
    for index in range(1 + leaders + chain):
        ctx.put32(PO + index * TASK, index, index)
    task = [PO + index * TASK for index in range(1 + leaders + chain)]
    ctx.put(task[0] + 24, task[0] + 24)  # init_task's own thread list is just itself
    for index in range(1 + leaders):
        ctx.put(task[index] + 8, task[(index + 1) % (1 + leaders)] + 8)
    first = 1 + leaders
    for index in range(1, 1 + leaders):
        ctx.put(task[index] + 24, task[first] + 24)
    for index in range(first, first + chain):
        ctx.put(task[index] + 24, task[first + (index - first + 1) % chain] + 24)
    return ctx


def test_pid_table_task_list_whose_leaders_share_one_thread_list_walks_it_once():
    ctx = _shared_thread_list(500, 4000)
    began = time.perf_counter()
    found, end, broken = pidtable.read_task_list(ctx, PO, TASK_OFFSETS)
    assert time.perf_counter() - began < 2  # 500 walks of 4,000 before, about 2 million reads
    assert end == "back at init_task" and len(found) == 1 + 500 + 4000
    shared = [group for group in broken if group["reason"] == pidtable.SHARED_THREAD_LIST]
    assert len(broken) == 500 and len(shared) == 499


def test_task_reader_whose_leaders_share_one_thread_list_walks_it_once_and_counts_the_rest():
    ctx = _shared_thread_list(500, 4000)
    reader = tasks.TaskReader.__new__(tasks.TaskReader)
    reader.ctx, reader.o, reader.walk = ctx, TASK_OFFSETS, {"complete": True}
    began = time.perf_counter()
    counts = [len(reader.thread_tasks(PO + index * TASK)) for index in range(1, 501)]
    assert time.perf_counter() - began < 2
    assert counts[0] == 4001 and counts[1:] == [1] * 499
    assert reader.walk["thread_lists_shared"] == 499
    assert "Thread groups whose thread list was not walked to its end: 499" in tasks.walk_sentence(reader.walk)


class _ModuleCtx(_Ctx):
    def cstring(self, va, limit=256):
        data = self.read_kva(va, 1)
        return None if data is None else bytes(self.buffer[va - PO:va - PO + limit]).split(b"\0")[0].decode()


MODULE_OFFSETS = {("module", "list"): 0, ("module", "name"): 16, ("module", "core_layout.base"): 72,
                  ("module", "core_layout.size"): 80, ("module", "kallsyms"): 88, ("mod_kallsyms", "symtab"): 0,
                  ("mod_kallsyms", "num_symtab"): 8, ("mod_kallsyms", "strtab"): 16}


def _modules(count: int, symbols: int, shared: bool) -> _ModuleCtx:
    """``count`` modules after the ``modules`` head; each names a symbol table of ``symbols`` entries, one table
    for all when ``shared``."""
    tables = 1 if shared else count
    size = 0x1000 + count * 96 + tables * (32 + symbols * 24) + 16
    ctx = _ModuleCtx(size, MODULE_OFFSETS)
    ctx.symbols["modules"] = head = PO + 0x100
    strtab = PO + size - 16
    ctx.buffer[size - 16:size - 13] = b"\0f\0"
    first_table = PO + 0x1000 + count * 96
    for table in range(tables):
        at = first_table + table * (32 + symbols * 24)
        ctx.put(at, at + 32, symbols, strtab)
        for index in range(symbols):
            struct.pack_into("<IBBHQQ", ctx.buffer, at + 32 + index * 24 - PO, 1, 0, 0, 0, 0x1000 + index, 4)
    previous = head
    for index in range(count):
        module = PO + 0x1000 + index * 96
        ctx.put(previous, module)
        ctx.buffer[module + 16 - PO:module + 20 - PO] = b"m%03d" % index if index < 1000 else b"many"
        ctx.put(module + 88, first_table + (0 if shared else index * (32 + symbols * 24)))
        previous = module
    ctx.put(previous, head)
    ctx.p.has_field = lambda s, f: (s, f) in MODULE_OFFSETS
    return ctx


def test_modules_that_all_name_one_symbol_table_read_it_once_and_say_so():
    ctx = _modules(200, 20000, shared=True)
    began = time.perf_counter()
    found = modules.list_modules(ctx)
    assert time.perf_counter() - began < 5  # 200 reads of the same 20,000 symbols before
    assert len(found) == 200 and len(found[0].symbols) == 20000
    assert all(not module.symbols and "not read again" in module.symbols_not_read for module in found[1:])


def test_modules_past_the_symbol_budget_for_all_modules_are_not_read_and_say_so(monkeypatch):
    monkeypatch.setattr(modules, "MAX_SYMBOLS_IN_ALL", 15)
    found = modules.list_modules(_modules(2, 10, shared=False))
    assert len(found[0].symbols) == 10 and not found[0].symbols_not_read
    assert found[1].symbols == [] and "would pass the limit of 15" in found[1].symbols_not_read


def test_open_file_tables_that_all_name_one_fd_array_read_it_once_and_count_the_rest():
    slots = 65536
    ctx = _Ctx(0x1000 + 50 * 32 + slots * 8)
    array = PO + 0x1000 + 50 * 32
    ctx.put(array, *([PO + 0x10] * slots))  # every slot names a file whose inode pointer is 0
    o = {"fdt": 0, "max_fds": 8, "fd": 16, "f_inode": 0}
    for index in range(50):
        files = PO + 0x1000 + index * 32
        ctx.put(files, files)  # files_struct.fdt points at itself; the fdtable's fd array is the shared one
        ctx.put32(files + 8, slots)
        ctx.put(files + 16, array)
    reader = tasks.TaskReader.__new__(tasks.TaskReader)
    reader.ctx, reader.o, reader.walk = ctx, o, {"complete": True}
    paths = types.SimpleNamespace(file_path=lambda file: "/x")
    began = time.perf_counter()
    found = [reader.open_files(PO + 0x1000 + index * 32, paths) for index in range(50)]
    assert time.perf_counter() - began < 5  # fifty reads of 65,536 slots before
    assert len(found[0]) == slots and found[1:] == [[]] * 49
    assert reader.walk["fd_tables_shared"] == 49


# ---- O2: block mappings inside the image --------------------------------------------------------------------------

def test_block_mappings_inside_the_image_past_the_frame_budget_are_counted_in_one_step(monkeypatch):
    monkeypatch.setattr(tasks, "MAX_BLOCK_FRAMES", 1 << 14)
    mappings = [(k << 21, 0, 1 << 21) for k in range(1000)]  # 1,000 entries naming the same 2 MiB of frames
    ctx = types.SimpleNamespace(memory=None, arch=types.SimpleNamespace(user_mappings=lambda mem, root: mappings))
    reader = types.SimpleNamespace(exe_path=lambda p, paths: "", arguments=lambda p: [], pgd_pa=lambda p: 0x1000)
    pm = types.SimpleNamespace(shift=12, first_pfn=0, end_pfn=1 << 20, name=lambda pfn: "kind")
    process_ = tasks.Process(pid=7, ppid=1, comm="app", uid=0, task=0x100, mm=0x200)
    owners = tasks.attribute(ctx, [process_], pm, None, reader, with_regions=False, with_files=False)
    assert process_.mapped_pages == 1000 * 512 and len(owners) == 512
    assert process_.region_pages[tasks.BLOCK_OVER_BUDGET] == (1000 - 32) * 512
    assert owners[0].mappings == 32  # one owner record per frame, from the 32 blocks stepped


# ---- O3: leaves kept by the PID table's xarray walk ---------------------------------------------------------------

def test_pid_table_walk_keeps_at_most_the_leaf_limit_and_says_so(monkeypatch):
    monkeypatch.setattr(pidtable, "MAX_LEAVES", 100)
    ctx = _Ctx(3 * 0x400, {("xa_node", "shift"): 0, ("xa_node", "slots"): 8})
    root, left, right = PO, PO + 0x400, PO + 0x800
    ctx.buffer[0] = 6
    ctx.put(root + 8, left + 2, right + 2)
    ctx.put(left + 8, *([PO + 0x10000] * 64))
    ctx.put(right + 8, *([PO + 0x20000] * 64))
    leaves, notes = pidtable.xa_walk(ctx, root + 2)
    assert len(leaves) == 100 and notes["hit_limit"] and notes["leaf_limit"]


# ---- O4: repeated DEX magic in a process export -------------------------------------------------------------------

def test_triage_of_a_run_of_repeated_dex_magic_tries_a_bounded_number_of_places_and_says_where_it_stopped(tmp_path):
    blob = b"dex\n035\0" * (1 << 17)  # 1 MiB: 131,072 places that start like a DEX header
    export = summed(tmp_path / "e", {"process.json": json.dumps({"format": triage.EXPORT_FORMAT, "runs": [
        {"file": "runs/0x1000.bin", "start": "0x1000"}], "regions": []}), "runs/0x1000.bin": blob})
    document = triage.triage(export)
    stopped = [row for row in document["not_analysed"] if "dex_place_cap" in row["reason"]]
    assert len(stopped) == 1 and stopped[0]["what"].startswith("from 0x")


# ---- O5: bytes taken out of a phone archive -----------------------------------------------------------------------

def _tar(path, members, compression=""):
    with tarfile.open(path, "w" + (":" + compression if compression else ""), format=tarfile.GNU_FORMAT) as archive:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


def test_phone_file_above_the_limit_for_one_file_is_not_taken_and_says_so(tmp_path, monkeypatch):
    monkeypatch.setattr(process, "MAX_FILE_BYTES", 1000)
    path = _tar(tmp_path / "phone.tar.gz", [("data/misc/one.bin", bytes(5000))], "gz")
    summary = process.process(path, tmp_path / "out", _profile(), report=False)
    assert summary["files_taken"] == 0 and not (tmp_path / "out" / "files" / "data" / "misc" / "one.bin").exists()
    assert any("5,000 bytes would pass the limit of 1,000 bytes for one file" in p for p in summary["problems"])


def test_phone_files_past_the_limit_for_all_files_are_not_taken_and_say_so(tmp_path, monkeypatch):
    monkeypatch.setattr(process, "MAX_TAKEN_BYTES", 6000)
    path = _tar(tmp_path / "phone.tar", [("data/data/com.x/a", bytes(4000)), ("data/data/com.x/b", bytes(4000))])
    summary = process.process(path, tmp_path / "out", _profile(), report=False)
    assert summary["files_taken"] == 1
    assert any("4,000 already taken" in problem for problem in summary["problems"])


def test_phone_archive_with_a_long_name_header_above_the_limit_is_refused_before_it_is_read(tmp_path, monkeypatch):
    monkeypatch.setattr(process, "MAX_NAME_HEADER", 1024)
    path = _tar(tmp_path / "phone.tar", [("data/" + "a" * 5000, b"x")])
    with pytest.raises(process.ProcessError, match="above the limit of 1,024 bytes"):
        process.index_source(path)
    later = _tar(tmp_path / "later.tar", [("data/misc/one.bin", b"x"), ("data/" + "a" * 5000, b"x")])
    with pytest.raises(process.ProcessError, match="cannot be listed to its end.*above the limit"):
        process.index_source(later)


def test_phone_archive_with_a_long_name_below_the_limit_is_still_read(tmp_path):
    name = "data/misc/" + "a" * 2000
    index, archive = process.index_source(_tar(tmp_path / "phone.tar", [(name, b"x")]))
    archive.close()
    assert list(index) == ["/" + name]


# ---- O6: the tool's own JSON read back from a folder --------------------------------------------------------------

def test_json_nested_too_deeply_is_a_named_refusal_that_every_reader_of_a_bad_file_catches():
    with pytest.raises(jsonfile.JsonRefused, match="nested too deeply") as refused:
        jsonfile.loads("[" * 200000)
    assert isinstance(refused.value, ValueError)
    assert jsonfile.load(io.StringIO('{"a": 1}')) == {"a": 1}


def test_window_results_reader_of_a_deeply_nested_json_reads_it_as_missing(tmp_path):
    assert results._json(put(tmp_path / "x.json", "[" * 200000)) is None  # once a RecursionError


def test_footprint_from_a_ram_map_with_rows_of_the_wrong_type_counts_them_as_not_read():
    found = footprint.from_ram_map({"processes": [5, {"comm": "lemon", "resident_pages": "x"},
                                                  {"comm": "adbd", "resident_pages": 3, "only_this_process": 2}],
                                    "file_cache": [None, {"path": footprint.ACQUIRER_FILE, "pages": [1]}]})
    assert found["rows_not_read"] == 4  # once an AttributeError on the first row
    assert found["acquirer_process"].startswith("not measured: the counts of every process named lemon")
    assert found["adbd_process"] == {"processes": 1, "resident_pages": 3, "only_this_process_pages": 2}
    assert found["acquirer_file_cache_pages"].startswith("not measured")
    with pytest.raises(ValueError, match="not a JSON object"):
        footprint.from_ram_map([])


# ---- O7: compare-runs keeps its reads inside the folders ----------------------------------------------------------

def test_compare_identity_does_not_follow_an_image_path_the_case_log_names_outside_the_case(tmp_path):
    outside = tmp_path / "elsewhere"
    put(outside / "acquisition.json", json.dumps({"image": {"sha256": "ab"}, "identity": {"model": "x"}}))
    run = tmp_path / "a" / "b" / "c" / "run"
    put(run / "case_log.jsonl", json.dumps({"action": "ram-map-start", "image": str(outside / "x.lime")}) + "\n")
    assert compare._identity(run, "ab") is None  # once the identity from the folder the log named
    inside = tmp_path / "a" / "b" / "c" / "capture"
    put(inside / "acquisition.json", json.dumps({"image": {"sha256": "ab"}, "identity": {"model": "y"}}))
    put(run / "case_log.jsonl", json.dumps({"action": "ram-map-start", "image": str(inside / "x.lime")}) + "\n")
    assert compare._identity(run, "ab") == {"model": "y"}


def test_compare_refuses_a_hash_list_naming_a_rooted_path_without_a_drive(tmp_path):
    secret = put(tmp_path / "secret.txt", b"outside the folder")
    rooted = "\\" + str(secret.resolve())[len(secret.resolve().anchor):]  # on Windows: no drive, but rooted
    folder = put(tmp_path / "run" / "ram-map.json", "{}").parent
    put(folder / "SHA256SUMS", f"{hashlib.sha256(b'{}').hexdigest()}  ram-map.json\n"
                               f"{hashlib.sha256(secret.read_bytes()).hexdigest()}  {rooted}\n")
    with pytest.raises(compare.CompareRefused, match="is not in the folder"):  # once read on Windows
        compare.checked_files(folder)
    for name in ("/etc/x", "C:x", "C:\\x", "..\\x", "a/../../x"):
        assert not compare._inside_name(name)
    assert compare._inside_name("sub/ram-map.json")
