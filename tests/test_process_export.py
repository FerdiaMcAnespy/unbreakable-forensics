"""process-export: one process's present pages as plain files. Synthetic data only."""

from __future__ import annotations

import csv
import hashlib
import json

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.kernel import files as files_mod
from unbreakableforensics.kernel import pages as pages_mod
from unbreakableforensics.kernel import procexport, tasks
from unbreakableforensics.kernel import profile as profile_mod
from unbreakableforensics.kernel.tasks import Process, Region

PAGE = procexport.PAGE
IMAGE_SHA = "ab" * 32


class FlatMemory:
    def __init__(self, pages):
        self.buffer = bytearray(pages * PAGE)
        for number in range(pages):
            self.buffer[number * PAGE:(number + 1) * PAGE] = bytes([number + 1]) * PAGE

    def read(self, address, length):
        if address + length > len(self.buffer):
            raise ValueError("outside the image")
        return bytes(self.buffer[address:address + length])

    def close(self):
        pass


def make_info():
    return {"image_name": "synthetic.lime", "image_sha256": IMAGE_SHA,
            "image_after": lambda: {"sha256": IMAGE_SHA, "unchanged": True},
            "tool": "unbreakableforensics 0.0.0", "commit": "0000000",
            "options": {"pid": 4242, "max_bytes": procexport.DEFAULT_MAX_BYTES}}


def make_process(regions=None, mm=1, pid=4242):
    process = Process(pid=pid, ppid=900, comm="synth.app", uid=10199, task=0, mm=mm, argv0="com.example.synth")
    process.exe_path = "/system/bin/app_process64"
    process.regions = regions if regions is not None else [
        Region(0x10000, 0x16000, 0x5, "/system/lib64/libsynth.so"),
        Region(0x20000, 0x22000, 0x3, "[anon:synthetic heap]")]
    process.earlier_regions = [Region(0x30000, 0x31000, 0x1, "/data/freed.so", source="freed object")]
    return process


# Region one: pages 0x10000 and 0x11000 present, 0x12000 absent, 0x13000 and 0x14000 present, 0x15000 absent.
# Region two: 0x20000 present, 0x21000 absent.
MAPPINGS = [(0x10000, 3 * PAGE, PAGE), (0x11000, 4 * PAGE, PAGE), (0x13000, 7 * PAGE, PAGE),
            (0x14000, 8 * PAGE, PAGE), (0x20000, 1 * PAGE, PAGE)]


def export(tmp_path, memory=None, process=None, mappings=None, max_bytes=procexport.DEFAULT_MAX_BYTES, name="out"):
    out = tmp_path / name
    document = procexport.write_export(memory or FlatMemory(16), process or make_process(),
                                       sorted(mappings or MAPPINGS), out, make_info(), max_bytes)
    return out, document


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pages_rows(out):
    with open(out / "pages.csv", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def listing(folder):
    return sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*"))


def test_runs_split_at_gaps(tmp_path):
    out, document = export(tmp_path)
    names = sorted(p.name for p in (out / "runs").iterdir())
    assert names == ["0x0000000000010000-0x0000000000012000.bin",
                     "0x0000000000013000-0x0000000000015000.bin",
                     "0x0000000000020000-0x0000000000021000.bin"]
    first = (out / "runs" / names[0]).read_bytes()
    assert len(first) == 2 * PAGE
    assert first == bytes([4]) * PAGE + bytes([5]) * PAGE
    assert (out / "runs" / names[1]).read_bytes() == bytes([8]) * PAGE + bytes([9]) * PAGE
    assert document["totals"]["run_files"] == 3


def test_adjacent_pages_in_two_regions_do_not_share_a_file(tmp_path):
    regions = [Region(0x10000, 0x11000, 0x5, "/system/lib64/a.so"), Region(0x11000, 0x12000, 0x3, "[anon]")]
    out, document = export(tmp_path, process=make_process(regions), mappings=MAPPINGS[:2])
    assert document["totals"]["run_files"] == 2


def test_not_present_pages_are_listed_and_not_filled(tmp_path):
    out, document = export(tmp_path)
    rows = pages_rows(out)
    missing = [(r["virtual_address"], r["pages"]) for r in rows if r["present"] == "no"]
    assert missing == [("0x0000000000012000", "1"), ("0x0000000000015000", "1"), ("0x0000000000021000", "1")]
    assert all(r["physical_address"] == "" and r["run_file"] == "" for r in rows if r["present"] == "no")
    written = sum((out / item["file"]).stat().st_size for item in document["runs"])
    assert written == 5 * PAGE
    assert document["totals"]["pages_not_written"] == 3
    assert not any((out / item["file"]).read_bytes() == bytes(PAGE) for item in document["runs"])


def test_a_stretch_of_missing_pages_is_one_row_with_a_count(tmp_path):
    regions = [Region(0x10000, 0x10000 + 1000 * PAGE, 0x3, "[anon:reserved]")]
    out, _document = export(tmp_path, process=make_process(regions), mappings=[(0x10000, PAGE, PAGE)])
    rows = pages_rows(out)
    assert [(r["present"], r["pages"]) for r in rows] == [("yes", "1"), ("no", "999")]


def test_present_pages_name_their_physical_page_and_run_file(tmp_path):
    out, _document = export(tmp_path)
    rows = {r["virtual_address"]: r for r in pages_rows(out)}
    row = rows["0x0000000000013000"]
    assert row["present"] == "yes" and row["physical_address"] == f"0x{7 * PAGE:016x}"
    assert row["run_file"] == "runs/0x0000000000013000-0x0000000000015000.bin"


def test_a_page_the_image_does_not_hold_is_not_written_and_ends_the_run(tmp_path):
    out, document = export(tmp_path, memory=FlatMemory(5))
    rows = {r["virtual_address"]: r for r in pages_rows(out)}
    assert rows["0x0000000000013000"]["present"] == "no"
    assert rows["0x0000000000013000"]["reason"] == procexport.REASON_NOT_IN_IMAGE
    assert document["totals"]["pages_written"] == 3


def test_hashes_match_the_files(tmp_path):
    out, document = export(tmp_path)
    for item in document["runs"]:
        assert item["sha256"] == sha((out / item["file"]).read_bytes())
        assert item["length"] == (out / item["file"]).stat().st_size
    sums = {}
    for line in (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, _, name = line.partition("  ")
        sums[name] = digest
    on_disk = [n for n in listing(out) if (out / n).is_file() and n != "SHA256SUMS"]
    assert sorted(sums) == on_disk
    for name, digest in sums.items():
        assert digest == sha((out / name).read_bytes())


def test_the_export_holds_only_the_planned_files(tmp_path):
    out, _document = export(tmp_path)
    assert listing(out) == sorted(["SHA256SUMS", "pages.csv", "process.json", "runs",
                                   "runs/0x0000000000010000-0x0000000000012000.bin",
                                   "runs/0x0000000000013000-0x0000000000015000.bin",
                                   "runs/0x0000000000020000-0x0000000000021000.bin"])
    assert not (tmp_path / "out.partial").exists()


def test_process_json_fields(tmp_path):
    out, _document = export(tmp_path)
    document = json.loads((out / "process.json").read_text(encoding="utf-8"))
    assert document["format"] == "unbreakableforensics-process-export/1"
    assert document["image"] == {"name": "synthetic.lime", "sha256": IMAGE_SHA,
                                 "after": {"sha256": IMAGE_SHA, "unchanged": True}}
    assert document["tool"] == {"id": "unbreakableforensics 0.0.0", "commit": "0000000"}
    assert document["options"]["pid"] == 4242
    process = document["process"]
    assert (process["pid"], process["name"], process["comm"], process["uid"]) == (4242, "com.example.synth", "synth.app", 10199)
    assert process["exe_path"] == "/system/bin/app_process64"
    first, second = document["regions"]
    assert (first["start"], first["end"], first["permissions"]) == ("0x0000000000010000", "0x0000000000016000", "r-xp")
    assert first["backing_file"] == "/system/lib64/libsynth.so"
    assert (first["pages"], first["pages_written"], first["pages_not_written"], first["run_files"]) == (6, 4, 2, 2)
    assert (second["permissions"], second["backing_file"]) == ("rw-p", "")
    assert document["freed_regions_not_exported"][0]["name"] == "/data/freed.so"
    assert document["totals"]["bytes_written"] == 5 * PAGE
    assert any("zram" in sentence for sentence in document["limits"])


def test_refusal_when_the_output_folder_exists_writes_nothing(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(procexport.ExportRefused, match="already exists"):
        procexport.write_export(FlatMemory(16), make_process(), sorted(MAPPINGS), out, make_info())
    assert listing(tmp_path) == ["out"]
    assert listing(out) == []


def test_refusal_when_the_present_pages_exceed_the_limit_writes_nothing(tmp_path):
    with pytest.raises(procexport.ExportRefused, match="above the limit"):
        export(tmp_path, max_bytes=4 * PAGE)
    assert listing(tmp_path) == []


def test_raising_the_limit_allows_the_export(tmp_path):
    out, document = export(tmp_path, max_bytes=5 * PAGE)
    assert document["totals"]["pages_written"] == 5 and out.is_dir()


def test_refusal_for_a_kernel_thread_writes_nothing(tmp_path):
    with pytest.raises(procexport.ExportRefused, match="kernel thread"):
        export(tmp_path, process=make_process(mm=0))
    assert listing(tmp_path) == []


def test_refusal_when_the_limit_is_below_one_page_writes_nothing(tmp_path):
    with pytest.raises(procexport.ExportRefused, match="at least one page"):
        export(tmp_path, max_bytes=0)
    assert listing(tmp_path) == []


def test_a_failed_write_removes_the_half_written_folder(tmp_path):
    class Broken(FlatMemory):
        def read(self, address, length):
            if address == 4 * PAGE:
                raise KeyboardInterrupt
            return super().read(address, length)

    with pytest.raises(KeyboardInterrupt):
        export(tmp_path, memory=Broken(16))
    assert listing(tmp_path) == []


COMPLETE_WALK = {"complete": True, "listed": 3, "reason": "", "from_pid_table": 0, "unreadable_pid_table_tasks": 0}
CUT_WALK = {"complete": False, "listed": 858, "reason": "a next pointer in the task list could not be read",
            "from_pid_table": 3, "unreadable_pid_table_tasks": 1}


class FakeReader:
    def __init__(self, ctx, processes, walk=None):
        self.processes_list = processes
        self.walk = dict(walk or COMPLETE_WALK)

    def index_nodes(self, pm):
        pass

    def index_vmas(self, pm):
        pass

    def processes(self):
        return self.processes_list

    def pid_table_processes(self, walked, profile):
        return []

    def pgd_pa(self, process):
        return None if process.pid == 5000 else 0x1000


class FakeArch:
    def user_mappings(self, memory, pgd):
        return list(MAPPINGS)


class FakeCtx:
    def __init__(self, memory):
        self.memory = memory
        self.arch = FakeArch()


class FakeProfile:
    def describe(self):
        return {"kernel": "synthetic"}


class FakeImage:
    path = "synthetic.lime"


def fake_kernel(monkeypatch, tmp_path, walk=None):
    memory = FlatMemory(16)
    processes = [make_process(), make_process(mm=0, pid=2), make_process(pid=5000)]
    monkeypatch.setattr("unbreakableforensics.kernel.memory.PhysicalMemory", lambda image: memory)
    monkeypatch.setattr(profile_mod, "build", lambda mem, text, data: FakeProfile())
    monkeypatch.setattr("unbreakableforensics.kernel.rammap.supported", lambda profile: None)
    monkeypatch.setattr(pages_mod, "classify", lambda profile: (None, FakeCtx(memory)))
    monkeypatch.setattr(files_mod, "PathResolver", lambda ctx: None)
    monkeypatch.setattr(tasks, "TaskReader", lambda ctx: FakeReader(ctx, processes, walk))
    monkeypatch.setattr(tasks, "attribute", lambda *a, **k: None)


def test_refusal_when_the_pid_is_not_found_writes_nothing(tmp_path, monkeypatch):
    fake_kernel(monkeypatch, tmp_path)
    with pytest.raises(procexport.ExportRefused, match="no process with PID 777") as refusal:
        procexport.export_from_image(FakeImage(), 777, tmp_path / "out", make_info())
    assert "not shown to be absent" not in str(refusal.value)
    assert listing(tmp_path) == []


def test_refusal_after_an_incomplete_walk_says_the_process_is_not_shown_absent(tmp_path, monkeypatch):
    fake_kernel(monkeypatch, tmp_path, CUT_WALK)
    with pytest.raises(procexport.ExportRefused, match="no process with PID 777") as refusal:
        procexport.export_from_image(FakeImage(), 777, tmp_path / "out", make_info())
    assert "858 processes" in str(refusal.value)
    assert "not shown to be absent" in str(refusal.value)
    assert listing(tmp_path) == []


def test_refusal_when_the_page_table_cannot_be_read_writes_nothing(tmp_path, monkeypatch):
    fake_kernel(monkeypatch, tmp_path)
    with pytest.raises(procexport.ExportRefused, match="page table"):
        procexport.export_from_image(FakeImage(), 5000, tmp_path / "out", make_info())
    assert listing(tmp_path) == []


def test_refusal_for_a_kernel_thread_pid_writes_nothing(tmp_path, monkeypatch):
    fake_kernel(monkeypatch, tmp_path)
    with pytest.raises(procexport.ExportRefused, match="kernel thread"):
        procexport.export_from_image(FakeImage(), 2, tmp_path / "out", make_info())
    assert listing(tmp_path) == []


def test_export_from_image_finds_the_process_by_pid(tmp_path, monkeypatch):
    fake_kernel(monkeypatch, tmp_path)
    document = procexport.export_from_image(FakeImage(), 4242, tmp_path / "out", make_info())
    assert document["kernel"] == {"kernel": "synthetic"}
    assert document["process_list"] == COMPLETE_WALK
    assert document["totals"]["run_files"] == 3


def test_command_refuses_an_existing_folder_and_writes_nothing(tmp_path, capsys):
    image = tmp_path / "image.lime"
    image.write_bytes(b"x")
    out = tmp_path / "taken"
    out.mkdir()
    assert main(["process-export", "--pid", "1", "--out", str(out), str(image)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert listing(out) == []


def test_command_writes_the_export_and_a_case_log(tmp_path, monkeypatch, capsys):
    fake_kernel(monkeypatch, tmp_path)
    from unbreakableforensics import cli

    class Image:
        path = str(tmp_path / "image.lime")

    (tmp_path / "image.lime").write_bytes(b"synthetic")
    monkeypatch.setattr(cli, "_open", lambda args: Image())
    out = tmp_path / "result"
    assert main(["process-export", "--pid", "4242", "--out", str(out), "--quiet", str(tmp_path / "image.lime")]) == 0
    document = json.loads((out / "process.json").read_text(encoding="utf-8"))
    assert document["image"]["sha256"] == sha(b"synthetic")
    assert document["image"]["after"]["unchanged"] is True
    # no acquisition record beside the image: the kind is unknown, and says why
    assert document["capture_kind"]["kind"] == "unknown" and document["capture_kind"]["basis"]
    assert (out / "case_log.jsonl").exists()
    assert "case_log.jsonl" not in (out / "SHA256SUMS").read_text(encoding="utf-8")
    assert document["process_list"] == COMPLETE_WALK
    printed = capsys.readouterr().out
    assert "3 run files" in printed
    assert "not shown to be absent" not in printed


def test_command_says_when_the_process_list_was_not_read_to_its_end(tmp_path, monkeypatch, capsys):
    fake_kernel(monkeypatch, tmp_path, CUT_WALK)
    from unbreakableforensics import cli

    class Image:
        path = str(tmp_path / "image.lime")

    (tmp_path / "image.lime").write_bytes(b"synthetic")
    monkeypatch.setattr(cli, "_open", lambda args: Image())
    out = tmp_path / "result"
    assert main(["process-export", "--pid", "4242", "--out", str(out), "--quiet", str(tmp_path / "image.lime")]) == 0
    document = json.loads((out / "process.json").read_text(encoding="utf-8"))
    assert document["process_list"] == CUT_WALK
    assert "not shown to be absent" in capsys.readouterr().out


def test_command_refuses_an_unknown_pid_and_writes_nothing(tmp_path, monkeypatch, capsys):
    fake_kernel(monkeypatch, tmp_path)
    from unbreakableforensics import cli

    class Image:
        path = str(tmp_path / "image.lime")

    (tmp_path / "image.lime").write_bytes(b"synthetic")
    monkeypatch.setattr(cli, "_open", lambda args: Image())
    out = tmp_path / "result"
    assert main(["process-export", "--pid", "777", "--out", str(out), "--quiet", str(tmp_path / "image.lime")]) == 2
    assert "no process with PID 777" in capsys.readouterr().err
    assert not out.exists()


def test_a_failed_write_closes_the_open_run_file_so_windows_can_remove_it(tmp_path, monkeypatch):
    opened = []
    real_run = procexport._Run

    class Tracking(real_run):
        def __init__(self, path, start):
            super().__init__(path, start)
            opened.append(self)

    monkeypatch.setattr(procexport, "_Run", Tracking)

    class Broken(FlatMemory):
        def read(self, address, length):
            if address == 4 * PAGE:
                raise KeyboardInterrupt
            return super().read(address, length)

    with pytest.raises(KeyboardInterrupt):
        export(tmp_path, memory=Broken(16))
    assert opened
    assert all(run.handle.closed for run in opened)


def test_a_refused_folder_rename_is_retried_until_it_succeeds(tmp_path, monkeypatch):
    calls = []
    real_replace = procexport.os.replace

    def flaky(source, target):
        calls.append(source)
        if len(calls) < 3:
            raise PermissionError("held by another program")
        return real_replace(source, target)

    monkeypatch.setattr(procexport.os, "replace", flaky)
    monkeypatch.setattr(procexport.time, "sleep", lambda seconds: None)
    source = tmp_path / "a.partial"
    source.mkdir()
    procexport._rename_folder(source, tmp_path / "a")
    assert len(calls) == 3
    assert (tmp_path / "a").is_dir() and not source.exists()


def test_a_folder_rename_refused_every_time_raises_the_error(tmp_path, monkeypatch):
    def refused(source, target):
        raise PermissionError("held by another program")

    monkeypatch.setattr(procexport.os, "replace", refused)
    monkeypatch.setattr(procexport.time, "sleep", lambda seconds: None)
    with pytest.raises(PermissionError):
        procexport._rename_folder(tmp_path / "a.partial", tmp_path / "a", tries=3)
