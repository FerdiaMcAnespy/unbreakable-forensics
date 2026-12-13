"""allocation: how the kernel gave physical RAM to one app. Synthetic data only."""

from __future__ import annotations

import csv
import json

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.kernel import allocation, tasks
from unbreakableforensics.kernel import files as files_mod
from unbreakableforensics.kernel import pages as pages_mod
from unbreakableforensics.kernel import profile as profile_mod
from unbreakableforensics.kernel.tasks import Process, Region

PAGE = allocation.PAGE
IMAGE_SHA = "cd" * 32

# Virtual pages of the synthetic app and the physical frames they map: frames 3, 4, 5 (a run of three, 5 mapped
# twice), 9 (alone) and 20, 21 (a run of two). Frame 40 is mapped outside every region and is not counted.
MAPPINGS = [(0x10000, 3 * PAGE, 2 * PAGE), (0x12000, 5 * PAGE, PAGE), (0x13000, 9 * PAGE, PAGE),
            (0x20000, 20 * PAGE, PAGE), (0x21000, 21 * PAGE, PAGE), (0x22000, 5 * PAGE, PAGE),
            (0x90000, 40 * PAGE, PAGE)]
FRAMES = [3, 4, 5, 9, 20, 21]


def make_process(pid=4242, mm=1, comm="synth.app", argv0="com.example.synth"):
    process = Process(pid=pid, ppid=900, comm=comm, uid=10199, task=0, mm=mm, argv0=argv0)
    process.regions = [Region(0x10000, 0x14000, 0x5, "/system/lib64/libsynth.so"),
                       Region(0x20000, 0x23000, 0x3, "[anon:synthetic heap]")]
    return process


def make_pm(end=64):
    codes = bytearray([pages_mod.CODE["free_buddy"]]) * end
    for frame in FRAMES:
        codes[frame] = pages_mod.CODE["anon"]
    codes[2] = pages_mod.CODE["file"]
    codes[22] = pages_mod.CODE["slab"]
    return pages_mod.PageMap(0, end, codes, bytearray(end))


def make_info():
    return {"image_name": "synthetic.lime", "image_sha256": IMAGE_SHA,
            "image_after": lambda: {"sha256": IMAGE_SHA, "unchanged": True},
            "tool": "unbreakableforensics 0.0.0", "commit": "0000000", "options": {}}


def test_app_frames_come_from_the_regions_and_are_counted_once():
    assert allocation.app_frames(make_process(), sorted(MAPPINGS)) == FRAMES


def test_measure_counts_runs_and_frames_beside_their_own():
    result = allocation.measure(FRAMES)
    assert result["pages"] == 6
    assert result["runs"] == 3
    assert result["longest_run"] == 3
    assert result["run_lengths"] == {"1": 1, "2": 1, "3": 1}
    assert result["pages_beside_own"] == 5
    assert result["share_beside_own"] == round(5 / 6, 6)


def test_measure_of_scattered_frames_has_none_beside_their_own():
    result = allocation.measure([1, 3, 5, 7])
    assert result["runs"] == 4
    assert result["pages_beside_own"] == 0
    assert result["share_beside_own"] == 0


def test_measure_of_no_frames_has_no_share():
    assert allocation.measure([])["share_beside_own"] is None


def test_random_frames_stay_inside_the_ranges_and_are_distinct():
    bounds = [(0x1000, 0x5000), (0x100000, 0x108000)]
    allowed = set(range(1, 5)) | set(range(0x100, 0x108))
    frames = allocation.random_frames(10, bounds, 7)
    assert len(set(frames)) == 10
    assert set(frames) <= allowed


def test_random_frames_repeat_with_the_same_seed():
    bounds = [(0, 1 << 30)]
    assert allocation.random_frames(50, bounds, 11) == allocation.random_frames(50, bounds, 11)
    assert allocation.random_frames(50, bounds, 11) != allocation.random_frames(50, bounds, 12)


def test_random_frames_ignore_partial_frames_at_the_range_edges():
    assert allocation.random_frames(2, [(0x800, 0x3800)], 1) == [1, 2]


def test_random_frames_refuse_more_frames_than_the_ranges_hold():
    with pytest.raises(allocation.AllocationRefused, match="do not fit"):
        allocation.random_frames(5, [(0, 4 * PAGE)], 1)


def test_classes_count_own_frames_and_neighbours_that_are_not_own():
    found = allocation.classes(FRAMES, make_pm())
    assert found["own"] == {"anon": 6}
    # Neighbours not the app's own: 2 (file), 6, 8, 10, 19 (free) and 22 (slab).
    assert found["neighbour_frames"] == 6
    assert found["neighbours"] == {"free_buddy": 4, "file": 1, "slab": 1}


def test_the_document_records_the_seed_the_note_and_the_baseline():
    document = allocation.build(make_process(), sorted(MAPPINGS), [(0, 64 * PAGE)], make_pm(), 5, make_info())
    assert document["format"] == allocation.FORMAT
    every = document["groups"]["all"]
    assert every["random_baseline"]["seed"] == 5
    assert every["random_baseline"]["draws"] == 100
    assert every["random_baseline"]["pages"] == 6
    assert every["app"]["runs"] == 3
    assert "not an association" in document["note"]
    assert "not a significance test" in document["note"]
    assert document["image"]["sha256"] == IMAGE_SHA


def test_the_document_keys():
    document = allocation.build(make_process(), sorted(MAPPINGS), [(0, 64 * PAGE)], make_pm(), 5, make_info())
    assert list(document) == ["format", "image", "tool", "options", "kernel", "process", "process_list",
                              "process_list_warning", "ram_ranges", "groups", "page_classes", "note", "limits"]
    assert list(document["groups"]) == ["all", "private", "shared_file_cache"]
    assert list(document["groups"]["all"]["random_baseline"]) == ["pages", "seed", "draws", "percentiles",
                                                                   "statistics", "run_lengths_mean"]


def test_one_hundred_draws_give_the_same_percentiles_for_a_fixed_seed():
    bounds = [(0, 4096 * PAGE)]
    first = allocation.baseline(200, bounds, 2026, 100)
    second = allocation.baseline(200, bounds, 2026, 100)
    assert first == second
    assert first["draws"] == 100
    spread = first["statistics"]["share_beside_own"]
    assert spread["p5"] <= spread["mean"] <= spread["p95"]
    assert spread["p5"] < spread["p95"]
    assert allocation.baseline(200, bounds, 2027, 100) != first


def test_the_percentiles_are_those_of_the_draws():
    # Every draw of all 8 frames of an 8-frame range is one run of 8, so every figure is fixed.
    found = allocation.baseline(8, [(0, 8 * PAGE)], 1, 100)
    assert found["statistics"]["runs"] == {"mean": 1, "p5": 1, "p95": 1}
    assert found["statistics"]["share_beside_own"] == {"mean": 1, "p5": 1, "p95": 1}
    assert found["run_lengths_mean"] == {"8": 1}


def test_fewer_than_two_draws_are_refused():
    with pytest.raises(allocation.AllocationRefused, match="at least 2"):
        allocation.baseline(4, [(0, 64 * PAGE)], 1, 1)


def test_shared_file_cache_frames_are_counted_apart_from_private_frames():
    pm = make_pm()
    pm.codes[20] = pm.codes[21] = pages_mod.CODE["file"]
    document = allocation.build(make_process(), sorted(MAPPINGS), [(0, 64 * PAGE)], pm, 5, make_info(), draws=10)
    groups = document["groups"]
    assert groups["all"]["app"]["pages"] == 6
    assert groups["private"]["app"]["pages"] == 4
    assert groups["private"]["app"]["run_lengths"] == {"1": 1, "3": 1}
    assert groups["shared_file_cache"]["app"]["pages"] == 2
    assert groups["shared_file_cache"]["app"]["run_lengths"] == {"2": 1}
    assert groups["private"]["random_baseline"]["pages"] == 4
    assert groups["shared_file_cache"]["random_baseline"]["pages"] == 2


def test_an_app_with_no_file_cache_frames_has_an_empty_shared_group():
    document = allocation.build(make_process(), sorted(MAPPINGS), [(0, 64 * PAGE)], make_pm(), 5, make_info(), draws=10)
    shared = document["groups"]["shared_file_cache"]
    assert shared["app"]["pages"] == 0
    assert shared["random_baseline"] is None
    assert document["groups"]["private"]["app"]["pages"] == 6


def test_without_page_classes_only_all_frames_are_measured():
    document = allocation.build(make_process(), sorted(MAPPINGS), [(0, 64 * PAGE)], None, 5, make_info(), draws=10)
    assert list(document["groups"]) == ["all"]
    assert document["page_classes"] is None


def test_a_process_with_no_present_pages_is_refused():
    with pytest.raises(allocation.AllocationRefused, match="no present pages"):
        allocation.build(make_process(), [], [(0, 64 * PAGE)], make_pm(), 5, make_info())


def test_the_csv_holds_summary_run_lengths_classes_and_the_note(tmp_path):
    document = allocation.build(make_process(), sorted(MAPPINGS), [(0, 64 * PAGE)], make_pm(), 5, make_info())
    allocation.write(document, tmp_path / "out")
    with open(tmp_path / "out" / "allocation.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert list(rows[0]) == ["group", "section", "item", "app", "random_mean", "random_p5", "random_p95"]
    sections = {row["section"] for row in rows}
    assert sections == {"summary", "run_length", "own_class", "neighbours_class", "note"}
    assert {row["group"] for row in rows if row["section"] == "summary"} == {"all", "private", "shared_file_cache"}
    pages_row = next(row for row in rows if row["item"] == "pages" and row["group"] == "all")
    assert pages_row["app"] == "6" and pages_row["random_mean"] == "6"
    share_row = next(row for row in rows if row["item"] == "share_beside_own" and row["group"] == "all")
    assert float(share_row["random_p5"]) <= float(share_row["random_mean"]) <= float(share_row["random_p95"])
    document = json.loads((tmp_path / "out" / "allocation.json").read_text(encoding="utf-8"))
    assert document["groups"]["all"]["app"]["pages"] == 6


def test_pick_by_name_refuses_a_name_that_matches_two_processes():
    processes = [make_process(), make_process(pid=4243)]
    with pytest.raises(allocation.AllocationRefused, match="4242, 4243"):
        allocation.pick(processes, name="synth")


def test_pick_by_name_skips_kernel_threads():
    processes = [make_process(), make_process(pid=7, mm=0)]
    assert allocation.pick(processes, name="synth").pid == 4242


def test_pick_refuses_an_unknown_pid_and_a_kernel_thread():
    processes = [make_process(), make_process(pid=7, mm=0)]
    with pytest.raises(allocation.AllocationRefused, match="no process with PID 8"):
        allocation.pick(processes, pid=8)
    with pytest.raises(allocation.AllocationRefused, match="kernel thread"):
        allocation.pick(processes, pid=7)


class FlatMemory:
    def range_bounds(self):
        return [(0, 64 * PAGE)]

    def close(self):
        pass


COMPLETE_WALK = {"complete": True, "listed": 2, "reason": "", "from_pid_table": 0, "unreadable_pid_table_tasks": 0}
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
        return 0x1000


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


def fake_kernel(monkeypatch, walk=None):
    memory = FlatMemory()
    processes = [make_process(), make_process(pid=2, mm=0, comm="kthreadd", argv0="")]
    monkeypatch.setattr("unbreakableforensics.kernel.memory.PhysicalMemory", lambda image: memory)
    monkeypatch.setattr(profile_mod, "build", lambda mem, text, data: FakeProfile())
    monkeypatch.setattr("unbreakableforensics.kernel.rammap.supported", lambda profile: None)
    monkeypatch.setattr(pages_mod, "classify", lambda profile: (make_pm(), FakeCtx(memory)))
    monkeypatch.setattr(files_mod, "PathResolver", lambda ctx: None)
    monkeypatch.setattr(tasks, "TaskReader", lambda ctx: FakeReader(ctx, processes, walk))
    monkeypatch.setattr(tasks, "attribute", lambda *a, **k: None)


def test_command_writes_csv_json_and_a_case_log(tmp_path, monkeypatch, capsys):
    fake_kernel(monkeypatch)
    from unbreakableforensics import cli

    class Image:
        path = str(tmp_path / "image.lime")

    (tmp_path / "image.lime").write_bytes(b"synthetic")
    monkeypatch.setattr(cli, "_open", lambda args: Image())
    out = tmp_path / "result"
    assert main(["allocation", "--name", "example.synth", "--seed", "9", "--out", str(out), "--quiet",
                 str(tmp_path / "image.lime")]) == 0
    document = json.loads((out / "allocation.json").read_text(encoding="utf-8"))
    assert document["process"]["pid"] == 4242
    assert document["options"]["seed"] == 9
    assert document["kernel"] == {"kernel": "synthetic"}
    assert document["options"]["draws"] == 100
    assert document["page_classes"]["neighbour_frames"] == 6
    assert document["process_list"] == COMPLETE_WALK
    assert document["process_list_warning"] == ""
    assert (out / "allocation.csv").exists() and (out / "case_log.jsonl").exists()
    printed = capsys.readouterr().out
    assert "6 frames in 3 runs" in printed
    assert "100 draws, seed 9" in printed
    assert "not an association" in printed
    assert "not a significance test" in printed
    assert "not shown to be absent" not in printed
    assert "not shown to be absent" not in (out / "allocation.csv").read_text(encoding="utf-8")


def test_command_says_when_the_process_list_was_not_read_to_its_end(tmp_path, monkeypatch, capsys):
    fake_kernel(monkeypatch, CUT_WALK)
    from unbreakableforensics import cli

    class Image:
        path = str(tmp_path / "image.lime")

    (tmp_path / "image.lime").write_bytes(b"synthetic")
    monkeypatch.setattr(cli, "_open", lambda args: Image())
    out = tmp_path / "result"
    assert main(["allocation", "--pid", "4242", "--draws", "5", "--out", str(out), "--quiet",
                 str(tmp_path / "image.lime")]) == 0
    document = json.loads((out / "allocation.json").read_text(encoding="utf-8"))
    assert document["process_list"] == CUT_WALK
    assert "858 processes" in document["process_list_warning"]
    assert document["groups"]["all"]["random_baseline"]["draws"] == 5
    assert "not shown to be absent" in capsys.readouterr().out
    assert "not shown to be absent" in (out / "allocation.csv").read_text(encoding="utf-8")


def test_a_process_not_found_after_an_incomplete_walk_is_not_called_absent(tmp_path, monkeypatch, capsys):
    fake_kernel(monkeypatch, CUT_WALK)
    from unbreakableforensics import cli

    class Image:
        path = str(tmp_path / "image.lime")

    (tmp_path / "image.lime").write_bytes(b"synthetic")
    monkeypatch.setattr(cli, "_open", lambda args: Image())
    assert main(["allocation", "--name", "no.such.app", "--out", str(tmp_path / "result"), "--quiet",
                 str(tmp_path / "image.lime")]) == 2
    error = capsys.readouterr().err
    assert "no process with memory matches the name 'no.such.app'" in error
    assert "not shown to be absent" in error


def test_pick_says_nothing_about_the_walk_when_it_was_complete():
    with pytest.raises(allocation.AllocationRefused) as refusal:
        allocation.pick([make_process()], pid=8, walk=COMPLETE_WALK)
    assert "not shown to be absent" not in str(refusal.value)


def test_command_refuses_fewer_than_two_draws(tmp_path, capsys):
    image = tmp_path / "image.lime"
    image.write_bytes(b"x")
    out = tmp_path / "result"
    assert main(["allocation", "--pid", "1", "--draws", "1", "--out", str(out), str(image)]) == 2
    assert "at least 2" in capsys.readouterr().err
    assert not out.exists()


def test_command_refuses_an_existing_folder(tmp_path, capsys):
    image = tmp_path / "image.lime"
    image.write_bytes(b"x")
    out = tmp_path / "taken"
    out.mkdir()
    assert main(["allocation", "--pid", "1", "--out", str(out), str(image)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert list(out.iterdir()) == []


def test_command_refusal_is_logged_and_writes_no_results(tmp_path, monkeypatch, capsys):
    fake_kernel(monkeypatch)
    from unbreakableforensics import cli

    class Image:
        path = str(tmp_path / "image.lime")

    (tmp_path / "image.lime").write_bytes(b"synthetic")
    monkeypatch.setattr(cli, "_open", lambda args: Image())
    out = tmp_path / "result"
    assert main(["allocation", "--pid", "777", "--out", str(out), "--quiet", str(tmp_path / "image.lime")]) == 2
    assert "no process with PID 777" in capsys.readouterr().err
    assert not (out / "allocation.json").exists()
    assert "allocation-refused" in (out / "case_log.jsonl").read_text(encoding="utf-8")
