"""compare-runs: two run folders made by ram-map on synthetic images, compared (synthetic data)."""

from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil

from unbreakableforensics import cli, compare
from unbreakableforensics.caselog import verify
from unbreakableforensics.kernel import rammap
from unbreakableforensics.lime import write_lime

from test_process_indicators_outputs import stub_ram_map

BANNER = "Linux version 6.1.0-synthetic (builder@example) #1 SMP PREEMPT"
FILE_HEADER = ["pid", "process", "fd", "kind", "name", "category"]
# Words that would say what happened between the two readings, or why; none may appear in the outputs.
EVENT_WORDS = re.compile(r"\b(added|removed|appeared|disappeared|deleted|installed|uninstalled|loaded|unloaded|"
                         r"started|stopped|exited|killed|launched|tampered|compromised|attacked|infected|because|"
                         r"caused|due to|was hooked|new|gone|changed)\b", re.IGNORECASE)


def code_row(state):
    return {"pid": 10, "process": "app.one", "file": "/system/lib64/libc.so", "file_offset": "0x1000",
            "state": state, "ksm": False, "explanation": "", "reasons": ""}


def make_run(tmp_path, monkeypatch, name, processes, modules, hook_target, code, banner=BANNER, model=None,
             image_byte=1, experimental=None, hidden=None, pageperm_rows=None, parts=None):
    """A run folder written by ram-map on a synthetic image, with the planted analysis result."""
    stub_ram_map(monkeypatch, [(p, 10000 + n) for n, p in enumerate(processes)])
    result = rammap.analyse()
    result.update(tool="unbreakableforensics test", _pageperm_rows=pageperm_rows or [],
                  kernel={"banner": banner, **({"experimental": experimental} if experimental else {})},
                  modules=[{"name": m, "size": 4096, "symbols": 1} for m in modules], _code_rows=code,
                  kernel_checks={"format": "unbreakableforensics-kernel-checks/1",
                                 "hook_tables": {"status": "found an indicator", "indicators": [
                                     {"part": "lsm", "target": hook_target, "symbol": "", "where": "slot 0",
                                      "detail": "outside the kernel text"}], "weak_flags": [],
                                                 **({"parts": parts} if parts else {})},
                                 **({"hidden_processes": {"status": "unknown", "counts": hidden}} if hidden else {})})
    monkeypatch.setattr(rammap, "analyse", lambda *a, **k: result)
    monkeypatch.setattr(rammap, "open_file_rows",
                        lambda r: iter([FILE_HEADER, [10, "app.one", 3, "file", "/data/x", "file"]]))
    folder = tmp_path / name
    folder.mkdir()
    image = folder / "plain.lime"
    write_lime(image, [(0x100000, bytes([image_byte]) * 4096)])
    if model is not None:
        digest = hashlib.sha256(image.read_bytes()).hexdigest()
        (folder / "acquisition.json").write_text(json.dumps(
            {"image": {"sha256": digest}, "identity": {"properties": {"Model": model, "Brand": "Synthetic"}}}),
            encoding="utf-8")
    out = folder / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    return out


def two_runs(tmp_path, monkeypatch, **second):
    first = make_run(tmp_path, monkeypatch, "first", ["app.one", "app.two"], ["moda", "modb"], "0x1",
                     [code_row("differs from the file")], model="Synthetic A")
    planted = dict(processes=["app.one", "app.two"], modules=["moda", "modb"], hook_target="0x1",
                   code=[code_row("differs from the file")], model="Synthetic A", image_byte=2)
    planted.update(second)
    return first, make_run(tmp_path, monkeypatch, "second", **planted)


def read_differences(out):
    with open(out / "differences.csv", newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def test_two_runs_that_differ_in_planted_ways_list_each_difference(tmp_path, monkeypatch, capsys):
    first, second = two_runs(tmp_path, monkeypatch, processes=["app.one", "app.two", "app.three"],
                             modules=["moda"], hook_target="0x2", code=[code_row("matches the file")])
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 0
    rows = read_differences(out)
    found = {(r["table"], r["difference"], r["field"]) for r in rows}
    assert ("processes", compare.SECOND, "") in found
    assert any(r["table"] == "processes" and "name=app.three" in r["key"] for r in rows)
    assert ("modules", compare.FIRST, "") in found
    assert any(r["table"] == "modules" and r["key"] == "name=modb" for r in rows)
    hooks = [r for r in rows if r["table"] == "hook tables"]
    assert {r["difference"] for r in hooks} == {compare.FIRST, compare.SECOND}
    assert ("code pages", compare.DIFFERS, "state") in found
    page = next(r for r in rows if r["table"] == "code pages")
    assert (page["first"], page["second"]) == ("differs from the file", "matches the file")
    assert not [r for r in rows if r["table"] == "descriptors"]
    assert len(rows) == 5
    assert "5 differences between the two readings" in capsys.readouterr().out


def kprobes_part(kprobes):
    """The kprobes part of the hook tables as ram-map writes it, with ``kprobes`` registered probes (a note each)."""
    return {"kprobes": {"name": "kprobes", "status": "none found in what was read", "indicators": [], "weak_flags": [],
                        "counts": {"buckets": 64, "kprobes": len(kprobes), "indicators": 0},
                        "kprobes": kprobes}}


ARMED = {"address": "0xffffffc0080a2fc4", "symbol": "do_sys_openat2", "saved_opcode": "0xf800865e",
         "state": "armed, BRK #4 in place", "pre_handler": "0xffffffc008011094", "pre_handler_owner": "kernel text",
         "post_handler": "0x0000000000000000", "post_handler_owner": ""}


def test_a_registered_kprobe_in_one_reading_is_a_row(tmp_path, monkeypatch):
    # Pixel 6a ground truth: one armed kprobe after, none before, and compare-runs gave no row.
    first = make_run(tmp_path, monkeypatch, "first", ["app.one"], ["moda"], "0x1", [], model="Synthetic A",
                     parts=kprobes_part([]))
    second = make_run(tmp_path, monkeypatch, "second", ["app.one"], ["moda"], "0x1", [], model="Synthetic A",
                      image_byte=2, parts=kprobes_part([ARMED]))
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 0
    rows = read_differences(out)
    probes = [r for r in rows if r["table"] == "registered kprobes"]
    assert [r["difference"] for r in probes] == [compare.SECOND]
    assert "address=0xffffffc0080a2fc4" in probes[0]["key"] and "symbol=do_sys_openat2" in probes[0]["key"]
    parts = [r for r in rows if r["table"] == "hook table parts"]
    assert [(r["key"], r["difference"], r["field"]) for r in parts] == [("part=kprobes", compare.DIFFERS, "counts")]
    assert "kprobes=0" in parts[0]["first"] and "kprobes=1" in parts[0]["second"]
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    states = {t["table"]: t["state"] for t in document["tables"]}
    assert states["registered kprobes"] == states["hook table parts"] == "compared"


def test_a_kprobe_read_differently_is_a_row_for_its_state(tmp_path, monkeypatch):
    disarmed = dict(ARMED, state="disarmed")
    first = make_run(tmp_path, monkeypatch, "first", ["app.one"], ["moda"], "0x1", [], model="Synthetic A",
                     parts=kprobes_part([ARMED]))
    second = make_run(tmp_path, monkeypatch, "second", ["app.one"], ["moda"], "0x1", [], model="Synthetic A",
                      image_byte=2, parts=kprobes_part([disarmed]))
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 0
    rows = read_differences(out)
    assert [(r["table"], r["field"], r["first"], r["second"]) for r in rows] == [
        ("registered kprobes", "state", "armed, BRK #4 in place", "disarmed")]


def pageperm_row(result, start, section=""):
    return {"result": result, "virtual_start": start, "virtual_end": hex(int(start, 16) + 4096),
            "physical_address": "0x1000", "bytes": 4096, "mappings": 1, "level": 3, "writable": "yes",
            "executable": "yes", "section": section, "expected": "", "ram_map_class": "slab", "reason": ""}


def test_kernel_page_permissions_are_compared_by_virtual_range_and_section(tmp_path, monkeypatch):
    first = make_run(tmp_path, monkeypatch, "first", ["app.one"], ["moda"], "0x1", [], model="Synthetic A",
                     pageperm_rows=[pageperm_row("writable and executable", "0xffff888000001000"),
                                    pageperm_row("as expected", "0xffffffff81000000", ".text")])
    second = make_run(tmp_path, monkeypatch, "second", ["app.one"], ["moda"], "0x1", [], model="Synthetic A",
                      image_byte=2,
                      pageperm_rows=[pageperm_row("unknown", "0xffff888000001000"),
                                     pageperm_row("as expected", "0xffffffff81000000", ".text"),
                                     pageperm_row("as expected", "0xffffffff81000000", ".rodata")])
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 0
    rows = [r for r in read_differences(out) if r["table"] == "kernel page permissions"]
    assert [(r["difference"], r["field"], r["first"], r["second"]) for r in rows] == [
        (compare.DIFFERS, "result", "writable and executable", "unknown"), (compare.SECOND, "", "", "")]
    assert "section=.rodata" in rows[1]["key"] and "virtual_start=0xffffffff81000000" in rows[1]["key"]
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert {t["table"]: t["state"] for t in document["tables"]}["kernel page permissions"] == "compared"


def test_two_runs_that_do_not_differ_give_no_rows(tmp_path, monkeypatch):
    first, second = two_runs(tmp_path, monkeypatch)
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 0
    assert read_differences(out) == []
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert document["format"] == compare.FORMAT and document["differences"] == []
    assert {t["table"]: t["state"] for t in document["tables"]}["processes"] == "compared"
    assert {r["field"]: r["state"] for r in document["run_record"]}["phone Model"] == "same"
    assert document["first"]["checked_against"].startswith("the output hashes in the case log")


def test_the_outputs_have_sha256sums_and_a_case_log_entry(tmp_path, monkeypatch):
    first, second = two_runs(tmp_path, monkeypatch)
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 0
    for line in (out / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        digest, name = line.split("  ")
        assert hashlib.sha256((out / name).read_bytes()).hexdigest() == digest
    assert verify(out)[0]
    assert '"action": "compare-runs"' in (out / "case_log.jsonl").read_text(encoding="utf-8")


def test_different_kernel_builds_are_refused_and_the_field_is_named(tmp_path, monkeypatch, capsys):
    first, second = two_runs(tmp_path, monkeypatch, banner="Linux version 6.6.0-other #2")
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 2
    error = capsys.readouterr().err
    assert "kernel build (banner)" in error and "6.6.0-other" not in error
    assert not out.exists()


def test_different_phones_are_refused_unless_allowed(tmp_path, monkeypatch, capsys):
    first, second = two_runs(tmp_path, monkeypatch, model="Synthetic B")
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 2
    error = capsys.readouterr().err
    assert "phone Model" in error and "Synthetic B" not in error
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out), "--allow-different"]) == 0
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert document["allowed_different"] is True
    assert any("phone Model" in note for note in document["notes"])
    assert "Synthetic" not in (out / "compare.json").read_text(encoding="utf-8")


def test_no_phone_identity_leaves_the_phone_unknown(tmp_path, monkeypatch):
    first, second = two_runs(tmp_path, monkeypatch)
    for name in ("first", "second"):
        (tmp_path / name / "acquisition.json").unlink()
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 0
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert {r["field"]: r["state"] for r in document["run_record"]}["phone identity"] == "not recorded"
    assert any("not known" in note for note in document["notes"])


def test_the_outputs_never_say_what_happened_or_why(tmp_path, monkeypatch):
    first, second = two_runs(tmp_path, monkeypatch, processes=["app.one"], modules=["moda", "modb", "modc"],
                             hook_target="0x3", code=[], banner="Linux version 6.6.0-other #2")
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out), "--allow-different"]) == 0
    for name in ("compare.json", "differences.csv"):
        text = (out / name).read_text(encoding="utf-8").replace(compare.WORDING, "")
        assert not EVENT_WORDS.search(text), (name, EVENT_WORDS.search(text))
    assert len(read_differences(out)) >= 4


def test_a_changed_file_in_a_run_folder_refuses_the_comparison(tmp_path, monkeypatch, capsys):
    first, second = two_runs(tmp_path, monkeypatch)
    with open(first / "processes.csv", "a", encoding="utf-8") as handle:
        handle.write("99,extra,0\n")
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 2
    assert "processes.csv" in capsys.readouterr().err and not out.exists()


def test_a_folder_with_sha256sums_is_checked_against_it(tmp_path, monkeypatch, capsys):
    first, second = two_runs(tmp_path, monkeypatch)
    copy = tmp_path / "copy"
    shutil.copytree(first, copy)
    (copy / "case_log.jsonl").unlink()
    names = sorted(p.name for p in copy.iterdir())
    (copy / "SHA256SUMS").write_text("".join(
        f"{hashlib.sha256((copy / n).read_bytes()).hexdigest()}  {n}\n" for n in names), encoding="utf-8")
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(copy), str(second), "--out", str(out)]) == 0
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert document["first"]["checked_against"] == "SHA256SUMS"
    (copy / "processes.csv").write_text("pid\n", encoding="utf-8")
    assert cli.main(["compare-runs", str(copy), str(second), "--out", str(tmp_path / "cmp2")]) == 2
    assert "does not match SHA256SUMS" in capsys.readouterr().err


def test_a_run_folder_holding_one_ram_map_folder_is_found(tmp_path, monkeypatch):
    first, second = two_runs(tmp_path, monkeypatch)
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first.parent), str(second.parent), "--out", str(out)]) == 0
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert document["first"]["ram_map_folder"] == "map"


def test_a_formula_in_a_difference_is_guarded_in_the_csv(tmp_path, monkeypatch):
    first, second = two_runs(tmp_path, monkeypatch, processes=["app.one", "app.two", "=calc.example"])
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 0
    keys = [r["key"] for r in read_differences(out)]
    assert any("name='=calc.example" in k for k in keys)
    with open(out / "differences.csv", newline="", encoding="utf-8") as handle:
        assert not any(cell.startswith("=") for row in csv.reader(handle) for cell in row)


# --- a review: B3 (label and capture trust), B4 (PC-data guard) and B5 (channels) ---

BS = chr(92)
PC_NAME = "C:" + BS + "Us" + "ers" + BS + "ab"  # built from parts


def test_each_runs_warnings_and_capture_trust_reach_the_outputs(tmp_path, monkeypatch, capsys):
    label = "experimental: 32-bit ARM is tested on synthetic data only, not on a real capture"
    first, second = two_runs(tmp_path, monkeypatch, experimental=label,
                             hidden={"not_in_task_list": 3, "not_in_pid_table": 0, "in_skipped_runs": 0})
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out)]) == 0
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert document["first"]["read_first"] == [] and document["first"]["capture_trust"]["state"] == "not read"
    assert any(label in line for line in document["second"]["read_first"])
    trust = document["second"]["capture_trust"]
    assert trust["state"] == "disagree" and trust["disagreeing"] == ["task_list_and_pid_table"]
    assert "hidden_processes" in trust["marked_results"]
    rows = read_differences(out)
    assert any(r["table"] == "read this first" and label in r["key"] and r["difference"] == compare.SECOND
               for r in rows)
    assert any(r["table"] == "capture trust" and r["key"] == "check=task_list_and_pid_table"
               and (r["field"], r["first"], r["second"]) == ("state", "not read", "disagree") for r in rows)
    printed = capsys.readouterr().out
    assert f"second run: This kernel's results are {label}." in printed
    assert "second run: capture trust: disagree" in printed


def test_text_that_looks_like_pc_data_is_withheld_unless_both_runs_are_phones(tmp_path, monkeypatch, capsys):
    first, second = two_runs(tmp_path, monkeypatch, processes=["app.one", "app.two", PC_NAME], model=None)
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out), "--allow-different"]) == 0
    rows = [r for r in read_differences(out) if r["table"] == "processes"]
    assert [r["key"] for r in rows] == [compare.WITHHELD]
    for name in ("compare.json", "differences.csv"):
        text = (out / name).read_text(encoding="utf-8")
        assert PC_NAME not in text and json.dumps(PC_NAME)[1:-1] not in text, name
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert document["pc_data_guard"] == {"applied": True, "withheld_cells": 1}
    assert any("1 cell withheld" in note for note in document["notes"])
    assert PC_NAME not in capsys.readouterr().out
    phones = [make_run(tmp_path, monkeypatch, name, ["app.one", *extra], ["moda"], "0x1", [], model="Synthetic A",
                       image_byte=byte) for name, extra, byte in (("third", [], 3), ("fourth", [PC_NAME], 4))]
    out = tmp_path / "cmp-phones"
    assert cli.main(["compare-runs", str(phones[0]), str(phones[1]), "--out", str(out)]) == 0
    assert any(PC_NAME in r["key"] for r in read_differences(out))
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    assert document["pc_data_guard"] == {"applied": False, "withheld_cells": 0}


def channels_folder(tmp_path, name, run, pids):
    """A channels folder as the channels command writes it, for the image of ``run``, with one planted edge per
    PID pair."""
    from unbreakableforensics.kernel import ipc

    image_sha256 = json.loads((run / "ram-map.json").read_text(encoding="utf-8"))["image_sha256"]
    edges = [ipc._edge("same object", "pipe", None, 3, None, 4, "pipe", "struct inode", 0x1000 + a,
                       statement=f"process a (PID {a}), fd 3, has the same object open as process b (PID {b}), fd 4")
             for a, b in pids]
    for edge, (a, b) in zip(edges, pids):
        edge.update(holder_pid=a, other_pid=b)
    folder = tmp_path / name
    ipc.write({"format": ipc.FORMAT, "image": {"sha256": image_sha256}, "edges": edges, "widely_held": [],
               "parts": {}}, folder)
    return folder


def test_a_planted_channel_difference_is_listed_when_each_runs_channels_folder_is_given(tmp_path, monkeypatch, capsys):
    first, second = two_runs(tmp_path, monkeypatch)
    one = channels_folder(tmp_path, "channels-1", first, [(10, 11)])
    two = channels_folder(tmp_path, "channels-2", second, [(10, 11), (10, 77)])
    out = tmp_path / "cmp"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(out), "--first-channels", str(one),
                     "--second-channels", str(two)]) == 0
    rows = read_differences(out)
    assert [(r["table"], r["difference"]) for r in rows] == [("channels", compare.SECOND)]
    assert "other_pid=77" in rows[0]["key"]
    document = json.loads((out / "compare.json").read_text(encoding="utf-8"))
    table = next(t for t in document["tables"] if t["table"] == "channels")
    assert (table["state"], table["differences"]) == ("compared", 1)
    assert document["second"]["channels_folder"] == "channels-2"
    plain = tmp_path / "cmp-plain"
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(plain)]) == 0
    document = json.loads((plain / "compare.json").read_text(encoding="utf-8"))
    table = next(t for t in document["tables"] if t["table"] == "channels")
    assert table["state"].startswith("not compared") and "--first-channels" in table["state"]


def test_a_channels_folder_that_fails_its_sums_or_is_of_another_image_is_refused(tmp_path, monkeypatch, capsys):
    first, second = two_runs(tmp_path, monkeypatch)
    one = channels_folder(tmp_path, "channels-1", first, [(10, 11)])
    two = channels_folder(tmp_path, "channels-2", second, [(10, 11)])
    swapped = ["compare-runs", str(first), str(second), "--first-channels", str(two), "--second-channels", str(one)]
    assert cli.main(swapped + ["--out", str(tmp_path / "cmp1")]) == 2
    assert "is not of the image" in capsys.readouterr().err
    with open(two / "channels.csv", "a", encoding="utf-8") as handle:
        handle.write("note,,,,,,,,,,,,,,extra\n")
    assert cli.main(["compare-runs", str(first), str(second), "--out", str(tmp_path / "cmp2"), "--first-channels",
                     str(one), "--second-channels", str(two)]) == 2
    assert "channels.csv in channels-2 does not match SHA256SUMS" in capsys.readouterr().err
    assert not (tmp_path / "cmp1").exists() and not (tmp_path / "cmp2").exists()
