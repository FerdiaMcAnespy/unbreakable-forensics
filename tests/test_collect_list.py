"""Files to collect after a RAM capture (collect_list.py, milestone 2.1)."""
import csv
import json

from unbreakableforensics import cli, collect_list


def write(path, fields, rows):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def ram_map(tmp_path, kernel_hit=False):
    folder = tmp_path / "ram-map"
    folder.mkdir()
    (folder / "ram-map.json").write_text("{}", encoding="utf-8")
    write(folder / "processes.csv", ["pid", "name", "uid", "exe_path", "parent_chain"], [
        {"pid": "1", "name": "init", "uid": "0", "exe_path": "/system/bin/init", "parent_chain": "1"},
        {"pid": "600", "name": "main", "uid": "0", "exe_path": "/system/bin/app_process64", "parent_chain": "600 > 1"},
        {"pid": "700", "name": "com.example.app", "uid": "10123", "exe_path": "/system/bin/app_process64",
         "parent_chain": "700 > 600 > 1"},
        {"pid": "800", "name": "quiet", "uid": "10124", "exe_path": "/system/bin/app_process64", "parent_chain": "800 > 600 > 1"}])
    write(folder / "open-files.csv", ["pid", "process", "fd", "kind", "name"], [
        {"pid": "700", "process": "com.example.app", "fd": "3", "kind": "file", "name": "/data/data/com.example.app/db"},
        {"pid": "700", "process": "com.example.app", "fd": "4", "kind": "file", "name": "/memfd:jit (deleted)"},
        {"pid": "700", "process": "com.example.app", "fd": "5", "kind": "socket", "name": "socket:[1]"},
        {"pid": "800", "process": "quiet", "fd": "3", "kind": "file", "name": "/data/data/quiet/x"}])
    write(folder / "regions.csv", ["pid", "name"], [
        {"pid": "700", "name": "/data/app/~~abc==/com.example.app-xyz==/base.apk"}])
    write(folder / "unbacked-exec.csv", ["pid", "known_normal"], [
        {"pid": "700", "known_normal": ""}, {"pid": "800", "known_normal": "ART JIT code cache"}])
    checks = {"kernel_text": {"status": "found an indicator" if kernel_hit else "none found in what was read"}}
    (folder / "kernel-checks.json").write_text(json.dumps(checks), encoding="utf-8")
    return folder


def test_only_flagged_processes_are_listed_with_their_files_folders_and_parents(tmp_path):
    rows, notes = collect_list.build(ram_map(tmp_path))
    assert {row["pid"] for row in rows} == {"700"}  # 800's only region is labelled known normal
    kinds = {(row["kind"], row["path"]) for row in rows}
    assert ("program", "/system/bin/app_process64") in kinds
    assert ("open file", "/data/data/com.example.app/db") in kinds
    assert ("deleted or memory-only open file (not pullable by path)", "/memfd:jit (deleted)") in kinds
    assert ("app install folder", "/data/app/~~abc==/com.example.app-xyz==") in kinds
    assert ("app data folder", "/data/data/com.example.app") in kinds
    assert ("parent program (PID 1)", "/system/bin/init") in kinds
    assert not any(row["path"].startswith("socket:") for row in rows)
    assert collect_list.NOTE in notes


def test_a_kernel_level_finding_adds_the_boot_partitions_and_root_tool_folder(tmp_path):
    rows, _ = collect_list.build(ram_map(tmp_path, kernel_hit=True))
    paths = {row["path"] for row in rows if row["pid"] == ""}
    assert "/dev/block/by-name/boot_a" in paths and "/data/adb" in paths


def test_a_storage_copy_marks_each_path_present_or_not(tmp_path):
    files = tmp_path / "files.csv"
    write(files, ["path", "sha256"], [{"path": "/data/data/com.example.app/db", "sha256": "ab" * 32}])
    rows, notes = collect_list.build(ram_map(tmp_path), files)
    by_path = {row["path"]: row for row in rows}
    assert by_path["/data/data/com.example.app/db"]["on_storage"] == "present"
    assert by_path["/data/data/com.example.app/db"]["sha256"] == "ab" * 32
    assert by_path["/system/bin/app_process64"]["on_storage"] == "not present in the storage copy"
    assert by_path["/memfd:jit (deleted)"]["on_storage"] == "not applicable"


def test_the_command_writes_both_files_and_refuses_a_used_folder(tmp_path, capsys):
    folder = ram_map(tmp_path)
    assert cli.main(["collect-list", str(folder), "--out", str(tmp_path / "out")]) == cli.EXIT_OK
    assert (tmp_path / "out" / "collect-list.csv").is_file() and (tmp_path / "out" / "collect-list.md").is_file()
    assert cli.main(["collect-list", str(folder), "--out", str(tmp_path / "out")]) == cli.EXIT_USAGE
    assert cli.main(["collect-list", str(tmp_path), "--out", str(tmp_path / "x")]) == cli.EXIT_USAGE


def test_a_process_name_is_used_as_a_data_folder_only_when_it_is_a_package_name(tmp_path):
    folder = ram_map(tmp_path)
    with open(folder / "processes.csv", "a", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerow(["900", "../..", "10200", "/proc/self/exe", "900 > 600 > 1"])
    with open(folder / "unbacked-exec.csv", "a", newline="", encoding="utf-8") as handle:
        csv.writer(handle).writerow(["900", ""])
    rows, _ = collect_list.build(folder)
    hostile = [row for row in rows if row["pid"] == "900"]
    assert not any(row["kind"] == "app data folder" for row in hostile)
    assert not any(row["path"].startswith("/proc/") for row in hostile)
    assert collect_list.safe_path("/dev/block/by-name/boot_a") and not collect_list.safe_path("/dev/kmsg")


def test_the_command_records_the_tool_the_inputs_and_a_case_log(tmp_path):
    folder = ram_map(tmp_path)
    assert cli.main(["collect-list", str(folder), "--out", str(tmp_path / "out")]) == cli.EXIT_OK
    record = json.loads((tmp_path / "out" / "collect-list.json").read_text(encoding="utf-8"))
    assert record["tool"].startswith("unbreakableforensics") and len(record["ram_map_json_sha256"]) == 64
    assert record["counts"]["processes"] == 1
    actions = [json.loads(line)["action"] for line in (tmp_path / "out" / "case_log.jsonl").read_text().splitlines()]
    assert actions == ["collect-list-start", "collect-list-written"]


def test_a_process_in_a_skipped_run_is_listed_though_it_is_not_an_indicator(tmp_path):
    from unbreakableforensics.kernel import pidtable

    folder = ram_map(tmp_path)
    checks = json.loads((folder / "kernel-checks.json").read_text(encoding="utf-8"))
    checks["hidden_processes"] = {"indicators": [], "rows": [
        {"kind": pidtable.SKIPPED_RUN, "indicator": False, "pid": 800},
        {"kind": pidtable.HELD_BY_GROUP, "indicator": False, "pid": 1}]}
    (folder / "kernel-checks.json").write_text(json.dumps(checks), encoding="utf-8")
    why = collect_list.flagged(folder)
    assert "800" in why and "not an indicator" in why["800"][-1]
    assert "1" not in why  # other K7 rows that are not indicators are not listed
