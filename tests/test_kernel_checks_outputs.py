"""The kernel integrity checks in the ram-map outputs, the explanation and the run report (synthetic data)."""

from __future__ import annotations

import csv
import json

from unbreakableforensics import cli, explain, runreport
from unbreakableforensics.kernel import rammap, selinux, syscalls, trust
from unbreakableforensics.lime import write_lime

from test_explain import RUNS, SUMMARY, add_ram_map
from test_process_indicators_outputs import PROCESSES, stub_ram_map
from test_runreport import make_run, row

GOOD = {"format": "unbreakableforensics-kernel-checks/1",
        "syscall_table": {"status": "none found in what was read",
                          "summary": "none found in what was read: native: 0 flagged, 0 weaker; "
                                     "no 32-bit table (kernel built without compat)", "tables": []},
        "selinux": {"status": "enforcing", "result": "enforcing"}}
INDICATOR = {"format": "unbreakableforensics-kernel-checks/1",
             "syscall_table": {"status": "found an indicator",
                               "summary": "found an indicator: native: 1 flagged, 0 weaker", "tables": []},
             "selinux": {"status": "not enforcing", "result": "not enforcing (indicator)"}}
UNKNOWN = {"format": "unbreakableforensics-kernel-checks/1",
           "syscall_table": {"status": "unknown", "summary": "unknown (symbol sys_call_table is missing)",
                             "reason": "symbol sys_call_table is missing", "tables": []},
           "selinux": {"status": "unknown", "result": "unknown (symbol selinux_state is missing)",
                       "reason": "symbol selinux_state is missing"}}


def run_with(tmp_path, monkeypatch, checks, rows):
    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    original = rammap.analyse

    def analyse(*a, **k):
        result = original(*a, **k)
        result["kernel_checks"] = checks
        result["_syscall_rows"] = rows
        return result

    monkeypatch.setattr(rammap, "analyse", analyse)
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    return out


def test_ram_map_writes_the_syscall_table_and_kernel_checks_files(tmp_path, monkeypatch):
    rows = [{"table": "native", "index": 0, "target": "0x1", "classification": "=cmd", "symbol": "",
             "flag": "flagged", "copies_differ": "no", "detail": ""}]
    out = run_with(tmp_path, monkeypatch, INDICATOR, rows)
    with open(out / "syscall-table.csv", newline="", encoding="utf-8") as handle:
        written = list(csv.DictReader(handle))
    assert written[0]["classification"] == "'=cmd"
    document = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert document["format"] == "unbreakableforensics-kernel-checks/1"
    assert document["selinux"]["result"] == "not enforcing (indicator)"
    log = (out / "case_log.jsonl").read_text(encoding="utf-8")
    assert "syscall-table.csv" in log and "kernel-checks.json" in log


def test_ram_map_without_kernel_checks_records_them_as_unknown(tmp_path, monkeypatch):
    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    document = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert document["syscall_table"]["status"] == "unknown"
    assert (out / "syscall-table.csv").is_file()


def test_an_exception_in_the_syscall_check_is_recorded_as_unknown(monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(syscalls, "check_syscall_table", broken)
    monkeypatch.setattr(selinux, "check_selinux_enforcing",
                        lambda profile: {"status": "enforcing", "result": "enforcing"})
    checks, rows = rammap.kernel_checks(object(), object(), [])
    assert checks["syscall_table"]["status"] == "unknown"
    assert "RuntimeError" in checks["syscall_table"]["reason"]
    assert checks["selinux"]["result"] == "enforcing"
    assert rows == []


def test_an_exception_in_the_selinux_check_is_recorded_as_unknown(monkeypatch):
    def broken(profile):
        raise RuntimeError("boom")

    monkeypatch.setattr(selinux, "check_selinux_enforcing", broken)
    monkeypatch.setattr(syscalls, "check_syscall_table",
                        lambda *a, **k: {"status": "none found in what was read", "summary": "ok", "tables": []})
    monkeypatch.setattr(syscalls, "result_rows", lambda result: [])
    checks, _rows = rammap.kernel_checks(object(), object(), [])
    assert checks["selinux"]["status"] == "unknown"
    assert checks["syscall_table"]["status"] == "none found in what was read"


def analysis_with(checks):
    summary = dict(SUMMARY)
    if checks is not None:
        summary["kernel_checks"] = checks
    ram = {"processes": PROCESSES, "open_files": [], "summary": summary}
    return explain.analyse({"sms": [row(address=0xCA092404)]}, None, ram, "2026-11-08T00:41:00Z")


def kernel_item(checks):
    found = [i for i in explain.findings(analysis_with(checks)) if i["title"] == "Kernel integrity checks"]
    return found[0] if found else None


def test_the_explanation_has_a_kernel_finding_for_each_state():
    clean = kernel_item(GOOD)
    assert "none found in what was read" in clean["text"] and "SELinux: enforcing" in clean["text"]
    assert clean["strength"] == explain.STRENGTH_SIGNS
    assert "clean or that it was compromised" in clean["not_shown"]
    assert "own kernel" in clean["text"]
    assert "found an indicator" in kernel_item(INDICATOR)["text"]
    assert "not enforcing (indicator)" in kernel_item(INDICATOR)["text"]
    unknown = kernel_item(UNKNOWN)
    assert "unknown (symbol sys_call_table is missing)" in unknown["text"]
    assert "unknown (symbol selinux_state is missing)" in unknown["text"]
    assert kernel_item(None) is None


def test_the_run_report_lists_the_kernel_checks_after_the_process_panel(tmp_path):
    summary = dict(SUMMARY)
    summary["kernel_checks"] = INDICATOR
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), runs=RUNS, processes=PROCESSES, summary=summary)
    out = run / "report-test"
    runreport.build(run, out)
    text = (out / "run-report.html").read_text(encoding="utf-8")
    assert "Kernel integrity checks" in text
    assert "not enforcing (indicator)" in text
    assert text.index("Process indicators: ") < text.rindex("Kernel integrity checks") < text.index("How to read this report")
    assert not (out / "run-report-redacted.html").exists()


NEW_SECTIONS = {"hidden_processes": {"status": "found an indicator",
                                     "summary": "found an indicator: 1 in the PID table but not the task list"},
                "module_checks": {"status": "unknown", "summary": "unknown (vmap_area_list is missing)"}}


def test_the_explanation_and_report_show_hidden_processes_and_modules(tmp_path):
    checks = dict(INDICATOR, **NEW_SECTIONS)
    text = kernel_item(checks)["text"]
    assert "Hidden processes: found an indicator: 1 in the PID table but not the task list" in text
    assert "Modules: unknown (vmap_area_list is missing)" in text
    assert "Hidden processes: unknown (not recorded)" in kernel_item(GOOD)["text"]
    summary = dict(SUMMARY)
    summary["kernel_checks"] = checks
    run = add_ram_map(make_run(tmp_path, [row(address=0xCA092404)]), runs=RUNS, processes=PROCESSES, summary=summary)
    out = run / "report-test"
    runreport.build(run, out)
    page = (out / "run-report.html").read_text(encoding="utf-8")
    assert "Hidden processes: found an indicator" in page and "Modules: unknown (vmap_area_list is missing)" in page


def test_ram_map_writes_the_new_sections_to_kernel_checks_json(tmp_path, monkeypatch):
    out = run_with(tmp_path, monkeypatch, dict(INDICATOR, **NEW_SECTIONS), [])
    document = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert document["hidden_processes"]["status"] == "found an indicator"
    assert document["module_checks"]["status"] == "unknown"


def test_write_module_baseline_refuses_to_overwrite_a_file(tmp_path, monkeypatch, capsys):
    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    target = tmp_path / "baseline.json"
    target.write_text("keep", encoding="utf-8")
    code = cli.main(["ram-map", str(image), "--out", str(tmp_path / "map"), "--quiet",
                     "--write-module-baseline", str(target)])
    assert code != 0
    assert target.read_text(encoding="utf-8") == "keep"
    assert "never overwrites" in capsys.readouterr().err


def test_write_module_baseline_writes_a_new_file_and_module_baseline_must_be_readable(tmp_path, monkeypatch, capsys):
    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    original = rammap.analyse

    def analyse(*a, **k):
        result = original(*a, **k)
        result["_module_baseline"] = {"btf_sha256": "a" * 64, "modules": {"wlan": 4096}}
        return result

    monkeypatch.setattr(rammap, "analyse", analyse)
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    target = tmp_path / "baseline.json"
    assert cli.main(["ram-map", str(image), "--out", str(tmp_path / "map"), "--quiet",
                     "--write-module-baseline", str(target)]) == 0
    assert json.loads(target.read_text(encoding="utf-8"))["modules"] == {"wlan": 4096}
    assert cli.main(["ram-map", str(image), "--out", str(tmp_path / "map2"), "--quiet",
                     "--module-baseline", str(tmp_path / "missing.json")]) != 0
    assert "cannot read the module baseline" in capsys.readouterr().err


def test_a_valid_module_baseline_reaches_the_comparison(tmp_path, monkeypatch):
    from unbreakableforensics.kernel import modcheck
    from unbreakableforensics.kernel.modules import Module
    from unbreakableforensics.kernel.vmalloc import VM_ALLOC, VmArea

    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    stubbed = rammap.analyse
    received = {}
    btf = "a" * 64

    def analyse(*a, **k):
        received["module_baseline"] = k.get("module_baseline")
        result = stubbed(*a, **k)
        loaded = [Module("wlan", 0xFFFF800000000000, 0x1000, 4096)]
        areas = [VmArea(0x1000, 0x2000, VM_ALLOC, "module_alloc+0x40", [1])]
        result["kernel_checks"] = dict(GOOD, module_checks=modcheck.check_modules(
            areas, loaded, {"supported": True}, True, k.get("module_baseline"), btf))
        return result

    monkeypatch.setattr(rammap, "analyse", analyse)
    baseline = tmp_path / "baseline.json"
    baseline.write_text(json.dumps({"btf_sha256": btf, "modules": {"wlan": 4096}}), encoding="utf-8")
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet", "--module-baseline", str(baseline)]) == 0
    assert received["module_baseline"] == {"btf_sha256": btf, "modules": {"wlan": 4096}}
    document = json.loads((out / "kernel-checks.json").read_text(encoding="utf-8"))
    assert document["module_checks"]["baseline"]["status"] == "none found in what was read"


def test_kernel_checks_records_the_exception_vector_check():
    from unbreakableforensics.kernel import vectors

    assert rammap.kernel_checks_missing()["exception_vectors"]["status"] == "unknown"
    checks, _rows = rammap.kernel_checks(object(), object(), [])
    section = checks["exception_vectors"]
    assert section["status"] == "unknown"
    assert "failed" not in section["reason"]
    assert "symbols" in section["reason"]
    assert vectors.NOT_PROOF in section["sentences"]


def test_an_exception_in_the_exception_vector_check_is_recorded_as_unknown(monkeypatch):
    from unbreakableforensics.kernel import vectors

    def broken(*a, **k):
        raise RuntimeError("boom")

    monkeypatch.setattr(vectors, "check_exception_vectors", broken)
    checks, _rows = rammap.kernel_checks(object(), object(), [])
    assert checks["exception_vectors"]["status"] == "unknown"
    assert "RuntimeError" in checks["exception_vectors"]["reason"]


KERNEL_VALUES_NOTE = "specific to the device and the boot, not personal data"


def test_the_report_says_kernel_values_are_not_personal_and_shows_the_personal_text_in_full(tmp_path):
    from test_explain import MESSAGES

    secret = "SECRET-MESSAGE-TEXT-552"
    summary = dict(SUMMARY)
    summary["kernel_checks"] = dict(INDICATOR, exception_vectors={
        "status": "found an indicator", "summary": "found an indicator: CPU 2 vector points to 0xffffffc008abc000"})
    run = add_ram_map(make_run(tmp_path, [row(text=secret, address=0xCA092404)]), runs=RUNS, processes=PROCESSES,
                      summary=summary)
    out = run / "report-test"
    runreport.build(run, out)
    full = (out / "run-report.html").read_text(encoding="utf-8")
    assert secret in full
    assert KERNEL_VALUES_NOTE in full
    assert "0xffffffc008abc000" in full and "not enforcing (indicator)" in full
    assert not (out / "run-report-redacted.html").exists()


def test_an_exception_in_a_check_is_marked_as_an_internal_error_not_unreadable_memory(monkeypatch):
    def broken(*a, **k):
        raise KeyError("thread_group")

    monkeypatch.setattr(syscalls, "check_syscall_table", broken)
    checks, _rows = rammap.kernel_checks(object(), object(), [])
    part = checks["syscall_table"]
    assert part["status"] == "unknown"
    assert part["reason"].startswith("internal error in the system call table check (KeyError: 'thread_group')")
    assert "not a reading of the capture" in part["summary"]
    error = part["internal_error"]
    assert (error["check"], error["type"]) == ("the system call table check", "KeyError")
    assert any("KeyError" in line for line in error["traceback"])


def test_missing_vmalloc_areas_are_unknown_and_not_an_internal_error():
    checks, _rows = rammap.kernel_checks(object(), object(), [])
    part = checks["module_checks"]
    assert part["status"] == "unknown"
    assert "no vmalloc areas were listed" in part["reason"]
    assert "internal_error" not in part


def test_ram_map_writes_the_capture_trust_table_and_logs_it(tmp_path, monkeypatch):
    out = run_with(tmp_path, monkeypatch, GOOD, [])
    table = json.loads((out / "capture-trust.json").read_text(encoding="utf-8"))
    assert table["format"] == "unbreakableforensics-capture-trust/1"
    assert {row["check"] for row in table["checks"]} == {"free_pages_mapped", "task_list_and_pid_table",
                                                         "list_back_links", "vmalloc_pages_and_counter"}
    assert "capture-trust.json" in (out / "case_log.jsonl").read_text(encoding="utf-8")
    assert json.loads((out / "ram-map.json").read_text(encoding="utf-8"))["capture_trust"]["format"] == table["format"]


def test_ram_map_takes_the_capture_kind_from_the_acquisition_record(tmp_path, monkeypatch):
    import hashlib

    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    image = tmp_path / "capture.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    record = {"image": {"sha256": hashlib.sha256(image.read_bytes()).hexdigest()},
              "identity": {"properties": {"Emulator": "1"}}}
    (tmp_path / "acquisition.json").write_text(json.dumps(record), encoding="utf-8")
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    table = json.loads((out / "capture-trust.json").read_text(encoding="utf-8"))
    assert table["capture_kind"]["kind"] == "emulator"
    assert {row["paused_reference"] for row in table["checks"]} == {trust.PAUSED_EMULATOR}


def test_ram_map_with_no_acquisition_record_says_the_capture_kind_is_unknown(tmp_path, monkeypatch):
    out = run_with(tmp_path, monkeypatch, GOOD, [])
    table = json.loads((out / "capture-trust.json").read_text(encoding="utf-8"))
    assert table["capture_kind"]["kind"] == "unknown"
    assert {row["paused_reference"] for row in table["checks"]} == {trust.KIND_UNKNOWN}


def test_ram_map_counts_a_qemu_core_file_as_an_emulator_capture_and_another_elf_core_as_unknown(tmp_path,
                                                                                                 monkeypatch):
    # a kdump of a real device is an ELF core too, so only QEMU's own note proves an emulator
    import struct

    from test_elf_core import core

    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    note = struct.pack("<III", 5, 4, 0) + b"QEMU\0\0\0\0" + bytes(4)
    image = core(tmp_path / "paused.elf", [(4, 0, note, None), (1, 0x100000, bytes(4096), None)])
    out = tmp_path / "map"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    table = json.loads((out / "capture-trust.json").read_text(encoding="utf-8"))
    assert table["capture_kind"]["kind"] == "emulator"
    assert "QEMU core file" in table["capture_kind"]["basis"]
    kdump_note = struct.pack("<III", 5, 4, 1) + b"CORE\0\0\0\0" + bytes(4)
    image = core(tmp_path / "kdump.elf", [(4, 0, kdump_note, None), (1, 0x100000, bytes(4096), None)])
    out = tmp_path / "map2"
    assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
    table = json.loads((out / "capture-trust.json").read_text(encoding="utf-8"))
    assert table["capture_kind"]["kind"] == "unknown"
    assert "no QEMU note" in table["capture_kind"]["basis"]


def test_a_qemu_core_of_a_plain_linux_machine_is_unknown_and_an_android_one_stays_an_emulator(tmp_path, monkeypatch):
    # QEMU's note shows QEMU, not Android; a Debian kernel booted under QEMU is neither phone nor emulator
    import struct

    from test_elf_core import core

    stub_ram_map(monkeypatch, [("com.example.app", 10120)])
    note = struct.pack("<III", 5, 4, 0) + b"QEMU\0\0\0\0" + bytes(4)
    for name, banner, kind in (("debian", b"Linux version 6.1.0-50-686-pae (debian-kernel) #1 SMP\n", "unknown"),
                               ("gki", b"Linux version 6.6.30-android15-8-g1 (build-user) #1 SMP\n", "emulator")):
        memory = bytes(64) + banner + bytes(4096 - 64 - len(banner))
        image = core(tmp_path / f"{name}.elf", [(4, 0, note, None), (1, 0x100000, memory, None)])
        out = tmp_path / f"map-{name}"
        assert cli.main(["ram-map", str(image), "--out", str(out), "--quiet"]) == 0
        table = json.loads((out / "capture-trust.json").read_text(encoding="utf-8"))
        assert table["capture_kind"]["kind"] == kind
    assert "QEMU Linux machine" in json.loads((tmp_path / "map-debian" / "capture-trust.json").read_text(
        encoding="utf-8"))["capture_kind"]["basis"]
