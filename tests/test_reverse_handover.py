"""The handover (unbreakableforensics/reverse/handover.py, reverse-tools and reverse-handover): prepared and printed
, then started and recorded. Stand-in tool folders only: the programs started here are
small scripts written by the tests, never Ghidra or JADX."""
import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest

from unbreakableforensics import cli
from unbreakableforensics.reverse import handover, triage

from test_reverse_dex import build as build_dex
from test_reverse_elfmem import BASE as ELF_BASE, image as build_elf
from test_reverse_triage import export_with_code


def tools(tmp_path, monkeypatch, with_jadx=True):
    """Stand-in release folders laid out as the real ones are, and a settings file naming them. The programs
    write a marker if anything ever runs them."""
    marker = tmp_path / "STARTED"
    ghidra = tmp_path / "ghidra_12.2_PUBLIC"
    (ghidra / "support").mkdir(parents=True)
    (ghidra / "Ghidra").mkdir()
    program = ghidra / "support" / "analyzeHeadless.bat"
    program.write_text(f"echo started > {marker}\n", encoding="ascii")
    (ghidra / "Ghidra" / "application.properties").write_text(
        "application.name=Ghidra\napplication.version=12.2\n", encoding="utf-8")
    settings = {"ghidra": str(program)}
    if with_jadx:
        jadx = tmp_path / "jadx"
        (jadx / "bin").mkdir(parents=True)
        (jadx / "lib").mkdir()
        (jadx / "bin" / "jadx.bat").write_text(f"echo started > {marker}\n", encoding="ascii")
        (jadx / "lib" / "jadx-9.9.9-all.jar").write_bytes(b"PK")
        settings["jadx"] = str(jadx / "bin" / "jadx.bat")
    path = tmp_path / "reverse-tools.json"
    path.write_text(json.dumps(settings), encoding="utf-8")
    monkeypatch.setenv("UF_REVERSE_TOOLS", str(path))
    return marker


def test_keep_set_fills_in_an_empty_tool_and_leaves_one_already_set(tmp_path, monkeypatch, capsys):
    path = tmp_path / "reverse-tools.json"
    path.write_text(json.dumps({"ghidra": "my own ghidra"}), encoding="utf-8")
    monkeypatch.setenv("UF_REVERSE_TOOLS", str(path))
    assert cli.main(["reverse-tools", "--set", "ghidra", "bundled ghidra", "--keep-set"]) == cli.EXIT_OK
    assert "ghidra already set" in capsys.readouterr().out
    assert cli.main(["reverse-tools", "--set", "java", "bundled java", "--keep-set"]) == cli.EXIT_OK
    assert "java set in" in capsys.readouterr().out
    assert handover.load_settings() == {"ghidra": "my own ghidra", "java": "bundled java"}
    assert cli.main(["reverse-tools", "--set", "ghidra", "replaced"]) == cli.EXIT_OK
    assert handover.load_settings()["ghidra"] == "replaced"


def triage_folder(tmp_path):
    export = export_with_code(tmp_path)
    folder = tmp_path / "triage"
    triage.write(triage.triage(export), folder)
    return export, folder


def test_check_reads_each_version_from_the_file_beside_the_program_and_says_what_is_missing(tmp_path, monkeypatch):
    tools(tmp_path, monkeypatch)
    rows = {row["tool"]: row for row in handover.check()}
    assert (rows["ghidra"]["state"], rows["ghidra"]["version"]) == ("found", "12.2")
    assert (rows["jadx"]["state"], rows["jadx"]["version"]) == ("found", "9.9.9")
    assert len(rows["ghidra"]["sha256"]) == 64 and rows["ghidra"]["file"] == "analyzeHeadless.bat"
    assert rows["java"]["state"] == "tool_path_not_set"
    handover.save_setting("java", str(tmp_path / "nothing-here.exe"))
    assert handover.check_tool("java", str(tmp_path / "nothing-here.exe"))["state"] == "tool_not_a_file"
    assert handover.load_settings()["ghidra"].endswith("analyzeHeadless.bat")
    stray = tmp_path / "loose.exe"
    stray.write_bytes(b"MZ")
    assert handover.check_tool("ghidra", str(stray))["state"] == "tool_version_unknown"


def test_a_ghidra_handover_copies_the_elf_read_only_and_records_the_command_without_my_paths(tmp_path, monkeypatch):
    marker = tools(tmp_path, monkeypatch)
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    job = handover.prepare(folder, export, f"{ELF_BASE:#x}", "ghidra", out)
    copy = out / job["input"]["file"]
    assert copy.read_bytes() == build_elf()[:copy.stat().st_size] and copy.stat().st_size == len(build_elf())
    assert not copy.stat().st_mode & stat.S_IWRITE
    assert copy.name == f"elf-{ELF_BASE:016x}.bin"
    arguments = job["arguments"]
    assert arguments[0] == "analyzeHeadless.bat"
    assert ["-loader", "BinaryLoader", "-loader-baseAddr", f"{ELF_BASE:#x}"] == arguments[5:9]
    assert "-processor" in arguments and handover.GHIDRA_LANGUAGE in arguments
    assert all(str(tmp_path) not in a for a in arguments) and arguments[1] == os.path.join("<job>", "project")
    for forbidden in ("-connect", "-keystore", "-commit", "-overwrite", "plugins"):
        assert forbidden not in job["argv"]
    assert not any("ghidra://" in a for a in job["argv"])
    written = json.loads((out / "job.json").read_text(encoding="utf-8"))
    assert written["dry_run"] is True and written["state"] == handover.NOT_STARTED
    assert written["tool"]["version"] == "12.2" and "argv" not in written
    assert str(tmp_path) not in (out / "job.json").read_text(encoding="utf-8")
    assert "job.json" in (out / "SHA256SUMS").read_text(encoding="utf-8")
    assert not marker.exists()


def test_a_whole_dex_goes_to_jadx_with_the_fixed_options(tmp_path, monkeypatch):
    marker = tools(tmp_path, monkeypatch)
    export, folder = triage_folder(tmp_path)
    job = handover.prepare(folder, export, "0x10000000", "jadx", tmp_path / "job")
    assert (tmp_path / "job" / job["input"]["file"]).read_bytes() == build_dex()
    assert job["arguments"][1:6] == ["-d", os.path.join("<job>", "output", "jadx"), "--no-res", "--log-level",
                                     "error"]
    assert job["input"]["present_ranges"] == [[0, len(build_dex())]]
    assert job["arguments"][6:9] == ["-j", "2", "-Pdex-input.verify-checksum=no"]
    assert job["input"]["dex_checksum"].startswith("differs: header 0x00000000")
    assert not marker.exists()


def test_the_dex_checksum_is_recorded_as_matching_or_not():
    import zlib

    body = bytes(range(200))
    good = b"dex\n035\0" + (zlib.adler32(body) & 0xFFFFFFFF).to_bytes(4, "little") + body
    assert handover.dex_checksum(good) == "matches"
    assert handover.dex_checksum(good[:-1] + b"\xff").startswith("differs")
    assert handover.dex_checksum(b"dex\n") == "not read: shorter than the header"


def test_each_refusal_is_named(tmp_path, monkeypatch):
    tools(tmp_path, monkeypatch, with_jadx=False)
    export, folder = triage_folder(tmp_path)
    cases = [
        (("0x10000000", "ghidra", "a"), "handover_not_supported"),
        (("0x20000000", "ghidra", "b"), "container_not_supported"),
        (("0x30000000", "ghidra", "c"), "object_not_listed"),
        (("0x10000000", "jadx", "d"), "tool_path_not_set"),
        ((f"{ELF_BASE:#x}", "jadx", "e"), "handover_not_supported"),
    ]
    for (address, tool, name), code in cases:
        with pytest.raises(handover.HandoverRefused) as caught:
            handover.prepare(folder, export, address, tool, tmp_path / name)
        assert caught.value.code == code, (address, tool)
        assert not (tmp_path / name).exists()
    (tmp_path / "taken").mkdir()
    with pytest.raises(handover.HandoverRefused) as caught:
        handover.prepare(folder, export, f"{ELF_BASE:#x}", "ghidra", tmp_path / "taken")
    assert caught.value.code == "output_folder_exists"
    (folder / "objects.csv").write_text("changed", encoding="utf-8")
    with pytest.raises(handover.HandoverRefused) as caught:
        handover.prepare(folder, export, f"{ELF_BASE:#x}", "ghidra", tmp_path / "f")
    assert caught.value.code == "export_hash_mismatch"


def test_the_command_line_prepares_and_prints_and_will_not_start_without_java(tmp_path, monkeypatch, capsys):
    marker = tools(tmp_path, monkeypatch)
    export, folder = triage_folder(tmp_path)
    base = ["reverse-handover", str(folder), "--export", str(export), "--object", f"{ELF_BASE:#x}",
            "--tool", "ghidra"]
    assert cli.main(base + ["--out", str(tmp_path / "started")]) == cli.EXIT_USAGE
    assert "java_path_not_set" in capsys.readouterr().err
    assert not (tmp_path / "started").exists()
    assert cli.main(base + ["--out", str(tmp_path / "job"), "--dry-run"]) == cli.EXIT_OK
    printed = capsys.readouterr().out
    assert "analyzeHeadless.bat" in printed and "BinaryLoader" in printed and "nothing was started" in printed
    assert (tmp_path / "job" / "case_log.jsonl").is_file()
    assert cli.main(["reverse-tools", "--check"]) == cli.EXIT_OK
    assert "ghidra: found" in capsys.readouterr().out
    assert not marker.exists()


WINDOWS = sys.platform.startswith("win")


def runnable(tmp_path, monkeypatch, windows_body, posix_body):
    """The stand-in folders of tools(), with the JADX program replaced by a script that runs, and a Java folder."""
    tools(tmp_path, monkeypatch)
    settings = json.loads((tmp_path / "reverse-tools.json").read_text(encoding="utf-8"))
    program = Path(settings["jadx"])
    if WINDOWS:
        program.write_text("@echo off\r\n" + windows_body, encoding="ascii")
    else:
        program = program.with_suffix("")
        program.write_text("#!/bin/sh\n" + posix_body, encoding="ascii")
        program.chmod(0o755)
    settings["jadx"] = str(program)
    java = tmp_path / "jdk" / "bin" / ("java.exe" if WINDOWS else "java")
    java.parent.mkdir(parents=True)
    java.write_bytes(b"stand-in")
    settings["java"] = str(java)
    (tmp_path / "reverse-tools.json").write_text(json.dumps(settings), encoding="utf-8")
    return program


WRITES = ('mkdir "%~2"\r\necho %JAVA_HOME%> "%~2\\seen.txt"\r\necho %USERPROFILE%>> "%~2\\seen.txt"\r\n'
          "echo done\r\n",
          'mkdir -p "$2"\nprintf "%s\\n%s\\n" "$JAVA_HOME" "$HOME" > "$2/seen.txt"\necho done\n')
SLEEPS = ("ping -n 60 127.0.0.1 >nul\r\n", "sleep 60\n")


def test_a_started_job_records_how_it_ended_and_hashes_what_the_program_wrote(tmp_path, monkeypatch):
    runnable(tmp_path, monkeypatch, *WRITES)
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    prepared = handover.prepare(folder, export, "0x10000000", "jadx", out, dry_run=False)
    assert prepared["state"] == "prepared" and prepared["dry_run"] is False
    job = handover.run(out, timeout=60, poll=0.05)
    assert job["state"] == "finished" and job["exit_code"] == 0 and job["stopped"] == ""
    assert job["input"]["unchanged"] is True and job["input"]["sha256_after"] == prepared["input"]["sha256"]
    files = {row["file"]: row for row in job["outputs"]}
    seen = (out / "output" / "jadx" / "seen.txt").read_text(encoding="ascii").split("\n")
    assert [line.strip() for line in seen[:2]] == [str(tmp_path / "jdk"), str(out.resolve() / "home")]
    assert "output/jadx/seen.txt" in files and "logs/stdout.txt" in files
    assert (out / "logs" / "stdout.txt").read_text(encoding="ascii").strip() == "done"
    sums = (out / "SHA256SUMS").read_text(encoding="utf-8")
    assert files["output/jadx/seen.txt"]["sha256"] in sums and "job.json" in sums and prepared["input"]["file"] in sums
    assert "UF_REVERSE_TOOLS" not in job["environment"] and "JAVA_HOME" in job["environment"]
    assert json.loads((out / "job.json").read_text(encoding="utf-8"))["state"] == "finished"
    assert "stays on this PC" in job["stays_on_pc"]
    with pytest.raises(handover.HandoverRefused) as caught:
        handover.run(out)
    assert caught.value.code == "job_not_prepared"


def test_jadx_errors_it_reports_itself_are_finished_with_errors_and_another_exit_is_failed(tmp_path, monkeypatch):
    runnable(tmp_path, monkeypatch, "echo ERROR - finished with errors, count: 16\r\nexit /b 3\r\n",
             "echo 'ERROR - finished with errors, count: 16'\nexit 3\n")
    export, folder = triage_folder(tmp_path)
    handover.prepare(folder, export, "0x10000000", "jadx", tmp_path / "a", dry_run=False)
    job = handover.run(tmp_path / "a", timeout=60, poll=0.05)
    assert job["state"] == "finished with errors: JADX reports 16 errors (exit code 3)"
    runnable(tmp_path / "b", monkeypatch, "exit /b 3\r\n", "exit 3\n")
    handover.prepare(folder, export, "0x10000000", "jadx", tmp_path / "c", dry_run=False)
    assert handover.run(tmp_path / "c", timeout=60, poll=0.05)["state"] == "failed: exit code 3"


def test_the_time_limit_stops_the_program_and_its_children(tmp_path, monkeypatch):
    runnable(tmp_path, monkeypatch, *SLEEPS)
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    handover.prepare(folder, export, "0x10000000", "jadx", out, dry_run=False)
    began = time.monotonic()
    job = handover.run(out, timeout=1, poll=0.05)
    assert time.monotonic() - began < 30
    assert job["state"] == "stopped: time_limit" and job["stopped"] == "time_limit"
    assert job["input"]["unchanged"] is True


def test_a_program_changed_after_preparing_is_refused(tmp_path, monkeypatch):
    program = runnable(tmp_path, monkeypatch, *WRITES)
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    handover.prepare(folder, export, "0x10000000", "jadx", out, dry_run=False)
    program.write_bytes(program.read_bytes() + b"rem changed\n")
    with pytest.raises(handover.HandoverRefused) as caught:
        handover.run(out)
    assert caught.value.code == "tool_changed"
    assert not (out / "logs" / "stdout.txt").exists()


def test_the_command_line_starts_the_job_and_logs_both_steps(tmp_path, monkeypatch, capsys):
    runnable(tmp_path, monkeypatch, *WRITES)
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    assert cli.main(["reverse-handover", str(folder), "--export", str(export), "--object", "0x10000000",
                     "--tool", "jadx", "--out", str(out), "--timeout", "60"]) == cli.EXIT_OK
    printed = capsys.readouterr().out
    assert "finished; input unchanged: True" in printed and "never committed or shared" in printed
    lines = (out / "case_log.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(line)["action"] for line in lines] == ["reverse-handover", "reverse-handover-run"]


def test_a_ghidra_job_carries_the_api_names_and_the_script_hash_without_my_paths(tmp_path, monkeypatch):
    tools(tmp_path, monkeypatch)
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    job = handover.prepare(folder, export, f"{ELF_BASE:#x}", "ghidra", out)
    listed = (out / "input" / "api-names.txt").read_text(encoding="ascii").splitlines()
    assert "android.telephony.SmsManager" in listed and "sendTextMessage" in listed
    assert len(listed) == len(set(listed)) == job["script"]["names"]
    assert not (out / "input" / "api-names.txt").stat().st_mode & stat.S_IWRITE
    script = handover.SCRIPTS / handover.SCRIPT
    assert job["script"]["sha256"] == handover._sha256(script)
    arguments = job["arguments"]
    assert arguments[arguments.index("-scriptPath") + 1] == "<scripts>"
    assert arguments[arguments.index("-postScript") + 1:arguments.index("-postScript") + 4] == [
        "UFExport.java", os.path.join("<job>", "output", "ghidra.json"), os.path.join("<job>", "input",
                                                                                      "api-names.txt")]
    assert str(handover.SCRIPTS) not in (out / "job.json").read_text(encoding="utf-8")
    assert "input/api-names.txt" in (out / "SHA256SUMS").read_text(encoding="utf-8")


def test_the_script_is_ascii_and_no_comment_holds_a_unicode_escape():
    text = (handover.SCRIPTS / handover.SCRIPT).read_bytes().decode("ascii")
    comments = [line for line in text.splitlines() if line.lstrip().startswith("//")]
    assert comments and not any("\\u" in line for line in comments)
    assert "public class UFExport extends GhidraScript" in text and "\"" + handover.GHIDRA_FORMAT + "\"" in text


def test_the_script_output_is_counted_and_anything_else_is_named(tmp_path):
    (tmp_path / "output").mkdir()
    assert handover.ghidra_results(tmp_path)["state"].startswith("not written")
    target = tmp_path / "output" / "ghidra.json"
    target.write_text(json.dumps({"format": "other"}), encoding="ascii")
    assert handover.ghidra_results(tmp_path)["state"] == "not read: not the script's format"
    target.write_bytes(b"\xff")
    assert handover.ghidra_results(tmp_path)["state"] == "not read: not ASCII JSON"
    target.write_text(json.dumps({"format": handover.GHIDRA_FORMAT, "functions": [{}, {}], "imports": [],
                                  "strings": [{}], "api_names": "not a list", "truncated": True}), encoding="ascii")
    assert handover.ghidra_results(tmp_path) == {
        "state": "read", "functions": 2, "imports": 0, "strings": 1, "api_names": 0, "truncated": True,
        "cancelled": False, "basis": "counts from output/ghidra.json"}


def test_a_ghidra_run_without_the_script_output_is_failed_and_a_changed_script_is_refused(tmp_path, monkeypatch):
    runnable(tmp_path, monkeypatch, "echo done\r\n", "echo done\n")
    settings = json.loads((tmp_path / "reverse-tools.json").read_text(encoding="utf-8"))
    settings["ghidra"] = settings["jadx"]
    (tmp_path / "reverse-tools.json").write_text(json.dumps(settings), encoding="utf-8")
    export, folder = triage_folder(tmp_path)
    handover.prepare(folder, export, f"{ELF_BASE:#x}", "ghidra", tmp_path / "a", dry_run=False)
    job = handover.run(tmp_path / "a", timeout=60, poll=0.05)
    assert job["state"] == "failed: the script's output was not read"
    assert job["results"]["state"].startswith("not written")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / handover.SCRIPT).write_bytes((handover.SCRIPTS / handover.SCRIPT).read_bytes())
    monkeypatch.setattr(handover, "SCRIPTS", scripts)
    handover.prepare(folder, export, f"{ELF_BASE:#x}", "ghidra", tmp_path / "b", dry_run=False)
    (scripts / handover.SCRIPT).write_bytes(b"// changed\n")
    with pytest.raises(handover.HandoverRefused) as caught:
        handover.run(tmp_path / "b")
    assert caught.value.code == "script_changed"


def test_a_job_whose_recorded_arguments_were_edited_is_refused(tmp_path, monkeypatch):
    runnable(tmp_path, monkeypatch, *WRITES)
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    handover.prepare(folder, export, "0x10000000", "jadx", out, dry_run=False)
    record = json.loads((out / "job.json").read_text(encoding="utf-8"))
    record["arguments"].insert(1, "--extra-option")
    (out / "job.json").write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(handover.HandoverRefused) as caught:
        handover.run(out)
    assert caught.value.code == "job_changed"
    record["arguments"].pop(1)
    record["input"]["file"] = "../elsewhere.bin"
    (out / "job.json").write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(handover.HandoverRefused) as caught:
        handover.run(out)
    assert caught.value.code == "job_not_prepared"
    assert not (out / "logs" / "stdout.txt").exists()


def test_a_run_is_recorded_as_running_before_it_starts_and_is_not_started_twice(tmp_path, monkeypatch):
    runnable(tmp_path, monkeypatch, *WRITES)
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    handover.prepare(folder, export, "0x10000000", "jadx", out, dry_run=False)
    states = []
    plain = handover._outputs

    def look(job_folder):
        states.append(json.loads((job_folder / "job.json").read_text(encoding="utf-8"))["state"])
        return plain(job_folder)

    monkeypatch.setattr(handover, "_outputs", look)
    assert handover.run(out, timeout=60, poll=0.05)["state"] == "finished"
    assert states[0].startswith("running")
    record = json.loads((out / "job.json").read_text(encoding="utf-8"))
    record["state"] = states[0]
    (out / "job.json").write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(handover.HandoverRefused) as caught:
        handover.run(out)
    assert caught.value.code == "job_not_prepared"


def test_a_job_with_a_field_missing_is_a_named_refusal_not_a_key_error(tmp_path, monkeypatch):
    # finding 16
    runnable(tmp_path, monkeypatch, *WRITES)
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    handover.prepare(folder, export, "0x10000000", "jadx", out, dry_run=False)
    record = json.loads((out / "job.json").read_text(encoding="utf-8"))
    del record["tool"]
    (out / "job.json").write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(handover.HandoverRefused) as caught:
        handover.run(out)
    assert caught.value.code == "job_not_prepared"


def test_the_api_names_file_hashed_after_a_run_is_the_constant_not_job_json_s(tmp_path, monkeypatch):
    # release review of 10 December 2026, point 5: names_file was read back from job.json unchecked
    runnable(tmp_path, monkeypatch, "echo done\r\n", "echo done\n")
    settings = json.loads((tmp_path / "reverse-tools.json").read_text(encoding="utf-8"))
    settings["ghidra"] = settings["jadx"]
    (tmp_path / "reverse-tools.json").write_text(json.dumps(settings), encoding="utf-8")
    export, folder = triage_folder(tmp_path)
    out = tmp_path / "job"
    handover.prepare(folder, export, f"{ELF_BASE:#x}", "ghidra", out, dry_run=False)
    (tmp_path / "elsewhere.txt").write_text("not the job's", encoding="ascii")
    record = json.loads((out / "job.json").read_text(encoding="utf-8"))
    record["script"]["names_file"] = "../elsewhere.txt"
    (out / "job.json").write_text(json.dumps(record), encoding="utf-8")
    handover.run(out, timeout=60, poll=0.05)
    sums = (out / "SHA256SUMS").read_text(encoding="utf-8")
    assert "elsewhere" not in sums and "  input/api-names.txt\n" in sums


@pytest.mark.skipif(not WINDOWS, reason="junctions are a Windows feature")
def test_a_junction_in_the_job_folder_is_listed_not_followed(tmp_path):
    import _winapi

    job, outside = tmp_path / "job", tmp_path / "outside"
    job.mkdir()
    outside.mkdir()
    (outside / "far.txt").write_text("outside the job", encoding="ascii")
    _winapi.CreateJunction(str(outside), str(job / "link"))
    rows, _note = handover._outputs(job)
    assert [row["file"] for row in rows] == ["link"]
    assert rows[0]["note"] == "a link: not followed"
