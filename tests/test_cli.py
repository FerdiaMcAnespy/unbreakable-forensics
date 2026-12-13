import argparse
import csv
import hashlib
import json
from pathlib import Path

import pytest

from unbreakableforensics import cli
from unbreakableforensics.caselog import verify
from unbreakableforensics.cli import build_parser, main, parse_int


def test_parse_int_accepts_hex_and_decimal():
    assert parse_int("0x80001ff4") == 0x80001FF4
    assert parse_int("4096") == 4096
    with pytest.raises(argparse.ArgumentTypeError):
        parse_int("zz")


def test_version(capsys):
    with pytest.raises(SystemExit) as raised:
        main(["--version"])
    assert raised.value.code == 0
    assert "unbreakableforensics" in capsys.readouterr().out


def test_synth_info_scan_page_score_log(tmp_path, capsys):
    image = tmp_path / "fx.lime"
    assert main(["synth", str(image)]) == 0
    assert main(["info", str(image), "--hash"]) == 0
    out = capsys.readouterr().out
    assert "Ranges:  3" in out and "matches" in out

    # --save-hash writes the sidecars that are missing, and never overwrites one.
    # synth already wrote the sha256 sidecar, so only the md5 one is new.
    assert main(["info", str(image), "--hash", "--save-hash"]) == 0
    out = capsys.readouterr().out
    assert out.count(": written") == 1 and "DOES NOT MATCH" not in out
    assert (tmp_path / "fx.lime.sha256").is_file() and (tmp_path / "fx.lime.md5").is_file()
    assert main(["info", str(image), "--hash", "--save-hash"]) == 0
    out = capsys.readouterr().out
    assert ": written" not in out and out.count("already there and matches") == 2
    (tmp_path / "fx.lime.sha256").write_text("0" * 64 + "\n", encoding="ascii")
    assert main(["info", str(image), "--hash", "--save-hash"]) == 0
    out = capsys.readouterr().out
    assert "DOES NOT MATCH" in out and "NOT overwritten (does not match)" in out
    assert (tmp_path / "fx.lime.sha256").read_text(encoding="ascii") == "0" * 64 + "\n"
    # Put the sidecar back, so the scan below is not blocked by a mismatch.
    (tmp_path / "fx.lime.sha256").unlink()
    assert main(["info", str(image), "--hash", "--save-hash"]) == 0
    capsys.readouterr()

    case = tmp_path / "case"
    code = main(["scan", str(image), "--out", str(case), "--case", "T-1", "--carve", "--keyword", "LRMARK", "--quiet"])
    assert code == 0
    for name in ("report.md", "report.json", "hits.csv", "case_log.jsonl"):
        assert (case / name).exists(), name
    report = json.loads((case / "report.json").read_text(encoding="utf-8"))
    assert report["integrity"]["unchanged"] is True
    assert report["summary"]["patterns"]["keyword:LRMARK"]["hits"] == 2
    assert report["carving"]["counts"]["png"]["complete"] == 1
    ok, problems, count = verify(case)
    assert ok and count == 2, problems

    manifest = json.loads((tmp_path / "fx.lime.manifest.json").read_text(encoding="utf-8"))
    address = hex(manifest["artefacts"][0]["address"])
    assert main(["page", str(image), address, "--length", "32"]) == 0
    assert "*" in capsys.readouterr().out
    assert main(["page", str(image), "0x10"]) == 1

    assert main(["score", str(image), "--manifest", str(tmp_path / "fx.lime.manifest.json"), "--out", str(tmp_path / "score")]) == 0
    assert "literal recall 26/26" in capsys.readouterr().out
    assert main(["log", "note", str(case), "hit checked by hand"]) == 0
    assert main(["log", "verify", str(case)]) == 0


def test_errors_exit_with_code_2(tmp_path, capsys):
    raw = tmp_path / "dump.raw"
    raw.write_bytes(b"\x01" * 64)
    assert main(["info", str(raw)]) == 2
    assert "error:" in capsys.readouterr().err
    assert main(["info", str(raw), "--format", "raw"]) == 0
    assert main(["scan", str(raw), "--format", "raw", "--out", str(tmp_path / "o"), "--no-builtin"]) == 2
    assert "nothing to search for" in capsys.readouterr().err
    assert main(["info", str(tmp_path / "missing.lime")]) == 2


def test_quality_carve_patterns_validate(tmp_path, capsys):
    image = tmp_path / "fx.lime"
    main(["synth", str(image), "--decay-range", "2"])
    assert main(["quality", str(image), "--json", str(tmp_path / "q.json")]) == 0
    assert "Bit-rot" in capsys.readouterr().out
    assert main(["carve", str(image), "--out", str(tmp_path / "carve")]) == 0
    assert (tmp_path / "carve" / "carve.json").exists()
    assert main(["patterns", "-v"]) == 0
    assert main(["validate", "--out", str(tmp_path / "validation")]) == 0
    assert json.loads((tmp_path / "validation" / "validation.json").read_text(encoding="utf-8"))["passed"] is True


def test_score_and_quality_record_that_the_image_is_unchanged(tmp_path):
    image = tmp_path / "fx.lime"
    assert main(["synth", str(image)]) == 0
    expected = hashlib.sha256(image.read_bytes()).hexdigest()
    same = {"before": {"sha256": expected}, "after": {"sha256": expected}, "unchanged": True}

    score_dir = tmp_path / "score"
    assert main(["score", str(image), "--manifest", str(tmp_path / "fx.lime.manifest.json"), "--out", str(score_dir)]) == 0
    assert json.loads((score_dir / "score.json").read_text(encoding="utf-8"))["integrity"] == same
    assert f"`{expected}`; after scoring: unchanged" in (score_dir / "score.md").read_text(encoding="utf-8")
    finish = json.loads((score_dir / "case_log.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert finish["action"] == "score-finish" and finish["unchanged"] is True and finish["sha256_after"] == expected
    assert verify(score_dir)[0]

    quality_json = tmp_path / "quality.json"
    assert main(["quality", str(image), "--json", str(quality_json)]) == 0
    assert json.loads(quality_json.read_text(encoding="utf-8"))["integrity"] == same


def test_score_and_quality_exit_3_if_the_image_hash_changes(tmp_path, monkeypatch, capsys):
    # Simulate an image that changes while it is being read: every second hash
    # of the image (the "after" hash) comes back different from the first.
    image = tmp_path / "fx.lime"
    assert main(["synth", str(image)]) == 0
    real_hash_file = cli.hash_file
    image_hashes = []

    def changing_hash_file(path, algorithms=("sha256", "md5"), progress=None):
        result = real_hash_file(path, algorithms, progress)
        if Path(path).name == image.name:
            image_hashes.append(path)
            if len(image_hashes) % 2 == 0:
                result = {name: "0" * len(value) for name, value in result.items()}
        return result

    monkeypatch.setattr(cli, "hash_file", changing_hash_file)
    capsys.readouterr()

    score_dir = tmp_path / "score"
    assert main(["score", str(image), "--manifest", str(tmp_path / "fx.lime.manifest.json"), "--out", str(score_dir)]) == 3
    assert "image hash changed" in capsys.readouterr().err
    assert json.loads((score_dir / "score.json").read_text(encoding="utf-8"))["integrity"]["unchanged"] is False
    assert "after scoring: CHANGED" in (score_dir / "score.md").read_text(encoding="utf-8")
    finish = json.loads((score_dir / "case_log.jsonl").read_text(encoding="utf-8").splitlines()[-1])
    assert finish["unchanged"] is False

    quality_json = tmp_path / "quality.json"
    assert main(["quality", str(image), "--json", str(quality_json)]) == 3
    assert "image hash changed" in capsys.readouterr().err
    assert json.loads(quality_json.read_text(encoding="utf-8"))["integrity"]["unchanged"] is False
    assert len(image_hashes) == 4


def test_quality_json_refuses_an_existing_file(tmp_path, capsys):
    # Outputs are never overwritten: an earlier session found quality --json rewriting old results.
    image = tmp_path / "fx.lime"
    assert main(["synth", str(image)]) == 0
    capsys.readouterr()
    quality_json = tmp_path / "quality.json"
    quality_json.write_text("earlier result", encoding="utf-8")
    assert main(["quality", str(image), "--json", str(quality_json)]) == 2
    captured = capsys.readouterr()
    assert "already exists" in captured.err and "never overwrites" in captured.err
    assert captured.out == ""
    assert quality_json.read_text(encoding="utf-8") == "earlier result"


def test_seed_plan_and_dry_runs(tmp_path, capsys):
    plan = tmp_path / "trial.json"
    assert main(["seed", "plan", "--trial", "EMU-01", "--out", str(plan), "--condition", "wait=0"]) == 0
    before = plan.read_text(encoding="utf-8")
    assert main(["seed", "run", str(plan), "--dry-run"]) == 0
    assert plan.read_text(encoding="utf-8") == before
    out = capsys.readouterr().out
    assert "would plant" in out and "[dry run] adb shell" in out
    assert main(["device", "context", "--dry-run", "--out", str(tmp_path / "ctx")]) == 0
    assert not (tmp_path / "ctx").exists()
    assert main(["acquire", "lemon", "--dry-run", "--binary", "lemon.core.aarch64", "--out", str(tmp_path / "acq")]) == 0
    assert "lemon -n 127.0.0.1 -p" in capsys.readouterr().out


def test_output_files_create_missing_folders(tmp_path, capsys):
    # The trial protocol writes into a new trial folder, so commands that take an
    # output file path must create its parent folders.
    image = tmp_path / "new" / "fixture" / "fx.lime"
    assert main(["synth", str(image)]) == 0
    assert image.exists()
    quality_json = tmp_path / "new" / "quality" / "q.json"
    assert main(["quality", str(image), "--json", str(quality_json)]) == 0
    assert quality_json.exists()
    manifest = tmp_path / "cases" / "EMU-01" / "manifest.json"
    assert main(["seed", "plan", "--trial", "EMU-01", "--kind", "emulator", "--out", str(manifest)]) == 0
    assert json.loads(manifest.read_text(encoding="utf-8"))["trial"] == "EMU-01"
    report = tmp_path / "mobsf.json"
    report.write_text(json.dumps({"package_name": "org.example.chat"}), encoding="utf-8")
    patterns = tmp_path / "new" / "patterns" / "app.json"
    assert main(["mobsf-import", str(report), "--out", str(patterns)]) == 0
    assert patterns.exists()


def test_every_command_has_help():
    parser = build_parser()
    commands = parser._subparsers._group_actions[0].choices
    assert {"info", "scan", "page", "quality", "carve", "synth", "validate", "score", "patterns", "seed", "device", "acquire", "mobsf-import", "log", "sms"} <= set(commands)


def test_sms_fixture_scan_and_sms_commands(tmp_path, capsys):
    image = tmp_path / "sms.lime"
    assert main(["synth", str(image), "--sms"]) == 0
    assert "5 SMS PDUs" in capsys.readouterr().out
    assert main(["synth", str(tmp_path / "bad.lime"), "--sms", "--decay-range", "1"]) == 2
    manifest = json.loads((tmp_path / "sms.lime.manifest.json").read_text(encoding="utf-8"))

    case = tmp_path / "sms_case"
    assert main(["sms", str(image), "--out", str(case), "--case", "SMS-1", "--quiet"]) == 0
    result = json.loads((case / "sms_candidates.json").read_text(encoding="utf-8"))
    assert result["candidates"] == 5 and result["integrity"]["unchanged"] is True
    assert result["by_form"] == {"binary": 3, "hex-text": 1, "hex-text-utf16le": 1}
    with (case / "sms_candidates.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 5 and rows[0]["sender"] == "'+447700900123"  # csv_safe guards the leading +
    ok, problems, count = verify(case)
    assert ok and count == 2, problems
    with pytest.raises(SystemExit):
        main(["sms", str(image), "--out", str(case), "--forms", "binary,pdf"])

    keywords = tmp_path / "keywords.txt"
    values = sorted({item["value"] for item in manifest["artefacts"]}) + ["short"]
    keywords.write_text("\n".join(values), encoding="utf-8")
    scan_case = tmp_path / "scan_case"
    code = main(
        ["scan", str(image), "--out", str(scan_case), "--keywords-file", str(keywords), "--no-builtin", "--quiet", "--no-quality",
         "--encodings", "ascii,utf-16le,gsm7,gsm7-hex,gsm7-hex-utf16le"]
    )
    assert code == 0
    report = json.loads((scan_case / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_hits"] == len(manifest["artefacts"])
    assert report["parameters"]["packed_search_skipped"] == {"keyword:short": "shorter than 8 septets"}
    seed = next(item for item in manifest["artefacts"] if item["bit_offset"] == 5)
    assert f"[[{seed['value']}]]" in report["contexts"][f"keyword:{seed['value']}"][f"{seed['address']:#x}"]
    with (scan_case / "hits.csv").open(encoding="utf-8", newline="") as handle:
        hits = list(csv.DictReader(handle))
    assert {row["bit_offset"] for row in hits if row["encoding"] == "ascii"} == {""}
    assert {row["bit_offset"] for row in hits if row["encoding"] == "gsm7"} >= {str(n) for n in range(8)}
    with pytest.raises(SystemExit):
        main(["scan", str(image), "--out", str(scan_case), "--keyword", "x", "--encodings", "gsm8"])


def test_default_encodings_leave_packed_text_alone(tmp_path):
    image = tmp_path / "sms.lime"
    assert main(["synth", str(image), "--sms"]) == 0
    manifest = json.loads((tmp_path / "sms.lime.manifest.json").read_text(encoding="utf-8"))
    packed_only = next(item["value"] for item in manifest["artefacts"] if item["bit_offset"] == 3)
    case = tmp_path / "plain"
    assert main(["scan", str(image), "--out", str(case), "--keyword", packed_only, "--no-builtin", "--quiet", "--no-quality"]) == 0
    report = json.loads((case / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["total_hits"] == 0 and report["parameters"]["packed_search_skipped"] == {}


# --- Stage 1 (0.3.3): earlier outputs are not replaced without asking --------


def test_a_folder_that_already_holds_files_is_refused_and_so_is_overwrite(tmp_path, capsys):
    image = tmp_path / "fx.lime"
    assert main(["synth", str(image)]) == 0
    manifest = str(tmp_path / "fx.lime.manifest.json")
    commands = {
        "scan": ["--keyword", "LRMARK", "--quiet", "--no-quality"],
        "sms": ["--quiet"],
        "score": ["--manifest", manifest],
        "carve": [],
    }
    for name, extra in commands.items():
        out = tmp_path / name
        out.mkdir()
        earlier = out / "notes.txt"
        earlier.write_text("earlier run", encoding="utf-8")
        capsys.readouterr()
        assert main([name, str(image), "--out", str(out), *extra]) == 2, name
        assert "already holds files" in capsys.readouterr().err, name
        assert [path.name for path in out.iterdir()] == ["notes.txt"], name  # not even a case log
        # finding 18: --overwrite is refused by name and changes nothing
        assert main([name, str(image), "--out", str(out), "--overwrite", *extra]) == 2, name
        assert "outputs are never overwritten" in capsys.readouterr().err, name
        assert [path.name for path in out.iterdir()] == ["notes.txt"], name
        assert main([name, str(image), "--out", str(tmp_path / (name + "-new")), "--overwrite", *extra]) == 2, name
        assert not (tmp_path / (name + "-new")).exists(), name

    # Running the same scan twice into one folder: the second run is refused and
    # the first run's report and case log are left as they were.
    case = tmp_path / "case"
    argv = ["scan", str(image), "--out", str(case), "--keyword", "LRMARK", "--quiet", "--no-quality"]
    assert main(argv) == 0
    first = {path.name: path.read_bytes() for path in case.iterdir()}
    assert main(argv) == 2
    assert {path.name: path.read_bytes() for path in case.iterdir()} == first

    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["carve", str(image), "--out", str(empty)]) == 0  # an existing empty folder is fine
    a_file = tmp_path / "a file"
    a_file.write_text("not a folder", encoding="utf-8")
    capsys.readouterr()
    assert main(["carve", str(image), "--out", str(a_file), "--overwrite"]) == 2
    assert "not a folder" in capsys.readouterr().err

    context = tmp_path / "context"
    context.mkdir()
    (context / "context.json").write_text("{}", encoding="utf-8")
    assert main(["device", "context", "--dry-run", "--out", str(context)]) == 2
    assert main(["device", "context", "--dry-run", "--out", str(context), "--overwrite"]) == 2
    assert (context / "context.json").read_text(encoding="utf-8") == "{}"


def test_a_refused_command_leaves_no_output_folder(tmp_path, capsys):
    image = tmp_path / "fx.lime"
    assert main(["synth", str(image)]) == 0
    truncated = tmp_path / "truncated.lime"
    truncated.write_bytes(image.read_bytes()[:300000])
    not_lime = tmp_path / "not lime.bin"
    not_lime.write_bytes(b"hello")
    missing = str(tmp_path / "missing.lime")
    manifest = str(tmp_path / "fx.lime.manifest.json")
    refused = [
        ["scan", str(truncated), "--keyword", "LRMARK"],
        ["scan", str(not_lime), "--keyword", "LRMARK"],
        ["scan", missing, "--keyword", "LRMARK"],
        ["scan", str(not_lime), "--format", "raw", "--no-builtin"],  # nothing to search for
        ["sms", str(truncated)],
        ["sms", missing],
        ["score", str(truncated), "--manifest", manifest],
        ["score", str(image), "--manifest", str(tmp_path / "missing.json")],
        ["carve", missing],
        ["carve", str(image), "--types", "gif"],  # a type it cannot carve
    ]
    for number, argv in enumerate(refused):
        out = tmp_path / "outputs" / f"run {number}"
        assert main([*argv, "--out", str(out)]) == 2, argv
        assert not out.exists(), argv
    assert "error:" in capsys.readouterr().err


def test_page_hashes_the_image_before_and_after(tmp_path, monkeypatch, capsys):
    image = tmp_path / "fx.lime"
    assert main(["synth", str(image)]) == 0
    expected = hashlib.sha256(image.read_bytes()).hexdigest()
    address = hex(json.loads((tmp_path / "fx.lime.manifest.json").read_text(encoding="utf-8"))["artefacts"][0]["address"])
    capsys.readouterr()
    assert main(["page", str(image), address, "--length", "32"]) == 0
    assert f"image SHA-256 before and after: {expected} (unchanged)" in capsys.readouterr().out

    # Simulate an image that changes while the page is read: the second hash differs.
    real_hash_file = cli.hash_file
    image_hashes = []

    def changing_hash_file(path, algorithms=("sha256", "md5"), progress=None):
        result = real_hash_file(path, algorithms, progress)
        image_hashes.append(path)
        if len(image_hashes) % 2 == 0:
            result = {name: "0" * len(value) for name, value in result.items()}
        return result

    monkeypatch.setattr(cli, "hash_file", changing_hash_file)
    assert main(["page", str(image), address]) == 3
    captured = capsys.readouterr()
    assert "image hash changed" in captured.err and f"before {expected}" in captured.out
    assert len(image_hashes) == 2
    assert main(["page", str(image), "0x10"]) == 1  # not in the image: refused before any hashing
    assert len(image_hashes) == 2


def test_seed_plan_never_replaces_a_manifest(tmp_path, capsys):
    plan = tmp_path / "EMU-01" / "EMU-01.seed.json"
    assert main(["seed", "plan", "--trial", "EMU-01", "--out", str(plan)]) == 0
    before = plan.read_bytes()
    capsys.readouterr()
    assert main(["seed", "plan", "--trial", "EMU-01", "--out", str(plan)]) == 2
    assert "already exists" in capsys.readouterr().err
    assert plan.read_bytes() == before
    # The manifest in the case folder does not stop the acquisition from using it.
    assert main(["acquire", "lemon", "--dry-run", "--binary", "lemon.core.aarch64", "--out", str(plan.parent)]) == 0
    (plan.parent / "memory.lime").write_bytes(b"earlier capture")
    assert main(["acquire", "lemon", "--dry-run", "--binary", "lemon.core.aarch64", "--out", str(plan.parent)]) == 2
    assert (plan.parent / "memory.lime").read_bytes() == b"earlier capture"


def test_version_names_the_tool_and_the_installed_commit(tmp_path, monkeypatch, capsys):
    import sys

    import unbreakableforensics as uf

    monkeypatch.setattr(sys, "prefix", str(tmp_path / "runtime"))
    monkeypatch.setattr(uf, "_checkout_commit", lambda: None)  # as if installed, not run from a checkout
    assert uf.build_commit() is None  # no build-info.txt
    assert uf.version_line() == "Unbreakable Forensics (unbreakableforensics) 6.1.2"
    (tmp_path / "build-info.txt").write_text("version 0.6.0\ncommit 0b09888\n", encoding="utf-8")
    assert uf.build_commit() == "0b09888"
    with pytest.raises(SystemExit):
        main(["--version"])
    assert capsys.readouterr().out.strip() == "Unbreakable Forensics (unbreakableforensics) 6.1.2, commit 0b09888"


def test_the_command_line_guide_names_every_command():
    import re

    parser = build_parser()
    actions = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
    commands = sorted(actions[0].choices)
    guide = (Path(__file__).resolve().parents[1] / "docs" / "guides" / "using-the-command-line.md").read_text(encoding="utf-8")
    # A command is covered by its own ### heading, a heading that names it, or its usage in backticks.
    headings = " ".join(re.findall(r"^### (.+)$", guide, re.M))
    missing = [name for name in commands
               if not re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", headings)
               and not re.search(r"`" + re.escape(name) + r"[ `]", guide)]
    assert missing == []


def test_validate_does_not_write_the_kept_record_unless_asked():
    args = build_parser().parse_args(["validate"])
    assert args.out == ".validation"


def test_a_source_checkout_records_its_commit_from_dot_git(tmp_path, monkeypatch):
    import sys

    import unbreakableforensics as uf

    full = "0123456789abcdef0123456789abcdef01234567"
    other = "fedcba9876543210fedcba9876543210fedcba98"
    git = tmp_path / "repo" / ".git"
    (git / "refs" / "heads").mkdir(parents=True)
    (git / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git / "refs" / "heads" / "main").write_text(full + "\n", encoding="utf-8")
    assert uf._checkout_commit(git) == full + " (" + uf.CHECKOUT_NOTE + ")"
    (git / "refs" / "heads" / "main").unlink()
    (git / "packed-refs").write_text("# pack-refs with: peeled\n" + other + " refs/heads/main\n", encoding="utf-8")
    assert uf._checkout_commit(git).startswith(other)
    worktree = git / "worktrees" / "w"
    worktree.mkdir(parents=True)
    (worktree / "HEAD").write_text(full + "\n", encoding="utf-8")
    (worktree / "commondir").write_text("../..\n", encoding="utf-8")
    link = tmp_path / "w" / ".git"
    link.parent.mkdir()
    link.write_text("gitdir: " + str(worktree) + "\n", encoding="utf-8")
    assert uf._checkout_commit(link).startswith(full)
    (worktree / "HEAD").write_text("not a commit\n", encoding="utf-8")
    assert uf._checkout_commit(link) is None
    assert uf._checkout_commit(tmp_path / "nothing" / ".git") is None
    monkeypatch.setattr(sys, "prefix", str(tmp_path / "runtime"))
    monkeypatch.setattr(uf, "_checkout_commit", lambda: "c (" + uf.CHECKOUT_NOTE + ")")
    assert uf.build_commit() == "c (" + uf.CHECKOUT_NOTE + ")"
