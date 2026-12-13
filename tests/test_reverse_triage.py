"""The process triage (unbreakableforensics/reverse/triage.py and the reverse-process command)."""
import json
import random

import pytest

from unbreakableforensics import cli
from unbreakableforensics.importers import procdump
from unbreakableforensics.reverse import triage

from test_reverse_dex import build as build_dex
from test_reverse_elfmem import BASE as ELF_BASE, image as build_elf


def export_with_code(tmp_path):
    """A fridump folder holding a DEX, an arm64 ELF image and a compact DEX container, imported as an export."""
    folder = tmp_path / "dump"
    folder.mkdir()
    (folder / "0x10000000_dump.data").write_bytes(build_dex())
    (folder / f"{ELF_BASE:#x}_dump.data").write_bytes(build_elf())
    (folder / "0x20000000_dump.data").write_bytes(b"cdex001\0" + b"\0" * 4088)
    out = tmp_path / "export"
    procdump.import_dump(folder, out, "tool", None)
    return out


def test_code_objects_are_found_read_and_the_containers_listed_as_not_analysed(tmp_path):
    document = triage.triage(export_with_code(tmp_path))
    kinds = {row["kind"]: row for row in document["objects"]}
    assert kinds["DEX"]["state"] == "whole" and kinds["ELF"]["state"] == "read"
    assert kinds["compact DEX"]["detail"] == "container_not_supported"
    assert [api["family"] for api in document["sensitive_apis"]] == ["SMS"]
    assert {"class": "Landroid/telephony/SmsManager;", "member": "sendTextMessage"}.items() <= next(
        r for r in document["references"] if r["member"] == "sendTextMessage").items()
    assert any("container" in item["reason"] for item in document["not_analysed"])
    assert document["not_analysed_note"].startswith("Nothing can be concluded")


def test_executable_memory_with_no_file_and_random_bytes_is_said_to_be_maybe_packed(tmp_path):
    folder = tmp_path / "mf"
    folder.mkdir()
    (folder / "mem-000.bin").write_bytes(random.Random(7).randbytes(8192))
    (folder / "mfetch.lst").write_text("[000] mem-000.bin:\n     Memory range 0x00001000 to 0x00003000 (8192 bytes)\n"
                                       "     7a1d0101000-7a1d0103000 rwxp 00000000 00:00 0\n\n", encoding="utf-8")
    export = tmp_path / "export"
    procdump.import_dump(folder, export, "tool", None)
    reasons = [item["reason"] for item in triage.triage(export)["not_analysed"]]
    assert any(r.startswith("executable memory with no file") for r in reasons)
    assert any(r.startswith("may be packed or encrypted") for r in reasons)


def test_a_changed_export_file_is_refused(tmp_path):
    export = export_with_code(tmp_path)
    run = sorted((export / "runs").iterdir())[0]
    run.write_bytes(run.read_bytes()[:-1] + b"X")
    with pytest.raises(triage.TriageRefused) as caught:
        triage.triage(export)
    assert caught.value.code == "export_hash_mismatch"


def test_the_command_writes_the_triage_with_no_verdict_words_and_refuses_an_existing_folder(tmp_path, capsys):
    export = export_with_code(tmp_path)
    out = tmp_path / "triage"
    assert cli.main(["reverse-process", str(export), "--out", str(out)]) == 0
    for name in ("triage.json", "triage.html", "objects.csv", "sensitive-apis.csv", "not-analysed.csv",
                 "SHA256SUMS", "case_log.jsonl"):
        assert (out / name).is_file(), name
    own_wording = (out / "triage.html").read_text(encoding="utf-8").lower()
    assert not any(word in own_wording for word in triage.VERDICT_WORDS)
    assert json.loads((out / "triage.json").read_text(encoding="utf-8"))["format"] == triage.FORMAT
    assert cli.main(["reverse-process", str(export), "--out", str(out)]) == cli.EXIT_USAGE
    assert "output_folder_exists" in capsys.readouterr().err


def test_a_dex_inside_an_apk_at_a_4_byte_offset_is_found_and_text_like_a_header_is_not(tmp_path):
    folder = tmp_path / "dump"
    folder.mkdir()
    page = bytearray(0x3000)
    page[0x20:0x28] = b"dex\n035\0"  # starts like a header, but the rest is zeros: not a DEX
    dex_bytes = build_dex()
    page[0x1004:0x1004 + len(dex_bytes)] = dex_bytes  # zip-aligned to 4 bytes inside a mapped APK
    (folder / "0x30000000_dump.data").write_bytes(bytes(page))
    export = tmp_path / "export"
    procdump.import_dump(folder, export, "tool", None)
    document = triage.triage(export)
    assert [(o["address"], o["kind"], o["state"]) for o in document["objects"]] == [("0x30001004", "DEX", "whole")]
    assert [api["family"] for api in document["sensitive_apis"]] == ["SMS"]


def test_a_dex_split_by_a_missing_page_is_read_from_the_runs_on_both_sides(tmp_path):
    folder = tmp_path / "dump"
    folder.mkdir()
    dex_bytes = build_dex() + b"\0" * (3 * 4096)  # padded so that a gap can fall inside it
    first, second = dex_bytes[:4096], dex_bytes[8192:12288]
    (folder / "0x40000000_dump.data").write_bytes(first)
    (folder / "0x40002000_dump.data").write_bytes(second)  # the page at 0x40001000 is missing
    export = tmp_path / "export"
    procdump.import_dump(folder, export, "tool", None)
    row = next(o for o in triage.triage(export)["objects"] if o["kind"] == "DEX")
    assert row["state"] == "whole"  # the DEX itself is shorter than a page here


def test_an_emulator_export_is_triaged_with_the_pc_data_guard_and_says_its_kind(tmp_path, monkeypatch):
    # review of 9 December 2026, finding 3: the capture kind travels with the export, and an emulator's strings
    # pass the same guard as the run report
    export = export_with_code(tmp_path)
    plain = triage._load

    def as_emulator(folder):
        document, runs = plain(folder)
        document["capture_kind"] = {"kind": "emulator", "basis": "test"}
        return document, runs

    seen = []
    monkeypatch.setattr(triage, "_load", as_emulator)
    from unbreakableforensics import hostguard

    original = hostguard.hide_rows

    def watch(rows, words=()):
        rows = list(rows) + [{"object": "x", "string": "launched planted-helper.exe"}]
        seen.append(len(rows))
        return original(rows, words)

    monkeypatch.setattr(hostguard, "hide_rows", watch)
    document = triage.triage(export)
    assert document["capture_kind"] == {"kind": "emulator", "basis": "test"}
    assert document["host_guard"]["applied"] is True
    assert document["host_guard"]["strings"]["hidden"] == 1
    assert not any("planted-helper" in row["string"] for row in document["strings"])
    assert len(seen) == 3


def test_an_unknown_export_is_guarded_as_an_emulator_is_and_a_phone_export_is_not(tmp_path, monkeypatch):
    # an ELF core alone no longer proves an emulator, so unknown is guarded as carefully
    document = triage.triage(export_with_code(tmp_path))
    assert document["capture_kind"]["kind"] == "unknown"
    assert document["host_guard"]["applied"] is True
    folder = tmp_path / "out"
    triage.write(document, folder)
    assert "Capture kind: unknown" in (folder / "triage.html").read_text(encoding="utf-8")
    plain = triage._load

    def as_phone(export):
        loaded, runs = plain(export)
        loaded["capture_kind"] = {"kind": "phone", "basis": "test"}
        return loaded, runs

    monkeypatch.setattr(triage, "_load", as_phone)
    (tmp_path / "p").mkdir()
    assert triage.triage(export_with_code(tmp_path / "p"))["host_guard"] == {"applied": False}


def test_rows_past_the_per_object_cap_are_left_out_and_named(tmp_path, monkeypatch):
    # release review of 10 December 2026, B2: the lists were cut at their cap with nothing saying so
    monkeypatch.setattr(triage, "MAX_PER_OBJECT", 2)
    document = triage.triage(export_with_code(tmp_path))
    assert sum(1 for row in document["strings"] if row["object"] == "0x10000000") == 2
    caps = [row for row in document["not_analysed"] if "row_cap" in row["reason"]]
    assert caps and all("not listed" in row["reason"] for row in caps)
    assert any(row["what"] == "0x10000000" and "strings" in row["reason"] for row in caps)


def test_dex_objects_past_the_shared_byte_budget_are_not_gathered_and_say_why(tmp_path, monkeypatch):
    monkeypatch.setattr(triage, "BUDGET_FACTOR", 0)
    document = triage.triage(export_with_code(tmp_path))
    dex = next(row for row in document["objects"] if row["kind"] == "DEX")
    assert (dex["state"], dex["detail"]) == ("not read", "object_budget")
    assert any("object_budget" in row["reason"] for row in document["not_analysed"])


def _rewrite_runs(export, change):
    """Edit process.json's runs and rewrite its line in SHA256SUMS, as someone who edits both would."""
    import hashlib

    path = export / "process.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document["runs"])
    path.write_text(json.dumps(document), encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    sums = export / "SHA256SUMS"
    lines = [f"{digest}  process.json" if line.endswith("  process.json") else line
             for line in sums.read_text(encoding="utf-8").splitlines()]
    sums.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_the_object_cap_stops_every_run_with_one_honest_note(tmp_path, monkeypatch):
    # finding 16: the cap's break left only the inner loop, so the note came once per later run
    monkeypatch.setattr(triage, "MAX_OBJECTS", 1)
    document = triage.triage(export_with_code(tmp_path))
    assert len(document["objects"]) == 1
    assert len(document["notes"]) == 1
    assert "neither counted nor read (too_many_objects)" in document["notes"][0]


def test_a_run_file_outside_the_export_is_refused(tmp_path):
    export = export_with_code(tmp_path)
    (tmp_path / "outside.bin").write_bytes(b"\0" * 4096)

    def escape(runs):
        runs[0]["file"] = "../outside.bin"

    _rewrite_runs(export, escape)
    with pytest.raises(triage.TriageRefused) as caught:
        triage.triage(export)
    assert caught.value.code == "export_hash_mismatch" and "outside.bin" in caught.value.detail


def test_a_run_with_no_file_is_a_named_refusal_in_the_command(tmp_path, capsys):
    export = export_with_code(tmp_path)
    _rewrite_runs(export, lambda runs: runs[0].pop("file"))
    with pytest.raises(triage.TriageRefused) as caught:
        triage.triage(export)
    assert caught.value.code == "export_format_not_supported"
    assert cli.main(["reverse-process", str(export), "--out", str(tmp_path / "t")]) == cli.EXIT_USAGE
    assert "export_format_not_supported" in capsys.readouterr().err


def test_runs_larger_than_the_export_limit_are_refused_before_they_are_read(tmp_path, monkeypatch):
    monkeypatch.setattr(triage, "MAX_EXPORT_BYTES", 100)
    with pytest.raises(triage.TriageRefused) as caught:
        triage.triage(export_with_code(tmp_path))
    assert caught.value.code == "export_too_large"
