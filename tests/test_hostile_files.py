"""Hostile input in the files the tool reads back: run folders, phone runs, exports, logs and pulled files (stage
F5.4). Hand-built bytes only.

Each test holds the crafted input that gave a traceback, ran without end or read a file outside its folder before
its fix (docs/reviews/2026-12-11-hostile-input-pass.md)."""
from __future__ import annotations

import hashlib
import io
import json
import struct
import tarfile
import time
import zipfile

import pytest

from unbreakableforensics import bundle, caselog, compare
from unbreakableforensics.collect import acqlog, nativelibs, smear
from unbreakableforensics.importers import mobsf, procdump
from unbreakableforensics.phone import abx, combine, process, readers, storage_indicators
from unbreakableforensics.phone.profile import ProfileError, load_links, load_profile, parse_profile
from unbreakableforensics.reverse import handover, hooktriage, triage

DEEP = b"[" * 200000
PAGE_RUNS = "first_physical_address,end_physical_address,pages,class,detail\n"
FILES = "artefact,phone_path,saved_as,bytes,modified_utc,uid,gid,mode,sha256\n"
RECORDS = "id,artefact,app,category,phone_path,source,row,time_utc,time_field,summary,fields,match,sensitive\n"
PHONE = {"format": "unbreakableforensics-phone-run/1", "source_sha256": "", "profile": {"sha256": "x"},
         "files_in_capture": 1, "files_taken": 1, "artefacts": {"a": {"kind": "sqlite"}}}


def put(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
    return path


def summed(folder, files):
    """A folder holding ``files`` and a SHA256SUMS that matches them (a hostile folder writes both)."""
    for name, data in files.items():
        put(folder / name, data)
    put(folder / "SHA256SUMS", "".join(f"{hashlib.sha256((folder / name).read_bytes()).hexdigest()}  {name}\n"
                                       for name in files if name != "case_log.jsonl"))
    return folder


def phone_run(folder, phone=None, files=FILES, records=RECORDS):
    put(folder / "phone.json", phone if isinstance(phone, bytes) else json.dumps(phone or PHONE))
    put(folder / "files.csv", files)
    put(folder / "records.csv", records)
    return folder


# ---- the bundle builder -------------------------------------------------------------------------------------------

def test_bundle_keeps_addresses_above_signed_64_bits_in_full_as_hex_text(tmp_path):
    import sqlite3

    kernel = 0xFFFFFFC008000000  # an arm64 kernel address: above 2**63, so not a SQLite INTEGER
    put(tmp_path / "run" / "page-runs.csv", PAGE_RUNS + "0x8000000000000000,0x8000000000001000,1,anon,12 app\n")
    put(tmp_path / "run" / "regions.csv", "pid,process,start,end,permissions,name\n"
        f"1,init,{kernel:#x},{kernel + 4096:#x},r-x,[kernel]\n")
    put(tmp_path / "run" / "app-memory.json", "{}")
    put(tmp_path / "run" / "values.csv", "pid,process,kind,text,physical_address,virtual_address\n"
        f"1,init,url,https://example.org/a,0x1000,{kernel:#x}\n")
    bundle.build(tmp_path / "run", tmp_path / "out")  # once an OverflowError from SQLite
    db = sqlite3.connect(tmp_path / "out" / "viewer.sqlite")
    assert db.execute("SELECT first_physical_address, end_physical_address FROM pages").fetchall() == [
        ("0x8000000000000000", "0x8000000000001000")]
    assert db.execute("SELECT start, end FROM regions").fetchall() == [("0xffffffc008000000", "0xffffffc008001000")]
    virtual = [row[0] for row in db.execute("SELECT virtual_address FROM findings")]
    db.close()
    assert virtual == ["0xffffffc008000000"]
    assert bundle.lossless(2**63 - 1) == 2**63 - 1 and bundle.lossless(-(2**63) - 1) == "-0x8000000000000001"
    assert bundle.lossless(True) is True and bundle.lossless("0x10") == "0x10"


def test_bundle_csv_cell_longer_than_the_csv_limit_is_refused_by_name(tmp_path):
    put(tmp_path / "run" / "page-runs.csv", PAGE_RUNS + "0x1000,0x2000,1,anon," + "A" * 200000 + "\n")
    with pytest.raises(bundle.BundleError, match="page-runs.csv cannot be read as CSV"):  # once a csv.Error
        bundle.build(tmp_path / "run", tmp_path / "out")


def test_bundle_csv_that_is_not_utf8_is_refused_by_name(tmp_path):
    put(tmp_path / "run" / "page-runs.csv", PAGE_RUNS.encode() + b"0x1000,0x2000,1,anon,\xff\xfe\n")
    with pytest.raises(bundle.BundleError, match="page-runs.csv cannot be read as CSV"):
        bundle.build(tmp_path / "run", tmp_path / "out")


def test_bundle_count_of_infinity_in_kernel_checks_reads_as_unknown():
    assert bundle._whole(float("inf")) is None and bundle._whole(2**70) == 2**70  # once an OverflowError


def test_bundle_page_run_naming_a_process_id_of_five_thousand_digits_names_no_process():
    assert bundle.single_pid("anon", "9" * 5000 + " app") is None  # once a ValueError from int()
    assert bundle.single_pid("anon", "12 app") == 12


def test_bundle_run_status_of_a_deeply_nested_ram_map_is_none(tmp_path):
    put(tmp_path / "ram-map.json", DEEP)
    assert bundle.run_status_warnings(tmp_path) is None  # once a RecursionError


def test_bundle_of_a_run_whose_ram_map_json_is_deeply_nested_is_still_built(tmp_path):
    put(tmp_path / "run" / "ram-map.json", DEEP)  # once a RecursionError in the run report's and host guard's readers
    put(tmp_path / "run" / "acquisition.json", DEEP)
    bundle.build(tmp_path / "run", tmp_path / "out")
    assert (tmp_path / "out" / "viewer.sqlite").is_file()


def test_bundle_of_a_run_whose_ram_map_json_is_a_list_is_still_built(tmp_path):
    put(tmp_path / "run" / "ram-map.json", "[1]")  # once an AttributeError in the run report
    bundle.build(tmp_path / "run", tmp_path / "out")
    assert (tmp_path / "out" / "viewer.sqlite").is_file()


# ---- a phone run read back ----------------------------------------------------------------------------------------

def test_phone_run_with_a_deeply_nested_summary_is_not_a_phone_run(tmp_path):
    assert process.is_phone_run(phone_run(tmp_path, phone=DEEP)) is False  # once a RecursionError


def test_combined_bundle_from_a_phone_summary_whose_profile_is_a_list_is_built(tmp_path):
    (tmp_path / "run").mkdir()
    phone = phone_run(tmp_path / "phone", phone={**PHONE, "profile": [1]})  # once an AttributeError
    bundle.build(tmp_path / "run", tmp_path / "out", phone_dir=phone)
    assert (tmp_path / "out" / "viewer.sqlite").is_file()


def test_combined_bundle_from_a_phone_run_with_a_csv_cell_past_the_limit_is_refused_by_name(tmp_path):
    (tmp_path / "run").mkdir()
    phone = phone_run(tmp_path / "phone", records=RECORDS + "1,a,app,c,/data/x,s,1,,," + "A" * 200000 + ",{},{},[]\n")
    with pytest.raises(bundle.BundleError, match="the phone run in phone cannot be read"):  # once a csv.Error
        bundle.build(tmp_path / "run", tmp_path / "out", phone_dir=phone)


def test_phone_records_with_nested_or_wrongly_typed_json_cells_read_as_empty(tmp_path):
    rows = (RECORDS + '1,a,app,c,/data/x,s,1,,,sum,' + "[" * 100000 + ',{},[]\n'
            + '2,a,app,c,/data/x,s,1,,,sum,{},"[1,2]",{}\n')
    found = process.read_records(phone_run(tmp_path, records=rows))  # once a RecursionError
    assert [(row["fields"], row["match"], row["sensitive"]) for row in found] == [({}, {}, []), ({}, {}, [])]


def test_link_values_that_are_not_lists_of_text_are_left_out():
    links = load_links()
    kind = next(iter(links.kinds))
    assert combine.link([(1, {kind: 5}), (2, {kind: [5, None]})], [], links) == []  # once a TypeError


def test_partial_linking_of_stored_values_that_share_a_window_tests_each_pair_once():
    links = load_links()
    stored = [(i, {"text": ["a" * 12 + f" unique tail number {i:06d}"]}) for i in range(200)]
    ram = [(i, "sms", {"text": "a" * 3000 + f" x{i}"}) for i in range(5)]
    began = time.perf_counter()
    combine.link(stored, ram, links)
    assert time.perf_counter() - began < 3  # 6.4 s before, and squared with the length of the RAM value


def test_stored_time_of_infinity_is_no_time():
    assert readers.convert_time("inf", "unix_s") == "" and readers.convert_time("1e400", "unix_ms") == ""


def test_storage_indicators_do_not_open_a_saved_copy_outside_the_phone_run(tmp_path):
    put(tmp_path / "secret.txt", "contact evil.example.org now")
    phone = phone_run(tmp_path / "phone", files=FILES + "a,/data/x,../secret.txt,1,,,,,\n")
    (tmp_path / "run").mkdir()
    indicators = put(tmp_path / "ind.json", json.dumps({"type": "bundle", "objects": [
        {"type": "indicator", "id": "indicator--1", "pattern_type": "stix",
         "pattern": "[domain-name:value = 'evil.example.org']"}]}))
    document = storage_indicators.run(tmp_path / "run", phone, [str(indicators)])
    assert [row for row in document["rows"] if row["side"] != "not read"] == []  # once a row quoting that file
    assert any("not inside the phone run" in note for note in document["not_read"])


def test_storage_indicators_refuse_a_phone_summary_that_is_a_list_by_name(tmp_path):
    phone = phone_run(tmp_path / "phone", phone=b"[1]")
    (tmp_path / "run").mkdir()
    with pytest.raises(ValueError, match="not the summary a phone run writes"):  # once an AttributeError
        storage_indicators.run(tmp_path / "run", phone, [])


def test_process_id_cell_of_a_superscript_digit_is_not_a_process_id():
    assert not storage_indicators._is_pid(chr(0xB2)) and storage_indicators._is_pid("12")  # int() refuses the first


# ---- the phone's own files ----------------------------------------------------------------------------------------

def _profile():
    return parse_profile({"format": "unbreakableforensics-phone-profile/1", "name": "t", "artefacts": [
        {"id": "f", "kind": "folder", "paths": ["/data/data/com.x"]},
        {"id": "one", "kind": "file", "paths": ["/data/misc/one.bin"]}]}, "p.json", "0" * 64)


def _tar(path, members):
    with tarfile.open(path, "w", format=tarfile.GNU_FORMAT) as archive:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return path


def test_phone_archive_cut_inside_a_member_is_refused_by_name(tmp_path):
    path = _tar(tmp_path / "phone.tar", [("data/misc/one.bin", b"A" * 100000)])
    path.write_bytes(path.read_bytes()[:5000])
    with pytest.raises(process.ProcessError, match="cannot be listed to its end"):  # once a tarfile.ReadError
        process.index_source(path)


def test_two_phone_files_whose_names_differ_only_in_case_are_recorded_not_a_crash(tmp_path):
    path = _tar(tmp_path / "phone.tar", [("data/data/com.x/a:b", b"one"), ("data/data/com.x/a_b", b"two")])
    summary = process.process(path, tmp_path / "out", _profile(), report=False)  # once a FileExistsError
    assert summary["files_taken"] == 1 and any("not taken" in problem for problem in summary["problems"])


def test_phone_profile_with_a_table_name_that_is_a_number_is_refused_by_name(tmp_path):
    for tables in ([{"table": 5}], [{"query": 5}], 5):
        document = {"format": "unbreakableforensics-phone-profile/1", "artefacts": [
            {"id": "a", "kind": "sqlite", "paths": ["/data/x.db"], "tables": tables}]}
        with pytest.raises(ProfileError):  # once a TypeError
            load_profile(put(tmp_path / "p.json", json.dumps(document)))


def _artefact(record=""):
    return parse_profile({"format": "unbreakableforensics-phone-profile/1", "name": "t", "artefacts": [
        {"id": "x", "kind": "xml", "paths": ["/data/x.xml"], **({"reader": {"record": record}} if record else {})}]},
        "p.json", "0" * 64).artefacts[0]


def test_xml_value_nested_forty_deep_is_read_once_per_level(tmp_path):
    text = "<r><v name='n'>" + "<b><c>x</c>" * 40 + "</b>" * 40 + "</v></r>"
    began = time.perf_counter()
    result = readers.read_xml(put(tmp_path / "x.xml", text), "/data/x.xml", _artefact())
    assert time.perf_counter() - began < 2  # two reads of every child: 2**40 calls before
    assert result.records[0].fields["value"] == " ".join(["x"] * 40)


def test_xml_value_nested_five_thousand_deep_reads_as_empty_without_recursion_error(tmp_path):
    text = "<r><v name='n'>" + "<b>" * 5000 + "x" + "</b>" * 5000 + "</v></r>"
    result = readers.read_xml(put(tmp_path / "x.xml", text), "/data/x.xml", _artefact())  # once a RecursionError
    assert result.records[0].fields["value"] == ""


def test_xml_in_utf16_is_refused_before_its_doctype_can_hide(tmp_path):
    text = '<?xml version="1.0" encoding="UTF-16"?><\x21DOCTYPE r [<\x21ENTITY a "aaaa">]><r>&a;</r>'
    result = readers.read_xml(put(tmp_path / "x.xml", text.encode("utf-16")), "/data/x.xml", _artefact())
    assert result.records == [] and "not UTF-8" in result.problems[0]  # once parsed, entity and all


def test_binary_xml_nested_past_the_depth_limit_is_refused_by_name():
    data = abx.MAGIC + (bytes([abx.START_TAG | abx.TYPE_STRING_INTERNED]) + b"\xff\xff\x00\x01a") * 300
    with pytest.raises(abx.AbxError, match="more than 256 deep"):
        abx.read(data)


def test_binary_xml_with_two_hundred_thousand_text_pieces_is_joined_once():
    piece = bytes([abx.TEXT | abx.TYPE_STRING]) + struct.pack(">H", 8) + b"abcdefgh"
    data = (abx.MAGIC + bytes([abx.START_TAG | abx.TYPE_STRING_INTERNED]) + b"\xff\xff\x00\x01a" + piece * 200000)
    began = time.perf_counter()
    root = abx.read(data)
    assert time.perf_counter() - began < 5 and len(root.text) == 1600000  # each piece once copied all before it


# ---- logs ---------------------------------------------------------------------------------------------------------

def test_case_log_lines_that_are_not_entries_are_problems_not_tracebacks(tmp_path):
    lines = [b"[]", DEEP, b'{"seq": null}', b'{"seq": Infinity}', b'{"seq": "x"}', b'{"seq": ' + b"9" * 10000 + b"}",
             b"\xff\xfe"]
    put(tmp_path / "case_log.jsonl", b"\n".join(lines) + b"\n")
    ok, problems, count = caselog.verify(tmp_path)  # once seven different exceptions
    assert not ok and count == 7 and len(problems) >= 7


def test_case_log_whose_last_line_is_damaged_refuses_a_new_entry_by_name(tmp_path):
    put(tmp_path / "case_log.jsonl", b"5\n")
    with pytest.raises(ValueError, match="is damaged"):  # once a TypeError
        caselog.CaseLog(tmp_path).append("note")
    assert (tmp_path / "case_log.jsonl").read_bytes() == b"5\n"


def test_acquisition_log_that_is_not_utf8_or_is_deeply_nested_breaks_the_chain_at_line_one(tmp_path):
    for data in (b"\xff\xfe\n", DEEP + b"\n"):
        entries, problems = acqlog.read_entries(put(tmp_path / "log.jsonl", data))  # once UnicodeDecodeError
        assert entries == [] and "line 1 breaks the chain" in problems[0]


def test_acquisition_log_chunk_with_a_length_that_is_text_is_refused_as_out_of_order(tmp_path):
    log = acqlog.AcquisitionLog(tmp_path / "acquisition_log.jsonl")
    log.append("chunk", chunk=0, offset=0, length="16", sha256="00")
    image = put(tmp_path / "image.lime", b"x" * 16)
    result = acqlog.verify(image)  # once a TypeError comparing text with a number
    assert any("out of order at chunk 0" in problem for problem in result["problems"])


def test_smear_page_kinds_from_a_page_runs_file_with_a_bad_address_is_refused_by_name(tmp_path):
    put(tmp_path / "page-runs.csv", PAGE_RUNS + "zz,0x2000,1,anon,\n")
    with pytest.raises(ValueError, match="page-runs.csv in .* is not a RAM map's page runs"):
        smear.PageKinds(tmp_path)


# ---- comparing two runs -------------------------------------------------------------------------------------------

def test_compare_of_a_run_whose_ram_map_is_deeply_nested_is_refused_by_name(tmp_path):
    first = summed(tmp_path / "a", {"ram-map.json": DEEP})
    second = summed(tmp_path / "b", {"ram-map.json": "{}"})
    with pytest.raises(compare.CompareRefused, match="damaged"):  # once a RecursionError
        compare.compare(first, second)


def test_compare_of_a_run_whose_modules_are_a_number_is_refused_by_name(tmp_path):
    first = summed(tmp_path / "a", {"ram-map.json": '{"modules": 5}'})
    second = summed(tmp_path / "b", {"ram-map.json": "{}"})
    with pytest.raises(compare.CompareRefused, match="damaged"):  # once a TypeError
        compare.compare(first, second)


def test_compare_of_four_thousand_rows_with_one_key_numbers_them_in_linear_time():
    rows = [{"pid": "1", "name": "a"} for _ in range(20000)]
    began = time.perf_counter()
    keyed = compare._keyed(rows, ("pid", "name"))
    assert time.perf_counter() - began < 2  # 4,000 rows took 1.35 s in a comparison before, and squared
    assert len(keyed) == 20000 and "pid=1 name=a #20000" in keyed


# ---- exports and imports ------------------------------------------------------------------------------------------

def _export(folder, document):
    put(folder / "runs" / "0x1000.bin", b"\0" * 4096)
    return summed(folder, {"process.json": document if isinstance(document, bytes) else json.dumps(document),
                           "runs/0x1000.bin": b"\0" * 4096})


def test_triage_of_a_region_that_spans_the_whole_address_space_visits_only_the_pages_exported(tmp_path):
    export = _export(tmp_path / "export", {
        "format": triage.EXPORT_FORMAT, "runs": [{"file": "runs/0x1000.bin", "start": "0x1000"}],
        "regions": [{"permissions": "r-x", "start": "0x0", "end": "0xffffffffffffffff"}]})
    began = time.perf_counter()
    document = triage.triage(export)  # once 2**52 steps: it did not return
    assert time.perf_counter() - began < 5 and document["format"] == triage.FORMAT


def test_triage_of_a_deeply_nested_process_json_is_refused_by_name(tmp_path):
    with pytest.raises(triage.TriageRefused, match="export_format_not_supported"):  # once a RecursionError
        triage.triage(_export(tmp_path / "export", DEEP))


def test_triage_leaves_out_region_records_of_the_wrong_type_and_says_so(tmp_path):
    export = _export(tmp_path / "export", {
        "format": triage.EXPORT_FORMAT, "runs": [{"file": "runs/0x1000.bin", "start": "0x1000"}], "image": "x",
        "regions": [5, {"permissions": 5}, {"permissions": "r-x", "start": "zz"}, {"backing_file": 5},
                    {"pages_not_written": "x"}]})
    document = triage.triage(export)  # once TypeError, AttributeError, ValueError or KeyError
    assert any(row["what"] == "5 regions" for row in document["not_analysed"])


def test_handover_from_a_deeply_nested_triage_json_is_refused_by_name(tmp_path):
    folder = summed(tmp_path / "tri", {"triage.json": DEEP})
    with pytest.raises(handover.HandoverRefused, match="export_format_not_supported"):  # once a RecursionError
        handover._triage(folder)


def test_ghidra_results_that_are_deeply_nested_are_not_read(tmp_path):
    put(tmp_path / "output" / "ghidra.json", DEEP)
    assert handover.ghidra_results(tmp_path)["state"].startswith("not read")  # once a RecursionError


def test_job_json_that_is_deeply_nested_or_a_list_is_not_a_prepared_job(tmp_path):
    for data in (DEEP, b"[1]"):
        put(tmp_path / "job.json", data)
        with pytest.raises(handover.HandoverRefused, match="job_not_prepared"):  # RecursionError, AttributeError
            handover.run(tmp_path)


def test_hook_rows_with_a_cell_past_the_csv_limit_are_refused_by_name(tmp_path):
    header = "region,address,result,hook_target,hook_shape,symbol\n"
    put(tmp_path / "kernel-text-differences.csv", header + "t," + "A" * 200000 + "\n")
    with pytest.raises(ValueError, match="cannot be read as CSV"):  # once a csv.Error
        hooktriage.hook_rows(tmp_path)


def test_hook_rows_whose_addresses_are_not_hexadecimal_are_left_out(tmp_path):
    header = "region,address,result,hook_target,hook_shape,symbol\n"
    rows = (f"t,zz,{hooktriage.HOOK},,,\n" f"t,ffffffc008000000,{hooktriage.HOOK},zz,,\n"
            f"t,ffffffc008000000,{hooktriage.HOOK},ffffffc009000000,,\n" f"t\n")
    put(tmp_path / "kernel-text-differences.csv", header + rows)
    assert len(hooktriage.hook_rows(tmp_path)) == 1  # the others once gave ValueError or TypeError in triage


def test_mobsf_report_that_is_deeply_nested_is_refused_by_name(tmp_path):
    with pytest.raises(ValueError, match="is not a MobSF JSON report"):  # once a RecursionError
        mobsf.import_report(put(tmp_path / "r.json", b'{"urls": ' + DEEP), tmp_path / "o.json")


def test_mobsf_report_above_the_size_limit_is_refused_before_it_is_read(tmp_path, monkeypatch):
    monkeypatch.setattr(mobsf, "MAX_REPORT_BYTES", 10)
    with pytest.raises(ValueError, match="above the limit"):
        mobsf.import_report(put(tmp_path / "r.json", b'{"urls": []}'), tmp_path / "o.json")


def test_process_dump_file_named_with_a_two_hundred_digit_address_is_not_a_range(tmp_path):
    put(tmp_path / "dump" / ("0x" + "f" * 200 + "_dump.data"), b"abc")
    with pytest.raises(procdump.ImportRefused):  # once an OSError writing a name too long for the disk
        procdump.import_dump(tmp_path / "dump", tmp_path / "out", "t", None)


def test_memfetch_range_starting_past_64_bits_is_refused_by_name(tmp_path):
    put(tmp_path / "dump" / "mfetch.lst", "[000] mem-000.bin:\n" + "f" * 5000 + "-" + "f" * 5001 + " rw-p\n")
    put(tmp_path / "dump" / "mem-000.bin", b"abc")
    with pytest.raises(procdump.ImportRefused, match="outside a 64-bit"):
        procdump.import_dump(tmp_path / "dump", tmp_path / "out", "t", None)


# ---- pulled files -------------------------------------------------------------------------------------------------

PULL_HEADER = "phone_path,a,b,c,local_path,d,e,f,result,g\n"


def test_pull_table_row_whose_local_path_leaves_the_pull_folder_is_not_followed(tmp_path):
    put(tmp_path / "outside.so", b"x")
    put(tmp_path / "pull" / "files" / "libx.so", b"x")
    put(tmp_path / "pull" / "pull.csv", PULL_HEADER + "/data/a.so,,,,../outside.so,1,,,match,\n"
        "/data/b.so,,,,files/libx.so,1,,,match,\n")
    assert list(nativelibs._pulled(tmp_path / "pull")) == ["/data/b.so"]  # once both, the first outside the folder


def test_apk_entry_marked_encrypted_is_not_compared_and_says_why(tmp_path):
    name = "lib/arm64-v8a/libx.so"
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(zipfile.ZipInfo(name), b"A" * 100)
    raw = bytearray(buffer.getvalue())
    raw[6] |= 1  # the local header's flag bits: encrypted
    central = raw.index(b"PK\x01\x02")
    raw[central + 8] |= 1
    digest, _stored, reason = nativelibs.entry_sha256(put(tmp_path / "base.apk", bytes(raw)), name)
    assert digest is None and "could not be read (RuntimeError)" in reason  # once the RuntimeError itself


# ---- seeded mutations of a valid input: read, or refused by the reader's own error --------------------------------

def _mutations(valid: bytes, seed: int, rounds: int):
    import random

    rng = random.Random(seed)
    for cut in range(0, len(valid), max(1, len(valid) // 64)):
        yield valid[:cut]
    for _ in range(rounds):
        data = bytearray(valid)
        for _ in range(rng.randint(1, 4)):
            data[rng.randrange(len(data))] = rng.choice((0, 1, 0x7F, 0x80, 0xFF, rng.randrange(256)))
        yield bytes(data)


def test_binary_xml_cut_or_with_bytes_changed_is_read_or_refused_by_name():
    import xml.etree.ElementTree as ET

    root = ET.Element("settings", {"version": "3"})
    for index in range(20):
        ET.SubElement(root, "setting", {"id": str(index), "name": f"name{index}", "value": "true", "big": str(2**40)})
    began = time.perf_counter()
    for data in _mutations(abx.encode(root), 2026, 3000):
        try:
            abx.read(data)
        except abx.AbxError:
            pass
    assert time.perf_counter() - began < 20


def _elf_with_symbols() -> bytes:
    """A 64-bit ELF file with one load segment, a .symtab of three function symbols and its string table."""
    strings = b"\0alpha\0beta\0gamma\0"
    symbols = bytes(24) + b"".join(struct.pack("<IBBHQQ", name, 2, 0, 1, 0x1000 + 16 * i, 16)
                                   for i, name in enumerate((1, 7, 12)))
    program = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x1000, 0x1000, 0x400, 0x400, 0x1000)
    body = program + symbols + strings
    symtab_at, strtab_at = 64 + 56, 64 + 56 + len(symbols)
    sections_at = 64 + len(body)
    sections = (bytes(64)
                + struct.pack("<IIQQQQIIQQ", 0, 2, 0, 0, symtab_at, len(symbols), 2, 0, 8, 24)
                + struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, strtab_at, len(strings), 0, 0, 1, 0))
    header = (b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 3, 183, 1, 0, 64, sections_at, 0,
                                                              64, 56, 1, 64, 3, 0))
    return header + body + sections


def test_elf_file_symbols_cut_or_with_bytes_changed_are_read_or_given_a_reason():
    from unbreakableforensics.reverse import elffile

    valid = _elf_with_symbols()
    assert [name for _lo, _hi, name in elffile.read(valid).functions] == ["alpha", "beta", "gamma"]
    began = time.perf_counter()
    for data in _mutations(valid, 2026, 3000):
        found = elffile.read(data)  # this reader has no error class: a file it cannot use gives a reason
        assert found.functions or found.reason
        elffile.page_functions(found, 0)
    assert time.perf_counter() - began < 20


def test_acquisition_log_cut_or_with_bytes_changed_is_checked_without_a_traceback(tmp_path):
    log = acqlog.AcquisitionLog(tmp_path / "acquisition_log.jsonl")
    image = put(tmp_path / "image.lime", b"x" * 64)
    for index in range(4):
        log.append("chunk", chunk=index, offset=16 * index, length=16, sha256=hashlib.sha256(b"x" * 16).hexdigest())
    valid = (tmp_path / "acquisition_log.jsonl").read_bytes()
    assert acqlog.verify(image)["chunks_checked"] == 4
    began = time.perf_counter()
    for data in _mutations(valid, 2026, 300):
        (tmp_path / "acquisition_log.jsonl").write_bytes(data)
        acqlog.verify(image)
        caselog.verify(tmp_path / "acquisition_log.jsonl")
    assert time.perf_counter() - began < 30
