"""Indicator matcher on rows (invented values only; nothing here is a real indicator)."""

from __future__ import annotations

import json

from unbreakableforensics import indicator_file as inf
from unbreakableforensics import indicator_match as im


def make_file(patterns, name="list.stix2", collection=None):
    objects = []
    for n, pattern in enumerate(patterns, 1):
        objects.append({"type": "indicator", "id": "indicator--%04d" % n, "pattern": pattern,
                        "pattern_type": "stix"})
        if collection:
            objects.append({"type": "relationship", "id": "relationship--%04d" % n,
                            "relationship_type": "indicates", "source_ref": "indicator--%04d" % n,
                            "target_ref": "malware--0001"})
    if collection:
        objects.append({"type": "malware", "id": "malware--0001", "name": collection})
    doc = {"type": "bundle", "id": "bundle--0001", "objects": objects}
    return inf.parse_indicator_bytes(json.dumps(doc).encode("utf-8"), file_name=name)


def run(patterns, records, **kw):
    return im.match_records(records, [make_file(patterns, **kw)])


def rec(pid=10, name="", comm="", exe="", mapped=(), opened=()):
    return im.ProcessRecord(pid=pid, name=name, comm=comm, exe_path=exe, mapped_files=tuple(mapped),
                            open_files=tuple(opened))


def bases(result):
    return sorted((h.basis, h.subject) for h in result.hits)


def test_package_in_process_name():
    result = run(["[app:id='com.example.bad']"], [rec(name="com.example.bad")])
    assert bases(result) == [("process name", "process name")]
    assert result.hits[0].note == im.NAME_ONLY_NOTE


def test_package_in_process_name_with_service_suffix():
    result = run(["[app:id='com.example.bad']"], [rec(name="com.example.bad:service")])
    assert bases(result) == [("process name", "process name")]


def test_package_folder_in_exe_path_data_data():
    result = run(["[app:id='com.example.bad']"], [rec(exe="/data/data/com.example.bad/files/run")])
    assert bases(result) == [("package folder in a path", "exe_path")]
    assert result.hits[0].strength == "stronger"


def test_package_folder_in_mapped_file_data_user():
    result = run(["[app:id='com.example.bad']"], [rec(mapped=["/data/user/0/com.example.bad/code_cache/x.so"])])
    assert bases(result) == [("package folder in a path", "mapped file")]


def test_package_folder_in_open_file_data_user_de():
    result = run(["[app:id='com.example.bad']"], [rec(opened=["/data/user_de/0/com.example.bad/db/x.db"])])
    assert bases(result) == [("package folder in a path", "open file")]


def test_package_code_folder_with_suffix():
    result = run(["[app:id='com.example.bad']"], [rec(mapped=["/data/app/com.example.bad-1/base.apk"])])
    assert bases(result) == [("package folder in a path", "mapped file")]


def test_package_code_folder_under_random_directory():
    result = run(["[app:id='com.example.bad']"],
                 [rec(mapped=["/data/app/~~abc==/com.example.bad-xyz==/base.apk"])])
    assert bases(result) == [("package folder in a path", "mapped file")]


def test_package_longer_name_that_starts_with_value_is_no_hit():
    result = run(["[app:id='com.example.bad']"],
                 [rec(name="com.example.badder", exe="/data/data/com.example.badder/x",
                      mapped=["/data/app/com.example.badder-1/base.apk"])])
    assert result.hits == []


def test_package_value_that_is_a_prefix_of_a_component_is_no_hit():
    result = run(["[app:id='com.example']"], [rec(mapped=["/data/app/com.example.bad-1/base.apk"])])
    assert result.hits == []


def test_package_outside_the_known_layouts_is_no_hit():
    result = run(["[app:id='com.example.bad']"], [rec(mapped=["/sdcard/com.example.bad/x"])])
    assert result.hits == []


def test_package_differs_only_in_case_in_name():
    result = run(["[app:id='com.example.bad']"], [rec(name="Com.Example.Bad")])
    assert bases(result) == [("differs only in case", "process name")]
    assert result.hits[0].strength == "weaker"


def test_package_differs_only_in_case_in_path():
    result = run(["[app:id='com.example.bad']"], [rec(exe="/data/data/COM.example.bad/x")])
    assert bases(result) == [("differs only in case", "exe_path")]


def test_package_exact_match_has_no_case_only_hit():
    result = run(["[app:id='com.example.bad']"], [rec(name="com.example.bad")])
    assert [h.basis for h in result.hits] == ["process name"]


def test_package_two_indicators_differing_only_in_case_give_both_kinds():
    result = run(["[app:id='com.example.bad']", "[app:id='Com.Example.Bad']"], [rec(name="com.example.bad")])
    assert sorted(h.basis for h in result.hits) == ["differs only in case", "process name"]


def test_process_name_exact_comm():
    result = run(["[process:name='badproc']"], [rec(comm="badproc")])
    assert bases(result) == [("exact", "comm")]


def test_process_name_exact_last_part_of_name():
    result = run(["[process:name='badproc']"], [rec(name="/system/bin/badproc")])
    assert bases(result) == [("exact", "name")]


def test_process_name_exact_last_part_of_exe_path():
    result = run(["[process:name='badproc']"], [rec(exe="/data/local/tmp/badproc")])
    assert bases(result) == [("exact", "exe_path")]


def test_process_name_is_case_sensitive():
    result = run(["[process:name='badproc']"], [rec(comm="BadProc")])
    assert result.hits == []


def test_process_name_truncated_at_fifteen_bytes():
    value = "averylongprocessname"
    result = run(["[process:name='%s']" % value], [rec(comm=value[:15])])
    assert bases(result) == [("truncated", "comm")]
    assert result.hits[0].note == im.TRUNCATED_NOTE


def test_process_name_shorter_comm_is_not_truncated_match():
    value = "averylongprocessname"
    result = run(["[process:name='%s']" % value], [rec(comm=value[:14])])
    assert result.hits == []


def test_process_name_fifteen_byte_comm_with_other_text_is_no_hit():
    result = run(["[process:name='averylongprocessname']"], [rec(comm="averylongprocesX")])
    assert result.hits == []


def test_process_name_fifteen_byte_value_is_exact_not_truncated():
    result = run(["[process:name='exactlyfifteenxx']"], [rec(comm="exactlyfifteenxx")])
    assert bases(result) == [("exact", "comm")]


def test_file_path_whole():
    result = run(["[file:path='/data/local/tmp/bad.bin']"], [rec(exe="/data/local/tmp/bad.bin")])
    assert bases(result) == [("whole path", "exe_path")]


def test_file_path_folder():
    result = run(["[file:path='/data/local/tmp']"], [rec(mapped=["/data/local/tmp/bad.so"])])
    assert bases(result) == [("folder the path is inside", "mapped file")]


def test_file_path_folder_with_trailing_slash_in_value():
    result = run(["[file:path='/data/local/tmp/']"], [rec(opened=["/data/local/tmp/bad.log"])])
    assert bases(result) == [("folder the path is inside", "open file")]


def test_file_path_near_miss_inside_a_component_is_no_hit():
    result = run(["[file:path='/data/local/tm']"], [rec(exe="/data/local/tmp/bad.bin")])
    assert result.hits == []


def test_file_path_longer_component_is_no_hit():
    result = run(["[file:path='/data/local/tmp/bad']"], [rec(exe="/data/local/tmp/bad.bin")])
    assert result.hits == []


def test_file_path_is_case_sensitive():
    result = run(["[file:path='/data/local/tmp/bad.bin']"], [rec(exe="/data/local/TMP/bad.bin")])
    assert result.hits == []


def test_file_path_root_folder_value_matches_nothing():
    result = run(["[file:path='/']"], [rec(exe="/data/local/tmp/bad.bin")])
    assert result.hits == []


def test_file_name_whole_component():
    result = run(["[file:name='bad.bin']"], [rec(mapped=["/data/local/tmp/bad.bin"])])
    assert bases(result) == [("file name", "mapped file")]


def test_file_name_near_miss_is_no_hit():
    result = run(["[file:name='bad.bin']"], [rec(mapped=["/data/local/tmp/notbad.bin", "/x/bad.bin.old"])])
    assert result.hits == []


def test_unknown_exe_path_is_counted_for_path_kinds():
    result = run(["[file:path='/x/y']", "[file:name='y']"], [rec(pid=7, exe="unknown: not read from this image")])
    assert result.hits == []
    assert sorted((u.pid, u.kind) for u in result.unknown) == [(7, "file:name"), (7, "file:path")]


def test_not_read_sentence_is_never_compared():
    result = run(["[file:name='not read']"], [rec(exe="not read")])
    assert result.hits == []
    assert [u.kind for u in result.unknown] == ["file:name"]


def test_empty_exe_path_is_unknown():
    result = run(["[file:name='y']"], [rec(pid=3, exe="")])
    assert [(u.pid, u.kind) for u in result.unknown] == [(3, "file:name")]


def test_known_exe_path_is_not_unknown():
    result = run(["[file:name='y']"], [rec(exe="/x/z")])
    assert result.unknown == []


def test_unknown_name_is_counted_for_process_and_package_kinds():
    result = run(["[process:name='p']", "[app:id='a.b']"], [rec(pid=4)])
    assert sorted((u.pid, u.kind) for u in result.unknown) == [(4, "app:id"), (4, "process:name")]


def test_no_unknown_when_no_indicator_of_that_kind():
    result = run(["[process:name='p']"], [rec(pid=4, name="q", comm="q", exe="")])
    assert result.unknown == []


def test_checked_kinds_are_marked_checked():
    result = run(["[app:id='a.b']", "[process:name='p']", "[file:path='/x']", "[file:name='y']"], [])
    assert {s.kind: s.state for s in result.kind_states} == {
        "app:id": im.CHECKED, "process:name": im.CHECKED, "file:path": im.CHECKED, "file:name": im.CHECKED}


def test_text_kinds_are_not_checked_with_a_reason():
    result = run(["[domain-name:value='bad.example']", "[ipv4-addr:value='" + ".".join(["192", "0", "2", "1"]) + "']"], [])
    states = {s.kind: s for s in result.kind_states}
    assert states["domain-name:value"].state == im.NOT_CHECKED
    assert states["ipv4-addr:value"].state == im.NOT_CHECKED
    assert states["domain-name:value"].reason


def test_hash_kinds_are_not_checked():
    result = run(["[file:hashes.sha256='%s']" % ("a" * 64), "[file:hashes.md5='%s']" % ("b" * 32)], [])
    assert all(s.state == im.NOT_CHECKED for s in result.kind_states)


def test_certificate_and_property_kinds_are_not_checked():
    result = run(["[app:cert.sha256='%s']" % ("a" * 64), "[android-property:name='x.y']",
                  "[configuration-profile:id='p']", "[url:value='http://bad.example/']",
                  "[email-addr:value='a" + chr(64) + "bad.example']"], [])
    assert len(result.kind_states) == 5
    assert all(s.state == im.NOT_CHECKED and s.reason for s in result.kind_states)


def test_not_checked_kind_gives_no_hit_even_when_text_is_present():
    result = run(["[domain-name:value='bad.example']"], [rec(name="bad.example", exe="/bad.example")])
    assert result.hits == []


def test_kind_state_counts_indicators_loaded():
    result = run(["[app:id='a.b']", "[app:id='c.d']"], [])
    assert result.kind_states[0].indicators == 2


def test_hit_wording_says_investigate_not_proof():
    result = run(["[app:id='com.example.bad']"], [rec(name="com.example.bad")])
    assert result.hits[0].wording.startswith("An indicator to investigate, not proof.")
    assert "does not show that the phone is compromised" in result.hits[0].wording


def test_hit_names_file_and_collection():
    result = run(["[app:id='com.example.bad']"], [rec(name="com.example.bad")], collection="Invented Family")
    hit = result.hits[0]
    assert hit.listed == "listed in list.stix2 under Invented Family"
    assert hit.collections == ("Invented Family",)
    assert len(hit.indicator_file_sha256) == 64


def test_hit_without_collection_says_so():
    result = run(["[app:id='com.example.bad']"], [rec(name="com.example.bad")])
    assert result.hits[0].listed == "listed in list.stix2 (no collection named)"


def test_summary_with_hits_carries_the_wording():
    result = run(["[app:id='com.example.bad']"], [rec(name="com.example.bad")])
    assert result.summary().startswith("1 hit(s). An indicator to investigate, not proof.")


def test_summary_without_hits_is_not_a_clean_result():
    result = run(["[app:id='com.example.bad']", "[domain-name:value='bad.example']", "[url:value='http://x.example/']"],
                 [rec(name="other")])
    text = result.summary()
    assert "not a clean result" in text
    assert "2 kinds were not checked" in text
    assert "zram is not decompressed" in text


def test_two_indicator_files_each_named_in_hits():
    first = make_file(["[app:id='com.example.bad']"], name="one.stix2")
    second = make_file(["[app:id='com.example.bad']"], name="two.json")
    result = im.match_records([rec(name="com.example.bad")], [first, second])
    assert sorted(h.indicator_file for h in result.hits) == ["one.stix2", "two.json"]


def test_same_hit_is_not_repeated_for_one_process():
    result = run(["[file:name='bad.bin']"], [rec(mapped=["/x/bad.bin", "/x/bad.bin"])])
    assert len(result.hits) == 1


def test_hits_name_the_process_and_the_matched_text():
    result = run(["[file:name='bad.bin']"], [rec(pid=42, name="app", mapped=["/x/bad.bin"])])
    assert (result.hits[0].pid, result.hits[0].process_name, result.hits[0].matched_text) == (42, "app", "/x/bad.bin")


def test_no_records_gives_no_hits_and_counts_zero_processes():
    result = run(["[app:id='a.b']"], [])
    assert result.hits == [] and result.processes == 0


def test_no_association_by_proximity_each_hit_is_its_own_record():
    result = run(["[app:id='com.example.bad']", "[file:name='bad.bin']"],
                 [rec(pid=1, name="com.example.bad"), rec(pid=2, mapped=["/x/bad.bin"])])
    assert sorted((h.pid, h.kind) for h in result.hits) == [(1, "app:id"), (2, "file:name")]


def test_path_unknown_helper():
    assert im.path_unknown("") and im.path_unknown("Unknown: x") and im.path_unknown("not read: y")
    assert not im.path_unknown("/system/bin/sh")


def test_module_source_is_ascii():
    with open(im.__file__, "rb") as handle:
        handle.read().decode("ascii")
