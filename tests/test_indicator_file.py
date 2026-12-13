"""Indicator file parser (invented values only; nothing here is a real indicator)."""

from __future__ import annotations

import hashlib
import json

import pytest

from unbreakableforensics import indicator_file as inf

SHA = "a" * 64


def indicator(n, pattern, pattern_type="stix"):
    return {"type": "indicator", "spec_version": "2.1", "id": "indicator--%04d" % n,
            "pattern": pattern, "pattern_type": pattern_type, "valid_from": "2026-01-01T00:00:00Z"}


def bundle(objects):
    return {"type": "bundle", "id": "bundle--0001", "objects": objects}


def to_bytes(doc):
    return json.dumps(doc).encode("utf-8")


def parse_one(pattern, **kw):
    """Parse a bundle with one indicator and one valid second indicator, so the file is never empty."""
    doc = bundle([indicator(1, pattern, **kw), indicator(2, "[app:id='com.example.keep']")])
    return inf.parse_indicator_bytes(to_bytes(doc))


def refusal(data, **kw):
    with pytest.raises(inf.IndicatorFileError) as caught:
        inf.parse_indicator_bytes(data, **kw)
    return caught.value.code


def test_valid_bundle_reads_each_kind():
    doc = bundle([
        indicator(1, "[app:id='com.example.one']"),
        indicator(2, "[domain-name:value='bad.example']"),
        indicator(3, "[file:path='/data/local/tmp/x']"),
        indicator(4, "[file:name='x.bin']"),
        indicator(5, "[process:name='evilproc']"),
        indicator(6, "[ipv4-addr:value='" + ".".join(["192", "0", "2", "7"]) + "']"),
        indicator(7, "[file:hashes.sha256='%s']" % SHA),
    ])
    result = inf.parse_indicator_bytes(to_bytes(doc), file_name="/some/folder/list.stix2")
    assert result.file_name == "list.stix2"
    assert len(result.indicators) == 7
    assert result.counts_by_kind["app:id"] == 1
    assert result.counts_by_kind["file:hashes.sha256"] == 1
    assert result.skipped == {}


def test_hash_is_of_the_bytes_parsed():
    data = to_bytes(bundle([indicator(1, "[app:id='com.example.one']")]))
    assert inf.parse_indicator_bytes(data).sha256 == hashlib.sha256(data).hexdigest()
    assert inf.parse_indicator_bytes(data).size == len(data)


def test_load_from_disk_gives_same_hash(tmp_path):
    data = to_bytes(bundle([indicator(1, "[app:id='com.example.one']")]))
    path = tmp_path / "list.json"
    path.write_bytes(data)
    result = inf.load_indicator_file(str(path))
    assert result.sha256 == hashlib.sha256(data).hexdigest()
    assert result.file_name == "list.json"


def test_quoted_hash_spelling_is_accepted():
    result = parse_one("[file:hashes.'SHA-256' = '%s']" % SHA.upper())
    kinds = [i.kind for i in result.indicators]
    assert "file:hashes.sha256" in kinds
    assert [i.value for i in result.indicators if i.kind == "file:hashes.sha256"] == [SHA]


def test_spaces_around_equals_are_accepted():
    result = parse_one("[ app:id = 'com.example.spaced' ]")
    assert "com.example.spaced" in [i.value for i in result.indicators]


def test_domain_is_stored_lower_case():
    result = parse_one("[domain-name:value='Bad.EXAMPLE']")
    assert "bad.example" in [i.value for i in result.indicators]


def test_collection_from_relationship_and_malware():
    doc = bundle([
        indicator(1, "[app:id='com.example.one']"),
        {"type": "malware", "id": "malware--0001", "name": "Invented Family", "is_family": True},
        {"type": "relationship", "id": "relationship--0001", "relationship_type": "indicates",
         "source_ref": "indicator--0001", "target_ref": "malware--0001"},
    ])
    result = inf.parse_indicator_bytes(to_bytes(doc))
    assert result.indicators[0].collections == ("Invented Family",)


def test_collection_from_report_object_refs():
    doc = bundle([
        indicator(1, "[app:id='com.example.one']"),
        {"type": "report", "id": "report--0001", "name": "Invented Report", "object_refs": ["indicator--0001"]},
    ])
    result = inf.parse_indicator_bytes(to_bytes(doc))
    assert result.indicators[0].collections == ("Invented Report",)


def test_indicator_tied_to_nothing_has_no_collection():
    result = inf.parse_indicator_bytes(to_bytes(bundle([indicator(1, "[app:id='com.example.one']")])))
    assert result.indicators[0].collections == ()


def test_long_collection_name_is_cut_and_marked():
    doc = bundle([
        indicator(1, "[app:id='com.example.one']"),
        {"type": "malware", "id": "malware--0001", "name": "N" * 500},
        {"type": "relationship", "id": "relationship--0001", "relationship_type": "indicates",
         "source_ref": "indicator--0001", "target_ref": "malware--0001"},
    ])
    name = inf.parse_indicator_bytes(to_bytes(doc)).indicators[0].collections[0]
    assert name.endswith(inf.CUT_MARK)
    assert len(name) == inf.MAX_NAME_CHARS + len(inf.CUT_MARK)


def test_collection_name_control_characters_become_spaces():
    doc = bundle([
        indicator(1, "[app:id='com.example.one']"),
        {"type": "malware", "id": "malware--0001", "name": "Two\nLines\x00"},
        {"type": "relationship", "id": "relationship--0001", "relationship_type": "indicates",
         "source_ref": "indicator--0001", "target_ref": "malware--0001"},
    ])
    assert inf.parse_indicator_bytes(to_bytes(doc)).indicators[0].collections == ("Two Lines",)


def test_duplicates_are_counted_once_and_counted():
    doc = bundle([indicator(1, "[app:id='com.example.one']"), indicator(2, "[app:id='com.example.one']")])
    result = inf.parse_indicator_bytes(to_bytes(doc))
    assert len(result.indicators) == 1
    assert result.duplicates == 1


def test_other_object_types_are_ignored_and_counted():
    doc = bundle([indicator(1, "[app:id='com.example.one']"),
                  {"type": "identity", "id": "identity--0001", "name": "x"},
                  {"type": "marking-definition", "id": "marking-definition--0001"}])
    result = inf.parse_indicator_bytes(to_bytes(doc))
    assert result.ignored_objects == 2
    assert result.skipped == {}


def test_refusal_not_a_regular_file_for_a_folder(tmp_path):
    with pytest.raises(inf.IndicatorFileError) as caught:
        inf.load_indicator_file(str(tmp_path))
    assert caught.value.code == "not_a_regular_file"


def test_refusal_not_a_regular_file_for_a_missing_path(tmp_path):
    with pytest.raises(inf.IndicatorFileError) as caught:
        inf.load_indicator_file(str(tmp_path / "missing.json"))
    assert caught.value.code == "not_a_regular_file"


def test_refusal_too_large_from_disk(tmp_path):
    path = tmp_path / "big.json"
    path.write_bytes(b" " * 200)
    with pytest.raises(inf.IndicatorFileError) as caught:
        inf.load_indicator_file(str(path), max_bytes=100)
    assert caught.value.code == "too_large"


def test_refusal_too_large_from_bytes():
    assert refusal(b" " * 200, max_bytes=100) == "too_large"


def test_default_limits_are_the_designs_recommended_values():
    assert inf.MAX_BYTES == 64 * 1024 * 1024
    assert inf.MAX_OBJECTS == 500000
    assert inf.MAX_VALUE_CHARS == 2048


def test_refusal_not_utf8():
    assert refusal(b'{"type": "bundle", "objects": [\xff\xfe]}') == "not_utf8"


def test_refusal_not_json():
    assert refusal(b"this is not json") == "not_json"


def test_refusal_empty_file_is_not_json():
    assert refusal(b"") == "not_json"


def test_refusal_nan_is_not_json():
    assert refusal(b'{"type": "bundle", "objects": [], "x": NaN}') == "not_json"


def test_refusal_infinity_is_not_json():
    assert refusal(b'{"type": "bundle", "objects": [], "x": Infinity}') == "not_json"


def test_refusal_truncated_at_several_points_never_crashes():
    data = to_bytes(bundle([indicator(1, "[app:id='com.example.one']"), indicator(2, "[app:id='com.example.two']")]))
    for cut in (1, 10, 40, len(data) // 2, len(data) - 1):
        code = refusal(data[:cut])
        assert code in ("not_json", "not_utf8")


def test_refusal_truncated_inside_a_multibyte_character():
    data = to_bytes(bundle([indicator(1, "[app:id='com.example.one']")])).replace(b"valid_from", ("valid_fr" + chr(246) + "m").encode())
    cut = data.index(chr(246).encode()) + 1
    assert refusal(data[:cut]) in ("not_utf8", "not_json")


def test_refusal_deeply_nested_arrays():
    data = b"[" * 200000 + b"]" * 200000
    assert refusal(data) == "nested_too_deeply"


def test_refusal_deeply_nested_objects():
    data = b'{"a":' * 200000 + b"1" + b"}" * 200000
    assert refusal(data) == "nested_too_deeply"


def test_refusal_not_a_bundle_for_a_list():
    assert refusal(b"[]") == "not_a_bundle"


def test_refusal_not_a_bundle_for_wrong_type():
    assert refusal(to_bytes({"type": "indicator", "objects": []})) == "not_a_bundle"


def test_refusal_not_a_bundle_when_objects_is_not_a_list():
    assert refusal(to_bytes({"type": "bundle", "objects": {}})) == "not_a_bundle"


def test_refusal_too_many_objects():
    doc = bundle([indicator(n, "[app:id='com.example.a%d']" % n) for n in range(5)])
    assert refusal(to_bytes(doc), max_objects=4) == "too_many_objects"


def test_refusal_no_usable_indicator_for_empty_bundle():
    assert refusal(to_bytes(bundle([]))) == "no_usable_indicator"


def test_refusal_no_usable_indicator_when_all_are_skipped():
    assert refusal(to_bytes(bundle([indicator(1, "[app:id='a' AND app:id='b']")]))) == "no_usable_indicator"


def test_refusal_message_names_the_code_text():
    with pytest.raises(inf.IndicatorFileError) as caught:
        inf.parse_indicator_bytes(b"[]")
    assert inf.REFUSALS["not_a_bundle"] in str(caught.value)


def test_skip_boolean_expression():
    assert parse_one("[app:id='a.b' AND app:id='c.d']").skipped == {"boolean_expression": 1}


def test_skip_or_expression():
    assert parse_one("[domain-name:value='a.example' OR domain-name:value='b.example']").skipped == {
        "boolean_expression": 1}


def test_skip_second_comparison():
    assert parse_one("[app:id='a.b'] [app:id='c.d']").skipped == {"second_comparison": 1}


def test_skip_other_operator_not_equal():
    assert parse_one("[app:id!='a.b']").skipped == {"other_operator": 1}


def test_skip_other_operator_like():
    assert parse_one("[file:name LIKE 'x%']").skipped == {"other_operator": 1}


def test_skip_escaped_quote():
    assert parse_one("[file:name='it\\'s']").skipped == {"escaped_quote": 1}


def test_skip_malformed_pattern():
    assert parse_one("app:id='a.b'").skipped == {"malformed_pattern": 1}


def test_skip_unknown_object_path():
    assert parse_one("[x509-certificate:serial_number='123']").skipped == {"unknown_object_path": 1}


def test_skip_wrong_pattern_type():
    assert parse_one("[app:id='a.b']", pattern_type="yara").skipped == {"wrong_pattern_type": 1}


def test_skip_missing_pattern():
    doc = bundle([{"type": "indicator", "id": "indicator--0009", "pattern_type": "stix"},
                  indicator(2, "[app:id='com.example.keep']")])
    assert inf.parse_indicator_bytes(to_bytes(doc)).skipped == {"missing_pattern": 1}


def test_skip_missing_id():
    doc = bundle([{"type": "indicator", "pattern_type": "stix", "pattern": "[app:id='a.b']"},
                  indicator(2, "[app:id='com.example.keep']")])
    assert inf.parse_indicator_bytes(to_bytes(doc)).skipped == {"missing_id": 1}


def test_skip_entry_that_is_not_an_object():
    doc = bundle([5, indicator(2, "[app:id='com.example.keep']")])
    assert inf.parse_indicator_bytes(to_bytes(doc)).skipped == {"not_an_object": 1}


def test_skip_value_too_long():
    assert parse_one("[file:name='%s']" % ("x" * 2049)).skipped == {"value_too_long": 1}


def test_value_at_the_limit_is_kept():
    result = parse_one("[file:name='%s']" % ("x" * 2048))
    assert result.skipped == {}


def test_skip_pattern_too_long():
    assert parse_one("[file:name='%s']" % ("x" * 3000)).skipped == {"pattern_too_long": 1}


def test_skip_control_character_newline():
    assert parse_one("[file:name='a\nb']").skipped == {"control_character": 1}


def test_skip_control_character_nul():
    assert parse_one("[file:name='a\u0000b']").skipped == {"control_character": 1}


def test_skip_empty_value():
    assert parse_one("[file:name='']").skipped == {"empty_value": 1}


def test_skip_bad_hash_length():
    assert parse_one("[file:hashes.sha256='abcd']").skipped == {"bad_hash": 1}


def test_skip_bad_hash_characters():
    assert parse_one("[file:hashes.md5='%s']" % ("g" * 32)).skipped == {"bad_hash": 1}


def test_skip_bad_domain():
    assert parse_one("[domain-name:value='not a domain']").skipped == {"bad_domain": 1}


def test_skip_bad_ipv4_out_of_range():
    assert parse_one("[ipv4-addr:value='192.0.2.256']").skipped == {"bad_ipv4": 1}


def test_skip_bad_ipv4_too_few_parts():
    assert parse_one("[ipv4-addr:value='192.0.2']").skipped == {"bad_ipv4": 1}


def test_skip_bad_path_not_absolute():
    assert parse_one("[file:path='relative/path']").skipped == {"bad_path": 1}


def test_skip_bad_package_name():
    assert parse_one("[app:id='com/example']").skipped == {"bad_package_name": 1}


def test_skipped_indicator_does_not_stop_the_others():
    result = parse_one("[app:id='a.b' AND app:id='c.d']")
    assert [i.value for i in result.indicators] == ["com.example.keep"]


def test_every_skip_reason_has_a_sentence():
    for code, sentence in inf.SKIP_REASONS.items():
        assert code and sentence


def test_module_source_is_ascii():
    with open(inf.__file__, "rb") as handle:
        handle.read().decode("ascii")


def test_a_value_with_a_lone_surrogate_is_skipped_by_name():
    # JSON can write half of a surrogate pair as an escape; such text cannot be written to a UTF-8 output.
    assert parse_one("[process:name='ev\ud800il']").skipped == {"not_unicode_text": 1}


def test_an_indicator_id_with_a_lone_surrogate_is_skipped():
    doc = bundle([dict(indicator(1, "[app:id='com.example.one']"), id="indicator--\udc00"),
                  indicator(2, "[app:id='com.example.keep']")])
    assert inf.parse_indicator_bytes(to_bytes(doc)).skipped == {"missing_id": 1}


def test_a_collection_name_with_a_lone_surrogate_can_be_written_as_utf8():
    doc = bundle([
        indicator(1, "[app:id='com.example.one']"),
        {"type": "malware", "id": "malware--0001", "name": "Fam\udfffily"},
        {"type": "relationship", "id": "relationship--0001", "relationship_type": "indicates",
         "source_ref": "indicator--0001", "target_ref": "malware--0001"},
    ])
    parsed = inf.parse_indicator_bytes(to_bytes(doc))
    assert parsed.indicators[0].collections == ("Fam ily",)
    for item in parsed.indicators:
        (item.id + item.value + "".join(item.collections)).encode("utf-8")
