import json
import re

import pytest

from unbreakableforensics.patterns import (
    PatternError,
    builtin_patterns,
    check_examples,
    keyword_pattern,
    keyword_patterns,
    load_patterns,
    parse_patterns,
    read_keyword_file,
    select,
)


def test_builtin_patterns_are_documented_and_pass_their_examples():
    patterns = builtin_patterns(include_optional=True)
    assert len(patterns) >= 10
    assert len({p.name for p in patterns}) == len(patterns)
    for pattern in patterns:
        assert pattern.description, pattern.name
        assert "https://" in pattern.source, pattern.name
        assert pattern.examples.get("match"), pattern.name
        assert pattern.examples.get("no_match"), pattern.name
    assert check_examples(patterns) == []


def test_check_examples_reports_failures():
    [pattern] = parse_patterns(
        {"patterns": [{"name": "digits", "regex": "[0-9]+", "examples": {"match": ["12a"], "no_match": ["x9"]}}]}
    )
    failures = check_examples([pattern])
    assert len(failures) == 2


def test_google_search_decoding():
    [google] = select(builtin_patterns(), ["google_search"])
    match = google.regex.search(b"xx https://www.google.com/search?q=lime+report%21&hl=en yy")
    assert google.decode(match) == "lime report!"  # privacy-check: allow


PATTERN_ERRORS = [
    ({"regex": "a"}, "missing"),
    ({"name": "x"}, "missing"),
    ({"name": "x", "regex": "("}, "does not compile"),
    ({"name": "x", "regex": "a", "flags": ["NOPE"]}, "unknown flag"),
    ({"name": "x", "regex": "(a)", "group": 2}, "group 2"),
    ({"name": "x", "regex": "a", "decoder": "rot13"}, "unknown decoder"),
    ({"name": "x", "regex": "a", "literal": "a"}, "both"),
]


def test_pattern_errors():
    for entry, message in PATTERN_ERRORS:
        with pytest.raises(PatternError, match=message):
            parse_patterns({"patterns": [entry]})


def test_document_shape_and_duplicates(tmp_path):
    with pytest.raises(PatternError, match="patterns"):
        parse_patterns({"nope": []})
    with pytest.raises(PatternError, match="twice"):
        parse_patterns({"patterns": [{"name": "a", "regex": "a"}, {"name": "a", "regex": "b"}]})
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(PatternError, match="not valid JSON"):
        load_patterns(bad)


def test_literal_entries_are_escaped(tmp_path):
    path = tmp_path / "lit.json"
    path.write_text(json.dumps({"patterns": [{"name": "pkg", "literal": "com.example.app"}]}))
    [pattern] = load_patterns(path)
    assert pattern.literal == "com.example.app"
    assert pattern.regex.search(b"com.example.app")
    assert not pattern.regex.search(b"comXexampleXapp")


def test_keywords(tmp_path):
    with pytest.raises(PatternError):
        keyword_pattern("")
    loose = keyword_pattern("Potato", ignore_case=True)
    assert loose.regex.search(b"last-minute-POTATO77") and loose.regex.flags & re.IGNORECASE
    assert len(keyword_patterns(["a", "a", " a ", "b", ""])) == 2
    words = tmp_path / "words.txt"
    words.write_text("# case keywords\n\nalpha\n  beta  \n#gamma\n", encoding="utf-8")
    assert read_keyword_file(words) == ["alpha", "beta"]


def test_select_unknown_name():
    with pytest.raises(PatternError, match="unknown pattern"):
        select(builtin_patterns(), ["url", "does_not_exist"])
    assert select(builtin_patterns(), None) == builtin_patterns()
