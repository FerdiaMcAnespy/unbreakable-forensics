"""Google search value boundary: trailing text that cannot be part of the query (30 November fault 4)."""

import random

from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.search import find_search

BASE = 0x30000000
URL = "https://www.google.com/search?q="
Q = "UFPIX2-search-york-buses"


def values(tmp_path, text, form="text"):
    rng = random.Random(31)
    data = bytearray(rng.randbytes(0x20000))
    raw = text.encode("utf-16-le") if form == "text-utf16le" else text.encode("utf-8")
    data[0x1000 : 0x1000 + len(raw)] = raw
    data[0x1000 + len(raw) : 0x1000 + len(raw) + 2] = b"\x00\x00"
    path = tmp_path / "b.lime"
    write_lime(path, [(BASE, bytes(data))])
    return [c.value for c in find_search(MemoryImage(path), (form,)) if c.kind == "google-search"]


def test_plain_query_is_unchanged(tmp_path):
    assert values(tmp_path, URL + Q) == [Q]


def test_closing_square_bracket_ends_the_query(tmp_path):
    assert values(tmp_path, URL + Q + "]") == [Q]


def test_curly_bracket_ends_the_query(tmp_path):
    assert values(tmp_path, URL + Q + "}") == [Q]


def test_unbalanced_round_bracket_ends_the_query(tmp_path):
    assert values(tmp_path, URL + Q + ")") == [Q]


def test_balanced_round_brackets_stay_in_the_query(tmp_path):
    assert values(tmp_path, URL + "bus+(night)+times") == ["bus (night) times"]


def test_at_sign_ends_the_query(tmp_path):
    assert values(tmp_path, URL + Q + "@x") == [Q]


def test_following_web_address_ends_the_query(tmp_path):
    assert values(tmp_path, URL + Q + "https://www.example.com/a") == [Q]


def test_word_http_in_a_query_is_kept(tmp_path):
    assert values(tmp_path, URL + "http+status+codes") == ["http status codes"]


def test_second_copy_joined_on_is_cut(tmp_path):
    assert values(tmp_path, URL + Q + Q) == [Q]


def test_short_repeating_queries_are_kept_whole(tmp_path):
    for query in ("papa", "bonbon", "byebyebyebye"):
        assert values(tmp_path, URL + query) == [query]


def test_digit_and_slash_after_a_word_is_cut(tmp_path):
    assert values(tmp_path, URL + Q + "1/search") == [Q]


def test_a_spaced_fraction_keeps_its_digits(tmp_path):
    assert values(tmp_path, URL + "open+24/7") == ["open 24/7"]


def test_boundary_in_utf16le(tmp_path):
    assert values(tmp_path, URL + Q + "]", "text-utf16le") == [Q]
    assert values(tmp_path, URL + Q + Q, "text-utf16le") == [Q]


def test_a_letter_run_joined_on_is_kept_not_dropped(tmp_path):
    # nothing in the bytes shows where the query ended, so the row stays as found
    assert values(tmp_path, URL + Q + "xyz") == [Q + "xyz"]
