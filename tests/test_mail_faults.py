"""Email faults from 30 November: a search title read as a header, and a glued address."""

import random

from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.mail import find_mail

BASE = 0x30000000
AT = "@"
MARKER = "UFPIX2-keep-bring-the-blue-folder"


def kinds(tmp_path, text, form="text"):
    rng = random.Random(29)
    data = bytearray(rng.randbytes(0x20000))
    raw = text.encode("utf-16-le") if form == "text-utf16le" else text.encode("utf-8")
    data[0xFFE:0x1000] = b"\x00\x00"
    data[0x1000 : 0x1000 + len(raw)] = raw
    data[0x1000 + len(raw) : 0x1000 + len(raw) + 2] = b"\x00\x00"
    path = tmp_path / "m.lime"
    write_lime(path, [(BASE, bytes(data))])
    return [(c.kind, c.value) for c in find_mail(MemoryImage(path), (form,))]


def test_subject_google_search_title_is_a_page_title(tmp_path):
    line = "Subject: UFPIX2-search-york-buses - Google Search"
    assert kinds(tmp_path, "\n" + line) == [("page-title", line)]


def test_subject_google_search_title_in_utf16le(tmp_path):
    line = "Subject: UFPIX2-search-york-buses - Google Search"
    assert kinds(tmp_path, "\n" + line, "text-utf16le") == [("page-title", line)]


def test_ordinary_subject_stays_a_mail_header(tmp_path):
    line = "Subject: quarterly figures"
    assert kinds(tmp_path, "\n" + line) == [("mail-header", line)]


def test_subject_that_only_mentions_google_search_stays_a_header(tmp_path):
    line = "Subject: Google Search tips"
    assert kinds(tmp_path, "\n" + line) == [("mail-header", line)]


def test_marker_glued_to_an_address_within_64_octets_is_still_reported(tmp_path):
    # A known limit: glued text this short cannot be told from a real local part, and no rule
    # is used that would also leave out real addresses.
    value = "xx" + MARKER + "7abc" + AT + "example.com"
    assert kinds(tmp_path, value) == [("email-address", value)]


def test_glued_text_beyond_64_octets_is_not_reported_in_utf16le(tmp_path):
    assert kinds(tmp_path, "x" * 40 + MARKER + AT + "example.com", "text-utf16le") == []


def test_local_part_longer_than_64_is_not_reported(tmp_path):
    assert kinds(tmp_path, "a" * 70 + AT + "example.com") == []


def test_local_part_of_exactly_64_is_kept(tmp_path):
    value = "a" * 64 + AT + "example.com"
    assert kinds(tmp_path, value) == [("email-address", value)]


def test_ordinary_addresses_are_kept(tmp_path):
    for value in ("first.last+tag" + AT + "example.org", "mary-jane" + AT + "example.org", "a-b-c" + AT + "example.org", "a-b-c-d-e" + AT + "example.org"):
        assert kinds(tmp_path, value) == [("email-address", value)]


def test_plausible_local_rule():
    from unbreakableforensics.mail import is_plausible_local

    assert is_plausible_local("mary-jane")
    assert is_plausible_local("first-middle-last-name")
    assert not is_plausible_local("a" * 65)
