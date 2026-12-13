"""Email candidates on synthetic images."""

import json
import random

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.mail import CSV_FIELDS, LIMITATIONS, find_mail, is_email

BASE = 0x30000000
AT = "@"

ADDRESS_A = "uf.test" + AT + "example.org"
ADDRESS_B = "uf+tag" + AT + "mail.example.co.uk"

KNOWN = [
    ADDRESS_A,
    ADDRESS_B,
    "\nFrom: Test Sender <" + ADDRESS_A + ">",
    "\nSubject: UFEM-T2R8 quarterly",
    "com.google.android.gm",
    "ch.protonmail.android",
]

# Text that must not be reported.
DECOYS = [
    "icon" + AT + "2x.png",                      # a file name, not an address
    "1234567890" + AT + "s.whatsapp.net",        # a chat address
    "user" + AT + "localhost",                   # no dot in the domain
    "\nFrom: nobody in particular",              # an address line with no address
    "Subject: not after a line break",
    "com.google.android.gms",                    # Play services, not Gmail
    "a..b" + AT + "example.org",                 # two dots in the local part
    "com.android.wifi" + AT + "340818080.decompressed.apex",  # a system module name
    "\nTo: <sip:bob" + AT + "localhost>",          # a phone-call (SIP) header
]


def fixture(tmp_path, pieces, size=0x40000, name="mail.lime"):
    rng = random.Random(23)
    data = bytearray(rng.randbytes(size))
    at = 0x1000
    for blob in pieces:
        raw = blob.encode("utf-8") if isinstance(blob, str) else blob
        data[at - 2 : at] = b"\x00\x00"
        data[at : at + len(raw)] = raw
        data[at + len(raw) : at + len(raw) + 2] = b"\x00\x00"
        at += len(raw) + 0x800
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path)


def by_kind(found):
    out = {}
    for c in found:
        out.setdefault(c.kind, set()).add(c.value)
    return out


def test_every_kind_is_found(tmp_path):
    image = fixture(tmp_path, KNOWN)
    kinds = by_kind(find_mail(image, ("text",)))
    assert kinds["email-address"] == {ADDRESS_A, ADDRESS_B}
    assert kinds["mail-header"] == {"From: Test Sender <" + ADDRESS_A + ">", "Subject: UFEM-T2R8 quarterly"}
    assert kinds["mail-app"] == {"com.google.android.gm", "ch.protonmail.android"}


def test_decoys_are_rejected(tmp_path):
    image = fixture(tmp_path, DECOYS)
    assert list(find_mail(image, ("text",))) == []


def test_address_shape_rules():
    assert is_email(ADDRESS_A) and is_email(ADDRESS_B)
    assert is_email("logo" + AT + "x.jpg") is False
    assert is_email("x" + AT + "-bad.example.org") is False
    assert is_email(".x" + AT + "example.org") is False


def test_utf16le_kinds_are_found(tmp_path):
    pieces = [ADDRESS_A.encode("utf-16-le"), "\nSubject: UFEM-T2R8".encode("utf-16-le"),
              "com.microsoft.office.outlook".encode("utf-16-le")]
    image = fixture(tmp_path, pieces)
    found = list(find_mail(image, ("text-utf16le",)))
    assert sorted((c.kind, c.value) for c in found) == [
        ("email-address", ADDRESS_A),
        ("mail-app", "com.microsoft.office.outlook"),
        ("mail-header", "Subject: UFEM-T2R8"),
    ]
    assert all(c.form == "text-utf16le" for c in found)
    address = next(c for c in found if c.kind == "email-address")
    assert address.address == BASE + 0x1000


def test_match_across_a_chunk_edge_is_reported_once(tmp_path):
    data = bytearray(2 * 1024 * 1024)
    edge = 1024 * 1024 - 8
    blob = ADDRESS_A.encode("utf-8")
    data[edge : edge + len(blob)] = blob
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    found = list(find_mail(MemoryImage(path), ("text",), chunk_size=1024 * 1024, overlap=64 * 1024))
    assert [(c.address, c.kind, c.value) for c in found] == [(BASE + edge, "email-address", ADDRESS_A)]


def test_bad_forms_are_rejected():
    with pytest.raises(ValueError):
        list(find_mail(None, ("binary",)))


def test_cli_writes_outputs_and_keeps_the_image(tmp_path, capsys):
    image = fixture(tmp_path, [ADDRESS_A, "com.google.android.gm"])
    path = image.path
    assert main(["email", path, "--out", str(tmp_path / "run"), "--quiet"]) == 0
    data = json.loads((tmp_path / "run" / "email_candidates.json").read_text(encoding="utf-8"))
    assert data["candidates"] == 2 and data["by_kind"] == {"email-address": 1, "mail-app": 1}
    assert data["limitations"] == LIMITATIONS and data["integrity"]["unchanged"] is True
    rows = (tmp_path / "run" / "email_candidates.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].split(",") == CSV_FIELDS
    out = capsys.readouterr().out
    assert "email candidates" in out and "Wrote" in out
    with pytest.raises(SystemExit):
        main(["email", path, "--out", str(tmp_path / "run2"), "--forms", "binary"])


TITLE_ADDRESS = "x" + AT + "example.com"


def title_kinds(tmp_path, text, form="text"):
    blob = text.encode("utf-16-le") if form == "text-utf16le" else text
    image = fixture(tmp_path, [blob])
    return [(c.kind, c.value) for c in find_mail(image, (form,))]


def test_google_search_title_is_a_page_title(tmp_path):
    assert title_kinds(tmp_path, TITLE_ADDRESS + " - Google Search") == [("page-title", TITLE_ADDRESS)]


def test_gmail_inbox_title_is_a_page_title(tmp_path):
    assert title_kinds(tmp_path, "Inbox (3) - " + TITLE_ADDRESS + " - Gmail") == [("page-title", TITLE_ADDRESS)]


def test_choose_an_account_title_is_a_page_title(tmp_path):
    assert title_kinds(tmp_path, "Choose an account - " + TITLE_ADDRESS) == [("page-title", TITLE_ADDRESS)]


def test_utf16le_title_is_a_page_title(tmp_path):
    found = title_kinds(tmp_path, "Inbox (3) - " + TITLE_ADDRESS + " - Gmail", "text-utf16le")
    assert found == [("page-title", TITLE_ADDRESS)]


def test_address_before_other_text_stays_an_email_address(tmp_path):
    assert title_kinds(tmp_path, TITLE_ADDRESS + " - thanks") == [("email-address", TITLE_ADDRESS)]


def test_page_title_has_a_label_and_a_kind():
    from unbreakableforensics.mail import KINDS, LABEL_FOR_KIND

    assert "page-title" in KINDS
    assert LABEL_FOR_KIND["page-title"] == "Address in a web page or account title (not an email)"
