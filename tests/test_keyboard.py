"""Keyboard and login candidates on synthetic images."""

import json
import random

import pytest

from unbreakableforensics import keyboard
from unbreakableforensics.cli import main
from unbreakableforensics.keyboard import (
    CSV_FIELDS,
    LIMITATIONS,
    _acceptable,
    _clean,
    find_keyboard,
)
from unbreakableforensics.lime import MemoryImage, write_lime

BASE = 0x30000000

TYPED = 'typedWord="hello"'
LAST = 'lastWord="forensics"'
SUGGESTIONS = 'suggestions="hello,help,held"'
CLIP = 'clipLabel="MyNote" clipData="riddle of the maze"'
LEARNED = 'dictionaryWord="knot"'
KEY_PRESS = "key = event: k"
PASSWORD = 'password="S3cure-Pass-7731"'
USERNAME = 'user="example at site dot test"'
PIN = 'pin="1357"'
TOKEN = 'token="Ab12Cd34Ef56Gh78"'
USER_PIN = 'passcode="246810"'

KNOWN = [TYPED, LAST, SUGGESTIONS, CLIP, LEARNED, KEY_PRESS, PASSWORD, USERNAME, PIN, TOKEN, USER_PIN]

# Code, placeholders and noise that must not be reported.
DECOYS = [
    "key = ctx->user_port",
    "password = ?U8&",
    "key = ((uint64_t)args->gpu_id",
    "user = ?",
    "user = %s",
    "user = phone",
    "token: %d",
    'token: "%u,"',
    "password=%s",
    "password=****",
    "pin=%d",
    "pin=123",
    "session={0}",
    "session=?",
    "user = (CASE",
    "user = UserHandle{0",
    "pass=????",
    "pwd= ",
    "typedWord=%s",
    "email=phone",
    "token=ttl_millis",
    "token=whitelist:list",
    "token=android.os.Bin",
    "password=vulnerable",
    "password=passwordAuto:",
]


def fixture(tmp_path, pieces, size=0x40000, name="keyboard.lime"):
    rng = random.Random(13)
    data = bytearray(rng.randbytes(size))
    places = {}
    at = 0x1000
    for label, blob in pieces:
        data[at - 1] = 0   # text in memory starts after a terminator, not glued to a random letter
        data[at : at + len(blob)] = blob.encode("utf-8") if isinstance(blob, str) else blob
        places[label] = BASE + at
        at += len(blob) + 0x800
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path), places


def by_kind(found):
    out = {}
    for c in found:
        out.setdefault(c.kind, []).append(c)
    return out


def test_text_layouts_are_found(tmp_path):
    image, places = fixture(tmp_path, [(f"p{i}", text) for i, text in enumerate(KNOWN)])
    found = list(find_keyboard(image, ("text",)))
    kinds = by_kind(found)
    assert {c.value for c in kinds["typed-word"]} == {"hello"}
    assert {c.value for c in kinds["last-word"]} == {"forensics"}
    assert {c.value for c in kinds["suggestion"]} == {"hello,help,held"}
    assert {c.value for c in kinds["clipboard"]} == {"MyNote", "riddle of the maze"}
    assert {c.value for c in kinds["learned-word"]} == {"knot"}
    assert {c.value for c in kinds["key-event"]} == {"k"}
    assert {c.value for c in kinds["password"]} == {"S3cure-Pass-7731"}
    assert {c.value for c in kinds["username"]} == {"example at site dot test"}
    assert {c.value for c in kinds["pin"]} == {"1357", "246810"}
    assert {c.value for c in kinds["token"]} == {"Ab12Cd34Ef56Gh78"}
    for c in found:
        assert c.address >= BASE + 0x1000 and c.address < BASE + 0x1000 + 0x800 * len(KNOWN) + 0x800


def test_decoding_of_quoted_and_tagged_values():
    assert _clean(b"abc") == "abc" and _clean(b"<abc>") == "abc"
    assert _clean(b"  abc  ") == "abc"


def test_decoys_are_rejected(tmp_path):
    image, _ = fixture(tmp_path, [(f"d{i}", text) for i, text in enumerate(DECOYS)])
    assert list(find_keyboard(image, ("text",))) == []


def test_acceptable_checks_the_kinds():
    assert _acceptable("password", "S3cure") and _acceptable("password", "?") is False
    assert _acceptable("pin", "1357") and _acceptable("pin", "123") is False and _acceptable("pin", "1234567890") is False
    assert _acceptable("token", "Ab12Cd34") and _acceptable("token", "short") is False
    assert _acceptable("username", "name") and _acceptable("username", "%s") is False


def test_utf16le_layout_is_found(tmp_path):
    blob = PASSWORD.encode("utf-16-le") + b"\x00\x00"
    image, _ = fixture(tmp_path, [("pw", blob)])
    found = list(find_keyboard(image, ("text-utf16le",)))
    assert [(c.kind, c.value) for c in found] == [("password", "S3cure-Pass-7731")]


def test_match_across_a_chunk_edge_is_reported_once(tmp_path):
    data = bytearray(2 * 1024 * 1024)
    edge = 1024 * 1024 - 12
    blob = PASSWORD.encode("utf-8")
    data[edge : edge + len(blob)] = blob
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    found = list(find_keyboard(MemoryImage(path), ("text",), chunk_size=1024 * 1024, overlap=64 * 1024))
    assert [(c.address, c.ssid if hasattr(c, "ssid") else c.value) for c in found] == [(BASE + edge, "S3cure-Pass-7731")]


def test_bad_forms_are_rejected():
    with pytest.raises(ValueError):
        list(find_keyboard(None, ("binary",)))


def test_cli_writes_outputs_and_keeps_the_image(tmp_path, capsys):
    image, _ = fixture(tmp_path, [("k", TYPED), ("p", PASSWORD), ("d", DECOYS[0])])
    before = image.path
    result = main(["keyboard", before, "--out", str(tmp_path / "run"), "--quiet"])
    assert result == 0
    data = json.loads((tmp_path / "run" / "keyboard_candidates.json").read_text(encoding="utf-8"))
    assert data["candidates"] == 2 and data["by_kind"] == {"typed-word": 1, "password": 1}
    assert data["limitations"] == LIMITATIONS and data["outputs"]["csv"].endswith("keyboard_candidates.csv")
    assert data["integrity"]["unchanged"] is True
    rows = (tmp_path / "run" / "keyboard_candidates.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].split(",")[:5] == CSV_FIELDS[:5]
    out = capsys.readouterr().out
    assert "keyboard and login candidates" in out and "Wrote" in out
    assert main(["keyboard", before, "--out", str(tmp_path / "run2"), "--quiet"]) == 0
    with pytest.raises(SystemExit):
        main(["keyboard", before, "--out", str(tmp_path / "run2"), "--forms", "binary"])


def test_a_label_inside_a_longer_word_is_not_a_login(tmp_path):
    text = ' bypass="hello123" spin="9876" password="S3cure-Pass-7731"'
    image, _ = fixture(tmp_path, [("t", text)])
    found = list(find_keyboard(image, ("text",)))
    assert [(c.kind, c.value) for c in found] == [("password", "S3cure-Pass-7731")]


def test_a_utf16le_label_inside_a_longer_word_is_not_a_login(tmp_path):
    blob = ' bypass="hello123" spin="9876" pin="1357"'.encode("utf-16-le") + bytes(2)
    image, _ = fixture(tmp_path, [("t", blob)])
    found = list(find_keyboard(image, ("text-utf16le",)))
    assert [(c.kind, c.value) for c in found] == [("pin", "1357")]


# --- clipboard text in full (1.18.0) ----------------------------------------------------------------

def test_a_clipboard_text_over_several_lines_is_kept_whole(tmp_path):
    clip = 'clipData="first line\nsecond line\ttabbed\r\nthird line"'
    image, _ = fixture(tmp_path, [("c", clip)])
    found = list(find_keyboard(image, ("text",)))
    assert [(c.kind, c.label, c.value) for c in found] == [
        ("clipboard", "clipData", "first line\nsecond line\ttabbed\r\nthird line")]


def test_a_clipboard_text_up_to_the_cap_is_kept_and_a_longer_one_is_cut_at_the_cap(tmp_path):
    whole = "a" * 3000
    longer = "b" * 5000
    image, _ = fixture(tmp_path, [("w", f'clipData="{whole}"'), ("l", f'clipLabel="{longer}"')], size=0x80000)
    found = {c.label: c for c in find_keyboard(image, ("text",))}
    assert keyboard.CLIP_MAX == 4096
    assert found["clipData"].value == whole
    assert found["clipLabel"].value == "b" * keyboard.CLIP_MAX and found["clipLabel"].length == keyboard.CLIP_MAX


def test_a_clipboard_text_still_ends_at_a_nul_or_another_control_character(tmp_path):
    image, _ = fixture(tmp_path, [("n", b'clipData="before\x00after"'), ("e", b'clipData="bell\x07ring"')])
    assert list(find_keyboard(image, ("text",))) == []


def test_other_labels_still_stop_at_a_line_break(tmp_path):
    image, _ = fixture(tmp_path, [("p", 'password="S3cure\nPass-7731"')])
    assert list(find_keyboard(image, ("text",))) == []


def test_android_clipdata_text_is_found_in_8bit_text(tmp_path):
    record = 'ClipData { text/plain "notes" {T:meet at the station\nplatform 4} }'
    image, places = fixture(tmp_path, [("a", record)])
    found = list(find_keyboard(image, ("text",)))
    assert [(c.kind, c.label, c.value) for c in found] == [("clipboard", "ClipData", "meet at the station\nplatform 4")]
    assert found[0].address == places["a"]


def test_android_clipdata_with_two_items_gives_the_first_text_item(tmp_path):
    record = "ClipData { text/plain 2 items: {T:first {braces} kept} {T:second} }"
    image, _ = fixture(tmp_path, [("a", record)])
    assert [c.value for c in find_keyboard(image, ("text",))] == ["first {braces} kept"]


def test_android_clipdata_text_is_found_in_utf16le(tmp_path):
    blob = "ClipData { text/plain {T:copied words} }".encode("utf-16-le") + bytes(2)
    image, _ = fixture(tmp_path, [("u", blob)])
    found = list(find_keyboard(image, ("text-utf16le",)))
    assert [(c.kind, c.label, c.value, c.form) for c in found] == [
        ("clipboard", "ClipData", "copied words", "text-utf16le")]


def test_a_utf16le_clipboard_label_keeps_several_lines(tmp_path):
    blob = 'clipData="line one\nline two"'.encode("utf-16-le") + bytes(2)
    image, _ = fixture(tmp_path, [("u", blob)])
    assert [c.value for c in find_keyboard(image, ("text-utf16le",))] == ["line one\nline two"]


def test_android_default_clipdata_text_holds_no_clip_and_is_not_reported(tmp_path):
    image, _ = fixture(tmp_path, [("r", "ClipData { text/plain hasLabel(5) {T(12)} }")])
    assert list(find_keyboard(image, ("text",))) == []
