"""Messaging app markers on synthetic images."""

import json
import random

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.messaging import (
    CSV_FIELDS,
    KINDS,
    LIMITATIONS,
    find_messaging,
)

BASE = 0x30000000

# a chat-partner address and a group address, built in parts
WA_JID = "1234567890" + "@" + "s.whatsapp.net"
WA_GROUP = "1234567890-1234567891" + "@" + "g.us"

KNOWN = [
    WA_JID,
    WA_GROUP,
    "msgstore.db",
    "org.telegram.messenger",
    "t.me/test_channel",
    "cache4.db",
    "wxid_abc123def",
    "EnMicroMsg.db",
    "MicroMsg/MicroMsg.db",
    "com.facebook.orca",
    "threads_db2",
    "com.snapchat.android",
    "snapchat.com/test_user",
]

# Markers that must not be reported.
DECOYS = [
    "12345" + "@" + "s.whatsapp.net",     # too few digits
    "t.me/a",                             # too short after the slash
    "wxid_",                              # no identifier after the prefix
    "cache4.dbx",                         # not the database name
    "snapchat.com/",                      # nothing after the slash
    "msgstore",                            # no file name
]


def fixture(tmp_path, pieces, size=0x40000, name="messaging.lime"):
    rng = random.Random(17)
    data = bytearray(rng.randbytes(size))
    at = 0x1000
    for label, blob in pieces:
        data[at - 1] = 0   # text in memory starts after a terminator, not glued to a random letter
        data[at : at + len(blob)] = blob.encode("utf-8") if isinstance(blob, str) else blob
        data[at + len(blob)] = 0
        at += len(blob) + 0x800
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path)


def by_kind(found):
    out = {}
    for c in found:
        out.setdefault(c.kind, []).append(c)
    return out


def test_every_app_marker_is_found(tmp_path):
    image = fixture(tmp_path, [(f"k{i}", t) for i, t in enumerate(KNOWN)])
    kinds = by_kind(list(find_messaging(image, ("text",))))
    assert {c.value for c in kinds["whatsapp"]} == {WA_JID, WA_GROUP, "msgstore.db"}
    assert {c.value for c in kinds["telegram"]} == {"org.telegram.messenger", "t.me/test_channel", "cache4.db"}
    assert {c.value for c in kinds["wechat"]} == {"wxid_abc123def", "EnMicroMsg.db", "MicroMsg/MicroMsg.db"}
    assert {c.value for c in kinds["messenger"]} == {"com.facebook.orca", "threads_db2"}
    assert {c.value for c in kinds["snapchat"]} == {"com.snapchat.android", "snapchat.com/test_user"}
    assert all(c.form == "text" for found in kinds.values() for c in found)


def test_decoys_are_rejected(tmp_path):
    image = fixture(tmp_path, [(f"d{i}", t) for i, t in enumerate(DECOYS)])
    assert list(find_messaging(image, ("text",))) == []


def test_utf16le_marker_is_found(tmp_path):
    image = fixture(tmp_path, [("jid", WA_JID.encode("utf-16-le")), ("wx", "wxid_abc123def".encode("utf-16-le"))])
    found = list(find_messaging(image, ("text-utf16le",)))
    assert sorted((c.kind, c.value) for c in found) == [
        ("wechat", "wxid_abc123def"),
        ("whatsapp", WA_JID),
    ]


def test_match_across_a_chunk_edge_is_reported_once(tmp_path):
    data = bytearray(2 * 1024 * 1024)
    edge = 1024 * 1024 - 40
    blob = WA_JID.encode("utf-8")
    data[edge : edge + len(blob)] = blob
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    found = list(find_messaging(MemoryImage(path), ("text",), chunk_size=1024 * 1024, overlap=64 * 1024))
    assert [(c.address, c.kind) for c in found] == [(BASE + edge, "whatsapp")]


def test_bad_forms_are_rejected():
    with pytest.raises(ValueError):
        list(find_messaging(None, ("binary",)))


def test_cli_writes_outputs_and_keeps_the_image(tmp_path, capsys):
    image = fixture(tmp_path, [("a", WA_JID), ("t", "t.me/test_channel")])
    path = image.path
    assert main(["messaging", path, "--out", str(tmp_path / "run"), "--quiet"]) == 0
    data = json.loads((tmp_path / "run" / "messaging_candidates.json").read_text(encoding="utf-8"))
    assert data["candidates"] == 2 and data["by_kind"] == {"telegram": 1, "whatsapp": 1}
    assert data["limitations"] == LIMITATIONS and set(KINDS) <= set(KINDS)
    assert data["integrity"]["unchanged"] is True
    rows = (tmp_path / "run" / "messaging_candidates.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].split(",")[:5] == CSV_FIELDS[:5]
    out = capsys.readouterr().out
    assert "messaging candidates" in out and "Wrote" in out
    with pytest.raises(SystemExit):
        main(["messaging", path, "--out", str(tmp_path / "run"), "--forms", "binary"])


def test_a_marker_inside_a_longer_word_is_not_reported(tmp_path):
    text = " about.me/johnsmith kiwa.db mywxid_abc123def t.me/real_channel"
    image = fixture(tmp_path, [("t", text)])
    found = list(find_messaging(image, ("text",)))
    assert [(c.kind, c.value) for c in found] == [("telegram", "t.me/real_channel")]


def test_utf16le_marker_is_reported_at_its_exact_address_and_byte_length(tmp_path):
    image = fixture(tmp_path, [("jid", WA_JID.encode("utf-16-le"))])
    found = list(find_messaging(image, ("text-utf16le",)))
    assert len(found) == 1
    assert found[0].address == BASE + 0x1000
    assert found[0].length == 2 * len(WA_JID)


def test_a_telegram_address_as_utf16le_text_is_found(tmp_path):
    # https://core.telegram.org/api/links gives the public link form t.me/<username>
    link = "t.me/real_channel"
    image = fixture(tmp_path, [("bare", link.encode("utf-16-le")), ("web", ("https://" + link).encode("utf-16-le")),
                               ("other", "about.me/johnsmith".encode("utf-16-le"))])
    found = list(find_messaging(image, ("text-utf16le",)))
    assert [(c.kind, c.value, c.address, c.length) for c in found] == [
        ("telegram", link, BASE + 0x1000, 2 * len(link)),
        ("telegram", link, BASE + 0x1000 + 2 * len(link) + 0x800 + 2 * len("https://"), 2 * len(link)),
    ]
