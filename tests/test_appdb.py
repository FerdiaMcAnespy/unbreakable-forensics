"""App database candidates on synthetic images."""

import json
import random
import sqlite3

import pytest

from unbreakableforensics.appdb import (
    CSV_FIELDS,
    KINDS,
    LABEL_FOR_KIND,
    LIMITATIONS,
    _decode_record,
    _serial_size,
    _varint,
    find_appdb,
)
from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime

BASE = 0x30000000

ROWS = [
    ("alice", "hello from the test phone", 1770000000),
    ("bob", "second test message with more words", 1770000060),
    ("alice", "third test message", 1770000120),
]


def build_db(path):
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, sender TEXT, body TEXT, at INTEGER)")
    conn.executemany("INSERT INTO messages (sender, body, at) VALUES (?, ?, ?)", ROWS)
    conn.commit()
    conn.close()
    return path.read_bytes()


def fixture(tmp_path, pages, size=0x40000, name="appdb.lime"):
    rng = random.Random(17)
    data = bytearray(rng.randbytes(size))
    at = 0x1000
    for blob in pages:
        data[at : at + len(blob)] = blob
        at += len(blob) + 0x800
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path)


def test_varint_roundtrip():
    assert _varint(b"\x00", 0) == (0, 1)
    assert _varint(b"\x7f", 0) == (127, 1)
    assert _varint(b"\x81\x00", 0) == (128, 2)
    assert _varint(b"\xff\xff\xff\xff\xff\xff\xff\xff\xff", 0) == (0xFFFFFFFFFFFFFFFF, 9)
    assert _varint(b"\x80", 0) is None


def test_serial_sizes():
    assert _serial_size(0) == 0 and _serial_size(8) == 0 and _serial_size(9) == 0
    assert _serial_size(1) == 1 and _serial_size(2) == 2 and _serial_size(3) == 3
    assert _serial_size(4) == 4 and _serial_size(5) == 6 and _serial_size(6) == 8
    assert _serial_size(7) == 8
    assert _serial_size(12) == 0 and _serial_size(13) == 0
    assert _serial_size(14) == 1 and _serial_size(15) == 1
    assert _serial_size(10) is None and _serial_size(11) is None


def test_record_decode_is_strict():
    assert _decode_record(b"\x03\x1d\x17\x1b" + b"abc") is None          # header longer than payload
    assert _decode_record(b"\x01\x02") is None                           # truncated value
    values = _decode_record(b"\x04\x02\x11\x11" + b"\x01\x02" + b"hi" + b"no")
    assert values == [258, "hi", "no"]
    values = _decode_record(b"\x03\x01\x02" + b"\x7f" + b"\x01\x02")
    assert values == [127, 258]


def test_database_header_and_rows_are_found(tmp_path):
    db = build_db(tmp_path / "test.db")
    image = fixture(tmp_path, [db[:4096], db[4096:8192]])
    found = list(find_appdb(image, ("pages",)))
    headers = [c for c in found if c.kind == "database-header"]
    rows = [c for c in found if c.kind == "table-row"]
    assert len(headers) == 1 and "page size 4096" in headers[0].value and "UTF-8" in headers[0].value
    assert len(rows) == 3
    assert [c.value for c in rows] == [" | ".join((r[0], r[1])) for r in ROWS]
    assert [c.rowid for c in rows] == ["1", "2", "3"]
    assert all(c.form == "pages" for c in found)


def test_random_data_is_rejected(tmp_path):
    rng = random.Random(23)
    junk = bytearray(rng.randbytes(8192))
    junk[0] = 0x0D  # a leaf-page type byte with junk after it
    image = fixture(tmp_path, [bytes(junk), b"SQLite format 3" + bytes(rng.randbytes(84))])
    assert list(find_appdb(image, ("pages",))) == []


def test_match_across_a_chunk_edge_is_reported_once(tmp_path):
    db = build_db(tmp_path / "edge.db")
    data = bytearray(2 * 1024 * 1024)
    edge = 1024 * 1024 - 4096
    data[edge : edge + 4096] = db[4096:8192]
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    found = list(find_appdb(MemoryImage(path), ("pages",), chunk_size=1024 * 1024, overlap=64 * 1024))
    assert [(c.address, c.kind) for c in found] == [(BASE + edge, "table-row")] * 3


def test_bad_forms_are_rejected():
    with pytest.raises(ValueError):
        list(find_appdb(None, ("text",)))


def test_cli_writes_outputs_and_keeps_the_image(tmp_path, capsys):
    db = build_db(tmp_path / "cli.db")
    image = fixture(tmp_path, [db[:4096], db[4096:8192]])
    path = image.path
    assert main(["appdb", path, "--out", str(tmp_path / "run"), "--quiet"]) == 0
    data = json.loads((tmp_path / "run" / "appdb_candidates.json").read_text(encoding="utf-8"))
    assert data["candidates"] == 4 and data["by_kind"] == {"database-header": 1, "table-row": 3}
    assert data["limitations"] == LIMITATIONS and set(KINDS) <= set(KINDS)
    assert data["integrity"]["unchanged"] is True
    rows = (tmp_path / "run" / "appdb_candidates.csv").read_text(encoding="utf-8").splitlines()
    assert rows[0].split(",")[:5] == CSV_FIELDS[:5]
    out = capsys.readouterr().out
    assert "appdb candidates" in out and "Wrote" in out
    with pytest.raises(SystemExit):
        main(["appdb", path, "--out", str(tmp_path / "run"), "--forms", "text"])


def test_deleted_row_is_recovered_from_sqlite_freeblock(tmp_path):
    db_path = tmp_path / "deleted.db"
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("PRAGMA secure_delete=OFF")
    conn.execute("CREATE TABLE messages (id INTEGER PRIMARY KEY, sender TEXT, body TEXT, at INTEGER)")
    conn.executemany(
        "INSERT INTO messages (sender, body, at) VALUES (?, ?, ?)",
        [
            ("alice", "first active message kept on page", 1770000000),
            ("bob", "deleted secret note from test phone", 1770000060),
            ("carol", "third active message kept on page", 1770000120),
        ],
    )
    conn.commit()
    conn.execute("DELETE FROM messages WHERE sender = ?", ("bob",))
    conn.commit()
    conn.close()
    db = db_path.read_bytes()
    image = fixture(tmp_path, [db[4096:8192]], name="deleted.lime")
    found = list(find_appdb(image, ("pages",)))
    active = [c for c in found if c.kind == "table-row"]
    deleted = [c for c in found if c.kind == "deleted-freeblock"]
    assert len(active) == 2
    assert len(deleted) == 1
    assert "deleted secret note from test phone" in deleted[0].value
    assert deleted[0].address > BASE + 0x1000


def test_clean_page_has_no_freeblock_candidates(tmp_path):
    db = build_db(tmp_path / "clean.db")
    image = fixture(tmp_path, [db[4096:8192]], name="clean.lime")
    found = list(find_appdb(image, ("pages",)))
    assert [c for c in found if c.kind == "deleted-freeblock"] == []



# Bytes that are common in real memory (small integers, flags and the 0x0D leaf-page type byte), so that
# pages of them parse as SQLite leaf pages far more often than uniform random bytes do.
SMALL_BYTES = b"\x00\x01\x02\x03\x0d\x0f\x10\x13\x17\x1b\x81"


def small_byte_image(tmp_path, seed, name):
    table = bytes(SMALL_BYTES[b % len(SMALL_BYTES)] for b in range(256))
    data = random.Random(seed).randbytes(1 << 20).translate(table)
    path = tmp_path / name
    write_lime(path, [(BASE, data)])
    return MemoryImage(path)


def test_small_byte_noise_gives_no_rows_of_control_characters(tmp_path):
    # On 0.55.0 seed 2 gave two rows and seed 6 two more, whose text was control characters only.
    for seed in (2, 6):
        found = list(find_appdb(small_byte_image(tmp_path, seed, f"noise{seed}.lime"), ("pages",)))
        assert found == [], seed


def test_a_leaf_page_type_byte_at_the_very_end_of_the_image_does_not_stop_the_search(tmp_path):
    data = bytearray(random.Random(29).randbytes(0x10000))
    data[-1] = 0x0D
    data[-5] = 0x0D
    path = tmp_path / "edge.lime"
    write_lime(path, [(BASE, bytes(data))])
    assert list(find_appdb(MemoryImage(path), ("pages",))) == []


def test_a_row_whose_text_is_only_control_characters_is_not_reported(tmp_path):
    path = tmp_path / "control.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, a TEXT, b TEXT)")
    conn.executemany("INSERT INTO t (a, b) VALUES (?, ?)", [
        ("\x13\x0f\r", "\x01"), ("", " \t"), ("\x02", "readable words"), ("\ufffd\ufffd", "\x10"), ("\U0001fae8", "\x00")])
    conn.commit()
    conn.close()
    blob = path.read_bytes()
    image = fixture(tmp_path, [blob[4096:8192]])
    rows = [c for c in find_appdb(image, ("pages",)) if c.kind == "table-row"]
    # Row 5's only text is an emoji newer than Python 3.10's Unicode tables; it still counts as text.
    assert [c.rowid for c in rows] == ["3", "5"]
    assert "readable words" in rows[0].value


def blob_db(path, blobs):
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size=4096")
    conn.execute("CREATE TABLE cache (id INTEGER PRIMARY KEY, data BLOB)")
    conn.executemany("INSERT INTO cache (data) VALUES (?)", [(b,) for b in blobs])
    conn.commit()
    conn.close()
    return path.read_bytes()


def test_text_inside_a_protocol_buffers_blob_is_reported_as_its_own_kind(tmp_path):
    db = blob_db(tmp_path / "blob.db", [b"\x08\x01\x12\x11hello from gboard"])
    image = fixture(tmp_path, [db[4096:8192]])
    found = [c for c in find_appdb(image, ("pages",)) if c.kind != "database-header"]
    assert [c.kind for c in found] == ["table-row-blob-text"]
    assert found[0].value == "hello from gboard"
    assert found[0].rowid == "1"
    assert any("guess at a Protocol Buffers" in line for line in LIMITATIONS)


def test_a_blob_of_non_printable_bytes_gives_no_text(tmp_path):
    junk = bytes([0x12, 0x08, 0x80, 0x81, 0x01, 0x02, 0xFE, 0xFF, 0x00, 0x0A, 0x1A, 0x06, 0x90, 0x91, 0x02, 0x03])
    db = blob_db(tmp_path / "junk.db", [junk])
    image = fixture(tmp_path, [db[4096:8192]])
    assert [c for c in find_appdb(image, ("pages",)) if c.kind != "database-header"] == []


def test_a_text_row_is_unchanged_by_blob_reading(tmp_path):
    db = build_db(tmp_path / "plain.db")
    image = fixture(tmp_path, [db[:4096], db[4096:8192]])
    found = list(find_appdb(image, ("pages",)))
    assert "table-row-blob-text" not in {c.kind for c in found}
    assert [c.value for c in found if c.kind == "table-row"] == [" | ".join((r[0], r[1])) for r in ROWS]


# AOSP Messaging (bugle_db) layout, from DatabaseHelper.java at commit de315b7:
# https://android.googlesource.com/platform/packages/apps/Messaging/+/refs/heads/main/src/com/android/messaging/datamodel/DatabaseHelper.java
CONVERSATIONS_SQL = (
    "CREATE TABLE conversations (_id INTEGER PRIMARY KEY AUTOINCREMENT, sms_thread_id INT DEFAULT(0), "
    "name TEXT, latest_message_id INT, snippet_text TEXT, subject_text TEXT, preview_uri TEXT, "
    "preview_content_type TEXT, show_draft INT DEFAULT(0), draft_snippet_text TEXT, draft_subject_text TEXT, "
    "draft_preview_uri TEXT, draft_preview_content_type TEXT, archive_status INT DEFAULT(0), "
    "sort_timestamp INT DEFAULT(0), last_read_timestamp INT DEFAULT(0), icon TEXT, "
    "participant_contact_id INT DEFAULT(-1), participant_lookup_key TEXT, "
    "participant_normalized_destination TEXT, current_self_id TEXT, participant_count INT DEFAULT(0), "
    "notification_enabled INT DEFAULT(1), notification_sound_uri TEXT, notification_vibration INT DEFAULT(1), "
    "include_email_addr INT DEFAULT(0), sms_service_center TEXT, IS_ENTERPRISE INT DEFAULT(0))"
)
MESSAGES_SQL = (
    "CREATE TABLE messages (_id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id INT, sender_id INT, "
    "sent_timestamp INT DEFAULT(0), received_timestamp INT DEFAULT(0), message_protocol INT NOT NULL, "
    "message_status INT NOT NULL, seen INT DEFAULT(0), read INT DEFAULT(0), sms_message_uri TEXT, "
    "sms_priority INT DEFAULT(0), sms_message_size INT DEFAULT(0), mms_subject TEXT, mms_transaction_id TEXT, "
    "mms_content_location TEXT, mms_expiry INT DEFAULT(0), raw_status INT DEFAULT(0), self_id INT, "
    "retry_start_timestamp INT DEFAULT(0))"
)
SAVED_MS = 1770000000000


def table_page(path, create, insert, rows, after=()):
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size=4096")
    conn.execute(create)
    conn.executemany(insert, rows)
    for statement, more in after:
        conn.executemany(statement, more)
    conn.commit()
    conn.close()
    return path.read_bytes()[4096:8192]


def conversation_page(path, show_draft, draft):
    return table_page(path, CONVERSATIONS_SQL,
                      "INSERT INTO conversations (sms_thread_id, name, latest_message_id, snippet_text, show_draft, "
                      "draft_snippet_text, sort_timestamp, participant_normalized_destination, current_self_id, "
                      "participant_count) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                      [(4, "Test Contact", 9, "last real message", show_draft, draft, SAVED_MS, "+15550100", "1", 1)])


def message_values(status, saved=SAVED_MS):
    return (2, 1, 0, saved, 0, status, 1, 1, None, 0, 0, None, None, None, 0, 0, 1, 0)


MESSAGE_INSERT = ("INSERT INTO messages (conversation_id, sender_id, sent_timestamp, received_timestamp, "
                  "message_protocol, message_status, seen, read, sms_message_uri, sms_priority, sms_message_size, "
                  "mms_subject, mms_transaction_id, mms_content_location, mms_expiry, raw_status, self_id, "
                  "retry_start_timestamp) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")


def draft_kinds(found):
    return [c for c in found if c.kind in ("messages-draft-conversation", "messages-draft-message")]


def test_a_conversation_row_showing_a_draft_is_reported_with_its_snippet(tmp_path):
    image = fixture(tmp_path, [conversation_page(tmp_path / "conv.db", 1, "see you at nine")])
    found = list(find_appdb(image, ("pages",)))
    drafts = draft_kinds(found)
    assert [c.kind for c in drafts] == ["messages-draft-conversation"]
    assert drafts[0].value == "see you at nine"
    assert drafts[0].rowid == "1" and drafts[0].thread == "1"
    assert "not confirmed for Google Messages" in LABEL_FOR_KIND["messages-draft-conversation"]
    assert [c.kind for c in found if c.kind == "table-row"] == ["table-row"]


def test_a_conversation_row_not_showing_a_draft_is_not_a_draft(tmp_path):
    image = fixture(tmp_path, [conversation_page(tmp_path / "conv0.db", 0, "old text")])
    found = list(find_appdb(image, ("pages",)))
    assert draft_kinds(found) == []
    assert [c.kind for c in found if c.kind == "table-row"] == ["table-row"]


def test_a_27_column_conversation_row_before_the_enterprise_column_is_read(tmp_path):
    create = CONVERSATIONS_SQL.replace(", IS_ENTERPRISE INT DEFAULT(0))", ")")
    page = table_page(tmp_path / "conv27.db", create,
                      "INSERT INTO conversations (sms_thread_id, show_draft, draft_snippet_text) VALUES (?, ?, ?)",
                      [(3, 1, "older layout draft")])
    drafts = draft_kinds(find_appdb(fixture(tmp_path, [page]), ("pages",)))
    assert [(c.kind, c.value) for c in drafts] == [("messages-draft-conversation", "older layout draft")]


def test_a_message_row_with_draft_status_is_reported_with_its_saved_time(tmp_path):
    page = table_page(tmp_path / "msg.db", MESSAGES_SQL, MESSAGE_INSERT, [message_values(3)])
    drafts = draft_kinds(find_appdb(fixture(tmp_path, [page]), ("pages",)))
    assert [c.kind for c in drafts] == ["messages-draft-message"]
    assert drafts[0].thread == "2"
    assert drafts[0].date_utc == "2026-02-02 02:40:00 UTC"
    assert "saved 2026-02-02 02:40:00 UTC" in drafts[0].value
    assert "received" not in drafts[0].value and "same page" not in drafts[0].value
    assert "its text is in a parts row" in LABEL_FOR_KIND["messages-draft-message"]


def test_a_complete_outgoing_message_row_is_not_a_draft(tmp_path):
    page = table_page(tmp_path / "msg1.db", MESSAGES_SQL, MESSAGE_INSERT, [message_values(1)])
    assert draft_kinds(find_appdb(fixture(tmp_path, [page]), ("pages",))) == []


def test_a_draft_saved_at_zero_keeps_its_saved_time_unknown(tmp_path):
    page = table_page(tmp_path / "msg0.db", MESSAGES_SQL, MESSAGE_INSERT, [message_values(3, 0)])
    drafts = draft_kinds(find_appdb(fixture(tmp_path, [page]), ("pages",)))
    assert [c.date_utc for c in drafts] == [""]
    assert "saved time unknown" in drafts[0].value


def test_a_19_column_row_with_text_where_integers_belong_is_not_a_draft(tmp_path):
    create = "CREATE TABLE t (" + ", ".join(f"c{i} TEXT" for i in range(19)) + ")"
    row = ["x1", "conv", "me", "yesterday", "today", "sms", "3", "1", "1", None, "0", "0",
           None, None, None, "0", "0", "1", "0"]
    page = table_page(tmp_path / "text19.db", create, "INSERT INTO t VALUES (" + ", ".join("?" * 19) + ")", [row])
    found = list(find_appdb(fixture(tmp_path, [page]), ("pages",)))
    assert draft_kinds(found) == []
    assert [c.kind for c in found if c.kind == "table-row"] == ["table-row"]


def test_a_19_column_row_with_an_implausible_saved_time_is_not_a_draft(tmp_path):
    page = table_page(tmp_path / "msgbad.db", MESSAGES_SQL, MESSAGE_INSERT, [message_values(3, 12345)])
    assert draft_kinds(find_appdb(fixture(tmp_path, [page]), ("pages",))) == []


def test_a_draft_message_row_carries_no_parts_link(tmp_path):
    page = table_page(tmp_path / "nolink.db", MESSAGES_SQL, MESSAGE_INSERT, [message_values(3)])
    drafts = draft_kinds(find_appdb(fixture(tmp_path, [page]), ("pages",)))
    assert [c.kind for c in drafts] == ["messages-draft-message"]
    assert "parts row" not in drafts[0].value
    assert any("does not join" in line and "parts row" in line for line in LIMITATIONS)


def test_messages_draft_limitation_is_listed():
    assert any("AOSP Messaging" in line and "Google Messages" in line for line in LIMITATIONS)
