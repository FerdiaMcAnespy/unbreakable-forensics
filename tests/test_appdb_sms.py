"""Rows of Android's own SMS table: direction, party, date and thread, on synthetic images."""

import random
import sqlite3

from unbreakableforensics.appdb import SMS_TYPES, find_appdb, sms_fields
from unbreakableforensics.lime import MemoryImage, write_lime

BASE = 0x30000000

# CREATE_SMS_TABLE_STRING in AOSP MmsSmsDatabaseHelper (android14-release); sub_id and error_code defaults as numbers.
AOSP_SMS = ("CREATE TABLE sms (_id INTEGER PRIMARY KEY, thread_id INTEGER, address TEXT, person INTEGER, "
            "date INTEGER, date_sent INTEGER DEFAULT 0, protocol INTEGER, read INTEGER DEFAULT 0, "
            "status INTEGER DEFAULT -1, type INTEGER, reply_path_present INTEGER, subject TEXT, body TEXT, "
            "service_center TEXT, locked INTEGER DEFAULT 0, sub_id INTEGER DEFAULT -1, "
            "error_code INTEGER DEFAULT 0, creator TEXT, seen INTEGER DEFAULT 0)")

# Ofcom drama numbers only.
MESSAGES = [
    (3, "+447700900123", 1794128400000, 1794128399000, 1, 1, "Are you coming tonight"),
    (3, "+447700900123", 1794128460000, 0, 1, 2, "Yes, leaving at eight"),
    (4, "+447700900456", 1794128520000, 0, 0, 5, "Call me back"),
]


def sms_image(tmp_path):
    path = tmp_path / "mmssms.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size=4096")
    conn.execute(AOSP_SMS)
    conn.executemany("INSERT INTO sms (thread_id, address, date, date_sent, read, type, body, creator) "
                     "VALUES (?, ?, ?, ?, ?, ?, ?, 'com.google.android.apps.messaging')", MESSAGES)
    conn.commit()
    conn.close()
    db = path.read_bytes()
    data = bytearray(random.Random(5).randbytes(0x20000))
    data[0x2000:0x2000 + len(db)] = db
    lime = tmp_path / "sms.lime"
    write_lime(lime, [(BASE, bytes(data))])
    return MemoryImage(lime)


def test_sms_rows_give_direction_party_date_and_thread(tmp_path):
    rows = [c for c in find_appdb(sms_image(tmp_path)) if c.kind == "sms-row"]
    assert [c.direction for c in rows] == ["received", "sent", "failed to send"]
    assert [c.party for c in rows] == ["+447700900123", "+447700900123", "+447700900456"]
    assert [c.thread for c in rows] == ["3", "3", "4"]
    assert [c.read for c in rows] == ["yes", "yes", "no"]
    assert rows[0].date_utc == "2026-11-08 09:00:00 UTC"
    assert rows[0].date_sent_utc == "2026-11-08 08:59:59 UTC" and rows[1].date_sent_utc == ""
    assert rows[1].body == "Yes, leaving at eight"
    assert rows[1].value.startswith("sent to +447700900123, 2026-11-08 09:01:00 UTC: Yes")
    assert rows[0].value.startswith("received from +447700900123")


def test_sms_rows_are_not_also_reported_as_plain_rows(tmp_path):
    found = list(find_appdb(sms_image(tmp_path)))
    assert not [c for c in found if c.kind == "table-row" and "leaving at eight" in c.value]


def test_other_shapes_are_not_taken_for_sms():
    good = [None, 3, "+447700900123", None, 1794128400000, 0, None, 1, -1, 2, None, None, "hi",
            None, 0, -1, 0, "app", 0]
    assert sms_fields(good)["direction"] == "sent"
    assert sms_fields(good[:-1]) is None
    bad_type = list(good)
    bad_type[9] = 7
    assert sms_fields(bad_type) is None
    bad_date = list(good)
    bad_date[4] = 1234
    assert sms_fields(bad_date) is None
    bad_read = list(good)
    bad_read[7] = 2
    assert sms_fields(bad_read) is None


def test_every_android_type_has_a_word():
    assert sorted(SMS_TYPES) == [1, 2, 3, 4, 5, 6]
    assert SMS_TYPES[1] == "received" and SMS_TYPES[2] == "sent"


def test_an_empty_sms_draft_is_still_reported(tmp_path):
    # The control-character filter for plain rows must not drop an SMS table row with empty text.
    path = tmp_path / "mmssms.db"
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA page_size=4096")
    conn.execute(AOSP_SMS)
    conn.execute("INSERT INTO sms (thread_id, address, date, date_sent, read, type, body, creator) "
                 "VALUES (7, '', 1794128400000, 0, 1, 3, ' ', '')")
    conn.commit()
    conn.close()
    db = path.read_bytes()
    data = bytearray(random.Random(5).randbytes(0x20000))
    data[0x2000:0x2000 + len(db)] = db
    lime = tmp_path / "draft.lime"
    write_lime(lime, [(BASE, bytes(data))])
    rows = [c for c in find_appdb(MemoryImage(lime)) if c.kind == "sms-row"]
    assert [(c.direction, c.party, c.thread) for c in rows] == [("draft (not sent)", "", "7")]
