"""Messages by app: notification messages, SQLite rows read in each app's address order, and heap objects.

Synthetic data only. The layouts are written here by hand from the sources the module cites: Notification.java
and Person.java (MessagingStyle), the SQLite file format, Telegram's MessagesStorage.java (messages_v2), AOSP
Messaging's DatabaseHelper.java and MessageData.java (bugle_db), and Android's SMS table as appdb.py knows it.
"""

from __future__ import annotations

import json
import struct

from unbreakableforensics.kernel import appmessages as am
from unbreakableforensics.kernel import javaobjects as jo
from unbreakableforensics.kernel.tasks import Process, Region

PAGE = 4096
STRING = 0x6F025C98
APP_CLASS = 0x12F45670      # an app class word, far from the boot image
OTHER_CLASS = 0x12F99990
BASE = 0x13000000
SENT_MS = 1796990527395     # 2026-12-11 12:02:07.395 UTC
SECONDS = 1796990527
TEXT_A = "LRSMS synthetic message one"
TEXT_B = "LRSMS synthetic reply two"


# --- writers --------------------------------------------------------------------------------------


def java_hash(text: str) -> int:
    value = 0
    for unit in struct.unpack(f"<{len(text.encode('utf-16-le')) // 2}H", text.encode("utf-16-le")):
        value = (31 * value + unit) & 0xFFFFFFFF
    return value


def art_string(text: str, hashed: bool = True) -> bytes:
    body = text.encode("ascii")
    blob = struct.pack("<IIII", STRING, 0, len(text) << 1, java_hash(text) if hashed else 0) + body
    return blob + bytes(-len(blob) % 8)


def s16(text) -> bytes:
    if text is None:
        return struct.pack("<i", -1)
    body = text.encode("utf-16-le") + b"\x00\x00"
    return struct.pack("<i", len(text)) + body + bytes(-len(body) % 4)


def s8(text) -> bytes:
    body = text.encode("utf-8") + b"\x00"
    return struct.pack("<i", len(text.encode("utf-8"))) + body + bytes(-len(body) % 4)


def char_sequence(text) -> bytes:
    return struct.pack("<i", 1) + s8(text)


def bundle(entries) -> bytes:
    content = struct.pack("<i", len(entries)) + b"".join(entries)
    return struct.pack("<i", len(content)) + b"BNDL" + content


def person(name) -> bytes:
    """VAL_PARCELABLE: length, the class name, then Person.writeToParcel (name, no icon, uri, key, two booleans)."""
    body = s16("android.app.Person") + char_sequence(name) + struct.pack("<i", 0) + s16(None) + s16("k1")
    body += struct.pack("<ii", 0, 0)
    return struct.pack("<ii", 4, len(body)) + body


def message_bundle(text, ms, sender=None) -> bytes:
    entries = [s16("text") + struct.pack("<i", 10) + char_sequence(text), s16("time") + struct.pack("<iq", 6, ms)]
    if sender is not None:
        entries += [s16("sender") + struct.pack("<i", 10) + char_sequence(sender), s16("sender_person") + person(sender)]
    return bundle(entries)


def messaging_parcel(package="org.telegram.messenger") -> bytes:
    sbn = s16(package) + s16(package) + struct.pack("<ii", 2, 1) + s16("chat:5") + struct.pack("<ii", 10120, 4397)
    header = struct.pack("<i", 1) + struct.pack("<IIQQ", 0x73682A85, 0x100, 0x68, 0) + struct.pack("<i", 0x0C)
    header += struct.pack("<QQ", SENT_MS, SENT_MS + 50) + struct.pack("<ii", 1, 2) + s16(package) + struct.pack("<i", 0x7F08)
    array = struct.pack("<i", 2) + s16("android.os.Bundle") + message_bundle(TEXT_A, SENT_MS, "Alice")
    array += s16("android.os.Bundle") + message_bundle(TEXT_B, SENT_MS + 9000)
    entries = [s16("android.title") + struct.pack("<i", 0) + s16("Alice"),
               s16("android.conversationTitle") + struct.pack("<i", 10) + char_sequence("Lab group"),
               s16("android.messages") + struct.pack("<ii", 16, len(array)) + array,
               s16("android.template") + struct.pack("<i", 0) + s16("android.app.Notification$MessagingStyle")]
    return bytes(32) + sbn + header + bytes(40) + bundle(entries) + bytes(64)


def varint(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    groups = []
    while value:
        groups.append(value & 0x7F)
        value >>= 7
    groups.reverse()
    return bytes(g | 0x80 for g in groups[:-1]) + bytes([groups[-1]])


def record(values) -> bytes:
    types, body = [], b""
    for value in values:
        if value is None:
            types.append(0)
        elif isinstance(value, bytes):
            types.append(12 + 2 * len(value))
            body += value
        elif isinstance(value, str):
            raw = value.encode("utf-8")
            types.append(13 + 2 * len(raw))
            body += raw
        elif value in (0, 1):
            types.append(8 + value)
        elif -128 <= value < 128:
            types.append(1)
            body += struct.pack(">b", value)
        elif -(1 << 31) <= value < 1 << 31:
            types.append(4)
            body += struct.pack(">i", value)
        else:
            types.append(6)
            body += struct.pack(">q", value)
    header = b"".join(varint(t) for t in types)
    return varint(len(header) + 1) + header + body


def leaf_page(rows) -> bytes:
    """A SQLite table b-tree leaf page: header, cell pointers, cells packed at the end."""
    page = bytearray(PAGE)
    end, pointers = PAGE, []
    for rowid, values in rows:
        payload = record(values)
        cell = varint(len(payload)) + varint(rowid) + payload
        end -= len(cell)
        page[end:end + len(cell)] = cell
        pointers.append(end)
    page[0] = 0x0D
    page[3:5] = struct.pack(">H", len(rows))
    page[5:7] = struct.pack(">H", end)
    for number, pointer in enumerate(pointers):
        page[8 + 2 * number:10 + 2 * number] = struct.pack(">H", pointer)
    return bytes(page)


def tl_string(text) -> bytes:
    raw = text.encode("utf-8")
    blob = bytes([len(raw)]) + raw
    return blob + bytes(-len(blob) % 4)


def telegram_row(out=1):
    data = struct.pack("<iii", -0x1234567, 0x100, 77) + tl_string(TEXT_A) + struct.pack("<i", SECONDS)
    return [77, 12345, 1, 0, SECONDS, data, out, 0, 0, None, 0, 0, 0, None, 0, 0, 0, None, 0, 0]


class FlatMemory:
    def __init__(self, size):
        self.buffer = bytearray(size)

    def read(self, address, length):
        if address + length > len(self.buffer):
            raise ValueError("outside the image")
        return bytes(self.buffer[address:address + length])


def one_process(package, pages, region="[anon:scudo:primary]", klass=STRING):
    """Decode one process whose region holds ``pages`` (virtual order) at physical frames 3, 9, 5, ..."""
    memory = FlatMemory(32 * PAGE)
    frames = [3, 9, 5, 12, 7][:len(pages)]
    for frame, page in zip(frames, pages):
        memory.buffer[frame * PAGE:(frame + 1) * PAGE] = page
    process = Process(pid=4242, ppid=1, comm=package[-15:], uid=10150, task=0, mm=1, argv0=package)
    process.regions = [Region(BASE, BASE + len(pages) * PAGE, 0x3, region)]
    mappings = [(BASE + n * PAGE, frame * PAGE, PAGE) for n, frame in enumerate(frames)]
    return jo.decode_process(memory, process, mappings, klass)


def messages(finds):
    return [f for f in finds if f.kind.startswith("message-")]


# --- apps --------------------------------------------------------------------------------------------


def test_processes_are_named_by_their_app_package():
    assert am.app_for("com.whatsapp") == "WhatsApp"
    assert am.app_for("com.whatsapp:Backup") == "WhatsApp"
    assert am.app_for("com.google.android.apps.messaging:rcs") == "Google Messages"
    assert am.app_for("org.telegram.messenger") == "Telegram"
    assert am.app_for("com.snapchat.android") == "Snapchat"
    assert am.app_for("org.thoughtcrime.securesms") == "Signal"
    assert am.app_for("com.instagram.android") == "Instagram"
    assert am.app_for("com.facebook.katana") == "Facebook" and am.app_for("com.facebook.orca") == "Messenger"
    assert am.app_for("com.whatsappx") == ""
    assert am.app_for("system_server") == ""


# --- notifications -----------------------------------------------------------------------------------


def test_messaging_style_messages_are_read_with_the_sender_the_app_named():
    found = am.notification_messages(messaging_parcel())
    assert [m.text for m in found] == [TEXT_A, TEXT_B]
    first, second = found
    assert first.time_ms == SENT_MS and first.sender == "Alice" and first.complete
    assert first.package == "org.telegram.messenger" and first.conversation == "Lab group"
    assert second.sender == "" and second.time_ms == SENT_MS + 9000
    assert "device user" in second.direction and "Alice" in first.direction


def test_a_bundle_with_text_but_no_time_is_not_a_message():
    other = bundle([s16("text") + struct.pack("<i", 10) + char_sequence("hello there")])
    assert am.notification_messages(bytes(16) + other + bytes(16)) == []


def test_a_messaging_notification_in_another_process_is_filed_under_its_app():
    parcel = messaging_parcel()
    page = parcel + bytes(PAGE - len(parcel))
    finds = messages(one_process("com.google.android.as", [page]))
    assert {f.kind for f in finds} == {"message-telegram"}
    first = [f for f in finds if f.value == TEXT_A][0]
    assert first.extra["source_kind"] == "notification" and first.extra["app"] == "Telegram"
    assert first.extra["sender"] == "Alice" and first.extra["conversation"] == "Lab group"
    assert first.process == "com.google.android.as" and first.confidence == "high"
    assert first.time_utc == "2026-12-11T12:02:07.395Z"


# --- database rows -----------------------------------------------------------------------------------


def test_a_telegram_messages_v2_row_gives_direction_read_state_and_text():
    finds = messages(one_process("org.telegram.messenger", [leaf_page([(1, telegram_row())])]))
    assert len(finds) == 1
    row = finds[0]
    assert row.kind == "message-telegram" and row.extra["source_kind"] == "database row"
    assert row.value == TEXT_A and row.extra["direction"] == "outgoing (out column 1)"
    assert row.extra["read_state"] == "1" and row.extra["conversation"] == "12345"
    assert row.time_utc == "2026-12-11T12:02:07.000Z" and "messages_v2" in row.detail
    assert row.extra["sender"] == ""


def test_a_split_page_is_read_whole_through_the_page_tables():
    page = leaf_page([(1, telegram_row(out=0)), (2, telegram_row())])
    shifted = bytes(0x380) + page[:PAGE - 0x380]   # the page cache puts the page 0x380 into a heap block
    rest = page[PAGE - 0x380:] + bytes(PAGE - 0x380)
    finds = messages(one_process("org.telegram.messenger", [shifted, rest]))
    assert sorted(f.extra["direction"] for f in finds) == ["incoming (out column 0)", "outgoing (out column 1)"]
    assert all(f.pa // PAGE in (3, 9) for f in finds)


def test_aosp_messaging_parts_and_messages_rows():
    part = [None, 7, TEXT_B, None, "text/plain", -1, -1, SENT_MS, 3]
    photo = [None, 8, None, "content://mms/part/12", "image/jpeg", 640, 480, SENT_MS, 3]
    message = [None, 3, 2, SENT_MS - 1000, SENT_MS, 0, 100, 1, 1, "content://sms/25", 0, 30, None, None, None,
               0, 0, 1, 0]
    page = leaf_page([(10, part), (11, photo), (7, message)])
    finds = messages(one_process("com.google.android.apps.messaging", [page]))
    assert len(finds) == 3
    text = [f for f in finds if f.value == TEXT_B][0]
    assert text.extra["row_type"] == "bugle parts" and text.extra["conversation"] == "3"
    attachment = [f for f in finds if f.extra["attachment"]][0]
    assert attachment.extra["attachment"] == "image/jpeg content://mms/part/12"
    row = [f for f in finds if f.extra["row_type"] == "bugle messages"][0]
    assert row.extra["direction"] == "incoming (status 100)" and row.extra["read_state"] == "read 1, seen 1"
    assert row.extra["sender"] == "" and "participant row 2" in row.detail


def test_whatsapp_rows_are_shown_with_their_columns_not_named():
    row = [None, 5, 0, "3EB0C431D2F5A1B2", 0, 0, SENT_MS, TEXT_A]
    finds = messages(one_process("com.whatsapp", [leaf_page([(40, row), (41, [None, "settings", 1])])]))
    assert len(finds) == 1
    assert finds[0].kind == "message-whatsapp" and TEXT_A in finds[0].value
    assert "columns not named" in finds[0].detail and finds[0].confidence == "medium"
    assert finds[0].extra["direction"] == "" and finds[0].extra["sender"] == ""


def test_an_sms_table_row_in_the_phone_process_keeps_its_own_type():
    sms = [None, 4, "+447700900123", None, SENT_MS, SENT_MS - 2000, 0, 1, -1, 1, None, None, TEXT_A, None, 0, -1,
           0, 0, 0]
    finds = messages(one_process("com.android.phone", [leaf_page([(25, sms)])]))
    assert len(finds) == 1 and finds[0].kind == "message-sms-store"
    assert finds[0].extra["direction"] == "received" and finds[0].extra["sender"] == "+447700900123"
    assert finds[0].value == TEXT_A


def test_rows_in_a_process_that_is_not_a_messaging_app_are_not_messages():
    assert messages(one_process("com.example.notes", [leaf_page([(1, telegram_row())])])) == []


# --- heap objects ------------------------------------------------------------------------------------


def heap_page() -> bytearray:
    page = bytearray(PAGE)

    def put(offset, blob):
        page[offset:offset + len(blob)] = blob
    # two objects of one app class: a text reference at +8, another at +12, a millisecond time at +16
    put(0x100, struct.pack("<IIIIQ", APP_CLASS, 0, BASE + 0x400, BASE + 0x480, SENT_MS))
    put(0x200, struct.pack("<IIIIQ", APP_CLASS, 0, BASE + 0x440, 0, SENT_MS + 9000))
    # a lone object of another class: not a repeated layout, so not reported
    put(0x300, struct.pack("<IIIIQ", OTHER_CLASS, 0, BASE + 0x4C0, 0, SENT_MS))
    put(0x400, art_string(TEXT_A))
    put(0x440, art_string(TEXT_B, hashed=False))
    put(0x480, art_string("chat-77"))
    put(0x4C0, art_string("lone object text"))
    put(0x500, art_string("unreferenced neighbour"))
    return page


def test_heap_objects_of_one_class_holding_a_text_and_a_time_are_reported():
    found = am.heap_messages(bytes(heap_page()), BASE, STRING)
    assert [(m.offset, m.texts, m.time_ms) for m in found] == [(0x100, [TEXT_A, "chat-77"], SENT_MS),
                                                               (0x200, [TEXT_B], SENT_MS + 9000)]
    assert found[0].klass == APP_CLASS and found[0].group == 2
    assert all("unreferenced neighbour" not in m.texts and "lone object text" not in m.texts for m in found)


def test_heap_messages_are_findings_in_the_apps_own_process():
    finds = messages(one_process("com.whatsapp", [bytes(heap_page())], region="[anon:dalvik-main space]"))
    assert {f.extra["source_kind"] for f in finds} == {"heap object"}
    first = [f for f in finds if TEXT_A in f.value][0]
    # Review of 13 December 2026: no heap object has been confirmed against an answer key, so it is low.
    assert first.confidence == "low" and first.extra["sender"] == "" and first.extra["direction"] == ""
    assert first.va == BASE + 0x100 and first.pa == 3 * PAGE + 0x100
    hashless = [f for f in finds if TEXT_B in f.value][0]
    assert hashless.confidence == "low"


# --- rows and the report -----------------------------------------------------------------------------


def test_message_rows_carry_app_source_kind_and_offset():
    finds = one_process("org.telegram.messenger", [leaf_page([(1, telegram_row())])])
    rows = [r for r in jo.rows(finds, lambda pa: (pa + 0x40, 0)) if r["kind"].startswith("message-")]
    assert rows[0]["app"] == "Telegram" and rows[0]["source_kind"] == "database row"
    assert rows[0]["file_offset"] == rows[0]["file_offset"] and int(rows[0]["file_offset"]) >= 3 * PAGE + 0x40
    assert rows[0]["pid"] == 4242 and rows[0]["confidence"] == "high"


def test_run_report_has_a_messages_by_app_section(tmp_path):
    from unbreakableforensics import runreport

    run_dir = tmp_path / "run"
    step_dir = run_dir / "20-java"
    step_dir.mkdir(parents=True)
    finds = one_process("org.telegram.messenger", [leaf_page([(1, telegram_row())])])
    rows = list(jo.rows(finds, lambda pa: (pa, 0)))
    jo.write_csv(step_dir / "java_candidates.csv", rows)
    (step_dir / "java_candidates.json").write_text(json.dumps({"candidates": len(rows)}), encoding="utf-8")
    record = {"case": "MSG-01", "started_utc": "2026-12-13T10:00:00Z",
              "steps": [{"key": "java", "status": "completed", "out": "20-java"}]}
    (run_dir / "gui-run.json").write_text(json.dumps(record), encoding="utf-8")
    runreport.build(run_dir, tmp_path / "report")
    page = (tmp_path / "report" / "run-report.html").read_text(encoding="utf-8")
    assert "Messages by app" in page and "Telegram" in page and TEXT_A in page
    assert "org.telegram.messenger (PID 4242)" in page


# --- added after the first real run ----------------------------------------------------


def test_the_package_is_read_when_the_holding_bundle_has_no_title():
    parcel = messaging_parcel().replace(s16("android.title") + struct.pack("<i", 0) + s16("Alice"),
                                        s16("android.subText") + struct.pack("<i", 0) + s16("Alice"))
    found = am.notification_messages(parcel)
    assert found and all(m.package == "org.telegram.messenger" for m in found)
    assert found[0].conversation == "Lab group"


def test_work_queue_rows_and_sql_strings_are_not_messages():
    work = [None, "c784659a-8807-400b-a44d-005397de624d", "com.example.WorkerShim",
            "androidx.work.OverwritingInputMerger", SENT_MS]
    assert messages(one_process("com.whatsapp", [leaf_page([(3, work)])])) == []
    page = bytearray(PAGE)
    for offset, target in ((0x100, 0x400), (0x200, 0x480)):
        page[offset:offset + 24] = struct.pack("<IIIIQ", APP_CLASS, 0, BASE + target, 0, SENT_MS)
    page[0x400:0x400 + 48] = art_string("PRAGMA synchronous=NORMAL").ljust(48, b"\x00")
    page[0x480:0x480 + 32] = art_string("VOLUME_UP_FILLED").ljust(32, b"\x00")
    assert am.heap_messages(bytes(page), BASE, STRING) == []


def test_heap_objects_are_not_read_in_the_phone_process():
    finds = messages(one_process("com.android.phone", [bytes(heap_page())], region="[anon:dalvik-main space]"))
    assert finds == []


def test_the_messages_section_leads_with_what_was_shown_on_a_phone_and_what_was_missed():
    from unbreakableforensics import report_java
    first = report_java.MESSAGES.limit_line
    assert first.startswith("What this was shown to do: one test message found on a phone, one missed")
    assert "five apps on synthetic data only" in first
    assert "not scored" in first
    assert "does not show that a message was sent, delivered or read" in first
