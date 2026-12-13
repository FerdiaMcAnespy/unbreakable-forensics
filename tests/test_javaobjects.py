"""The Java object layer: ART strings, clipboard records, notification records and keyboard copies.

Synthetic data only. The byte layouts are written here by hand from the AOSP sources the module cites
(art/runtime/mirror/string.h, ClipData.java, ClipDescription.java, Parcel.java, BaseBundle.java,
Notification.java, StatusBarNotification.java), so the tests do not reuse the decoder's own writer.
"""

from __future__ import annotations

import csv
import json
import struct

from unbreakableforensics.kernel import javaobjects as jo
from unbreakableforensics.kernel.tasks import Process, Region

PAGE = 4096
STRING = 0x6F025C98        # an invented class word for java.lang.String
ARRAY_LIST = 0x6F042BD8
OBJECT_ARRAY = 0x6F094258
CLIP_DATA = 0x6FF694F0
CLIP_DESCRIPTION = 0x6FF69720
CLIP_ITEM = 0x6FF69338
CLIPBOARD = 0x6FF70000
OTHER = 0x6FF80000
BASE = 0x05673000          # the virtual address of the synthetic heap page
SET_MS = 1796990400123     # 2026-12-11 12:00:00.123 UTC
CLIP_TEXT = "LRMARK synthetic clip 0001"
CLIP_HTML = "<span>LRMARK synthetic clip 0001</span>"


def java_hash(text: str) -> int:
    value = 0
    for unit in struct.unpack(f"<{len(text.encode('utf-16-le')) // 2}H", text.encode("utf-16-le")):
        value = (31 * value + unit) & 0xFFFFFFFF
    return value


def art_string(text: str, hashed: bool = True, klass: int = STRING) -> bytes:
    compressed = all(0 < ord(c) < 0x80 for c in text)
    body = text.encode("ascii") if compressed else text.encode("utf-16-le")
    count = (len(text) << 1) | (0 if compressed else 1)
    blob = struct.pack("<IIII", klass, 0, count, java_hash(text) if hashed else 0) + body
    return blob + bytes(-len(blob) % 8)


def put(page: bytearray, offset: int, blob: bytes) -> None:
    page[offset:offset + len(blob)] = blob


def ref(offset: int) -> int:
    return BASE + offset


def clip_page(with_owner: bool = True) -> bytearray:
    """One page holding a whole clip graph: ClipData, ClipDescription, MIME list, item list, Item and strings."""
    page = bytearray(PAGE)
    put(page, 0x0F0, struct.pack("<IIIII", CLIP_DATA, 0, ref(0x108), 0, ref(0x1C0)) + bytes(4))
    put(page, 0x108, struct.pack("<IIIIIIQII", CLIP_DESCRIPTION, 0, 0, 0, 0, ref(0x150), SET_MS, 3, 0))
    put(page, 0x150, struct.pack("<IIIII", ARRAY_LIST, 0, 2, ref(0x168), 2) + bytes(4))
    put(page, 0x168, struct.pack("<IIIII", OBJECT_ARRAY, 0, 2, ref(0x180), ref(0x1A0)) + bytes(4))
    put(page, 0x180, art_string("text/html", hashed=False))
    put(page, 0x1A0, art_string("text/plain", hashed=False))
    put(page, 0x1C0, struct.pack("<IIIII", ARRAY_LIST, 0, 1, ref(0x1D8), 1) + bytes(4))
    put(page, 0x1D8, struct.pack("<IIII", OBJECT_ARRAY, 0, 1, ref(0x1E8)))
    put(page, 0x1E8, struct.pack("<II7I", CLIP_ITEM, 0, 0, ref(0x250), 0, 0, ref(0x210), 0, 0) + bytes(4))
    put(page, 0x210, art_string(CLIP_TEXT, hashed=False))
    put(page, 0x250, art_string(CLIP_HTML))
    if with_owner:
        put(page, 0x300, struct.pack("<IIII", CLIPBOARD, 0, ref(0x0F0), ref(0x320)))
        put(page, 0x320, art_string("com.example.notes"))
    return page


def decoy_page() -> bytearray:
    """A share-target MIME list with a millisecond time after it, and a lone "text/plain": not clips."""
    page = bytearray(PAGE)
    put(page, 0x100, struct.pack("<IIIIIIQ", OTHER, 0, 0, 0, 0, ref(0x150), SET_MS))
    put(page, 0x150, struct.pack("<IIIII", ARRAY_LIST, 0, 1, ref(0x168), 1) + bytes(4))
    put(page, 0x168, struct.pack("<IIII", OBJECT_ARRAY, 0, 1, ref(0x180)))
    put(page, 0x180, art_string("text/plain"))
    put(page, 0x400, art_string("text/plain"))
    return page


# --- ART strings -------------------------------------------------------------------------------


def test_java_hash_matches_javas_string_hashcode():
    assert jo.java_hash("hello") == 99162322
    assert jo.java_hash("") == 0
    assert jo.java_hash("\u00e9t\u00e9") == java_hash("\u00e9t\u00e9")


def test_compressed_string_with_a_stored_hash_is_verified():
    data = bytes(16) + art_string("com.example.notes") + bytes(16)
    found = jo.read_string(data, 16, STRING)
    assert found.text == "com.example.notes" and found.compressed
    assert found.hash_check == "verified" and found.confidence == "high"


def test_utf16_string_is_read():
    text = "Caf\u00e9 \u00e0 7"
    found = jo.read_string(art_string(text), 0, STRING)
    assert found.text == text and not found.compressed and found.hash_check == "verified"


def test_string_without_a_computed_hash_is_structure_only():
    found = jo.read_string(art_string(CLIP_TEXT, hashed=False), 0, STRING)
    assert found.text == CLIP_TEXT and found.hash_check == "not computed" and found.confidence == "medium"


def test_wrong_hash_wrong_length_and_wrong_class_are_refused():
    good = bytearray(art_string("text/plain"))
    bad_hash = bytearray(good)
    bad_hash[12] ^= 1
    assert jo.read_string(bytes(bad_hash), 0, STRING) is None
    too_long = bytearray(good)
    struct.pack_into("<I", too_long, 8, 200 << 1)
    assert jo.read_string(bytes(too_long), 0, STRING) is None
    assert jo.read_string(bytes(good), 0, STRING + 8) is None
    with_byte_zero = art_string("text/plain", hashed=False).replace(b"text", b"te\x00t")
    assert jo.read_string(with_byte_zero, 0, STRING) is None


def test_the_string_class_is_learned_from_hash_verified_strings():
    data = b"".join(art_string(f"string number {n}") for n in range(12))
    data += art_string("decoy", klass=0x1234) + bytes(64)
    assert jo.learn_string_class(data) == STRING
    assert jo.learn_string_class(bytes(4096)) is None


def test_strings_are_listed_in_address_order():
    data = art_string("first one") + bytes(8) + art_string("second, \u00e9") + art_string("third", hashed=False)
    assert [s.text for s in jo.iter_strings(data, STRING)] == ["first one", "second, \u00e9", "third"]


# --- clipboard records -------------------------------------------------------------------------


def test_clip_record_is_decoded_through_its_references():
    clips = jo.find_clips(bytes(clip_page()), BASE, STRING)
    assert len(clips) == 1
    clip = clips[0]
    assert clip.offset == 0x108
    assert clip.time_ms == SET_MS and jo.utc(clip.time_ms) == "2026-12-11T12:00:00.123Z"
    assert clip.mimes == ["text/html", "text/plain"]
    assert clip.text.text == CLIP_TEXT and clip.html.text == CLIP_HTML
    assert clip.status == 3 and clip.package == "com.example.notes" and clip.linked


def html_only_clip_page() -> bytearray:
    """A clip whose MIME list is only text/html and whose item holds only mHtmlText."""
    page = clip_page()
    put(page, 0x150, struct.pack("<IIIII", ARRAY_LIST, 0, 1, ref(0x168), 1) + bytes(4))
    put(page, 0x168, struct.pack("<IIII", OBJECT_ARRAY, 0, 1, ref(0x180)))
    put(page, 0x1E8, struct.pack("<II7I", CLIP_ITEM, 0, 0, ref(0x250), 0, 0, 0, 0, 0) + bytes(4))
    return page


def test_an_html_only_clip_keeps_its_html_as_html_and_is_still_shown():
    clip = jo.find_clips(bytes(html_only_clip_page()), BASE, STRING)[0]
    assert clip.mimes == ["text/html"] and clip.text is None and clip.html.text == CLIP_HTML and clip.linked
    memory = FlatMemory(16 * PAGE)
    memory.buffer[5 * PAGE:6 * PAGE] = html_only_clip_page()
    process = Process(pid=4282, ppid=1, comm="systemui", uid=10100, task=0, mm=1, argv0="com.android.systemui")
    process.regions = [Region(BASE, BASE + PAGE, 0x3, "[anon:dalvik-main space]")]
    find = jo.decode_process(memory, process, [(BASE, 5 * PAGE, PAGE)], STRING)[0]
    assert find.value == CLIP_HTML and find.extra["html_text"] == CLIP_HTML and find.confidence == "high"


def test_clip_without_an_owner_has_no_source_package():
    clip = jo.find_clips(bytes(clip_page(with_owner=False)), BASE, STRING)[0]
    assert clip.package == "" and clip.text.text == CLIP_TEXT


def test_share_target_list_and_a_lone_mime_string_are_not_clips():
    assert jo.find_clips(bytes(decoy_page()), BASE, STRING) == []


def test_a_clip_in_a_page_no_process_maps_is_read_with_the_page_address_inferred():
    base, clips = jo.clips_in_page(bytes(clip_page()), STRING)
    assert base == BASE and clips[0].text.text == CLIP_TEXT


# --- notification records ----------------------------------------------------------------------


def s16(text) -> bytes:
    if text is None:
        return struct.pack("<i", -1)
    body = text.encode("utf-16-le") + b"\x00\x00"
    return struct.pack("<i", len(text)) + body + bytes(-len(body) % 4)


def s8(text) -> bytes:
    body = text.encode("utf-8") + b"\x00"
    return struct.pack("<i", len(text.encode("utf-8"))) + body + bytes(-len(body) % 4)


def bundle(entries: list[bytes]) -> bytes:
    content = struct.pack("<i", len(entries)) + b"".join(entries)
    return struct.pack("<i", len(content)) + b"BNDL" + content


CREATED_MS = 1796990460456   # 2026-12-11 12:01:00.456 UTC
WHEN_MS = 1796990459000


def notification_parcel(title="Test sender", text="LRMARK synthetic message", package="com.google.android.apps.messaging",
                        spanned_text=False) -> bytes:
    sbn = s16(package) + s16(package) + struct.pack("<ii", 2, 1) + s16("incoming_message:8") + struct.pack("<ii", 10120, 4397)
    header = struct.pack("<i", 1) + struct.pack("<IIQQ", 0x73682A85, 0x100, 0x68, 0) + struct.pack("<i", 0x0C)
    header += struct.pack("<QQ", WHEN_MS, CREATED_MS) + struct.pack("<ii", 1, 2) + s16(package) + struct.pack("<i", 0x7F08)
    if spanned_text:
        # one span whose own layout the decoder does not know, then the end mark
        text_entry = s16("android.text") + struct.pack("<ii", 10, 0) + s8(text) + struct.pack("<iiiiii", 17, 0, 0, 4, 0x21, 0)
    else:
        text_entry = s16("android.text") + struct.pack("<ii", 10, 1) + s8(text)
    entries = [s16("android.title") + struct.pack("<i", 0) + s16(title),
               s16("android.reduced.images") + struct.pack("<ii", 9, 1),
               text_entry,
               s16("android.template") + struct.pack("<i", 0) + s16("android.app.Notification$MessagingStyle"),
               s16("android.showWhen") + struct.pack("<ii", 9, 1)]
    return bytes(32) + sbn + header + bytes(40) + bundle(entries) + bytes(64)


def test_notification_title_text_package_and_times_are_read():
    found = jo.find_notifications(notification_parcel())
    assert len(found) == 1
    note = found[0]
    assert (note.title, note.text) == ("Test sender", "LRMARK synthetic message")
    assert note.package == "com.google.android.apps.messaging" and note.package_basis == "StatusBarNotification"
    assert note.created_ms == CREATED_MS and note.when_ms == WHEN_MS
    assert note.complete and note.confidence == "high"


def test_a_spanned_text_stops_the_walk_and_lowers_the_confidence():
    note = jo.find_notifications(notification_parcel(spanned_text=True))[0]
    assert note.title == "Test sender" and note.text == "LRMARK synthetic message"
    assert not note.complete and note.confidence == "medium"


def test_a_bundle_that_is_not_a_notification_is_left_out():
    other = bundle([s16("text") + struct.pack("<i", 0) + s16("hello"), s16("time") + struct.pack("<iq", 6, CREATED_MS)])
    assert jo.find_notifications(bytes(16) + other + bytes(16)) == []


def test_a_truncated_bundle_is_left_out():
    data = notification_parcel()
    cut = data.index(b"BNDL") + 40
    assert jo.find_notifications(data[:cut]) == []


# --- keyboard copies and target fields ---------------------------------------------------------


def native_heap(texts) -> bytes:
    """NUL-terminated copies in 0x70-byte slots, each followed by the two line ends Gboard keeps."""
    out = bytearray()
    for text in texts:
        slot = (text + "\n\n").encode("ascii") + b"\x00"
        out += slot + bytes(0x70 - len(slot))
    return bytes(out)


def test_typing_copies_are_grouped_into_one_sequence_with_a_branch():
    data = native_heap(["Lab note 0770", "Lab note 077", "Lab note 07700", "Lab note 07701", "Other line"])
    copies = jo.keyboard_texts(data, 0x7000_0000, STRING)
    sequences = jo.typing_sequences(copies)
    assert len(sequences) == 1
    sequence = sequences[0]
    assert [c.text for c in sequence.copies] == ["Lab note 077", "Lab note 0770", "Lab note 07700", "Lab note 07701"]
    assert sequence.branches  # 07700 and 07701 cannot both be starts of one longer copy


def test_single_tokens_that_grow_are_not_typing_sequences():
    data = native_heap(["hiiiiiiii", "hiiiiiiiii", "hiiiiiiiiii", "OEM_ERROR_1", "OEM_ERROR_12", "OEM_ERROR_123"])
    assert jo.typing_sequences(jo.keyboard_texts(data, 0, STRING)) == []


def test_two_unrelated_copies_are_not_a_sequence():
    data = native_heap(["Unrelated text", "Unrelated text A"])
    assert jo.typing_sequences(jo.keyboard_texts(data, 0, STRING)) == []


EDITOR = ("onStartInputView(EditorInfo{EditorInfo{packageName=com.example.bank, inputType=81, "
          "inputTypeString=Password, imeOptions=12000000, label=null, fieldId=2131, fieldName=pin_field, "
          "hintText=Enter PIN, initialToolType=1}}, true)")


def test_target_field_records_give_package_hint_and_password_flag():
    data = b"\x00" * 8 + EDITOR.encode() + b"\x00" * 8
    data += b"EditorInfo{packageName=com.example.editor, inputType=0, hintText=null}\x00"
    fields = jo.find_editor_fields(data)
    assert [(f.package, f.password) for f in fields] == [("com.example.bank", "yes"), ("com.example.editor", "unknown")]
    assert fields[0].hint == "Enter PIN" and fields[0].field_name == "pin_field" and fields[0].input_type == "0x81"
    assert fields[1].hint == ""


def test_input_type_password_variations():
    assert jo.password_field("81") == "yes"      # text, password
    assert jo.password_field("91") == "yes"      # text, visible password
    assert jo.password_field("e1") == "yes"      # text, web password
    assert jo.password_field("12") == "yes"      # number, password
    assert jo.password_field("21") == "no"       # text, e-mail address
    assert jo.password_field("") == "unknown"
    assert jo.password_field("0") == "unknown"   # TYPE_NULL: the field gave no type


# --- one process, read in address order ------------------------------------------------------


class FlatMemory:
    def __init__(self, size):
        self.buffer = bytearray(size)

    def read(self, address, length):
        if address + length > len(self.buffer):
            raise ValueError("outside the image")
        return bytes(self.buffer[address:address + length])


def test_one_process_is_read_in_address_order_and_every_finding_says_where():
    memory = FlatMemory(16 * PAGE)
    memory.buffer[5 * PAGE:6 * PAGE] = clip_page()
    parcel = notification_parcel()
    memory.buffer[9 * PAGE:9 * PAGE + len(parcel)] = parcel
    process = Process(pid=1419, ppid=1, comm="system_server", uid=1000, task=0, mm=1, argv0="system_server")
    process.regions = [Region(BASE, BASE + PAGE, 0x3, "[anon:dalvik-main space]"),
                       Region(0x7000_0000, 0x7000_1000, 0x3, "[anon:scudo:primary]")]
    mappings = [(BASE, 5 * PAGE, PAGE), (0x7000_0000, 9 * PAGE, PAGE)]
    finds = jo.decode_process(memory, process, mappings, STRING)
    clip = [f for f in finds if f.kind == "clipboard"][0]
    assert (clip.pid, clip.process, clip.region) == (1419, "system_server", "[anon:dalvik-main space]")
    assert clip.pa == 5 * PAGE + 0x108 and clip.va == BASE + 0x108
    assert clip.value == CLIP_TEXT and clip.confidence == "high" and clip.time_utc == "2026-12-11T12:00:00.123Z"
    note = [f for f in finds if f.kind == "notification"][0]
    assert note.pa == 9 * PAGE + parcel.index(b"BNDL") - 4 and note.extra["package"] == "com.google.android.apps.messaging"


def test_rows_carry_offset_process_pid_and_confidence(tmp_path):
    memory = FlatMemory(16 * PAGE)
    memory.buffer[5 * PAGE:6 * PAGE] = clip_page()
    process = Process(pid=30920, ppid=1, comm="putmethod.latin", uid=10200, task=0, mm=1,
                      argv0="com.google.android.inputmethod.latin")
    process.regions = [Region(BASE, BASE + PAGE, 0x3, "[anon:dalvik-main space]")]
    finds = jo.decode_process(memory, process, [(BASE, 5 * PAGE, PAGE)], STRING)
    rows = list(jo.rows(finds, lambda pa: (pa + 0x1000, 0)))
    clip = [r for r in rows if r["kind"] == "clipboard"][0]
    assert clip["file_offset"] == 5 * PAGE + 0x108 + 0x1000 and clip["address_hex"] == f"0x{5 * PAGE + 0x108:016x}"
    assert clip["pid"] == 30920 and clip["confidence"] == "high" and int(clip["length"]) > 0
    assert clip["source_package"] == "com.example.notes" and clip["mime_types"] == "text/html; text/plain"
    path = tmp_path / "java_candidates.csv"
    jo.write_csv(path, rows)
    read = list(csv.DictReader(path.open(encoding="utf-8", newline="")))
    assert read[0]["value"] == CLIP_TEXT and set(jo.CSV_FIELDS) <= set(read[0])


def test_typing_rows_are_worded_as_copies_not_keystrokes():
    memory = FlatMemory(16 * PAGE)
    heap = native_heap(["Lab note 077", "Lab note 0770", "Lab note 07700"])
    memory.buffer[2 * PAGE:2 * PAGE + len(heap)] = heap
    process = Process(pid=11321, ppid=1, comm="putmethod.latin", uid=10200, task=0, mm=1,
                      argv0="com.google.android.inputmethod.latin")
    process.regions = [Region(0x7000_0000, 0x7000_1000, 0x3, "[anon:libc_malloc]")]
    finds = jo.decode_process(memory, process, [(0x7000_0000, 2 * PAGE, PAGE)], STRING, keyboard=True)
    typing = [f for f in finds if f.kind == "typing-copy"]
    assert [f.value for f in typing] == ["Lab note 077", "Lab note 0770", "Lab note 07700"]
    assert all("not the order" in f.detail for f in typing)
    assert "backspace" not in " ".join(f.detail for f in typing).lower()


# --- the run report --------------------------------------------------------------------------


def test_run_report_shows_the_java_sections(tmp_path):
    from unbreakableforensics import runreport

    run_dir = tmp_path / "run"
    step_dir = run_dir / "20-java"
    step_dir.mkdir(parents=True)
    memory = FlatMemory(16 * PAGE)
    memory.buffer[5 * PAGE:6 * PAGE] = clip_page()
    process = Process(pid=1419, ppid=1, comm="system_server", uid=1000, task=0, mm=1, argv0="system_server")
    process.regions = [Region(BASE, BASE + PAGE, 0x3, "[anon:dalvik-main space]")]
    rows = list(jo.rows(jo.decode_process(memory, process, [(BASE, 5 * PAGE, PAGE)], STRING), lambda pa: (pa, 0)))
    jo.write_csv(step_dir / "java_candidates.csv", rows)
    (step_dir / "java_candidates.json").write_text(json.dumps({"candidates": len(rows)}), encoding="utf-8")
    record = {"case": "JAVA-01", "started_utc": "2026-12-13T10:00:00Z",
              "steps": [{"key": "java", "status": "completed", "out": "20-java"}]}
    (run_dir / "gui-run.json").write_text(json.dumps(record), encoding="utf-8")
    runreport.build(run_dir, tmp_path / "report")
    page = (tmp_path / "report" / "run-report.html").read_text(encoding="utf-8")
    assert "Java objects in app memory" in page
    assert "Clipboard records" in page and CLIP_TEXT in page
    assert "system_server (PID 1419)" in page and "confidence high" in page


def test_a_view_above_4_gib_finds_no_32_bit_reference_instead_of_crashing():
    # Lab-RATS active capture, 6.1.0 confirmation run: a buffer based above 4 GiB made refs_to crash.
    view = jo.View(b"\x00" * 64, 0x1_0000_0000)
    assert list(view.refs_to(view.base + 8, 8)) == []
    assert list(view.refs_to(0xFFFF_FFFF)) == []
