"""The DEX reader for code found in memory (unbreakableforensics/reverse/dex.py)."""
import struct

import pytest

from unbreakableforensics.reverse import dex

STRINGS = ["Lcom/example/Main;", "Landroid/telephony/SmsManager;", "Ljava/lang/Object;", "run",
           "sendTextMessage", "secret", "https://invented.example/c2"]


def build(strings=STRINGS, version=b"035", endian=dex.ENDIAN_CONSTANT):
    """A small DEX: strings, three types, one class (Main), two methods and one field."""
    types = [0, 1, 2]  # Main, SmsManager, Object
    methods = [(0, 0, 3), (1, 0, 4)]  # Main.run (defined here), SmsManager.sendTextMessage (an import)
    fields = [(0, 2, 5)]  # Main.secret
    head = 0x70
    string_ids_off = head
    type_ids_off = string_ids_off + 4 * len(strings)
    field_ids_off = type_ids_off + 4 * len(types)
    method_ids_off = field_ids_off + 8 * len(fields)
    class_defs_off = method_ids_off + 8 * len(methods)
    data_off = class_defs_off + 32
    data, offsets = bytearray(), []
    for text in strings:
        offsets.append(data_off + len(data))
        raw = text.encode("utf-8")
        data += bytes([len(text)]) + raw + b"\0"
    file_size = data_off + len(data)
    out = bytearray(b"dex\n" + version + b"\0")
    out += b"\0" * (0x70 - len(out))
    struct.pack_into("<III", out, 0x20, file_size, 0x70, endian)
    for at, (count, off) in ((0x38, (len(strings), string_ids_off)), (0x40, (len(types), type_ids_off)),
                             (0x50, (len(fields), field_ids_off)), (0x58, (len(methods), method_ids_off)),
                             (0x60, (1, class_defs_off)), (0x68, (len(data), data_off))):
        struct.pack_into("<II", out, at, count, off)
    out += b"".join(struct.pack("<I", o) for o in offsets)
    out += b"".join(struct.pack("<I", t) for t in types)
    out += b"".join(struct.pack("<HHI", *f) for f in fields)
    out += b"".join(struct.pack("<HHI", *m) for m in methods)
    out += struct.pack("<8I", 0, 1, 2, 0, 0xFFFFFFFF, 0, 0, 0)
    out += data
    assert len(out) == file_size
    return bytes(out)


def test_a_whole_dex_gives_its_classes_methods_imports_fields_and_strings():
    found = dex.read(build())
    assert found.whole and found.version == "035" and found.not_present == {}
    assert found.classes == ["Lcom/example/Main;"]
    assert found.methods == [("Lcom/example/Main;", "run", True),
                             ("Landroid/telephony/SmsManager;", "sendTextMessage", False)]
    assert found.imports == [("Landroid/telephony/SmsManager;", "sendTextMessage")]
    assert found.fields == [("Lcom/example/Main;", "secret", True)]
    assert "https://invented.example/c2" in found.strings


def test_a_partial_dex_reads_what_is_present_and_counts_the_rest():
    whole = build()
    found = dex.read(whole[:-20])  # the last strings' data is missing
    assert not found.whole and found.present == len(whole) - 20
    assert found.not_present.get("string_data", 0) >= 1
    assert any("partial" in note for note in found.notes)


def test_each_named_refusal():
    good = build()
    cases = {
        b"not a dex at all" + b"\0" * 200: "dex_bad_magic",
        build(version=b"041"): "dex_version_not_supported",
        build(endian=dex.REVERSE_ENDIAN_CONSTANT): "dex_reverse_endian",
        good[:0x40]: "dex_header_size",
    }
    wrong_size = bytearray(good)
    struct.pack_into("<I", wrong_size, 0x24, 0x78)
    cases[bytes(wrong_size)] = "dex_header_size"
    too_many = bytearray(good)
    struct.pack_into("<I", too_many, 0x40, dex.MAX_TYPE_IDS + 1)
    cases[bytes(too_many)] = "dex_count_too_large"
    outside = bytearray(good)
    struct.pack_into("<II", outside, 0x58, 2, len(good) - 4)  # method_ids running past file_size
    cases[bytes(outside)] = "dex_offset_outside_file"
    bad_index = bytearray(good)
    method_ids_off = struct.unpack_from("<I", good, 0x5C)[0]
    struct.pack_into("<HHI", bad_index, method_ids_off, 0, 0, 999)  # a name index past string_ids
    cases[bytes(bad_index)] = "dex_index_out_of_range"
    for data, code in cases.items():
        with pytest.raises(dex.DexRefused) as caught:
            dex.read(data)
        assert caught.value.code == code, code


def test_a_uleb128_longer_than_five_bytes_is_refused():
    with pytest.raises(dex.DexRefused) as caught:
        dex.uleb128(b"\x80" * 6, 0)
    assert caught.value.code == "dex_bad_leb128"
    assert dex.uleb128(b"\xe5\x8e\x26", 0) == (624485, 3)  # the usual textbook example of unsigned LEB128


def test_a_uleb128_stops_at_its_end_index():
    with pytest.raises(dex.DexRefused) as caught:
        dex.uleb128(b"\xe5\x8e\x26", 0, 2)
    assert caught.value.code == "dex_offset_not_present"
    assert dex.uleb128(b"\xe5\x8e\x26", 0, 3) == (624485, 3)


def test_the_strings_are_read_without_copying_the_dex_once_per_string(monkeypatch):
    # review, 9 December 2026: a slice per string made a large DEX take minutes or never finish
    strings = ["Lcom/example/Main;", "Landroid/telephony/SmsManager;", "Ljava/lang/Object;", "run",
               "sendTextMessage", "secret"] + [f"s{i:05d}" for i in range(2000)]
    data = build(strings=strings)
    plain, seen = dex.uleb128, []

    def watched(buffer, offset, end=None):
        seen.append(len(buffer))
        return plain(buffer, offset, end)

    monkeypatch.setattr(dex, "uleb128", watched)
    assert len(dex.read(data).strings) == len(strings)
    assert len(seen) == len(strings) and set(seen) == {len(data)}


def test_tables_after_a_missing_stretch_are_read_from_the_bytes_present():
    whole = build()
    holed = bytearray(whole)
    holed[0x70:0x80] = b"\0" * 16  # the first four string offsets are not present
    found = dex.read(bytes(holed), present_ranges=[(0, 0x70), (0x80, len(whole))])
    assert not found.whole and found.present == len(whole) - 16
    assert found.not_present["string_ids"] == 4
    assert "https://invented.example/c2" in found.strings  # a string whose offset entry is present
    assert found.classes == []  # the class's descriptor string was not present, so nothing is guessed


def test_a_range_outside_the_bytes_given_adds_nothing_to_the_present_count():
    # a range past the end once gave a negative present count (-5,762, release review)
    whole = build()
    found = dex.read(whole, present_ranges=[(0, len(whole)), (len(whole) + 0x1000, len(whole) + 0x2000)])
    assert found.present == len(whole)


def test_string_data_past_the_byte_budget_is_counted_not_decoded(monkeypatch):
    monkeypatch.setattr(dex, "MAX_STRING_BYTES", 20)
    found = dex.read(build())
    assert found.not_present.get("string_data_over_budget", 0) > 0
    assert any("string data decoded" in note for note in found.notes)
    assert sum(len(s) for s in found.strings) < sum(len(s) for s in STRINGS)
