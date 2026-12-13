"""SMS-DELIVER encoding, decoding and candidate search.

Address and time-stamp vectors are the worked examples on
https://en.wikipedia.org/wiki/GSM_03.40 (which summarises 3GPP TS 23.040).
"""

import datetime as dt
import random

import pytest

from unbreakableforensics import gsm7
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.sms_pdu import (
    CANDIDATE,
    CSV_FIELDS,
    PduError,
    decode_deliver,
    decode_timestamp,
    encode_alphanumeric,
    encode_deliver,
    encode_number,
    encode_smsc,
    encode_timestamp,
    find_deliver,
)
from unbreakableforensics.synth_sms import CONCAT_HEADER, build_sms_fixture

BASE = 0x20000000
WHEN = dt.datetime(2026, 11, 4, 18, 5, 9, tzinfo=dt.timezone(dt.timedelta(hours=1)))
TEXT = "Meet at the Riverside cafe 14:30"


def image_of(tmp_path, data, name="sms.lime"):
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path)


# --- published vectors -------------------------------------------------------


def test_wikipedia_number_vector():
    assert encode_number("+15551234567") == bytes.fromhex("0B 91 51 55 21 43 65 F7")


def test_wikipedia_alphanumeric_address_vector():
    assert encode_alphanumeric("Design@Home") == bytes.fromhex("14 D0 C4 F2 3C 7D 76 03 90 EF 76 19")


def test_wikipedia_timestamp_vector():
    octets = bytes.fromhex("31 30 52 32 10 65 8A")
    assert decode_timestamp(octets) == "2013-03-25T23:01:56-07:00"
    pst = dt.timezone(dt.timedelta(hours=-7))
    assert encode_timestamp(dt.datetime(2013, 3, 25, 23, 1, 56, tzinfo=pst)) == octets


# --- encoder checks -----------------------------------------------------------


def test_encoder_refuses_values_a_pdu_cannot_hold():
    with pytest.raises(PduError):
        encode_number("+44 7700")
    with pytest.raises(PduError):
        encode_alphanumeric("A much too long name")
    with pytest.raises(PduError):
        encode_timestamp(dt.datetime(2026, 1, 1))  # no time zone
    with pytest.raises(PduError):
        encode_timestamp(dt.datetime(2026, 1, 1, tzinfo=dt.timezone(dt.timedelta(minutes=10))))
    with pytest.raises(PduError):
        encode_deliver("+447700900123", "x" * 161, WHEN)
    with pytest.raises(PduError):
        encode_deliver("+447700900123", TEXT, WHEN, alphabet="latin1")


# --- decoding -----------------------------------------------------------------


def test_decode_with_service_centre_information():
    pdu = encode_deliver("+447700900123", TEXT, WHEN, smsc="+447700900000")
    tpdu = 1 + pdu[0]
    found = decode_deliver(pdu, tpdu)
    assert found.smsc == "+447700900000" and found.pdu_offset == 0 and found.length == len(pdu)
    assert found.sender == "+447700900123" and found.sender_type == 0x91
    assert found.timestamp == "2026-11-04T18:05:09+01:00" and found.text == TEXT
    assert found.alphabet == "gsm7" and found.concat is None
    ignored = decode_deliver(pdu, tpdu, smsc=False)
    assert ignored.smsc is None and ignored.pdu_offset == tpdu


def test_decode_without_service_centre_information():
    pdu = encode_deliver("07700900456", TEXT, WHEN)
    found = decode_deliver(pdu, 0)
    assert found.smsc is None and found.sender == "07700900456" and found.sender_type == 0x81
    assert decode_deliver(pdu, 0, smsc=True) is None


def test_concatenated_message_skips_the_header_and_fill_bit():
    pdu = encode_deliver("ParcelBox", "Part two of the message", WHEN, header=CONCAT_HEADER)
    found = decode_deliver(pdu, 0)
    assert found.sender == "ParcelBox" and found.sender_type == 0xD0
    assert found.concat == (42, 2, 2) and found.header == CONCAT_HEADER
    assert found.text == "Part two of the message"


def test_sixteen_bit_concatenation_reference():
    header = bytes([0x08, 0x04, 0x01, 0x2C, 0x03, 0x01])  # reference 300, part 1 of 3
    found = decode_deliver(encode_deliver("+447700900123", TEXT, WHEN, header=header), 0)
    assert found.concat == (300, 3, 1) and found.text == TEXT


def test_ucs2_text_with_and_without_a_header():
    text = "Running late \N{GRINNING FACE} see you soon"
    assert decode_deliver(encode_deliver("07700900456", text, WHEN, alphabet="ucs2"), 0).text == text
    found = decode_deliver(encode_deliver("07700900456", text, WHEN, alphabet="ucs2", header=CONCAT_HEADER), 0)
    assert found.text == text and found.alphabet == "ucs2" and found.concat == (42, 2, 2)


def test_eight_bit_data_decodes_without_text():
    # Layout without SMSC: 0 first octet, 1-8 address, 9 PID, 10 DCS, 11-17 time stamp, 18 UDL.
    pdu = bytearray(encode_deliver("07700900456", "12345678", WHEN))
    pdu[10] = 0x04  # 8-bit data, so UDL counts octets
    data = bytes(pdu[:18]) + bytes([4]) + b"\x01\x02\x03\x04"
    found = decode_deliver(data, 0)
    assert found is not None and found.alphabet == "8bit" and found.text is None


def mutate(pdu: bytes, index: int, value: int) -> bytes:
    changed = bytearray(pdu)
    changed[index] = value
    return bytes(changed)


def test_strict_checks_reject_malformed_pdus():
    pdu = encode_deliver("07700900456", TEXT, WHEN)
    # Layout without SMSC: 0 first octet, 1-8 address, 9 PID, 10 DCS, 11-17 time stamp, 18 UDL.
    assert decode_deliver(pdu, 0) is not None
    assert decode_deliver(mutate(pdu, 0, 0x05), 0) is None  # TP-MTI 01 is SMS-SUBMIT
    assert decode_deliver(mutate(pdu, 0, 0x14), 0) is None  # unused bit 4 set
    assert decode_deliver(mutate(pdu, 2, 0x01), 0) is None  # type of address without bit 7
    assert decode_deliver(mutate(pdu, 3, 0x7A), 0) is None  # digit 0xA in the number
    assert decode_deliver(mutate(pdu, 9, 0x7F), 0) is None  # PID: SIM data download
    assert decode_deliver(mutate(pdu, 10, 0x24), 0) is None  # DCS: compressed text
    assert decode_deliver(mutate(pdu, 12, 0x31), 0) is None  # month 13
    assert decode_deliver(mutate(pdu, 11, 0xA6), 0) is None  # non-BCD year digit
    assert decode_deliver(mutate(pdu, 17, 0x75), 0) is None  # 57 quarter hours
    assert decode_deliver(mutate(pdu, 18, 0), 0) is None  # no user data
    assert decode_deliver(mutate(pdu, 18, 161), 0) is None  # too many septets
    assert decode_deliver(pdu[:-1], 0) is None  # user data cut short
    assert decode_deliver(pdu, len(pdu)) is None


def test_thirtieth_of_february_is_rejected():
    feb = bytearray(encode_deliver("07700900456", TEXT, dt.datetime(2026, 2, 28, 12, 0, 0, tzinfo=dt.timezone.utc)))
    assert decode_deliver(bytes(feb), 0) is not None
    feb[13] = 0x03  # day 30
    assert decode_deliver(bytes(feb), 0) is None


def test_odd_number_needs_an_f_filler():
    pdu = encode_deliver("07700900456", TEXT, WHEN)  # 11 digits, so the last octet ends in F
    assert pdu[8] >> 4 == 0x0F
    assert decode_deliver(mutate(pdu, 8, pdu[8] & 0x0F), 0) is None


def test_bad_headers_are_rejected():
    overrun = bytes([0x00, 0x05, 0x2A, 0x02, 0x02])  # element claims five octets, header holds three
    assert decode_deliver(encode_deliver("07700900456", TEXT, WHEN, header=overrun), 0) is None
    part_zero = bytes([0x00, 0x03, 0x2A, 0x02, 0x00])
    assert decode_deliver(encode_deliver("07700900456", TEXT, WHEN, header=part_zero), 0) is None
    part_three_of_two = bytes([0x00, 0x03, 0x2A, 0x02, 0x03])
    assert decode_deliver(encode_deliver("07700900456", TEXT, WHEN, header=part_three_of_two), 0) is None


def test_candidate_regex_is_only_a_prefilter():
    pdu = encode_deliver("07700900456", TEXT, WHEN)
    assert CANDIDATE.match(pdu)
    assert not CANDIDATE.match(mutate(pdu, 0, 0x05))
    bad_date = mutate(pdu, 12, 0x31)  # BCD but month 13: the regex passes it, the decoder does not
    assert CANDIDATE.match(bad_date) and decode_deliver(bad_date, 0) is None


# --- searching an image -------------------------------------------------------


def test_random_bytes_give_no_candidates(tmp_path):
    # 64 MiB of random bytes (seed 7) gave 4 prefilter matches and no candidates
    # when measured; this smaller image keeps the test fast.
    data = random.Random(7).randbytes(4 * 1024 * 1024)
    assert list(find_deliver(image_of(tmp_path, data))) == []


def test_binary_pdu_found_once_across_a_chunk_edge(tmp_path):
    pdu = encode_deliver("+447700900123", TEXT, WHEN, smsc="+447700900000")
    data = bytearray(3 * 4096)
    at = 4096 - 20  # the service-centre field and TPDU start before the edge, the text crosses it
    data[at : at + len(pdu)] = pdu
    found = list(find_deliver(image_of(tmp_path, data), ("binary",), chunk_size=4096, overlap=512))
    assert [(c.address, c.form, c.pdu.text) for c in found] == [(BASE + at, "binary", TEXT)]
    assert found[0].pdu_hex == pdu.hex()


def test_tpdu_owned_by_the_next_chunk_is_reported_once(tmp_path):
    pdu = encode_deliver("+447700900123", TEXT, WHEN, smsc="+447700900000")
    tpdu = 1 + pdu[0]
    data = bytearray(3 * 4096)
    at = 4096 - tpdu + 1  # service-centre field in chunk 0, TPDU in chunk 1
    data[at : at + len(pdu)] = pdu
    found = list(find_deliver(image_of(tmp_path, data), ("binary",), chunk_size=4096, overlap=512))
    assert [c.address for c in found] == [BASE + at]


def test_hex_text_as_in_the_raw_table(tmp_path):
    pdu = encode_deliver("+447700900123", TEXT, WHEN, smsc="+447700900000")
    data = bytearray(8192)
    row = b"pdu\x00" + pdu.hex().upper().encode("ascii") + b"\x00"
    data[1000 : 1000 + len(row)] = row
    lower = pdu.hex().encode("ascii")
    data[5000 : 5000 + len(lower)] = lower
    found = list(find_deliver(image_of(tmp_path, data), ("hex-text",)))
    assert [(c.address - BASE, c.form, c.pdu.smsc, c.pdu.text) for c in found] == [
        (1004, "hex-text", "+447700900000", TEXT),
        (5000, "hex-text", "+447700900000", TEXT),
    ]


def test_hex_text_a_little_way_into_a_run_is_found_from_0_3_4(tmp_path):
    # Before 0.3.4 this was a known gap: only the start of a run was tried.
    pdu = encode_deliver("+447700900123", TEXT, WHEN, smsc="+447700900000")
    data = bytearray(4096)
    text = b"DEADBEEF" + pdu.hex().upper().encode("ascii")
    data[100 : 100 + len(text)] = text
    found = list(find_deliver(image_of(tmp_path, data), ("hex-text",)))
    assert [(c.address - BASE, c.pdu.smsc, c.pdu.text, c.pdu_hex) for c in found] == [(108, "+447700900000", TEXT, pdu.hex())]


def test_hex_text_more_than_40_characters_into_a_run_is_a_known_gap(tmp_path):
    pdu = encode_deliver("+447700900123", TEXT, WHEN, smsc="+447700900000")
    data = bytearray(4096)
    text = b"DEADBEEF" * 6 + pdu.hex().upper().encode("ascii")  # starts 48 characters in
    data[100 : 100 + len(text)] = text
    assert list(find_deliver(image_of(tmp_path, data), ("hex-text",))) == []


def test_random_hexadecimal_text_gives_no_candidates(tmp_path):
    # 2 MiB of random hexadecimal characters in runs of 32 to 512, separated by
    # a zero byte (seed 11). Measured with 0.3.4: no candidates.
    rng = random.Random(11)
    data = bytearray()
    while len(data) < 2 * 1024 * 1024:
        data += "".join(rng.choice("0123456789abcdefABCDEF") for _ in range(rng.randint(32, 512))).encode("ascii") + b"\x00"
    assert list(find_deliver(image_of(tmp_path, bytes(data)), ("hex-text",))) == []


# The three PDUs that the Android 14 emulator's modem passed on in pilot P1 (4
# November 2026), as hexadecimal text after "+CMT: 0" and a carriage return.
# Each starts with 00, an empty service-centre field. The senders are in the
# Ofcom drama range and the texts were planted, so the data are fictional.
P1_HEX = [
    (
        "00000b817007900058f8000062114032503100274ce9b4390549734b62ad2a2382dae5321d14a683e8e832681c369741613ac8fd7ebb01",
        "07700900858",
        "2026-11-04T23:05:13+00:00",
        "LRSMS R9KD5U2D meet at the cafe at noon",
    ),
    (
        "00000b817007900070f0000062114032507100274ce9b439050571c65933875582dae5321d14a683e8e832681c369741613ac8fd7ebb01",
        "07700900070",
        "2026-11-04T23:05:17+00:00",
        "LRSMS A8F3M9XJ meet at the cafe at noon",
    ),
    (
        "00000b817007900006f4000062114032501200274ce9b439054da3c4ebd2aabd81dae5321d14a683e8e832681c369741613ac8fd7ebb01",
        "07700900604",
        "2026-11-04T23:05:21+00:00",
        "LRSMS SQDWKVZ7 meet at the cafe at noon",
    ),
]


def test_hex_text_with_an_empty_service_centre_field(tmp_path):
    data = bytearray(16384)
    expected = []
    for (text, sender, when, body), at, form in zip(P1_HEX, (1000, 6000, 11000), ("hex-text", "hex-text-utf16le", "hex-text")):
        if form == "hex-text":
            line = b"+CMT: 0\r" + (text.upper() if at == 11000 else text).encode("ascii") + b"\r"
            start = at + len(b"+CMT: 0\r")
        else:
            line = ("+CMT: 0\r" + text + "\r").encode("utf-16-le")
            start = at + 2 * len("+CMT: 0\r")
        data[at : at + len(line)] = line
        expected.append((start, form, sender, when, body, text))
    found = list(find_deliver(image_of(tmp_path, data)))
    got = sorted((c.address - BASE, c.form, c.pdu.sender, c.pdu.timestamp, c.pdu.text, c.pdu_hex) for c in found)
    assert got == sorted(expected)
    for candidate in found:
        # The candidate starts at the 00, so the whole PDU is reported, and the
        # empty field is labelled differently from "none recognised".
        assert candidate.pdu.pdu_offset == 0 and candidate.pdu.tpdu_offset == 1 and candidate.pdu.length == 55
        row = candidate.row()
        assert row["smsc"] == "" and row["smsc_basis"] == "inferred (empty field)"


def test_hex_text_starting_00_that_is_not_a_pdu_gives_nothing(tmp_path):
    data = bytearray(4096)
    # 00 then octets that are not an SMS-DELIVER TPDU: ff, more zeros, and the
    # P1 TPDU with its first octet changed to 01 (SMS-SUBMIT).
    for at, text in ((100, "00" + "ff" * 40), (1000, "0000" + "00" * 40), (2000, "0001" + P1_HEX[0][0][4:])):
        data[at : at + len(text)] = text.encode("ascii")
    assert list(find_deliver(image_of(tmp_path, data), ("hex-text",))) == []


def test_binary_pdu_after_an_empty_service_centre_field_is_unchanged(tmp_path):
    # The binary search tries every offset, so it already finds the TPDU after
    # the 00; it reports it from the TPDU, with no service centre recognised.
    data = bytearray(4096)
    pdu = bytes.fromhex(P1_HEX[0][0])
    data[64 : 64 + len(pdu)] = pdu
    (candidate,) = find_deliver(image_of(tmp_path, data), ("binary",))
    assert candidate.address == BASE + 65 and candidate.pdu.length == 54
    assert candidate.row()["smsc"] == "" and candidate.row()["smsc_basis"] == ""


def test_utf16le_hex_text(tmp_path):
    pdu = encode_deliver("ParcelBox", "Part two of the message", WHEN, header=CONCAT_HEADER)
    data = bytearray(8192)
    wide = pdu.hex().upper().encode("utf-16-le")
    data[2002 : 2002 + len(wide)] = wide
    found = list(find_deliver(image_of(tmp_path, data), ("hex-text-utf16le",)))
    assert [(c.address - BASE, c.pdu.sender, c.pdu.concat) for c in found] == [(2002, "ParcelBox", (42, 2, 2))]
    assert list(find_deliver(image_of(tmp_path, data, "again.lime"), ("binary", "hex-text"))) == []


def test_unknown_form_is_refused(tmp_path):
    with pytest.raises(ValueError, match="hex-text"):
        list(find_deliver(image_of(tmp_path, bytes(64)), ("pdf",)))


def test_rows_match_the_csv_columns(tmp_path):
    pdu = encode_deliver("ParcelBox", "Part two of the message", WHEN, header=CONCAT_HEADER)
    data = bytearray(4096)
    data[64 : 64 + len(pdu)] = pdu
    (candidate,) = find_deliver(image_of(tmp_path, data))
    row = candidate.row()
    assert list(row) == CSV_FIELDS
    assert row["concat_ref"] == 42 and row["sender_type"] == "0xd0" and row["smsc"] == "" and row["smsc_basis"] == ""


def test_an_ambiguous_service_centre_takes_the_longest_reading_and_is_labelled_inferred(tmp_path):
    # The genuine field is 07 91 44 77 00 09 00 00 (+447700900000). The two
    # chance octets before it, 09 81, make a 9-octet field that also decodes:
    # 16 digits, one more than an E.164 number can have, so not a real number.
    genuine = encode_smsc("+447700900000")
    prefix = bytes([0x09, 0x81]) + genuine
    pdu = prefix + encode_deliver("+447700900123", TEXT, WHEN)
    assert decode_deliver(pdu[2:], len(genuine)).smsc == "+447700900000"  # the shorter reading is valid too
    found = decode_deliver(pdu, len(prefix))
    assert found.smsc == "7019447700900000" and found.pdu_offset == 0 and found.length == len(pdu)
    data = bytearray(4096)
    data[64 : 64 + len(pdu)] = pdu
    (candidate,) = find_deliver(image_of(tmp_path, data), ("binary",))
    row = candidate.row()
    assert candidate.address == BASE + 64
    assert row["smsc"] == "7019447700900000" and row["smsc_basis"] == "inferred"


def test_sms_fixture_ground_truth(tmp_path):
    manifest = build_sms_fixture(tmp_path / "sms.lime")
    found = list(find_deliver(MemoryImage(tmp_path / "sms.lime")))
    got = sorted((c.address, c.form, c.pdu.sender, c.pdu.timestamp, c.pdu.text) for c in found)
    expected = sorted((m["address"], m["form"], m["sender"], m["timestamp"], m["text"]) for m in manifest["sms"])
    assert got == expected and len(got) == 5
    assert {m["form"] for m in manifest["sms"]} == {"binary", "hex-text", "hex-text-utf16le"}
    blank = build_sms_fixture(tmp_path / "blank.lime", blank=True)
    assert blank["artefacts"] == [] and list(find_deliver(MemoryImage(tmp_path / "blank.lime"))) == []


def test_sms_fixture_is_deterministic(tmp_path):
    first = build_sms_fixture(tmp_path / "a.lime", seed=11)
    second = build_sms_fixture(tmp_path / "b.lime", seed=11)
    assert first["image_sha256"] == second["image_sha256"]
    assert first["artefacts"] == second["artefacts"]
    for item in first["artefacts"]:
        if item["encoding"] == "gsm7":
            data = MemoryImage(tmp_path / "a.lime").read(item["address"], item["length"])
            assert gsm7.unpack_text(data, len(gsm7.encode(item["value"])), item["bit_offset"]) == item["value"]


def test_hex_text_straight_after_the_sender_digits_as_in_p1(tmp_path):
    # Pilot P1, 5 November 2026: 10 of the 17 hexadecimal-text copies were not
    # decoded by 0.3.3. In the three I viewed, the PDU text came straight after
    # the sender's number in decimal digits (11 characters, so the PDU starts at
    # an odd position in the run), in what looks like a database record. The
    # bytes before the digits here are those seen at 0x41c42eb0.
    data = bytearray(16384)
    expected = []
    prefix = bytes.fromhex("010909032309816909 5b2301a1a8cf3028ff030000".replace(" ", ""))
    for (text, sender, when, body), at, form in zip(P1_HEX, (1000, 6000, 11000), ("hex-text", "hex-text-utf16le", "hex-text")):
        record = sender + (text.upper() if at != 6000 else text)
        if form == "hex-text":
            line = prefix + record.encode("ascii") + b"\x00"
            start = at + len(prefix) + len(sender)
        else:
            line = prefix + record.encode("utf-16-le") + b"\x00\x00"
            start = at + len(prefix) + 2 * len(sender)
        data[at : at + len(line)] = line
        expected.append((start, form, sender, when, body, text))
    found = list(find_deliver(image_of(tmp_path, data)))
    hex_found = sorted((c.address - BASE, c.form, c.pdu.sender, c.pdu.timestamp, c.pdu.text, c.pdu_hex) for c in found if c.form != "binary")
    assert hex_found == sorted(expected)
    for candidate in found:
        if candidate.form != "binary":
            assert candidate.row()["smsc_basis"] == "inferred (empty field)" and candidate.pdu.length == 55


def test_a_pdu_found_in_a_run_is_reported_once(tmp_path):
    # The P1 TPDU also starts with 00, so without stopping at the first PDU
    # found, the TPDU two characters further on would be reported again.
    data = bytearray(4096)
    text = P1_HEX[0][0].encode("ascii")
    data[100 : 100 + len(text)] = text
    found = list(find_deliver(image_of(tmp_path, data), ("hex-text",)))
    assert [(c.address - BASE, c.pdu.length) for c in found] == [(100, 55)]


def test_mixed_case_hexadecimal_text_is_found(tmp_path):
    # HANDOFF.md listed mixed-case hexadecimal as a known gap; the run pattern and the decoder accept it.
    pdu = encode_deliver("+447700900123", TEXT, WHEN, smsc="+447700900000")
    mixed = "".join(ch.upper() if i % 2 else ch for i, ch in enumerate(pdu.hex())).encode("ascii")
    assert mixed != mixed.lower() and mixed != mixed.upper()
    data = bytearray(8192)
    data[200 : 200 + len(mixed)] = mixed
    wide = b"".join(bytes([byte, 0]) for byte in mixed)
    data[4000 : 4000 + len(wide)] = wide
    found = list(find_deliver(image_of(tmp_path, data), ("hex-text", "hex-text-utf16le")))
    assert [(c.address - BASE, c.form, c.pdu.smsc, c.pdu.text) for c in found] == [
        (200, "hex-text", "+447700900000", TEXT), (4000, "hex-text-utf16le", "+447700900000", TEXT)]
