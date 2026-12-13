"""GSM 7-bit alphabet, packing, and the gsm7 keyword encodings in the scanner.

Independent test vectors:

* Adam Firman, "The Curious Case of the Encoded SMS" (MSAB blog, 28 April 2025),
  https://www.msab.com/blog/the-curious-case-of-the-encoded-sms-a-forensic-puzzle-in-7-bit-pdu/
  gives user data 41 79 19 94 ... FA 07 decoding to "Are You Nerd Enough?".
* https://en.wikipedia.org/wiki/GSM_03.40 packs "Design@Home" to C4 F2 3C 7D 76 03 90 EF 76 19.
"""

import random

import pytest

from unbreakableforensics import gsm7
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.patterns import keyword_patterns
from unbreakableforensics.scanner import packed_search_skipped, scan
from unbreakableforensics.synth_sms import embed_packed

FIRMAN_USER_DATA = bytes.fromhex("41 79 19 94 7D D7 41 CE B2 9C 0C 2A BA DF F5 33 FA 07")
BASE = 0x10000000
TEXT = "Meet at the Riverside cafe"


def image_of(tmp_path, data, name="packed.lime"):
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return MemoryImage(path)


def test_firman_vector_decodes_and_packs_back():
    assert gsm7.unpack_text(FIRMAN_USER_DATA, 20) == "Are You Nerd Enough?"
    assert gsm7.pack(gsm7.encode("Are You Nerd Enough?")) == FIRMAN_USER_DATA


def test_wikipedia_design_at_home_vector():
    septets = gsm7.encode("Design@Home")
    assert septets == [0x44, 0x65, 0x73, 0x69, 0x67, 0x6E, 0x00, 0x48, 0x6F, 0x6D, 0x65]
    assert gsm7.pack(septets) == bytes.fromhex("C4 F2 3C 7D 76 03 90 EF 76 19")


def test_every_basic_character_round_trips_at_every_bit_offset():
    text = "".join(char for code, char in enumerate(gsm7.BASIC) if code != gsm7.ESC)
    septets = gsm7.encode(text)
    assert len(septets) == 127
    for bit_offset in range(8):
        assert gsm7.unpack_text(gsm7.pack(septets, bit_offset), len(septets), bit_offset) == text


def test_extension_characters_use_an_escape():
    assert gsm7.encode("\u20ac") == [0x1B, 0x65]
    assert gsm7.decode(gsm7.encode("{[~]}|^\\\u20ac\x0c")) == "{[~]}|^\\\u20ac\x0c"
    assert gsm7.encode("\n") == [0x0A]  # the basic line feed, not the extension form feed


def test_undefined_escapes_are_display_choices():
    assert gsm7.decode([0x1B, 0x41]) == "A"
    assert gsm7.decode([0x41, 0x1B]) == "A\u00a0"


def test_characters_outside_the_alphabet_are_refused():
    with pytest.raises(gsm7.Gsm7Error, match="U\\+1F600"):
        gsm7.encode("hi \N{GRINNING FACE}")
    assert not gsm7.can_encode("\u00e7")  # only the capital C-cedilla is in the basic table
    assert gsm7.can_encode("\u00c7")


def test_pack_and_unpack_check_their_arguments():
    with pytest.raises(ValueError):
        gsm7.pack([1], 8)
    with pytest.raises(gsm7.Gsm7Error):
        gsm7.pack([128])
    with pytest.raises(gsm7.Gsm7Error):
        gsm7.unpack(b"\x00", 2)
    with pytest.raises(gsm7.Gsm7Error):
        gsm7.decode([200])


def test_packed_variants_cover_eight_offsets_with_long_cores():
    variants = gsm7.packed_variants(TEXT)
    assert [v.bit_offset for v in variants] == list(range(8))
    for variant in variants:
        assert len(variant.core) >= 6
        assert variant.lead == (1 if variant.bit_offset else 0)
        assert variant.span == (variant.bit_offset + 7 * len(variant.septets) + 7) // 8
        packed = gsm7.pack(variant.septets, variant.bit_offset)
        assert variant.matches(packed, 0)
        assert not variant.matches(packed, 1)


def test_short_and_unencodable_keywords_are_skipped_with_a_reason():
    assert gsm7.packed_variants("1234567") == []
    assert gsm7.why_not_searchable("1234567") == "shorter than 8 septets"
    assert len(gsm7.packed_variants("12345678")) == 8
    assert len(gsm7.packed_variants("\u20ac\u20ac\u20ac\u20ac")) == 8  # four extension characters are eight septets
    reason = gsm7.why_not_searchable("emoji \N{GRINNING FACE} text")
    assert reason and "position 6" in reason
    assert gsm7.why_not_searchable(TEXT) is None
    skipped = packed_search_skipped(keyword_patterns(["short", TEXT, "emoji \N{GRINNING FACE} text"]))
    assert set(skipped) == {"keyword:short", "keyword:emoji \N{GRINNING FACE} text"}


def test_hex_text_octets():
    assert gsm7.hex_text_octets(b"xx41AFzz", 2, 2) == b"\x41\xaf"
    assert gsm7.hex_text_octets(b"41af", 0, 2) == b"\x41\xaf"
    assert gsm7.hex_text_octets(b"41AG", 0, 2) is None
    assert gsm7.hex_text_octets("41AF".encode("utf-16-le"), 0, 2, width=2) == b"\x41\xaf"
    assert gsm7.hex_text_octets(b"4\x011\x00", 0, 1, width=2) is None
    assert gsm7.hex_text_octets(b"41", 0, 2) is None
    with pytest.raises(ValueError):
        gsm7.hex_text_octets(b"41", 0, 1, width=3)


def test_context_unpacks_neighbouring_septets():
    septets = gsm7.encode("before " + TEXT + " after")
    data = gsm7.pack(septets, 3)
    first_bit = 3 + 7 * len("before ")
    before, hit, after = gsm7.context(data, first_bit // 8, first_bit % 8, len(TEXT), 7, 6)
    assert (before, hit, after) == ("before ", TEXT, " after")
    assert gsm7.context(data, len(data), 0, 5) is None


def test_keyword_found_at_each_bit_offset_inside_random_bytes(tmp_path):
    for bit_offset in range(8):
        data = bytearray(random.Random(100 + bit_offset).randbytes(8192))
        touched = embed_packed(data, 3001, gsm7.encode(TEXT), bit_offset)
        image = image_of(tmp_path, data, f"packed-{bit_offset}.lime")
        hits = list(scan(image, keyword_patterns([TEXT]), ("gsm7",)))
        found = [(h.address, h.bit_offset, h.length, h.encoding) for h in hits]
        assert found == [(BASE + 3001, bit_offset, touched, "gsm7")], bit_offset


def test_a_wrong_bit_in_a_shared_octet_is_rejected(tmp_path):
    data = bytearray(4096)
    embed_packed(data, 1000, gsm7.encode(TEXT), 3)
    patterns = keyword_patterns([TEXT])
    near_miss = bytearray(data)
    near_miss[1000] ^= 0x08  # bit 3 of the first octet is the keyword's first bit
    assert list(scan(image_of(tmp_path, near_miss, "miss.lime"), patterns, ("gsm7",))) == []
    other_data = bytearray(data)
    other_data[1000] ^= 0x04  # bit 2 belongs to whatever came before
    assert len(list(scan(image_of(tmp_path, other_data, "other.lime"), patterns, ("gsm7",)))) == 1


def test_plain_text_searches_do_not_see_packed_text(tmp_path):
    data = bytearray(4096)
    embed_packed(data, 500, gsm7.encode(TEXT), 0)
    image = image_of(tmp_path, data)
    assert list(scan(image, keyword_patterns([TEXT]), ("ascii", "utf-16le"))) == []
    assert len(list(scan(image, keyword_patterns([TEXT]), ("gsm7",)))) == 1


def test_hexadecimal_forms_in_both_cases(tmp_path):
    septets = gsm7.encode(TEXT)
    data = bytearray(8192)
    upper = b"0791" + gsm7.pack(septets, 0).hex().upper().encode("ascii")
    data[100 : 100 + len(upper)] = upper
    lower = ("00" + gsm7.pack(septets, 5).hex()).encode("utf-16-le")  # lead octet's low five bits are fill
    data[4000 : 4000 + len(lower)] = lower
    span_0 = (7 * len(septets) + 7) // 8
    span_5 = (5 + 7 * len(septets) + 7) // 8
    hits = list(scan(image_of(tmp_path, data), keyword_patterns([TEXT]), ("gsm7", "gsm7-hex", "gsm7-hex-utf16le")))
    found = sorted((h.encoding, h.address - BASE, h.length, h.bit_offset) for h in hits)
    assert found == [("gsm7-hex", 104, 2 * span_0, 0), ("gsm7-hex-utf16le", 4004, 4 * span_5, 5)]


def test_mixed_case_hexadecimal_text_is_a_known_gap(tmp_path):
    packed = gsm7.pack(gsm7.encode(TEXT), 0).hex()
    mixed = "".join(c.upper() if i % 2 else c for i, c in enumerate(packed)).encode("ascii")
    if mixed in (packed.encode("ascii"), packed.upper().encode("ascii")):
        pytest.skip("this keyword's hex has too few letters to mix cases")
    data = bytearray(4096)
    data[64 : 64 + len(mixed)] = mixed
    assert list(scan(image_of(tmp_path, data), keyword_patterns([TEXT]), ("gsm7-hex",))) == []


def test_a_keyword_across_a_chunk_edge_is_reported_once(tmp_path):
    data = bytearray(random.Random(5).randbytes(3 * 4096))
    embed_packed(data, 4096 - 9, gsm7.encode(TEXT), 6)
    hits = list(scan(image_of(tmp_path, data), keyword_patterns([TEXT]), ("gsm7",), chunk_size=4096, overlap=256))
    assert [(h.address, h.bit_offset) for h in hits] == [(BASE + 4096 - 9, 6)]


def test_unknown_encoding_is_refused(tmp_path):
    with pytest.raises(ValueError, match="gsm7"):
        list(scan(image_of(tmp_path, bytes(64)), keyword_patterns([TEXT]), ("gsm8",)))
