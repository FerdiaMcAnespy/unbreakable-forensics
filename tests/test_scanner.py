import pytest

from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.patterns import builtin_patterns, keyword_patterns, select
from unbreakableforensics.scanner import Hit, HitSummary, printable, scan


def image_with(tmp_path, data: bytes, start: int = 0x40000000, name: str = "s.lime") -> MemoryImage:
    path = tmp_path / name
    write_lime(path, [(start, data)])
    return MemoryImage(path)


def test_ascii_hit_address_offset_and_value(tmp_path):
    data = bytearray(4096)
    url = b"https://www.example.org/case/abc123"
    data[100 : 100 + len(url)] = url
    image = image_with(tmp_path, bytes(data))
    [hit] = [h for h in scan(image, select(builtin_patterns(), ["url"]))]
    assert hit.encoding == "ascii"
    assert hit.address == 0x40000000 + 100
    assert hit.file_offset == 32 + 100
    assert hit.length == len(url)
    assert hit.value == url.decode()


def test_utf16_hit_maps_back_to_the_image(tmp_path):
    data = bytearray(4096)
    email = "lr.test@example.net".encode("utf-16-le")
    data[1001 : 1001 + len(email)] = email  # odd offset on purpose
    image = image_with(tmp_path, bytes(data))
    [hit] = list(scan(image, select(builtin_patterns(), ["email"])))
    assert hit.encoding == "utf-16le"
    assert hit.address == 0x40000000 + 1001
    assert hit.length == len(email)
    assert hit.value == "lr.test@example.net"
    assert image.read(hit.address, hit.length) == email


def test_strings_across_chunk_edges_are_found_once(tmp_path):
    data = bytearray(64 * 1024)
    ascii_url = b"https://www.example.org/edge/ascii-one"
    wide_mail = "edge.wide@example.net".encode("utf-16-le")
    data[8192 - 10 : 8192 - 10 + len(ascii_url)] = ascii_url
    data[16384 - 7 : 16384 - 7 + len(wide_mail)] = wide_mail
    image = image_with(tmp_path, bytes(data))
    patterns = select(builtin_patterns(), ["url", "email"])
    big = sorted((h.pattern, h.encoding, h.address, h.length) for h in scan(image, patterns))
    small = [(h.pattern, h.encoding, h.address, h.length) for h in scan(image, patterns, chunk_size=4096, overlap=1024)]
    assert len(big) == 2
    assert sorted(small) == big
    assert len(small) == len(set(small))


def test_without_overlap_edge_strings_are_cut(tmp_path):
    """The fault the overlap exists to prevent: the validation would catch it."""
    data = bytearray(16 * 1024)
    url = b"https://www.example.org/edge/needs-overlap"
    data[8192 - 10 : 8192 - 10 + len(url)] = url
    image = image_with(tmp_path, bytes(data))
    [hit] = list(scan(image, select(builtin_patterns(), ["url"]), chunk_size=8192, overlap=0))
    assert hit.length < len(url)


def test_literal_keywords_in_both_encodings_including_non_ascii(tmp_path):
    data = bytearray(4096)
    word = "caf\u00e9-LR-0001"
    encoded = word.encode("utf-8")
    data[10 : 10 + len(encoded)] = encoded
    wide = word.encode("utf-16-le")
    data[2000 : 2000 + len(wide)] = wide
    image = image_with(tmp_path, bytes(data))
    hits = list(scan(image, keyword_patterns([word])))
    assert {(h.encoding, h.address - 0x40000000) for h in hits} == {("ascii", 10), ("utf-16le", 2000)}
    assert all(h.value == word for h in hits)


def test_encoding_selection_and_errors(tmp_path):
    data = bytearray(4096)
    data[0:19] = b"lr.only@example.net"
    image = image_with(tmp_path, bytes(data))
    email = select(builtin_patterns(), ["email"])
    assert list(scan(image, email, encodings=("utf-16le",))) == []
    assert len(list(scan(image, email, encodings=("ascii",)))) == 1
    with pytest.raises(ValueError):
        list(scan(image, email, encodings=("utf-32",)))


def test_hits_in_different_ranges_report_the_right_range(tmp_path):
    path = tmp_path / "two.lime"
    block = bytearray(4096)
    block[5:24] = b"lr.rng1@example.net"
    write_lime(path, [(0x1000, bytes(4096)), (0x9000, bytes(block))])
    [hit] = list(scan(MemoryImage(path), select(builtin_patterns(), ["email"])))
    assert hit.range_index == 1 and hit.address == 0x9005


def make_hit(value, address, encoding="ascii", decoded=None):
    return Hit("url", "web", encoding, address, address, len(value), value, decoded, 0)


def test_hit_summary_counts_and_ordering():
    summary = HitSummary(max_unique_per_pattern=2)
    summary.add(make_hit("b", 50))
    summary.add(make_hit("a", 10))
    summary.add(make_hit("a", 30, encoding="utf-16le"))
    summary.add(make_hit("c", 70))  # third unique value: counted, not stored
    data = summary.as_dict()
    entry = data["patterns"]["url"]
    assert data["total_hits"] == 4 and entry["hits"] == 4
    assert entry["unique_values"] == 2 and entry["unique_truncated"] is True
    top = entry["top_values"]
    assert top[0]["value"] == "a" and top[0]["count"] == 2 and top[0]["encodings"] == ["ascii", "utf-16le"]
    assert top[0]["first_address"] == 10


def test_printable_escapes_control_characters():
    assert printable("a\x00b\x1bc\u0085") == "a\\x00b\\x1bc\\x85"
    assert printable("x" * 400, limit=10) == "xxxxxxx..."
