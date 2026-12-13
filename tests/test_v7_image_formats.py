"""Version 7 image formats, read from synthetic files built here (no real capture is used).

Region-file folders without load.cmm (SUC's name_start_end.lst files, or an examiner's FILE@ADDRESS list),
makedumpfile's flattened form and LZO pages in kdump, LiME written with compress=1, and ELF cores copied
from /proc/kcore. Each format is also taken end to end through info, scan, ram-map and the viewer bundle.
"""
import csv
import hashlib
import os
import sqlite3
import struct
import zlib

import pytest

from unbreakableforensics import cli, imageformats, lime, lzo
from unbreakableforensics.gui import hexpanel
from unbreakableforensics.kernel import rammap

from test_more_capture_formats import PAGE, kdump, page, plain
from test_process_indicators_outputs import stub_ram_map

URL = b"https://example.com/v7-format"


def planted(fill: bytes) -> bytes:
    """One page of ``fill`` with URL at byte 256, ended by a zero byte."""
    data = bytearray(page(fill))
    data[256:257 + len(URL)] = URL + b"\0"
    return bytes(data)


def end_to_end(tmp_path, monkeypatch, capsys, image, fmt, address):
    """info, scan, ram-map (analysis stubbed, image read through) and bundle on one image; URL at address."""
    run = tmp_path / "run"
    assert cli.main(["info", str(image)]) == 0
    assert f"Format:  {fmt} " in capsys.readouterr().out
    assert cli.main(["scan", str(image), "--out", str(run / "scan")]) == 0
    with open(run / "scan" / "hits.csv", newline="", encoding="utf-8") as handle:
        hits = [int(row["address"]) for row in csv.DictReader(handle) if row["value"] == URL.decode()]
    assert address in hits
    stub_ram_map(monkeypatch, [("com.example.app", 10000)])
    stubbed = rammap.analyse
    seen = []

    def analyse(memory_image, **kwargs):
        seen.append((memory_image.format, memory_image.read(address, len(URL))))
        return stubbed(memory_image, **kwargs)

    monkeypatch.setattr(rammap, "analyse", analyse)
    assert cli.main(["ram-map", str(image), "--out", str(run / "map"), "--quiet"]) == 0
    assert seen == [(fmt, URL)]
    assert cli.main(["bundle", str(run), "--out", str(tmp_path / "bundle")]) == 0
    with sqlite3.connect(tmp_path / "bundle" / "viewer.sqlite") as db:
        found = [row[0] for row in db.execute("SELECT physical_address FROM findings")]
    assert address in found


# ---- LZO1X, from lzo.rst ----

def test_lzo_decodes_a_stream_of_literals_only():
    assert lzo.decompress(b"\x16hello\x11\x00\x00", 100) == b"hello"


def test_lzo_decodes_a_short_copy_after_the_first_literals():
    assert lzo.decompress(b"\x15abcd\xec\x00\x11\x00\x00", 100) == b"abcd" * 3


def test_lzo_decodes_an_overlapping_copy_with_an_extended_length():
    assert lzo.decompress(b"\x14xyz\x20\x43\x08\x00\x11\x00\x00", 200) == (b"xyz" * 40)[:103]


def test_lzo_decodes_trailing_literals_and_the_two_byte_copy_after_them():
    assert lzo.decompress(b"\x15abcd\x6e\x00XY\x04\x00\x11\x00\x00", 100) == b"abcdabcdXYXY"


def test_lzo_decodes_a_long_literal_run_a_far_three_byte_copy_and_a_16_kib_copy():
    literals = bytes((i * 7 + i // 251) & 0xFF for i in range(20000))
    stream = b"\x00" + b"\x00" * 78 + bytes([92]) + literals + b"\x04\x00" + b"\x13\x04\x00" + b"\x11\x00\x00"
    expected = bytearray(literals)
    expected += expected[-2050:-2047]
    expected += expected[-16385:-16380]
    assert lzo.decompress(stream, 30000) == bytes(expected)


def test_lzo_refuses_bad_copies_limits_and_endings_by_name():
    with pytest.raises(lzo.LzoError, match="8 bytes back"):
        lzo.decompress(b"\x15abcd\x5c\x00\x11\x00\x00", 100)
    with pytest.raises(lzo.LzoError, match="limit"):
        lzo.decompress(b"\x16hello\x11\x00\x00", 4)
    with pytest.raises(lzo.LzoError, match="limit"):
        lzo.decompress(b"\x15abcd\xec\x00\x11\x00\x00", 10)
    with pytest.raises(lzo.LzoError, match="cut short"):
        lzo.decompress(b"\x16hello", 100)
    with pytest.raises(lzo.LzoError, match="past"):
        lzo.decompress(b"\x16hel", 100)
    with pytest.raises(lzo.LzoError, match="follow the end marker"):
        lzo.decompress(b"\x16hello\x11\x00\x00X", 100)
    with pytest.raises(lzo.LzoError, match="cut short"):
        lzo.decompress(b"", 100)


def lzo_literal(data: bytes) -> bytes:
    """One LZO1X stream holding ``data`` (at least 19 bytes) as one literal run."""
    rest = len(data) - 3 - 15
    zeros, last = divmod(rest - 1, 255)
    return b"\x00" + b"\x00" * zeros + bytes([last + 1]) + data + b"\x11\x00\x00"


def lzo_page(data: bytes) -> bytes:
    """A planted page as LZO1X: literals up to byte 292, then one copy 4 bytes back for the rest, as a page
    filled with a 4-byte pattern allows (makedumpfile keeps a page compressed only when it gets smaller)."""
    head = lzo_literal(data[:292])[:-3]
    length = len(data) - 292 - 2
    zeros, last = divmod(length - 31 - 1, 255)
    return head + b"\x20" + b"\x00" * zeros + bytes([last + 1]) + ((4 - 1) << 2).to_bytes(2, "little") + b"\x11\x00\x00"


def test_lzo_builders_round_trip_a_page():
    assert lzo.decompress(lzo_literal(planted(b"L")), PAGE) == planted(b"L")
    assert lzo.decompress(lzo_page(planted(b"abcd")), PAGE) == planted(b"abcd")
    assert len(lzo_page(planted(b"abcd"))) < PAGE


# ---- kdump: LZO pages and the flattened form ----

def test_kdump_with_lzo_pages_reads_each_page(tmp_path):
    pages = {1: (imageformats.LZO, lzo_page(planted(b"lzo1"))), 2: plain(b"plain"),
             3: (imageformats.ZLIB, zlib.compress(page(b"zlib")))}
    image = lime.MemoryImage(kdump(tmp_path / "vmcore", pages))
    assert image.read(PAGE + 256, len(URL)) == URL and image.read(PAGE, 4) == b"lzo1"
    assert image.read(2 * PAGE, 5) == b"plain" and image.read(3 * PAGE, 4) == b"zlib"


def test_kdump_lzo_page_that_is_malformed_is_refused_by_name_when_read(tmp_path):
    image = lime.MemoryImage(kdump(tmp_path / "vmcore", {1: (imageformats.LZO, b"\x16hello")}))
    with pytest.raises(lime.LimeFormatError, match="descriptor 0: the LZO page"):
        image.read(PAGE, 4)


FLAT_HEADER = (b"makedumpfile" + bytes(4) + struct.pack(">qq", 1, 1)).ljust(4096, b"\0")


def flatten(data: bytes, size: int = 1000, order=None, end: bool = True, header: bytes = FLAT_HEADER) -> bytes:
    """``data`` as makedumpfile's flattened form: records of (offset, length), big-endian, then the bytes."""
    pieces = [(at, data[at:at + size]) for at in range(0, len(data), size)]
    if order is not None:
        pieces = order(pieces)
    out = header
    for at, piece in pieces:
        out += struct.pack(">qq", at, len(piece)) + piece
    return out + (struct.pack(">qq", -1, -1) if end else b"")


def test_kdump_in_the_flattened_form_reads_as_the_rearranged_file_in_or_out_of_order(tmp_path):
    pages = {1: (imageformats.LZO, lzo_page(planted(b"flat"))), 2: plain(b"two"),
             5: (imageformats.ZLIB, zlib.compress(page(b"five")))}
    whole = kdump(tmp_path / "vmcore", pages).read_bytes()
    straight = lime.MemoryImage(tmp_path / "vmcore")
    for name, order in (("in-order", None), ("reversed", lambda p: p[::-1]),
                        ("shuffled", lambda p: p[1::2] + p[::2])):
        path = tmp_path / name
        path.write_bytes(flatten(whole, order=order))
        assert lime.detect_format(path) == "kdump"
        image = lime.MemoryImage(path)
        assert [(r.start, r.end) for r in image.ranges] == [(r.start, r.end) for r in straight.ranges]
        for address in (PAGE, 2 * PAGE, 5 * PAGE):
            assert image.read(address, PAGE) == straight.read(address, PAGE)
        assert any("flattened" in w for w in image.warnings)


def test_kdump_flattened_with_holes_reads_the_holes_as_zero_bytes(tmp_path):
    whole = kdump(tmp_path / "vmcore", {1: plain(b"one")}).read_bytes()
    keep = [(at, whole[at:at + 512]) for at in range(0, len(whole), 512) if whole[at:at + 512] != bytes(512)]
    path = tmp_path / "holes"
    path.write_bytes(FLAT_HEADER + b"".join(struct.pack(">qq", at, len(p)) + p for at, p in keep)
                     + struct.pack(">qq", -1, -1))
    assert lime.MemoryImage(path).read(PAGE, 3) == b"one"


def test_kdump_flattened_that_is_damaged_is_refused_by_name(tmp_path):
    whole = kdump(tmp_path / "vmcore", {1: plain(b"one")}).read_bytes()
    cases = {
        "no end record": (flatten(whole, end=False), "no end record"),
        "cut short": (flatten(whole)[:-40], "cut short"),
        "overlap": (flatten(whole) [:-16] + struct.pack(">qq", 100, 10) + bytes(10) + struct.pack(">qq", -1, -1),
                    "overlap"),
        "negative": (FLAT_HEADER + struct.pack(">qq", -5, 10) + bytes(10) + struct.pack(">qq", -1, -1),
                     "record at file offset 0x1000"),
        "type": (flatten(whole, header=(b"makedumpfile" + bytes(4) + struct.pack(">qq", 2, 1)).ljust(4096, b"\0")),
                 "type 2"),
        "header": (b"makedumpfile" + bytes(100), "header is cut short"),
    }
    for name, (data, message) in cases.items():
        path = tmp_path / name.replace(" ", "-")
        path.write_bytes(data)
        with pytest.raises(lime.LimeFormatError, match=message):
            lime.MemoryImage(path)


def test_kdump_flattened_with_more_records_than_the_cap_is_refused(tmp_path, monkeypatch):
    whole = kdump(tmp_path / "vmcore", {1: plain(b"one")}).read_bytes()
    (tmp_path / "flat").write_bytes(flatten(whole, size=4096))
    monkeypatch.setattr(imageformats, "MAX_FLAT_RECORDS", 3)
    with pytest.raises(lime.LimeFormatError, match="more than 3 records"):
        lime.MemoryImage(tmp_path / "flat")


def test_kdump_flattened_with_lzo_pages_end_to_end(tmp_path, monkeypatch, capsys):
    whole = kdump(tmp_path / "vmcore", {3: (imageformats.LZO, lzo_page(planted(b"e2e.")))}).read_bytes()
    path = tmp_path / "case" / "vmcore.flat"
    path.parent.mkdir()
    path.write_bytes(flatten(whole, order=lambda p: p[::-1]))
    end_to_end(tmp_path, monkeypatch, capsys, path, "kdump", 3 * PAGE + 256)


# ---- LiME written with compress=1 ----

def lime_zlib(path, ranges):
    lime.write_lime(path.with_suffix(".plain"), ranges)
    plain_bytes = path.with_suffix(".plain").read_bytes()
    packer = zlib.compressobj(zlib.Z_DEFAULT_COMPRESSION, zlib.DEFLATED, 11, 5)  # LiME's deflateInit2 settings
    path.write_bytes(packer.compress(plain_bytes) + packer.flush())
    os.remove(path.with_suffix(".plain"))
    return path, plain_bytes


def test_lime_compressed_with_zlib_is_detected_and_reads_as_the_plain_image(tmp_path):
    path, plain_bytes = lime_zlib(tmp_path / "ram.lime", [(0x1000, planted(b"one")), (0x80000, page(b"two") * 3)])
    assert path.read_bytes()[:1] == b"\x38"  # window bits 11
    assert lime.detect_format(path) == "lime-zlib"
    before = path.read_bytes()
    image = lime.MemoryImage(path)
    assert image.format == "lime-zlib" and image.address_kind == "physical"
    assert [(r.start, r.size) for r in image.ranges] == [(0x1000, PAGE), (0x80000, 3 * PAGE)]
    assert image.read(0x1000 + 256, len(URL)) == URL and image.read(0x80000 + PAGE, 3) == b"two"
    digest = hashlib.sha256(plain_bytes).hexdigest()
    note = [w for w in image.warnings if "SHA-256" in w]
    assert len(note) == 1 and digest in note[0] and f"{len(plain_bytes):,} bytes" in note[0]
    side = image.store.segments[0][2]
    assert not os.access(side, os.W_OK) and os.path.dirname(side) != str(tmp_path)
    assert image.path == str(path) and path.read_bytes() == before


def test_lime_compressed_with_zlib_that_is_cut_short_is_refused_and_leaves_no_side_file(tmp_path, monkeypatch):
    path, _ = lime_zlib(tmp_path / "ram.lime", [(0x1000, os.urandom(3 * PAGE))])
    path.write_bytes(path.read_bytes()[:-100])
    made = []
    real = imageformats.tempfile.mkdtemp

    def mkdtemp(*args, **kwargs):
        made.append(real(*args, **kwargs))
        return made[-1]

    monkeypatch.setattr(imageformats.tempfile, "mkdtemp", mkdtemp)
    with pytest.raises(lime.LimeFormatError, match="cut short"):
        lime.MemoryImage(path)
    assert made and not os.path.exists(made[0])


def test_lime_compressed_with_zlib_whose_start_is_not_lime_is_refused_by_name(tmp_path):
    (tmp_path / "other.z").write_bytes(zlib.compress(b"not a lime image" * 10))
    with pytest.raises(lime.LimeFormatError, match="no LiME header"):
        lime.detect_format(tmp_path / "other.z")
    with pytest.raises(lime.LimeFormatError, match="not a zlib stream that starts with a LiME header"):
        lime.MemoryImage(tmp_path / "other.z", "lime-zlib")


def test_lime_compressed_with_zlib_and_bytes_after_the_stream_says_so(tmp_path):
    path, _ = lime_zlib(tmp_path / "ram.lime", [(0x1000, page(b"one"))])
    path.write_bytes(path.read_bytes() + b"trailing")
    image = lime.MemoryImage(path)
    assert any("8 bytes after the zlib stream" in w for w in image.warnings)


def test_lime_compressed_with_zlib_end_to_end(tmp_path, monkeypatch, capsys):
    (tmp_path / "case").mkdir()
    path, _ = lime_zlib(tmp_path / "case" / "ram.lime", [(0x40000000, page(b"a") + planted(b"lz"))])
    end_to_end(tmp_path, monkeypatch, capsys, path, "lime-zlib", 0x40000000 + PAGE + 256)


# ---- region-file folders: SUC's name_start_end.lst files and an examiner's FILE@ADDRESS list ----

def suc_folder(folder, files):
    folder.mkdir()
    for name, data in files.items():
        (folder / name).write_bytes(data)
    return folder


def test_suc_folder_maps_each_lst_file_at_the_address_in_its_name(tmp_path):
    folder = suc_folder(tmp_path / "memory", {"dram_80000000_80001fff.lst": page(b"DRAM") + planted(b"D2"),
                                              "ocimem_14680000_14680fff.lst": page(b"OCIM"),
                                              "upload.log": b"console output"})
    assert lime.detect_format(folder) == "regions"
    image = lime.MemoryImage(folder)
    assert image.format == "regions" and image.address_kind == "physical"
    assert sorted((r.start, r.size) for r in image.ranges) == [(0x14680000, PAGE), (0x80000000, 2 * PAGE)]
    assert image.read(0x80000000 + PAGE + 256, len(URL)) == URL and image.read(0x14680000, 4) == b"OCIM"
    assert any("from the region file names" in w for w in image.warnings)
    assert any("upload.log" in w and "not read" in w for w in image.warnings)
    assert any(w.startswith("gaps:") and "0x14681000" in w for w in image.warnings)
    assert image.path.endswith("dram_80000000_80001fff.lst")
    assert any("cover dram_80000000_80001fff.lst only" in w for w in image.warnings)


def test_suc_folder_with_a_file_of_the_wrong_size_is_refused_by_name(tmp_path):
    folder = suc_folder(tmp_path / "memory", {"dram_80000000_80001fff.lst": page(b"D") * 2 + b"x"})
    with pytest.raises(lime.LimeFormatError, match="dram_80000000_80001fff.lst holds 8,193 bytes"):
        lime.MemoryImage(folder)


def test_suc_folder_with_a_region_file_whose_name_has_no_address_is_refused_by_name(tmp_path):
    folder = suc_folder(tmp_path / "memory", {"dram_80000000_80000fff.lst": page(b"D"), "range.bin": page(b"r")})
    with pytest.raises(lime.LimeFormatError, match="range.bin has no address in its name"):
        lime.MemoryImage(folder)


def test_suc_folder_with_overlapping_areas_is_refused_naming_both_files(tmp_path):
    folder = suc_folder(tmp_path / "memory", {"a_1000_2fff.lst": page(b"a") * 2, "b_2000_2fff.lst": page(b"b")})
    with pytest.raises(lime.LimeFormatError, match="a_1000_2fff.lst and b_2000_2fff.lst overlap at 0x2000"):
        lime.MemoryImage(folder)


def test_folder_with_no_map_at_all_is_refused_naming_what_was_looked_for(tmp_path):
    folder = suc_folder(tmp_path / "memory", {"notes.txt": b"x"})
    with pytest.raises(lime.LimeFormatError, match="no load.cmm, regions.txt or"):
        lime.detect_format(folder)


MANIFEST = "# written by the examiner from the console log\nddr.bin@0x80000000\n\nsram.bin@14680000\n"


def test_examiner_list_of_file_at_address_lines_maps_each_file_and_says_who_gave_the_addresses(tmp_path):
    folder = suc_folder(tmp_path / "dump", {"ddr.bin": planted(b"ddr"), "sram.bin": page(b"sram")})
    (folder / "regions.txt").write_text(MANIFEST, encoding="ascii")
    assert lime.detect_format(folder) == "regions" and lime.detect_format(folder / "regions.txt") == "regions"
    image = lime.MemoryImage(folder)
    assert [(r.start, r.size) for r in image.ranges] == [(0x80000000, PAGE), (0x14680000, PAGE)]
    assert image.read(0x80000000 + 256, len(URL)) == URL and image.read(0x14680000, 4) == b"sram"
    assert any("addresses supplied by the examiner" in w for w in image.warnings)
    assert image.path.endswith("regions.txt")
    other = tmp_path / "list.txt"
    other.write_text("dump/ddr.bin@0x1000\n", encoding="ascii")
    with pytest.raises(lime.LimeFormatError, match="paths outside the folder are refused"):
        lime.MemoryImage(other, "regions")


def test_examiner_list_that_is_malformed_repeats_or_overlaps_is_refused_by_name(tmp_path):
    folder = suc_folder(tmp_path / "dump", {"a.bin": page(b"a"), "b.bin": page(b"b")})
    cases = {"line": ("a.bin 0x1000\n", "line 1 is not of the form FILE@ADDRESS"),
             "address": ("a.bin@0x1000\nb.bin@0x1000\n", "0x1000 twice"),
             "file": ("a.bin@0x1000\nA.BIN@0x9000\n", "(?i)a.bin twice"),
             "overlap": ("a.bin@0x1000\nb.bin@0x1800\n", "a.bin and b.bin overlap at 0x1800"),
             "missing": ("gone.bin@0x1000\n", "not a regular file"),
             "empty": ("# nothing\n", "no FILE@ADDRESS lines")}
    for name, (text, message) in cases.items():
        (folder / "regions.txt").write_text(text, encoding="ascii")
        with pytest.raises(lime.LimeFormatError, match=message):
            lime.MemoryImage(folder)


def test_suc_folder_end_to_end(tmp_path, monkeypatch, capsys):
    folder = suc_folder(tmp_path / "case", {"dram_a0000000_a0001fff.lst": page(b"x") + planted(b"y")})
    end_to_end(tmp_path, monkeypatch, capsys, folder, "regions", 0xA0000000 + PAGE + 256)


def test_examiner_list_end_to_end(tmp_path, monkeypatch, capsys):
    folder = suc_folder(tmp_path / "case", {"ram.bin": planted(b"r")})
    (folder / "regions.txt").write_text("ram.bin@0x60000000\n", encoding="ascii")
    end_to_end(tmp_path, monkeypatch, capsys, folder, "regions", 0x60000000 + 256)


# ---- ELF cores copied from /proc/kcore ----

def kcore(path, segments, bits=64):
    """segments: (p_paddr, data or None, p_offset override or None); data follows the headers in order."""
    entry, head = (56, 64) if bits == 64 else (32, 52)
    offset = head + entry * len(segments)
    headers, blobs = b"", b""
    for paddr, data, override in segments:
        at = override if override is not None else offset
        size = len(data) if data is not None else 0x100000
        if bits == 64:
            headers += struct.pack("<IIQQQQQQ", 1, 7, at, 0xFFFF800000000000 + paddr % (1 << 40), paddr, size, size, 0)
        else:
            headers += struct.pack("<IIIIIIII", 1, at, 0xC0000000, paddr, size, size, 7, 0)
        if data is not None and override is None:
            blobs += data
            offset += len(data)
    ident = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1, 1]) + bytes(9)
    if bits == 64:
        header = struct.pack("<16sHHIQQQIHHHHHH", ident, 4, 183, 1, 0, 64, 0, 0, 64, 56, len(segments), 64, 0, 0)
    else:
        header = struct.pack("<16sHHIIIIIHHHHHH", ident, 4, 40, 1, 0, 52, 0, 0, 52, 32, len(segments), 40, 0, 0)
    path.write_bytes(header + headers + blobs)
    return path


def test_kcore_copy_maps_only_the_ram_segments_and_counts_the_unaddressed_ones(tmp_path):
    ram = page(b"ram0") + planted(b"ram1") + page(b"ram2")
    path = kcore(tmp_path / "kcore", [(0xFFFFFFFFFFFFFFFF, None, 1 << 46), (0x40000000, ram, None),
                                      (0xFFFFFFFFFFFFFFFF, None, 1 << 47), (0x40000000 + PAGE, ram[PAGE:2 * PAGE], None)])
    image = lime.MemoryImage(path)
    assert [(r.start, r.size) for r in image.ranges] == [(0x40000000, 3 * PAGE)]
    assert image.read(0x40000000 + PAGE + 256, len(URL)) == URL
    assert any(w.startswith("2 PT_LOAD segments have no physical address") for w in image.warnings)
    assert any("lies inside program header 1 with the same bytes" in w for w in image.warnings)


def test_kcore_copy_whose_text_alias_differs_from_ram_is_refused_by_name(tmp_path):
    ram = page(b"ram0") + page(b"ram1")
    path = kcore(tmp_path / "kcore", [(0x40000000, ram, None), (0x40000000 + PAGE, page(b"TEXT"), None)])
    with pytest.raises(lime.LimeFormatError, match="lies inside program header 0 but its bytes differ"):
        lime.MemoryImage(path)


def test_elf_segments_that_overlap_in_part_are_still_refused(tmp_path):
    path = kcore(tmp_path / "core", [(0x1000, page(b"a"), None), (0x1800, page(b"b"), None)])
    with pytest.raises(lime.LimeFormatError, match="overlap at 0x1800"):
        lime.MemoryImage(path)


def test_32_bit_kcore_copy_skips_segments_with_all_ones_addresses(tmp_path):
    path = kcore(tmp_path / "kcore32", [(0xFFFFFFFF, None, 0x7FFF0000), (0x80000000, planted(b"k32"), None)], bits=32)
    image = lime.MemoryImage(path)
    assert [(r.start, r.size) for r in image.ranges] == [(0x80000000, PAGE)]
    assert any(w.startswith("1 PT_LOAD segment has no physical address") for w in image.warnings)


def test_kcore_copy_with_no_ram_segment_is_refused_by_name(tmp_path):
    path = kcore(tmp_path / "kcore", [(0xFFFFFFFFFFFFFFFF, None, 1 << 46)])
    with pytest.raises(lime.LimeFormatError, match="no PT_LOAD segment with a physical address"):
        lime.MemoryImage(path)


def test_kcore_copy_end_to_end(tmp_path, monkeypatch, capsys):
    (tmp_path / "case").mkdir()
    path = kcore(tmp_path / "case" / "kcore.elf", [(0xFFFFFFFFFFFFFFFF, None, 1 << 46),
                                                    (0x50000000, page(b"k") + planted(b"c"), None)])
    end_to_end(tmp_path, monkeypatch, capsys, path, "elf", 0x50000000 + PAGE + 256)


def test_hex_panel_refuses_the_new_decoded_formats_and_auto_lists_them():
    assert not hexpanel.offsets_are_in_the_file("regions") and not hexpanel.offsets_are_in_the_file("lime-zlib")
    assert {"regions", "lime-zlib"} <= set(lime.FORMATS) and {"regions", "lime-zlib"} <= set(lime.STORE_FORMATS)


def test_kdump_from_qemu_whose_machine_is_unknown_is_read_with_a_warning(tmp_path):
    # QEMU's dump-guest-memory wrote machine "Unknown" for the x86_64 lab machine
    image = lime.MemoryImage(kdump(tmp_path / "vmcore", {1: plain(b"qemu")}, machine=b"Unknown"))
    assert image.read(PAGE, 4) == b"qemu"
    assert any("machine 'Unknown'" in w and "64-bit little-endian layout" in w for w in image.warnings)
    with pytest.raises(lime.LimeFormatError, match="'armv7l'"):
        lime.MemoryImage(kdump(tmp_path / "arm32", {1: plain(b"a")}, machine=b"armv7l"))
