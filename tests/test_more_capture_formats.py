"""Qualcomm ramdump sets, AVML and compressed kdump, read from synthetic files built here.

Every file is built in the test from the published format descriptions named in
unbreakableforensics/imageformats.py and snappy.py. No real capture of any of these formats is used.
"""
import struct
import zipfile
import zlib

import pytest

from unbreakableforensics import export, imageformats, lime, snappy
from unbreakableforensics.kernel.memory import PhysicalMemory

PAGE = 4096


def page(fill: bytes) -> bytes:
    return (fill * (PAGE // len(fill) + 1))[:PAGE]


# ---- Snappy builders and vectors, from format_description.txt and framing_format.txt ----

def varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def snappy_literal(data: bytes) -> bytes:
    """One raw Snappy block holding ``data`` as one literal (a 2-byte length: tag 61, section 2.1)."""
    assert 0 < len(data) <= 65536
    return varint(len(data)) + bytes([61 << 2]) + (len(data) - 1).to_bytes(2, "little") + data


def snappy_run(pattern: bytes, count: int) -> bytes:
    """A raw Snappy block of ``pattern`` repeated to ``count`` bytes: one literal, then 2-byte-offset copies."""
    out = varint(count) + bytes([(len(pattern) - 1) << 2]) + pattern
    left = count - len(pattern)
    while left:
        step = min(64, left)
        out += bytes([((step - 1) << 2) | 2]) + len(pattern).to_bytes(2, "little")
        left -= step
    return out


def frame(kind: int, data: bytes, raw: bytes) -> bytes:
    body = snappy.masked_crc(data).to_bytes(4, "little") + raw
    return bytes([kind]) + len(body).to_bytes(3, "little") + body


STREAM_ID = b"\xff\x06\x00\x00sNaPpY"


def avml_range(start: int, data: bytes, uncompressed: bool = False) -> bytes:
    stream = STREAM_ID
    for at in range(0, len(data), 65536):
        piece = data[at:at + 65536]
        if uncompressed:
            stream += frame(1, piece, piece)
        elif piece == bytes(len(piece)):
            stream += frame(0, piece, snappy_run(b"\0", len(piece)))
        else:
            stream += frame(0, piece, snappy_literal(piece))
    header = struct.pack("<IIQQ8s", imageformats.AVML_MAGIC, 2, start, start + len(data) - 1, bytes(8))
    return header + stream + struct.pack("<Q", len(stream))


def test_crc32c_matches_rfc_3720_vectors():
    assert snappy.crc32c(bytes(32)) == 0x8A9136AA
    assert snappy.crc32c(b"\xff" * 32) == 0x62A8AB43
    assert snappy.crc32c(bytes(range(32))) == 0x46DD794E


def test_snappy_decodes_the_overlapping_copy_example_in_the_format_description():
    # "xababab" as <literal: "xab"> <copy: offset=2 length=4>, section 2.2
    assert snappy.decompress(b"\x07\x08xab\x01\x02", 100) == b"xababab"


def test_snappy_decodes_two_and_four_byte_offset_copies_and_long_literals():
    two = b"\x0a" + b"\x0c" + b"abcd" + bytes([(6 - 1) << 2 | 2]) + b"\x04\x00"
    assert snappy.decompress(two, 100) == b"abcdabcdab"
    four = b"\x08" + b"\x0c" + b"wxyz" + bytes([(4 - 1) << 2 | 3]) + b"\x04\x00\x00\x00"
    assert snappy.decompress(four, 100) == b"wxyzwxyz"
    long = b"L" * 300
    assert snappy.decompress(varint(300) + bytes([61 << 2]) + (299).to_bytes(2, "little") + long, 300) == long
    assert snappy.decompress(snappy_run(b"\7", 1000), 1000) == bytes([7]) * 1000


def test_snappy_refuses_bad_copies_lengths_and_limits_by_name():
    with pytest.raises(snappy.SnappyError, match="offset 0"):
        snappy.decompress(b"\x05\x00a\x01\x00", 10)
    with pytest.raises(snappy.SnappyError, match="offset 5"):
        snappy.decompress(b"\x05\x00a\x01\x05", 10)
    with pytest.raises(snappy.SnappyError, match="above the limit"):
        snappy.decompress(varint(70000) + b"\x00a", 65536)
    with pytest.raises(snappy.SnappyError, match="past the end"):
        snappy.decompress(b"\x05\x10ab", 10)
    with pytest.raises(snappy.SnappyError, match="more bytes than it says"):
        snappy.decompress(b"\x01\x04ab", 10)
    with pytest.raises(snappy.SnappyError, match="decodes to 1 bytes but says 3"):
        snappy.decompress(b"\x03\x00a", 10)
    with pytest.raises(snappy.SnappyError, match="varint"):
        snappy.decompress(b"\xff\xff\xff\xff\xff\x01", 10)
    with pytest.raises(snappy.SnappyError, match="cut short"):
        snappy.decompress(b"\x05\x00a\x02\x01", 10)


def test_snappy_frame_chunk_with_a_wrong_checksum_is_refused():
    good = frame(0, b"hello", varint(5) + b"\x10hello")
    assert snappy.frame_chunk(0, good[4:]) == b"hello"
    bad = bytearray(good[4:])
    bad[0] ^= 1
    with pytest.raises(snappy.SnappyError, match="CRC-32C"):
        snappy.frame_chunk(0, bytes(bad))


# ---- AVML ----

def test_avml_round_trip_of_planted_pages_at_known_physical_addresses(tmp_path):
    first = page(b"AVML-ONE") + bytes(65536) + page(b"tail")
    second = page(b"second00")
    path = tmp_path / "memory.avml"
    path.write_bytes(avml_range(0x8000_0000, first) + avml_range(0x9000_0000, second, uncompressed=True))
    assert lime.detect_format(path) == "avml"
    image = lime.MemoryImage(path)
    assert image.format == "avml" and image.address_kind == "physical"
    assert [(r.start, r.end) for r in image.ranges] == [(0x8000_0000, 0x8000_0000 + len(first) - 1),
                                                        (0x9000_0000, 0x9000_0FFF)]
    assert image.read(0x8000_0000, 8) == b"AVML-ONE"
    assert image.read(0x8000_0000 + PAGE + 65536, 4) == b"tail"
    assert image.read(0x8000_0000 + PAGE, 16) == bytes(16)
    assert image.read(0x8000_0000 + PAGE - 4, 8) == first[PAGE - 4:PAGE + 4]
    assert image.read(0x9000_0000, 8) == b"second00"
    assert image.warnings[0] == "avml format: " + imageformats.SYNTHETIC_NOTE
    whole = b"".join(chunk.data[chunk.own_start:chunk.own_end] for chunk in image.iter_chunks(chunk_size=5000))
    assert whole == first + second
    with PhysicalMemory(image) as memory:
        assert memory.read(0x9000_0000, 4) == b"seco"
        assert memory.find_all(b"tail") == [0x8000_0000 + PAGE + 65536 + i * 4 for i in range(PAGE // 4)]


def test_avml_image_cut_short_is_refused_by_name(tmp_path):
    whole = avml_range(0x1000, page(b"x"))
    for cut in (10, 40, len(whole) - 20, len(whole) - 3):
        path = tmp_path / f"cut{cut}.avml"
        path.write_bytes(whole[:cut])
        with pytest.raises(lime.LimeFormatError, match="cut short"):
            lime.MemoryImage(path, "avml")


def test_avml_trailer_that_disagrees_and_overlapping_ranges_are_refused(tmp_path):
    whole = bytearray(avml_range(0x1000, page(b"x")))
    whole[-8] ^= 1
    (tmp_path / "trailer.avml").write_bytes(bytes(whole))
    with pytest.raises(lime.LimeFormatError, match="trailer says"):
        lime.MemoryImage(tmp_path / "trailer.avml")
    (tmp_path / "overlap.avml").write_bytes(avml_range(0x1000, page(b"a")) + avml_range(0x1800, page(b"b")))
    with pytest.raises(lime.LimeFormatError, match="overlap at 0x1800"):
        lime.MemoryImage(tmp_path / "overlap.avml")


def test_avml_chunk_with_a_damaged_checksum_is_refused_when_read(tmp_path):
    whole = bytearray(avml_range(0x1000, page(b"x")))
    whole[32 + len(STREAM_ID) + 4] ^= 0xFF  # the first byte of the first chunk's masked CRC
    path = tmp_path / "crc.avml"
    path.write_bytes(bytes(whole))
    image = lime.MemoryImage(path)
    with pytest.raises(lime.LimeFormatError, match="CRC-32C"):
        image.read(0x1000, 4)


def test_avml_reserved_chunks_missing_identifier_and_lime_headers_are_refused_by_name(tmp_path):
    good = avml_range(0x1000, page(b"x"))
    reserved = good[:32] + STREAM_ID + b"\x05\x00\x00\x00" + good[32 + len(STREAM_ID):]
    (tmp_path / "reserved.avml").write_bytes(reserved)
    with pytest.raises(lime.LimeFormatError, match="reserved type 0x05"):
        lime.MemoryImage(tmp_path / "reserved.avml")
    (tmp_path / "noid.avml").write_bytes(good[:32] + good[32 + len(STREAM_ID):])
    with pytest.raises(lime.LimeFormatError, match="identifier"):
        lime.MemoryImage(tmp_path / "noid.avml")
    lime.write_lime(tmp_path / "plain.lime", [(0x9000, b"z" * 16)])
    (tmp_path / "mixed.avml").write_bytes(good + (tmp_path / "plain.lime").read_bytes())
    with pytest.raises(lime.LimeFormatError, match="mixed images"):
        lime.MemoryImage(tmp_path / "mixed.avml")


def test_avml_header_and_chunk_counts_past_their_caps_are_refused(tmp_path, monkeypatch):
    path = tmp_path / "many.avml"
    path.write_bytes(b"".join(avml_range(0x1000 * (2 * i + 1), page(b"q")) for i in range(4)))
    monkeypatch.setattr(imageformats, "MAX_RANGES", 3)
    with pytest.raises(lime.LimeFormatError, match="more than 3 range headers"):
        lime.MemoryImage(path)
    monkeypatch.setattr(imageformats, "MAX_RANGES", 100)
    monkeypatch.setattr(imageformats, "MAX_AVML_CHUNKS", 2)
    with pytest.raises(lime.LimeFormatError, match="more than 2 Snappy chunks"):
        lime.MemoryImage(path)


# ---- compressed kdump, from diskdump_mod.h and crash's diskdump.c ----

def kdump(path, pages, max_mapnr=64, version=6, machine=b"aarch64", split=0, status=0, signature=b"KDUMP   ",
          bitmap_blocks=2):
    """pages: {pfn: (flags, stored bytes) or None for a descriptor with offset zero}."""
    head = bytearray(PAGE)
    head[0:8] = signature
    struct.pack_into("<i", head, 8, version)
    head[12 + 65 * 4:12 + 65 * 4 + len(machine)] = machine
    struct.pack_into("<IiiII", head, 424, status, PAGE, 1, bitmap_blocks, min(max_mapnr, 0xFFFFFFFF))
    sub = bytearray(PAGE)
    struct.pack_into("<i", sub, 12, split)
    struct.pack_into("<Q", sub, 96, max_mapnr)
    bitmap = bytearray(PAGE * bitmap_blocks)
    for pfn in pages:
        bitmap[pfn // 8] |= 1 << (pfn % 8)  # the first bitmap: in memory
        bitmap[PAGE * bitmap_blocks // 2 + pfn // 8] |= 1 << (pfn % 8)  # the second: dumped
    descs, data = b"", b""
    data_at = PAGE * (2 + bitmap_blocks) + 24 * len(pages)
    for pfn in sorted(pages):
        if pages[pfn] is None:
            descs += struct.pack("<qIIQ", 0, PAGE, 0, 0)
            continue
        flags, stored = pages[pfn]
        descs += struct.pack("<qIIQ", data_at + len(data), len(stored), flags, 0)
        data += stored
    path.write_bytes(bytes(head) + bytes(sub) + bytes(bitmap) + descs + data)
    return path


def plain(fill):
    return (0, page(fill))


def test_kdump_round_trip_of_zlib_snappy_and_plain_pages_split_into_runs(tmp_path):
    pages = {2: (imageformats.ZLIB, zlib.compress(page(b"zlibpage"))), 3: (imageformats.SNAPPY, snappy_run(b"snap", PAGE)),
             4: plain(b"plain"), 9: (imageformats.SNAPPY, snappy_run(b"\0", PAGE)), 10: None, 11: plain(b"after")}
    path = kdump(tmp_path / "vmcore", pages)
    assert lime.detect_format(path) == "kdump"
    image = lime.MemoryImage(path)
    assert image.format == "kdump"
    assert [(r.start, r.end) for r in image.ranges] == [(2 * PAGE, 5 * PAGE - 1), (9 * PAGE, 10 * PAGE - 1),
                                                        (11 * PAGE, 12 * PAGE - 1)]
    assert image.read(2 * PAGE, 8) == b"zlibpage"
    assert image.read(3 * PAGE, 4) == b"snap"
    assert image.read(4 * PAGE, 5) == b"plain"
    assert image.read(9 * PAGE, 8) == bytes(8)
    assert image.read(11 * PAGE, 5) == b"after"
    assert image.find_range(10 * PAGE) is None
    assert image.read(3 * PAGE - 2, 6) == page(b"zlibpage")[-2:] + b"snap"
    assert any("descriptor offset zero" in w for w in image.warnings)
    assert image.warnings[0] == "kdump format: " + imageformats.NOTES["kdump"]


def test_kdump_written_as_a_padded_copy_holds_each_page_at_its_physical_address(tmp_path):
    path = kdump(tmp_path / "vmcore", {1: plain(b"one"), 3: (imageformats.ZLIB, zlib.compress(page(b"three")))})
    summary = export.export(lime.MemoryImage(path), tmp_path / "out", "padded")
    copy = (tmp_path / "out" / "memory.padded").read_bytes()
    assert copy[PAGE:PAGE + 3] == b"one" and copy[3 * PAGE:3 * PAGE + 5] == b"three" and summary


def test_kdump_with_zstd_pages_is_refused_and_a_bad_lzo_page_is_refused_by_name_when_read(tmp_path):
    with pytest.raises(lime.LimeFormatError, match="LZO"):  # LZO pages are read from version 7
        lime.MemoryImage(kdump(tmp_path / "lzo", {1: (imageformats.LZO, b"x" * 10)})).read(PAGE, 4)
    with pytest.raises(lime.LimeFormatError, match="zstd"):
        lime.MemoryImage(kdump(tmp_path / "zstd", {1: (imageformats.ZSTD, b"x" * 10)}))


def test_kdump_flattened_old_split_and_32_bit_forms_are_refused_by_name(tmp_path):
    (tmp_path / "flat").write_bytes(b"makedumpfile" + bytes(4096))
    with pytest.raises(lime.LimeFormatError, match="flattened"):
        lime.MemoryImage(tmp_path / "flat")
    with pytest.raises(lime.LimeFormatError, match="old diskdump"):
        lime.MemoryImage(kdump(tmp_path / "old", {1: plain(b"a")}, signature=b"DISKDUMP"))
    with pytest.raises(lime.LimeFormatError, match="split dump"):
        lime.MemoryImage(kdump(tmp_path / "split", {1: plain(b"a")}, split=1))
    with pytest.raises(lime.LimeFormatError, match="'armv7l'"):
        lime.MemoryImage(kdump(tmp_path / "arm32", {1: plain(b"a")}, machine=b"armv7l"))


def test_kdump_cut_short_or_with_descriptors_past_the_file_is_refused(tmp_path):
    whole = kdump(tmp_path / "vmcore", {1: plain(b"a"), 2: plain(b"b")}).read_bytes()
    (tmp_path / "cut").write_bytes(whole[:PAGE * 4 + 30])
    with pytest.raises(lime.LimeFormatError, match="page descriptors do not fit"):
        lime.MemoryImage(tmp_path / "cut")
    (tmp_path / "cut2").write_bytes(whole[:-10])
    with pytest.raises(lime.LimeFormatError, match="past the end of the file"):
        lime.MemoryImage(tmp_path / "cut2")
    (tmp_path / "cut3").write_bytes(whole[:PAGE + 50])
    with pytest.raises(lime.LimeFormatError, match="cut short"):
        lime.MemoryImage(tmp_path / "cut3", "kdump")


def test_kdump_with_a_page_count_above_the_cap_or_a_bitmap_too_large_is_refused(tmp_path):
    with pytest.raises(lime.LimeFormatError, match="page frames; between 1 and"):
        lime.MemoryImage(kdump(tmp_path / "huge", {1: plain(b"a")}, max_mapnr=imageformats.MAX_KDUMP_PFNS + 1))
    with pytest.raises(lime.LimeFormatError, match="larger than its"):
        lime.MemoryImage(kdump(tmp_path / "bitmap", {1: plain(b"a")}, bitmap_blocks=4))


def test_kdump_page_that_decodes_to_the_wrong_length_is_refused_when_read(tmp_path):
    path = kdump(tmp_path / "vmcore", {1: (imageformats.ZLIB, zlib.compress(b"short"))})
    image = lime.MemoryImage(path)
    with pytest.raises(lime.LimeFormatError, match="not one page|does not end"):
        image.read(PAGE, 4)


# ---- Qualcomm crash ramdump sets ----

LOAD = ("; written for a test\n"
        "d.load.binary DDRCS0_0.BIN 0x80000000 /noclear\n"
        "d.load.binary OCIMEM.BIN 0x14680000 /noclear\n")


def qualcomm_folder(folder, load=LOAD, files=None):
    folder.mkdir()
    (folder / "load.cmm").write_text(load, encoding="ascii")
    for name, data in (files or {"DDRCS0_0.BIN": page(b"DDR0") * 2, "OCIMEM.BIN": page(b"OCIM")}).items():
        (folder / name).write_bytes(data)
    return folder


def test_qualcomm_folder_round_trip_maps_each_file_at_its_load_cmm_address(tmp_path):
    folder = qualcomm_folder(tmp_path / "set")
    assert lime.detect_format(folder) == "qualcomm"
    image = lime.MemoryImage(folder)
    assert image.format == "qualcomm" and image.path.endswith("load.cmm")
    assert [(r.start, r.size) for r in image.ranges] == [(0x80000000, 2 * PAGE), (0x14680000, PAGE)]
    assert image.read(0x80000000 + PAGE, 4) == b"DDR0" and image.read(0x14680000, 4) == b"OCIM"
    assert any("cover load.cmm only" in w for w in image.warnings)
    assert image.warnings[0] == "qualcomm format: " + imageformats.SYNTHETIC_NOTE
    with PhysicalMemory(image) as memory:
        assert memory.read(0x14680004, 4) == b"OCIM"


def test_qualcomm_zip_of_stored_members_is_read_and_hashed_whole(tmp_path):
    path = tmp_path / "set.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("dump/load.cmm", LOAD)
        archive.writestr("dump/DDRCS0_0.BIN", page(b"zipD"))
        archive.writestr("dump/OCIMEM.BIN", page(b"zipO"))
    assert lime.detect_format(path) == "qualcomm"
    image = lime.MemoryImage(path)
    assert image.path == str(path)
    assert image.read(0x80000000, 4) == b"zipD" and image.read(0x14680000, 4) == b"zipO"


def test_qualcomm_zip_whose_region_is_compressed_is_refused_by_name(tmp_path):
    path = tmp_path / "set.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("load.cmm", LOAD)
        archive.writestr("DDRCS0_0.BIN", page(b"D"))
        archive.writestr("OCIMEM.BIN", page(b"O"))
    with pytest.raises(lime.LimeFormatError, match="only stored members"):
        lime.MemoryImage(path)


REALISTIC_LOAD = ("// a Lauterbach script of the kind a crash dump tool writes\n"
                  "sys.cpu CORTEXA53\n"
                  "sys.up\n"
                  "d.load.binary DDRCS0_0.BIN 0x80000000 /noclear\n"
                  "Register.Set NS 1\n"
                  "Data.Set SPR:0x30201 %Quad 0x81234000\n"
                  "d.load.binary OCIMEM.BIN 0x14680000 /noclear\n"
                  "MMU.SCAN\n"
                  "mmu.on\n"
                  "y.spath.reset\n"
                  "Register.Set PC 0x80080000\n"
                  "Register.Set CPSR 0x3c5\n"
                  "TRANSlation.ON\n"
                  "frame.view\n"
                  "enddo\n")


def test_qualcomm_load_cmm_with_other_lauterbach_commands_uses_the_load_lines_and_counts_the_rest(tmp_path):
    image = lime.MemoryImage(qualcomm_folder(tmp_path / "set", REALISTIC_LOAD))
    assert [(r.start, r.size) for r in image.ranges] == [(0x80000000, 2 * PAGE), (0x14680000, PAGE)]
    assert image.read(0x14680000, 4) == b"OCIM"
    note = [w for w in image.warnings if w.startswith("load.cmm:")]
    assert note == ["load.cmm: 12 lines that are not 'd.load.binary' lines were skipped; only the load lines were "
                    "used (skipped commands: sys.cpu, sys.up, Register.Set, Data.Set, MMU.SCAN, mmu.on, "
                    "y.spath.reset, Register.Set, Register.Set, TRANSlation.ON, ...)"]


def test_qualcomm_load_command_not_of_the_load_line_form_is_refused_by_name(tmp_path):
    folder = qualcomm_folder(tmp_path / "set", LOAD + "d.load.binary OCIMEM.BIN\n")
    with pytest.raises(lime.LimeFormatError, match="line 4 is a load command but not of the form"):
        lime.MemoryImage(folder)


def test_qualcomm_paths_outside_the_folder_are_refused_by_name(tmp_path):
    (tmp_path / "outside.bin").write_bytes(page(b"out"))
    for number, name in enumerate(("../outside.bin", "sub/x.bin", "..\\outside.bin", "C:/x.bin", ".hidden")):
        folder = qualcomm_folder(tmp_path / f"set{number}", f"d.load.binary {name} 0x1000 /noclear\n", {})
        with pytest.raises(lime.LimeFormatError, match="paths outside the folder are refused"):
            lime.MemoryImage(folder)


def test_qualcomm_overlapping_missing_and_repeated_files_are_refused(tmp_path):
    overlap = "d.load.binary A.BIN 0x1000 /noclear\nd.load.binary B.BIN 0x1800 /noclear\n"
    folder = qualcomm_folder(tmp_path / "overlap", overlap, {"A.BIN": page(b"a"), "B.BIN": page(b"b")})
    with pytest.raises(lime.LimeFormatError, match="overlap at 0x1800"):
        lime.MemoryImage(folder)
    folder = qualcomm_folder(tmp_path / "missing", "d.load.binary GONE.BIN 0x1000 /noclear\n", {})
    with pytest.raises(lime.LimeFormatError, match="not a regular file"):
        lime.MemoryImage(folder)
    twice = "d.load.binary A.BIN 0x1000 /noclear\nd.load.binary a.bin 0x9000 /noclear\n"
    folder = qualcomm_folder(tmp_path / "twice", twice, {"A.BIN": page(b"a")})
    with pytest.raises(lime.LimeFormatError, match="twice"):
        lime.MemoryImage(folder)


def test_qualcomm_load_cmm_with_more_files_than_the_cap_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(imageformats, "MAX_REGION_FILES", 3)
    lines = "".join(f"d.load.binary F{i}.BIN {0x1000 * (i + 1):#x} /noclear\n" for i in range(4))
    with pytest.raises(lime.LimeFormatError, match="more than 3 region files"):
        lime.MemoryImage(qualcomm_folder(tmp_path / "many", lines, {}))


def test_folder_without_load_cmm_is_not_a_qualcomm_set(tmp_path):
    (tmp_path / "empty").mkdir()
    with pytest.raises(lime.LimeFormatError, match="no load.cmm"):
        lime.detect_format(tmp_path / "empty")
