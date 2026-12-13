"""Android Emulator snapshot RAM (ram.bin with its index, and ram.img), read from synthetic files built here.

The files follow the layout written by RamSaver.cpp ``writeIndex`` in the emulator source, as described in
unbreakableforensics/emusnap.py. The one real snapshot read so far is recorded in the project records, not here.
"""
import struct

import pytest

from unbreakableforensics import emusnap, lime
from unbreakableforensics.cli.kernel_cmds import _capture_kind
from unbreakableforensics.gui import hexpanel
from unbreakableforensics.kernel.memory import PhysicalMemory

PAGE = 4096


def page(fill: bytes) -> bytes:
    return (fill * (PAGE // len(fill) + 1))[:PAGE]


def packed(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def packed_signed(value: int) -> bytes:
    return packed(value << 1 if value >= 0 else (-value << 1) | 1)


def lz4_literal_page(data: bytes) -> bytes:
    """One LZ4 block holding a whole page as literals: token 0xF0, then 4081 = 16 * 255 + 1 more length."""
    return bytes([0xF0]) + bytes([255] * 16 + [1]) + data


def lz4_match_page(head: bytes, tail: bytes) -> bytes:
    """A page of ``head`` (4 bytes) repeated by one overlapping match, ending with 5 literal bytes ``tail``."""
    match = PAGE - 4 - 5  # 4087 = 19 + 15 * 255 + 243
    return bytes([0x4F]) + head + b"\x04\x00" + bytes([255] * 15 + [match - 19 - 15 * 255]) + bytes([0x50]) + tail


def ram_bin(blocks, compressed=True, version=2, order=None, gap=b"\0\0\0\0"):
    """Build a ram.bin. ``blocks`` is a list of (name, pages, flags, path); a page is None (zero), raw bytes
    (stored whole) or ("lz4", block bytes). ``order`` lists (block, page) pairs in the order they are written to
    the file, so that a position delta can go backwards."""
    stored = [(b, p) for b, (_, pages, _, _) in enumerate(blocks) for p, item in enumerate(pages) if item is not None]
    body = bytearray()
    where = {}
    for key in order or stored:
        item = blocks[key[0]][1][key[1]]
        data = item[1] if isinstance(item, tuple) else item
        where[key] = (8 + len(body), len(data))
        body += data
    index = struct.pack(">III", version, 1 if compressed else 0, sum(len(b[1]) for b in blocks if not b[2]))
    previous_pos, previous_size = 8, 0
    for b, (name, pages, flags, path) in enumerate(blocks):
        index += bytes([len(name)]) + name.encode() + struct.pack(">III", len(pages), PAGE, flags)
        index += struct.pack(">I", len(path)) + path.encode()
        if flags:
            continue
        for p, item in enumerate(pages):
            if item is None:
                index += packed(0)
                continue
            pos, size = where[(b, p)]
            if compressed:
                index += packed(size) + packed_signed(pos - previous_pos - previous_size)
            else:
                index += packed(size // PAGE) + packed_signed((pos - previous_pos) // PAGE)
            index += bytes(16) if version == 2 else b""
            previous_pos, previous_size = pos, size
    if version == 2:
        index += gap
    return struct.pack(">Q", 8 + len(body)) + bytes(body) + index


def snapshot(tmp_path, data: bytes, name="snap"):
    folder = tmp_path / name
    folder.mkdir()
    (folder / "ram.bin").write_bytes(data)
    return folder


def test_compressed_snapshot_maps_pc_ram_pages_to_guest_addresses_and_decodes_each_kind(tmp_path):
    plain = page(b"PLAIN-PG")
    pages = [None, plain, ("lz4", lz4_match_page(b"WXYZ", b"12345")), ("lz4", lz4_match_page(b"ABCD", b"tail."))]
    blocks = [("goldfish_address_space_area", [], 0, ""), ("pc.ram", pages, 0, ""),
              ("vga.vram", [page(b"VIDEO")], 0, "")]
    order = [(2, 0), (1, 3), (1, 2), (1, 1)]  # written backwards, so the position deltas are negative
    folder = snapshot(tmp_path, ram_bin(blocks, order=order, gap=struct.pack(">I", 1) + packed(PAGE) + packed(1)
                                        + bytes(8)))
    assert lime.detect_format(folder) == "emusnap"
    image = lime.MemoryImage(folder)
    assert image.format == "emusnap" and image.address_kind == "physical"
    assert image.path == str(folder / "ram.bin")
    assert [(r.start, r.end) for r in image.ranges] == [(0, 4 * PAGE - 1)]
    assert image.read(0, PAGE) == bytes(PAGE)
    assert image.read(PAGE, PAGE) == plain
    assert image.read(3 * PAGE, PAGE) == (b"ABCD" * 1023)[:PAGE - 5] + b"tail."
    assert "blocks that are not guest RAM and are not read: vga.vram" in image.warnings
    assert not any("synthetic" in item for item in image.warnings)
    with PhysicalMemory(image) as memory:
        assert memory.read(PAGE, 8) == b"PLAIN-PG"
    whole = b"".join(chunk.data[chunk.own_start:chunk.own_end] for chunk in image.iter_chunks(chunk_size=5000))
    assert whole[PAGE:3 * PAGE] == plain + (b"WXYZ" * 1023)[:PAGE - 5] + b"12345"


def test_large_pc_ram_is_split_at_3_gib_and_continues_at_4_gib_as_qemu_pc_machine_does(tmp_path):
    count = emusnap.PIIX_SPLIT_AT // PAGE
    pages = [None] * count
    pages[0] = page(b"first")
    pages[emusnap.PIIX_LOW // PAGE] = page(b"above4g")
    pages[-1] = page(b"last")
    folder = snapshot(tmp_path, ram_bin([("pc.ram", pages, 0, "")], compressed=False))
    image = lime.MemoryImage(folder)
    assert [(r.start, r.end) for r in image.ranges] == [(0, 0xBFFF_FFFF), (1 << 32, (1 << 32) + 0x2000_0000 - 1)]
    assert image.read(0, 5) == b"first"
    assert image.read(1 << 32, 7) == b"above4g"
    assert image.read((1 << 32) + 0x2000_0000 - PAGE, 4) == b"last"
    assert image.read(0xBFFF_F000, 8) == bytes(8)


def test_small_pc_ram_is_not_split(tmp_path):
    assert emusnap._place("pc.ram", emusnap.PIIX_SPLIT_AT - PAGE) == [(0, 0, emusnap.PIIX_SPLIT_AT - PAGE)]


def test_mapped_shared_block_is_read_from_its_ram_img(tmp_path):
    folder = snapshot(tmp_path, ram_bin([("pc.ram", [], emusnap.MAPPED_SHARED, "ram.img")]))
    (folder / "ram.img").write_bytes(page(b"IMG") + page(b"two"))
    image = lime.MemoryImage(folder / "ram.bin")
    assert [(r.start, r.end) for r in image.ranges] == [(0, 2 * PAGE - 1)]
    assert image.read(PAGE, 3) == b"two"
    assert any("read from ram.img" in item and "cover ram.bin only" in item for item in image.warnings)


def test_folder_with_only_ram_img_is_read_as_pc_ram(tmp_path):
    folder = tmp_path / "default_boot"
    folder.mkdir()
    (folder / "ram.img").write_bytes(page(b"only"))
    assert lime.detect_format(folder) == "emusnap"
    image = lime.MemoryImage(folder)
    assert image.path == str(folder / "ram.img") and image.read(0, 4) == b"only"
    assert any("no index" in item for item in image.warnings)


def test_snapshot_without_pc_ram_keeps_addresses_as_block_positions(tmp_path):
    blocks = [("mach-virt.ram", [page(b"arm"), None], 0, ""), ("other", [page(b"next")], 0, "")]
    image = lime.MemoryImage(snapshot(tmp_path, ram_bin(blocks)))
    assert image.address_kind == emusnap.BLOCK_OFFSETS
    assert [(r.start, r.end) for r in image.ranges] == [(0, 2 * PAGE - 1), (2 * PAGE, 3 * PAGE - 1)]
    assert image.read(2 * PAGE, 4) == b"next"
    assert any("physical addresses are unknown" in item for item in image.warnings)


def test_version_1_index_has_no_hashes_and_every_page_is_lz4_even_when_longer_than_a_page(tmp_path):
    literal = page(b"v1-literal")
    data = ram_bin([("pc.ram", [("lz4", lz4_literal_page(literal)), None], 0, "")], version=1)
    assert len(lz4_literal_page(literal)) > PAGE
    assert lime.MemoryImage(snapshot(tmp_path, data)).read(0, PAGE) == literal


def test_index_version_3_is_refused_by_name(tmp_path):
    data = ram_bin([("pc.ram", [page(b"x")], 0, "")], version=3)
    with pytest.raises(lime.LimeFormatError, match="version 3 is not read"):
        lime.MemoryImage(snapshot(tmp_path, data))


def test_lz4_match_offset_of_zero_is_refused_when_the_page_is_read(tmp_path):
    bad = bytes([0x4F]) + b"ABCD" + b"\x00\x00" + bytes(20)
    image = lime.MemoryImage(snapshot(tmp_path, ram_bin([("pc.ram", [("lz4", bad)], 0, "")])))
    with pytest.raises(lime.LimeFormatError, match="block pc.ram page 0 .*match offset 0"):
        image.read(0, 4)


def test_index_position_outside_the_file_is_refused(tmp_path):
    data = struct.pack(">Q", 1 << 40) + bytes(32)
    with pytest.raises(lime.LimeFormatError, match="not inside the file"):
        lime.MemoryImage(snapshot(tmp_path, data))


def test_page_past_the_index_and_page_counts_that_disagree_are_refused(tmp_path):
    good = ram_bin([("pc.ram", [page(b"x")], 0, "")], compressed=False)
    index_at = struct.unpack(">Q", good[:8])[0]
    first_page = index_at + 12 + 1 + len("pc.ram") + 16  # header, then the block entry
    assert good[first_page:first_page + 2] == packed(1) + packed_signed(0)
    past = good[:first_page] + packed(1) + packed_signed(1) + good[first_page + 2:]  # one page further on
    with pytest.raises(lime.LimeFormatError, match="do not lie between the file header and the index"):
        lime.MemoryImage(snapshot(tmp_path, past, "past"))
    counts = good[:index_at + 8] + struct.pack(">I", 2) + good[index_at + 12:]
    with pytest.raises(lime.LimeFormatError, match="hold 1 pages, not the 2"):
        lime.MemoryImage(snapshot(tmp_path, counts, "counts"))


def test_backing_file_outside_the_snapshot_folder_is_refused(tmp_path):
    folder = snapshot(tmp_path, ram_bin([("pc.ram", [], emusnap.MAPPED_SHARED, "../ram.img")]))
    (tmp_path / "ram.img").write_bytes(page(b"x"))
    with pytest.raises(lime.LimeFormatError, match="not a plain file name"):
        lime.MemoryImage(folder)


def test_a_snapshot_is_an_emulator_capture_and_its_offsets_are_decoded(tmp_path):
    image = lime.MemoryImage(snapshot(tmp_path, ram_bin([("pc.ram", [page(b"x")], 0, "")])))
    assert _capture_kind(image, "0" * 64)["kind"] == "emulator"
    assert not hexpanel.offsets_are_in_the_file("emusnap")
