"""Compressed memory (zram): the LZ4 page decoder, the zsmalloc object scan and the owner chain helpers.

Every input is hand-built: LZ4 blocks written sequence by sequence and a synthetic LiME image holding one zsmalloc
page and one page of handle words. No capture is used.
"""

from __future__ import annotations

import csv
import json
import os
import random
import stat
import struct

import pytest

from unbreakableforensics import zram
from unbreakableforensics.cli import main
from unbreakableforensics.lime import write_lime

PAGE = 4096
MEMSTART = 0x80000000            # physical address of the start of the linear map in the fixture
LINEAR = 0xFFFFFF8000000000      # arm64 PAGE_OFFSET with 39-bit virtual addresses


def ext(n: int) -> bytes:
    """LZ4 length extension bytes for ``n`` more than the 4-bit field holds."""
    return b"\xff" * (n // 255) + bytes([n % 255])


def seq(literals: bytes, offset: int = 0, match: int = 0) -> bytes:
    """One LZ4 sequence: literals, then (when offset is given) a match of ``match`` bytes ``offset`` back."""
    lit = len(literals)
    m = match - 4 if offset else 0
    token = (min(lit, 15) << 4) | (min(m, 15) if offset else 0)
    out = bytes([token]) + (ext(lit - 15) if lit >= 15 else b"") + literals
    if offset:
        out += struct.pack("<H", offset) + (ext(m - 15) if m >= 15 else b"")
    return out


def text_page(text: bytes) -> tuple[bytes, bytes]:
    """A block that decodes to ``text`` repeated over a whole page, and that page."""
    body = (text * (PAGE // len(text) + 1))[:PAGE - 5]
    tail = b"12345"
    block = seq(text, len(text), len(body) - len(text)) + seq(tail)
    return block, body + tail


def va(pa: int) -> int:
    return LINEAR + pa - MEMSTART


# --- the LZ4 page decoder -------------------------------------------------------------------------------------------

def test_a_literal_only_block_of_one_page_decodes():
    data = bytes(random.Random(1).randrange(256) for _ in range(PAGE))
    block = seq(data)
    page, used = zram.decode_page(block + b"after the block", 0, len(block) + 15)
    assert page == data
    assert used == len(block)


def test_an_overlapping_match_repeats_the_last_bytes():
    block = seq(b"ab", 2, PAGE - 7) + seq(b"vwxyz")
    page, used = zram.decode_page(block, 0, len(block))
    assert page == b"ab" * ((PAGE - 5) // 2) + b"a" + b"vwxyz"
    assert used == len(block)


def test_a_match_of_offset_one_is_a_run_of_one_byte():
    block = seq(b"\x00", 1, PAGE - 6) + seq(b"\x01\x02\x03\x04\x05")
    page, _ = zram.decode_page(block, 0, len(block))
    assert page == bytes(PAGE - 5) + b"\x01\x02\x03\x04\x05"


def test_the_last_literals_end_the_page_exactly():
    block, expected = text_page(b"LEDGER DECEMBER ")
    page, used = zram.decode_page(b"\x00" * 8 + block, 8, 8 + len(block))
    assert page == expected
    assert used == len(block)


def test_fewer_than_five_last_literals_are_refused():
    block = seq(b"ab", 2, PAGE - 6) + seq(b"wxyz")
    with pytest.raises(zram.Refused, match="last 5 bytes"):
        zram.decode_page(block, 0, len(block))


def test_a_block_that_ends_short_of_a_page_is_refused():
    block = seq(b"only a few literals")
    with pytest.raises(zram.Refused, match="runs past"):
        zram.decode_page(block, 0, len(block))


def test_a_block_that_decodes_past_a_page_is_refused():
    block = seq(b"ab", 2, PAGE) + seq(b"vwxyz")
    with pytest.raises(zram.Refused, match="more than"):
        zram.decode_page(block, 0, len(block))


def test_a_match_offset_of_zero_is_refused():
    block = bytes([0x44]) + b"abcd" + b"\x00\x00" + seq(b"x" * 4091)
    with pytest.raises(zram.Refused, match="offset 0"):
        zram.decode_page(block, 0, len(block))


def test_a_match_before_the_start_of_the_page_is_refused():
    block = bytes([0x44]) + b"abcd" + b"\x09\x00" + seq(b"x" * 4088)
    with pytest.raises(zram.Refused, match="before the start"):
        zram.decode_page(block, 0, len(block))


# --- the object scan ------------------------------------------------------------------------------------------------

SLAB = MEMSTART + 0x1000         # a page of zsmalloc handle words
POOL = MEMSTART + 0x3000         # one zsmalloc page
OTHER = MEMSTART + 0x5000        # a page outside the pool holding a stray tagged word


def fixture_image(path, extra_garbage: bool = True) -> dict:
    """A LiME image of 8 pages from MEMSTART: handle words, one pool page with four object heads, and noise."""
    memory = bytearray(8 * PAGE)
    pool_pfn = POOL >> 12
    a_block, a_page = text_page(b"LEDGER DECEMBER owes 25 ")
    b_block = seq(b"ab", 2, PAGE - 7) + seq(b"vwxyz")
    rng = random.Random(7)
    heads = []
    at = 0x40
    for index, body in enumerate((a_block, b_block, bytes(rng.randrange(256) for _ in range(300)), a_block)):
        handle_pa = SLAB + 8 * index
        obj_pfn = pool_pfn if index != 3 else pool_pfn + 7   # the last head's handle names another page
        struct.pack_into("<Q", memory, handle_pa - MEMSTART, ((obj_pfn << 27) | index) << 1)
        struct.pack_into("<Q", memory, POOL - MEMSTART + at, va(handle_pa) | 1)
        memory[POOL - MEMSTART + at + 8:POOL - MEMSTART + at + 8 + len(body)] = body
        heads.append(at)
        at += 8 + len(body) + 8
        at = (at + 7) & ~7
    if extra_garbage:
        struct.pack_into("<Q", memory, OTHER - MEMSTART + 0x100, va(SLAB + 0x200) | 1)
        memory[OTHER - MEMSTART + 0x108:OTHER - MEMSTART + 0x400] = bytes(rng.randrange(256) for _ in range(0x2F8))
    write_lime(path, [(MEMSTART, bytes(memory))])
    return {"heads": heads, "a_page": a_page}


def test_heads_are_tagged_linear_map_words_on_eight_byte_boundaries():
    page = bytearray(PAGE)
    struct.pack_into("<Q", page, 16, va(SLAB) | 1)
    struct.pack_into("<Q", page, 40, va(SLAB))            # no allocated tag
    struct.pack_into("<Q", page, 64, 0xFFFFFFC012345671)   # outside the linear map (vmalloc half)
    page[81:89] = struct.pack("<Q", va(SLAB) | 1)          # not on an 8-byte boundary
    struct.pack_into("<Q", page, 96, 0xFFFF000012345001)   # a 48-bit linear-map address, tagged
    assert zram.heads(bytes(page)) == [16, 96]


def test_the_linear_map_start_is_found_from_the_handle_words(tmp_path):
    fixture_image(tmp_path / "m.lime")
    from unbreakableforensics.lime import MemoryImage

    image = MemoryImage(str(tmp_path / "m.lime"))
    assert zram.find_memstart(image, [POOL]) == MEMSTART


def test_the_pool_page_gives_two_checked_pages_and_one_that_disagrees(tmp_path):
    expected = fixture_image(tmp_path / "m.lime")
    out = tmp_path / "out"
    summary = zram.run(str(tmp_path / "m.lime"), out, pages=[POOL], workers=1)
    rows = list(csv.DictReader(open(out / "zram-pages.csv", encoding="utf-8")))
    lz4 = [r for r in rows if r["kind"] == zram.KIND_LZ4]
    assert [int(r["object_physical_address"], 16) for r in lz4] == [POOL + h for h in
                                                                   (expected["heads"][0], expected["heads"][1],
                                                                    expected["heads"][3])]
    assert [r["back_pointer"] for r in lz4] == ["agrees", "agrees", "disagrees"]
    side = (out / "zram-pages.bin").read_bytes()
    assert side[:PAGE] == expected["a_page"]
    assert side[PAGE:2 * PAGE] == b"ab" * ((PAGE - 5) // 2) + b"a" + b"vwxyz"
    assert summary["pages_decoded"] == 3
    assert summary["heads"] == 4
    assert summary["refused"] == 1
    assert all(r["owner"] == zram.OWNER_UNKNOWN for r in rows)
    assert rows[0]["object_file_offset"] == str(32 + POOL + expected["heads"][0] - MEMSTART)


def test_the_side_file_is_read_only_and_the_image_is_not_written(tmp_path):
    fixture_image(tmp_path / "m.lime")
    before = (tmp_path / "m.lime").read_bytes()
    zram.run(str(tmp_path / "m.lime"), tmp_path / "out", pages=[POOL], workers=1)
    assert (tmp_path / "m.lime").read_bytes() == before
    assert not os.stat(tmp_path / "out" / "zram-pages.bin").st_mode & stat.S_IWRITE


def test_random_bytes_after_heads_give_no_pages(tmp_path):
    rng = random.Random(2026)
    memory = bytearray(rng.randrange(256) for _ in range(64 * PAGE))
    for page in range(64):
        for slot in range(0, PAGE, 512):
            struct.pack_into("<Q", memory, page * PAGE + slot, va(SLAB) | 1)
    write_lime(tmp_path / "g.lime", [(MEMSTART, bytes(memory))])
    summary = zram.run(str(tmp_path / "g.lime"), tmp_path / "out", workers=1)
    assert summary["heads"] == 64 * 8
    assert summary["pages_decoded"] == 0


def test_the_whole_image_is_scanned_when_no_page_list_is_given(tmp_path):
    fixture_image(tmp_path / "m.lime")
    summary = zram.run(str(tmp_path / "m.lime"), tmp_path / "out", workers=1)
    assert summary["pages_decoded"] == 3
    assert summary["mode"] == zram.MODE_WHOLE


def test_two_workers_give_the_same_pages_as_one(tmp_path):
    fixture_image(tmp_path / "m.lime")
    zram.run(str(tmp_path / "m.lime"), tmp_path / "one", workers=1, batch_pages=2)
    zram.run(str(tmp_path / "m.lime"), tmp_path / "two", workers=2, batch_pages=2)
    assert (tmp_path / "one" / "zram-pages.bin").read_bytes() == (tmp_path / "two" / "zram-pages.bin").read_bytes()


def test_a_pool_page_without_a_head_is_copied_as_not_explained(tmp_path):
    fixture_image(tmp_path / "m.lime")
    summary = zram.run(str(tmp_path / "m.lime"), tmp_path / "out", pages=[POOL, MEMSTART + 0x6000], workers=1)
    rows = list(csv.DictReader(open(tmp_path / "out" / "zram-pages.csv", encoding="utf-8")))
    raw = [r for r in rows if r["kind"] == zram.KIND_RAW]
    assert len(raw) == 1 and int(raw[0]["object_physical_address"], 16) == MEMSTART + 0x6000
    assert "not explained" in raw[0]["note"]
    assert summary["pool_pages_without_head"] == 1


def test_keyword_hits_in_decoded_pages_carry_both_offsets(tmp_path):
    expected = fixture_image(tmp_path / "m.lime")
    out = tmp_path / "out"
    zram.run(str(tmp_path / "m.lime"), out, pages=[POOL], workers=1,
             patterns=_keywords(["LEDGER DECEMBER"]))
    hits = list(csv.DictReader(open(out / "zram-hits.csv", encoding="utf-8")))
    first = [h for h in hits if h["encoding"] == "ascii"][0]
    assert first["found_in"] == "compressed memory"
    assert int(first["side_offset"]) == 0
    assert int(first["object_physical_address"], 16) == POOL + expected["heads"][0]
    assert int(first["object_file_offset"]) == 32 + POOL + expected["heads"][0] - MEMSTART
    # the text is not in the image as plain bytes past the first literal run: the hits are in decoded pages
    assert len([h for h in hits if h["encoding"] == "ascii"]) > 10


def _keywords(words):
    from unbreakableforensics.patterns import keyword_patterns

    return keyword_patterns(words)


def test_the_cli_writes_the_outputs_and_keeps_the_image(tmp_path):
    fixture_image(tmp_path / "m.lime")
    out = tmp_path / "out"
    code = main(["zram", str(tmp_path / "m.lime"), "--out", str(out), "--workers", "1", "--keyword", "owes 25",
                 "--carve", "--quiet"])
    assert code == 0
    doc = json.loads((out / "zram.json").read_text(encoding="utf-8"))
    assert doc["integrity"]["unchanged"] is True
    assert doc["summary"]["pages_decoded"] == 3
    assert (out / "zram.md").is_file()
    assert (out / "zram-hits.csv").is_file()


def test_the_cli_refuses_a_folder_that_holds_files(tmp_path):
    fixture_image(tmp_path / "m.lime")
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "x.txt").write_text("x")
    assert main(["zram", str(tmp_path / "m.lime"), "--out", str(tmp_path / "out"), "--quiet"]) == 2


# --- the owner chain ------------------------------------------------------------------------------------------------

def test_a_swap_pte_gives_its_type_and_offset_by_release():
    offset, kind = 0x1234, 1
    assert zram.swap_pte((offset << 8) | (kind << 2), (5, 15)) == (kind, offset)
    assert zram.swap_pte((offset << 8) | (kind << 3) | 4, (6, 1)) == (kind, offset)   # bit 2: exclusive
    assert zram.swap_pte(0, (5, 15)) is None
    assert zram.swap_pte((offset << 8) | 1, (5, 15)) is None             # valid: a mapped page
    assert zram.swap_pte((1 << 58) | (offset << 8), (5, 15)) is None     # protection none


def test_a_shmem_value_entry_gives_its_type_and_offset():
    value = (2 << 58) | 0x5678
    assert zram.shmem_swap((value << 1) | 1) == (2, 0x5678)
    assert zram.shmem_swap(0xFFFFFF8000001000) is None                   # a page pointer, not a value


def test_the_zram_table_layout_is_found_from_known_handles():
    handles = {va(SLAB + 8 * i): 100 + i for i in range(40)}
    for stride, width in ((16, 24), (24, 13)):
        table = bytearray(stride * 64)
        for index, (handle, size) in enumerate(handles.items()):
            struct.pack_into("<QQ", table, (index + 3) * stride, handle, (5 << width) | size)
        layout = zram.table_layout(bytes(table), handles)
        assert layout["stride"] == stride
        assert layout["by_handle"][va(SLAB)] == (3, (5 << width) | 100)


def test_an_owner_is_given_only_when_the_slot_and_size_agree():
    owners = {"by_handle": {0x10: (7, (1 << 20) | 300)}, "by_slot": {7: ["pid 42 app 0x7000 [anon]"]}, "notes": {}}
    assert zram._owner(owners, 0x10, 300) == ("pid 42 app 0x7000 [anon]", "zram slot 7: chain closed")
    assert zram._owner(owners, 0x10, 301)[0] == zram.OWNER_UNKNOWN
    assert zram._owner(owners, 0x20, 300)[0] == zram.OWNER_UNKNOWN
    assert zram._owner(None, 0x10, 300)[0] == zram.OWNER_UNKNOWN


def test_the_arm64_walk_yields_entries_that_are_not_valid_and_not_zero(tmp_path):
    from unbreakableforensics.kernel import arch as arch_mod
    from unbreakableforensics.kernel.memory import PhysicalMemory
    from unbreakableforensics.lime import MemoryImage

    tables = bytearray(4 * PAGE)          # level 1, 2 and 3 tables of a 39-bit (three-level) walk

    def put(n, index, value):
        struct.pack_into("<Q", tables, n * PAGE + index * 8, value)

    put(0, 1, (MEMSTART + PAGE) | 3)
    put(1, 2, (MEMSTART + 2 * PAGE) | 3)
    put(2, 5, (0x1234 << 8) | (0 << 2))   # a swap entry
    put(2, 6, (MEMSTART + 3 * PAGE) | 0x703)   # a mapped page
    write_lime(tmp_path / "t.lime", [(MEMSTART, bytes(tables))])
    memory = PhysicalMemory(MemoryImage(str(tmp_path / "t.lime")))
    try:
        found = list(arch_mod.ARM64_39.user_swap_entries(memory, MEMSTART))
    finally:
        memory.close()
    assert found == [((1 << 30) | (2 << 21) | (5 << 12), 0x1234 << 8)]


def test_only_zsmalloc_rows_of_page_runs_are_read(tmp_path):
    path = tmp_path / "page-runs.csv"
    path.write_text("first_physical_address,end_physical_address,pages,class,detail\n"
                    "0x80000000,0x80002000,2,zsmalloc,\n0x80002000,0x80003000,1,slab,kmalloc-128\n", encoding="utf-8")
    assert zram.pages_from_runs(path) == [0x80000000, 0x80001000]
