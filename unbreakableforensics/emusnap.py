"""Android Emulator snapshot RAM: a snapshot folder's ``ram.bin`` with its index, or its ``ram.img``.

The layout below is read from the emulator's own source, branch emu-master-dev of platform/external/qemu
(RamSaver.cpp ``writeIndex``, RamLoader.cpp ``readIndex``, ``readBlockPages`` and ``readDataFromDisk``,
and Compressor.cpp):
https://android.googlesource.com/platform/external/qemu/+/refs/heads/emu-master-dev/android/android-emu/android/snapshot/RamSaver.cpp
https://android.googlesource.com/platform/external/qemu/+/refs/heads/emu-master-dev/android/android-emu/android/snapshot/RamLoader.cpp
https://android.googlesource.com/platform/external/qemu/+/refs/heads/emu-master-dev/android/android-emu/android/snapshot/Compressor.cpp
The packed numbers are those of android-emu-base's Stream.cpp:
https://android.googlesource.com/platform/external/qemu/+/refs/heads/emu-master-dev/android/android-emu-base/android/base/files/Stream.cpp
and the flag values those of common.h (branch emu-31-stable-release; the file has moved on emu-master-dev):
https://android.googlesource.com/platform/external/qemu/+/refs/heads/emu-31-stable-release/android/android-emu/android/snapshot/common.h

``ram.bin``
    A big-endian u64 at offset 0 gives where the index starts. The pages lie between offset 8 and the index.
    The index is a big-endian u32 version (1 or 2, as the loader accepts), u32 flags (0x01 compressed pages)
    and u32 total page count, then one entry per RAM block: a one-byte name length and the name, u32 page
    count, u32 page size, u32 saved flags and a string (u32 length and bytes) naming a backing file. A block
    whose saved flags mark it user-backed (0x10) or mapped shared (0x02) carries no page list. Otherwise each
    page is a packed number, its size on disk (0 for a page of zeroes), and for a non-zero page a packed signed
    delta of its file position and, in version 2, a 16-byte hash. In a compressed file the delta counts from
    the end of the previous non-zero page and a page shorter than a page (or every page in version 1) is one
    LZ4 block; in an uncompressed file sizes and deltas count in pages. The file does not say how many blocks
    it has (the emulator knows them from the machine). A block name is never empty, so entries are read up to
    a zero name length (in version 2 the first byte of the gap list that follows) or the end of the file, and
    their page counts must add up to the total.
``ram.img``
    A mapped-shared block's bytes are a separate file in the snapshot folder, named in the block entry, which
    holds the block's raw bytes. A folder holding a ``ram.img`` and no ``ram.bin`` is read as that one file
    being the guest's ``pc.ram`` block.

Guest physical addresses: offsets are positions in a named RAM block, not guest addresses. On x86_64 the
emulator runs QEMU's ``pc`` (i440FX) machine, which splits ``pc.ram``: when the RAM is 0xe0000000 bytes or
more, the first 0xc0000000 bytes sit at address 0 and the rest from 4 GiB, else all of it sits at 0
(``pc_init1`` in hw/i386/pc_piix.c:
https://android.googlesource.com/platform/external/qemu/+/refs/heads/emu-master-dev/hw/i386/pc_piix.c).
A 4 GiB x86_64 emulator's /proc/iomem showed the same split in an earlier session. Only ``pc.ram`` is
mapped. Every other block (video memory, firmware copies) is named in a warning and not read. A snapshot
with no ``pc.ram`` (an ARM emulator, say) keeps its addresses unknown: its blocks are laid end to end and
addresses are positions in that order, labelled as such.
"""

from __future__ import annotations

import bisect
import os
import struct
from array import array

from .imageformats import StoreFile
from .kernel.lz4legacy import Lz4Error, decode_block
from .lime import LimeFormatError, MemoryRange

COMPRESSED = 0x01
MAPPED_SHARED, USER_BACKED = 0x02, 0x10
PAGE_SIZES = (4096, 16384)
HASH_BYTES = 16
MAX_INDEX_BYTES = 1 << 30
MAX_PAGES = 1 << 28  # 1 TiB of 4 KiB pages
RAM_BLOCK = "pc.ram"
PIIX_SPLIT_AT, PIIX_LOW = 0xE000_0000, 0xC000_0000  # pc_piix.c: max_ram_below_4g default and gigabyte_align
FOUR_GIB = 1 << 32
BLOCK_OFFSETS = "position in the snapshot's RAM blocks laid end to end"


class _Reader:
    """Big-endian fields and packed numbers from the index, each checked against its end."""

    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def take(self, count: int, what: str) -> bytes:
        if self.at + count > len(self.data):
            raise LimeFormatError(f"the snapshot index is cut short inside {what}")
        piece = self.data[self.at:self.at + count]
        self.at += count
        return piece

    def u32(self, what: str) -> int:
        return struct.unpack(">I", self.take(4, what))[0]

    def packed(self, what: str) -> int:
        value = shift = 0
        for _ in range(10):  # Stream::getPackedNum reads at most ten bytes
            byte = self.take(1, what)[0]
            value |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return value
        raise LimeFormatError(f"a packed number in the snapshot index ({what}) is longer than ten bytes")

    def signed(self, what: str) -> int:
        value = self.packed(what)
        return -(value >> 1) if value & 1 else value >> 1


class _Block:
    def __init__(self, name: str, page_size: int, count: int, flags: int, path: str):
        self.name, self.page_size, self.count, self.flags, self.path = name, page_size, count, flags, path
        self.positions = array("Q")  # file position of each page, 0 for a page of zeroes
        self.sizes = array("I")  # bytes on disk, 0 for a page of zeroes


def _read_index(path: str) -> tuple[int, int, list[_Block], int]:
    """(version, flags, blocks, index position) of a ram.bin; every page position is checked to lie in the file."""
    size = os.path.getsize(path)
    with open(path, "rb") as handle:
        head = handle.read(8)
        if len(head) < 8:
            raise LimeFormatError("ram.bin is shorter than its 8-byte index position")
        index_at = struct.unpack(">Q", head)[0]
        if not 8 <= index_at < size or size - index_at > MAX_INDEX_BYTES:
            raise LimeFormatError(f"ram.bin's index position {index_at:#x} is not inside the file, so it is not a "
                                  "snapshot RAM file")
        handle.seek(index_at)
        reader = _Reader(handle.read(size - index_at))
    version = reader.u32("the version")
    if version not in (1, 2):
        raise LimeFormatError(f"snapshot RAM index version {version} is not read (the emulator reads 1 and 2)")
    flags = reader.u32("the flags")
    total = reader.u32("the page count")
    if total > MAX_PAGES:
        raise LimeFormatError(f"the snapshot index says {total:,} pages; at most {MAX_PAGES:,} are read")
    compressed = bool(flags & COMPRESSED)
    blocks: list[_Block] = []
    counted = 0
    position, previous = 8, 0
    while reader.at < len(reader.data) and reader.data[reader.at] != 0:  # a block name is never empty
        if len(blocks) >= 4096:
            raise LimeFormatError("the snapshot index has more than 4,096 RAM blocks")
        name = reader.take(reader.take(1, "a block name length")[0], "a block name").decode("ascii", "replace")
        count = reader.u32(f"block {name}")
        page_size = reader.u32(f"block {name}")
        saved = reader.u32(f"block {name}")
        backing = reader.take(reader.u32(f"block {name}"), f"block {name}'s file name").decode("utf-8", "replace")
        block = _Block(name, page_size, count, saved, backing)
        blocks.append(block)
        if saved & (USER_BACKED | MAPPED_SHARED):
            continue
        if count and page_size not in PAGE_SIZES:
            raise LimeFormatError(f"block {name}: page size {page_size} is not 4 or 16 KiB")
        # version 1 keeps every page as LZ4, which can grow past a page (LZ4_compressBound); version 2 stores such a
        # page whole (RamSaver::writePage keeps a compressed page only when it is shorter than a page)
        largest = page_size + page_size // 255 + 16 if compressed and version == 1 else page_size
        counted += count
        if counted > total:
            raise LimeFormatError(f"the snapshot blocks hold more pages than the {total:,} the index says")
        for number in range(count):
            on_disk = reader.packed(f"block {name} page {number}")
            if on_disk == 0:
                block.positions.append(0)
                block.sizes.append(0)
                continue
            delta = reader.signed(f"block {name} page {number}")
            if compressed:
                position += delta + previous
            else:
                on_disk *= page_size
                position += delta * page_size
            previous = on_disk
            if version == 2:
                reader.take(HASH_BYTES, f"block {name} page {number}'s hash")
            if on_disk > largest or not 8 <= position or position + on_disk > index_at:
                raise LimeFormatError(f"block {name} page {number}: {on_disk:,} bytes at file offset {position:#x} "
                                      "do not lie between the file header and the index")
            if not compressed and on_disk != page_size:
                raise LimeFormatError(f"block {name} page {number} is not one page in an uncompressed file")
            block.positions.append(position)
            block.sizes.append(on_disk)
    if counted != total:
        raise LimeFormatError(f"the snapshot blocks hold {counted:,} pages, not the {total:,} the index says")
    return version, flags, blocks, index_at


class EmuSnapStore:
    """Decoded data of a snapshot: the chosen blocks end to end, each page decoded when read."""

    def __init__(self, path: str, version: int, compressed: bool):
        self.path, self.version, self.compressed = path, version, compressed
        self.blocks: list[tuple[int, int, object]] = []  # decoded start, size, _Block or a backing file path
        self.starts: list[int] = []
        self.address_kind = "physical"

    def add(self, start: int, size: int, source) -> None:
        self.blocks.append((start, size, source))
        self.starts.append(start)

    def open(self) -> StoreFile:
        return StoreFile(self)

    def _page(self, handle: StoreFile, block: _Block, number: int) -> bytes:
        size = block.sizes[number]
        if size == 0:
            return bytes(block.page_size)
        source = handle.handle(self.path)
        source.seek(block.positions[number])
        body = source.read(size)
        where = f"block {block.name} page {number} at file offset {block.positions[number]:#x}"
        if len(body) != size:
            raise LimeFormatError(f"{where} is cut short")
        if self.compressed and (self.version == 1 or size < block.page_size):  # RamLoader::readDataFromDisk
            try:
                body = decode_block(body, block.page_size)
            except Lz4Error as error:
                raise LimeFormatError(f"{where}: {error}") from None
        if len(body) != block.page_size:
            raise LimeFormatError(f"{where} decodes to {len(body):,} bytes, not one page")
        return body

    def piece(self, handle: StoreFile, offset: int, length: int) -> bytes:
        index = bisect.bisect_right(self.starts, offset) - 1
        if index < 0:
            return b""
        start, size, source = self.blocks[index]
        if offset >= start + size:
            return b""
        inside = offset - start
        if isinstance(source, str):
            backing = handle.handle(source)
            backing.seek(inside)
            return backing.read(min(length, size - inside))
        number, at = divmod(inside, source.page_size)
        data = handle.cached((index, number), lambda: self._page(handle, source, number))
        return data[at:at + length]


def _backing_file(folder: str, name: str, block: str) -> str:
    if not name or "/" in name or "\\" in name or ":" in name or name in (".", ".."):
        raise LimeFormatError(f"block {block} names backing file {name[:80]!r}, which is not a plain file name")
    plain = name
    path = os.path.join(folder, plain)
    if os.path.islink(path) or not os.path.isfile(path):
        raise LimeFormatError(f"block {block} is kept in {plain}, which is not a regular file in the snapshot folder")
    return path


def _place(name: str, size: int) -> list[tuple[int, int, int]]:
    """(guest address, offset in the block, length) for pc.ram, split as pc_piix.c splits it."""
    if size < PIIX_SPLIT_AT:
        return [(0, 0, size)]
    return [(0, 0, PIIX_LOW), (FOUR_GIB, PIIX_LOW, size - PIIX_LOW)]


def read_emusnap(path: str) -> tuple[str, list[MemoryRange], list[str], EmuSnapStore]:
    """Open an emulator snapshot from its folder, its ram.bin or its ram.img."""
    folder = path if os.path.isdir(path) else os.path.dirname(os.path.abspath(path))
    ram_bin = os.path.join(folder, "ram.bin")
    named = os.path.basename(path).lower() if not os.path.isdir(path) else ""
    warnings: list[str] = []
    if named == "ram.img" or (not named and not os.path.isfile(ram_bin)):
        image = path if named else os.path.join(folder, "ram.img")
        if not os.path.isfile(image):
            raise LimeFormatError("the folder holds neither ram.bin nor ram.img, so it is not an emulator snapshot")
        store = EmuSnapStore(image, 2, False)
        sources = [(RAM_BLOCK, os.path.getsize(image), image)]
        hashed = image
        warnings.append("ram.img read on its own as the guest's pc.ram block: it has no index, so the block's name "
                        "and the x86_64 address split are assumed")
    else:
        hashed = path if named else ram_bin
        version, flags, blocks, _ = _read_index(hashed)
        store = EmuSnapStore(hashed, version, bool(flags & COMPRESSED))
        sources = []
        for block in blocks:
            if block.flags & USER_BACKED:
                warnings.append(f"block {block.name} is backed by the user's own file and is not in the snapshot")
            elif block.flags & MAPPED_SHARED:
                backing = _backing_file(folder, block.path, block.name)
                sources.append((block.name, os.path.getsize(backing), backing))
                warnings.append(f"block {block.name} is read from {os.path.basename(backing)}; the hashes before "
                                "and after cover ram.bin only")
            elif block.count:
                sources.append((block.name, block.count * block.page_size, block))
        warnings.append(f"snapshot index version {version}, pages {'LZ4-compressed' if flags & COMPRESSED else 'not compressed'}")
    ranges: list[MemoryRange] = []
    decoded = 0
    mapped = any(name == RAM_BLOCK for name, _, _ in sources)
    if not mapped:
        store.address_kind = BLOCK_OFFSETS
        warnings.append("no pc.ram block, so guest physical addresses are unknown: addresses are positions in the "
                        "snapshot's RAM blocks laid end to end")
    skipped = []
    for name, size, source in sources:
        if mapped and name != RAM_BLOCK:
            skipped.append(name)
            continue
        if size == 0:
            continue
        places = _place(name, size) if mapped else [(decoded, 0, size)]
        store.add(decoded, size, source)
        for address, inside, length in places:
            ranges.append(MemoryRange(len(ranges), address, address + length - 1, decoded + inside, None))
        if not mapped:
            warnings.append(f"block {name} starts at {decoded:#x}")
        decoded += size
    if skipped:
        warnings.append("blocks that are not guest RAM and are not read: " + ", ".join(skipped))
    if not ranges:
        raise LimeFormatError("the snapshot holds no RAM pages")
    return hashed, ranges, warnings, store
