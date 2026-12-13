"""Decode an LZ4 legacy frame, the format of a Linux arm64 ``Image.lz4``, with the standard library only.

Linux builds ``Image.lz4`` with ``lz4 -l -c1`` (the legacy frame):
https://raw.githubusercontent.com/torvalds/linux/v6.1/scripts/Makefile.lib (line 458)
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/boot/Makefile (line 30)

Formats, from the LZ4 documentation at tag v1.10.0:
https://raw.githubusercontent.com/lz4/lz4/v1.10.0/doc/lz4_Frame_format.md ("Legacy frame")
https://raw.githubusercontent.com/lz4/lz4/v1.10.0/doc/lz4_Block_format.md

Legacy frame: the magic number 0x184C2102 (little-endian), then blocks, each
a 4-byte little-endian compressed size and that many bytes of block data.
Blocks are independent. Every block decodes to 8 MiB except the last; there
is no checksum; the frame ends at the end of the data or where another known
frame magic number follows, "This policy makes it possible to concatenate
legacy frames" (lz4_Frame_format.md at v1.10.0, lines 391 to 393). So
another legacy magic number starts a further legacy frame, which is decoded
and appended. A modern or skippable LZ4 frame after it is refused by name
rather than skipped, and anything else after the last block that cannot be a
block size (for example a device tree blob appended to the kernel) is
refused as data after the end of the frame. Nothing is silently dropped.

Block: a sequence of (token, literals, match). The token's high 4 bits are
the literal length and the low 4 bits the match length minus 4; a value of
15 is followed by further length bytes, each added, while the byte is 255.
The literals follow, then a 2-byte little-endian offset (1 means one byte
back; 0 is invalid), then the match is copied from that far back in the
output. The last sequence of a block has literals only.

Every length and offset is checked before it is used: a literal run or a
length field that goes past the end of the block, an offset of 0, an offset
before the start of the block's output, a block that decodes to more than
8 MiB and a total above ``limit`` are each rejected with ``Lz4Error``. Each
step consumes at least one input byte, so a malformed block cannot loop for
ever. Overlapping matches are built by repeating the last ``offset`` bytes,
not byte by byte. Each block is copied out of the input before it is
decoded, so no view of the caller's buffer (an mmap, say) outlives the call,
even when decoding fails.
"""

from __future__ import annotations

import struct

LEGACY_MAGIC = 0x184C2102
FRAME_MAGIC = 0x184D2204
SKIPPABLE_LOW, SKIPPABLE_HIGH = 0x184D2A50, 0x184D2A5F
BLOCK_SIZE = 8 << 20
# LZ4_compressBound(8 MiB): the largest compressed size an 8 MiB block can have
MAX_COMPRESSED = BLOCK_SIZE + BLOCK_SIZE // 255 + 16
DEFAULT_LIMIT = 256 << 20


class Lz4Error(ValueError):
    """The data is not a well-formed LZ4 legacy frame."""


DTB_MAGIC = bytes.fromhex("d00dfeed")   # a flattened device tree starts with 0xd00dfeed, big-endian


def _is_frame_magic(value: int) -> bool:
    return value in (LEGACY_MAGIC, FRAME_MAGIC) or SKIPPABLE_LOW <= value <= SKIPPABLE_HIGH


def _trailing(data, position: int, length: int) -> Lz4Error:
    head = bytes(data[position:position + 4])
    what = " (it starts with 0xd00dfeed, a device tree blob)" if head == DTB_MAGIC else ""
    return Lz4Error(f"{length - position:,} bytes after the end of the LZ4 legacy frame at offset {position:#x} "
                    f"are not LZ4 data{what}; they are not read, so give the kernel without them")


def _length(block, position: int, end: int, base: int, what: str) -> tuple[int, int]:
    """Add the extra length bytes that follow a field of 15; return (length, new position)."""
    length = base
    while True:
        if position >= end:
            raise Lz4Error(f"a {what} length runs past the end of the block")
        byte = block[position]
        position += 1
        length += byte
        if byte != 255:
            return length, position


def decode_block(block, max_output: int = BLOCK_SIZE) -> bytes:
    """Decode one independent LZ4 block; refuse output beyond ``max_output`` bytes."""
    out = bytearray()
    position = 0
    end = len(block)
    while True:
        if position >= end:
            raise Lz4Error("the block ends where a token was expected")
        token = block[position]
        position += 1
        literal = token >> 4
        if literal == 15:
            literal, position = _length(block, position, end, 15, "literal")
        if position + literal > end:
            raise Lz4Error(f"literal length {literal} at block offset {position:#x} runs past the end of the "
                           f"block ({end - position} bytes left)")
        if len(out) + literal > max_output:
            raise Lz4Error(f"the block decodes to more than {max_output:,} bytes (8 MiB is the legacy block size)")
        out += block[position:position + literal]
        position += literal
        if position == end:
            return bytes(out)   # the last sequence: literals only
        if position + 2 > end:
            raise Lz4Error(f"the match offset at block offset {position:#x} runs past the end of the block")
        offset = block[position] | (block[position + 1] << 8)
        position += 2
        if offset == 0:
            raise Lz4Error(f"match offset 0 at block offset {position - 2:#x} (invalid in LZ4)")
        if offset > len(out):
            raise Lz4Error(f"match offset {offset} at block offset {position - 2:#x} points before the start of "
                           f"the block's output ({len(out)} bytes so far)")
        match = (token & 0xF) + 4
        if match == 19:
            match, position = _length(block, position, end, 19, "match")
        if len(out) + match > max_output:
            raise Lz4Error(f"the block decodes to more than {max_output:,} bytes (8 MiB is the legacy block size)")
        start = len(out) - offset
        if offset >= match:
            out += out[start:start + match]
        else:
            pattern = bytes(out[start:])
            repeats, rest = divmod(match, offset)
            out += pattern * repeats + pattern[:rest]


def decompress(data, limit: int = DEFAULT_LIMIT) -> bytes:
    """Decode a whole legacy frame. Raise ``Lz4Error`` for anything malformed."""
    length = len(data)
    if length < 4:
        raise Lz4Error(f"the data is {length} bytes, too short for the LZ4 legacy magic number")
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != LEGACY_MAGIC:
        raise Lz4Error(f"magic number {magic:#010x} is not the LZ4 legacy frame's {LEGACY_MAGIC:#010x}")
    out = bytearray()
    position = 4
    short_block_at = None
    blocks = 0
    while position < length:
        if position + 4 > length:
            raise Lz4Error(f"a partial block size field at offset {position:#x} ({length - position} bytes)")
        size = struct.unpack_from("<I", data, position)[0]
        if size == LEGACY_MAGIC:
            position += 4   # a concatenated legacy frame starts: its blocks follow
            short_block_at = None
            blocks = 0
            continue
        if _is_frame_magic(size):
            raise Lz4Error(f"an LZ4 frame of another kind (magic number {size:#010x}) follows the legacy frame at "
                           f"offset {position:#x}; only legacy frames are read")
        if blocks and not 0 < size <= MAX_COMPRESSED:
            raise _trailing(data, position, length)
        if short_block_at is not None:
            raise Lz4Error(f"the block at offset {short_block_at:#x} decodes to less than 8 MiB but is not the "
                           "last block (legacy blocks must be full except the last)")
        position += 4
        if size == 0 or size > MAX_COMPRESSED:
            raise Lz4Error(f"block size {size} at offset {position - 4:#x} is not between 1 and {MAX_COMPRESSED}")
        if position + size > length:
            raise Lz4Error(f"the block at offset {position - 4:#x} ({size} bytes) runs past the end of the data "
                           f"({length - position} bytes left)")
        decoded = decode_block(bytes(data[position:position + size]))
        if len(out) + len(decoded) > limit:
            raise Lz4Error(f"the decoded data passes the limit of {limit:,} bytes")
        if len(decoded) != BLOCK_SIZE:
            short_block_at = position - 4
        out += decoded
        position += size
        blocks += 1
    return bytes(out)
