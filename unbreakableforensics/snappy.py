"""Snappy decompression in pure Python, with the framing format's checksums.

Raw Snappy follows Google's format description, "Snappy compressed format description", last revised
2011-10-05 (https://github.com/google/snappy/blob/main/format_description.txt, read on 11 December 2026 at
commit 9466064): a little-endian varint of the uncompressed length (at most 2^32 - 1), then elements whose
tag byte's low two bits say literal (00), copy with a 1-byte offset (01), 2-byte offset (10) or 4-byte
offset (11). An offset of zero, or one past the bytes already decoded, is not allowed.

The framed form follows "Snappy framing format description", last revised 2013-10-25
(https://github.com/google/snappy/blob/main/framing_format.txt): chunks of a type byte and a 3-byte
little-endian length; 0xff stream identifier "sNaPpY", 0x00 compressed data and 0x01 uncompressed data
(each after a masked CRC-32C of the uncompressed bytes, at most 65,536 of them), 0xfe padding,
0x02-0x7f reserved and refused, 0x80-0xfd reserved and skipped. CRC-32C is the Castagnoli polynomial
(RFC 3720, section 12.1: https://www.rfc-editor.org/rfc/rfc3720#section-12.1), reflected form 0x82F63B78.

Every length is checked against the bytes present and against a caller's limit before anything is
copied, so a hostile stream costs at most one loop step per output byte and no more memory than the limit.
"""

from __future__ import annotations

MAX_FRAME_DATA = 65536  # framing_format.txt 4.2 and 4.3: uncompressed bytes in one chunk
STREAM_IDENTIFIER = b"sNaPpY"


class SnappyError(ValueError):
    """The bytes are not valid Snappy, or decode past a limit."""


def _crc_table() -> list[int]:
    table = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            crc = (crc >> 1) ^ 0x82F63B78 if crc & 1 else crc >> 1
        table.append(crc)
    return table


_TABLE = _crc_table()


def crc32c(data: bytes) -> int:
    """CRC-32C of ``data`` (RFC 3720 B.4: 32 bytes of zero give 0x8A9136AA)."""
    crc = 0xFFFFFFFF
    table = _TABLE
    for byte in data:
        crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc ^ 0xFFFFFFFF


def masked_crc(data: bytes) -> int:
    """The checksum as the framing format stores it: rotated right by 15 bits plus 0xa282ead8."""
    crc = crc32c(data)
    return (((crc >> 15) | (crc << 17)) + 0xA282EAD8) & 0xFFFFFFFF


def uncompressed_length(data: bytes) -> tuple[int, int]:
    """The varint at the start of a raw Snappy block, and the number of bytes it took."""
    value = shift = 0
    for index in range(min(5, len(data))):
        byte = data[index]
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            if value > 0xFFFFFFFF:
                raise SnappyError("the Snappy length is above 2^32 - 1")
            return value, index + 1
        shift += 7
    raise SnappyError("the Snappy length varint is cut short or longer than five bytes")


def decompress(data: bytes, limit: int) -> bytes:
    """Decode one raw Snappy block whose stated length is at most ``limit`` bytes."""
    length, pos = uncompressed_length(data)
    if length > limit:
        raise SnappyError(f"the Snappy block says {length:,} bytes, above the limit of {limit:,}")
    out = bytearray()
    end = len(data)
    while pos < end:
        tag = data[pos]
        pos += 1
        kind = tag & 3
        if kind == 0:
            count = tag >> 2
            if count >= 60:
                width = count - 59
                if pos + width > end:
                    raise SnappyError("a Snappy literal length is cut short")
                count = int.from_bytes(data[pos:pos + width], "little")
                pos += width
            count += 1
            if pos + count > end:
                raise SnappyError("a Snappy literal runs past the end of the block")
            if len(out) + count > length:
                raise SnappyError("the Snappy block decodes to more bytes than it says")
            out += data[pos:pos + count]
            pos += count
            continue
        if kind == 1:
            if pos + 1 > end:
                raise SnappyError("a Snappy copy is cut short")
            count = ((tag >> 2) & 7) + 4
            offset = ((tag >> 5) << 8) | data[pos]
            pos += 1
        else:
            width = 2 if kind == 2 else 4
            if pos + width > end:
                raise SnappyError("a Snappy copy is cut short")
            count = (tag >> 2) + 1
            offset = int.from_bytes(data[pos:pos + width], "little")
            pos += width
        if offset == 0 or offset > len(out):
            raise SnappyError(f"a Snappy copy has offset {offset}, with {len(out):,} bytes decoded so far")
        if len(out) + count > length:
            raise SnappyError("the Snappy block decodes to more bytes than it says")
        start = len(out) - offset
        if offset >= count:
            out += out[start:start + count]
        else:  # an overlapping copy repeats the last ``offset`` bytes (format_description.txt 2.2)
            pattern = bytes(out[start:])
            out += (pattern * (count // offset + 1))[:count]
    if len(out) != length:
        raise SnappyError(f"the Snappy block decodes to {len(out):,} bytes but says {length:,}")
    return bytes(out)


def frame_chunk(kind: int, body: bytes) -> bytes:
    """Decode the data of one framed chunk of type 0x00 or 0x01 and check its masked CRC-32C."""
    if len(body) < 4:
        raise SnappyError("a Snappy data chunk is shorter than its checksum")
    stored = int.from_bytes(body[:4], "little")
    data = decompress(body[4:], MAX_FRAME_DATA) if kind == 0 else bytes(body[4:])
    if len(data) > MAX_FRAME_DATA:
        raise SnappyError(f"a Snappy data chunk holds {len(data):,} bytes, above {MAX_FRAME_DATA:,}")
    if masked_crc(data) != stored:
        raise SnappyError("a Snappy data chunk fails its CRC-32C check")
    return data
