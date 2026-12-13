"""LZO1X decompression in pure Python, for kdump pages that makedumpfile or QEMU compressed with LZO.

The stream follows the Linux kernel's description, "LZO stream format as understood by Linux's LZO
decompressor" (https://github.com/torvalds/linux/blob/master/Documentation/staging/lzo.rst, read on
13 December 2026), which is the LZO1X format of liblzo that makedumpfile and QEMU call
(``lzo1x_1_compress``). Each instruction byte is read in one of three states:

- after a match that left no literals, or at the start: 0-15 is a run of literals (length 3 + the low
  nibble, or 18 + 255 per zero byte + the next byte when the nibble is zero);
- after a literal run of four or more: 0-15 is a 3-byte copy from 2049 to 3072 bytes back;
- after a match that left one to three literals: 0-15 is a 2-byte copy from 1 to 1024 bytes back.

16-31 is a long-distance copy (16 KiB to 48 KiB back; distance 16 KiB exactly is the end of the stream),
32-63 a copy up to 16 KiB back and 64-255 a short copy up to 2 KiB back. The low two bits of the byte
before a copy's last byte say how many literals (0-3) follow it. A first byte above 17 starts with a
literal run of that byte minus 17.

Every length and distance is checked against the bytes present and against the caller's limit before
anything is copied, so a hostile stream is refused by name and never costs more memory than the limit.
"""

from __future__ import annotations

LOOP, AFTER_RUN, AFTER_MATCH = 0, 1, 2


class LzoError(ValueError):
    """The bytes are not a valid LZO1X stream, or decode past a limit."""


def _length(data: bytes, ip: int, base: int) -> tuple[int, int]:
    """A length whose low bits were zero: 255 for each zero byte, then ``base`` plus the next byte."""
    extra = 0
    while data[ip] == 0:
        extra += 255
        ip += 1
    return extra + base + data[ip], ip + 1


def decompress(data: bytes, limit: int) -> bytes:
    """Decode one LZO1X stream that must end with its end marker and decode to at most ``limit`` bytes."""
    out = bytearray()
    end = len(data)
    ip = 0
    try:
        mode = LOOP
        if data[0] > 17:
            count = data[0] - 17
            ip = 1
            if ip + count > end or count > limit:
                raise LzoError("the first literal run runs past the input or the limit")
            out += data[ip:ip + count]
            ip += count
            mode = AFTER_MATCH if count < 4 else AFTER_RUN
        while True:
            t = data[ip]
            ip += 1
            if mode == LOOP and t < 16:
                if t == 0:
                    count, ip = _length(data, ip, 15)
                    count += 3
                else:
                    count = t + 3
                if ip + count > end:
                    raise LzoError(f"a literal run of {count:,} bytes runs past the end of the input")
                if len(out) + count > limit:
                    raise LzoError(f"the stream decodes to more than the limit of {limit:,} bytes")
                out += data[ip:ip + count]
                ip += count
                mode = AFTER_RUN
                continue
            if t < 16:
                if mode == AFTER_RUN:
                    distance, length = 1 + 0x800 + (t >> 2) + (data[ip] << 2), 3
                else:
                    distance, length = 1 + (t >> 2) + (data[ip] << 2), 2
                ip += 1
            elif t >= 64:
                distance, length = 1 + ((t >> 2) & 7) + (data[ip] << 3), (t >> 5) + 1
                ip += 1
            elif t >= 32:
                length = t & 31
                if length == 0:
                    length, ip = _length(data, ip, 31)
                length += 2
                distance = 1 + ((data[ip] | data[ip + 1] << 8) >> 2)
                ip += 2
            else:
                high = (t & 8) << 11
                length = t & 7
                if length == 0:
                    length, ip = _length(data, ip, 7)
                length += 2
                distance = high + ((data[ip] | data[ip + 1] << 8) >> 2)
                ip += 2
                if distance == 0:  # 16 KiB back exactly: the end marker
                    if ip != end:
                        raise LzoError(f"{end - ip:,} bytes follow the end marker")
                    return bytes(out)
                distance += 0x4000
            if distance > len(out):
                raise LzoError(f"a copy goes {distance:,} bytes back, but only {len(out):,} bytes are decoded")
            if len(out) + length > limit:
                raise LzoError(f"the stream decodes to more than the limit of {limit:,} bytes")
            start = len(out) - distance
            if distance >= length:
                out += out[start:start + length]
            else:  # the copy overlaps its own output: the last ``distance`` bytes repeat
                out += (bytes(out[start:]) * (length // distance + 1))[:length]
            count = data[ip - 2] & 3
            if count == 0:
                mode = LOOP
                continue
            if ip + count > end or len(out) + count > limit:
                raise LzoError("the literals after a copy run past the input or the limit")
            out += data[ip:ip + count]
            ip += count
            mode = AFTER_MATCH
    except IndexError:
        raise LzoError("the LZO stream is cut short (no end marker)") from None
