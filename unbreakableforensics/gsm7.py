"""GSM 7-bit default alphabet: encode, pack, unpack and search for packed text.

Why this module exists
----------------------
SMS text is usually carried as septets (7-bit units) packed into octets,
not as one character per byte. Adam Firman (MSAB, 2025) writes that when an
SMS is sent or received "it's initially handled in its original 7-bit PDU
encoded format" and that "that processing first happens in RAM", so message
content "can be temporarily held in memory"
(https://www.msab.com/blog/the-curious-case-of-the-encoded-sms-a-forensic-puzzle-in-7-bit-pdu/).
Dave Lauder's MSAB whitepaper (2021) also gives SMS as an example of data
found in PDU format in RAM but stored as a database row
(https://www.msab.com/wp-content/uploads/2025/10/DaveLauderMSABRAM-1.pdf).
Packed characters straddle byte boundaries, so neither an 8-bit nor a
UTF-16LE search can see them. These are vendor statements, not peer-reviewed
results; the device trials test them.

Packing rule
------------
Septet ``i`` of a stream occupies stream bits ``7*i`` to ``7*i + 6``, least
significant bit first, and stream bit ``b`` is bit ``b % 8`` of octet
``b // 8``. The alphabet and extension tables are those of 3GPP TS 23.038 as
reproduced at https://en.wikipedia.org/wiki/GSM_03.38 . The worked example in
Firman's article and the "Design@Home" example on
https://en.wikipedia.org/wiki/GSM_03.40 are used as independent test vectors.

Searching
---------
A literal can begin on any septet of a packed stream, so its first bit can
fall on any of the 8 bit positions of an octet (``bit_offset`` 0 to 7). For
each position, the octets that hold only the literal's bits (the "core") are
a fixed byte string that can be searched for directly. Each core match is
then checked bit for bit, including the shared octets at either end, before
it is reported. Literals shorter than ``MIN_SEPTETS`` are not searched,
because short cores would match by chance too often.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Sequence

ESC = 0x1B
BASIC = (
    "@\u00a3$\u00a5\u00e8\u00e9\u00f9\u00ec\u00f2\u00c7\n\u00d8\u00f8\r\u00c5\u00e5"
    "\u0394_\u03a6\u0393\u039b\u03a9\u03a0\u03a8\u03a3\u0398\u039e\x1b\u00c6\u00e6\u00df\u00c9"
    " \x21\"#\u00a4%&'()*+,-./"
    "0123456789:;<=>?"
    "\u00a1ABCDEFGHIJKLMNO"
    "PQRSTUVWXYZ\u00c4\u00d6\u00d1\u00dc\u00a7"
    "\u00bfabcdefghijklmno"
    "pqrstuvwxyz\u00e4\u00f6\u00f1\u00fc\u00e0"
)
if len(BASIC) != 128:  # pragma: no cover - guards against an editing mistake
    raise AssertionError("the GSM 7-bit basic table must have 128 entries")
EXTENSION = {0x0A: "\x0c", 0x14: "^", 0x28: "{", 0x29: "}", 0x2F: "\\", 0x3C: "[", 0x3D: "~", 0x3E: "]", 0x40: "|", 0x65: "\u20ac"}

_ENCODE: dict[str, tuple[int, ...]] = {char: (code,) for code, char in enumerate(BASIC) if code != ESC}
for _code, _char in EXTENSION.items():
    _ENCODE.setdefault(_char, (ESC, _code))

# A literal needs at least 8 septets so that every one of the 8 bit offsets
# leaves at least 6 octets that belong to the literal alone. A verified
# match then fixes at least 56 bits, so a chance match in random data is
# expected about once in 2**56 positions per offset. This is a design choice
# with that rationale, not a measured optimum.
MIN_SEPTETS = 8
_HEX_TEXT = re.compile(rb"[0-9A-Fa-f]*")


class Gsm7Error(ValueError):
    """Text the GSM 7-bit default alphabet cannot represent, or malformed packed data."""


def encode(text: str) -> list[int]:
    """Text to septets; extension characters such as the euro sign take two (ESC + code)."""
    septets: list[int] = []
    for index, char in enumerate(text):
        codes = _ENCODE.get(char)
        if codes is None:
            raise Gsm7Error(f"character {char!r} (U+{ord(char):04X}) at position {index} has no GSM 7-bit default alphabet code")
        septets.extend(codes)
    return septets


def can_encode(text: str) -> bool:
    return all(char in _ENCODE for char in text)


def decode(septets: Iterable[int]) -> str:
    """Septets to text.

    An escape followed by a code with no extension character is shown as the
    basic character for that code, and a lone trailing escape as a no-break
    space. Both are display choices made here, not recovered data.
    """
    out: list[str] = []
    escape = False
    for value in septets:
        if not 0 <= value <= 0x7F:
            raise Gsm7Error(f"septet value {value} is outside 0-127")
        if escape:
            out.append(EXTENSION.get(value, BASIC[value] if value != ESC else "\u00a0"))
            escape = False
        elif value == ESC:
            escape = True
        else:
            out.append(BASIC[value])
    if escape:
        out.append("\u00a0")
    return "".join(out)


def pack(septets: Sequence[int], bit_offset: int = 0) -> bytes:
    """Pack septets, starting ``bit_offset`` (0-7) bits into the first octet.

    Bits before ``bit_offset`` and after the last septet are zero, as the
    fill bits of a real PDU are.
    """
    if not 0 <= bit_offset <= 7:
        raise ValueError("bit_offset must be between 0 and 7")
    value = 0
    for index, septet in enumerate(septets):
        if not 0 <= septet <= 0x7F:
            raise Gsm7Error(f"septet value {septet} is outside 0-127")
        value |= septet << (bit_offset + 7 * index)
    total_bits = bit_offset + 7 * len(septets)
    return value.to_bytes((total_bits + 7) // 8, "little")


def unpack(data: bytes, count: int, bit_offset: int = 0) -> list[int]:
    """Read ``count`` septets starting ``bit_offset`` bits into ``data`` (any non-negative offset)."""
    if count < 0 or bit_offset < 0:
        raise ValueError("count and bit_offset cannot be negative")
    needed = (bit_offset + 7 * count + 7) // 8
    if needed > len(data):
        raise Gsm7Error(f"{count} septets from bit {bit_offset} need {needed} octets but only {len(data)} are available")
    value = int.from_bytes(data[:needed], "little") >> bit_offset
    return [(value >> (7 * index)) & 0x7F for index in range(count)]


def unpack_text(data: bytes, count: int, bit_offset: int = 0) -> str:
    return decode(unpack(data, count, bit_offset))


@dataclass(frozen=True)
class PackedVariant:
    """How one literal looks when packed with its first bit at ``bit_offset``."""

    text: str
    septets: tuple[int, ...]
    bit_offset: int  # position (0-7) of the literal's first bit in its first octet
    span: int  # octets that hold any of the literal's bits
    lead: int  # 1 if the first of those octets is shared with earlier data, else 0
    core: bytes  # octets that hold only the literal's bits

    def matches(self, data: bytes, start: int) -> bool:
        """True if the literal is packed at ``data[start:]`` at this bit offset, bit for bit."""
        if start < 0 or start + self.span > len(data):
            return False
        return tuple(unpack(data[start : start + self.span], len(self.septets), self.bit_offset)) == self.septets


def packed_variants(text: str) -> list[PackedVariant]:
    """All 8 bit-offset forms of ``text``, or an empty list if it cannot be searched.

    Returns ``[]`` when the text has a character outside the GSM 7-bit
    default alphabet or packs to fewer than ``MIN_SEPTETS`` septets.
    """
    if not can_encode(text):
        return []
    septets = tuple(encode(text))
    if len(septets) < MIN_SEPTETS:
        return []
    variants = []
    for bit_offset in range(8):
        packed = pack(septets, bit_offset)
        lead = 1 if bit_offset else 0
        tail = 1 if (bit_offset + 7 * len(septets)) % 8 else 0
        variants.append(PackedVariant(text, septets, bit_offset, len(packed), lead, packed[lead : len(packed) - tail]))
    return variants


def why_not_searchable(text: str) -> str | None:
    """A short reason when ``packed_variants`` would return nothing, else ``None``."""
    for index, char in enumerate(text):
        if char not in _ENCODE:
            return f"character {char!r} at position {index} is not in the GSM 7-bit default alphabet"
    if len(encode(text)) < MIN_SEPTETS:
        return f"shorter than {MIN_SEPTETS} septets"
    return None


def hex_text_octets(data: bytes, start: int, octets: int, width: int = 1) -> bytes | None:
    """Decode ``octets`` octets written as hexadecimal text at ``data[start:]``.

    ``width`` is 1 for 8-bit text and 2 for UTF-16LE text. Returns ``None``
    unless every character in the window is a hexadecimal digit.
    """
    if width not in (1, 2):
        raise ValueError("width must be 1 or 2")
    end = start + 2 * octets * width
    if start < 0 or end > len(data):
        return None
    if width == 2:
        if any(data[start + 1 : end : 2]):
            return None
        chars = data[start:end:2]
    else:
        chars = data[start:end]
    if not _HEX_TEXT.fullmatch(chars):
        return None
    return bytes.fromhex(chars.decode("ascii"))


def context(data: bytes, start: int, bit_offset: int, count: int, before: int = 24, after: int = 24) -> tuple[str, str, str] | None:
    """Unpack the septets around a packed hit of ``count`` septets at ``data[start:]``.

    Returns ``(before, hit, after)`` as printable text, with up to ``before``
    and ``after`` septets either side, or ``None`` if the hit itself does not
    fit in ``data``. The neighbouring text only means something if it belongs
    to the same packed stream; otherwise it decodes as noise.
    """
    first_bit = 8 * start + bit_offset
    if first_bit < 0 or first_bit + 7 * count > 8 * len(data):
        return None
    lead = min(before, first_bit // 7)
    origin = first_bit - 7 * lead
    available = (8 * len(data) - origin) // 7
    septets = unpack(data, min(available, lead + count + after), origin)
    return _shown(septets[:lead]), _shown(septets[lead : lead + count]), _shown(septets[lead + count :])


def _shown(septets: Sequence[int]) -> str:
    text = decode(septets)
    return "".join(char if char.isprintable() else "." for char in text)
