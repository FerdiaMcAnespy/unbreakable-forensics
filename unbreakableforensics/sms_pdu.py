"""SMS-DELIVER PDUs (3GPP TS 23.040): build, decode and find candidates in a memory image.

What it is for
--------------
A keyword search (``scan --encodings gsm7``) can only find text the examiner
already knows. This module looks for the structure of a received SMS
(SMS-DELIVER) instead, so a candidate comes with the sender, the service
centre time stamp and the decoded text. Field layouts follow 3GPP TS 23.040
as summarised at https://en.wikipedia.org/wiki/GSM_03.40 , whose address and
time-stamp examples are used as test vectors.

Three forms are searched:

* ``binary``: the PDU octets themselves, as a byte array in a process.
* ``hex-text``: the PDU written as hexadecimal 8-bit text. In Android 14,
  ``InboundSmsTracker.getContentValues`` stores the received PDU with
  ``HexDump.toHexString`` in the telephony provider's ``raw`` table, and
  ``InboundSmsHandler`` deletes the row after delivery
  (https://android.googlesource.com/platform/frameworks/opt/telephony/+/refs/heads/android14-release).
* ``hex-text-utf16le``: the same hexadecimal text as a UTF-16LE (Java) string.

What a candidate means
----------------------
A candidate is a byte sequence that satisfies every structural check below.
It is not proof that the phone received that message: it could be a copy in
a buffer, a test PDU, a fragment of a larger structure or coincidental bytes.
The checks are deliberately strict, which means a real but unusual PDU (for
example one with a reserved coding scheme or a spare bit set) is missed.
Only SMS-DELIVER (received) PDUs are recognised; SMS-SUBMIT (sent) PDUs have
no time stamp, so they cannot be checked as strictly and are not searched.
Two-digit years are read as 2000-2099.
"""

from __future__ import annotations

import datetime as dt
import re
from dataclasses import asdict, dataclass, replace
from typing import Callable, Iterator

from . import gsm7
from .lime import DEFAULT_CHUNK, DEFAULT_OVERLAP, MemoryImage

MAX_SEPTETS = 160
MAX_OCTETS = 140
MAX_QUARTERS = 56  # +/- 14 hours, the widest real time-zone offset
ACCEPTED_PIDS = frozenset([0x00, *range(0x40, 0x48)])  # default, and short message types 0 and 1-7 (replace)
FORMS = ("binary", "hex-text", "hex-text-utf16le")
CSV_FIELDS = [
    "address_hex",
    "address",
    "file_offset",
    "range_index",
    "form",
    "smsc",
    "smsc_basis",
    "sender",
    "sender_type",
    "timestamp",
    "alphabet",
    "concat_ref",
    "concat_total",
    "concat_part",
    "text",
    "pdu_hex",
]


LIMITATIONS = [
    "A candidate is a byte sequence that passes structural checks. It is not proof that this phone received the message.",
    "Only SMS-DELIVER (received) PDUs are recognised. Sent messages (SMS-SUBMIT) and 8-bit data messages are not searched for.",
    "The checks are strict, so genuine but unusual PDUs (reserved coding schemes, a spare bit set) are missed.",
    "The service-centre number is inferred, not read from a known structure: it is taken from the octets just before the message part (TPDU), or in hexadecimal text from the start of the run, and smsc_basis says inferred. When several lengths would fit (11 octets down to 2), the longest is used, and that can be wrong. A blank service centre does not prove there was none.",
    "In hexadecimal text, a run that starts with 00 followed by a valid TPDU is read as an empty service-centre field (length 0), as the Android 14 emulator's modem wrote it in pilot P1; smsc_basis then says inferred (empty field). In binary form the 00 is not read: the candidate starts at the TPDU, with no service centre recognised.",
    "Two-digit years are read as 2000-2099. The time stamp is the service centre's, with the UTC offset the PDU encodes.",
    "Hexadecimal-text PDUs are recognised at the start of a run of hexadecimal text, or starting up to 40 characters into it, at either character position. From 0.3.4 this covers a PDU written straight after other hexadecimal characters, such as the sender's number in decimal digits, as in pilot P1. A PDU that starts further into a run is missed, and only the first PDU found in a run is reported.",
    "Candidates are not attributed to a process or app, and the same PDU may appear several times in different buffers.",
]


class PduError(ValueError):
    """A value that cannot be put into, or read from, an SMS PDU."""


@dataclass(frozen=True)
class SmsDeliver:
    """One decoded SMS-DELIVER PDU. Offsets are into the octets that were decoded."""

    pdu_offset: int  # first octet of the SMSC information if present, else of the TPDU
    tpdu_offset: int  # the TP-MTI octet
    length: int  # octets from pdu_offset to the end of the user data
    smsc: str | None  # inferred from the octets before the TPDU; None when none was recognised, "" for an empty field
    sender: str
    sender_type: int  # type-of-address octet
    first_octet: int
    pid: int
    dcs: int
    alphabet: str  # "gsm7", "8bit" or "ucs2"
    timestamp: str  # ISO 8601 with the PDU's own UTC offset
    header: bytes  # user data header without its length octet; b"" if none
    concat: tuple[int, int, int] | None  # (reference, total parts, this part)
    text: str | None  # None for 8-bit data

    def as_dict(self) -> dict:
        data = asdict(self)
        data["header"] = self.header.hex()
        return data


# --- encoding (used to build fixtures and to check the decoder) ---------------


def _swap(value: int) -> int:
    if not 0 <= value <= 99:
        raise PduError(f"{value} does not fit in two semi-octets")
    return (value % 10) << 4 | value // 10


def encode_number(number: str) -> bytes:
    """Address field for a phone number: digit count, type of address, swapped semi-octets."""
    international = number.startswith("+")
    digits = number[1:] if international else number
    if not digits.isdigit() or not 1 <= len(digits) <= 20:
        raise PduError(f"not a phone number of 1-20 digits: {number!r}")
    padded = digits + ("F" if len(digits) % 2 else "")
    body = bytes(int(padded[i + 1] + padded[i], 16) for i in range(0, len(padded), 2))
    return bytes([len(digits), 0x91 if international else 0x81]) + body


def encode_alphanumeric(name: str) -> bytes:
    """Address field for an alphanumeric sender such as a company name (GSM 7-bit, up to 11 characters)."""
    septets = gsm7.encode(name)
    if not 1 <= len(septets) <= 11:
        raise PduError("an alphanumeric sender has 1-11 GSM 7-bit characters")
    return bytes([(7 * len(septets) + 3) // 4, 0xD0]) + gsm7.pack(septets)


def encode_smsc(number: str) -> bytes:
    """Service-centre information: octet count, type of address, swapped semi-octets."""
    field = encode_number(number)
    return bytes([len(field) - 1]) + field[1:]


def encode_timestamp(when: dt.datetime) -> bytes:
    """TP-SCTS: seven swapped-semi-octet fields, the last a signed count of quarter hours."""
    offset = when.utcoffset()
    if offset is None:
        raise PduError("the time stamp needs a time zone")
    minutes = int(offset.total_seconds()) // 60
    if minutes % 15 or abs(minutes) > 15 * MAX_QUARTERS:
        raise PduError("the UTC offset must be a whole number of quarter hours within +/-14 hours")
    fields = bytes(_swap(v) for v in (when.year % 100, when.month, when.day, when.hour, when.minute, when.second))
    zone = _swap(abs(minutes) // 15) | (0x08 if minutes < 0 else 0)
    return fields + bytes([zone])


def encode_deliver(
    sender: str,
    text: str,
    when: dt.datetime,
    smsc: str | None = None,
    alphabet: str = "gsm7",
    header: bytes = b"",
) -> bytes:
    """Build an SMS-DELIVER PDU. ``sender`` starting with a letter is sent as an alphanumeric address."""
    address = encode_alphanumeric(sender) if sender[:1].isalpha() else encode_number(sender)
    first = 0x04 | (0x40 if header else 0)  # SMS-DELIVER, no more messages waiting, UDHI if a header
    udh = bytes([len(header)]) + header if header else b""
    if alphabet == "gsm7":
        septets = gsm7.encode(text)
        header_bits = 8 * len(udh)
        fill = (7 - header_bits % 7) % 7
        count = (header_bits + fill) // 7 + len(septets)
        if count > MAX_SEPTETS:
            raise PduError("the text is too long for one SMS")
        packed = bytearray(gsm7.pack([0] * ((header_bits + fill) // 7) + septets))
        packed[: len(udh)] = udh
        dcs, udl, user_data = 0x00, count, bytes(packed)
    elif alphabet == "ucs2":
        body = text.encode("utf-16-be")
        if len(udh) + len(body) > MAX_OCTETS:
            raise PduError("the text is too long for one SMS")
        dcs, udl, user_data = 0x08, len(udh) + len(body), udh + body
    else:
        raise PduError("alphabet must be 'gsm7' or 'ucs2'")
    tpdu = bytes([first]) + address + bytes([0x00, dcs]) + encode_timestamp(when) + bytes([udl]) + user_data
    return (encode_smsc(smsc) if smsc else b"") + tpdu


# --- decoding --------------------------------------------------------------------


def _alphabet(dcs: int) -> str | None:
    """Alphabet for the coding groups accepted here; ``None`` for compressed or reserved schemes."""
    if dcs & 0xC0 == 0x00:  # general data coding
        if dcs & 0x20:
            return None  # compressed text
        return {0: "gsm7", 1: "8bit", 2: "ucs2"}.get((dcs >> 2) & 0x03)
    if dcs & 0xF8 == 0xF0:  # data coding / message class, reserved bit clear
        return "8bit" if dcs & 0x04 else "gsm7"
    return None


def decode_timestamp(octets: bytes) -> str | None:
    """TP-SCTS to ISO 8601, or ``None`` if any field is not a valid date, time or offset."""
    if len(octets) != 7:
        return None
    values = []
    for octet in octets[:6]:
        units, tens = octet >> 4, octet & 0x0F
        if units > 9 or tens > 9:
            return None
        values.append(10 * tens + units)
    zone = octets[6]
    units, tens = zone >> 4, zone & 0x07
    quarters = 10 * tens + units
    if units > 9 or quarters > MAX_QUARTERS:
        return None
    sign = -1 if zone & 0x08 else 1
    try:
        tz = dt.timezone(dt.timedelta(minutes=sign * 15 * quarters))
        when = dt.datetime(2000 + values[0], values[1], values[2], values[3], values[4], values[5], tzinfo=tz)
    except ValueError:
        return None
    return when.isoformat()


def _digits(body: bytes, count: int, allow_odd_filler: bool = True) -> str | None:
    digits = []
    for octet in body:
        digits += [octet & 0x0F, octet >> 4]
    if any(d > 9 for d in digits[:count]):
        return None
    if count % 2 and allow_odd_filler and digits[count] != 0x0F:
        return None
    return "".join(str(d) for d in digits[:count])


def _address(data: bytes, pos: int) -> tuple[str, int, int] | None:
    """TP-OA at ``data[pos]``: (text, type of address, position after the field)."""
    if pos + 2 > len(data):
        return None
    length, toa = data[pos], data[pos + 1]
    if not 1 <= length <= 20 or not toa & 0x80:
        return None
    end = pos + 2 + (length + 1) // 2
    if end > len(data):
        return None
    body = data[pos + 2 : end]
    if (toa >> 4) & 0x07 == 5:  # alphanumeric, GSM 7-bit packed
        text = gsm7.decode(gsm7.unpack(body, length * 4 // 7))
        if not text or not all(char.isprintable() for char in text):
            return None
        return text, toa, end
    number = _digits(body, length)
    if number is None:
        return None
    return ("+" if (toa >> 4) & 0x07 == 1 else "") + number, toa, end


def _smsc_before(data: bytes, tpdu: int) -> tuple[str, int] | None:
    """Service-centre information that ends exactly at ``tpdu``: (number, start).

    This is an inference from structure. The longest field that decodes wins,
    so chance octets before a genuine field can give a longer, wrong reading.
    """
    for count in range(11, 1, -1):  # octets after the length octet
        start = tpdu - 1 - count
        if start < 0 or data[start] != count:
            continue
        toa = data[start + 1]
        if not toa & 0x80:
            continue
        body = data[start + 2 : tpdu]
        digits = []
        for octet in body:
            digits += [octet & 0x0F, octet >> 4]
        if digits and digits[-1] == 0x0F:
            digits.pop()
        if digits and all(d <= 9 for d in digits):
            return ("+" if (toa >> 4) & 0x07 == 1 else "") + "".join(map(str, digits)), start
    return None


def _header(header: bytes) -> tuple[bool, tuple[int, int, int] | None]:
    """Walk the information elements; (well formed, concatenation details)."""
    pos, concat = 0, None
    while pos < len(header):
        if pos + 2 > len(header):
            return False, None
        iei, size = header[pos], header[pos + 1]
        value = header[pos + 2 : pos + 2 + size]
        if len(value) != size:
            return False, None
        if iei == 0x00 and size == 3:
            concat = (value[0], value[1], value[2])
        elif iei == 0x08 and size == 4:
            concat = (value[0] << 8 | value[1], value[2], value[3])
        pos += 2 + size
    if concat and not 1 <= concat[2] <= concat[1]:
        return False, None
    return True, concat


def decode_deliver(data: bytes, tpdu: int, smsc: bool | None = None) -> SmsDeliver | None:
    """Decode the SMS-DELIVER TPDU starting at ``data[tpdu]``, or return ``None``.

    ``smsc`` says whether service-centre information precedes the TPDU:
    ``True`` requires it, ``False`` ignores it and ``None`` uses it if the
    octets before ``tpdu`` form one.
    """
    if not 0 <= tpdu < len(data):
        return None
    first = data[tpdu]
    if first & 0x03 or first & 0x10:  # not SMS-DELIVER, or the spare bit is set
        return None
    found = _address(data, tpdu + 1)
    if found is None:
        return None
    sender, toa, pos = found
    if pos + 10 > len(data):
        return None
    pid, dcs = data[pos], data[pos + 1]
    alphabet = _alphabet(dcs)
    if pid not in ACCEPTED_PIDS or alphabet is None:
        return None
    timestamp = decode_timestamp(data[pos + 2 : pos + 9])
    if timestamp is None:
        return None
    udl = data[pos + 9]
    pos += 10
    if alphabet == "gsm7":
        if not 1 <= udl <= MAX_SEPTETS:
            return None
        size = (7 * udl + 7) // 8
    else:
        if not 1 <= udl <= MAX_OCTETS:
            return None
        size = udl
    user_data = data[pos : pos + size]
    if len(user_data) != size:
        return None
    header, concat, skip_bits, body_start = b"", None, 0, 0
    if first & 0x40:  # a user data header is present
        header_length = user_data[0]
        if header_length + 1 > size:
            return None
        header = user_data[1 : 1 + header_length]
        ok, concat = _header(header)
        if not ok:
            return None
        header_bits = 8 * (header_length + 1)
        skip_bits = header_bits + (7 - header_bits % 7) % 7
        body_start = header_length + 1
    if alphabet == "gsm7":
        count = udl - skip_bits // 7
        if count < 0:
            return None
        text: str | None = gsm7.decode(gsm7.unpack(user_data, count, skip_bits))
    elif alphabet == "ucs2":
        body = user_data[body_start:]
        try:
            text = body.decode("utf-16-be") if len(body) % 2 == 0 else None
        except UnicodeDecodeError:
            text = None
        if text is None:
            return None
    else:
        text = None
    service_centre, start = None, tpdu
    if smsc is not False:
        found_smsc = _smsc_before(data, tpdu)
        if found_smsc:
            service_centre, start = found_smsc
        elif smsc:
            return None
    return SmsDeliver(
        pdu_offset=start,
        tpdu_offset=tpdu,
        length=pos + size - start,
        smsc=service_centre,
        sender=sender,
        sender_type=toa,
        first_octet=first,
        pid=pid,
        dcs=dcs,
        alphabet=alphabet,
        timestamp=timestamp,
        header=header,
        concat=concat,
        text=text,
    )


# --- searching -------------------------------------------------------------------


def _class(values) -> bytes:
    return b"[" + b"".join(re.escape(bytes([v])) for v in sorted(set(values))) + b"]"


_FIRST = [v for v in range(256) if not v & 0x13]  # TP-MTI 00 (SMS-DELIVER) and the spare bit clear
_BCD = [v for v in range(256) if v >> 4 <= 9 and v & 0x0F <= 9]
_DCS = [v for v in range(256) if _alphabet(v) in ("gsm7", "ucs2")]
_ADDRESS = b"|".join(
    _class([2 * n - 1, 2 * n]) + rb"[\x80-\xff][\x00-\xff]{%d}" % n for n in range(1, 11)
)  # digit counts 2n-1 and 2n take n octets
# Zero-width, so overlapping starts are all tried. Only the cheap structural
# checks are in the regex; decode_deliver makes the full decision. 8-bit
# (binary data) messages are not searched for.
CANDIDATE = re.compile(
    rb"(?=" + _class(_FIRST) + rb"(?:" + _ADDRESS + rb")" + _class(ACCEPTED_PIDS) + _class(_DCS) + _class(_BCD) + rb"{6}[\x00-\x9f])"
)
MIN_HEX_CHARS = 28  # 14 octets, the shortest run searched
MAX_HEX_SHIFT = 40  # how far into a run (in characters) a PDU may start
HEX_RUN = re.compile(rb"[0-9A-Fa-f]{%d,}" % MIN_HEX_CHARS)
HEX_RUN_UTF16 = re.compile(rb"(?:[0-9A-Fa-f]\x00){%d,}" % MIN_HEX_CHARS)


@dataclass(frozen=True)
class Candidate:
    """A structurally valid SMS-DELIVER PDU found in an image."""

    address: int  # where the PDU (or its hexadecimal text) starts in the image
    file_offset: int
    range_index: int
    form: str
    pdu: SmsDeliver
    pdu_hex: str

    def row(self) -> dict:
        concat = self.pdu.concat or (None, None, None)
        return {
            "address_hex": f"{self.address:#x}",
            "address": self.address,
            "file_offset": self.file_offset,
            "range_index": self.range_index,
            "form": self.form,
            "smsc": self.pdu.smsc or "",
            "smsc_basis": _smsc_basis(self.pdu.smsc),
            "sender": self.pdu.sender,
            "sender_type": f"{self.pdu.sender_type:#04x}",
            "timestamp": self.pdu.timestamp,
            "alphabet": self.pdu.alphabet,
            "concat_ref": "" if concat[0] is None else concat[0],
            "concat_total": "" if concat[1] is None else concat[1],
            "concat_part": "" if concat[2] is None else concat[2],
            "text": self.pdu.text or "",
            "pdu_hex": self.pdu_hex,
        }


def _smsc_basis(smsc: str | None) -> str:
    if smsc is None:
        return ""  # no service-centre information recognised
    return "inferred" if smsc else "inferred (empty field)"


def _at_hex(octets: bytes, chunk, start: int, width: int, form: str) -> tuple[bool, Candidate | None]:
    """Try a PDU at the start of ``octets`` (hexadecimal text at ``chunk.data[start]``).

    Android stores the whole PDU, service-centre information first, so a PDU
    is expected straight away, after the service-centre information that the
    first octet describes, or straight after a first octet of 00. A
    service-centre length of 0 is an empty field, and the TPDU then starts
    straight after it (3GPP TS 27.005); the Android 14 emulator's modem passed
    the pilot P1 messages on in that form.

    Returns (found, candidate). ``found`` is True when a valid PDU starts here,
    and ``candidate`` is None when another chunk owns it.
    """
    starts = [0]
    if octets and 2 <= octets[0] <= 11:
        starts.insert(0, 1 + octets[0])
    elif octets and octets[0] == 0:
        starts.insert(0, 1)
    for tpdu in starts:
        if tpdu == 1:  # after an empty service-centre field
            pdu = decode_deliver(octets, 1, smsc=False)
            if pdu:
                pdu = replace(pdu, pdu_offset=0, length=pdu.length + 1, smsc="")
        else:
            pdu = decode_deliver(octets, tpdu, smsc=tpdu > 0)
        if pdu and pdu.pdu_offset == 0:
            if chunk.owns(start):
                address = chunk.address + start
                return True, Candidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, form, pdu, octets[: pdu.length].hex())
            return True, None
    return False, None


def _in_hex(text: str, chunk, start: int, width: int, form: str) -> Iterator[Candidate]:
    """The first candidate in one run of hexadecimal text that begins at ``chunk.data[start]``.

    The run start is tried first, as before 0.3.4. Then each later character
    position up to ``MAX_HEX_SHIFT`` is tried, odd ones included, because in
    pilot P1 the PDU text came straight after the sender's number in decimal
    digits (11 characters), with no separator, in what looks like a database
    record. Only the first PDU found is reported, so the TPDU inside a PDU
    that was already found is not reported again.
    """
    for shift in range(0, min(MAX_HEX_SHIFT, len(text) - MIN_HEX_CHARS) + 1):
        piece = text[shift:]
        piece = piece[: len(piece) // 2 * 2]
        found, candidate = _at_hex(bytes.fromhex(piece), chunk, start + width * shift, width, form)
        if found:
            if candidate:
                yield candidate
            return


def find_deliver(
    image: MemoryImage,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = DEFAULT_CHUNK,
    overlap: int = DEFAULT_OVERLAP,
    progress: Callable[[int, int], None] | None = None,
) -> Iterator[Candidate]:
    """Yield each structurally valid SMS-DELIVER candidate once, in image order per form."""
    unknown = [f for f in forms if f not in FORMS]
    if unknown:
        raise ValueError(f"unknown form(s) {unknown}; choose from {FORMS}")
    total, done = image.total_bytes, 0
    for chunk in image.iter_chunks(chunk_size, overlap):
        data = chunk.data
        if "binary" in forms:
            for match in CANDIDATE.finditer(data):
                tpdu = match.start()
                pdu = decode_deliver(data, tpdu)
                if pdu is None:
                    continue
                # Ownership follows the TPDU, which is what the regex found.
                if chunk.owns(tpdu):
                    address = chunk.address + pdu.pdu_offset
                    raw = data[pdu.pdu_offset : pdu.pdu_offset + pdu.length]
                    yield Candidate(address, chunk.mem_range.to_offset(address), chunk.mem_range.index, "binary", pdu, raw.hex())
        if "hex-text" in forms:
            for run in HEX_RUN.finditer(data):
                yield from _in_hex(run.group(0).decode("ascii"), chunk, run.start(), 1, "hex-text")
        if "hex-text-utf16le" in forms:
            for run in HEX_RUN_UTF16.finditer(data):
                yield from _in_hex(run.group(0)[0::2].decode("ascii"), chunk, run.start(), 2, "hex-text-utf16le")
        done += chunk.own_end - chunk.own_start
        if progress:
            progress(done, total)
