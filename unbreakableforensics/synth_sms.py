"""Synthetic LiME image with SMS PDUs and GSM 7-bit packed keywords at known places.

It is the ground truth for ``scan --encodings gsm7,...`` and for ``sms``.
Like the main fixture it is a test object, not evidence, and it says nothing
about how often real phones keep SMS in RAM. Every identifier is fictional:
phone numbers come from Ofcom's drama range (07700 900000-900999) and the
sender names are invented.

Layout (range 0 at 0x40000000, range 1 at 0x48000000, 256 KiB each):

* range 0, pages 2-9: one packed keyword per bit offset 0-7, inside random
  bytes, so the first and last octets also hold unrelated bits;
* range 1, page 2: PDU 1 in binary with service-centre information, an
  international sender and GSM 7-bit text;
* page 4: PDU 2 in binary, alphanumeric sender, a concatenation header, so
  the text starts at bit offset 1;
* page 6: PDU 3 in binary with UCS-2 (UTF-16BE) text, including an emoji;
* page 8: PDU 1 again as hexadecimal 8-bit text, as Android 14 stores it in
  the telephony provider's ``raw`` table;
* page 10: PDU 2 again as hexadecimal UTF-16LE text, as a Java string;
* page 12: the text of PDU 1 as UTF-8, as a database row would hold it.

The rest of each range is the main fixture's mix of zero, random and text
pages. ``blank=True`` keeps the background and plants nothing.
"""

from __future__ import annotations

import datetime as dt
import json
import random
from pathlib import Path

from . import gsm7, tool_id
from .integrity import hash_file
from .lime import write_lime
from .sms_pdu import decode_deliver, encode_deliver
from .synth import ALPHABET, PAGE, SCHEMA, _background

SMS_RANGES = ((0x40000000, 0x40000), (0x48000000, 0x40000))
WHEN = dt.datetime(2026, 11, 4, 9, 30, 15, tzinfo=dt.timezone.utc)
SMSC = "+447700900000"
CONCAT_HEADER = bytes([0x00, 0x03, 0x2A, 0x02, 0x02])  # part 2 of 2, reference 42


def _token(rng: random.Random, size: int = 6) -> str:
    return "".join(ALPHABET[rng.randrange(len(ALPHABET))] for _ in range(size))


def embed_packed(buffer: bytearray, offset: int, septets: list[int], bit_offset: int) -> int:
    """Write septets into ``buffer`` from bit ``bit_offset`` of ``buffer[offset]``, keeping other bits.

    Returns the number of octets touched.
    """
    packed = gsm7.pack(septets, bit_offset)
    total_bits = bit_offset + 7 * len(septets)
    for index, octet in enumerate(packed):
        low = bit_offset if index == 0 else 0
        high = min(8, total_bits - 8 * index)
        mask = ((1 << high) - 1) & ~((1 << low) - 1) & 0xFF
        buffer[offset + index] = (buffer[offset + index] & ~mask & 0xFF) | (octet & mask)
    return len(packed)


def build_sms_fixture(path: str | Path, seed: int = 2026, blank: bool = False) -> dict:
    """Write the image and ``<image>.manifest.json``; return the manifest."""
    path = Path(path)
    background_rng = random.Random(seed)
    rng = random.Random(seed + 11)
    reserved = {2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
    buffers = [_background(background_rng, size, reserved)[0] for _start, size in SMS_RANGES]
    artefacts: list[dict] = []
    decoys: list[dict] = []
    messages: list[dict] = []

    def artefact(value: str, encoding: str, index: int, offset: int, length: int, bit_offset: int | None, note: str) -> None:
        artefacts.append(
            {
                "id": f"G{len(artefacts) + 1:02d}",
                "pattern": None,
                "category": "sms_text",
                "value": value,
                "decoded": None,
                "encoding": encoding,
                "address": SMS_RANGES[index][0] + offset,
                "length": length,
                "bit_offset": bit_offset,
                "range_index": index,
                "planted": True,
                "method": "synthetic",
                "note": note,
            }
        )

    if not blank:
        # Range 0: packed keywords, one per bit offset, surrounded by random bytes.
        for bit_offset in range(8):
            page = 2 + bit_offset
            buffers[0][page * PAGE : (page + 1) * PAGE] = rng.randbytes(PAGE)
            value = f"packed seed {bit_offset} ref LR-{_token(rng)}"
            offset = page * PAGE + 256 + rng.randrange(1024)
            touched = embed_packed(buffers[0], offset, gsm7.encode(value), bit_offset)
            artefact(value, "gsm7", 0, offset, touched, bit_offset, f"packed at bit offset {bit_offset} inside random bytes")

        # Range 1: whole PDUs and their other representations.
        body_1 = f"Meet at the Riverside cafe 14:30 ref LR-{_token(rng)}"
        body_2 = f"Part two: parcel locker code {rng.randrange(100000, 999999)} ref LR-{_token(rng)}"
        body_3 = f"Running late \N{GRINNING FACE} see you soon ref LR-{_token(rng)}"
        pdu_1 = encode_deliver("+447700900123", body_1, WHEN, smsc=SMSC)
        pdu_2 = encode_deliver("ParcelBox", body_2, WHEN + dt.timedelta(minutes=7), header=CONCAT_HEADER)
        pdu_3 = encode_deliver("07700900456", body_3, WHEN + dt.timedelta(minutes=12), alphabet="ucs2")

        def fresh(page: int, zero: bool = False) -> None:
            buffers[1][page * PAGE : (page + 1) * PAGE] = bytes(PAGE) if zero else rng.randbytes(PAGE)

        def message(form: str, address: int, pdu: bytes, tpdu: int) -> None:
            decoded = decode_deliver(pdu, tpdu, smsc=tpdu > 0)
            messages.append(
                {
                    "form": form,
                    "address": address,
                    "sender": decoded.sender,
                    "smsc": decoded.smsc,
                    "timestamp": decoded.timestamp,
                    "alphabet": decoded.alphabet,
                    "concat": list(decoded.concat) if decoded.concat else None,
                    "text": decoded.text,
                }
            )

        tpdu_1 = 1 + pdu_1[0]
        ud_1 = len(pdu_1) - (7 * len(gsm7.encode(body_1)) + 7) // 8  # user data is the tail
        ud_2 = len(pdu_2) - (8 * (1 + len(CONCAT_HEADER)) + 1 + 7 * len(gsm7.encode(body_2)) + 7) // 8

        fresh(2)
        at = 2 * PAGE + 512
        buffers[1][at - 4 : at] = bytes(4)  # zeros, so nothing before PDU 1 can pass for a longer service-centre field
        buffers[1][at : at + len(pdu_1)] = pdu_1
        message("binary", SMS_RANGES[1][0] + at, pdu_1, tpdu_1)
        artefact(body_1, "gsm7", 1, at + ud_1, (7 * len(gsm7.encode(body_1)) + 7) // 8, 0, "PDU 1 user data (binary)")

        fresh(4, zero=True)
        at = 4 * PAGE + 768
        buffers[1][at : at + len(pdu_2)] = pdu_2
        message("binary", SMS_RANGES[1][0] + at, pdu_2, 0)
        text_octets = (1 + 7 * len(gsm7.encode(body_2)) + 7) // 8
        artefact(body_2, "gsm7", 1, at + ud_2 + 1 + len(CONCAT_HEADER), text_octets, 1, "PDU 2 text after a concatenation header")

        fresh(6, zero=True)
        at = 6 * PAGE + 1024
        buffers[1][at : at + len(pdu_3)] = pdu_3
        message("binary", SMS_RANGES[1][0] + at, pdu_3, 0)

        fresh(8, zero=True)
        at = 8 * PAGE + 300
        hex_1 = pdu_1.hex().upper().encode("ascii")
        row = b"pdu\x00" + hex_1 + b"\x00"
        buffers[1][at - 4 : at - 4 + len(row)] = row
        message("hex-text", SMS_RANGES[1][0] + at, pdu_1, tpdu_1)
        artefact(body_1, "gsm7-hex", 1, at + 2 * ud_1, 2 * ((7 * len(gsm7.encode(body_1)) + 7) // 8), 0, "PDU 1 as hexadecimal text")

        fresh(10, zero=True)
        at = 10 * PAGE + 200
        hex_2 = pdu_2.hex().upper().encode("utf-16-le")
        buffers[1][at : at + len(hex_2)] = hex_2
        message("hex-text-utf16le", SMS_RANGES[1][0] + at, pdu_2, 0)
        artefact(body_2, "gsm7-hex-utf16le", 1, at + 4 * (ud_2 + 1 + len(CONCAT_HEADER)), 4 * text_octets, 1, "PDU 2 as UTF-16LE hexadecimal text")

        fresh(12, zero=True)
        at = 12 * PAGE + 64
        utf8 = body_1.encode("utf-8")
        buffers[1][at : at + len(utf8)] = utf8
        artefact(body_1, "ascii", 1, at, len(utf8), None, "PDU 1 text as UTF-8, as a database row")

        for _ in range(3):
            decoys.append({"id": f"GD{len(decoys) + 1:02d}", "pattern": None, "category": "sms_text", "value": f"decoy message ref LR-{_token(rng)}"})

    path.parent.mkdir(parents=True, exist_ok=True)
    write_lime(path, [(start, bytes(buffers[i])) for i, (start, _size) in enumerate(SMS_RANGES)])
    hashes = hash_file(path, ("sha256", "md5"))
    manifest = {
        "schema": SCHEMA,
        "kind": "synthetic",
        "trial": f"SMS-{seed}" + ("-blank" if blank else ""),
        "generator": tool_id(),
        "seed": seed,
        "image": path.name,
        "image_sha256": hashes["sha256"],
        "ranges": [{"start": start, "end": start + size - 1, "size": size} for start, size in SMS_RANGES],
        "artefacts": artefacts,
        "decoys": decoys,
        "sms": messages,
        "conditions": {"device": "synthetic", "blank": blank, "fixture": "sms"},
    }
    Path(f"{path}.manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    return manifest
