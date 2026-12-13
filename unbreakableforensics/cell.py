"""Find Android cell-tower identity records in a LiME memory image.

This module implements four layouts documented in AOSP ``android.telephony``:

1. ``cell-lte``: ``CellIdentityLte.toString()`` in AOSP
   ``frameworks/base/telephony/java/android/telephony/CellIdentityLte.java``:
   ``CellIdentityLte:{ mCi=<int> mPci=<int> mTac=<int> mEarfcn=<int> ... mMcc=<str> mMnc=<str> mAlphaLong=<str> ...}``.
2. ``cell-nr``: ``CellIdentityNr.toString()`` in AOSP
   ``frameworks/base/telephony/java/android/telephony/CellIdentityNr.java``:
   ``CellIdentityNr:{ mPci = <int> mTac = <int> mNrArfcn = <int> ... mMcc = <str> mMnc = <str> mNci = <long> mAlphaLong = <str> ... }``.
3. ``cell-gsm``: ``CellIdentityGsm.toString()`` in AOSP
   ``frameworks/base/telephony/java/android/telephony/CellIdentityGsm.java``:
   ``CellIdentityGsm:{ mLac=<int> mCid=<int> mArfcn=<int> mBsic=0x<hex> mMcc=<str> mMnc=<str> mAlphaLong=<str> ...}``.
4. ``cell-wcdma``: ``CellIdentityWcdma.toString()`` in AOSP
   ``frameworks/base/telephony/java/android/telephony/CellIdentityWcdma.java``:
   ``CellIdentityWcdma:{ mLac=<int> mCid=<int> mPsc=<int> mUarfcn=<int> mMcc=<str> mMnc=<str> mAlphaLong=<str> ...}``.

Each layout is searched in both 8-bit text and UTF-16LE (characters up to
U+00FF). Unavailable sentinel values (``2147483647``, ``9223372036854775807``,
``null``) are normalised to empty strings, and placeholder records that carry
neither a valid cell identifier nor a valid MCC/MNC pair are ignored. A record
whose MCC is not three digits or ``null``, or whose MNC is not two or three
digits or ``null``, is not reported as a cell identity: ``CellIdentity``'s constructor never keeps
such a value, so ``toString()`` cannot have written it. Such records go in a
separate list (``find_cells(..., failed=[])``) with the address, the raw text
and the reason.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
import re

from .lime import DEFAULT_CHUNK, DEFAULT_OVERLAP, MemoryImage

FORMS = ("text", "text-utf16le")
KINDS = (
    "cell-lte",
    "cell-nr",
    "cell-gsm",
    "cell-wcdma",
)
LABEL_FOR_KIND = {
    "cell-lte": "LTE (4G) cell identity",
    "cell-nr": "NR (5G) cell identity",
    "cell-gsm": "GSM (2G) cell identity",
    "cell-wcdma": "WCDMA (3G) cell identity",
}
CSV_FIELDS = [
    "address_hex",
    "file_offset",
    "range_index",
    "form",
    "kind",
    "value",
    "radio",
    "mcc",
    "mnc",
    "tac_lac",
    "cell_id",
    "pci_psc",
    "operator",
    "length",
    "matched",
]
LIMITATIONS = [
    "A cell-tower record places the phone within a cell's coverage area at some time, not at a point.",
    "A match in memory is not proof of when the phone was in that area; telephony dumps and caches can hold stale cells.",
    "Neighbouring-cell scan records use the same CellIdentity layout as serving cells and are not distinguished here.",
    "Only AOSP CellIdentityLte, CellIdentityNr, CellIdentityGsm and CellIdentityWcdma toString() layouts are recognised. Binary Parcels and vendor-specific radio logs are missed.",
    "UTF-16LE text is searched only for characters up to U+00FF.",
    "Candidates are not attributed to a process by this command. The run report adds the page owner from the RAM map where one exists, and that attribution has not been validated.",
    "The same cell usually appears many times across telephony buffers and service dumps. Counts are occurrences in the image, not separate visits.",
]

UNAVAILABLE = {"2147483647", "9223372036854775807", "null", ""}
MAX_TEXT = 1024

# Anchors and record regexes grounded in AOSP telephony CellIdentity*.toString().
RECORD_RE = re.compile(
    rb"(?P<tag>CellIdentity(?:Lte|Nr|Gsm|Wcdma)):\{(?P<body>[^\r\n\x00\}]{12,960})\}"
)
FIELD_PATTERNS = {
    "ci": re.compile(rb"\bmCi\s*=\s*(-?[0-9]{1,20})"),
    "nci": re.compile(rb"\bmNci\s*=\s*(-?[0-9]{1,20})"),
    "cid": re.compile(rb"\bmCid\s*=\s*(-?[0-9]{1,20})"),
    "tac": re.compile(rb"\bmTac\s*=\s*(-?[0-9]{1,12})"),
    "lac": re.compile(rb"\bmLac\s*=\s*(-?[0-9]{1,12})"),
    "pci": re.compile(rb"\bmPci\s*=\s*(-?[0-9]{1,12})"),
    "psc": re.compile(rb"\bmPsc\s*=\s*(-?[0-9]{1,12})"),
    "mcc": re.compile(rb"\bmMcc\s*=\s*([0-9]{3}|null)(?![0-9A-Za-z])"),
    "mnc": re.compile(rb"\bmMnc\s*=\s*([0-9]{2,3}|null)(?![0-9A-Za-z])"),
    "alpha_long": re.compile(rb"\bmAlphaLong\s*=\s*(.+?)(?=\s+mAlphaShort\s*=|$)"),
}
TAG_INFO = {
    b"CellIdentityLte": ("cell-lte", "LTE"),
    b"CellIdentityNr": ("cell-nr", "NR"),
    b"CellIdentityGsm": ("cell-gsm", "GSM"),
    b"CellIdentityWcdma": ("cell-wcdma", "WCDMA"),
}
UTF16_ANCHORS = tuple(tag.decode("ascii").encode("utf-16le") + ":{".encode("utf-16le") for tag in TAG_INFO)


@dataclass(frozen=True)
class CellCandidate:
    address: int
    file_offset: int
    range_index: int
    form: str
    kind: str
    value: str
    radio: str
    mcc: str
    mnc: str
    tac_lac: str
    cell_id: str
    pci_psc: str
    operator: str
    length: int
    matched: str

    def to_row(self) -> dict[str, object]:
        return {
            "address_hex": f"0x{self.address:016x}",
            "file_offset": self.file_offset,
            "range_index": self.range_index,
            "form": self.form,
            "kind": self.kind,
            "value": self.value,
            "radio": self.radio,
            "mcc": self.mcc,
            "mnc": self.mnc,
            "tac_lac": self.tac_lac,
            "cell_id": self.cell_id,
            "pci_psc": self.pci_psc,
            "operator": self.operator,
            "length": self.length,
            "matched": self.matched,
        }


def _clean(raw: bytes | None) -> str:
    if raw is None:
        return ""
    text = raw.decode("utf-8", errors="replace").strip()
    if text in UNAVAILABLE:
        return ""
    return text


def _field(body: bytes, name: str) -> str:
    match = FIELD_PATTERNS[name].search(body)
    return _clean(match.group(1)) if match else ""


def _escape(text: str) -> str:
    out: list[str] = []
    for ch in text:
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out)


def _format_value(radio: str, mcc: str, mnc: str, tac_lac: str, cell_id: str, operator: str) -> str:
    parts = [radio]
    if mcc or mnc:
        parts.append(f"MCC={mcc or '?'} MNC={mnc or '?'}")
    if tac_lac:
        area = "LAC" if radio in ("GSM", "WCDMA") else "TAC"
        parts.append(f"{area}={tac_lac}")
    if cell_id:
        cid_name = "NCI" if radio == "NR" else ("CI" if radio == "LTE" else "CID")
        parts.append(f"{cid_name}={cell_id}")
    if operator:
        parts.append(f"({operator})")
    return " ".join(parts)


def _parse_match(match: re.Match[bytes]) -> tuple[str, str, str, str, str, str, str, str] | None:
    tag = match.group("tag")
    body = match.group("body")
    kind, radio = TAG_INFO[tag]
    mcc = _field(body, "mcc")
    mnc = _field(body, "mnc")
    operator = _field(body, "alpha_long")
    if radio == "LTE":
        cell_id = _field(body, "ci")
        tac_lac = _field(body, "tac")
        pci_psc = _field(body, "pci")
    elif radio == "NR":
        cell_id = _field(body, "nci")
        tac_lac = _field(body, "tac")
        pci_psc = _field(body, "pci")
    else:
        cell_id = _field(body, "cid")
        tac_lac = _field(body, "lac")
        pci_psc = _field(body, "psc") if radio == "WCDMA" else ""
    # Reject empty placeholder objects that carry neither a cell ID nor an MCC/MNC pair.
    if not cell_id and not (mcc and mnc):
        return None
    # Reject negative numbers (other than unavailable sentinels already filtered).
    for numeric in (cell_id, tac_lac, pci_psc):
        if numeric.startswith("-"):
            return None
    value = _format_value(radio, mcc, mnc, tac_lac, cell_id, operator)
    return kind, radio, mcc, mnc, tac_lac, cell_id, pci_psc, value, operator


FAILED_FIELDS = ["address_hex", "file_offset", "range_index", "form", "kind", "reason", "length", "matched"]
_CODES = (("mcc", "country code", "3 digits", re.compile(rb"\bmMcc\s*=\s*([^\s}]*)")),
          ("mnc", "network code", "2 or 3 digits", re.compile(rb"\bmMnc\s*=\s*([^\s}]*)")))


def _failed_check(body: bytes) -> str:
    """Why a record is not one ``toString()`` wrote, or "".

    CellIdentity's constructor keeps a country code only when it is three digits and a network code only when it
    is two or three, and sets anything else to null, so the method writes those or "null". A record with another
    value there is not reported as a cell identity, and not with the code left empty as if it were unknown."""
    for name, label, wants, raw in _CODES:
        found = raw.search(body)
        if found is None or FIELD_PATTERNS[name].search(body) is not None:
            continue
        text = found.group(1)
        if text.isdigit():
            return f"{label} has {len(text)} digit{'' if len(text) == 1 else 's'}; Android writes {wants} or null"
        return f"{label} is not digits; Android writes {wants} or null"
    return ""


def _note_failed(failed: list | None, chunk, address: int, form: str, match: re.Match[bytes], reason: str, width: int) -> None:
    if failed is not None:
        failed.append({
            "address_hex": f"0x{address:016x}",
            "file_offset": chunk.mem_range.to_offset(address),
            "range_index": chunk.mem_range.index,
            "form": form,
            "kind": TAG_INFO[match.group("tag")][0],
            "reason": reason,
            "length": width * (match.end() - match.start()),
            "matched": _escape(match.group(0).decode("utf-8", errors="replace")),
        })


def _scan_text(chunk, data: bytes, failed: list | None = None) -> Iterator[CellCandidate]:
    for match in RECORD_RE.finditer(data):
        if not chunk.owns(match.start()):
            continue
        reason = _failed_check(match.group("body"))
        if reason:
            _note_failed(failed, chunk, chunk.address + match.start(), "text", match, reason, 1)
            continue
        parsed = _parse_match(match)
        if parsed is None:
            continue
        kind, radio, mcc, mnc, tac_lac, cell_id, pci_psc, value, operator = parsed
        address = chunk.address + match.start()
        yield CellCandidate(
            address=address,
            file_offset=chunk.mem_range.to_offset(address),
            range_index=chunk.mem_range.index,
            form="text",
            kind=kind,
            value=value,
            radio=radio,
            mcc=mcc,
            mnc=mnc,
            tac_lac=tac_lac,
            cell_id=cell_id,
            pci_psc=pci_psc,
            operator=operator,
            length=match.end() - match.start(),
            matched=_escape(match.group(0).decode("utf-8", errors="replace")),
        )


def _utf16_window(data: bytes, start: int, chars: int) -> bytes:
    out = bytearray()
    end = min(len(data) - 1, start + 2 * chars)
    for pos in range(start, end, 2):
        if data[pos + 1] != 0:
            break
        out.append(data[pos])
    return bytes(out)


def _scan_utf16(chunk, data: bytes, failed: list | None = None) -> Iterator[CellCandidate]:
    positions: set[int] = set()
    for anchor in UTF16_ANCHORS:
        for m in re.finditer(re.escape(anchor), data):
            positions.add(m.start())
    for start in sorted(positions):
        if not chunk.owns(start):
            continue
        window = _utf16_window(data, start, MAX_TEXT)
        match = RECORD_RE.match(window)
        if match is None:
            continue
        reason = _failed_check(match.group("body"))
        if reason:
            _note_failed(failed, chunk, chunk.address + start, "text-utf16le", match, reason, 2)
            continue
        parsed = _parse_match(match)
        if parsed is None:
            continue
        kind, radio, mcc, mnc, tac_lac, cell_id, pci_psc, value, operator = parsed
        address = chunk.address + start
        yield CellCandidate(
            address=address,
            file_offset=chunk.mem_range.to_offset(address),
            range_index=chunk.mem_range.index,
            form="text-utf16le",
            kind=kind,
            value=value,
            radio=radio,
            mcc=mcc,
            mnc=mnc,
            tac_lac=tac_lac,
            cell_id=cell_id,
            pci_psc=pci_psc,
            operator=operator,
            length=2 * (match.end() - match.start()),
            matched=_escape(match.group(0).decode("utf-8", errors="replace")),
        )


def find_cells(
    image: MemoryImage,
    *,
    forms: tuple[str, ...] = FORMS,
    chunk_size: int = DEFAULT_CHUNK,
    overlap: int = DEFAULT_OVERLAP,
    progress=None,
    failed: list | None = None,
) -> Iterator[CellCandidate]:
    """Yield cell-tower candidates across all ranges of a LiME image.

    A record that looks like one of the layouts but holds a country or network code Android cannot write is never
    yielded. When ``failed`` is a list, one row per such record (FAILED_FIELDS: its address, the raw text and the
    reason) is appended to it, in image order."""
    for form in forms:
        if form not in FORMS:
            raise ValueError(f"unknown cell form {form}; choose from {', '.join(FORMS)}")
    wanted = set(forms)
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    effective_overlap = max(overlap, 2 * MAX_TEXT)
    seen = 0
    for chunk in image.iter_chunks(chunk_size=chunk_size, overlap=effective_overlap):
        data = chunk.data
        found: list[CellCandidate] = []
        if "text" in wanted:
            found.extend(_scan_text(chunk, data, failed))
        if "text-utf16le" in wanted:
            found.extend(_scan_utf16(chunk, data, failed))
        found.sort(key=lambda c: (c.address, c.kind, c.form))
        yield from found
        seen += chunk.own_end - chunk.own_start
        if progress is not None:
            progress(seen, image.total_bytes)


def towers(candidates: list[CellCandidate]) -> list[dict[str, object]]:
    """Group cell-tower candidates by (radio, mcc, mnc, tac_lac, cell_id)."""
    groups: dict[tuple[str, str, str, str, str], dict[str, object]] = {}
    for c in candidates:
        key = (c.radio, c.mcc, c.mnc, c.tac_lac, c.cell_id)
        entry = groups.get(key)
        if entry is None:
            entry = {
                "radio": c.radio,
                "mcc": c.mcc,
                "mnc": c.mnc,
                "tac_lac": c.tac_lac,
                "cell_id": c.cell_id,
                "operator": c.operator,
                "count": 0,
                "kinds": set(),
                "forms": set(),
            }
            groups[key] = entry
        entry["count"] = int(entry["count"]) + 1
        entry["kinds"].add(c.kind)
        entry["forms"].add(c.form)
        if not entry["operator"] and c.operator:
            entry["operator"] = c.operator
    result = []
    for entry in groups.values():
        result.append({
            "radio": entry["radio"],
            "mcc": entry["mcc"],
            "mnc": entry["mnc"],
            "tac_lac": entry["tac_lac"],
            "cell_id": entry["cell_id"],
            "operator": entry["operator"],
            "count": entry["count"],
            "kinds": sorted(entry["kinds"]),
            "forms": sorted(entry["forms"]),
        })
    result.sort(key=lambda r: (-int(r["count"]), str(r["radio"]), str(r["mcc"]), str(r["mnc"]), str(r["cell_id"])))
    return result
