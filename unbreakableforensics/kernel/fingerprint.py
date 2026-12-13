"""A per-build kernel fingerprint: per-function hashes of the clean kernel, to check kernel text without it.

Section 8. ``make`` reads a clean
kernel that ``cleanref.load`` accepted (a vmlinux, or an Image with
symbols that do not come from a capture) and writes, for each function in
the ranges the full comparison covers (``_stext`` .. ``_etext`` and the code
kept in ``.rodata.text``, as ``textcmp`` chooses them), its name, its offset
from ``_text``, its size and the SHA-256 of its clean bytes with the masked
words set to zero bytes. A word is masked when one of the boot-time
mechanisms that ``textcmp`` models may rewrite it, by that mechanism's own
table in the clean kernel:

- relocation: every place in the clean file's RELA (RELATIVE entries) and
  RELR tables, found with ``textcmp._relocate``;
- alternatives: the words of every entry's patch site in
  ``__alt_instructions``, found with ``alternatives.predict`` given no
  capture records (it then leaves every site undecided, and those are the
  sites);
- jump labels: the code word of every entry in ``__jump_table``, found the
  same way with ``jumplabels.predict``;
- KVM hypervisor relocations: both words of every place in
  ``__hyp_reloc_begin .. __hyp_reloc_end``, found the same way with
  ``hyprelocs.predict``;
- dynamic SCS: every PACIASP or AUTIASP word at a site that the kernel's own
  parser reaches in ``.eh_frame``, found with ``dynscs.replay``; when the
  reference names no ``__eh_frame_start`` (Linux v6.12 renames it
  ``__pi___eh_frame_start``), the bounds come from
  ``cleanref.eh_frame_without_symbols`` (the section header ``.eh_frame``,
  checked against the ``__pi_`` symbols);
- ftrace: both words of every entry in ``__mcount_loc`` (``ftracesites.clean_sites``),
  and the words at ``ftrace_call`` and ``ftrace_graph_call``.

Only words inside the compared ranges are masks, and only they are counted
in each mechanism's ``words`` and in ``masked_words``. Where ``.rodata.text``
follows ``.rodata`` (Linux v6.1), the read-only data between ``_etext`` and
it holds almost every RELR place and is in no compared function.

kprobes are not masked: an armed kprobe can be written at almost any
instruction, and no table in the clean kernel lists where. A function that
holds one reads as "differs". A mechanism whose table cannot be located in
the reference is "not masked" with the reason, and the output says so.

``check`` takes the fingerprint and a capture. It refuses the fingerprint
unless the capture's banner equals the stored one, the capture's notes at
``__start_notes`` equal the stored notes (the build ID), the size
``_end - _text`` is not different, and every function name listed once on
both sides agrees on one slide (a non-negative multiple of 4 KiB). The
banner, build ID and size checks are ``cleanref``'s own, run on the stored
values. The full ``verify_build`` needs the reference's full symbol list for
its floor, which the fingerprint does not keep, so here the build ID must be
compared and pass.

Each function then gets one result: "matches" (every word compared and
equal), "matches; masked positions not compared" (the unmasked bytes equal;
the masked words are listed as not compared), "differs", or "not compared"
with the reason. A match says that the function's unmasked bytes in the
capture equal those of the build the fingerprint was made from. A
difference is not explained here: only the full comparison
(``ram-map --clean-kernel``) can say what changed. Reads go through the
page tables first and the kernel image copy as a fallback; the full
comparison's check that the page tables map kernel text to the image's own
pages is not made here.
"""

from __future__ import annotations

import bisect
import hashlib
import json
import re
import struct
from pathlib import Path

from .. import build_commit, tool_id
from . import alternatives, cleanref, dynscs, ftracesites, hyprelocs, jumplabels, textcmp
from .textmech import WORD, CaptureRecords, read_capture
from .. import jsonfile

FORMAT = "unbreakableforensics-kernel-fingerprint/1"
CHECK_FORMAT = "unbreakableforensics-kernel-fingerprint-check/1"
FILE_NAME = "kernel-fingerprint.json"
CHECK_NAME = "kernel-fingerprint-check.json"
MAX_FILE = 256 * 1024 * 1024     # a fingerprint of a real kernel is some MB; anything far larger is refused

RELOCATION = textcmp.RELOCATION
ALTERNATIVES = textcmp.ALTERNATIVES
JUMP_LABELS = textcmp.JUMP_LABELS
HYP = textcmp.HYP
SCS = textcmp.SCS
FTRACE = textcmp.FTRACE
KPROBES = textcmp.KPROBES
MECHANISMS = (RELOCATION, ALTERNATIVES, JUMP_LABELS, HYP, SCS, FTRACE, KPROBES)
MASKED = "masked"
NOT_BUILT = "not built in the reference"
NOT_MASKED = "not masked"

MATCH = "matches"
MATCH_MASKED = "matches; masked positions not compared"
DIFFERS = "differs"
NOT_COMPARED = "not compared"
RESULTS = (DIFFERS, NOT_COMPARED, MATCH_MASKED, MATCH)

KPROBES_NOTE = ("an armed kprobe can be written at almost any instruction and no table in the clean kernel "
                "lists where, so kprobe sites are not masked; a function holding one reads as differs")
HASH_TEXT = "SHA-256 of the function's clean bytes with every masked word set to zero bytes"
MEANING = ("A match means that the function's unmasked bytes in the capture equal those of the build this "
           "fingerprint was made from. Masked words are not compared, so a change at a masked word is not seen "
           "here. A difference is not explained: only the full comparison with the reference "
           "(ram-map --clean-kernel) can say what changed. The fingerprint is not evidence of what changed.")
HEX = re.compile(r"^[0-9a-f]*$")
SHA = re.compile(r"^[0-9a-f]{64}$")


class FingerprintError(ValueError):
    """The fingerprint cannot be made from this reference, or the file cannot be used."""


# ---- making ----

class _NoCapture:
    """A reader with nothing in it: the mechanisms then leave every site they locate undecided."""

    def read(self, va, length, image=False):
        return None


def _ranges(clean):
    """The compared ranges as textcmp chooses them: (region, link start, link end, part)."""
    stext, etext = clean.symbols["_stext"], clean.symbols["_etext"]
    if etext <= stext:
        raise FingerprintError("_etext is not after _stext in the reference")
    etext = stext + (etext - stext) // WORD * WORD
    return [(textcmp.REGION, stext, etext, "_stext .. _etext")] + textcmp._code_ranges(clean, etext)


def _row(state: str, detail: str, words: int = 0) -> dict:
    return {"state": state, "detail": detail, "words": words}


def _scs_sites(clean, start: int, end: int, clean_bytes: bytes):
    """(set of word offsets, mechanism row) for the dynamic SCS rewrite, from the clean .eh_frame only."""
    bounds = clean.span("__eh_frame_start", "__eh_frame_end")
    located = ""
    if bounds is None:
        if not any(n in clean.symbols for n in ("dynamic_scs_enabled", "scs_patch_vmlinux")):
            return set(), _row(NOT_BUILT, "no __eh_frame_start, dynamic_scs_enabled or scs_patch_vmlinux in the "
                                          "reference")
        # Linux v6.12 names the bounds __pi___eh_frame_start; the section header .eh_frame gives them too
        bounds, located = cleanref.eh_frame_without_symbols(clean)
        if bounds is None:
            return set(), _row(NOT_MASKED, "the reference names dynamic_scs_enabled or scs_patch_vmlinux but the "
                                           f"sites cannot be found: {located}")
    size = bounds[1] - bounds[0]
    tail = max(0, min(dynscs.TAIL, clean.end_va - bounds[1]))
    try:
        data = clean.read(bounds[0], size + tail)
    except ValueError as error:
        return set(), _row(NOT_MASKED, f"the .eh_frame bytes could not be read: {error}" if located else
                           f"__eh_frame_start .. __eh_frame_end could not be read: {error}")
    result = dynscs.replay(data, bounds[0], size)
    if result["overrun"]:
        return set(), _row(NOT_MASKED, "the replay of scs_patch read past the bytes the reference gives "
                                       f"({result['overrun']})")
    sites = set()
    for va in result["sites"]:
        if start <= va and va + WORD <= end and (va - start) % WORD == 0:
            word = struct.unpack_from("<I", clean_bytes, va - start)[0]
            if word in (dynscs.PACIASP, dynscs.AUTIASP):
                sites.add(va - start)
    detail = (f"PACIASP and AUTIASP words at the sites scs_patch reaches in the clean .eh_frame "
              f"({result['frames']:,} frames, {len(result['sites']):,} sites)")
    if result["stop"] is not None:
        detail += f"; the kernel's own parser stops at frame {result['stop']['frame']}, so later frames are not sites"
    if located:
        detail += f"; .eh_frame {bounds[0]:#x} .. {bounds[1]:#x} found from {located}"
    return sites, _row(MASKED, detail, len(sites))


def _ftrace_sites(clean, start: int, end: int):
    built = "__start_mcount_loc" in clean.symbols or "ftrace_caller" in clean.symbols
    if not built:
        return set(), _row(NOT_BUILT, "no __start_mcount_loc or ftrace_caller in the reference")
    values, reason = ftracesites.clean_sites(clean)
    if values is None:
        return set(), _row(NOT_MASKED, reason)
    sites = set()
    for value in values:
        if start <= value and value + 2 * WORD <= end and (value - start) % WORD == 0:
            sites.update((value - start, value - start + WORD))
    for name in ("ftrace_call", "ftrace_graph_call"):
        link = clean.symbols.get(name)
        if link is not None and start <= link and link + WORD <= end and (link - start) % WORD == 0:
            sites.add(link - start)
    return sites, _row(MASKED, f"both words of each of the {len(values):,} entries of the clean __mcount_loc, and "
                               "the words at ftrace_call and ftrace_graph_call", len(sites))


def _from_prediction(predict, span, label: str):
    """Sites a mechanism left undecided (it had no capture records) or located, as a mask."""
    try:
        prediction = predict()
    except ValueError as error:
        return set(), _row(NOT_MASKED, f"{label}: the table could not be read from the reference: {error}")
    if span is None:
        return set(), _row(NOT_MASKED, prediction.state.get("state", "") or f"{label} not located")
    sites = set(prediction.unresolved) | set(prediction.sites)
    if span[1] > span[0] and not prediction.state.get("entries"):
        return set(), _row(NOT_MASKED, f"{label}: {prediction.state.get('state', '')}")
    entries = prediction.state.get("entries", 0)
    return sites, _row(MASKED, f"{label} ({entries:,} entries in the clean table)", len(sites))


def masks(clean, start: int, end: int, clean_bytes: bytes):
    """{mechanism: set of word offsets from ``start``} and {mechanism: row} for the reference's own tables."""
    records = CaptureRecords(_NoCapture(), {}, {}, 0)
    found, rows = {}, {}
    model = bytearray(clean_bytes)
    relocation, explain, have = textcmp._relocate(clean, model, start, end, 0)
    if have:
        found[RELOCATION] = set(explain)
        rows[RELOCATION] = _row(MASKED, relocation["basis"].replace(", with the slide 0x0", ""), len(explain))
    else:
        found[RELOCATION] = set()
        rows[RELOCATION] = _row(NOT_MASKED, relocation["state"])
    found[ALTERNATIVES], rows[ALTERNATIVES] = _from_prediction(
        lambda: alternatives.predict(clean, bytearray(clean_bytes), start, end, records),
        clean.span("__alt_instructions", "__alt_instructions_end"),
        "the patch site of every entry in __alt_instructions")
    found[JUMP_LABELS], rows[JUMP_LABELS] = _from_prediction(
        lambda: jumplabels.predict(clean, start, end, 0, records),
        clean.span("__start___jump_table", "__stop___jump_table"),
        "the code word of every entry in __jump_table")
    hyp_span = clean.span("__hyp_reloc_begin", "__hyp_reloc_end")
    if hyp_span is None and not any(n in clean.symbols for n in ("__hyp_reloc_begin", "__hyp_reloc_end")):
        found[HYP], rows[HYP] = set(), _row(NOT_BUILT, "no __hyp_reloc_begin in the reference")
    else:
        found[HYP], rows[HYP] = _from_prediction(
            lambda: hyprelocs.predict(clean, bytearray(clean_bytes), start, end, records, True), hyp_span,
            "both words of every place in __hyp_reloc_begin .. __hyp_reloc_end")
    found[SCS], rows[SCS] = _scs_sites(clean, start, end, clean_bytes)
    found[FTRACE], rows[FTRACE] = _ftrace_sites(clean, start, end)
    built = any(n in clean.symbols or n in (clean.duplicates or ()) for n in textcmp.KPROBES_TEXT_SYMBOLS)
    found[KPROBES] = set()
    rows[KPROBES] = _row(NOT_MASKED if built else NOT_BUILT,
                         KPROBES_NOTE if built else "no register_kprobe or kprobe_breakpoint_handler in the "
                                                    "reference; " + KPROBES_NOTE)
    return found, rows


def _masked_bytes(data: bytes, function_start: int, positions) -> bytes:
    """``data`` (the bytes from offset ``function_start``) with every masked word set to zero bytes."""
    out = bytearray(data)
    for position in positions:
        low = max(0, position - function_start)
        high = min(len(out), position + WORD - function_start)
        if high > low:
            out[low:high] = bytes(high - low)
    return bytes(out)


def _digest(body: dict) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()


def make(clean) -> dict:
    """The fingerprint document for a loaded reference. Raises FingerprintError when it cannot be made honestly."""
    if clean.level not in (2, 3) or clean.offsets_only or clean.text_va is None:
        raise FingerprintError(
            "the reference has no symbols of its own with link addresses (" + clean.level_text + "); a fingerprint "
            "needs a vmlinux, or an Image with its System.map or its own kallsyms tables at link addresses")
    for name in ("_stext", "_etext"):
        if name not in clean.symbols:
            raise FingerprintError(f"{name} is not among the reference's unique symbols")
    if clean.banner is None:
        raise FingerprintError("the reference has no linux_banner, so a capture could not be matched to it")
    notes, _located = cleanref._notes_range(clean)
    notes_bytes = cleanref._read_range(clean, notes)
    if clean.build_id is None or notes is None or notes_bytes is None:
        raise FingerprintError("the reference's build ID note (at __start_notes, or in the vmlinux's .notes "
                               "section) cannot be read, so a capture could not be matched to it")
    ranges = _ranges(clean)
    start = clean.text_va
    end = max(r[2] for r in ranges)
    clean_bytes = clean.read(start, end - start)
    found, mechanism_rows = masks(clean, start, end, clean_bytes)
    # start .. end also holds the read-only data between _etext and .rodata.text (Linux v6.1 puts the trampoline
    # after .rodata); a word there is in no compared function, so only words in a compared range are kept and counted
    compared = [(r[1] - start, r[2] - start) for r in ranges]
    for name in MECHANISMS:
        found[name] = {o for o in found[name] if any(low <= o < high for low, high in compared)}
        if mechanism_rows[name]["state"] == MASKED:
            mechanism_rows[name]["words"] = len(found[name])
    by_word: dict[int, list] = {}
    for name in MECHANISMS:
        for offset in found[name]:
            by_word.setdefault(offset, []).append(name)
    masked_sorted = sorted(by_word)
    functions = []
    for low, high, name in clean.functions:
        for _region, r0, r1, _part in ranges:
            if r0 <= low < r1:
                high = min(high, r1)
                break
        else:
            continue
        if high <= low:
            continue
        f0, f1 = low - start, high - start
        first = bisect.bisect_left(masked_sorted, f0 - WORD + 1)
        last = bisect.bisect_left(masked_sorted, f1)
        positions = masked_sorted[first:last]
        masked: dict[str, list] = {}
        for position in positions:
            for mechanism in by_word[position]:
                masked.setdefault(mechanism, []).append(position - f0)
        data = _masked_bytes(clean_bytes[f0:f1], f0, positions)
        functions.append({"name": name, "offset": f0, "size": f1 - f0,
                          "sha256": hashlib.sha256(data).hexdigest(), "masked": masked})
    functions.sort(key=lambda row: (row["offset"], row["name"]))
    described = clean.describe()
    body = {
        "format": FORMAT,
        "tool": tool_id(),
        "commit": build_commit(),
        "build": {
            "banner": clean.banner.decode("ascii", "replace"),
            "banner_hex": clean.banner.hex(),
            "build_id": clean.build_id.hex(),
            "text_link_address": hex(clean.text_va),
            "end_link_address": hex(clean.end_va),
            "notes_link_address": hex(notes[0]),
            "notes_hex": notes_bytes.hex(),
        },
        "reference": {"kind": clean.kind, "level": clean.level, "level_text": clean.level_text,
                      "symbol_source": clean.symbol_source, "files": described["files"],
                      "build_id_source": clean.build_id_source},
        "ranges": [{"region": r[0], "part": r[3], "start_offset": r[1] - start, "end_offset": r[2] - start}
                   for r in ranges],
        "hash": HASH_TEXT,
        "mechanisms": mechanism_rows,
        "meaning": MEANING,
        "counts": {"functions": len(functions),
                   "functions_with_masked_words": sum(1 for f in functions if f["masked"]),
                   "masked_words": len(masked_sorted)},
        "functions": functions,
    }
    return dict(body, body_sha256=_digest(body))


# ---- reading a fingerprint file ----

def _need(condition: bool, message: str) -> None:
    if not condition:
        raise FingerprintError(message)


def _is_int(value) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _hex_address(value, name: str) -> int:
    _need(isinstance(value, str) and value.startswith("0x") and HEX.match(value[2:]) is not None
          and len(value) > 2, f"{name} is not a hexadecimal address")
    return int(value, 16)


def load(path) -> dict:
    """Read and validate a fingerprint file. Raises FingerprintError for a wrong format, damage or any doubt."""
    path = Path(path)
    if not path.is_file():
        raise FingerprintError(f"{path} is not a file")
    if path.stat().st_size > MAX_FILE:
        raise FingerprintError(f"{path.name} is larger than {MAX_FILE:,} bytes, too large for a fingerprint")
    try:
        document = jsonfile.loads(path.read_bytes().decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as error:
        raise FingerprintError(f"{path.name} is not a readable fingerprint file: {error}") from None
    _need(isinstance(document, dict), f"{path.name} is not a fingerprint file (not a JSON object)")
    found = document.get("format")
    _need(found == FORMAT, f"{path.name} is not a fingerprint in the format {FORMAT} (format {found!r})")
    stored = document.get("body_sha256")
    body = {k: v for k, v in document.items() if k != "body_sha256"}
    _need(isinstance(stored, str) and stored == _digest(body),
          f"{path.name} has been changed or damaged: its contents do not match its body_sha256")
    build = document.get("build")
    _need(isinstance(build, dict), "build is missing")
    for name in ("banner_hex", "build_id", "notes_hex"):
        value = build.get(name)
        _need(isinstance(value, str) and value and len(value) % 2 == 0 and HEX.match(value) is not None,
              f"build.{name} is not hexadecimal")
    text = _hex_address(build.get("text_link_address"), "build.text_link_address")
    end = _hex_address(build.get("end_link_address"), "build.end_link_address")
    notes = _hex_address(build.get("notes_link_address"), "build.notes_link_address")
    _need(end > text, "build.end_link_address is not after build.text_link_address")
    _need(text <= notes and notes + len(build["notes_hex"]) // 2 <= end, "the notes are outside _text .. _end")
    mechanisms = document.get("mechanisms")
    _need(isinstance(mechanisms, dict) and set(mechanisms) == set(MECHANISMS), "mechanisms is not the expected set")
    for name, row in mechanisms.items():
        _need(isinstance(row, dict) and row.get("state") in (MASKED, NOT_BUILT, NOT_MASKED),
              f"mechanism {name} has no valid state")
    functions = document.get("functions")
    _need(isinstance(functions, list), "functions is not a list")
    size = end - text
    for index, row in enumerate(functions):
        where = f"function {index}"
        _need(isinstance(row, dict), f"{where} is not an object")
        _need(isinstance(row.get("name"), str), f"{where} has no name")
        offset, length = row.get("offset"), row.get("size")
        _need(_is_int(offset) and _is_int(length) and offset >= 0 and length > 0 and offset + length <= size,
              f"{where} has an offset or size outside _text .. _end")
        _need(isinstance(row.get("sha256"), str) and SHA.match(row["sha256"]) is not None,
              f"{where} has no SHA-256")
        masked = row.get("masked")
        _need(isinstance(masked, dict), f"{where} has no masked positions object")
        for mechanism, positions in masked.items():
            _need(mechanism in MECHANISMS and isinstance(positions, list), f"{where} names an unknown mechanism")
            for position in positions:
                _need(_is_int(position) and -WORD < position < length, f"{where} has a masked position outside it")
    return document


# ---- checking a capture ----

class _Stored:
    """The stored build identity, shaped as ``cleanref``'s banner, build ID and size checks read a reference."""

    def __init__(self, document: dict):
        build = document["build"]
        self.kind = "fingerprint"
        self.banner = bytes.fromhex(build["banner_hex"])
        self.build_id = bytes.fromhex(build["build_id"])
        self.text_va = int(build["text_link_address"], 16)
        self.end_va = int(build["end_link_address"], 16)
        self._notes_at = int(build["notes_link_address"], 16)
        self._notes = bytes.fromhex(build["notes_hex"])
        self.symbols = {"_text": self.text_va, "_end": self.end_va, "__start_notes": self._notes_at,
                        "__stop_notes": self._notes_at + len(self._notes)}
        self.sections: dict = {}
        self.image_header = None
        self.symbol_source = "fingerprint"

    def span(self, low: str, high: str):
        a, b = self.symbols.get(low), self.symbols.get(high)
        return None if a is None or b is None or b < a else (a, b)

    def read(self, va: int, length: int) -> bytes:
        if va == self._notes_at and length == len(self._notes):
            return self._notes
        raise ValueError("the fingerprint keeps only the notes bytes")

    def find(self, needle: bytes) -> bool:
        return False


def _slide_check(document: dict, capture: dict, slide) -> cleanref.BuildCheck:
    if slide is None:
        return cleanref.BuildCheck("symbols", "failed", "_text is not a unique symbol in the capture")
    if slide < 0 or slide % cleanref.PAGE:
        return cleanref.BuildCheck("symbols", "failed", f"the slide {slide:#x} is negative or not a multiple of "
                                                        "4 KiB")
    text = int(document["build"]["text_link_address"], 16)
    counts: dict[str, int] = {}
    for row in document["functions"]:
        counts[row["name"]] = counts.get(row["name"], 0) + 1
    names = {row["name"]: row["offset"] for row in document["functions"] if counts[row["name"]] == 1}
    common = [n for n in names if n in capture]
    wrong = sorted(n for n in common if capture[n] - (text + names[n]) != slide)
    figures = {"compared": len(common), "agreeing": len(common) - len(wrong), "disagreeing": len(wrong)}
    if wrong:
        return cleanref.BuildCheck("symbols", "failed", f"{len(wrong):,} of {len(common):,} function names disagree "
                                                        f"with the slide {slide:#x}, for example {wrong[0]}", figures)
    if not common:
        return cleanref.BuildCheck("symbols", "failed", "no function name of the fingerprint is listed once in the "
                                                        "capture", figures)
    return cleanref.BuildCheck("symbols", "passed", f"{len(common):,} function names listed once on both sides "
                                                    f"agree on the slide {slide:#x}", figures)


def verify(document: dict, profile, reader):
    """(checks, slide or None): the fingerprint is accepted only when every check passed or was not comparable,
    and the banner, the build ID and the function names passed."""
    stored = _Stored(document)
    capture, _duplicates, _absolute = cleanref._capture_symbols(profile)
    slide = capture["_text"] - stored.text_va if "_text" in capture else None
    checks = [cleanref._banner_check(stored, profile),
              cleanref._build_id_check(stored, capture, reader, slide),
              _slide_check(document, capture, slide),
              cleanref._size_check(stored, capture)]
    needed = {"banner", "build_id", "symbols"}
    if any(c.failed for c in checks) or any(c.result != "passed" for c in checks if c.name in needed):
        return checks, None
    return checks, slide


def refusal_reason(checks) -> str:
    return ("the fingerprint is not shown to be this capture's build: "
            + "; ".join(f"{c.name}: {c.result} ({c.detail})" for c in checks
                        if c.failed or c.result != "passed"))


def _check_rows(checks) -> list[dict]:
    return [dict({"name": c.name, "result": c.result, "detail": c.detail}, **({"figures": c.figures}
                                                                            if c.figures else {}))
            for c in checks]


def check(document: dict, profile, reader) -> dict:
    """Check the capture's kernel text against a loaded fingerprint. Never claims more than the hashes support."""
    checks, slide = verify(document, profile, reader)
    result = {"format": CHECK_FORMAT, "tool": tool_id(), "commit": build_commit(),
              "fingerprint": {"format": document["format"], "body_sha256": document["body_sha256"],
                              "made_by": document.get("tool"), "build": document["build"],
                              "reference": document["reference"]},
              "reference_level": None, "reference_level_text": "no reference level ran",
              "checks": _check_rows(checks), "slide": None, "result": "", "reason": "",
              "mechanisms": document["mechanisms"], "meaning": MEANING, "counts": {}, "functions": []}
    if slide is None:
        result["result"] = "refused"
        result["reason"] = refusal_reason(checks)
        return result
    level = document["reference"].get("level")
    result["reference_level"] = level
    result["reference_level_text"] = ("fingerprint of a " + str(document["reference"].get("level_text", ""))
                                      + "; the full reference was not used in this check")
    result["slide"] = hex(slide)
    result["result"] = "compared"
    text = int(document["build"]["text_link_address"], 16)
    unmasked = sorted(name for name, row in document["mechanisms"].items() if row["state"] == NOT_MASKED)
    counts = {name: 0 for name in RESULTS}
    for row in document["functions"]:
        va = text + row["offset"] + slide
        out = {"name": row["name"], "offset": hex(row["offset"]), "address": f"{va:#018x}", "size": row["size"]}
        positions = sorted({p for values in row["masked"].values() for p in values})
        data = read_capture(reader, va, row["size"])
        if data is None:
            out.update(result=NOT_COMPARED, reason="the function's bytes could not be read from the capture")
        else:
            digest = hashlib.sha256(_masked_bytes(data, 0, positions)).hexdigest()
            if digest != row["sha256"]:
                out["result"] = DIFFERS
                out["reason"] = ("the unmasked bytes differ from the build's; not explained here"
                                 + (f"; not masked in this fingerprint: {', '.join(unmasked)}" if unmasked else ""))
            elif positions:
                out["result"] = MATCH_MASKED
            else:
                out["result"] = MATCH
        if positions:
            out["masked_not_compared"] = {name: [hex(p) for p in values] for name, values in row["masked"].items()}
        counts[out["result"]] += 1
        result["functions"].append(out)
    counts["total"] = len(document["functions"])
    result["counts"] = counts
    result["unmasked_mechanisms"] = unmasked
    result["differs_where_an_unmasked_mechanism_may_apply"] = counts[DIFFERS] if unmasked else 0
    return result
