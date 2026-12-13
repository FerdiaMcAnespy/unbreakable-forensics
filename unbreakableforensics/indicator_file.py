"""Reader for indicator files: a STIX 2.1 bundle in a small, fixed subset.

An indicator file comes from the internet and is untrusted. This module reads
one file, once, in binary, and returns what it holds or refuses it by name. It
never opens the network, never follows a URL in the file and never builds a
search expression from the file's contents.

Format. A bundle is JSON with "type": "bundle" and a list "objects"
(https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html, the bundle and
the indicator object; the pattern language is its section 9). From each object
of type indicator this module reads id, pattern_type (it must be "stix") and
pattern. A pattern must be exactly one comparison, "[PATH = 'VALUE']", where
PATH is one of the object paths in KINDS. Malware and report objects give
collection names; a relationship object of type "indicates" and a report's
object_refs tie an indicator to them. Everything else in the file is ignored.

The subset was learned from public documentation of the format the Mobile
Verification Toolkit reads (https://docs.mvt.re/en/latest/iocs/). No code was
copied from that project or any other.

Limits (owner decision 6; these are the
design's recommended values and are not yet confirmed): 64 MiB for the file,
500,000 objects, 2,048 characters for one value.

Whole-file refusals raise IndicatorFileError with a code from REFUSALS. A single
indicator that fails a check is skipped and counted under a code from
SKIP_REASONS; it never stops the run and is never repaired or guessed.

Depth. The standard library parser is bounded by the interpreter's recursion
limit and raises RecursionError on deep nesting, which is caught and refused by
name. This module's own walk is one flat loop over the object list and never
recurses. Patterns are matched by one anchored expression with bounded
quantifiers on a string capped in length first.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass, field

MAX_BYTES = 64 * 1024 * 1024
MAX_OBJECTS = 500000
MAX_VALUE_CHARS = 2048
MAX_NAME_CHARS = 120
MAX_ID_CHARS = 200
CUT_MARK = " [cut]"
NO_COLLECTION = "no collection named"

# Whole-file refusals: code -> sentence.
REFUSALS = {
    "not_a_regular_file": "the path is not a regular file (a folder, a device or a missing file)",
    "unreadable": "the file could not be read",
    "too_large": "the file is larger than the size limit",
    "not_utf8": "the file is not UTF-8 text",
    "not_json": "the file is not valid JSON (it may be truncated), or it holds NaN or Infinity",
    "nested_too_deeply": "the JSON is nested too deeply to read safely",
    "out_of_memory": "the file is too large to hold in memory",
    "not_a_bundle": "the top level is not a STIX bundle with a list of objects",
    "too_many_objects": "the bundle holds more objects than the object limit",
    "no_usable_indicator": "the file holds no indicator the tool can use",
}

# Per-indicator skip reasons: code -> sentence.
SKIP_REASONS = {
    "not_an_object": "an entry in the object list is not a JSON object",
    "missing_id": "the indicator has no usable id",
    "wrong_pattern_type": "pattern_type is not stix",
    "missing_pattern": "the indicator has no pattern text",
    "pattern_too_long": "the pattern is longer than the limit allows",
    "boolean_expression": "the pattern joins comparisons with AND, OR or FOLLOWEDBY",
    "second_comparison": "the pattern holds more than one comparison",
    "other_operator": "the pattern uses an operator other than =",
    "escaped_quote": "the value holds a backslash or an escaped quote",
    "malformed_pattern": "the pattern is not one comparison of the accepted form",
    "unknown_object_path": "the object path is not one the tool knows",
    "value_too_long": "the value is longer than the limit",
    "empty_value": "the value is empty",
    "control_character": "the value holds a control character, a NUL or a line break",
    "not_unicode_text": "the value holds half of a surrogate pair, which is not text and cannot be written as UTF-8",
    "bad_domain": "the value is not a domain name",
    "bad_ipv4": "the value is not an IPv4 address",
    "bad_hash": "the value is not a hexadecimal hash of the right length",
    "bad_path": "the value is not an absolute path",
    "bad_package_name": "the value is not a package name",
}

# Object path (as written in a pattern) -> kind.
KINDS = {
    "app:id": "app:id",
    "process:name": "process:name",
    "file:path": "file:path",
    "file:name": "file:name",
    "domain-name:value": "domain-name:value",
    "ipv4-addr:value": "ipv4-addr:value",
    "url:value": "url:value",
    "email-addr:value": "email-addr:value",
    "android-property:name": "android-property:name",
    "configuration-profile:id": "configuration-profile:id",
    "file:hashes.md5": "file:hashes.md5",
    "file:hashes.sha1": "file:hashes.sha1",
    "file:hashes.sha256": "file:hashes.sha256",
    "file:hashes.'MD5'": "file:hashes.md5",
    "file:hashes.'SHA-1'": "file:hashes.sha1",
    "file:hashes.'SHA-256'": "file:hashes.sha256",
    "app:cert.md5": "app:cert.md5",
    "app:cert.sha1": "app:cert.sha1",
    "app:cert.sha256": "app:cert.sha256",
}

HASH_LENGTHS = {"md5": 32, "sha1": 40, "sha256": 64}

_ONE_COMPARISON = re.compile(r"\[ {0,8}([^\s=\x21<>\[\]]{1,64}) {0,8}= {0,8}'([^'\\]*)' {0,8}\]")
_QUOTED = re.compile(r"'(?:[^'\\]|\\.)*'")
_BOOLEAN = re.compile(r"\b(?:AND|OR|FOLLOWEDBY)\b")
_OPERATOR = re.compile(r"\x21=|<=|>=|<|>|\b(?:NOT|LIKE|MATCHES|IN|ISSUBSET|ISSUPERSET|EXISTS)\b")
_DOMAIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_PACKAGE = re.compile(r"[A-Za-z0-9_.]+")
_HEX = re.compile(r"[0-9A-Fa-f]+")


class IndicatorFileError(Exception):
    """A whole-file refusal. code is a key of REFUSALS."""

    def __init__(self, code: str, detail: str = ""):
        self.code = code
        self.detail = detail
        text = REFUSALS.get(code, code)
        super().__init__(text + (" (" + detail + ")" if detail else ""))


@dataclass(frozen=True)
class Indicator:
    id: str
    kind: str
    value: str
    collections: tuple = ()


@dataclass
class IndicatorFile:
    file_name: str
    size: int
    sha256: str
    objects: int
    indicators: list = field(default_factory=list)
    counts_by_kind: dict = field(default_factory=dict)
    skipped: dict = field(default_factory=dict)
    duplicates: int = 0
    ignored_objects: int = 0


def _is_surrogate(char: str) -> bool:
    """True for U+D800 to U+DFFF. JSON may write one alone as an escape; it cannot be encoded as UTF-8."""
    return 0xD800 <= ord(char) <= 0xDFFF


def _has_surrogate(text: str) -> bool:
    return any(_is_surrogate(c) for c in text)


def _clean_name(text: str) -> str:
    """A collection name from the file: control characters and lone surrogates become spaces, and it is cut
    with the cut marked."""
    text = "".join(" " if (ord(c) < 32 or ord(c) == 127 or _is_surrogate(c)) else c for c in text).strip()
    if len(text) > MAX_NAME_CHARS:
        text = text[:MAX_NAME_CHARS] + CUT_MARK
    return text


def _has_control(text: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in text)


def _valid_ipv4(value: str) -> bool:
    parts = value.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not (part.isascii() and part.isdigit()) or len(part) > 3 or int(part) > 255:
            return False
    return True


def _check_value(kind: str, value: str) -> str:
    """The skip reason for a value of this kind, or an empty string when it is acceptable."""
    if not value:
        return "empty_value"
    if _has_control(value):
        return "control_character"
    if _has_surrogate(value):
        return "not_unicode_text"
    if kind == "domain-name:value":
        return "" if (len(value) <= 253 and _DOMAIN.fullmatch(value)) else "bad_domain"
    if kind == "ipv4-addr:value":
        return "" if _valid_ipv4(value) else "bad_ipv4"
    if kind.startswith(("file:hashes.", "app:cert.")):
        want = HASH_LENGTHS[kind.rsplit(".", 1)[1]]
        return "" if (len(value) == want and _HEX.fullmatch(value)) else "bad_hash"
    if kind == "file:path":
        return "" if value.startswith("/") else "bad_path"
    if kind == "app:id":
        return "" if _PACKAGE.fullmatch(value) else "bad_package_name"
    return ""


def _diagnose(pattern: str) -> str:
    """Name why a pattern is not one accepted comparison. The pattern is never turned into an expression."""
    if "\\" in pattern:
        return "escaped_quote"
    bare = _QUOTED.sub("''", pattern)
    if _BOOLEAN.search(bare):
        return "boolean_expression"
    if bare.count("[") > 1 or bare.count("]") > 1:
        return "second_comparison"
    if _OPERATOR.search(bare):
        return "other_operator"
    return "malformed_pattern"


def _parse_pattern(pattern, value_limit: int):
    """Return (kind, value, "") or ("", "", skip_reason)."""
    if not isinstance(pattern, str) or not pattern:
        return "", "", "missing_pattern"
    if len(pattern) > value_limit + 200:
        return "", "", "pattern_too_long"
    match = _ONE_COMPARISON.fullmatch(pattern)
    if not match:
        return "", "", _diagnose(pattern)
    path, value = match.group(1), match.group(2)
    kind = KINDS.get(path)
    if kind is None:
        return "", "", "unknown_object_path"
    if len(value) > value_limit:
        return "", "", "value_too_long"
    reason = _check_value(kind, value)
    if reason:
        return "", "", reason
    if kind.startswith(("file:hashes.", "app:cert.")) or kind == "domain-name:value":
        value = value.lower()
    return kind, value, ""


def _read_bytes(path: str, max_bytes: int) -> bytes:
    try:
        mode = os.stat(path).st_mode
    except OSError:
        raise IndicatorFileError("not_a_regular_file") from None
    if not stat.S_ISREG(mode):
        raise IndicatorFileError("not_a_regular_file")
    try:
        with open(path, "rb") as handle:
            data = handle.read(max_bytes + 1)
    except OSError:
        raise IndicatorFileError("unreadable") from None
    if len(data) > max_bytes:
        raise IndicatorFileError("too_large")
    return data


def _reject_constant(name: str):
    raise ValueError("JSON constant " + name + " is not allowed")


def parse_indicator_bytes(data: bytes, file_name: str = "", max_bytes: int = MAX_BYTES,
                          max_objects: int = MAX_OBJECTS, max_value_chars: int = MAX_VALUE_CHARS) -> IndicatorFile:
    """Parse the bytes of an indicator file. Raises IndicatorFileError for a whole-file refusal."""
    if len(data) > max_bytes:
        raise IndicatorFileError("too_large")
    sha = hashlib.sha256(data).hexdigest()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise IndicatorFileError("not_utf8") from None
    try:
        doc = json.loads(text, parse_constant=_reject_constant)
    except RecursionError:
        raise IndicatorFileError("nested_too_deeply") from None
    except MemoryError:
        raise IndicatorFileError("out_of_memory") from None
    except ValueError:
        raise IndicatorFileError("not_json") from None
    del text
    if not isinstance(doc, dict) or doc.get("type") != "bundle" or not isinstance(doc.get("objects"), list):
        raise IndicatorFileError("not_a_bundle")
    objects = doc["objects"]
    if len(objects) > max_objects:
        raise IndicatorFileError("too_many_objects")

    names = {}          # malware or report id -> cleaned name
    report_refs = []    # (report id, [refs])
    links = []          # (indicator id, malware id)
    candidates = []     # (indicator id, kind, value)
    skipped = {}
    ignored = 0

    def skip(reason):
        skipped[reason] = skipped.get(reason, 0) + 1

    for obj in objects:
        if not isinstance(obj, dict):
            skip("not_an_object")
            continue
        otype = obj.get("type")
        oid = obj.get("id")
        if otype in ("malware", "report"):
            name = obj.get("name")
            if isinstance(oid, str) and isinstance(name, str) and name.strip():
                names[oid] = _clean_name(name)
                if otype == "report" and isinstance(obj.get("object_refs"), list):
                    report_refs.append((oid, [r for r in obj["object_refs"] if isinstance(r, str)]))
            else:
                ignored += 1
        elif otype == "relationship":
            if (obj.get("relationship_type") == "indicates" and isinstance(obj.get("source_ref"), str)
                    and isinstance(obj.get("target_ref"), str)):
                links.append((obj["source_ref"], obj["target_ref"]))
            else:
                ignored += 1
        elif otype == "indicator":
            if (not isinstance(oid, str) or not oid or len(oid) > MAX_ID_CHARS or _has_control(oid)
                    or _has_surrogate(oid)):
                skip("missing_id")
                continue
            if obj.get("pattern_type") != "stix":
                skip("wrong_pattern_type")
                continue
            kind, value, reason = _parse_pattern(obj.get("pattern"), max_value_chars)
            if reason:
                skip(reason)
                continue
            candidates.append((oid, kind, value))
        else:
            ignored += 1

    tied = {}
    for source, target in links:
        if target in names:
            tied.setdefault(source, set()).add(names[target])
    for rid, refs in report_refs:
        for ref in refs:
            if ref != rid:
                tied.setdefault(ref, set()).add(names[rid])

    result = IndicatorFile(file_name=os.path.basename(file_name), size=len(data), sha256=sha,
                           objects=len(objects), skipped=skipped, ignored_objects=ignored)
    order = []
    seen = {}
    ids = {}
    for oid, kind, value in candidates:
        key = (kind, value)
        collections = tied.get(oid, set())
        if key in seen:
            result.duplicates += 1
            seen[key] |= collections
            continue
        seen[key] = set(collections)
        ids[key] = oid
        order.append(key)
    for key in order:
        result.indicators.append(Indicator(ids[key], key[0], key[1], tuple(sorted(seen[key]))))
        result.counts_by_kind[key[0]] = result.counts_by_kind.get(key[0], 0) + 1
    if not result.indicators:
        raise IndicatorFileError("no_usable_indicator")
    return result


def load_indicator_file(path: str, max_bytes: int = MAX_BYTES, max_objects: int = MAX_OBJECTS,
                        max_value_chars: int = MAX_VALUE_CHARS) -> IndicatorFile:
    """Read one indicator file from disk (once, in binary) and parse it. The hash is of the bytes parsed."""
    data = _read_bytes(str(path), max_bytes)
    return parse_indicator_bytes(data, file_name=str(path), max_bytes=max_bytes, max_objects=max_objects,
                                 max_value_chars=max_value_chars)
