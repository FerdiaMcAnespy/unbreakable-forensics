"""Is a recovered value readable by a person? (from 0.29.0)

Memory is full of byte runs that pass a finder's layout check but mean nothing
to a reader: repeated symbols (``@@@@``), control bytes, format templates and
random letters. The report shows readable values first and folds the rest
into a closed list in the same report, so nothing is dropped. This is a
presentation filter with fixed rules, not a judgement of whether a value is
evidence; the CSV files keep every row.
"""

from __future__ import annotations

import re

WORD = re.compile(r"[A-Za-z\u00c0-\u024f]{3,}")
VOWEL = re.compile(r"[aeiouyAEIOUY\u00c0-\u00ff]")
NUMBERISH = re.compile(r"^[+\-]?\d[\d\s.,:/+\-]{2,}$")
TEMPLATE = re.compile(r"%\d*\$?[sdf]|\{\d*\}")
ESCAPED = re.compile(r"\\x[0-9a-f]{2}")


def reason(text: str) -> str:
    """Empty if the value reads as text, numbers, an address or a link; otherwise why it does not."""
    value = ESCAPED.sub("\x00", (text or "").strip())
    if len(value) < 2:
        return "too short"
    if NUMBERISH.match(value):
        return ""
    if value.count("\x00") * 5 > len(value):
        return "control bytes"
    if len(set(value)) <= 2 and len(value) >= 4:
        return "one character repeated"
    if re.search(r"(.)\1{7,}", value):
        return "a long run of one character"
    plain = sum(ch.isalnum() or ch in " .,:;'-/?&=_@+()\"" for ch in value)
    if plain / len(value) < 0.7:
        return "mostly symbols"
    if TEMPLATE.fullmatch(value):
        return "a format template"
    words = WORD.findall(value)
    if not words and not re.search(r"\d", value):
        return "no word or number"
    if words and not any(VOWEL.search(w) for w in words):
        return "letters with no vowels (random)"
    letters = sum(ch.isalpha() for ch in value)
    if letters >= 12 and " " not in value and "." not in value and "/" not in value:
        changes = sum(1 for a, b in zip(value, value[1:]) if a.isupper() != b.isupper() and a.isalpha() and b.isalpha())
        if changes / letters > 0.4:
            return "random mixed-case letters"
    return ""


def readable(text: str) -> bool:
    return reason(text) == ""
