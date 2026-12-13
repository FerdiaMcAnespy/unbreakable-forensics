"""Search patterns: the built-in library, user pattern files and keywords.

A pattern file is JSON (see ``unbreakableforensics/data/patterns.json``)::

    {"schema": "limereport-patterns/1",
     "patterns": [{"name": "url", "category": "web", "regex": "https?://...",
                   "flags": [], "group": 0, "decoder": null, "default": true,
                   "description": "...", "source": "...",
                   "examples": {"match": ["..."], "no_match": ["..."]}}]}

Regexes run on bytes. Backslashes must be doubled inside JSON strings.
``group`` picks a capture group as the decoded value; ``decoder: "url"``
URL-decodes it. ``examples`` are checked by the tests and by
``unbreakableforensics patterns --check``.
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Iterable
from . import jsonfile

SCHEMA = "limereport-patterns/1"
FLAG_NAMES = {"IGNORECASE": re.IGNORECASE, "DOTALL": re.DOTALL, "MULTILINE": re.MULTILINE}
DECODERS = (None, "url")


class PatternError(ValueError):
    """A pattern file is malformed."""


@dataclass(frozen=True)
class Pattern:
    name: str
    category: str
    regex: re.Pattern
    description: str = ""
    source: str = ""
    group: int = 0
    decoder: str | None = None
    default: bool = True
    literal: str | None = None  # set for keyword searches
    flags: tuple[str, ...] = ()
    examples: dict = field(default_factory=dict, compare=False, hash=False)

    @property
    def text(self) -> str:
        return self.regex.pattern.decode("utf-8", "backslashreplace")

    def decode(self, match: re.Match) -> str | None:
        """Pattern-specific decoded value, such as the search term of a Google URL."""
        if self.group == 0 and self.decoder is None:
            return None
        raw = match.group(self.group)
        if raw is None:
            return None
        value = raw.decode("utf-8", "backslashreplace")
        if self.decoder == "url":
            value = urllib.parse.unquote_plus(value)
        return value

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "regex": self.text,
            "flags": list(self.flags),
            "group": self.group,
            "decoder": self.decoder,
            "default": self.default,
            "literal": self.literal,
            "description": self.description,
            "source": self.source,
        }


def _compile(entry: dict, origin: str) -> Pattern:
    if not isinstance(entry, dict):
        raise PatternError(f"{origin}: a pattern is not a JSON object")
    try:
        name = str(entry["name"])
        if "regex" not in entry and entry.get("literal"):
            regex_text = re.escape(str(entry["literal"]))
        else:
            regex_text = str(entry["regex"])
    except KeyError as missing:
        raise PatternError(f"{origin}: a pattern is missing the {missing} field") from None
    raw_flags = entry.get("flags") or ()
    if not isinstance(raw_flags, (list, tuple)) or not all(isinstance(flag, str) for flag in raw_flags):
        raise PatternError(f"{origin}: pattern {name!r} has flags that are not a list of names")
    flag_names = tuple(raw_flags)
    flags = 0
    for flag in flag_names:
        if flag not in FLAG_NAMES:
            raise PatternError(f"{origin}: pattern {name!r} has unknown flag {flag!r}")
        flags |= FLAG_NAMES[flag]
    try:
        regex = re.compile(regex_text.encode("utf-8"), flags)
    except (re.error, OverflowError, RecursionError) as error:
        raise PatternError(f"{origin}: pattern {name!r} does not compile: {error}") from None
    group = entry.get("group") or 0
    if not isinstance(group, int) or isinstance(group, bool) or group < 0:
        raise PatternError(f"{origin}: pattern {name!r} has a group that is not a whole number from 0")
    if group > regex.groups:
        raise PatternError(f"{origin}: pattern {name!r} uses group {group} but has {regex.groups}")
    decoder = entry.get("decoder")
    if decoder not in DECODERS:
        raise PatternError(f"{origin}: pattern {name!r} has unknown decoder {decoder!r}")
    literal = entry.get("literal")
    if literal is not None and "regex" in entry:
        raise PatternError(f"{origin}: pattern {name!r} has both 'regex' and 'literal'; use one")
    examples = entry.get("examples") or {}
    if not isinstance(examples, dict):
        raise PatternError(f"{origin}: pattern {name!r} has examples that are not an object")
    return Pattern(
        name=name,
        category=str(entry.get("category") or "custom"),
        regex=regex,
        description=str(entry.get("description") or ""),
        source=str(entry.get("source") or origin),
        group=group,
        decoder=decoder,
        default=bool(entry.get("default", True)),
        literal=None if literal is None else str(literal),
        flags=flag_names,
        examples=dict(examples),
    )


def parse_patterns(document: dict, origin: str = "<memory>") -> list[Pattern]:
    if not isinstance(document, dict) or not isinstance(document.get("patterns"), list):
        raise PatternError(f"{origin}: expected an object with a 'patterns' list")
    patterns = [_compile(entry, origin) for entry in document["patterns"]]
    seen: set[str] = set()
    for pattern in patterns:
        if pattern.name in seen:
            raise PatternError(f"{origin}: pattern name {pattern.name!r} is used twice")
        seen.add(pattern.name)
    return patterns


def load_patterns(path: str | Path) -> list[Pattern]:
    path = Path(path)
    try:
        document = jsonfile.loads(path.read_text(encoding="utf-8"))
    except (ValueError, RecursionError) as error:
        raise PatternError(f"{path}: not valid JSON ({error})") from None
    return parse_patterns(document, str(path))


def builtin_patterns(include_optional: bool = False) -> list[Pattern]:
    text = resources.files("unbreakableforensics").joinpath("data/patterns.json").read_text(encoding="utf-8")
    patterns = parse_patterns(jsonfile.loads(text), "built-in")
    return [p for p in patterns if include_optional or p.default]


def keyword_pattern(word: str, ignore_case: bool = False, category: str = "keyword") -> Pattern:
    """A literal search. The scanner also looks for its UTF-16LE form directly."""
    if not word:
        raise PatternError("an empty keyword cannot be searched")
    flags = re.IGNORECASE if ignore_case else 0
    label = word if len(word) <= 48 else word[:45] + "..."
    return Pattern(
        name=f"keyword:{label}",
        category=category,
        regex=re.compile(re.escape(word.encode("utf-8")), flags),
        description="literal keyword",
        source="examiner keyword list",
        literal=word,
        flags=("IGNORECASE",) if ignore_case else (),
    )


def keyword_patterns(words: Iterable[str], ignore_case: bool = False, category: str = "keyword") -> list[Pattern]:
    unique: dict[str, Pattern] = {}
    for word in words:
        word = word.strip()
        if word and word not in unique:
            unique[word] = keyword_pattern(word, ignore_case, category)
    return list(unique.values())


def read_keyword_file(path: str | Path) -> list[str]:
    """One keyword per line; blank lines and lines starting with # are ignored."""
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]


def select(patterns: Iterable[Pattern], names: Iterable[str] | None) -> list[Pattern]:
    patterns = list(patterns)
    if not names:
        return patterns
    wanted = list(names)
    known = {p.name: p for p in patterns}
    missing = [name for name in wanted if name not in known]
    if missing:
        raise PatternError(f"unknown pattern(s): {', '.join(missing)}; known: {', '.join(known)}")
    return [known[name] for name in wanted]


def check_examples(patterns: Iterable[Pattern]) -> list[str]:
    """Return a list of failures; an empty list means every example behaved."""
    failures = []
    for pattern in patterns:
        for example in pattern.examples.get("match", []):
            found = pattern.regex.search(example.encode("utf-8"))
            if not found or found.group(0) != example.encode("utf-8"):
                got = found.group(0) if found else None
                failures.append(f"{pattern.name}: expected a full match on {example!r}, got {got!r}")
        for example in pattern.examples.get("no_match", []):
            found = pattern.regex.search(example.encode("utf-8"))
            if found:
                failures.append(f"{pattern.name}: should not match {example!r}, matched {found.group(0)!r}")
    return failures
