"""combine: link a RAM run's findings with a phone storage run's records.

A value counts as the same in both when, after the kind's normalising rule in
``data/phone_links.json``, it is equal; for kinds marked ``partial`` a RAM
value of at least ``partial_min_length`` characters that is found inside a
stored value (or holds one) also counts, and is labelled as a partial match.

Each linked value gets one of three statuses:

* in RAM and on storage;
* in RAM only: not in the collected storage files. It may have been deleted,
  never saved, kept in a file that was not collected, or be a false candidate;
* on storage only.

The tool never says a value was deleted: a value found only in RAM is a lead
to check, not a finding of deletion.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from ..runreport import strip_formula_guard
from .profile import Links

BOTH = "in RAM and on storage"
RAM_ONLY = ("in RAM only (not in the collected storage files: may have been deleted, never saved, "
            "in a file not collected, or a false candidate)")
STORAGE_ONLY = "on storage only"
STATUSES = (BOTH, RAM_ONLY, STORAGE_ONLY)
KEEP_IDS = 50   # finding and record ids kept per link; the counts are always complete
MAX_WINDOW_TEXT = 4000   # longer stored values are matched exactly but not indexed for partial matches


def normalise(value: str, rule: str) -> str:
    text = strip_formula_guard(str(value or "")).strip()
    if rule == "exact":
        return text
    text = unicodedata.normalize("NFKC", text)
    if rule == "phone":
        digits = re.sub(r"\D", "", text)
        return digits[-10:] if len(digits) >= 7 else ""
    if rule == "ssid":
        if len(text) >= 2 and text[0] == text[-1] == '"':
            text = text[1:-1]
        return text
    if rule == "url":
        text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text.casefold())
        text = re.sub(r"^www\.", "", text)
        return text.rstrip("/")
    text = " ".join(text.split()).casefold()
    return text


def shown(raw: str, norm: str, rule: str) -> str:
    """The value as listed: as found, except a Wi-Fi name loses Android's surrounding quotes."""
    return norm if rule == "ssid" else strip_formula_guard(str(raw)).strip()


@dataclass
class Link:
    kind: str
    label: str
    value: str
    status: str = ""
    how: str = ""
    hows: set = field(default_factory=set)
    ram_ids: list = field(default_factory=list)
    phone_ids: list = field(default_factory=list)
    ram_count: int = 0
    phone_count: int = 0

    def add_ram(self, finding_id: int) -> None:
        self.ram_count += 1
        if len(self.ram_ids) < KEEP_IDS:
            self.ram_ids.append(finding_id)

    def add_phone(self, record_id: int) -> None:
        self.phone_count += 1
        if len(self.phone_ids) < KEEP_IDS:
            self.phone_ids.append(record_id)


def ram_values(findings, links: Links):
    """(kind, finding_id, raw value) for each RAM finding field that a links kind names.

    ``findings`` is an iterable of (finding_id, finder, fields dict).
    """
    wanted: dict[str, list[tuple[str, list[str]]]] = {}
    for kind in links.kinds.values():
        for finder, columns in kind.ram:
            wanted.setdefault(finder, []).append((kind.name, columns))
    for finding_id, finder, fields in findings:
        for kind, columns in wanted.get(finder, []):
            for column in columns:
                value = fields.get(column)
                if value:
                    yield kind, finding_id, value


def link(phone_records, findings, links: Links) -> list[Link]:
    """Every linked value. ``phone_records`` is an iterable of (record_id, match dict of kind -> values)."""
    groups: dict[tuple[str, str], Link] = {}
    for record_id, match in phone_records:
        for kind, values in (match or {}).items():
            if kind not in links.kinds:
                continue
            spec = links.kinds[kind]
            for raw in (values if isinstance(values, list) else []):
                if not isinstance(raw, str):
                    continue
                norm = normalise(raw, spec.normalise)
                if not norm:
                    continue
                item = groups.setdefault((kind, norm), Link(kind, spec.label, shown(raw, norm, spec.normalise)))
                if record_id not in item.phone_ids:
                    item.add_phone(record_id)
    windows: dict[str, dict[str, list[tuple[str, str]]]] = {}
    minimum = links.partial_min_length
    for (kind, norm), _item in groups.items():
        if links.kinds[kind].partial and minimum <= len(norm) <= MAX_WINDOW_TEXT:
            index = windows.setdefault(kind, {})
            for start in range(0, len(norm) - minimum + 1):
                bucket = index.setdefault(norm[start:start + minimum], [])
                if not bucket or bucket[-1][1] != norm:
                    bucket.append((kind, norm))
    matched_pairs: set = set()
    unmatched: list[tuple[str, str, int, str]] = []
    for kind, finding_id, raw in ram_values(findings, links):
        spec = links.kinds[kind]
        norm = normalise(raw, spec.normalise)
        if not norm:
            continue
        if (kind, norm) in groups:
            item = groups[(kind, norm)]
            item.hows.add("exact")
            if finding_id not in item.ram_ids:
                item.add_ram(finding_id)
            matched_pairs.add((finding_id, raw))
            continue
        matched = False
        if spec.partial and len(norm) >= minimum:
            # a RAM fragment inside a stored value: look it up by its first window, then check.
            for _, stored in windows.get(kind, {}).get(norm[:minimum], []):
                if norm in stored:
                    item = groups[(kind, stored)]
                    item.hows.add("partial")
                    if finding_id not in item.ram_ids:
                        item.add_ram(finding_id)
                    matched = True
            if not matched:
                # a stored value inside a longer RAM string (text around it in memory); each stored value is
                # tested once per RAM value, however many of its windows the RAM value repeats
                tried: set = set()
                for start in range(0, len(norm) - minimum + 1):
                    for _, stored in windows.get(kind, {}).get(norm[start:start + minimum], []):
                        if stored in tried:
                            continue
                        tried.add(stored)
                        if len(stored) <= len(norm) and stored in norm:
                            item = groups[(kind, stored)]
                            item.hows.add("partial")
                            if finding_id not in item.ram_ids:
                                item.add_ram(finding_id)
                            matched = True
                    if matched:
                        break
        if matched:
            matched_pairs.add((finding_id, raw))
        else:
            unmatched.append((kind, norm, finding_id, raw))
    # A RAM value that more than one kind looks at (a search that is also a web address) is listed
    # as "in RAM only" once, under the first kind, and not at all when another kind linked it.
    ram_only: dict[tuple[str, str], Link] = {}
    listed: set = set()
    for kind, norm, finding_id, raw in unmatched:
        if (finding_id, raw) in matched_pairs or (finding_id, raw) in listed:
            continue
        listed.add((finding_id, raw))
        item = ram_only.setdefault((kind, norm), Link(kind, links.kinds[kind].label,
                                                                  shown(raw, norm, links.kinds[kind].normalise)))
        if finding_id not in item.ram_ids:
            item.add_ram(finding_id)
    out = []
    for item in groups.values():
        item.status = BOTH if item.ram_count else STORAGE_ONLY
        item.how = " and ".join(sorted(item.hows))
        out.append(item)
    for item in ram_only.values():
        item.status = RAM_ONLY
        out.append(item)
    order = {s: n for n, s in enumerate(STATUSES)}
    out.sort(key=lambda i: (order[i.status], i.kind, i.value.casefold()))
    return out


def counts(items: list[Link]) -> dict[str, int]:
    found = {status: 0 for status in STATUSES}
    for item in items:
        found[item.status] += 1
    return found
