"""Score an image against a ground-truth manifest of planted artefacts.

Two questions are answered for every planted artefact:

1. Literal recall: is the exact planted value anywhere in the image, in
   8-bit or UTF-16LE form? (and, for device trials, is its unique token?)
2. Pattern recall: would the built-in pattern for that artefact type have
   surfaced it to an examiner who did not know the value?

Decoys are values generated in the same way but never planted. Any decoy
found means the method is unreliable (or the decoy leaked), so it is
reported prominently. For synthetic images, every pattern hit that does not
overlap a planted span is counted as a false positive.
"""

from __future__ import annotations

import bisect
import csv
import hashlib
import json
import re
import time
from collections import Counter, defaultdict
from pathlib import Path

from . import gsm7, tool_id
from .caselog import utc_now
from .lime import DEFAULT_CHUNK, DEFAULT_OVERLAP, MemoryImage
from .report import csv_safe_row
from .patterns import Pattern, builtin_patterns, keyword_patterns
from .scanner import ENCODINGS, PACKED_ENCODINGS, scan

RESULT_FIELDS = [
    "trial",
    "kind",
    "image_sha256",
    "conditions",
    "artefact_id",
    "category",
    "planted_encoding",
    "found",
    "count_ascii",
    "count_utf16le",
    "count_gsm7",
    "count_gsm7_hex",
    "found_token",
    "at_expected_address",
    "pattern",
    "pattern_found",
    "pattern_exact",
]


def load_manifest(path: str | Path) -> dict:
    manifest = json.loads(Path(path).read_text(encoding="utf-8"))
    if not str(manifest.get("schema", "")).startswith("limereport-manifest/"):
        raise ValueError(f"{path} is not a unbreakableforensics manifest")
    return manifest


class _Spans:
    """Sorted (address, length, label) spans with an overlap query."""

    def __init__(self, spans: list[tuple[int, int, object]]):
        self.spans = sorted(spans, key=lambda item: item[0])
        self.starts = [item[0] for item in self.spans]
        self.longest = max((item[1] for item in self.spans), default=0)

    def overlapping(self, address: int, length: int) -> list[tuple[int, int, object]]:
        if not self.spans:
            return []
        low = bisect.bisect_left(self.starts, address - self.longest)
        high = bisect.bisect_right(self.starts, address + length)
        return [s for s in self.spans[low:high] if s[0] < address + length and address < s[0] + s[1]]


def score_image(
    image: MemoryImage,
    manifest: dict,
    with_patterns: bool = True,
    patterns: list[Pattern] | None = None,
    encodings: tuple[str, ...] = ENCODINGS,
    chunk_size: int = DEFAULT_CHUNK,
    overlap: int = DEFAULT_OVERLAP,
) -> dict:
    started = time.monotonic()
    artefacts = [a for a in manifest.get("artefacts", []) if a.get("planted", True)]
    decoys = manifest.get("decoys", [])
    literals: set[str] = set()
    for item in artefacts + decoys:
        literals.add(item["value"])
        if item.get("token"):
            literals.add(item["token"])
    occurrences: dict[str, list[tuple[str, int, int]]] = defaultdict(list)
    if literals:
        for hit in scan(image, keyword_patterns(sorted(literals)), encodings, chunk_size, overlap):
            occurrences[hit.value].append((hit.encoding, hit.address, hit.length))

    # Spans of every literal occurrence of planted values, used for pattern recall.
    planted_spans = []
    for index, item in enumerate(artefacts):
        for encoding, address, length in occurrences.get(item["value"], []):
            planted_spans.append((address, length, (index, encoding)))
    spans = _Spans(planted_spans)
    pattern_found: dict[int, dict] = {}
    false_positives: Counter = Counter()
    fp_examples: list[dict] = []
    pattern_names: list[str] = []
    synthetic = manifest.get("kind") == "synthetic"
    if with_patterns:
        active = patterns if patterns is not None else builtin_patterns()
        pattern_names = [p.name for p in active]
        for hit in scan(image, active, encodings, chunk_size, overlap):
            touched = spans.overlapping(hit.address, hit.length)
            for address, length, (index, encoding) in touched:
                if artefacts[index].get("pattern") == hit.pattern:
                    exact = address == hit.address and length == hit.length and encoding in (None, hit.encoding)
                    best = pattern_found.get(index)
                    if best is None or (exact and not best["exact"]):
                        pattern_found[index] = {"exact": exact, "address": hit.address, "encoding": hit.encoding, "value": hit.value}
            if synthetic and not touched:
                false_positives[hit.pattern] += 1
                if len(fp_examples) < 50:
                    fp_examples.append({"pattern": hit.pattern, "address": hit.address, "encoding": hit.encoding, "value": hit.value})

    packed_requested = bool(set(encodings) & set(PACKED_ENCODINGS))

    def packed_count(value: str, found_at: list, names: tuple[str, ...]) -> int | None:
        """None when no gsm7 form was searched for this value, so 0 always means searched and absent."""
        if not packed_requested or not set(names) & set(encodings) or gsm7.why_not_searchable(value):
            return None
        return sum(1 for e, _, _ in found_at if e in names)

    rows = []
    for index, item in enumerate(artefacts):
        found_at = occurrences.get(item["value"], [])
        token_at = occurrences.get(item["token"], []) if item.get("token") else []
        expected = item.get("address")
        at_expected = None
        if expected is not None:
            at_expected = any(a == expected and (item.get("encoding") in (None, e)) for e, a, _ in found_at)
        eligible = bool(item.get("pattern")) and with_patterns and item.get("pattern") in pattern_names
        match = pattern_found.get(index)
        rows.append(
            {
                "id": item.get("id"),
                "category": item.get("category"),
                "pattern": item.get("pattern"),
                "value": item["value"],
                "token": item.get("token"),
                "planted_encoding": item.get("encoding"),
                "expected_address": expected,
                "found": bool(found_at),
                "count_ascii": sum(1 for e, _, _ in found_at if e == "ascii"),
                "count_utf16le": sum(1 for e, _, _ in found_at if e == "utf-16le"),
                "count_gsm7": packed_count(item["value"], found_at, ("gsm7",)),
                "count_gsm7_hex": packed_count(item["value"], found_at, ("gsm7-hex", "gsm7-hex-utf16le")),
                "first_addresses": [a for _, a, _ in found_at[:5]],
                "found_token": bool(token_at) if item.get("token") else None,
                "token_count": len(token_at) if item.get("token") else None,
                "at_expected_address": at_expected,
                "pattern_eligible": eligible,
                "pattern_found": bool(match) if eligible else None,
                "pattern_exact": match["exact"] if (eligible and match) else (False if eligible else None),
                "note": item.get("note", ""),
            }
        )

    decoy_rows = []
    for item in decoys:
        hits = occurrences.get(item["value"], [])
        decoy_rows.append({"id": item.get("id"), "value": item["value"], "found": bool(hits), "count": len(hits)})

    def ratio(found: int, total: int) -> float | None:
        return round(found / total, 4) if total else None

    by_category: dict[str, dict] = {}
    by_encoding: dict[str, dict] = {}
    for row in rows:
        cat = by_category.setdefault(row["category"], {"planted": 0, "found": 0, "pattern_eligible": 0, "pattern_found": 0})
        cat["planted"] += 1
        cat["found"] += row["found"]
        if row["pattern_eligible"]:
            cat["pattern_eligible"] += 1
            cat["pattern_found"] += bool(row["pattern_found"])
        if row["planted_encoding"]:
            enc = by_encoding.setdefault(row["planted_encoding"], {"planted": 0, "found": 0, "pattern_found": 0})
            enc["planted"] += 1
            enc["found"] += bool(row["at_expected_address"]) if row["at_expected_address"] is not None else row["found"]
            enc["pattern_found"] += bool(row["pattern_found"])
    eligible_rows = [r for r in rows if r["pattern_eligible"]]
    summary = {
        "planted": len(rows),
        "found": sum(r["found"] for r in rows),
        "recall": ratio(sum(r["found"] for r in rows), len(rows)),
        "at_expected_address": sum(1 for r in rows if r["at_expected_address"]),
        "with_expected_address": sum(1 for r in rows if r["expected_address"] is not None),
        "token_found": sum(1 for r in rows if r["found_token"]),
        "with_token": sum(1 for r in rows if r["token"]),
        "pattern_eligible": len(eligible_rows),
        "pattern_found": sum(1 for r in eligible_rows if r["pattern_found"]),
        "pattern_exact": sum(1 for r in eligible_rows if r["pattern_exact"]),
        "pattern_recall": ratio(sum(1 for r in eligible_rows if r["pattern_found"]), len(eligible_rows)),
        "decoys": len(decoy_rows),
        "decoys_found": sum(1 for d in decoy_rows if d["found"]),
        "false_positive_hits": sum(false_positives.values()) if synthetic else None,
        "by_category": by_category,
        "by_encoding": by_encoding,
    }
    return {
        "tool": tool_id(),
        "generated_utc": utc_now(),
        "trial": manifest.get("trial"),
        "kind": manifest.get("kind"),
        "conditions": manifest.get("conditions", {}),
        "image": image.path,
        "manifest_image_sha256": manifest.get("image_sha256"),
        "summary": summary,
        "artefacts": rows,
        "decoys": decoy_rows,
        "false_positives": {"by_pattern": dict(false_positives), "examples": fp_examples} if synthetic else None,
        "seconds": round(time.monotonic() - started, 3),
    }


def _percent(value: float | None) -> str:
    return "n/a" if value is None else f"{value * 100:.1f}%"


def score_markdown(result: dict) -> str:
    s = result["summary"]
    lines = [
        f"# Score: {result.get('trial') or 'trial'}",
        "",
        f"- Image: `{result['image']}`",
        f"- Kind: {result.get('kind')}; conditions: `{json.dumps(result.get('conditions', {}), sort_keys=True)}`",
        f"- Generated (UTC): {result['generated_utc']} by {result['tool']}",
    ]
    integrity = result.get("integrity")
    if integrity:
        state = "unchanged" if integrity["unchanged"] else "CHANGED"
        lines.append(f"- Image SHA-256 before scoring: `{integrity['before']['sha256']}`; after scoring: {state}")
    lines += [
        "",
        "## Summary",
        "",
        "| Measure | Result |",
        "|---|---|",
        f"| Literal recall | {s['found']}/{s['planted']} ({_percent(s['recall'])}) |",
    ]
    if s["with_expected_address"]:
        lines.append(f"| Found at the planted address | {s['at_expected_address']}/{s['with_expected_address']} |")
    if s["with_token"]:
        lines.append(f"| Unique token found (any form) | {s['token_found']}/{s['with_token']} |")
    lines += [
        f"| Pattern recall (built-in patterns) | {s['pattern_found']}/{s['pattern_eligible']} ({_percent(s['pattern_recall'])}); exact span {s['pattern_exact']} |",
        f"| Decoys found (should be 0) | {s['decoys_found']}/{s['decoys']} |",
    ]
    if s["false_positive_hits"] is not None:
        lines.append(f"| Pattern hits outside planted spans | {s['false_positive_hits']} |")
    lines += ["", "## By category", "", "| Category | Planted | Found | Pattern found |", "|---|---|---|---|"]
    for name, row in sorted(s["by_category"].items()):
        pattern = f"{row['pattern_found']}/{row['pattern_eligible']}" if row["pattern_eligible"] else "n/a"
        lines.append(f"| {name} | {row['planted']} | {row['found']} | {pattern} |")
    if s["by_encoding"]:
        lines += ["", "## By planted encoding", "", "| Encoding | Planted | Found | Pattern found |", "|---|---|---|---|"]
        for name, row in sorted(s["by_encoding"].items()):
            lines.append(f"| {name} | {row['planted']} | {row['found']} | {row['pattern_found']} |")
    lines += [
        "",
        "## Artefacts",
        "",
        "GSM 7-bit columns show n/a when that form was not searched or the value cannot be searched in it.",
        "",
        "| ID | Category | Encoding | Found | ASCII | UTF-16LE | GSM 7-bit | GSM hex | Pattern | Note |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for row in result["artefacts"]:
        pattern = "n/a" if row["pattern_found"] is None else ("exact" if row["pattern_exact"] else ("partial" if row["pattern_found"] else "missed"))
        packed = ["n/a" if row.get(key) is None else str(row[key]) for key in ("count_gsm7", "count_gsm7_hex")]
        lines.append(
            f"| {row['id']} | {row['category']} | {row['planted_encoding'] or 'any'} | {'yes' if row['found'] else 'NO'} | "
            f"{row['count_ascii']} | {row['count_utf16le']} | {packed[0]} | {packed[1]} | {pattern} | {row['note']} |"
        )
    if result["decoys"]:
        lines += ["", "## Decoys", "", "| ID | Found | Count |", "|---|---|---|"]
        for row in result["decoys"]:
            lines.append(f"| {row['id']} | {'YES' if row['found'] else 'no'} | {row['count']} |")
    fp = result.get("false_positives")
    if fp and fp["by_pattern"]:
        lines += ["", "## Hits outside planted spans", "", f"`{json.dumps(fp['by_pattern'], sort_keys=True)}`"]
    lines.append("")
    return "\n".join(lines)


def append_results_csv(result: dict, path: str | Path, image_sha256: str | None = None) -> None:
    """Append one row per artefact. Refuses a file whose header differs, so columns never shift."""
    path = Path(path)
    new = not path.exists() or path.stat().st_size == 0
    if not new:
        with open(path, encoding="utf-8", newline="") as handle:
            header = next(csv.reader(handle), [])
        if header != RESULT_FIELDS:
            raise ValueError(
                f"{path} has different columns from this version of unbreakableforensics; start a new results file "
                f"(expected {','.join(RESULT_FIELDS)})"
            )
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=RESULT_FIELDS)
        if new:
            writer.writeheader()
        for row in result["artefacts"]:
            writer.writerow(
                csv_safe_row({
                    "trial": result.get("trial"),
                    "kind": result.get("kind"),
                    "image_sha256": image_sha256 or result.get("manifest_image_sha256") or "",
                    "conditions": json.dumps(result.get("conditions", {}), sort_keys=True),
                    "artefact_id": row["id"],
                    "category": row["category"],
                    "planted_encoding": row["planted_encoding"] or "",
                    "found": int(row["found"]),
                    "count_ascii": row["count_ascii"],
                    "count_utf16le": row["count_utf16le"],
                    "count_gsm7": "" if row.get("count_gsm7") is None else row["count_gsm7"],
                    "count_gsm7_hex": "" if row.get("count_gsm7_hex") is None else row["count_gsm7_hex"],
                    "found_token": "" if row["found_token"] is None else int(row["found_token"]),
                    "at_expected_address": "" if row["at_expected_address"] is None else int(row["at_expected_address"]),
                    "pattern": row["pattern"] or "",
                    "pattern_found": "" if row["pattern_found"] is None else int(row["pattern_found"]),
                    "pattern_exact": "" if row["pattern_exact"] is None else int(row["pattern_exact"]),
                })
            )


# --- measured accuracy per finder ---------------------------------------------------
#
# Each finder below is run on its own image of the labelled corpus (corpus.py) and gives what it
# reported as (address, length, value). The value is written in one fixed form per finder, which
# is the form the corpus labels use.


def _found_sms(image: MemoryImage):
    from .sms_pdu import find_deliver

    width = {"binary": 1, "hex-text": 2, "hex-text-utf16le": 4}
    for c in find_deliver(image):
        yield c.address, len(c.pdu_hex) // 2 * width[c.form], f"{c.pdu.sender}|{c.pdu.timestamp}|{c.pdu.text or ''}"


def _found_wifi(image: MemoryImage):
    from .wifi import find_wifi

    for c in find_wifi(image):
        yield c.address, c.length, c.ssid


def _found_bluetooth(image: MemoryImage):
    from .bluetooth import find_bluetooth

    for c in find_bluetooth(image):
        yield c.address, c.length, f"{c.device_address}|{c.value}"


def _found_cell(image: MemoryImage):
    from .cell import find_cells

    for c in find_cells(image):
        yield c.address, c.length, f"{c.radio}|{c.mcc}|{c.mnc}|{c.tac_lac}|{c.cell_id}"


def _found_keyboard(image: MemoryImage):
    from .keyboard import find_keyboard

    for c in find_keyboard(image):
        yield c.address, c.length, f"{c.kind}|{c.value}"


def _found_location(image: MemoryImage):
    from .location import find_location

    for c in find_location(image):
        yield c.address, c.length, f"{c.latitude},{c.longitude}"


def _found_search(image: MemoryImage):
    from .search import find_search

    for c in find_search(image):
        yield c.address, c.length, c.value


def _found_camera(image: MemoryImage):
    from .camera import find_camera

    for c in find_camera(image):
        yield c.address, c.length, c.value


def _found_appdb(image: MemoryImage):
    from .appdb import find_appdb

    for c in find_appdb(image):
        if c.kind == "database-header":
            value = "database-header"
        elif c.kind == "table-row":
            value = f"{c.rowid}|{c.value}"
        else:
            value = f"{c.kind}|{c.value}"
        yield c.address, c.length, value


def _found_messaging(image: MemoryImage):
    from .messaging import find_messaging

    for c in find_messaging(image):
        yield c.address, c.length, f"{c.kind}|{c.value}"


def _found_email(image: MemoryImage):
    from .mail import find_mail

    for c in find_mail(image):
        yield c.address, c.length, f"{c.kind}|{c.value}"


def _found_carve(image: MemoryImage):
    """Pictures the carver calls complete. A truncated or invalid one is the lower level it documents, not a report."""
    from .carve import COMPLETE_STATES, carve

    for item in carve(image, out_dir=None, detect=())["items"]:
        if item["status"] in COMPLETE_STATES:
            yield item["address"], item["size"], item["sha256"]


def _found_patterns(image: MemoryImage):
    for hit in scan(image, builtin_patterns()):
        yield hit.address, hit.length, f"{hit.pattern}|{hit.value}"


FINDERS = {
    "sms": _found_sms,
    "wifi": _found_wifi,
    "bluetooth": _found_bluetooth,
    "cell": _found_cell,
    "keyboard": _found_keyboard,
    "location": _found_location,
    "search": _found_search,
    "camera": _found_camera,
    "appdb": _found_appdb,
    "messaging": _found_messaging,
    "email": _found_email,
    "carve": _found_carve,
    "patterns": _found_patterns,
}
FINDER_LABELS = {
    "sms": "Received SMS (SMS-DELIVER PDUs)",
    "wifi": "Wi-Fi",
    "bluetooth": "Bluetooth",
    "cell": "Cell identities",
    "keyboard": "Keyboard and login text",
    "location": "Locations",
    "search": "Searches",
    "camera": "Camera paths",
    "appdb": "App database rows",
    "messaging": "Messaging markers",
    "email": "Email",
    "carve": "Carved pictures",
    "patterns": "Built-in patterns",
}
ACCURACY_FIELDS = [
    "finder", "planted", "right", "wrong", "silent", "extra", "near_misses", "near_misses_reported", "decoys",
    "decoys_reported", "true_positives", "false_positives", "false_negatives", "precision", "recall",
]
ITEM_FIELDS = ["finder", "id", "role", "layout", "encoding", "invalid", "address_hex", "outcome"]
ACCURACY_LIMITS = [
    "Synthetic corpus only. The shares are shares of the items planted on this corpus. They are not detection rates for a phone or an emulator.",
    "I wrote both the corpus and the finders. The corpus builder is written from each format's published description and does not import the finder it tests, which reduces the risk that the corpus flatters the finders and does not remove it.",
    "Each finder is scored only on the layouts the corpus builds, which are fewer than the layouts the finder reads; the manifests list them. Every artefact sits on an otherwise empty page, and near misses are planted as 8-bit text or binary only.",
    "Right means reported at the planted address with the planted value. It is a structural match on data I made, and does not show that any communication or event happened.",
]


def score_finder(found: list[tuple[int, int, str]], artefacts: list[dict], decoys: list[str]) -> dict:
    """Count one finder's reports against its labels.

    ``found`` is what the finder reported, as (address, length, value). Per planted artefact: right (a
    report at the planted address with the planted value), wrong (not right, but a report overlaps its
    bytes) or silent. A near miss is "reported" when any report overlaps its bytes. Extra counts the
    reports that overlap no labelled bytes at all. Further reports inside an artefact that was found
    right (a domain inside a planted address, say) are not counted.
    """
    def overlapping(item: dict) -> bool:
        return any(a < item["start"] + item["length"] and item["start"] < a + max(n, 1) for a, n, _v in found)

    exact = {(address, value) for address, _length, value in found}
    items = []
    for item in artefacts:
        if item["role"] == "near-miss":
            outcome = "reported" if overlapping(item) else "not reported"
        elif (item["address"], item["value"]) in exact:
            outcome = "right"
        else:
            outcome = "wrong" if overlapping(item) else "silent"
        items.append({"id": item["id"], "role": item["role"], "layout": item.get("layout", ""), "encoding": item.get("encoding", ""),
                      "invalid": item.get("invalid", ""), "address": item["address"], "outcome": outcome})
    spans = _Spans([(item["start"], item["length"], None) for item in artefacts])
    extra = [(a, n, v) for a, n, v in found if not spans.overlapping(a, max(n, 1))]
    count = Counter(row["outcome"] for row in items)
    planted = count["right"] + count["wrong"] + count["silent"]
    false_positives = count["wrong"] + len(extra) + count["reported"]
    return {
        "planted": planted,
        "right": count["right"],
        "wrong": count["wrong"],
        "silent": count["silent"],
        "extra": len(extra),
        "near_misses": count["reported"] + count["not reported"],
        "near_misses_reported": count["reported"],
        "decoys": len(decoys),
        "decoys_reported": sum(1 for decoy in decoys if any(decoy in value for _a, _n, value in found)),
        "true_positives": count["right"],
        "false_positives": false_positives,
        "false_negatives": count["wrong"] + count["silent"],
        "precision": round(count["right"] / (count["right"] + false_positives), 4) if count["right"] + false_positives else None,
        "recall": round(count["right"] / planted, 4) if planted else None,
        "reports": len(found),
        "items": items,
        "extra_examples": [{"address": a, "length": n, "value": v[:120]} for a, n, v in extra[:20]],
    }


def score_corpus(folder: str | Path, finders: dict | None = None) -> dict:
    """Run every finder on its corpus image in ``folder`` and score it. ``finders`` replaces FINDERS (tests)."""
    folder = Path(folder)
    finders = FINDERS if finders is None else finders
    rows, seed = {}, None
    for name, run in finders.items():
        manifest = load_manifest(folder / f"{name}.lime.manifest.json")
        image = MemoryImage(folder / f"{name}.lime")
        seed = manifest.get("seed")
        result = score_finder(list(run(image)), manifest["artefacts"], [d["value"] for d in manifest["decoys"]])
        result["image_sha256"] = manifest.get("image_sha256")
        result["sources"] = manifest.get("sources", [])
        rows[name] = result
    return {"tool": tool_id(), "generated_utc": utc_now(), "kind": "synthetic", "seed": seed, "finders": rows,
            "limits": ACCURACY_LIMITS}


# ---- the sealed seeds of the scored run ----

SEALED_SEEDS = 10
SEALED_RULE = (
    "The scored run uses 10 seeds. Seed i, for i from 0 to 9, is the first 8 bytes of SHA-256 of the ASCII text "
    "'<commit>:<i>', read as an unsigned big-endian whole number, where <commit> is the full hash of the frozen "
    "commit as 40 lower-case hexadecimal characters and <i> is written in decimal. The rule was committed before "
    "that commit existed, so its hash, and with it the seeds, could not be known when the finders were last changed."
)
_COUNTS = ("planted", "right", "wrong", "silent", "extra", "near_misses", "near_misses_reported", "decoys",
           "decoys_reported", "true_positives", "false_positives", "false_negatives", "reports")


def seeds_from_commit(commit: str, count: int = SEALED_SEEDS) -> list[int]:
    """The sealed seeds for a commit hash, by SEALED_RULE. Anything but 40 hexadecimal characters is refused: a
    short hash names a commit in more than one way, and the rule must give one answer."""
    text = commit.lower() if isinstance(commit, str) else ""
    if not re.fullmatch(r"[0-9a-f]{40}", text) or len(commit) != 40:
        raise ValueError("--seeds-from-commit needs the full commit hash: 40 hexadecimal characters "
                         "(git rev-parse HEAD), not a short hash, a tag or a branch name")
    return [int.from_bytes(hashlib.sha256(f"{text}:{i}".encode("ascii")).digest()[:8], "big") for i in range(count)]


def combine_accuracy(results: list[dict], commit: str, running: str) -> dict:
    """One table over the sealed seeds. Counts are added up per finder, never averaged; each seed's own counts
    are kept beside the totals, and each item's identifier names its seed."""
    finders = {}
    for name in results[0]["finders"]:
        rows = [result["finders"][name] for result in results]
        total = {key: sum(row[key] for row in rows) for key in _COUNTS}
        positives = total["right"] + total["false_positives"]
        total["precision"] = round(total["right"] / positives, 4) if positives else None
        total["recall"] = round(total["right"] / total["planted"], 4) if total["planted"] else None
        total["items"] = [dict(item, id=f"seed {result['seed']}: {item['id']}")
                          for result, row in zip(results, rows) for item in row["items"]]
        total["extra_examples"] = [example for row in rows for example in row["extra_examples"]][:20]
        total["sources"] = rows[0].get("sources", [])
        finders[name] = total
    commit = commit.lower()
    short = running.split("+")[0]
    return {
        "tool": results[0]["tool"], "generated_utc": utc_now(), "kind": "synthetic", "seed": None,
        "sealed_seeds": {
            "commit": commit, "count": len(results), "seeds": [result["seed"] for result in results],
            "rule": SEALED_RULE,
            # "no" is a warning, not a refusal: a development run may use any hash to try the rule out.
            "commit_is_the_running_code": ("unknown" if short in ("", "unknown") else
                                           "yes" if commit.startswith(short) and "+" not in running else "no"),
        },
        "finders": finders,
        "per_seed": [{"seed": result["seed"],
                      "finders": {name: {**{key: row[key] for key in _COUNTS}, "image_sha256": row.get("image_sha256")}
                                  for name, row in result["finders"].items()}} for result in results],
        "limits": results[0]["limits"],
    }


def accuracy_criterion(result: dict) -> tuple[bool, str]:
    """Criterion AC-05-S2 of the validation pack, as it is frozen there: for every finder wrong 0, extra 0, near
    misses reported 0, decoys reported 0, and silent 0 among the planted artefacts that lie inside one page.
    Silent among the artefacts split across pages is counted and accepted."""
    finders = result.get("finders") or {}
    if not finders:
        return False, "no finder was scored"
    failed, split_silent = [], 0
    for name, row in finders.items():
        silent = sum(1 for item in row["items"] if item["role"] == "planted" and item["outcome"] == "silent")
        split_silent += sum(1 for item in row["items"] if item["role"] == "split" and item["outcome"] == "silent")
        if row["wrong"] or row["extra"] or row["near_misses_reported"] or row["decoys_reported"] or silent:
            failed.append(f"{name}: wrong {row['wrong']}, extra {row['extra']}, near misses reported "
                          f"{row['near_misses_reported']}, decoys reported {row['decoys_reported']}, silent inside "
                          f"one page {silent}")
    detail = (f"{len(finders) - len(failed)} of {len(finders)} finders meet it; {split_silent} silent among the "
              "artefacts split across pages (counted and accepted)")
    return not failed, detail + ("; " + "; ".join(failed) if failed else "")


def _share(part: int, whole: int) -> str:
    return f"{part}/{whole}" + (f" ({part / whole * 100:.1f}%)" if whole else " (n/a)")


def accuracy_markdown(result: dict) -> str:
    lines = [
        "# Measured accuracy per finder, on the synthetic corpus",
        "",
        f"- Tool: {result['tool']} (commit {result.get('commit', 'unknown')})",
        f"- Generated (UTC): {result['generated_utc']}",
        f"- Evidence class: synthetic; corpus seed {result['seed']}",
        "",
    ]
    sealed = result.get("sealed_seeds")
    if sealed:
        lines[4] = (f"- Evidence class: synthetic; {sealed['count']} sealed seeds from commit {sealed['commit']} "
                    f"(is that commit the running code: {sealed['commit_is_the_running_code']})")
        lines += [sealed["rule"], "", "Seeds: " + ", ".join(str(seed) for seed in sealed["seeds"]) + ".", "",
                  "The counts below are added up over the seeds. Each seed's own table is in its folder.", ""]
    lines += [
        "Precision is right / (right + wrong + extra + near misses reported). Recall is right / planted. Both are",
        "shares on this synthetic corpus, with their counts.",
        "",
        "| Finder | Planted | Right | Wrong | Silent | Extra | Near misses reported | Decoys reported | Precision | Recall |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, row in result["finders"].items():
        lines.append(
            f"| {FINDER_LABELS.get(name, name)} | {row['planted']} | {row['right']} | {row['wrong']} | {row['silent']} | {row['extra']} | "
            f"{row['near_misses_reported']}/{row['near_misses']} | {row['decoys_reported']}/{row['decoys']} | "
            f"{_share(row['true_positives'], row['true_positives'] + row['false_positives'])} | {_share(row['right'], row['planted'])} |"
        )
    lines += ["", "## Items that were not right", "", "| Finder | Item | Kind | Layout | Encoding | Invalid field | Outcome |", "|---|---|---|---|---|---|---|"]
    for name, row in result["finders"].items():
        for item in row["items"]:
            if item["outcome"] not in ("right", "not reported"):
                lines.append(f"| {name} | {item['id']} | {item['role']} | {item['layout']} | {item['encoding']} | {item['invalid']} | {item['outcome']} |")
    lines += ["", "## Limits", ""] + [f"- {limit}" for limit in result["limits"]] + [""]
    return "\n".join(lines)


def write_accuracy(result: dict, out: str | Path) -> None:
    """Write accuracy.json, accuracy.md, accuracy.csv (one row per finder) and accuracy_items.csv (one row per label)."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "accuracy.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out / "accuracy.md").write_text(accuracy_markdown(result), encoding="utf-8")
    with open(out / "accuracy.csv", "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=ACCURACY_FIELDS)
        writer.writeheader()
        for name, row in result["finders"].items():
            writer.writerow(csv_safe_row({"finder": name, **{key: "" if row[key] is None else row[key] for key in ACCURACY_FIELDS[1:]}}))
    with open(out / "accuracy_items.csv", "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=ITEM_FIELDS)
        writer.writeheader()
        for name, row in result["finders"].items():
            for item in row["items"]:
                writer.writerow(csv_safe_row({"finder": name, "id": item["id"], "role": item["role"], "layout": item["layout"],
                                              "encoding": item["encoding"], "invalid": item["invalid"],
                                              "address_hex": f"{item['address']:#x}", "outcome": item["outcome"]}))
