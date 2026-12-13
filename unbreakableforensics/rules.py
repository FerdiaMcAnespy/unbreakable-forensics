"""Counting rules (a) and (b) for planted SMS in plain search (protocol decisions 9 and 10).

What it answers
---------------
For each planted SMS in a trial manifest, is the message's token, sender or
send time found by plain search (8-bit ASCII and UTF-16LE), and does that hit
count for that message?

* Rule (a): any plain-search hit of the sender or a time value counts, with no
  tie to the message.
* Rule (b), the main rule: a sender or time hit counts only if a plain-search
  hit of the same message's token starts in the same 4 KiB physical page
  (physical address divided by 4,096, rounded down).

Time values (decision 10) are the whole seconds from ``window`` seconds before
to ``window`` seconds after the planted second, as 10-digit Unix seconds. Ten
digits also match the start of a 13-digit millisecond value, so each time hit
is classified by the whole run of digits it sits in, read from the image.

What it does not do
-------------------
It reads only plain text. It does not decode PDUs (``unbreakableforensics sms`` does),
follow references from one page to another, or attribute a hit to an app. It
does not decide H1: that needs these results next to those of the
representation-aware search. Hits are reported by address and number only;
no surrounding text is written out, because an image may hold text copied
from the examiner's computer.
"""

from __future__ import annotations

import csv
import datetime as dt
import os
from pathlib import Path

from .lime import DEFAULT_CHUNK, DEFAULT_OVERLAP, MemoryImage
from .report import csv_safe_row

PAGE = 4096
DEFAULT_WINDOW = 5
SMS_CATEGORY = "sms_received"
ENCODINGS = ("ascii", "utf-16le")

HIT_FIELDS = [
    "message",
    "kind",
    "value",
    "encoding",
    "address_hex",
    "page_hex",
    "offset_s",
    "full_number",
    "number_class",
    "same_page_as_token",
]


def _second(planted_utc: str) -> int:
    """The planted second as Unix seconds (fractions dropped)."""
    when = dt.datetime.fromisoformat(planted_utc.replace("Z", "+00:00"))
    if when.tzinfo is None:
        raise ValueError(f"planted_utc {planted_utc!r} has no time zone")
    return int(when.timestamp() // 1)


def sms_messages(manifest: dict) -> list[dict]:
    """The planted SMS artefacts, each with its token, sender and planted second."""
    messages = []
    for artefact in manifest.get("artefacts", []):
        if artefact.get("category") != SMS_CATEGORY or not artefact.get("planted"):
            continue
        if not artefact.get("planted_utc"):
            raise ValueError(f"{artefact.get('id')}: planted but no planted_utc in the manifest")
        messages.append(
            {
                "id": artefact["id"],
                "token": artefact["token"],
                "sender": artefact["number"],
                "second": _second(artefact["planted_utc"]),
                "planted_utc": artefact["planted_utc"],
            }
        )
    return messages


def _needles(messages: list[dict], window: int) -> dict[str, list[tuple[str, str, str, int | None]]]:
    """Map each searched string to (message, kind, value, offset) entries."""
    needles: dict[str, list] = {}
    for m in messages:
        needles.setdefault(m["token"], []).append((m["id"], "token", m["token"], None))
        needles.setdefault(m["sender"], []).append((m["id"], "sender", m["sender"], None))
        for offset in range(-window, window + 1):
            value = str(m["second"] + offset)
            needles.setdefault(value, []).append((m["id"], "time", value, offset))
    return needles


def _digit_run(data: bytes, start: int, length: int, width: int) -> str:
    """The whole run of decimal digits around a hit, in ASCII or UTF-16LE."""
    def digit_at(i: int) -> bool:
        if i < 0 or i + width > len(data):
            return False
        if width == 2 and data[i + 1] != 0:
            return False
        return 0x30 <= data[i] <= 0x39

    left = start
    while digit_at(left - width):
        left -= width
    right = start + length
    while digit_at(right):
        right += width
    return data[left:right:width].decode("ascii")


def classify_number(full: str, value: str) -> str:
    """Decision 10: what the whole number a time hit sits in looks like."""
    if full == value:
        return "seconds (10 digits)"
    if len(full) == 13 and full.startswith(value):
        return "milliseconds, whole second" if full.endswith("000") else "milliseconds, not a whole second"
    return "inside a longer or different number"


def _hits_at(chunk, data: bytes, start: int, raw: bytes, width: int, encoding: str, entries) -> list[dict]:
    address = chunk.address + start
    out = []
    for message, kind, value, offset in entries:
        hit = {
            "message": message,
            "kind": kind,
            "value": value,
            "encoding": encoding,
            "address": address,
            "page": address // PAGE,
            "offset_s": offset,
            "full_number": "",
            "number_class": "",
        }
        if kind == "time":
            full = _digit_run(data, start, len(raw), width)
            hit["full_number"] = full
            hit["number_class"] = classify_number(full, value)
        out.append(hit)
    return out


def find_hits(
    image: MemoryImage,
    messages: list[dict],
    window: int = DEFAULT_WINDOW,
    chunk_size: int = DEFAULT_CHUNK,
    overlap: int = DEFAULT_OVERLAP,
) -> list[dict]:
    """Every plain-search hit of every token, sender and time value, once each."""
    needles = _needles(messages, window)
    # Fast search: bytes.find on a few anchors, then a check of each value at
    # each anchor hit. Tokens and senders are their own anchors; the time
    # values of one message share a long common prefix, which is the anchor.
    groups: dict[str, set[str]] = {}
    for m in messages:
        groups.setdefault(m["token"], set()).add(m["token"])
        groups.setdefault(m["sender"], set()).add(m["sender"])
        times = [str(m["second"] + offset) for offset in range(-window, window + 1)]
        groups.setdefault(os.path.commonprefix(times), set()).update(times)
    hits = []
    for chunk in image.iter_chunks(chunk_size, overlap):
        data = chunk.data
        for encoding, width, codec in (("ascii", 1, "ascii"), ("utf-16le", 2, "utf-16-le")):
            for anchor, values in groups.items():
                raw_anchor = anchor.encode(codec)
                encoded = [(v, v.encode(codec)) for v in sorted(values)]
                start = data.find(raw_anchor)
                while start != -1:
                    if chunk.owns(start):
                        for needle, raw in encoded:
                            if data.startswith(raw, start):
                                hits.extend(_hits_at(chunk, data, start, raw, width, encoding, needles[needle]))
                    start = data.find(raw_anchor, start + 1)
    hits.sort(key=lambda h: (h["message"], h["kind"], h["address"], h["encoding"], h["value"]))
    return hits


def apply_rules(messages: list[dict], hits: list[dict]) -> list[dict]:
    """Per message: counts, and whether sender and time are found under rules (a) and (b)."""
    results = []
    for m in messages:
        mine = [h for h in hits if h["message"] == m["id"]]
        token_pages = {h["page"] for h in mine if h["kind"] == "token"}
        for h in mine:
            h["same_page_as_token"] = h["kind"] != "token" and h["page"] in token_pages

        def count(kind: str, rule_b: bool = False, planted_second: bool = False) -> int:
            return sum(
                1
                for h in mine
                if h["kind"] == kind
                and (not rule_b or h["same_page_as_token"])
                and (not planted_second or h["offset_s"] == 0)
            )

        results.append(
            {
                "message": m["id"],
                "token": m["token"],
                "sender": m["sender"],
                "planted_utc": m["planted_utc"],
                "planted_second": m["second"],
                "token_hits": count("token"),
                "token_pages": len(token_pages),
                "sender_hits_a": count("sender"),
                "sender_hits_b": count("sender", rule_b=True),
                "time_hits_a": count("time"),
                "time_hits_b": count("time", rule_b=True),
                "time_hits_a_planted_second": count("time", planted_second=True),
                "time_hits_b_planted_second": count("time", rule_b=True, planted_second=True),
                "sender_found_a": count("sender") > 0,
                "sender_found_b": count("sender", rule_b=True) > 0,
                "time_found_a": count("time") > 0,
                "time_found_b": count("time", rule_b=True) > 0,
            }
        )
    return results


def overlapping_windows(messages: list[dict], window: int) -> list[tuple[str, str]]:
    """Pairs of messages whose time windows overlap, so a hit could count for both."""
    pairs = []
    for i, a in enumerate(messages):
        for b in messages[i + 1 :]:
            if abs(a["second"] - b["second"]) <= 2 * window:
                pairs.append((a["id"], b["id"]))
    return pairs


def evaluate(image: MemoryImage, manifest: dict, window: int = DEFAULT_WINDOW) -> dict:
    if window < 0:
        raise ValueError("--window must be 0 or more")
    messages = sms_messages(manifest)
    if not messages:
        raise ValueError(f"the manifest has no planted {SMS_CATEGORY} artefact")
    hits = find_hits(image, messages, window)
    results = apply_rules(messages, hits)
    return {
        "trial": manifest.get("trial"),
        "window_s": window,
        "page_bytes": PAGE,
        "encodings": list(ENCODINGS),
        "overlapping_windows": overlapping_windows(messages, window),
        "messages": results,
        "hits": hits,
    }


def _yes(value: bool) -> str:
    return "yes" if value else "no"


def rules_markdown(result: dict) -> str:
    lines = [
        f"# Counting rules (a) and (b): trial {result.get('trial')}",
        "",
        f"- Tool: {result.get('tool', '')}",
        f"- Image SHA-256: `{result.get('image_sha256', '')}`" + (" (unchanged)" if result.get("integrity", {}).get("unchanged") else ""),
        f"- Manifest SHA-256: `{result.get('manifest_sha256', '')}`",
        f"- Plain search: ASCII and UTF-16LE. Time window: planted second plus or minus {result['window_s']} s, as 10-digit Unix seconds. Page: {result['page_bytes']} bytes.",
        "- Rule (a): any hit counts. Rule (b), the main rule: a sender or time hit counts only if a hit of the same message's token starts in the same page.",
        "",
        "| Message | Token hits (pages) | Sender (a) | Sender (b) | Time (a) | Time (b) | Time at the planted second (a) / (b) |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in result["messages"]:
        lines.append(
            f"| {r['message']} | {r['token_hits']} ({r['token_pages']}) | {_yes(r['sender_found_a'])}, {r['sender_hits_a']} | {_yes(r['sender_found_b'])}, {r['sender_hits_b']} "
            f"| {_yes(r['time_found_a'])}, {r['time_hits_a']} | {_yes(r['time_found_b'])}, {r['time_hits_b']} | {r['time_hits_a_planted_second']} / {r['time_hits_b_planted_second']} |"
        )
    times = [h for h in result["hits"] if h["kind"] == "time"]
    lines += ["", "## Time hits by the number they sit in", ""]
    if times:
        lines += ["| Message | Address | Offset (s) | Whole number | Class | Same page as token |", "|---|---|---|---|---|---|"]
        for h in times:
            lines.append(f"| {h['message']} | `{h['address']:#x}` | {h['offset_s']:+d} | `{h['full_number']}` | {h['number_class']} | {_yes(h['same_page_as_token'])} |")
    else:
        lines.append("None.")
    if result["overlapping_windows"]:
        lines += ["", "Warning: these messages' time windows overlap, so a time hit may count for both: " + ", ".join(f"{a} and {b}" for a, b in result["overlapping_windows"]) + "."]
    lines += [
        "",
        "## Limits",
        "",
        "- Plain search only; the PDU's own time stamp is read by `unbreakableforensics sms`, not here.",
        "- Rule (b) cannot follow a reference from one page to another, so it can make plain search look weaker than an examiner reading structures by hand; rule (a) shows how large that effect is.",
        "- A hit's page is the page where it starts. A value that crosses a page edge is counted in the first page.",
        "- This is one side of H1 only. H1 also needs the representation-aware results for the same image.",
        "",
    ]
    return "\n".join(lines)


def write_hits_csv(result: dict, path: str | Path) -> None:
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=HIT_FIELDS)
        writer.writeheader()
        for h in result["hits"]:
            writer.writerow(
                csv_safe_row({
                    "message": h["message"],
                    "kind": h["kind"],
                    "value": h["value"],
                    "encoding": h["encoding"],
                    "address_hex": f"{h['address']:#x}",
                    "page_hex": f"{h['page'] * PAGE:#x}",
                    "offset_s": "" if h["offset_s"] is None else h["offset_s"],
                    "full_number": h["full_number"],
                    "number_class": h["number_class"],
                    "same_page_as_token": "" if h["kind"] == "token" else _yes(h["same_page_as_token"]),
                })
            )
