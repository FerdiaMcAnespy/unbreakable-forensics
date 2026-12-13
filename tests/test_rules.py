"""Counting rules (a) and (b) for planted SMS (protocol decisions 9 and 10).

All values are fictional: tokens are made up and the senders are in Ofcom's
drama range (07700 900xxx).
"""

import csv
import json

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.lime import MemoryImage, write_lime
from unbreakableforensics.rules import PAGE, classify_number, evaluate, sms_messages

BASE = 0x40000000
# 2026-11-04T23:05:13Z, the second P1's A01 was planted
SECOND = 1793833513


def manifest(*messages):
    artefacts = []
    for i, (token, number, utc) in enumerate(messages, 1):
        artefacts.append(
            {
                "id": f"A{i:02d}",
                "category": "sms_received",
                "value": f"LRSMS {token} meet at the cafe at noon",
                "token": token,
                "number": number,
                "planted": True,
                "planted_utc": utc,
            }
        )
    artefacts.append({"id": "A99", "category": "sms_received", "value": "LRSMS NOTSENT0 x", "token": "NOTSENT0", "number": "07700900999", "planted": False})
    artefacts.append({"id": "A50", "category": "url", "value": "https://example.org/?limereport=abc", "token": "abc", "planted": True, "planted_utc": "2026-11-04T23:00:00Z"})
    return {"schema": "limereport-manifest/1", "trial": "T-RULES", "artefacts": artefacts}


def image(tmp_path, pages: int, placements, name="rules.lime"):
    data = bytearray(pages * PAGE)
    for at, raw in placements:
        data[at : at + len(raw)] = raw
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(data))])
    return path


ONE = manifest(("R9KD5U2D", "07700900858", "2026-11-04T23:05:13Z"))


def test_planted_sms_only_and_the_planted_second():
    two = manifest(("R9KD5U2D", "07700900858", "2026-11-04T23:05:13.900000+00:00"), ("A8F3M9XJ", "07700900070", "2026-11-04T23:05:17Z"))
    got = [(m["id"], m["token"], m["sender"], m["second"]) for m in sms_messages(two)]
    assert got == [("A01", "R9KD5U2D", "07700900858", SECOND), ("A02", "A8F3M9XJ", "07700900070", SECOND + 4)]


def test_number_classes():
    assert classify_number("1793833513", "1793833513") == "seconds (10 digits)"
    assert classify_number("1793833513000", "1793833513") == "milliseconds, whole second"
    assert classify_number("1793833517019", "1793833517") == "milliseconds, not a whole second"
    assert classify_number("41793833513", "1793833513") == "inside a longer or different number"


def test_rule_a_counts_any_hit_and_rule_b_needs_the_token_in_the_same_page(tmp_path):
    path = image(
        tmp_path,
        4,
        [
            # page 0: token, sender and the planted second in milliseconds (counts under both)
            (100, b"LRSMS R9KD5U2D meet at the cafe at noon"),
            (400, b"07700900858"),
            (800, b"1793833513000"),
            # page 2: sender and a time 4 s later, UTF-16LE, no token (rule (a) only)
            (2 * PAGE + 10, "07700900858".encode("utf-16-le")),
            (2 * PAGE + 200, "1793833517019".encode("utf-16-le")),
            # page 3: a time outside the window, and one at +5 s inside a longer number
            (3 * PAGE + 10, b"1793833507"),
            (3 * PAGE + 100, b"x41793833518x"),
        ],
    )
    result = evaluate(MemoryImage(path), ONE)
    (r,) = result["messages"]
    assert (r["token_hits"], r["token_pages"]) == (1, 1)
    assert (r["sender_hits_a"], r["sender_hits_b"]) == (2, 1)
    assert (r["time_hits_a"], r["time_hits_b"]) == (3, 1)
    assert (r["time_hits_a_planted_second"], r["time_hits_b_planted_second"]) == (1, 1)
    assert r["sender_found_b"] and r["time_found_b"]
    times = [(h["address"] - BASE, h["encoding"], h["offset_s"], h["full_number"], h["number_class"], h["same_page_as_token"]) for h in result["hits"] if h["kind"] == "time"]
    # -6 s (1793833507) is outside the window, so it is not a hit
    assert times == [
        (800, "ascii", 0, "1793833513000", "milliseconds, whole second", True),
        (2 * PAGE + 200, "utf-16le", 4, "1793833517019", "milliseconds, not a whole second", False),
        (3 * PAGE + 102, "ascii", 5, "41793833518", "inside a longer or different number", False),
    ]


def test_window_edges(tmp_path):
    path = image(tmp_path, 1, [(10, b"1793833508"), (40, b"1793833518"), (80, b"1793833507"), (120, b"1793833519")])
    hits = evaluate(MemoryImage(path), ONE)["hits"]
    assert sorted(h["offset_s"] for h in hits if h["kind"] == "time") == [-5, 5]
    hits = evaluate(MemoryImage(path), ONE, window=0)["hits"]
    assert [h for h in hits if h["kind"] == "time"] == []


def test_time_inside_a_longer_number_is_found_and_classified(tmp_path):
    path = image(tmp_path, 1, [(10, b"LRSMS R9KD5U2D"), (100, b"991793833513")])
    (hit,) = [h for h in evaluate(MemoryImage(path), ONE)["hits"] if h["kind"] == "time"]
    assert (hit["address"] - BASE, hit["full_number"], hit["number_class"], hit["same_page_as_token"]) == (102, "991793833513", "inside a longer or different number", True)


def test_token_in_another_page_does_not_count_under_rule_b(tmp_path):
    path = image(tmp_path, 2, [(PAGE - 8, b"07700900858"), (PAGE + 4, b"LRSMS R9KD5U2D")])
    (r,) = evaluate(MemoryImage(path), ONE)["messages"]
    # the sender starts in page 0 and runs into page 1; its page is where it starts
    assert (r["sender_hits_a"], r["sender_hits_b"]) == (1, 0)


def test_hits_across_a_chunk_edge_are_found_once(tmp_path):
    path = image(tmp_path, 4, [(PAGE * 2 - 5, b"1793833513000")])
    from unbreakableforensics.rules import find_hits

    messages = sms_messages(ONE)
    hits = find_hits(MemoryImage(path), messages, chunk_size=2 * PAGE, overlap=512)
    assert [(h["address"] - BASE, h["full_number"]) for h in hits if h["kind"] == "time"] == [(2 * PAGE - 5, "1793833513000")]


def test_overlapping_windows_are_warned(tmp_path):
    close = manifest(("R9KD5U2D", "07700900858", "2026-11-04T23:05:13Z"), ("A8F3M9XJ", "07700900070", "2026-11-04T23:05:17Z"))
    path = image(tmp_path, 1, [])
    result = evaluate(MemoryImage(path), close)
    assert result["overlapping_windows"] == [("A01", "A02")]


def test_no_planted_sms_is_an_error(tmp_path):
    path = image(tmp_path, 1, [])
    with pytest.raises(ValueError, match="no planted sms_received"):
        evaluate(MemoryImage(path), {"schema": "limereport-manifest/1", "artefacts": []})


def test_cli_writes_outputs_and_refuses_a_used_folder(tmp_path, capsys):
    path = image(tmp_path, 2, [(100, b"LRSMS R9KD5U2D"), (300, b"07700900858"), (500, b"1793833513")])
    m = tmp_path / "manifest.json"
    m.write_text(json.dumps(ONE), encoding="utf-8")
    out = tmp_path / "rules out"
    assert main(["rules", str(path), "--manifest", str(m), "--out", str(out)]) == 0
    printed = capsys.readouterr().out
    assert "A01: token 1; sender (a) 1, (b) 1; time (a) 1, (b) 1" in printed
    result = json.loads((out / "rules.json").read_text(encoding="utf-8"))
    assert result["integrity"]["unchanged"] and result["window_s"] == 5
    assert "| A01 | 1 (1) | yes, 1 | yes, 1 | yes, 1 | yes, 1 | 1 / 1 |" in (out / "rules.md").read_text(encoding="utf-8")
    with open(out / "rules_hits.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert [(r["kind"], r["same_page_as_token"]) for r in rows] == [("sender", "yes"), ("time", "yes"), ("token", "")]
    assert main(["rules", str(path), "--manifest", str(m), "--out", str(out)]) != 0


def test_fast_search_matches_a_brute_force_search(tmp_path):
    import random

    from unbreakableforensics.rules import _needles, find_hits

    rng = random.Random(5)
    two = manifest(("R9KD5U2D", "07700900858", "2026-11-04T23:05:13Z"), ("A8F3M9XJ", "07700900070", "2026-11-04T23:05:25Z"))
    messages = sms_messages(two)
    values = sorted(_needles(messages, 5))
    data = bytearray(rng.randbytes(64 * PAGE))
    for _ in range(300):
        value = rng.choice(values)
        raw = value.encode("utf-16-le") if rng.random() < 0.5 else value.encode("ascii") + rng.choice([b"", b"000", b"019"])
        at = rng.randrange(len(data) - len(raw))
        data[at : at + len(raw)] = raw
    path = image(tmp_path, 64, [(0, bytes(data))])
    got = sorted((h["address"] - BASE, h["encoding"], h["value"], h["message"], h["kind"]) for h in find_hits(MemoryImage(path), messages, chunk_size=8 * PAGE, overlap=512))
    expected = []
    for value, entries in _needles(messages, 5).items():
        for encoding, raw in (("ascii", value.encode("ascii")), ("utf-16le", value.encode("utf-16-le"))):
            at = data.find(raw)
            while at != -1:
                expected += [(at, encoding, v, msg, kind) for msg, kind, v, _ in entries]
                at = data.find(raw, at + 1)
    assert got == sorted(expected) and len(got) > 250


def test_cli_refuses_a_manifest_without_planted_sms_and_leaves_no_folder(tmp_path, capsys):
    path = image(tmp_path, 1, [])
    m = tmp_path / "manifest.json"
    m.write_text(json.dumps({"schema": "limereport-manifest/1", "artefacts": []}), encoding="utf-8")
    out = tmp_path / "out"
    assert main(["rules", str(path), "--manifest", str(m), "--out", str(out)]) != 0
    assert "no planted sms_received" in capsys.readouterr().err
    assert not out.exists()
    assert main(["rules", str(path), "--manifest", str(m), "--out", str(out), "--window", "-1"]) != 0
    assert not out.exists()
