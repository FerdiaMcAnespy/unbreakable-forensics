"""Validation suite: build synthetic fixtures, run every check, write a report.

Acceptance criteria are fixed in advance, as the Forensic Science
Regulator's validation guidance expects (requirements, acceptance criteria,
then results). Passing proves the parser behaves on synthetic data. It says
nothing about recall on a real phone; that is what the device trials are for.

Checks V17 to V23 and the assessment per criterion (``assessment.md``) are in validate_pack.py.
"""

from __future__ import annotations

import json
import os
import platform
import subprocess
import tempfile
import time
from pathlib import Path

from . import tool_id
from .carve import carve
from .caselog import utc_now
from .integrity import check_sidecars, hash_file
from .lime import LimeFormatError, MemoryImage
from .patterns import builtin_patterns, check_examples, keyword_patterns
from .quality import assess
from .scanner import AVAILABLE_ENCODINGS, scan
from .score import score_image
from .sms_pdu import find_deliver
from .synth import build_fixture, to_padded, to_raw
from .synth_sms import build_sms_fixture
from . import jsonfile

SMALL_CHUNK = 8 * 1024
SMALL_OVERLAP = 2 * 1024
NOISE_BYTES = 16 * 1024 * 1024
LOW_RANGES = ((0x10000, 0x40000), (0x60000, 0x30000))


def _git_commit() -> str:
    try:
        here = Path(__file__).resolve().parent
        out = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=here, capture_output=True, text=True, timeout=10)
        commit = out.stdout.strip()
        if not commit:
            return "unknown"
        # Uncommitted changes to the package mean the report does not describe that commit exactly.
        status = subprocess.run(["git", "status", "--porcelain", "--", "."], cwd=here, capture_output=True, text=True, timeout=10)
        return commit + ("+uncommitted changes" if status.stdout.strip() else "")
    except Exception:
        return "unknown"


def _check(results: list, check_id: str, requirement: str, passed: bool, detail: str) -> None:
    results.append({"id": check_id, "requirement": requirement, "result": "pass" if passed else "FAIL", "detail": detail})


def run_validation(work_dir: str | Path, seed: int = 2026, seeds_commit: str | None = None) -> dict:
    work = Path(work_dir)
    work.mkdir(parents=True, exist_ok=True)
    checks: list[dict] = []
    started = time.monotonic()

    failures = check_examples(builtin_patterns(include_optional=True))
    _check(checks, "V01", "Every built-in pattern behaves on its documented examples", not failures, "; ".join(failures) or "all examples behaved")

    seeded_path = work / "fixture.lime"
    manifest = build_fixture(seeded_path, seed=seed)
    image = MemoryImage(seeded_path)
    expected = [(r["start"], r["end"]) for r in manifest["ranges"]]
    found = [(r.start, r.end) for r in image.ranges]
    _check(checks, "V02", "Range headers parse to the planted ranges", expected == found and not image.warnings, f"{len(found)} ranges; warnings: {image.warnings or 'none'}")

    before = hash_file(seeded_path, ("sha256", "md5"))
    mtime_before = os.stat(seeded_path).st_mtime_ns
    default_score = score_image(image, manifest)
    small_score = score_image(image, manifest, chunk_size=SMALL_CHUNK, overlap=SMALL_OVERLAP)
    s = default_score["summary"]
    _check(checks, "V03", "Literal recall of planted values is 100% (exact address and encoding)", s["at_expected_address"] == s["planted"], f"{s['at_expected_address']}/{s['planted']} at the planted address")
    _check(checks, "V04", "Pattern recall of eligible seeds is 100% with exact spans", s["pattern_exact"] == s["pattern_eligible"] > 0, f"{s['pattern_exact']}/{s['pattern_eligible']} exact")

    def hit_set(**kwargs) -> list[tuple]:
        return [(h.pattern, h.encoding, h.address, h.length, h.value) for h in scan(image, builtin_patterns(), **kwargs)]

    default_hits = hit_set()
    small_hits = hit_set(chunk_size=SMALL_CHUNK, overlap=SMALL_OVERLAP)
    duplicates = len(small_hits) - len(set(small_hits))
    ss = small_score["summary"]
    _check(
        checks,
        "V05",
        "Results do not depend on chunk size (8 KiB chunks give the identical hit set, with no duplicates at chunk edges)",
        sorted(default_hits) == sorted(small_hits) and not duplicates and ss["pattern_exact"] == s["pattern_exact"] and ss["at_expected_address"] == s["at_expected_address"],
        f"{len(default_hits)} hits with 16 MiB chunks, {len(small_hits)} with 8 KiB chunks, identical={sorted(default_hits) == sorted(small_hits)}, duplicates={duplicates}",
    )
    _check(checks, "V06", "No decoy value is found", s["decoys_found"] == 0, f"{s['decoys_found']}/{s['decoys']} decoys found")
    _check(checks, "V07", "No pattern hit falls outside a planted span on the seeded fixture", s["false_positive_hits"] == 0, f"{s['false_positive_hits']} hits outside planted spans")

    blank_path = work / "blank.lime"
    build_fixture(blank_path, seed=seed, blank=True)
    blank_hits = [hit for hit in scan(MemoryImage(blank_path), builtin_patterns())]
    _check(checks, "V08", "The blank fixture (same background, no seeds) gives no pattern hits", not blank_hits, f"{len(blank_hits)} hits" + (f", e.g. {blank_hits[0].pattern} {blank_hits[0].value!r}" if blank_hits else ""))

    carved = carve(image, work / "carved")
    by_address = {item["address"]: item for item in carved["items"]}
    image_checks = []
    for planted in manifest["images"]:
        got = by_address.get(planted["address"])
        if planted["expected"] == "complete":
            ok = bool(got) and got["status"] in ("complete", "structure complete") and got["sha256"] == planted["sha256"]
        else:
            ok = bool(got) and got["status"] == "truncated"
        image_checks.append((planted["id"], planted["expected"], got["status"] if got else "not found", ok))
    planted_addresses = {p["address"] for p in manifest["images"]}
    extra_complete = [i for i in carved["items"] if i["status"] in ("complete", "structure complete") and i["address"] not in planted_addresses]
    _check(
        checks,
        "V09",
        "Carving recovers intact PNG and JPEG byte-for-byte and reports the split PNG as truncated",
        all(ok for *_, ok in image_checks) and not extra_complete,
        "; ".join(f"{i} expected {e}, got {g}" for i, e, g, _ in image_checks) + f"; unexpected complete carves: {len(extra_complete)}",
    )

    clean_quality = assess(image, samples=64, seed=1)
    decayed_path = work / "decayed.lime"
    decayed_manifest = build_fixture(decayed_path, seed=seed, decay_range=2)
    decayed_image = MemoryImage(decayed_path)
    decayed_quality = assess(decayed_image, samples=64, seed=1)
    flagged_ranges = {page["range_index"] for page in decayed_quality["flagged_pages"]}
    range2 = next(r for r in decayed_quality["per_range"] if r["index"] == 2)
    _check(
        checks,
        "V10",
        "Quality triage flags no pages on the clean fixture, and flags only the decayed range (at least 90% of its sampled pages) when bits are set",
        clean_quality["bitrot_pages"] == 0 and flagged_ranges == {2} and range2["bitrot_pages"] >= 0.9 * range2["pages_examined"],
        f"clean: {clean_quality['bitrot_pages']} flagged; decayed: ranges {sorted(flagged_ranges)}, range 2 {range2['bitrot_pages']}/{range2['pages_examined']}",
    )
    decayed_score = score_image(decayed_image, decayed_manifest, with_patterns=False)
    inside = [r for r, a in zip(decayed_score["artefacts"], decayed_manifest["artefacts"], strict=True) if a["range_index"] == 2]
    outside = [r for r, a in zip(decayed_score["artefacts"], decayed_manifest["artefacts"], strict=True) if a["range_index"] != 2]
    _check(
        checks,
        "V11",
        "Seeds outside the decayed range are all still found (decay is reported, not silently mixed into recall)",
        all(r["found"] for r in outside),
        f"outside decayed range {sum(r['found'] for r in outside)}/{len(outside)}; inside {sum(r['found'] for r in inside)}/{len(inside)}",
    )

    low_path = work / "low.lime"
    low_manifest = build_fixture(low_path, seed=seed, ranges=LOW_RANGES)
    padded_path = work / "low.padded"
    raw_path = work / "low.raw"
    to_padded(low_path, padded_path)
    to_raw(low_path, raw_path)
    padded_score = score_image(MemoryImage(padded_path, fmt="padded"), low_manifest, with_patterns=False)["summary"]
    raw_manifest = jsonfile.loads(json.dumps(low_manifest))
    first_size = LOW_RANGES[0][1]
    for item in raw_manifest["artefacts"]:
        start = LOW_RANGES[item["range_index"]][0]
        item["address"] = (item["address"] - start) + (0 if item["range_index"] == 0 else first_size)
    raw_score = score_image(MemoryImage(raw_path, fmt="raw"), raw_manifest, with_patterns=False)["summary"]
    _check(
        checks,
        "V12",
        "Padded images keep physical addresses; raw images map to file offsets",
        padded_score["at_expected_address"] == padded_score["planted"] and raw_score["at_expected_address"] == raw_score["planted"],
        f"padded {padded_score['at_expected_address']}/{padded_score['planted']}, raw {raw_score['at_expected_address']}/{raw_score['planted']}",
    )

    truncated_path = work / "truncated.lime"
    cut = seeded_path.stat().st_size - 0x8000  # inside the last range
    with open(seeded_path, "rb") as source, open(truncated_path, "wb") as target:
        target.write(source.read(cut))
    try:
        MemoryImage(truncated_path)
        refused = False
    except LimeFormatError:
        refused = True
    lenient = MemoryImage(truncated_path, strict=False)
    lenient_score = score_image(lenient, manifest, with_patterns=False)
    readable = [r for r, a in zip(lenient_score["artefacts"], manifest["artefacts"], strict=True) if lenient.find_range(a["address"] + a["length"] - 1) is not None]
    _check(
        checks,
        "V13",
        "A truncated image is refused by default; --lenient reads the part present, warns, and still finds every seed in it",
        bool(refused and lenient.warnings and readable and all(r["found"] for r in readable)),
        f"refused={refused}; lenient warnings={len(lenient.warnings)}; seeds in readable part found {sum(r['found'] for r in readable)}/{len(readable)}",
    )

    after = hash_file(seeded_path, ("sha256", "md5"))
    sidecars = check_sidecars(seeded_path, after)
    _check(
        checks,
        "V14",
        "Analysis never changes the image (hash and modification time unchanged; LiME-style sidecar matches)",
        bool(before == after and os.stat(seeded_path).st_mtime_ns == mtime_before and sidecars and all(x["match"] for x in sidecars)),
        f"sha256 {after['sha256'][:16]}... unchanged={before == after}; sidecar match={[x['match'] for x in sidecars]}",
    )

    sms_checks = _sms_checks(work, seed)
    checks.extend(sms_checks["checks"])
    from . import validate_pack

    pack_checks, accuracy = validate_pack.run_checks(work, seeded_path, seed, seeds_commit)
    checks.extend(pack_checks)

    passed = all(c["result"] == "pass" for c in checks)
    return {
        "tool": tool_id(),
        "commit": _git_commit(),
        "generated_utc": utc_now(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "seed": seed,
        "fixture_sha256": before["sha256"],
        "fixture_bytes": seeded_path.stat().st_size,
        "passed": passed,
        "checks": checks,
        "score": default_score["summary"],
        "artefacts": default_score["artefacts"],
        "carving": carved["counts"],
        "quality_clean": {k: clean_quality[k] for k in ("pages_examined", "bitrot_pages", "flag_counts", "verdict")},
        "quality_decayed": {k: decayed_quality[k] for k in ("pages_examined", "bitrot_pages", "flag_counts", "verdict")},
        "sms": sms_checks["summary"],
        "accuracy": accuracy,
        "seconds": round(time.monotonic() - started, 2),
    }


def _sms_checks(work: Path, seed: int) -> dict:
    """V15 and V16: GSM 7-bit keyword search and SMS-DELIVER search on the SMS fixture."""
    import random

    checks: list[dict] = []
    path = work / "sms.lime"
    manifest = build_sms_fixture(path, seed=seed)
    image = MemoryImage(path)
    values = sorted({a["value"] for a in manifest["artefacts"]} | {d["value"] for d in manifest["decoys"]})
    patterns = keyword_patterns(values)

    def hits(**kwargs) -> list[tuple]:
        return sorted((h.value, h.encoding, h.address, h.length, h.bit_offset) for h in scan(image, patterns, AVAILABLE_ENCODINGS, **kwargs))

    default_hits = hits()
    small_hits = hits(chunk_size=SMALL_CHUNK, overlap=SMALL_OVERLAP)
    planted = {(a["value"], a["encoding"], a["address"], a["length"], a["bit_offset"]) for a in manifest["artefacts"]}
    decoys = {d["value"] for d in manifest["decoys"]}
    offsets = sorted({a["bit_offset"] for a in manifest["artefacts"] if a["encoding"] == "gsm7"})
    blank_path = work / "sms_blank.lime"
    blank_manifest = build_sms_fixture(blank_path, seed=seed, blank=True)
    blank_hits = list(scan(MemoryImage(blank_path), patterns, AVAILABLE_ENCODINGS))
    _check(
        checks,
        "V15",
        "GSM 7-bit keyword search finds every planted SMS text at its planted address, length and bit offset (all 8 offsets; packed, "
        "hexadecimal and UTF-16LE hexadecimal forms), finds no decoy, gives the same hits with 8 KiB chunks, and finds nothing in the blank SMS fixture",
        set(default_hits) == planted and len(default_hits) == len(planted) and default_hits == small_hits and offsets == list(range(8))
        and not decoys & {h[0] for h in default_hits} and not blank_hits,
        f"{len(planted & set(default_hits))}/{len(planted)} planted hits exact; extra hits {len(set(default_hits) - planted)}; "
        f"bit offsets {offsets}; 8 KiB chunks identical={default_hits == small_hits}; blank fixture hits {len(blank_hits)}",
    )

    candidates = list(find_deliver(image))
    got = sorted((c.address, c.form, c.pdu.sender, c.pdu.smsc, c.pdu.timestamp, c.pdu.text) for c in candidates)
    expected = sorted((m["address"], m["form"], m["sender"], m["smsc"], m["timestamp"], m["text"]) for m in manifest["sms"])
    small = sorted((c.address, c.form) for c in find_deliver(image, chunk_size=SMALL_CHUNK, overlap=SMALL_OVERLAP))
    blank_candidates = list(find_deliver(MemoryImage(blank_path)))
    noise_path = work / "noise.raw"
    noise_path.write_bytes(random.Random(seed).randbytes(NOISE_BYTES))
    clock = time.monotonic()
    noise_candidates = list(find_deliver(MemoryImage(noise_path, fmt="raw")))
    noise_seconds = time.monotonic() - clock
    _check(
        checks,
        "V16",
        "SMS-DELIVER search recovers every planted PDU (binary, hexadecimal text, UTF-16LE hexadecimal text) with the planted sender, "
        "service centre, time stamp and text, gives the same candidates with 8 KiB chunks, and finds none in the blank SMS fixture or in 16 MiB of random bytes",
        got == expected and small == sorted((m["address"], m["form"]) for m in manifest["sms"]) and not blank_candidates and not noise_candidates,
        f"{len(set(got) & set(expected))}/{len(expected)} PDUs exact; extra {len(set(got) - set(expected))}; blank {len(blank_candidates)}; "
        f"random 16 MiB {len(noise_candidates)} in {noise_seconds:.1f} s",
    )
    return {
        "checks": checks,
        "summary": {
            "fixture_sha256": manifest["image_sha256"],
            "blank_sha256": blank_manifest["image_sha256"],
            "planted_texts": len(planted),
            "planted_pdus": len(expected),
            "noise_bytes": NOISE_BYTES,
            "noise_candidates": len(noise_candidates),
            "noise_seconds": round(noise_seconds, 2),
        },
    }


def validation_markdown(result: dict) -> str:
    lines = [
        "# unbreakableforensics validation report",
        "",
        "Generated by `python -m unbreakableforensics validate`. Do not edit by hand; rerun the command.",
        "",
        f"- Tool: {result['tool']} (commit {result['commit']})",
        f"- Generated (UTC): {result['generated_utc']}",
        f"- Python {result['python']} on {result['platform']}",
        f"- Fixture seed {result['seed']}, {result['fixture_bytes']:,} bytes, SHA-256 `{result['fixture_sha256']}`",
        f"- SMS fixture (`unbreakableforensics synth --sms`, seed {result['seed']}) SHA-256 `{result['sms']['fixture_sha256']}`",
        f"- Overall: {'PASS' if result['passed'] else 'FAIL'} in {result['seconds']} s",
        "- The outcome for each acceptance criterion of the validation pack is in `assessment.md`, beside this file",
        "",
        "Scope: these checks use synthetic images built by `unbreakableforensics synth`. They show the parser and",
        "scanner behave as specified. They are not evidence of recall on a real device, and the SMS",
        "fixture says nothing about how often a real phone keeps SMS PDUs in RAM.",
        "",
        "## Checks",
        "",
        "| ID | Requirement | Result | Detail |",
        "|---|---|---|---|",
    ]
    for check in result["checks"]:
        detail = check["detail"].replace("|", "\\|")
        lines.append(f"| {check['id']} | {check['requirement']} | {check['result']} | {detail} |")
    s = result["score"]
    lines += [
        "",
        "## Seeded fixture by category",
        "",
        "| Category | Planted | Found | Pattern found |",
        "|---|---|---|---|",
    ]
    for name, row in sorted(s["by_category"].items()):
        pattern = f"{row['pattern_found']}/{row['pattern_eligible']}" if row["pattern_eligible"] else "keyword search"
        lines.append(f"| {name} | {row['planted']} | {row['found']} | {pattern} |")
    lines += ["", "## By planted encoding", "", "| Encoding | Planted | Found at address | Pattern found |", "|---|---|---|---|"]
    for name, row in sorted(s["by_encoding"].items()):
        lines.append(f"| {name} | {row['planted']} | {row['found']} | {row['pattern_found']} |")
    lines += [
        "",
        "## Quality triage",
        "",
        f"- Clean fixture: {result['quality_clean']['verdict']}",
        f"- Decayed fixture: {result['quality_decayed']['verdict']}",
        "",
        f"Carving counts: `{json.dumps(result['carving'], sort_keys=True)}`",
        "",
    ]
    return "\n".join(lines)


def write_validation(out_dir: str | Path, keep: str | Path | None = None, seed: int = 2026,
                     seeds_commit: str | None = None, test_results=()) -> dict:
    """Run every check and write validation.json, validation.md and assessment.md into ``out_dir``.

    ``seeds_commit`` makes the accuracy check use the sealed seeds of that commit hash. ``test_results`` are
    pytest ``--junitxml`` files, in which the tests each criterion names are looked up. Both are read, and a bad
    one refused, before any check runs."""
    from . import validate_pack
    from .score import seeds_from_commit

    if seeds_commit is not None:
        seeds_from_commit(seeds_commit)
    results = [validate_pack.read_test_results(path) for path in test_results]
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    if keep:
        result = run_validation(keep, seed, seeds_commit)
    else:
        with tempfile.TemporaryDirectory(prefix="limereport-validate-") as work:
            result = run_validation(work, seed, seeds_commit)
    result["test_results"] = [{"name": item["name"], "sha256": item["sha256"], "tests": len(item["tests"])}
                              for item in results]
    result["assessment"] = validate_pack.assess(result["checks"], results, result["accuracy"]["sealed_commit"])
    result["assessment_totals"] = validate_pack.totals(result["assessment"])
    (out / validate_pack.ASSESSMENT_FILE).write_text(validate_pack.assessment_markdown(result), encoding="utf-8")
    (out / "validation.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out / "validation.md").write_text(validation_markdown(result), encoding="utf-8")
    return result
