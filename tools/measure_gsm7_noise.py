"""Count chance GSM 7-bit packed matches in seeded random bytes or in an image.

unbreakableforensics refuses keywords shorter than ``MIN_SEPTETS`` (8) for the gsm7
encoding, because a short packed keyword fixes few bits and so matches by
chance more often. This script measures that chance rate instead of assuming
it. For seeded random keywords of 4 to 12 septets, at all 8 bit offsets, it
counts the places where the packed keyword matches bit for bit, using the
same core search and check as ``unbreakableforensics.scanner``. It does not change
``MIN_SEPTETS``: the variants for keywords below it are built here.

By default it searches seeded random bytes, where chance alone predicts the
count, so the table shows both. Memory is not random (zero pages, text,
repeated structures), so the count has to be repeated on the first clean
emulator image with ``--image`` before the choice of 8 septets is called
justified. The image is only read; nothing is written beside it, and its
path is not printed, not even in an error.

Only the binary packed form is measured. Random bytes almost never hold long
runs of hexadecimal digits, so the hexadecimal forms would show nothing.

Standard library and unbreakableforensics only. From the repository root:

    python tools/measure_gsm7_noise.py
    python tools/measure_gsm7_noise.py --mib 64 --seed 2026 --keywords 8 --json gsm7-noise.json
    python tools/measure_gsm7_noise.py --image emulator.lime --keywords 4
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import random
import string
import sys
import time
from pathlib import Path
from typing import Iterable

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # use the unbreakableforensics in this repository

from unbreakableforensics import __version__, gsm7  # noqa: E402
from unbreakableforensics.lime import DEFAULT_CHUNK, DEFAULT_OVERLAP, Chunk, LimeFormatError, MemoryImage  # noqa: E402

ALPHABET = string.ascii_letters + string.digits + " "  # each is one septet in the default alphabet
BITS_PER_GIB = 8 * 2**30


def variants(text: str) -> list[gsm7.PackedVariant]:
    """The 8 bit-offset forms of ``text``, built as ``gsm7.packed_variants`` builds them, at any length."""
    septets = tuple(gsm7.encode(text))
    found = []
    for bit_offset in range(8):
        packed = gsm7.pack(septets, bit_offset)
        lead = 1 if bit_offset else 0
        tail = 1 if (bit_offset + 7 * len(septets)) % 8 else 0
        found.append(gsm7.PackedVariant(text, septets, bit_offset, len(packed), lead, packed[lead : len(packed) - tail]))
    return found


def count_matches(chunk: Chunk, variant: gsm7.PackedVariant) -> tuple[int, int]:
    """(core matches, verified matches) that start in the part ``chunk`` owns, found as the scanner finds them."""
    data = chunk.data
    cores = verified = 0
    position = data.find(variant.core)
    while position != -1:
        start = position - variant.lead
        if chunk.owns(start):
            cores += 1
            if variant.matches(data, start):
                verified += 1
        position = data.find(variant.core, position + 1)
    return cores, verified


def random_chunk(size: int, seed: int) -> Chunk:
    """``size`` seeded random bytes as one chunk that owns every position."""
    data = random.Random(seed).randbytes(size)
    return Chunk(None, 0, data, 0, len(data))


def keywords(length: int, count: int, rng: random.Random) -> list[str]:
    """``count`` different keywords of ``length`` septets."""
    if count > len(ALPHABET) ** length:
        raise ValueError(f"cannot make {count} different keywords of {length} septets")
    chosen: dict[str, None] = {}
    while len(chosen) < count:
        chosen["".join(rng.choice(ALPHABET) for _ in range(length))] = None
    return list(chosen)


def measure(chunks: Iterable[Chunk], lengths: Iterable[int], per_length: int, seed: int, random_bytes: int | None = None) -> list[dict]:
    """One row per keyword length. With ``random_bytes``, also what chance alone predicts in that many random bytes."""
    rng = random.Random(seed)
    plan = []
    for length in lengths:
        if length < 3:
            raise ValueError("keywords shorter than 3 septets have empty cores at some bit offsets")
        texts = keywords(length, per_length, rng)
        plan.append((length, texts, [variant for text in texts for variant in variants(text)]))
    counts = [[0, 0] for _ in plan]
    for chunk in chunks:  # each chunk is read once and searched for every variant
        for total, (_, _, found) in zip(counts, plan):
            for variant in found:
                cores, verified = count_matches(chunk, variant)
                total[0] += cores
                total[1] += verified
    rows = []
    for (length, texts, found), (cores, verified) in zip(plan, counts):
        expected = None
        if random_bytes is not None:
            expected = sum(max(0, random_bytes - variant.span + 1) for variant in found) / 2 ** (7 * length)
        rows.append(
            {
                "septets": length,
                "bits_fixed": 7 * length,
                "keywords": texts,
                "shortest_core_octets": min(len(variant.core) for variant in found),
                "core_matches": cores,
                "verified_matches": verified,
                "expected_verified": expected,
                "expected_per_keyword_per_gib": BITS_PER_GIB / 2 ** (7 * length),
            }
        )
    return rows


def _number(value: float | None) -> str:
    return "-" if value is None else f"{value:.3g}"


def markdown(rows: list[dict]) -> str:
    lines = [
        "| Septets | Bits fixed | Keywords | Shortest core (octets) | Core matches | Verified matches | Expected verified | Expected per keyword per GiB if random |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| {row['septets']} | {row['bits_fixed']} | {len(row['keywords'])} | {row['shortest_core_octets']} | "
            f"{row['core_matches']} | {row['verified_matches']} | {_number(row['expected_verified'])} | "
            f"{_number(row['expected_per_keyword_per_gib'])} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Count chance GSM 7-bit packed matches in seeded random bytes or in an image.")
    parser.add_argument("--mib", type=int, default=64, help="MiB of random bytes (default 64)")
    parser.add_argument("--seed", type=int, default=2026, help="seed for the random bytes; the keywords use seed + 1 (default 2026)")
    parser.add_argument("--keywords", type=int, default=8, help="keywords per length (default 8)")
    parser.add_argument("--min-septets", type=int, default=4, help="shortest keyword (default 4, at least 3)")
    parser.add_argument("--max-septets", type=int, default=12, help="longest keyword (default 12)")
    parser.add_argument("--image", type=Path, help="search this LiME image instead of random bytes (read only)")
    parser.add_argument("--json", type=Path, help="also write the settings and rows to this JSON file")
    args = parser.parse_args(argv)
    if args.mib < 1 or args.keywords < 1:
        parser.error("--mib and --keywords must be at least 1")
    if not 3 <= args.min_septets <= args.max_septets:
        parser.error("--min-septets must be at least 3 and no more than --max-septets")

    started = time.perf_counter()
    if args.image:
        try:
            image = MemoryImage(args.image)
        except OSError as error:
            print(f"ERROR: cannot read the image: {error.strerror or 'unknown error'}", file=sys.stderr)
            return 2
        except ValueError as error:  # LimeFormatError included; its messages hold no path
            print(f"ERROR: {error}", file=sys.stderr)
            return 2
        searched = image.total_bytes
        source = f"{searched / 2**20:.1f} MiB in {len(image.ranges)} ranges of a {image.format} image"
        chunks: Iterable[Chunk] = image.iter_chunks(DEFAULT_CHUNK, DEFAULT_OVERLAP)
        random_bytes = None
    else:
        searched = random_bytes = args.mib * 2**20
        source = f"{args.mib} MiB of random bytes (seed {args.seed})"
        chunks = [random_chunk(random_bytes, args.seed)]
    lengths = range(args.min_septets, args.max_septets + 1)
    try:
        rows = measure(chunks, lengths, args.keywords, args.seed + 1, random_bytes)
    except LimeFormatError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    seconds = time.perf_counter() - started
    machine = {"system": platform.system(), "machine": platform.machine(), "python": platform.python_version(), "cpus": os.cpu_count()}
    print(f"{source}; {args.keywords} keywords per length (seed {args.seed + 1}); MIN_SEPTETS is {gsm7.MIN_SEPTETS} and unchanged")
    print(f"unbreakableforensics {__version__}; Python {machine['python']} on {machine['system']} {machine['machine']}, {machine['cpus']} CPUs; {seconds:.1f} s")
    print()
    print(markdown(rows))
    print()
    if random_bytes is None:
        print("Expected verified is not given for an image: memory is not random. The last column is the random-bytes rate, for comparison.")
    else:
        print("Expected verified: positions x 2^-(bits fixed), summed over keywords and bit offsets. Random bytes only.")
    if args.json:
        settings = {
            "source": "image" if args.image else "random bytes",
            "bytes_searched": searched,
            "seed": args.seed,
            "keyword_seed": args.seed + 1,
            "keywords_per_length": args.keywords,
            "min_septets_in_limereport": gsm7.MIN_SEPTETS,
            "unbreakableforensics": __version__,
        }
        report = {"settings": settings, "machine": machine, "seconds": round(seconds, 1), "rows": rows}
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
