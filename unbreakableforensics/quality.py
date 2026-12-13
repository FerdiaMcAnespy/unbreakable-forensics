"""Image-quality triage: look for signs of bit rot and empty captures.

MSAB's guidance on RAM dumps ("So you have a RAM dump, now what?", Lauder)
is to inspect pages at the start, middle and end of the dump and treat large
areas of set bits as a sign of bit rot. This module automates that check on
sampled pages (first, middle and last page of every range, plus seeded
random pages) and reports simple statistics per page:

* zero ratio and 0xFF ratio
* bit density: share of bits set to 1 (random data is about 0.5)
* Shannon entropy in bits per byte (compressed or encrypted data is near 8)

These are indicators for the examiner, not proof that an image is good or bad.
"""

from __future__ import annotations

import math
import random
from collections import Counter
from dataclasses import asdict, dataclass

from .lime import MemoryImage, MemoryRange

PAGE_SIZE = 4096
POPCOUNT = [bin(value).count("1") for value in range(256)]
THRESHOLDS = {"high_set_bits": 0.70, "mostly_ff": 0.50, "high_entropy": 7.8}
BITROT_FLAGS = ("high-set-bits", "mostly-ff")


@dataclass(frozen=True)
class PageStats:
    address: int
    range_index: int
    zero_ratio: float
    ff_ratio: float
    bit_density: float
    entropy: float
    flags: tuple[str, ...]

    def as_dict(self) -> dict:
        data = asdict(self)
        data["flags"] = list(self.flags)
        return data


def page_stats(data: bytes, address: int = 0, range_index: int = 0) -> PageStats:
    size = len(data)
    if size == 0:
        return PageStats(address, range_index, 0.0, 0.0, 0.0, 0.0, ("empty-read",))
    counts = Counter(data)
    zero = counts.get(0, 0) / size
    ff = counts.get(0xFF, 0) / size
    bits = sum(POPCOUNT[value] * count for value, count in counts.items()) / (8 * size)
    entropy = -sum((c / size) * math.log2(c / size) for c in counts.values())
    flags = []
    if zero == 1.0:
        flags.append("all-zero")
    if bits >= THRESHOLDS["high_set_bits"]:
        flags.append("high-set-bits")
    if ff >= THRESHOLDS["mostly_ff"]:
        flags.append("mostly-ff")
    if entropy >= THRESHOLDS["high_entropy"]:
        flags.append("high-entropy")
    return PageStats(address, range_index, round(zero, 4), round(ff, 4), round(bits, 4), round(entropy, 4), tuple(flags))


def _page_addresses(item: MemoryRange, page_size: int) -> int:
    return max(1, item.size // page_size)


def sample_pages(image: MemoryImage, samples: int = 64, seed: int = 1, page_size: int = PAGE_SIZE) -> list[tuple[MemoryRange, int]]:
    """First, middle and last page of each range plus ``samples`` seeded random pages."""
    chosen: dict[int, MemoryRange] = {}
    for item in image.ranges:
        pages = _page_addresses(item, page_size)
        for page in (0, pages // 2, pages - 1):
            chosen[item.start + page * page_size] = item
    total = sum(_page_addresses(item, page_size) for item in image.ranges)
    rng = random.Random(seed)
    for _ in range(samples):
        pick = rng.randrange(total)
        for item in image.ranges:
            pages = _page_addresses(item, page_size)
            if pick < pages:
                chosen[item.start + pick * page_size] = item
                break
            pick -= pages
    return sorted(((item, address) for address, item in chosen.items()), key=lambda pair: pair[1])


def assess(image: MemoryImage, samples: int = 64, seed: int = 1, full: bool = False, page_size: int = PAGE_SIZE) -> dict:
    """Return a JSON-ready quality summary."""
    if full:
        targets = [
            (item, item.start + offset)
            for item in image.ranges
            for offset in range(0, item.size, page_size)
        ]
    else:
        targets = sample_pages(image, samples, seed, page_size)
    pages = []
    with image.open_data() as handle:
        for item, address in targets:
            handle.seek(item.to_offset(address))
            length = min(page_size, item.end - address + 1)
            pages.append(page_stats(handle.read(length), address, item.index))
    examined = len(pages)
    flag_counts: Counter = Counter(flag for page in pages for flag in page.flags)
    bitrot = [page for page in pages if any(flag in BITROT_FLAGS for flag in page.flags)]
    per_range = []
    for item in image.ranges:
        in_range = [page for page in pages if page.range_index == item.index]
        rotten = [page for page in in_range if page in bitrot]
        per_range.append(
            {
                "index": item.index,
                "start": item.start,
                "pages_examined": len(in_range),
                "bitrot_pages": len(rotten),
                "zero_pages": sum(1 for page in in_range if "all-zero" in page.flags),
                "mean_bit_density": round(sum(p.bit_density for p in in_range) / len(in_range), 4) if in_range else None,
            }
        )
    bitrot_share = len(bitrot) / examined if examined else 0.0
    zero_share = flag_counts.get("all-zero", 0) / examined if examined else 0.0
    if bitrot_share >= 0.10:
        verdict = (
            f"Bit-rot indicators in {bitrot_share:.0%} of examined pages. Treat missing artefacts with "
            "caution and record acquisition timing and device temperature."
        )
    elif zero_share >= 0.90:
        verdict = "Most examined pages are all zero. Check that the acquisition captured real memory."
    elif bitrot:
        verdict = (
            f"{len(bitrot)} examined page(s) show set-bit patterns. Inspect them with 'unbreakableforensics page' "
            "before relying on nearby hits."
        )
    else:
        verdict = "No strong bit-rot indicators in the examined pages. This is a sample, not proof of integrity."
    return {
        "mode": "full" if full else "sample",
        "seed": None if full else seed,
        "page_size": page_size,
        "pages_examined": examined,
        "thresholds": dict(THRESHOLDS),
        "flag_counts": dict(flag_counts),
        "bitrot_pages": len(bitrot),
        "bitrot_share": round(bitrot_share, 4),
        "per_range": per_range,
        "verdict": verdict,
        "flagged_pages": [page.as_dict() for page in bitrot[:200]],
        "pages": [page.as_dict() for page in pages[:500]],
    }
