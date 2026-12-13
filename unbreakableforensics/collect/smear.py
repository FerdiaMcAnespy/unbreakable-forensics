"""An upper bound on smear, taken from outside the acquirer.

Smear is memory that changed while it was being copied. Reading a page twice inside the acquirer as it is copied
would need a changed acquirer; LEMON is used as released, so that is not done here. Two things are counted from
outside instead, and neither is the smear itself:

- The second pass. Straight after the capture the acquirer runs again. A fixed sample of 4 KiB pages is hashed
  from the second stream as it arrives and no second image is stored. The sample is chosen from the first
  image's SHA-256, so it cannot be tuned: one page in every 64, in every range. A sampled page whose two hashes
  differ changed some time between the two reads, about one capture apart. That is an upper bound on the pages
  of the sample that changed inside the first capture, stated as such: it also counts change after the copy.
- A paused copy (emulator only). The live capture compared page by page with a paused copy of the same emulator.
- Two paused copies (emulator only): the copy taken before the capture against the copy taken after it, and a
  control pair the same time apart with no capture between them. The two counts are reported side by side and
  never subtracted into one figure. The tool cannot check when a copy was taken; that is the examiner's record.

Counts per kind of page come from a RAM map's ``page-runs.csv`` when one exists. Standard library only.
"""

from __future__ import annotations

import bisect
import collections
import csv
import hashlib
import time
from pathlib import Path

from ..caselog import utc_now
from ..lime import HEADER, HEADER_SIZE, LIME_MAGIC, LIME_VERSION, MemoryImage

PAGE = 4096
ONE_IN = 64
BLOCK = PAGE * ONE_IN
UPPER_BOUND = ("an upper bound on the sampled pages that changed inside the first capture, not the smear itself: "
               "the two reads are about one capture apart, so change after the copy is counted too")
NO_RAM_MAP = "not counted per kind of page: no RAM map was given"
ACROSS_CAPTURE = ("pages that differ between the paused copy taken before the capture and the paused copy taken "
                  "after it: change the capture caused and change the emulator made by itself in that time are "
                  "counted together; emulator only")
CONTROL = ("the control: pages that differ between two paused copies the same time apart with no capture between "
           "them. It is reported beside the count across the capture and never subtracted from it. That the times "
           "match and that no capture ran is the examiner's record, not something read from the copies; emulator "
           "only")


def chosen_page(seed: str, block: int) -> int:
    """Which of a block's 64 pages is sampled: fixed by the seed (the first image's SHA-256) and the block."""
    digest = hashlib.sha256(f"{seed}:{block}".encode("ascii")).digest()
    return int.from_bytes(digest[:4], "big") % ONE_IN


def next_sampled(seed: str, address: int) -> int:
    """The first sampled page that starts at or after ``address``."""
    block = address // BLOCK
    while True:
        candidate = block * BLOCK + chosen_page(seed, block) * PAGE
        if candidate >= address:
            return candidate
        block += 1


def sampled_addresses(seed: str, ranges) -> list[int]:
    """Every sampled page that lies whole inside one of the ranges (``start`` and inclusive ``end``)."""
    found = []
    for item in ranges:
        address = next_sampled(seed, item.start)
        while address + PAGE - 1 <= item.end:
            found.append(address)
            address = next_sampled(seed, address + PAGE)
    return found


def first_pass_hashes(image: MemoryImage, seed: str) -> dict[int, str]:
    """SHA-256 of each sampled page, read from the image that was saved."""
    hashes = {}
    with image.open_data() as handle:
        for item in image.ranges:
            for address in sampled_addresses(seed, [item]):
                handle.seek(item.to_offset(address))
                hashes[address] = hashlib.sha256(handle.read(PAGE)).hexdigest()
    return hashes


class StreamSampler:
    """Fed a LiME stream block by block; keeps the hash of each sampled page and nothing else."""

    def __init__(self, seed: str):
        self.seed = seed
        self.pages: dict[int, tuple[str, str, float]] = {}  # address: (SHA-256, UTC, monotonic seconds)
        self.ranges = 0
        self.bytes = 0
        self.error: str | None = None
        self._header = b""
        self._remaining = 0  # data bytes left in the current range
        self._address = 0  # physical address of the next data byte
        self._target = 0
        self._digest = None

    def update(self, block: bytes) -> None:
        if self.error:
            return
        self.bytes += len(block)
        view = memoryview(block)
        while len(view):
            if self._remaining == 0:
                take = min(HEADER_SIZE - len(self._header), len(view))
                self._header += bytes(view[:take])
                view = view[take:]
                if len(self._header) == HEADER_SIZE:
                    magic, version, start, end, _reserved = HEADER.unpack(self._header)
                    if magic != LIME_MAGIC or version != LIME_VERSION or end < start:
                        self.error = f"the second stream is not LiME at offset {self.bytes - len(view) - HEADER_SIZE:,}"
                        return
                    self._header = b""
                    self.ranges += 1
                    self._address, self._remaining = start, end - start + 1
                    self._target, self._digest = next_sampled(self.seed, start), None
                continue
            take = min(self._remaining, len(view))
            self._data(view[:take])
            view = view[take:]

    def _data(self, piece) -> None:
        offset = 0
        while offset < len(piece):
            address = self._address + offset
            if address < self._target:
                offset += min(self._target - address, len(piece) - offset)
                continue
            if self._digest is None:
                self._digest = hashlib.sha256()
            take = min(self._target + PAGE - address, len(piece) - offset)
            self._digest.update(piece[offset:offset + take])
            offset += take
            if address + take == self._target + PAGE:
                self.pages[self._target] = (self._digest.hexdigest(), utc_now(), time.monotonic())
                self._target, self._digest = next_sampled(self.seed, self._target + PAGE), None
        self._address += len(piece)
        self._remaining -= len(piece)


def compare_passes(first: dict[int, str], second: dict[int, tuple[str, str, float]]) -> dict:
    """Sampled pages whose hash in the second pass differs from the hash in the saved image."""
    both = sorted(set(first) & set(second))
    changed = [address for address in both if first[address] != second[address][0]]
    return {
        "sampled_in_both": len(both),
        "changed": len(changed),
        "unchanged": len(both) - len(changed),
        "only_in_first_image": len(set(first) - set(second)),
        "only_in_second_pass": len(set(second) - set(first)),
        "changed_addresses": changed,
        "sample": f"one 4 KiB page in every {ONE_IN}, chosen from the first image's SHA-256",
        "meaning": UPPER_BOUND,
    }


# ---- kinds of page, from a RAM map ----

class PageKinds:
    """The class of each page from a RAM map's page-runs.csv (first address inclusive, end exclusive)."""

    def __init__(self, ram_map: str | Path):
        runs = []
        self.pages: collections.Counter = collections.Counter()
        try:
            with open(Path(ram_map) / "page-runs.csv", newline="", encoding="utf-8") as handle:
                for row in csv.DictReader(handle):
                    first, end = int(row["first_physical_address"], 16), int(row["end_physical_address"], 16)
                    runs.append((first, end, str(row["class"])))
                    self.pages[str(row["class"])] += int(row["pages"])
        except (csv.Error, KeyError, TypeError, ValueError) as error:  # ValueError covers undecodable bytes
            raise ValueError(f"page-runs.csv in {Path(ram_map).name} is not a RAM map's page runs "
                             f"({type(error).__name__}: {str(error)[:200]})") from None
        runs.sort()
        self._runs = runs
        self._starts = [run[0] for run in runs]

    def of(self, address: int) -> str:
        position = bisect.bisect_right(self._starts, address) - 1
        if position >= 0 and address < self._runs[position][1]:
            return self._runs[position][2]
        return "not in the RAM map"


def by_kind(sampled, changed, kinds: PageKinds) -> list[dict]:
    """Per kind of page: sampled pages, and how many of them changed."""
    total = collections.Counter(kinds.of(address) for address in sampled)
    differ = collections.Counter(kinds.of(address) for address in changed)
    return [{"kind": kind, "sampled": count, "changed": differ.get(kind, 0)} for kind, count in sorted(total.items())]


def second_pass_by_kind(entries: list[dict], image: MemoryImage, kinds: PageKinds) -> list[dict] | str:
    """The log's second pass counted per kind of page. The sample is rebuilt from the seed the log records."""
    record = next((e for e in entries if e.get("kind") == "second-pass"), None)
    if record is None or not record.get("seed"):
        return "not measured: the log holds no second pass"
    try:
        missing = {int(address, 16) for address in record.get("only_in_first_image_addresses") or []}
        sampled = [a for a in sampled_addresses(str(record["seed"]), image.ranges) if a not in missing]
        changed = [int(e["address"], 16) for e in entries if e.get("kind") == "page-changed"]
    except (KeyError, TypeError, ValueError):
        return "not measured: the log's second-pass entries are not what this tool writes"
    return by_kind(sampled, changed, kinds)


# ---- the live capture against a paused copy (emulator only) ----

def compare_images(live: MemoryImage, paused: MemoryImage, kinds: PageKinds | None = None) -> dict:
    """Page by page over the addresses both images hold. Counts only; no page content is kept."""
    compared = differing = 0
    per_kind: collections.Counter = collections.Counter()
    step = 1 << 22
    with open(live.path, "rb") as one, open(paused.path, "rb") as two:
        for a in live.ranges:
            for b in paused.ranges:
                low = max(a.start, b.start)
                low += -low % PAGE
                high = min(a.end, b.end) + 1
                high -= high % PAGE
                if low >= high:
                    continue
                one.seek(a.to_offset(low))
                two.seek(b.to_offset(low))
                while low < high:
                    size = min(step, high - low)
                    first, second = one.read(size), two.read(size)
                    compared += size // PAGE
                    if first != second:
                        for offset in range(0, size, PAGE):
                            if first[offset:offset + PAGE] != second[offset:offset + PAGE]:
                                differing += 1
                                if kinds is not None:
                                    per_kind[kinds.of(low + offset)] += 1
                    low += size
    live_pages, paused_pages = live.total_bytes // PAGE, paused.total_bytes // PAGE
    return {
        "pages_compared": compared,
        "pages_differing": differing,
        "pages_same": compared - differing,
        "pages_only_in_live": max(0, live_pages - compared),
        "pages_only_in_paused": max(0, paused_pages - compared),
        "differing_by_kind": ([{"kind": kind, "differing": count, "pages_of_this_kind_in_ram_map": kinds.pages.get(kind, 0)}
                               for kind, count in sorted(per_kind.items())] if kinds is not None else NO_RAM_MAP),
        "meaning": ("pages that differ between the live capture and the paused copy: change during the capture and "
                    "change between the capture and the pause are counted together, so this too is an upper bound "
                    "on the smear, not the smear itself; emulator only"),
    }


def compare_paused(first: MemoryImage, second: MemoryImage, meaning: str, kinds: PageKinds | None = None) -> dict:
    """Two paused copies page by page: the copies before and after a capture
    (``ACROSS_CAPTURE``) or the control pair (``CONTROL``). Counts only."""
    compared = compare_images(first, second, kinds)
    return {"pages_compared": compared["pages_compared"], "pages_differing": compared["pages_differing"],
            "pages_same": compared["pages_same"], "pages_only_in_first": compared["pages_only_in_live"],
            "pages_only_in_second": compared["pages_only_in_paused"],
            "differing_by_kind": compared["differing_by_kind"], "meaning": meaning}
