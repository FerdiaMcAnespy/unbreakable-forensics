"""What each app held in its own memory: text, UTF-16 text and JSON, read in the app's address order.

The survey and ``scan`` read the image in physical order, where an app's
memory is scattered over unrelated page frames, so text that crosses a page
boundary is cut in two. Here each process's address space is rebuilt from its
own page tables: for every writable region (heap, stack, the Android runtime's
spaces, anonymous and shared memory) the pages present in the capture are read
in virtual-address order and joined while they are contiguous. A page that is
not present (never touched, swapped to zram, or outside the capture) ends the
run, so nothing is joined across a gap.

Three kinds of value are found in each run:

- ``utf8``: printable ASCII and well-formed UTF-8, at least ``min_length``
  characters (native code, JSON, URLs, SQLite statements);
- ``utf16le``: UTF-16LE text in the Latin-1 range, at least ``min_length``
  characters (Java and Kotlin strings in the Android runtime that are not
  stored compressed);
- ``json``: a JSON object with at least two keys inside a ``utf8`` value.

What this is not: a value shows that bytes with that shape were in the
process's memory at capture time. It does not show when they were written,
whether the app displayed them, or that a communication took place. Protocol
Buffers, compressed (zram) pages and the Android runtime's object layout are
not decoded yet.

Values are withheld by default. With ``show_values`` they are written for the
processes chosen with ``pids`` or ``names`` only.

Finders over each process's memory (``find_in_process``): the SMS-DELIVER
finder (``sms_pdu``) and the search finder (``search``) are run over the same
address-ordered runs, so a record split across two physical pages that are not
next to each other is seen whole. Each candidate carries its process and region
directly, with the physical address of its first and of its last byte (two
different pages when it crosses a page boundary). A page that is not present,
or that cannot be read from the image, is a recorded gap: the run is split there
and no text is joined across it.

Buffers are read and scanned one at a time. A run longer than ``MAX_BUFFER`` is
cut into overlapping windows (the overlap is at least ``OVERLAP``, so the
longest record fits), each window owning the candidates that start before its
overlap, so a record is reported once. Finder values (sender, text, PDU,
service centre, search value and matched text) are written only for processes
chosen with ``--pid`` or ``--name`` when ``--show-values`` is given; otherwise
those columns are empty. A physical page that several processes map is reported
under each of them: the process says who maps the page, not who wrote to it.
"""

from __future__ import annotations

import bisect
import collections
import json
import re
from dataclasses import dataclass, field, replace

PAGE = 4096
KINDS = ("utf8", "utf16le", "json")
FINDERS = ("sms", "search")
MAX_BUFFER = 64 * 1024 * 1024  # longest run scanned as one buffer
TEXT_BUFFER = 16 * 1024 * 1024  # longest window of the indicator text pass: it holds several copies of a window
OVERLAP = 4096  # at least the longest record a finder reads
MAX_VALUE = 4000  # characters kept per value in values.csv
# Well-formed UTF-8 only (RFC 3629, table 3-7 of the Unicode standard): no overlong forms or surrogates.
_UTF8 = re.compile(rb"(?:[\x20-\x7e\t]|[\xc2-\xdf][\x80-\xbf]|\xe0[\xa0-\xbf][\x80-\xbf]"
                   rb"|[\xe1-\xec\xee\xef][\x80-\xbf]{2}|\xed[\x80-\x9f][\x80-\xbf]"
                   rb"|\xf0[\x90-\xbf][\x80-\xbf]{2}|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})+")
_UTF16 = re.compile(rb"(?:[\x20-\x7e\xa0-\xff\t]\x00)+")
_JSON_START = re.compile(r"[{]\s*\"")


@dataclass
class Value:
    va: int
    pa: int
    kind: str
    text: str
    region: str


@dataclass
class ProcessText:
    pid: int
    name: str
    regions_read: int = 0
    pages_read: int = 0
    runs: int = 0
    counts: collections.Counter = field(default_factory=collections.Counter)
    unique: dict = field(default_factory=lambda: {kind: set() for kind in KINDS})
    by_region: collections.Counter = field(default_factory=collections.Counter)  # (region, kind) -> n
    values: list[Value] = field(default_factory=list)


def find_values(data: bytes, min_length: int = 8) -> list[tuple[int, str, str]]:
    """``(offset, kind, text)`` for every value in ``data``, in offset order."""
    found: list[tuple[int, str, str]] = []
    for match in _UTF8.finditer(data):
        text = match.group().decode("utf-8")
        if len(text) < min_length:
            continue
        found.append((match.start(), "utf8", text))
        for start, obj_text in _json_objects(text):
            found.append((match.start() + len(text[:start].encode("utf-8")), "json", obj_text))
    for match in _UTF16.finditer(data):
        start = match.start()
        text = match.group().decode("utf-16-le")
        if len(text) >= min_length:
            found.append((start, "utf16le", text))
    found.sort(key=lambda item: (item[0], KINDS.index(item[1])))
    return found


def _json_objects(text: str):
    decoder = json.JSONDecoder()
    position = 0
    while True:
        match = _JSON_START.search(text, position)
        if not match:
            return
        try:
            obj, end = decoder.raw_decode(text, match.start())
        except ValueError:
            position = match.start() + 1
            continue
        if isinstance(obj, dict) and len(obj) >= 2:
            yield match.start(), text[match.start():end]
            position = end
        else:
            position = match.start() + 1


def readable_region(region) -> bool:
    """Writable regions hold data the app made; read-only file mappings hold code and resources."""
    return bool(region.flags & 2)


def runs(mappings, start: int, end: int):
    """Contiguous present pages inside ``[start, end)``: yield ``(va, [pa per page])``.

    ``mappings`` is a sorted list of ``(va, pa, size)`` from the page tables.
    """
    starts = [m[0] for m in mappings]
    index = max(bisect.bisect_right(starts, start) - 1, 0)
    current_va, current = None, []
    expected = None
    for va, pa, size in mappings[index:]:
        if va >= end:
            break
        for step in range(0, size, PAGE):
            page_va = va + step
            if page_va < start or page_va >= end:
                continue
            if expected is not None and page_va != expected:
                yield current_va, current
                current_va, current = None, []
            if current_va is None:
                current_va = page_va
            current.append(pa + step)
            expected = page_va + PAGE
    if current:
        yield current_va, current


def read_process(memory, process, mappings, min_length: int, keep_values: bool) -> ProcessText:
    result = ProcessText(process.pid, process.argv0 or process.comm)
    for region in process.regions:
        if not readable_region(region):
            continue
        label = region.name or "[anon]"
        result.regions_read += 1
        for run_va, frames in runs(mappings, region.start, region.end):
            data = bytearray()
            for pa in frames:
                try:
                    data += memory.read(pa, PAGE)
                except (ValueError, OSError):
                    data += bytes(PAGE)
            result.runs += 1
            result.pages_read += len(frames)
            for offset, kind, text in find_values(bytes(data), min_length):
                result.counts[kind] += 1
                result.unique[kind].add(text)
                result.by_region[(label, kind)] += 1
                if keep_values:
                    pa = frames[offset // PAGE] + offset % PAGE
                    result.values.append(Value(run_va + offset, pa, kind, text, label))
    return result


# --- finders over each process's memory -----------------------------------------


@dataclass
class Gap:
    """Pages of a region with nothing to read: ``[start, end)`` in virtual addresses."""

    region: str
    start: int
    end: int
    reason: str  # "not present" (no page in the page tables) or "not readable" (not in the image)


@dataclass
class Buffer:
    """Bytes read in virtual-address order with no gap inside, and the physical page of each 4 KiB."""

    va: int
    frames: list
    data: bytes
    own_end: int = -1  # candidates that start at or after this offset belong to the next window; -1 owns all
    continued: bool = False  # a later window of a run that was cut for size

    def __post_init__(self):
        if self.own_end < 0:
            self.own_end = len(self.data)

    def physical(self, offset: int) -> int:
        return self.frames[offset // PAGE] + offset % PAGE

    def pages(self, first: int, last: int) -> list:
        return self.frames[first // PAGE:last // PAGE + 1]


@dataclass
class Find:
    finder: str  # "sms" or "search"
    region: str
    region_start: int
    region_end: int
    va: int
    pa_first: int
    pa_last: int
    pages: list  # physical page of every page the candidate covers, in virtual order
    fields: dict  # the finder's own fields, without its image-address fields
    sharing: int | None = None  # scanned processes that map the first physical page


@dataclass
class ProcessFinds:
    pid: int
    name: str
    regions_read: int = 0
    buffers: int = 0
    pages_read: int = 0
    gaps: list = field(default_factory=list)
    finds: list = field(default_factory=list)
    keep_values: bool = False  # finder values are written for this process
    frames: set = field(default_factory=set)  # physical pages read, until count_sharing


class _BufferRange:
    """Stands in for a LiME range. A buffer is not one place in the image file, so it has no file offset."""

    index = None

    def to_offset(self, address: int) -> None:
        return None


class _BufferChunk:
    """A buffer in the shape the finders scan. ``address`` is 0, so a candidate's address is its buffer offset."""

    def __init__(self, data: bytes):
        self.mem_range = _BufferRange()
        self.address = 0
        self.data = data
        self.own_start = 0
        self.own_end = len(data)

    def owns(self, index: int) -> bool:
        return 0 <= index < self.own_end


class _OneChunk:
    """An image of one chunk, for ``find_deliver`` and ``find_search``."""

    def __init__(self, data: bytes):
        self.chunk = _BufferChunk(data)
        self.total_bytes = len(data)

    def iter_chunks(self, chunk_size=None, overlap=None):
        yield self.chunk


def _cut(va, frames, data, keep, final, continued):
    """One window from the pages held so far, and what stays for the next one."""
    own = len(frames) if final else len(frames) - keep
    buffer = Buffer(va, list(frames), bytes(data), own * PAGE, continued)
    if final:
        return buffer, va, [], bytearray()
    return buffer, va + own * PAGE, frames[own:], data[own * PAGE:]


def iter_buffers(memory, mappings, region, label: str, gaps: list, limit: int = MAX_BUFFER, overlap: int = OVERLAP):
    """Yield the buffers of one region one at a time; gaps are added to ``gaps`` as they are met.

    Present, readable pages are joined in virtual order and split at every gap. A run longer than ``limit``
    bytes is cut into windows that share ``overlap`` bytes (rounded up to whole pages).
    """
    window = max(limit // PAGE, 1)
    keep = min(-(-overlap // PAGE), window - 1)
    expected = region.start
    for run_va, frames in runs(mappings, region.start, region.end):
        if run_va > expected:
            gaps.append(Gap(label, expected, run_va, "not present"))
        current_va, current_frames, data, continued = None, [], bytearray(), False
        for number, pa in enumerate(frames):
            page_va = run_va + number * PAGE
            try:
                page = memory.read(pa, PAGE)
            except (ValueError, OSError):
                page = b""
            if len(page) != PAGE:
                if current_frames:
                    yield _cut(current_va, current_frames, data, keep, True, continued)[0]
                current_va, current_frames, data, continued = None, [], bytearray(), False
                if gaps and gaps[-1].reason == "not readable" and gaps[-1].end == page_va:
                    gaps[-1].end = page_va + PAGE
                else:
                    gaps.append(Gap(label, page_va, page_va + PAGE, "not readable"))
                continue
            if current_va is None:
                current_va = page_va
            current_frames.append(pa)
            data += page
            if len(current_frames) >= window:
                buffer, current_va, current_frames, data = _cut(current_va, current_frames, data, keep, False, continued)
                continued = True
                yield buffer
        if current_frames:
            yield _cut(current_va, current_frames, data, keep, True, continued)[0]
        expected = run_va + len(frames) * PAGE
    if expected < region.end:
        gaps.append(Gap(label, expected, region.end, "not present"))


def buffers(memory, mappings, region, label: str, limit: int = MAX_BUFFER, overlap: int = OVERLAP):
    """``(buffers, gaps)`` for one region, as lists. ``find_in_process`` uses ``iter_buffers`` instead."""
    gaps: list = []
    return list(iter_buffers(memory, mappings, region, label, gaps, limit, overlap)), gaps


def _span(finder: str, candidate, data: bytes, offset: int) -> int:
    """How many bytes of the buffer the candidate covers, from ``offset``."""
    if finder == "sms":
        width = {"binary": 1, "hex-text": 2, "hex-text-utf16le": 4}[candidate.form]
        return len(candidate.pdu_hex) // 2 * width
    if candidate.form == "text":
        return candidate.length
    # UTF-16LE: the finder matched in a window of 8-bit text that starts at the anchor; find that match again.
    from .. import search

    patterns = {"google-search": search.GOOGLE, "youtube-search": search.YT_SEARCH,
                "youtube-video": search.YT_VIDEO, "query-field": search.QUERY_FIELD}
    window = search._utf16_window(data, offset, 4 * search.MAX_TEXT)
    match = patterns[candidate.kind].search(window)
    return 2 * match.end() if match else 2 * candidate.length


_IMAGE_FIELDS = ("address_hex", "address", "file_offset", "range_index")


def scan_buffer(buffer: Buffer, finders) -> list:
    """``(finder, offset, span, fields)`` for every candidate the chosen finders find in one buffer."""
    from .. import search, sms_pdu

    candidates = []
    if "sms" in finders:
        candidates += [("sms", c) for c in sms_pdu.find_deliver(_OneChunk(buffer.data))]
    if "search" in finders:
        candidates += [("search", c) for c in search.find_search(_OneChunk(buffer.data))]
    found = []
    for finder, candidate in candidates:
        offset = candidate.address
        span = max(_span(finder, candidate, buffer.data, offset), 1)
        fields = {k: v for k, v in candidate.row().items() if k not in _IMAGE_FIELDS}
        found.append((finder, offset, span, fields))
    found.sort(key=lambda item: (item[1], item[0]))
    return found


def find_in_process(memory, process, mappings, finders=FINDERS, keep_values: bool = False,
                    limit: int = MAX_BUFFER, overlap: int = OVERLAP) -> ProcessFinds:
    """Run the chosen finders over each writable region of one process, in virtual-address order."""
    unknown = [f for f in finders if f not in FINDERS]
    if unknown:
        raise ValueError(f"unknown finder(s) {unknown}; choose from {FINDERS}")
    result = ProcessFinds(process.pid, process.argv0 or process.comm, keep_values=keep_values)
    for region in process.regions:
        if not readable_region(region):
            continue
        label = region.name or "[anon]"
        result.regions_read += 1
        for buffer in iter_buffers(memory, mappings, region, label, result.gaps, limit, overlap):
            if not buffer.continued:
                result.buffers += 1
            result.pages_read += buffer.own_end // PAGE
            result.frames.update(buffer.frames)
            for finder, offset, span, fields in scan_buffer(buffer, finders):
                if offset >= buffer.own_end:
                    continue  # the next window holds it whole
                last = min(offset + span, len(buffer.data)) - 1
                result.finds.append(Find(finder, label, region.start, region.end, buffer.va + offset,
                                         buffer.physical(offset), buffer.physical(last),
                                         buffer.pages(offset, last), fields))
    return result


@dataclass
class TextFind:
    """One indicator hit in a process's memory, with where it is."""
    hit: object  # indicator_text.TextHit
    region: str
    region_start: int
    region_end: int
    va: int
    pa_first: int
    pa_last: int
    pages: list
    sharing: int | None = None


@dataclass
class ProcessTextHits:
    """The text indicator pass over one process: hits, and everything that was not read."""
    pid: int
    name: str
    keep_values: bool = False  # a token that is longer than the indicator's value may be written
    regions_read: int = 0
    regions_not_read: int = 0  # regions that are not writable
    buffers: int = 0
    pages_read: int = 0
    gaps: list = field(default_factory=list)
    finds: list = field(default_factory=list)
    frames: set = field(default_factory=set)

    def gap_pages(self) -> int:
        return sum((gap.end - gap.start) // PAGE for gap in self.gaps)


def indicator_text_in_process(memory, process, mappings, index, keep_values: bool = False,
                              limit: int = TEXT_BUFFER, overlap: int = OVERLAP) -> ProcessTextHits:
    """Match domain and IPv4 indicators in each writable region of one process, in virtual-address order.

    Each buffer is read once (indicator_text.scan), so the time does not grow with the number of
    indicators. A page that is not present or not in the image is a counted gap, never a clean page."""
    from .. import indicator_text

    result = ProcessTextHits(process.pid, process.argv0 or process.comm, keep_values=keep_values)
    for region in process.regions:
        if not readable_region(region):
            result.regions_not_read += 1
            continue
        label = region.name or "[anon]"
        result.regions_read += 1
        tail = b""
        for buffer in iter_buffers(memory, mappings, region, label, result.gaps, limit, overlap):
            if not buffer.continued:
                result.buffers += 1
            result.pages_read += buffer.own_end // PAGE
            result.frames.update(buffer.frames)
            # A later window of one run starts in the middle of the run's bytes. The two bytes before it
            # (one UTF-16LE character) are put in front, so a token that began in the window before is
            # read with its real start and its tail is not taken for a whole token.
            lead = tail if buffer.continued else b""
            tail = buffer.data[buffer.own_end - 2:buffer.own_end]
            for hit in indicator_text.scan(lead + buffer.data if lead else buffer.data, index):
                offset = hit.offset - len(lead)
                if offset < 0:
                    continue  # it began in the window before, which holds it whole
                if offset >= buffer.own_end:
                    continue  # the next window holds it whole
                if lead:
                    hit = replace(hit, offset=offset)
                width = 2 if hit.encoding == indicator_text.ENCODINGS[1] else 1
                last = min(offset + width * len(hit.token), len(buffer.data)) - 1
                result.finds.append(TextFind(hit, label, region.start, region.end, buffer.va + offset,
                                             buffer.physical(offset), buffer.physical(last),
                                             buffer.pages(offset, last)))
    return result


def count_sharing(results) -> None:
    """Set each candidate's ``sharing`` to the number of these processes that map its first physical page."""
    for item in results:
        for find in item.finds:
            page = find.pa_first - find.pa_first % PAGE
            find.sharing = sum(1 for other in results if page in other.frames)
    for item in results:
        item.frames = set()


FIND_FIELDS = ["pid", "process", "region", "region_start", "region_end", "virtual_address",
               "physical_first", "physical_last", "crosses_pages", "physical_pages", "processes_mapping_page"]
# Columns that hold what was found; empty unless the process was chosen and --show-values was given.
VALUE_FIELDS = {"sms": ("sender", "text", "pdu_hex", "smsc"), "search": ("value", "matched")}


def find_rows(result, finder: str):
    """CSV rows for one finder: where the candidate is, then the finder's usual fields."""
    for item in result.get("finds", []):
        for find in item.finds:
            if find.finder != finder:
                continue
            fields = dict(find.fields)
            if not item.keep_values:
                for name in VALUE_FIELDS[finder]:
                    if name in fields:
                        fields[name] = ""
            yield {"pid": item.pid, "process": item.name, "region": find.region,
                   "region_start": f"{find.region_start:#x}", "region_end": f"{find.region_end:#x}",
                   "virtual_address": f"{find.va:#x}", "physical_first": f"{find.pa_first:#x}",
                   "physical_last": f"{find.pa_last:#x}", "crosses_pages": "yes" if len(find.pages) > 1 else "no",
                   "physical_pages": ";".join(f"{pa:#x}" for pa in find.pages),
                   "processes_mapping_page": "" if find.sharing is None else find.sharing, **fields}


def gap_rows(result):
    yield ["pid", "process", "region", "start", "end", "pages", "reason"]
    for item in result.get("finds", []):
        for gap in item.gaps:
            yield [item.pid, item.name, gap.region, f"{gap.start:#x}", f"{gap.end:#x}",
                   (gap.end - gap.start) // PAGE, gap.reason]


def chosen(process, pids, names) -> bool:
    if pids and process.pid in pids:
        return True
    return any(n.lower() in (process.argv0 or "").lower() or n.lower() in process.comm.lower() for n in names or ())


def analyse(image, pids=(), names=(), show_values: bool = False, min_length: int = 8, progress=None,
            kallsyms_text=None, btf_data=None, finders=(), indicators=None) -> dict:
    from . import files, pages, tasks
    from . import profile as profile_mod
    from .memory import PhysicalMemory
    from .rammap import supported

    def step(message):
        if progress:
            progress(message)

    memory = PhysicalMemory(image)
    try:
        step("finding the kernel's types and symbols in the capture")
        profile = profile_mod.build(memory, kallsyms_text, btf_data)
        supported(profile)
        step("reading the kernel's page records")
        pm, ctx = pages.classify(profile)
        step("listing processes and their memory regions")
        paths = files.PathResolver(ctx)
        reader = tasks.TaskReader(ctx)
        reader.index_nodes(pm)
        reader.index_vmas(pm)
        processes = reader.processes()
        processes += reader.pid_table_processes(processes, profile)
        tasks.attribute(ctx, processes, pm, paths, reader, with_files=False)
        selected = [p for p in processes if p.mm and (not (pids or names) or chosen(p, pids, names))]
        seen_mm: set[int] = set()
        results = []
        finds = []
        text_hits = []
        for number, process in enumerate(selected, 1):
            if process.mm in seen_mm:
                continue  # threads that share one address space are read once
            seen_mm.add(process.mm)
            pgd = reader.pgd_pa(process)
            if pgd is None:
                continue
            step(f"reading process {number} of {len(selected)}: {process.pid} {process.argv0 or process.comm}")
            mappings = sorted(ctx.arch.user_mappings(ctx.memory, pgd))
            keep = show_values and bool(pids or names)
            results.append(read_process(ctx.memory, process, mappings, min_length, keep))
            if finders:
                finds.append(find_in_process(ctx.memory, process, mappings, finders, keep))
            if indicators:
                text_hits.append(indicator_text_in_process(ctx.memory, process, mappings, indicators, keep))
        count_sharing(finds)
        count_sharing(text_hits)
        result = {"kernel": profile.describe(), "processes": results, "min_length": min_length,
                  "show_values": show_values and bool(pids or names), "selection": {"pids": list(pids), "names": list(names)},
                  "process_list": dict(reader.walk or {})}
        if finders:
            result["finders"] = list(finders)
            result["finds"] = finds
        if indicators:
            result["indicator_text"] = text_hits
        return result
    finally:
        memory.close()


def summary_rows(result) -> list[dict]:
    rows = []
    for item in result["processes"]:
        rows.append({"pid": item.pid, "name": item.name, "regions_read": item.regions_read,
                     "pages_read": item.pages_read, "runs": item.runs,
                     **{kind: item.counts[kind] for kind in KINDS},
                     **{f"{kind}_unique": len(item.unique[kind]) for kind in KINDS}})
    return rows


def value_rows(result):
    yield ["pid", "process", "region", "virtual_address", "physical_address", "kind", "characters", "text"]
    for item in result["processes"]:
        for value in item.values:
            yield [item.pid, item.name, value.region, f"{value.va:#x}", f"{value.pa:#x}", value.kind,
                   len(value.text), value.text[:MAX_VALUE]]


def markdown(result, image_name: str, image_sha256: str, case: str = "") -> str:
    lines = [f"# App memory{': ' + case if case else ''}", "",
             f"Image `{image_name}`, SHA-256 `{image_sha256}`.", "",
             "Each process's writable memory was read through its own page tables, in its own address order, "
             "so text that crosses a page boundary stays whole. A gap (a page not in the capture) ends a run; "
             "nothing is joined across it.", "",
             f"Values are at least {result['min_length']} characters. A value shows that bytes of that shape were in "
             "the process's memory when it was captured. It does not show when they were written, that the app showed "
             "them, or that any communication took place.", ""]
    from .tasks import pid_table_sentence, walk_sentence

    walk = result.get("process_list") or {}
    if walk_sentence(walk):
        lines += [walk_sentence(walk), ""]

    if pid_table_sentence(walk):
        lines += [pid_table_sentence(walk), ""]
    if result["show_values"]:
        lines += ["Values for the chosen processes are in `values.csv`.", ""]
    else:
        lines += ["Values are withheld; only counts are given. Choose processes with `--pid` or `--name` and add "
                  "`--show-values` to write them.", ""]
    lines += ["| PID | Process | Regions | Pages read | Text (UTF-8) | Text (UTF-16) | JSON objects | Unique JSON |",
              "|---:|---|---:|---:|---:|---:|---:|---:|"]
    ordered = sorted(result["processes"], key=lambda item: -item.pages_read)
    for item in ordered:
        name = item.name.replace("|", "\\|")
        lines.append(f"| {item.pid} | {name} | {item.regions_read} | {item.pages_read:,} | {item.counts['utf8']:,} | "
                     f"{item.counts['utf16le']:,} | {item.counts['json']:,} | {len(item.unique['json']):,} |")
    lines += ["", "Not decoded yet: Protocol Buffers, pages compressed in zram, and the Android runtime's objects "
              "(so a Java string is found as text, not tied to the object that holds it).", ""]
    return "\n".join(lines)
