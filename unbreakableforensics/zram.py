"""Compressed memory (zram): find zsmalloc objects in a RAM image, decode LZ4 pages and search the decoded pages.

Android swaps to zram, a RAM disk whose pages are compressed one 4 KiB page at a time and kept in the zsmalloc
pool. A RAM image therefore holds swapped-out memory only in compressed form. This module reads it back from the
bytes, read-only, in four steps.

1. Objects. Each allocated zsmalloc object that is not "huge" starts with its own handle, a linear-map address
   tagged with OBJ_ALLOCATED_TAG (1), and the compressed data follows 8 bytes later
   (https://raw.githubusercontent.com/torvalds/linux/v5.15/mm/zsmalloc.c lines 1294, 1368 and 1384). A head is an
   8-byte aligned word with the low three bits 001 that lies in the arm64 linear map for 39-bit (0xffffff80... to
   0xffffffc0...) or 48-bit (0xffff0000... to 0xffff8000...) virtual addresses.
2. Decoding. zram compresses one page per call, so an LZ4 object is one bare LZ4 block that decodes to exactly
   4,096 bytes (https://raw.githubusercontent.com/lz4/lz4/v1.10.0/doc/lz4_Block_format.md). The block length is
   not known without the zram table, so the decoder stops when the output reaches 4,096 bytes at the end of a
   literal run, and refuses anything else: a block that ends short of a page or goes past it, a match offset of 0
   or before the start, a last literal run of fewer than 5 bytes, or a match that starts later than 12 bytes or
   reaches into the last 5 bytes before the end of the page (the format's end rules, "Parsing restrictions" in the
   same document). Objects that run past the end of their page into the next page of the zspage are not followed
   (that page is found only through struct page): they are refused and stay not explained.
3. Back pointer. The handle word holds obj = ((pfn << OBJ_INDEX_BITS) | index) << 1 on 5.15
   (``location_to_obj``, zsmalloc.c lines 839 to 866), with OBJ_INDEX_BITS 27 on arm64; obj >> 28 is the page
   frame in both that layout and 6.1's. "agrees" means the handle's word names the page the head is on;
   "disagrees" means it names another page (a moved or stale object); "not checked" means the linear map was not
   known. A decoded page whose back pointer disagrees is kept and marked so.
4. Owners. With the kernel's records (``--kallsyms`` and ``--btf``) a decoded page is tied to a process only when
   the whole chain closes: a swap entry in the process's page table (anonymous memory) or in its shared memory
   file's page index (shmem, memfd, ashmem) gives a zram slot; the zram table entry at that slot holds this
   object's handle; and the size in that entry equals the decoded block's length. Anything else is "owner
   unknown". Swap entries on arm64: type at bit 2 (5.15 and earlier) or 3 (from 6.0, which adds the exclusive
   bit at 2), offset from bit 8 (https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/include/asm/
   pgtable.h lines 910 to 917; https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/
   pgtable.h lines 999 to 1008); shmem keeps (type << 58 | offset) as an xarray value entry
   (https://raw.githubusercontent.com/torvalds/linux/v5.15/include/linux/swapops.h lines 23 and 96 to 106).
   The size is the low 13 bits of the entry's flags word: ZRAM_FLAG_SHIFT is 24 on 5.15 and PAGE_SHIFT + 1 on
   6.1 (https://raw.githubusercontent.com/torvalds/linux/v6.1/drivers/block/zram/zram_drv.h line 41), and a
   page's compressed size never needs more than 13 bits.

Pool pages with no head at all (with a page list from the kernel or ram-map) are copied as they are and marked
"not explained": they may be huge objects stored uncompressed, or tails of objects that start on another page.
Pages compressed with another algorithm (LZO, zstd, the Pixel 6a's lz77eh) are not decoded. Freed objects lose
their tag and are not read. A decoded page is a page of compressed memory, not proof of what a process held.
"""

from __future__ import annotations

import bisect
import collections
import csv
import hashlib
import json
import os
import re
import stat
import struct
import time
from pathlib import Path

from .lime import MemoryImage, MemoryRange, Chunk

PAGE = 4096
KIND_LZ4 = "lz4 page"
KIND_RAW = "pool page without object head"
RAW_NOTE = ("not explained: a zsmalloc page with no object head; it may be a huge object stored uncompressed or "
            "the tail of an object that starts on another page; copied as it is")
OWNER_UNKNOWN = "owner unknown"
FOUND_IN = "compressed memory"
MODE_KERNEL = "pool pages from the kernel's page records"
MODE_RUNS = "pool pages from ram-map page-runs.csv"
MODE_WHOLE = "every page of the image"
LINEAR_39 = (0xFFFFFF8000000000, 0xFFFFFFC000000000)
LINEAR_48 = (0xFFFF000000000000, 0xFFFF800000000000)
OBJ_PFN_SHIFT = 28   # OBJ_INDEX_BITS (27 on arm64) plus the tag bit
SIZE_MASK = (1 << 13) - 1
MAX_OWNERS_SHOWN = 5
GIB = 1 << 30

_TAG = re.escape(bytes(range(1, 256, 8)))
HEAD_RE = re.compile(b"(?=(?:[" + _TAG + b"][\\x00-\\xff]{3}[\\x80-\\xbf]\\xff\\xff\\xff|[" + _TAG +
                     b"][\\x00-\\xff]{4}[\\x00-\\x7f]\\xff\\xff))", re.S)

NOTES = [
    "A decoded page is an LZ4 block after a tagged zsmalloc object head that decodes to exactly 4,096 bytes under "
    "the LZ4 end rules. It is a page of compressed memory; it does not show when it was written or by whom.",
    "back_pointer 'agrees' means the handle's word names the page the head is on; 'disagrees' means it names "
    "another page (a moved or stale object); 'not checked' means the linear map was not known.",
    "An owner is given only when the chain closes: a swap entry of the process names the zram slot whose table "
    "entry holds this object's handle and size. Otherwise the owner is unknown.",
    "Pages compressed with another algorithm (LZO, zstd, lz77eh), objects that run into the next page of their "
    "zspage and freed objects are not decoded; they are not explained.",
    "Pool pages without an object head are copied as they are and are not explained. Their bytes are also in the "
    "image itself, so a search of the image finds the same text there.",
    "Decoded pages are not next to each other in memory: nothing is searched or carved across two pages.",
]


class Refused(ValueError):
    """These bytes are not one LZ4 block of exactly one page."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _length(buf, position: int, end: int, base: int) -> tuple[int, int]:
    length = base
    while True:
        if position >= end:
            raise Refused("runs past", "a length field runs past the end of the data")
        byte = buf[position]
        position += 1
        length += byte
        if byte != 255:
            return length, position


def decode_page(buf, start: int, end: int) -> tuple[bytes, int]:
    """Decode the LZ4 block at ``buf[start:end]`` that gives exactly one page; return (page, block length)."""
    out = bytearray()
    position = start
    while True:
        if position >= end:
            raise Refused("runs past", "the block runs past the end of the data before a whole page")
        token = buf[position]
        position += 1
        literal = token >> 4
        if literal == 15:
            literal, position = _length(buf, position, end, 15)
        if position + literal > end:
            raise Refused("runs past", "a literal run runs past the end of the data")
        if len(out) + literal > PAGE:
            raise Refused("too long", "the block decodes to more than one page")
        out += buf[position:position + literal]
        position += literal
        if len(out) == PAGE:
            if literal < 5:
                raise Refused("end rule", "the last 5 bytes of a page must be literals")
            return bytes(out), position - start
        if position + 2 > end:
            raise Refused("runs past", "a match offset runs past the end of the data")
        offset = buf[position] | (buf[position + 1] << 8)
        position += 2
        if offset == 0:
            raise Refused("offset", "match offset 0 (invalid in LZ4)")
        if offset > len(out):
            raise Refused("offset", "a match offset points before the start of the page")
        match = (token & 0xF) + 4
        if match == 19:
            match, position = _length(buf, position, end, 19)
        if len(out) > PAGE - 12:
            raise Refused("end rule", "a match starts in the last 12 bytes of the page")
        if len(out) + match > PAGE:
            raise Refused("too long", "the block decodes to more than one page")
        if len(out) + match > PAGE - 5:
            raise Refused("end rule", "a match reaches into the last 5 bytes of the page")
        begin = len(out) - offset
        if offset >= match:
            out += out[begin:begin + match]
        else:
            pattern = bytes(out[begin:])
            repeats, rest = divmod(match, offset)
            out += pattern * repeats + pattern[:rest]


def heads(data: bytes) -> list[int]:
    """Offsets of 8-byte aligned words that look like tagged zsmalloc object heads."""
    return [m.start() for m in HEAD_RE.finditer(data) if not m.start() & 7]


def page_offset_of(handle: int) -> int | None:
    """The start of the linear map that ``handle`` lies in (39-bit or 48-bit), or None."""
    for low, high in (LINEAR_39, LINEAR_48):
        if low <= handle < high:
            return low
    return None


class Reader:
    """Reads from one image through one open handle (MemoryImage.read opens the file each time)."""

    def __init__(self, image: MemoryImage):
        self.image = image
        self.handle = image.open_data()

    def read(self, address: int, length: int) -> bytes | None:
        found = self.image.find_range(address)
        if found is None:
            return None
        self.handle.seek(found.to_offset(address))
        return self.handle.read(max(0, min(length, found.end - address + 1)))

    def close(self) -> None:
        self.handle.close()


def back_pointer(reader: Reader, linear, handle: int, page_address: int) -> str:
    if linear is None:
        return "not checked"
    page_offset, phys_offset = linear
    if page_offset_of(handle) != page_offset:
        return "not checked"
    raw = reader.read(handle - page_offset + phys_offset, 8)
    if not raw or len(raw) < 8:
        return "handle not in the image"
    obj = int.from_bytes(raw, "little")
    return "agrees" if obj >> OBJ_PFN_SHIFT == page_address >> 12 else "disagrees"


def _sample_heads(reader: Reader, tasks, want: int) -> list[tuple[int, int]]:
    """(handle, page address) of up to ``want`` heads whose LZ4 block decodes."""
    found = []
    for address, count, _pool in tasks:
        data = reader.read(address, count * PAGE) or b""
        for at in heads(data):
            page_start = at & ~(PAGE - 1)
            try:
                decode_page(data, at + 8, page_start + PAGE)
            except Refused:
                continue
            found.append((int.from_bytes(data[at:at + 8], "little") - 1, address + page_start))
            if len(found) >= want:
                return found
    return found


def find_linear(image: MemoryImage, pages=None, want: int = 200) -> tuple[int, int] | None:
    """(start of the linear map, the physical address it maps), the second tried in 1 GiB steps against the back
    pointers of objects whose LZ4 block decodes; None when no step fits at least half of them (and at least 2)."""
    reader = Reader(image)
    try:
        sample = _sample_heads(reader, _tasks(image, pages, 1024), want)
        if not sample:
            return None
        page_offset = collections.Counter(page_offset_of(h) for h, _ in sample).most_common(1)[0][0]
        sample = [(h, p) for h, p in sample if page_offset_of(h) == page_offset]
        low = min(item.start for item in image.ranges)
        high = max(item.end for item in image.ranges)
        offsets = [h - page_offset for h, _ in sample]
        best, best_count = None, 0
        for step in range((low - max(offsets)) // GIB, (high - min(offsets)) // GIB + 2):
            linear = (page_offset, step * GIB)
            count = sum(back_pointer(reader, linear, h, p) == "agrees" for h, p in sample)
            if count > best_count:
                best, best_count = linear, count
        return best if best_count >= 2 and 2 * best_count >= len(sample) else None
    finally:
        reader.close()


def find_memstart(image: MemoryImage, pages=None) -> int | None:
    """The physical address at the start of the linear map (``find_linear``), or None."""
    found = find_linear(image, pages)
    return found[1] if found else None


def _tasks(image: MemoryImage, pages, batch: int) -> list[tuple[int, int, bool]]:
    """(address, pages, pool) batches, each inside one range; ``pages`` None means every whole page of the image."""
    tasks = []
    if pages is None:
        for item in image.ranges:
            first = (item.start + PAGE - 1) & ~(PAGE - 1)
            total = (item.end + 1 - first) // PAGE
            for done in range(0, max(total, 0), batch):
                tasks.append((first + done * PAGE, min(batch, total - done), False))
        return tasks
    run_start, run_count, run_range = None, 0, None
    for address in sorted(set(pages)):
        found = image.find_range(address)
        if found is None or address + PAGE - 1 > found.end:
            continue
        if run_start is not None and address == run_start + run_count * PAGE and found is run_range \
                and run_count < batch:
            run_count += 1
            continue
        if run_start is not None:
            tasks.append((run_start, run_count, True))
        run_start, run_count, run_range = address, 1, found
    if run_start is not None:
        tasks.append((run_start, run_count, True))
    return tasks


# --- workers -------------------------------------------------------------------------------------------------------

_W: dict = {}


def _init(path, fmt, base, strict, linear, patterns, encodings, text_index) -> None:
    image = MemoryImage(path, fmt=fmt, base=base, strict=strict)
    _W.update(image=image, reader=Reader(image), linear=linear, patterns=patterns, encodings=encodings,
              text_index=text_index)


_PAGE_RANGE = MemoryRange(0, 0, PAGE - 1, 0)


def _searches(page: bytes) -> tuple[list, list]:
    from .scanner import scan_chunk

    hits = []
    if _W["patterns"]:
        chunk = Chunk(_PAGE_RANGE, 0, page, 0, PAGE)
        hits = [(h.pattern, h.category, h.encoding, h.address, h.length, h.value)
                for h in scan_chunk(chunk, _W["patterns"], _W["encodings"])]
    text = []
    if _W["text_index"]:
        from . import indicator_text

        text = [(t.kind, t.value, t.basis, t.encoding, t.offset, t.token, t.indicator_file)
                for t in indicator_text.scan(page, _W["text_index"])]
    return hits, text


def _batch(task) -> tuple[list, dict]:
    address, count, pool = task
    image, reader = _W["image"], _W["reader"]
    stats: collections.Counter = collections.Counter()
    results = []
    data = reader.read(address, count * PAGE) or b""
    for index in range(len(data) // PAGE):
        page_address = address + index * PAGE
        page = data[index * PAGE:(index + 1) * PAGE]
        found = heads(page)
        stats["pages"] += 1
        stats["heads"] += len(found)
        for at in found:
            handle = int.from_bytes(page[at:at + 8], "little") - 1
            try:
                decoded, used = decode_page(page, at + 8, PAGE)
            except Refused as error:
                stats["refused"] += 1
                stats["refused: " + error.code] += 1
                continue
            hits, text = _searches(decoded)
            results.append((KIND_LZ4, page_address + at, image.offset_of(page_address + at), used, handle,
                            back_pointer(reader, _W["linear"], handle, page_address),
                            hashlib.sha256(decoded).hexdigest(), decoded, hits, text))
        if pool and not found:
            stats["pool_pages_without_head"] += 1
            hits, text = _searches(page)
            results.append((KIND_RAW, page_address, image.offset_of(page_address), PAGE, None, "not checked",
                            hashlib.sha256(page).hexdigest(), page, hits, text))
    return results, dict(stats)


# --- owners --------------------------------------------------------------------------------------------------------

def swap_pte(entry: int, release: tuple) -> tuple[int, int] | None:
    """(swap type, offset) of an arm64 last-level page-table entry that holds a swap entry, else None."""
    if not entry or entry & 1 or entry >> 58 & 1:   # none, valid, or PTE_PROT_NONE (bit 58, only when not valid)
        return None
    if release >= (6, 0):
        kind = (entry >> 3) & 0x1F
    else:
        kind = (entry >> 2) & 0x3F
    return kind, (entry >> 8) & ((1 << 50) - 1)


def shmem_swap(entry: int) -> tuple[int, int] | None:
    """(swap type, offset) of a shmem xarray value entry, else None."""
    if not entry & 1:
        return None
    value = entry >> 1
    return value >> 58, value & ((1 << 58) - 1)


def table_layout(table: bytes, known) -> dict | None:
    """The zram table's entry stride, chosen as the one whose first words are most often handles in ``known``
    (anything that supports ``in``), and {handle: (slot, flags word)} for every slot whose handle is known."""
    best = None
    for stride in (16, 24, 32):
        count = sum(1 for at in range(0, len(table) - 15, stride)
                    if struct.unpack_from("<Q", table, at)[0] in known)
        if count and (best is None or count > best[1]):
            best = (stride, count)
    if best is None:
        return None
    stride = best[0]
    by_handle = {}
    for slot, at in enumerate(range(0, len(table) - 15, stride)):
        handle, flags = struct.unpack_from("<QQ", table, at)
        if handle in known:
            by_handle[handle] = (slot, flags)
    return {"stride": stride, "by_handle": by_handle, "matched": best[1]}


class _PoolHandles:
    """``handle in pool``: the handle's word, read through the linear map, names a zsmalloc page."""

    def __init__(self, ctx, pm):
        from .kernel import pages as pages_mod

        self.ctx, self.pm, self.code = ctx, pm, pages_mod.CODE["zsmalloc"]

    def __contains__(self, handle: int) -> bool:
        if not handle or page_offset_of(handle) is None:
            return False
        obj = self.ctx.u64(handle)
        return obj is not None and self.pm.code(obj >> OBJ_PFN_SHIFT) == self.code


def _release(profile) -> tuple:
    from .kernel.rammap import kernel_release

    found = re.match(r"(\d+)\.(\d+)", kernel_release(profile))
    return (int(found[1]), int(found[2])) if found else (0, 0)


def _owners(profile, ctx, pm, lookup, step) -> dict:
    """{"by_handle": {handle: (slot, flags)}, "by_slot": {slot: [owner text]}, "notes": {...}}."""
    from .kernel import files, pidtable, tasks, vmalloc
    from .kernel.pages import read_pointer

    notes: dict = {}
    result = {"by_handle": {}, "by_slot": {}, "notes": notes}
    step("listing kernel virtual memory areas to find the zram table")
    areas, _ = vmalloc.list_areas(ctx, lookup)
    tables = [area for area in areas if vmalloc.caller_group(area.caller) == "zram tables" and area.pages]
    notes["zram_table_areas"] = len(tables)
    known = _PoolHandles(ctx, pm)
    layouts = []
    for area in tables:
        blob = b"".join(ctx.memory.read(pfn << 12, PAGE) for pfn in area.pages)
        layout = table_layout(blob, known)
        if layout:
            layouts.append(layout)
    if len(layouts) != 1:
        notes["reason"] = (f"{len(layouts)} zram tables with zsmalloc handles were found; owners are linked only "
                           "when there is exactly one")
        return result
    layout = layouts[0]
    notes["table_stride"] = layout["stride"]
    notes["table_slots_with_handles"] = len(layout["by_handle"])
    raw = ctx.read_kva(profile.symbol("nr_swapfiles"), 4) if "nr_swapfiles" in profile.symbols else None
    swapfiles = struct.unpack("<I", raw)[0] if raw else None
    notes["nr_swapfiles"] = swapfiles
    if swapfiles != 1:
        notes["reason"] = "the swap device count is not 1, so a swap entry's type cannot be tied to the zram table"
        return result
    walker = getattr(ctx.arch, "user_swap_entries", None)
    if walker is None:
        notes["reason"] = "swap entries in page tables are read on arm64 only"
        return result
    release = _release(profile)
    step("listing processes and reading their swap entries")
    reader = tasks.TaskReader(ctx)
    reader.index_nodes(pm)
    reader.index_vmas(pm)
    processes = reader.processes()
    processes += reader.pid_table_processes(processes, profile)
    tasks.attribute(ctx, processes, pm, files.PathResolver(ctx), reader, with_files=False)
    o = {"vm_file": profile.offset("vm_area_struct", "vm_file"),
         "vm_pgoff": profile.offset("vm_area_struct", "vm_pgoff"),
         "f_mapping": profile.offset("file", "f_mapping"),
         "a_ops": profile.offset("address_space", "a_ops"),
         "i_pages": profile.offset("address_space", "i_pages") + profile.offset("xarray", "xa_head")}
    by_slot: dict = collections.defaultdict(list)
    shmem_leaves: dict = {}
    counts = collections.Counter()

    def add(slot, kind, process, va, name):
        counts[kind] += 1
        by_slot[slot].append(f"pid {process.pid} {process.comm} {va:#x} {name}".rstrip())

    for process in processes:
        if process.kernel_thread or not process.mm:
            continue
        pgd = reader.pgd_pa(process)
        starts = [r.start for r in process.regions]
        if pgd is not None:
            for va, entry in walker(ctx.memory, pgd):
                swap = swap_pte(entry, release)
                if swap is None or swap[0] != 0:
                    continue
                at = bisect.bisect_right(starts, va) - 1
                name = process.regions[at].name if at >= 0 and va < process.regions[at].end else ""
                add(swap[1], "anonymous swap entries", process, va, name)
        for region in process.regions:
            if not region.vma:
                continue
            file = read_pointer(ctx, region.vma + o["vm_file"])
            mapping = read_pointer(ctx, file + o["f_mapping"]) if file else None
            if not mapping or not ctx.shmem_aops or read_pointer(ctx, mapping + o["a_ops"]) != ctx.shmem_aops:
                continue
            if mapping not in shmem_leaves:
                head = read_pointer(ctx, mapping + o["i_pages"])
                shmem_leaves[mapping] = pidtable.xa_walk(ctx, head, values=True)[0] if head else []
            pgoff = ctx.u64(region.vma + o["vm_pgoff"]) or 0
            for index, entry in shmem_leaves[mapping]:
                swap = shmem_swap(entry)
                va = region.start + (index - pgoff) * PAGE
                if swap is None or swap[0] != 0 or not region.start <= va < region.end:
                    continue
                add(swap[1], "shared memory swap entries", process, va, region.name)
    notes.update(counts)
    result["by_handle"] = layout["by_handle"]
    result["by_slot"] = dict(by_slot)
    return result


def kernel_view(image: MemoryImage, kallsyms_text=None, btf_data=None, progress=None) -> dict:
    """Pool pages, the linear map and the owner chain from the kernel's own records."""
    from .kernel import modules
    from .kernel import pages as pages_mod
    from .kernel import profile as profile_mod
    from .kernel.memory import PhysicalMemory
    from .kernel.rammap import supported

    def step(message):
        if progress:
            progress(message)

    memory = PhysicalMemory(image)
    try:
        step("finding the kernel's types and symbols in the capture")
        profile = profile_mod.build(memory, kallsyms_text, btf_data)
        supported(profile)
        step("classifying every page from the kernel's page records")
        pm, ctx = pages_mod.classify(profile)
        if pm.shift != 12:
            raise ValueError("zram is read for 4 KiB pages only")
        lookup = modules.SymbolLookup(profile.symbols, modules.list_modules(ctx))
        pages_mod.name_movable(pm, lookup, ctx)   # names zsmalloc pages, as ram-map does
        code = pages_mod.CODE["zsmalloc"]
        pool = [(pm.first_pfn + i) << 12 for i, c in enumerate(pm.codes) if c == code]
        linear = (ctx.direct.page_offset, ctx.direct.phys_offset)
        owners = _owners(profile, ctx, pm, lookup, step)
        return {"pages": pool, "linear": linear, "owners": owners, "kernel": profile.describe()}
    finally:
        memory.close()


def pages_from_runs(path) -> list[int]:
    """Every page of the rows classed ``zsmalloc`` in a ram-map ``page-runs.csv``."""
    pages = []
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            if row.get("class") == "zsmalloc":
                start = int(row["first_physical_address"], 16)
                pages.extend(start + i * PAGE for i in range(int(row["pages"])))
    return pages


# --- the run -------------------------------------------------------------------------------------------------------

PAGE_FIELDS = ["page_index", "side_offset", "kind", "object_physical_address", "object_file_offset",
               "compressed_length", "handle", "back_pointer", "sha256", "owner", "note"]
HIT_FIELDS = ["found_in", "pattern", "category", "encoding", "value", "page_index", "side_offset", "offset_in_page",
              "length", "kind", "object_physical_address", "object_file_offset", "back_pointer", "owner"]
TEXT_FIELDS = ["found_in", "kind", "value", "basis", "encoding", "token", "indicator_file", "page_index",
               "side_offset", "offset_in_page", "object_physical_address", "object_file_offset", "owner"]
CARVE_FIELDS = ["found_in", "kind", "status", "page_index", "side_offset", "offset_in_page", "size", "sha256", "path",
                "object_physical_address", "object_file_offset", "owner"]


def _owner(owners, handle, used) -> tuple[str, str]:
    if owners is None:
        return OWNER_UNKNOWN, "kernel records not read (give --kallsyms and --btf)"
    if handle is None:
        return OWNER_UNKNOWN, "no handle in the page"
    found = owners["by_handle"].get(handle)
    if found is None:
        return OWNER_UNKNOWN, owners["notes"].get("reason", "no zram table slot holds this handle")
    slot, flags = found
    if flags & SIZE_MASK != used:
        return OWNER_UNKNOWN, f"zram slot {slot} holds this handle but its size {flags & SIZE_MASK} differs"
    named = owners["by_slot"].get(slot)
    if not named:
        return OWNER_UNKNOWN, f"zram slot {slot}; no process swap entry names this slot"
    more = f"; and {len(named) - MAX_OWNERS_SHOWN} more" if len(named) > MAX_OWNERS_SHOWN else ""
    return "; ".join(named[:MAX_OWNERS_SHOWN]) + more, f"zram slot {slot}: chain closed"


def _carve_page(page: bytes):
    from .carve import CARVE_SIGNATURES, DETECT_SIGNATURES, PARSERS, COMPLETE_WORD

    for kind, signature in {**CARVE_SIGNATURES, **DETECT_SIGNATURES}.items():
        at = page.find(signature)
        while at != -1:
            if kind in DETECT_SIGNATURES:
                yield kind, "detected", at, None
            else:
                state, end, _reason = PARSERS[kind](page[at:])
                if state == "ok":
                    yield kind, COMPLETE_WORD[kind], at, page[at:at + end]
                elif state == "short":
                    yield kind, "truncated", at, page[at:]
            at = page.find(signature, at + 1)


def run(image_path, out, *, fmt: str = "auto", base: int = 0, strict: bool = True, pages=None, workers: int = 1,
        batch_pages: int = 1024, patterns=(), encodings=("ascii", "utf-16le"), text_index=None, carve: bool = False,
        linear=None, owners=None, mode: str | None = None, progress=None) -> dict:
    """Decode the zsmalloc objects of ``image_path`` into ``out``. Returns the summary. The image is only read."""
    from .carve import EXTENSIONS

    started = time.monotonic()
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    image = MemoryImage(image_path, fmt=fmt, base=base, strict=strict)
    if linear is None:
        linear = find_linear(image, pages)
    tasks = _tasks(image, pages, max(1, batch_pages))
    stats: collections.Counter = collections.Counter()
    backs: collections.Counter = collections.Counter()
    owned = collections.Counter()
    hit_counts: collections.Counter = collections.Counter()
    text_counts: collections.Counter = collections.Counter()
    carve_counts: collections.Counter = collections.Counter()
    side_path = out / "zram-pages.bin"
    carved_dir = out / "carved"
    initargs = (str(image_path), fmt, base, strict, linear, list(patterns), tuple(encodings), text_index)
    files = {name: open(out / name, "w", newline="", encoding="utf-8")
             for name in ("zram-pages.csv", "zram-hits.csv", "zram-indicator-hits.csv", "zram-carve.csv")}
    writers = {name: csv.writer(handle) for name, handle in files.items()}
    writers["zram-pages.csv"].writerow(PAGE_FIELDS)
    writers["zram-hits.csv"].writerow(HIT_FIELDS)
    writers["zram-indicator-hits.csv"].writerow(TEXT_FIELDS)
    writers["zram-carve.csv"].writerow(CARVE_FIELDS)
    index = 0
    pool = None
    try:
        if workers > 1:
            import multiprocessing

            pool = multiprocessing.Pool(workers, initializer=_init, initargs=initargs)
            results = pool.imap(_batch, tasks)
        else:
            _init(*initargs)
            results = map(_batch, tasks)
        with open(side_path, "xb") as side:
            for done, (rows, batch_stats) in enumerate(results, 1):
                stats.update(batch_stats)
                for kind, address, file_offset, used, handle, back, sha, data, hits, text in rows:
                    side.write(data)
                    owner, note = _owner(owners, handle, used)
                    owned["owner known" if note.endswith("chain closed") else OWNER_UNKNOWN] += 1
                    backs[back] += 1
                    where = [f"{address:#x}", file_offset if file_offset is not None else ""]
                    writers["zram-pages.csv"].writerow(
                        [index, index * PAGE, kind] + where +
                        [used, f"{handle:#x}" if handle is not None else "", back, sha, owner,
                         RAW_NOTE if kind == KIND_RAW else note])
                    for pattern, category, encoding, at, length, value in hits:
                        hit_counts[pattern] += 1
                        writers["zram-hits.csv"].writerow(
                            [FOUND_IN, pattern, category, encoding, _safe(value), index, index * PAGE + at, at,
                             length, kind] + where + [back, owner])
                    for t_kind, value, basis, encoding, at, token, ifile in text:
                        text_counts[t_kind] += 1
                        writers["zram-indicator-hits.csv"].writerow(
                            [FOUND_IN, t_kind, _safe(value), basis, encoding, _safe(token), ifile, index,
                             index * PAGE + at, at] + where + [owner])
                    if carve:
                        for c_kind, status, at, content in _carve_page(data):
                            carve_counts[f"{c_kind} {status}"] += 1
                            path = ""
                            if content is not None:
                                carved_dir.mkdir(exist_ok=True)
                                suffix = "" if status != "truncated" else ".partial"
                                path = carved_dir / f"zram-{index:08d}-{at:04x}_{c_kind}.{EXTENSIONS[c_kind]}{suffix}"
                                path.write_bytes(content)
                            writers["zram-carve.csv"].writerow(
                                [FOUND_IN, c_kind, status, index, index * PAGE + at, at,
                                 len(content) if content is not None else "",
                                 hashlib.sha256(content).hexdigest() if content is not None else "", str(path)]
                                + where + [owner])
                    index += 1
                if progress and (done % 64 == 0 or done == len(tasks)):
                    progress(f"zram: {done:,} of {len(tasks):,} batches, {index:,} pages written")
    finally:
        if pool is not None:
            pool.close()
            pool.join()
        if "reader" in _W and workers <= 1:
            _W.pop("reader").close()
            _W.clear()
        for handle in files.values():
            handle.close()
    os.chmod(side_path, stat.S_IREAD)
    summary = {
        "mode": mode or (MODE_WHOLE if pages is None else MODE_RUNS),
        "pages_considered": stats["pages"],
        "heads": stats["heads"],
        "pages_decoded": index - stats["pool_pages_without_head"],
        "refused": stats["refused"],
        "refused_by_reason": {k[len("refused: "):]: v for k, v in sorted(stats.items()) if k.startswith("refused: ")},
        "pool_pages_without_head": stats["pool_pages_without_head"],
        "pages_written": index,
        "back_pointer": dict(backs),
        "owners": dict(owned),
        "owner_notes": owners["notes"] if owners else {"reason": "kernel records not read"},
        "linear_map": {"page_offset": f"{linear[0]:#x}", "phys_offset": f"{linear[1]:#x}"} if linear else None,
        "hits": dict(hit_counts),
        "indicator_hits": dict(text_counts),
        "carve": dict(carve_counts),
        "workers": workers,
        "seconds": round(time.monotonic() - started, 1),
        "side_file": str(side_path),
        "side_file_sha256": _sha256_file(side_path),
    }
    return summary


def _safe(value):
    from .report import csv_safe

    return csv_safe(value)


def _sha256_file(path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def markdown(doc: dict) -> str:
    s = doc["summary"]
    lines = [
        "# Compressed memory (zram)",
        "",
        f"- Image: `{Path(doc['image']['path']).name}`, SHA-256 `{doc['integrity']['before']}`; unchanged after the "
        f"run: {'yes' if doc['integrity']['unchanged'] else 'NO'}",
        f"- Tool: {doc['tool']}, commit {doc['commit']}",
        f"- Pages read: {s['mode']}; {s['pages_considered']:,} pages, {s['heads']:,} object heads",
        f"- Decoded LZ4 pages: {s['pages_decoded']:,}; heads refused: {s['refused']:,}",
        f"- Pool pages without an object head (copied, not explained): {s['pool_pages_without_head']:,}",
        f"- Back pointer: " + ", ".join(f"{k} {v:,}" for k, v in sorted(s["back_pointer"].items())),
        f"- Owners: " + ", ".join(f"{k} {v:,}" for k, v in sorted(s["owners"].items())),
        f"- Side file: `zram-pages.bin` ({s['pages_written']:,} pages, SHA-256 `{s['side_file_sha256']}`), "
        "page map `zram-pages.csv`",
        f"- Hits found in compressed memory: " + (", ".join(f"{k} {v:,}" for k, v in sorted(s["hits"].items()))
                                                 or "none searched or none found"),
        f"- Workers: {s['workers']}; {s['seconds']} s",
        "",
        "## What this means",
        "",
    ]
    lines += [f"- {note}" for note in NOTES]
    return "\n".join(lines) + "\n"


def write_outputs(out, doc: dict) -> None:
    out = Path(out)
    (out / "zram.json").write_text(json.dumps(doc, indent=2), encoding="utf-8")
    (out / "zram.md").write_text(markdown(doc), encoding="utf-8")
