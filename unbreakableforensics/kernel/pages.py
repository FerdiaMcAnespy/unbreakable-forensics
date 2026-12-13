"""Explain every physical page from the kernel's own page records.

Linux keeps one ``struct page`` per physical page frame. With
``CONFIG_SPARSEMEM_VMEMMAP`` (x86_64 default) the record for frame ``pfn``
is at ``vmemmap_base + pfn * sizeof(struct page)``. The fields used here and
their meaning follow ``include/linux/mm_types.h`` and
``include/linux/page-flags.h`` at Linux v6.1:

* ``page_type`` (shares space with ``_mapcount``): a page is of type T when
  ``page_type & (0xf0000000 | T) == 0xf0000000``; T is 0x80 for a free page in
  the buddy allocator, 0x100 offline, 0x200 page table, 0x400 guard.
* ``private`` of a free buddy page holds the order of the free block (2^order
  pages starting here).
* ``compound_head`` (second word) has bit 0 set on tail pages of a compound
  (multi-page) allocation and then points to the head page.
* ``flags`` carries ``PG_slab``, ``PG_reserved`` and the rest of
  ``enum pageflags`` (bit numbers read from the BTF).
* the low two bits of ``mapping`` say what it points to: 0 an address space
  (page cache), 1 an anon_vma (anonymous memory), 2 non-LRU movable pages
  (``movable_operations``, used by zsmalloc for zram), 3 KSM.

The totals are then compared with the kernel's own counters
(``vm_zone_stat`` and ``vm_node_stat``), which are maintained independently
by the allocator. A capture taken while the system runs is not atomic, so
small differences are expected and are reported rather than hidden.
"""

from __future__ import annotations

import collections
import struct
from dataclasses import dataclass, field

from . import arch as arch_mod
from .memory import PAGE_SIZE
from .profile import KernelProfile, ProfileError

PAGE_TYPE_BASE = 0xF0000000
# The page_type values depend on the release: kernel/releases.py page_types().
MAX_FRAMES = 1 << 26  # frames in one page map (256 GiB of 4 KiB pages); max_pfn and the range ends are untrusted
MAX_COUNTERS = 1024  # entries in one vm_stat table; the count is an enum value from the capture's BTF
MAX_ORDER_PAGES = 1 << 10  # largest buddy block on Linux 6.1 with 4 KiB pages (MAX_ORDER 11)

# Class codes. Order matters only for display.
CLASSES = [
    ("not_in_image", "Not in the capture"),
    ("struct_page_unreadable", "Page record not readable"),
    ("free_buddy", "Free (buddy allocator)"),
    ("free_unlisted", "Free or being freed (no owner, reference count 0)"),
    ("file", "File cache (page cache)"),
    ("shmem", "Shared memory (tmpfs, memfd, ashmem)"),
    ("anon", "Process anonymous memory (heap, stack, private data)"),
    ("ksm", "Merged identical pages (KSM)"),
    ("zsmalloc", "Compressed swap storage (zram / zsmalloc)"),
    ("movable_other", "Other non-LRU movable pages"),
    ("slab", "Kernel object caches (slab)"),
    ("page_table", "Page tables"),
    ("kernel_image", "Kernel code and data (kernel image)"),
    ("reserved", "Reserved by firmware or early boot"),
    ("kernel_compound", "Kernel multi-page allocation (for example large kmalloc)"),
    ("vmalloc", "Kernel virtual memory (vmalloc: thread stacks, BPF, module code, zram tables)"),
    ("kernel_user_mapped", "Kernel page mapped into a process (for example a Binder buffer)"),
    ("kernel_other", "Kernel single-page allocation, not yet explained"),
    ("offline_or_guard", "Offline or guard page"),
]
CODE = {name: index for index, (name, _label) in enumerate(CLASSES)}
LABEL = dict(CLASSES)


@dataclass
class PageMap:
    """One class code per page frame, plus the details gathered on the way."""

    first_pfn: int
    end_pfn: int
    codes: bytearray
    tail: bytearray  # 1 where the frame is a compound tail (class copied from its head)
    counts: collections.Counter = field(default_factory=collections.Counter)
    buddy_orders: collections.Counter = field(default_factory=collections.Counter)
    slab_caches: collections.Counter = field(default_factory=collections.Counter)  # name -> pages
    file_mappings: collections.Counter = field(default_factory=collections.Counter)  # mapping -> pages
    movable_ops: collections.Counter = field(default_factory=collections.Counter)  # ops address -> pages
    movable_names: dict = field(default_factory=dict)  # ops address -> symbol name
    mapping_of: dict = field(default_factory=dict)  # pfn -> mapping (file and shmem pages)
    movable_of: dict = field(default_factory=dict)  # pfn -> movable_operations address
    slab_of: dict = field(default_factory=dict)  # pfn -> kmem_cache address
    slab_names: dict = field(default_factory=dict)  # kmem_cache address -> cache name
    ram_pages: int = 0
    shift: int = 12  # log2 of the page frame size (14 for 16 KiB pages)

    def code(self, pfn: int) -> int:
        if self.first_pfn <= pfn < self.end_pfn:
            return self.codes[pfn - self.first_pfn]
        return CODE["not_in_image"]

    def name(self, pfn: int) -> str:
        return CLASSES[self.code(pfn)][0]


class PageContext:
    """Addresses and layouts needed to read ``struct page`` records."""

    def __init__(self, profile: KernelProfile):
        self.p = profile
        self.memory = profile.memory
        self.arch = profile.arch
        if self.arch.name in ("arm32", "x86_32"):
            layout = arm32_layout(profile) if self.arch.name == "arm32" else x86_32_layout(profile)
            self.arch, self.direct = layout["arch"], layout["direct"]
        elif not self.arch.walker:
            raise ProfileError(f"page-table walking for {self.arch.name} is not implemented yet")
        else:
            self.direct = self.arch.direct_map(profile)
            # Where page records start, and the frame of the first one: the virtual memory map from
            # frame 0 on 64-bit kernels; arm32_layout gives a 32-bit ARM kernel's instead.
            layout = {"record_base": self.direct.vmemmap_base, "record_first_pfn": 0,
                      "max_pfn": profile.u64_symbol("max_pfn")}
            layout["linear_end_pfn"] = layout["max_pfn"]
        self.cr3 = profile.image_pa(profile.symbol(self.arch.page_table_root))
        self.page_offset_base = self.direct.page_offset
        self.vmemmap_base = self.direct.vmemmap_base or None  # 32-bit ARM has no virtual memory map
        self.record_base = layout["record_base"]
        self.record_first_pfn = layout["record_first_pfn"]
        self.record_sections = layout.get("record_sections")  # 32-bit ARM static sections only
        self.max_pfn = layout["max_pfn"]
        self.linear_end_pfn = layout["linear_end_pfn"]  # the end of the linear map: low memory only on 32-bit ARM
        # The page frame size: 4 KiB, or 16 KiB on an arm64 kernel whose walk the profile accepted with 16 KiB pages
        # (kernel/arch.py). Reads below still step in 4 KiB pieces, which is correct for either size.
        self.shift = getattr(self.arch, "page_shift", 12)
        self.frame = 1 << self.shift
        # Bytes in a kernel pointer: 8 on 64-bit kernels; 4 on 32-bit ones (experimental)
        self.pointer_size = getattr(profile, "pointer_size", None) or 8
        # Where kernel space starts on a 32-bit kernel (CONFIG_PAGE_OFFSET, kernel/pagesize.py); None when
        # not read, and unused on 64-bit kernels
        self.kernel_start = (getattr(profile, "page_size", None) or {}).get("page_offset")
        self.page_size = profile.size("page")
        # A 32-bit kernel's struct page is smaller; its size and fields come from the kernel's own types. Not yet
        # checked against a real 32-bit kernel (v4-13-32bit-design.md).
        if self.page_size != 64 and not (self.pointer_size == 4 and 24 <= self.page_size < 64
                                         and self.page_size % 4 == 0):
            raise ProfileError(f"struct page is {self.page_size} bytes; only 64-byte layouts are supported "
                               "(and, on 32-bit kernels, 24 to 60 bytes)")
        flags = profile.enum("pageflags")
        # Linux 6.12 (and later) has no PG_slab: a slab page is the page type PGTY_slab, kept in the top byte of
        # page_type with the other types (https://raw.githubusercontent.com/torvalds/linux/v6.12/include/linux/
        # page-flags.h lines 940-957 and 992-1003). The values are read from the BTF's enum pagetype.
        try:
            pagetype = profile.enum("pagetype")
        except ProfileError:
            pagetype = {}
        self.type_byte = pagetype if "PGTY_buddy" in pagetype else None
        if "PG_slab" not in flags and not (self.type_byte and "PGTY_slab" in self.type_byte):
            raise ProfileError("the BTF has neither PG_slab in enum pageflags nor PGTY_slab in enum pagetype, so "
                               "slab pages cannot be recognised")
        for bit in ("PG_slab", "PG_reserved", "PG_head"):
            if bit in flags and not 0 <= flags[bit] < 64:
                raise ProfileError(f"the BTF gives {bit} the bit {flags[bit]}, outside a 64-bit word")
        if "PG_reserved" not in flags or "PG_head" not in flags:
            raise ProfileError("the BTF's enum pageflags has no PG_reserved or no PG_head")
        self.pg_slab = 1 << flags["PG_slab"] if "PG_slab" in flags else 0
        from .rammap import kernel_release  # late: rammap imports this module
        from .releases import page_types

        self.page_types = page_types(kernel_release(profile))
        self.pg_reserved = 1 << flags["PG_reserved"]
        self.pg_head = 1 << flags["PG_head"]
        self.off = {
            "flags": profile.offset("page", "flags"),
            "compound_head": profile.offset("page", "compound_head"),
            "mapping": profile.offset("page", "mapping"),
            "private": profile.offset("page", "private"),
            "page_type": profile.offset("page", "page_type"),
            "_refcount": profile.offset("page", "_refcount"),
        }
        for name, at in self.off.items():
            if not 0 <= at <= self.page_size - (4 if name in ("page_type", "_refcount") else self.pointer_size):
                raise ProfileError(f"the BTF places page.{name} at byte {at}, outside the {self.page_size}-byte "
                                   "struct page")
        self.text_pfn = profile.image_pa(profile.symbol("_text")) >> self.shift
        self.end_pfn = (profile.image_pa(profile.symbol("_end")) + self.frame - 1) >> self.shift
        self.shmem_aops = profile.symbols.get("shmem_aops")

    def kva(self, va: int | None) -> int | None:
        """Kernel virtual to physical: direct map, then kernel image, then page tables. None for no address (a frame
        with no page record, in a 32-bit section without records)."""
        if va is None:
            return None
        pa = self.direct.to_phys(va, (self.linear_end_pfn << self.shift) - self.direct.phys_offset)
        if pa is not None:
            return pa
        pa = self.arch.translate(self.memory, self.cr3, va)
        return pa

    def pfn_kva(self, pfn: int) -> int:
        """Linear-map virtual address of a page frame."""
        return self.direct.pfn_to_virt(pfn)

    def read_kva(self, va: int, length: int) -> bytes | None:
        pa = self.kva(va)
        if pa is None:
            return None
        try:
            if (pa & 0xFFF) + length <= PAGE_SIZE:
                return self.memory.read(pa, length)
            out = bytearray()
            while length:
                pa = self.kva(va)
                if pa is None:
                    return None
                step = min(length, PAGE_SIZE - (pa & 0xFFF))
                out += self.memory.read(pa, step)
                va += step
                length -= step
            return bytes(out)
        except ValueError:
            return None

    def u64(self, va: int) -> int | None:
        data = self.read_kva(va, 8)
        return None if data is None else struct.unpack("<Q", data)[0]

    def ptr(self, va: int) -> int | None:
        """A kernel pointer at ``va``, of the kernel's own pointer size."""
        size = getattr(self, "pointer_size", 8)
        data = self.read_kva(va, size)
        return None if data is None else int.from_bytes(data, "little")

    def cstring(self, va: int, limit: int = 256) -> str | None:
        data = self.read_kva(va, limit) if va else None
        if data is None:
            data = self.read_kva(va, 1) if va else None
            if data is None:
                return None
            # string near a page boundary: read up to the end of its page
            data = self.read_kva(va, PAGE_SIZE - (self.kva(va) & 0xFFF))
        end = data.find(b"\0")
        return (data if end == -1 else data[:end]).decode("utf-8", "replace")


def arm32_layout(profile) -> dict:
    """Where a 32-bit ARM kernel's linear map and page records are.

    The walk and the linear map come from the kernel's configuration (kernel/pagesize.py, read by the gate) through
    arch.arm32_for and arch.arm32_direct_map, with __pv_phys_pfn_offset read from the capture when the kernel has it.
    The page records are the flat memory model's: frame N's struct page is at mem_map + (N - ARCH_PFN_OFFSET), and
    ARCH_PFN_OFFSET is PHYS_OFFSET >> PAGE_SHIFT (include/asm-generic/memory_model.h lines 14 to 20 and
    arch/arm/include/asm/memory.h line 381 at v6.1); mem_map is a variable of mm/memory.c (lines 98 to 103) holding
    the array's address. max_pfn and max_low_pfn are absolute frame numbers (find_limits in arch/arm/mm/init.c);
    the linear map ends at max_low_pfn, above which is high memory. A kernel with static sections instead of mem_map
    is refused until that reader exists."""

    record = getattr(profile, "page_size", None) or {}

    def word(name: str) -> int:
        return int.from_bytes(profile.memory.read(profile.image_pa(profile.symbol(name)), 4), "little")

    try:
        arch = arch_mod.arm32_for(record)
        pv = word("__pv_phys_pfn_offset") if "__pv_phys_pfn_offset" in profile.symbols else None
        direct = arch_mod.arm32_direct_map(record, pv)
    except arch_mod.ArchitectureError as error:
        raise ProfileError(f"32-bit ARM: {error}") from None
    found = {"arch": arch, "direct": direct, "max_pfn": word("max_pfn"), "linear_end_pfn": word("max_low_pfn")}
    if "mem_map" in profile.symbols:
        return dict(found, record_base=word("mem_map"), record_first_pfn=direct.phys_offset >> 12)
    if "mem_section" in profile.symbols:
        return dict(found, record_base=None, record_first_pfn=0, record_sections=arm32_sections(profile))
    raise ProfileError("32-bit ARM: the kernel has neither mem_map nor mem_section, so its page records cannot be found")


def x86_32_layout(profile) -> dict:
    """Where a 32-bit x86 kernel's linear map and page records are. The walk and the
    linear map come from the kernel's configuration (arch.x86_32_for and arch.x86_32_direct_map). The page records
    are the flat memory model's, the default for 32-bit x86 without NUMA (arch/x86/Kconfig, ARCH_FLATMEM_ENABLE):
    frame N's struct page is at mem_map + N, since ARCH_PFN_OFFSET is 0 there (include/asm-generic/memory_model.h
    lines 14 to 20 at v6.1). The linear map ends at max_low_pfn, above which is high memory.
    shortcut: a kernel with static sections (mem_section) and no mem_map is refused; read its sections when one is
    met (SECTION_SIZE_BITS is 29 with PAE and 26 without, arch/x86/include/asm/sparsemem.h)."""
    record = getattr(profile, "page_size", None) or {}

    def word(name: str) -> int:
        return int.from_bytes(profile.memory.read(profile.image_pa(profile.symbol(name)), 4), "little")

    try:
        arch, direct = arch_mod.x86_32_for(record), arch_mod.x86_32_direct_map(record)
    except arch_mod.ArchitectureError as error:
        raise ProfileError(f"32-bit x86: {error}") from None
    if "mem_map" not in profile.symbols:
        raise ProfileError("32-bit x86: the kernel has no mem_map, and its static sections are not read, so its "
                           "page records cannot be found")
    return {"arch": arch, "direct": direct, "max_pfn": word("max_pfn"), "linear_end_pfn": word("max_low_pfn"),
            "record_base": word("mem_map"), "record_first_pfn": 0}


# Static sections on 32-bit ARM. arch/arm/include/asm/sparsemem.h lines 22 and 23
# at v6.1: MAX_PHYSMEM_BITS 36 and SECTION_SIZE_BITS 28, so 256 sections of 2**16 four-KiB frames.
# shortcut: a machine may define its own MAX_PHYSMEM_BITS and SECTION_SIZE_BITS (the same file, line 21); read them
# when a 32-bit kernel with its own values is met.
ARM32_SECTION_PFN_SHIFT = 28 - 12
ARM32_SECTIONS = 1 << (36 - 28)
# The flag bits below SECTION_MAP_LAST_BIT, 4 or 5 of them (include/linux/mmzone.h lines 1720 to 1737 at v6.1); the
# encoded address is a multiple of 32 or more (the comment above them), so masking five bits is exact either way.
SECTION_FLAG_BITS = 0x1F
SECTION_HAS_MEM_MAP = 1 << 1
WORD_MASK_32 = 0xFFFF_FFFF


def arm32_sections(profile) -> dict[int, int]:
    """{section number: encoded record address} for each section with page records. A section's first word is its
    record array's address minus its first frame times sizeof(struct page), with flags in its low bits
    (mm/sparse.c lines 280 to 286 at v6.1); a frame's record is that address plus the frame times the record size
    (include/asm-generic/memory_model.h lines 28 to 44), in 32-bit arithmetic. Each mem_section is the size the
    kernel's own types give."""
    stride = profile.size("mem_section")
    first = profile.image_pa(profile.symbol("mem_section"))
    found = {}
    for number in range(ARM32_SECTIONS):
        coded = int.from_bytes(profile.memory.read(first + number * stride, 4), "little")
        if coded & SECTION_HAS_MEM_MAP:
            found[number] = coded & ~SECTION_FLAG_BITS & WORD_MASK_32
    return found


def record_va(ctx, pfn: int) -> int | None:
    """The kernel address of a page frame's struct page; None for a frame in a 32-bit section without records."""
    sections = getattr(ctx, "record_sections", None)
    if sections is not None:
        coded = sections.get(pfn >> ARM32_SECTION_PFN_SHIFT)
        return None if coded is None else (coded + pfn * ctx.page_size) & WORD_MASK_32
    base = getattr(ctx, "record_base", None)
    if base is None:
        base = ctx.vmemmap_base
    return base + (pfn - getattr(ctx, "record_first_pfn", 0)) * getattr(ctx, "page_size", 64)


def record_pfn(ctx, va: int, exact: bool = False) -> int | None:
    """The page frame whose struct page is at (or, without ``exact``, contains) ``va``; None below the records, or
    with ``exact`` when ``va`` is not the start of a record."""
    sections = getattr(ctx, "record_sections", None)
    if sections is not None:
        return _section_pfn(ctx, sections, va, exact)
    base = getattr(ctx, "record_base", None)
    if base is None:
        base = ctx.vmemmap_base
    size = getattr(ctx, "page_size", 64)
    offset = va - base
    if offset < 0 or (exact and offset % size):
        return None
    return getattr(ctx, "record_first_pfn", 0) + offset // size


def _section_pfn(ctx, sections: dict[int, int], va: int, exact: bool) -> int | None:
    """record_pfn for 32-bit static sections: the section whose record array holds ``va``."""
    size, frames = ctx.page_size, 1 << ARM32_SECTION_PFN_SHIFT
    for number, coded in sections.items():
        first = number << ARM32_SECTION_PFN_SHIFT
        start = (coded + first * size) & WORD_MASK_32
        offset = va - start
        if 0 <= offset < frames * size:
            if exact and offset % size:
                return None
            return first + offset // size
    return None


def read_pointer(ctx, va: int) -> int | None:
    """A kernel pointer at ``va``: ``ctx.u64`` on a 64-bit kernel, as before, and ``ctx.ptr`` (the kernel's own
    pointer size) only when the context says it is a 32-bit kernel."""
    return ctx.ptr(va) if getattr(ctx, "pointer_size", 8) != 8 else ctx.u64(va)


def slab_cache_offset(profile: KernelProfile) -> int:
    """Offset of the slab cache pointer: struct slab from Linux 5.17, struct page before that."""
    if profile.has_type("slab"):
        return profile.offset("slab", "slab_cache")
    return profile.offset("page", "slab_cache")


def page_kind(page_type: int, by_byte: dict | None, masks: tuple) -> str | None:
    """"buddy", "table", "offline_or_guard", "slab" or None for a page_type word.

    ``by_byte`` maps the top byte to a kind (Linux 6.12 on, from enum pagetype); otherwise ``masks`` are the
    release's (buddy, table, offline, guard) bits, a type being set when its bit is clear under PAGE_TYPE_BASE
    (releases.page_types). Slab is a page type only in the first form."""
    if by_byte is not None:
        return by_byte.get(page_type >> 24)
    buddy, table, offline, guard = masks
    if page_type & (PAGE_TYPE_BASE | buddy) == PAGE_TYPE_BASE:
        return "buddy"
    if page_type & (PAGE_TYPE_BASE | table) == PAGE_TYPE_BASE:
        return "table"
    if page_type & (PAGE_TYPE_BASE | offline) == PAGE_TYPE_BASE or page_type & (PAGE_TYPE_BASE | guard) == PAGE_TYPE_BASE:
        return "offline_or_guard"
    return None


def classify(profile: KernelProfile) -> tuple[PageMap, PageContext]:
    ctx = PageContext(profile)
    memory = profile.memory
    off = ctx.off
    bounds = memory.range_bounds()
    shift, frame = ctx.shift, ctx.frame
    record = ctx.page_size  # bytes in a struct page (64 on the kernels accepted today)
    first_pfn = bounds[0][0] >> shift
    end_pfn = max(ctx.max_pfn, (bounds[-1][1] + frame - 1) >> shift)
    if end_pfn - first_pfn > MAX_FRAMES:
        raise ProfileError(f"the image's ranges and max_pfn span {end_pfn - first_pfn:,} page frames, above the "
                           f"limit of {MAX_FRAMES:,}: the page map is not built")
    codes = bytearray([CODE["not_in_image"]]) * (end_pfn - first_pfn)
    tail = bytearray(end_pfn - first_pfn)
    pm = PageMap(first_pfn, end_pfn, codes, tail, shift=shift)
    slab_cache_off = slab_cache_offset(profile)
    masks = tuple(ctx.page_types[name] for name in ("buddy", "table", "offline", "guard"))
    by_byte = None
    if ctx.type_byte:
        named = {"PGTY_buddy": "buddy", "PGTY_table": "table", "PGTY_offline": "offline_or_guard",
                 "PGTY_guard": "offline_or_guard", "PGTY_slab": "slab"}
        by_byte = {ctx.type_byte[key]: kind for key, kind in named.items() if key in ctx.type_byte}
    tails_to_resolve: list[tuple[int, int]] = []
    slab_heads: dict[int, int] = {}  # head pfn -> kmem_cache address
    slab_pages: collections.Counter = collections.Counter()  # kmem_cache address -> pages
    buddy_until = -1
    for low, high in bounds:
        pfn = (low + frame - 1) >> shift
        stop = high >> shift
        while pfn < stop:
            pa = ctx.kva(record_va(ctx, pfn))
            if pa is None:
                codes[pfn - first_pfn] = CODE["struct_page_unreadable"]
                pfn += 1
                continue
            count = min(stop - pfn, (PAGE_SIZE - (pa & 0xFFF)) // record)
            try:
                blob = memory.read(pa, count * record)
            except ValueError:
                codes[pfn - first_pfn] = CODE["struct_page_unreadable"]
                pfn += 1
                continue
            for i in range(count):
                base = i * record
                current = pfn + i
                flags = struct.unpack_from("<Q", blob, base + off["flags"])[0]
                head = struct.unpack_from("<Q", blob, base + off["compound_head"])[0]
                mapping = struct.unpack_from("<Q", blob, base + off["mapping"])[0]
                private = struct.unpack_from("<Q", blob, base + off["private"])[0]
                page_type = struct.unpack_from("<I", blob, base + off["page_type"])[0]
                refcount = struct.unpack_from("<i", blob, base + off["_refcount"])[0]
                kind = page_kind(page_type, by_byte, masks)
                if current < buddy_until:
                    name = "free_buddy"
                elif kind == "buddy":
                    name = "free_buddy"
                    order = private if private <= 10 else 0
                    pm.buddy_orders[order] += 1
                    buddy_until = current + (1 << order)
                elif kind == "table":
                    name = "page_table"
                elif kind == "offline_or_guard":
                    name = "offline_or_guard"
                elif head & 1:
                    tails_to_resolve.append((current, record_pfn(ctx, head - 1)))
                    tail[current - first_pfn] = 1
                    name = None
                elif kind == "slab" or flags & ctx.pg_slab:
                    name = "slab"
                    cache = struct.unpack_from("<Q", blob, base + slab_cache_off)[0]
                    slab_heads[current] = cache
                    pm.slab_of[current] = cache
                    slab_pages[cache] += 1
                elif flags & ctx.pg_reserved:
                    name = "kernel_image" if ctx.text_pfn <= current < ctx.end_pfn else "reserved"
                elif mapping & 3 == 1:
                    name = "anon"
                elif mapping & 3 == 3:
                    name = "ksm"
                elif mapping & 3 == 2:
                    pm.movable_of[current] = mapping - 2
                    name = "movable_other"
                elif mapping:
                    name = "file"
                    pm.mapping_of[current] = mapping
                elif refcount == 0:
                    name = "free_unlisted"
                elif flags & ctx.pg_head:
                    name = "kernel_compound"
                else:
                    name = "kernel_other"
                if name is not None:
                    codes[current - first_pfn] = CODE[name]
            pfn += count
    # compound tails take the class of their head page
    for current, head_pfn in tails_to_resolve:
        if head_pfn is not None and first_pfn <= head_pfn < end_pfn and not tail[head_pfn - first_pfn]:
            codes[current - first_pfn] = codes[head_pfn - first_pfn]
            if head_pfn in pm.mapping_of:
                pm.mapping_of[current] = pm.mapping_of[head_pfn]
            if head_pfn in pm.movable_of:
                pm.movable_of[current] = pm.movable_of[head_pfn]
            if head_pfn in slab_heads:
                slab_pages[slab_heads[head_pfn]] += 1
                pm.slab_of[current] = slab_heads[head_pfn]
        else:
            codes[current - first_pfn] = CODE["kernel_other"]
    _name_slabs(ctx, pm, slab_pages)
    _split_shmem(ctx, pm)
    for pfn, ops in pm.movable_of.items():
        pm.movable_ops[ops] += 1
    pm.ram_pages = sum((high >> shift) - ((low + frame - 1) >> shift) for low, high in bounds)
    recount(pm, bounds)
    return pm, ctx


def recount(pm: PageMap, bounds=None) -> None:
    """Recompute ``pm.counts`` over the frames that are in the capture."""
    pm.counts.clear()
    for value in pm.codes:
        pm.counts[CLASSES[value][0]] += 1
    pm.counts.pop("not_in_image", None)


ZSMALLOC_OPS = ("zsmalloc_mops", "zsmalloc_aops")


def name_movable(pm: PageMap, lookup, ctx: "PageContext | None" = None) -> None:
    """Name each non-LRU movable owner; zsmalloc's pages become ``zsmalloc``.

    From Linux 6.0 ``page->mapping`` points at the owner's ``movable_operations`` (zsmalloc_mops). Before 6.0 it
    points at an ``address_space`` whose ``a_ops`` names the owner (zsmalloc_aops):
    https://raw.githubusercontent.com/torvalds/linux/v5.15/mm/compaction.c line 134 and
    https://raw.githubusercontent.com/torvalds/linux/v5.15/mm/zsmalloc.c lines 2093 and 2186. With ``ctx``, an
    owner that is not a symbol itself is read as an address_space and named after its a_ops."""
    a_ops = None
    if ctx is not None:
        try:
            a_ops = ctx.p.offset("address_space", "a_ops")
        except Exception:  # noqa: BLE001 - a BTF without address_space: owners stay unnamed, as before
            a_ops = None
    for ops in pm.movable_ops:
        name = lookup.exact(ops) or lookup.name(ops)
        if not name and a_ops is not None:
            target = ctx.u64(ops + a_ops)
            inner = (lookup.exact(target) or lookup.name(target)) if target else None
            if inner:
                name = f"{inner} (through an address_space)"
        pm.movable_names[ops] = name or f"{ops:#x}"
    zs = {ops for ops, name in pm.movable_names.items() if name.split(" ")[0] in ZSMALLOC_OPS}
    for pfn, ops in pm.movable_of.items():
        if ops in zs:
            pm.codes[pfn - pm.first_pfn] = CODE["zsmalloc"]
    recount(pm)


def _name_slabs(ctx: PageContext, pm: PageMap, slab_pages) -> None:
    name_off = ctx.p.offset("kmem_cache", "name")
    for cache, pages in slab_pages.items():
        pointer = ctx.u64(cache + name_off) if cache else None
        name = (ctx.cstring(pointer, 64) if pointer else None) or f"unknown cache {cache:#x}"
        pm.slab_names[cache] = name
        pm.slab_caches[name] += pages


def _split_shmem(ctx: PageContext, pm: PageMap) -> None:
    """Move page-cache pages whose address space uses shmem operations to ``shmem``."""
    if ctx.shmem_aops is None:
        return
    a_ops_off = ctx.p.offset("address_space", "a_ops")
    ops_of: dict[int, int | None] = {}
    for pfn, mapping in pm.mapping_of.items():
        if mapping not in ops_of:
            ops_of[mapping] = ctx.u64(mapping + a_ops_off)
        if ops_of[mapping] == ctx.shmem_aops:
            pm.codes[pfn - pm.first_pfn] = CODE["shmem"]
    for pfn, mapping in pm.mapping_of.items():
        pm.file_mappings[mapping] += 1


def kernel_counters(profile: KernelProfile) -> dict[str, int]:
    """Read ``vm_zone_stat`` and ``vm_node_stat`` (global, already summed over CPUs)."""
    result: dict[str, int] = {}
    for symbol, enum_name, last in (("vm_zone_stat", "zone_stat_item", "NR_VM_ZONE_STAT_ITEMS"),
                                    ("vm_node_stat", "node_stat_item", "NR_VM_NODE_STAT_ITEMS")):
        if symbol not in profile.symbols:
            continue
        items = profile.enum(enum_name)
        count = items.get(last)
        if not isinstance(count, int) or not 0 < count <= MAX_COUNTERS:
            continue  # the BTF's count is missing or not plausible: this table is not read
        data = profile.memory.read(profile.image_pa(profile.symbols[symbol]), 8 * count)
        values = struct.unpack(f"<{count}q", data)
        for name, index in items.items():
            if index < count and not name.endswith("_BASE"):
                result[name] = values[index]
    if "_totalram_pages" in profile.symbols:
        result["totalram_pages"] = struct.unpack(
            "<q", profile.memory.read(profile.image_pa(profile.symbols["_totalram_pages"]), 8))[0]
    return result


def compare_with_counters(pm: PageMap, counters: dict[str, int], release: str = "") -> list[dict]:
    """Rows of (what, our count, kernel counter, difference) for the report."""
    c = pm.counts
    rows = []
    if release.startswith("6.1."):
        kmalloc_note = ("Linux 6.1 also counts large kmalloc allocations as slab, but those pages carry no "
                        "slab flag; they appear here as kernel multi-page allocations")
    else:
        kmalloc_note = ("Whether the kernel also counts large kmalloc allocations as slab has not been checked "
                        f"for Linux {release or 'this version'}; those pages carry no slab flag, so they "
                        "appear here as kernel multi-page allocations")

    def row(label, ours, theirs_name, theirs, note=""):
        if theirs is None:
            return
        rows.append({"what": label, "from_page_records": ours, "kernel_counter": theirs_name,
                     "kernel_value": theirs, "difference": ours - theirs, "note": note})

    row("Page tables", c["page_table"], "NR_PAGETABLE", counters.get("NR_PAGETABLE"))
    row("zram storage (zsmalloc)", c["zsmalloc"], "NR_ZSPAGES", counters.get("NR_ZSPAGES"))
    row("Free pages in the buddy allocator", c["free_buddy"], "NR_FREE_PAGES", counters.get("NR_FREE_PAGES"))
    if "NR_FILE_PAGES" in counters and "NR_SWAPCACHE" in counters:
        row("File cache and shared memory", c["file"] + c["shmem"], "NR_FILE_PAGES - NR_SWAPCACHE",
            counters["NR_FILE_PAGES"] - counters["NR_SWAPCACHE"],
            "swap-cache pages are anonymous, so they are taken out of the kernel figure")
    row("Shared memory", c["shmem"], "NR_SHMEM", counters.get("NR_SHMEM"))
    if "NR_SLAB_RECLAIMABLE_B" in counters:
        row("Slab", c["slab"], "NR_SLAB_RECLAIMABLE_B + NR_SLAB_UNRECLAIMABLE_B",
            counters["NR_SLAB_RECLAIMABLE_B"] + counters.get("NR_SLAB_UNRECLAIMABLE_B", 0),
            kmalloc_note)
    if "NR_SLAB_RECLAIMABLE_B" in counters:
        row("Slab plus kernel multi-page allocations", c["slab"] + c["kernel_compound"],
            "NR_SLAB_RECLAIMABLE_B + NR_SLAB_UNRECLAIMABLE_B",
            counters["NR_SLAB_RECLAIMABLE_B"] + counters.get("NR_SLAB_UNRECLAIMABLE_B", 0),
            "if most multi-page kernel allocations are large kmalloc, this difference is small; "
            "what remains are other multi-page allocations")
    row("Anonymous memory", c["anon"], "NR_ANON_MAPPED", counters.get("NR_ANON_MAPPED"),
        "the kernel counts only anonymous pages that are mapped; page records also show "
        "unmapped ones, for example in the swap cache")
    if "totalram_pages" in counters:
        managed = pm.ram_pages - c["reserved"] - c["kernel_image"]  # type: ignore[attr-defined]
        row("Pages managed by the allocator", managed, "totalram_pages", counters["totalram_pages"],
            "RAM pages minus reserved and kernel-image pages")
    return rows
