"""Read-only physical memory access and x86_64 address translation.

``PhysicalMemory`` maps the image file read-only (``mmap`` with
``ACCESS_READ``), so nothing can be written back to the evidence file.

x86_64 translation follows the four-level page-table format in the Intel
Software Developer's Manual, volume 3A, section 4.5: bits 51:12 of an entry
hold the next table or page frame, bit 0 is Present and bit 7 (PS) marks a
1 GiB or 2 MiB page at the third and second levels.
"""

from __future__ import annotations

import bisect
import mmap
import struct

from ..lime import MemoryImage

PAGE_SIZE = 4096
PHYS_MASK = 0x000F_FFFF_FFFF_F000
MASK_1G = 0x000F_FFFF_C000_0000
MASK_2M = 0x000F_FFFF_FFE0_0000
PRESENT = 1
PAGE_SIZE_BIT = 0x80
_Q = struct.Struct("<Q")
_TABLE = struct.Struct("<512Q")
SEARCH_WINDOW = 64 * 1024 * 1024  # bytes read per step by find_all


class PhysicalMemory:
    """Random-access reads by physical address over a LiME, padded or raw image."""

    # Page tables a user-space walk reached a second time and did not walk again (see first_visit).
    repeated_tables = 0

    def __init__(self, image: MemoryImage):
        self.image = image
        self._handle = image.open_data()
        # a decoded format (imageformats.py) is read through its handle, which slices like the map
        self._map = self._handle if image.store else mmap.mmap(self._handle.fileno(), 0, access=mmap.ACCESS_READ)
        ranges = sorted(image.ranges, key=lambda item: item.start)
        self._ranges = ranges
        self._starts = [item.start for item in ranges]

    def close(self) -> None:
        if self._map is not self._handle:
            self._map.close()
        self._handle.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _range(self, address: int):
        position = bisect.bisect_right(self._starts, address) - 1
        if position >= 0:
            item = self._ranges[position]
            if item.start <= address <= item.end:
                return item
        return None

    def contains(self, address: int) -> bool:
        return self._range(address) is not None

    def locate(self, address: int):
        """(file offset, range index) of a physical address, or (None, None) when the image does not hold it."""
        item = self._range(address)
        return (item.to_offset(address), item.index) if item is not None else (None, None)

    def read(self, address: int, length: int) -> bytes:
        """Read ``length`` bytes; raise ``ValueError`` if any byte is outside the image."""
        item = self._range(address)
        if item is None or address + length - 1 > item.end:
            raise ValueError(f"physical address {address:#x} (+{length}) is not in the image")
        offset = item.to_offset(address)
        return self._map[offset : offset + length]

    def u64(self, address: int) -> int:
        return _Q.unpack(self.read(address, 8))[0]

    def table(self, address: int) -> tuple[int, ...]:
        """Read one 4 KiB page-table page as 512 entries."""
        return _TABLE.unpack(self.read(address & PHYS_MASK, PAGE_SIZE))

    def find_all(self, needle: bytes, limit: int | None = None, window: int = SEARCH_WINDOW) -> list[int]:
        """Physical addresses of every occurrence of ``needle`` (within single ranges).

        The image is read in bounded windows into one reused buffer, not searched through the
        map, so the pages of the whole image are not all touched and the resident size stays
        near ``window``. Consecutive windows overlap by ``len(needle) - 1`` bytes, so a match
        across a window edge is found once, and matches that overlap one another are all found,
        in ascending order within each range, as ``mmap.find`` in a loop did.
        """
        found: list[int] = []
        size = len(needle)
        if size == 0:
            return self._find_all_mapped(needle, limit)
        window = max(window, 2 * size)
        buffer = bytearray(window)
        view = memoryview(buffer)
        handle = self._handle
        for item in self._ranges:
            start, end = item.data_offset, item.data_offset + item.size
            position = start
            while position < end:
                handle.seek(position)
                got = handle.readinto(view[: min(window, end - position)])
                if not got:
                    break
                last = position + got >= end or got < min(window, end - position)
                index = buffer.find(needle, 0, got)
                while index != -1:
                    found.append(item.start + (position + index - start))
                    if limit is not None and len(found) >= limit:
                        return found
                    index = buffer.find(needle, index + 1, got)
                if last:
                    break
                position += got - (size - 1)
        return found

    def _find_all_mapped(self, needle: bytes, limit: int | None) -> list[int]:
        found: list[int] = []
        for item in self._ranges:
            start, end = item.data_offset, item.data_offset + item.size
            position = self._map.find(needle, start, end)
            while position != -1:
                found.append(item.start + (position - start))
                if limit is not None and len(found) >= limit:
                    return found
                position = self._map.find(needle, position + 1, end)
        return found

    def range_bounds(self) -> list[tuple[int, int]]:
        """``(first_address, end_exclusive)`` for each range, sorted."""
        return [(item.start, item.end + 1) for item in self._ranges]


def first_visit(memory, seen: set, table_pa: int) -> bool:
    """True the first time one walk reaches a table. A table reached again (a table that points at itself or an
    ancestor, or one table under several entries) is not walked again: a crafted or smeared table could otherwise
    multiply a fixed-depth walk to 512 ** 3 entries per top slot. Each repeat is counted in the memory's
    ``repeated_tables``, which the run reports as page_tables_reached_again (finding 12)."""
    if table_pa in seen:
        memory.repeated_tables = getattr(memory, "repeated_tables", 0) + 1
        return False
    seen.add(table_pa)
    return True


def translate(memory: PhysicalMemory, cr3: int, va: int) -> int | None:
    """Translate a virtual address with four-level paging; ``None`` if not present."""
    try:
        entry = memory.u64((cr3 & PHYS_MASK) + ((va >> 39) & 0x1FF) * 8)
        if not entry & PRESENT:
            return None
        entry = memory.u64((entry & PHYS_MASK) + ((va >> 30) & 0x1FF) * 8)
        if not entry & PRESENT:
            return None
        if entry & PAGE_SIZE_BIT:
            return (entry & MASK_1G) | (va & 0x3FFF_FFFF)
        entry = memory.u64((entry & PHYS_MASK) + ((va >> 21) & 0x1FF) * 8)
        if not entry & PRESENT:
            return None
        if entry & PAGE_SIZE_BIT:
            return (entry & MASK_2M) | (va & 0x1F_FFFF)
        entry = memory.u64((entry & PHYS_MASK) + ((va >> 12) & 0x1FF) * 8)
        if not entry & PRESENT:
            return None
        return (entry & PHYS_MASK) | (va & 0xFFF)
    except ValueError:
        return None


def user_mappings(memory: PhysicalMemory, pgd_pa: int, with_entry: bool = False):
    """Yield ``(virtual_address, physical_address, size)`` for every present user mapping, and with
    ``with_entry`` a fourth item: the physical address of the page-table entry that maps it.

    Only the lower half of the address space (PGD slots 0 to 255) is walked;
    the upper half is the kernel's and is shared by every process. A table
    that lies outside the image is skipped, so its mappings are not reported,
    and so is a table already walked once in this walk (first_visit).
    """
    try:
        top = memory.table(pgd_pa)
    except ValueError:  # the top table is outside the image: nothing is reported, as on arm64
        return
    seen = {pgd_pa & PHYS_MASK}
    for i4 in range(256):
        e4 = top[i4]
        if not e4 & PRESENT or not first_visit(memory, seen, e4 & PHYS_MASK):
            continue
        try:
            level3 = memory.table(e4)
        except ValueError:
            continue
        for i3, e3 in enumerate(level3):
            if not e3 & PRESENT:
                continue
            va3 = (i4 << 39) | (i3 << 30)
            if e3 & PAGE_SIZE_BIT:
                yield (va3, e3 & MASK_1G, 1 << 30) + (((e4 & PHYS_MASK) + i3 * 8,) if with_entry else ())
                continue
            if not first_visit(memory, seen, e3 & PHYS_MASK):
                continue
            try:
                level2 = memory.table(e3)
            except ValueError:
                continue
            for i2, e2 in enumerate(level2):
                if not e2 & PRESENT:
                    continue
                va2 = va3 | (i2 << 21)
                if e2 & PAGE_SIZE_BIT:
                    yield (va2, e2 & MASK_2M, 1 << 21) + (((e3 & PHYS_MASK) + i2 * 8,) if with_entry else ())
                    continue
                if not first_visit(memory, seen, e2 & PHYS_MASK):
                    continue
                try:
                    level1 = memory.table(e2)
                except ValueError:
                    continue
                for i1, e1 in enumerate(level1):
                    if e1 & PRESENT:
                        yield (va2 | (i1 << 12), e1 & PHYS_MASK, PAGE_SIZE) + (((e2 & PHYS_MASK) + i1 * 8,)
                                                                               if with_entry else ())


WRITABLE = 2  # R/W, bit 1 (Intel SDM volume 3A, section 4.6.1)
NO_EXECUTE = 1 << 63  # XD, bit 63, when IA32_EFER.NXE is set
KERNEL_HALF = 0xFFFF << 48  # the sign extension of a 48-bit address in the upper half
_SPANS = (1 << 39, 1 << 30, 1 << 21, PAGE_SIZE)  # bytes one entry covers at levels 0 (PGD) to 3 (PTE)
TABLE_REPEATED = "the table was already walked once in this walk, so it was not walked again"
TABLE_NOT_READ = "the table is not in the image"


def kernel_mappings(memory: PhysicalMemory, pgd_pa: int):
    """Yield ``(virtual_address, physical_address, size, level, writable, executable, note)`` for every present
    mapping in the kernel half of the address space (PGD slots 256 to 511).

    The levels are numbered 0 (PGD) to 3 (PTE), so a 1 GiB page is level 1, a 2 MiB page level 2 and a 4 KiB page
    level 3. The permissions are combined across the levels as the processor does (Intel SDM volume 3A, section
    4.6.1): a page is writable only when R/W is set at every level, and executable only when XD is clear at every
    level. This reads the entries only: CR0.WP, IA32_EFER.NXE and CR4 are not in the image and are taken as Linux
    sets them. Where a table cannot be walked (it is not in the image, or first_visit has seen it already), one
    tuple is yielded for the range it would have covered, with the physical address and the permissions None and
    the reason in ``note``. No table is walked twice, so the work is bounded by the number of tables read.
    """
    seen = {pgd_pa & PHYS_MASK}

    def walk(table_pa, level, base, writable, executable):
        span = _SPANS[level]
        for index, entry in enumerate(memory.table(table_pa)):
            if not entry & PRESENT or (level == 0 and index < 256):
                continue
            va = base | (index * span) | (KERNEL_HALF if level == 0 else 0)
            can_write = writable and bool(entry & WRITABLE)
            can_run = executable and not entry & NO_EXECUTE
            if level == 3 or (level in (1, 2) and entry & PAGE_SIZE_BIT):
                yield (va, entry & PHYS_MASK & ~(span - 1), span, level, can_write, can_run, "")
                continue
            below = entry & PHYS_MASK
            if not first_visit(memory, seen, below):
                yield (va, None, span, level, None, None, TABLE_REPEATED)
                continue
            try:
                memory.table(below)
            except ValueError:
                yield (va, None, span, level, None, None, TABLE_NOT_READ)
                continue
            yield from walk(below, level + 1, va, can_write, can_run)

    try:
        memory.table(pgd_pa)
    except ValueError:
        yield (KERNEL_HALF | (1 << 47), None, 1 << 47, 0, None, None, TABLE_NOT_READ)
        return
    yield from walk(pgd_pa & PHYS_MASK, 0, 0, True, True)
