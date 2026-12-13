"""Processor-specific parts of the kernel analysis, kept in one place.

Everything else in ``kernel`` reads structures through the BTF layouts and
does not depend on the processor. What does depend on it is collected here:

- which kallsyms symbol holds the kernel's top-level page table;
- how a virtual address is translated with the page tables;
- how a process's user mappings are walked;
- where user space ends.

Implemented:

- x86_64 with four-level paging (the Android 14 emulator);
- arm64 with 16 KiB pages, 32-bit ARM and 32-bit x86, each accepted with the label ``experimental()`` gives
  (decided 11 December 2026); the 16 KiB walk has read a real Debian kernel under QEMU
  , the 32-bit walks synthetic data only;
- arm64 with 4 KiB pages and either 39-bit (three levels) or 48-bit (four
  levels) virtual addresses. The descriptor format follows the Arm
  Architecture Reference Manual (VMSAv8-64, stage 1 translation): bit 0 is
  Valid, bit 1 tells a table or page (1) from a block (0), and bits 47:12 hold
  the next table or the output address. The address-space constants follow
  ``arch/arm64/include/asm/memory.h`` and ``pgtable.h`` at Linux v6.1:
  ``PAGE_OFFSET = -(1 << VA_BITS)``, linear-map addresses translate as
  ``(va - PAGE_OFFSET) + memstart_addr`` and
  ``vmemmap = VMEMMAP_START - (memstart_addr >> PAGE_SHIFT)`` pages, with
  ``VMEMMAP_START = -(1 << (VA_BITS - 6))`` for a 64-byte ``struct page``.

The arm64 virtual-address size is not guessed: the profile tries each size and
keeps the one whose walk of ``swapper_pg_dir`` puts ``init_task`` where the
other anchors found it. A kernel whose layout matches neither is reported as
not supported. The arm64 code was first checked against synthetic page
tables and has since been run on captures of two arm64 phones (a Pixel 6a on
Linux 6.1 and a OnePlus 11 on 5.15; earlier sessions).
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, replace

from . import memory as memory_mod


class ArchitectureError(RuntimeError):
    """The page-table format of this kernel is not implemented."""


@dataclass(frozen=True)
class Architecture:
    name: str
    page_table_root: str | None  # kallsyms symbol of the kernel's top-level page table
    walker: bool  # True when translate and user_mappings are implemented
    user_space_end: int | None  # first virtual address above user space

    def translate(self, memory, root_pa: int, va: int) -> int | None:
        raise ArchitectureError(f"page-table walking for {self.name} is not implemented yet")

    def user_mappings(self, memory, root_pa: int, with_entry: bool = False):
        raise ArchitectureError(f"page-table walking for {self.name} is not implemented yet")

    def kernel_mappings(self, memory, root_pa: int):
        raise ArchitectureError(f"the kernel page-table walk for {self.name} is not built, so kernel page "
                                "permissions are not read")

    def direct_map(self, profile) -> "DirectMap":
        raise ArchitectureError(f"the direct map of {self.name} is not implemented yet")


@dataclass(frozen=True)
class DirectMap:
    """Where the kernel's linear map of physical memory and its page array are."""

    page_offset: int  # virtual address of the first byte of the linear map
    phys_offset: int  # physical address it maps
    vmemmap_base: int  # virtual address of struct page for pfn 0 (may be notional)
    page_shift: int = 12

    def to_phys(self, va: int, span: int) -> int | None:
        if self.page_offset <= va < self.page_offset + span:
            return va - self.page_offset + self.phys_offset
        return None

    def pfn_to_virt(self, pfn: int) -> int:
        return self.page_offset + ((pfn << self.page_shift) - self.phys_offset)


@dataclass(frozen=True)
class _X86_64(Architecture):
    """Four-level paging, Intel SDM volume 3A section 4.5 (see ``memory``)."""

    def translate(self, memory, root_pa: int, va: int) -> int | None:
        return memory_mod.translate(memory, root_pa, va)

    def user_mappings(self, memory, root_pa: int, with_entry: bool = False):
        return memory_mod.user_mappings(memory, root_pa, with_entry)

    def kernel_mappings(self, memory, root_pa: int):
        return memory_mod.kernel_mappings(memory, root_pa)

    def direct_map(self, profile) -> DirectMap:
        return DirectMap(profile.u64_symbol("page_offset_base"), 0, profile.u64_symbol("vmemmap_base"))


_MASK64 = (1 << 64) - 1
_OA = 0x0000_FFFF_FFFF_F000  # output address, bits 47:12 (4 KiB granule)
_VALID, _TABLE = 1, 2
# Stage 1 permissions for the EL1 and EL0 regime (Arm Architecture Reference Manual, VMSAv8-64, stage 1 descriptor
# attributes and hierarchical permissions): in a block or page descriptor AP[2] (bit 7) set means read-only and PXN
# (bit 53) set means not executable at EL1; in a table descriptor APTable[1] (bit 62) makes everything below it
# read-only and PXNTable (bit 59) makes everything below it not executable at EL1.
_AP_READ_ONLY, _PXN = 1 << 7, 1 << 53
_APTABLE_READ_ONLY, _PXNTABLE = 1 << 62, 1 << 59
BLOCK_NOT_ALLOWED = "a block descriptor at a level that cannot hold one with this page size"


@dataclass(frozen=True)
class _Arm64(Architecture):
    """arm64 with a 4 KiB (``page_shift`` 12) or 16 KiB (14) granule. ``va_bits`` is 39 or 48 with 4 KiB, 47 or 48
    with 16 KiB; ``None`` means not yet decided.

    The 16 KiB granule follows the Arm Architecture Reference Manual
    (VMSAv8-64): each table holds 2048 descriptors indexed by 11 bits of the address, the page offset is 14 bits,
    output addresses are bits 47:14, and a block is allowed at level 2 only (32 MiB), not at level 1. Linux's
    arm64 Kconfig offers 47-bit (three levels) and 48-bit (four levels, the first using one address bit) layouts
    with 16 KiB pages. Checked against synthetic tables, then on a real Debian 6.12 arm64-16k kernel under QEMU (lab
    an earlier session); no Android phone with 16 KiB pages has been read, so every result on such a kernel carries
    EXPERIMENTAL_16K.
    """

    va_bits: int | None = None
    page_shift: int = 12

    def _check(self):
        if (self.page_shift, self.va_bits) not in ((12, 39), (12, 48), (14, 47), (14, 48), (12, 32)):
            raise ArchitectureError("arm64 virtual-address size not decided; use the profile's checked architecture")

    @property
    def page_size(self) -> int:
        return 1 << self.page_shift

    @property
    def _bits(self) -> int:  # address bits one table resolves
        return self.page_shift - 3

    @property
    def _oa(self) -> int:
        return 0x0000_FFFF_FFFF_FFFF & ~(self.page_size - 1)

    @property
    def levels(self) -> int:
        return -(-(self.va_bits - self.page_shift) // self._bits)

    def _shift(self, level: int) -> int:
        # 4 KiB: level 0 is bits 47:39, 1 is 38:30, 2 is 29:21, 3 is 20:12; 16 KiB: 0 is bit 47, 1 is 46:36,
        # 2 is 35:25, 3 is 24:14
        return self.page_shift + self._bits * (3 - level)

    def _index(self, va: int, level: int) -> int:
        shift = self._shift(level)
        return (va >> shift) & ((1 << min(self._bits, self.va_bits - shift)) - 1)

    def _block_ok(self, level: int) -> bool:
        return level == 2 or (level == 1 and self.page_shift == 12)

    def _entries(self, memory, table_pa: int) -> tuple:
        if self.page_shift == 12:
            return memory.table(table_pa)
        data = memory.read(table_pa & self._oa, self.page_size)
        return struct.unpack(f"<{self.page_size // 8}Q", data)

    def translate(self, memory, root_pa: int, va: int) -> int | None:
        self._check()
        if va >> 55 & 1:  # kernel half: clear any pointer tag (top byte), as __tag_reset does
            va |= 0xFF << 56
        va &= _MASK64
        oa = self._oa
        table = root_pa & oa
        first = 4 - self.levels
        try:
            for level in range(first, 4):
                entry = memory.u64(table + self._index(va, level) * 8)
                if not entry & _VALID:
                    return None
                if level == 3:
                    if not entry & _TABLE:
                        return None
                    return (entry & oa) | (va & (self.page_size - 1))
                if not entry & _TABLE:  # block descriptor
                    if not self._block_ok(level):
                        return None
                    size = 1 << self._shift(level)
                    return (entry & 0x0000_FFFF_FFFF_FFFF & ~(size - 1)) | (va & (size - 1))
                table = entry & oa
        except ValueError:
            return None
        return None

    def user_mappings(self, memory, root_pa: int, with_entry: bool = False):
        """Yield ``(virtual_address, physical_address, size)`` for every valid user mapping (TTBR0 half), and
        with ``with_entry`` the physical address of the descriptor that maps it."""
        self._check()
        first = 4 - self.levels
        oa = self._oa
        seen = {root_pa & oa}

        def walk(table_pa, level, base):
            try:
                entries = self._entries(memory, table_pa)
            except ValueError:
                return
            shift = self._shift(level)
            for index, entry in enumerate(entries):
                if not entry & _VALID or index >> min(self._bits, self.va_bits - shift):
                    continue
                va = base | (index << shift)
                if self.va_bits == 32 and va >= (self.user_space_end or 0):
                    continue  # LPAE: one table holds user and kernel entries; only user space is listed
                where = ((table_pa & oa) + index * 8,) if with_entry else ()
                if level == 3:
                    if entry & _TABLE:
                        yield (va, entry & oa, self.page_size) + where
                elif entry & _TABLE:
                    if memory_mod.first_visit(memory, seen, entry & oa):  # finding 12: no table walked twice
                        yield from walk(entry & oa, level + 1, va)
                elif self._block_ok(level):
                    size = 1 << shift
                    yield (va, entry & 0x0000_FFFF_FFFF_FFFF & ~(size - 1), size) + where

        yield from walk(root_pa & oa, first, 0)

    def user_swap_entries(self, memory, root_pa: int):
        """Yield ``(virtual_address, entry)`` for each last-level user entry that is not valid and not zero: swap,
        migration and protection-none entries, which the caller tells apart (zram.py)."""
        self._check()
        if self.va_bits == 32:
            return
        oa = self._oa
        seen = {root_pa & oa}

        def walk(table_pa, level, base):
            try:
                entries = self._entries(memory, table_pa)
            except ValueError:
                return
            shift = self._shift(level)
            for index, entry in enumerate(entries):
                if not entry or index >> min(self._bits, self.va_bits - shift):
                    continue
                va = base | (index << shift)
                if level == 3:
                    if not entry & _VALID:
                        yield va, entry
                elif entry & _VALID and entry & _TABLE and memory_mod.first_visit(memory, seen, entry & oa):
                    yield from walk(entry & oa, level + 1, va)

        yield from walk(root_pa & oa, 4 - self.levels, 0)

    def kernel_mappings(self, memory, root_pa: int):
        """Yield ``(virtual_address, physical_address, size, level, writable, executable, note)`` for every valid
        mapping under the kernel's table (the TTBR1 half). Writable and executable are for the kernel
        (EL1): AP[2] and PXN of the block or page descriptor, combined with APTable[1] and PXNTable of every table
        descriptor above it. Descriptors only are read: SCTLR_EL1.WXN, TCR_EL1.HPD1 and hardware dirty-state
        management are not in the image, so a descriptor that is read-only with the DBM bit set is reported
        read-only. Where a table cannot be walked, one tuple is yielded for its range with the physical address
        and the permissions None and the reason in ``note``; no table is walked twice (first_visit)."""
        self._check()
        if self.va_bits == 32:
            raise ArchitectureError("the kernel page-table walk for 32-bit ARM (LPAE) is not built: one table "
                                    "holds user and kernel entries and its permission rule is not written, so "
                                    "kernel page permissions are not read")
        first = 4 - self.levels
        oa = self._oa
        top = (-(1 << self.va_bits)) & _MASK64
        seen = {root_pa & oa}

        def walk(table_pa, level, base, writable, executable):
            shift = self._shift(level)
            size = 1 << shift
            for index, entry in enumerate(self._entries(memory, table_pa)):
                if not entry & _VALID or index >> min(self._bits, self.va_bits - shift):
                    continue
                va = base | (index << shift)
                if level == 3 or not entry & _TABLE:
                    if level == 3 and not entry & _TABLE:
                        continue  # a reserved encoding at level 3: not a mapping
                    if level != 3 and not self._block_ok(level):
                        yield (va, None, size, level, None, None, BLOCK_NOT_ALLOWED)
                        continue
                    yield (va, entry & 0x0000_FFFF_FFFF_FFFF & ~(size - 1), size, level,
                           writable and not entry & _AP_READ_ONLY, executable and not entry & _PXN, "")
                    continue
                below = entry & oa
                if not memory_mod.first_visit(memory, seen, below):
                    yield (va, None, size, level, None, None, memory_mod.TABLE_REPEATED)
                    continue
                try:
                    self._entries(memory, below)
                except ValueError:
                    yield (va, None, size, level, None, None, memory_mod.TABLE_NOT_READ)
                    continue
                yield from walk(below, level + 1, va, writable and not entry & _APTABLE_READ_ONLY,
                                executable and not entry & _PXNTABLE)

        try:
            self._entries(memory, root_pa & oa)
        except ValueError:
            yield (top, None, 1 << self.va_bits, first, None, None, memory_mod.TABLE_NOT_READ)
            return
        yield from walk(root_pa & oa, first, top, True, True)

    def direct_map(self, profile) -> DirectMap:
        """The linear map and the page array, from arch/arm64/include/asm/memory.h:

        - PAGE_OFFSET is -(1 << VA_BITS) with the configured VA_BITS, which can be 52 on hardware that walks only 47
          or 48 bits. arm64_memblock_init then moves memstart_addr down by _PAGE_OFFSET(vabits_actual) -
          _PAGE_OFFSET(52) so that the linear map lands in the smaller space (arch/arm64/mm/init.c at v6.12,
          https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/arm64/mm/init.c?h=v6.12.117).
          Physical memory never starts below 0, so a negative memstart_addr is read as a 52-bit configuration.
        - VMEMMAP_START is -(1 << (VA_BITS - VMEMMAP_SHIFT)) up to 6.8 and VMEMMAP_END - VMEMMAP_SIZE from 6.9, with
          VMEMMAP_END = -1 GiB and VMEMMAP_SIZE the struct pages for _PAGE_END(VA_BITS_MIN) - PAGE_OFFSET
          (memory.h lines 33 to 51 at v6.8 and v6.9 in the same tree). A release that cannot be read from the
          banner gets the 6.8 definition, as before.

        struct page is taken as 64 bytes (STRUCT_PAGE_MAX_SHIFT 6), as the kernel's own arithmetic assumes."""
        self._check()
        if self.va_bits == 32:  # 32-bit ARM has its own linear map (PAGE_OFFSET and PHYS_OFFSET)
            raise ArchitectureError("the 32-bit ARM linear map is not built here yet")
        memstart = profile.u64_symbol("memstart_addr")
        if memstart >> 63:  # s64 in the kernel
            memstart -= 1 << 64
        configured = 52 if memstart < 0 else self.va_bits
        smallest = (47 if self.page_shift == 14 else 48) if configured == 52 else configured  # VA_BITS_MIN
        page_offset = (-(1 << configured)) & _MASK64
        release = re.match(rb"Linux version (\d+)\.(\d+)", getattr(profile, "banner", None) or b"")
        if release and (int(release[1]), int(release[2])) >= (6, 9):
            span = (1 << configured) - (1 << (smallest - 1))  # _PAGE_END(VA_BITS_MIN) - PAGE_OFFSET
            vmemmap_start = -(1 << 30) - (span >> self.page_shift) * 64
        else:  # VMEMMAP_SHIFT = PAGE_SHIFT - STRUCT_PAGE_MAX_SHIFT (6, a 64-byte struct page)
            vmemmap_start = -(1 << (configured - (self.page_shift - 6)))
        vmemmap = (vmemmap_start - (memstart >> self.page_shift) * 64) & _MASK64
        return DirectMap(page_offset, memstart, vmemmap, self.page_shift)


@dataclass(frozen=True)
class _Arm32Short(Architecture):
    """32-bit ARM with the short-descriptor translation table format,
    following the Arm Architecture Reference Manual for ARMv7-A (VMSAv7, short-descriptor format):

    - First level: 4096 four-byte descriptors, indexed by address bits 31:20. Bits 1:0 give the kind: 00 fault;
      01 a second-level table at bits 31:10; 1x a section, which with bit 18 set is a 16 MiB supersection (output
      bits 31:24) and otherwise 1 MiB (output bits 31:20).
    - Second level: 256 four-byte descriptors, indexed by address bits 19:12. Bits 1:0: 00 fault; 01 a 64 KiB
      large page (output bits 31:16); 1x a 4 KiB small page (output bits 31:12).

    Linux gives each process one table for the whole address space, and keeps the hardware second-level tables
    beside its own copies (arch/arm/include/asm/pgtable-2level.h at v6.1); the first-level descriptors point at
    the hardware tables, which are what this reads. Physical addresses above 4 GiB (supersection extension bits)
    are not read. Checked against synthetic tables only; no 32-bit capture has been read, so every result on such
    a kernel carries EXPERIMENTAL_ARM32.
    """

    page_shift: int = 12

    @property
    def page_size(self) -> int:
        return 4096

    def _u32(self, memory, pa: int) -> int:
        return int.from_bytes(memory.read(pa, 4), "little")

    def translate(self, memory, root_pa: int, va: int) -> int | None:
        va &= 0xFFFF_FFFF
        try:
            first = self._u32(memory, (root_pa & 0xFFFF_C000) + (va >> 20) * 4)
            kind = first & 3
            if kind == 0:
                return None
            if kind & 2:  # a section or supersection
                if first & (1 << 18):
                    return (first & 0xFF00_0000) | (va & 0x00FF_FFFF)
                return (first & 0xFFF0_0000) | (va & 0x000F_FFFF)
            second = self._u32(memory, (first & 0xFFFF_FC00) + ((va >> 12) & 0xFF) * 4)
        except ValueError:
            return None
        kind = second & 3
        if kind == 0:
            return None
        if kind == 1:  # a 64 KiB large page
            return (second & 0xFFFF_0000) | (va & 0xFFFF)
        return (second & 0xFFFF_F000) | (va & 0xFFF)

    def user_mappings(self, memory, root_pa: int, with_entry: bool = False):
        """Yield ``(virtual_address, physical_address, size)`` for every valid mapping below ``user_space_end``,
        and with ``with_entry`` the physical address of the descriptor that maps it."""
        top = (self.user_space_end or 0) >> 20
        for index in range(top):
            at = (root_pa & 0xFFFF_C000) + index * 4
            try:
                first = self._u32(memory, at)
            except ValueError:
                return
            kind = first & 3
            va = index << 20
            if kind == 0:
                continue
            if kind & 2:
                if first & (1 << 18):  # a supersection repeats in 16 first-level entries; report its first only
                    if index % 16 == 0:
                        yield (va, first & 0xFF00_0000, 1 << 24) + ((at,) if with_entry else ())
                else:
                    yield (va, first & 0xFFF0_0000, 1 << 20) + ((at,) if with_entry else ())
                continue
            table = first & 0xFFFF_FC00
            for slot in range(256):
                where = table + slot * 4
                try:
                    second = self._u32(memory, where)
                except ValueError:
                    break
                small = second & 3
                if small == 0:
                    continue
                page_va = va | (slot << 12)
                if small == 1:  # a large page repeats in 16 second-level entries; report its first only
                    if slot % 16 == 0:
                        yield (page_va, second & 0xFFFF_0000, 1 << 16) + ((where,) if with_entry else ())
                else:
                    yield (page_va, second & 0xFFFF_F000, 4096) + ((where,) if with_entry else ())


_X86_PRESENT, _X86_RW, _X86_LARGE, _X86_NX = 1, 2, 0x80, 1 << 63


@dataclass(frozen=True)
class _X86_32(Architecture):
    """32-bit x86 paging, following the Intel Software Developer's Manual, volume 3A,
    sections 4.3 (32-bit paging) and 4.4 (PAE paging), with Linux's constants from
    arch/x86/include/asm/pgtable-3level_types.h at v6.1 (PTRS_PER_PGD 4, PTRS_PER_PMD and PTRS_PER_PTE 512):

    - Without PAE: a page directory of 1024 four-byte entries indexed by address bits 31:22, each a 4 MiB page
      (bit 7, PS, set; output bits 31:22) or a page table of 1024 four-byte entries indexed by bits 21:12.
    - With PAE: a directory pointer table of 4 eight-byte entries indexed by bits 31:30, page directories of 512
      eight-byte entries indexed by bits 29:21, each a 2 MiB page (PS set) or a page table of 512 entries indexed
      by bits 20:12. Output addresses are bits 51:12, and bit 63 (XD) forbids execution.

    Bit 0 is Present and bit 1 (R/W) allows writing at every level it appears in. One table holds user and kernel
    entries; user space ends at the kernel's start (TASK_SIZE is __PAGE_OFFSET, arch/x86/include/asm/page_32_types.h
    line 48 at v6.1). The levels are numbered so that a page table is level 3, as in the other walks. Not read: the
    PSE-36 bits of a 4 MiB entry (physical addresses above 4 GiB without PAE), and CR0.WP, CR4 and IA32_EFER.NXE,
    which are not in the image. Built on synthetic tables; see EXPERIMENTAL_X86_32.
    """

    pae: bool = False

    @property
    def _shifts(self) -> tuple:
        return (30, 21, 12) if self.pae else (22, 12)

    @property
    def _word(self) -> int:  # bytes in one entry
        return 8 if self.pae else 4

    @property
    def _address(self) -> int:  # the next table or page frame in an entry
        return memory_mod.PHYS_MASK if self.pae else 0xFFFF_F000

    def _count(self, depth: int) -> int:
        return 4 if self.pae and depth == 0 else 4096 // self._word

    def _root(self, root_pa: int) -> int:
        return root_pa & (0xFFFF_FFE0 if self.pae else 0xFFFF_F000)  # CR3 in each mode (SDM tables 4-3 and 4-7)

    def _entries(self, memory, table_pa: int, depth: int) -> tuple:
        count = self._count(depth)
        return struct.unpack(f"<{count}{'Q' if self.pae else 'I'}", memory.read(table_pa, count * self._word))

    def _large(self, entry: int, depth: int) -> bool:
        return bool(entry & _X86_LARGE) and self._shifts[depth] in (21, 22)

    def translate(self, memory, root_pa: int, va: int) -> int | None:
        va &= 0xFFFF_FFFF
        table = self._root(root_pa)
        try:
            for depth, shift in enumerate(self._shifts):
                index = (va >> shift) & (self._count(depth) - 1)
                entry = int.from_bytes(memory.read(table + index * self._word, self._word), "little")
                if not entry & _X86_PRESENT:
                    return None
                if shift == 12 or self._large(entry, depth):
                    span = 1 << shift
                    return (entry & self._address & ~(span - 1)) | (va & (span - 1))
                table = entry & self._address
        except ValueError:
            return None
        return None

    def _walk(self, memory, root_pa: int):
        """Yield ``(virtual_address, physical_address, size, level, writable, executable, note, entry_pa)`` for
        every present mapping, user and kernel. No table is walked twice (first_visit), so a crafted table cannot
        multiply the work; a table that was reached again or is not in the image gives one row with the reason."""
        seen = {self._root(root_pa)}
        first_level = 4 - len(self._shifts)

        def walk(table_pa, depth, base, writable, executable):
            shift = self._shifts[depth]
            for index, entry in enumerate(self._entries(memory, table_pa, depth)):
                if not entry & _X86_PRESENT:
                    continue
                va, level = base | (index << shift), first_level + depth
                # the directory pointer entries of PAE paging carry no R/W or XD bit (SDM table 4-8)
                top = self.pae and depth == 0
                can_write = writable and (top or bool(entry & _X86_RW))
                can_run = executable and not (self.pae and not top and entry & _X86_NX)
                if shift == 12 or self._large(entry, depth):
                    yield (va, entry & self._address & ~((1 << shift) - 1), 1 << shift, level, can_write, can_run,
                           "", table_pa + index * self._word)
                    continue
                below = entry & self._address
                if not memory_mod.first_visit(memory, seen, below):
                    yield (va, None, 1 << shift, level, None, None, memory_mod.TABLE_REPEATED, None)
                    continue
                try:
                    self._entries(memory, below, depth + 1)
                except ValueError:
                    yield (va, None, 1 << shift, level, None, None, memory_mod.TABLE_NOT_READ, None)
                    continue
                yield from walk(below, depth + 1, va, can_write, can_run)

        try:
            self._entries(memory, self._root(root_pa), 0)
        except ValueError:
            yield (0, None, 1 << 32, first_level, None, None, memory_mod.TABLE_NOT_READ, None)
            return
        yield from walk(self._root(root_pa), 0, 0, True, True)

    def user_mappings(self, memory, root_pa: int, with_entry: bool = False):
        """Yield ``(virtual_address, physical_address, size)`` for every present mapping below ``user_space_end``,
        and with ``with_entry`` the physical address of the entry that maps it."""
        for va, pa, size, _level, _w, _x, _note, entry_pa in self._walk(memory, root_pa):
            if pa is not None and va < (self.user_space_end or 0):
                yield (va, pa, size) + ((entry_pa,) if with_entry else ())

    def kernel_mappings(self, memory, root_pa: int):
        """Yield ``(virtual_address, physical_address, size, level, writable, executable, note)`` for every present
        mapping from the kernel's start up. Without PAE there is no XD bit, so every mapping reads as executable."""
        for row in self._walk(memory, root_pa):
            if row[0] + row[2] > (self.user_space_end or 0):
                yield row[:7]


X86_64 = _X86_64("x86_64", "init_top_pgt", True, 1 << 47)
# arm64 keeps the kernel's top-level table in swapper_pg_dir and the identity
# map in idmap_pg_dir (arch/arm64/kernel/vmlinux.lds.S). ARM64 is what detect()
# returns; the profile replaces it with ARM64_39 or ARM64_48 once a walk agrees.
ARM64 = _Arm64("arm64", "swapper_pg_dir", False, None)
ARM64_39 = _Arm64("arm64", "swapper_pg_dir", True, 1 << 39, 39)
ARM64_48 = _Arm64("arm64", "swapper_pg_dir", True, 1 << 48, 48)
# 16 KiB layouts come after the 4 KiB ones, so a 4 KiB kernel is decided as before.
ARM64_16K_47 = _Arm64("arm64", "swapper_pg_dir", True, 1 << 47, 47, 14)
ARM64_16K_48 = _Arm64("arm64", "swapper_pg_dir", True, 1 << 48, 48, 14)
ARM64_SIZES = (ARM64_39, ARM64_48, ARM64_16K_47, ARM64_16K_48)
# ARM32 and ARM32_LPAE end user space at 0xBF000000, TASK_SIZE for the usual 3 GiB/1 GiB split (arch/arm/include/asm/
# memory.h line 39); arm32_for() builds the walk a kernel's own configuration names.
ARM32 = _Arm32Short("arm32", "swapper_pg_dir", True, 0xBF00_0000)
# 32-bit ARM with LPAE (the long-descriptor format): three levels of 8-byte descriptors indexed by address bits 31:30,
# 29:21 and 20:12, 1 GiB blocks at the first level and 2 MiB at the second, 40-bit output addresses (Arm Architecture
# Reference Manual, ARMv7-A, long-descriptor format; arch/arm/include/asm/pgtable-3level.h at v6.1: PTRS_PER_PGD 4,
# PMD and PTE 512). This is the arm64 4 KiB walk with a 32-bit address space.
ARM32_LPAE = _Arm64("arm32", "swapper_pg_dir", True, 0xBF00_0000, 32, 12)
# What detect() returns for a 32-bit ARM kernel: no walk until the kernel's configuration has been read and
# arm32_for() has built the one it names.
ARM32_UNDECIDED = Architecture("arm32", "swapper_pg_dir", False, None)
# 32-bit x86: the kernel's table is swapper_pg_dir; x86_32_for() builds the walk its configuration names.
X86_32 = _X86_32("x86_32", "swapper_pg_dir", True, 0xC000_0000)
X86_32_PAE = _X86_32("x86_32", "swapper_pg_dir", True, 0xC000_0000, True)
X86_32_UNDECIDED = Architecture("x86_32", "swapper_pg_dir", False, None)
UNKNOWN = Architecture("unknown", None, False, None)

# The label every output carries for a kernel accepted without a real capture (decided 11 December 2026).
# the 16 KiB walk read a real Debian 6.12.117 arm64-16k kernel booted under QEMU (profile from the image
# alone, every check passed, 99.6% of pages explained, every process read), so its label says so; no Android phone
# with 16 KiB pages has been read. The two 32-bit labels stay: Debian's 32-bit kernels have no BTF, so the profile
# step refused them (kallsyms_missing_symbol) and their walks were not reached.
EXPERIMENTAL_16K = ("tested on a real Linux kernel under QEMU (Debian 6.12.117, arm64 with 16 KiB pages), not on an "
                    "Android phone")
EXPERIMENTAL_ARM32 = "experimental: 32-bit ARM is tested on synthetic data only, not on a real capture"
# Google's 32-bit x86 phone emulator images stop at Android 11 (Linux 5.4, refused) and its later Android TV x86
# images run a 64-bit kernel, so no real 32-bit x86 capture can be read.
EXPERIMENTAL_X86_32 = ("experimental: 32-bit x86 is tested on synthetic data only; no supported 32-bit x86 kernel "
                       "exists among Google's emulator images")


def experimental(arch) -> str | None:
    """The label for results on this architecture, or None for one checked on a real capture."""
    name = getattr(arch, "name", "")
    if name == "arm32":
        return EXPERIMENTAL_ARM32
    if name == "x86_32":
        return EXPERIMENTAL_X86_32
    if name == "arm64" and getattr(arch, "page_shift", 12) == 14:
        return EXPERIMENTAL_16K
    return None
TASK_SIZE_GAP = 16 << 20  # TASK_SIZE is CONFIG_PAGE_OFFSET - 16 MiB (arch/arm/include/asm/memory.h line 39 at v6.1)


def arm32_for(record: dict) -> Architecture:
    """The 32-bit ARM walk a kernel's configuration names (kernel/pagesize.py): LPAE or short descriptors, with user
    space ending 16 MiB below the kernel's start."""
    start = record.get("page_offset")
    if start is None:
        raise ArchitectureError("the kernel's start (CONFIG_PAGE_OFFSET) was not read from its configuration")
    return replace(ARM32_LPAE if record.get("lpae") else ARM32, user_space_end=start - TASK_SIZE_GAP)


def arm32_direct_map(record: dict, pv_phys_pfn_offset: int | None) -> DirectMap:
    """A 32-bit ARM kernel's linear map, from arch/arm/include/asm/memory.h at
    v6.1: a low-memory address is pa - PHYS_OFFSET + PAGE_OFFSET (line 286). With CONFIG_ARM_PATCH_PHYS_VIRT (line
    178) PHYS_OFFSET is __pv_phys_pfn_offset << PAGE_SHIFT (line 193), a kernel variable the caller reads from the
    capture; without it, CONFIG_PHYS_OFFSET (lines 157 and 276). There is no virtual memory map: page records are in
    mem_map, which the page context sets, so vmemmap_base is 0 here and not used."""
    start = record.get("page_offset")
    if start is None:
        raise ArchitectureError("the kernel's start (CONFIG_PAGE_OFFSET) was not read from its configuration")
    if record.get("patch_phys_virt"):
        if pv_phys_pfn_offset is None:
            raise ArchitectureError("the kernel patches its physical start at boot, and __pv_phys_pfn_offset was not "
                                    "read")
        phys = pv_phys_pfn_offset << 12
    elif record.get("phys_offset") is not None:
        phys = record["phys_offset"]
    else:
        raise ArchitectureError("the physical start of memory (CONFIG_PHYS_OFFSET) was not read from the configuration")
    return DirectMap(start, phys, 0)


def x86_32_for(record: dict) -> Architecture:
    """The 32-bit x86 walk a kernel's configuration names (kernel/pagesize.py): PAE or not, with user space ending
    at the kernel's start."""
    start = record.get("page_offset")
    if "pae" not in record or start is None:
        raise ArchitectureError("the 32-bit x86 paging mode and the kernel's start (CONFIG_X86_PAE and "
                                "CONFIG_PAGE_OFFSET) were not read from its configuration")
    return replace(X86_32_PAE if record["pae"] else X86_32, user_space_end=start)


def x86_32_direct_map(record: dict) -> DirectMap:
    """A 32-bit x86 kernel's linear map: a low-memory address is pa + PAGE_OFFSET (__PAGE_OFFSET is
    CONFIG_PAGE_OFFSET, arch/x86/include/asm/page_32_types.h lines 17 and 18 at v6.1), and the kernel image sits in
    it. There is no virtual memory map, so vmemmap_base is 0 and not used."""
    return DirectMap(x86_32_for(record).user_space_end, 0, 0)


def detect(symbols: dict[str, int]) -> Architecture:
    """Tell the architecture from symbols that only one architecture defines."""
    if "init_top_pgt" in symbols:
        return X86_64
    if "swapper_pg_dir" in symbols and "idmap_pg_dir" in symbols:
        return ARM64
    # 32-bit ARM: swapper_pg_dir is set in arch/arm/kernel/head.S (lines 47 and 48 at v6.1) and idmap_pgd is a
    # variable of arch/arm/mm/idmap.c (line 20), built with any MMU (arch/arm/mm/Makefile line 8); arm64 has
    # idmap_pg_dir instead
    if "swapper_pg_dir" in symbols and "idmap_pgd" in symbols:
        return ARM32_UNDECIDED
    # 32-bit x86: arch/x86/kernel/head_32.S defines initial_page_table beside swapper_pg_dir (lines 480 to 489 at
    # v6.1); x86_64 has init_top_pgt instead and was returned above
    if "swapper_pg_dir" in symbols and "initial_page_table" in symbols:
        return X86_32_UNDECIDED
    return UNKNOWN
