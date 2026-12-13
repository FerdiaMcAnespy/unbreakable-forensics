"""Hostile input to the kernel readers. Hand-built bytes only.

Each test holds the crafted input that gave a traceback, ran for minutes or asked for gigabytes before its fix
(docs/reviews/2026-12-11-hostile-input-pass.md). The earlier cases are in tests/test_hostile_input.py."""
from __future__ import annotations

import struct
import time
import types

import pytest

from unbreakableforensics import lime
from unbreakableforensics.kernel import arch as arch_mod
from unbreakableforensics.kernel import btf, isf, isfread, kallsyms, memory, pages, pidtable, tasks, vmalloc
from unbreakableforensics.kernel import profile as profile_mod
from unbreakableforensics.kernel.memory import PhysicalMemory
from unbreakableforensics.lime import MemoryImage, write_lime

PO = 0xFFFF_8880_0000_0000
GRANULE = 0x4000


# ---- the image readers --------------------------------------------------------------------------------------------

def test_elf_core_note_segment_at_an_offset_no_file_can_hold_gives_no_names(tmp_path):
    ident = b"\x7fELF\x02\x01\x01" + bytes(9)
    note = lime.ELF_PHDR.pack(4, 0, 2**64 - 1, 0, 0, 16, 16, 0)
    load = lime.ELF_PHDR.pack(1, 0, 176, 0, 0x1000, 16, 16, 0)
    path = tmp_path / "core.elf"
    path.write_bytes(lime.ELF_HEADER.pack(ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0) + note + load + bytes(16))
    assert len(lime.read_elf_core(path)[0]) == 1
    assert lime.elf_note_names(path) == set()  # once a ValueError from seek


def test_symbol_file_with_a_size_of_infinity_is_refused_by_name():
    with pytest.raises(isfread.IsfError, match="malformed symbol file"):
        isfread.parse(b'{"user_types": {"a": {"size": 1e999, "fields": {}}}}')  # once an OverflowError


def test_x86_64_walk_from_a_top_table_outside_the_image_reports_nothing(tmp_path):
    path = tmp_path / "small.lime"
    write_lime(path, [(0x1000, bytes(8192))])
    with PhysicalMemory(MemoryImage(path)) as mem:
        assert list(memory.user_mappings(mem, 0x4000_0000)) == []  # once a ValueError


# ---- the capture's own type description ---------------------------------------------------------------------------

def _btf_blob(records: bytes, strings: bytes) -> bytes:
    return struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(records), len(records), len(strings)) + records + strings


def test_btf_struct_whose_anonymous_member_is_itself_is_refused_when_a_field_is_looked_up():
    loop = _btf_blob(struct.pack("<III", 1, (4 << 24) | 1, 8) + struct.pack("<III", 0, 1, 0), b"\0a\0")
    profile = profile_mod.KernelProfile(None, btf.parse(loop), 0, "", [], None, {}, 0, b"")
    with pytest.raises(profile_mod.ProfileError, match="nested more than 64 deep"):  # once a RecursionError
        profile.offset("a", "x")


def test_symbol_file_from_a_btf_pointer_that_points_at_itself_is_refused_by_name():
    # type 1: a pointer to type 1; type 2: struct s with one member p of type 1
    records = (struct.pack("<III", 0, 2 << 24, 1)
               + struct.pack("<III", 1, (4 << 24) | 1, 8) + struct.pack("<III", 3, 1, 0))
    parsed = btf.parse(_btf_blob(records, b"\0s\0p\0"))
    with pytest.raises(btf.BtfError, match="nested more than 64 deep"):  # once a RecursionError
        isf.build_isf(parsed, [], b"banner", "note")


# ---- the page map -------------------------------------------------------------------------------------------------

def _page_profile(tmp_path, monkeypatch, ranges_after=(), max_pfn=None, flags=None, offsets=None, damage=None):
    """The 16 KiB fixture of tests/test_kernel_arch16k.py: four frames at 0x8000_0000 with their struct pages in
    the last frame. Returns (profile class, image path)."""
    start, frames, first = 0x8000_0000, 4, 0x20000
    image = bytearray(frames * GRANULE)
    array = 3 * GRANULE
    for index, (page_flags, mapping, private, page_type) in enumerate(
            ((0, 0, 1, 0xFFFF_FF7F), (0, 0, 0, 0xFFFF_FFFF), (0, 0xFFFF_8000_0123_4001, 0, 0xFFFF_FFFF),
             (1 << 10, 0, 0, 0xFFFF_FFFF))):
        at = array + index * 64
        struct.pack_into("<Q", image, at, page_flags)
        struct.pack_into("<Q", image, at + 24, mapping)
        struct.pack_into("<Q", image, at + 40, private)
        struct.pack_into("<I", image, at + 48, page_type)
        struct.pack_into("<i", image, at + 52, 1)
    if damage:
        damage(image, array)
    path = tmp_path / "frames16k.lime"
    write_lime(path, [(start, bytes(image)), *ranges_after])
    flag_bits = flags or {"PG_slab": 7, "PG_reserved": 10, "PG_head": 6}
    page_offsets = {"flags": 0, "compound_head": 8, "mapping": 24, "private": 40, "page_type": 48, "_refcount": 52,
                    "slab_cache": 16, "name": 96, **(offsets or {})}

    class Profile:
        arch, banner = arch_mod.ARM64_16K_47, b"Linux version 6.6.50-android15 x"
        symbols = {"swapper_pg_dir": 0xFFFF_8000_1000_0000, "_text": 0xFFFF_8000_2000_0000,
                   "_end": 0xFFFF_8000_2010_0000}

        def __init__(self, mem):
            self.memory = mem

        def symbol(self, name):
            return self.symbols[name]

        def image_pa(self, va):
            return va - 0xFFFF_7FFF_8000_0000

        def u64_symbol(self, name):
            return {"max_pfn": first + frames if max_pfn is None else max_pfn, "memstart_addr": start}[name]

        def size(self, name):
            return 64

        def enum(self, name):
            if name == "pageflags":
                return flag_bits
            raise profile_mod.ProfileError("no enum pagetype")

        def has_type(self, name):
            return False

        def offset(self, struct_name, field):
            return page_offsets[field]

    vmemmap = arch_mod.ARM64_16K_47.direct_map(Profile(None)).vmemmap_base
    real_kva = pages.PageContext.kva

    def kva(self, va):
        if vmemmap <= va < vmemmap + (first + frames) * 64:
            return start + array + (va - vmemmap - first * 64)
        return real_kva(self, va)

    monkeypatch.setattr(pages.PageContext, "kva", kva)
    return Profile, path


def test_page_map_with_a_compound_tail_whose_head_is_null_is_still_built(tmp_path, monkeypatch):
    def damage(image, array):
        struct.pack_into("<Q", image, array + 2 * 64 + 8, 1)  # compound_head: the tail bit and a null head

    profile, path = _page_profile(tmp_path, monkeypatch, damage=damage)
    with PhysicalMemory(MemoryImage(path)) as mem:
        pm, _ctx = pages.classify(profile(mem))  # once a TypeError comparing None
    assert pm.ram_pages == 4


def test_page_map_for_a_max_pfn_of_two_to_the_62_is_refused_without_allocating(tmp_path, monkeypatch):
    profile, path = _page_profile(tmp_path, monkeypatch, max_pfn=2**62)
    with PhysicalMemory(MemoryImage(path)) as mem:
        with pytest.raises(profile_mod.ProfileError, match="page frames, above the limit"):  # once a MemoryError
            pages.classify(profile(mem))


def test_page_map_for_a_range_at_two_to_the_60_is_refused_without_allocating(tmp_path, monkeypatch):
    profile, path = _page_profile(tmp_path, monkeypatch, ranges_after=[(1 << 60, bytes(GRANULE))])
    with PhysicalMemory(MemoryImage(path)) as mem:
        with pytest.raises(profile_mod.ProfileError, match="page frames, above the limit"):
            pages.classify(profile(mem))


def test_page_flags_enum_without_pg_reserved_is_refused_by_name(tmp_path, monkeypatch):
    profile, path = _page_profile(tmp_path, monkeypatch, flags={"PG_slab": 7, "PG_head": 6})
    with PhysicalMemory(MemoryImage(path)) as mem:
        with pytest.raises(profile_mod.ProfileError, match="no PG_reserved"):  # once a KeyError
            pages.classify(profile(mem))


def test_page_flag_bit_of_two_to_the_31_is_refused_by_name(tmp_path, monkeypatch):
    profile, path = _page_profile(tmp_path, monkeypatch, flags={"PG_slab": 2**31, "PG_reserved": 10, "PG_head": 6})
    with PhysicalMemory(MemoryImage(path)) as mem:
        with pytest.raises(profile_mod.ProfileError, match="outside a 64-bit word"):  # once a 286 MB integer
            pages.classify(profile(mem))


def test_struct_page_field_placed_outside_the_struct_is_refused_by_name(tmp_path, monkeypatch):
    profile, path = _page_profile(tmp_path, monkeypatch, offsets={"flags": 4096})
    with PhysicalMemory(MemoryImage(path)) as mem:
        with pytest.raises(profile_mod.ProfileError, match="outside the 64-byte"):  # once a struct.error
            pages.classify(profile(mem))


def test_kernel_counters_with_a_missing_or_negative_count_are_left_out():
    def profile(items):
        return types.SimpleNamespace(symbols={"vm_zone_stat": 0x1000}, image_pa=lambda va: va,
                                     memory=types.SimpleNamespace(read=lambda at, n: bytes(max(n, 0))),
                                     enum=lambda name: items)

    assert pages.kernel_counters(profile({"NR_FREE_PAGES": 0})) == {}  # once a KeyError
    assert pages.kernel_counters(profile({"NR_FREE_PAGES": 0, "NR_VM_ZONE_STAT_ITEMS": -1})) == {}  # struct.error
    assert pages.kernel_counters(profile({"NR_FREE_PAGES": 0, "NR_VM_ZONE_STAT_ITEMS": 2})) == {"NR_FREE_PAGES": 0}


# ---- kallsyms -----------------------------------------------------------------------------------------------------

def _token_table() -> tuple[bytes, list[int]]:
    tokens = [bytes([c]) if 0x30 <= c <= 0x39 else b"A" for c in range(256)]
    table, index = bytearray(), []
    for token in tokens:
        index.append(len(table))
        table += token + b"\0"
    table += bytes(-len(table) % 8)
    return bytes(table) + struct.pack("<256H", *index), index


def test_kallsyms_pattern_where_every_slot_looks_like_a_count_is_given_up_within_the_budget():
    table, index = _token_table()
    count = 65794  # (count - 1) * 256 < 0x01010101 <= count * 256, so every slot of 01 bytes fits the markers
    markers = struct.pack(f"<{count}I", *(512 * k for k in range(count)))
    size = 65536
    buf = b"\x01" * size + markers + table
    began = time.perf_counter()
    found, _reason = kallsyms.decode_with_reason(buf, size + len(markers) + index[0x30])
    assert found is None
    assert time.perf_counter() - began < 10  # 32,768 pattern bytes took 13.5 s before the budget, and grew fourfold


def test_kallsyms_image_of_two_thousand_token_tables_tries_the_first_64_and_counts_the_rest(tmp_path):
    table, _index = _token_table()
    path = tmp_path / "tables.lime"
    write_lime(path, [(0x1000, table * 2000)])
    began = time.perf_counter()
    with PhysicalMemory(MemoryImage(path)) as mem:
        tables, reasons = kallsyms.recover_with_reasons(mem)
    assert tables == [] and any("more token tables were found and not tried" in r for r in reasons)
    assert time.perf_counter() - began < 10  # 20.5 s before the cap


# ---- processes, the PID table and vmalloc -------------------------------------------------------------------------

def test_block_mappings_outside_the_image_are_counted_without_one_step_per_frame():
    mappings = [(k << 30, (1 << 40) + (k << 30), 1 << 30) for k in range(64)]  # 64 GiB that no image holds
    ctx = types.SimpleNamespace(memory=None, arch=types.SimpleNamespace(user_mappings=lambda mem, root: mappings))
    reader = types.SimpleNamespace(exe_path=lambda p, paths: "", arguments=lambda p: [], pgd_pa=lambda p: 0x1000)
    pm = types.SimpleNamespace(shift=12, first_pfn=0x80000, end_pfn=0x80004, name=lambda pfn: "not_in_image")
    process = tasks.Process(pid=7, ppid=1, comm="app", uid=0, task=0x100, mm=0x200)
    began = time.perf_counter()
    owners = tasks.attribute(ctx, [process], pm, None, reader, with_regions=False, with_files=False)
    assert time.perf_counter() - began < 5  # one such block took 4.1 s and 48 MB
    assert owners == {} and process.mapped_pages == 64 * 262144
    assert process.page_classes == {"not_in_image": 64 * 262144}


class _Ctx:
    """Kernel memory as one buffer at the direct map's start."""

    def __init__(self, size, offsets=None):
        self.buffer = bytearray(size)
        self.symbols: dict = {}
        self.p = types.SimpleNamespace(offset=lambda s, f: offsets[(s, f)], has_field=lambda s, f: (s, f) in offsets,
                                       symbol=lambda name: self.symbols[name], symbols=self.symbols)
        self.vmemmap_base = 0xFFFF_EA00_0000_0000

    def kva(self, va):
        pa = va - PO
        return pa if 0 <= pa < len(self.buffer) else None

    def read_kva(self, va, length):
        pa = va - PO
        if pa < 0 or pa + length > len(self.buffer):
            return None
        return bytes(self.buffer[pa:pa + length])

    def u64(self, va):
        data = self.read_kva(va, 8)
        return None if data is None else struct.unpack("<Q", data)[0]

    def put(self, va, *values):
        struct.pack_into(f"<{len(values)}Q", self.buffer, va - PO, *values)

    def put32(self, va, *values):
        struct.pack_into(f"<{len(values)}I", self.buffer, va - PO, *values)


def test_skipped_runs_among_sixteen_thousand_pid_table_only_tasks_are_marked_quickly():
    count = 16000
    ctx = _Ctx(count * 64 + 64)
    rows = []
    for i in range(count):
        task = PO + i * 64
        ctx.put32(task, i + 1, i + 1)
        if i % 2 == 0:
            ctx.put(task + 8, task + 64 + 8)  # next: the odd task after it
        else:
            ctx.put(task + 16, task - 64 + 8)  # prev: back at the even task
        rows.append({"kind": pidtable.NOT_IN_LIST, "indicator": True, "task": f"{task:#x}"})
    began = time.perf_counter()
    runs = pidtable.mark_skipped_runs(ctx, {"pid": 0, "tgid": 4, "tasks": 8}, rows)
    assert time.perf_counter() - began < 3  # 4.9 s before, and fourfold for each doubling
    assert runs == count // 2 and all(row["kind"] == pidtable.SKIPPED_RUN for row in rows)


VM_OFFSETS = {("vmap_area", "va_start"): 0, ("vmap_area", "va_end"): 8, ("vmap_area", "list"): 16,
              ("vmap_area", "vm"): 32, ("vm_struct", "addr"): 8, ("vm_struct", "size"): 16, ("vm_struct", "flags"): 24,
              ("vm_struct", "pages"): 32, ("vm_struct", "nr_pages"): 44, ("vm_struct", "caller"): 56}


def _vmalloc_areas(count, nr_pages, offsets, size=1 << 20):
    ctx = _Ctx(size, offsets)
    head, vm, array = PO + 0x100, PO + 0x200, PO + size // 2
    ctx.symbols["vmap_area_list"] = head
    ctx.put(vm + 8, 0xFFFF_C000_0000_0000, 0, 2, array)
    ctx.put32(vm + 44, nr_pages)
    ctx.put(array, *(ctx.vmemmap_base + 64 * k for k in range(nr_pages)))
    previous = head
    for i in range(count):
        va = PO + 0x1000 + i * 64
        ctx.put(va, 0xFFFF_C000_0000_0000, 0xFFFF_C000_0010_0000)
        ctx.put(va + 32, vm)
        ctx.put(previous, va + 16)
        previous = va + 16
    ctx.put(previous, head)
    return vmalloc.list_areas(ctx, types.SimpleNamespace(name=lambda address: None))


def test_vm_struct_field_placed_past_64_bytes_is_read_from_the_bytes_it_needs():
    areas, _notes = _vmalloc_areas(1, 1, {**VM_OFFSETS, ("vm_struct", "caller"): 60})  # once a struct.error
    assert len(areas) == 1


def test_vmalloc_areas_that_all_name_one_page_array_stop_at_the_pointer_budget(monkeypatch):
    monkeypatch.setattr(vmalloc, "MAX_PAGE_POINTERS", 2500)
    areas, notes = _vmalloc_areas(6, 1000, VM_OFFSETS)  # at 2**20 pages each area cost 42 MB and 4 s
    assert [len(area.pages) for area in areas].count(0) == 4 and notes["areas_pages_not_read"] == 4
