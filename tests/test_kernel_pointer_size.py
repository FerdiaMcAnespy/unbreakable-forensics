"""The kernel's pointer size from its own types (kernel/profile.py). Synthetic types only."""
import types

import pytest

from unbreakableforensics.kernel import btf as btf_mod, profile as profile_mod, rammap
from unbreakableforensics.kernel.profile import KernelProfile


def types_with(*ints):
    """A BTF holding only the named integer types, each (name, size)."""
    items = [None] + [btf_mod.BtfType(i + 1, "INT", name, size=size) for i, (name, size) in enumerate(ints)]
    return btf_mod.Btf(items, None)


def pointer_size(*ints):
    return KernelProfile.pointer_size.fget(types.SimpleNamespace(btf=types_with(*ints)))


def test_the_pointer_size_is_the_size_of_long_in_the_kernels_types():
    assert pointer_size(("int", 4), ("long", 8)) == 8  # as BTF names it
    assert pointer_size(("int", 4), ("long int", 8)) == 8  # as DWARF and symbol files name it
    assert pointer_size(("int", 4), ("long int", 4)) == 4
    assert pointer_size(("long unsigned int", 4)) == 4  # a symbol file may name only the unsigned one
    assert pointer_size(("int", 4)) is None
    assert pointer_size(("long int", 16)) is None  # not a pointer size


def test_a_32_bit_kernel_passes_the_gate_with_its_label_once_its_walk_is_chosen(capsys):
    """The gate refused every 32-bit kernel until 11 December 2026; it now reads one and labels it.
    A 32-bit kernel whose walk was not chosen is still refused, and so is one in the clean kernel commands."""
    from unbreakableforensics.kernel import arch as arch_mod

    profile = types.SimpleNamespace(pointer_size=4, banner=b"Linux version 6.1.99 x", symbols={}, checks=[],
                                    arch=arch_mod.arm32_for({"lpae": False, "page_offset": 0xC000_0000}))
    rammap.supported(profile)
    assert ("this kernel's results are experimental: 32-bit ARM is tested on synthetic data only, not on a real "
            "capture") in capsys.readouterr().err
    profile.arch = arch_mod.ARM32_UNDECIDED
    with pytest.raises(profile_mod.ProfileError, match="on arm32, and its page-table layout was not decided"):
        rammap.supported(profile)
    with pytest.raises(profile_mod.ProfileError, match="32-bit kernel"):
        rammap.refuse_32_bit(profile)


class _Ctx32:
    """A 32-bit kernel's memory from 0xC0000000 (its linear map), with 4-byte pointers; ptr is the real
    PageContext.ptr, and u64 is there to show what an 8-byte read would give."""

    pointer_size = 4

    def __init__(self, init, size=0x4000):
        self.buffer = bytearray(size)
        self.p = types.SimpleNamespace(symbol=lambda name: init)

    def read_kva(self, va, length):
        at = va - 0xC000_0000
        return bytes(self.buffer[at:at + length]) if 0 <= at and at + length <= len(self.buffer) else None

    def u64(self, va):
        return int.from_bytes(self.read_kva(va, 8), "little")

    def put(self, va, value):
        at = va - 0xC000_0000
        self.buffer[at:at + 4] = value.to_bytes(4, "little")

    from unbreakableforensics.kernel.pages import PageContext as _PageContext
    ptr = _PageContext.ptr


def test_a_32_bit_task_list_is_walked_with_4_byte_pointers():
    from unbreakableforensics.kernel import pages, tasks

    init, offset = 0xC000_1000, 0x10
    heads = [init + offset, 0xC000_2000 + offset, 0xC000_3000 + offset]
    ctx = _Ctx32(init)
    for here, following, previous in zip(heads, heads[1:] + heads[:1], heads[-1:] + heads[:-1]):
        ctx.put(here, following)  # list_head.next
        ctx.put(here + 4, previous)  # list_head.prev, straight after next on a 32-bit kernel
    assert pages.read_pointer(ctx, heads[0]) == heads[1]
    assert ctx.u64(heads[0]) != heads[1]  # an 8-byte read takes the prev pointer with it
    reader = tasks.TaskReader.__new__(tasks.TaskReader)
    reader.ctx, reader.o, reader.walk = ctx, {"tasks": offset}, None
    reader._process = lambda task: task
    assert reader.processes() == [0xC000_1000, 0xC000_2000, 0xC000_3000]
    assert reader.walk["complete"] is True


def test_a_32_bit_xarray_node_holds_64_four_byte_slots():
    """One xa_node at 0xC0001000 (shift 0) with leaves in slots 1 and 5, as a 32-bit kernel lays it out."""
    from unbreakableforensics.kernel import pidtable

    node, slots_off, shift_off = 0xC000_1000, 0x10, 0x0
    ctx = _Ctx32(0)
    ctx.p = types.SimpleNamespace(offset=lambda struct_name, field: {"shift": shift_off, "slots": slots_off}[field])
    ctx.put(node + slots_off + 1 * 4, 0xC000_2000)
    ctx.put(node + slots_off + 5 * 4, 0xC000_3000)
    leaves, notes = pidtable.xa_walk(ctx, node | 2)
    assert leaves == [(1, 0xC000_2000), (5, 0xC000_3000)]
    assert notes["nodes"] == 1 and notes["unreadable_nodes"] == 0
    assert pidtable._hlist_node(ctx) == 8 and pidtable._hlist_node(types.SimpleNamespace()) == 16


def test_a_32_bit_region_list_and_tree_are_followed_with_4_byte_pointers():
    """Three regions of one mm linked through mmap and vm_next, and the same three in a red-black tree (the
    middle one at the root), with 4-byte pointers packed side by side as on a 32-bit kernel."""
    from unbreakableforensics.kernel import tasks

    mm = 0xC000_1000
    o = {"mmap": 0x0, "vm_next": 0x4, "vm_mm": 0x8, "mm_rb": 0x10, "rb_node": 0x0, "vm_rb": 0x20,
         "rb_left": 0x4, "rb_right": 0x8}
    vmas = [0xC000_2000, 0xC000_2100, 0xC000_2200]
    ctx = _Ctx32(0)
    ctx.put(mm + o["mmap"], vmas[0])
    for vma, following in zip(vmas, vmas[1:] + [0]):
        ctx.put(vma + o["vm_next"], following)
        ctx.put(vma + o["vm_mm"], mm)
    ctx.put(mm + o["mm_rb"], vmas[1] + o["vm_rb"])
    ctx.put(vmas[1] + o["vm_rb"] + o["rb_left"], vmas[0] + o["vm_rb"])
    ctx.put(vmas[1] + o["vm_rb"] + o["rb_right"], vmas[2] + o["vm_rb"])
    reader = tasks.TaskReader.__new__(tasks.TaskReader)
    reader.ctx, reader.o = ctx, o
    reader._owned = lambda vma, owner: tasks.read_pointer(ctx, vma + o["vm_mm"]) == owner
    assert reader._list_vmas(mm) == vmas
    assert reader._rb_vmas(mm) == vmas


def test_a_32_bit_maple_leaf_is_read_with_31_four_byte_pivots_and_its_end_byte_at_252():
    """A maple tree whose root is one leaf node at 0xC0001000, laid out as on a 32-bit kernel (include/linux/
    maple_tree.h at v6.1): parent at 0, pivots from 4, slots from 128, the end byte at 252."""
    from unbreakableforensics.kernel import tasks

    tree, node = 0xC000_0800, 0xC000_1000
    vmas = [0xC000_2000, 0xC000_2100, 0xC000_2200]
    ctx = _Ctx32(0)
    ctx.put(node, tree | tasks.MAPLE_PARENT_ROOT)
    for index, pivot in enumerate((0x0040_0FFF, 0x0080_0FFF)):  # the first two ranges end here; the third runs on
        ctx.put(node + 4 + 4 * index, pivot)
    for index, vma in enumerate(vmas):
        ctx.put(node + 128 + 4 * index, vma)
    ctx.buffer[node + 252 - 0xC000_0000] = 2  # the last used slot
    reader = tasks.TaskReader.__new__(tasks.TaskReader)
    reader.ctx, reader.node_index = ctx, {}
    reader.stale_nodes = reader.repaired_nodes = reader.moved_nodes = 0
    found = []
    encoded = node | (tasks.MAPLE_LEAF_64 << 3) | 4
    reader._walk(encoded, (1 << 32) - 1, found, 0, tree | tasks.MAPLE_PARENT_ROOT, tree, set())
    assert found == vmas and reader.stale_nodes == 0
    data = bytes(ctx.buffer[node - 0xC000_0000:node - 0xC000_0000 + 256])
    assert tasks._plausible(data, tasks.MAPLE_LEAF_64, (1 << 32) - 1, 4)
    # with a 2 GiB/2 GiB split read from the configuration the same node still points into kernel space; a kernel
    # starting above its entries would make the node implausible
    assert tasks._plausible(data, tasks.MAPLE_LEAF_64, (1 << 32) - 1, 4, 0x8000_0000)
    assert not tasks._plausible(data, tasks.MAPLE_LEAF_64, (1 << 32) - 1, 4, 0xC100_0000)
    assert tasks._layout(tasks.MAPLE_ARANGE_64, 4) == (20, 84, 252) and tasks._layout(tasks.MAPLE_ARANGE_64) == (9, 80, 240)


def test_page_records_from_a_32_bit_flat_mem_map_with_its_first_physical_frame():
    """A 32-bit ARM kernel with the flat memory model: frame N's struct page is at mem_map + (N - ARCH_PFN_OFFSET)
    (include/asm-generic/memory_model.h at v6.1, lines 14 to 20), here with 32-byte records and RAM from 0x60000000."""
    from unbreakableforensics.kernel import pages

    ctx = types.SimpleNamespace(record_base=0xC100_0000, record_first_pfn=0x60000, page_size=32, vmemmap_base=None)
    assert pages.record_va(ctx, 0x60000) == 0xC100_0000
    assert pages.record_va(ctx, 0x60003) == 0xC100_0060
    assert pages.record_pfn(ctx, 0xC100_0060, exact=True) == 0x60003
    assert pages.record_pfn(ctx, 0xC100_0061, exact=True) is None  # inside a record, not at its start
    assert pages.record_pfn(ctx, 0xC100_0061) == 0x60003  # the record that contains it
    assert pages.record_pfn(ctx, 0xC0FF_FFE0) is None  # below the first record
    sixty_four = types.SimpleNamespace(vmemmap_base=0xFFFF_EA00_0000_0000, page_size=64)
    assert pages.record_va(sixty_four, 5) == 0xFFFF_EA00_0000_0140  # a 64-bit context: as before
