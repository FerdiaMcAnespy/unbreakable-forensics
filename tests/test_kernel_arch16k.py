"""arm64 page-table walks with the 16 KiB granule (kernel/arch.py). Synthetic tables only.

The descriptor positions are written out from the Arm Architecture Reference Manual's 16 KiB granule: level 0 is
address bit 47, level 1 bits 46:36, level 2 bits 35:25, level 3 bits 24:14; a page offset of 14 bits; a block at
level 2 maps 32 MiB."""
import struct

import pytest

from unbreakableforensics.kernel import arch as arch_mod, pagesize, profile as profile_mod, rammap
from unbreakableforensics.kernel.memory import PhysicalMemory
from unbreakableforensics.lime import MemoryImage, write_lime

BASE = 0x4000_0000
GRANULE = 0x4000


def table(n):
    return BASE + n * GRANULE


def put(image, table_pa, index, value):
    struct.pack_into("<Q", image, table_pa - BASE + index * 8, value)


def memory_of(tmp_path, image, name):
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(image))])
    return PhysicalMemory(MemoryImage(path))


def test_a_47_bit_kernel_address_walks_three_16_kib_levels_and_a_wrong_layout_does_not(tmp_path):
    image = bytearray(8 * GRANULE)
    va = 0xFFFF_8012_3456_7ABC  # kernel half; bits 46:36 = 0x001, 35:25 = 0x11A, 24:14 = 0x159, offset 0x3ABC
    assert (va >> 36) & 0x7FF == 0x001 and (va >> 25) & 0x7FF == 0x11A and (va >> 14) & 0x7FF == 0x159
    put(image, table(1), 0x001, table(2) | 3)
    put(image, table(2), 0x11A, table(3) | 3)
    put(image, table(3), 0x159, table(6) | 0x703)
    with memory_of(tmp_path, image, "k47.lime") as memory:
        assert arch_mod.ARM64_16K_47.translate(memory, table(1), va) == table(6) + 0x3ABC
        tagged = (va & ~(0xFF << 56)) | (0xF2 << 56)
        assert arch_mod.ARM64_16K_47.translate(memory, table(1), tagged) == table(6) + 0x3ABC
        assert arch_mod.ARM64_16K_47.translate(memory, table(1), va + GRANULE) is None  # next page not mapped
        assert arch_mod.ARM64_39.translate(memory, table(1), va) is None  # the 4 KiB reading does not agree
    assert arch_mod.ARM64_16K_47.page_size == 16384 and arch_mod.ARM64_16K_47.levels == 3


def test_a_48_bit_layout_uses_one_address_bit_at_level_0_and_a_level_2_block_is_32_mib(tmp_path):
    image = bytearray(8 * GRANULE)
    va = 0xFFFF_8000_0300_1234  # bit 47 = 1; bits 46:36 = 0; 35:25 = 0x001 (block); offset in block 0x100_1234
    put(image, table(0), 1, table(1) | 3)
    put(image, table(1), 0, table(2) | 3)
    put(image, table(2), 0x001, 0x8200_0000 | 0x701)  # block: valid, bit 1 clear
    with memory_of(tmp_path, image, "k48.lime") as memory:
        assert arch_mod.ARM64_16K_48.translate(memory, table(0), va) == 0x8200_0000 + 0x100_1234
        assert arch_mod.ARM64_16K_47.translate(memory, table(0), va) is None
    assert arch_mod.ARM64_16K_48.levels == 4


def test_a_block_at_level_1_is_not_a_16_kib_mapping(tmp_path):
    image = bytearray(4 * GRANULE)
    put(image, table(1), 0x001, 0x10_0000_0000 | 0x701)  # level 1 block: allowed with 4 KiB, not with 16 KiB
    with memory_of(tmp_path, image, "l1.lime") as memory:
        assert arch_mod.ARM64_16K_47.translate(memory, table(1), 0xFFFF_8010_0000_0000) is None
        assert list(arch_mod.ARM64_16K_47.user_mappings(memory, table(1))) == []


def test_user_mappings_report_16_kib_pages_and_32_mib_blocks_with_their_descriptors(tmp_path):
    image = bytearray(8 * GRANULE)
    page_va = 0x0000_7FF0_0000_C000  # bits 46:36 = 0x7FF, 35:25 = 0x000, 24:14 = 0x003
    put(image, table(1), 0x7FF, table(2) | 3)
    put(image, table(2), 0x000, table(3) | 3)
    put(image, table(3), 0x003, table(7) | 0x703)
    put(image, table(1), 0x001, table(4) | 3)  # a 32 MiB block at 0x10_0400_0000
    put(image, table(4), 0x002, 0x9000_0000 | 0x701)
    with memory_of(tmp_path, image, "u.lime") as memory:
        found = sorted(arch_mod.ARM64_16K_47.user_mappings(memory, table(1)))
        located = sorted(arch_mod.ARM64_16K_47.user_mappings(memory, table(1), with_entry=True))
        back = [memory.u64(entry) & 0x0000_FFFF_FFFF_C000 for _va, _pa, _size, entry in located]
    assert found == [(0x10_0400_0000, 0x9000_0000, 1 << 25), (page_va, table(7), 16384)]
    assert back == [0x9000_0000, table(7)]


def test_the_16_kib_direct_map_uses_page_shift_14():
    class Profile:
        def u64_symbol(self, name):
            assert name == "memstart_addr"
            return 0x8000_0000

    direct = arch_mod.ARM64_16K_47.direct_map(Profile())
    assert direct.page_offset == 0xFFFF_8000_0000_0000  # -(1 << 47)
    assert direct.pfn_to_virt(0x20001) == 0xFFFF_8000_0000_4000  # pfn 0x20000 is 0x8000_0000 in 16 KiB frames
    # VMEMMAP_START = -(1 << (47 - (14 - 6))), less memstart_addr >> 14 struct pages of 64 bytes
    assert direct.vmemmap_base == ((-(1 << 39)) - 0x20000 * 64) & ((1 << 64) - 1)


def test_a_16_kib_walk_passes_the_gate_with_the_experimental_label_even_without_a_configuration(monkeypatch, capsys):
    """Until 11 December 2026 the gate refused this kernel; it is now read and labelled."""
    class Memory:
        def read(self, address, length):
            raise ValueError("nothing")

    profile = type("P", (), {})()
    profile.memory, profile.symbols, profile.checks = Memory(), {}, []
    profile.arch, profile.banner = arch_mod.ARM64_16K_47, b"Linux version 6.6.50-android15 x"
    monkeypatch.setattr(profile_mod, "layout_shape", lambda p: {"regions": "maple"})
    rammap.supported(profile)
    assert ("this kernel's results are tested on a real Linux kernel under QEMU (Debian 6.12.117, arm64 with 16 KiB "
            "pages), not on an Android phone") in capsys.readouterr().err
    assert pagesize.read(profile)["page_size"] is None


def test_the_page_map_counts_16_kib_frames_from_their_struct_pages(tmp_path, monkeypatch):
    """Four 16 KiB frames at 0x8000_0000 (pfn 0x20000 to 0x20003 with page shift 14): a free order-1 buddy block,
    an anonymous page and a reserved page. The struct pages sit in the last frame; the stand-in kva maps the
    vmemmap there."""
    from unbreakableforensics.kernel import pages

    start, frames, first = 0x8000_0000, 4, 0x20000
    image = bytearray(frames * GRANULE)
    array = 3 * GRANULE  # struct page array, 64 bytes per frame

    def page(index, flags=0, mapping=0, private=0, page_type=0xFFFF_FFFF):
        at = array + index * 64
        struct.pack_into("<Q", image, at, flags)
        struct.pack_into("<Q", image, at + 24, mapping)
        struct.pack_into("<Q", image, at + 40, private)
        struct.pack_into("<I", image, at + 48, page_type)
        struct.pack_into("<i", image, at + 52, 1)

    page(0, private=1, page_type=0xFFFF_FF7F)  # buddy, order 1: frames 0 and 1
    page(1)
    page(2, mapping=0xFFFF_8000_0123_4001)  # anonymous: mapping & 3 == 1
    page(3, flags=1 << 10)  # PG_reserved
    path = tmp_path / "frames16k.lime"
    write_lime(path, [(start, bytes(image))])

    class Profile:
        arch, banner = arch_mod.ARM64_16K_47, b"Linux version 6.6.50-android15 x"
        symbols = {"swapper_pg_dir": 0xFFFF_8000_1000_0000, "_text": 0xFFFF_8000_2000_0000,
                   "_end": 0xFFFF_8000_2010_0000}
        offsets = {"flags": 0, "compound_head": 8, "mapping": 24, "private": 40, "page_type": 48, "_refcount": 52,
                   "slab_cache": 16, "name": 96}

        def __init__(self, memory):
            self.memory = memory

        def symbol(self, name):
            return self.symbols[name]

        def image_pa(self, va):
            return va - 0xFFFF_7FFF_8000_0000

        def u64_symbol(self, name):
            return {"max_pfn": first + frames, "memstart_addr": start}[name]

        def size(self, name):
            return 64

        def enum(self, name):
            if name == "pageflags":
                return {"PG_slab": 7, "PG_reserved": 10, "PG_head": 6}
            raise profile_mod.ProfileError("no enum pagetype")

        def has_type(self, name):
            return False

        def offset(self, struct_name, field):
            return self.offsets[field]

    vmemmap = arch_mod.ARM64_16K_47.direct_map(Profile(None)).vmemmap_base
    real_kva = pages.PageContext.kva

    def kva(self, va):
        if vmemmap <= va < vmemmap + (first + frames) * 64:
            return start + array + (va - vmemmap - first * 64)
        return real_kva(self, va)

    monkeypatch.setattr(pages.PageContext, "kva", kva)
    with PhysicalMemory(MemoryImage(path)) as memory:
        pm, ctx = pages.classify(Profile(memory))
    assert (pm.shift, ctx.frame, pm.first_pfn, pm.ram_pages) == (14, 16384, first, 4)
    assert pm.counts == {"free_buddy": 2, "anon": 1, "reserved": 1}
    assert ctx.pfn_kva(first + 1) == 0xFFFF_8000_0000_4000


def test_a_process_mapping_counts_one_page_per_16_kib_frame():
    """A 16 KiB page and a 32 MiB block mapped by one process: 1 + 2048 frames, each owned once."""
    import types

    from unbreakableforensics.kernel import tasks

    mappings = [(0x0000_7000_0000_4000, 0x8000_4000, 16384), (0x0000_7000_0200_0000, 0x8200_0000, 1 << 25)]
    ctx = types.SimpleNamespace(memory=None, arch=types.SimpleNamespace(user_mappings=lambda memory, root: mappings))
    reader = types.SimpleNamespace(exe_path=lambda process, paths: "", arguments=lambda process: [],
                                   pgd_pa=lambda process: 0x1000)
    pm = types.SimpleNamespace(shift=14, name=lambda pfn: "anon")
    process = tasks.Process(pid=7, ppid=1, comm="app", uid=10000, task=0x100, mm=0x200)
    owners = tasks.attribute(ctx, [process], pm, None, reader, with_regions=False, with_files=False)
    assert process.mapped_pages == 1 + 2048 and len(owners) == 1 + 2048
    assert 0x8000_4000 >> 14 in owners and 0x8200_0000 >> 14 in owners and (0x8400_0000 >> 14) - 1 in owners
    assert process.page_classes == {"anon": 2049} and process.unique_pages == 2049


def test_a_module_page_array_is_read_as_whole_16_kib_frames():
    """A one-frame vmalloc area holding the page pointers of a three-frame module area: 16,384 bytes are read and
    the three slots match, the rest being zero."""
    import types

    from unbreakableforensics.kernel import modcheck

    vmemmap = 0xFFFF_FFFE_0000_0000
    owner = types.SimpleNamespace(start=0xFFFF_8000_8000_0000, end=0, caller="load_module", caller_address=1,
                                  pages=[0x20010, 0x20011, 0x20012])
    array = types.SimpleNamespace(start=0xFFFF_8000_9000_0000, end=0, caller="load_module", caller_address=1,
                                  pages=[0x20020])
    asked = []

    def reader(address, length):
        asked.append(length)
        return struct.pack("<3Q", *(vmemmap + frame * 64 for frame in owner.pages)) + bytes(length - 24)

    assert modcheck._page_array_owner(array, [owner, array], reader, vmemmap, 16384) == (owner, 3)
    assert asked == [16384]


def test_a_copied_16_kib_code_page_is_compared_with_its_file_across_the_whole_frame(tmp_path):
    """The pulled file and the copy differ only at byte 0x2710 of the frame, past the first 4 KiB: it is found."""
    import types

    from unbreakableforensics.kernel import codepages

    stored = bytes(range(256)) * 64  # 16,384 bytes
    copied = bytearray(stored)
    copied[0x2710] ^= 0xFF
    pulled = tmp_path / "libapp.so"
    pulled.write_bytes(b"\0" * 16384 + stored)  # the copied page is the file's second 16 KiB page
    frame_pa = 0x8000_4000

    class Memory:
        def read(self, address, length):
            assert address == frame_pa
            return bytes(copied[:length])

    ctx = types.SimpleNamespace(memory=Memory(), shift=14, frame=16384)
    row = {"state": codepages.COPY, "file": "/data/app/x/lib/arm64/libapp.so", "file_offset": 16384,
           "pfn": frame_pa >> 14}
    assert codepages.diff_rows(ctx, [row], {row["file"]: {"local": str(pulled)}}) == 1
    assert row["bytes_differing"] == 1 and row["first_difference"] == "0x2710"


def test_a_52_bit_configuration_on_47_bit_hardware_and_the_6_9_vmemmap_are_followed():
    # Debian's arm64-16k kernel (CONFIG_ARM64_VA_BITS=52) under QEMU on a CPU without 52-bit support
    memstart = 0x4000_0000 - ((1 << 52) - (1 << 47))  # arm64_memblock_init moves it down; negative as an s64

    class Profile:
        banner = b"Linux version 6.12.117+deb13-arm64-16k (debian-kernel) #1 SMP"

        def u64_symbol(self, name):
            assert name == "memstart_addr"
            return memstart & ((1 << 64) - 1)

    direct = arch_mod.ARM64_16K_47.direct_map(Profile())
    assert direct.page_offset == (-(1 << 52)) & ((1 << 64) - 1)  # PAGE_OFFSET from the configured 52 bits
    assert direct.pfn_to_virt(0x4000_0000 >> 14) == 0xFFFF_8000_0000_0000  # RAM lands in the 47-bit linear map
    assert direct.to_phys(0xFFFF_8000_0000_4321, 1 << 53) == 0x4000_4321
    # 6.9 and later: VMEMMAP_START = -1 GiB - struct pages for _PAGE_END(47) - PAGE_OFFSET
    start = -(1 << 30) - (((1 << 52) - (1 << 46)) >> 14) * 64
    assert direct.vmemmap_base == (start - (memstart >> 14) * 64) & ((1 << 64) - 1)
    Profile.banner = b"Linux version 6.8.0 x"  # before 6.9: VMEMMAP_START = -(1 << (52 - 8))
    assert arch_mod.ARM64_16K_47.direct_map(Profile()).vmemmap_base == (
        (-(1 << 44)) - (memstart >> 14) * 64) & ((1 << 64) - 1)


def test_the_6_9_vmemmap_applies_to_4_kib_kernels_too():
    class Profile:
        banner = b"Linux version 6.12.23-android16-5 x"

        def u64_symbol(self, name):
            return 0x8000_0000

    direct = arch_mod.ARM64_48.direct_map(Profile())
    assert direct.page_offset == 0xFFFF_0000_0000_0000
    start = -(1 << 30) - (((1 << 48) - (1 << 47)) >> 12) * 64
    assert direct.vmemmap_base == (start - (0x8000_0000 >> 12) * 64) & ((1 << 64) - 1)
