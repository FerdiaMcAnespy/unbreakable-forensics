"""32-bit ARM short-descriptor page-table walks (kernel/arch.py). Synthetic tables only.

Each descriptor is written out by hand from the Arm Architecture Reference Manual for ARMv7-A (VMSAv7,
short-descriptor format): first level indexed by address bits 31:20, kind in bits 1:0 (01 table, 1x section, bit 18
a supersection); second level indexed by bits 19:12 (01 a 64 KiB large page, 1x a 4 KiB small page)."""
import struct
import types

from unbreakableforensics.kernel import arch as arch_mod
from unbreakableforensics.kernel import profile as profile_mod
from unbreakableforensics.kernel.memory import PhysicalMemory
from unbreakableforensics.lime import MemoryImage, write_lime

BASE = 0x6000_0000
FIRST = BASE + 0x4000  # 16 KiB aligned, as TTBR requires
SECOND = BASE + 0x8800  # a hardware second-level table, 2 KiB into its page as Linux places it


def put(image, pa, value):
    struct.pack_into("<I", image, pa - BASE, value)


def tables(tmp_path):
    image = bytearray(0x10000)
    put(image, FIRST + 0x004 * 4, SECOND | 0b01)  # 0x004xxxxx: a second-level table
    put(image, SECOND + 0x01 * 4, 0x6001_0000 | 0b10)  # 0x00401xxx: a 4 KiB small page
    put(image, SECOND + 0x10 * 4, 0x6002_0000 | 0b01)  # 0x00410000 to 0x0041FFFF: a 64 KiB large page,
    put(image, SECOND + 0x17 * 4, 0x6002_0000 | 0b01)  # repeated in each of its 16 entries (two written here)
    put(image, FIRST + 0x005 * 4, 0x6030_0000 | 0b10)  # 0x005xxxxx: a 1 MiB section
    put(image, FIRST + 0x010 * 4, 0x6100_0000 | (1 << 18) | 0b10)  # 0x010xxxxx: a 16 MiB supersection
    put(image, FIRST + 0xC00 * 4, 0x6000_0000 | 0b10)  # 0xC00xxxxx: the kernel's linear map, one section
    path = tmp_path / "arm32.lime"
    write_lime(path, [(BASE, bytes(image))])
    return PhysicalMemory(MemoryImage(path))


def test_each_short_descriptor_kind_translates_as_the_manual_gives_it(tmp_path):
    with tables(tmp_path) as memory:
        walk = arch_mod.ARM32.translate
        assert walk(memory, FIRST, 0x0040_1234) == 0x6001_0234  # small page
        assert walk(memory, FIRST, 0x0041_7ABC) == 0x6002_7ABC  # large page: 16 bits of offset
        assert walk(memory, FIRST, 0x0050_0123) == 0x6030_0123  # section: 20 bits of offset
        assert walk(memory, FIRST, 0x0100_0042) == 0x6100_0042  # supersection: 24 bits of offset
        assert walk(memory, FIRST, 0xC000_1000) == 0x6000_1000  # a kernel address
        assert walk(memory, FIRST, 0x0040_2000) is None  # a fault in the second level
        assert walk(memory, FIRST, 0x0060_0000) is None  # a fault in the first level


def test_user_mappings_stop_below_kernel_space_and_report_each_page_once(tmp_path):
    with tables(tmp_path) as memory:
        found = sorted(arch_mod.ARM32.user_mappings(memory, FIRST))
        located = sorted(arch_mod.ARM32.user_mappings(memory, FIRST, with_entry=True))
    assert found == [(0x0040_1000, 0x6001_0000, 4096), (0x0041_0000, 0x6002_0000, 1 << 16),
                     (0x0050_0000, 0x6030_0000, 1 << 20), (0x0100_0000, 0x6100_0000, 1 << 24)]
    assert [item[:3] for item in located] == found
    assert located[0][3] == SECOND + 0x01 * 4 and located[2][3] == FIRST + 0x005 * 4


LPAE_L1, LPAE_L2, LPAE_L3 = BASE + 0x1000, BASE + 0x2000, BASE + 0x3000


def put64(image, pa, value):
    struct.pack_into("<Q", image, pa - BASE, value)


def lpae_tables(tmp_path):
    """Long-descriptor tables written out by hand: bits 1:0 are 11 for a table (or a page at the third level) and
    01 for a block; output addresses are bits 39:12."""
    image = bytearray(0x4000)
    put64(image, LPAE_L1 + 0 * 8, LPAE_L2 | 0b11)  # 0x00000000 to 0x3FFFFFFF: a second-level table
    put64(image, LPAE_L2 + 2 * 8, LPAE_L3 | 0b11)  # 0x00400000 to 0x005FFFFF: a third-level table
    put64(image, LPAE_L3 + 1 * 8, 0x1_2345_6000 | 0x703)  # 0x00401xxx: a page above 4 GiB physical
    put64(image, LPAE_L3 + 2 * 8, 0x6070_0000 | 0b01)  # a third-level 01 is reserved: not a mapping
    put64(image, LPAE_L2 + 3 * 8, 0x6080_0000 | 0x701)  # 0x006xxxxx: a 2 MiB block
    put64(image, LPAE_L1 + 3 * 8, 0x4000_0000 | 0x701)  # 0xC0000000 on: a 1 GiB block, the kernel's linear map
    path = tmp_path / "lpae.lime"
    write_lime(path, [(BASE, bytes(image))])
    return PhysicalMemory(MemoryImage(path))


def test_lpae_translates_pages_blocks_and_40_bit_addresses(tmp_path):
    with lpae_tables(tmp_path) as memory:
        walk = arch_mod.ARM32_LPAE.translate
        assert walk(memory, LPAE_L1, 0x0040_1234) == 0x1_2345_6234  # a page above 4 GiB
        assert walk(memory, LPAE_L1, 0x0060_0123) == 0x6080_0123  # a 2 MiB block
        assert walk(memory, LPAE_L1, 0xC000_1000) == 0x4000_1000  # a 1 GiB block
        assert walk(memory, LPAE_L1, 0x0040_2000) is None  # the reserved 01 at the third level
        assert walk(memory, LPAE_L1, 0x4000_0000) is None  # an empty first-level entry
        found = sorted(arch_mod.ARM32_LPAE.user_mappings(memory, LPAE_L1))
    assert found == [(0x0040_1000, 0x1_2345_6000, 4096), (0x0060_0000, 0x6080_0000, 1 << 21)]  # no kernel block


def test_the_arm64_linear_map_is_not_used_for_a_32_bit_layout():
    import pytest

    with pytest.raises(arch_mod.ArchitectureError, match="32-bit ARM linear map"):
        arch_mod.ARM32_LPAE.direct_map(None)


def test_the_walk_a_32_bit_configuration_names_ends_user_space_16_mib_below_the_kernel():
    plain = arch_mod.arm32_for({"page_offset": 0xC000_0000, "lpae": False})
    assert plain.user_space_end == 0xBF00_0000 and type(plain) is type(arch_mod.ARM32)
    split = arch_mod.arm32_for({"page_offset": 0x8000_0000, "lpae": True})
    assert split.user_space_end == 0x7F00_0000 and type(split) is type(arch_mod.ARM32_LPAE) and split.va_bits == 32


def test_a_32_bit_walk_is_not_built_without_the_kernel_start():
    try:
        arch_mod.arm32_for({"page_offset": None, "lpae": False})
    except arch_mod.ArchitectureError as error:
        assert "CONFIG_PAGE_OFFSET" in str(error)
    else:
        raise AssertionError("built a walk without the kernel's start")


def test_a_detected_32_bit_kernel_is_not_walked_until_its_configuration_names_a_walk():
    found = arch_mod.detect({"swapper_pg_dir": 0xC000_4000, "idmap_pgd": 0xC100_0000, "init_task": 0xC100_2000})
    check = profile_mod.page_table_check(types.SimpleNamespace(arch=found))
    assert found is arch_mod.ARM32_UNDECIDED and check.passed is False
    assert "no walk was chosen" in check.detail  # the reason since an earlier session: the walk exists, its choice does not


def test_the_32_bit_linear_map_uses_the_physical_start_the_kernel_patched_at_boot():
    record = {"page_offset": 0xC000_0000, "patch_phys_virt": True, "phys_offset": None}
    linear = arch_mod.arm32_direct_map(record, 0x60000)  # __pv_phys_pfn_offset: RAM from 0x60000000
    assert linear.to_phys(0xC010_0000, 0x3000_0000) == 0x6010_0000
    assert linear.pfn_to_virt(0x60001) == 0xC000_1000
    assert linear.to_phys(0xBFFF_F000, 0x3000_0000) is None  # below the kernel's start: user space


def test_the_32_bit_linear_map_uses_the_configured_physical_start_without_boot_patching():
    record = {"page_offset": 0x8000_0000, "patch_phys_virt": False, "phys_offset": 0x1000_0000}
    assert arch_mod.arm32_direct_map(record, None).to_phys(0x8000_2000, 1 << 30) == 0x1000_2000


def test_a_32_bit_linear_map_is_not_built_from_a_missing_start():
    cases = ({"page_offset": None},
             {"page_offset": 0xC000_0000, "patch_phys_virt": True},
             {"page_offset": 0xC000_0000, "patch_phys_virt": False, "phys_offset": None})
    for record in cases:
        try:
            arch_mod.arm32_direct_map(record, None)
        except arch_mod.ArchitectureError:
            continue
        raise AssertionError(f"built a linear map from {record}")


class _Image32:
    """Little-endian 32-bit words at physical addresses, for a stand-in 32-bit kernel's variables; zero elsewhere."""

    def __init__(self, words):
        self.words = words

    def read(self, address, length):
        assert length == 4
        return self.words.get(address, 0).to_bytes(4, "little")


def stand_in_32(config, words, symbols):
    """A stand-in profile of a 32-bit ARM kernel whose image is at its kernel address minus 0x60000000 (RAM from
    0x60000000 under a 3 GiB/1 GiB split)."""
    return types.SimpleNamespace(page_size=config, memory=_Image32(words), symbols=symbols,
                                 symbol=symbols.__getitem__, image_pa=lambda va: va - 0x6000_0000,
                                 size={"mem_section": 8}.__getitem__)


CONFIG_32 = {"page_offset": 0xC000_0000, "lpae": False, "patch_phys_virt": True, "phys_offset": None}
SYMBOLS_32 = {"__pv_phys_pfn_offset": 0xC080_0000, "mem_map": 0xC080_0004, "max_pfn": 0xC080_0008,
              "max_low_pfn": 0xC080_000C, "swapper_pg_dir": 0xC000_4000}
WORDS_32 = {0x6080_0000: 0x60000, 0x6080_0004: 0xEF00_0000, 0x6080_0008: 0xA0000, 0x6080_000C: 0x90000}


def test_a_32_bit_layout_reads_the_flat_page_records_and_the_end_of_low_memory():
    from unbreakableforensics.kernel import pages

    layout = pages.arm32_layout(stand_in_32(CONFIG_32, WORDS_32, SYMBOLS_32))
    assert layout["arch"].user_space_end == 0xBF00_0000 and layout["direct"].phys_offset == 0x6000_0000
    assert layout["record_base"] == 0xEF00_0000 and layout["record_first_pfn"] == 0x60000
    assert layout["max_pfn"] == 0xA0000 and layout["linear_end_pfn"] == 0x90000
    ctx = types.SimpleNamespace(record_base=layout["record_base"], record_first_pfn=layout["record_first_pfn"],
                                page_size=32)
    assert pages.record_va(ctx, 0x60002) == 0xEF00_0040  # mem_map + (pfn - ARCH_PFN_OFFSET) * 32


def test_a_32_bit_kernel_with_static_sections_or_an_unread_start_is_refused_with_the_reason():
    from unbreakableforensics.kernel import pages

    neither = {name: va for name, va in SYMBOLS_32.items() if name != "mem_map"}
    try:
        pages.arm32_layout(stand_in_32(CONFIG_32, WORDS_32, neither))
    except profile_mod.ProfileError as error:
        assert "neither mem_map nor mem_section" in str(error)
    else:
        raise AssertionError("read page records without mem_map or mem_section")
    try:
        pages.arm32_layout(stand_in_32(dict(CONFIG_32, page_offset=None), WORDS_32, SYMBOLS_32))
    except profile_mod.ProfileError as error:
        assert "CONFIG_PAGE_OFFSET" in str(error)
    else:
        raise AssertionError("built a layout without the kernel's start")


def test_page_records_from_32_bit_static_sections_follow_each_sections_encoded_address():
    """Two sections with records (6 and 7: RAM from 0x60000000, 2**16 frames each) and one without; each first word
    is the array's address minus its first frame times 32 bytes, with SECTION_HAS_MEM_MAP and SECTION_MARKED_PRESENT
    set (mm/sparse.c lines 280 to 286 at v6.1)."""
    from unbreakableforensics.kernel import pages

    size, base = 32, 0xC080_1000
    arrays = {6: 0xEE00_0000, 7: 0xEE20_0000}
    symbols = {name: va for name, va in SYMBOLS_32.items() if name != "mem_map"}
    symbols["mem_section"] = base
    words = dict(WORDS_32)
    for number, array in arrays.items():
        coded = (array - (number << 16) * size) & 0xFFFF_FFFF
        words[base - 0x6000_0000 + number * 8] = coded | 0b11
    words[base - 0x6000_0000 + 9 * 8] = 0b01  # present, but without records
    layout = pages.arm32_layout(stand_in_32(CONFIG_32, words, symbols))
    assert sorted(layout["record_sections"]) == [6, 7] and layout["record_base"] is None
    ctx = types.SimpleNamespace(record_sections=layout["record_sections"], page_size=size)
    assert pages.record_va(ctx, 0x60000) == 0xEE00_0000  # the first frame of section 6
    assert pages.record_va(ctx, 0x70003) == 0xEE20_0060  # the fourth frame of section 7
    assert pages.record_va(ctx, 0x90000) is None  # section 9 has no records
    assert pages.record_pfn(ctx, 0xEE20_0060, exact=True) == 0x70003
    assert pages.record_pfn(ctx, 0xEE20_0061, exact=True) is None
    assert pages.record_pfn(ctx, 0xEE20_0061) == 0x70003
    assert pages.record_pfn(ctx, 0xED00_0000) is None  # in no section's records


def test_a_frame_with_no_page_record_has_no_kernel_address_to_read():
    from unbreakableforensics.kernel import pages

    ctx = pages.PageContext.__new__(pages.PageContext)
    assert ctx.kva(None) is None and ctx.read_kva(None, 4) is None
