"""32-bit x86 page-table walks, with and without PAE (kernel/arch.py). Synthetic tables
only: no 32-bit x86 capture has been read.

Each entry is written out by hand from the Intel Software Developer's Manual, volume 3A, sections 4.3 (32-bit
paging: 1024 four-byte entries a table, a 4 MiB page where bit 7 is set in the directory) and 4.4 (PAE paging: a
directory pointer table of 4 eight-byte entries, 512 entries a table below it, a 2 MiB page where bit 7 is set in
the directory, bit 63 forbidding execution). Bit 0 is Present, bit 1 allows writing and bit 2 allows user access."""
import gzip
import struct
import types
from dataclasses import replace

import pytest

from unbreakableforensics import run_status
from unbreakableforensics.kernel import arch as arch_mod
from unbreakableforensics.kernel import memory as memory_mod
from unbreakableforensics.kernel import pages, pagesize, profile as profile_mod, rammap, readiness
from unbreakableforensics.kernel.memory import PhysicalMemory
from unbreakableforensics.lime import MemoryImage, write_lime

BASE = 0x0010_0000
SIZE = 0x20000
P, RW, USER, LARGE, NX = 1, 2, 4, 0x80, 1 << 63
KERNEL = 0xC000_0000
PGD, PT_USER, PT_KERNEL = BASE + 0x1000, BASE + 0x2000, BASE + 0x3000  # without PAE
PDPT, PD_USER, PT_PAE, PD_KERNEL = BASE + 0x4000, BASE + 0x5000, BASE + 0x6000, BASE + 0x7000  # with PAE
CONFIG_AT, INIT_TASK = BASE + 0x8000, BASE + 0x9000
PAE_CONFIG = b"CONFIG_X86_32=y\nCONFIG_X86_PAE=y\nCONFIG_PAGE_OFFSET=0xC0000000\n"


def put32(image, pa, value):
    struct.pack_into("<I", image, pa - BASE, value)


def put64(image, pa, value):
    struct.pack_into("<Q", image, pa - BASE, value)


def planted():
    """One image holding a clean table of each kind."""
    image = bytearray(SIZE)
    put32(image, PGD + 0x001 * 4, PT_USER | P | RW | USER)  # 0x004xxxxx: a page table
    put32(image, PT_USER + 0x005 * 4, 0x0012_3000 | P | RW | USER)  # 0x00405xxx: a 4 KiB page
    put32(image, PGD + 0x002 * 4, 0x0400_0000 | LARGE | P | RW | USER)  # 0x008xxxxx: a 4 MiB page
    put32(image, PGD + 0x300 * 4, 0x0000_0000 | LARGE | P | RW)  # 0xC00xxxxx: the kernel's linear map
    put32(image, PGD + 0x301 * 4, PT_KERNEL | P)  # 0xC04xxxxx: a table that forbids writing below it
    put32(image, PT_KERNEL + 0x001 * 4, 0x0010_5000 | P | RW)
    put64(image, PDPT + 0 * 8, PD_USER | P)  # the first GiB
    put64(image, PDPT + 3 * 8, PD_KERNEL | P)  # the last GiB: the kernel
    put64(image, PD_USER + 2 * 8, PT_PAE | P | RW | USER)  # 0x004xxxxx: a page table
    put64(image, PT_PAE + 5 * 8, 0x1_2345_6000 | P | RW | USER | NX)  # 0x00405xxx: a page above 4 GiB
    put64(image, PD_USER + 4 * 8, 0x0420_0000 | LARGE | P | RW | USER)  # 0x008xxxxx: a 2 MiB page
    put64(image, PD_KERNEL + 0 * 8, 0x0000_0000 | LARGE | P | RW)  # 0xC00xxxxx: kernel, writable and executable
    put64(image, PD_KERNEL + 1 * 8, 0x0020_0000 | LARGE | P | NX)  # 0xC02xxxxx: read-only, not executable
    return image


def memory_of(tmp_path, image, name="x86_32.lime"):
    path = tmp_path / name
    write_lime(path, [(BASE, bytes(image))])
    return PhysicalMemory(MemoryImage(path))


def test_paging_without_pae_translates_pages_and_4_mib_pages_as_the_manual_gives_them(tmp_path):
    with memory_of(tmp_path, planted()) as memory:
        walk = arch_mod.X86_32.translate
        assert walk(memory, PGD, 0x0040_5ABC) == 0x0012_3ABC  # a 4 KiB page: 12 bits of offset
        assert walk(memory, PGD, 0x0092_3456) == 0x0412_3456  # a 4 MiB page: 22 bits of offset
        assert walk(memory, PGD, 0xC000_1234) == 0x0000_1234  # a kernel address
        assert walk(memory, PGD, 0x0040_6000) is None  # not present in the page table
        assert walk(memory, PGD, 0x0100_0000) is None  # not present in the directory
        assert walk(memory, 0x7000_0000, 0x0040_5000) is None  # a directory outside the image


def test_pae_paging_translates_three_levels_2_mib_pages_and_addresses_above_4_gib(tmp_path):
    with memory_of(tmp_path, planted()) as memory:
        walk = arch_mod.X86_32_PAE.translate
        assert walk(memory, PDPT, 0x0040_5ABC) == 0x1_2345_6ABC  # the XD bit is not part of the address
        assert walk(memory, PDPT, 0x0092_3456) == 0x0432_3456  # a 2 MiB page: 21 bits of offset
        assert walk(memory, PDPT, 0xC000_1234) == 0x0000_1234
        assert walk(memory, PDPT, 0x4000_0000) is None  # the second GiB has no directory
        assert walk(memory, PDPT, 0x0040_6000) is None


def test_user_mappings_stop_at_the_kernels_start_and_name_the_entry_that_maps_each(tmp_path):
    with memory_of(tmp_path, planted()) as memory:
        plain = sorted(arch_mod.X86_32.user_mappings(memory, PGD, with_entry=True))
        pae = sorted(arch_mod.X86_32_PAE.user_mappings(memory, PDPT, with_entry=True))
        assert memory.repeated_tables == 0  # a clean table: nothing reached twice
    assert plain == [(0x0040_5000, 0x0012_3000, 4096, PT_USER + 5 * 4), (0x0080_0000, 0x0400_0000, 1 << 22, PGD + 2 * 4)]
    assert pae == [(0x0040_5000, 0x1_2345_6000, 4096, PT_PAE + 5 * 8), (0x0080_0000, 0x0420_0000, 1 << 21, PD_USER + 4 * 8)]


def test_kernel_mappings_combine_the_write_and_execute_bits_across_the_levels(tmp_path):
    with memory_of(tmp_path, planted()) as memory:
        plain = list(arch_mod.X86_32.kernel_mappings(memory, PGD))
        pae = list(arch_mod.X86_32_PAE.kernel_mappings(memory, PDPT))
    # without PAE there is no XD bit, so both read as executable; the page under the read-only table is not writable
    assert plain == [(0xC000_0000, 0, 1 << 22, 2, True, True, ""), (0xC040_1000, 0x0010_5000, 4096, 3, False, True, "")]
    assert pae == [(0xC000_0000, 0, 1 << 21, 2, True, True, ""), (0xC020_0000, 0x0020_0000, 1 << 21, 2, False, False, "")]


def test_a_crafted_table_that_repeats_one_table_everywhere_is_walked_once(tmp_path):
    """Every directory pointer names one directory, and each of its 512 entries names one page table of 512 pages.
    Walked blindly that is 4 x 512 x 512 pages; first_visit walks each table once, so 512 pages are listed and the
    514 repeats (3 directory pointers and 511 directory entries) are counted, not followed."""
    image = bytearray(SIZE)
    for index in range(4):
        put64(image, PDPT + index * 8, PD_USER | P)
    for index in range(512):
        put64(image, PD_USER + index * 8, PT_PAE | P | RW | USER)
        put64(image, PT_PAE + index * 8, (0x0100_0000 + index * 4096) | P | RW | USER)
    with memory_of(tmp_path, image, "crafted.lime") as memory:
        reads = []
        read = memory.read
        memory.read = lambda address, length: reads.append(address) or read(address, length)
        found = list(arch_mod.X86_32_PAE.user_mappings(memory, PDPT))
        assert len(found) == 512 and found[0] == (0, 0x0100_0000, 4096)
        assert memory.repeated_tables == 514
        assert len(reads) <= 8  # each of the three tables is read a fixed number of times, whatever points at it
        memory.repeated_tables = 0
        kernel = list(arch_mod.X86_32_PAE.kernel_mappings(memory, PDPT))
    assert kernel == [(0xC000_0000, None, 1 << 30, 1, None, None, memory_mod.TABLE_REPEATED)]


def test_a_table_outside_the_image_is_reported_with_the_reason_and_not_walked(tmp_path):
    image = planted()
    put32(image, PGD + 0x302 * 4, 0x7000_0000 | P | RW)
    with memory_of(tmp_path, image, "missing.lime") as memory:
        rows = list(arch_mod.X86_32.kernel_mappings(memory, PGD))
        whole = list(arch_mod.X86_32.kernel_mappings(memory, 0x7000_0000))
    assert rows[-1] == (0xC080_0000, None, 1 << 22, 2, None, None, memory_mod.TABLE_NOT_READ)
    assert whole == [(0, None, 1 << 32, 2, None, None, memory_mod.TABLE_NOT_READ)]


def test_a_32_bit_x86_configuration_gives_its_paging_mode_and_the_kernels_start():
    pae = pagesize.from_config(PAE_CONFIG)
    assert pae["page_size"] == 4096 and pae["pae"] is True and pae["page_offset"] == KERNEL
    assert "32-bit x86 hardware" in pae["detail"] and pagesize.refusal(pae) is None
    plain = pagesize.from_config(b"CONFIG_X86_32=y\nCONFIG_HIGHMEM4G=y\nCONFIG_PAGE_OFFSET=0x80000000\n")
    assert plain["pae"] is False and plain["page_offset"] == 0x8000_0000
    assert pagesize.from_config(b"CONFIG_X86_32=y\nCONFIG_PAGE_OFFSET=0x1000\n")["page_offset"] is None
    assert "pae" not in pagesize.from_config(b"CONFIG_X86_64=y\n")


def test_the_walk_a_configuration_names_ends_user_space_at_the_kernels_start():
    walk = arch_mod.x86_32_for({"pae": True, "page_offset": 0x8000_0000})
    assert walk.pae and walk.walker and walk.user_space_end == 0x8000_0000
    assert not arch_mod.x86_32_for({"pae": False, "page_offset": KERNEL}).pae
    direct = arch_mod.x86_32_direct_map({"pae": False, "page_offset": KERNEL})
    assert direct.to_phys(0xC012_3456, 1 << 29) == 0x0012_3456 and direct.pfn_to_virt(0x123) == 0xC012_3000
    with pytest.raises(arch_mod.ArchitectureError, match="CONFIG_X86_PAE"):
        arch_mod.x86_32_for({"page_offset": KERNEL})  # a configuration of another architecture
    with pytest.raises(arch_mod.ArchitectureError, match="CONFIG_PAGE_OFFSET"):
        arch_mod.x86_32_for({"pae": True, "page_offset": None})


def test_a_32_bit_x86_kernel_is_told_from_its_symbols_and_not_walked_until_its_configuration_is_read():
    found = arch_mod.detect({"swapper_pg_dir": 0xC1A0_0000, "initial_page_table": 0xC1A0_1000})
    assert found is arch_mod.X86_32_UNDECIDED and not found.walker and found.name == "x86_32"
    assert arch_mod.detect({"swapper_pg_dir": 1, "idmap_pgd": 2}) is arch_mod.ARM32_UNDECIDED
    assert arch_mod.detect({"init_top_pgt": 1, "swapper_pg_dir": 2, "initial_page_table": 3}) is arch_mod.X86_64


class StandIn:
    """A profile's addresses and symbols, without the types."""

    page_size = None

    def __init__(self, memory, symbols, arch):
        self.memory, self.symbols, self.arch = memory, symbols, arch

    def image_pa(self, va):
        return va - KERNEL

    def symbol(self, name):
        return self.symbols[name]


def kernel_with(tmp_path, config, name):
    image = planted()
    blob = pagesize.START + gzip.compress(config) + pagesize.END
    image[CONFIG_AT - BASE:CONFIG_AT - BASE + len(blob)] = blob
    start = KERNEL + CONFIG_AT + len(pagesize.START)
    symbols = {"swapper_pg_dir": KERNEL + PDPT, "initial_page_table": KERNEL + PGD, "init_task": KERNEL + INIT_TASK,
               "kernel_config_data": start, "kernel_config_data_end": start + len(blob) - 16}
    return StandIn(memory_of(tmp_path, image, name), symbols, arch_mod.detect(symbols))


def test_the_profile_takes_the_walk_from_the_kernels_own_configuration_and_checks_init_task_with_it(tmp_path):
    profile = kernel_with(tmp_path, PAE_CONFIG, "pae.lime")
    with profile.memory:
        assert not profile_mod.page_table_check(profile).passed  # no walk before the configuration is read
        profile_mod.decide_32_bit_walk(profile)
        assert profile.arch.pae and profile.arch.user_space_end == KERNEL and profile.page_size["pae"] is True
        check = profile_mod.page_table_check(profile)
    assert check.passed and "swapper_pg_dir translates init_task" in check.detail
    assert arch_mod.experimental(profile.arch) == arch_mod.EXPERIMENTAL_X86_32


def test_a_configuration_of_another_architecture_or_none_leaves_the_walk_undecided_with_the_reason(tmp_path):
    for config, name in ((b"CONFIG_ARM=y\nCONFIG_PAGE_OFFSET=0xC0000000\n", "arm.lime"), (b"", "none.lime")):
        profile = kernel_with(tmp_path, config, name)
        with profile.memory:
            profile_mod.decide_32_bit_walk(profile)
            check = profile_mod.page_table_check(profile)
        assert profile.arch is arch_mod.X86_32_UNDECIDED and profile.page_size is None
        assert not check.passed and "no walk was chosen" in check.detail


def test_the_page_records_of_a_32_bit_x86_kernel_are_the_flat_mem_map_from_frame_0(tmp_path):
    image = planted()
    values = {"mem_map": 0xF700_0000, "max_pfn": 0x8_0000, "max_low_pfn": 0x3_7BFE}
    symbols = {}
    for slot, (name, value) in enumerate(values.items()):
        put32(image, INIT_TASK + slot * 4, value)
        symbols[name] = KERNEL + INIT_TASK + slot * 4
    with memory_of(tmp_path, image, "records.lime") as memory:
        profile = StandIn(memory, symbols, arch_mod.X86_32_PAE)
        profile.page_size = pagesize.from_config(PAE_CONFIG)
        layout = pages.x86_32_layout(profile)
        assert layout["record_base"] == 0xF700_0000 and layout["record_first_pfn"] == 0
        assert layout["max_pfn"] == 0x8_0000 and layout["linear_end_pfn"] == 0x3_7BFE  # high memory above it
        assert layout["arch"].pae and layout["direct"].page_offset == KERNEL
        del symbols["mem_map"]
        with pytest.raises(profile_mod.ProfileError, match="no mem_map"):
            pages.x86_32_layout(profile)
        profile.page_size = None
        with pytest.raises(profile_mod.ProfileError, match="32-bit x86"):
            pages.x86_32_layout(profile)


def test_the_gate_accepts_a_32_bit_x86_kernel_and_says_its_label(capsys):
    profile = types.SimpleNamespace(pointer_size=4, banner=b"Linux version 6.1.99 x", symbols={}, checks=[],
                                    arch=replace(arch_mod.X86_32_PAE, user_space_end=KERNEL))
    rammap.supported(profile)
    assert ("experimental: 32-bit x86 is tested on synthetic data only; no supported 32-bit x86 kernel exists among "
            "Google's emulator images") in capsys.readouterr().err
    profile.arch = arch_mod.X86_32_UNDECIDED
    with pytest.raises(profile_mod.ProfileError, match="page-table layout was not decided"):
        rammap.supported(profile)
    profile.arch, profile.banner = arch_mod.X86_32_PAE, b"Linux version 5.4.249 x"
    with pytest.raises(profile_mod.ProfileError, match="5.4.249"):  # Linux 5.4 stays refused
        rammap.supported(profile)


def test_each_label_reaches_read_this_first_the_report_and_the_readiness_notes():
    assert arch_mod.experimental(arch_mod.X86_64) is None and arch_mod.experimental(arch_mod.ARM64_48) is None
    assert arch_mod.experimental(arch_mod.ARM64_16K_47) == (  # read on a real kernel under QEMU
        "tested on a real Linux kernel under QEMU (Debian 6.12.117, arm64 with 16 KiB pages), not on an Android phone")
    assert arch_mod.experimental(arch_mod.ARM32_LPAE) == arch_mod.experimental(arch_mod.ARM32) == (
        "experimental: 32-bit ARM is tested on synthetic data only, not on a real capture")
    for label in (arch_mod.EXPERIMENTAL_16K, arch_mod.EXPERIMENTAL_ARM32, arch_mod.EXPERIMENTAL_X86_32):
        result = {"kernel": {"experimental": label}}
        status = run_status.build(None, result)
        assert f"This kernel's results are {label}." in status["warnings"] and not status["clear"]
        assert label in rammap.experimental_warning(result)
    assert rammap.experimental_warning({"kernel": {}}) == ""
    assert not any("experimental" in w or "32-bit" in w for w in run_status.build(None, {"kernel": {}})["warnings"])
    assert arch_mod.EXPERIMENTAL_X86_32 in readiness.experimental_notes({"swapper_pg_dir": 1, "initial_page_table": 2})[0]
    assert arch_mod.EXPERIMENTAL_ARM32 in readiness.experimental_notes({"swapper_pg_dir": 1, "idmap_pgd": 2})[0]
    assert "if this arm64 kernel uses 16 KiB pages" in readiness.experimental_notes(
        {"swapper_pg_dir": 1, "idmap_pg_dir": 2})[0]
    assert readiness.experimental_notes({"init_top_pgt": 1}) == []
