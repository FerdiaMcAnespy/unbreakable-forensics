"""The kernel's page size from its own configuration (unbreakableforensics/kernel/pagesize.py).
Synthetic configurations only."""
import gzip
import types

import pytest

from unbreakableforensics.kernel import pagesize, profile as profile_mod, rammap

TEXT_VA = 0xFFFFFFC008000000
CONFIG_VA = TEXT_VA + 0x1000


class Memory:
    """Physical memory holding the bytes at 0x1000 on, as the kernel image's read-only data."""

    def __init__(self, data):
        self.data = data

    def read(self, address, length):
        if address < 0x1000 or address - 0x1000 + length > len(self.data):
            raise ValueError("not in the image")
        return self.data[address - 0x1000:address - 0x1000 + length]


def kernel(config_text, start=pagesize.START, end=pagesize.END):
    """A stand-in profile whose kernel keeps config_text as configs.c lays it out."""
    blob = gzip.compress(config_text)
    data = b"\0" * 8 + start + blob + end
    first = CONFIG_VA + 16
    return types.SimpleNamespace(
        memory=Memory(data), image_pa=lambda va: va - TEXT_VA,
        symbols={"kernel_config_data": first, "kernel_config_data_end": first + len(blob)})


ARM64_16K = b"# comment\nCONFIG_ARM64=y\nCONFIG_ARM64_16K_PAGES=y\n# CONFIG_ARM64_4K_PAGES is not set\n"


def test_each_arm64_page_size_is_read_from_the_configuration():
    for name, size in pagesize.ARM64_PAGES.items():
        record = pagesize.read(kernel(b"CONFIG_ARM64=y\n" + name.encode() + b"=y\n"))
        assert record["page_size"] == size and record["source"] == pagesize.FROM_CONFIG and name in record["detail"]
    x86 = pagesize.read(kernel(b"CONFIG_X86_64=y\n"))
    assert x86["page_size"] == 4096 and "x86_64 hardware" in x86["detail"]
    assert x86["emulated_page_size"] is None and "saved_command_line is not in the symbols" in x86["emulated_detail"]


def test_a_kernel_with_64_kib_pages_is_refused_and_16_kib_and_4_kib_are_not():
    """16 KiB was refused until 11 December 2026; it is now read as experimental. 64 KiB has no
    walk and stays refused."""
    record = pagesize.read(kernel(b"CONFIG_ARM64=y\nCONFIG_ARM64_64K_PAGES=y\n"))
    assert "64 KiB pages" in pagesize.refusal(record) and "CONFIG_ARM64_64K_PAGES=y" in pagesize.refusal(record)
    assert pagesize.refusal(pagesize.read(kernel(ARM64_16K))) is None
    assert pagesize.refusal(pagesize.read(kernel(b"CONFIG_ARM64=y\nCONFIG_ARM64_4K_PAGES=y\n"))) is None


def test_what_cannot_be_read_is_unknown_with_the_reason_and_not_refused():
    cases = [
        (types.SimpleNamespace(symbols={}), "CONFIG_IKCONFIG"),
        (kernel(ARM64_16K, start=b"XXXXXXXX"), "markers"),
        (kernel(b"CONFIG_ARM64=y\nCONFIG_ARM64_4K_PAGES=y\nCONFIG_ARM64_16K_PAGES=y\n"), "2 page sizes"),
        (kernel(b"CONFIG_RISCV=y\n"), "neither"),
    ]
    for profile, reason in cases:
        record = pagesize.read(profile)
        assert record["page_size"] is None and reason in record["detail"], reason
        assert pagesize.refusal(record) is None
    broken = kernel(ARM64_16K)
    broken.memory.data = broken.memory.data[:20] + b"\xff" * 8 + broken.memory.data[28:]
    assert "does not decompress" in pagesize.read(broken)["detail"]


def test_the_gate_every_command_uses_reads_a_16_kib_kernel_with_its_label_and_refuses_a_walk_that_disagrees(
        monkeypatch, capsys):
    """The gate refused every 16 KiB kernel until 11 December 2026. It now accepts one whose walk
    and configuration agree, with the label, and still refuses one whose walk used another page size."""
    profile = kernel(ARM64_16K)
    monkeypatch.setattr(rammap, "kernel_release", lambda p: "6.1.99-android14")
    monkeypatch.setattr(profile_mod, "layout_shape", lambda p: {"regions": "maple"})
    from unbreakableforensics.kernel import arch as arch_mod
    profile.arch, profile.checks = arch_mod.ARM64_16K_47, []
    rammap.supported(profile)
    assert profile.page_size["page_size"] == 16384
    assert f"this kernel's results are {arch_mod.EXPERIMENTAL_16K}" in capsys.readouterr().err
    profile.arch = arch_mod.ARM64_39
    with pytest.raises(profile_mod.ProfileError, match="walk with 4 KiB pages but its configuration says 16 KiB"):
        rammap.supported(profile)
    profile = kernel(b"CONFIG_ARM64=y\nCONFIG_ARM64_64K_PAGES=y\n")
    profile.arch, profile.checks = arch_mod.ARM64_48, []
    with pytest.raises(profile_mod.ProfileError, match="64 KiB pages"):
        rammap.supported(profile)


class LinearMemory:
    """Physical memory from 0: the configuration at 0x1000 on, as kernel() lays it out, and a command line."""

    def __init__(self, data, line_pa, line):
        self.data = bytearray(data) + bytearray(max(0, line_pa + 4096 - 0x1000 - len(data)))
        self.data[line_pa - 0x1000:line_pa - 0x1000 + len(line)] = line

    def read(self, address, length):
        if address < 0x1000 or address - 0x1000 + length > len(self.data):
            raise ValueError("not in the image")
        return bytes(self.data[address - 0x1000:address - 0x1000 + length])


def x86_kernel(command_line):
    """An x86_64 kernel whose saved_command_line points at command_line in the linear map at 0xFFFF888000000000."""
    from unbreakableforensics.kernel import arch as arch_mod

    profile = kernel(b"CONFIG_X86_64=y\n")
    line_pa, pointer_va = 0x9000, TEXT_VA + 0x8000
    page_offset = 0xFFFF_8880_0000_0000
    words = {"saved_command_line": page_offset + line_pa, "page_offset_base": page_offset, "vmemmap_base": 0}
    profile.memory = LinearMemory(profile.memory.data, line_pa, command_line + b"\0trailing")
    profile.symbols = dict(profile.symbols, saved_command_line=pointer_va)
    profile.arch = arch_mod.X86_64
    profile.u64_symbol = lambda name: words[name]
    return profile


def test_an_emulated_16_kib_page_size_is_read_from_the_saved_command_line():
    record = pagesize.read(x86_kernel(b"8250.nr_uarts=1 clocksource=pit page_shift=14"))
    assert record["page_size"] == 4096 and record["emulated_page_size"] == 16384
    assert "page_shift=14" in record["emulated_detail"] and pagesize.refusal(record) is None
    plain = pagesize.read(x86_kernel(b"console=ttyS0 nopage_shift=14x"))
    assert plain["emulated_page_size"] is None and "no page_shift=" in plain["emulated_detail"]
    odd = pagesize.read(x86_kernel(b"page_shift=40"))
    assert odd["emulated_page_size"] is None and "not plausible" in odd["emulated_detail"]


def test_a_32_bit_arm_configuration_gives_4_kib_pages_its_start_and_its_table_format():
    record = pagesize.from_config(b"CONFIG_ARM=y\nCONFIG_PAGE_OFFSET=0x80000000\nCONFIG_ARM_LPAE=y\n")
    assert record["page_size"] == 4096
    assert record["page_offset"] == 0x8000_0000
    assert record["lpae"] is True
    assert pagesize.refusal(record) is None
    plain = pagesize.from_config(b"CONFIG_ARM=y\nCONFIG_PAGE_OFFSET=0xC0000000\n# CONFIG_ARM_LPAE is not set\n")
    assert plain["page_offset"] == 0xC000_0000
    assert plain["lpae"] is False


def test_a_missing_or_implausible_32_bit_start_stays_unknown():
    assert pagesize.from_config(b"CONFIG_ARM=y\n")["page_offset"] is None
    assert pagesize.from_config(b"CONFIG_ARM=y\nCONFIG_PAGE_OFFSET=0xC0001000\n")["page_offset"] is None
    assert pagesize.from_config(b"CONFIG_ARM=y\nCONFIG_PAGE_OFFSET=0xF0000000\n")["page_offset"] is None


def test_an_arm64_configuration_is_not_read_as_32_bit():
    record = pagesize.from_config(b"CONFIG_ARM64=y\nCONFIG_ARM64_4K_PAGES=y\nCONFIG_PAGE_OFFSET=0xC0000000\n")
    assert record["page_size"] == 4096
    assert "page_offset" not in record


def test_a_32_bit_configuration_gives_what_the_linear_map_needs():
    patched = pagesize.from_config(b"CONFIG_ARM=y\nCONFIG_PAGE_OFFSET=0xC0000000\nCONFIG_ARM_PATCH_PHYS_VIRT=y\n")
    assert patched["patch_phys_virt"] is True and patched["phys_offset"] is None
    fixed = pagesize.from_config(b"CONFIG_ARM=y\nCONFIG_PAGE_OFFSET=0xC0000000\nCONFIG_PHYS_OFFSET=0x10000000\n")
    assert fixed["patch_phys_virt"] is False and fixed["phys_offset"] == 0x1000_0000
