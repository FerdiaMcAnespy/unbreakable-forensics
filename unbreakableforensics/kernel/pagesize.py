"""The kernel's page size, read from the kernel's own build configuration in the capture.

A kernel read with the wrong page size would be read wrongly without any error, so every command that builds on
a profile asks this first (rammap.supported). 4 KiB kernels are read as before; an arm64 kernel with 16 KiB pages
is read with the 16 KiB walk and frame size and labelled experimental (decided 11 December 2026, an earlier session); a kernel whose configuration names any other page size (64 KiB) is refused.

Where the configuration is: with CONFIG_IKCONFIG the kernel keeps its gzip-compressed configuration in its
read-only data, between the markers "IKCFG_ST" and "IKCFG_ED", with the symbols kernel_config_data at its first
byte and kernel_config_data_end just after its last (kernel/configs.c, the same in v5.4 and v6.12:
https://raw.githubusercontent.com/torvalds/linux/v6.12/kernel/configs.c). An earlier session found it in both phones'
captures (CONFIG_ARM64_4K_PAGES=y) and in three x86_64 emulator captures.

On x86_64 pages are 4 KiB in hardware; Google's x86_64 16 KiB emulator images emulate a larger page size in the
kernel with the command-line option page_shift=14
(https://source.android.com/docs/core/architecture/16kb-page-size/getting-started-cf-x86-64-pgagnostic). From
an earlier session that option is read from the kernel's saved command line in the capture: ``saved_command_line`` is a
``char *`` set at boot from memblock_alloc, so it points into the linear map (init/main.c lines 140 and 624 at
v6.6, https://raw.githubusercontent.com/torvalds/linux/v6.6/init/main.c). The emulated size is recorded beside the
hardware size; the analysis still reads the hardware's 4 KiB pages, which is what the page tables and page
records use.

Standard library only.
"""

from __future__ import annotations

import re
import zlib

START, END = b"IKCFG_ST", b"IKCFG_ED"
MAX_CONFIG_BYTES = 1 << 20  # the compressed configuration is about 40 KiB; anything near 1 MiB is not it
MAX_TEXT_BYTES = 8 << 20
ARM64_PAGES = {"CONFIG_ARM64_4K_PAGES": 4096, "CONFIG_ARM64_16K_PAGES": 16384, "CONFIG_ARM64_64K_PAGES": 65536}
READ_PAGE_SIZES = (4096, 16384)  # what the analysis reads: 4 KiB, and 16 KiB on arm64 as experimental

FROM_CONFIG = "the kernel's own configuration in the capture (kernel_config_data)"
X86_NOTE = "pages are 4 KiB in x86_64 hardware"
ARM32_NOTE = "pages are 4 KiB on 32-bit ARM"
X86_32_NOTE = "pages are 4 KiB in 32-bit x86 hardware"
COMMAND_LINE_LIMIT = 4096
PAGE_SHIFT_OPTION = re.compile(rb"(?:^|\s)page_shift=(\d+)(?:\s|$)")


def _unknown(reason: str) -> dict:
    return {"page_size": None, "source": None, "detail": f"not read: {reason}; the analysis assumes 4 KiB pages"}


def from_config(text: bytes) -> dict:
    """The page size a decompressed kernel configuration states."""
    chosen = [name for name in ARM64_PAGES if re.search(rb"^" + name.encode() + rb"=y$", text, re.M)]
    if re.search(rb"^CONFIG_ARM64=y$", text, re.M):
        if len(chosen) != 1:
            return _unknown(f"the arm64 configuration names {len(chosen)} page sizes, not one")
        return {"page_size": ARM64_PAGES[chosen[0]], "source": FROM_CONFIG, "detail": f"{chosen[0]}=y"}
    if re.search(rb"^CONFIG_X86_64=y$", text, re.M):
        return {"page_size": 4096, "source": FROM_CONFIG, "detail": f"CONFIG_X86_64=y; {X86_NOTE}"}
    if re.search(rb"^CONFIG_X86_32=y$", text, re.M):
        return x86_32(text)
    if re.search(rb"^CONFIG_ARM=y$", text, re.M):
        return arm32(text)
    return _unknown("the configuration names neither CONFIG_ARM64, CONFIG_X86_64, CONFIG_X86_32 nor CONFIG_ARM")


def x86_32(text: bytes) -> dict:
    """A 32-bit x86 configuration: pages are 4 KiB in the hardware; whether the kernel
    uses PAE paging (CONFIG_X86_PAE) and where it starts (CONFIG_PAGE_OFFSET, one of the VMSPLIT values of
    arch/x86/Kconfig lines 1474 to 1481 at v6.1: 0x40000000, 0x78000000, 0x80000000, 0xB0000000 or 0xC0000000) are
    read beside the page size. A missing or implausible start stays unknown."""
    record = {"page_size": 4096, "source": FROM_CONFIG, "detail": f"CONFIG_X86_32=y; {X86_32_NOTE}",
              "pae": bool(re.search(rb"^CONFIG_X86_PAE=y$", text, re.M)), "page_offset": None}
    found = re.search(rb"^CONFIG_PAGE_OFFSET=(0x[0-9a-fA-F]+)$", text, re.M)
    if found:
        value = int(found.group(1), 16)
        if 0x4000_0000 <= value <= 0xC000_0000 and value % (1 << 22) == 0:
            record["page_offset"] = value
    return record


def arm32(text: bytes) -> dict:
    """A 32-bit ARM configuration: pages are 4 KiB in the hardware; the kernel's start
    (CONFIG_PAGE_OFFSET, arch/arm/include/asm/memory.h line 29 at v6.1) and whether it uses the long-descriptor
    tables (CONFIG_ARM_LPAE) are read beside the page size, with what the linear map needs: whether the kernel patches
    its physical start at boot (CONFIG_ARM_PATCH_PHYS_VIRT) and the start it was built with otherwise
    (CONFIG_PHYS_OFFSET). A missing or implausible start stays unknown."""
    record = {"page_size": 4096, "source": FROM_CONFIG, "detail": f"CONFIG_ARM=y; {ARM32_NOTE}",
              "lpae": bool(re.search(rb"^CONFIG_ARM_LPAE=y$", text, re.M)), "page_offset": None}
    found = re.search(rb"^CONFIG_PHYS_OFFSET=(0x[0-9a-fA-F]+)$", text, re.M)
    # the physical start of memory when the kernel does not patch it at boot (arch/arm/Kconfig line 276 at v6.1)
    record["phys_offset"] = int(found.group(1), 16) if found else None
    record["patch_phys_virt"] = bool(re.search(rb"^CONFIG_ARM_PATCH_PHYS_VIRT=y$", text, re.M))
    found = re.search(rb"^CONFIG_PAGE_OFFSET=(0x[0-9a-fA-F]+)$", text, re.M)
    if found:
        value = int(found.group(1), 16)
        # arch/arm/Kconfig lines 1110 to 1116 at v6.1: 0x40000000, 0x80000000, 0xB0000000 or 0xC0000000 (VMSPLIT_*)
        if 0x4000_0000 <= value <= 0xC000_0000 and value % (1 << 24) == 0:
            record["page_offset"] = value
    return record


def read(profile) -> dict:
    """{page_size (bytes, or None when not read), source, detail} for the profile's kernel."""
    symbols = getattr(profile, "symbols", None) or {}
    if "kernel_config_data" not in symbols or "kernel_config_data_end" not in symbols:
        return _unknown("kernel_config_data is not in the kernel's symbols (a kernel built without CONFIG_IKCONFIG)")
    start, end = symbols["kernel_config_data"], symbols["kernel_config_data_end"]
    if not 0 < end - start <= MAX_CONFIG_BYTES:
        return _unknown(f"kernel_config_data is {end - start:,} bytes long, which is not plausible")
    try:
        raw = profile.memory.read(profile.image_pa(start) - len(START), end - start + len(START) + len(END))
    except (ValueError, AttributeError) as error:
        return _unknown(f"the configuration could not be read from the capture ({error})")
    if raw[:len(START)] != START or raw[-len(END):] != END:
        return _unknown("the IKCFG_ST and IKCFG_ED markers are not around kernel_config_data")
    try:
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)  # gzip framing
        text = decompressor.decompress(bytes(raw[len(START):-len(END)]), MAX_TEXT_BYTES)
    except zlib.error as error:
        return _unknown(f"the configuration does not decompress ({error})")
    record = from_config(text)
    if record["page_size"] and record["detail"].startswith("CONFIG_X86_64"):
        record.update(emulated(profile))  # x86_64 only: Google's 16 KiB x86_64 images emulate the larger size
    return record


def emulated(profile) -> dict:
    """The page size an x86_64 kernel emulates for programs (``page_shift=`` on its command line), read from the
    capture. {emulated_page_size (bytes, or None), emulated_detail}."""
    symbols = getattr(profile, "symbols", None) or {}
    if "saved_command_line" not in symbols:
        return {"emulated_page_size": None, "emulated_detail": "not read: saved_command_line is not in the symbols"}
    try:
        pointer = profile.u64_symbol("saved_command_line")
        pa = profile.arch.direct_map(profile).to_phys(pointer, 1 << 46)
        if pa is None:
            raise ValueError(f"saved_command_line points at {pointer:#x}, outside the linear map")
        raw = bytes(profile.memory.read(pa, COMMAND_LINE_LIMIT))
    except (ValueError, AttributeError, KeyError) as error:
        return {"emulated_page_size": None, "emulated_detail": f"not read: {error}"}
    text = raw.split(b"\0", 1)[0]
    found = PAGE_SHIFT_OPTION.findall(text)
    if not found:
        return {"emulated_page_size": None, "emulated_detail": "the kernel's command line has no page_shift= "
                                                               "option: programs see the hardware page size"}
    shift = int(found[-1])  # the last occurrence wins, as the kernel parses its options in order
    if not 12 <= shift <= 16:
        return {"emulated_page_size": None, "emulated_detail": f"page_shift={shift} is not plausible"}
    size = 1 << shift
    return {"emulated_page_size": size, "emulated_detail": f"page_shift={shift} on the kernel's saved command line: "
                                                           f"programs see {size // 1024} KiB pages"}


def refusal(record: dict) -> str | None:
    """Why the analysis must not read this kernel, or None when it may."""
    size = record.get("page_size")
    if size is None or size in READ_PAGE_SIZES:
        return None
    return (f"this kernel uses {size // 1024} KiB pages ({record['detail']}, from {record['source']}); the analysis "
            f"reads 4 KiB and 16 KiB pages only, so it will not guess")
