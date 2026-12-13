"""Peel a clean kernel out of an Android boot image or a compressed stream, and read the arm64 Image header.

Boot image header versions 3 and 4, from AOSP ``system/tools/mkbootimg`` at
tag android-16.0.0_r1:
https://android.googlesource.com/platform/system/tools/mkbootimg/+/refs/tags/android-16.0.0_r1/include/bootimg/bootimg.h
(read as ``?format=TEXT``). The header starts with the 8 bytes ``ANDROID``
and 0x21, then ``kernel_size`` (u32 at 8), ``ramdisk_size`` (12),
``os_version`` (16), ``header_size`` (20), four reserved words, and
``header_version`` (u32 at 40). In versions 3 and 4 the page size is fixed at
4096 bytes and the kernel starts at offset 4096. ``header_size`` is the size
of the packed header structure: 1580 bytes for ``boot_img_hdr_v3`` (8 + 4 *
4 + 16 + 4 + 1536 bytes of command line, ``BOOT_ARGS_SIZE`` 512 plus
``BOOT_EXTRA_ARGS_SIZE`` 1024) and 1584 for ``boot_img_hdr_v4``, which adds
``signature_size``; any other value is refused. Versions 0 to 2 have a
different layout and are refused with the reason.

The arm64 Image header, from Linux v6.1:
https://raw.githubusercontent.com/torvalds/linux/v6.1/Documentation/arm64/booting.rst (lines 74 to 128)
is 64 bytes: ``code0``, ``code1`` (u32), ``text_offset``, ``image_size``,
``flags`` (u64, little-endian), three reserved u64, the magic ``ARM\\x64``
(0x644D5241) at 0x38 and ``res5``. Bit 0 of ``flags`` is 1 for a big-endian
kernel (refused), bits 1 and 2 give the page size, bit 3 the physical
placement.

The payload's type is found from its first bytes, never from a file name:
ELF, boot image, LZ4 legacy frame, gzip (the standard ``gzip`` module, with
an output limit), or a raw arm64 Image.

Every layer is held to ``limit`` bytes before it is copied: a raw Image, a
boot image's ``kernel_size``, the decoded LZ4 or gzip data, and the Image
header's ``image_size`` (the kernel's size in memory, bss included).
"""

from __future__ import annotations

import gzip
import io
import struct
import zlib
from dataclasses import dataclass

from . import lz4legacy

BOOT_MAGIC = b"ANDROID\x21"
BOOT_PAGE = 4096
IMAGE_MAGIC = 0x644D5241   # "ARM\x64", little-endian
IMAGE_MAGIC_OFFSET = 0x38
IMAGE_HEADER = struct.Struct("<IIQQQQQQII")
DEFAULT_LIMIT = 256 << 20
MAX_STEPS = 4
PAGE_SIZES = {0: "unspecified", 1: "4K", 2: "16K", 3: "64K"}
HEADER_SIZES = {3: 1580, 4: 1584}   # sizeof(boot_img_hdr_v3), sizeof(boot_img_hdr_v4)


class BootImageError(ValueError):
    """The clean kernel file cannot be unwrapped to an arm64 Image."""


@dataclass
class BootHeader:
    version: int
    kernel_size: int
    ramdisk_size: int
    header_size: int


@dataclass
class ImageHeader:
    text_offset: int
    image_size: int
    flags: int
    page_size: str
    physical_placement_anywhere: bool


def detect(data) -> str:
    """``elf``, ``boot``, ``lz4-legacy``, ``gzip``, ``image`` or ``unknown``, from the first bytes."""
    head = bytes(data[:4])
    if head == b"\x7fELF":
        return "elf"
    if bytes(data[:8]) == BOOT_MAGIC:
        return "boot"
    if len(head) == 4 and struct.unpack("<I", head)[0] == lz4legacy.LEGACY_MAGIC:
        return "lz4-legacy"
    if head[:2] == b"\x1f\x8b":
        return "gzip"
    if len(data) >= 64 and struct.unpack_from("<I", data, IMAGE_MAGIC_OFFSET)[0] == IMAGE_MAGIC:
        return "image"
    return "unknown"


def parse_boot_header(data) -> BootHeader:
    if len(data) < BOOT_PAGE:
        raise BootImageError(f"the boot image is {len(data)} bytes, shorter than its 4096-byte header page")
    if bytes(data[:8]) != BOOT_MAGIC:
        raise BootImageError("the boot image does not start with the boot magic")
    kernel_size, ramdisk_size, _os_version, header_size = struct.unpack_from("<IIII", data, 8)
    version = struct.unpack_from("<I", data, 40)[0]
    if version not in (3, 4):
        raise BootImageError(f"boot image header version {version} is not read: only versions 3 and 4 have the "
                             "fixed 4096-byte page and the kernel at offset 4096 that this reader expects")
    if header_size != HEADER_SIZES[version]:
        raise BootImageError(f"boot image header version {version} gives header_size {header_size}; a version "
                             f"{version} header is {HEADER_SIZES[version]} bytes")
    return BootHeader(version, kernel_size, ramdisk_size, header_size)


def boot_kernel(data, limit: int = DEFAULT_LIMIT) -> bytes:
    """The kernel payload of a version 3 or 4 boot image: ``kernel_size`` bytes from offset 4096."""
    header = parse_boot_header(data)
    if header.kernel_size == 0:
        raise BootImageError("the boot image's kernel_size is 0")
    if header.kernel_size > limit:
        raise BootImageError(f"the boot image's kernel_size {header.kernel_size:,} is above the limit of "
                             f"{limit:,} bytes")
    if BOOT_PAGE + header.kernel_size > len(data):
        raise BootImageError(f"kernel_size {header.kernel_size} runs past the end of the boot image "
                             f"({len(data) - BOOT_PAGE} bytes after the header page)")
    return bytes(data[BOOT_PAGE:BOOT_PAGE + header.kernel_size])


def parse_image_header(data, limit: int = DEFAULT_LIMIT) -> ImageHeader:
    if len(data) < IMAGE_HEADER.size:
        raise BootImageError("the Image is shorter than its 64-byte header")
    (_code0, _code1, text_offset, image_size, flags, _r2, _r3, _r4, magic, _res5) = IMAGE_HEADER.unpack_from(data, 0)
    if magic != IMAGE_MAGIC:
        raise BootImageError(f"the Image magic at 0x38 is {magic:#010x}, not ARM\\x64 ({IMAGE_MAGIC:#010x})")
    if flags & 1:
        raise BootImageError("the Image header's flags say the kernel is big-endian; only little-endian is read")
    if image_size == 0:
        raise BootImageError("the Image header's image_size is 0 (a kernel older than v3.17); not read")
    if image_size > limit:
        raise BootImageError(f"the Image header's image_size {image_size:,} is above the limit of {limit:,} bytes")
    return ImageHeader(text_offset, image_size, flags, PAGE_SIZES[(flags >> 1) & 3], bool(flags & 8))


def _gunzip(data, limit: int) -> bytes:
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(bytes(data))) as stream:
            out = stream.read(limit + 1)
    except (OSError, EOFError, zlib.error) as error:
        raise BootImageError(f"the gzip stream is damaged: {error}") from None
    if len(out) > limit:
        raise BootImageError(f"the gzip stream decodes to more than the limit of {limit:,} bytes")
    return out


def unwrap(data, limit: int = DEFAULT_LIMIT) -> tuple[bytes, list[str]]:
    """Peel boot image, LZ4 and gzip layers until an arm64 Image is left. Return (Image, steps)."""
    steps: list[str] = []
    current = data
    for _ in range(MAX_STEPS):
        kind = detect(current)
        if kind == "image":
            if len(current) > limit:
                raise BootImageError(f"the Image is {len(current):,} bytes, above the limit of {limit:,} bytes")
            parse_image_header(current, limit)
            steps.append("arm64 Image")
            return bytes(current), steps
        if kind == "boot":
            if steps:
                raise BootImageError("a boot image inside another layer is not read")
            header = parse_boot_header(current)
            current = boot_kernel(current, limit)
            steps.append(f"boot image header version {header.version}")
        elif kind == "lz4-legacy":
            try:
                current = lz4legacy.decompress(current, limit)
            except lz4legacy.Lz4Error as error:
                raise BootImageError(f"LZ4 legacy frame: {error}") from None
            steps.append("LZ4 legacy frame")
        elif kind == "gzip":
            current = _gunzip(current, limit)
            steps.append("gzip")
        elif kind == "elf":
            raise BootImageError("an ELF file was found inside " + (steps[-1] if steps else "the input")
                                 + "; give a vmlinux directly")
        else:
            where = f" (after {', '.join(steps)})" if steps else ""
            raise BootImageError(f"the file is not recognised{where}: not an ELF vmlinux, a version 3 or 4 boot "
                                 "image, an LZ4 legacy frame, gzip or an arm64 Image")
    raise BootImageError(f"more than {MAX_STEPS} layers; refusing to unwrap further")
