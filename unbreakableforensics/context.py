"""Show the bytes around a hit, so an examiner can check what a regex really matched."""

from __future__ import annotations

from .lime import MemoryImage

PAGE_SIZE = 4096


def hexdump(data: bytes, address: int, width: int = 16, mark: tuple[int, int] | None = None) -> list[str]:
    """Classic hex + ASCII dump. ``mark`` is an (address, length) span shown with ``*``."""
    lines = []
    for row in range(0, len(data), width):
        part = data[row : row + width]
        row_address = address + row
        hex_cells = " ".join(f"{b:02x}" for b in part).ljust(width * 3 - 1)
        text = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in part)
        flag = " "
        if mark:
            start, length = mark
            if row_address < start + length and start < row_address + len(part):
                flag = "*"
        lines.append(f"{row_address:#014x} {flag} {hex_cells}  |{text}|")
    return lines


def window(image: MemoryImage, address: int, length: int, before: int = 64, after: int = 64) -> tuple[int, bytes]:
    """Return (start_address, bytes) around a span, clipped to its memory range."""
    found = image.find_range(address)
    if found is None:
        raise ValueError(f"address {address:#x} is not inside any range in the image")
    start = max(found.start, address - before)
    end = min(found.end + 1, address + length + after)
    return start, image.read(start, end - start)


def preview(image: MemoryImage, address: int, length: int, radius: int = 24) -> str:
    """One-line printable preview with the hit between [[ and ]]."""
    start, data = window(image, address, length, radius, radius)
    head = address - start

    def show(part: bytes) -> str:
        return "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in part)

    return show(data[:head]) + "[[" + show(data[head : head + length]) + "]]" + show(data[head + length :])


def packed_preview(image: MemoryImage, address: int, length: int, encoding: str, bit_offset: int, literal: str, radius: int = 24) -> str:
    """Preview of a gsm7 hit, unpacked as septets, with the hit between [[ and ]].

    For the hexadecimal forms, only the unbroken run of hexadecimal text
    around the hit is decoded, so the neighbouring text is the rest of the
    same hexadecimal string. Unpacked neighbours are meaningful only if they
    belong to the same packed stream.
    """
    from . import gsm7

    count = len(gsm7.encode(literal))
    if encoding == "gsm7":
        start, data = window(image, address, length, radius + 2, radius + 2)
        head = address - start
        shown = gsm7.context(data, head, bit_offset, count, radius, radius)
    else:
        width = 2 if encoding.endswith("utf16le") else 1
        start, data = window(image, address, length, 2 * width * (radius + 2), 2 * width * (radius + 2))
        head = address - start
        first, last = head, head + length

        def is_hex_pair(index: int) -> bool:
            return gsm7.hex_text_octets(data, index, 1, width) is not None

        while first - 2 * width >= 0 and is_hex_pair(first - 2 * width):
            first -= 2 * width
        while is_hex_pair(last):
            last += 2 * width
        octets = gsm7.hex_text_octets(data, first, (last - first) // (2 * width), width) or b""
        shown = gsm7.context(octets, (head - first) // (2 * width), bit_offset, count, radius, radius)
    if shown is None:
        return "(could not unpack the hit)"
    before, hit, after = shown
    return f"{before}[[{hit}]]{after}"


def page_start(address: int, page_size: int = PAGE_SIZE) -> int:
    return address - (address % page_size)
