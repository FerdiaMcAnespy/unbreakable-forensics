"""The functions a page of a file covers, from the file's own symbols.

For a changed code page (a private copy, V4.2, or a cached page that differs from the pulled file, V4.3) the
examiner wants to know which function it belongs to. The file pulled from the phone is a whole ELF file, so its
symbol tables (``.symtab`` when not stripped, else ``.dynsym``) give each function's address and size, and its
program headers map a file offset to an address. A file from a phone is hostile input: every offset and count is
checked against the file's size and capped, and anything that does not fit gives a named reason instead of a
name. A name is the file's own label for the bytes there, not proof of what the code does. Standard library only.
"""

from __future__ import annotations

import struct
from pathlib import Path

PAGE = 4096
MAX_FILE = 512 * 1024 * 1024
MAX_SYMBOLS = 2_000_000
MAX_NAMES = 5  # function names listed for one page; the rest are counted
MAX_NAME = 4096  # bytes of one symbol name; a longer one is cut (release review of 10 December 2026, B3)
SHT_SYMTAB, SHT_DYNSYM = 2, 11
STT_FUNC = 2
PT_LOAD = 1


class Symbols:
    """Function symbols ``(start, end, name)`` sorted by start, the loadable segments, and why there are none."""

    def __init__(self, functions: list, loads: list, reason: str = "", table: str = ""):
        self.functions, self.loads, self.reason, self.table = functions, loads, reason, table


def read(data: bytes) -> Symbols:
    """The function symbols of a 64-bit little-endian ELF file held in ``data``."""
    if data[:4] != b"\x7fELF":
        return Symbols([], [], "not an ELF file")
    if len(data) < 64 or data[4] != 2 or data[5] != 1:
        return Symbols([], [], "not a 64-bit little-endian ELF file")
    phoff, shoff = struct.unpack_from("<QQ", data, 0x20)
    phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", data, 0x36)
    loads = []
    if phentsize == 56 and 0 < phnum <= 4096 and phoff + phnum * 56 <= len(data):
        for i in range(phnum):
            p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from("<IIQQQQ", data, phoff + i * 56)
            if p_type == PT_LOAD and p_filesz:
                loads.append((p_offset, p_vaddr, p_filesz))
    if not loads:
        return Symbols([], [], "no loadable segments could be read")
    if shentsize != 64 or not 0 < shnum <= 65535 or shoff + shnum * 64 > len(data):
        return Symbols([], loads, "no section headers: symbols not read")
    sections = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * 64) for i in range(shnum)]
    for wanted, table in ((SHT_SYMTAB, ".symtab"), (SHT_DYNSYM, ".dynsym")):
        found = [s for s in sections if s[1] == wanted]
        if not found:
            continue
        _name, _type, _flags, _addr, offset, size, link, _info, _align, entsize = found[0]
        if entsize != 24 or offset + size > len(data) or link >= shnum:
            return Symbols([], loads, f"the {table} section does not fit the file: symbols not read")
        strtab = sections[link]
        str_off, str_size = strtab[4], strtab[5]
        if str_off + str_size > len(data):
            return Symbols([], loads, f"the string table of {table} does not fit the file: symbols not read")
        count = min(size // 24, MAX_SYMBOLS)
        functions = []
        for i in range(1, count):
            st_name, st_info, _other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data,
                                                                                      offset + i * 24)
            if st_info & 0xF != STT_FUNC or not st_size or not st_shndx or st_name >= str_size:
                continue
            limit = min(str_off + str_size, str_off + st_name + MAX_NAME)
            end = data.find(b"\0", str_off + st_name, limit)
            raw = data[str_off + st_name:end if end >= 0 else limit]
            functions.append((st_value, st_value + st_size, raw.decode("utf-8", "replace")))
        functions.sort()
        if functions:
            return Symbols(functions, loads, "", table)
    return Symbols([], loads, "the file has no function symbols")


def address_of(symbols: Symbols, file_offset: int) -> int | None:
    """The address the file offset is loaded at, from the program headers, or None."""
    for offset, vaddr, filesz in symbols.loads:
        if offset <= file_offset < offset + filesz:
            return vaddr + file_offset - offset
    return None


def page_functions(symbols: Symbols, file_offset: int) -> str:
    """The functions that overlap the page at ``file_offset``, or the reason none are named."""
    if not symbols.functions:
        return f"not named: {symbols.reason}"
    start = address_of(symbols, file_offset)
    if start is None:
        return "not named: the page is outside the file's loadable segments"
    end = start + PAGE
    names = [f"{name}+{max(start, lo) - lo:#x}" for lo, hi, name in symbols.functions if lo < end and hi > start]
    if not names:
        return f"no function symbol covers this page (symbols from {symbols.table})"
    more = f" (+{len(names) - MAX_NAMES} more)" if len(names) > MAX_NAMES else ""
    return ", ".join(names[:MAX_NAMES]) + more + f" (from {symbols.table})"


def name_rows(rows: list[dict], pulled: dict) -> int:
    """Add ``functions`` to each code-page row whose file the pull fetched; returns how many were named. A row
    whose file was not pulled says so."""
    cache: dict[str, Symbols] = {}
    named = 0
    for row in rows:
        reference = pulled.get(row.get("file", ""))
        if reference is None:
            row["functions"] = "not named: the file was not pulled"
            continue
        path = Path(reference["local"])
        if path not in cache:
            try:
                size = path.stat().st_size
                cache[path] = (read(path.read_bytes()) if size <= MAX_FILE
                               else Symbols([], [], f"the pulled file is above {MAX_FILE:,} bytes"))
            except OSError as error:
                cache[path] = Symbols([], [], f"the pulled file could not be read ({type(error).__name__})")
        row["functions"] = page_functions(cache[path], int(row["file_offset"]))
        named += not row["functions"].startswith(("not named", "no function"))
    return named
