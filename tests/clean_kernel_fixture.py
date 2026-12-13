"""Small synthetic clean-kernel inputs for the reference reader tests.

Nothing here calls the code under test. The layout is a toy arm64 kernel at
the 39-bit link address: an Image header, a little text, a banner, a GNU
build ID note, the record tables named by linker symbols, and a zero-filled
tail (bss) that is in memory but not in the file. Writers wrap it as a
vmlinux ELF, a System.map, a bare Image, an LZ4 legacy stream and an Android
boot image (header version 3 or 4).
"""

from __future__ import annotations

import struct

TEXT_VA = 0xFFFFFFC008000000
FILE_SIZE = 0x4000      # bytes of the Image file (_text up to the end of the loaded data)
IMAGE_SIZE = 0x5000     # _end - _text, so the last 0x1000 bytes are bss
BANNER = b"Linux version 6.1.99-test-1 (builder) (clang version 17) #1 SMP PREEMPT Mon Jan 1 00:00:00 UTC 2024\n"
BUILD_ID = bytes(range(0x10, 0x24))     # 20 bytes, as from --build-id=sha1
BOOT_MAGIC = b"ANDROID\x21"

PACIASP = 0xD503233F    # paciasp
AUTIASP = 0xD50323BF    # autiasp
NOP = 0xD503201F        # nop
RET = 0xD65F03C0        # ret

# name -> (offset from _text, ELF type, size, section name or "ABS")
SYMBOLS = [
    ("_text", 0x0000, "NOTYPE", 0, ".head.text"),
    ("_stext", 0x1000, "NOTYPE", 0, ".text"),
    ("func_a", 0x1000, "FUNC", 16, ".text"),
    ("func_b", 0x1010, "FUNC", 16, ".text"),
    ("func_c", 0x1020, "FUNC", 16, ".text"),
    ("func_d", 0x1030, "FUNC", 16, ".text"),
    ("dup_name", 0x1050, "FUNC", 8, ".text"),
    ("dup_name", 0x1060, "FUNC", 8, ".text"),
    ("_etext", 0x2000, "NOTYPE", 0, ".text"),
    ("linux_banner", 0x2000, "OBJECT", len(BANNER) + 1, ".rodata"),
    ("__start_notes", 0x2100, "NOTYPE", 0, ".notes"),
    ("__stop_notes", 0x2124, "NOTYPE", 0, ".notes"),
    ("__alt_instructions", 0x3000, "NOTYPE", 0, ".altinstructions"),
    ("__alt_instructions_end", 0x300C, "NOTYPE", 0, ".altinstructions"),
    ("__eh_frame_start", 0x3100, "NOTYPE", 0, ".eh_frame"),
    ("__eh_frame_end", 0x3110, "NOTYPE", 0, ".eh_frame"),
    ("__rela_start", 0x3200, "NOTYPE", 0, ".rela.dyn"),
    ("__rela_end", 0x3230, "NOTYPE", 0, ".rela.dyn"),
    ("__relr_start", 0x3300, "NOTYPE", 0, ".relr.dyn"),
    ("__relr_end", 0x3310, "NOTYPE", 0, ".relr.dyn"),
    ("__start___jump_table", 0x3400, "NOTYPE", 0, "__jump_table"),
    ("__stop___jump_table", 0x3420, "NOTYPE", 0, "__jump_table"),
    ("_end", 0x5000, "NOTYPE", 0, ".bss"),
    ("abs_value", 0x1234, "NOTYPE", 0, "ABS"),   # an absolute symbol: never slid, never used for alignment
]
MAPPING = [("$x", 0x1000), ("$d", 0x1040), ("$x", 0x1048)]

# (name, ELF type, offset from _text, size); type 1 PROGBITS, 7 NOTE, 8 NOBITS
SECTIONS = [
    (".head.text", 1, 0x0000, 0x1000),
    (".text", 1, 0x1000, 0x1000),
    (".rodata", 1, 0x2000, 0x100),
    (".notes", 7, 0x2100, 0x24),
    (".altinstructions", 1, 0x3000, 0x0C),
    (".eh_frame", 1, 0x3100, 0x10),
    (".rela.dyn", 4, 0x3200, 0x30),
    (".relr.dyn", 19, 0x3300, 0x10),
    ("__jump_table", 1, 0x3400, 0x20),
    (".bss", 8, 0x4000, 0x1000),
]


def build_note(build_id: bytes = BUILD_ID) -> bytes:
    """An ELF note: namesz 4, descsz, type 3 (NT_GNU_BUILD_ID), name GNU, the ID."""
    return struct.pack("<III", 4, len(build_id), 3) + b"GNU\0" + build_id


def image_header(image_size: int = IMAGE_SIZE, flags: int = 0b1010) -> bytes:
    """The 64-byte arm64 Image header (Documentation/arm64/booting.rst at v6.1)."""
    code0 = 0xFA405A4D   # the "MZ" EFI signature word that the kernel also executes
    code1 = 0x14000400   # b +0x1000 (to _stext)
    return struct.pack("<IIQQQQQQII", code0, code1, 0, image_size, flags, 0, 0, 0, 0x644D5241, 0)


def layout(banner: bytes = BANNER, build_id: bytes = BUILD_ID, image_size: int = IMAGE_SIZE,
           flags: int = 0b1010) -> bytearray:
    """FILE_SIZE bytes from _text: what objcopy -O binary would give."""
    data = bytearray(FILE_SIZE)
    data[0:64] = image_header(image_size, flags)
    for i, word in enumerate((PACIASP, NOP, AUTIASP, RET) * 4):
        struct.pack_into("<I", data, 0x1000 + 4 * i, word)
    struct.pack_into("<Q", data, 0x1040, 0x1122334455667788)  # data inside text ($d)
    struct.pack_into("<II", data, 0x1050, NOP, RET)
    struct.pack_into("<II", data, 0x1060, NOP, RET)
    data[0x2000:0x2000 + len(banner) + 1] = banner + b"\0"
    note = build_note(build_id)
    data[0x2100:0x2100 + len(note)] = note
    struct.pack_into("<iiHBB", data, 0x3000, 0x40, 0x80, 5, 4, 4)            # one alt_instr
    struct.pack_into("<QQq", data, 0x3200, TEXT_VA + 0x3800, 1027, 0)       # RELATIVE
    struct.pack_into("<QQq", data, 0x3218, TEXT_VA + 0x3808, 1027, 0)
    struct.pack_into("<QQ", data, 0x3300, TEXT_VA + 0x3810, 0x3)            # RELR address, bitmap
    struct.pack_into("<iiq", data, 0x3400, -0x2400, -0x2300, 0x100)          # two jump entries
    struct.pack_into("<iiq", data, 0x3410, -0x2400, -0x2300, 0x101)
    return data


def system_map(symbols=SYMBOLS, text_va: int = TEXT_VA) -> str:
    """System.map text: address, type letter, name, sorted by address."""
    rows = []
    for name, offset, kind, _size, section in symbols:
        if section == "ABS":
            rows.append((offset, "A", name))
            continue
        letter = "T" if section in (".text", ".head.text") else "D"
        if name == "dup_name":
            letter = "t"
        rows.append((text_va + offset, letter, name))
    rows.sort()
    return "".join(f"{address:016x} {letter} {name}\n" for address, letter, name in rows)


def _strtab(names):
    table = bytearray(b"\0")
    where = {}
    for name in names:
        if name not in where:
            where[name] = len(table)
            table += name.encode("ascii") + b"\0"
    return bytes(table), where


def vmlinux(data: bytes | None = None, *, ei_class: int = 2, ei_data: int = 1, machine: int = 183,
            extended: bool = False, symbols=SYMBOLS, two_segments: bool = True, mapping=MAPPING,
            segments=None, sections=SECTIONS, text_va: int = TEXT_VA, file_size: int = FILE_SIZE) -> bytes:
    """A little-endian AArch64 ELF64 holding ``data`` at text_va, with sections and a symbol table.

    ``segments`` replaces the PT_LOAD list: (offset from _text, filesz, memsz) for each one.
    """
    data = bytes(layout() if data is None else data)
    load_offset = 0x10000
    names = [s[0] for s in sections] + [".symtab", ".strtab", ".shstrtab"]
    shstrtab, sh_names = _strtab(names)
    sym_names = [s[0] for s in symbols] + [m[0] for m in mapping]
    strtab, st_names = _strtab(sym_names)
    section_index = {name: i + 1 for i, (name, *_rest) in enumerate(sections)}
    types = {"NOTYPE": 0, "OBJECT": 1, "FUNC": 2}
    entries = [bytes(24)]
    for name, offset, kind, size, section in symbols:
        if section == "ABS":
            entries.append(struct.pack("<IBBHQQ", st_names[name], (1 << 4) | 0, 0, 0xFFF1, offset, 0))
            continue
        binding = 0 if name == "dup_name" else 1
        entries.append(struct.pack("<IBBHQQ", st_names[name], (binding << 4) | types[kind], 0,
                                   section_index[section], text_va + offset, size))
    for name, offset in mapping:
        entries.append(struct.pack("<IBBHQQ", st_names[name], 0, 0, section_index[".text"], text_va + offset, 0))
    symtab = b"".join(entries)

    blob = bytearray(load_offset + len(data))
    blob[load_offset:] = data
    symtab_off = len(blob)
    blob += symtab
    strtab_off = len(blob)
    blob += strtab
    shstr_off = len(blob)
    blob += shstrtab
    while len(blob) % 8:
        blob += b"\0"
    ph_off = len(blob)
    if segments is not None:
        segments = list(segments)
    elif two_segments:
        segments = [(0, 0x2000, 0x2000), (0x2000, FILE_SIZE - 0x2000, IMAGE_SIZE - 0x2000)]
    else:
        segments = [(0, FILE_SIZE, IMAGE_SIZE)]
    for start, filesz, memsz in segments:
        blob += struct.pack("<IIQQQQQQ", 1, 5, load_offset + start, text_va + start, start, filesz, memsz, 0x10000)
    sh_off = len(blob)
    count = 1 + len(sections) + 3
    shstrndx = count - 1
    first = bytearray(64)
    if extended:
        struct.pack_into("<IIQQQQIIQQ", first, 0, 0, 0, 0, 0, 0, count, shstrndx, 0, 0, 0)
    blob += first
    for name, kind, offset, size, *align in sections:   # an optional fifth item is sh_addralign (default 8)
        file_offset = load_offset + offset if kind != 8 else load_offset + file_size
        blob += struct.pack("<IIQQQQIIQQ", sh_names[name], kind, 2, text_va + offset, file_offset, size, 0, 0,
                            align[0] if align else 8, 0)
    symtab_index = 1 + len(sections)
    blob += struct.pack("<IIQQQQIIQQ", sh_names[".symtab"], 2, 0, 0, symtab_off, len(symtab),
                        symtab_index + 1, 1, 8, 24)
    blob += struct.pack("<IIQQQQIIQQ", sh_names[".strtab"], 3, 0, 0, strtab_off, len(strtab), 0, 0, 1, 0)
    blob += struct.pack("<IIQQQQIIQQ", sh_names[".shstrtab"], 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    ident = b"\x7fELF" + bytes([ei_class, ei_data, 1, 0]) + bytes(8)
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 3, machine, 1, text_va, ph_off, sh_off, 0, 64, 56,
                         len(segments), 64, 0 if extended else count, 0xFFFF if extended else shstrndx)
    blob[0:64] = header
    return bytes(blob)


def lz4_literal_block(data: bytes) -> bytes:
    """One LZ4 block holding ``data`` as a single literal-only sequence."""
    length = len(data)
    if length < 15:
        return bytes([length << 4]) + data
    out = bytearray([0xF0])
    rest = length - 15
    while rest >= 255:
        out.append(255)
        rest -= 255
    out.append(rest)
    return bytes(out) + data


def lz4_legacy(data: bytes, block: int = 8 << 20) -> bytes:
    """An LZ4 legacy frame (magic 0x184C2102) of literal-only blocks of ``block`` bytes."""
    out = bytearray(struct.pack("<I", 0x184C2102))
    for start in range(0, len(data), block):
        payload = lz4_literal_block(data[start:start + block])
        out += struct.pack("<I", len(payload)) + payload
    return bytes(out)


# A hand-built block with an overlapping match:
#   token 0x44: 4 literals, match length 4 + 4 = 8
#   literals "abcd", offset 4 (copies "abcd" twice, overlapping its own output)
#   token 0x50: 5 literals "xyzzy", end of block
MATCH_BLOCK = bytes([0x44]) + b"abcd" + bytes([0x04, 0x00]) + bytes([0x50]) + b"xyzzy"
MATCH_BLOCK_DECODED = b"abcdabcdabcdxyzzy"


def boot_image(kernel: bytes, version: int = 4, kernel_size: int | None = None,
               header_size: int | None = None) -> bytes:
    """An Android boot image, header v3/v4 layout (bootimg.h): kernel at 4096, page size 4096."""
    header = bytearray(4096)
    header[0:8] = BOOT_MAGIC
    size = len(kernel) if kernel_size is None else kernel_size
    if header_size is None:
        header_size = 1580 if version == 3 else 1584
    struct.pack_into("<IIIIIIIII", header, 8, size, 0, 0, header_size, 0, 0, 0, 0, version)
    if version >= 4:
        struct.pack_into("<I", header, 1580, 0)
    body = kernel + bytes((-len(kernel)) % 4096)
    return bytes(header) + body


# ---- a small LZ4 block compressor, so that decoder tests have real matches ----
# Written for the review of the clean-kernel reader, following the block
# format's end-of-block rules
# (https://raw.githubusercontent.com/lz4/lz4/v1.10.0/doc/lz4_Block_format.md):
# the last match starts at least 12 bytes (MFLIMIT) before the end of the
# block and the last 5 bytes (LASTLITERALS) are literals. Greedy, one
# candidate per 4-byte key, offsets up to 65535. Matches are extended 4 KiB
# at a time first, so a long run is cheap in Python.

LZ4_MFLIMIT, LZ4_LASTLITERALS = 12, 5


def _lz4_length_bytes(n: int) -> bytes:
    out = bytearray()
    while n >= 255:
        out.append(255)
        n -= 255
    out.append(n)
    return bytes(out)


def lz4_compress_block(src: bytes) -> bytes:
    """One independent LZ4 block for ``src``, with matches where 4 bytes repeat within 65535 bytes."""
    n = len(src)
    out = bytearray()
    anchor = 0
    i = 0
    table = {}
    limit = n - LZ4_MFLIMIT
    match_end = n - LZ4_LASTLITERALS
    while i <= limit and n >= 13:
        key = src[i:i + 4]
        candidate = table.get(key)
        table[key] = i
        if candidate is None or i - candidate > 65535:
            i += 1
            continue
        m = 4
        while i + m + 4096 <= match_end and src[candidate + m:candidate + m + 4096] == src[i + m:i + m + 4096]:
            m += 4096
        while i + m < match_end and src[candidate + m] == src[i + m]:
            m += 1
        literal = i - anchor
        out.append((min(literal, 15) << 4) | min(m - 4, 15))
        if literal >= 15:
            out += _lz4_length_bytes(literal - 15)
        out += src[anchor:i]
        out += struct.pack("<H", i - candidate)
        if m - 4 >= 15:
            out += _lz4_length_bytes(m - 4 - 15)
        i += m
        anchor = i
    literal = n - anchor
    out.append(min(literal, 15) << 4)
    if literal >= 15:
        out += _lz4_length_bytes(literal - 15)
    out += src[anchor:]
    return bytes(out)


def lz4_legacy_compressed(data: bytes, block: int = 8 << 20) -> bytes:
    """An LZ4 legacy frame of blocks made by ``lz4_compress_block``."""
    out = bytearray(struct.pack("<I", 0x184C2102))
    for start in range(0, len(data), block):
        payload = lz4_compress_block(data[start:start + block])
        out += struct.pack("<I", len(payload)) + payload
    return bytes(out)
