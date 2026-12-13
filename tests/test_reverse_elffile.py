"""The functions a page of a pulled file covers (unbreakableforensics/reverse/elffile.py).
Hand-built ELF files only."""
import struct

from unbreakableforensics.reverse import elffile


def elf(functions, load=(0x1000, 0x401000, 0x3000), with_sections=True):
    """A 64-bit ELF: one PT_LOAD (file offset, address, size), a .symtab of FUNC symbols (address, size, name)
    and its .strtab."""
    strtab = b"\0" + b"".join(name.encode() + b"\0" for _a, _s, name in functions)
    symtab, at = bytearray(24), 1
    for address, size, name in functions:
        symtab += struct.pack("<IBBHQQ", at, 0x12, 0, 1, address, size)  # GLOBAL FUNC in section 1
        at += len(name) + 1
    sym_off = 0x4000
    str_off = sym_off + len(symtab)
    sh_off = (str_off + len(strtab) + 7) & ~7
    header = bytearray(64)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<QQ", header, 0x20, 64, sh_off if with_sections else 0)
    struct.pack_into("<HHHH", header, 0x36, 56, 1, 64, 4 if with_sections else 0)
    phdr = struct.pack("<IIQQQQQQ", 1, 5, load[0], load[1], load[1], load[2], load[2], 0x1000)
    body = bytearray(header + phdr)
    body += bytes(sym_off - len(body)) + symtab + strtab
    body += bytes(sh_off - len(body))
    sections = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                struct.pack("<IIQQQQIIQQ", 0, 1, 6, load[1], load[0], load[2], 0, 0, 16, 0),
                struct.pack("<IIQQQQIIQQ", 0, 2, 0, 0, sym_off, len(symtab), 3, 1, 8, 24),
                struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, str_off, len(strtab), 0, 0, 1, 0)]
    return bytes(body + (b"".join(sections) if with_sections else b""))


def test_a_very_long_symbol_name_is_cut_so_a_hostile_file_cannot_exhaust_memory():
    # release review of 10 December 2026, B3: a name ran to the next zero byte, however far
    data = elf([(0x401000, 0x10, "n" * 10_000), (0x401010, 0x10, "short")])
    names = sorted(name for _start, _end, name in elffile.read(data).functions)
    assert names == ["n" * elffile.MAX_NAME, "short"]


def test_a_page_is_named_by_every_function_it_overlaps_with_the_offset_into_each():
    data = elf([(0x401000, 0x800, "start_up"), (0x401800, 0x1000, "check_licence"), (0x403000, 0x10, "later")])
    symbols = elffile.read(data)
    assert symbols.table == ".symtab" and len(symbols.functions) == 3
    # file offset 0x1000 is address 0x401000: the page covers start_up and the first half of check_licence
    assert elffile.page_functions(symbols, 0x1000) == "start_up+0x0, check_licence+0x0 (from .symtab)"
    # the next page starts inside check_licence
    assert elffile.page_functions(symbols, 0x2000) == "check_licence+0x800 (from .symtab)"
    assert elffile.page_functions(symbols, 0x9000).startswith("not named: the page is outside")


def test_hostile_or_stripped_files_give_a_named_reason_not_a_name():
    assert elffile.read(b"not an elf").reason == "not an ELF file"
    assert elffile.read(b"\x7fELF\x01\x01" + bytes(60)).reason == "not a 64-bit little-endian ELF file"
    stripped = elffile.read(elf([(0x401000, 0x10, "f")], with_sections=False))
    assert stripped.reason.startswith("no section headers")
    assert elffile.page_functions(stripped, 0x1000).startswith("not named: no section headers")
    truncated = elf([(0x401000, 0x10, "f")])[:0x4010]
    assert elffile.read(truncated).functions == []


def test_rows_are_named_from_the_pulled_file_and_unpulled_files_say_so(tmp_path):
    local = tmp_path / "lib.so"
    local.write_bytes(elf([(0x401000, 0x2000, "hooked_here")]))
    rows = [{"file": "/data/app/x/lib/arm64/lib.so", "file_offset": 0x1000},
            {"file": "/system/lib64/other.so", "file_offset": 0}]
    named = elffile.name_rows(rows, {"/data/app/x/lib/arm64/lib.so": {"local": local}})
    assert named == 1
    assert rows[0]["functions"] == "hooked_here+0x0 (from .symtab)"
    assert rows[1]["functions"] == "not named: the file was not pulled"


def test_a_private_copy_is_shown_beside_the_pulled_file_at_the_same_offset(tmp_path):
    import types

    from unbreakableforensics.kernel import codepages

    original = bytes(range(256)) * 16
    patched = bytearray(original)
    patched[0x104:0x108] = b"\x00\x00\x20\xd4"  # a BRK instruction written over one word
    local = tmp_path / "lib.so"
    local.write_bytes(b"\0" * 0x1000 + original + b"tail")
    memory = types.SimpleNamespace(read=lambda pa, n: bytes(patched)[:n] if pa == 7 * 4096 else None)
    ctx = types.SimpleNamespace(memory=memory, shift=12, frame=4096)  # 4 KiB frames, as a real 4 KiB context
    rows = [{"file": "/lib.so", "file_offset": 0x1000, "pfn": 7, "state": codepages.COPY},
            {"file": "/lib.so", "file_offset": 0x2000, "pfn": 7, "state": codepages.COPY},
            {"file": "/other.so", "file_offset": 0, "pfn": 7, "state": codepages.COPY},
            {"file": "/lib.so", "file_offset": 0x1000, "pfn": 9, "state": codepages.COPY},
            {"file": "/lib.so", "file_offset": 0x1000, "pfn": 7, "state": codepages.WRONG_FILE}]
    assert codepages.diff_rows(ctx, rows, {"/lib.so": {"local": local}}) == 2
    assert rows[0]["bytes_differing"] == 4 and rows[0]["first_difference"] == "0x104"
    assert rows[0]["file_bytes"] == original[0x104:0x114].hex()
    assert rows[0]["ram_bytes"].startswith("000020d4")
    assert rows[1]["bytes_differing"] == 4  # the file's last 4 bytes against the copy's first 4
    assert rows[2]["bytes_differing"] == "not compared: the file was not pulled"
    assert rows[3]["bytes_differing"] == "not compared: the copied page is not in the image"
    assert "bytes_differing" not in rows[4]
