"""The ELF reader for images in memory (unbreakableforensics/reverse/elfmem.py)."""
import struct

import pytest

from unbreakableforensics.reverse import elfmem

BASE = 0x7A1C000000
STRINGS = b"\0libc.so\0liblog.so\0open\0hidden_init\0"
OFF = {"libc.so": 1, "liblog.so": 9, "open": 19, "hidden_init": 24}


def image(with_hash=True, machine=elfmem.EM_AARCH64, relocated_dynamic=False, symtab=0x1000, strtab=0x1800):
    """A shared object linked at 0, loaded at BASE: header, program headers, the symbol table before the string
    table (as linkers lay them out), hash at 0x1C00, dynamic at 0x2000."""
    memory = bytearray(0x3000)
    memory[0:4] = b"\x7fELF"
    memory[4], memory[5] = 2, 1
    struct.pack_into("<HH", memory, 16, elfmem.ET_DYN, machine)
    struct.pack_into("<Q", memory, 32, 64)            # e_phoff
    struct.pack_into("<HH", memory, 54, 56, 2)        # e_phentsize, e_phnum
    struct.pack_into("<IIQQQQQQ", memory, 64, elfmem.PT_LOAD, 5, 0, 0, 0, 0x3000, 0x3000, 0x1000)
    struct.pack_into("<IIQQQQQQ", memory, 120, elfmem.PT_DYNAMIC, 6, 0x2000, 0x2000, 0x2000, 0x100, 0x100, 8)
    memory[strtab:strtab + len(STRINGS)] = STRINGS
    symbols = [(0, 0, 0), (OFF["open"], elfmem.STB_GLOBAL << 4, elfmem.SHN_UNDEF),
               (OFF["hidden_init"], elfmem.STB_GLOBAL << 4, 12)]
    for i, (name, info, shndx) in enumerate(symbols):
        struct.pack_into("<IBBHQQ", memory, symtab + i * 24, name, info, 0, shndx, 0, 0)
    struct.pack_into("<II", memory, 0x1C00, 1, len(symbols))  # nbucket, nchain
    shift = BASE if relocated_dynamic else 0
    entries = [(elfmem.DT_NEEDED, OFF["libc.so"]), (elfmem.DT_NEEDED, OFF["liblog.so"]),
               (elfmem.DT_STRTAB, strtab + shift), (elfmem.DT_STRSZ, len(STRINGS)),
               (elfmem.DT_SYMTAB, symtab + shift), (elfmem.DT_SYMENT, 24)]
    if with_hash:
        entries.append((elfmem.DT_HASH, 0x1C00 + shift))
    for i, (tag, value) in enumerate(entries + [(elfmem.DT_NULL, 0)]):
        struct.pack_into("<qQ", memory, 0x2000 + i * 16, tag, value)
    return bytes(memory)


def reader(memory):
    def read_at(va, length):
        start = va - BASE
        if start < 0 or start + length > len(memory):
            return None
        return memory[start:start + length]
    return read_at


def test_needed_libraries_imports_and_exports_are_read():
    found = elfmem.read(reader(image()), BASE)
    assert found.kind == "shared object" and found.load_bias == BASE
    assert found.needed == ["libc.so", "liblog.so"]
    assert found.imports == ["open"] and found.exports == ["hidden_init"]
    assert found.symbol_count_basis == "DT_HASH chain count"


def test_without_dt_hash_the_count_is_estimated_and_says_so():
    found = elfmem.read(reader(image(with_hash=False)), BASE)
    assert found.imports == ["open"] and found.symbol_count_basis.startswith("estimated")
    # with the tables the other way round, nothing is guessed
    odd = elfmem.read(reader(image(with_hash=False, symtab=0x1800, strtab=0x1000)), BASE)
    assert odd.imports == [] and any("could not be found" in note for note in odd.notes)


def test_dynamic_addresses_already_relocated_are_read_too():
    found = elfmem.read(reader(image(relocated_dynamic=True)), BASE)
    assert found.needed == ["libc.so", "liblog.so"] and found.exports == ["hidden_init"]


def test_named_refusals():
    with pytest.raises(elfmem.ElfRefused) as caught:
        elfmem.read(reader(image(machine=40)), BASE)  # 32-bit ARM
    assert caught.value.code == "elf_not_arm64"
    with pytest.raises(elfmem.ElfRefused) as caught:
        elfmem.read(reader(b"\0" * 0x3000), BASE)
    assert caught.value.code == "elf_bad_header"
    cut = image()[:0x1F00]  # the dynamic segment is missing
    with pytest.raises(elfmem.ElfRefused) as caught:
        elfmem.read(reader(cut), BASE)
    assert caught.value.code == "elf_dynamic_not_present"
    no_phdrs = image()[:100]
    with pytest.raises(elfmem.ElfRefused) as caught:
        elfmem.read(reader(no_phdrs), BASE)
    assert caught.value.code == "elf_segment_outside_run"
