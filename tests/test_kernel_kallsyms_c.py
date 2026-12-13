"""kallsyms layout C (mainline 6.12) and 32-bit tables, as two Debian kernels under QEMU wrote them.

Synthetic tables only: the real captures are not part of the repository.
"""
import struct

from unbreakableforensics.kernel import kallsyms
from unbreakableforensics.kernel.memory import PhysicalMemory
from unbreakableforensics.lime import MemoryImage, write_lime

TOKENS = [b"_x"] + [bytes([i]) for i in range(1, 256)]  # token i is the byte i; token 0 is "_x"


def table_bytes(symbols, base, layout, word):
    """Lay out a table with each label aligned to ``word`` bytes and a ``word``-byte base, in the order of
    scripts/kallsyms.c: layout A (v6.1), B (v6.1.176 stable, seqs before the token table) or C (v6.12, offsets, base
    and seqs after the token index). Returns the bytes and where the "0" token is."""

    def pad(data):
        data += bytes(-len(data) % word)

    names, markers = bytearray(), []
    for i, (_address, letter, encoded) in enumerate(symbols):
        if i % 256 == 0:
            markers.append(len(names))
        text = letter.encode() + encoded
        names += bytes([len(text)]) + text
    offsets = struct.pack(f"<{len(symbols)}i", *[address - base for address, _, _ in symbols])
    order = sorted(range(len(symbols)), key=lambda i: symbols[i][2])
    seqs = b"".join(bytes([seq >> 16 & 0xFF, seq >> 8 & 0xFF, seq & 0xFF]) for seq in order)
    base_bytes = struct.pack("<Q" if word == 8 else "<I", base)
    out = bytearray(bytes(word))  # something before the table
    if layout in ("A", "B"):
        out += offsets
        pad(out)
        out += base_bytes
    out += struct.pack("<I", len(symbols))
    pad(out)
    out += names
    pad(out)
    out += struct.pack(f"<{len(markers)}I", *markers)
    pad(out)
    if layout == "B":
        out += seqs
        pad(out)
    table_at = len(out)
    index, table = [], bytearray()
    for token in TOKENS:
        index.append(len(table))
        table += token + b"\0"
    out += table
    pad(out)
    out += struct.pack("<256H", *index)
    if layout == "C":
        pad(out)
        out += offsets
        pad(out)
        out += base_bytes
        out += seqs
        pad(out)
    return bytes(out), table_at + index[0x30]


def symbols_from(base, count=600):
    """Unsigned offsets from the lowest address; names chosen so name order is not address order."""
    return [(base + 0x10 * i, "T" if i % 3 else "t", b"sym_%d" % (count - 1 - i)) for i in range(count)]


def decoded(table):
    return [(s.address, s.type, s.name) for s in table.symbols]


def expected(symbols):
    return [(a, letter, e.decode()) for a, letter, e in symbols]


def test_layout_c_is_read_with_its_offsets_base_and_seqs_after_the_token_index():
    base = 0xFFFF_E2D0_A1E0_0000
    symbols = symbols_from(base)
    blob, digit0 = table_bytes(symbols, base, "C", 8)
    table, reason = kallsyms.decode_with_reason(blob, digit0)
    assert reason is None
    assert (table.layout, table.word, table.num_syms, table.relative_base) == ("C", 8, 600, base)
    assert decoded(table) == expected(symbols)
    assert "kallsyms_seqs_of_names is a permutation of 0 to 599" in table.checks


def test_a_layout_c_table_is_not_taken_as_layout_a_with_a_base_read_from_before_the_count():
    # before layout C was read, a 6.12 table read as layout A with a base and offsets taken from
    # whatever lay before kallsyms_num_syms (here words that rise and fall)
    base = 0xFFFF_E2D0_A1E0_0000
    blob, digit0 = table_bytes(symbols_from(base), base, "C", 8)
    before = struct.pack("<1024I", *[(i * 0x9E3779B1) & 0xFFFF for i in range(1024)])
    data = before + blob
    found = kallsyms._token_table(data, digit0 + len(before))
    table_a, reason_a = kallsyms._layout_a(data, found[0], found[1], 0)
    assert table_a is None and "do not start at 0 and rise" in reason_a
    table, reason = kallsyms.decode_with_reason(data, digit0 + len(before))
    assert reason is None and table.layout == "C" and table.relative_base == base


def test_layout_a_refuses_unsigned_offsets_that_do_not_start_at_0_and_rise():
    base = 0xFFFF_FFC0_0800_0000
    blob, digit0 = table_bytes(symbols_from(base), base, "A", 8)
    damaged = bytearray(blob)
    struct.pack_into("<i", damaged, 8 + 4 * 10, 0x10 * 5)  # symbol 10 now sits below symbol 9
    table, reason = kallsyms.decode_with_reason(bytes(damaged), digit0)
    assert table is None and "do not start at 0 and rise" in reason


def test_32_bit_tables_are_read_with_4_byte_labels_in_each_layout():
    base = 0xC030_0000
    symbols = symbols_from(base, 300)
    for layout in ("A", "B", "C"):
        blob, digit0 = table_bytes(symbols, base, layout, 4)
        table, reason = kallsyms.decode_with_reason(blob, digit0)
        assert reason is None, (layout, reason)
        assert (table.layout, table.word, table.relative_base) == (layout, 4, base)
        assert decoded(table) == expected(symbols)


def test_a_32_bit_table_is_recovered_from_a_capture(tmp_path):
    # the cheap first check also tries 4-byte labels; before an earlier session it passed over every 32-bit table
    base = 0xC900_0000
    symbols = symbols_from(base, 300)
    blob, _digit0 = table_bytes(symbols, base, "B", 4)
    data = bytes(4096) + bytes(4) + blob  # the table starts 4 bytes past a page, as a 32-bit build may place it
    data += bytes(-len(data) % 4096) + bytes(4096)
    path = tmp_path / "k32.lime"
    write_lime(path, [(0x900_0000, data)])
    with PhysicalMemory(MemoryImage(path)) as memory:
        tables, reasons = kallsyms.recover_with_reasons(memory)
    assert reasons == [] and len(tables) == 1
    assert (tables[0].layout, tables[0].word) == ("B", 4) and decoded(tables[0]) == expected(symbols)
