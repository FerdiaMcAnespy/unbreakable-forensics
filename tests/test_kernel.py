"""Tests for the kernel-structure analysis: BTF, kallsyms, page tables, region trees and ram-map helpers.

Every input here is built by the test itself in the layouts the Linux v6.1
sources describe, so these tests check the decoding logic. They are not a
substitute for checking the results against a real capture.
"""

import collections
import struct
import types

import pytest

from unbreakableforensics.cli import main
from unbreakableforensics.kernel import arch as arch_mod
from unbreakableforensics.kernel import btf as btf_mod
from unbreakableforensics.kernel import kallsyms, pages, rammap, tasks, vmalloc
from unbreakableforensics.kernel import profile as profile_mod
from unbreakableforensics.kernel.memory import PhysicalMemory, translate, user_mappings
from unbreakableforensics.kernel.profile import KernelProfile, ProfileError
from unbreakableforensics.lime import MemoryImage, write_lime

# --- BTF ----------------------------------------------------------------------


class BtfBuilder:
    """Write a small BTF blob in the layout of Documentation/bpf/btf.rst."""

    def __init__(self):
        self.strings = bytearray(b"\0")
        self.records = bytearray()
        self.count = 0

    def text(self, value):
        if not value:
            return 0
        offset = len(self.strings)
        self.strings += value.encode() + b"\0"
        return offset

    def add(self, name, kind, vlen, size_or_type, extra=b""):
        self.records += struct.pack("<III", self.text(name), (kind << 24) | vlen, size_or_type) + extra
        self.count += 1
        return self.count

    def int_type(self, name, size):
        return self.add(name, 1, 0, size, struct.pack("<I", size * 8))

    def pointer(self, target):
        return self.add("", 2, 0, target)

    def array(self, element, index, count):
        return self.add("", 3, 0, 0, struct.pack("<III", element, index, count))

    def struct_type(self, name, size, members, kind=4):
        extra = b"".join(struct.pack("<III", self.text(m), t, offset * 8) for m, t, offset in members)
        return self.add(name, kind, len(members), size, extra)

    def typedef(self, name, target):
        return self.add(name, 8, 0, target)

    def enum(self, name, values):
        extra = b"".join(struct.pack("<Ii", self.text(n), v) for n, v in values)
        return self.add(name, 6, len(values), 4, extra)

    def blob(self):
        header = struct.pack("<HBBIIIII", 0xEB9F, 1, 0, 24, 0, len(self.records), len(self.records), len(self.strings))
        return header + bytes(self.records) + bytes(self.strings)


def sample_btf():
    b = BtfBuilder()
    int_id = b.int_type("int", 4)  # 1
    long_id = b.int_type("long unsigned int", 8)  # 2
    char_id = b.int_type("char", 1)  # 3
    pid_t = b.typedef("pid_t", int_id)  # 4
    comm = b.array(char_id, int_id, 16)  # 5
    inner = b.struct_type("", 8, [("state", long_id, 0)], kind=5)  # 6, an anonymous union
    task = b.struct_type("task_struct", 48, [("", inner, 0), ("pid", pid_t, 8), ("comm", comm, 16), ("parent", 8, 32)])
    b.pointer(task)  # 8, refers back to type 7
    b.enum("pid_type", [("PIDTYPE_PID", 0), ("PIDTYPE_TGID", 1)])  # 9
    return b


def test_btf_types_offsets_and_sizes():
    parsed = btf_mod.parse(sample_btf().blob())
    assert len(parsed) == 9
    task = parsed.find("STRUCT", "task_struct")
    assert [m.name for m in task.members] == ["", "pid", "comm", "parent"]
    assert [m.bit_offset // 8 for m in task.members] == [0, 8, 16, 32]
    assert parsed.strip(4) == 1  # pid_t is an int
    assert (parsed.size_of(4), parsed.size_of(5), parsed.size_of(8)) == (4, 16, 8)
    assert dict(parsed.find("ENUM", "pid_type").values) == {"PIDTYPE_PID": 0, "PIDTYPE_TGID": 1}

    profile = KernelProfile(None, parsed, 0, "", [], None, {}, 0, b"")
    assert profile.offset("task_struct", "state") == 0  # found inside the anonymous union
    assert profile.offset("task_struct", "comm") == 16
    assert profile.size("task_struct") == 48
    assert profile.enum("pid_type")["PIDTYPE_TGID"] == 1
    with pytest.raises(ProfileError):
        profile.offset("task_struct", "no_such_field")
    with pytest.raises(ProfileError):
        profile.struct("mm_struct")


def test_btf_damage_is_refused_not_guessed():
    blob = sample_btf().blob()
    with pytest.raises(btf_mod.BtfError):
        btf_mod.parse(b"\0" + blob[1:])  # wrong magic
    with pytest.raises(btf_mod.BtfError):
        btf_mod.parse(blob[:-5])  # truncated
    unknown = BtfBuilder()
    unknown.add("x", 25, 0, 0)
    with pytest.raises(btf_mod.BtfError):
        btf_mod.parse(unknown.blob())
    dangling = BtfBuilder()
    dangling.pointer(5)
    with pytest.raises(btf_mod.BtfError):
        btf_mod.parse(dangling.blob())
    assert btf_mod.plausible_header(blob) is not None
    assert btf_mod.plausible_header(blob[:8] + struct.pack("<IIII", 4, 0, 0, 0)) is None


# --- kallsyms -------------------------------------------------------------------

TOKENS = [b"_x"] + [bytes([i]) for i in range(1, 256)]  # token i is the byte i; token 0 is "_x"


def kallsyms_layout(symbols, base, percpu=True, seqs=False):
    """Lay out a table in the order scripts/kallsyms.c (v6.1) writes it, each label aligned to 8 bytes.

    ``symbols`` holds (address, type letter, encoded name), the encoded name being token indices.
    With ``seqs`` the table is layout B (Android android14-6.1, mainline 6.2 and 6.3):
    kallsyms_seqs_of_names, 3 bytes per symbol, most significant first, follows the markers.
    Returns the bytes, where the "0" token is, where the token table starts and where the markers start.
    """

    def pad(data):
        data += bytes(-len(data) % 8)

    names, markers = bytearray(), []
    for i, (_address, letter, encoded) in enumerate(symbols):
        if i % 256 == 0:
            markers.append(len(names))
        text = letter.encode() + encoded
        names += bytes([len(text)]) + text
    if percpu:
        offsets = [address if address < base else base - 1 - address for address, _, _ in symbols]
    else:
        offsets = [address - base for address, _, _ in symbols]
    out = bytearray(struct.pack(f"<{len(offsets)}i", *offsets))
    pad(out)
    out += struct.pack("<Q", base)
    out += struct.pack("<I", len(symbols))
    pad(out)
    out += names
    pad(out)
    markers_at = len(out)
    out += struct.pack(f"<{len(markers)}I", *markers)
    pad(out)
    if seqs:
        order = sorted(range(len(symbols)), key=lambda i: (symbols[i][2].replace(b"\0", b"_x"), symbols[i][0]))
        for seq in order:
            out += bytes([seq >> 16 & 0xFF, seq >> 8 & 0xFF, seq & 0xFF])
        pad(out)
    table_at = len(out)
    index, table = [], bytearray()
    for token in TOKENS:
        index.append(len(table))
        table += token + b"\0"
    out += table
    pad(out)
    out += struct.pack("<256H", *index)
    return bytes(out), table_at + index[0x30], table_at, markers_at


BASE = 0xFFFF_FFFF_8100_0000


def sample_symbols():
    symbols = [(0x1000 + 8 * i, "D", b"cpu_var_%d" % i) for i in range(5)]  # per-CPU: absolute values
    symbols += [(BASE + 0x10 * i, "T" if i % 3 else "t", b"func_%d" % i) for i in range(594)]
    symbols.append((BASE + 0x10000, "T", b"\x001"))  # token 0 expands to "_x"
    return symbols


def expected(symbols):
    return [(a, letter, e.replace(b"\0", b"_x").decode()) for a, letter, e in symbols]


def test_kallsyms_decodes_absolute_percpu_tables():
    symbols = sample_symbols()
    blob, digit0, table_at, _ = kallsyms_layout(symbols, BASE)
    table = kallsyms.decode_at(blob, digit0, 0x10000)
    assert table is not None
    assert (table.num_syms, table.relative_base, table.absolute_percpu) == (600, BASE, True)
    assert table.token_table_address == 0x10000 + table_at
    assert [(s.address, s.type, s.name) for s in table.symbols] == expected(symbols)
    assert table.by_name()["_x1"].address == BASE + 0x10000
    assert table.system_map().splitlines()[0] == f"{0x1000:016x} D cpu_var_0"


def test_kallsyms_decodes_unsigned_offsets_and_two_markers():
    symbols = [(BASE + 0x20 * i, "t", b"s%d" % i) for i in range(300)]
    blob, digit0, _, _ = kallsyms_layout(symbols, BASE, percpu=False)
    table = kallsyms.decode_at(blob, digit0)
    assert table is not None and not table.absolute_percpu
    assert [(s.address, s.name) for s in table.symbols] == [(a, e.decode()) for a, _, e in symbols]


def test_kallsyms_refuses_a_table_whose_markers_do_not_match_the_names():
    blob, digit0, _, markers_at = kallsyms_layout(sample_symbols(), BASE)
    damaged = bytearray(blob)
    marker = struct.unpack_from("<I", damaged, markers_at + 4)[0]
    struct.pack_into("<I", damaged, markers_at + 4, marker + 1)
    assert kallsyms.decode_at(bytes(damaged), digit0) is None


def test_kallsyms_is_recovered_from_a_lime_capture(tmp_path):
    blob, _, table_at, _ = kallsyms_layout(sample_symbols(), BASE)
    data = bytes(4096) + blob + bytes(-len(blob) % 4096) + bytes(4096)
    path = tmp_path / "k.lime"
    write_lime(path, [(0x100000, data)])
    with PhysicalMemory(MemoryImage(path)) as memory:
        tables = kallsyms.recover(memory)
    assert len(tables) == 1
    assert tables[0].token_table_address == 0x101000 + table_at
    assert [(s.address, s.type, s.name) for s in tables[0].symbols] == expected(sample_symbols())


def arm64_symbols():
    """Unsigned offsets from the lowest address, as on arm64; names chosen so name order is not address order."""
    return [(BASE + 0x10 * i, "T" if i % 3 else "t", b"sym_%d" % (599 - i)) for i in range(600)]


def seqs_at(table_at, count):
    return table_at - (-(-3 * count // 8) * 8)


def test_kallsyms_layout_a_is_still_read_and_named_a():
    blob, digit0, _, _ = kallsyms_layout(sample_symbols(), BASE)
    table, reason = kallsyms.decode_with_reason(blob, digit0)
    assert reason is None and table.layout == "A" and table.seqs_address is None
    assert [(s.address, s.type, s.name) for s in table.symbols] == expected(sample_symbols())


def test_kallsyms_decodes_layout_b_with_seqs_of_names():
    symbols = arm64_symbols()
    blob, digit0, table_at, _ = kallsyms_layout(symbols, BASE, percpu=False, seqs=True)
    table, reason = kallsyms.decode_with_reason(blob, digit0, 0x10000)
    assert reason is None
    assert (table.layout, table.num_syms, table.absolute_percpu) == ("B", 600, False)
    assert table.seqs_address == 0x10000 + seqs_at(table_at, 600)
    assert [(s.address, s.type, s.name) for s in table.symbols] == expected(symbols)
    assert "kallsyms_seqs_of_names is a permutation of 0 to 599" in table.checks
    assert "names in kallsyms_seqs_of_names order rise in 599 of 599 adjacent pairs" in table.checks
    assert "the unsigned offsets start at 0 and never fall" in table.checks


def test_kallsyms_decodes_layout_b_with_absolute_percpu_offsets():
    blob, digit0, _, _ = kallsyms_layout(sample_symbols(), BASE, seqs=True)
    table = kallsyms.decode_at(blob, digit0)
    assert table is not None and table.layout == "B" and table.absolute_percpu
    assert [(s.address, s.type, s.name) for s in table.symbols] == expected(sample_symbols())


def test_the_layout_a_reading_finds_no_table_in_a_layout_b_table():
    # Structure only: why a decoder that expects the markers to end at the token table gives up.
    blob, digit0, table_at, _ = kallsyms_layout(arm64_symbols(), BASE, percpu=False, seqs=True)
    tokens = kallsyms._token_table(blob, digit0)[1]
    table, reason = kallsyms._layout_a(blob, table_at, tokens, 0)
    assert table is None and reason


def test_kallsyms_refuses_layout_b_whose_seqs_repeat_a_symbol():
    blob, digit0, table_at, _ = kallsyms_layout(arm64_symbols(), BASE, percpu=False, seqs=True)
    damaged = bytearray(blob)
    at = seqs_at(table_at, 600)
    damaged[at + 3:at + 6] = damaged[at:at + 3]
    table, reason = kallsyms.decode_with_reason(bytes(damaged), digit0)
    assert table is None
    assert "no layout fits" in reason and "more than once" in reason


def test_kallsyms_refuses_layout_b_whose_unsigned_offsets_fall():
    blob, digit0, _, _ = kallsyms_layout(arm64_symbols(), BASE, percpu=False, seqs=True)
    damaged = bytearray(blob)
    struct.pack_into("<I", damaged, 4 * 10, 0x10 * 5)  # symbol 10 now sits below symbol 9
    table, reason = kallsyms.decode_with_reason(bytes(damaged), digit0)
    assert table is None and "do not start at 0 and rise" in reason


def test_kallsyms_refuses_layout_b_whose_markers_do_not_match_the_names():
    blob, digit0, _, markers_at = kallsyms_layout(arm64_symbols(), BASE, percpu=False, seqs=True)
    damaged = bytearray(blob)
    marker = struct.unpack_from("<I", damaged, markers_at + 4)[0]
    struct.pack_into("<I", damaged, markers_at + 4, marker + 1)
    table, reason = kallsyms.decode_with_reason(bytes(damaged), digit0)
    assert table is None and "no layout fits" in reason


def ambiguous_kallsyms():
    """Bytes that read as a 2-symbol layout B table and also as a 257-symbol layout A table.

    The B table's seqs_of_names (1, 0) read as 32-bit words are 0x10000 then 0, which with
    the B marker before them is a rising marker run [0, 0x10000] for layout A. The A names
    are 256 names of 256 bytes (so name 256 starts at 0x10000) and one last name whose
    tokens are the B table itself, ending where the A markers start.
    """
    b_blob, b_digit0, b_table_at, _ = kallsyms_layout([(BASE, "T", b"b"), (BASE + 0x10, "T", b"a")], BASE,
                                                       percpu=False, seqs=True)
    assert b_blob[b_table_at - 8:b_table_at] == bytes([0, 0, 1, 0, 0, 0, 0, 0])
    head = bytearray(struct.pack("<257i", *range(257)))
    head += bytes(-len(head) % 8)
    head += struct.pack("<Q", BASE) + struct.pack("<I", 257) + bytes(4)
    for _ in range(256):
        head += bytes([(254 & 0x7F) | 0x80, 254 >> 7]) + b"T" + b"a" * 253
    last = b"Tzzzzzz" + b_blob[:b_table_at - 12]
    head += bytes([len(last)]) + last[:7]
    assert len(head) % 8 == 0
    return bytes(head) + b_blob, len(head) + b_digit0


def test_kallsyms_refuses_a_table_that_fits_both_layouts():
    blob, digit0 = ambiguous_kallsyms()
    table, reason = kallsyms.decode_with_reason(blob, digit0)
    assert table is None
    assert "fits more than one layout" in reason
    assert "layout A with 257 symbols" in reason and "layout B with 2 symbols" in reason
    assert kallsyms.decode_at(blob, digit0) is None


def test_damaged_kallsyms_tables_are_refused_never_a_crash():
    blob, digit0, table_at, _ = kallsyms_layout(arm64_symbols(), BASE, percpu=False, seqs=True)
    for cut in (8, 100, 2400, table_at - 600, table_at - 3, table_at):
        assert kallsyms.decode_at(blob[cut:], digit0 - cut) is None
    step = max(1, table_at // 97)
    for at in range(0, table_at, step):
        damaged = bytearray(blob)
        damaged[at:at + 4] = b"\xff\xff\xff\xff"
        kallsyms.decode_with_reason(bytes(damaged), digit0)  # any result, but no exception
    damaged = bytearray(blob)
    damaged[:table_at] = bytes(table_at)
    table, reason = kallsyms.decode_with_reason(bytes(damaged), digit0)
    assert table is None and "no layout fits" in reason


def test_layout_b_is_recovered_from_a_lime_capture_and_a_refusal_is_named(tmp_path):
    symbols = arm64_symbols()
    blob, _, table_at, _ = kallsyms_layout(symbols, BASE, percpu=False, seqs=True)
    data = bytes(4096) + blob + bytes(-len(blob) % 4096) + bytes(4096)
    path = tmp_path / "b.lime"
    write_lime(path, [(0x100000, data)])
    with PhysicalMemory(MemoryImage(path)) as memory:
        tables, reasons = kallsyms.recover_with_reasons(memory)
    assert reasons == [] and len(tables) == 1 and tables[0].layout == "B"
    assert tables[0].seqs_address == 0x101000 + seqs_at(table_at, 600)
    damaged = bytearray(data)
    at = 4096 + seqs_at(table_at, 600)
    damaged[at + 3:at + 6] = damaged[at:at + 3]
    path = tmp_path / "b-damaged.lime"
    write_lime(path, [(0x100000, bytes(damaged))])
    from unbreakableforensics.kernel import profile as profile_mod
    with PhysicalMemory(MemoryImage(path)) as memory:
        with pytest.raises(ProfileError, match="no complete kallsyms table found: a kallsyms token table was found at "
                                               "0x[0-9a-f]+ but no layout fits it"):
            profile_mod.build(memory)


# --- page tables ------------------------------------------------------------------


def test_page_table_walk_handles_4k_2m_and_1g_pages(tmp_path):
    image = bytearray(0x8000)

    def entry(table, index, value):
        struct.pack_into("<Q", image, table + index * 8, value)

    entry(0x1000, 0, 0x2000 | 0x67)  # top level slot 0 -> next table
    entry(0x1000, 1, 0x6000 | 0x67)  # slot 1 -> a table holding a 1 GiB page
    entry(0x1000, 300, 0x7000 | 0x63)  # kernel half: never listed as a user mapping
    entry(0x2000, 0, 0x3000 | 0x67)
    entry(0x3000, 0, 0x4000 | 0x67)
    entry(0x3000, 1, 0x200000 | 0xE7)  # 2 MiB page
    entry(0x4000, 5, 0x5000 | 0x67)  # 4 KiB page
    entry(0x4000, 6, 0x9000 | 0x66)  # not present
    entry(0x6000, 0, 0x4000_0000 | 0xE7)  # 1 GiB page
    entry(0x7000, 0, 0x5000 | 0x63)
    path = tmp_path / "pt.lime"
    write_lime(path, [(0, bytes(image))])
    with PhysicalMemory(MemoryImage(path)) as memory:
        assert translate(memory, 0x1000, 0x5123) == 0x5123
        assert translate(memory, 0x1000, 0x200456) == 0x200456
        assert translate(memory, 0x1000, (1 << 39) | 0x1234_5678) == 0x4000_0000 | 0x1234_5678
        assert translate(memory, 0x1000, 0x6000) is None
        assert translate(memory, 0x1000, 2 << 39) is None
        assert list(user_mappings(memory, 0x1000)) == [
            (0x5000, 0x5000, 4096), (0x200000, 0x200000, 1 << 21), (1 << 39, 0x4000_0000, 1 << 30)]


# --- region trees ------------------------------------------------------------------

PAGE_OFFSET = 0xFFFF_8880_0000_0000
TASK_FIELDS = ["tasks", "pid", "tgid", "comm", "mm", "real_parent", "cred", "thread_group", "__state",
               "exit_state", "start_boottime", "files"]
OFFSETS = {("task_struct", name): 8 * i for i, name in enumerate(TASK_FIELDS)}
OFFSETS.update({
    ("cred", "uid"): 4, ("mm_struct", "mm_mt"): 0, ("maple_tree", "ma_root"): 8,
    ("mm_struct", "start_stack"): 0x100, ("mm_struct", "start_brk"): 0x108, ("mm_struct", "brk"): 0x110,
    ("mm_struct", "arg_start"): 0x118, ("mm_struct", "arg_end"): 0x120, ("mm_struct", "pgd"): 0x128,
    ("vm_area_struct", "vm_start"): 0, ("vm_area_struct", "vm_end"): 8, ("vm_area_struct", "vm_mm"): 16,
    ("vm_area_struct", "vm_flags"): 32, ("vm_area_struct", "anon_name"): 40,
    ("vm_area_struct", "anon_vma_chain"): 72, ("vm_area_struct", "vm_file"): 112,
    ("anon_vma_chain", "same_vma"): 16, ("anon_vma_name", "name"): 4,
    ("files_struct", "fdt"): 32, ("fdtable", "max_fds"): 0, ("fdtable", "fd"): 8,
    ("file", "f_inode"): 32, ("inode", "i_mode"): 0,
})


def kva(offset):
    return PAGE_OFFSET + offset


class FakeProfile:
    def __init__(self, offsets=None, anon_form="struct"):
        self.offsets = OFFSETS if offsets is None else offsets
        self.anon_form = anon_form  # what vm_area_struct.anon_name points to: "struct" or "user_string"

    def offset(self, struct_name, field_path):
        return self.offsets[(struct_name, field_path)]

    def has_field(self, struct_name, field_path):
        try:
            self.offset(struct_name, field_path)
        except Exception:
            return False
        return True

    def has_type(self, name):
        return any(key[0] == name for key in self.offsets)

    def field_target(self, struct_name, field_path):
        if (struct_name, field_path) == ("vm_area_struct", "anon_name") and self.anon_form == "struct":
            return "anon_vma_name"
        return None

    def _pointee(self, struct_name, field_path):
        if (struct_name, field_path) == ("vm_area_struct", "anon_name") and self.anon_form == "user_string":
            return types.SimpleNamespace(kind="INT", name="char")
        return None


class FakeContext:
    """The parts of the analysis context the region code uses, over a flat buffer mapped at PAGE_OFFSET."""

    page_offset_base = PAGE_OFFSET
    memory = None
    arch = arch_mod.X86_64

    def __init__(self, size=1 << 20, offsets=None, anon_form="struct"):
        self.buffer = bytearray(size)
        self.p = FakeProfile(offsets, anon_form)

    def kva(self, va):
        pa = va - PAGE_OFFSET
        return pa if 0 <= pa < len(self.buffer) else None

    def read_kva(self, va, length):
        pa = self.kva(va)
        if pa is None or pa + length > len(self.buffer):
            return None
        return bytes(self.buffer[pa:pa + length])

    def u64(self, va):
        data = self.read_kva(va, 8)
        return None if data is None else struct.unpack("<Q", data)[0]

    def put(self, va, *values):
        struct.pack_into(f"<{len(values)}Q", self.buffer, self.kva(va), *values)

    def put_bytes(self, va, data):
        pa = self.kva(va)
        self.buffer[pa:pa + len(data)] = data

    def node(self, address, parent, pivots, slots, kind):
        """Write a maple node: parent, pivots, slots, and the metadata byte naming the last used slot."""
        self.put_bytes(address, bytes(256))
        npivots, slots_at, meta_at = (9, 80, 240) if kind == tasks.MAPLE_ARANGE_64 else (15, 128, 248)
        self.put(address, parent)
        if pivots:
            self.put(address + 8, *pivots)
        self.put(address + slots_at, *slots)
        self.buffer[self.kva(address + meta_at)] = len(slots) - 1


def leaf(node):
    return node | (tasks.MAPLE_LEAF_64 << 3) | 4


def child_parent(node, slot):
    return node | (slot << 3) | tasks.MAPLE_PARENT_RANGE64


MM = kva(0x1000)
TREE = MM  # mm_mt is the first field in this layout
ROOT, LEAF1, LEAF2, OTHER = kva(0x10000), kva(0x10100), kva(0x10200), kva(0x10300)
VMA_A, VMA_B, VMA_B2 = kva(0x20000), kva(0x20100), kva(0x20200)


def write_vma(ctx, at, start, end, mm=MM, live=True, chain=None):
    ctx.put(at, start, end, mm)
    ctx.put(at + 32, 0x73)
    head = at + 72
    if not live:
        ctx.put(head, 0x1234_5678_9ABC_DEF0, 0)  # what a free-list pointer leaves behind
    elif chain is None:
        ctx.put(head, head, head)  # empty list
    else:
        ctx.put(head, chain + 16, chain + 16)


def region_tree():
    """A root node with two leaves, each holding one region: the state a calm system would show."""
    ctx = FakeContext()
    ctx.put(TREE + 8, ROOT | (tasks.MAPLE_ARANGE_64 << 3) | 4 | 2)
    ctx.node(ROOT, TREE | 1, [0x7FFF], [leaf(LEAF1), leaf(LEAF2)], tasks.MAPLE_ARANGE_64)
    ctx.node(LEAF1, child_parent(ROOT, 0), [0x0FFF, 0x1FFF, 0x7FFF], [0, VMA_A, 0], tasks.MAPLE_LEAF_64)
    ctx.node(LEAF2, child_parent(ROOT, 1), [0x8FFF, 0x9FFF], [0, VMA_B, 0], tasks.MAPLE_LEAF_64)
    write_vma(ctx, VMA_A, 0x1000, 0x2000)
    write_vma(ctx, VMA_B, 0x9000, 0xA000)
    write_vma(ctx, VMA_B2, 0x9000, 0xB000)
    return ctx, tasks.TaskReader(ctx)


def counts(reader):
    return {"moved": reader.moved_nodes, "repaired": reader.repaired_nodes, "missing": reader.stale_nodes,
            "ambiguous": reader.ambiguous_nodes}


def test_region_tree_walk_reads_every_leaf():
    ctx, reader = region_tree()
    assert reader.vma_pointers(MM) == [VMA_A, VMA_B]
    assert counts(reader) == {"moved": 0, "repaired": 0, "missing": 0, "ambiguous": 0}


def test_a_freed_root_is_replaced_by_the_one_node_that_holds_the_tree_as_parent():
    ctx, reader = region_tree()
    new_root = kva(0x10400)
    ctx.put_bytes(ROOT, bytes(256))  # the old root was freed and its page copied after that
    ctx.node(new_root, TREE | 1, [0x7FFF], [leaf(LEAF1), leaf(LEAF2)], tasks.MAPLE_ARANGE_64)
    ctx.put(LEAF1, child_parent(new_root, 0))
    ctx.put(LEAF2, child_parent(new_root, 1))
    reader.node_index = {TREE | 1: [new_root]}
    assert reader.vma_pointers(MM) == [VMA_A, VMA_B]
    assert counts(reader) == {"moved": 0, "repaired": 1, "missing": 0, "ambiguous": 0}


def test_a_node_moved_under_a_newer_parent_in_the_same_tree_is_used():
    ctx, reader = region_tree()
    ctx.node(OTHER, TREE | 1, [0x7FFF], [leaf(LEAF1), leaf(LEAF2)], tasks.MAPLE_ARANGE_64)
    ctx.put(LEAF2, child_parent(OTHER, 1))
    assert reader.vma_pointers(MM) == [VMA_A, VMA_B]
    assert counts(reader) == {"moved": 1, "repaired": 0, "missing": 0, "ambiguous": 0}


def test_a_freed_leaf_with_one_replacement_is_repaired():
    ctx, reader = region_tree()
    replacement = kva(0x10500)
    ctx.put_bytes(LEAF2, bytes(256))
    ctx.node(replacement, child_parent(ROOT, 1), [0x8FFF, 0xAFFF], [0, VMA_B2, 0], tasks.MAPLE_LEAF_64)
    reader.node_index = {child_parent(ROOT, 1): [replacement]}
    assert reader.vma_pointers(MM) == [VMA_A, VMA_B2]
    assert counts(reader)["repaired"] == 1


def test_a_zeroed_node_is_reported_missing():
    ctx, reader = region_tree()
    ctx.put_bytes(LEAF2, bytes(256))
    assert reader.vma_pointers(MM) == [VMA_A]
    assert counts(reader)["missing"] == 1
    assert counts(reader)["ambiguous"] == 0


def test_a_dead_node_that_points_to_itself_is_reported_missing():
    ctx, reader = region_tree()
    ctx.put(LEAF2, LEAF2)  # a dead node points to itself
    assert reader.vma_pointers(MM) == [VMA_A]
    assert counts(reader)["missing"] == 1
    assert counts(reader)["ambiguous"] == 0


def test_a_node_whose_parent_is_in_another_tree_is_reported_missing():
    ctx, reader = region_tree()
    other_tree = kva(0x3000)
    ctx.node(OTHER, other_tree | 1, [0x7FFF], [leaf(LEAF1), leaf(LEAF2)], tasks.MAPLE_ARANGE_64)
    ctx.put(LEAF2, child_parent(OTHER, 0))
    assert reader.vma_pointers(MM) == [VMA_A]
    assert counts(reader)["missing"] == 1
    assert counts(reader)["ambiguous"] == 0


def test_a_freed_node_with_two_replacements_is_reported_missing_and_ambiguous():
    ctx, reader = region_tree()
    ctx.put_bytes(LEAF2, bytes(256))
    first, second = kva(0x10500), kva(0x10600)
    for node in (first, second):
        ctx.node(node, child_parent(ROOT, 1), [0x8FFF, 0x9FFF], [0, VMA_B, 0], tasks.MAPLE_LEAF_64)
    reader.node_index = {child_parent(ROOT, 1): [first, second]}
    assert reader.vma_pointers(MM) == [VMA_A]
    assert counts(reader)["missing"] == 1
    assert counts(reader)["ambiguous"] == 1


def test_plausible_nodes():
    ctx, _ = region_tree()
    assert tasks._plausible(ctx.read_kva(LEAF1, 256), tasks.MAPLE_LEAF_64, 0x7FFF)
    assert not tasks._plausible(ctx.read_kva(LEAF1, 256), tasks.MAPLE_LEAF_64, 0x1000)  # pivot beyond the range
    assert tasks._plausible(ctx.read_kva(ROOT, 256), tasks.MAPLE_ARANGE_64, (1 << 64) - 1)
    assert not tasks._plausible(bytes(256), tasks.MAPLE_LEAF_64, (1 << 64) - 1)  # nothing in it


# --- credentials -------------------------------------------------------------------

TASK = kva(0x40000)
CRED, OTHER_CRED = kva(0x41000), kva(0x42000)
REAL_CRED_OFFSET = 8 * len(TASK_FIELDS)
OLD_PROCESS_COLUMNS = ["pid", "ppid", "name", "uid", "state", "threads", "start_seconds", "kernel_thread", "regions",
                       "resident_pages", "only_this_process", "anon_pages", "file_pages", "open_files", "sockets",
                       "binder"]


def cred_btf(cap_layout):
    """A BTF profile holding ``struct cred`` and ``kernel_cap_t`` in one of three layouts.

    "two words" is Linux 6.1 (``__u32 cap[2]``), "one word" is Linux 6.3 onwards
    (``u64 val``) and "three words" is a layout the reader does not know.
    """
    b = BtfBuilder()
    u32 = b.int_type("unsigned int", 4)
    u64 = b.int_type("long long unsigned int", 8)
    if cap_layout == "two words":
        cap = b.struct_type("kernel_cap_struct", 8, [("cap", b.array(u32, u32, 2), 0)])
    elif cap_layout == "one word":
        cap = b.struct_type("", 8, [("val", u64, 0)])
    else:
        cap = b.struct_type("kernel_cap_struct", 12, [("cap", b.array(u32, u32, 3), 0)])
    cap_t = b.typedef("kernel_cap_t", cap)
    b.struct_type("cred", 80, [("uid", u32, 4), ("euid", u32, 20), ("cap_permitted", cap_t, 48),
                               ("cap_effective", cap_t, 64)])
    return KernelProfile(None, btf_mod.parse(b.blob()), 0, "", [], None, {}, 0, b"")


class CredProfile(FakeProfile):
    """Task offsets from the table above; cred and kernel_cap_t from a real BTF profile."""

    def __init__(self, cap_layout="two words"):
        super().__init__()
        self.real = cred_btf(cap_layout)
        self.btf = self.real.btf

    def offset(self, struct_name, field_path):
        if struct_name == "cred":
            return self.real.offset(struct_name, field_path)
        if (struct_name, field_path) == ("task_struct", "real_cred"):
            return REAL_CRED_OFFSET
        return super().offset(struct_name, field_path)

    def struct(self, name):
        return self.real.struct(name)


def write_cred(ctx, at, uid, euid, permitted=b"", effective=b""):
    ctx.put_bytes(at + 4, struct.pack("<I", uid))
    ctx.put_bytes(at + 20, struct.pack("<I", euid))
    ctx.put_bytes(at + 48, permitted)
    ctx.put_bytes(at + 64, effective)


def write_task(ctx, cred, real_cred):
    ctx.put_bytes(TASK + OFFSETS[("task_struct", "pid")], struct.pack("<i", 1234))
    ctx.put_bytes(TASK + OFFSETS[("task_struct", "comm")], b"app\0")
    ctx.put(TASK + OFFSETS[("task_struct", "cred")], cred)
    ctx.put(TASK + REAL_CRED_OFFSET, real_cred)


def cred_context(cap_layout="two words"):
    ctx = FakeContext()
    ctx.p = CredProfile(cap_layout)
    return ctx


def test_the_effective_user_id_is_read_beside_the_user_id():
    ctx = cred_context()
    write_cred(ctx, CRED, 10123, 0)
    write_task(ctx, CRED, CRED)
    process = tasks.TaskReader(ctx)._process(TASK)
    assert (process.pid, process.comm) == (1234, "app")
    assert process.uid == 10123
    assert process.euid == 0


def test_a_task_whose_real_cred_is_not_its_cred_is_flagged():
    ctx = cred_context()
    write_cred(ctx, CRED, 0, 0)
    write_cred(ctx, OTHER_CRED, 10123, 10123)
    write_task(ctx, CRED, OTHER_CRED)
    process = tasks.TaskReader(ctx)._process(TASK)
    assert process.real_cred_differs is True
    assert (process.uid, process.real_cred_uid) == (0, 10123)

    write_task(ctx, CRED, CRED)
    process = tasks.TaskReader(ctx)._process(TASK)
    assert process.real_cred_differs is False
    assert process.real_cred_uid == process.uid == 0


def test_a_null_real_cred_pointer_leaves_the_comparison_unknown():
    ctx = cred_context()
    write_cred(ctx, CRED, 10123, 10123)
    write_task(ctx, CRED, 0)
    process = tasks.TaskReader(ctx)._process(TASK)
    assert process.uid == 10123
    assert process.real_cred_differs is None
    assert process.real_cred_uid is None


def test_capabilities_are_read_from_two_32_bit_words():
    ctx = cred_context("two words")
    write_cred(ctx, CRED, 0, 0, permitted=struct.pack("<2I", 0x0000_3000, 0x1),
               effective=struct.pack("<2I", 0xFFFF_FFFF, 0x1FF))
    write_task(ctx, CRED, CRED)
    process = tasks.TaskReader(ctx)._process(TASK)
    assert process.cap_effective == 0x1FF_FFFF_FFFF  # cap[0] holds capabilities 0 to 31
    assert process.cap_permitted == 0x1_0000_3000


def test_capabilities_are_read_from_one_64_bit_word():
    ctx = cred_context("one word")
    write_cred(ctx, CRED, 0, 0, permitted=struct.pack("<Q", 0x20_0000_0400),
               effective=struct.pack("<Q", 0x1FF_FFFF_FFFF))
    write_task(ctx, CRED, CRED)
    process = tasks.TaskReader(ctx)._process(TASK)
    assert process.cap_effective == 0x1FF_FFFF_FFFF
    assert process.cap_permitted == 0x20_0000_0400


def test_a_capability_layout_the_reader_does_not_know_is_left_unknown():
    ctx = cred_context("three words")
    write_cred(ctx, CRED, 0, 0, permitted=b"\xff" * 12, effective=b"\xff" * 12)
    write_task(ctx, CRED, CRED)
    process = tasks.TaskReader(ctx)._process(TASK)
    assert process.cap_effective is None
    assert process.cap_permitted is None
    assert process.euid == 0  # the other fields are still read


def test_a_profile_without_the_credential_fields_leaves_them_unknown_not_zero():
    ctx = FakeContext()  # no cred.euid, task_struct.real_cred or kernel_cap_t
    write_cred(ctx, CRED, 10123, 10123, permitted=b"\xff" * 8, effective=b"\xff" * 8)
    write_task(ctx, CRED, CRED)
    process = tasks.TaskReader(ctx)._process(TASK)
    assert process.uid == 10123
    assert process.euid is None
    assert process.real_cred_differs is None
    assert process.real_cred_uid is None
    assert process.cap_effective is None
    assert process.cap_permitted is None


def test_processes_csv_appends_the_credential_columns_at_the_end():
    known = tasks.Process(1234, 1, "app", 10123, TASK, MM, euid=0, real_cred_differs=True, real_cred_uid=10123,
                          cap_effective=0x1FF_FFFF_FFFF, cap_permitted=0)
    unknown = tasks.Process(1235, 1, "other", 10124, TASK, MM)
    result = {"processes": [rammap._process_row(p, False, False) for p in (known, unknown)]}
    header, first, second = list(rammap.process_rows(result))
    assert header[:len(OLD_PROCESS_COLUMNS)] == OLD_PROCESS_COLUMNS
    credentials = slice(len(OLD_PROCESS_COLUMNS), len(OLD_PROCESS_COLUMNS) + 5)
    assert header[credentials] == ["euid", "real_cred_differs", "real_cred_uid", "cap_effective", "cap_permitted"]
    assert first[credentials] == [0, 1, 10123, "0x000001ffffffffff", "0x0000000000000000"]
    assert second[credentials] == ["", "", "", "", ""]
    # From 1.19.0 the per-process columns follow the credential columns; nothing is inserted before them.
    assert header[credentials.stop:] == ["parent_chain", "exe_path", "age_seconds", "uptime_basis", "found_by"]


def test_an_unreadable_pid_or_parent_pid_is_an_empty_cell_not_minus_one(tmp_path):
    import csv as csv_mod

    from unbreakableforensics import process_indicators

    ctx = cred_context()
    write_cred(ctx, CRED, 10123, 10123)
    write_task(ctx, CRED, CRED)
    # The parent pointer leads outside memory, so the parent's PID cannot be read.
    ctx.put(TASK + OFFSETS[("task_struct", "real_parent")], kva(len(ctx.buffer) + 0x1000))
    reader = tasks.TaskReader(ctx)
    orphan = reader._process(TASK)
    assert orphan.pid == 1234 and orphan.ppid is None
    # A task so close to the end of memory that its own PID field cannot be read.
    edge = kva(len(ctx.buffer) - 8)
    blank = reader._process(edge)
    assert blank.pid is None and blank.ppid is None

    result = {"processes": [rammap._process_row(p, False, False) for p in (orphan, blank)]}
    path = tmp_path / "processes.csv"
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv_mod.writer(handle)
        for row in rammap.process_rows(result):
            writer.writerow(row)
    with open(path, newline="", encoding="utf-8") as handle:
        rows = list(csv_mod.DictReader(handle))
    assert (rows[0]["pid"], rows[0]["ppid"]) == ("1234", "")
    assert (rows[1]["pid"], rows[1]["ppid"]) == ("", "")
    assert "-1" not in (rows[0]["ppid"], rows[1]["pid"], rows[1]["ppid"])

    # An unknown parent is not a missing parent, so no rule fires on it.
    checked = process_indicators.check(process_indicators.from_table(rammap.process_rows(result)))
    assert all(hit["pid"] != -1 and hit["ppid"] != -1 for hit in checked["rows"])
    assert not any("parent" in hit["rule"] for hit in checked["rows"])


class FakePages:
    shift = 12  # 4 KiB frames, as a real page map of a 4 KiB kernel records

    def __init__(self, slab_of):
        self.slab_of = slab_of


def test_regions_are_chosen_in_order_of_trust():
    ctx = FakeContext()
    reader = tasks.TaskReader(ctx)
    chain = kva(0x30000)  # an object in the anon_vma_chain cache
    reader.pm = FakePages({0x30: "avc cache"})
    reader.avc_caches = {"avc cache"}
    a, b, f = kva(0x20000), kva(0x20100), kva(0x20200)  # reached through the tree
    c, d, e, g, h, i = (kva(0x21000 + 0x100 * n) for n in range(6))  # only in the object cache
    write_vma(ctx, a, 0x1000, 0x3000)
    write_vma(ctx, b, 0x9000, 0xA000, live=False)
    write_vma(ctx, f, 0xB000, 0xC000, live=False)
    write_vma(ctx, c, 0x5000, 0x6000, chain=chain)
    write_vma(ctx, d, 0x7000, 0x8000, live=False)
    write_vma(ctx, e, 0x2000, 0x4000)  # live, but overlaps a
    write_vma(ctx, g, 0xB000, 0xC000)
    write_vma(ctx, h, 0xD000, 0xE000, mm=kva(0x5000))  # belongs to another process now
    write_vma(ctx, i, 0xF000, 0xE000)  # ends before it starts
    reader.vma_pointers = lambda mm: [a, b, f]
    reader.vma_index = {MM: [a, b, f, c, d, e, g, h, i]}
    process = tasks.Process(1, 0, "app", 10000, kva(0x40000), MM)
    regions = reader.regions(MM, None, process)
    assert [(r.start, r.source) for r in regions] == [
        (0x1000, "tree"), (0x5000, "object cache"), (0x9000, "tree, object freed"), (0xB000, "object cache")]
    assert [(r.start, r.source) for r in process.earlier_regions] == [(0x7000, "freed object"), (0xB000, "freed object")]
    assert (reader.cache_regions_added, reader.cache_regions_overlapping, reader.tree_regions_freed,
            reader.freed_region_objects, reader.rejected_vmas) == (2, 1, 1, 2, 2)
    assert (process.regions_in_tree, process.regions_in_object_cache, process.regions_in_both,
            process.regions_added_from_cache) == (3, 9, 3, 2)


def test_region_names_follow_proc_maps_and_damage_is_marked():
    ctx = FakeContext()
    reader = tasks.TaskReader(ctx)
    write_vma(ctx, VMA_A, 0x1000, 0x2000)
    ctx.put(VMA_A + 40, kva(0x40000))
    ctx.put_bytes(kva(0x40004), b"dalvik-main space\0")
    assert reader._region_name(VMA_A, MM, 0x1000, 0x2000, None) == ("[anon:dalvik-main space]", False)
    ctx.put_bytes(kva(0x40104), b"bionic\xc7\x5calloc\0")
    assert reader._name(kva(0x40104)) == ("bionic\\xc7\\x5calloc (damaged)", True)
    ctx.put(MM + 0x108, 0x1000, 0x1800)  # start_brk and brk inside the region
    assert reader._region_name(VMA_A, MM, 0x1000, 0x2000, None) == ("[heap]", False)


class FakeUserArch:
    """Translates only the user addresses it was given; anything else is unmapped."""

    user_space_end = 1 << 47

    def __init__(self, mapping):
        self.mapping = mapping  # user virtual page -> physical page
        self.seen = []

    def translate(self, memory, root_pa, va):
        self.seen.append((root_pa, va))
        page = self.mapping.get(va & ~0xFFF)
        return None if page is None else page | (va & 0xFFF)


class FakeUserMemory:
    def __init__(self, pages):
        self.pages = pages  # physical page -> bytes of one page

    def read(self, pa, length):
        page = self.pages.get(pa & ~0xFFF)
        if page is None:
            raise ValueError("unmapped")
        return page[pa & 0xFFF:(pa & 0xFFF) + length]


def user_name_context():
    ctx = FakeContext(offsets=OFFSETS_515, anon_form="user_string")
    ctx.put(MM + 0x128, kva(0x7000))  # pgd
    page = bytearray(4096)
    page[0x20:0x2E] = b"scudo:primary\0"
    page[0xFF8:0x1000] = b"split-na"  # a name that runs on into the next page
    ctx.memory = FakeUserMemory({0x300000: bytes(page), 0x301000: b"me\0" + bytes(4093)})
    ctx.arch = FakeUserArch({0x7F00000000: 0x300000, 0x7F00001000: 0x301000})
    return ctx


def test_user_pointer_region_name_is_read_through_the_process_page_tables():
    ctx = user_name_context()
    reader = tasks.TaskReader(ctx)
    assert reader.shape["anon_name"] == "user_string"
    write_vma(ctx, VMA_A, 0x1000, 0x2000)
    ctx.put(VMA_A + 40, 0x7F00000020)
    assert reader._region_name(VMA_A, MM, 0x1000, 0x2000, None) == ("[anon:scudo:primary]", False)
    assert ctx.arch.seen[0] == (0x7000, 0x7F00000020)  # this process's own table root
    ctx.put(VMA_A + 40, 0x7F00000FF8)
    assert reader._region_name(VMA_A, MM, 0x1000, 0x2000, None) == ("[anon:split-name]", False)


def test_user_pointer_with_an_android_tag_in_the_top_byte_is_read_untagged():
    ctx = user_name_context()
    reader = tasks.TaskReader(ctx)
    write_vma(ctx, VMA_A, 0x1000, 0x2000)
    ctx.put(VMA_A + 40, 0xB400007F00000020)
    assert reader._region_name(VMA_A, MM, 0x1000, 0x2000, None) == ("[anon:scudo:primary]", False)
    assert ctx.arch.seen[0] == (0x7000, 0x7F00000020)


def test_user_pointer_region_name_is_never_read_as_a_kernel_address():
    ctx = user_name_context()
    reader = tasks.TaskReader(ctx)
    write_vma(ctx, VMA_A, 0x1000, 0x2000)
    ctx.put_bytes(kva(0x40000), b"kernel text\0")
    ctx.put(VMA_A + 40, kva(0x40000))  # a kernel address in a user-string field
    assert reader._region_name(VMA_A, MM, 0x1000, 0x2000, None) == ("[anon:name not readable]", False)
    ctx.put(VMA_A + 40, 0x7F00005000)  # a user address that is not resident
    assert reader._region_name(VMA_A, MM, 0x1000, 0x2000, None) == ("[anon:name not readable]", False)
    assert all(va < 1 << 47 for _, va in ctx.arch.seen)


def test_region_without_anon_name_support_has_no_name_field():
    offsets = {key: value for key, value in OFFSETS_515.items() if key[1] != "anon_name"}
    ctx = FakeContext(offsets=offsets, anon_form=None)
    reader = tasks.TaskReader(ctx)
    assert reader.shape["anon_name"] is None and reader.o["anon_name"] is None
    write_vma(ctx, VMA_A, 0x1000, 0x2000)
    assert reader._region_name(VMA_A, MM, 0x1000, 0x2000, None) == ("", False)


# --- ram-map helpers -------------------------------------------------------------------


def test_paths_that_could_identify_someone_are_withheld_by_default():
    assert rammap.disclose_path(None, False) == ""
    bugle = "/data/data/com.google.android.apps.messaging/databases/bugle_db"
    assert rammap.disclose_path(bugle, False) == bugle
    assert rammap.disclose_path("/storage/emulated/0/DCIM/holiday.jpg", False) == "/storage/emulated/0/[name withheld]"
    assert rammap.disclose_path("/data/user/0/app/files/IMG_20261106_120000.jpg", False) == \
        "/data/user/0/app/files/[name withheld]"
    assert rammap.disclose_path("/data/user/0/app/files/someone@example.com.db", False) == \
        "/data/user/0/app/files/[name withheld]"
    assert rammap.disclose_path("/storage/emulated/0/DCIM/holiday.jpg", True) == "/storage/emulated/0/DCIM/holiday.jpg"


def test_hits_file_keeps_addresses_but_not_the_values_found(tmp_path):
    path = tmp_path / "hits.csv"
    path.write_text("pattern,category,encoding,address_hex,address,value\n"
                    "lrsms_token,sms,utf-8,'0x1000,4096,LRSMS SECRET-1\n"
                    "lrsms_token,sms,utf-16le,0x2001,,LRSMS SECRET-2\n"
                    "lrsms_token,sms,utf-8,,zz,LRSMS SECRET-3\n", encoding="utf-8")
    hits = rammap.read_hits(path)
    assert [hit["address"] for hit in hits] == [4096, 0x2001]
    assert all(set(hit) == {"address", "pattern", "category", "encoding"} for hit in hits)
    assert "SECRET" not in repr(hits)


def test_located_hits_are_written_one_row_each():
    owner = {"pid": 7, "process": "app", "virtual_address": 0x7000234, "region": "/data/x.db"}
    result = {"hits": {"rows": [
        {"address": 0x1234, "pattern": "p", "category": "sms", "encoding": "utf-8", "class": "file",
         "detail": "/data/x.db", "file_offset": 0x234, "owners": [owner, dict(owner), dict(owner, pid=9)]},
        {"address": 0x5000, "pattern": "p", "category": "sms", "encoding": "utf-8", "class": "free_buddy",
         "detail": "", "file_offset": None, "owners": []},
    ]}}
    rows = list(rammap.hit_rows(result))
    assert rows[0][0] == "address" and len(rows) == 3
    assert rows[1] == ["0x1234", "p", "sms", "utf-8", "file", "/data/x.db", 0x234, 2, "7 app", "0x7000234", "/data/x.db"]
    assert rows[2][6:] == ["", 0, "", "", ""]


def test_ram_map_refuses_kernels_it_has_not_been_checked_against():
    class Profile:
        banner = b"Linux version 6.1.23-android14 (build@host) #1 SMP PREEMPT\n\0"
        symbols = {"init_top_pgt": 1}

    rammap.supported(Profile)
    Profile.banner = b"Linux version 6.13.1-android17 (build@host) #1 SMP PREEMPT\n\0"
    with pytest.raises(ProfileError, match="6.13.1"):
        rammap.supported(Profile)
    Profile.banner = b"Linux version 6.1.23-android14 (build@host) #1 SMP PREEMPT\n\0"
    Profile.symbols = {}  # an arm64 kernel has no init_top_pgt
    with pytest.raises(ProfileError):
        rammap.supported(Profile)


def test_vmalloc_callers_are_grouped_by_purpose():
    assert vmalloc.caller_group("copy_process+0x2a5/0x1c60") == "kernel thread stacks"
    assert vmalloc.caller_group("dup_task_struct+0x3c/0x4a0") == "kernel thread stacks"
    assert vmalloc.caller_group("disksize_store+0x40/0x120 [zram]") == "zram tables"
    assert vmalloc.caller_group("some_driver_init+0x10/0x40") == "some_driver_init"
    assert vmalloc.caller_group("") == "unknown"


# --- commands ------------------------------------------------------------------------


def test_kernel_commands_explain_an_image_without_kernel_tables(tmp_path, capsys):
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(64 * 1024))])
    for command, extra in (("profile", []), ("ram-map", ["--quiet"])):
        out = tmp_path / command
        assert main([command, str(image), "--out", str(out), *extra]) == 1, command
        error = capsys.readouterr().err
        assert "no complete kallsyms table found" in error and "scan, survey, sms" in error
        assert "failed" in (out / "case_log.jsonl").read_text(encoding="utf-8")


def test_ram_map_checks_its_inputs_before_writing_anything(tmp_path, capsys):
    image = tmp_path / "plain.lime"
    write_lime(image, [(0x100000, bytes(4096))])
    busy = tmp_path / "busy"
    busy.mkdir()
    (busy / "notes.txt").write_text("earlier run", encoding="utf-8")
    assert main(["ram-map", str(image), "--out", str(busy)]) == 2
    assert "already holds files" in capsys.readouterr().err
    assert [path.name for path in busy.iterdir()] == ["notes.txt"]
    fresh = tmp_path / "fresh"
    assert main(["ram-map", str(image), "--out", str(fresh), "--hits", str(tmp_path / "missing.csv")]) == 2
    assert "cannot read the hits file" in capsys.readouterr().err
    assert not fresh.exists()


# --- architecture ------------------------------------------------------------------


def test_the_architecture_is_told_from_symbols_only_one_architecture_defines():
    assert arch_mod.detect({"init_top_pgt": 1, "init_task": 2}) is arch_mod.X86_64
    assert arch_mod.detect({"swapper_pg_dir": 1, "idmap_pg_dir": 2}) is arch_mod.ARM64
    assert arch_mod.detect({"swapper_pg_dir": 1, "idmap_pgd": 2}) is arch_mod.ARM32_UNDECIDED
    assert not arch_mod.ARM32_UNDECIDED.walker  # no walk until the configuration names one
    assert arch_mod.detect({"swapper_pg_dir": 1}) is arch_mod.UNKNOWN  # not enough to tell
    assert arch_mod.detect({}) is arch_mod.UNKNOWN


def test_architectures_without_a_page_table_walker_refuse_instead_of_guessing():
    for arch in (arch_mod.ARM64, arch_mod.UNKNOWN):
        assert not arch.walker
        with pytest.raises(arch_mod.ArchitectureError, match=arch.name):
            arch.translate(None, 0, 0)
        with pytest.raises(arch_mod.ArchitectureError, match=arch.name):
            list(arch.user_mappings(None, 0))


def test_the_page_table_check_is_recorded_as_not_passed_when_there_is_no_walker():
    from unbreakableforensics.kernel.profile import page_table_check

    profile = KernelProfile(None, None, 0, "", [], None, {"init_task": 0x1000}, 0, b"", arch=arch_mod.ARM64)
    check = page_table_check(profile)
    assert check.name == "kernel_page_tables_agree" and not check.passed
    assert "arm64" in check.detail and "39-bit or 48-bit" in check.detail  # neither size agreed
    unknown = KernelProfile(None, None, 0, "", [], None, {"init_task": 0x1000}, 0, b"", arch=arch_mod.UNKNOWN)
    check = page_table_check(unknown)
    assert not check.passed and "unknown" in check.detail and "not implemented" in check.detail


def test_the_page_table_check_compares_the_walk_with_the_kernel_image_offset(tmp_path):
    from unbreakableforensics.kernel.profile import page_table_check

    image = bytearray(0x6000)
    offset = 0xFFFF_FFFF_8000_0000  # kernel image virtual minus physical, as on x86_64
    va = offset + 0x5000
    for table, index, value in ((0x1000, (va >> 39) & 0x1FF, 0x2000), (0x2000, (va >> 30) & 0x1FF, 0x3000),
                                (0x3000, (va >> 21) & 0x1FF, 0x4000), (0x4000, (va >> 12) & 0x1FF, 0x5000)):
        struct.pack_into("<Q", image, table + index * 8, value | 0x63)
    path = tmp_path / "pt.lime"
    write_lime(path, [(0, bytes(image))])
    with PhysicalMemory(MemoryImage(path)) as memory:
        symbols = {"init_top_pgt": offset + 0x1000, "init_task": va}
        good = KernelProfile(memory, None, 0, "", [], None, symbols, offset, b"", arch=arch_mod.X86_64)
        assert page_table_check(good).passed
        moved = KernelProfile(memory, None, 0, "", [], None, dict(symbols, init_task=va + 0x1000), offset, b"",
                              arch=arch_mod.X86_64)
        assert not page_table_check(moved).passed  # the tables say otherwise: recorded, not hidden


def test_page_table_walks_ignore_flag_bits_and_skip_tables_outside_the_image(tmp_path):
    image = bytearray(0x5000)
    nx = 1 << 63
    struct.pack_into("<Q", image, 0x1000, 0x2000 | 0x67)
    struct.pack_into("<Q", image, 0x1000 + 8, 0x40_0000_0000 | 0x67)  # next table is not in the image
    struct.pack_into("<Q", image, 0x2000, 0x3000 | 0x67)
    struct.pack_into("<Q", image, 0x3000, 0x4000 | 0x67)
    struct.pack_into("<Q", image, 0x4000 + 8, nx | 0x4000 | 0x67)  # no-execute bit must not reach the address
    path = tmp_path / "pt.lime"
    write_lime(path, [(0, bytes(image))])
    with PhysicalMemory(MemoryImage(path)) as memory:
        assert translate(memory, 0x1000, 0x1ABC) == 0x4ABC
        assert translate(memory, 0x1000, (1 << 39) | 0x10) is None
        assert list(user_mappings(memory, 0x1000)) == [(0x1000, 0x4000, 4096)]


def test_ram_map_refuses_a_profile_whose_checks_did_not_all_pass():
    from unbreakableforensics.kernel.profile import Check

    class Profile:
        banner = b"Linux version 6.1.23-android14 (build@host) #1 SMP PREEMPT\n\0"
        symbols = {"init_top_pgt": 1}
        arch = arch_mod.X86_64
        checks = [Check("btf_parses", True, ""), Check("kernel_page_tables_agree", False, "")]

    with pytest.raises(ProfileError, match="kernel_page_tables_agree"):
        rammap.supported(Profile)
    Profile.checks = [Check("btf_parses", True, "")]
    rammap.supported(Profile)
    Profile.arch = arch_mod.ARM64
    with pytest.raises(ProfileError, match="on arm64"):
        rammap.supported(Profile)
    Profile.arch = arch_mod.ARM64_48  # 48-bit arm64 is handled now
    rammap.supported(Profile)


# --- arm64 (synthetic page tables only; not validated against a phone capture) ---------


def _arm64_map(image, base_pa, root, va, target_pa, va_bits=39, tables=(), block_level=None):
    """Write table descriptors from ``root`` down to a page (or block) for ``va``. Synthetic."""
    levels = range(4 - (3 if va_bits == 39 else 4), 4)
    table = root
    spare = list(tables)
    for level in levels:
        index = (va >> (39 - 9 * level)) & 0x1FF
        at = table - base_pa + index * 8
        if level == block_level:
            struct.pack_into("<Q", image, at, target_pa | 0x701)  # block: valid, bit 1 clear
            return
        if level == 3:
            struct.pack_into("<Q", image, at, target_pa | 0x703 | (1 << 54))  # page, with UXN set
            return
        existing = struct.unpack_from("<Q", image, at)[0]
        if existing & 3 == 3:
            table = existing & 0x0000_FFFF_FFFF_F000
            continue
        nxt = spare.pop(0)
        struct.pack_into("<Q", image, at, nxt | 3)
        table = nxt


def test_synthetic_arm64_walks_39_and_48_bit_tables_and_clears_pointer_tags(tmp_path):
    base = 0x4000_0000
    image = bytearray(0x10000)
    va = 0xFFFF_FFC0_0800_5123
    _arm64_map(image, base, base + 0x1000, va, base + 0x9000, 39, (base + 0x2000, base + 0x3000))
    va48 = 0xFFFF_8000_1000_2010
    _arm64_map(image, base, base + 0x4000, va48, base + 0xA000, 48, (base + 0x5000, base + 0x6000, base + 0x7000))
    path = tmp_path / "arm64.lime"
    write_lime(path, [(base, bytes(image))])
    with PhysicalMemory(MemoryImage(path)) as memory:
        assert arch_mod.ARM64_39.translate(memory, base + 0x1000, va) == base + 0x9123
        tagged = (va & ~(0xFF << 56)) | (0xF2 << 56)  # a top-byte tag, as with tagged pointers
        assert arch_mod.ARM64_39.translate(memory, base + 0x1000, tagged) == base + 0x9123
        assert arch_mod.ARM64_39.translate(memory, base + 0x1000, va + 0x1000) is None  # invalid entry
        assert arch_mod.ARM64_48.translate(memory, base + 0x4000, va48) == base + 0xA010
        assert arch_mod.ARM64_48.translate(memory, base + 0x1000, va) is None  # wrong size does not agree
    with pytest.raises(arch_mod.ArchitectureError, match="not decided"):
        arch_mod.ARM64.translate(None, 0, 0)


def test_synthetic_arm64_user_mappings_report_pages_and_blocks(tmp_path):
    base = 0x4000_0000
    image = bytearray(0x8000)
    _arm64_map(image, base, base + 0x1000, 0x7F_0000_3000, base + 0x6000, 39, (base + 0x2000, base + 0x3000))
    _arm64_map(image, base, base + 0x1000, 0x40_0000_0000, 0x8000_0000, 39, (base + 0x4000,), block_level=2)
    path = tmp_path / "arm64u.lime"
    write_lime(path, [(base, bytes(image))])
    with PhysicalMemory(MemoryImage(path)) as memory:
        found = sorted(arch_mod.ARM64_39.user_mappings(memory, base + 0x1000))
        located = sorted(arch_mod.ARM64_39.user_mappings(memory, base + 0x1000, with_entry=True))
        # each fourth item is where the descriptor sits: reading it back gives the mapped address
        descriptors = [memory.u64(entry) & 0x0000_FFFF_FFFF_F000 for _va, _pa, _size, entry in located]
    assert found == [(0x40_0000_0000, 0x8000_0000, 1 << 21), (0x7F_0000_3000, base + 0x6000, 4096)]
    assert [item[:3] for item in located] == found
    assert descriptors == [0x8000_0000, base + 0x6000]


def test_arm64_direct_map_follows_the_linux_6_1_definitions():
    class Profile:
        def u64_symbol(self, name):
            assert name == "memstart_addr"
            return 0x8000_0000

    direct = arch_mod.ARM64_39.direct_map(Profile())
    assert direct.page_offset == 0xFFFF_FF80_0000_0000  # -(1 << 39)
    assert direct.to_phys(0xFFFF_FF80_0000_1234, 1 << 30) == 0x8000_1234
    assert direct.pfn_to_virt(0x80001) == 0xFFFF_FF80_0000_1000
    # vmemmap = VMEMMAP_START - (memstart_addr >> 12) pages of 64 bytes; VMEMMAP_START = -(1 << 33)
    assert direct.vmemmap_base + 0x80000 * 64 == 0xFFFF_FFFE_0000_0000


def test_a_saved_kallsyms_file_is_read_and_unusable_ones_are_refused():
    table = kallsyms.parse_text("ffffffc008000000 T _text\nffffffc008001000 D init_task\n"
                                "ffffffc009000000 t helper\t[some_module]\n")
    assert [s.name for s in table.symbols] == ["_text", "init_task"] and table.module_symbols_skipped == 1
    with pytest.raises(kallsyms.KallsymsFileError, match="kptr_restrict"):
        kallsyms.parse_text("0000000000000000 T _text\n0000000000000000 D init_task\n")
    with pytest.raises(kallsyms.KallsymsFileError, match="not 'address type name'"):
        kallsyms.parse_text("ffffffc008000000 T _text\nnot a symbol line at all here\n")


def synthetic_arm64_capture(tmp_path, voffset_ok=True, va_bits=39):
    """A synthetic arm64 image with matching kallsyms and BTF files. Not a real kernel."""
    from unbreakableforensics.kernel import profile as profile_mod

    base = 0x4000_0000
    text_va = 0xFFFF_FFC0_0800_0000 if va_bits == 39 else 0xFFFF_8000_0800_0000
    offset = text_va - base
    blob = sample_btf().blob()
    image = bytearray(0x10000)
    layout = {"_text": 0, "swapper_pg_dir": 0x1000, "idmap_pg_dir": 0x4000, "init_task": 0x5000,
              "linux_banner": 0x6000, "kimage_voffset": 0x7000, "__start_BTF": 0x8000}
    image[0x5000 + 16:0x5000 + 26] = b"swapper/0\0"
    image[0x6000:0x6020] = b"Linux version 6.1.0-synthetic \0\0"
    struct.pack_into("<Q", image, 0x7000, offset if voffset_ok else offset + 0x1000)
    image[0x8000:0x8000 + len(blob)] = blob
    spare = (base + 0x2000, base + 0x3000) if va_bits == 39 else (base + 0x2000, base + 0x3000, base + 0x9000)
    _arm64_map(image, base, base + 0x1000, text_va + 0x5000, base + 0x5000, va_bits, spare)
    path = tmp_path / "arm64-synthetic.lime"
    write_lime(path, [(base, bytes(image))])
    symbols = {name: text_va + at for name, at in layout.items()}
    symbols["__stop_BTF"] = symbols["__start_BTF"] + len(blob)
    text = "".join(f"{va:016x} {'T' if name == '_text' else 'D'} {name}\n" for name, va in symbols.items())
    return path, text, blob, offset, profile_mod


def test_synthetic_arm64_profile_from_saved_files_passes_every_check(tmp_path):
    path, text, blob, offset, profile_mod = synthetic_arm64_capture(tmp_path)
    with PhysicalMemory(MemoryImage(path)) as memory:
        with pytest.raises(ProfileError, match="kallsyms"):
            profile_mod.build(memory)  # without the files the image search finds no table
        profile = profile_mod.build(memory, text, blob)
        assert profile.arch is arch_mod.ARM64_39 and profile.image_offset == offset
        assert {c.name: c.passed for c in profile.checks} == {
            "btf_parses": True, "kallsyms_unique": True, "btf_length_matches_symbols": True,
            "anchors_agree": True, "kimage_voffset_agrees": True, "kernel_page_tables_agree": True}
        assert profile.describe()["kallsyms"]["source"] == "file"


def test_synthetic_48_bit_arm64_profile_picks_arm64_48_and_its_direct_map(tmp_path):
    path, text, blob, offset, profile_mod = synthetic_arm64_capture(tmp_path, va_bits=48)
    with PhysicalMemory(MemoryImage(path)) as memory:
        profile = profile_mod.build(memory, text, blob)
    assert profile.arch is arch_mod.ARM64_48 and profile.image_offset == offset
    assert all(c.passed for c in profile.checks)

    class Profile:
        def u64_symbol(self, name):
            return 0x8000_0000

    direct = arch_mod.ARM64_48.direct_map(Profile())
    assert direct.page_offset == 0xFFFF_0000_0000_0000  # -(1 << 48)
    assert direct.to_phys(0xFFFF_0000_0000_1234, 1 << 30) == 0x8000_1234
    # vmemmap = VMEMMAP_START - (memstart_addr >> 12) pages of 64 bytes; VMEMMAP_START = -(1 << 42)
    assert direct.vmemmap_base + 0x80000 * 64 == (-(1 << 42)) & 0xFFFF_FFFF_FFFF_FFFF


def test_synthetic_arm64_profile_refuses_files_that_do_not_match_the_image(tmp_path):
    path, text, blob, _, profile_mod = synthetic_arm64_capture(tmp_path)
    altered = blob[:-2] + b"x\0"
    with PhysicalMemory(MemoryImage(path)) as memory:
        with pytest.raises(ProfileError, match="byte for byte"):
            profile_mod.build(memory, text, altered)
        moved = text.replace("init_task", "init_task_old") + text.splitlines()[3].replace("5000 D", "5100 D") + "\n"
        with pytest.raises(ProfileError, match="do not line up"):
            profile_mod.build(memory, moved.replace("init_task_old", "x_old"), blob)


def test_synthetic_arm64_profile_records_a_kimage_voffset_that_disagrees(tmp_path):
    path, text, blob, _, profile_mod = synthetic_arm64_capture(tmp_path, voffset_ok=False)
    with PhysicalMemory(MemoryImage(path)) as memory:
        profile = profile_mod.build(memory, text, blob)
    check = next(c for c in profile.checks if c.name == "kimage_voffset_agrees")
    assert not check.passed


def test_profile_command_takes_the_saved_files_and_logs_their_hashes(tmp_path, capsys):
    path, text, blob, _, _ = synthetic_arm64_capture(tmp_path)
    (tmp_path / "kallsyms").write_text(text)
    (tmp_path / "btf_symb").write_bytes(blob)
    assert main(["profile", str(path), "--out", str(tmp_path / "half"), "--kallsyms", str(tmp_path / "kallsyms")]) != 0
    assert "both --kallsyms and --btf" in capsys.readouterr().err
    code = main(["profile", str(path), "--out", str(tmp_path / "p"), "--kallsyms", str(tmp_path / "kallsyms"),
                 "--btf", str(tmp_path / "btf_symb")])
    assert code == 0
    log = (tmp_path / "p" / "case_log.jsonl").read_text()
    assert "profile-inputs" in log and "kallsyms_sha256" in log
    assert "all checks passed" in capsys.readouterr().out


def test_ram_map_takes_39_bit_and_48_bit_arm64_profiles_and_refuses_undecided_ones():
    class Profile:
        banner = b"Linux version 6.1.124-android14-11 (build@host) #1 SMP PREEMPT\n\0"
        symbols = {"swapper_pg_dir": 1, "idmap_pg_dir": 2}
        arch = arch_mod.ARM64_39

    rammap.supported(Profile)
    Profile.arch = arch_mod.ARM64_48
    rammap.supported(Profile)
    Profile.arch = arch_mod.ARM64  # neither size agreed with the anchors
    with pytest.raises(ProfileError, match="not decided"):
        rammap.supported(Profile)


def real_profile_with(shape_profile, release, arch):
    shape_profile.banner = f"Linux version {release} (build@host) #1 SMP PREEMPT\n\0".encode()
    shape_profile.arch = arch
    return shape_profile


def test_ram_map_takes_linux_5_15_with_a_list_of_regions():
    profile = real_profile_with(shape_profile_515(), "5.15.123-android13", arch_mod.ARM64_39)
    rammap.supported(profile)
    rammap.supported(real_profile_with(shape_profile_515(), "5.15.123-android13", arch_mod.ARM64_48))
    rammap.supported(real_profile_with(shape_profile_515(), "5.15.0", arch_mod.X86_64))


def test_ram_map_takes_linux_6_1_with_a_maple_tree_of_regions():
    rammap.supported(real_profile_with(shape_profile_61(), "6.1.75-android14", arch_mod.ARM64_48))


def test_ram_map_refuses_a_release_whose_region_structure_does_not_match():
    five_with_maple = real_profile_with(shape_profile_61(), "5.15.123-android13", arch_mod.ARM64_39)
    with pytest.raises(ProfileError, match="linked list"):
        rammap.supported(five_with_maple)
    six_with_list = real_profile_with(shape_profile_515(), "6.1.75-android14", arch_mod.ARM64_39)
    with pytest.raises(ProfileError, match="maple tree"):
        rammap.supported(six_with_list)


def test_ram_map_still_refuses_other_releases_even_with_a_known_structure():
    with pytest.raises(ProfileError, match="6.13.1"):
        rammap.supported(real_profile_with(shape_profile_61(), "6.13.1-android17", arch_mod.ARM64_39))
    rammap.supported(real_profile_with(shape_profile_61(), "6.6.30-android15", arch_mod.ARM64_39))  # experimental
    rammap.supported(real_profile_with(shape_profile_515(), "5.10.198-android13", arch_mod.ARM64_39))  # experimental
    with pytest.raises(ProfileError, match="5.4.250"):
        rammap.supported(real_profile_with(shape_profile_515(), "5.4.250-android12", arch_mod.ARM64_39))
    with pytest.raises(ProfileError, match="6.10.2"):
        rammap.supported(real_profile_with(shape_profile_61(), "6.10.2", arch_mod.ARM64_39))


def test_ram_map_counter_note_about_large_kmalloc_depends_on_the_release():
    class Map:
        counts = collections.defaultdict(int)

    counters = {"NR_SLAB_RECLAIMABLE_B": 1}
    new = pages.compare_with_counters(Map, counters, "6.1.75-android14")
    old = pages.compare_with_counters(Map, counters, "5.15.123-android13")
    new_note = next(r["note"] for r in new if r["what"] == "Slab")
    old_note = next(r["note"] for r in old if r["what"] == "Slab")
    assert new_note.startswith("Linux 6.1 also counts") and "5.15.123" in old_note and "not been checked" in old_note


# --- arm64 module mapping symbols (synthetic; the addresses are made up) ---

def test_mapping_symbols_are_not_used_as_names():
    from unbreakableforensics.kernel import modules as modules_mod
    ops = 0xFFFF_FFE9_1A1C_5300
    module = modules_mod.Module("zsmalloc", 0xFFFF_FFE9_1A1C_0000, 0xFFFF_FFE9_1A1C_0000, 0x10000,
                                [(ops, 0, "$d.214"), (ops, 0x30, "zsmalloc_mops"),
                                 (ops - 0x100, 0, "$x.3"), (ops + 0x40, 0, "$d")])
    lookup = modules_mod.SymbolLookup({"$x": 0xFFFF_FFE8_9EC0_0000, "_text": 0xFFFF_FFE8_9EC0_0000}, [module])
    assert lookup.exact(ops) == "zsmalloc_mops [zsmalloc]"
    assert lookup.name(ops + 0x48) == "zsmalloc_mops+0x48 [zsmalloc]"
    assert lookup.exact(0xFFFF_FFE8_9EC0_0000) == "_text"
    for name in ("$x", "$d", "$a", "$t", "$d.214", "$x.0"):
        assert modules_mod.is_mapping_symbol(name)
    for name in ("$dollar", "zsmalloc_mops", "x$d", "$"):
        assert not modules_mod.is_mapping_symbol(name)


def test_zsmalloc_pages_found_when_a_mapping_symbol_shares_the_address():
    from unbreakableforensics.kernel import modules as modules_mod
    from unbreakableforensics.kernel import pages as pages_mod
    ops = 0xFFFF_FFE9_1A1C_5300
    module = modules_mod.Module("zsmalloc", 0, 0, 0, [(ops, 0, "$d.214"), (ops, 0x30, "zsmalloc_mops")])
    lookup = modules_mod.SymbolLookup({}, [module])
    codes = bytearray([pages_mod.CODE["movable_other"]] * 4)
    pm = pages_mod.PageMap(100, 104, codes, bytearray(4))
    pm.movable_of = {100: ops, 101: ops, 102: ops}
    pm.movable_ops.update({ops: 3})
    pages_mod.name_movable(pm, lookup)
    assert pm.counts["zsmalloc"] == 3
    assert pm.counts["movable_other"] == 1
    assert pm.movable_names[ops] == "zsmalloc_mops [zsmalloc]"


def test_zsmalloc_pages_found_through_an_address_space_before_linux_6_0():
    from unbreakableforensics.kernel import modules as modules_mod
    from unbreakableforensics.kernel import pages as pages_mod
    aops = 0xFFFF_FFE9_1A1C_5300  # zsmalloc_aops in the zsmalloc module
    module = modules_mod.Module("zsmalloc", 0, 0, 0, [(aops, 0x40, "zsmalloc_aops")])
    lookup = modules_mod.SymbolLookup({}, [module])
    space = 0xFFFF_FF80_0123_4000  # the pool inode's i_mapping, a heap address that is no symbol

    class Ctx:
        class p:
            @staticmethod
            def offset(struct_name, field):
                assert (struct_name, field) == ("address_space", "a_ops")
                return 0x70

        @staticmethod
        def u64(address):
            return aops if address == space + 0x70 else None

    codes = bytearray([pages_mod.CODE["movable_other"]] * 3)
    pm = pages_mod.PageMap(100, 103, codes, bytearray(3))
    pm.movable_of = {100: space, 101: space}
    pm.movable_ops.update({space: 2})
    pages_mod.name_movable(pm, lookup)  # without the reader, the owner stays unnamed, as before
    assert pm.counts["zsmalloc"] == 0
    pages_mod.name_movable(pm, lookup, Ctx())
    assert pm.counts["zsmalloc"] == 2 and pm.counts["movable_other"] == 1
    assert pm.movable_names[space] == "zsmalloc_aops [zsmalloc] (through an address_space)"


# --- vmalloc areas from the list and the tree (synthetic layout, not a real kernel) ---

class _VmProfile:
    OFF = {("vmap_area", "va_start"): 0, ("vmap_area", "va_end"): 8, ("vmap_area", "rb_node"): 16,
           ("vmap_area", "list"): 40, ("vmap_area", "vm"): 56,
           ("rb_node", "rb_right"): 8, ("rb_node", "rb_left"): 16,
           ("vm_struct", "addr"): 8, ("vm_struct", "size"): 16, ("vm_struct", "flags"): 24,
           ("vm_struct", "pages"): 32, ("vm_struct", "nr_pages"): 44, ("vm_struct", "caller"): 56}

    def __init__(self, symbols):
        self.symbols = symbols

    def offset(self, struct_name, field_path):
        return self.OFF[(struct_name, field_path)]

    def symbol(self, name):
        return self.symbols[name]


def _vm_world(break_list):
    ctx = FakeContext()
    ctx.vmemmap_base = 0xFFFF_EA00_0000_0000
    head, root = kva(0x100), kva(0x200)
    ctx.p = _VmProfile({"vmap_area_list": head, "vmap_area_root": root})
    areas = [kva(0x1000 + i * 0x400) for i in range(5)]
    for i, va in enumerate(areas):
        vm, pages = va + 0x100, va + 0x200
        start = 0xFFFF_C900_0000_0000 + i * 0x10000
        ctx.put(va, start, start + 0x2000)
        ctx.put(va + 56, vm)
        ctx.put(vm + 8, start, 0x2000, vmalloc.VM_ALLOC, pages)
        struct.pack_into("<I", ctx.buffer, ctx.kva(vm + 44), 2)
        ctx.put(vm + 56, 0)
        ctx.put(pages, ctx.vmemmap_base + 64 * (10 + 2 * i), ctx.vmemmap_base + 64 * (11 + 2 * i))
    # list in address order, back to the head
    nodes = [va + 40 for va in areas]
    for here, after in zip([head] + nodes, nodes + [head]):
        ctx.put(here, after)
    if break_list:
        ctx.put(nodes[1], nodes[0])  # a stale next pointer: the walk returns to an earlier node
    # balanced tree: 2 at the root, 0 and 1 on the left, 3 and 4 on the right
    rb = [va + 16 for va in areas]
    ctx.put(root, rb[2])
    for parent, left, right in ((2, 1, 3), (1, 0, None), (3, None, 4), (0, None, None), (4, None, None)):
        ctx.put(rb[parent] + 8, rb[right] if right is not None else 0, rb[left] if left is not None else 0)
    return ctx


def test_vmalloc_areas_cut_from_the_list_are_found_in_the_tree():
    lookup = type("L", (), {"name": staticmethod(lambda address: None)})()
    whole, notes = vmalloc.list_areas(_vm_world(False), lookup)
    assert len(whole) == 5 and notes["vmalloc_pages_found"] == 10
    assert notes["list_end"] == "back at the list head"
    assert notes["only_in_list"] == notes["only_in_tree"] == 0
    cut, notes = vmalloc.list_areas(_vm_world(True), lookup)
    assert notes["list_nodes"] == 2
    assert notes["list_end"] == "returned to an earlier node, not the head"
    assert notes["tree_nodes"] == 5 and notes["only_in_tree"] == 3
    assert [a.start for a in cut] == [a.start for a in whole]
    assert notes["vmalloc_pages_found"] == 10
    assert sorted(f for a in cut for f in a.pages) == list(range(10, 20))


class _VmNodeProfile(_VmProfile):
    OFF = {**_VmProfile.OFF, ("vmap_node", "busy.root"): 0, ("vmap_node", "busy.head"): 8}

    def size(self, name):
        return {"vmap_node": 0x40}[name]


def _vm_node_world(nodes_readable=True):
    """The five areas of _vm_world split over two vmap nodes (Linux 6.9 on): areas 0-2 on node 0, 3-4 on node 1."""
    ctx = _vm_world(False)
    array, count = kva(0x3000), kva(0x3400)
    ctx.p = _VmNodeProfile({"vmap_nodes": array, "nr_vmap_nodes": count})
    ctx.put(array - 0x800, array if nodes_readable else 0)  # the pointer variable vmap_nodes
    ctx.p.symbols["vmap_nodes"] = array - 0x800
    struct.pack_into("<I", ctx.buffer, ctx.kva(count), 2)
    areas = [kva(0x1000 + i * 0x400) for i in range(5)]
    for node, members in ((0, areas[:3]), (1, areas[3:])):
        head, root = array + node * 0x40 + 8, array + node * 0x40
        links = [va + 40 for va in members]
        for here, after in zip([head] + links, links + [head]):
            ctx.put(here, after)
        rb = [va + 16 for va in members]
        ctx.put(root, rb[0])
        for index, item in enumerate(rb):
            ctx.put(item + 8, rb[index + 1] if index + 1 < len(rb) else 0, 0)  # a right-leaning chain
    return ctx


def test_from_linux_6_9_vmalloc_areas_are_read_from_every_vmap_node():
    lookup = type("L", (), {"name": staticmethod(lambda address: None)})()
    areas, notes = vmalloc.list_areas(_vm_node_world(), lookup)
    assert notes["supported"] is True and notes["vmap_nodes"] == 2
    assert len(areas) == 5 and notes["vmalloc_pages_found"] == 10
    assert notes["list_end"] == "back at the list head"
    assert notes["tree_nodes"] == 5 and notes["only_in_list"] == notes["only_in_tree"] == 0
    _areas, notes = vmalloc.list_areas(_vm_node_world(nodes_readable=False), lookup)
    assert notes["supported"] is False and "vmap_nodes or nr_vmap_nodes" in notes["reason"]


def test_vmalloc_areas_keep_the_caller_address_as_read():
    ctx = _vm_world(False)
    first = kva(0x1000) + 0x100
    ctx.put(first + 56, 0xFFFFFFC008123010)
    lookup = type("L", (), {"name": staticmethod(lambda address: "load_module+0x1010")})()
    areas, _notes = vmalloc.list_areas(ctx, lookup)
    assert areas[0].caller == "load_module+0x1010"
    assert areas[0].caller_address == 0xFFFFFFC008123010
    assert areas[1].caller == "unknown" and areas[1].caller_address == 0


# --- structure shapes: Linux 6.1 against Linux 5.15 ------------------------------


def shape_profile_61():
    b = BtfBuilder()
    b.int_type("int", 4)  # 1
    long_id = b.int_type("long unsigned int", 8)  # 2
    b.int_type("char", 1)  # 3
    name_struct = b.struct_type("anon_vma_name", 16, [("refcount", long_id, 0)])  # 4
    name_ptr = b.pointer(name_struct)  # 5
    b.struct_type("vm_area_struct", 32, [("vm_start", long_id, 0), ("anon_name", name_ptr, 24)])  # 6
    b.struct_type("mm_struct", 64, [("mm_mt", long_id, 8)])  # 7
    b.struct_type("slab", 64, [("slab_cache", long_id, 8)])  # 8
    return KernelProfile(None, btf_mod.parse(b.blob()), 0, "", [], None, {}, 0, b"")


def shape_profile_515():
    b = BtfBuilder()
    b.int_type("int", 4)  # 1
    long_id = b.int_type("long unsigned int", 8)  # 2
    char_id = b.int_type("char", 1)  # 3
    char_ptr = b.pointer(char_id)  # 4
    b.struct_type("vm_area_struct", 48, [("vm_next", long_id, 8), ("vm_rb", long_id, 16), ("anon_name", char_ptr, 40)])
    b.struct_type("mm_struct", 64, [("mmap", long_id, 0)])
    b.struct_type("page", 64, [("flags", long_id, 0), ("slab_cache", long_id, 24)])
    return KernelProfile(None, btf_mod.parse(b.blob()), 0, "", [], None, {}, 0, b"")


def test_profile_has_field_and_has_type_report_what_the_btf_holds():
    new = shape_profile_61()
    assert new.has_type("slab") and new.has_type("mm_struct")
    assert not new.has_type("no_such_struct")
    assert new.has_field("mm_struct", "mm_mt")
    assert not new.has_field("mm_struct", "mmap")
    assert not new.has_field("no_such_struct", "mm_mt")
    old = shape_profile_515()
    assert not old.has_type("slab") and old.has_type("page")
    assert old.has_field("mm_struct", "mmap") and old.has_field("vm_area_struct", "vm_next")
    assert not old.has_field("mm_struct", "mm_mt")


def test_profile_field_target_names_the_pointed_to_struct():
    new = shape_profile_61()
    assert new.field_target("vm_area_struct", "anon_name") == "anon_vma_name"
    assert new.field_target("vm_area_struct", "vm_start") is None  # not a pointer
    assert new.field_target("vm_area_struct", "no_such_field") is None
    old = shape_profile_515()
    assert old.field_target("vm_area_struct", "anon_name") is None  # a char pointer, not a struct pointer
    assert old.field_target("no_such_struct", "anon_name") is None


def test_layout_shape_for_linux_61_and_515():
    assert profile_mod.layout_shape(shape_profile_61()) == {
        "regions": "maple", "slab_owner": "slab", "anon_name": "struct"}
    assert profile_mod.layout_shape(shape_profile_515()) == {
        "regions": "list", "slab_owner": "page", "anon_name": "user_string"}


def test_layout_shape_leaves_unknown_as_none():
    b = BtfBuilder()
    long_id = b.int_type("long unsigned int", 8)
    b.struct_type("mm_struct", 16, [("mmap", long_id, 0)])  # no vm_next anywhere
    profile = KernelProfile(None, btf_mod.parse(b.blob()), 0, "", [], None, {}, 0, b"")
    assert profile_mod.layout_shape(profile) == {"regions": None, "slab_owner": "page", "anon_name": None}


def test_slab_cache_offset_comes_from_slab_when_it_exists():
    assert pages.slab_cache_offset(shape_profile_61()) == 8


def test_slab_cache_offset_falls_back_to_page_on_linux_515():
    assert pages.slab_cache_offset(shape_profile_515()) == 24


def test_slab_cache_offset_refuses_when_neither_struct_has_it():
    b = BtfBuilder()
    long_id = b.int_type("long unsigned int", 8)
    b.struct_type("page", 64, [("flags", long_id, 0)])
    profile = KernelProfile(None, btf_mod.parse(b.blob()), 0, "", [], None, {}, 0, b"")
    with pytest.raises(ProfileError):
        pages.slab_cache_offset(profile)


# --- region walk on a Linux 5.15 layout: linked list and red-black tree ----------------

OFFSETS_515 = {key: value for key, value in OFFSETS.items() if key not in (
    ("mm_struct", "mm_mt"), ("maple_tree", "ma_root"))}
OFFSETS_515.update({
    ("mm_struct", "mmap"): 0, ("mm_struct", "mm_rb"): 8, ("mm_struct", "map_count"): 16,
    ("vm_area_struct", "vm_next"): 48, ("vm_area_struct", "vm_rb"): 120,
    ("rb_root", "rb_node"): 0, ("rb_node", "rb_right"): 8, ("rb_node", "rb_left"): 16,
})
VM_NEXT, VM_RB = 48, 120
VMA_C = kva(0x20300)


def list_context():
    """Three regions chained mmap -> A -> B -> B2, each owned by MM, with an empty red-black tree."""
    ctx = FakeContext(offsets=OFFSETS_515)
    write_vma(ctx, VMA_A, 0x1000, 0x2000)
    write_vma(ctx, VMA_B, 0x9000, 0xA000)
    write_vma(ctx, VMA_B2, 0xC000, 0xD000)
    ctx.put(MM, VMA_A)
    ctx.put(VMA_A + VM_NEXT, VMA_B)
    ctx.put(VMA_B + VM_NEXT, VMA_B2)
    ctx.put(VMA_B2 + VM_NEXT, 0)
    ctx.put(MM + 16, 3)
    return ctx


def put_rb(ctx, vma, left=0, right=0):
    ctx.put(vma + VM_RB + 8, right + VM_RB if right else 0, left + VM_RB if left else 0)


def test_linux_515_reader_is_built_without_a_maple_tree():
    reader = tasks.TaskReader(list_context())
    assert reader.shape["regions"] == "list"
    assert "mm_mt" not in reader.o
    assert reader.index_nodes(None) == 0


def test_linux_515_list_of_three_regions_is_read_in_order():
    reader = tasks.TaskReader(list_context())
    assert reader.vma_pointers(MM) == [VMA_A, VMA_B, VMA_B2]
    assert reader.last_walk == {"list": 3, "tree": 0, "both": 0, "map_count": 3}
    assert reader.list_only_regions == 3 and reader.map_count_differs == 0


def test_linux_515_list_with_a_cycle_stops_at_the_repeat():
    ctx = list_context()
    ctx.put(VMA_B2 + VM_NEXT, VMA_A)
    reader = tasks.TaskReader(ctx)
    assert reader.vma_pointers(MM) == [VMA_A, VMA_B, VMA_B2]


def test_linux_515_list_stops_at_a_region_of_another_process():
    ctx = list_context()
    write_vma(ctx, VMA_B, 0x9000, 0xA000, mm=OTHER)
    reader = tasks.TaskReader(ctx)
    assert reader.vma_pointers(MM) == [VMA_A]


def test_linux_515_region_missing_from_a_cut_list_is_recovered_from_the_tree():
    ctx = list_context()
    ctx.put(VMA_A + VM_NEXT, 0)  # the list now ends after A
    put_rb(ctx, VMA_B, left=VMA_A, right=VMA_B2)
    ctx.put(MM + 8, VMA_B + VM_RB)
    reader = tasks.TaskReader(ctx)
    assert reader.vma_pointers(MM) == [VMA_A, VMA_B, VMA_B2]
    assert reader.last_walk == {"list": 1, "tree": 3, "both": 1, "map_count": 3}
    assert reader.rb_only_regions == 2 and reader.map_count_differs == 0


def test_linux_515_tree_node_of_another_process_is_not_followed():
    ctx = list_context()
    ctx.put(VMA_A + VM_NEXT, 0)
    put_rb(ctx, VMA_B, left=VMA_A, right=VMA_B2)
    write_vma(ctx, VMA_B, 0x9000, 0xA000, mm=OTHER)
    ctx.put(MM + 8, VMA_B + VM_RB)
    reader = tasks.TaskReader(ctx)
    assert reader.vma_pointers(MM) == [VMA_A]
    assert reader.map_count_differs == 1


def test_a_layout_with_neither_maple_tree_nor_list_is_refused():
    offsets = {key: value for key, value in OFFSETS.items() if key[1] not in ("mm_mt", "ma_root")}
    with pytest.raises(ProfileError, match="memory regions"):
        tasks.TaskReader(FakeContext(offsets=offsets))


def test_linux_515_map_count_reads_only_32_bits():
    ctx = list_context()
    ctx.put(MM + 16, (0xDEAD_BEEF << 32) | 3)  # map_count is an int; the next field shares the word
    reader = tasks.TaskReader(ctx)
    assert reader.vma_pointers(MM) == [VMA_A, VMA_B, VMA_B2]
    assert reader.last_walk["map_count"] == 3
    assert reader.map_count_differs == 0


def test_linux_515_red_black_tree_with_a_cycle_ends_without_repeats():
    ctx = list_context()
    ctx.put(VMA_A + VM_NEXT, 0)
    put_rb(ctx, VMA_B, left=VMA_A, right=VMA_B2)
    put_rb(ctx, VMA_A, left=VMA_B)  # a damaged link back up the tree
    put_rb(ctx, VMA_B2, right=VMA_B)
    ctx.put(MM + 8, VMA_B + VM_RB)
    reader = tasks.TaskReader(ctx)
    found = reader.vma_pointers(MM)
    assert found == [VMA_A, VMA_B, VMA_B2]
    assert len(found) == len(set(found))
    assert reader.last_walk["tree"] == 3


def test_layout_shape_reads_a_const_char_user_pointer_as_user_string():
    b = BtfBuilder()
    long_id = b.int_type("long unsigned int", 8)  # 1
    char_id = b.int_type("char", 1)  # 2
    tagged = b.add("user", 18, 0, char_id)  # 3, TYPE_TAG "user" (__user)
    const = b.add("", 10, 0, tagged)  # 4, CONST
    pointer = b.pointer(const)  # 5
    b.struct_type("vm_area_struct", 48, [("vm_next", long_id, 8), ("anon_name", pointer, 40)])
    b.struct_type("mm_struct", 64, [("mmap", long_id, 0)])
    profile = KernelProfile(None, btf_mod.parse(b.blob()), 0, "", [], None, {}, 0, b"")
    assert profile_mod.layout_shape(profile)["anon_name"] == "user_string"


def test_layout_shape_finds_anon_name_inside_an_anonymous_union():
    b = BtfBuilder()
    long_id = b.int_type("long unsigned int", 8)  # 1
    name_struct = b.struct_type("anon_vma_name", 16, [("refcount", long_id, 0)])  # 2
    name_ptr = b.pointer(name_struct)  # 3
    shared = b.struct_type("", 16, [("rb", long_id, 0), ("rb_subtree_last", long_id, 8)])  # 4
    union = b.struct_type("", 16, [("shared", shared, 0), ("anon_name", name_ptr, 0)], kind=5)  # 5
    b.struct_type("vm_area_struct", 64, [("vm_start", long_id, 0), ("", union, 32)])
    b.struct_type("mm_struct", 64, [("mm_mt", long_id, 8)])
    profile = KernelProfile(None, btf_mod.parse(b.blob()), 0, "", [], None, {}, 0, b"")
    assert profile.offset("vm_area_struct", "anon_name") == 32
    assert profile_mod.layout_shape(profile)["anon_name"] == "struct"


def test_the_profile_description_records_the_kernel_image_end_when_the_symbol_is_listed(tmp_path):
    path, text, blob, offset, profile_mod = synthetic_arm64_capture(tmp_path)
    start = next(int(line.split()[0], 16) for line in text.splitlines() if line.endswith(" _text"))
    with PhysicalMemory(MemoryImage(path)) as memory:
        plain = profile_mod.build(memory, text, blob).describe()["kernel_image"]
        with_end = profile_mod.build(memory, text + f"{start + 0x20000:016x} B _end\n", blob).describe()["kernel_image"]
    assert plain["text_virtual"] == start and plain["end_virtual"] is None
    assert with_end["end_virtual"] == start + 0x20000


def test_x86_64_thread_stacks_recorded_under_dup_task_struct_are_counted():
    import collections
    import types

    stub = types.SimpleNamespace(counts=collections.Counter())
    areas = [types.SimpleNamespace(caller="dup_task_struct+0x3c/0x4a0", pages=[1, 2, 3, 4]),
             types.SimpleNamespace(caller="copy_process+0x2a5/0x1c60", pages=[5, 6, 7, 8]),
             types.SimpleNamespace(caller="some_driver_init+0x10/0x40", pages=[9])]
    rows = rammap._comparison(stub, {"NR_KERNEL_STACK_KB": 32}, {}, areas, "5.15.0-116-generic")
    stacks = [row for row in rows if row["what"] == "Kernel thread stacks"][0]
    assert stacks["from_page_records"] == 8
    assert stacks["kernel_value"] == 8
    assert stacks["difference"] == 0


# --- whether the task-list walk came back to init_task ----------------------------------------------


class _ListCtx:
    """Only what TaskReader.processes() reads: the init_task symbol and the next pointers of the list."""

    def __init__(self, init, nexts):
        self.p = type("P", (), {"symbol": staticmethod(lambda name: init)})()
        self.nexts = nexts

    def u64(self, va):
        return self.nexts.get(va, 0)


def _walk(nexts, init=0x1000, offset=0x10):
    reader = tasks.TaskReader.__new__(tasks.TaskReader)
    reader.ctx, reader.o, reader.walk = _ListCtx(init, nexts), {"tasks": offset}, None
    reader._process = lambda task: task
    found = reader.processes()
    return found, reader.walk


def test_a_task_list_that_comes_back_to_init_task_is_complete():
    head = 0x1010
    found, walk = _walk({head: 0x2010, 0x2010: 0x3010, 0x3010: head})
    assert found == [0x1000, 0x2000, 0x3000]
    assert walk == {"complete": True, "listed": 3, "reason": ""}


def test_a_task_list_cut_by_an_unreadable_pointer_says_it_is_incomplete():
    found, walk = _walk({0x1010: 0x2010, 0x2010: 0x3010})  # the third task's next pointer reads as nothing
    assert len(found) == 3
    assert walk["complete"] is False and "could not be read" in walk["reason"] and walk["listed"] == 3


def test_a_task_list_that_loops_to_an_earlier_task_says_it_is_incomplete():
    found, walk = _walk({0x1010: 0x2010, 0x2010: 0x3010, 0x3010: 0x2010})
    assert len(found) == 3
    assert walk["complete"] is False and "earlier task" in walk["reason"]


def test_the_app_memory_report_says_when_the_process_list_was_incomplete():
    from unbreakableforensics.kernel import appmem

    result = {"min_length": 6, "show_values": False, "processes": [],
              "process_list": {"complete": False, "listed": 858, "reason": "a next pointer could not be read"}}
    text = appmem.markdown(result, "memory.lime", "0" * 64)
    assert "could not be read to its end" in text and "858 processes" in text
    result["process_list"] = {"complete": True, "listed": 935, "reason": ""}
    assert "could not be read to its end" not in appmem.markdown(result, "memory.lime", "0" * 64)
