"""Code changed in RAM, from the capture alone (unbreakableforensics/kernel/codepages.py)."""
import struct
import types

from unbreakableforensics.kernel import codepages, trust
from unbreakableforensics.kernel.tasks import Region

VMEMMAP = 0xFFFF_0000_0000_0000
OFFSETS = {("vm_area_struct", "vm_pgoff"): 0x10, ("vm_area_struct", "anon_vma"): 0x18,
           ("vm_area_struct", "vm_file"): 0x20, ("file", "f_mapping"): 0x8, ("anon_vma", "root"): 0x0,
           ("page", "mapping"): 0x18, ("page", "index"): 0x20, ("page", "compound_head"): 0x8}
VMA, FILE, MAPPING, OTHER = 0x5000, 0x6000, 0x7000, 0x7800
ANON, STRANGER = 0x8000, 0x9000


class Profile:
    def __init__(self, missing=()):
        self.missing = set(missing)

    def offset(self, struct_name, field):
        if (struct_name, field) in self.missing or (struct_name, field) not in OFFSETS:
            raise KeyError(field)
        return OFFSETS[(struct_name, field)]


class Context:
    """Kernel words and struct page records by virtual address, and a fixed set of user mappings."""

    vmemmap_base, page_size = VMEMMAP, 64
    shift, frame = 12, 4096  # 4 KiB page frames, as a real context of a 4 KiB kernel has

    def __init__(self, mappings, profile=None):
        self.p = profile or Profile()
        self.words, self.mappings = {}, mappings
        self.memory = None
        self.arch = types.SimpleNamespace(user_mappings=lambda memory, pgd: iter(self.mappings))

    def u64(self, va):
        return self.words.get(va)

    def read_kva(self, va, length):
        return b"".join(struct.pack("<Q", self.words.get(va + i, 0)) for i in range(0, length, 8))

    def page(self, pfn, mapping, index, head=0):
        base = VMEMMAP + pfn * 64
        self.words[base + 0x8], self.words[base + 0x18], self.words[base + 0x20] = head, mapping, index


def scene(region_anon=ANON):
    """One executable private file region of four pages: a file page, a copy, a stranger's copy, another file."""
    ctx = Context([(0x10000, 1 << 12, 4096), (0x11000, 2 << 12, 4096), (0x12000, 3 << 12, 4096),
                   (0x13000, 4 << 12, 4096)])
    ctx.words[VMA + 0x10], ctx.words[VMA + 0x18], ctx.words[VMA + 0x20] = 0x100, region_anon, FILE
    ctx.words[FILE + 0x8] = MAPPING
    ctx.words[ANON], ctx.words[STRANGER] = ANON, STRANGER  # each anon_vma is its own root
    ctx.page(1, MAPPING, 0x100)          # the file's own page: nothing to report
    ctx.page(2, ANON | 1, 0x101)         # a private copy at the right index, same anon_vma
    ctx.page(3, STRANGER | 1, 0x102)     # anonymous, but another root: not consistent as copied
    ctx.page(4, OTHER, 5)                # page cache of another file
    process = types.SimpleNamespace(pid=700, comm="app", mm=0xAA,
                                    regions=[Region(0x10000, 0x14000, 0x5, "/data/app/x/lib/libx.so", vma=VMA)])
    reader = types.SimpleNamespace(pgd_pa=lambda p: 0x1000)
    return ctx, [process], reader


def test_each_kind_of_page_is_classed_and_only_a_consistent_copy_is_an_indicator():
    ctx, processes, reader = scene()
    section, rows = codepages.find(ctx, processes, None, reader)
    states = {row["file_offset"]: row["state"] for row in rows}
    assert states == {0x101 * 4096: codepages.COPY, 0x102 * 4096: codepages.INCONSISTENT,
                      0x103 * 4096: codepages.WRONG_FILE}
    assert section["counts"]["copies"] == 1 and section["counts"]["pages"] == 4
    assert section["status"] == "found an indicator"
    assert [i["file_offset"] for i in section["indicators"]] == [0x101 * 4096]
    from unbreakableforensics.kernel.rammap import disclose_path
    assert section["indicators"][0]["file"] == disclose_path("/data/app/x/lib/libx.so", False)
    copy = next(row for row in rows if row["state"] == codepages.COPY)
    assert copy["explanation"] == codepages.NOT_EXPLAINED and copy["reasons"] == ""


def test_a_copy_in_a_region_without_an_anon_vma_is_inconsistent():
    ctx, processes, reader = scene(region_anon=0)
    section, rows = codepages.find(ctx, processes, None, reader)
    assert section["counts"]["copies"] == 0 and section["status"] == "none found in what was read"
    assert all("no anon_vma" in row["reasons"] for row in rows if row["state"] == codepages.INCONSISTENT)


def test_a_wrong_index_makes_a_copy_inconsistent():
    ctx, processes, reader = scene()
    ctx.page(2, ANON | 1, 0x999)
    _section, rows = codepages.find(ctx, processes, None, reader)
    row = next(row for row in rows if row["file_offset"] == 0x101 * 4096)
    assert row["state"] == codepages.INCONSISTENT and "not the expected 257" in row["reasons"]


def test_shared_anonymous_and_non_executable_regions_are_not_read():
    ctx, processes, reader = scene()
    for flags in (0x3, 0xD):  # read-write data, and a shared executable mapping
        processes[0].regions = [Region(0x10000, 0x14000, flags, "/x", vma=VMA)]
        section, rows = codepages.find(ctx, processes, None, reader)
        assert rows == [] and section["counts"]["regions"] == 0, flags


def test_a_profile_without_the_fields_gives_unknown_with_the_reason():
    ctx, processes, reader = scene()
    ctx.p = Profile(missing={("anon_vma", "root")})
    section, rows = codepages.find(ctx, processes, None, reader)
    assert section["status"] == "unknown" and "root" in section["reason"] and rows == []


def test_capture_trust_names_the_records_the_check_rests_on():
    assert set(trust.RESULT_RECORDS["code_changes"]) >= {"process page tables", "struct page records"}


UPROBE_OFFSETS = {("file", "f_inode"): 0x10, ("mm_struct", "flags"): 0x40, ("task_struct", "ptrace"): 0x30,
                  ("uprobe", "rb_node"): 0x0, ("uprobe", "inode"): 0x18, ("uprobe", "offset"): 0x20}
INODE, TREE, UPROBE_NODE = 0x6800, 0xA000, 0xB000


def with_mechanisms(ctx, process, uprobe_at=None, ptrace=0, mm_flags=0):
    """Give the scene the fields for naming mechanisms, and optionally one armed uprobe at a file offset."""
    OFFSETS.update(UPROBE_OFFSETS)
    ctx.p.symbols = {"uprobes_tree": TREE}
    ctx.words[FILE + 0x10] = INODE
    process.task = 0xC000
    ctx.words[0xC000 + 0x30], ctx.words[process.mm + 0x40] = ptrace, mm_flags
    if uprobe_at is not None:
        ctx.words[TREE] = UPROBE_NODE
        ctx.words[UPROBE_NODE + 0x18], ctx.words[UPROBE_NODE + 0x20] = INODE, uprobe_at


def copy_row(rows):
    return next(row for row in rows if row["state"] == codepages.COPY)


def test_an_armed_uprobe_in_the_page_explains_the_copy():
    try:
        ctx, processes, reader = scene()
        with_mechanisms(ctx, processes[0], uprobe_at=0x101 * 4096 + 0x24)
        section, rows = codepages.find(ctx, processes, None, reader)
        assert copy_row(rows)["explanation"] == codepages.UPROBE
        assert section["counts"]["explained_uprobe"] == 1 and section["status"] == "none found in what was read"
        assert section["uprobes"]["armed"] == 1
    finally:
        for key in UPROBE_OFFSETS:
            OFFSETS.pop(key, None)


def test_a_tracer_explains_a_copy_and_a_mark_alone_does_not():
    try:
        ctx, processes, reader = scene()
        with_mechanisms(ctx, processes[0], ptrace=codepages.PT_PTRACED)
        _section, rows = codepages.find(ctx, processes, None, reader)
        assert copy_row(rows)["explanation"] == codepages.TRACED
        ctx, processes, reader = scene()
        with_mechanisms(ctx, processes[0], mm_flags=1 << codepages.MMF_HAS_UPROBES)
        section, rows = codepages.find(ctx, processes, None, reader)
        assert copy_row(rows)["explanation"] == codepages.MARKED
        assert section["status"] == "found an indicator" and section["indicators"][0]["result"] == codepages.MARKED
    finally:
        for key in UPROBE_OFFSETS:
            OFFSETS.pop(key, None)


def test_a_uprobe_in_another_page_or_file_does_not_explain_the_copy():
    try:
        ctx, processes, reader = scene()
        with_mechanisms(ctx, processes[0], uprobe_at=0x200 * 4096)
        _section, rows = codepages.find(ctx, processes, None, reader)
        assert copy_row(rows)["explanation"] == codepages.NOT_EXPLAINED
    finally:
        for key in UPROBE_OFFSETS:
            OFFSETS.pop(key, None)


def zygote_scene(zygote_page):
    """The scene's app as the child of a Zygote that maps ``zygote_page`` at the copy's address (or nothing)."""
    ctx, processes, reader = scene()
    app = processes[0]
    app.ppid, app.start_seconds, app.exe_path = 600, 200.0, "/system/bin/app_process64"
    zygote = types.SimpleNamespace(pid=600, ppid=1, comm="main", mm=0xBB, regions=[], start_seconds=10.0,
                                   exe_path="/system/bin/app_process64")
    init = types.SimpleNamespace(pid=1, ppid=0, comm="init", mm=0xCC, regions=[], start_seconds=0.1,
                                 exe_path="/system/bin/init")
    roots = {700: 0x1000, 600: 0x2000, 1: 0x3000}
    reader = types.SimpleNamespace(pgd_pa=lambda p: roots[p.pid])
    ctx.arch.translate = lambda memory, root, va: (zygote_page << 12) if root == 0x2000 and zygote_page else None
    return ctx, [app, zygote, init], reader


def zygote_of_copy(rows):
    return next(row for row in rows if row["state"] == codepages.COPY)["zygote"]


def test_a_copy_on_the_zygotes_own_page_was_inherited():
    ctx, processes, reader = zygote_scene(zygote_page=2)  # pfn 2 is the app's copy
    section, rows = codepages.find(ctx, processes, None, reader)
    assert zygote_of_copy(rows) == codepages.INHERITED and section["zygote"]["inherited"] == 1


def test_a_copy_on_another_page_was_made_in_the_app_and_an_unmapped_one_is_not_compared():
    ctx, processes, reader = zygote_scene(zygote_page=9)
    _section, rows = codepages.find(ctx, processes, None, reader)
    assert zygote_of_copy(rows) == codepages.OWN
    ctx, processes, reader = zygote_scene(zygote_page=0)
    _section, rows = codepages.find(ctx, processes, None, reader)
    assert zygote_of_copy(rows) == codepages.ZYGOTE_UNMAPPED


def test_no_zygote_ancestor_or_a_restarted_zygote_gives_no_comparison():
    ctx, processes, reader = zygote_scene(zygote_page=2)
    processes[1].exe_path = "/system/bin/sh"  # the parent does not run app_process
    _section, rows = codepages.find(ctx, processes, None, reader)
    assert zygote_of_copy(rows) == codepages.NO_ZYGOTE
    ctx, processes, reader = zygote_scene(zygote_page=2)
    processes[1].start_seconds = 500.0  # the Zygote started after the app
    _section, rows = codepages.find(ctx, processes, None, reader)
    assert zygote_of_copy(rows) == codepages.OUTLIVED


SELINUX = Region(0x20000, 0x21000, 0x5, "/system/lib64/libselinux.so")
RUNTIME = Region(0x30000, 0x31000, 0x5, "/system/lib64/libandroid_runtime.so")


def zymbiote_page(base=0x11000, word="<Q", at=0x3A8, name=b"e943da5a3bf849e085719606d64cb566"):
    """A synthetic page shaped as Frida's ZymbioteContext lays it out (zymbiote.c): socket_path[64], payload_base,
    payload_size, payload_original_protection, process_name, original_setcontext, original_set_argv0."""
    page = bytearray(b"\x1f\x20\x03\xd5" * 1024)  # arm64 NOPs stand in for the payload's code
    page[at:at + 64] = (b"/frida-zymbiote-" + name).ljust(64, b"\0")
    size = struct.calcsize(word)
    for slot, value in enumerate((base, 0x478, 5, 0, 0x20100, 0x30200)):
        struct.pack_into(word, page, at + 64 + slot * size, value)
    return bytes(page)


def test_frida_s_zygote_payload_is_named_with_the_libraries_it_saved():
    text = codepages.zymbiote(zymbiote_page(), 0x11000, [SELINUX, RUNTIME])
    assert text.startswith(codepages.FRIDA)
    assert "selinux_android_setcontext in /system/lib64/libselinux.so" in text
    assert "setArgV0 in /system/lib64/libandroid_runtime.so" in text


def test_the_32_bit_zygote_s_payload_is_read_with_4_byte_pointers():
    text = codepages.zymbiote(zymbiote_page(word="<I", at=0x368), 0x11000, [SELINUX, RUNTIME])
    assert text.startswith(codepages.FRIDA) and "libandroid_runtime.so" in text


def test_the_frida_name_alone_without_the_context_layout_is_not_named_frida():
    assert codepages.zymbiote(zymbiote_page(base=0x99000), 0x11000, [SELINUX, RUNTIME]) == ""
    assert codepages.zymbiote(zymbiote_page(name=b"not-hex-at-all-not-hex-at-all-xx"), 0x11000, []) == ""
    assert codepages.zymbiote(b"\0" * 4096, 0x11000, []) == ""


def test_a_pointer_outside_every_mapped_library_is_said_to_be_so():
    text = codepages.zymbiote(zymbiote_page(), 0x11000, [])
    assert "selinux_android_setcontext (its saved address is in no mapped file)" in text


def test_a_copy_holding_frida_s_payload_stays_an_indicator_and_is_named_frida():
    ctx, processes, reader = scene()
    processes[0].regions += [SELINUX, RUNTIME]
    page = zymbiote_page()
    ctx.memory = types.SimpleNamespace(read=lambda pa, length: page[:length] if pa == 2 << 12 else None)
    section, rows = codepages.find(ctx, processes, None, reader)
    copy = next(row for row in rows if row["state"] == codepages.COPY)
    assert copy["explanation"].startswith(codepages.FRIDA)
    assert section["status"] == "found an indicator"
    assert section["counts"]["frida_hook"] == 1 and section["counts"]["not_explained"] == 0
    assert section["indicators"][0]["result"].startswith(codepages.FRIDA)
    assert "1 Frida hook" in section["summary"]
