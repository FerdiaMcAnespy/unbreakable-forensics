"""Code in RAM against the phone's own files (unbreakableforensics/kernel/filecompare.py)."""
import csv
import struct
import types

from unbreakableforensics.kernel import filecompare
from unbreakableforensics.kernel.tasks import Region

VMEMMAP = 0xFFFF_0000_0000_0000
OFFSETS = {("vm_area_struct", "vm_pgoff"): 0x10, ("vm_area_struct", "anon_vma"): 0x18,
           ("vm_area_struct", "vm_file"): 0x20, ("file", "f_mapping"): 0x8, ("file", "f_inode"): 0x10,
           ("inode", "i_size"): 0x50, ("anon_vma", "root"): 0x0, ("page", "mapping"): 0x18, ("page", "index"): 0x20,
           ("page", "compound_head"): 0x8}
FLAGS = {"PG_uptodate": 2, "PG_dirty": 3, "PG_writeback": 15}
VMA, FILE, MAPPING, INODE = 0x5000, 0x6000, 0x7000, 0x6800
PATH = "/system/lib64/libx.so"


class Profile:
    def offset(self, struct_name, field):
        return OFFSETS[(struct_name, field)]

    def enum(self, name):
        assert name == "pageflags"
        return dict(FLAGS)


class Memory:
    def __init__(self):
        self.pages = {}

    def read(self, address, length):
        return self.pages[address >> 12][address & 0xFFF:(address & 0xFFF) + length]


class Context:
    vmemmap_base, page_size = VMEMMAP, 64
    shift, frame = 12, 4096  # 4 KiB page frames, as a real context of a 4 KiB kernel has

    def __init__(self, mappings):
        self.p, self.words, self.memory = Profile(), {}, Memory()
        self.arch = types.SimpleNamespace(user_mappings=lambda memory, pgd: iter(mappings))

    def u64(self, va):
        return self.words.get(va)

    def read_kva(self, va, length):
        return b"".join(struct.pack("<Q", self.words.get(va + i, 0)) for i in range(0, length, 8))

    def page(self, pfn, index, flags, data):
        base = VMEMMAP + pfn * 64
        self.words[base], self.words[base + 0x18], self.words[base + 0x20] = flags, MAPPING, index
        self.memory.pages[pfn] = data


def scene(tmp_path, file_size=3 * 4096 + 100, read=None):
    """A pulled library of three and a bit pages; RAM holds pages 0 (same), 1 (5 bytes changed), 2 (dirty), 3 (last)."""
    content = bytes((i * 7) % 251 for i in range(file_size))
    pull = tmp_path / "pull"
    (pull / "files").mkdir(parents=True)
    (pull / "files" / "lib").write_bytes(content)
    with open(pull / "pull.csv", "w", newline="", encoding="utf-8") as handle:
        fields = ["phone_path", "local_path", "result"] + (["read"] if read else [])
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        writer.writerow({"phone_path": PATH, "local_path": "files/lib", "result": "match", **({"read": read} if read else {})})
    ctx = Context([(0x10000 + i * 4096, (i + 1) << 12, 4096) for i in range(4)])
    ctx.words[VMA + 0x10], ctx.words[VMA + 0x20] = 0, FILE
    ctx.words[FILE + 0x8], ctx.words[FILE + 0x10], ctx.words[INODE + 0x50] = MAPPING, INODE, file_size
    uptodate, dirty = 1 << FLAGS["PG_uptodate"], 1 << FLAGS["PG_dirty"]
    changed = bytearray(content[4096:8192])
    changed[10:15] = b"\xcc" * 5
    ctx.page(1, 0, uptodate, content[:4096])
    ctx.page(2, 1, uptodate, bytes(changed))
    ctx.page(3, 2, uptodate | dirty, b"\x00" * 4096)
    ctx.page(4, 3, uptodate, content[3 * 4096:] + b"\xee" * (4096 - 100))  # bytes past the file's end differ
    process = types.SimpleNamespace(pid=700, comm="app", mm=0xAA, regions=[Region(0x10000, 0x14000, 0x5, PATH, vma=VMA)])
    reader = types.SimpleNamespace(pgd_pa=lambda p: 0x1000)
    pulled, notes = filecompare.pulled_files(pull)
    return ctx, [process], reader, pulled


def test_cached_pages_are_compared_with_the_pulled_file(tmp_path):
    ctx, processes, reader, pulled = scene(tmp_path)
    section, rows = filecompare.compare(ctx, processes, reader, pulled)
    counts = section["counts"]
    assert counts["pages_compared"] == 3 and counts["match"] == 2 and counts["differs"] == 1
    assert counts["dirty_or_writeback"] == 1  # a dirty page is not compared
    differs = [row for row in rows if row["result"] == filecompare.DIFFERS]
    assert [(row["file_offset"], row["bytes_differing"]) for row in differs] == [(4096, 5)]
    assert differs[0]["read"] == filecompare.THROUGH_CACHE
    dirty = [row for row in rows if row["result"] == filecompare.DIRTY]
    assert [(row["file_offset"], row["flags"].strip()) for row in dirty] == [(8192, "dirty")]
    assert [i["file_offset"] for i in section["indicators"]] == [4096]  # a dirty page is listed, not an indicator
    assert section["status"] == "found an indicator"
    assert any("proves little" in note for note in section["notes"])


def test_a_file_whose_size_changed_since_the_capture_is_skipped(tmp_path):
    ctx, processes, reader, pulled = scene(tmp_path)
    ctx.words[INODE + 0x50] = 999  # the kernel's inode says another size
    section, rows = filecompare.compare(ctx, processes, reader, pulled)
    assert section["counts"]["skipped_size_changed"] == 1 and section["counts"]["pages_compared"] == 0 and rows == []


def test_only_consistently_pulled_files_are_references(tmp_path):
    pull = tmp_path / "pull"
    pull.mkdir()
    with open(pull / "pull.csv", "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["phone_path", "local_path", "result"])
        writer.writeheader()
        writer.writerow({"phone_path": PATH, "local_path": "files/x", "result": "differs (the file may have changed)"})
    pulled, notes = filecompare.pulled_files(pull)
    assert pulled == {} and notes


def test_each_page_carries_the_read_the_pull_recorded_for_its_file(tmp_path):
    ctx, processes, reader, pulled = scene(tmp_path, read="direct read accepted (dd iflag=direct)")
    section, rows = filecompare.compare(ctx, processes, reader, pulled)
    differs = [row for row in rows if row["result"] == filecompare.DIFFERS]
    assert differs[0]["read"] == "direct read accepted (dd iflag=direct)"
    assert "direct read accepted" in section["summary"]
