"""Open file descriptors by category (unbreakableforensics/kernel/descriptors.py)."""
import types

from unbreakableforensics.kernel import descriptors
from unbreakableforensics.kernel.tasks import OpenFile


def test_each_kind_of_descriptor_gets_its_category():
    cases = {
        ("character device", "/dev/binderfs/binder"): "Binder",
        ("character device", "/dev/hwbinder"): "Binder",
        ("character device", "/dev/ashmem7f2"): "shared memory",
        ("character device", "/dev/dma_heap/system"): "shared memory",
        ("character device", "/dev/null"): "device",
        ("block device", "/dev/block/dm-0"): "device",
        ("anonymous inode", "anon_inode:dmabuf"): "shared memory",
        ("anonymous inode", "anon_inode:bpf-prog"): "BPF object",
        ("anonymous inode", "anon_inode:bpf-map"): "BPF object",
        ("anonymous inode", "anon_inode:[perf_event]"): "perf event",
        ("anonymous inode", "anon_inode:[eventfd]"): "event or wait object",
        ("anonymous inode", "anon_inode:sync_file"): "event or wait object",
        ("anonymous inode", "anon_inode:malitl_1_0x1"): "other anonymous inode",
        ("file", "/memfd:jit-cache (deleted)"): "shared memory",
        ("file", "/system/lib64/libc.so"): "file",
        ("directory", "/data"): "directory",
        ("socket", "socket (UNIX)"): "socket",
        ("pipe", "pipe"): "pipe",
        ("unreadable", "?"): "unreadable",
    }
    for (kind, name), expected in cases.items():
        assert descriptors.category(kind, name) == expected, (kind, name)


def test_the_summary_counts_categories_and_lists_bpf_holders():
    netd = types.SimpleNamespace(pid=900, comm="netd")
    app = types.SimpleNamespace(pid=700, comm="app")
    files = [(netd, OpenFile(3, "anonymous inode", "anon_inode:bpf-map")),
             (netd, OpenFile(4, "anonymous inode", "anon_inode:bpf-prog")),
             (app, OpenFile(3, "character device", "/dev/binderfs/binder")),
             (app, OpenFile(4, "file", "/data/app/x/base.apk"))]
    found = descriptors.summary(files)
    assert found["by_category"] == {"BPF object": 2, "Binder": 1, "file": 1}
    assert found["bpf_holders"] == [{"pid": 900, "process": "netd", "objects": {"bpf-map": 1, "bpf-prog": 1}}]
