"""Open file descriptors by category.

The open-file reader gives each descriptor a kind from its inode's mode (file, socket, pipe, character device,
anonymous inode...). That is coarse: a Binder connection and /dev/null are both character devices, and an eventfd
and a shared dma-buf are both anonymous inodes. This module names the category from the kind and the descriptor's
name, using the name before any part of it is withheld in the outputs. Processes holding BPF programs or maps are
listed apart: eBPF is a way to run code in the kernel, used by the system (bpfloader, netd) and by some rootkits.
Standard library only.
"""

from __future__ import annotations

import collections

BINDER_DEVICES = ("/dev/binder", "/dev/hwbinder", "/dev/vndbinder")
EVENT_INODES = ("[eventfd]", "[eventpoll]", "[signalfd]", "[timerfd]", "inotify", "[pidfd]", "[userfaultfd]",
                "sync_file", "[io_uring]", "fanotify")


def category(kind: str, name: str) -> str:
    """The category of one open descriptor from its kind and its full name."""
    if kind == "character device":
        if name.startswith("/dev/binderfs/") or name in BINDER_DEVICES:
            return "Binder"
        if name.startswith(("/dev/ashmem", "/dev/dma_heap/")):
            return "shared memory"
        return "device"
    if kind == "block device":
        return "device"
    if kind == "socket":
        return "socket"
    if kind == "pipe":
        return "pipe"
    if kind == "anonymous inode":
        label = name.partition(":")[2]
        if label == "dmabuf":
            return "shared memory"
        if label.startswith("bpf-"):
            return "BPF object"
        if label == "[perf_event]":
            return "perf event"
        if label in EVENT_INODES:
            return "event or wait object"
        return "other anonymous inode"
    if kind in ("file", "directory"):
        if name.startswith("/memfd:"):
            return "shared memory"
        return "file" if kind == "file" else "directory"
    return kind or "unknown"


def summary(files) -> dict:
    """Counts by category, and the processes holding BPF objects, from ``(process, OpenFile)`` pairs."""
    counts, bpf = collections.Counter(), collections.defaultdict(collections.Counter)
    for process, item in files:
        found = category(item.kind, item.name)
        counts[found] += 1
        if found == "BPF object":
            bpf[(process.pid, process.comm)][item.name.partition(":")[2]] += 1
    return {"by_category": dict(counts.most_common()),
            "bpf_holders": [{"pid": pid, "process": comm, "objects": dict(objects)}
                            for (pid, comm), objects in sorted(bpf.items(), key=lambda kv: kv[0][0] or 0)],
            "note": "BPF objects are held by system services and by some rootkits; a holder is a fact to read, "
                    "not an indicator on its own"}
