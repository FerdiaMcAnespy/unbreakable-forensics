"""Kernel virtual memory areas (vmalloc, vmap, ioremap) and the pages behind them.

Follows ``mm/vmalloc.c`` and ``include/linux/vmalloc.h`` at Linux v6.1. Every
area in use is a ``struct vmap_area`` on ``vmap_area_list`` (kept for kexec
and crash tools). For areas made by ``vmalloc`` and ``vmap`` the area's
``vm`` field points to a ``struct vm_struct`` with ``addr``, ``size``,
``flags``, ``pages`` (one ``struct page`` pointer per 4 KiB page),
``nr_pages`` and ``caller``, the code address that asked for the area. The
caller is named from the recovered symbols, which is how, for example,
kernel thread stacks (``alloc_thread_stack_node``) are told apart from BPF
maps or module code.

The kernel keeps its own count of vmalloc pages, ``nr_vmalloc_pages``, which
the total found here is compared with.

The same areas are also the nodes of the red-black tree ``vmap_area_root``
(``vmap_area.rb_node``; ``struct rb_node`` holds ``rb_right`` and
``rb_left``). Both are read and joined, because a capture of a running system
can catch the list half-way through a change: one stale ``next`` pointer cuts
off every area after it, whereas a stale tree pointer cuts off one subtree.
How each walk ended is recorded.

Linux 6.9 removed ``vmap_area_list`` and ``vmap_area_root``: busy areas are
kept per node, in ``vmap_nodes[nr_vmap_nodes]``, each ``struct vmap_node``
holding ``busy``, a ``struct rb_list`` of a tree ``root`` and a sorted list
``head`` (https://raw.githubusercontent.com/torvalds/linux/v6.12/mm/vmalloc.c
lines 853-858 and 876-900). There every node's list and tree are walked and
joined in the same way.
"""

from __future__ import annotations

import collections
import struct
from dataclasses import dataclass

from .pages import record_pfn

VM_IOREMAP, VM_ALLOC, VM_MAP, VM_USERMAP = 0x1, 0x2, 0x4, 0x8
MAX_AREAS = 1_000_000
MAX_PAGES_PER_AREA = 1 << 20
MAX_PAGE_POINTERS = 1 << 24  # page pointers read over all areas (64 GiB of 4 KiB pages)
MAX_VMAP_NODES = 1024


@dataclass
class VmArea:
    start: int
    end: int
    flags: int
    caller: str
    pages: list[int]  # page frame numbers
    caller_address: int = 0  # vm_struct.caller as read; 0 when it was not recorded

    @property
    def kind(self) -> str:
        if self.flags & VM_IOREMAP:
            return "ioremap"
        if self.flags & VM_ALLOC:
            return "vmalloc"
        if self.flags & VM_MAP:
            return "vmap"
        return "other"


def caller_group(caller: str) -> str:
    """A short purpose for well-known callers; otherwise the function name."""
    function = caller.split("+")[0].split(" ")[0]
    known = {
        # alloc_thread_stack_node() is inlined into its caller. On the arm64 6.1
        # build seen so far that caller is copy_process(), which makes no other
        # vmalloc allocation. On x86_64 Linux 5.15 (a public third-party capture)
        # the recorded caller is dup_task_struct(), which calls it:
        # https://raw.githubusercontent.com/torvalds/linux/v5.15/kernel/fork.c
        #   dup_task_struct at 870, "stack = alloc_thread_stack_node(tsk, node);" at 883
        # https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/fork.c
        #   dup_task_struct at 933, "err = alloc_thread_stack_node(tsk, node);" at 948
        # (line numbers read once and not rechecked line by line; the function names are the evidence)
        "alloc_thread_stack_node": "kernel thread stacks",
        "copy_process": "kernel thread stacks",
        # x86_64 5.15 records dup_task_struct as the caller (see the note above).
        "dup_task_struct": "kernel thread stacks",
        "disksize_store": "zram tables",
        "htab_map_alloc": "BPF maps",
        "array_map_alloc": "BPF maps",
        "bpf_ringbuf_alloc": "BPF maps",
        "bpf_prog_pack_alloc": "BPF programs",
        "pcpu_create_chunk": "per-CPU allocator",
        "__se_sys_swapon": "swap maps",
        "__deflate_init": "compression work space",
        "lz4_init": "compression work space",
        "dm_bufio_client_create": "device-mapper buffers",
        "n_tty_open": "terminal buffers",
        "bpf_map_area_alloc": "BPF maps",
        "__bpf_map_area_alloc": "BPF maps",
        "bpf_prog_alloc_no_stats": "BPF programs",
        "bpf_prog_alloc": "BPF programs",
        "bpf_jit_alloc_exec": "BPF programs",
        "module_alloc": "module code and data",
        "load_module": "module code and data",
        "move_module": "module code and data",
        "zram_meta_alloc": "zram tables",
        "__do_sys_swapon": "swap maps",
        "alloc_large_system_hash": "boot-time hash tables",
        "pcpu_mem_zalloc": "per-CPU allocator",
        "kvmalloc_node": "kvmalloc (caller not recorded)",
        "__kvmalloc_node": "kvmalloc (caller not recorded)",
    }
    return known.get(function, function or "unknown")


def list_areas(ctx, lookup) -> tuple[list[VmArea], dict]:
    """Return the areas and a few totals. ``ctx`` is a ``pages.PageContext``."""
    p = ctx.p
    notes: dict = {"supported": False}
    heads, roots, reason = _list_heads(ctx, p)
    if heads is None:
        notes["reason"] = reason
        return [], notes
    list_off = p.offset("vmap_area", "list")
    start_off = p.offset("vmap_area", "va_start")
    end_off = p.offset("vmap_area", "va_end")
    vm_off = p.offset("vmap_area", "vm")
    o = {name: p.offset("vm_struct", name) for name in ("addr", "size", "flags", "pages", "nr_pages", "caller")}
    list_nodes, ends = [], []
    for head in heads:
        nodes, end = _walk_list(ctx, head)
        list_nodes += nodes
        ends.append(end)
    list_end = ends[0] if len(set(ends)) == 1 else "; ".join(f"node {i}: {end}" for i, end in enumerate(ends))
    tree_nodes, tree_notes = _walk_tree(ctx, p, roots)
    order: list[int] = []
    known: set[int] = set()
    for va in [node - list_off for node in list_nodes] + tree_nodes:
        if va not in known:
            known.add(va)
            order.append(va)
    areas: list[VmArea] = []
    without_vm = pointers_read = over_budget = 0
    for va in order:
        start = ctx.u64(va + start_off) or 0
        vm = ctx.u64(va + vm_off)
        if not vm or vm < 0xFFFF_8000_0000_0000:
            without_vm += 1
            continue
        raw = ctx.read_kva(vm, max(64, max(o.values()) + 8))
        if raw is None or struct.unpack_from("<Q", raw, o["addr"])[0] != start:
            without_vm += 1
            continue
        end = ctx.u64(va + end_off) or 0
        flags = struct.unpack_from("<Q", raw, o["flags"])[0]
        pages_ptr = struct.unpack_from("<Q", raw, o["pages"])[0]
        nr_pages = struct.unpack_from("<I", raw, o["nr_pages"])[0]
        caller_va = struct.unpack_from("<Q", raw, o["caller"])[0]
        caller = (lookup.name(caller_va) if caller_va else None) or (f"{caller_va:#x}" if caller_va else "unknown")
        frames: list[int] = []
        if pages_ptr and 0 < nr_pages <= MAX_PAGES_PER_AREA and pointers_read + nr_pages > MAX_PAGE_POINTERS:
            over_budget += 1  # areas may all name one page array: one budget for the whole list
        elif pages_ptr and 0 < nr_pages <= MAX_PAGES_PER_AREA:
            pointers_read += nr_pages
            blob = ctx.read_kva(pages_ptr, nr_pages * 8)
            if blob is not None:
                for page in struct.unpack(f"<{nr_pages}Q", blob):
                    frame = record_pfn(ctx, page, exact=True)
                    if frame is not None:
                        frames.append(frame)
        areas.append(VmArea(start, end, flags, caller, frames, caller_va or 0))
    areas.sort(key=lambda area: area.start)
    list_set = {node - list_off for node in list_nodes}
    tree_set = set(tree_nodes)
    total_pages = sum(len(area.pages) for area in areas if area.flags & VM_ALLOC)
    notes = {
        "supported": True,
        "areas": len(areas),
        "areas_without_vm_struct": without_vm,
        "areas_pages_not_read": over_budget,
        "vmap_nodes": len(heads),
        "list_nodes": len(list_set),
        "list_end": list_end,
        "tree_nodes": len(tree_set),
        **tree_notes,
        "only_in_list": len(list_set - tree_set),
        "only_in_tree": len(tree_set - list_set),
        "vmalloc_pages_found": total_pages,
        "nr_vmalloc_pages": _atomic(ctx, "nr_vmalloc_pages"),
    }
    return areas, notes


def _walk_list(ctx, head: int) -> tuple[list[int], str]:
    """``list_head`` nodes after ``head``, and how the walk ended."""
    nodes: list[int] = []
    seen = {head}
    node = ctx.u64(head)
    while True:
        if node is None:
            return nodes, "unreadable next pointer"
        if node == head:
            return nodes, "back at the list head"
        if not node:
            return nodes, "null next pointer"
        if node in seen:
            return nodes, "returned to an earlier node, not the head"
        if len(nodes) >= MAX_AREAS:
            return nodes, "stopped at the limit"
        seen.add(node)
        nodes.append(node)
        node = ctx.u64(node)


def _list_heads(ctx, p):
    """(list heads, tree roots, "") of the busy vmap areas, or (None, None, reason).

    Up to Linux 6.8 one list, ``vmap_area_list``, and one tree, ``vmap_area_root``; from 6.9 one ``busy`` list
    and tree per ``vmap_nodes`` entry. Tree roots are addresses of an ``rb_root``; a missing root is None."""
    if "vmap_area_list" in p.symbols:
        return [p.symbol("vmap_area_list")], [p.symbols.get("vmap_area_root")], ""
    if "vmap_nodes" not in p.symbols or "nr_vmap_nodes" not in p.symbols:
        return None, None, "neither vmap_area_list nor vmap_nodes with nr_vmap_nodes is in the recovered symbols"
    try:
        stride = p.size("vmap_node")
        head_off, root_off = p.offset("vmap_node", "busy.head"), p.offset("vmap_node", "busy.root")
    except Exception as error:  # noqa: BLE001 - a BTF without the node type: report, do not guess
        return None, None, f"the vmap nodes cannot be read: {error}"
    nodes = ctx.u64(p.symbol("vmap_nodes"))
    raw = ctx.read_kva(p.symbol("nr_vmap_nodes"), 4)
    count = struct.unpack("<I", raw)[0] if raw else None
    if not nodes or count is None or not 0 < count <= MAX_VMAP_NODES:
        return None, None, f"vmap_nodes or nr_vmap_nodes could not be read or is implausible ({count})"
    bases = [nodes + index * stride for index in range(count)]
    return [base + head_off for base in bases], [base + root_off for base in bases], ""


def _walk_tree(ctx, p, roots) -> tuple[list[int], dict]:
    """``vmap_area`` addresses in the busy trees (each root the address of an ``rb_root``), and counts of what
    was cut off."""
    notes = {"tree_unreadable": 0, "tree_repeated": 0}
    if None in roots:
        notes["tree_reason"] = "vmap_area_root is not in the recovered symbols"
        return [], notes
    try:
        rb_off = p.offset("vmap_area", "rb_node")
        right_off = p.offset("rb_node", "rb_right")
        left_off = p.offset("rb_node", "rb_left")
    except Exception as error:  # a BTF without these fields: report, do not guess
        notes["tree_reason"] = str(error)
        return [], notes
    found: list[int] = []
    seen: set[int] = set()
    stack = [top for top in (ctx.u64(root) for root in roots) if top]
    while stack and len(found) < MAX_AREAS:
        node = stack.pop()
        if node in seen:
            notes["tree_repeated"] += 1
            continue
        seen.add(node)
        right = ctx.u64(node + right_off)
        left = ctx.u64(node + left_off)
        if right is None or left is None:
            notes["tree_unreadable"] += 1
            continue
        found.append(node - rb_off)
        for child in (right, left):
            if child:
                stack.append(child)
    return found, notes


def _atomic(ctx, name: str) -> int | None:
    if name not in ctx.p.symbols:
        return None
    data = ctx.read_kva(ctx.p.symbols[name], 8)
    return None if data is None else struct.unpack("<q", data)[0]


def summarise(areas: list[VmArea]) -> list[dict]:
    """Pages per purpose, largest first."""
    pages: collections.Counter = collections.Counter()
    counts: collections.Counter = collections.Counter()
    for area in areas:
        group = caller_group(area.caller) if area.kind == "vmalloc" else area.kind
        pages[group] += len(area.pages)
        counts[group] += 1
    return [{"purpose": group, "areas": counts[group], "pages": pages[group]} for group, _ in pages.most_common()]
