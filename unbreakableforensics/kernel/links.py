"""Kernel lists walked both ways, for capture trust.

A ``struct list_head`` holds ``next`` at offset 0 and ``prev`` at offset 8 (include/linux/types.h). In a
consistent list every entry's ``next`` points back with its ``prev``. Walking forward from the head and checking
that back pointer at each step counts the links that do not agree as copied. A careful unlink fixes both
directions, so this finds change during a live capture and careless tampering, not a careful rootkit; the
capture trust row says so. Standard library only.
"""

from __future__ import annotations

MAX_NODES = 1_000_000  # a walk that has not come home by then is reported as cut, not followed for ever


MAX_DISTANCES = 1000  # distances kept per list; the count of disagreements is never cut


def walk_both_ways(ctx, head: int | None, locate=None) -> dict:
    """{"nodes", "back_mismatches", "complete", "reason", "distances"} for the list whose head is at ``head``.

    ``locate`` maps a kernel virtual address to its offset in the image file. For each back pointer that does
    not agree, the distance in bytes between the entry and the back pointer it was compared with is kept: LEMON
    copies in ascending physical order, so a short distance means the two were copied close together in time."""
    if not head:
        return {"nodes": 0, "back_mismatches": None, "complete": False, "reason": "the list head is not known",
                "distances": []}
    node, seen, mismatches, distances = head, set(), 0, []
    while True:
        seen.add(node)
        following = ctx.u64(node)
        if not following:
            return {"nodes": len(seen) - 1, "back_mismatches": mismatches, "complete": False,
                    "reason": "a next pointer could not be read", "distances": distances}
        if ctx.u64(following + 8) != node:
            mismatches += 1
            if locate is not None and len(distances) < MAX_DISTANCES:
                here, there = locate(node), locate(following + 8)
                if here is not None and there is not None:
                    distances.append(abs(there - here))
        if following == head:
            return {"nodes": len(seen) - 1, "back_mismatches": mismatches, "complete": True, "reason": "",
                    "distances": distances}
        if following in seen:
            return {"nodes": len(seen) - 1, "back_mismatches": mismatches, "complete": False,
                    "reason": "the list led back to an earlier entry, not to its head", "distances": distances}
        if len(seen) > MAX_NODES:
            return {"nodes": len(seen) - 1, "back_mismatches": mismatches, "complete": False,
                    "reason": f"the walk stopped at its limit of {MAX_NODES:,} entries", "distances": distances}
        node = following


def _locator(ctx):
    """Kernel virtual address to image file offset, or None when the reader cannot say."""
    image = getattr(getattr(ctx, "memory", None), "image", None)
    if image is None or not hasattr(ctx, "kva"):
        return None

    def locate(va):
        pa = ctx.kva(va)
        return None if pa is None else image.offset_of(pa)

    return locate


def kernel_lists(ctx, profile, vmalloc_heads) -> dict:
    """The task, module and vmalloc lists walked both ways. ``vmalloc_heads`` are the busy-list heads (one
    before Linux 6.9, one per vmap node from 6.9), or None when they could not be found."""
    found = {}
    locate = _locator(ctx)
    try:
        tasks_head = profile.symbol("init_task") + profile.offset("task_struct", "tasks")
    except Exception:  # noqa: BLE001 - recorded as not known, never fatal
        tasks_head = None
    found["tasks"] = walk_both_ways(ctx, tasks_head, locate)
    found["modules"] = walk_both_ways(ctx, profile.symbols.get("modules"), locate)
    heads = vmalloc_heads or []
    walks = [walk_both_ways(ctx, head, locate) for head in heads]
    found["vmalloc_areas"] = {
        "nodes": sum(w["nodes"] for w in walks),
        "back_mismatches": None if not walks or any(w["back_mismatches"] is None for w in walks)
        else sum(w["back_mismatches"] for w in walks),
        "complete": bool(walks) and all(w["complete"] for w in walks),
        "reason": "; ".join(w["reason"] for w in walks if w["reason"]) if walks
        else "the vmalloc list heads are not known",
        "lists": len(walks),
        "distances": [d for w in walks for d in w["distances"]][:MAX_DISTANCES]}
    return found
