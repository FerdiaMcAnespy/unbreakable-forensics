"""Processes, their memory regions, open files, and the physical pages they map.

Sources (Linux v6.1): ``struct task_struct`` (``tasks`` list from
``init_task``, which links one entry per process, i.e. per thread-group
leader; ``thread_group`` links the other threads), ``struct mm_struct``
(``pgd``, ``mm_mt``, ``start_stack``, ``start_brk``, ``brk``,
``arg_start``, ``arg_end``), ``struct vm_area_struct``, ``struct
files_struct`` and ``struct fdtable``.

Linux 6.1 keeps a process's memory regions (VMAs) in a maple tree
(``include/linux/maple_tree.h``, ``lib/maple_tree.c``). Nodes are 256 bytes,
aligned to 256; an encoded node pointer keeps the node type in bits 3 to 6,
and the root pointer also has bit 1 set. ``maple_range_64`` and
``maple_leaf_64`` nodes have a parent pointer, 15 pivots and 16 slots, with a
metadata byte giving the last used slot at offset 248 when the node is not
full; ``maple_arange_64`` nodes have a parent, 9 pivots, 10 slots, 10 gaps and
the metadata at offset 240. Types 2 and 3 are internal nodes whose slots point
to child nodes; type 1 is a leaf whose slots hold the VMA pointers. Every VMA
read is checked: its ``vm_mm`` must point back to the process's mm.

Every node records its parent: the root node holds the tree's address with
bit 0 set, and a child holds its parent node's address with the slot number in
bits 3 to 7 and the value 6 in bits 1 and 2 when the parent is a 64-bit range
node (``mte_set_parent`` in ``lib/maple_tree.c``). The tree replaces nodes
when it changes and frees the old ones, so a node whose parent field does not
hold the expected value was moved, freed or reused after the structure pointing
to it was copied: the tree changed while the capture was being taken. Three
cases are told apart. A node whose parent chain still leads to this tree's root
was only moved under a new parent node, and is used. Otherwise the node cache
(the ``maple_node`` slab) is searched for the node that replaced it, which
holds the same parent value; if exactly one plausible replacement is found the
walk continues there and the process is flagged as repaired (the regions under
that node come from a slightly later state of the tree). Otherwise the regions
under it are missing from the tree walk and the process is flagged.

Every region object is also looked for directly in the region cache (the
``vm_area_struct`` slab), by its ``vm_mm`` field. Freed objects keep their old
contents when ``init_on_free`` is off, so an object found only there is used
only if it overlaps none of the regions found through the tree (live regions
never overlap); it is marked as found only in the object cache. Pages still
outside every region are reported as ``[no region]`` rather than guessed.

Region names follow the rules ``/proc/PID/maps`` uses: the mapped file's
path, ``[heap]``, ``[stack]``, or the name Android gives anonymous regions
(``anon_vma_name``, shown as ``[anon:NAME]``).

Open files are read from ``task->files->fdt->fd[0 .. max_fds-1]``. The kind
of each file comes from the inode's type bits (``i_mode & S_IFMT``). A socket's
dentry is named after its protocol (``sock_alloc_file`` in ``net/socket.c``
uses ``sk_prot_creator->name``, for example ``TCP`` or ``UNIX``), and an
anonymous inode's dentry after its purpose (for example ``[eventpoll]``).

Credentials come from ``struct cred`` (``include/linux/cred.h``). A task has
two pointers to one: ``real_cred`` (the objective credentials, used when other
tasks act on this one) and ``cred`` (the subjective credentials it acts with).
They normally point to the same object; ``override_creds`` points ``cred``
somewhere else for a short time. The user ID, effective user ID and
capabilities are read through ``cred``, the uid also through ``real_cred``,
and whether the two pointers differ is recorded. Capabilities are a
``kernel_cap_t``: in Linux 6.1 a struct holding ``__u32 cap[2]`` (``cap[0]``
holds capabilities 0 to 31), from Linux 6.3 a struct holding one ``u64 val``.
Both are read as one 64-bit mask; any other layout, or a field the profile does
not have, leaves the value unknown (``None``), never guessed.

The parent is ``task->real_parent``. Its thread group ID (``tgid``) is
recorded as ``parent_tgid``, because ``/proc/PID/status`` shows the parent
that way (``task_tgid_nr_ns(rcu_dereference(p->real_parent), ns)`` in
``fs/proc/array.c``): a process forked by one of its parent's threads still
names the parent process. ``init_task`` is its own parent
(``.real_parent = &init_task`` in ``init/init_task.c``). The chain of parents
is built from these in ``process_view.py``.

The file a process was started from is ``task->mm->exe_file`` (``struct
file __rcu *exe_file`` in ``struct mm_struct``, the file ``/proc/PID/exe``
links to through ``get_task_exe_file`` in ``kernel/fork.c``), turned into a
path through its ``f_path`` with ``files.PathResolver``. A kernel thread has
no ``mm``, so nothing is read for it ("not read"); a pointer that cannot be
followed leaves the path unknown, never guessed.
"""

from __future__ import annotations

import bisect
import collections
import struct
from dataclasses import dataclass, field

from . import profile as profile_mod
from .memory import PAGE_SIZE
from .pages import read_pointer

MAPLE_NODE_MASK = 0xFF
MAPLE_NODE_SIZE = 256
MAPLE_LEAF_64, MAPLE_RANGE_64, MAPLE_ARANGE_64 = 1, 2, 3
MAPLE_PARENT_ROOT = 0x1
MAPLE_PARENT_RANGE64 = 0x6
MAPLE_PARENT_SLOT_SHIFT = 3
KERNEL_SPACE = 0xFFFF_8000_0000_0000
# Where a 32-bit kernel's space starts when its configuration was not read: the usual 3 GiB/1 GiB split
# (CONFIG_PAGE_OFFSET 0xC0000000). The context's kernel_start, read from the configuration, wins.
KERNEL_SPACE_32 = 0xC000_0000
MAX_TASKS = 100_000
MAX_VMAS = 200_000
MAX_FDS = 65_536
MAX_THREAD_NODES = 1_000_000  # thread list nodes walked over every group of one reader
MAX_FD_SLOTS_IN_ALL = 64 * MAX_FDS  # fd table slots read over every process of one reader
MAX_BLOCK_FRAMES = 1 << 22  # page frames stepped one by one through block mappings in one attribute() call
BLOCK_OVER_BUDGET = "[block not stepped: frame limit reached]"
S_IFMT = 0o170000
FILE_KINDS = {0o140000: "socket", 0o120000: "symlink", 0o100000: "file", 0o060000: "block device",
              0o040000: "directory", 0o020000: "character device", 0o010000: "pipe", 0: "anonymous inode"}


@dataclass
class Region:
    start: int
    end: int
    flags: int
    name: str
    resident: int = 0  # pages present in the capture through this process's page tables
    source: str = "tree"  # "tree", "object cache", "tree, object freed" or "freed object"
    vma: int = 0  # address of the vm_area_struct, for checks that read more of it (kernel/codepages.py)

    @property
    def perms(self) -> str:
        return ("r" if self.flags & 1 else "-") + ("w" if self.flags & 2 else "-") + \
               ("x" if self.flags & 4 else "-") + ("s" if self.flags & 8 else "p")


@dataclass
class OpenFile:
    fd: int
    kind: str
    name: str
    file: int = 0  # address of the struct file, for the channels reader (kernel/ipc.py); 0 when not read
    inode: int = 0  # address of its struct inode; 0 when not read


@dataclass
class Process:
    pid: int | None  # None when it could not be read
    ppid: int | None
    comm: str
    uid: int | None
    task: int
    mm: int
    state: str = ""
    start_seconds: float | None = None  # since boot (CLOCK_BOOTTIME)
    threads: int = 1
    region_tree_incomplete: bool = False
    region_tree_repaired: bool = False
    regions_in_tree: int = 0
    regions_in_object_cache: int = 0
    regions_in_both: int = 0
    region_walk: str = ""  # "maple tree" or "list and rb-tree": how the regions were reached
    regions_added_from_cache: int = 0
    argv0: str = ""
    arguments: str = ""
    files_struct: int = 0
    regions: list[Region] = field(default_factory=list)
    earlier_regions: list[Region] = field(default_factory=list)  # freed region objects still in the cache
    open_files: list[OpenFile] = field(default_factory=list)
    mapped_pages: int = 0
    unique_pages: int = 0
    page_classes: collections.Counter = field(default_factory=collections.Counter)
    region_pages: collections.Counter = field(default_factory=collections.Counter)  # name -> pages
    euid: int | None = None  # cred->euid; None when unknown
    real_cred_differs: bool | None = None  # task->real_cred != task->cred; None when unknown
    real_cred_uid: int | None = None  # real_cred->uid
    cap_effective: int | None = None  # cred->cap_effective as one 64-bit mask
    cap_permitted: int | None = None  # cred->cap_permitted as one 64-bit mask
    parent_tgid: int | None = None  # real_parent->tgid; None when it could not be read
    exe_path: str = ""  # mm->exe_file as a path, or why it is not known (EXE_* below)
    found_by: str = "task list"  # FOUND_BY_LIST or FOUND_BY_PID_TABLE
    task_flags: int | None = None  # task_struct.flags; None when the profile has no such field or it was unreadable

    @property
    def kernel_thread(self) -> bool:
        # The kernel's own mark when it was read: an app caught while exiting has already let go of its memory
        # (mm is null) but is not a kernel thread. Without the flags, no memory is the best guess.
        if self.task_flags is not None:
            return bool(self.task_flags & PF_KTHREAD)
        return not self.mm

    @property
    def exiting(self) -> bool:
        """The kernel has started to shut this task down (PF_EXITING); False when the flags were not read."""
        return self.task_flags is not None and bool(self.task_flags & PF_EXITING)


@dataclass
class Owner:
    """Who maps one physical page: the first process seen, and how many map it."""

    pid: int
    region: str
    mappings: int = 1
    processes: int = 1
    last_pid: int = 0


# include/linux/sched.h, the same values at v5.10, v6.1 and v6.12:
# https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/sched.h
PF_EXITING = 0x00000004
PF_KTHREAD = 0x00200000


def _state(value: int | None, exit_state: int | None) -> str:
    if exit_state and exit_state & 0x20:
        return "Z"
    if exit_state and exit_state & 0x10:
        return "X"
    if value is None:
        return "?"
    if value == 0:
        return "R"
    if value & 0x402 == 0x402:
        return "I"
    for bit, letter in ((1, "S"), (2, "D"), (4, "T"), (8, "t"), (0x40, "P")):
        if value & bit:
            return letter
    return f"{value:#x}"


# Why a process has no started-from path. "not read": nothing was read on purpose; "unknown": a read failed.
EXE_KERNEL_THREAD = "not read (kernel thread: it has no memory of its own)"
EXE_EXITING = "not read (process exiting: it has already released its memory)"
EXE_NO_FIELD = "not read (the profile has no mm_struct.exe_file)"
EXE_NO_FILE = "unknown (no file recorded)"
EXE_POINTER = "unknown (the pointer to the file could not be followed)"
EXE_NO_PATH = "unknown (the file's path could not be read)"

# How a process was reached: the walk of the task list from init_task (forwards, then backwards when the forward walk
# was cut), the task list followed on from a leader in the PID table (init_pid_ns.idr), or only the PID table.
FOUND_BY_LIST = "task list"
FOUND_BY_LIST_BACKWARD = "task list, walked backwards from init_task"
FOUND_BY_LIST_RESUMED = "task list, followed on from a PID table entry"
FOUND_BY_PID_TABLE = "PID table only"

PID_TABLE_MEANING = ("Such a process was in the PID table but not in the task list when its page was captured. On a "
                     "live capture, timing (the capture is not taken in one instant) can account only for a process "
                     "that started during the capture; the cause is otherwise not established. It is an indicator "
                     "to investigate together with the hidden-process check (K7), never proof of hiding.")


def state_field(p) -> str:
    """The task state field: "__state" from Linux 5.14, "state" before (5.10)."""
    return "__state" if p.has_field("task_struct", "__state") else "state"


def walk_sentence(walk) -> str:
    """What the outputs say when the task-list walk did not come back to init_task, or a thread list or an open-file
    table was not read to its end; "" when none of these happened."""
    cut = (walk or {}).get("thread_lists_shared", 0) + (walk or {}).get("thread_lists_over_budget", 0)
    threads = (f"Thread groups whose thread list was not walked to its end: {cut:,} (the list was one another group "
               f"had already walked, or the limit of {MAX_THREAD_NODES:,} thread list entries was reached); their "
               "thread counts are at least, not exact.") if cut else ""
    tables = (walk or {}).get("fd_tables_shared", 0) + (walk or {}).get("fd_tables_over_budget", 0)
    if tables:
        threads += (" " if threads else "") + (
            f"Open-file tables not read: {tables:,} (the fd array was one another process's table already named, or "
            f"the limit of {MAX_FD_SLOTS_IN_ALL:,} fd slots was reached); their open files are not listed.")
    if not walk or walk.get("complete"):
        return threads
    return threads + (" " if threads else "") + (
            f"The kernel's process list could not be read to its end ({walk.get('reason')}), so only "
            f"{walk.get('listed', 0):,} processes were listed{route_sentence(walk)}. A process after that point was "
            "not read unless the PID table holds it, and a process that is not listed is not shown to be absent.")


def route_sentence(walk: dict) -> str:
    """How many processes the other routes along the task list reached; "" when they reached none."""
    parts = []
    if walk.get("backward"):
        parts.append(f"{walk['backward']:,} of them by walking the list backwards from init_task (that walk ended: "
                     f"{walk.get('backward_end')})")
    if walk.get("resumed"):
        parts.append(f"{walk['resumed']:,} more were reached by following the list on from tasks in the PID table")
    return (" from init_task; " + "; ".join(parts)) if parts else ""


def pid_table_sentence(walk: dict) -> str:
    """What the reports say about processes found only in the PID table; "" when there is nothing to say."""
    if not walk or "from_pid_table" not in walk:
        return ""
    if walk["from_pid_table"] is None:
        return f"The PID table was not read for missing processes ({walk.get('pid_table_not_read', 'unknown')})."
    count, unreadable = walk["from_pid_table"], walk.get("unreadable_pid_table_tasks") or 0
    text = (f"{count:,} process{'' if count == 1 else 'es'} came from the kernel's PID table only (found_by "
            f"\"{FOUND_BY_PID_TABLE}\").")
    if unreadable:
        text += f" {unreadable:,} more PID table task{'' if unreadable == 1 else 's'} could not be read and " \
                f"{'is' if unreadable == 1 else 'are'} not listed."
    return text + (" " + PID_TABLE_MEANING if count else "")


ANDROID_TAG_CLEAR = 0x00FF_FFFF_FFFF_FFFF
NAME_NOT_READABLE = "name not readable"


class TaskReader:
    def __init__(self, ctx):
        p = ctx.p
        self.ctx = ctx
        self.rejected_vmas = 0
        self.walk = None  # set by processes(): whether the task list came back to init_task
        self.thread_owner: dict[int, int] = {}  # thread list node -> the group leader whose walk reached it
        self.stopped_walks: dict[str, set[int]] = {}  # kind -> leaders or files_structs not read to the end
        self.stale_nodes = 0  # freed or reused nodes with no single replacement
        self.repaired_nodes = 0  # freed or reused nodes replaced from the node cache
        self.ambiguous_nodes = 0  # more than one plausible replacement: none used
        self.damaged_names = 0  # region names with bytes a name cannot hold
        self.moved_nodes = 0  # nodes found under a newer parent in the same tree
        self.cache_regions_overlapping = 0  # live regions only in the object cache that overlap: not used
        self.cache_regions_added = 0  # live regions only in the object cache, used
        self.tree_regions_freed = 0  # reached through the tree but freed when copied, used
        self.freed_region_objects = 0  # freed, not used to place pages (earlier regions)
        self.list_regions = 0  # linked-list walk (Linux before 6.1): regions reached, summed over processes
        self.rb_regions = 0  # red-black tree walk: regions reached
        self.rb_only_regions = 0  # reached by the red-black tree but not by the list
        self.list_only_regions = 0  # reached by the list but not by the red-black tree
        self.map_count_differs = 0  # processes whose list length differs from mm_struct.map_count
        self.last_walk: dict = {}  # counts from the most recent list and tree walk
        self.node_index: dict[int, list[int]] = {}
        self.vma_index: dict[int, list[int]] | None = None
        self.pm = None
        self.avc_caches: set[int] | None = None
        self.shape = profile_mod.layout_shape(p)
        if self.shape["regions"] is None:
            raise profile_mod.ProfileError(
                "the BTF shows neither mm_struct.mm_mt (maple tree) nor mm_struct.mmap with "
                "vm_area_struct.vm_next (linked list), so the memory regions cannot be read")
        self.o = {
            "tasks": p.offset("task_struct", "tasks"),
            "pid": p.offset("task_struct", "pid"),
            "tgid": p.offset("task_struct", "tgid"),
            "comm": p.offset("task_struct", "comm"),
            "mm": p.offset("task_struct", "mm"),
            "real_parent": p.offset("task_struct", "real_parent"),
            "cred": p.offset("task_struct", "cred"),
            # Linux 5.14 renamed "volatile long state" (v5.10 sched.h line 649) to "unsigned int __state" (v5.15
            # line 731); the low 32 bits of the little-endian long hold the same value, so both are read as <I.
            "state": p.offset("task_struct", state_field(p)),
            "exit_state": p.offset("task_struct", "exit_state"),
            "start_boottime": p.offset("task_struct", "start_boottime"),
            "files": p.offset("task_struct", "files"),
            "uid": p.offset("cred", "uid"),
            "pgd": p.offset("mm_struct", "pgd"),
            "start_stack": p.offset("mm_struct", "start_stack"),
            "start_brk": p.offset("mm_struct", "start_brk"),
            "brk": p.offset("mm_struct", "brk"),
            "arg_start": p.offset("mm_struct", "arg_start"),
            "arg_end": p.offset("mm_struct", "arg_end"),
            "vm_start": p.offset("vm_area_struct", "vm_start"),
            "vm_end": p.offset("vm_area_struct", "vm_end"),
            "vm_flags": p.offset("vm_area_struct", "vm_flags"),
            "vm_file": p.offset("vm_area_struct", "vm_file"),
            "vm_mm": p.offset("vm_area_struct", "vm_mm"),
            "fdt": p.offset("files_struct", "fdt"),
            "max_fds": p.offset("fdtable", "max_fds"),
            "fd": p.offset("fdtable", "fd"),
            "f_inode": p.offset("file", "f_inode"),
            "i_mode": p.offset("inode", "i_mode"),
        }
        from . import pidtable  # late: pidtable -> syscalls -> rammap -> tasks would be a cycle at import time

        links, reason = pidtable.thread_list_offsets(p)
        if links is None:
            raise profile_mod.ProfileError(f"the threads of a process cannot be listed: {reason}")
        self.o.update(links)
        if self.shape["regions"] == "maple":
            self.o["mm_mt"] = p.offset("mm_struct", "mm_mt")
            self.o["ma_root"] = p.offset("maple_tree", "ma_root")
        else:
            for name, struct_name, field_path in (
                    ("mmap", "mm_struct", "mmap"), ("map_count", "mm_struct", "map_count"),
                    ("mm_rb", "mm_struct", "mm_rb"), ("vm_next", "vm_area_struct", "vm_next"),
                    ("vm_rb", "vm_area_struct", "vm_rb"), ("rb_node", "rb_root", "rb_node"),
                    ("rb_left", "rb_node", "rb_left"), ("rb_right", "rb_node", "rb_right")):
                self.o[name] = p.offset(struct_name, field_path)
        try:  # used to tell live region objects from freed ones
            self.o["anon_vma_chain"] = p.offset("vm_area_struct", "anon_vma_chain")
            self.o["avc_same_vma"] = p.offset("anon_vma_chain", "same_vma")
        except Exception:
            self.o["anon_vma_chain"] = None
        # CONFIG_ANON_VMA_NAME (set on Android) names anonymous regions. From Linux 6.1 the field
        # points to a struct anon_vma_name in kernel memory; in 5.15 it is a const char __user
        # pointer into the process's own memory. If the BTF shows neither, there are no names.
        self.o["anon_name"] = None
        form = self.shape["anon_name"]
        try:
            if form in ("struct", "user_string"):
                self.o["anon_name"] = p.offset("vm_area_struct", "anon_name")
            if form == "struct":
                self.o["anon_name_name"] = p.offset("anon_vma_name", "name")
        except Exception:
            self.o["anon_name"] = None
        self.o["exe_file"] = _optional_offset(p, "mm_struct", "exe_file")
        self.o["euid"] = _optional_offset(p, "cred", "euid")
        self.o["real_cred"] = _optional_offset(p, "task_struct", "real_cred")
        self.o["flags"] = _optional_offset(p, "task_struct", "flags")
        self.o["env_start"] = _optional_offset(p, "mm_struct", "env_start")
        self.o["env_end"] = _optional_offset(p, "mm_struct", "env_end")
        self.caps = {name: _cap_field(p, name) for name in ("cap_effective", "cap_permitted")}

    def _int(self, va, fmt="<i"):
        size = struct.calcsize(fmt)
        data = self.ctx.read_kva(va, size)
        return None if data is None else struct.unpack(fmt, data)[0]

    # ---- processes ----
    def processes(self) -> list[Process]:
        ctx, o = self.ctx, self.o
        init = ctx.p.symbol("init_task")
        head = init + o["tasks"]
        found: list[Process] = [self._process(init)]
        node = read_pointer(ctx, head)  # list_head.next, a pointer of the kernel's own size
        seen = {head}
        while node and node not in seen and len(found) < MAX_TASKS:
            seen.add(node)
            found.append(self._process(node - o["tasks"]))
            node = read_pointer(ctx, node)
        # A live capture is not atomic: the list can be cut while it is read. Say so; never return a short list quietly.
        if node == head:
            reason = ""
        elif not node:
            reason = "a next pointer in the task list could not be read"
        elif node in seen:
            reason = "the task list led back to an earlier task, not to init_task"
        else:
            reason = f"the walk stopped at its limit of {MAX_TASKS:,} tasks"
        backward, backward_end = [], ""
        if reason and len(found) < MAX_TASKS:
            backward, backward_end = self._walk_back(head, seen, MAX_TASKS - len(found))
        for task in backward:
            process = self._process(task)
            process.found_by = FOUND_BY_LIST_BACKWARD
            found.append(process)
        self.walk = {"complete": not reason, "listed": len(found), "reason": reason}
        if reason:
            self.walk.update(backward=len(backward), backward_end=backward_end)
        self.walk.update({key: len(tasks) for key, tasks in getattr(self, "stopped_walks", {}).items()})
        return found

    def _kernel_pointer(self, value: int) -> bool:
        """Could ``value`` point into kernel memory? The list poison (LIST_POISON1/2) and user addresses cannot."""
        if self._word() == 8:
            return value >= KERNEL_SPACE
        return value >= (getattr(self.ctx, "kernel_start", None) or KERNEL_SPACE_32)

    def _walk_back(self, head: int, seen: set[int], budget: int) -> tuple[list[int], str]:
        """Tasks reached from ``head`` through the prev pointers, up to a task already in ``seen``.

        The forward walk follows next pointers; when one of them was copied after the list changed, the tasks after it
        are still linked from the other end. A task taken off the list has LIST_POISON2 as its prev pointer
        (``list_del_rcu`` in include/linux/rculist.h), so the walk stops there and says so."""
        found: list[int] = []
        node = read_pointer(self.ctx, head + self._word())
        while True:
            if node is None or node == 0:
                return found, "a prev pointer could not be read"
            if node in seen:
                return found, "met the forward walk"
            if not self._kernel_pointer(node):
                return found, f"a prev pointer is not a kernel address ({node:#x})"
            if len(found) >= budget:
                return found, f"the walk stopped at its limit of {MAX_TASKS:,} tasks"
            seen.add(node)
            found.append(node - self.o["tasks"])
            node = read_pointer(self.ctx, node + self._word())

    def _resume(self, task: int, reached: set[int], budget: int) -> tuple[list[int], str]:
        """Tasks reached through the next pointers from ``task``, a thread-group leader the PID table holds.

        The PID table's tasks are alive, so their place in the list is as good a starting point as init_task. Only
        thread-group leaders are on the task list: the first entry that is not one ends the walk. ``reached`` holds
        the list nodes already listed; the walk ends when it meets one."""
        found: list[int] = []
        node = read_pointer(self.ctx, task + self.o["tasks"])
        while True:
            if node is None or node == 0:
                return found, "a next pointer could not be read"
            if node in reached:
                return found, "joined the tasks already listed"
            if not self._kernel_pointer(node):
                return found, "a next pointer is not a kernel address"
            if len(found) >= budget:
                return found, "the task limit was reached"
            candidate = node - self.o["tasks"]
            pid, tgid = self._int(candidate + self.o["pid"]), self._int(candidate + self.o["tgid"])
            if pid is None or tgid is None or pid != tgid or pid <= 0:
                return found, "not a thread-group leader"
            reached.add(node)
            found.append(candidate)
            node = read_pointer(self.ctx, node)

    def pid_table_processes(self, walked: list[Process], profile) -> list[Process]:
        """Thread-group leaders in the PID table (init_pid_ns.idr) that the task-list walk did not reach.

        A live capture is not atomic, so the newest processes can be in the PID table and missing from the task
        list. Each is built with _process() and marked FOUND_BY_PID_TABLE; threads (pid != tgid) are left out, and
        a task whose pid or tgid cannot be read is counted, not listed. The counts go into ``self.walk``."""
        from . import pidtable  # late: pidtable -> syscalls -> rammap -> tasks would be a cycle at import time

        table, reason = pidtable.read_pid_table(profile, self.ctx)
        walk = self.walk if self.walk is not None else {}
        if table is None:
            walk.update(from_pid_table=None, unreadable_pid_table_tasks=None, pid_table_not_read=reason)
            self.walk = walk
            return []
        known = {process.task for process in walked}
        reached = {task + self.o["tasks"] for task in known}
        found: list[Process] = []
        by_task: dict[int, Process] = {}
        unreadable = 0
        resume_ends: collections.Counter = collections.Counter()
        for task, _number in sorted(table.items(), key=lambda item: item[1]):
            if task in known or task in by_task:
                continue
            pid, tgid = self._int(task + self.o["pid"]), self._int(task + self.o["tgid"])
            if pid is None or tgid is None:
                unreadable += 1
                continue
            if pid != tgid:
                continue  # a thread: its leader is listed, or is itself in the table
            process = self._process(task)
            process.found_by = FOUND_BY_PID_TABLE
            found.append(process)
            by_task[task] = process
            reached.add(task + self.o["tasks"])
            # The task list goes on from this leader: what it reaches is in the list, whether or not the table has it.
            chain, end = self._resume(task, reached, max(0, MAX_TASKS - len(walked) - len(found)))
            resume_ends[end] += 1
            for linked in chain:
                if linked in by_task:
                    by_task[linked].found_by = FOUND_BY_LIST_RESUMED
                    continue
                process = self._process(linked)
                process.found_by = FOUND_BY_LIST_RESUMED
                found.append(process)
                by_task[linked] = process
        # A leader first listed from the table and then reached from another one is on the list: count it there.
        walk.update(from_pid_table=sum(p.found_by == FOUND_BY_PID_TABLE for p in found),
                    resumed=sum(p.found_by == FOUND_BY_LIST_RESUMED for p in found),
                    resume_ends=dict(resume_ends), unreadable_pid_table_tasks=unreadable)
        self.walk = walk
        return found

    def _process(self, task: int) -> Process:
        ctx, o = self.ctx, self.o
        pid = self._int(task + o["pid"])
        raw = ctx.read_kva(task + o["comm"], 16) or b""
        comm = raw.split(b"\0")[0].decode("utf-8", "replace")
        parent = read_pointer(ctx, task + o["real_parent"])
        ppid = self._int(parent + o["pid"]) if parent else None
        parent_tgid = self._int(parent + o["tgid"]) if parent else None
        cred = read_pointer(ctx, task + o["cred"])
        uid = self._int(cred + o["uid"], "<I") if cred else None
        mm = read_pointer(ctx, task + o["mm"]) or 0
        # A PID that could not be read stays unknown (None, an empty cell in processes.csv), never -1.
        process = Process(pid, ppid, comm, uid, task, mm, parent_tgid=parent_tgid)
        process.state = _state(self._int(task + o["state"], "<I"), self._int(task + o["exit_state"]))
        if o["flags"] is not None:
            process.task_flags = self._int(task + o["flags"], "<I")
        boottime = self._int(task + o["start_boottime"], "<Q")
        process.start_seconds = boottime / 1e9 if boottime is not None else None
        process.threads = self._count_threads(task)
        process.files_struct = read_pointer(ctx, task + o["files"]) or 0
        self._credentials(process, task, cred)
        return process

    def _credentials(self, process: Process, task: int, cred: int | None) -> None:
        """Effective user ID, the real_cred comparison and capabilities, where the profile has them."""
        ctx, o = self.ctx, self.o
        if cred and o["euid"] is not None:
            process.euid = self._int(cred + o["euid"], "<I")
        if o["real_cred"] is not None:
            real = read_pointer(ctx, task + o["real_cred"])
            if real and cred:  # a null or unreadable pointer leaves the comparison unknown
                process.real_cred_differs = real != cred
            if real:
                process.real_cred_uid = self._int(real + o["uid"], "<I")
        for name, layout in self.caps.items():
            if not cred or layout is None:
                continue
            offset, fmt = layout
            data = ctx.read_kva(cred + offset, 8)
            if data is None:
                continue
            words = struct.unpack(fmt, data)
            setattr(process, name, words[0] if len(words) == 1 else words[0] | words[1] << 32)

    def exe_path(self, process: Process, paths) -> str:
        """The path of ``mm->exe_file``, or why it is not known."""
        if not process.mm:
            return EXE_KERNEL_THREAD if process.kernel_thread else EXE_EXITING
        if self.o["exe_file"] is None:
            return EXE_NO_FIELD
        file = read_pointer(self.ctx, process.mm + self.o["exe_file"])
        if file is None:
            return EXE_POINTER
        if not file:
            return EXE_NO_FILE
        if self.ctx.read_kva(file, 8) is None:
            return EXE_POINTER
        try:
            path = paths.file_path(file)
        except (TypeError, ValueError):
            path = None
        return path if path else EXE_NO_PATH

    def _count_threads(self, task: int) -> int:
        return len(self.thread_tasks(task))

    def _walk_stopped(self, key: str, task: int) -> None:
        """Count a thread group whose list, or a files_struct whose fd table, was not read to its end, by kind, in
        ``self.walk``."""
        self.__dict__.setdefault("stopped_walks", {}).setdefault(key, set()).add(task)
        if getattr(self, "walk", None) is not None:
            self.walk[key] = len(self.stopped_walks[key])

    def thread_tasks(self, task: int) -> list[int]:
        """The task_struct of every thread in the group, the leader first, through ``thread_group``."""
        ctx = self.ctx
        from .pidtable import group_head

        head = group_head(ctx, task, self.o)
        node = read_pointer(ctx, head) if head is not None else None
        found, seen = [task], set()
        while node and node != head and node not in seen and len(found) < 10000:
            # A thread belongs to one group. A list another group already walked is not walked again, so many
            # leaders pointing into one list cost one walk, not one each (open item O1 of the hostile-input review).
            owners = self.__dict__.setdefault("thread_owner", {})  # tests build readers without __init__
            owner = owners.get(node)
            if owner is None and len(owners) >= MAX_THREAD_NODES:
                self._walk_stopped("thread_lists_over_budget", task)
                break
            if owner is not None and owner != task:
                self._walk_stopped("thread_lists_shared", task)
                break
            owners[node] = task
            seen.add(node)
            if node - self.o["thread_group"] != task:  # the signal list holds the leader too
                found.append(node - self.o["thread_group"])
            node = read_pointer(ctx, node)
        return found

    def pgd_pa(self, process: Process) -> int | None:
        if not process.mm:
            return None
        pgd = read_pointer(self.ctx, process.mm + self.o["pgd"])
        return self.ctx.kva(pgd) if pgd else None

    def arguments(self, process: Process, limit: int = 4096) -> list[str]:
        """Command-line arguments from the process's own memory (empty if not resident)."""
        return self._user_strings(process, "arg_start", "arg_end", limit)

    def environment(self, process: Process, limit: int = 32768) -> list[str]:
        """The environment block (``KEY=VALUE`` strings) as the process started with it, from its own memory.
        Empty if not resident or the profile has no env_start. A later setenv or unsetenv edits a copy elsewhere,
        so what is read here is the environment at exec."""
        if self.o.get("env_start") is None:
            return []
        return self._user_strings(process, "env_start", "env_end", limit)

    def _user_strings(self, process: Process, start_key: str, end_key: str, limit: int) -> list[str]:
        ctx, o = self.ctx, self.o
        pgd_pa = self.pgd_pa(process)
        if pgd_pa is None:
            return []
        start = read_pointer(ctx, process.mm + o[start_key]) or 0
        end = read_pointer(ctx, process.mm + o[end_key]) or 0
        if not start or end <= start:
            return []
        end = min(end, start + limit)
        out = bytearray()
        va = start
        while va < end:
            pa = ctx.arch.translate(ctx.memory, pgd_pa, va)
            step = min(end - va, PAGE_SIZE - (va & 0xFFF))
            if pa is None:
                break
            try:
                out += ctx.memory.read(pa, step)
            except ValueError:
                break
            va += step
        return [part.decode("utf-8", "replace") for part in bytes(out).split(b"\0") if part]

    # ---- memory regions ----
    def _slab_objects(self, pm, cache_name: str, field_offset: int):
        """(object address, 8-byte value at ``field_offset``) for every object of a slab cache."""
        ctx = self.ctx
        size_off = ctx.p.offset("kmem_cache", "size")
        for cache, name in pm.slab_names.items():
            if name != cache_name:
                continue
            size = self._int(cache + size_off, "<I")
            frame = 1 << pm.shift  # slab pages are whole page frames
            if not size or size < field_offset + 8 or size > frame:
                continue
            heads = sorted(pfn for pfn, owner in pm.slab_of.items()
                           if owner == cache and not pm.tail[pfn - pm.first_pfn])
            for head in heads:
                count = 1
                while pm.slab_of.get(head + count) == cache and pm.tail[head + count - pm.first_pfn]:
                    count += 1
                try:
                    data = ctx.memory.read(head << pm.shift, count * frame)
                except ValueError:
                    continue
                base = ctx.pfn_kva(head)
                for offset in range(0, count * frame - size + 1, size):
                    yield base + offset, struct.unpack_from("<Q", data, offset + field_offset)[0]

    def index_nodes(self, pm) -> int:
        """Index every object in the ``maple_node`` cache by its parent field (0 without a maple tree)."""
        if self.shape["regions"] != "maple":
            return 0
        index: dict[int, list[int]] = collections.defaultdict(list)
        for address, parent in self._slab_objects(pm, "maple_node", 0):
            if parent:
                index[parent].append(address)
        self.node_index = dict(index)
        return sum(len(nodes) for nodes in index.values())

    def index_vmas(self, pm) -> int:
        """Index every object in the ``vm_area_struct`` cache by its ``vm_mm`` field."""
        index: dict[int, list[int]] = collections.defaultdict(list)
        for address, mm in self._slab_objects(pm, "vm_area_struct", self.o["vm_mm"]):
            if mm:
                index[mm].append(address)
        self.vma_index = dict(index)
        self.pm = pm
        self.avc_caches = {cache for cache, name in pm.slab_names.items() if name == "anon_vma_chain"} or None
        return sum(len(items) for items in index.values())

    def vma_pointers(self, mm: int) -> list[int]:
        if self.shape["regions"] == "list":
            return self._list_and_rb_vmas(mm)
        tree = mm + self.o["mm_mt"]
        root = read_pointer(self.ctx, tree + self.o["ma_root"])
        found: list[int] = []
        if not root:
            return found
        if root & 3 != 2:  # a single entry stored directly in the root
            return [root] if root & 7 == 0 and root > 4096 else []
        self._walk(root, (1 << (8 * self._word())) - 1, found, 0, tree | MAPLE_PARENT_ROOT, tree, set())
        return found

    def _owned(self, vma: int, mm: int) -> bool:
        return read_pointer(self.ctx, vma + self.o["vm_mm"]) == mm

    def _list_vmas(self, mm: int) -> list[int]:
        """Follow mm->mmap and vm_next; stop at a repeat, an unreadable link or a region of another mm."""
        o = self.o
        found: list[int] = []
        seen: set[int] = set()
        vma = read_pointer(self.ctx, mm + o["mmap"])
        while vma and vma not in seen and len(found) < MAX_VMAS and self._owned(vma, mm):
            seen.add(vma)
            found.append(vma)
            vma = read_pointer(self.ctx, vma + o["vm_next"])
        return found

    def _rb_vmas(self, mm: int) -> list[int]:
        """Regions in mm->mm_rb, in address order; nodes that do not belong to this mm are not followed."""
        o = self.o
        found: list[int] = []
        seen: set[int] = set()
        root = read_pointer(self.ctx, mm + o["mm_rb"] + o["rb_node"])
        stack: list[tuple[int, bool]] = [(root, False)] if root else []
        while stack and len(found) < MAX_VMAS:
            node, visited = stack.pop()
            if visited:
                found.append(node - o["vm_rb"])
                continue
            if node in seen or not self._owned(node - o["vm_rb"], mm):
                continue
            seen.add(node)
            left = read_pointer(self.ctx, node + o["rb_left"])
            right = read_pointer(self.ctx, node + o["rb_right"])
            if right:
                stack.append((right, False))
            stack.append((node, True))
            if left:
                stack.append((left, False))
        return found

    def _list_and_rb_vmas(self, mm: int) -> list[int]:
        """Regions from the linked list, then any more found only through the red-black tree."""
        listed = self._list_vmas(mm)
        tree = self._rb_vmas(mm)
        in_list = set(listed)
        in_rb = set(tree)
        extra = [vma for vma in tree if vma not in in_list]
        map_count = self.ctx.u64(mm + self.o["map_count"])
        map_count = None if map_count is None else map_count & 0xFFFFFFFF
        self.last_walk = {"list": len(listed), "tree": len(tree), "both": len(in_list & in_rb),
                          "map_count": map_count}
        self.list_regions += len(listed)
        self.rb_regions += len(tree)
        self.rb_only_regions += len(extra)
        self.list_only_regions += len(in_list - in_rb)
        if map_count is not None and map_count != len(in_list | in_rb):
            self.map_count_differs += 1
        return listed + extra

    def _in_tree(self, parent: int, tree: int) -> bool:
        """Does this parent field lead, through live nodes, to the root of ``tree``?"""
        for _ in range(20):
            if parent & MAPLE_PARENT_ROOT:
                return parent == tree | MAPLE_PARENT_ROOT
            node = parent & ~MAPLE_NODE_MASK
            if not node or not parent & MAPLE_NODE_MASK:  # zero, or a dead node pointing to itself
                return False
            above = read_pointer(self.ctx, node)
            if above is None or above & ~MAPLE_NODE_MASK == node:
                return False
            parent = above
        return False

    def _walk(self, encoded: int, node_max: int, found: list[int], depth: int, parent: int, tree: int,
              visited: set) -> None:
        if depth > 16 or len(found) >= MAX_VMAS:
            return
        node = encoded & ~MAPLE_NODE_MASK
        kind = (encoded >> 3) & 0xF
        word = self._word()
        data = self.ctx.read_kva(node, MAPLE_NODE_SIZE) if _layout(kind, word) else None
        actual = struct.unpack_from(_WORD[word], data, 0)[0] if data is not None else None
        if actual != parent and actual is not None and actual != node and self._in_tree(actual, tree):
            self.moved_nodes += 1
        elif actual != parent:
            replacement = self._replacement(parent, node, node_max)
            if replacement is None:
                self.stale_nodes += 1
                return
            self.repaired_nodes += 1
            node, kind, data = replacement
        if node in visited:
            return
        visited.add(node)
        npivots = _layout(kind, word)[0]
        last, pivots, slots = _node_entries(data, kind, node_max, word)
        for index in range(last + 1):
            entry = slots[index]
            if not entry:
                continue
            if kind == MAPLE_LEAF_64:
                if entry & 7 == 0 and entry > 4096:
                    found.append(entry)
            else:
                child_max = pivots[index] if index < npivots and pivots[index] else node_max
                if entry & ~MAPLE_NODE_MASK > 4096:
                    child_parent = node | (index << MAPLE_PARENT_SLOT_SHIFT) | MAPLE_PARENT_RANGE64
                    self._walk(entry, child_max, found, depth + 1, child_parent, tree, visited)

    def _word(self) -> int:
        """Bytes in a pointer and a pivot of this kernel."""
        return getattr(self.ctx, "pointer_size", 8)

    def _replacement(self, parent: int, old: int, node_max: int):
        """The one plausible node in the node cache that holds ``parent``, if there is exactly one."""
        good = []
        for candidate in self.node_index.get(parent, ()):
            if candidate == old:
                continue
            data = self.ctx.read_kva(candidate, MAPLE_NODE_SIZE)
            if data is None:
                continue
            for kind in (MAPLE_ARANGE_64, MAPLE_LEAF_64):
                if _plausible(data, kind, node_max, self._word(), getattr(self.ctx, "kernel_start", None)):
                    good.append((candidate, kind, data))
                    break
        if len(good) == 1:
            return good[0]
        if len(good) > 1:
            self.ambiguous_nodes += 1
        return None

    def _live(self, vma: int) -> bool:
        """Was this region object in use when its page was copied?

        A region's ``anon_vma_chain`` list head is either empty (pointing to
        itself) or points into an object of the ``anon_vma_chain`` cache. The
        slab allocator writes its free-list pointer over exactly this field when
        the object is freed (the free pointer sits in the middle of the
        144-byte object), so a freed region fails the test.
        """
        offset = self.o.get("anon_vma_chain")
        if offset is None or self.avc_caches is None:
            return True
        head = vma + offset
        following = read_pointer(self.ctx, head)
        if following is None:
            return True
        if following == head:
            return read_pointer(self.ctx, head + getattr(self.ctx, "pointer_size", 8)) == head  # list_head.prev
        pa = self.ctx.kva(following - self.o["avc_same_vma"])
        return pa is not None and self.pm.slab_of.get(pa >> self.pm.shift) in self.avc_caches

    def regions(self, mm: int, paths, process: Process | None = None) -> list[Region]:
        """The process's regions, used to place its pages; freed region objects go to ``process.earlier_regions``.

        Order of trust: live regions reached through the tree; live regions
        found only in the object cache that overlap none of those; regions
        reached through the tree whose object had been freed, if they overlap
        nothing already accepted. Freed objects found only in the cache are
        earlier regions: listed, never used to place pages.
        """
        ctx, o = self.ctx, self.o
        tree_vmas = list(dict.fromkeys(self.vma_pointers(mm)))
        in_tree = set(tree_vmas)
        cache_vmas = sorted(set(self.vma_index.get(mm, [])) - in_tree) if self.vma_index is not None else []
        if process is not None:
            listed = set(self.vma_index.get(mm, [])) if self.vma_index is not None else set()
            process.regions_in_tree = len(in_tree)
            process.region_walk = "list and rb-tree" if self.shape["regions"] == "list" else "maple tree"
            process.regions_in_object_cache = len(listed)
            process.regions_in_both = len(in_tree & listed)
        records = []
        # vm_mm, vm_start, vm_end and vm_flags are pointer-sized words: 8 bytes here unless 32-bit
        word_size = getattr(ctx, "pointer_size", 8)
        word = "<Q" if word_size == 8 else "<I"
        for vma, source in [(vma, "tree") for vma in tree_vmas] + [(vma, "object cache") for vma in cache_vmas]:
            data = ctx.read_kva(vma, max(o["vm_flags"], o["vm_end"], o["vm_mm"]) + word_size)
            if data is None or struct.unpack_from(word, data, o["vm_mm"])[0] != mm:
                self.rejected_vmas += 1
                continue
            start = struct.unpack_from(word, data, o["vm_start"])[0]
            end = struct.unpack_from(word, data, o["vm_end"])[0]
            flags = struct.unpack_from(word, data, o["vm_flags"])[0]
            if not (0 < end - start < ctx.arch.user_space_end) or start & 0xFFF or end & 0xFFF:
                self.rejected_vmas += 1
                continue
            live = self._live(vma)
            records.append((0 if live else 2, 0 if source == "tree" else 1, vma, source, live, start, end, flags))
        records.sort(key=lambda record: (record[0] + record[1] if record[4] else 2 + record[1]))
        starts: list[int] = []
        ends: list[int] = []

        def overlaps(start, end):
            index = bisect.bisect_right(starts, start) - 1
            if index >= 0 and ends[index] > start:
                return True
            return index + 1 < len(starts) and starts[index + 1] < end

        def accept(start, end):
            index = bisect.bisect_right(starts, start)
            starts.insert(index, start)
            ends.insert(index, end)

        result: list[Region] = []
        earlier: list[Region] = []
        for _, _, vma, source, live, start, end, flags in records:
            if source == "tree" and live:
                label = "tree"
            elif live:
                if overlaps(start, end):
                    self.cache_regions_overlapping += 1
                    continue
                label = "object cache"
                self.cache_regions_added += 1
                if process is not None:
                    process.regions_added_from_cache += 1
            elif source == "tree" and not overlaps(start, end):
                label = "tree, object freed"
                self.tree_regions_freed += 1
            else:
                name, _ = self._region_name(vma, mm, start, end, paths)
                earlier.append(Region(start, end, flags, name, source="freed object"))
                self.freed_region_objects += 1
                continue
            accept(start, end)
            name, damaged = self._region_name(vma, mm, start, end, paths)
            self.damaged_names += damaged
            result.append(Region(start, end, flags, name, source=label, vma=vma))
        result.sort(key=lambda r: r.start)
        earlier.sort(key=lambda r: r.start)
        if process is not None:
            process.earlier_regions = earlier
        return result

    def _region_name(self, vma: int, mm: int, start: int, end: int, paths) -> tuple[str, bool]:
        """The name ``/proc/PID/maps`` would show, and whether it was damaged."""
        ctx, o = self.ctx, self.o
        file = read_pointer(ctx, vma + o["vm_file"])
        if file:
            return paths.file_path(file) or "[file]", False
        start_brk = read_pointer(ctx, mm + o["start_brk"]) or 0
        brk = read_pointer(ctx, mm + o["brk"]) or 0
        start_stack = read_pointer(ctx, mm + o["start_stack"]) or 0
        if start_brk and start <= brk and end >= start_brk:
            return "[heap]", False
        if start <= start_stack <= end:
            return "[stack]", False
        if o["anon_name"] is not None:
            anon = read_pointer(ctx, vma + o["anon_name"])
            if anon:
                if self.shape["anon_name"] == "user_string":
                    label, damaged = self._user_name(mm, anon)
                else:
                    label, damaged = self._name(anon + o["anon_name_name"])
                if label:
                    return f"[anon:{label}]", damaged
        return "", False

    def _name(self, va: int, limit: int = 80) -> tuple[str, bool]:
        """A region name, and whether it held bytes a name cannot hold (escaped and marked).

        A damaged name usually means the name object was freed after the region
        pointing to it was copied (the slab allocator writes its free-list
        pointer into the middle of a freed object).
        """
        data = self.ctx.read_kva(va, limit)
        if data is None:
            data = self.ctx.read_kva(va, PAGE_SIZE - (va & 0xFFF)) if self.ctx.read_kva(va, 1) else None
            if data is None:
                return "", False
        return _format_name(data)

    def _user_name(self, mm: int, va: int, limit: int = 80) -> tuple[str, bool]:
        """A region name stored in the process's own memory, read through that process's page tables.

        The pointer is a user address. It is never read as a kernel address: it
        must be below the end of user space and resolve in this mm's tables.
        """
        ctx = self.ctx
        va &= ANDROID_TAG_CLEAR  # Android pointer tags (for example 0xB4) sit in the top byte
        pgd = read_pointer(ctx, mm + self.o["pgd"])
        pgd_pa = ctx.kva(pgd) if pgd else None
        if pgd_pa is None or not 0 < va < ctx.arch.user_space_end:
            return NAME_NOT_READABLE, False
        data = bytearray()
        while len(data) < limit and b"\0" not in data:
            pa = ctx.arch.translate(ctx.memory, pgd_pa, va + len(data))
            if pa is None:
                break
            step = min(limit - len(data), PAGE_SIZE - (pa & 0xFFF))
            try:
                data += ctx.memory.read(pa, step)
            except ValueError:
                break
        if not data:
            return NAME_NOT_READABLE, False
        return _format_name(bytes(data))

    # ---- open files ----
    def open_files(self, files_struct: int, paths) -> list[OpenFile]:
        ctx, o = self.ctx, self.o
        if not files_struct:
            return []
        fdt = read_pointer(ctx, files_struct + o["fdt"])
        if not fdt:
            return []
        max_fds = self._int(fdt + o["max_fds"], "<I") or 0
        array = read_pointer(ctx, fdt + o["fd"])
        if not array or not 0 < max_fds <= MAX_FDS:
            return []
        # one fd array belongs to one files_struct; many naming one array, or more slots than the budget, are
        # counted in the walk record and not read (open item O1 of the hostile-input review)
        tables = self.__dict__.setdefault("fd_tables", {})
        if tables.setdefault(array, files_struct) != files_struct:
            self._walk_stopped("fd_tables_shared", files_struct)
            return []
        if self.__dict__.get("fd_slots_read", 0) + max_fds > MAX_FD_SLOTS_IN_ALL:
            self._walk_stopped("fd_tables_over_budget", files_struct)
            return []
        self.fd_slots_read = self.__dict__.get("fd_slots_read", 0) + max_fds
        size = getattr(ctx, "pointer_size", 8)  # the fd array holds struct file pointers
        raw = ctx.read_kva(array, max_fds * size)
        if raw is None:
            return []
        result = []
        for fd, file in enumerate(struct.unpack(f"<{max_fds}{'Q' if size == 8 else 'I'}", raw)):
            if not file:
                continue
            inode = read_pointer(ctx, file + o["f_inode"])
            mode = self._int(inode + o["i_mode"], "<H") if inode else None
            kind = FILE_KINDS.get(mode & S_IFMT, "other") if mode is not None else "unreadable"
            if kind == "pipe" and paths.fs_name(inode) not in (None, "", "pipefs"):
                # a named pipe (FIFO) has an inode on a real file system and so a path; an anonymous pipe's
                # inode is on pipefs and has none (Pixel 6a ground truth)
                name = paths.file_path(file) or "pipe"
            elif kind in ("socket", "pipe", "anonymous inode"):
                dentry = read_pointer(ctx, file + paths.f_path + paths.path_dentry)
                label = paths.name(dentry) if dentry else "?"
                name = {"socket": f"socket ({label or 'no protocol name'})", "pipe": "pipe"}.get(kind, f"anon_inode:{label}")
            else:
                name = paths.file_path(file) or "?"
            result.append(OpenFile(fd, kind, name, file, inode or 0))
        return result


def _format_name(data: bytes) -> tuple[str, bool]:
    """Text of a NUL-ended name, with bytes a name cannot hold escaped and marked as damaged."""
    raw = data.split(b"\0")[0]
    if all(0x20 <= byte < 0x7F for byte in raw):
        return raw.decode("ascii"), False
    text = "".join(chr(byte) if 0x20 <= byte < 0x7F and byte != 0x5C else f"\\x{byte:02x}" for byte in raw)
    return text + " (damaged)", True


def _optional_offset(p, struct_name: str, field_path: str) -> int | None:
    """The field's offset, or None when the profile does not have it."""
    try:
        return p.offset(struct_name, field_path)
    except Exception:
        return None


def _cap_field(p, name: str):
    """(offset in ``struct cred``, unpack format) for a ``kernel_cap_t`` field, or None if its layout is unknown.

    Two layouts are known: ``struct { __u32 cap[2]; }`` (Linux 6.1) and
    ``struct { u64 val; }`` (Linux 6.3 onwards). The field must have the
    ``kernel_cap_t`` type itself, and that type must be exactly 8 bytes.
    """
    try:
        btf = p.btf
        cap_type = p.struct("kernel_cap_t")
        member = next((m for m in p.struct("cred").members if m.name == name), None)
    except Exception:
        return None
    if member is None or member.bitfield_size or btf.strip(member.type_id) != cap_type.id:
        return None
    if cap_type.size != 8 or len(cap_type.members) != 1:
        return None
    only = cap_type.members[0]
    target = btf.get(btf.strip(only.type_id))
    if only.bit_offset or only.bitfield_size or target is None:
        return None
    if only.name == "cap" and target.kind == "ARRAY" and target.nelems == 2 and btf.size_of(target.elem) == 4:
        return member.bit_offset // 8, "<2I"
    if only.name == "val" and target.kind == "INT" and target.size == 8:
        return member.bit_offset // 8, "<Q"
    return None


_WORD = {8: "<Q", 4: "<I"}


def _layout(kind: int, word: int = 8):
    """(pivots, offset of the slots, offset of the metadata end byte) for a node type, with ``word``-byte pointers and
    pivots. The nodes are 256 bytes either way; a 32-bit kernel fits twice as many entries in them (include/linux/
    maple_tree.h at v6.1, lines 28 to 42 and the maple_range_64 and maple_arange_64 structs: 31 pivots from byte 4,
    32 slots at 128 and the end byte at 252; or 20 pivots from byte 4, 21 slots at 84 and the end byte at 252)."""
    if kind in (MAPLE_LEAF_64, MAPLE_RANGE_64):
        return (15, 128, 248) if word == 8 else (31, 128, 252)
    if kind == MAPLE_ARANGE_64:
        return (9, 80, 240) if word == 8 else (20, 84, 252)
    return None


def _node_entries(data: bytes, kind: int, node_max: int, word: int = 8):
    """Last used slot (as ``ma_data_end`` in lib/maple_tree.c works it out), pivots and slots."""
    npivots, slots_at, meta_at = _layout(kind, word)
    letter = _WORD[word][1]
    pivots = struct.unpack_from(f"<{npivots}{letter}", data, word)  # the pivots follow the parent pointer
    slots = struct.unpack_from(f"<{npivots + 1}{letter}", data, slots_at)
    if kind == MAPLE_ARANGE_64 or not pivots[-1]:
        last = data[meta_at]
    elif pivots[-1] == node_max:
        last = npivots - 1
    else:
        last = npivots
    return min(last, npivots), pivots, slots


def _plausible(data: bytes, kind: int, node_max: int, word: int = 8, kernel_start: int | None = None) -> bool:
    """Could this 256-byte object be a live node of this type covering up to ``node_max``? ``kernel_start`` is a
    32-bit kernel's CONFIG_PAGE_OFFSET when read."""
    last, pivots, slots = _node_entries(data, kind, node_max, word)
    kernel_space = KERNEL_SPACE if word == 8 else kernel_start or KERNEL_SPACE_32
    previous = -1
    for index in range(min(last, len(pivots))):
        pivot = pivots[index]
        if pivot <= previous or pivot > node_max:
            return False
        previous = pivot
    used = [entry for entry in slots[:last + 1] if entry]
    if not used:
        return False
    if kind == MAPLE_LEAF_64:
        return all(entry & 7 == 0 and entry >= kernel_space for entry in used)
    return all(entry & 7 == 4 and (entry >> 3) & 0xF in (MAPLE_LEAF_64, MAPLE_ARANGE_64)
               and entry >= kernel_space for entry in used)


def attribute(ctx, processes: list[Process], pm, paths, reader: TaskReader | None = None,
              with_regions: bool = True, with_files: bool = True,
              watch: set[int] | None = None, watched: dict | None = None) -> dict[int, Owner]:
    """Walk each address space once; fill per-process details; return pfn -> Owner.

    For page frames in ``watch``, every mapping is recorded in ``watched`` as
    ``pfn -> [(pid, virtual address, region name), ...]``.
    """
    reader = reader or TaskReader(ctx)
    watch = watch or set()
    owners: dict[int, Owner] = {}
    first_by_mm: dict[int, Process] = {}
    files_done: set[int] = set()
    block_frames_left = MAX_BLOCK_FRAMES
    for process in processes:
        process.exe_path = reader.exe_path(process, paths)
        if with_files and process.files_struct and process.files_struct not in files_done:
            files_done.add(process.files_struct)
            process.open_files = reader.open_files(process.files_struct, paths)
        if not process.mm or process.mm in first_by_mm:
            continue
        first_by_mm[process.mm] = process
        arguments = reader.arguments(process)
        process.argv0 = arguments[0] if arguments else ""
        process.arguments = " ".join(arguments[1:])
        if with_regions:
            stale, repaired = reader.stale_nodes, reader.repaired_nodes
            process.regions = reader.regions(process.mm, paths, process)
            process.region_tree_incomplete = reader.stale_nodes != stale
            process.region_tree_repaired = reader.repaired_nodes != repaired
        starts = [r.start for r in process.regions]
        pgd_pa = reader.pgd_pa(process)
        if pgd_pa is None:
            continue
        frame = 1 << pm.shift  # one step per page frame of the kernel's own size
        for va, pa, size in ctx.arch.user_mappings(ctx.memory, pgd_pa):
            first, last = pa >> pm.shift, (pa + size - 1) >> pm.shift
            if size > frame and (last < getattr(pm, "first_pfn", 0) or first >= getattr(pm, "end_pfn", last + 1)):
                # a block mapping wholly outside the image is counted in one step, not frame by frame: a few
                # crafted table entries could otherwise name thousands of millions of frames
                count = size // frame
                process.region_pages["[block outside the image]"] += count
                process.mapped_pages += count
                process.page_classes[pm.name(first)] += count
                continue
            if size > frame:
                # block mappings inside the image share one budget of frames stepped: many block entries naming
                # the same frames repeated the work for each entry (open item O2 of the hostile-input review)
                if block_frames_left < size // frame:
                    count = size // frame
                    process.region_pages[BLOCK_OVER_BUDGET] += count
                    process.mapped_pages += count
                    process.page_classes[pm.name(first)] += count
                    continue
                block_frames_left -= size // frame
            for step in range(0, size, frame):
                pfn = (pa + step) >> pm.shift
                address = va + step
                region = None
                if starts:
                    index = bisect.bisect_right(starts, address) - 1
                    if index >= 0 and process.regions[index].end > address:
                        region = process.regions[index]
                label = (region.name or "[anon]") if region else "[no region]"
                if region:
                    region.resident += 1
                process.region_pages[label] += 1
                process.mapped_pages += 1
                process.page_classes[pm.name(pfn)] += 1
                if pfn in watch and watched is not None:
                    watched.setdefault(pfn, []).append((process.pid, address, label))
                owner = owners.get(pfn)
                if owner is None:
                    owners[pfn] = Owner(process.pid, label, last_pid=process.pid)
                else:
                    owner.mappings += 1
                    if owner.last_pid != process.pid:
                        owner.processes += 1
                        owner.last_pid = process.pid
    by_pid = {process.pid: process for process in first_by_mm.values()}
    for owner in owners.values():
        if owner.processes == 1 and owner.pid in by_pid:
            by_pid[owner.pid].unique_pages += 1
    return owners
