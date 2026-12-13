"""Executable memory that no file backs, and the threads whose saved program counter lies in it.

An indicator to investigate, never proof. Code normally runs from a file the
phone holds (an app's own libraries, the system's libraries, compiled app
code). A region that may be executed but has no file behind it holds code that
was made or copied in memory, which is how a JIT compiler works and also how
injected or unpacked code works.

What is listed. For every process, each memory region (VMA) whose flags allow
execution (``VM_EXEC``, bit 2 of ``vm_flags``) and that has no ordinary file
behind it. The kind is told from the name ``tasks.TaskReader`` gives the
region, which follows ``/proc/PID/maps``:

- ``anonymous``: ``vm_file`` is empty (no name, ``[heap]``, ``[stack]`` or
  ``[anon:NAME]``);
- ``memfd``: a file made by ``memfd_create``, which exists only in memory; the
  kernel names it ``memfd:`` plus the name the caller chose (``MFD_NAME_PREFIX``,
  https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/mm/memfd.c?h=v6.1);
- ``ashmem``: Android's older shared memory, named ``/dev/ashmem/NAME``.

Known normal cases are labelled, never hidden. Each is in ``KNOWN`` with its
source. The ART JIT code cache is a memfd named ``jit-cache`` (the zygote's is
``jit-zygote-cache``), or, where the kernel cannot make one, an anonymous region
named ``jit-code-cache`` (``zygote-jit-code-cache`` in the zygote), which ART's
``MemMap::SetDebugName`` prefixes with ``dalvik-``. A name is chosen by the
process (Vector's injected library sat in a private memfd named ``jit-cache`` in
an earlier session), so the name alone is not enough. A region is labelled as ART's
JIT code cache only when it also has the mapping pattern ``JitMemoryRegion``
makes: the process maps ``libart.so``; the code view is at most half of ART's
1 GiB ceiling; it sits directly after its data view, which has the same size,
is not executable and has the same name (memfd) or ART's data name
(``dalvik-data-code-cache``, ``dalvik-zygote-data-code-cache``); and with a
memfd both views are shared (``MAP_SHARED``) and the code view is not writable.
Otherwise the row says why in ``not_explained`` and stays unlabelled.
The kernel's ``[uprobes]`` page is one page the kernel maps execute only, with ``VM_EXEC``, ``VM_MAYEXEC``,
``VM_DONTCOPY`` and ``VM_IO``, in a process where a uprobe has fired (``xol_add_vma`` in kernel/events/uprobes.c).
LEMON arms uprobes on itself, so the page is in the capture program in every LEMON capture (session
553). In the capture program (its file, ``/data/local/tmp/lemon``) it is labelled "acquisition tool footprint
(expected)"; in any other process it stays unlabelled and ``not_explained`` says what it looks like.
The vdso and the AArch32 signal page are recognised by the address the kernel
recorded for them in ``mm->context``, and the AArch32 vectors page by its fixed
address, not by name.

Saved program counter. When a thread enters the kernel, its user registers are
saved at the top of its kernel stack (``task_pt_regs``: ``THREAD_SIZE`` above
``task->stack``, less one ``struct pt_regs``, on arm64 and x86_64 at Linux 6.1).
The counter there is where the thread was in user space when it last entered
the kernel; a thread running on a CPU at the capture may have moved on since.
The stack is taken as 16 KiB (``THREAD_SIZE`` without KASAN on both
architectures). The saved mode must say user mode (arm64 ``pstate`` mode bits 0,
x86_64 ``cs`` privilege level 3) and the counter must be a user address;
otherwise the counter is "unknown", never guessed. A profile without
``task_struct.stack`` or ``struct pt_regs`` gives "not read" with the reason.
"""

from __future__ import annotations

import struct

from . import arch as arch_mod
from . import syscalls

VM_EXEC = 0x4
THREAD_SIZE = 16 * 1024
AARCH32_VECTORS_BASE = 0xFFFF0000

ART = "https://android.googlesource.com/platform/art/+/refs/heads/main/runtime/jit/jit_memory_region.cc"
ART_NAMES = ("https://android.googlesource.com/platform/art/+/refs/heads/main/libartbase/base/mem_map.cc "
             "(SetDebugName adds dalvik-)")
KERNEL = "https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/plain/"
ARM64_VDSO = KERNEL + "arch/arm64/kernel/vdso.c?h=v6.1"
X86_VDSO = KERNEL + "arch/x86/entry/vdso/vma.c?h=v6.1"
# ART's ceiling: CHECK(max_capacity <= 1 * GB), and the code view is half of it (kCodeAndDataCapacityDivider 2).
ART_MAX_CODE = 512 * 1024 * 1024
# The code view's name: (its data view's name, mapped shared with a memfd).
ART_DATA_VIEW = {"/memfd:jit-cache": ("/memfd:jit-cache", True),
                 "/memfd:jit-zygote-cache": ("/memfd:jit-zygote-cache", True),
                 "[anon:dalvik-jit-code-cache]": ("[anon:dalvik-data-code-cache]", False),
                 "[anon:dalvik-zygote-jit-code-cache]": ("[anon:dalvik-zygote-data-code-cache]", False)}
UPROBES = KERNEL + "kernel/events/uprobes.c?h=v6.1 (xol_add_vma)"
# vm_flags of the [uprobes] page: VM_EXEC | VM_MAYEXEC | VM_DONTCOPY | VM_IO (include/linux/mm.h, Linux v6.1)
XOL_FLAGS = 0x4 | 0x40 | 0x20000 | 0x4000
FOOTPRINT = "acquisition tool footprint (expected)"
XOL_LABEL = (f"{FOOTPRINT}: the kernel's [uprobes] page in the capture program, made because the capture program "
             "arms uprobes on itself")
XOL_OTHER = ("has the shape of the kernel's [uprobes] page (one execute-only page with VM_IO and VM_DONTCOPY): a "
             "uprobe fired in this process; what armed it is not known")
ARM64_VECTORS = KERNEL + "arch/arm64/include/asm/processor.h?h=v6.1 (AARCH32_VECTORS_BASE)"

# The known normal cases, in one place: (how it is matched, value, label, source).
KNOWN = (
    ("name", "/memfd:jit-cache", "ART JIT code cache (ART's name and mapping pattern)", ART),
    ("name", "/memfd:jit-zygote-cache", "ART zygote JIT code cache (ART's name and mapping pattern)", ART),
    ("name", "[anon:dalvik-jit-code-cache]", "ART JIT code cache without a memfd (ART's name and mapping pattern)",
     f"{ART}; {ART_NAMES}"),
    ("name", "[anon:dalvik-zygote-jit-code-cache]",
     "ART zygote JIT code cache without a memfd (ART's name and mapping pattern)", f"{ART}; {ART_NAMES}"),
    ("vdso", None, "[vdso], the kernel's code mapped into every process (mm->context.vdso)",
     f"{ARM64_VDSO}; {X86_VDSO}"),
    ("sigpage", None, "[sigpage], the AArch32 signal return page (mm->context.sigpage)", ARM64_VDSO),
    ("address", AARCH32_VECTORS_BASE, "[vectors], the AArch32 vectors page at its fixed address",
     f"{ARM64_VECTORS}; {ARM64_VDSO}"),
)

WHAT = "Executable memory that no file backs, and threads whose saved program counter lies in it."
WHY = ("Code normally runs from files on the phone. Code in memory with no file behind it is how a JIT compiler "
       "works, and also how injected, unpacked or downloaded code runs, so it can show code that never touched "
       "storage.")
HOW = ("Compare the row with /proc/PID/maps of the same app on a clean phone of the same build; for an unlabelled "
       "row, export the region's pages (regions.csv gives the range) and disassemble them, and look at what the "
       "process with a thread there was doing.")
LINE = f"{WHAT} {WHY} To check by hand: {HOW}"

FIELDS = ["pid", "process", "uid", "start", "end", "size_bytes", "permissions", "kind", "name", "known_normal",
          "known_source", "threads_with_saved_pc_here", "saved_pc_read", "not_explained"]

NO_FIELDS = "not read (the profile has no task_struct.stack or struct pt_regs)"
NO_ARCH = "not read (the saved registers are only read on arm64 and x86_64)"
NO_STACK = "unknown (no kernel stack recorded for the thread)"
NOT_READ = "unknown (the saved registers could not be read)"
NOT_USER = ("unknown (the saved registers do not show a user-mode entry; the thread may be exiting, or the kernel "
            "stack may not be 16 KiB, for example with KASAN)")


def kind(name: str) -> str | None:
    """anonymous, memfd or ashmem; None for a region an ordinary file backs."""
    if name.startswith("/memfd:"):
        return "memfd"
    if name.startswith("/dev/ashmem"):
        return "ashmem"
    if name.startswith("/") or name == "[file]":
        return None
    return "anonymous"


class SavedPc:
    """Reads the user program counter each thread saved on entry to the kernel."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.reason = ""
        p, arch = ctx.p, ctx.arch
        if arch is arch_mod.X86_64:
            pc_field, mode_field, self.user = "ip", "cs", lambda mode: mode & 3 == 3
        elif getattr(arch, "name", "") == "arm64":
            pc_field, mode_field, self.user = "pc", "pstate", lambda mode: mode & 0xF == 0  # PSR_MODE_EL0t
        else:
            self.reason = NO_ARCH
            return
        try:
            self.stack = p.offset("task_struct", "stack")
            self.size = p.size("pt_regs")
            self.pc = p.offset("pt_regs", pc_field)
            self.mode = p.offset("pt_regs", mode_field)
        except Exception:  # noqa: BLE001 - a missing field is "not read", never a guess
            self.reason = NO_FIELDS

    def read(self, task: int) -> tuple[int | None, str]:
        """(user program counter, "") or (None, why it is not known)."""
        if self.reason:
            return None, self.reason
        ctx = self.ctx
        stack = ctx.u64(task + self.stack)
        if not stack:
            return None, NO_STACK
        data = ctx.read_kva(stack + THREAD_SIZE - self.size, self.size)
        if data is None:
            return None, NOT_READ
        pc = struct.unpack_from("<Q", data, self.pc)[0]
        mode = struct.unpack_from("<Q", data, self.mode)[0]
        if not self.user(mode) or not 0 < pc < (ctx.arch.user_space_end or 0):
            return None, NOT_USER
        return pc, ""


def art_pattern(region, regions) -> str:
    """"" when the region has the mapping pattern ART's JIT code cache has, otherwise why not."""
    data_name, shared = ART_DATA_VIEW[region.name]
    size = region.end - region.start
    if not any(r.name.endswith("/libart.so") for r in regions):
        return "named as ART's JIT code cache, but the process maps no libart.so, so it is not an ART process"
    if size > ART_MAX_CODE:
        return f"named as ART's JIT code cache, but larger ({size:,} bytes) than ART allows"
    if shared and not region.flags & 8:
        return ("named as ART's JIT code cache, but a private mapping; ART maps its memfd code cache shared "
                "(r-xs)")
    if shared and region.flags & 2:
        return "named as ART's JIT code cache, but writable; ART's shared code view is read and execute only"
    data = [r for r in regions if r.end == region.start and r.name == data_name and not r.flags & 4
            and r.end - r.start == size and bool(r.flags & 8) == shared]
    if not data:
        return (f"named as ART's JIT code cache, but no data view of the same size named {data_name} sits "
                "directly before it in what was read")
    return ""


def _uprobes_page(region) -> bool:
    return (region.end - region.start == 4096 and region.flags & 0xF == 0x4
            and region.flags & XOL_FLAGS == XOL_FLAGS)


def _known(region, kind_name, special, regions=(), acquirer=False) -> tuple[str, str, str]:
    if kind_name == "anonymous" and _uprobes_page(region):
        return (XOL_LABEL, UPROBES, "") if acquirer else ("", "", XOL_OTHER)
    for match, value, label, source in KNOWN:
        if match == "name" and region.name == value:
            why = art_pattern(region, regions)
            return ("", "", why) if why else (label, source, "")
        if kind_name != "anonymous":
            continue
        if match in ("vdso", "sigpage") and special.get(match) == region.start:
            return label, source, ""
        if match == "address" and region.start == value:
            return label, source, ""
    return "", "", ""


def _is_acquirer(process) -> bool:
    """The capture program, by the file it runs or the path it was started with."""
    from .footprint import ACQUIRER_FILE

    return ACQUIRER_FILE in ((getattr(process, "exe_path", "") or ""), (getattr(process, "argv0", "") or ""))


def check(reader, processes, disclose) -> tuple[dict, list[dict]]:
    """Return (kernel-checks section, rows). ``disclose(name)`` withholds identifying names as regions.csv does."""
    ctx, p = reader.ctx, reader.ctx.p
    offsets = {name: _offset(p, f"context.{name}") for name in ("vdso", "sigpage")}
    pcs = SavedPc(ctx)
    rows: list[dict] = []
    threads_read = threads_total = 0
    for process in processes:
        if not process.mm or not process.regions:
            continue
        found = [(r, kind(r.name)) for r in process.regions if r.flags & VM_EXEC]
        found = [(r, k) for r, k in found if k is not None]
        if not found:
            continue
        special = {}
        for name, offset in offsets.items():
            value = ctx.u64(process.mm + offset) if offset is not None else None
            if value:
                special[name] = value
        saved = []
        reasons = set()
        threads = reader.thread_tasks(process.task)
        for task in threads:
            pc, why = pcs.read(task)
            if pc is None:
                reasons.add(why)
            else:
                saved.append((reader._int(task + reader.o["pid"]), pc))
        threads_total += len(threads)
        threads_read += len(saved)
        read_text = f"{len(saved)} of {len(threads)} threads" + (f"; {'; '.join(sorted(reasons))}" if reasons else "")
        for region, kind_name in found:
            label, source, why = _known(region, kind_name, special, process.regions, _is_acquirer(process))
            here = [f"{tid} at {pc:#x}" for tid, pc in saved if region.start <= pc < region.end]
            rows.append({"pid": process.pid, "process": process.argv0 or process.comm, "uid": process.uid,
                         "start": f"{region.start:#x}", "end": f"{region.end:#x}",
                         "size_bytes": region.end - region.start, "permissions": region.perms, "kind": kind_name,
                         "name": disclose(region.name), "known_normal": label, "known_source": source,
                         "threads_with_saved_pc_here": "; ".join(here), "saved_pc_read": read_text,
                         "not_explained": why})
    unlabelled = [row for row in rows if not row["known_normal"]]
    with_threads = [row for row in unlabelled if row["threads_with_saved_pc_here"]]
    status = syscalls.FOUND if unlabelled else syscalls.NONE_FOUND
    text = (f"{len(rows)} executable regions with no file behind them in {len({r['pid'] for r in rows})} processes; "
            f"{len(rows) - len(unlabelled)} labelled as known normal, {len(unlabelled)} not labelled, "
            f"{len(with_threads)} of those with a thread whose saved program counter lies in it")
    notes = [syscalls.NOT_PROOF]
    if pcs.reason:
        notes.append(f"saved program counters: {pcs.reason}")
    return ({"status": status, "result": text, "summary": text, "reason": "", "line": LINE, "what": WHAT,
             "why": WHY, "how_to_check": HOW,
             "indicators": [{key: row[key] for key in ("pid", "process", "start", "end", "kind", "name",
                                                      "threads_with_saved_pc_here", "not_explained")}
                            for row in unlabelled],
             "known": KNOWN_DOC, "notes": notes,
             "counts": {"regions": len(rows), "known_normal": len(rows) - len(unlabelled),
                        "not_labelled": len(unlabelled), "not_labelled_with_a_thread": len(with_threads),
                        "acquisition_tool_footprint": sum(1 for row in rows
                                                          if row["known_normal"].startswith(FOOTPRINT)),
                        "threads_read": threads_read, "threads": threads_total}}, rows)


KNOWN_DOC = [{"matched_by": match, "value": value if not isinstance(value, int) else f"{value:#x}",
              "label": label, "source": source} for match, value, label, source in KNOWN] + [
    {"matched_by": "uprobes page in the capture program", "value": f"{XOL_FLAGS:#x}", "label": XOL_LABEL,
     "source": UPROBES}]


def _offset(p, field_path):
    try:
        return p.offset("mm_struct", field_path)
    except Exception:  # noqa: BLE001 - the profile does not have it
        return None


def csv_rows(rows):
    yield list(FIELDS)
    for row in rows:
        yield [row[field] for field in FIELDS]
