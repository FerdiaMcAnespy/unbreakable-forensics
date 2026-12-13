"""Kernel integrity indicator: do the kernel's hook tables lead to the kernel's own code?

Five tables that rootkits redirect are read as the kernel records them in RAM,
through the BTF field offsets, on Linux 6.1 arm64 (android14-6.1 GKI). Each
part has its own state. Line numbers are from the v6.1 tag; the android14-6.1
GKI files were compared at tag android14-6.1-2025-02_r5
(https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/)
and differ only where said.

1. LSM hooks. In 6.1 the security hooks are hlists, not static calls:
   ``struct security_hook_heads`` holds one ``hlist_head`` per hook and each
   ``struct security_hook_list`` node has ``list``, ``head``, ``hook`` (a union
   of function pointers) and ``lsm`` (the module's name):
   https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/lsm_hooks.h
   lines 1593-1614. ``security_hook_heads`` is defined at line 77 of
   https://raw.githubusercontent.com/torvalds/linux/v6.1/security/security.c
   with ``__lsm_ro_after_init`` (``__ro_after_init`` unless
   CONFIG_SECURITY_WRITABLE_HOOKS, lsm_hooks.h lines 1704-1708), and the
   callers walk the lists with hlist_for_each_entry (security.c lines
   729-746). security_add_hooks() sets ``lsm`` and adds each node to the list
   its ``head`` names (security.c lines 483-494); it is ``__init`` and not
   exported (lsm_hooks.h line 1647 declares it, with no EXPORT_SYMBOL in
   security.c), so a module cannot add a hook after boot. The same lines hold
   in android14-6.1. Rule: every node must lie in the kernel image (``_text``
   to ``_end``) and its ``head`` must be the list head it is on, and its
   function must be in kernel text (a function in a module, listed or not,
   is an indicator); otherwise an indicator. The LSM names present are
   recorded, and a list set with no selinux node beside another LSM is a
   note, not an indicator. A hook that was removed leaves nothing to read, so
   removed hooks are not detected.
2. /proc. ``proc_root`` is initialised with ``.proc_iops =
   &proc_root_inode_operations`` and ``.proc_dir_ops = &proc_root_operations``;
   the first holds ``lookup = proc_root_lookup`` and ``getattr =
   proc_root_getattr``, the second ``read = generic_read_dir``,
   ``iterate_shared = proc_root_readdir`` and ``llseek = generic_file_llseek``:
   https://raw.githubusercontent.com/torvalds/linux/v6.1/fs/proc/root.c
   lines 347-373. ``proc_iops`` and the union of ``proc_ops`` and
   ``proc_dir_ops`` are in ``struct proc_dir_entry``:
   https://raw.githubusercontent.com/torvalds/linux/v6.1/fs/proc/internal.h
   lines 30-45. Both are the same in android14-6.1. Rule: each pointer must
   be its symbol (when the static symbol is listed, which needs
   CONFIG_KALLSYMS_ALL; otherwise it must lie in the kernel image), every
   function pointer in the two tables must be in kernel text, a function the
   source sets must be that function (when listed; an unlisted one is a note
   and makes the part partial), and one the source leaves empty must be
   empty. The mounted /proc root inode copies these pointers into its own
   ``i_op`` and ``i_fop`` (``inode->i_op = de->proc_iops; inode->i_fop =
   de->proc_dir_ops;`` at lines 695-696 of
   https://raw.githubusercontent.com/torvalds/linux/v6.1/fs/proc/inode.c);
   the inode's own copies are not read.
3. Netfilter. ``struct netns_nf`` holds ``hooks_ipv4``, ``hooks_ipv6``,
   with CONFIG_NETFILTER_FAMILY_ARP ``hooks_arp`` and with
   CONFIG_NETFILTER_FAMILY_BRIDGE ``hooks_bridge``:
   https://raw.githubusercontent.com/torvalds/linux/v6.1/include/net/netns/netfilter.h
   lines 11-31, inside ``struct net`` as ``nf`` (line 141 of
   https://raw.githubusercontent.com/torvalds/linux/v6.1/include/net/net_namespace.h,
   with ``list`` at line 77 and ``init_net`` at line 194). Every namespace is
   on ``net_namespace_list`` (line 36 of
   https://raw.githubusercontent.com/torvalds/linux/v6.1/net/core/net_namespace.c).
   ``struct nf_hook_entries`` is ``num_hook_entries`` then ``hooks[]`` of
   ``struct nf_hook_entry {hook, priv}``, followed by the ``orig_ops``
   pointers (nf_hook_entries_get_hook_ops()):
   https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/netfilter.h
   lines 85-136. nf_hook_entries_grow() copies each hook from its
   ``nf_hook_ops`` and stores that ``nf_hook_ops`` in ``orig_ops``, so the
   kernel never stores a NULL ``orig_ops``, and keeps the entries in
   ascending priority (equal priorities are allowed: the WARN_ON at line 177
   tests ``<``); an unregistered entry becomes ``accept_all`` with
   ``orig_ops`` set to ``dummy_ops`` (priority INT_MIN) and is skipped in the
   order check; at most 1024 hooks are allowed:
   https://raw.githubusercontent.com/torvalds/linux/v6.1/net/netfilter/core.c
   lines 44-45, 91-160, 170-185 and 458-469. The bridge chains are checked
   when the BTF has ``hooks_bridge`` in ``struct netns_nf``, as upstream 6.1
   does. android14-6.1 moves ``hooks_bridge`` out of ``struct netns_nf`` into
   ``struct ext_net`` (include/net/net_namespace.h lines 191-220 there) and
   adds ANDROID_KABI_RESERVE fields; there the bridge chains are not checked.
   Rule: ``orig_ops[i]`` must not be NULL, ``hooks[i].hook`` must equal
   ``orig_ops[i]->hook``, the priorities must not go down, and every hook
   must be in kernel text or a listed module's text. An unreadable
   ``orig_ops`` is unknown for that entry, but its hook is still judged.
   Without ``dummy_ops`` and ``accept_all`` in kallsyms, an entry with
   priority INT_MIN whose hook matches is possibly unregistered and is left
   out of the order check with a note.
4. kprobes. ``kprobe_table`` is a static array of KPROBE_TABLE_SIZE (64)
   hlist heads, and an aggregated probe (``pre_handler`` is
   ``aggr_pre_handler``) keeps its probes on its ``list``, which
   register_kprobe() otherwise leaves empty:
   https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/kprobes.c
   lines 48-49, 61, 64 (``kprobes_all_disarmed``), 395-398, 1261-1266,
   1280-1293, 1625 and 1653-1656 (a probe is armed unless disabled or all
   probes are disarmed). A probe's list is walked whenever it is not empty,
   so aggregated probes are found without the ``aggr_pre_handler`` symbol.
   ``struct kprobe`` has ``addr``, ``pre_handler``, ``post_handler``,
   ``opcode`` (the saved instruction) and ``flags`` (GONE 1, DISABLED 2,
   FTRACE 8):
   https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/kprobes.h
   lines 60-130. On arm64 arming writes BRK64_OPCODE_KPROBES, which is
   AARCH64_BREAK_MON (0xd4200000) with immediate KPROBES_BRK_IMM (4) at bit 5,
   so 0xd4200080, after saving the original instruction in ``opcode``:
   https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/probes/kprobes.c
   lines 102 and 140-146,
   https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/debug-monitors.h
   line 43,
   https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/brk-imm.h
   line 22 and
   https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/insn-def.h
   line 15. These are the same in android14-6.1. Rule: a registered kprobe
   is a note (tracing uses them); an armed one must hold BRK #4 at its
   address, and its handlers must be in kernel text or a listed module's
   text; otherwise an indicator. The saved opcode and each handler with its
   owner are recorded. Where BRK #4 is at a probe's address, whatever its
   flags, the breakpoint itself leads into the probe's ``ainsn``: its
   instruction slot or simulation handler and its return address must be
   what arch_prepare_kprobe leaves (the rule and sources are in kprobesites: a slot in VMALLOC_START .. VMALLOC_END outside the kernel
   image holding the saved opcode and BRK #6, with ``restore`` the address +
   4; or no slot, ``restore`` 0 and a ``simulate_`` function as the
   handler; ``pstate_cc`` 0 or a kernel function); otherwise an indicator.
   An ``ainsn`` that cannot be read is a note and makes the part partial.

5. ftrace callbacks. Each registered ``struct ftrace_ops`` has ``func`` (the
   callback), ``next`` and ``flags``
   (https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/ftrace.h
   lines 277-292). ``add_ftrace_ops`` puts a new ops at the head of
   ``ftrace_ops_list``, which starts and ends at ``ftrace_list_end``, an ops
   whose ``func`` is ``ftrace_stub``
   (https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/trace/ftrace.c
   lines 83-86, 120 and 255-266; the walk stops at ``&ftrace_list_end`` as
   ``while_for_each_ftrace_op`` does, ftrace.h lines 313-315). Flags read:
   ENABLED bit 0, DYNAMIC bit 1, SAVE_REGS bit 2, IPMODIFY bit 12, PERMANENT
   bit 16 (ftrace.h lines 191-207). The tracer that ``ftrace_caller`` calls is
   the ``BL`` written at ``ftrace_call`` by ``ftrace_update_ftrace_func``
   (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/ftrace.c
   lines 51-60). Rule: each ops is listed with its callback, where the
   callback and the ops itself lie (kernel text, a named module, or neither)
   and its flags, so that who registered each callback can be read; the
   callback and the tracer at ``ftrace_call`` are judged as kprobe handlers
   are (kernel text or a listed module's text, otherwise an indicator). A
   callback in a module is not an indicator by itself: tracing tools load
   modules too. When ``ftrace_caller`` is not in kallsyms, ftrace is taken as
   not built, as in a GKI kernel, and the part says so; when it is built but
   ``ftrace_ops_list`` or ``ftrace_list_end`` is not listed (static data,
   listed only with CONFIG_KALLSYMS_ALL), the part is unknown.

Hook targets. A target in kernel text (``_stext`` to ``_etext``) is accepted;
one that is not the exact start of a symbol is a weaker flag, counted apart
from the indicators (the same rule as the system call table check). A
redirect to another place inside kernel text is therefore not an indicator.
A module target must lie in that module's text: ``core_layout.base`` to
``base + core_layout.text_size``, or from Linux 6.4 the MOD_TEXT region of
``module.mem[]`` (kernel/modules.py) (``struct module_layout``,
https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/module.h
lines 323-338). Where the text size cannot be read the module's whole core
memory is accepted, with a note; a core size larger than the arm64 module
area (MODULES_VSIZE, 128 MiB:
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/memory.h
line 49) is not used. When the module list is incomplete, or ``modules`` is
not in kallsyms, a target outside the kernel image is "not explained (the
module list is incomplete, so a module cannot be ruled out)" rather than an
indicator, and the check is partial.

Every list walk is bounded and stops on a repeated node. An unreadable
pointer or a type missing from the BTF makes that part, list or entry
"unknown" with the reason, never "none found". Static calls, ftrace hooks,
eBPF programs, /proc below its root and per-device netfilter ingress hooks
are not covered. For ftrace, which functions each ops is attached to (its
filter hash) is not read.

This is an indicator to investigate, not proof of compromise.
"""

from __future__ import annotations

import struct

from . import modules as modules_mod
from .kprobesites import AINSN_FIELDS, ainsn_problem
from .textmech import UNAVAILABLE as AINSN_UNREAD
from .rammap import kernel_release
from .releases import LAYOUT_VERIFIED
from .syscalls import FOUND, NONE_FOUND, NOT_ARM64, NOT_PROOF, OWN_KERNEL, UNKNOWN

VERIFIED_RELEASE = LAYOUT_VERIFIED  # kernel/releases.py
MAX_LIST_NODES = 4096
MAX_KPROBES = 4096
MAX_NAMESPACES = 1024
MAX_HOOK_COUNT = 1024
KPROBE_TABLE_SIZE = 64
BRK64_OPCODE_KPROBES = 0xD4200080
KPROBE_FLAG_GONE = 1
KPROBE_FLAG_DISABLED = 2
KPROBE_FLAG_FTRACE = 8
INT_MIN = -(2 ** 31)
MAX_NAME = 64
PAGE = 0x1000
MODULES_VSIZE = 128 * 1024 * 1024
PART_NAMES = {"lsm": "LSM hooks", "proc": "/proc root", "netfilter": "netfilter hooks", "kprobes": "kprobes",
              "ftrace": "ftrace callbacks"}
FTRACE_FLAGS = ((1 << 0, "enabled"), (1 << 1, "dynamic"), (1 << 2, "save regs"), (1 << 12, "IP modify"),
                (1 << 16, "permanent"))
FTRACE_NOTE = ("an ftrace callback is how tracing (and an ftrace-based hook) runs code at a function's entry; one in a "
               "module is listed with its module, not judged benign or malicious")
PROC_TABLES = (
    ("proc_dir_ops", "proc_root_operations", "file_operations",
     {"read": "generic_read_dir", "iterate_shared": "proc_root_readdir", "llseek": "generic_file_llseek"}),
    ("proc_iops", "proc_root_inode_operations", "inode_operations",
     {"lookup": "proc_root_lookup", "getattr": "proc_root_getattr"}),
)
NF_FAMILIES = (("ipv4", "hooks_ipv4"), ("ipv6", "hooks_ipv6"), ("arp", "hooks_arp"), ("bridge", "hooks_bridge"))
KPROBE_NOTE = ("a registered kprobe is used by tracing and is not an indicator by itself; its saved opcode "
               "explains the BRK at its address in the clean-kernel comparison")
CAVEAT = ("The hook tables are read as the kernel records them in RAM: the LSM hook lists, the operations behind "
          "the /proc root, the netfilter hook chains of each network namespace and the registered kprobes. "
          "Static calls, ftrace hooks, eBPF programs, /proc below its root and per-device netfilter ingress hooks "
          "are not covered. The bridge netfilter chains are checked only where the BTF has them in struct "
          "netns_nf (upstream 6.1); android14-6.1 keeps them in struct ext_net, which is not read. The mounted "
          "/proc root inode's own operation pointers (i_op and i_fop, copied from proc_root at fs/proc/inode.c "
          "lines 695-696 in v6.1) are not read. LSM hooks that were removed are not detected: only the nodes still "
          "on the lists are seen. A hook redirected to another place inside kernel text is not an indicator; one that "
          "lands part-way into a function is a weaker flag. A module hook must lie in the module's text; where "
          "its text size cannot be read, the module's whole core memory is accepted.")
NOT_VERIFIED = "the hook table layouts were verified against the Linux 6.1 source only; this kernel is release {release}"
NOT_EXPLAINED = "not explained"
# Clang CFI builds put a jump-table stub "<function>.cfi_jt" in kernel text, and a function pointer in a table
# points at that stub, not at the function; the stub of the expected function is the expected value.
CFI_STUB = ".cfi_jt"
INCOMPLETE ="not explained (the module list is incomplete, so a module cannot be ruled out)"
INSIDE_FUNCTION = "inside kernel text but not at the start of a function (a weaker flag)"
LSM_NOT_IN_MODULE = ("; LSM hooks are added only at boot by security_add_hooks(), which is __init and not exported, "
                     "to hook heads that are read-only after init, so a hook in a module is not explained")
TEXT, MODULE, MODULE_DATA, IMAGE, OUTSIDE = "text", "module", "module data", "image", "outside"


class _Memory:
    """Kernel reads through the page tables; for kernel image addresses only, the image copy as a fallback."""

    def __init__(self, profile, ctx, symbols):
        self.profile = profile
        self.ctx = ctx
        start, end = symbols.get("_text"), symbols.get("_end")
        self.image = (start, end) if start is not None and end is not None and start < end else None

    def read(self, va, length):
        if not va or length <= 0:
            return None
        try:
            data = self.ctx.read_kva(va, length)
        except Exception:  # noqa: BLE001 - an unreadable address is unknown, whatever the context raises
            data = None
        if data is not None and len(data) == length:
            return data
        if self.image is None or not (self.image[0] <= va and va + length <= self.image[1]):
            return None
        try:
            data = self.profile.memory.read(self.profile.image_pa(va), length)
        except Exception:  # noqa: BLE001 - as above
            return None
        return data if data is not None and len(data) == length else None

    def _unpack(self, va, fmt):
        data = self.read(va, struct.calcsize(fmt))
        return None if data is None else struct.unpack(fmt, data)[0]

    def u64(self, va):
        return self._unpack(va, "<Q")

    def u32(self, va):
        return self._unpack(va, "<I")

    def i32(self, va):
        return self._unpack(va, "<i")

    def u16(self, va):
        return self._unpack(va, "<H")

    def u8(self, va):
        return self._unpack(va, "<B")

    def cstring(self, va):
        """A short printable ASCII name, read without crossing a page; None if unreadable or not a name."""
        out = b""
        while va and len(out) < MAX_NAME:
            step = min(MAX_NAME, PAGE - (va & (PAGE - 1)))
            data = self.read(va, step)
            if data is None:
                return None
            end = data.find(b"\0")
            if end != -1:
                out += data[:end]
                break
            out += data
            va += step
        else:
            return None
        if not out or any(c < 0x20 or c > 0x7E for c in out):
            return None
        return out.decode("ascii")


def _hex(value: int) -> str:
    return f"0x{value:016x}"


def _offsets(profile, wanted: dict) -> tuple[dict | None, str]:
    """Offsets for {key: (struct, field)}; (None, reason) for the first one the BTF lacks."""
    found = {}
    for key, (struct_name, field_path) in wanted.items():
        try:
            found[key] = profile.offset(struct_name, field_path)
        except Exception:  # noqa: BLE001 - a missing type or field is "unknown", whatever the profile raises
            return None, f"the BTF has no {struct_name}.{field_path}"
    return found, ""


def _field_type(profile, struct_name: str, field_path: str):
    """The BTF type of a (dotted) field with qualifiers stripped, or None."""
    try:
        current = profile.struct(struct_name)
    except Exception:  # noqa: BLE001
        return None
    for part in field_path.split("."):
        if current is None:
            return None
        found = profile._member(current, part)
        if found is None:
            return None
        type_id = profile.btf.strip(found[1])
        current = profile.btf.types[type_id] if type_id else None
    return current


def _function_fields(profile, struct_name: str) -> list[tuple[str, int]]:
    """(name, offset) of every function pointer member, anonymous structs and unions included."""
    btf = profile.btf
    out = []

    def walk(item, base):
        for member in item.members:
            type_id = btf.strip(member.type_id)
            target = btf.types[type_id] if type_id else None
            if target is None:
                continue
            offset = base + member.bit_offset // 8
            if not member.name and target.kind in ("STRUCT", "UNION"):
                walk(target, offset)
            elif target.kind == "PTR" and target.ref:
                pointee = btf.strip(target.ref)
                if pointee and btf.types[pointee].kind == "FUNC_PROTO":
                    out.append((member.name, offset))

    walk(profile.struct(struct_name), 0)
    return out


def _walk(memory, first: int, next_offset: int, limit: int, stop: int = 0) -> tuple[list[int], str]:
    """Nodes of a linked list from ``first`` until 0 (or ``stop``): (nodes, problem); problem is "" if it ended."""
    nodes: list[int] = []
    seen: set[int] = set()
    node = first
    while node and node != stop:
        if node in seen:
            return nodes, f"the list has a cycle at {node:#x}"
        if len(nodes) >= limit:
            return nodes, f"the list reached the limit of {limit} entries"
        following = memory.u64(node + next_offset)
        if following is None:
            return nodes, f"the link at {node:#x} could not be read"
        seen.add(node)
        nodes.append(node)
        node = following
    return nodes, ""


def _module_spans(profile, memory, modules, notes: list) -> list[tuple[str, int, int | None, int]]:
    """(name, core base, text end or None when unknown, core end) for each listed module with a usable range."""
    split = any(module.regions and module.regions[0][0].startswith("MOD_") for module in modules
                if getattr(module, "regions", None))
    if split:  # Linux 6.4 on: core_base..core_size is MOD_TEXT, and data regions are separate (kernel/modules.py)
        spans = []
        for module in modules:
            for kind, base, size in module.regions:
                if kind in modules_mod.CORE_TYPES and 0 < size <= MODULES_VSIZE:
                    spans.append((module.name, base, base + size if kind == "MOD_TEXT" else base, base + size))
        return spans
    try:
        text_offset = profile.offset("module", "core_layout.text_size")
    except Exception:  # noqa: BLE001 - a missing field means the text size is unknown
        text_offset = None
        if modules:
            notes.append("the BTF has no module.core_layout.text_size, so a module's text and data are not told "
                         "apart and its whole core memory is accepted for a hook target")
    spans = []
    for module in modules:
        if not module.core_size or not module.core_base:
            continue
        if module.core_size > MODULES_VSIZE:
            notes.append(f"module {module.name}: its core size {module.core_size:#x} is larger than the arm64 "
                         "module area (128 MiB), so its range is not used")
            continue
        text_end = None
        if text_offset is not None:
            text_size = memory.u32(module.address + text_offset) if module.address else None
            if text_size is None:
                notes.append(f"module {module.name}: its text size could not be read, so its whole core memory "
                             "is accepted for a hook target")
            elif text_size > module.core_size:
                notes.append(f"module {module.name}: its text size {text_size:#x} is larger than its core size "
                             f"{module.core_size:#x}, so its whole core memory is accepted for a hook target")
            else:
                text_end = module.core_base + text_size
        spans.append((module.name, module.core_base, text_end, module.core_base + module.core_size))
    return spans


class _Judge:
    """Where a code pointer leads: kernel text and a listed module's text are accepted."""

    def __init__(self, symbols, spans, lookup, modules_complete: bool):
        self.text = (symbols["_stext"], symbols["_etext"])
        start, end = symbols.get("_text"), symbols.get("_end")
        self.image = (start, end) if start is not None and end is not None and start < end else None
        self.spans = spans
        self.lookup = lookup
        self.modules_complete = modules_complete

    def place(self, target: int) -> tuple[str, str]:
        """(kind, where) for a non-NULL target."""
        if self.text[0] <= target < self.text[1]:
            return TEXT, "kernel text"
        for name, base, text_end, core_end in self.spans:
            if base <= target < core_end:
                if text_end is None:
                    return MODULE, f"module {name} (text size unknown)"
                if target < text_end:
                    return MODULE, f"module {name}"
                return MODULE_DATA, f"module {name} data (outside its text)"
        if self.image is not None and self.image[0] <= target < self.image[1]:
            return IMAGE, "kernel image (outside the text)"
        return OUTSIDE, NOT_EXPLAINED if self.modules_complete else INCOMPLETE

    def __call__(self, target: int) -> tuple[bool, str]:
        kind, where = self.place(target)
        return kind in (TEXT, MODULE), where

    def name(self, target: int) -> str:
        return self.lookup.name(target) or ""

    def exact(self, target: int) -> bool:
        return self.lookup.exact(target) is not None

    def shown(self, target: int) -> str:
        named = self.name(target)
        return f"{_hex(target)}{' (' + named + ')' if named else ''}"

    def owner(self, target: int) -> str:
        return self.place(target)[1] if target else ""


def _part(name: str) -> dict:
    return {"name": PART_NAMES[name], "status": UNKNOWN, "reason": "", "partial": False, "indicators": [],
            "weak_flags": [], "not_explained": [], "notes": [], "counts": {}}


def _mark_partial(part: dict) -> None:
    part["_partial"] = True


def _unknown_part(part: dict, reason: str) -> dict:
    part.pop("_partial", None)
    part.update(status=UNKNOWN, reason=reason, summary=f"unknown ({reason})")
    return part


def _indicator(part: dict, judge, target: int, where: str, detail: str) -> None:
    part["indicators"].append({"part": part["name"], "target": _hex(target), "symbol": judge.name(target) if target
                               else "", "where": where, "detail": detail})


def _weak(part: dict, judge, target: int, label: str) -> None:
    part["weak_flags"].append({"part": part["name"], "target": _hex(target), "symbol": judge.name(target),
                               "where": "kernel text",
                               "detail": f"{label}: points at {judge.shown(target)}, {INSIDE_FUNCTION}"})


def _uncertain(part: dict, judge, target: int, label: str) -> None:
    detail = f"{label}: points at {judge.shown(target)}, {INCOMPLETE}"
    part["not_explained"].append({"part": part["name"], "target": _hex(target), "symbol": judge.name(target),
                                  "where": INCOMPLETE, "detail": detail})
    part["notes"].append(detail)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _finish(part: dict, checked: int, unknown: int, what: str) -> dict:
    """Set a part's state from its indicators and how many of its units were read."""
    part["partial"] = unknown > 0 or bool(part.pop("_partial", False)) or bool(part["not_explained"])
    part["counts"]["weak_flags"] = len(part["weak_flags"])
    part["counts"]["not_explained"] = len(part["not_explained"])
    if part["indicators"]:
        part["status"] = FOUND
    elif checked == 0:
        part["status"] = UNKNOWN
        part["reason"] = part["reason"] or f"no {what} could be read"
    else:
        part["status"] = NONE_FOUND
    scope = f"{checked} {what} read, {unknown} unknown"
    if part["status"] == UNKNOWN:
        part["summary"] = f"unknown ({part['reason']}; {scope})"
    else:
        part["summary"] = f"{part['status']} ({scope})"
        if part["indicators"]:
            part["summary"] += ": " + "; ".join(i["detail"] for i in part["indicators"])
        if part["weak_flags"]:
            part["summary"] += f"; {_plural(len(part['weak_flags']), 'weaker flag')}"
        if part["not_explained"]:
            part["summary"] += (f"; {len(part['not_explained'])} not explained (the module list is incomplete, "
                                "so a module cannot be ruled out)")
    return part


def _code(part, judge, target: int, label: str, allow_null: bool = False, lsm: bool = False) -> None:
    """Judge a code pointer: NULL (unless allowed), outside kernel text or a module's text, or part-way into a
    kernel function. For an LSM hook a module is not accepted."""
    if not target:
        if not allow_null:
            _indicator(part, judge, 0, "NULL", f"{label}: the function pointer is NULL")
        return
    kind, where = judge.place(target)
    if kind == TEXT:
        if not judge.exact(target):
            _weak(part, judge, target, label)
        return
    if kind == MODULE and not lsm:
        return
    if kind == OUTSIDE and lsm:
        where = NOT_EXPLAINED
    if where == INCOMPLETE:
        _uncertain(part, judge, target, label)
        return
    detail = f"{label}: points at {judge.shown(target)}, {where}"
    if lsm and kind in (MODULE, MODULE_DATA):
        detail += LSM_NOT_IN_MODULE
    _indicator(part, judge, target, where, detail)


# --- 1. LSM hooks ----------------------------------------------------------------

def _check_lsm(profile, memory, symbols, judge) -> dict:
    part = _part("lsm")
    heads = symbols.get("security_hook_heads")
    if heads is None:
        if "static_calls_table" in symbols:
            return _unknown_part(part, "this kernel calls its LSM hooks through static calls (static_calls_table is "
                                       "listed and security_hook_heads is not, as in Linux 6.12), which this part "
                                       "does not read yet")
        return _unknown_part(part, "symbol security_hook_heads is not in the recovered kallsyms")
    o, reason = _offsets(profile, {"list": ("security_hook_list", "list"), "head": ("security_hook_list", "head"),
                                   "hook": ("security_hook_list", "hook"), "lsm": ("security_hook_list", "lsm"),
                                   "next": ("hlist_node", "next")})
    if o is None:
        return _unknown_part(part, reason)
    try:
        heads_type = profile.struct("security_hook_heads")
        node_size = profile.size("security_hook_list")
    except Exception:  # noqa: BLE001
        return _unknown_part(part, "the BTF has no struct security_hook_heads")
    hooks = [(m.name, m.bit_offset // 8) for m in heads_type.members if m.name]
    if not hooks:
        return _unknown_part(part, "the BTF's struct security_hook_heads has no members")
    raw = memory.read(heads, heads_type.size)
    if raw is None:
        return _unknown_part(part, f"security_hook_heads at {heads:#x} could not be read")
    image = memory.image
    if image is None:
        _mark_partial(part)
        part["notes"].append("symbol _text or _end is not in the recovered kallsyms, so whether each hook node "
                             "lies in the kernel image is not checked")
    by_head = {heads + offset: name for name, offset in hooks}
    lsms: dict[str, int] = {}
    nodes_total = 0
    unknown_lists = 0
    for name, offset in hooks:
        first = struct.unpack_from("<Q", raw, offset)[0]
        nodes, problem = _walk(memory, first, o["next"], MAX_LIST_NODES)
        for node in nodes:
            base = node - o["list"]
            if image is not None and not (image[0] <= base and base + node_size <= image[1]):
                _indicator(part, judge, base, judge.place(base)[1],
                           f"{name}: the hook node at {_hex(base)} is outside the kernel image (_text to _end), "
                           "where every security_hook_list the kernel adds is defined")
            head = memory.u64(base + o["head"])
            function = memory.u64(base + o["hook"])
            name_at = memory.u64(base + o["lsm"])
            if head is None or function is None:
                problem = problem or f"the hook node at {base:#x} could not be read"
                continue
            nodes_total += 1
            lsm = (memory.cstring(name_at) if name_at else None) or "unknown"
            lsms[lsm] = lsms.get(lsm, 0) + 1
            label = f"{name} ({lsm})"
            if head != heads + offset:
                other = by_head.get(head)
                _indicator(part, judge, head, "another hook list" if other else "not a hook list head",
                           f"{label}: the node's head points to {other or _hex(head)}, not to {name}, the list it "
                           "is on")
            _code(part, judge, function, label, lsm=True)
        if problem:
            unknown_lists += 1
            part["notes"].append(f"{name}: unknown ({problem})")
    part["lsms"] = dict(sorted(lsms.items()))
    if lsms and "selinux" not in lsms:
        part["notes"].append(f"no selinux hook node was found in the lists read, though {', '.join(part['lsms'])} "
                             "hooks are present; Android runs SELinux, so its hooks may have been removed, which "
                             "this check does not detect as such (a note, not an indicator)")
    part["counts"] = {"lists": len(hooks), "lists_unknown": unknown_lists, "nodes": nodes_total,
                      "indicators": len(part["indicators"])}
    _finish(part, len(hooks) - unknown_lists, unknown_lists, "hook lists")
    if part["status"] != UNKNOWN:
        names = ", ".join(f"{lsm} {count}" for lsm, count in part["lsms"].items()) or "none"
        part["summary"] += f"; {nodes_total} hook nodes; LSMs: {names}"
    return part


# --- 2. /proc root -----------------------------------------------------------------

def _check_proc(profile, memory, symbols, judge) -> dict:
    part = _part("proc")
    root = symbols.get("proc_root")
    if root is None:
        return _unknown_part(part, "symbol proc_root is not in the recovered kallsyms")
    o, reason = _offsets(profile, {"proc_iops": ("proc_dir_entry", "proc_iops"),
                                   "proc_dir_ops": ("proc_dir_entry", "proc_dir_ops")})
    if o is None:
        return _unknown_part(part, reason)
    image = memory.image
    tables_unknown = 0
    functions = 0
    for field, table_symbol, type_name, expected in PROC_TABLES:
        label = f"proc_root.{field}"
        pointer = memory.u64(root + o[field])
        if pointer is None:
            tables_unknown += 1
            part["notes"].append(f"{label}: unknown (it could not be read)")
            continue
        wanted = symbols.get(table_symbol)
        if wanted is None:
            part["notes"].append(f"{label}: symbol {table_symbol} is not in the recovered kallsyms (it is static "
                                 "data, listed only with CONFIG_KALLSYMS_ALL), so the pointer is only required to "
                                 "lie in the kernel image")
            if image is None:
                _mark_partial(part)
                part["notes"].append(f"{label}: symbol _text or _end is not in the recovered kallsyms either, so "
                                     "where the pointer leads is not checked")
            elif pointer and not image[0] <= pointer < image[1]:
                _indicator(part, judge, pointer, judge.place(pointer)[1],
                           f"{label} points to {judge.shown(pointer)}, outside the kernel image, though "
                           f"{table_symbol} is static data in it")
        elif pointer != wanted:
            _indicator(part, judge, pointer, judge(pointer)[1],
                       f"{label} points to {judge.shown(pointer)}, not {table_symbol}")
        if not pointer:
            tables_unknown += 1
            part["notes"].append(f"{label}: unknown (it is NULL, so its functions could not be read)")
            continue
        try:
            fields = _function_fields(profile, type_name)
            size = profile.size(type_name)
        except Exception:  # noqa: BLE001
            tables_unknown += 1
            part["notes"].append(f"{label}: unknown (the BTF has no struct {type_name})")
            continue
        raw = memory.read(pointer, size)
        if raw is None:
            tables_unknown += 1
            part["notes"].append(f"{label}: unknown (the {type_name} at {pointer:#x} could not be read)")
            continue
        for name, offset in fields:
            value = struct.unpack_from("<Q", raw, offset)[0]
            where = f"{type_name}.{name} behind {label}"
            source = expected.get(name)
            source_at = symbols.get(source) if source else None
            if source and source_at is None:
                _mark_partial(part)
                part["notes"].append(f"{where}: symbol {source} is not in the recovered kallsyms, so whether it is "
                                     "the v6.1 source's function is not compared")
            if not value:
                if source:
                    _indicator(part, judge, 0, "NULL", f"{where} is empty, though the v6.1 source sets {source}")
                continue
            functions += 1
            kind, place = judge.place(value)
            shown = judge.shown(value)
            if kind not in (TEXT, MODULE):
                _code(part, judge, value, where)
            elif source is None:
                _indicator(part, judge, value, place, f"{where} is set to {shown}, though the v6.1 source leaves "
                                                      "it empty")
            elif source_at is not None and value != source_at and judge.name(value) != source + CFI_STUB:
                _indicator(part, judge, value, place, f"{where} points at {shown}, not {source} (the v6.1 "
                                                      "source's value)")
            elif kind == TEXT and not judge.exact(value):
                _weak(part, judge, value, where)
    part["counts"] = {"tables_checked": len(PROC_TABLES) - tables_unknown, "tables_unknown": tables_unknown,
                      "functions_checked": functions, "indicators": len(part["indicators"])}
    return _finish(part, len(PROC_TABLES) - tables_unknown, tables_unknown, "operation tables")


# --- 3. netfilter --------------------------------------------------------------------

def _array_length(profile, struct_name, field_path) -> int | None:
    item = _field_type(profile, struct_name, field_path)
    return item.nelems if item is not None and item.kind == "ARRAY" else None


def _namespaces(memory, symbols, init_net, list_off, next_off, part) -> list[int]:
    found = [init_net]
    head = symbols.get("net_namespace_list")
    if head is None:
        _mark_partial(part)
        part["notes"].append("symbol net_namespace_list is not in the recovered kallsyms (it is data, listed only "
                             "with CONFIG_KALLSYMS_ALL), so only init_net is checked")
        return found
    first = memory.u64(head + next_off)
    if first is None:
        _mark_partial(part)
        part["notes"].append("net_namespace_list could not be read, so only init_net is checked")
        return found
    nodes, problem = _walk(memory, first, next_off, MAX_NAMESPACES, stop=head)
    for node in nodes:
        net = node - list_off
        if net not in found:
            found.append(net)
    if problem:
        _mark_partial(part)
        part["notes"].append(f"net_namespace_list did not return to its head ({problem}); the namespaces reached "
                             "are checked")
    return found


def _check_netfilter(profile, memory, symbols, judge) -> dict:
    part = _part("netfilter")
    init_net = symbols.get("init_net")
    if init_net is None:
        return _unknown_part(part, "symbol init_net is not in the recovered kallsyms")
    o, reason = _offsets(profile, {"list": ("net", "list"), "nf": ("net", "nf"),
                                   "num": ("nf_hook_entries", "num_hook_entries"),
                                   "hooks": ("nf_hook_entries", "hooks"), "entry_hook": ("nf_hook_entry", "hook"),
                                   "ops_hook": ("nf_hook_ops", "hook"), "priority": ("nf_hook_ops", "priority"),
                                   "next": ("list_head", "next")})
    if o is None:
        return _unknown_part(part, reason)
    try:
        entry_size = profile.size("nf_hook_entry")
    except Exception:  # noqa: BLE001
        return _unknown_part(part, "the BTF has no struct nf_hook_entry")
    families = []
    for family, field in NF_FAMILIES:
        if not profile.has_field("netns_nf", field):
            if family in ("ipv4", "ipv6"):
                return _unknown_part(part, f"the BTF has no netns_nf.{field}")
            continue
        count = _array_length(profile, "netns_nf", field)
        if not count:
            return _unknown_part(part, f"the BTF does not give the length of netns_nf.{field}")
        families.append((family, profile.offset("netns_nf", field), count))
    if not any(family == "bridge" for family, _offset, _count in families):
        part["notes"].append("the bridge chains are not in struct netns_nf in this BTF (upstream 6.1 has them there "
                             "with CONFIG_NETFILTER_FAMILY_BRIDGE; android14-6.1 keeps them in struct ext_net, "
                             "which is not read) and are not checked")
    dummy = symbols.get("dummy_ops")
    accept = symbols.get("accept_all")
    nets = _namespaces(memory, symbols, init_net, o["list"], o["next"], part)
    chains = chains_unknown = hooks = unregistered = possibly = entries_unknown = 0
    for number, net in enumerate(nets):
        for family, offset, count in families:
            for hooknum in range(count):
                label = f"namespace {number} {family} hook {hooknum}"
                chains += 1
                pointer = memory.u64(net + o["nf"] + offset + 8 * hooknum)
                if pointer is None:
                    chains_unknown += 1
                    part["notes"].append(f"{label}: unknown (the chain pointer could not be read)")
                    continue
                if not pointer:
                    continue
                num = memory.u16(pointer + o["num"])
                if num is None or not 1 <= num <= MAX_HOOK_COUNT:
                    chains_unknown += 1
                    why = "its hook count could not be read" if num is None else (
                        f"it gives {num} hooks, outside 1 to {MAX_HOOK_COUNT}")
                    part["notes"].append(f"{label}: unknown ({why})")
                    continue
                entries = memory.read(pointer + o["hooks"], num * entry_size)
                ops_raw = memory.read(pointer + o["hooks"] + num * entry_size, num * 8)
                if entries is None or ops_raw is None:
                    chains_unknown += 1
                    part["notes"].append(f"{label}: unknown (the {num} entries at {pointer:#x} could not be read)")
                    continue
                last = None
                for index in range(num):
                    hook = struct.unpack_from("<Q", entries, index * entry_size + o["entry_hook"])[0]
                    ops = struct.unpack_from("<Q", ops_raw, index * 8)[0]
                    where = f"{label} entry {index}"
                    if not ops:
                        hooks += 1
                        _indicator(part, judge, hook, judge.place(hook)[1] if hook else "NULL",
                                   f"{where}: orig_ops[{index}] is NULL, which the kernel never stores (each entry "
                                   "keeps the nf_hook_ops it was registered with, or dummy_ops)")
                        _code(part, judge, hook, where)
                        continue
                    ops_hook = memory.u64(ops + o["ops_hook"])
                    priority = memory.i32(ops + o["priority"])
                    if ops_hook is None or priority is None:
                        entries_unknown += 1
                        part["notes"].append(f"{where}: unknown (its orig_ops at {ops:#x} could not be read); its "
                                             "hook is still judged")
                        _code(part, judge, hook, where)
                        continue
                    hooks += 1
                    is_dummy = (ops == dummy if dummy is not None else
                                accept is not None and ops_hook == accept and priority == INT_MIN)
                    if hook != ops_hook:
                        _indicator(part, judge, hook, judge(hook)[1] if hook else "NULL",
                                   f"{where}: hooks[{index}].hook is {_hex(hook)} but orig_ops[{index}]->hook is "
                                   f"{_hex(ops_hook)}")
                    _code(part, judge, hook, where)
                    if is_dummy:
                        unregistered += 1
                        continue
                    if dummy is None and accept is None and priority == INT_MIN and hook == ops_hook:
                        possibly += 1
                        part["notes"].append(f"{where}: priority INT_MIN, and neither dummy_ops nor accept_all is "
                                             "in the recovered kallsyms, so it is possibly unregistered and is left "
                                             "out of the order check")
                        continue
                    if last is not None and priority < last:
                        _indicator(part, judge, hook, judge(hook)[1] if hook else "NULL",
                                   f"{where}: priority {priority} comes after {last}, out of the ascending order "
                                   "the kernel keeps")
                    last = priority
    if entries_unknown:
        _mark_partial(part)
    read = chains - chains_unknown
    part["counts"] = {"namespaces": len(nets), "chains": chains, "chains_unknown": chains_unknown, "hooks": hooks,
                      "unregistered": unregistered, "possibly_unregistered": possibly,
                      "entries_unknown": entries_unknown, "indicators": len(part["indicators"])}
    _finish(part, read, chains_unknown, "hook chains")
    if part["status"] != UNKNOWN:
        part["summary"] += (f"; {len(nets)} namespaces, {hooks} hooks ({unregistered} unregistered, {possibly} "
                            f"possibly unregistered), {entries_unknown} entries unknown")
    return part


# --- 4. kprobes ----------------------------------------------------------------------

def _handlers(memory, probe, o) -> tuple[int, int] | None:
    pre = memory.u64(probe + o["pre"])
    post = memory.u64(probe + o["post"])
    return None if pre is None or post is None else (pre, post)


def _judge_handlers(part, judge, pre: int, post: int, label: str) -> dict:
    _code(part, judge, pre, f"{label} pre_handler", allow_null=True)
    _code(part, judge, post, f"{label} post_handler", allow_null=True)
    return {"pre_handler": _hex(pre), "pre_handler_owner": judge.owner(pre),
            "post_handler": _hex(post), "post_handler_owner": judge.owner(post)}


def _ainsn_reader(profile, memory, judge):
    """A function (probe struct address, addr, opcode) -> (status, reason), or None with the reason it cannot."""
    offsets = {}
    for key, path in AINSN_FIELDS:
        if not profile.has_field("kprobe", path):
            return None, f"the BTF has no kprobe.{path}"
        offsets[key] = profile.offset("kprobe", path)
    va_bits = getattr(getattr(profile, "arch", None), "va_bits", None)

    def function_at(va):
        if not judge.text[0] <= va < judge.text[1]:
            return None
        return judge.lookup.exact(va) or ""

    def slot_words(va):
        first, second = memory.u32(va), memory.u32(va + 4)
        return None if first is None or second is None else (first, second)

    def check(probe, addr, opcode):
        values = {}
        for key, path in AINSN_FIELDS:
            value = memory.u64(probe + offsets[key])
            if value is None:
                return AINSN_UNREAD, f"kprobe.{path} could not be read"
            values[key] = value
        return ainsn_problem(values, addr, opcode, va_bits, judge.image, function_at, slot_words)

    return check, ""


def _check_kprobes(profile, memory, symbols, judge) -> dict:
    part = _part("kprobes")
    table = symbols.get("kprobe_table")
    if table is None:
        return _unknown_part(part, "symbol kprobe_table is not in the recovered kallsyms (it is static data, listed "
                                   "only with CONFIG_KALLSYMS_ALL)")
    o, reason = _offsets(profile, {"hlist": ("kprobe", "hlist"), "list": ("kprobe", "list"),
                                   "addr": ("kprobe", "addr"), "pre": ("kprobe", "pre_handler"),
                                   "post": ("kprobe", "post_handler"), "opcode": ("kprobe", "opcode"),
                                   "flags": ("kprobe", "flags"), "hnext": ("hlist_node", "next"),
                                   "lnext": ("list_head", "next")})
    if o is None:
        return _unknown_part(part, reason)
    symbol_name = profile.offset("kprobe", "symbol_name") if profile.has_field("kprobe", "symbol_name") else None
    raw = memory.read(table, 8 * KPROBE_TABLE_SIZE)
    if raw is None:
        return _unknown_part(part, f"kprobe_table at {table:#x} could not be read")
    disarmed_at = symbols.get("kprobes_all_disarmed")
    all_disarmed = memory.u8(disarmed_at) if disarmed_at is not None else None
    aggregator = symbols.get("aggr_pre_handler")
    if aggregator is None:
        part["notes"].append("symbol aggr_pre_handler is not in the recovered kallsyms; an aggregated kprobe is "
                             "recognised by a probe list that is not empty instead")
    ainsn_check, ainsn_reason = _ainsn_reader(profile, memory, judge)
    rows = []
    buckets_unknown = 0
    total = 0
    for bucket in range(KPROBE_TABLE_SIZE):
        first = struct.unpack_from("<Q", raw, 8 * bucket)[0]
        nodes, problem = _walk(memory, first, o["hnext"], MAX_KPROBES - total)
        for node in nodes:
            probe = node - o["hlist"]
            addr = memory.u64(probe + o["addr"])
            opcode = memory.u32(probe + o["opcode"])
            flags = memory.u32(probe + o["flags"])
            handlers = _handlers(memory, probe, o)
            if addr is None or opcode is None or flags is None or handlers is None:
                problem = problem or f"the kprobe at {probe:#x} could not be read"
                continue
            total += 1
            named = judge.name(addr) or ""
            label = f"kprobe at {_hex(addr)}{' (' + named + ')' if named else ''}"
            row = {"address": _hex(addr), "symbol": named, "saved_opcode": f"0x{opcode:08x}", "flags": flags,
                   "instruction": "", "state": "", "probe_name": ""}
            if symbol_name is not None:
                pointer = memory.u64(probe + symbol_name)
                row["probe_name"] = (memory.cstring(pointer) if pointer else None) or ""
            instruction = memory.u32(addr)
            row["instruction"] = f"0x{instruction:08x}" if instruction is not None else ""
            brk = instruction == BRK64_OPCODE_KPROBES
            if flags & (KPROBE_FLAG_DISABLED | KPROBE_FLAG_GONE):
                row["state"] = "disarmed (disabled or gone)"
            elif flags & KPROBE_FLAG_FTRACE:
                row["state"] = "through ftrace (no BRK expected)"
            elif all_disarmed is None:
                row["state"] = ("unknown (kprobes_all_disarmed could not be read, so whether this probe is armed "
                                "is unknown)") if not brk else "BRK #4 in place (armed state not read)"
                if not brk:
                    _mark_partial(part)
            elif all_disarmed:
                row["state"] = "disarmed (all kprobes disarmed)"
            elif instruction is None:
                row["state"] = "unknown (the instruction at its address could not be read)"
                _mark_partial(part)
            elif brk:
                row["state"] = "armed, BRK #4 in place"
            else:
                row["state"] = f"armed, but the instruction is 0x{instruction:08x}, not BRK #4 (not explained)"
                _indicator(part, judge, addr, judge(addr)[1],
                           f"{label}: armed, but the instruction at its address is 0x{instruction:08x}, not "
                           "BRK #4 (0xd4200080)")
            if brk:
                if ainsn_check is None:
                    row["ainsn"] = f"not read ({ainsn_reason})"
                    _mark_partial(part)
                else:
                    status, reason = ainsn_check(probe, addr, opcode)
                    if not status:
                        row["ainsn"] = "as arch_prepare_kprobe leaves it"
                    elif status == AINSN_UNREAD:
                        row["ainsn"] = f"not checked ({reason})"
                        part["notes"].append(f"{label}: BRK #4 in place, but its ainsn is not checked: {reason}")
                        _mark_partial(part)
                    else:
                        row["ainsn"] = f"not explained ({reason})"
                        _indicator(part, judge, addr, judge(addr)[1],
                                   f"{label}: BRK #4 in place, so the breakpoint leads into the probe, but {reason}")
            row.update(_judge_handlers(part, judge, handlers[0], handlers[1], label))
            rows.append(row)
            part["notes"].append(f"{label}, saved opcode 0x{opcode:08x}, {row['state']}: {KPROBE_NOTE}")
            head = probe + o["list"]
            first_child = memory.u64(head + o["lnext"])
            if first_child is None:
                problem = problem or f"the probe list of the {label} could not be read"
                continue
            if first_child == head:
                continue
            if aggregator is not None and handlers[0] != aggregator:
                part["notes"].append(f"{label}: its probe list is not empty, though its pre_handler is not "
                                     "aggr_pre_handler (not explained); the probes on it are checked")
            children, child_problem = _walk(memory, first_child, o["lnext"], MAX_LIST_NODES, stop=head)
            row["aggregated_probes"] = []
            for child_node in children:
                child = child_node - o["list"]
                child_handlers = _handlers(memory, child, o)
                if child_handlers is None:
                    child_problem = child_problem or f"the aggregated probe at {child:#x} could not be read"
                    continue
                row["aggregated_probes"].append(_judge_handlers(
                    part, judge, child_handlers[0], child_handlers[1], f"{label} (aggregated probe {child:#x})"))
            if child_problem:
                problem = problem or child_problem
        if problem:
            buckets_unknown += 1
            part["notes"].append(f"kprobe_table[{bucket}]: unknown ({problem})")
    part["kprobes"] = rows
    part["counts"] = {"buckets": KPROBE_TABLE_SIZE, "buckets_unknown": buckets_unknown, "kprobes": total,
                      "indicators": len(part["indicators"])}
    if all_disarmed is None:
        part["notes"].append("kprobes_all_disarmed could not be read" + (
            " (symbol not in the recovered kallsyms; it is static data)" if disarmed_at is None else ""))
    _finish(part, KPROBE_TABLE_SIZE - buckets_unknown, buckets_unknown, "hash buckets")
    if part["status"] != UNKNOWN:
        part["summary"] += (f"; {total} registered kprobe{'' if total == 1 else 's'} (a note, not an indicator by "
                            "itself)")
    return part


# --- 5. ftrace callbacks ------------------------------------------------------------

def _bl_target(pc: int, word: int):
    """The target of a BL instruction at pc, or None when the word is not a BL."""
    if word & 0xFC000000 != 0x94000000:
        return None
    offset = (word & 0x03FFFFFF) << 2
    if offset & (1 << 27):
        offset -= 1 << 28
    return (pc + offset) & ((1 << 64) - 1)


def _check_ftrace(profile, memory, symbols, judge) -> dict:
    part = _part("ftrace")
    part["ops"] = []
    if "ftrace_caller" not in symbols:
        part.update(status=NONE_FOUND, summary=("none found (ftrace is not built in this kernel: ftrace_caller is "
                                                "not in the recovered kallsyms)"), built=False)
        part["counts"] = {"ops": 0}
        return part
    part["built"] = True
    for name in ("ftrace_ops_list", "ftrace_list_end"):
        if name not in symbols:
            return _unknown_part(part, f"symbol {name} is not in the recovered kallsyms (it is static data, listed "
                                       "only with CONFIG_KALLSYMS_ALL)")
    o, reason = _offsets(profile, {"func": ("ftrace_ops", "func"), "next": ("ftrace_ops", "next"),
                                   "flags": ("ftrace_ops", "flags")})
    if o is None:
        return _unknown_part(part, reason)
    call = symbols.get("ftrace_call")
    if call is None:
        part["notes"].append("symbol ftrace_call is not in the recovered kallsyms, so the tracer it calls is not read")
        _mark_partial(part)
    else:
        word = memory.u32(call)
        target = None if word is None else _bl_target(call, word)
        if target is None:
            part["tracer"] = "unknown" if word is None else f"0x{word:08x} (not a BL)"
            part["notes"].append(f"the word at ftrace_call is {part['tracer']}, so the tracer it calls is not judged")
            _mark_partial(part)
        else:
            part["tracer"] = f"{judge.shown(target)}, {judge.owner(target)}"
            _code(part, judge, target, "the tracer called at ftrace_call")
    first = memory.u64(symbols["ftrace_ops_list"])
    if first is None:
        return _unknown_part(part, "ftrace_ops_list could not be read")
    nodes, problem = _walk(memory, first, o["next"], MAX_LIST_NODES, stop=symbols["ftrace_list_end"])
    for ops in nodes:
        func, flags = memory.u64(ops + o["func"]), memory.u64(ops + o["flags"])
        if func is None or flags is None:
            problem = problem or f"the ftrace_ops at {ops:#x} could not be read"
            continue
        named = [label for bit, label in FTRACE_FLAGS if flags & bit]
        label = f"ftrace_ops at {_hex(ops)}"
        part["ops"].append({"ops": _hex(ops), "ops_lies_in": judge.owner(ops), "callback": judge.shown(func),
                            "callback_lies_in": judge.owner(func), "flags": flags, "flag_names": named})
        part["notes"].append(f"{label} ({judge.owner(ops)}): callback {judge.shown(func)}, {judge.owner(func)}; "
                             f"flags {', '.join(named) or 'none of those read'}; {FTRACE_NOTE}")
        _code(part, judge, func, f"{label} callback")
    if problem:
        part["notes"].append(f"ftrace_ops_list: unknown ({problem})")
        _mark_partial(part)
    part["counts"] = {"ops": len(part["ops"]), "indicators": len(part["indicators"])}
    _finish(part, 1, 0, "ops lists")
    if part["status"] != UNKNOWN:
        part["summary"] += (f"; {_plural(len(part['ops']), 'registered ftrace callback')} (each listed with where "
                            "it lies; a note, not an indicator by itself)")
    return part


# --- the whole check -----------------------------------------------------------------

def _unknown(reason: str) -> dict:
    return {"status": UNKNOWN, "result": f"unknown ({reason})", "summary": f"unknown ({reason})",
            "reason": reason, "indicators": [], "weak_flags": [], "parts": {}, "notes": [CAVEAT], "caveat": CAVEAT,
            "partial": False, "counts": {}, "sentences": [NOT_PROOF, OWN_KERNEL]}


def check_hook_tables(profile, ctx, modules=None) -> dict:
    """Check the LSM hooks, the /proc root operations, the netfilter hooks and the kprobes. Never raises for
    missing data."""
    arch_name = getattr(getattr(profile, "arch", None), "name", "arm64")
    if arch_name != "arm64":
        return _unknown(NOT_ARM64)
    symbols = getattr(profile, "symbols", None)
    if not isinstance(symbols, dict):
        return _unknown("the profile has no kernel symbols")
    for name in ("_stext", "_etext"):
        if name not in symbols:
            return _unknown(f"symbol {name} is not in the recovered kallsyms, so kernel text cannot be told apart")
    notes = [CAVEAT]
    release = kernel_release(profile)
    if not release.startswith(VERIFIED_RELEASE):
        notes.append(NOT_VERIFIED.format(release=release or "unknown"))
    incomplete = ""
    if modules is None:
        try:
            modules = modules_mod.list_modules(ctx)
        except Exception as error:  # noqa: BLE001 - a failure to list modules is reported, not hidden
            modules = []
            incomplete = f"the module list could not be read ({type(error).__name__})"
    if not incomplete and "modules" not in symbols:
        incomplete = "symbol modules is not in the recovered kallsyms, so the module list could not be walked"
    if not incomplete and getattr(modules, "complete", True) is False:
        incomplete = getattr(modules, "incomplete_reason", "") or "the module list was not read completely"
    if incomplete:
        notes.append(f"the module list is incomplete ({incomplete}); a hook target outside the kernel image is "
                     "therefore not explained rather than an indicator, since a module cannot be ruled out "
                     "(an LSM hook outside the kernel text stays an indicator)")
    memory = _Memory(profile, ctx, symbols)
    spans = _module_spans(profile, memory, modules, notes)
    judge = _Judge(symbols, spans, modules_mod.SymbolLookup(symbols, modules), not incomplete)
    parts = {}
    for key, run in (("lsm", _check_lsm), ("proc", _check_proc), ("netfilter", _check_netfilter),
                     ("kprobes", _check_kprobes), ("ftrace", _check_ftrace)):
        try:
            parts[key] = run(profile, memory, symbols, judge)
        except Exception as error:  # noqa: BLE001 - one part failing makes that part unknown, not the run
            parts[key] = _unknown_part(_part(key), f"the {PART_NAMES[key]} check failed: {type(error).__name__}")
    indicators = [item for part in parts.values() for item in part["indicators"]]
    weak = [item for part in parts.values() for item in part["weak_flags"]]
    uncertain = [item for part in parts.values() for item in part["not_explained"]]
    unknown = [key for key, part in parts.items() if part["status"] == UNKNOWN]
    for key in unknown:
        notes.append(f"{PART_NAMES[key]}: unknown ({parts[key]['reason']})")
    absent = [key for key, part in parts.items() if part.get("built") is False]
    checked = len(parts) - len(unknown) - len(absent)
    partial = bool(unknown) or any(part["partial"] for part in parts.values()) or bool(incomplete)
    scope = f"{checked} of {len(parts) - len(absent)} parts checked; {len(unknown)} unknown"
    if absent:
        scope += "; not built: " + ", ".join(PART_NAMES[key] for key in absent)
    result = {"status": UNKNOWN, "reason": "", "release": release, "indicators": indicators, "weak_flags": weak,
              "parts": parts, "notes": notes, "caveat": CAVEAT, "sentences": [NOT_PROOF, OWN_KERNEL],
              "partial": partial,
              "counts": {"parts": len(parts), "parts_checked": checked, "parts_unknown": len(unknown),
                         "indicators": len(indicators), "weak_flags": len(weak), "not_explained": len(uncertain)}}
    lines = "; ".join(f"{PART_NAMES[key]}: {part['summary']}" for key, part in parts.items())
    if indicators:
        result["status"] = FOUND
        text = f"{FOUND} ({scope}): " + "; ".join(f"{i['part']}: {i['detail']}" for i in indicators)
    elif not checked:
        result["reason"] = "no hook table could be read"
        text = f"{UNKNOWN} ({result['reason']}; {scope})"
    else:
        result["status"] = NONE_FOUND
        text = f"{NONE_FOUND} ({scope}): {lines}"
    if weak and result["status"] != UNKNOWN:
        text += (f"; {_plural(len(weak), 'weaker flag')} (a hook target inside kernel text but not at the start "
                 "of a function)")
    if partial and result["status"] != UNKNOWN:
        partly = [PART_NAMES[key] for key, part in parts.items() if part["partial"] or part["status"] == UNKNOWN]
        if partly:
            text += f"; partial: {', '.join(partly)} not read completely, so an indicator there would not be seen"
        if incomplete:
            text += "; partial: the module list is incomplete"
    result["layout_verified"] = release.startswith(VERIFIED_RELEASE)
    if not result["layout_verified"] and result["status"] != UNKNOWN:
        text += "; not verified: " + NOT_VERIFIED.format(release=release or "unknown")
    result["result"] = result["summary"] = text
    return result
