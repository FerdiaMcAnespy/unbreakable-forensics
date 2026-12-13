"""What the version 2 kernel checks need from a capture, and whether the saved kallsyms and BTF provide it.

A "record unavailable" or "unknown" on a real phone usually means one kernel symbol or BTF field is missing
(a data symbol is listed only with CONFIG_KALLSYMS_ALL, a struct member is named differently in another kernel
release). This module lists every symbol, BTF type and BTF field the checks look up, and what each check says
when the item is missing, so the missing item can be named before or after a run. It reads files only: the
kallsyms text and the BTF blob saved beside a capture (``acquire lemon --profile-inputs``), and, when given, a
clean kernel reference loaded by ``cleanref`` for the linker symbols the text comparison needs.

The table ``ROWS`` was written from the modules' source (syscalls, selinux, pidtable, modcheck and modules,
vmalloc, vectors, hooktables, tasks, and textcmp with alternatives, altcallbacks, jumplabels, dynscs,
kprobesites, ftracesites, hyprelocs, textmech and cleanref). ``tests/test_kernel_readiness.py`` reads the same
sources again and fails when a symbol or BTF name that they look up is not in the table.

Levels. ``required``: the check has no result without the item on an arm64 kernel (it says unknown or record
unavailable). ``optional``: the check has a stated fallback, or the item exists only when the build has the
feature (dynamic shadow call stack, KVM hypervisor relocations, ftrace, kprobes in kernel text), so its absence
need not be a fault.

A symbol marked ``unique`` is looked up by a function that gives no address for a name listed more than once
(``CaptureRecords.unique``): a name listed twice counts as missing for it. A clean reference gives unique names
only, so a name it lists twice is reported the same way.

Not covered: the page map (``pages.py``) and the x86-64 symbols; the version 2 checks run on arm64.
"""

from __future__ import annotations

import collections
import struct
import textwrap
from typing import NamedTuple

from . import btf as btf_mod
from . import kallsyms as kallsyms_mod
from .profile import KernelProfile

FORMAT = "unbreakableforensics-kernel-readiness/1"
REQUIRED, OPTIONAL = "required", "optional"
SYMBOL, TYPE, FIELD = "symbol", "type", "field"
CLEAN, SECTION = "clean symbol", "clean section"
CAPTURE_SCOPE, CLEAN_SCOPE = "capture", "clean"


class ReadinessError(ValueError):
    """The kallsyms or BTF file cannot be read."""


class Row(NamedTuple):
    check: str
    kind: str          # symbol, type or field (capture); clean symbol (reference)
    name: str          # a symbol, a struct, "enum NAME", or "struct.field.path"
    level: str         # required or optional
    consequence: str   # what the check says without it
    unique: bool = False


class Group(NamedTuple):
    """One requirement met by any one of several options; each option is a tuple of (kind, name) items."""

    check: str
    label: str
    scope: str
    options: tuple
    level: str
    consequence: str


def _sym(check, names, level, consequence, unique=False):
    return tuple(Row(check, SYMBOL, name, level, consequence, unique) for name in names.split())


def _clean(check, names, level, consequence):
    return tuple(Row(check, CLEAN, name, level, consequence) for name in names.split())


def _fields(check, struct_name, paths, level, consequence):
    return tuple(Row(check, FIELD, f"{struct_name}.{path}", level, consequence) for path in paths.split())


def _types(check, names, level, consequence):
    return tuple(Row(check, TYPE, name, level, consequence) for name in names.split())


R, O = REQUIRED, OPTIONAL

CHECK_TITLES = {
    "profile": "kernel profile (anchors, architecture, page map)",
    "processes": "process list",
    "syscall_table": "system call table",
    "selinux": "SELinux enforcing",
    "permissive_domains": "SELinux permissive domains",
    "hidden_processes": "hidden processes (PID table against task list)",
    "module_checks": "module list and module memory",
    "exception_vectors": "exception vectors",
    "hook_tables": "hook tables, common to the four parts",
    "unbacked_exec": "executable memory with no file behind it",
    "code_changes": "private copies of file code (code changed in RAM)",
    "writable_executable": "writable and executable memory regions",
    "linker_environment": "LD_PRELOAD and LD_LIBRARY_PATH in process environments",
    "kernel_page_permissions": "kernel page permissions from the kernel's page tables",
    "hook_tables.lsm": "hook tables: LSM hooks",
    "hook_tables.proc": "hook tables: /proc root",
    "hook_tables.netfilter": "hook tables: netfilter",
    "hook_tables.kprobes": "hook tables: kprobes",
    "clean_kernel.build_check": "clean kernel: is it this capture's build",
    "kernel_text.regions": "kernel text: compared ranges",
    "kernel_text.relocation": "kernel text: relocation (RELA, RELR)",
    "kernel_text.alternatives": "kernel text: alternatives",
    "kernel_text.jump_labels": "kernel text: jump labels",
    "kernel_text.dynamic_scs": "kernel text: dynamic shadow call stack",
    "kernel_text.hyp_relocations": "kernel text: KVM hypervisor relocations",
    "kernel_text.ftrace": "kernel text: ftrace call sites",
    "kernel_text.kprobes": "kernel text: kprobe sites",
}

_PROFILE = "profile refused: every kernel check stops"
_PAGES = "the page map cannot be built (ram-map stops with a profile error)"
_PROC = "the process list cannot be read (ram-map stops with a profile error)"
_VT = "kernel_text.alternatives: record unavailable"

ROWS = (
    # ---- profile.py, arch.py ----
    *_sym("profile", "__start_BTF __stop_BTF linux_banner init_task", R, _PROFILE),
    *_sym("profile", "_text _end", R, _PAGES),
    *_sym("profile", "memstart_addr", R, "the linear map is not placed, so " + _PAGES),
    *_sym("profile", "kimage_voffset", O, "kimage_voffset_agrees is not passed; the text mechanisms that read "
          "kimage_voffset say record unavailable", unique=True),
    *_fields("profile", "task_struct", "comm pid", R, _PROFILE + " (the init_task anchor cannot be made)"),
    # ---- tasks.py ----
    *_sym("processes", "init_task", R, _PROC),
    *_fields("processes", "task_struct", "tasks pid tgid comm mm real_parent cred exit_state "
             "start_boottime files", R, _PROC),
    *_fields("processes", "cred", "uid", R, _PROC),
    *_fields("processes", "mm_struct", "pgd start_stack start_brk brk arg_start arg_end", R, _PROC),
    *_fields("processes", "vm_area_struct", "vm_start vm_end vm_flags vm_file vm_mm", R, _PROC),
    *_fields("processes", "files_struct", "fdt", R, _PROC),
    *_fields("processes", "fdtable", "max_fds fd", R, _PROC),
    *_fields("processes", "file", "f_inode", R, _PROC),
    *_fields("processes", "inode", "i_mode", R, _PROC),
    *_fields("processes", "cred", "euid", O, "the effective user ID is not shown"),
    *_fields("processes", "task_struct", "real_cred", O, "the real credentials are not read"),
    *_fields("processes", "mm_struct", "exe_file", O, "the file each process was started from is not read"),
    *_fields("processes", "cred", "cap_effective cap_permitted", O, "capabilities are not shown"),
    *_types("processes", "kernel_cap_t", O, "capabilities are not shown (the capability layout is not known)"),
    *_fields("processes", "vm_area_struct", "anon_vma_chain", O, "freed region objects are not told from live ones"),
    *_fields("processes", "anon_vma_chain", "same_vma", O, "freed region objects are not told from live ones"),
    *_fields("processes", "kmem_cache", "size", O, "freed memory region objects are not recovered from the slab "
             "caches"),
    *_fields("processes", "vm_area_struct", "anon_name", O, "anonymous regions are not named"),
    # ---- codepages.py ----
    *_fields("code_changes", "vm_area_struct", "vm_pgoff anon_vma vm_file", O,
             "code changed in RAM: the check is unknown"),
    *_fields("code_changes", "file", "f_mapping", O, "code changed in RAM: the check is unknown"),
    *_fields("code_changes", "anon_vma", "root", O, "code changed in RAM: the check is unknown"),
    *_fields("code_changes", "page", "mapping index compound_head", O, "code changed in RAM: the check is unknown"),
    *_fields("code_changes", "uprobe", "rb_node inode offset", O, "copies made by uprobes are not named"),
    *_fields("code_changes", "file", "f_inode", O, "copies made by uprobes are not named"),
    *_fields("code_changes", "task_struct", "ptrace", O, "copies made by a debugger are not named"),
    *_fields("code_changes", "mm_struct", "flags", O, "the uprobe mark of an address space is not read"),
    *_fields("linker_environment", "mm_struct", "env_start env_end", O, "the linker environment check is unknown"),
    # ---- unbacked.py ----
    *_fields("unbacked_exec", "task_struct", "stack", O, "saved program counters: not read"),
    *_fields("unbacked_exec", "pt_regs", "pc pstate", O, "saved program counters: not read"),
    *_fields("unbacked_exec", "mm_struct", "context.vdso context.sigpage", O,
             "the vdso and the AArch32 signal page are not labelled as known normal"),
    *_fields("processes", "anon_vma_name", "name", O, "anonymous regions are not named (6.1 layout)"),
    # ---- syscalls.py ----
    *_sym("syscall_table", "sys_call_table", R, "syscall table unknown (symbol sys_call_table is not in the "
          "recovered kallsyms)"),
    *_sym("syscall_table", "_stext _etext", R, "syscall table unknown (_stext or _etext is not in the recovered "
          "kallsyms, so kernel text cannot be told apart)"),
    *_sym("syscall_table", "compat_sys_call_table", O, "the 32-bit table is reported as absent, not checked"),
    *_sym("syscall_table", "modules", O, "a table target in a module shows as not explained"),
    *_sym("syscall_table", "ia32_sys_call_table", O, "x86_64: the 32-bit table is reported as absent, not checked"),
    *_sym("syscall_table", "x64_sys_call", O, "x86_64: the result does not say that the kernel calls system calls "
          "through a compiled switch rather than the table"),
    # ---- selinux.py ----
    *_sym("selinux", "selinux_state", R, "selinux unknown (symbol selinux_state is not in the recovered kallsyms)"),
    *_types("selinux", "selinux_state", R, "selinux unknown (the BTF has no struct selinux_state)"),
    *_fields("selinux", "selinux_state", "enforcing", O, "no enforcing switch: reported as always enforcing "
             "unless SELinux was disabled"),
    *_fields("selinux", "selinux_state", "disabled", O, "the disabled byte is not read, so a disabled SELinux is "
             "not recognised"),
    *_fields("selinux", "selinux_state", "initialized", O, "the initialised state is unknown, so SELinux that was "
             "never initialised (for example on Ubuntu) can show as not enforcing"),
    *_sym("permissive_domains", "selinux_state", R, "permissive_domains unknown (symbol selinux_state is not in the "
          "recovered kallsyms)"),
    *_fields("permissive_domains", "selinux_state", "policy", R, "permissive_domains unknown (the BTF has no "
             "selinux_state.policy)"),
    *_fields("permissive_domains", "selinux_policy", "policydb.permissive_map.node policydb.sym_val_to_name "
             "policydb.symtab", R, "permissive_domains unknown (the BTF lacks a selinux_policy.policydb field)"),
    *_fields("permissive_domains", "ebitmap_node", "next maps startbit", R, "permissive_domains unknown (the BTF "
             "has no struct ebitmap_node field)"),
    *_fields("permissive_domains", "symtab", "nprim", R, "permissive_domains unknown (the policy cannot be shown "
             "to be a loaded one without symtab.nprim)"),
    # ---- pidtable.py ----
    *_sym("hidden_processes", "init_pid_ns init_task", R, "hidden_processes unknown (the symbol is not in the "
          "recovered kallsyms)"),
    *_fields("hidden_processes", "pid_namespace", "idr.idr_rt.xa_head idr.idr_base", R, "hidden_processes unknown "
             "(the BTF has no pid_namespace.idr field)"),
    *_fields("hidden_processes", "xa_node", "shift slots", R, "hidden_processes unknown (the BTF has no xa_node "
             "field)"),
    *_fields("hidden_processes", "pid", "tasks", R, "hidden_processes unknown (the BTF has no pid.tasks)"),
    *_fields("hidden_processes", "task_struct", "pid_links tasks pid tgid comm exit_state", R,
             "hidden_processes unknown (the BTF has no task_struct field)"),
    *_fields("hidden_processes", "task_struct", "flags start_time", O, "a task seen in one view only is not marked "
             "as possibly capture timing"),
    *_fields("hidden_processes", "task_struct", "signal thread_pid", O, "an indicator row records the field as "
             "null and its reason cannot use it"),
    *_fields("hidden_processes", "signal_struct", "flags group_exec_task", O, "an indicator row records whether its "
             "group was exiting or in exec as null"),
    *_fields("hidden_processes", "pid", "numbers", O, "an indicator row records thread_pid_nr and PID reuse as null"),
    *_fields("hidden_processes", "upid", "nr", O, "an indicator row records thread_pid_nr and PID reuse as null"),
    Row("hidden_processes", TYPE, "enum pid_type", O, "PIDTYPE_PID is taken as 0 and the type count as 4"),
    # ---- modules.py, vmalloc.py, modcheck.py ----
    *_sym("module_checks", "modules", R, "module_checks unknown (symbol modules is not in the recovered kallsyms)"),
    *_fields("module_checks", "module", "list name kallsyms", R,
             "module_checks unknown (the module list cannot be read without this module field)"),
    *_fields("module_checks", "mod_kallsyms", "symtab num_symtab strtab", R, "module_checks unknown (module symbols "
             "cannot be read)"),
    *_fields("module_checks", "module", "init_layout.base init_layout.size", O, "a module's init area is not told "
             "from other module memory (before Linux 6.4)"),
    *_fields("module_checks", "vmap_area", "list va_start va_end vm", R, "module_checks unknown (the vmalloc areas "
             "could not be listed)"),
    *_fields("module_checks", "vm_struct", "addr size flags pages nr_pages caller", R, "module_checks unknown (the "
             "vmalloc areas could not be listed)"),
    *_sym("module_checks", "vmap_area_root", O, "vmalloc areas are read from the list only, not cross-checked "
          "against the tree"),
    *_fields("module_checks", "vmap_area", "rb_node", O, "vmalloc areas are read from the list only"),
    *_fields("module_checks", "rb_node", "rb_left rb_right", O, "vmalloc areas are read from the list only"),
    *_sym("module_checks", "nr_vmalloc_pages", O, "the vmalloc page count is not compared"),
    # ---- vectors.py ----
    *_sym("exception_vectors", "vectors this_cpu_vector __per_cpu_offset nr_cpu_ids __cpu_possible_mask", R,
          "exception_vectors unknown (this_cpu_vector is a data symbol, listed only with CONFIG_KALLSYMS_ALL)"),
    *_sym("exception_vectors", "_stext _etext _text _end", O, "a vector target is placed less exactly: kernel text, "
          "the kernel image, or not explained"),
    *_sym("exception_vectors", "__bp_harden_el1_vectors", O, "the Spectre-BHB vector table is not recognised, so a "
          "pointer to it is an indicator"),
    *_sym("exception_vectors", "tramp_vectors __entry_tramp_text_start", O, "the KPTI trampoline slots are not "
          "recognised, so a pointer to one is an indicator"),
    *_sym("exception_vectors", "__entry_tramp_text_end", O, "trampoline data: not checked"),
    *_sym("exception_vectors", "__per_cpu_start __per_cpu_end", O, "the per-CPU template check is skipped"),
    *_sym("exception_vectors", "__relocate_kernel", O, "trampoline data: not checked (the kernel is not shown to be "
          "relocatable)"),
    *_sym("exception_vectors", "__sdei_asm_entry_trampoline", O, "the SDEI handler word is not expected in the "
          "trampoline data"),
    *_sym("exception_vectors", "__sdei_asm_handler", O, "trampoline data unknown when the SDEI trampoline is "
          "listed"),
    # ---- hooktables.py ----
    *_sym("hook_tables", "_stext _etext", R, "hook_tables unknown (kernel text cannot be told apart)"),
    *_sym("hook_tables", "_text _end", O, "whether hook nodes and targets lie in the kernel image is not checked "
          "(the part is partial)"),
    *_sym("hook_tables", "modules", O, "the module list is incomplete, so a hook target outside the kernel image "
          "is not explained rather than an indicator"),
    *_fields("hook_tables", "module", "core_layout.text_size", O, "a module's text and data are not told apart; its "
             "whole core memory is accepted for a hook target"),
    *_sym("hook_tables.lsm", "security_hook_heads", R, "hook_tables.lsm unknown (symbol security_hook_heads is not "
          "in the recovered kallsyms)"),
    *_sym("hook_tables.lsm", "static_calls_table", O, "where security_hook_heads is missing, the reason does not say "
          "that the kernel calls its LSM hooks through static calls (Linux 6.12)"),
    *_types("hook_tables.lsm", "security_hook_heads security_hook_list", R, "hook_tables.lsm unknown (the BTF has "
            "no such struct)"),
    *_fields("hook_tables.lsm", "security_hook_list", "list head hook lsm", R, "hook_tables.lsm unknown (the BTF has "
             "no security_hook_list field)"),
    *_fields("hook_tables.lsm", "hlist_node", "next", R, "hook_tables.lsm unknown (the BTF has no hlist_node.next)"),
    *_sym("hook_tables.proc", "proc_root", R, "hook_tables.proc unknown (symbol proc_root is not in the recovered "
          "kallsyms)"),
    *_fields("hook_tables.proc", "proc_dir_entry", "proc_iops proc_dir_ops", R, "hook_tables.proc unknown (the BTF "
             "has no proc_dir_entry field)"),
    *_types("hook_tables.proc", "file_operations inode_operations", R, "hook_tables.proc unknown (the BTF has no "
            "such struct, so the operation tables cannot be read)"),
    *_sym("hook_tables.proc", "proc_root_operations proc_root_inode_operations", O, "the pointer is only required "
          "to lie in the kernel image (static data, listed only with CONFIG_KALLSYMS_ALL)"),
    *_sym("hook_tables.proc", "generic_read_dir proc_root_readdir generic_file_llseek proc_root_lookup "
          "proc_root_getattr", O, "whether the operation is the v6.1 source's function is not compared (the part "
          "is partial)"),
    *_sym("hook_tables.netfilter", "init_net", R, "hook_tables.netfilter unknown (symbol init_net is not in the "
          "recovered kallsyms)"),
    *_fields("hook_tables.netfilter", "net", "list nf", R, "hook_tables.netfilter unknown (the BTF has no net "
             "field)"),
    *_fields("hook_tables.netfilter", "nf_hook_entries", "num_hook_entries hooks", R, "hook_tables.netfilter "
             "unknown (the BTF has no nf_hook_entries field)"),
    *_types("hook_tables.netfilter", "nf_hook_entry", R, "hook_tables.netfilter unknown (the BTF has no struct "
            "nf_hook_entry)"),
    *_fields("hook_tables.netfilter", "nf_hook_entry", "hook", R, "hook_tables.netfilter unknown (the BTF has no "
             "nf_hook_entry.hook)"),
    *_fields("hook_tables.netfilter", "nf_hook_ops", "hook priority", R, "hook_tables.netfilter unknown (the BTF "
             "has no nf_hook_ops field)"),
    *_fields("hook_tables.netfilter", "list_head", "next", R, "hook_tables.netfilter unknown (the BTF has no "
             "list_head.next)"),
    *_fields("hook_tables.netfilter", "netns_nf", "hooks_ipv4 hooks_ipv6", R, "hook_tables.netfilter unknown (the "
             "BTF has no netns_nf.hooks_ipv4 or hooks_ipv6)"),
    *_fields("hook_tables.netfilter", "netns_nf", "hooks_arp hooks_bridge", O, "those hook chains are not checked "
             "(android14-6.1 keeps the bridge chains elsewhere)"),
    *_sym("hook_tables.netfilter", "net_namespace_list", O, "only init_net is checked, not every network namespace"),
    *_sym("hook_tables.netfilter", "dummy_ops accept_all", O, "an unregistered hook is not told from a registered "
          "one by name (possibly unregistered, left out of the order check)"),
    *_sym("hook_tables.kprobes", "kprobe_table", R, "hook_tables.kprobes unknown (kprobe_table is static data, "
          "listed only with CONFIG_KALLSYMS_ALL)"),
    *_fields("hook_tables.kprobes", "kprobe", "hlist list addr pre_handler post_handler opcode flags", R,
             "hook_tables.kprobes unknown (the BTF has no kprobe field)"),
    *_fields("hook_tables.kprobes", "hlist_node", "next", R, "hook_tables.kprobes unknown (the BTF has no "
             "hlist_node.next)"),
    *_fields("hook_tables.kprobes", "list_head", "next", R, "hook_tables.kprobes unknown (the BTF has no "
             "list_head.next)"),
    *_fields("hook_tables.kprobes", "kprobe", "symbol_name", O, "a probe's own name is not shown"),
    *_fields("hook_tables.kprobes", "kprobe", "ainsn.api.insn ainsn.api.pstate_cc ainsn.api.handler "
             "ainsn.api.restore", O, "ainsn is not checked for an armed probe (the part is partial)"),
    *_sym("hook_tables.kprobes", "kprobes_all_disarmed", O, "whether a probe is armed is unknown (the part is "
          "partial)"),
    *_sym("hook_tables.kprobes", "aggr_pre_handler", O, "an aggregated kprobe is recognised by a probe list that "
          "is not empty instead"),
    *_sym("hook_tables.ftrace", "ftrace_caller", O, "ftrace is taken as not built (expected on a GKI kernel); the "
          "part says so and is not counted"),
    *_sym("hook_tables.ftrace", "ftrace_ops_list ftrace_list_end", O, "where ftrace is built, hook_tables.ftrace "
          "unknown (static data, listed only with CONFIG_KALLSYMS_ALL)"),
    *_fields("hook_tables.ftrace", "ftrace_ops", "func next flags", O, "where ftrace is built, hook_tables.ftrace "
             "unknown (the BTF has no ftrace_ops field)"),
    *_sym("hook_tables.ftrace", "ftrace_call", O, "the tracer that ftrace_caller calls is not read (the part is "
          "partial)"),
    # ---- cleanref.py: is the reference this capture's build ----
    *_sym("clean_kernel.build_check", "linux_banner _text _stext _etext", R, "symbols check fails (below the "
          "floor): the clean kernel is refused", unique=True),
    *_sym("clean_kernel.build_check", "__start_notes", R, "symbols check fails (below the floor): the clean kernel "
          "is refused", unique=True),
    *_sym("clean_kernel.build_check", "_end", O, "size check: not compared", unique=True),
    # ---- textcmp.py and its mechanisms (capture side) ----
    *_sym("kernel_text.regions", "modules", O, "a module target is not named"),
    *_sym("kernel_text.alternatives", "applied_alternatives", R, _VT + " (the capability records are not "
          "in the capture's symbols)"),
    *_sym("kernel_text.alternatives", "system_bhb_mitigations", O, "sites of the four spectre_bhb_patch_* callbacks "
          "that read it: record unavailable", unique=True),
    *_sym("kernel_text.alternatives", "spectre_bhb_loop_affected.max_bhb_k max_bhb_k", O, "sites of "
          "spectre_bhb_patch_loop_iter: record unavailable (one of the two names, listed once, is enough)",
          unique=True),
    *_sym("kernel_text.alternatives", "smccc_version smccc_conduit", O, "sites of "
          "smccc_patch_fw_mitigation_conduit: record unavailable", unique=True),
    *_sym("kernel_text.alternatives", "kasan_flag_enabled", O, "sites of kasan_hw_tags_enable: record unavailable",
          unique=True),
    *_sym("kernel_text.alternatives", "arm64_ftr_reg_ctrel0", O, "sites of kvm_compute_final_ctr_el0: record "
          "unavailable", unique=True),
    *_fields("kernel_text.alternatives", "arm64_ftr_reg", "sys_val", O, "sites of kvm_compute_final_ctr_el0: record "
             "unavailable"),
    *_sym("kernel_text.alternatives", "kimage_voffset", O, "sites of kvm_get_kimage_voffset: record unavailable",
          unique=True),
    *_sym("kernel_text.alternatives", "tag_lsb tag_val va_mask", O, "sites of kvm_update_va_mask (the five words of "
          "kern_hyp_va): record unavailable", unique=True),
    *_sym("kernel_text.dynamic_scs", "dynamic_scs_enabled scs_patch_vmlinux", O, "dynamic SCS: record unavailable "
          "when the build has it (dynamic_scs_enabled is the record read; scs_patch_vmlinux only shows the feature "
          "is built)"),
    *_sym("kernel_text.dynamic_scs", "boot_cpu_data", O, "dynamic SCS: record unavailable when the build has it "
          "(the boot CPU's ID registers are not read)"),
    *_fields("kernel_text.dynamic_scs", "cpuinfo_arm64", "reg_id_aa64isar1 reg_id_aa64isar2", O, "dynamic SCS: "
             "record unavailable when the build has it (the ID register offsets are not in the BTF)"),
    *_sym("kernel_text.hyp_relocations", "tag_lsb tag_val va_mask memstart_addr", O, "KVM hypervisor relocations: "
          "record unavailable when the build has them", unique=True),
    *_sym("kernel_text.hyp_relocations", "kimage_voffset", O, "KVM hypervisor relocations: record unavailable when "
          "the build has them", unique=True),
    *_sym("kernel_text.ftrace", "ftrace_caller", O, "ftrace: shown as not built unless the reference lists "
          "__start_mcount_loc"),
    *_sym("kernel_text.ftrace", "ftrace_pages_start", O, "ftrace: record unavailable when the build has it",
          unique=True),
    *_fields("kernel_text.ftrace", "ftrace_page", "next records index", O, "ftrace: record unavailable when the "
             "build has it"),
    *_fields("kernel_text.ftrace", "dyn_ftrace", "ip flags", O, "ftrace: record unavailable when the build has it"),
    *_types("kernel_text.ftrace", "dyn_ftrace", O, "ftrace: record unavailable when the build has it"),
    *_sym("kernel_text.kprobes", "register_kprobe kprobe_breakpoint_handler", O, "kprobes: said to be not built "
          "when neither the capture nor the reference lists either (a BRK #4 is then not explained)"),
    *_sym("kernel_text.kprobes", "kprobe_table kprobes_all_disarmed", O, "kprobes: record unavailable when the "
          "build has them (data symbols, listed only with CONFIG_KALLSYMS_ALL)", unique=True),
    *_fields("kernel_text.kprobes", "hlist_head", "first", O, "kprobes: record unavailable"),
    *_fields("kernel_text.kprobes", "hlist_node", "next", O, "kprobes: record unavailable"),
    *_fields("kernel_text.kprobes", "kprobe", "hlist addr opcode flags", O, "kprobes: record unavailable"),
    *_fields("kernel_text.kprobes", "kprobe", "ainsn.api.insn ainsn.api.pstate_cc ainsn.api.handler "
             "ainsn.api.restore", O, "an armed probe's ainsn is not checked: its site is not predicted (record "
             "unavailable)"),
    *_sym("kernel_text.kprobes", "kimage_voffset", O, "kimage_voffset: record unavailable", unique=True),
)

_MECHANISM_CALLBACKS = ("alt_cb_patch_nops spectre_bhb_patch_loop_mitigation_enable "
                        "spectre_bhb_patch_fw_mitigation_enabled spectre_bhb_patch_clearbhb "
                        "spectre_bhb_patch_loop_iter spectre_bhb_patch_wa3 smccc_patch_fw_mitigation_conduit "
                        "kasan_hw_tags_enable kvm_get_kimage_voffset kvm_compute_final_ctr_el0 "
                        "kvm_update_va_mask")

CLEAN_ROWS = (
    # ---- cleanref.py: build verification ----
    *_clean("clean_kernel.build_check", "linux_banner _text _stext _etext", R, "symbols check fails (below the "
            "floor): the clean kernel is refused"),
    *_clean("clean_kernel.build_check", "_end", R, "the reference has no link range, so nothing can be read from it "
            "(size check: not compared)"),
    *_clean("clean_kernel.build_check", "idmap_pg_dir idmap_pg_end tramp_pg_dir reserved_pg_dir reserved_ttbr0 "
            "swapper_pg_dir swapper_pg_end init_idmap_pg_dir init_idmap_pg_end init_pg_dir init_pg_end "
            "early_init_stack", O, "a gap between a vmlinux's loaded segments that only this reserved range would "
            "explain is not explained, and the vmlinux is refused (only if the build reserves it there)"),
    # ---- textcmp.py ----
    *_clean("kernel_text.regions", "_stext _etext", R, "kernel_text unknown (_stext or _etext is not among the "
            "reference's unique symbols)"),
    *_clean("kernel_text.regions", "_text", O, "the compared range starts at _stext, so the head before it is not "
            "compared"),
    *_clean("kernel_text.regions", "_end", O, "the kernel image bounds for kprobes are not known"),
    *_clean("kernel_text.regions", "__entry_tramp_text_start __entry_tramp_text_end __hibernate_exit_text_start "
            "__hibernate_exit_text_end __relocate_new_kernel_start __relocate_new_kernel_end", O,
            "the code kept in read-only data that this symbol bounds is not compared"),
    *_clean("kernel_text.regions", "__hyp_text_start __hyp_text_end", O, "hypervisor text pages are not counted"),
    *_clean("kernel_page_permissions", "_stext _etext __start_rodata __end_rodata", O, "with only an Image, the "
            "range the missing symbols bound is not compared with the clean build"),
    *_clean("kernel_text.relocation", "__rela_start __rela_end", O, "unless the tables are found from a vmlinux's "
            "section headers or from __relocate_kernel, RELA relocations are not applied; the words they cover "
            "differ by the slide and are not explained"),
    *_clean("kernel_text.relocation", "__relr_start __relr_end", O, "unless the tables are found from a vmlinux's "
            "section headers or from __relocate_kernel, RELR relocations are not applied; the words they cover "
            "differ by the slide and are not explained"),
    *_clean("kernel_text.alternatives", "__alt_instructions __alt_instructions_end", R, "alternatives: record "
            "unavailable (no record table located)"),
    *_clean("kernel_text.alternatives", _MECHANISM_CALLBACKS, O, "the sites of an alternative with this callback: "
            "callback not modelled or record unavailable (only if the build uses this callback)"),
    *_clean("kernel_text.jump_labels", "__start___jump_table __stop___jump_table", R, "jump labels: record "
            "unavailable (no record table located)"),
    *_clean("kernel_text.dynamic_scs", "__eh_frame_start __eh_frame_end", O, "dynamic SCS: not built, or record "
            "unavailable when the capture has dynamic_scs_enabled (the replay needs the unwind data)"),
    *_clean("kernel_text.hyp_relocations", "__hyp_reloc_begin __hyp_reloc_end", O, "KVM hypervisor relocations: not "
            "built (no __hyp_reloc_begin in the reference)"),
    *_clean("kernel_text.hyp_relocations", "__hyp_idmap_text_start", O, "the hyp_va_msb bit of tag_val is not "
            "checked"),
    *_clean("kernel_text.ftrace", "__start_mcount_loc __stop_mcount_loc", O, "ftrace: record unavailable when the "
            "capture has ftrace_caller (the reference's call site table is not located)"),
    *_clean("kernel_text.ftrace", "ftrace_caller ftrace_regs_caller", O, "ftrace: record unavailable (the form this "
            "version models is not recognised)"),
    *_clean("kernel_text.ftrace", "ftrace_call ftrace_graph_call", O, "the tracer word in ftrace_caller is not "
            "marked as undecided"),
    *_clean("kernel_text.ftrace", "__rela_start __rela_end", O, "ftrace: the call site addresses are not taken from "
            "the RELA table (they read as 0 in the file)"),
    *_clean("kernel_text.kprobes", "register_kprobe kprobe_breakpoint_handler", O, "kprobes: said to be not built "
            "when neither the capture nor the reference lists either"),
    *_clean("kernel_text.kprobes", "__kprobes_text_start __kprobes_text_end __noinstr_text_start __noinstr_text_end "
            "__entry_text_start __entry_text_end __irqentry_text_start __irqentry_text_end __idmap_text_start "
            "__idmap_text_end __hyp_text_start __hyp_text_end __hyp_idmap_text_start __hyp_idmap_text_end", O,
            "a probe in this section is not found to be on the kprobe blacklist"),
)

GROUPS = (
    Group("profile", "an architecture the profile recognises (swapper_pg_dir with idmap_pg_dir, or init_top_pgt; "
          "as experimental, swapper_pg_dir with idmap_pgd for 32-bit ARM or with initial_page_table for 32-bit x86)",
          CAPTURE_SCOPE, (((SYMBOL, "swapper_pg_dir"), (SYMBOL, "idmap_pg_dir")), ((SYMBOL, "init_top_pgt"),),
                          ((SYMBOL, "swapper_pg_dir"), (SYMBOL, "idmap_pgd")),
                          ((SYMBOL, "swapper_pg_dir"), (SYMBOL, "initial_page_table"))), R,
          "architecture unknown: no page-table walk, so every check that reads through the page tables is unknown "
          "or reads the image copy only"),
    Group("processes", "the memory region layout (mm_struct.mm_mt with maple_tree.ma_root, or mm_struct.mmap with "
          "the vm_area_struct list and tree fields)", CAPTURE_SCOPE,
          (((FIELD, "mm_struct.mm_mt"), (FIELD, "maple_tree.ma_root")),
           ((FIELD, "mm_struct.mmap"), (FIELD, "mm_struct.map_count"), (FIELD, "mm_struct.mm_rb"),
            (FIELD, "vm_area_struct.vm_next"), (FIELD, "vm_area_struct.vm_rb"), (FIELD, "rb_root.rb_node"),
            (FIELD, "rb_node.rb_left"), (FIELD, "rb_node.rb_right"))), R, _PROC + " (the BTF shows neither the "
          "maple tree nor the linked list of regions)"),
    Group("module_checks", "the module memory layout (module.core_layout.base with .size before Linux 6.4, or "
          "module.mem with module_memory.base, module_memory.size and enum mod_mem_type from 6.4)", CAPTURE_SCOPE,
          (((FIELD, "module.core_layout.base"), (FIELD, "module.core_layout.size")),
           ((FIELD, "module.mem"), (FIELD, "module_memory.base"), (FIELD, "module_memory.size"),
            (TYPE, "enum mod_mem_type"))), R,
          "module_checks unknown (the module list cannot be read without this module field)"),
    Group("module_checks", "the busy vmap area list (vmap_area_list up to Linux 6.8, or vmap_nodes with "
          "nr_vmap_nodes and struct vmap_node from 6.9)", CAPTURE_SCOPE,
          (((SYMBOL, "vmap_area_list"),),
           ((SYMBOL, "vmap_nodes"), (SYMBOL, "nr_vmap_nodes"), (FIELD, "vmap_node.busy.head"),
            (FIELD, "vmap_node.busy.root"))), R,
          "module_checks unknown (the vmalloc areas could not be listed)"),
    Group("kernel_text.alternatives", "the system capability bitmap (cpu_hwcaps, or system_cpucaps from Linux 6.6)",
          CAPTURE_SCOPE, (((SYMBOL, "cpu_hwcaps"),), ((SYMBOL, "system_cpucaps"),)), R,
          _VT + " (the capability records are not in the capture's symbols)"),
    Group("clean_kernel.build_check", "the build ID notes (__start_notes with __stop_notes, or an ELF .notes "
          "section)", CLEAN_SCOPE, (((CLEAN, "__start_notes"), (CLEAN, "__stop_notes")), ((SECTION, ".notes"),)), O,
          "build_id: not compared; the symbols check must then meet its floor alone"),
    Group("processes", "the thread links (task_struct.thread_group up to Linux 6.6, or task_struct.thread_node on "
          "signal_struct.thread_head from 6.7)", CAPTURE_SCOPE,
          (((FIELD, "task_struct.thread_group"),),
           ((FIELD, "task_struct.thread_node"), (FIELD, "task_struct.signal"), (FIELD, "signal_struct.thread_head"))), R, _PROC),
    Group("hidden_processes", "the thread links (task_struct.thread_group up to Linux 6.6, or task_struct.thread_node "
          "on signal_struct.thread_head from 6.7)", CAPTURE_SCOPE,
          (((FIELD, "task_struct.thread_group"),),
           ((FIELD, "task_struct.thread_node"), (FIELD, "task_struct.signal"), (FIELD, "signal_struct.thread_head"))), R, "hidden_processes unknown (the threads of a process cannot be listed)"),
    Group("processes", "the task state field (task_struct.__state, or task_struct.state before Linux 5.14)",
          CAPTURE_SCOPE, (((FIELD, "task_struct.__state"),), ((FIELD, "task_struct.state"),)), R, _PROC),
    Group("kernel_text.relocation", "a relocation table (__rela_start with __rela_end, __relr_start with "
          "__relr_end, or in a vmlinux the .rela.dyn section, as cleanref.vmlinux_relocation_tables reads it)",
          CLEAN_SCOPE, (((CLEAN, "__rela_start"), (CLEAN, "__rela_end")),
                        ((CLEAN, "__relr_start"), (CLEAN, "__relr_end")), ((SECTION, ".rela.dyn"),)), R,
          "relocation: record unavailable (no relocation table located), so every address-bearing word differs by "
          "the slide and is not explained, and the hypervisor relocations are not predicted"),
)

NOT_COVERED = ("the page map (pages.py: struct page and kmem_cache fields, vm_zone_stat) and the x86-64 symbols; "
               "the version 2 checks run on arm64 kernels")


def requirement_counts() -> dict:
    """Requirements per check: {check: {"capture": n, "clean": m}}; a group counts once."""
    counts: dict = {}
    for row in ROWS:
        counts.setdefault(row.check, {"capture": 0, "clean": 0})["capture"] += 1
    for row in CLEAN_ROWS:
        counts.setdefault(row.check, {"capture": 0, "clean": 0})["clean"] += 1
    for group in GROUPS:
        side = "capture" if group.scope == CAPTURE_SCOPE else "clean"
        counts.setdefault(group.check, {"capture": 0, "clean": 0})[side] += 1
    return counts


# ---- reading the inputs ----

class _CaptureView:
    def __init__(self, kallsyms_text: str, btf_data: bytes):
        try:
            self.table = kallsyms_mod.parse_text(kallsyms_text)
        except kallsyms_mod.KallsymsFileError as error:
            raise ReadinessError(f"kallsyms file: {error}") from None
        try:
            self.btf = btf_mod.parse(btf_data)
        except (btf_mod.BtfError, struct.error, IndexError, ValueError) as error:
            raise ReadinessError(f"BTF file: {error}") from None
        counts = collections.Counter(symbol.name for symbol in self.table.symbols)
        self.symbols = {name: symbol.address for name, symbol in self.table.by_name().items()}
        self.duplicates = {name for name, count in counts.items() if count > 1}
        self.profile = KernelProfile(None, self.btf, 0, "", [], self.table, self.symbols, 0, b"")
        self.enums = {item.name for item in self.btf.types[1:] if item.kind in ("ENUM", "ENUM64")}

    def state(self, kind: str, name: str, unique: bool = False) -> str:
        """"" when the capture provides the item, else why not."""
        if kind == SYMBOL:
            if name not in self.symbols:
                return "not in the capture's kallsyms"
            if unique and name in self.duplicates:
                return "listed more than once in the capture's kallsyms"
            return ""
        if kind == TYPE:
            present = name[5:] in self.enums if name.startswith("enum ") else self.profile.has_type(name)
            return "" if present else "not in the capture's BTF"
        struct_name, path = name.split(".", 1)
        return "" if self.profile.has_field(struct_name, path) else "not in the capture's BTF"


class _CleanView:
    def __init__(self, clean):
        self.symbols = clean.symbols
        self.duplicates = set(clean.duplicates or ())
        self.sections = clean.sections or {}

    def state(self, kind: str, name: str, unique: bool = False) -> str:
        if kind == SECTION:
            return "" if name in self.sections else "not among the reference's ELF sections"
        if name in self.symbols:
            return ""
        if name in self.duplicates:
            return "listed more than once in the reference"
        return "not among the reference's unique symbols"


def _item(kind, name, level, consequence, state):
    return {"kind": kind, "name": name, "level": level, "state": state, "consequence": consequence}


def _section(rows, groups, view) -> dict:
    section = {"requirements": len(rows) + len(groups), "present": [], "missing_required": [],
               "missing_optional": []}
    for row in rows:
        state = view.state(row.kind, row.name, row.unique)
        if not state:
            section["present"].append(f"type {row.name}" if row.kind == TYPE and not row.name.startswith("enum ")
                                      else row.name)
        else:
            key = "missing_required" if row.level == REQUIRED else "missing_optional"
            section[key].append(_item(row.kind, row.name, row.level, row.consequence, state))
    for group in groups:
        met = any(all(not view.state(kind, name) for kind, name in option) for option in group.options)
        if met:
            section["present"].append(group.label)
        else:
            key = "missing_required" if group.level == REQUIRED else "missing_optional"
            section[key].append(_item("one of", group.label, group.level, group.consequence,
                                      "no option is complete"))
    return section


def _by_check(rows, groups, scope) -> dict:
    order = list(CHECK_TITLES)
    rows_by, groups_by = collections.defaultdict(list), collections.defaultdict(list)
    for row in rows:
        rows_by[row.check].append(row)
    for group in groups:
        if group.scope == scope:
            groups_by[group.check].append(group)
    names = sorted(set(rows_by) | set(groups_by), key=lambda name: order.index(name) if name in order else len(order))
    return {name: (rows_by[name], groups_by[name]) for name in names}


def assess(kallsyms_text: str, btf_data: bytes, clean=None) -> dict:
    """The readiness document for a capture's kallsyms and BTF, and for a clean reference when one is given.

    ``clean`` is a ``cleanref.CleanKernel``. Raises ``ReadinessError`` when the kallsyms or BTF cannot be read.
    """
    capture = _CaptureView(kallsyms_text, btf_data)
    document = {
        "format": FORMAT,
        "kallsyms": {"kernel_symbols": len(capture.table.symbols), "names_listed_more_than_once": len(capture.duplicates),
                     "module_symbols_left_out": getattr(capture.table, "module_symbols_skipped", 0)},
        "btf": {"types": len(capture.btf), "bytes": capture.btf.header.total},
        "legend": {"required": "the check has no result without the item (it says unknown or record unavailable)",
                   "optional": "the check has a stated fallback, or the item exists only when the build has the "
                               "feature"},
        "not_covered": NOT_COVERED,
        "experimental": experimental_notes(capture.symbols),
        "checks": {},
        "clean_reference": {"given": clean is not None, "checks": {}},
    }
    for name, (rows, groups) in _by_check(ROWS, GROUPS, CAPTURE_SCOPE).items():
        document["checks"][name] = dict(_section(rows, groups, capture), title=CHECK_TITLES.get(name, name))
    needs = _by_check(CLEAN_ROWS, GROUPS, CLEAN_SCOPE)
    if clean is None:
        for name, (rows, groups) in needs.items():
            document["clean_reference"]["checks"][name] = {
                "title": CHECK_TITLES.get(name, name), "requirements": len(rows) + len(groups),
                "needs": [row.name for row in rows] + [group.label for group in groups],
                "state": "not checked (no clean reference given)"}
        return document
    view = _CleanView(clean)
    document["clean_reference"]["kind"] = clean.kind
    document["clean_reference"]["symbols_unique"] = len(clean.symbols)
    document["clean_reference"]["symbol_source"] = clean.symbol_source
    for name, (rows, groups) in needs.items():
        document["clean_reference"]["checks"][name] = dict(_section(rows, groups, view),
                                                           title=CHECK_TITLES.get(name, name))
    return document


def experimental_notes(symbols: dict) -> list[str]:
    """The labels for kernels accepted without a real capture (kernel/arch.py, decided 11 December 2026). The
    kallsyms and BTF name a 32-bit kernel but not the page size, which is in the kernel's configuration in the
    capture, so an arm64 kernel gets the 16 KiB label as a condition."""
    from . import arch as arch_mod

    arch = arch_mod.detect(symbols)
    label = arch_mod.experimental(arch)
    if label:
        return [f"this kernel's results are {label}"]
    if arch is arch_mod.ARM64:
        return ["the page size is not in the kallsyms or BTF; if this arm64 kernel uses 16 KiB pages, its results "
                f"are {arch_mod.EXPERIMENTAL_16K}"]
    return []


# ---- the short text ----

def _wrapped(prefix: str, text: str, width: int = 100) -> list[str]:
    return textwrap.wrap(text, width=width, initial_indent=prefix, subsequent_indent=" " * len(prefix))


def _lines_for(name: str, section: dict) -> list[str]:
    total = section["requirements"]
    present = len(section["present"])
    lines = [f"{name} - {section['title']}: {present} of {total} present"]
    for label, key in (("missing, required", "missing_required"), ("missing, optional", "missing_optional")):
        items = section[key]
        if not items:
            continue
        lines.append(f"  {label}: {len(items)}")
        for item in items:
            kind = "" if item["kind"] == "one of" else item["kind"] + " "
            lines += _wrapped("    - ", f"{kind}{item['name']} ({item['state']}): {item['consequence']}", 100)
    if section["present"]:
        lines += _wrapped("  present: ", ", ".join(section["present"]), 100)
    return lines


def render_text(document: dict) -> str:
    """readiness.txt: per check, the items present, the missing required ones with their consequence, the missing
    optional ones; then the clean reference's linker symbols. ASCII only."""
    kallsyms, btf = document["kallsyms"], document["btf"]
    lines = ["Kernel readiness", "",
             f"kallsyms: {kallsyms['kernel_symbols']} kernel symbols, {kallsyms['names_listed_more_than_once']} names "
             f"listed more than once, {kallsyms['module_symbols_left_out']} module symbols left out.",
             f"BTF: {btf['types']} types, {btf['bytes']} bytes.",
             "required: " + document["legend"]["required"] + ".",
             "optional: " + document["legend"]["optional"] + ".",
             "Not covered: " + document["not_covered"] + ".", ""]
    if document.get("experimental"):
        lines[-1:] = [f"Note: {note}." for note in document["experimental"]] + [""]
    required = optional = 0
    for name, section in document["checks"].items():
        required += len(section["missing_required"])
        optional += len(section["missing_optional"])
        lines += _lines_for(name, section)
        lines.append("")
    lines.append(f"From the capture: {required} required and {optional} optional items missing.")
    lines += ["", "Clean reference linker symbols the comparison needs", ""]
    block = document["clean_reference"]
    if not block["given"]:
        lines.append("No clean reference was given (--clean-kernel), so these are listed, not checked.")
        lines.append("")
        for name, section in block["checks"].items():
            lines.append(f"{name} - {section['title']}")
            lines += _wrapped("  needs: ", ", ".join(section["needs"]), 100)
        lines.append("")
        return "\n".join(lines)
    lines.append(f"Reference: {block['kind']}, {block['symbols_unique']} unique symbols (source: "
                 f"{block['symbol_source']}).")
    lines.append("")
    required = optional = 0
    for name, section in block["checks"].items():
        required += len(section["missing_required"])
        optional += len(section["missing_optional"])
        lines += _lines_for(name, section)
        lines.append("")
    lines.append(f"From the clean reference: {required} required and {optional} optional items missing.")
    lines.append("")
    return "\n".join(lines)
