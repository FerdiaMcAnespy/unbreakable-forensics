"""Whole-RAM map: explain every physical page and what each process was doing.

``analyse`` runs the kernel-structure steps in order and returns one result
dictionary; ``markdown`` and the ``*_rows`` functions turn it into the files
``unbreakableforensics ram-map`` writes. Each step reads only the capture.

Disclosure is separate from reading depth: everything is read, but by
default file names that could identify a person (anything in shared storage,
and names holding an ``@`` or a run of six or more digits) are withheld, and
only the program name of each command line is shown. ``show_paths`` and
``show_values`` lift those limits for an examiner who needs them. The file each
process was started from (``exe_path``, the kernel's ``mm->exe_file``) is a
kernel record of the phone and is shown in full.

Each process row also has its chain of parents and its age at the capture
(``process_view.py``). The age needs the time since boot at the capture:
``add_process_view`` takes it from the capture's ``acquisition.json`` when
the command line finds one beside the image that records the same SHA-256,
and otherwise from the newest process start (a lower bound).
"""

from __future__ import annotations

import collections
import re
import sys
import time
import traceback

from .. import process_view, tool_id
from . import releases
from ..scanner import printable
from . import arch as arch_mod
from . import files, modules, pages, pagesize, procenv, tasks, vmalloc
from . import profile as profile_mod
from .memory import PAGE_SIZE, PhysicalMemory

SHARED_STORAGE = ("/storage/", "/sdcard/", "/data/media/", "/mnt/user/", "/mnt/pass_through/",
                  "/mnt/runtime/", "/mnt/androidwritable/", "/mnt/installer/")
IDENTIFYING = re.compile(r"@|\d{6,}")
TOP_FILES = 25
TOP_SLABS = 15
TOP_REGIONS = 6
PROCESS_LIST_NOTE = ("complete is false when the walk of the kernel's task list did not come back to init_task, "
                     "which can happen on a live capture; listed counts the tasks reached from init_task, both ways. When "
                     "the forward walk was cut, backward counts those reached through the prev pointers from init_task (found_by "
                     "\"task list, walked backwards from init_task\"; backward_end says where that walk ended), and "
                     "resumed the tasks reached by following the list on from leaders in the PID table (found_by "
                     "\"task list, followed on from a PID table entry\"; resume_ends counts where those walks ended). "
                     "from_pid_table counts the "
                     "thread-group leaders added from the kernel's PID table (init_pid_ns.idr) that the walk did not reach (found_by \"PID table only\"), "
                     "and unreadable_pid_table_tasks the PID table tasks that could not be read and are not listed; "
                     "both are null when the PID table could not be read (pid_table_not_read says why).")


def disclose_path(path: str | None, show: bool) -> str:
    if not path:
        return ""
    if show:
        return path
    if path.startswith(SHARED_STORAGE):
        parts = path.split("/")
        return "/".join(parts[:4]) + "/[name withheld]" if len(parts) > 4 else path
    head, _, last = path.rpartition("/")
    if IDENTIFYING.search(last):
        return f"{head}/[name withheld]"
    return path


def kernel_release(profile) -> str:
    """The release in the kernel banner, for example ``5.15.123-android13``, or ``unknown``."""
    parts = profile.banner.split(b" ")
    return parts[2].decode("ascii", "replace") if len(parts) > 2 else "unknown"


def refuse_32_bit(profile) -> None:
    """Refuse a 32-bit kernel (its long is 4 bytes) in the two commands that compare a capture with a clean kernel
    (clean-kernel and kernel-fingerprint check): the clean kernel readers take 64-bit arm64 kernels only. The gate
    below no longer calls this: from 11 December 2026 the other commands read a 32-bit kernel and label its
    results (an earlier session; the refusal everywhere was an earlier session)."""
    if getattr(profile, "pointer_size", None) == 4:
        raise profile_mod.ProfileError("this is a 32-bit kernel (its long is 4 bytes); the comparison with a clean "
                                       "kernel reads 64-bit kernels only, so it is not run on a 32-bit kernel")


def experimental_warning(result: dict) -> str:
    """The report's line for a kernel accepted without a real capture (arch.experimental); "" otherwise."""
    label = (result.get("kernel") or {}).get("experimental")
    return f"**This kernel's results are {label}.**" if label else ""


def supported(profile) -> None:
    """Refuse kernels this analysis has not been checked against, and profiles that did not pass.

    The release and architecture come first, so an unsupported kernel gets the
    same message as before. Then every profile check must have passed: a
    failed check means the layouts or addresses cannot be relied on.
    """
    release = kernel_release(profile)
    arch = getattr(profile, "arch", None) or arch_mod.detect(profile.symbols)
    expected = profile_mod.expected_regions_shape(release)
    # 32-bit ARM and 32-bit x86 are accepted with their label once the profile has chosen their walk
    known_arch = arch is arch_mod.X86_64 or arch in arch_mod.ARM64_SIZES or (
        arch.name in ("arm32", "x86_32") and arch.walker)
    undecided = arch in (arch_mod.ARM64, arch_mod.ARM32_UNDECIDED, arch_mod.X86_32_UNDECIDED)
    if expected is None or not known_arch:
        raise profile_mod.ProfileError(
            f"ram-map has only been checked against {releases.accepted()} on x86_64 or arm64 (39-bit or 48-bit "
            "addresses), and reads arm64 with 16 KiB pages, 32-bit ARM and 32-bit x86 as experimental; this kernel "
            f"is {release}" + ("" if arch is arch_mod.X86_64 else f" on {arch.name}")
            + ("" if not undecided else ", and its page-table layout was not decided"))
    if getattr(profile, "has_field", None) is not None:  # stub profiles in tests have no BTF to ask
        found = profile_mod.layout_shape(profile)["regions"]
        if found != expected:
            raise profile_mod.ProfileError(
                f"Linux {release} should keep its memory regions in a "
                f"{'maple tree' if expected == 'maple' else 'linked list and red-black tree'}, but this kernel's "
                f"BTF shows {found or 'neither'}; ram-map will not guess")
    if getattr(profile, "memory", None) is not None:  # stub profiles in tests have no capture to read
        record = pagesize.read(profile)
        profile.page_size = record
        reason = pagesize.refusal(record)
        walked = getattr(arch, "page_size", None)  # arm64 only: the granule whose walk the profile accepted
        if not reason and walked and record["page_size"] and walked != record["page_size"]:
            reason = (f"the kernel's page tables walk with {walked // 1024} KiB pages but its configuration says "
                      f"{record['page_size'] // 1024} KiB ({record['detail']}); ram-map will not guess")
        if reason:
            raise profile_mod.ProfileError(reason)
    failed = [check.name for check in getattr(profile, "checks", []) if not check.passed]
    if failed:
        raise profile_mod.ProfileError(
            f"the kernel profile did not pass every check ({', '.join(failed)}); ram-map will not build on it")
    warning = release_warning({"release_support": releases.support(release)})
    if warning:  # B5 of the 3.0 review: accepted, but every command that builds on it says it is not phone-checked
        print(f"warning: {warning}", file=sys.stderr)
    label = arch_mod.experimental(arch)
    if label:  # every command that builds on such a kernel says so
        print(f"warning: this kernel's results are {label}", file=sys.stderr)


def _process_name(process: tasks.Process) -> str:
    name = process.argv0 or process.comm
    return name if not process.kernel_thread else f"[{process.comm}]"


def read_hits(path) -> list[dict]:
    """Physical addresses from a ``scan`` hits.csv (or any CSV with an ``address`` column).

    Only the pattern, category, encoding and address are kept; the values the
    search found are not copied into the ram-map outputs.
    """
    import csv

    rows = []
    with open(path, newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            raw = (row.get("address") or row.get("address_hex") or "").strip().lstrip("'")
            if not raw:
                continue
            try:
                address = int(raw, 0)
            except ValueError:
                continue
            rows.append({"address": address, "pattern": row.get("pattern", ""),
                         "category": row.get("category", ""), "encoding": row.get("encoding", "")})
    return rows


KERNEL_CHECKS_FORMAT = "unbreakableforensics-kernel-checks/1"


def _failed(reason: str) -> dict:
    from . import syscalls

    return {"status": "unknown", "result": f"unknown ({reason})", "summary": f"unknown ({reason})",
            "reason": reason, "tables": [], "notes": [], "sentences": [syscalls.NOT_PROOF, syscalls.OWN_KERNEL]}


def _crashed(what: str, error: Exception) -> dict:
    """The document for a check that raised: unknown, but marked as a fault in the tool, not unreadable memory.

    The status stays "unknown" (no answer about the phone) so every reader of it keeps working; the reason,
    ``internal_error`` and the last lines of the traceback say what went wrong in the code."""
    message = str(error)[:300]
    reason = (f"internal error in {what} ({type(error).__name__}{': ' + message if message else ''}); this is a "
              "fault in the tool's check, not a reading of the capture, so it says nothing about the phone")
    document = _failed(reason)
    document["internal_error"] = {"check": what, "type": type(error).__name__, "message": message,
                                  "traceback": traceback.format_exception(type(error), error,
                                                                          error.__traceback__)[-6:]}
    return document


def kernel_checks_missing() -> dict:
    """The document for a result that carries no kernel checks (the analysis did not run them)."""
    return {"format": KERNEL_CHECKS_FORMAT, "syscall_table": _failed("the checks were not run"),
            "selinux": _failed("the checks were not run"),
            "hidden_processes": _failed("the checks were not run"),
            "module_checks": _failed("the checks were not run"),
            "permissive_domains": _failed("the checks were not run"),
            "exception_vectors": _failed("the checks were not run"),
            "hook_tables": _failed("the checks were not run"),
            "unbacked_exec": _failed("the checks were not run"),
            "code_changes": _failed("the checks were not run"),
            "writable_executable": _failed("the checks were not run"),
            "linker_environment": _failed("the checks were not run"),
            "kernel_page_permissions": _failed("the checks were not run"),
            "process_trees": _failed("the checks were not run")}


def _guarded(what: str, run) -> tuple[dict, list[dict]]:
    """Run a check; an exception becomes an internal error, never fatal."""
    try:
        return run()
    except Exception as error:  # noqa: BLE001 - recorded as an internal error
        return _crashed(what, error), []


def code_changes(ctx, processes, pm, reader, show_paths) -> tuple[dict, list[dict]]:
    """Private copies of file code (kernel/codepages.py); an exception becomes unknown."""
    from . import codepages

    try:
        return codepages.find(ctx, processes, pm, reader, show_paths)
    except Exception as error:  # noqa: BLE001 - recorded as an internal error, never fatal
        return _crashed("the code changes check", error), []


def code_against_files(ctx, processes, reader, pulled) -> tuple[dict, list[dict]]:
    """Cached code pages against the phone's pulled files (kernel/filecompare.py, V4.3); an exception is recorded."""
    from . import filecompare

    try:
        return filecompare.compare(ctx, processes, reader, pulled)
    except Exception as error:  # noqa: BLE001 - recorded as an internal error, never fatal
        return _crashed("the comparison with the pulled files", error), []


def _threads(reader, processes, show_paths) -> tuple[list[dict], dict]:
    """Every thread and where its saved program counter is (kernel/threads.py, V4.4b); an error is recorded."""
    from . import threads

    try:
        return threads.rows(reader, processes, lambda name: disclose_path(name, show_paths))
    except Exception as error:  # noqa: BLE001 - recorded, never fatal
        return [], {"error": f"{type(error).__name__}: {error}"}


def unbacked_exec(reader, processes, show_paths) -> tuple[dict, list[dict]]:
    """The executable memory with no file behind it (kernel/unbacked.py); an exception becomes unknown."""
    from . import unbacked

    def disclose(name):
        return disclose_path(name, show_paths) if name.startswith("/") else name

    try:
        return unbacked.check(reader, processes, disclose)
    except Exception as error:  # noqa: BLE001 - recorded as unknown, never fatal
        return _crashed("the executable memory check", error), []


def kernel_checks(profile, ctx, module_list, areas=None, vm_notes=None,
                  module_baseline=None, capture_seconds=None, capture_started=None) -> tuple[dict, list[dict]]:
    """Run the kernel integrity checks. Returns (summary document, system call table rows).

    Any exception becomes "unknown" with the reason; these checks never stop ram-map.
    """
    from . import modcheck, pidtable, selinux, syscalls, vectors

    rows: list[dict] = []
    try:
        full = syscalls.check_syscall_table(profile, ctx, modules=module_list)
        rows = syscalls.result_rows(full)
        table = {key: value for key, value in full.items() if key != "tables"}
        table["tables"] = [{key: (len(value) if key == "differing_entries" else value)
                            for key, value in t.items() if key != "rows"} for t in full["tables"]]
    except Exception as error:  # noqa: BLE001 - recorded as unknown, never fatal
        table = _crashed("the system call table check", error)
    try:
        enforcing = selinux.check_selinux_enforcing(profile)
    except Exception as error:  # noqa: BLE001 - recorded as unknown, never fatal
        enforcing = _crashed("the SELinux check", error)
    try:
        permissive = selinux.check_permissive_domains(profile, ctx)
    except Exception as error:  # noqa: BLE001 - recorded as unknown, never fatal
        permissive = _crashed("the permissive domain check", error)
    try:
        hidden = pidtable.check_hidden_processes(profile, ctx, capture_seconds, capture_started)
    except Exception as error:  # noqa: BLE001 - recorded as unknown, never fatal
        hidden = _crashed("the hidden process check", error)
    if areas is None:
        module_section = _failed("the module checks were not run: no vmalloc areas were listed")
    else:
        try:
            module_section = modcheck.check_modules(areas, module_list, vm_notes, "modules" in profile.symbols,
                                                    module_baseline, getattr(profile, "btf_sha256", None),
                                                    ctx.read_kva, getattr(ctx, "vmemmap_base", None),
                                                    getattr(ctx, "frame", PAGE_SIZE))
        except Exception as error:  # noqa: BLE001 - recorded as unknown, never fatal
            module_section = _crashed("the module checks", error)
    try:
        exception_vectors = vectors.check_exception_vectors(profile, ctx, modules=module_list)
    except Exception as error:  # noqa: BLE001 - recorded as unknown, never fatal
        exception_vectors = _crashed("the exception vector check", error)
    hook_tables = _hook_tables(profile, ctx, module_list)
    return {"format": KERNEL_CHECKS_FORMAT, "syscall_table": table, "selinux": enforcing,
            "hidden_processes": hidden, "module_checks": module_section,
            "permissive_domains": permissive, "exception_vectors": exception_vectors,
            "hook_tables": hook_tables}, rows


def _hook_tables(profile, ctx, module_list) -> dict:
    """The kernel hook table check (LSM, /proc root, netfilter, kprobes); an exception becomes unknown."""
    from . import hooktables

    try:
        return hooktables.check_hook_tables(profile, ctx, modules=module_list)
    except Exception as error:  # noqa: BLE001 - recorded as unknown, never fatal
        return _crashed("the hook table check", error)


def modcheck_baseline(profile, module_list) -> dict:
    from . import modcheck

    return modcheck.baseline_document(module_list, getattr(profile, "btf_sha256", ""))


FREE_CLASSES = ("free_buddy", "free_unlisted")
MAX_FREE_DISTANCES = 1000


def _free_mapped_distances(ctx, processes, pm, reader) -> list[int]:
    """For free pages a process's page table still maps (capture trust), the distance in the image file between
    the page-table entry and the frame's struct page: the two records that disagree. Only the address spaces
    that map a free page are walked again; at most MAX_FREE_DISTANCES are kept. An error gives what was found."""
    image = getattr(ctx.memory, "image", None)
    if image is None:
        return []
    found: list[int] = []
    done: set[int] = set()
    try:
        for process in processes:
            if not process.mm or process.mm in done:
                continue
            if not any(process.page_classes.get(name) for name in FREE_CLASSES):
                continue
            done.add(process.mm)
            pgd_pa = reader.pgd_pa(process)
            if pgd_pa is None:
                continue
            for _va, pa, size, entry_pa in ctx.arch.user_mappings(ctx.memory, pgd_pa, with_entry=True):
                if size != 1 << pm.shift or pm.name(pa >> pm.shift) not in FREE_CLASSES:
                    continue
                page_pa = ctx.kva(pages.record_va(ctx, pa >> pm.shift))
                here = image.offset_of(entry_pa)
                there = None if page_pa is None else image.offset_of(page_pa)
                if here is not None and there is not None:
                    found.append(abs(there - here))
                    if len(found) >= MAX_FREE_DISTANCES:
                        return found
    except Exception:  # noqa: BLE001 - a distance is extra context; a failed walk must not stop ram-map
        return found
    return found


def _list_links(ctx, profile) -> dict:
    """The task, module and vmalloc lists walked both ways for capture trust; an exception is recorded, never
    fatal."""
    from . import links

    try:
        heads, _roots, _reason = vmalloc._list_heads(ctx, profile)
        return links.kernel_lists(ctx, profile, heads)
    except Exception as error:  # noqa: BLE001 - capture trust says "not read" for these lists
        return {"error": f"{type(error).__name__}: {error}"}


def run_kernel_text(kernel_text, profile, reader, module_list, areas) -> tuple[dict, dict | None]:
    """Run the clean-kernel text comparison given with ram-map. Returns (kernel-checks section, full result).

    Any exception becomes "unknown" with the reason; the comparison never stops ram-map.
    """
    try:
        full = kernel_text(profile, reader, module_list, areas)
    except Exception as error:  # noqa: BLE001 - recorded as unknown, never fatal
        return _crashed("the kernel text comparison", error), None
    return full["section"], full


def analyse(image, show_paths: bool = False, show_values: bool = False, progress=None,
            hits: list[dict] | None = None, kallsyms_text: str | None = None,
            btf_data: bytes | None = None, module_baseline: dict | None = None, kernel_text=None,
            capture_seconds: float | None = None, pulled: dict | None = None, clean_reference=None,
            capture_started: float | None = None) -> dict:
    """Map every page. ``kernel_text`` is given only with a clean kernel reference: it is called as
    ``kernel_text(profile, reader, module_list, areas)`` and adds the kernel_text check. ``capture_seconds``
    is the capture's length from the acquisition record, when known (it bounds K7's timing mark).
    ``clean_reference`` is that clean kernel itself; the kernel page-permission check takes the
    expected permissions from it once the comparison has accepted it."""
    def step(message):
        if progress:
            progress(message)

    started = time.monotonic()
    memory = PhysicalMemory(image)
    try:
        step("finding the kernel's types and symbols in the capture")
        profile = profile_mod.build(memory, kallsyms_text, btf_data)
        supported(profile)
        step("classifying every page from the kernel's page records")
        pm, ctx = pages.classify(profile)
        module_list = modules.list_modules(ctx)
        lookup = modules.SymbolLookup(profile.symbols, module_list)
        pages.name_movable(pm, lookup, ctx)
        counters = pages.kernel_counters(profile)
        step("listing kernel virtual memory areas")
        areas, vm_notes = vmalloc.list_areas(ctx, lookup)
        list_links = _list_links(ctx, profile)
        checks, syscall_rows = kernel_checks(profile, ctx, module_list, areas, vm_notes, module_baseline,
                                             capture_seconds, capture_started)
        text_result = None
        if kernel_text is not None:
            from .kread import KernelReader

            step("comparing kernel text with the clean kernel")
            checks["kernel_text"], text_result = run_kernel_text(kernel_text, profile, KernelReader(profile, ctx),
                                                                 module_list, areas)
        step("listing processes, memory regions and open files")
        paths = files.PathResolver(ctx)
        reader = tasks.TaskReader(ctx)
        node_objects = reader.index_nodes(pm)
        region_objects = reader.index_vmas(pm)
        processes = reader.processes()
        processes += reader.pid_table_processes(processes, profile)
        watch = {hit["address"] >> pm.shift for hit in hits or []}
        watched: dict = {}
        owners = tasks.attribute(ctx, processes, pm, paths, reader, watch=watch, watched=watched)
        free_mapped = _free_mapped_distances(ctx, processes, pm, reader)
        purpose_of = _refine(pm, owners, areas)
        checks["unbacked_exec"], unbacked_rows = unbacked_exec(reader, processes, show_paths)
        thread_rows, thread_summary = _threads(reader, processes, show_paths)
        checks["code_changes"], code_rows = code_changes(ctx, processes, pm, reader, show_paths)
        checks["writable_executable"], wx_rows = _guarded("the writable and executable check",
                                                         lambda: procenv.wx_regions(processes, show_paths))
        checks["linker_environment"], env_rows = _guarded("the linker environment check",
                                                          lambda: procenv.linker_environment(processes, reader,
                                                                                             show_paths))
        from . import pageperms

        step("reading kernel page permissions from the kernel's page tables")
        checks["kernel_page_permissions"], pageperm_rows = _guarded(
            "the kernel page-permission check", lambda: pageperms.run(profile, ctx, pm, clean_reference, text_result))
        file_rows = None
        if pulled is not None:
            checks["code_against_files"], file_rows = code_against_files(ctx, processes, reader, pulled)
        step("writing the results")
        result = {
            "tool": tool_id(),
            "kernel": profile.describe(),
            "list_links": list_links,
            "free_mapped_distances": free_mapped,
            "release_support": releases.support(kernel_release(profile),
                                                getattr(getattr(profile, "arch", None), "name", None)),
            "seconds": None,
            "show_paths": show_paths,
            "show_values": show_values,
            "pages": _page_section(pm, counters, owners),
            "counters": _comparison(pm, counters, vm_notes, areas, kernel_release(profile)),
            "vmalloc": {"notes": vm_notes, "purposes": vmalloc.summarise(areas)},
            "slab_caches": [{"cache": name, "pages": n} for name, n in pm.slab_caches.most_common()],
            "modules": [{"name": m.name, "size": m.core_size, "symbols": len(m.symbols),
                         **({"symbols_not_read": m.symbols_not_read} if m.symbols_not_read else {})}
                        for m in module_list],
            "movable_owners": [{"operations": pm.movable_names.get(ops, f"{ops:#x}"), "pages": n}
                               for ops, n in pm.movable_ops.most_common()],
            "file_cache": _file_cache(ctx, pm, paths, show_paths),
            "processes": [_process_row(p, show_paths, show_values) for p in processes],
            "process_list": dict(reader.walk or {}, note=PROCESS_LIST_NOTE),
            "consistency": {
                "regions_rejected": reader.rejected_vmas,
                "region_tree_node_objects_indexed": node_objects,
                "region_objects_indexed": region_objects,
                "processes_with_memory": sum(1 for p in processes if p.mm and p.regions_in_tree + p.regions_in_object_cache),
                "processes_where_tree_and_object_cache_agree": sum(
                    1 for p in processes if p.mm and p.regions_in_tree + p.regions_in_object_cache
                    and p.regions_in_tree == p.regions_in_object_cache == p.regions_in_both),
                "region_tree_nodes_moved": reader.moved_nodes,
                "regions_added_from_object_cache": reader.cache_regions_added,
                "object_cache_regions_overlapping": reader.cache_regions_overlapping,
                "tree_regions_with_freed_object": reader.tree_regions_freed,
                "earlier_regions_from_freed_objects": reader.freed_region_objects,
                "replaced_region_tree_nodes_repaired": reader.repaired_nodes,
                "replaced_region_tree_nodes_missing": reader.stale_nodes,
                "replaced_region_tree_nodes_ambiguous": reader.ambiguous_nodes,
                "processes_with_repaired_region_tree": [p.pid for p in processes if p.region_tree_repaired],
                "processes_with_incomplete_region_tree": [p.pid for p in processes if p.region_tree_incomplete],
                "resident_pages_outside_known_regions": sum(p.region_pages.get("[no region]", 0) for p in processes),
                "damaged_region_names": reader.damaged_names,
                # tables a user-space walk reached again (looped or shared) and did not walk twice (finding 12)
                "page_tables_reached_again": getattr(ctx.memory, "repeated_tables", 0),
            },
        }
        result["kernel_checks"] = checks
        result["_syscall_rows"] = syscall_rows
        result["_unbacked_rows"] = unbacked_rows
        result["_thread_rows"], result["threads"] = thread_rows, thread_summary
        if pulled is not None:
            # the functions each changed page covers, from the pulled file's own symbols.
            from ..reverse import elffile

            named = elffile.name_rows(code_rows + file_rows, pulled)
            from . import codepages as copy_pages

            beside = copy_pages.diff_rows(ctx, code_rows, pulled)
            checks.get("code_against_files", {}).setdefault("notes", []).append(
                f"{named:,} changed or copied code pages named by the pulled file's own function symbols; a name "
                "is the file's label for those bytes, not proof of what the code does")
            checks.get("code_changes", {}).setdefault("notes", []).append(
                f"{beside:,} private copies compared byte by byte with the pulled file at the same offset "
                "(code-pages.csv: bytes_differing, first_difference, file_bytes, ram_bytes); the pulled file was read "
                "on the live phone after the capture, so it can differ for reasons of its own")
        from . import codepages as code_view

        try:  # the bytes the viewer's code view shows; an error is recorded, never fatal
            shown = code_view.windows(ctx, code_rows, pulled)
            window_note = (f"{shown:,} changed pages carry up to {code_view.WINDOW} bytes of RAM and of the pulled "
                           "file or the Zygote's page beside it (code-pages.csv: before_source, before_hex, after_hex)")
        except Exception as error:  # noqa: BLE001 - recorded, never fatal
            window_note = f"the bytes for the code view were not written ({type(error).__name__})"
        checks.get("code_changes", {}).setdefault("notes", []).append(window_note)
        result["_code_rows"] = code_rows
        result["_wx_rows"], result["_env_rows"] = wx_rows, env_rows
        result["_pageperm_rows"] = pageperm_rows
        result["_file_rows"] = file_rows
        if kernel_text is not None:
            result["_kernel_text"] = text_result
        result["_module_baseline"] = modcheck_baseline(profile, module_list)
        result["_regions"] = [(p, r) for p in processes for r in p.regions + p.earlier_regions]
        result["_files"] = [(p, f) for p in processes for f in p.open_files]
        from .descriptors import summary as descriptor_summary

        result["descriptors"] = descriptor_summary(result["_files"])
        result["_runs"] = list(_runs(pm, owners, purpose_of, processes, ctx, paths, show_paths))
        if hits is not None:
            result["hits"] = _locate(hits, pm, ctx, paths, watched, purpose_of, processes, show_paths)
        result["seconds"] = round(time.monotonic() - started, 1)
        return result
    finally:
        memory.close()


def _refine(pm, owners, areas) -> dict[int, str]:
    """Give unexplained kernel pages a class from vmalloc areas and user mappings."""
    other = pages.CODE["kernel_other"]
    purpose_of: dict[int, str] = {}
    for area in areas:
        if area.kind != "vmalloc":
            continue
        purpose = vmalloc.caller_group(area.caller)
        for pfn in area.pages:
            if pm.first_pfn <= pfn < pm.end_pfn and pm.codes[pfn - pm.first_pfn] == other:
                pm.codes[pfn - pm.first_pfn] = pages.CODE["vmalloc"]
                purpose_of[pfn] = purpose
    for pfn in owners:
        if pm.first_pfn <= pfn < pm.end_pfn and pm.codes[pfn - pm.first_pfn] == other:
            pm.codes[pfn - pm.first_pfn] = pages.CODE["kernel_user_mapped"]
    pages.recount(pm)
    return purpose_of


PARTLY_EXPLAINED = ("kernel_compound",)
NOT_EXPLAINED = ("kernel_other", "struct_page_unreadable")


def _page_section(pm, counters, owners) -> dict:
    total = sum(pm.counts.values())
    partly = sum(pm.counts.get(name, 0) for name in PARTLY_EXPLAINED)
    unexplained = sum(pm.counts.get(name, 0) for name in NOT_EXPLAINED)
    mapped_by_class = collections.Counter(pm.name(pfn) for pfn in owners)
    rows = []
    for name, label in pages.CLASSES:
        if name == "not_in_image":
            continue
        rows.append({"class": name, "meaning": label, "pages": pm.counts.get(name, 0),
                     "mapped_by_a_process": mapped_by_class.get(name, 0)})
    shared = sum(1 for owner in owners.values() if owner.processes > 1)
    return {
        "frames": total,
        "page_bytes": 1 << pm.shift,
        "bytes": total << pm.shift,
        "explained_frames": total - partly - unexplained,
        "partly_explained_frames": partly,
        "not_explained_frames": unexplained,
        "classes": rows,
        "buddy_orders": dict(sorted(pm.buddy_orders.items())),
        "mapped_by_processes": len(owners),
        "mapped_by_more_than_one_process": shared,
        "mapped_outside_capture": mapped_by_class.get("not_in_image", 0),
        "free_but_mapped": mapped_by_class.get("free_buddy", 0) + mapped_by_class.get("free_unlisted", 0),
    }


def _comparison(pm, counters, vm_notes, areas, release: str = "") -> list[dict]:
    rows = pages.compare_with_counters(pm, counters, release)
    if vm_notes.get("nr_vmalloc_pages") is not None:
        found = vm_notes.get("vmalloc_pages_found", 0)
        rows.append({"what": "vmalloc pages", "from_page_records": found,
                     "kernel_counter": "nr_vmalloc_pages", "kernel_value": vm_notes["nr_vmalloc_pages"],
                     "difference": found - vm_notes["nr_vmalloc_pages"],
                     "note": "pages listed in the vm_struct of every vmalloc area"})
    if "NR_KERNEL_STACK_KB" in counters:
        stacks = sum(len(a.pages) for a in areas if vmalloc.caller_group(a.caller) == "kernel thread stacks")
        expected = counters["NR_KERNEL_STACK_KB"] // 4
        rows.append({"what": "Kernel thread stacks", "from_page_records": stacks,
                     "kernel_counter": "NR_KERNEL_STACK_KB / 4", "kernel_value": expected,
                     "difference": stacks - expected,
                     "note": "vmalloc areas whose caller is the stack allocator (inlined into copy_process or, on x86_64, dup_task_struct); "
                             "the kernel keeps a few freed stacks cached for reuse"})
    return rows


def _file_cache(ctx, pm, paths, show_paths) -> list[dict]:
    host_off = ctx.p.offset("address_space", "host")
    shmem = pages.CODE["shmem"]
    top = pm.file_mappings.most_common(TOP_FILES)
    wanted = {mapping for mapping, _ in top}
    sample: dict[int, int] = {}
    for pfn, mapping in pm.mapping_of.items():
        if mapping in wanted and mapping not in sample:
            sample[mapping] = pfn
    rows = []
    for mapping, count in top:
        host = ctx.u64(mapping + host_off)
        summary = paths.inode_summary(host) if host else {"device": None, "inode": None, "size": None, "path": None}
        first = sample.get(mapping)
        kind = "shmem" if first is not None and pm.codes[first - pm.first_pfn] == shmem else "file"
        rows.append({"pages": count, "kind": kind, "device": summary["device"], "inode": summary["inode"],
                     "size": summary["size"], "path": disclose_path(summary["path"], show_paths)})
    return rows


def _process_row(process: tasks.Process, show_paths: bool, show_values: bool) -> dict:
    kinds = collections.Counter(f.kind for f in process.open_files)
    sockets = collections.Counter(f.name for f in process.open_files if f.kind == "socket")
    binder = sorted({f.name for f in process.open_files if "binder" in f.name})
    top = [{"region": disclose_path(name, show_paths) if name.startswith("/") else name, "pages": n}
           for name, n in process.region_pages.most_common(TOP_REGIONS)]
    return {
        "pid": process.pid, "ppid": process.ppid, "parent_tgid": process.parent_tgid,
        "name": _process_name(process), "comm": process.comm, "exe_path": process.exe_path,
        "uid": process.uid, "state": process.state, "threads": process.threads,
        "start_seconds": round(process.start_seconds, 3) if process.start_seconds is not None else None,
        "kernel_thread": process.kernel_thread,
        "region_tree_incomplete": process.region_tree_incomplete,
        "region_tree_repaired": process.region_tree_repaired,
        "regions_in_tree": process.regions_in_tree,
        "regions_in_object_cache": process.regions_in_object_cache,
        "regions_added_from_object_cache": process.regions_added_from_cache,
        "arguments": process.arguments if show_values else ("[withheld]" if process.arguments else ""),
        "regions": len(process.regions), "resident_pages": process.mapped_pages,
        "only_this_process": process.unique_pages,
        "page_classes": dict(process.page_classes.most_common()),
        "top_regions": top,
        "open_files": len(process.open_files), "open_file_kinds": dict(kinds.most_common()),
        "sockets": dict(sockets.most_common()), "binder": binder,
        "euid": process.euid, "real_cred_differs": process.real_cred_differs,
        "real_cred_uid": process.real_cred_uid,
        "cap_effective": process.cap_effective, "cap_permitted": process.cap_permitted,
        "found_by": process.found_by,
    }


def add_parent_chains(rows: list[dict]) -> list[dict]:
    """Add each row's chain of parents (process_view.chains), from the parents' thread group IDs."""
    found = process_view.chains((row.get("pid"), row.get("parent_tgid", row.get("ppid"))) for row in rows)
    for row, chain in zip(rows, found):
        row["parent_chain"] = chain
    return rows


def add_process_view(result: dict, clock: dict | None) -> dict:
    """Add each process's chain of parents and its age at the capture, with the basis of the time since boot."""
    rows = add_parent_chains(result.get("processes") or [])
    uptime, basis = process_view.uptime_at_capture(clock, [row.get("start_seconds") for row in rows])
    result["uptime"] = {"seconds": uptime, "basis": basis}
    for row in rows:
        row["age_seconds"], row["age_unknown"] = process_view.age(row.get("start_seconds"), uptime, basis)
        row["uptime_basis"] = basis
    return result


def _locate(hits, pm, ctx, paths, watched, purpose_of, processes, show_paths) -> dict:
    """Say, for each hit, what its page holds and who maps it."""
    names = {p.pid: _process_name(p) for p in processes}
    host_off = ctx.p.offset("address_space", "host")
    index_off = ctx.p.offset("page", "index")
    rows = []
    by_class: collections.Counter = collections.Counter()
    by_owner: collections.Counter = collections.Counter()
    for hit in hits:
        pfn = hit["address"] >> pm.shift
        within = hit["address"] & ((1 << pm.shift) - 1)
        name = pm.name(pfn)
        detail = ""
        file_offset = None
        if name in ("file", "shmem") and pfn in pm.mapping_of:
            host = ctx.u64(pm.mapping_of[pfn] + host_off)
            detail = disclose_path(paths.inode_summary(host)["path"] if host else None, show_paths) or "file with no path"
            record = pages.record_va(ctx, pfn)
            index = None if record is None else ctx.u64(record + index_off)
            if index is not None:
                file_offset = (index << pm.shift) + within
        elif name == "slab":
            detail = pm.slab_names.get(pm.slab_of.get(pfn), "")
        elif name == "vmalloc":
            detail = purpose_of.get(pfn, "")
        mappings = watched.get(pfn, [])
        owners = [{"pid": pid, "process": names.get(pid, "?"), "virtual_address": va + within,
                   "region": disclose_path(region, show_paths) if region.startswith("/") else region}
                  for pid, va, region in mappings]
        by_class[name] += 1
        for pid in sorted({o["pid"] for o in owners}):
            by_owner[f"{pid} {names.get(pid, '?')}"] += 1
        rows.append({**hit, "class": name, "detail": detail, "file_offset": file_offset, "owners": owners})
    return {"rows": rows, "by_class": dict(by_class.most_common()), "by_process": dict(by_owner.most_common())}


def hit_rows(result):
    yield ["address", "pattern", "category", "encoding", "class", "detail", "file_offset", "processes",
           "first_process", "first_virtual_address", "first_region"]
    for row in result["hits"]["rows"]:
        first = row["owners"][0] if row["owners"] else None
        yield [f"{row['address']:#x}", row["pattern"], row["category"], row["encoding"], row["class"], row["detail"],
               "" if row["file_offset"] is None else row["file_offset"], len({o["pid"] for o in row["owners"]}),
               f"{first['pid']} {first['process']}" if first else "",
               f"{first['virtual_address']:#x}" if first else "", first["region"] if first else ""]


def _runs(pm, owners, purpose_of, processes, ctx, paths, show_paths):
    """Consecutive frames with the same class and detail, as CSV rows."""
    names = {p.pid: _process_name(p) for p in processes}
    host_off = ctx.p.offset("address_space", "host")
    file_names: dict[int, str] = {}

    def file_name(mapping):
        if mapping not in file_names:
            host = ctx.u64(mapping + host_off)
            path = paths.inode_summary(host)["path"] if host else None
            file_names[mapping] = disclose_path(path, show_paths) or "file with no path"
        return file_names[mapping]

    def detail(pfn, name):
        if name in ("file", "shmem"):
            mapping = pm.mapping_of.get(pfn)
            return file_name(mapping) if mapping else ""
        if name == "slab":
            cache = pm.slab_of.get(pfn)
            return pm.slab_names.get(cache, "") if cache else ""
        if name == "vmalloc":
            return purpose_of.get(pfn, "")
        if name in ("anon", "kernel_user_mapped", "ksm"):
            owner = owners.get(pfn)
            if owner is None:
                return "not mapped by any process"
            more = f" and {owner.processes - 1} more" if owner.processes > 1 else ""
            return f"{owner.pid} {names.get(owner.pid, '?')}{more}"
        if name in ("zsmalloc", "movable_other"):
            ops = pm.movable_of.get(pfn)
            return pm.movable_names.get(ops, "") if ops else ""
        return ""

    current = None
    for index in range(pm.end_pfn - pm.first_pfn):
        code = pm.codes[index]
        if code == pages.CODE["not_in_image"]:
            if current:
                yield current
                current = None
            continue
        pfn = pm.first_pfn + index
        name = pages.CLASSES[code][0]
        text = detail(pfn, name)
        if current and current[3] == name and current[4] == text and current[1] == pfn:
            current[1] = pfn + 1
            current[2] += 1
        else:
            if current:
                yield current
            current = [pfn, pfn + 1, 1, name, text]
    if current:
        yield current


# ---- output files ----

def run_rows(result):
    yield ["first_physical_address", "end_physical_address", "pages", "class", "detail"]
    shift = result["pages"].get("page_bytes", PAGE_SIZE).bit_length() - 1
    for first, end, count, name, text in result["_runs"]:
        yield [f"{first << shift:#x}", f"{end << shift:#x}", count, name, text]


def process_rows(result):
    fields = ["pid", "ppid", "name", "uid", "state", "threads", "start_seconds", "kernel_thread", "regions",
              "resident_pages", "only_this_process", "anon_pages", "file_pages", "open_files", "sockets", "binder",
              "euid", "real_cred_differs", "real_cred_uid", "cap_effective", "cap_permitted",
              "parent_chain", "exe_path", "age_seconds", "uptime_basis", "found_by"]
    yield fields
    for row in result["processes"]:
        classes = row["page_classes"]
        yield [row["pid"], row["ppid"], row["name"], row["uid"], row["state"], row["threads"], row["start_seconds"],
               int(row["kernel_thread"]), row["regions"], row["resident_pages"], row["only_this_process"],
               classes.get("anon", 0), classes.get("file", 0) + classes.get("shmem", 0), row["open_files"],
               sum(row["sockets"].values()), ";".join(row["binder"]),
               _blank(row.get("euid")), _flag(row.get("real_cred_differs")), _blank(row.get("real_cred_uid")),
               _mask(row.get("cap_effective")), _mask(row.get("cap_permitted")),
               row.get("parent_chain", ""), row.get("exe_path", ""), _blank(row.get("age_seconds")),
               row.get("uptime_basis", ""), row.get("found_by", "")]


def _blank(value):
    """An unknown value is written as an empty cell, never as 0."""
    return "" if value is None else value


def _flag(value):
    return "" if value is None else int(value)


def _mask(value):
    """A capability mask in hexadecimal, as /proc/PID/status shows it; empty when unknown."""
    return "" if value is None else f"0x{value:016x}"


def region_rows(result):
    show = result["show_paths"]
    frame = result["pages"].get("page_bytes", PAGE_SIZE)
    yield ["pid", "process", "start", "end", "permissions", "size_pages", "resident_pages", "name", "found_in"]
    for process, region in result["_regions"]:
        name = disclose_path(region.name, show) if region.name.startswith("/") else region.name
        yield [process.pid, _process_name(process), f"{region.start:#x}", f"{region.end:#x}", region.perms,
               (region.end - region.start) // frame,
               "" if region.source == "freed object" else region.resident, name, region.source]


def open_file_rows(result):
    show = result["show_paths"]
    from .descriptors import category

    yield ["pid", "process", "fd", "kind", "name", "category"]
    for process, item in result["_files"]:
        name = disclose_path(item.name, show) if item.name.startswith("/") else item.name
        yield [process.pid, _process_name(process), item.fd, item.kind, name, category(item.kind, item.name)]


def json_ready(result) -> dict:
    return {key: value for key, value in result.items() if not key.startswith("_")}


def _cell(value) -> str:
    return printable(str(value), limit=160).replace("|", "\\|")


def _mib(pages_count: int, page_bytes: int = PAGE_SIZE) -> str:
    return f"{pages_count * page_bytes / 1048576:,.1f}"


def region_sources_line(consistency: dict) -> str:
    """The report's line on the two ways memory regions were found. With no region objects indexed there is
    nothing to compare, so "0 of N agree" would read as a disagreement (Ubuntu's 6.8 kernel merges
    the vm_area_struct cache into another cache of the same object size)."""
    if consistency.get("region_objects_indexed") == 0:
        return ("Memory regions were found one way only, by walking each process's region tree: no object cache "
                "named vm_area_struct was found, so the second way (reading every region object in that cache) was "
                "not possible and the two were not compared. A kernel that merges caches of the same object size "
                "keeps these objects in a cache under another name.")
    return (f"Memory regions were found two ways: by walking each process's region tree, and by reading every "
            f"region object in the kernel's region cache. For "
            f"{consistency['processes_where_tree_and_object_cache_agree']} of {consistency['processes_with_memory']} "
            "processes the two give exactly the same regions.")


def release_warning(result: dict) -> str:
    """The report's line for a release accepted only as experimental (kernel/releases.py); "" otherwise."""
    support = result.get("release_support") or {}
    if support.get("evidence") != releases.SYNTHETIC:
        return ""
    return (f"**Linux {support['release']} is accepted as {releases.SYNTHETIC} ({support['checked_on']}). Read "
            "every result below as untested on a real capture of this release.**")


def markdown(result: dict, image_name: str, image_sha256: str, case: str = "") -> str:
    lines: list[str] = []
    add = lines.append
    kernel = result["kernel"]
    page = result["pages"]
    total = page["frames"] or 1
    add(f"# RAM map{': ' + _cell(case) if case else ''}")
    add("")
    add(f"Produced by {result['tool']} in {result['seconds']} s. Image `{_cell(image_name)}`, SHA-256 `{image_sha256}`.")
    add("")
    add(f"Kernel: `{printable(kernel['banner'], limit=400).replace('|', chr(92) + '|')}`")
    add("")
    from .. import run_status

    if result.get("run_status"):
        lines.extend(run_status.markdown(result["run_status"]))
    else:
        for warning in (release_warning(result), experimental_warning(result)):
            if warning:
                add(warning)
                add("")
    add("Every number below comes from the kernel's own records in this capture. A capture taken from a running "
        "system is not one instant, so small differences from the kernel's counters are expected and are shown, "
        "not hidden.")
    add("")
    add("## How the kernel was read")
    add("")
    add("The type information (BTF) and the symbol table (kallsyms) were both recovered from the capture itself "
        "and checked against each other:")
    add("")
    add("| Check | Result | Detail |")
    add("|---|---|---|")
    for check in kernel["checks"]:
        add(f"| {check['name']} | {'passed' if check['passed'] else 'FAILED'} | {_cell(check['detail'])} |")
    add("")
    add("## Every page explained")
    add("")
    explained, partly, unexplained = (page["explained_frames"], page["partly_explained_frames"],
                                      page["not_explained_frames"])
    add(f"The capture holds {page['frames']:,} page frames ({_mib(page['frames'], page.get('page_bytes', PAGE_SIZE))} MiB). "
        f"{explained:,} of them ({100 * explained / total:.1f}%) have a specific explanation, "
        f"{partly:,} ({100 * partly / total:.1f}%) are known kernel multi-page allocations whose purpose is not "
        f"named yet, and {unexplained:,} ({100 * unexplained / total:.1f}%) are kernel pages not explained yet.")
    add("")
    add("| Class | Pages | MiB | Share | Mapped by a process | Meaning |")
    add("|---|---:|---:|---:|---:|---|")
    for row in page["classes"]:
        if not row["pages"]:
            continue
        add(f"| {row['class']} | {row['pages']:,} | {_mib(row['pages'], page.get('page_bytes', PAGE_SIZE))} | {100 * row['pages'] / total:.1f}% | "
            f"{row['mapped_by_a_process']:,} | {_cell(row['meaning'])} |")
    add("")
    add(f"{page['mapped_by_processes']:,} frames are mapped by at least one process and "
        f"{page['mapped_by_more_than_one_process']:,} by more than one (shared libraries, app code, shared memory). "
        f"{page['mapped_outside_capture']:,} process mappings point outside the captured RAM (device memory).")
    add("")
    add("## Signs that memory changed during the capture")
    add("")
    consistency = result["consistency"]
    walk = result.get("process_list") or {}
    if walk and not walk.get("complete"):
        add(f"- The kernel's process list could not be read to its end ({walk.get('reason')}), so only "
            f"{walk.get('listed', 0):,} processes were listed{tasks.route_sentence(walk)}. Any process after that "
            "point that the PID table does "
            "not hold either is missing from every table and check that uses the list; a process that is not listed "
            "is not shown to be absent.")
    if tasks.pid_table_sentence(walk):
        add("- " + tasks.pid_table_sentence(walk))
    add(f"- {page['free_but_mapped']:,} pages that the page records show as free are still mapped by a process.")
    def pids(key):
        return ", ".join(str(pid) for pid in consistency[key]) or "none"

    add("- " + region_sources_line(consistency))
    add(f"- {consistency['region_tree_nodes_moved']} tree nodes had been moved under a newer parent node of the "
        "same tree while the capture was taken, and were used as they were.")

    add(f"- {consistency['replaced_region_tree_nodes_repaired']} nodes of memory-region trees had been freed or "
        "reused after the structure pointing to them was copied, and were replaced by the one node in the node "
        f"cache that had taken their place (processes {pids('processes_with_repaired_region_tree')}). The regions "
        "under those nodes come from a slightly later moment than the rest of the process.")
    add(f"- {consistency['replaced_region_tree_nodes_missing']} such nodes had no replacement that could be "
        f"trusted ({consistency['replaced_region_tree_nodes_ambiguous']} had more than one candidate, so none "
        f"was used; processes {pids('processes_with_incomplete_region_tree')}); "
        f"{consistency['resident_pages_outside_known_regions']:,} resident pages could therefore not be placed "
        "in a named region.")
    add(f"- {consistency['regions_added_from_object_cache']:,} regions in use were found only in the region cache "
        "and overlap no region from the tree, so they were added and marked as found in the object cache "
        f"({consistency['object_cache_regions_overlapping']:,} more overlapped and were left out). A region object "
        "counts as in use when its list of anonymous-memory links is intact; freeing an object overwrites "
        "exactly that field.")
    add(f"- {consistency['tree_regions_with_freed_object']:,} regions reached through a tree had been freed by the "
        "time their object was copied; they were kept only where nothing newer covers the same addresses.")
    add(f"- {consistency['earlier_regions_from_freed_objects']:,} freed region objects are still in the cache. "
        "They describe regions that existed earlier; they are listed in `regions.csv` as freed objects and are "
        "never used to place pages.")
    add(f"- {consistency['regions_rejected']} memory regions failed their checks and were left out.")
    add(f"- {consistency['damaged_region_names']} region names held bytes a name cannot hold (shown escaped and "
        "marked damaged); the name object had most likely been freed.")
    add("")
    add("These are expected when memory is copied from a running system: a structure can change between the "
        "moment one page is copied and the moment the page it points to is copied. LiME copies memory in "
        "physical-address order, so a structure in low memory is copied earlier than one in high memory.")
    add("")
    add("## Cross-check with the kernel's counters")
    add("")
    add("| What | From page records | Kernel counter | Kernel value | Difference | Note |")
    add("|---|---:|---|---:|---:|---|")
    for row in result["counters"]:
        add(f"| {row['what']} | {row['from_page_records']:,} | {row['kernel_counter']} | {row['kernel_value']:,} | "
            f"{row['difference']:+,} | {_cell(row['note'])} |")
    add("")
    processes = result["processes"]
    users = [p for p in processes if not p["kernel_thread"]]
    add("## What was running")
    add("")
    add(f"{len(processes):,} processes: {len(users):,} with their own memory and "
        f"{len(processes) - len(users):,} kernel threads. Sorted by pages resident in the capture.")
    add("")
    uptime = result.get("uptime") or {}
    add(f"Age at the capture: {uptime.get('basis') or process_view.BASIS_UNKNOWN}. The parent chain lists "
        "parent PIDs, nearest first, up to init (1), kthreadd (2) or the first task (0).")
    add("")
    add("| PID | Parent | Name | User ID | State | Threads | Started (s after boot) | Age | Resident pages | "
        "Only this process | Anonymous | Open files | Sockets | Parent chain | Started from |")
    add("|---:|---:|---|---:|---|---:|---:|---|---:|---:|---:|---:|---:|---|---|")
    for row in sorted(users, key=lambda r: -r["resident_pages"]):
        age = process_view.age_text(row.get("age_seconds"), row.get("age_unknown", ""), row.get("uptime_basis", ""))
        add(f"| {row['pid']} | {row['ppid']} | {_cell(row['name'])} | {row['uid']} | {row['state']} | "
            f"{row['threads']} | {row['start_seconds']} | {_cell(age)} | {row['resident_pages']:,} | "
            f"{row['only_this_process']:,} | {row['page_classes'].get('anon', 0):,} | {row['open_files']} | "
            f"{sum(row['sockets'].values())} | {_cell(row.get('parent_chain', ''))} | "
            f"{_cell(row.get('exe_path', ''))} |")
    add("")
    add("## Inside the largest processes")
    add("")
    add("The regions holding the most resident pages, named the way `/proc/PID/maps` names them.")
    add("")
    for row in sorted(users, key=lambda r: -r["resident_pages"])[:10]:
        add(f"- {row['pid']} {_cell(row['name'])}: " +
            "; ".join(f"{_cell(item['region'])} {item['pages']:,}" for item in row["top_regions"]))
    add("")
    add("## How processes were connected")
    add("")
    protocols = collections.Counter()
    binder_users = 0
    for row in processes:
        protocols.update(row["sockets"])
        binder_users += bool(row["binder"])
    add(f"{binder_users} processes hold a Binder device open (Android's main way for apps and services to call "
        "each other). Sockets by protocol:")
    add("")
    add("| Socket | Open in all processes |")
    add("|---|---:|")
    for name, count in protocols.most_common():
        add(f"| {_cell(name)} | {count} |")
    add("")
    add("Binder transactions, socket end points and pipe contents are not decoded yet; the per-process lists of "
        "open files are in `open-files.csv`.")
    add("")
    add("## Kernel memory")
    add("")
    add("Largest slab caches (kernel object caches):")
    add("")
    add("| Cache | Pages |")
    add("|---|---:|")
    for row in result["slab_caches"][:TOP_SLABS]:
        add(f"| {_cell(row['cache'])} | {row['pages']:,} |")
    add("")
    add("Kernel virtual memory (vmalloc) by purpose, named from the code that asked for it:")
    add("")
    add("| Purpose | Areas | Pages |")
    add("|---|---:|---:|")
    for row in result["vmalloc"]["purposes"]:
        add(f"| {_cell(row['purpose'])} | {row['areas']} | {row['pages']:,} |")
    add("")
    vn = result["vmalloc"]["notes"]
    if "list_nodes" in vn:
        add(f"The areas were read from two kernel records and joined: the list `vmap_area_list` "
            f"({vn['list_nodes']:,} areas; the walk ended: {vn['list_end']}) and the tree `vmap_area_root` "
            f"({vn['tree_nodes']:,} areas, {vn['tree_unreadable']} unreadable nodes). "
            f"{vn['only_in_list']:,} were only in the list and {vn['only_in_tree']:,} only in the tree.")
        add("")
    add(f"{len(result['modules'])} kernel modules are loaded: " +
        ", ".join(_cell(m["name"]) for m in result["modules"]) + ".")
    add("")
    from . import pageperms

    lines.extend(pageperms.markdown((result.get("kernel_checks") or {}).get("kernel_page_permissions")))
    add("## File cache")
    add("")
    add("Files with the most pages held in memory:")
    add("")
    add("| Pages | Kind | Device | Size (bytes) | Path |")
    add("|---:|---|---|---:|---|")
    for row in result["file_cache"]:
        add(f"| {row['pages']:,} | {row['kind']} | {_cell(row['device'] or '')} | "
            f"{row['size'] if row['size'] is not None else ''} | {_cell(row['path'] or 'no path found')} |")
    add("")
    if result.get("hits") is not None:
        hits = result["hits"]
        add("## Where the search hits are")
        add("")
        add(f"{len(hits['rows']):,} hits from the search were placed on the page map (values are not repeated "
            "here; see the search's own report). By page class:")
        add("")
        add("| Class | Hits |")
        add("|---|---:|")
        for name, count in hits["by_class"].items():
            add(f"| {name} | {count:,} |")
        add("")
        if hits["by_process"]:
            add("Hits in pages mapped by a process, by process (a page shared by several processes counts for each):")
            add("")
            add("| Process | Hits |")
            add("|---|---:|")
            for name, count in hits["by_process"].items():
                add(f"| {_cell(name)} | {count:,} |")
            add("")
        add("A hit in a page that a process maps shows where the bytes were at capture time, not which process "
            "wrote them first; a hit in a free page has no owner left to name.")
        add("")
    add("## Limits")
    add("")
    add("- Supported so far: the Linux 6.1 structure layouts (maple tree of regions) and the Linux 5.15 layouts "
        "(linked list and red-black tree of regions), with x86_64 four-level paging (the Android 14 emulator "
        "kernel) or arm64 paging with 4 KiB pages and 39-bit or 48-bit addresses. arm64 with 16 KiB pages, 32-bit "
        "ARM and 32-bit x86 are read as experimental and labelled. Other kernels are refused rather than guessed.")
    if kernel.get("experimental"):
        add(f"- This kernel's results are {kernel['experimental']}.")
    if result.get("kernel", {}).get("architecture") == "arm64":
        add("- arm64 support has been checked against synthetic page tables only. This map has not been validated "
            "against an independent account of what was running on the phone.")
    add("- Purposes named from a caller address (for example kernel thread stacks) are inferences from the "
        "recovered symbols, not labels stored by the kernel.")
    add("- Pages swapped out to zram are counted as zram storage; their contents are not decompressed yet.")
    if not result["show_paths"]:
        add("- File names in shared storage, and names holding an @ or six or more digits, are withheld "
            "(use --show-paths to show them).")
    if not result["show_values"]:
        add("- Command-line arguments after the program name are withheld (use --show-values to show them).")
    add("- This is a research prototype. It has not been validated to Forensic Science Regulator requirements "
        "for casework.")
    add("")
    return "\n".join(lines)
