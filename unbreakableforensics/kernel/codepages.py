"""Code changed in RAM, from the capture alone.

When a process writes to code it maps privately from a file, the kernel gives it a private copy of that page:
an anonymous page in a file-backed, executable mapping, whose index is its linear page index in the mapping
(mm/rmap.c, __page_set_anon_rmap; uprobes do the same, kernel/events/uprobes.c). A debugger's breakpoint, a
hooking framework and injected patches all make such copies. This module lists them for every executable,
private, file-backed region.

A live capture copies the page tables and the page records at different moments, so a page freed and reused
between the two can look like a copy. A copy is a finding only when three records the kernel keeps twice agree
(the review of the plan, 5 December 2026):

- the region's ``anon_vma`` is set, as it must be for any anonymous page in it;
- the page's index equals the region's ``vm_pgoff`` plus the page's offset in the region;
- the page's ``anon_vma`` has the same root as the region's.

Otherwise the copy is "inconsistent as copied" and carries the capture trust mark. The same pass checks a cheaper
case: a page-cache page in the region that belongs to another file or another offset. A consistent copy is
explained when an armed uprobe sits in that page of the file or the process has a tracer attached;
otherwise it is "not explained" and an indicator. A tracer that has detached leaves no record, so most
debugger copies stay not explained.
Standard library only.
"""

from __future__ import annotations

import bisect
import struct

from .pages import record_pfn, record_va

VM_EXEC = 0x4
VM_SHARED = 0x8
PAGE = 4096
MAX_ROWS = 5000

# Kernel facts, the same at v5.10, v5.15, v6.1, v6.6 and v6.12 (include/linux/sched/coredump.h line 67 or 68,
# include/linux/ptrace.h line 32, kernel/events/uprobes.c: static struct rb_root uprobes_tree, struct uprobe with
# rb_node, inode and offset), for example
# https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/sched/coredump.h
MMF_HAS_UPROBES = 19  # bit in mm_struct.flags
PT_PTRACED = 0x1      # bit in task_struct.ptrace
MAX_UPROBES = 100_000
UPROBE = "explained: an armed uprobe at this place in the file (uprobes_tree)"
TRACED = "explained: the process has a tracer attached (task_struct.ptrace), as a debugger does"
MARKED = ("not explained: the address space is marked as having uprobes (MMF_HAS_UPROBES), but no armed uprobe "
          "matches this page")
ZYGOTE_FILES = frozenset("/system/bin/app_process" + bits for bits in ("", "32", "64"))
INHERITED = "made in the Zygote before the fork: the Zygote maps the same physical page here"
OWN = "made in this process: its Zygote maps another page at this address"
NO_ZYGOTE = "no comparison: no ancestor runs app_process"
ZYGOTE_UNMAPPED = "no comparison: the Zygote does not map this address"
OUTLIVED = "no comparison: the process started before its Zygote (the Zygote was restarted)"
COPY = "private copy of file code"
INCONSISTENT = "inconsistent as copied"
WRONG_FILE = "page from another file or offset"
NOT_EXPLAINED = "not explained: no armed uprobe, no tracer and no uprobe mark for this page"

# Frida 17's Zygote payload (Zymbiote). frida-server writes it over the last page of the first executable mapping
# of libstagefright.so or libmedia.so in each Zygote, then points ART's slot for android.os.Process.setArgV0 and
# the slot for selinux_android_setcontext at it, so it can hold each new app until Frida lets it run
# (do_prepare_zymbiote_injection and inject_zymbiote in
# https://github.com/frida/frida-core/blob/02e34c1d665bfde607e56722367103134e0b125e/src/linux/linux-host-session.vala).
# Its data starts with struct ZymbioteContext: char socket_path[64] ("/frida-zymbiote-" and 32 hex digits), then
# payload_base, payload_size, payload_original_protection, process_name, original_setcontext and
# original_set_argv0 (https://github.com/frida/frida-core/blob/a41028792cc784852bf36b527760a1b11db3412f/src/linux/helpers/zymbiote.c).
# Found on the Pixel 6a in every Frida capture and in no other.
FRIDA = "Frida hook"
ZYMBIOTE_MARK = b"/frida-zymbiote-"
HEX_DIGITS = frozenset(b"0123456789abcdef")
SAVED = (("selinux_android_setcontext", 4), ("setArgV0", 5))  # (function, slot after socket_path)


def zymbiote(page: bytes, address: int, regions) -> str:
    """The plain-words finding when ``page`` holds Frida's Zymbiote payload, else "". It must hold the socket name
    and, after it, a payload_base equal to this page's own address (tried with 8-byte and 4-byte pointers), so a
    stray copy of the name is not enough. The two saved functions are named with the file that maps each one."""
    at = page.find(ZYMBIOTE_MARK)
    if at < 0 or len(page) < at + 64 + 6 * 8:
        return ""
    name = page[at + len(ZYMBIOTE_MARK):at + 64]
    if not set(name[:32]) <= HEX_DIGITS or name[32:].strip(b"\0"):
        return ""
    for word in ("<Q", "<I"):
        size = struct.calcsize(word)
        slots = [struct.unpack_from(word, page, at + 64 + i * size)[0] for i in range(6)]
        if slots[0] != address & ~(PAGE - 1):
            continue
        saved = []
        for function, slot in SAVED:
            target = slots[slot]
            files = [r.name for r in regions if r.start <= target < r.end and (r.name or "").startswith("/")]
            saved.append(f"{function} in {files[0]}" if files else
                         f"{function} (its saved address is in no mapped file)")
        return (f"{FRIDA}: Frida's Zygote payload (Zymbiote), which frida-server writes over the end of this "
                f"library's code so that it can hold each new app until Frida lets it run; the page holds its "
                f"socket name {(ZYMBIOTE_MARK + name[:32]).decode('ascii')} and its own address, and "
                f"the originals it saved: {' and '.join(saved)}")
    return ""


def _optional(p, struct_name: str, *fields: str) -> int | None:
    for field in fields:
        try:
            return p.offset(struct_name, field)
        except Exception:  # noqa: BLE001 - try the next name, then report the field as missing
            continue
    return None


class Offsets:
    """The fields this check reads, or the names that are missing."""

    def __init__(self, p):
        self.vm_pgoff = _optional(p, "vm_area_struct", "vm_pgoff")
        self.anon_vma = _optional(p, "vm_area_struct", "anon_vma")
        self.vm_file = _optional(p, "vm_area_struct", "vm_file")
        self.f_mapping = _optional(p, "file", "f_mapping")
        self.root = _optional(p, "anon_vma", "root")
        self.mapping = _optional(p, "page", "mapping")
        self.index = _optional(p, "page", "index", "__folio_index")
        self.compound_head = _optional(p, "page", "compound_head")
        self.missing = [name for name, value in vars(self).items() if value is None]
        # For naming known mechanisms (V4.2b); a missing one leaves copies "not explained", never the check unknown.
        self.f_inode = _optional(p, "file", "f_inode")
        self.mm_flags = _optional(p, "mm_struct", "flags")
        self.ptrace = _optional(p, "task_struct", "ptrace")
        self.uprobe_node = _optional(p, "uprobe", "rb_node")
        self.uprobe_inode = _optional(p, "uprobe", "inode")
        self.uprobe_offset = _optional(p, "uprobe", "offset")


def armed_uprobes(ctx, o: Offsets) -> tuple[set[tuple[int, int]] | None, str]:
    """{(inode, offset in the file)} of every uprobe in uprobes_tree, or None with the reason it was not read."""
    root = (getattr(ctx.p, "symbols", None) or {}).get("uprobes_tree")
    if root is None or None in (o.uprobe_node, o.uprobe_inode, o.uprobe_offset):
        return None, "uprobes_tree or the uprobe layout is not in the profile"
    found, stack, seen = set(), [ctx.u64(root)], set()
    while stack:
        node = stack.pop()
        if not node or node in seen:
            continue
        if len(seen) >= MAX_UPROBES:
            return found, f"the walk stopped at {MAX_UPROBES:,} uprobes"
        seen.add(node)
        uprobe = node - o.uprobe_node
        inode, offset = ctx.u64(uprobe + o.uprobe_inode), ctx.u64(uprobe + o.uprobe_offset)
        if inode is not None and offset is not None:
            found.add((inode, offset))
        stack += [ctx.u64(node + 8), ctx.u64(node + 16)]  # struct rb_node: parent_color, rb_right, rb_left
    return found, ""


def explain(copy_offset: int, inode: int | None, uprobes, traced: bool, marked: bool, frame: int = PAGE) -> str:
    """The known mechanism that explains a private copy, or why it stays not explained."""
    if uprobes and inode is not None and any(i == inode and copy_offset <= off < copy_offset + frame
                                             for i, off in uprobes):
        return UPROBE
    if traced:
        return TRACED
    return MARKED if marked else NOT_EXPLAINED


def _page(ctx, o: Offsets, pfn: int) -> tuple[int, int] | None:
    """(mapping, index) of a page frame, taken from its head page for a compound tail."""
    data = ctx.read_kva(record_va(ctx, pfn), ctx.page_size)
    if data is None:
        return None
    head = struct.unpack_from("<Q", data, o.compound_head)[0]
    if head & 1:
        head_pfn = record_pfn(ctx, head - 1)
        head_data = ctx.read_kva(head - 1, ctx.page_size)
        if head_data is None:
            return None
        mapping = struct.unpack_from("<Q", head_data, o.mapping)[0]
        index = struct.unpack_from("<Q", head_data, o.index)[0] + (pfn - head_pfn)
        return mapping, index
    return struct.unpack_from("<Q", data, o.mapping)[0], struct.unpack_from("<Q", data, o.index)[0]


def _root(ctx, o: Offsets, anon_vma: int) -> int | None:
    return ctx.u64(anon_vma + o.root) if anon_vma else None


def zygote_of(process, by_pid: dict):
    """The nearest ancestor that runs app_process (zygote64, zygote, an app zygote or the WebView zygote), or None.
    Apps run app_process too, because they are forked from it without exec, so the nearest such ancestor is the
    process's own Zygote."""
    seen, current = set(), by_pid.get(getattr(process, "ppid", None))
    while current is not None and current.pid not in seen:
        seen.add(current.pid)
        if (getattr(current, "exe_path", "") or "") in ZYGOTE_FILES:
            return current
        current = by_pid.get(getattr(current, "ppid", None))
    return None


def group_by_zygote(ctx, processes, reader, rows: list[dict]) -> dict:
    """For each consistent copy, whether its Zygote holds the same physical page at that address."""
    by_pid = {p.pid: p for p in processes if p.pid is not None}
    counts = {"inherited": 0, "own": 0, "no_comparison": 0}
    roots: dict[int, int | None] = {}
    for row in rows:
        if row["state"] != COPY:
            continue
        process = by_pid.get(row["pid"])
        zygote = zygote_of(process, by_pid) if process is not None else None
        if zygote is None:
            row["zygote"] = NO_ZYGOTE
        elif 0 < (getattr(process, "start_seconds", None) or 0) < (getattr(zygote, "start_seconds", None) or 0):
            row["zygote"] = OUTLIVED
        else:
            if zygote.pid not in roots:
                roots[zygote.pid] = reader.pgd_pa(zygote)
            pa = ctx.arch.translate(ctx.memory, roots[zygote.pid], row["address"]) if roots[zygote.pid] else None
            row["zygote"] = ZYGOTE_UNMAPPED if pa is None else (INHERITED if pa >> ctx.shift == row["pfn"] else OWN)
            if row["zygote"] == OWN:
                row["zygote_pfn"] = pa >> ctx.shift  # the Zygote's page at this address: the code view's other side
        key = {INHERITED: "inherited", OWN: "own"}.get(row["zygote"], "no_comparison")
        counts[key] += 1
    return counts


def find(ctx, processes, pm, reader, show_paths: bool = False) -> tuple[dict, list[dict]]:
    """(kernel check section, rows) for every executable, private, file-backed region of every address space."""
    o = Offsets(ctx.p)
    if o.missing:
        reason = "the profile has no " + ", ".join(o.missing)
        return {"status": "unknown", "result": f"unknown ({reason})", "summary": f"unknown ({reason})",
                "reason": reason, "indicators": [], "counts": {}}, []
    rows: list[dict] = []
    counts = {"regions": 0, "pages": 0, "copies": 0, "inconsistent": 0, "wrong_file": 0, "unreadable": 0,
              "explained_uprobe": 0, "explained_tracer": 0, "not_explained": 0, "frida_hook": 0}
    uprobes, uprobe_note = armed_uprobes(ctx, o)
    done: set[int] = set()
    for process in processes:
        if not process.mm or process.mm in done:
            continue
        done.add(process.mm)
        ptrace = ctx.u64(process.task + o.ptrace) if o.ptrace is not None and getattr(process, "task", 0) else None
        traced = bool(ptrace is not None and ptrace & PT_PTRACED)
        flags = ctx.u64(process.mm + o.mm_flags) if o.mm_flags is not None else None
        marked = bool(flags is not None and flags >> MMF_HAS_UPROBES & 1)
        regions = [r for r in process.regions if r.vma and r.flags & VM_EXEC and not r.flags & VM_SHARED]
        details = []
        for region in regions:
            data = ctx.read_kva(region.vma, max(o.vm_pgoff, o.anon_vma, o.vm_file) + 8)
            if data is None:
                continue
            file = struct.unpack_from("<Q", data, o.vm_file)[0]
            if not file:
                continue  # anonymous executable memory is  check, not this one
            details.append((region, struct.unpack_from("<Q", data, o.vm_pgoff)[0],
                            struct.unpack_from("<Q", data, o.anon_vma)[0], ctx.u64(file + o.f_mapping),
                            ctx.u64(file + o.f_inode) if o.f_inode is not None else None))
        if not details:
            continue
        counts["regions"] += len(details)
        details.sort(key=lambda item: item[0].start)
        starts = [item[0].start for item in details]
        pgd_pa = reader.pgd_pa(process)
        if pgd_pa is None:
            continue
        frame = ctx.frame  # one page frame of the kernel's own size; vm_pgoff and page->index count in it (V4.12)
        for va, pa, size in ctx.arch.user_mappings(ctx.memory, pgd_pa):
            for step in range(0, size, frame):
                address = va + step
                at = bisect.bisect_right(starts, address) - 1
                if at < 0 or details[at][0].end <= address:
                    continue
                region, pgoff, region_anon, file_mapping, inode = details[at]
                counts["pages"] += 1
                pfn = (pa + step) >> ctx.shift
                record = _page(ctx, o, pfn)
                if record is None:
                    counts["unreadable"] += 1
                    continue
                mapping, index = record
                expected = pgoff + ((address - region.start) >> ctx.shift)
                kind = mapping & 3
                if kind in (1, 3):  # an anonymous page (1) or a KSM-merged one (3) where the file's code was
                    reasons = []
                    if not region_anon:
                        reasons.append("the region has no anon_vma")
                    if kind == 1 and index != expected:
                        reasons.append(f"page index {index} is not the expected {expected}")
                    if kind == 1 and region_anon and _root(ctx, o, mapping - 1) != _root(ctx, o, region_anon):
                        reasons.append("the page's anon_vma has another root than the region's")
                    state = INCONSISTENT if reasons else COPY
                    counts["inconsistent" if reasons else "copies"] += 1
                    why = "" if reasons else explain(expected * frame, inode, uprobes, traced, marked, frame)
                    if why.startswith("not explained") and getattr(ctx, "memory", None) is not None:
                        why = zymbiote(ctx.memory.read(pfn << ctx.shift, frame) or b"", address,
                                       process.regions) or why
                    if why.startswith(FRIDA):
                        counts["frida_hook"] += 1
                    elif why:
                        counts[{UPROBE: "explained_uprobe", TRACED: "explained_tracer"}.get(why, "not_explained")] += 1
                elif kind == 0 and mapping and (mapping != file_mapping or index != expected):
                    reasons = ["page cache of another file" if mapping != file_mapping
                               else f"page cache index {index} is not the expected {expected}"]
                    state = WRONG_FILE
                    counts["wrong_file"] += 1
                else:
                    continue
                if len(rows) < MAX_ROWS:
                    rows.append({"pid": process.pid, "process": process.comm, "file": region.name,
                                 "file_offset": expected * frame, "address": address, "state": state,
                                 "pfn": pfn, "zygote": "",
                                 "ksm": kind == 3, "explanation": why if state == COPY else "",
                                 "reasons": "; ".join(reasons)})
    zygote_counts = group_by_zygote(ctx, processes, reader, rows)
    found = counts["not_explained"] + counts["frida_hook"]
    status = "found an indicator" if found else "none found in what was read"
    summary = (f"{status}: {counts['copies']:,} private copies of file code ({counts['explained_uprobe']:,} explained "
               f"by uprobes, {counts['explained_tracer']:,} by a tracer, {counts['frida_hook']:,} Frida hook, "
               f"{counts['not_explained']:,} not explained), "
               f"{counts['inconsistent']:,} inconsistent "
               f"as copied, {counts['wrong_file']:,} pages from another file or offset, in {counts['regions']:,} "
               f"executable file regions ({counts['pages']:,} resident pages)")
    from .rammap import disclose_path

    indicators = [{"pid": row["pid"], "process": row["process"], "file": disclose_path(row["file"], show_paths),
                   "file_offset": row["file_offset"], "result": row["explanation"]}
                  for row in rows if row["state"] == COPY and row["explanation"].startswith(("not explained", FRIDA))][:200]
    return {"status": status, "result": summary, "summary": summary, "reason": "", "indicators": indicators,
            "counts": counts, "zygote": zygote_counts, "uprobes": {"read": uprobes is not None, "armed": len(uprobes or ()),
                                          "note": uprobe_note},
            "notes": ["A private copy shows that code was written, not who wrote it or why.",
                      "Copies swapped to zram have no page to read and are not counted; a removed uprobe hands "
                      "the file's page back and leaves nothing.",
                      "Inconsistent copies and pages from another file carry the capture trust mark: change "
                      "during the capture, tampering or a reading error can each cause them."]}, rows


def diff_rows(ctx, rows: list[dict], pulled: dict) -> int:
    """each private copy beside the pulled file's bytes at the same offset. Adds ``bytes_differing``,
    ``first_difference`` (offset in the page) and 16 bytes of each side from there (``file_bytes``,
    ``ram_bytes``); a copy whose file was not pulled, or whose page cannot be read, says why. Returns how many
    copies were compared. The last page of a file is compared only up to the file's end."""
    compared = 0
    for row in rows:
        if row["state"] not in (COPY, INCONSISTENT):
            continue
        reference = pulled.get(row["file"])
        if reference is None:
            row["bytes_differing"] = "not compared: the file was not pulled"
            continue
        try:
            with open(reference["local"], "rb") as handle:
                handle.seek(row["file_offset"])
                expected = handle.read(ctx.frame)
        except OSError as error:
            row["bytes_differing"] = f"not compared: the pulled file could not be read ({type(error).__name__})"
            continue
        if not expected:
            row["bytes_differing"] = "not compared: the page is past the end of the pulled file"
            continue
        actual = ctx.memory.read(row["pfn"] << ctx.shift, len(expected))
        if actual is None or len(actual) < len(expected):
            row["bytes_differing"] = "not compared: the copied page is not in the image"
            continue
        differing = [i for i in range(len(expected)) if expected[i] != actual[i]]
        compared += 1
        row["bytes_differing"] = len(differing)
        if differing:
            first = differing[0] & ~3  # arm64 instructions are 4 bytes
            row["first_difference"] = f"{differing[0]:#x}"
            row["file_bytes"], row["ram_bytes"] = expected[first:first + 16].hex(), actual[first:first + 16].hex()
    return compared


WINDOW = 256  # the most bytes of each side kept for one changed page
FROM_FILE = "the pulled file at the same offset"
FROM_ZYGOTE = "the Zygote's page at the same address"


def windows(ctx, rows: list[dict], pulled: dict | None = None) -> int:
    """up to WINDOW bytes of each changed page (``after_hex``, read from RAM) and of what it is compared
    with (``before_hex``): the pulled file at the same offset when there is one, else the Zygote's own page at the
    same address when the Zygote maps another page there. The window starts 64 bytes before the first byte that
    differs (on a 16-byte boundary), or at the page's start. ``before_source`` names the other side, or why there
    is none; ``arch`` is the capture's architecture, so the viewer knows how to show the bytes. Returns how many
    rows got a window. Bytes only: nothing here says what the bytes do."""
    written = 0
    arch = getattr(getattr(ctx, "arch", None), "name", "") or "unknown"
    for row in rows:
        if row["state"] not in (COPY, INCONSISTENT):
            continue
        after = ctx.memory.read(row["pfn"] << ctx.shift, ctx.frame) if ctx.memory is not None else None
        if not after:
            row["before_source"] = "none: the changed page is not in the image"
            continue
        before, source = None, ""
        reference = (pulled or {}).get(row["file"])
        if reference is not None:
            try:
                with open(reference["local"], "rb") as handle:
                    handle.seek(row["file_offset"])
                    before = handle.read(ctx.frame) or None
                source = FROM_FILE if before else "none: the page is past the end of the pulled file"
            except OSError as error:
                source = f"none: the pulled file could not be read ({type(error).__name__})"
        if before is None and row.get("zygote_pfn") is not None:
            before = ctx.memory.read(row["zygote_pfn"] << ctx.shift, ctx.frame) or None
            source = FROM_ZYGOTE if before else "none: the Zygote's page is not in the image"
        if before is None and not source:
            source = "none: the file was not pulled and " + (row.get("zygote") or "the Zygote was not compared")
        start = 0
        if before:
            differing = next((i for i in range(min(len(before), len(after))) if before[i] != after[i]), None)
            if differing is not None:
                start = max(0, min((differing - 64) & ~15, len(after) - WINDOW))
        row.update({"arch": arch, "window_offset": start, "before_source": source,
                    "before_hex": before[start:start + WINDOW].hex() if before else "",
                    "after_hex": after[start:start + WINDOW].hex()})
        written += 1
    return written


WITHHELD = "withheld: looks like PC data (emulator capture)"


def guard_windows(rows: list[dict], kind: str, words=()) -> int:
    """The PC-data guard (hostguard.py) for the code view's windows: unless the capture is a phone, a row whose
    before or after bytes, read as text the way the guard reads it (ASCII, and UTF-16LE once its NULs are removed),
    look like PC data loses both windows and says why in ``before_source``. Returns how many rows were withheld."""
    if kind == "phone":
        return 0
    from .. import hostguard

    withheld = 0
    for row in rows:
        sides = [row.get("before_hex") or "", row.get("after_hex") or ""]
        if any(hostguard.matches(bytes.fromhex(side).decode("latin-1"), words) for side in sides if side):
            row.update({"before_hex": "", "after_hex": "", "before_source": WITHHELD})
            withheld += 1
    return withheld


def csv_rows(rows: list[dict], show_paths: bool):
    from .rammap import disclose_path

    yield ["pid", "process", "file", "file_offset", "state", "ksm", "explanation", "zygote", "reasons", "functions",
           "bytes_differing", "first_difference", "file_bytes", "ram_bytes", "address", "arch", "window_offset",
           "before_source", "before_hex", "after_hex"]
    for row in rows:
        yield [row["pid"], row["process"], disclose_path(row["file"], show_paths), row["file_offset"], row["state"],
               "yes" if row["ksm"] else "no", row["explanation"], row.get("zygote", ""), row["reasons"],
               row.get("functions", ""), row.get("bytes_differing", ""), row.get("first_difference", ""),
               row.get("file_bytes", ""), row.get("ram_bytes", ""), f"{row['address']:#x}" if isinstance(row.get("address"), int) else "", row.get("arch", ""),
               row.get("window_offset", ""), row.get("before_source", ""), row.get("before_hex", ""),
               row.get("after_hex", "")]
