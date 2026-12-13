"""Kernel integrity indicators for loaded modules.

Two checks, both reading only what ram-map has already recovered.

Module memory with no module. ``module_alloc`` (Linux v6.1 and v5.15) takes
module code and data from vmalloc space, and every loaded module's
``core_layout.base`` is the start of one such area. An area made by the
module allocator that starts at no listed module's ``core_base`` is not
explained: the module may have been unlinked from the ``modules`` list. The
"BPF programs" group is excluded on purpose and is said so in the result,
because an eBPF-based capture tool such as LEMON puts programs there.

Each such area is described further, with no change to the judgement: the
address of the code that asked for it (``vm_struct.caller``), the nearest
kernel symbol and the offset from it, the number of matched areas (areas that
start at a listed module's core or init base) with the same caller, and the
page count. On arm64 ``module_alloc`` passes its own return address as the
caller, so the caller is the call site in ``move_module``, which calls
``module_alloc`` once for a module's core area and once for its init area
(sources in ``_unmatched_row``). An area whose caller many matched core areas
share came from the core call site. That says where it was allocated; it does
not explain it.

Baseline comparison. A baseline is a JSON file ``{"btf_sha256": ..., "modules":
{name: size}}`` written by ``ram-map --write-module-baseline`` from a capture
of the same phone and build. A module that the baseline does not list, or one
whose size differs, is an indicator. A baseline module that is not loaded is
a note only, because vendor modules load on demand. A baseline made on
another build (a different BTF hash) is refused. KernelSU's module is named as
a root tool, not shown as unknown.

Page arrays of other module areas. ``__vmalloc_area_node`` allocates the
pointer array ``area->pages`` with a nested ``__vmalloc_node`` when it is
larger than one page, and passes the outer area's ``area->caller`` on, so
the array is a vmalloc area of its own with the same caller (sources in
``_page_array_owner``). On the Pixel 6a and the OnePlus 11 the module-group
areas that start at no listed module are exactly such arrays. An unmatched
area is therefore reported as explained, kind "page array of another module
area", only when its 8-byte slots, read from the image, equal in order the
page-pointer list of another module-group area with the same caller, with
zero slots only after the last page. Anything else, and an area that cannot be
read, stays "module memory with no module (not explained)".

These are indicators to investigate, not proof of compromise.
"""

from __future__ import annotations

import collections
import struct

from . import modules as modules_mod
from . import syscalls as syscalls_mod
from . import vmalloc
from .syscalls import FOUND, NONE_FOUND, NOT_PROOF, OWN_KERNEL, UNKNOWN
from .. import jsonfile

MODULE_GROUP = "module code and data"
BPF_GROUP = "BPF programs"
BPF_EXCLUSION = ("areas in the \"BPF programs\" group are excluded on purpose, because an eBPF-based capture "
                 "tool such as LEMON puts programs there")
FOOTPRINT = "acquisition tool footprint (expected)"
# LiME loads as a module named lime (https://github.com/504ensicsLabs/LiME, src/Makefile: obj-m := lime.o). Any module
# can take the name, so the name alone is not evidence (review of 13 December 2026, point 5). A module
# named lime is the acquisition tool footprint only when its own symbol table holds LiME's functions
# write_lime_header (https://raw.githubusercontent.com/504ensicsLabs/LiME/master/src/main.c) and setup_disk or
# setup_tcp (https://raw.githubusercontent.com/504ensicsLabs/LiME/master/src/disk.c,
# https://raw.githubusercontent.com/504ensicsLabs/LiME/master/src/tcp.c). Otherwise it is "worth a look".
KNOWN_TOOLS = {"kernelsu": "KernelSU, a root tool",
               "lime": "LiME, the memory capture module, by its name only"}
LIME_FOOTPRINT = (f"{FOOTPRINT}: LiME, the memory capture module (its name, and its own functions "
                  "write_lime_header and setup_disk or setup_tcp)")
WORTH_A_LOOK = "worth a look"
# The module's own functions, from its symbol table, not kernel symbols looked up in the profile.
LIME_CORE = frozenset({"write_lime_header"})
LIME_SETUP = frozenset({"setup_disk", "setup_tcp"})
LIME_NAME_ONLY = ("it is named lime, as LiME's capture module is, but its own symbol table does not hold LiME's "
                  "functions (write_lime_header, and setup_disk or setup_tcp), and the name alone is not evidence")


def _is_lime(module) -> bool:
    """True when a module named lime holds LiME's own functions in its symbol table."""
    names = {name for _value, _size, name in module.symbols}
    return module.name.lower() == "lime" and LIME_CORE <= names and bool(names & LIME_SETUP)


def tool_label(module) -> str:
    """The known-tool label of a module, with LiME's footprint label only when its functions are there."""
    return LIME_FOOTPRINT if _is_lime(module) else KNOWN_TOOLS.get(module.name.lower(), "")
NOT_GIVEN = "not given"
INSTANT_NOTE = syscalls_mod.INSTANT_NOTE
PAGE_ARRAY_KIND = "page array of another module area"
PAGE_SIZE = 4096


def _unknown(reason: str, **extra) -> dict:
    return {"status": UNKNOWN, "result": f"unknown ({reason})", "summary": f"unknown ({reason})",
            "reason": reason, "indicators": [], "notes": [], "sentences": [NOT_PROOF, OWN_KERNEL], **extra}


def check_module_memory(areas, modules, vm_notes: dict | None = None, modules_known: bool = True,
                        reader=None, vmemmap_base: int | None = None, page_bytes: int = PAGE_SIZE) -> dict:
    """Module-allocator areas that start at no listed module's base.

    ``reader(address, length)`` returns the bytes at a kernel virtual address or None, and ``vmemmap_base`` is where
    the page records start; with either missing no area can be explained as a page array."""
    if not modules_known:
        return _unknown("symbol modules is not in the recovered kallsyms")
    if vm_notes is not None and not vm_notes.get("supported"):
        return _unknown(vm_notes.get("reason") or "the vmalloc areas could not be listed")
    if not getattr(modules, "complete", True):
        return _unknown(getattr(modules, "incomplete_reason", "") or "the module list did not return to its head")
    unreadable = [module.name for module in modules if not module.core_base]
    if unreadable:
        return _unknown(f"module {unreadable[0]} has a core base of 0, so module areas cannot be matched"
                        + (f" ({len(unreadable)} such modules)" if len(unreadable) > 1 else ""))
    core_bases = {module.core_base for module in modules if module.core_base}
    init_bases = {getattr(module, "init_base", 0) for module in modules if getattr(module, "init_base", 0)}
    # From Linux 6.4 every memory type of a module is its own allocation (kernel/modules.py).
    for module in modules:
        for kind, base, _size in getattr(module, "regions", []):
            if kind in modules_mod.CORE_TYPES:
                core_bases.add(base)
            elif kind in modules_mod.INIT_TYPES:
                init_bases.add(base)
    bases = core_bases | init_bases
    unmatched = []
    group_areas = []
    matched_core: collections.Counter = collections.Counter()
    matched_init: collections.Counter = collections.Counter()
    checked = excluded = 0
    for area in areas:
        group = vmalloc.caller_group(area.caller)
        if group == BPF_GROUP:
            excluded += 1
        elif group == MODULE_GROUP:
            checked += 1
            group_areas.append(area)
            if area.start not in bases:
                unmatched.append(area)
            elif area.start in core_bases:
                matched_core[area.caller] += 1
            else:
                matched_init[area.caller] += 1
    indicators, explained = [], []
    for area in unmatched:
        owner = _page_array_owner(area, group_areas, reader, vmemmap_base, page_bytes)
        if owner is None:
            indicators.append(_unmatched_row(area, matched_core[area.caller], matched_init[area.caller]))
        else:
            explained.append(_page_array_row(area, *owner))
    if checked == 0 and modules:
        return _unknown(f"no module-allocator areas were found although {len(modules)} modules are loaded")
    status = FOUND if indicators else NONE_FOUND
    text = (f"{status}: {len(indicators)} of {checked} module-allocator areas start at no listed module; "
            f"{excluded} in the BPF programs group excluded")
    if explained:
        text += (f"; {len(explained)} more {'is a page array' if len(explained) == 1 else 'are page arrays'} "
                 f"of other module areas (explained)")
    result = {"status": status, "result": text, "summary": text, "reason": "", "indicators": indicators,
              "notes": [BPF_EXCLUSION, INSTANT_NOTE], "areas_checked": checked, "bpf_areas_excluded": excluded,
              "sentences": [NOT_PROOF, OWN_KERNEL]}
    if explained:
        result["explained"] = explained
    return result


def _page_array_owner(area, group_areas, reader, vmemmap_base, page_bytes: int = PAGE_SIZE):
    """(owner area, slots matched) when ``area`` is the page-pointer array of another module-group area.

    Cause, from the kernel source. __vmalloc_area_node sets array_size to nr_small_pages * sizeof(struct page *)
    and, "if (array_size > PAGE_SIZE)", allocates area->pages with __vmalloc_node(array_size, 1, nested_gfp,
    node, area->caller), so the array is a vmalloc area of its own whose caller is the outer area's caller:
    Linux v6.1 mm/vmalloc.c lines 3019 and 3024 to 3027,
    https://raw.githubusercontent.com/torvalds/linux/v6.1/mm/vmalloc.c
    Linux v5.15 mm/vmalloc.c lines 2896 and 2901 to 2904,
    https://raw.githubusercontent.com/torvalds/linux/v5.15/mm/vmalloc.c
    The array holds struct page pointers in order, zero past the last page (the allocation is __GFP_ZERO).
    The slots are compared with the owner's full page list; anything else returns None."""
    if reader is None or vmemmap_base is None or not area.pages:
        return None
    length = len(area.pages) * page_bytes  # one page frame of the kernel's own size per entry
    try:
        raw = reader(area.start, length)
    except Exception:  # noqa: BLE001 - an unreadable area stays an indicator
        return None
    if raw is None or len(raw) != length:
        return None
    slots = struct.unpack(f"<{length // 8}Q", raw)
    for owner in group_areas:
        if (owner is area or owner.start == area.start or owner.caller != area.caller
                or owner.caller_address != area.caller_address or not owner.pages
                or len(owner.pages) > len(slots)):
            continue
        count = len(owner.pages)
        expected = [vmemmap_base + frame * 64 for frame in owner.pages]
        if list(slots[:count]) == expected and not any(slots[count:]):
            return owner, count
    return None


def _page_array_row(area, owner, matched: int) -> dict:
    """One explained area: the page array of ``owner``."""
    pages = len(area.pages)
    detail = (f"{area.start:#x} to {area.end:#x}, {pages} page{'' if pages == 1 else 's'}, holds the page-pointer "
              f"array of the module-group area {owner.start:#x} to {owner.end:#x} ({len(owner.pages)} pages): "
              f"{matched} slots match its page list in order and the rest are zero; same caller {area.caller}")
    return {"kind": PAGE_ARRAY_KIND, "start": f"{area.start:#x}", "end": f"{area.end:#x}", "caller": area.caller,
            "pages": pages, "owner_start": f"{owner.start:#x}", "owner_end": f"{owner.end:#x}",
            "owner_pages": len(owner.pages), "slots_matched": matched, "detail": detail}


def caller_parts(caller: str) -> tuple[str, str]:
    """(nearest symbol, offset) of a caller named like "load_module+0x1010"; ("", "") when it has no name.

    A module symbol keeps its " [module]" suffix in the symbol part. The offset is "0x0" for a caller at the
    symbol's start."""
    text = (caller or "").strip()
    if not text or text == "unknown" or text.startswith("0x"):
        return "", ""
    name, _, owner = text.partition(" ")
    symbol, _, offset = name.partition("+")
    return symbol + (f" {owner}" if owner else ""), offset or "0x0"


def _unmatched_row(area, same_core: int, same_init: int) -> dict:
    """One "module memory with no module" indicator, described; the judgement does not change.

    The caller is vm_struct.caller. On arm64 module_alloc passes __builtin_return_address(0) to
    __vmalloc_node_range (arch/arm64/kernel/module.c lines 40 to 42 in android14-6.1,
    https://android.googlesource.com/kernel/common/+/refs/heads/android14-6.1/arch/arm64/kernel/module.c#40),
    so the caller is the place in move_module that called module_alloc. move_module calls it once for the
    core area (kernel/module/main.c line 2177) and once for the init area (line 2191):
    https://android.googlesource.com/kernel/common/+/refs/heads/android14-6.1/kernel/module/main.c#2177
    Counting the matched core and init areas that share the caller says which of the two call sites made
    this area. It does not say why no listed module starts there."""
    symbol, offset = caller_parts(area.caller)
    address = getattr(area, "caller_address", 0) or 0
    shown_address = f"{address:#x}" if address else "unknown"
    pages = len(area.pages)
    named = f"{symbol}+{offset}" if symbol else "no symbol"
    same = same_core + same_init
    detail = (f"{area.start:#x} to {area.end:#x}, {pages} page{'' if pages == 1 else 's'}, allocated by the code "
              f"at {shown_address} ({named}); {same} matched module area{'' if same == 1 else 's'} "
              f"{'shares' if same == 1 else 'share'} this caller ({same_core} at a module's core base, "
              f"{same_init} at a module's init base)")
    return {"kind": "module memory with no module (not explained)", "start": f"{area.start:#x}",
            "end": f"{area.end:#x}", "caller": area.caller, "caller_address": shown_address,
            "caller_symbol": symbol or "unknown", "caller_offset": offset or "unknown",
            "matched_areas_same_caller": same, "matched_core_areas_same_caller": same_core,
            "matched_init_areas_same_caller": same_init, "pages": pages, "detail": detail}


def baseline_document(modules, btf_sha256: str) -> dict:
    """The current module list as a baseline."""
    return {"btf_sha256": btf_sha256, "modules": {module.name: module.core_size for module in modules}}


def read_baseline(path) -> dict:
    """Read a baseline file; ValueError with the reason when it is not usable."""
    try:
        with open(path, encoding="utf-8") as handle:
            document = jsonfile.load(handle)
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"cannot read the module baseline: {error}") from None
    problem = _baseline_problem(document)
    if problem:
        raise ValueError(problem)
    return document


def _baseline_problem(document) -> str:
    if not isinstance(document, dict) or not isinstance(document.get("modules"), dict):
        return "the module baseline is not a JSON object with a modules table"
    if not isinstance(document.get("btf_sha256"), str):
        return "the module baseline has no btf_sha256"
    if not all(isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
               for k, v in document["modules"].items()):
        return "the module baseline's modules table is not name to size"
    return ""


def compare_baseline(modules, baseline, btf_sha256: str | None = None) -> dict:
    """Compare loaded modules with a baseline made from a capture of the same build."""
    problem = _baseline_problem(baseline)
    if problem:
        return _unknown(f"baseline refused: {problem}", refused=True)
    if not btf_sha256:
        return _unknown("baseline refused: the profile's BTF hash is not known", refused=True)
    if baseline["btf_sha256"] != btf_sha256:
        return _unknown("baseline refused: it was made on a different build (the BTF hash differs)", refused=True)
    known = baseline["modules"]
    indicators, notes, loaded, expected = [], [], set(), []
    for module in modules:
        loaded.add(module.name)
        label = tool_label(module)
        if module.name not in known and label.startswith(FOOTPRINT):
            expected.append({"module": module.name, "size": module.core_size, "label": label})
            notes.append(f"{module.name} is not in the baseline; {label}; not an indicator")
        elif module.name not in known:
            detail = f"{module.name} is not in the baseline"
            row = {"kind": "module not in the baseline", "module": module.name, "size": module.core_size,
                   "baseline_size": None, "known_tool": label}
            if module.name.lower() == "lime":
                detail += f"; {LIME_NAME_ONLY}"
                row["label"] = WORTH_A_LOOK
            elif label:
                detail += f"; it is {label}"
            row["detail"] = detail
            indicators.append(row)
        elif known[module.name] != module.core_size:
            indicators.append({"kind": "module size differs from the baseline", "module": module.name,
                               "size": module.core_size, "baseline_size": known[module.name], "known_tool": label or "",
                               "detail": f"{module.name} is {module.core_size} bytes, the baseline has {known[module.name]}"})
    for name in sorted(set(known) - loaded):
        notes.append(f"baseline module {name} is not loaded (vendor modules load on demand); not an indicator")
    status = FOUND if indicators else NONE_FOUND
    text = f"{status}: {len(indicators)} differ from the baseline; {len(known)} baseline modules, {len(loaded)} loaded"
    return {"status": status, "result": text, "summary": text, "reason": "", "indicators": indicators,
            "expected": expected, "notes": notes, "sentences": [NOT_PROOF, OWN_KERNEL]}


def check_modules(areas, modules, vm_notes, modules_known: bool, baseline=None,
                  btf_sha256: str | None = None, reader=None, vmemmap_base: int | None = None,
                  page_bytes: int = PAGE_SIZE) -> dict:
    """Both module checks as one section."""
    memory = check_module_memory(areas, modules, vm_notes, modules_known, reader, vmemmap_base, page_bytes)
    if baseline is None:
        compared = {"status": NOT_GIVEN, "result": NOT_GIVEN, "indicators": [], "notes": []}
    else:
        compared = compare_baseline(modules, baseline, btf_sha256)
    parts = (memory, compared)
    if any(part["status"] == FOUND for part in parts):
        status = FOUND
    elif any(part["status"] == NONE_FOUND for part in parts):
        status = NONE_FOUND
    else:
        status = UNKNOWN
    if status == UNKNOWN:
        reason = memory.get("reason", "")
        text = f"unknown ({reason})"
    else:
        text = f"{status}: memory: {memory['result']}"
        if compared["status"] != NOT_GIVEN:
            text += f"; baseline: {compared['result']}"
        else:
            text += "; no baseline given"
    tools = [{"module": m.name, "label": tool_label(m)} for m in modules if m.name.lower() in KNOWN_TOOLS]
    return {"status": status, "result": text, "summary": text,
            "reason": memory.get("reason", "") if status == UNKNOWN else "",
            "memory": memory, "baseline": compared, "known_tools": tools, "modules_loaded": len(modules),
            "sentences": [NOT_PROOF, OWN_KERNEL]}
