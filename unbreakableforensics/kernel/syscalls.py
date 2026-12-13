"""Kernel integrity indicator: is the system call table pointing where it should?

On arm64 the table is ``const syscall_fn_t sys_call_table[__NR_syscalls]`` in
``arch/arm64/kernel/sys.c`` (Linux v6.1 and v5.15). ``__NR_syscalls`` is 451
on 6.1 and 449 on 5.15. ``compat_sys_call_table`` exists only when the kernel
was built with CONFIG_COMPAT. Kernel text runs from ``_stext`` to ``_etext``.
On Android 5.15 kernels built with Clang CFI an entry may point at a
``*.cfi_jt`` jump-table stub inside kernel text, which is accepted. A real
entry points at the start of a function or stub; an entry in kernel text that
points part-way into one (``symbol+offset``) is a weaker flag.

Each entry is read twice, once from the kernel image's physical copy and once
through the page tables. Each target is classified as kernel text, a loaded
module (flagged), or not explained (flagged). Missing symbols or unreadable
memory give "unknown" with the reason, never a guess.

On x86_64 the table is ``sys_call_table`` in
``arch/x86/entry/syscall_64.c``, one entry per number up to the highest in
``arch/x86/entry/syscalls/syscall_64.tbl`` (ABIs common and 64), so its
length is that number plus one: 449 at v5.15, 451 at v6.1, 454 at v6.6 and
462 at v6.8, read at
https://raw.githubusercontent.com/torvalds/linux/v6.8/arch/x86/entry/syscalls/syscall_64.tbl
(and the same path at v5.15, v6.1 and v6.6). The 32-bit table is
``ia32_sys_call_table`` (syscall_32.tbl, ABI i386: 449, 451, 453 and 462).
Entries are ``__x64_sys_*`` (``__ia32_sys_*`` or ``__ia32_compat_sys_*``).
An x86_64 release with no known length is unknown: the 6.8 capture of
an earlier session holds zero words between the table and the next symbol, which a
gap-based length would read as entries. Since the fix for branch history
injection (Linux 6.9, backported to 6.8.y stable) the kernel calls system
calls through ``x64_sys_call()`` and ``ia32_sys_call()``, compiled switches,
and keeps ``sys_call_table`` only for system call tracing:
https://raw.githubusercontent.com/gregkh/linux/v6.8.12/arch/x86/entry/syscall_64.c
When ``x64_sys_call`` is listed the result says so: a changed entry is still
an indicator, but it would not redirect system calls.

On x86_64 the first bytes of each expected target are also read. After an
optional ENDBR64 (``f3 0f 1e fa``) or its sealed form (``66 0f 1f 00``,
``gen_endbr_poison``), https://raw.githubusercontent.com/torvalds/linux/v6.8/arch/x86/include/asm/ibt.h,
an INT3 (0xCC), CALL rel32 (0xE8) or JMP rel32 (0xE9),
https://raw.githubusercontent.com/torvalds/linux/v6.8/arch/x86/include/asm/text-patching.h,
is reported. INT3 is what a kprobe writes over a probed instruction; a CALL
there is what ftrace writes over the function's 5-byte NOP when the function
is traced (a tracer, a BPF trampoline, a kprobe through ftrace, a live patch)
or a hook; each is a weaker flag with the decoded target. A JMP whose target
is outside kernel text is flagged.

This is an indicator to investigate, not proof of compromise.
"""

from __future__ import annotations

import struct

from . import modules as modules_mod
from .rammap import kernel_release

FOUND = "found an indicator"
NONE_FOUND = "none found in what was read"
UNKNOWN = "unknown"

NOT_PROOF = "This is an indicator to investigate, not proof of compromise."
OWN_KERNEL = "The capture was taken through the captured system's own kernel; a rootkit could have hidden from it."
INSTANT_NOTE = ("The capture was not taken in one instant; a process starting or ending during it can appear "
                "in one view only.")
NO_COMPAT = "no 32-bit table (kernel built without compat)"

KNOWN_LENGTHS = (("6.1.", 451), ("5.15.", 449))
# __NR_compat_syscalls in arch/arm64/include/asm/unistd.h, read at the tags:
# https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/unistd.h (451)
# https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/include/asm/unistd.h (449)
KNOWN_COMPAT_LENGTHS = (("6.1.", 451), ("5.15.", 449))
NOT_ARM64 = "this check is written for arm64 phones"
NO_COMPAT_LENGTH = "32-bit table length not known for this release"
MAX_GAP_ENTRIES = 2048
ENTRY_SIZE = 8
EXPECTED_PREFIXES = ("__arm64_sys_", "__arm64_compat_sys_")
EXPECTED_SUFFIXES = ("ni_syscall", ".cfi_jt")
INSIDE_FUNCTION = "points inside a function, not at its start"
X86_64_LENGTHS = (("6.8.", 462), ("6.6.", 454), ("6.1.", 451), ("5.15.", 449))
X86_32_LENGTHS = (("6.8.", 462), ("6.6.", 453), ("6.1.", 451), ("5.15.", 449))
X86_64_PREFIXES = ("__x64_sys_", "__ia32_sys_", "__ia32_compat_sys_")
X86_NO_LENGTH = "x86_64 table length not known for this release"
X86_SWITCH_NOTE = ("This kernel lists x64_sys_call: it calls 64-bit system calls through that compiled switch, not "
                   "through sys_call_table, which it keeps for system call tracing. A changed table entry is still "
                   "an indicator, but it would not redirect system calls; a change to x64_sys_call itself is not "
                   "checked here.")
X86_NO_IA32 = ("no 32-bit table (this kernel calls 32-bit system calls through ia32_sys_call, a compiled switch, "
               "or was built without 32-bit support)")
ENDBR64 = b"\xf3\x0f\x1e\xfa"
ENDBR_POISON = b"\x66\x0f\x1f\x00"
INT3, CALL32, JMP32 = 0xCC, 0xE8, 0xE9


def expected_length(release: str) -> int | None:
    for prefix, count in KNOWN_LENGTHS:
        if release.startswith(prefix):
            return count
    return None


def expected_compat_length(release: str) -> int | None:
    for prefix, count in KNOWN_COMPAT_LENGTHS:
        if release.startswith(prefix):
            return count
    return None


def _result(status: str, reason: str = "") -> str:
    return f"{status} ({reason})" if reason else status


def _known(table, release: str) -> int | None:
    return next((count for prefix, count in table if release.startswith(prefix)), None)


def _name_is_expected(name: str | None, prefixes=EXPECTED_PREFIXES) -> bool:
    if not name:
        return False
    base = name.split("+0x")[0].split(" [")[0]
    return base.startswith(prefixes) or base.endswith(EXPECTED_SUFFIXES)


def _x86_table_length(release: str, compat: bool):
    known = _known(X86_32_LENGTHS if compat else X86_64_LENGTHS, release)
    if known is None:
        return None, X86_NO_LENGTH
    source = "syscall_32.tbl" if compat else "syscall_64.tbl"
    return known, f"highest number in x86 {source} for Linux {release}, plus one"


def _table_length(profile, symbol: str, address: int, release: str, compat: bool):
    """Return (count, basis) or (None, reason).

    The 32-bit table has no gap fallback: padding after it would be read as
    extra entries and reported as not explained.
    """
    if compat:
        known = expected_compat_length(release)
        if known is None:
            return None, NO_COMPAT_LENGTH
        return known, f"__NR_compat_syscalls for Linux {release}"
    known = expected_length(release)
    if known is not None:
        return known, f"__NR_syscalls for Linux {release}"
    following = [s.address for s in profile.kallsyms.symbols if s.address > address]
    if not following:
        return None, f"release {release} has no known length and no symbol follows {symbol}"
    gap = min(following) - address
    count = gap // ENTRY_SIZE
    if count == 0 or count > MAX_GAP_ENTRIES:
        return None, f"gap to the next symbol after {symbol} is {gap} bytes, which is not a plausible table"
    return count, "gap to the next kallsyms symbol divided by 8"


def _read_copies(profile, ctx, address: int, count: int):
    size = count * ENTRY_SIZE
    try:
        physical = profile.memory.read(profile.image_pa(address), size)
    except (ValueError, KeyError):
        physical = None
    translated = ctx.read_kva(address, size)
    return physical, translated


def _where(target: int, text: tuple[int, int], modules) -> str:
    if text[0] <= target < text[1]:
        return "kernel text"
    for module in modules:
        if module.core_size and module.core_base <= target < module.core_base + module.core_size:
            return f"module {module.name}"
    return "not explained"


def _start(ctx, target: int, text: tuple[int, int], modules, lookup) -> tuple[str, str]:
    """x86_64: (flag, detail) from the first bytes of a target that is an expected function start."""
    data = ctx.read_kva(target, 9)
    if data is None:
        return "", "the first bytes of the function could not be read"
    at = 4 if data[:4] in (ENDBR64, ENDBR_POISON) else 0
    opcode = data[at]
    if opcode == INT3:
        return ("int3 at the start", f"INT3 (0xCC) at +{at}: the byte a kprobe writes over a probed instruction; "
                "a kprobe, a debugger or a hook")
    if opcode not in (CALL32, JMP32):
        return "", ""
    destination = (target + at + 5 + struct.unpack_from("<i", data, at + 1)[0]) & 0xFFFFFFFFFFFFFFFF
    where = _where(destination, text, modules)
    # a nearest symbol outside kernel text and modules would name something the address is not part of
    named = (lookup.name(destination) or "") if where != "not explained" else ""
    to = f"0x{destination:016x} ({where}{', ' + named if named else ''})"
    if opcode == CALL32:
        return ("call at the start", f"CALL at +{at} to {to}: what ftrace writes when the function is traced "
                "(a tracer, a BPF trampoline, a kprobe through ftrace or a live patch), or a hook")
    flag = "jump at the start" if where == "kernel text" else "flagged"
    return flag, f"JMP at +{at} to {to}"


def _classify(target: int, text: tuple[int, int], modules, lookup, prefixes=EXPECTED_PREFIXES):
    """Return (classification, flag, symbol name)."""
    name = lookup.name(target)
    if text[0] <= target < text[1]:
        if _name_is_expected(name, prefixes):
            if "+0x" in (name or ""):
                return "kernel text", INSIDE_FUNCTION, name or ""
            return "kernel text", "", name or ""
        return "kernel text", "unexpected name", name or ""
    where = _where(target, text, modules)
    return where, "flagged", (name or "") if where != "not explained" else ""


def _check_table(profile, ctx, label, symbol, text, modules, lookup, release, compat, x86=False):
    out = {"table": label, "symbol": symbol, "status": UNKNOWN, "reason": "", "length": None,
           "length_basis": "", "copies_differ": False, "differing_entries": [], "rows": [],
           "flagged": 0, "weak_flags": 0, "notes": []}
    address = profile.symbols.get(symbol)
    if address is None:
        if label == "compat":
            out["status"] = "no 32-bit table"
            out["reason"] = X86_NO_IA32 if x86 else NO_COMPAT
        else:
            out["reason"] = f"symbol {symbol} is not in the recovered kallsyms"
        return out
    count, basis = (_x86_table_length(release, compat) if x86
                    else _table_length(profile, symbol, address, release, compat))
    if count is None:
        out["reason"] = basis
        return out
    out["length"], out["length_basis"] = count, basis
    physical, translated = _read_copies(profile, ctx, address, count)
    if physical is None and translated is None:
        out["reason"] = "the table could not be read from either the image or the page tables"
        return out
    if physical is None:
        out["notes"].append("the kernel image copy could not be read; the page-table copy was used")
    if translated is None:
        out["notes"].append("the page-table copy could not be read; the kernel image copy was used")
    used = translated if translated is not None else physical
    for index in range(count):
        target = struct.unpack_from("<Q", used, index * ENTRY_SIZE)[0]
        if physical is not None and translated is not None:
            other = struct.unpack_from("<Q", physical, index * ENTRY_SIZE)[0]
            if other != target:
                out["differing_entries"].append(index)
        classification, flag, name = _classify(target, text, modules, lookup,
                                               X86_64_PREFIXES if x86 else EXPECTED_PREFIXES)
        detail = ""
        if x86 and classification == "kernel text" and not flag:
            flag, detail = _start(ctx, target, text, modules, lookup)
        if flag == "flagged":
            out["flagged"] += 1
        elif flag:
            out["weak_flags"] += 1
        out["rows"].append({"table": label, "index": index, "target": f"0x{target:016x}",
                            "classification": classification, "symbol": name, "flag": flag,
                            "detail": detail})
    out["copies_differ"] = bool(out["differing_entries"])
    out["status"] = FOUND if out["flagged"] else NONE_FOUND
    return out


def check_syscall_table(profile, ctx, modules=None) -> dict:
    """Check sys_call_table (and compat_sys_call_table when present). Never raises for missing data."""
    release = kernel_release(profile)
    result = {"status": UNKNOWN, "reason": "", "release": release, "tables": [],
              "notes": [], "sentences": [NOT_PROOF, OWN_KERNEL]}
    arch_name = getattr(getattr(profile, "arch", None), "name", "arm64")
    x86 = arch_name == "x86_64"
    if arch_name != "arm64" and not x86:
        result["reason"] = NOT_ARM64
        result["summary"] = _result(UNKNOWN, NOT_ARM64)
        for label, symbol in (("native", "sys_call_table"), ("compat", "compat_sys_call_table")):
            result["tables"].append({"table": label, "symbol": symbol, "status": UNKNOWN, "reason": NOT_ARM64,
                                     "rows": [], "flagged": 0, "weak_flags": 0, "copies_differ": False,
                                     "differing_entries": [], "notes": []})
        return result
    stext, etext = profile.symbols.get("_stext"), profile.symbols.get("_etext")
    if stext is None or etext is None or etext <= stext:
        result["reason"] = "_stext or _etext is not in the recovered kallsyms"
        result["summary"] = _result(UNKNOWN, result["reason"])
        result["tables"].append({"table": "native", "symbol": "sys_call_table", "status": UNKNOWN,
                                 "reason": result["reason"], "rows": [], "flagged": 0, "weak_flags": 0,
                                 "copies_differ": False, "differing_entries": [], "notes": []})
        return result
    if modules is None:
        try:
            modules = modules_mod.list_modules(ctx)
        except Exception as error:  # noqa: BLE001 - a failure to list modules is reported, not hidden
            modules = []
            result["notes"].append(f"the module list could not be read ({type(error).__name__}); "
                                   "a target in a module would show as not explained")
    lookup = modules_mod.SymbolLookup(profile.symbols, modules)
    text = (stext, etext)
    native = _check_table(profile, ctx, "native", "sys_call_table", text, modules, lookup, release, False, x86)
    compat = _check_table(profile, ctx, "compat", "ia32_sys_call_table" if x86 else "compat_sys_call_table", text,
                          modules, lookup, release, True, x86)
    if x86 and "x64_sys_call" in profile.symbols:
        result["notes"].append(X86_SWITCH_NOTE)
    result["tables"] = [native, compat]
    real = [t for t in (native, compat) if t["rows"]]
    if any(t["flagged"] for t in real):
        result["status"] = FOUND
    elif native["status"] == UNKNOWN:
        result["reason"] = native["reason"]
    else:
        result["status"] = NONE_FOUND
    parts = [f"{t['table']}: {t['flagged']} flagged, {t['weak_flags']} weaker" for t in real]
    for t in (native, compat):
        if t["copies_differ"]:
            parts.append(f"{t['table']}: the image copy and the page-table copy differ in "
                         f"{len(t['differing_entries'])} entries")
        if t["status"] == "no 32-bit table":
            parts.append(t["reason"])
        elif t["status"] == UNKNOWN:
            parts.append(f"{t['table']}: {_result(UNKNOWN, t['reason'])}")
    if X86_SWITCH_NOTE in result["notes"]:
        parts.append("the kernel calls system calls through x64_sys_call, not this table, so a changed entry would "
                     "not redirect them")
    result["summary"] = _result(result["status"], result["reason"]) + (": " + "; ".join(parts) if parts else "")
    return result


def result_rows(result: dict) -> list[dict]:
    """One row per table entry, plus one row per table that could not be checked, for a CSV."""
    rows = []
    for table in result["tables"]:
        if table["rows"]:
            differing = set(table["differing_entries"])
            for row in table["rows"]:
                rows.append({**row, "copies_differ": "yes" if row["index"] in differing else "no",
                             "detail": row.get("detail", "")})
        else:
            rows.append({"table": table["table"], "index": "", "target": "", "classification": "",
                         "symbol": "", "flag": "", "copies_differ": "",
                         "detail": table.get("reason") or table["status"]})
    return rows
