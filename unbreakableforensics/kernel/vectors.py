"""Kernel integrity indicator: do the arm64 exception vector pointers lead to the kernel's own vectors?

VBAR_EL1, the register that tells each CPU where its exception vectors are,
is a CPU register and is not in a RAM image. What the kernel records in RAM
is checked instead, read from the Linux v6.1 source:

- The vector tables are the symbols ``vectors`` (the full kernel vectors),
  ``__bp_harden_el1_vectors`` (Spectre-BHB variants, one 2 KiB table per
  slot) and ``tramp_vectors`` (the KPTI trampoline tables, one 2 KiB table
  per slot):
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/entry.S#L502
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/entry.S#L807
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/entry.S#L761
- The per-CPU pointer ``this_cpu_vector`` starts as ``vectors``:
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/cpufeature.c#L116
  The Spectre-BHB code sets it to a hardened slot and, without KPTI, writes
  the same value to VBAR_EL1:
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/proton-pack.c#L977
  With KPTI it becomes the trampoline alias ``TRAMP_VALIAS + 2 KiB * slot``,
  otherwise ``__bp_harden_el1_vectors + 2 KiB * slot``; there are three
  hardened slots and a fourth (KPTI) slot, and the KPTI slot is not used
  without KPTI:
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/include/asm/vectors.h#L22
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/include/asm/vectors.h#L62
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/cpufeature.c#L1735
  On every return to user space under KPTI the trampoline loads this
  pointer into VBAR_EL1:
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/entry.S#L725
  At boot each CPU's VBAR_EL1 is set to ``vectors``:
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/head.S#L424
- ``TRAMP_VALIAS`` is a fixmap address that the kernel's page tables map to
  the physical pages from ``__entry_tramp_text_start``:
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/include/asm/fixmap.h#L71
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/mm/mmu.c#L650
  So a trampoline pointer is followed through the page tables and compared
  by physical address.
- A per-CPU variable of CPU n is at its symbol address plus
  ``__per_cpu_offset[n]``, which is set for each possible CPU:
  https://elixir.bootlin.com/linux/v6.1/source/include/linux/percpu-defs.h#L233
  https://elixir.bootlin.com/linux/v6.1/source/include/asm-generic/percpu.h#L19
  https://elixir.bootlin.com/linux/v6.1/source/mm/percpu.c#L3374
  https://elixir.bootlin.com/linux/v6.1/source/drivers/base/arch_numa.c#L144
  The possible CPUs are the bits of ``__cpu_possible_mask`` (an array of
  unsigned longs) below ``nr_cpu_ids``:
  https://elixir.bootlin.com/linux/v6.1/source/kernel/cpu.c#L2606
  https://elixir.bootlin.com/linux/v6.1/source/include/linux/cpumask.h#L19
  https://elixir.bootlin.com/linux/v6.1/source/kernel/smp.c#L1092
- With CONFIG_RELOCATABLE the KPTI trampoline reads ``vectors``,
  ``this_cpu_vector`` and, with SDEI, ``__sdei_asm_handler`` from 64-bit
  words in ``.entry.tramp.rodata``, which the linker script places at
  ``__entry_tramp_text_end``. The first of these is loaded into VBAR_EL1 on
  every exception from user space:
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/entry.S#L639
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/entry.S#L700
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/entry.S#L941
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/vmlinux.lds.S#L113
  These words are checked as a set, so their order is not assumed. They
  exist only with CONFIG_RELOCATABLE, which is taken from the presence of
  ``__relocate_kernel`` (built only with that option, in kernel text):
  https://elixir.bootlin.com/linux/v6.1/source/arch/arm64/kernel/head.S#L705
- Data symbols such as ``this_cpu_vector`` are in kallsyms only when the
  kernel was built with CONFIG_KALLSYMS_ALL:
  https://elixir.bootlin.com/linux/v6.1/source/scripts/kallsyms.c#L285
- A CPU's per-CPU area is read only when its ``__per_cpu_offset`` entry is
  not 0, the address it gives is outside ``__per_cpu_start`` ..
  ``__per_cpu_end`` (when those symbols are listed), and no other possible
  CPU has the same offset. Otherwise the read would land on the per-CPU
  template or another CPU's area (the template always holds ``vectors``),
  so that CPU is unknown with the reason.

Each possible CPU's pointer must be ``vectors``, a hardened slot of
``__bp_harden_el1_vectors``, or an address outside the kernel image
(``_text`` .. ``_end``) that leads through the page tables to a slot of
``tramp_vectors`` (the fixmap alias; the image address of ``tramp_vectors``
itself is never stored). Anything else is an indicator, named with the
nearest symbol and where it points (kernel text, the kernel image, a
module, or not explained). A pointer inside the kernel image or a listed
module's range is an indicator even when it does not translate, since it is
none of the values the kernel writes. Any other pointer that cannot be
followed, or a trampoline comparison that cannot be made, is unknown for
that CPU; a NULL pointer is unknown and named as NULL. Missing symbols or
unreadable memory give "unknown" with the reason, never "none found". The
summary leads with how many CPUs were checked and how many are unknown, and
the result is marked partial when any CPU or the trampoline data is unknown.

The hardened slots and the trampoline alias slots are accepted whether or
not KPTI or the Spectre-BHB mitigation is actually on for this kernel; that
is not checked. A GKI kernel that leaves ``this_cpu_vector`` at ``vectors``
or sets a slot the mitigation code can write is not reported, so there is no
false positive there, but a slot that this kernel's configuration would not
use is also not reported.

The vector code itself is not compared with a clean kernel image here; the
kernel text check does that when --clean-kernel is given (1.11.0 onwards). A rootkit that writes VBAR_EL1
directly and leaves these records alone is not seen by this check.

This is an indicator to investigate, not proof of compromise.
"""

from __future__ import annotations

import struct

from . import modules as modules_mod
from .kread import KernelReader as _Reader
from .rammap import kernel_release
from .releases import LAYOUT_VERIFIED
from .syscalls import FOUND, NONE_FOUND, NOT_ARM64, NOT_PROOF, OWN_KERNEL, UNKNOWN

SLOT = 0x800
HARDENED_SLOTS = 3
TRAMP_SLOTS = 4
MAX_CPUS = 4096
VERIFIED_RELEASE = LAYOUT_VERIFIED  # kernel/releases.py

TRAMP_TEXT_MAX = 0x3000  # the linker script limits the trampoline text to three 4 KiB pages
KNOWN = "known vector table"
INDICATOR = "indicator"
ALIAS = " (through the trampoline alias)"
NOT_FOLLOWED = "does not match a known vector table and could not be followed through the page tables"
CAVEAT = ("VBAR_EL1, the register that holds each CPU's live vector base, is a CPU register and is not in a "
          "RAM image. This check reads what the kernel records instead: each CPU's this_cpu_vector pointer and "
          "the KPTI trampoline's data words. The vector code itself is compared with a clean kernel when "
          "--clean-kernel is given (the kernel text check, 1.11.0 onwards), not by this check, and a rootkit "
          "that writes VBAR_EL1 directly without changing these records is not seen.")
NOT_VERIFIED = ("the per-CPU pointer layout was verified against the Linux 6.1 source only; "
                "this kernel is release {release}")


def _named(symbol: str, delta: int) -> str:
    return f"{symbol}+{delta:#x}" if delta else symbol


def _next_symbol(symbols: dict, address: int) -> int | None:
    """The address of the first kernel symbol after ``address``, which bounds the table that starts there."""
    following = [value for name, value in symbols.items()
                 if value > address and not modules_mod.is_mapping_symbol(name)]
    return min(following) if following else None


def _unknown(reason: str) -> dict:
    return {"status": UNKNOWN, "result": f"unknown ({reason})", "summary": f"unknown ({reason})",
            "reason": reason, "indicators": [], "cpus": [],
            "trampoline_data": {"status": "not checked", "reason": reason, "words": []},
            "notes": [CAVEAT], "caveat": CAVEAT, "sentences": [NOT_PROOF, OWN_KERNEL]}


def _where(target: int, symbols: dict, modules) -> str:
    stext, etext = symbols.get("_stext"), symbols.get("_etext")
    if stext is not None and etext is not None and stext <= target < etext:
        return "kernel text"
    for module in modules:
        if module.core_size and module.core_base <= target < module.core_base + module.core_size:
            return f"module {module.name}"
    start, end = symbols.get("_text"), symbols.get("_end")
    if start is not None and end is not None and start <= target < end:
        return "kernel image (outside the text)"
    return "not explained"


class _Tables:
    """The kernel's own vector tables, each bounded by the next kallsyms symbol."""

    def __init__(self, symbols: dict):
        self.symbols = symbols
        self.vectors = symbols["vectors"]
        self.hardened = symbols.get("__bp_harden_el1_vectors")
        self.hardened_end = _next_symbol(symbols, self.hardened) if self.hardened is not None else None
        self.tramp = symbols.get("tramp_vectors")
        self.tramp_end = _next_symbol(symbols, self.tramp) if self.tramp is not None else None
        self.tramp_text = symbols.get("__entry_tramp_text_start")
        end = symbols.get("__entry_tramp_text_end")
        self.tramp_text_size = (end - self.tramp_text if end is not None and self.tramp_text is not None
                                and end > self.tramp_text else TRAMP_TEXT_MAX)


def _slot(address: int, start: int | None, end: int | None, slots: int) -> int | None:
    """The slot number when ``address`` is the start of one of the first ``slots`` 2 KiB tables at ``start``."""
    if start is None or address < start or (end is not None and address >= end):
        return None
    delta = address - start
    if delta % SLOT or delta // SLOT >= slots:
        return None
    return delta // SLOT


def _image_range(symbols: dict) -> tuple[int, int] | None:
    """The kernel image, ``_text`` .. ``_end``, or the text alone when those are not listed."""
    for low, high in (("_text", "_end"), ("_stext", "_etext")):
        start, end = symbols.get(low), symbols.get(high)
        if start is not None and end is not None and start < end:
            return start, end
    return None


def _in_module(address: int, modules) -> bool:
    return any(module.core_size and module.core_base <= address < module.core_base + module.core_size
               for module in modules)


def _classify(pointer: int, tables: _Tables, reader: _Reader, lookup, modules=()) -> tuple[str, str, str, int]:
    """Return (verdict, symbol, detail, address to place) for one per-CPU vector pointer."""
    name = lookup.name(pointer) or ""
    if pointer == tables.vectors:
        return KNOWN, "vectors", "", pointer
    hardened = tables.hardened
    if hardened is not None and hardened <= pointer and (tables.hardened_end is None
                                                          or pointer < tables.hardened_end):
        if _slot(pointer, hardened, tables.hardened_end, HARDENED_SLOTS) is not None:
            return KNOWN, _named("__bp_harden_el1_vectors", pointer - hardened), "", pointer
        return INDICATOR, name, "not the start of a hardened vector slot", pointer
    if pointer == 0:
        return UNKNOWN, "", "the pointer is NULL (0), which the kernel does not write; it may not have been set", 0
    image = _image_range(tables.symbols)
    if image is not None and image[0] <= pointer < image[1]:
        return (INDICATOR, name, "in the kernel image but not one of the values the kernel writes (vectors, a "
                "hardened slot, or the trampoline alias outside the image)", pointer)
    if _in_module(pointer, modules):
        return INDICATOR, name, "in a module, not one of the values the kernel writes", pointer
    in_tramp_text = (tables.tramp_text is not None
                     and tables.tramp_text <= pointer < tables.tramp_text + tables.tramp_text_size)
    if in_tramp_text:
        return (INDICATOR, name, "the image address of the KPTI trampoline, which the kernel never stores "
                "(it stores the fixmap alias)", pointer)
    pa = reader.kva(pointer)
    if pa is None:
        return UNKNOWN, name, NOT_FOLLOWED, pointer
    if tables.tramp is None:
        return INDICATOR, name, "not one of the kernel's vector tables (no KPTI trampoline in this kernel)", pointer
    if tables.tramp_text is None:
        return UNKNOWN, name, ("could not be compared with the KPTI trampoline: symbol "
                               "__entry_tramp_text_start is not in the recovered kallsyms"), pointer
    try:
        start_pa = reader.profile.image_pa(tables.tramp_text)
    except (ValueError, KeyError, TypeError):
        start_pa = None
    if start_pa is None:
        return UNKNOWN, name, "the physical address of the KPTI trampoline could not be worked out", pointer
    distance = pa - start_pa
    if 0 <= distance < tables.tramp_text_size:
        image_va = tables.tramp_text + distance
        if _slot(image_va, tables.tramp, tables.tramp_end, TRAMP_SLOTS) is not None:
            return KNOWN, _named("tramp_vectors", image_va - tables.tramp) + ALIAS, "", image_va
        return (INDICATOR, (lookup.name(image_va) or f"{image_va:#x}") + ALIAS,
                "not the start of a trampoline vector slot", image_va)
    return INDICATOR, name, "not one of the kernel's vector tables", pointer


def _possible_cpus(symbols: dict, reader: _Reader) -> tuple[list[int] | None, str]:
    for symbol in ("__per_cpu_offset", "nr_cpu_ids", "__cpu_possible_mask"):
        if symbol not in symbols:
            return None, f"symbol {symbol} is not in the recovered kallsyms"
    count = reader.u32(symbols["nr_cpu_ids"], image=True)
    if count is None:
        return None, "nr_cpu_ids could not be read"
    if not 1 <= count <= MAX_CPUS:
        return None, f"nr_cpu_ids is {count}, which is not a plausible CPU count"
    words = (count + 63) // 64
    raw = reader.read(symbols["__cpu_possible_mask"], 8 * words, image=True)
    if raw is None:
        return None, "__cpu_possible_mask could not be read"
    mask = int.from_bytes(raw, "little")
    cpus = [cpu for cpu in range(count) if mask >> cpu & 1]
    if not cpus:
        return None, "__cpu_possible_mask has no CPU set"
    return cpus, ""


def _check_cpus(symbols, reader, lookup, modules, cpus):
    tables = _Tables(symbols)
    rows, indicators = [], []
    offsets = {cpu: reader.u64(symbols["__per_cpu_offset"] + 8 * cpu, image=True) for cpu in cpus}
    sharing: dict[int, list[int]] = {}
    for cpu, offset in offsets.items():
        if offset:
            sharing.setdefault(offset, []).append(cpu)
    template_start, template_end = symbols.get("__per_cpu_start"), symbols.get("__per_cpu_end")
    for cpu in cpus:
        row = {"cpu": cpu, "pointer": "", "verdict": UNKNOWN, "symbol": "", "where": "", "detail": ""}
        rows.append(row)
        offset = offsets[cpu]
        if offset is None:
            row["detail"] = f"__per_cpu_offset[{cpu}] could not be read"
            continue
        if offset == 0:
            row["detail"] = (f"__per_cpu_offset[{cpu}] is 0, so the read would land on the per-CPU template, "
                             "not this CPU's area")
            continue
        others = [other for other in sharing[offset] if other != cpu]
        if others:
            row["detail"] = (f"__per_cpu_offset[{cpu}] is {offset:#x}, shared with CPU "
                             + ", ".join(str(other) for other in others) + ", so it does not give this CPU's own area")
            continue
        address = (symbols["this_cpu_vector"] + offset) & 0xFFFF_FFFF_FFFF_FFFF
        if template_start is not None and template_end is not None and template_start <= address < template_end:
            row["detail"] = (f"this CPU's this_cpu_vector address {address:#x} is inside __per_cpu_start .. "
                             "__per_cpu_end, the per-CPU template, not this CPU's area")
            continue
        pointer = reader.u64(address)
        if pointer is None:
            row["detail"] = f"this CPU's this_cpu_vector at {address:#x} could not be read"
            continue
        row["pointer"] = f"0x{pointer:016x}"
        verdict, name, detail, placed = _classify(pointer, tables, reader, lookup, modules)
        row.update(verdict=verdict, symbol=name, detail=detail)
        if verdict == INDICATOR:
            row["where"] = _where(placed, symbols, modules)
            indicators.append({"part": "per-CPU vector pointer", "cpu": cpu, "target": row["pointer"],
                               "symbol": name, "where": row["where"], "detail": detail})
    return rows, indicators


def _check_trampoline_data(symbols, reader, lookup, modules, release):
    out = {"status": "not checked", "reason": "", "words": []}
    if not release.startswith(VERIFIED_RELEASE):
        out["reason"] = f"the trampoline data layout was verified against Linux 6.1 only (release {release})"
        return out, []
    end = symbols.get("__entry_tramp_text_end")
    if end is None or "tramp_vectors" not in symbols:
        out["reason"] = "no KPTI trampoline symbols (__entry_tramp_text_end, tramp_vectors) in the recovered kallsyms"
        return out, []
    if "__relocate_kernel" not in symbols:
        out["reason"] = ("__relocate_kernel is not in the recovered kallsyms, so the kernel is not shown to be "
                         "relocatable; only a relocatable kernel keeps the trampoline data words")
        return out, []
    expected = [symbols["vectors"], symbols["this_cpu_vector"]]
    if "__sdei_asm_entry_trampoline" in symbols:
        if "__sdei_asm_handler" not in symbols:
            out["status"] = UNKNOWN
            out["reason"] = "SDEI is built in but symbol __sdei_asm_handler is not in the recovered kallsyms"
            return out, []
        expected.append(symbols["__sdei_asm_handler"])
    raw = reader.read(end, 8 * len(expected), image=True)
    if raw is None:
        out["status"] = UNKNOWN
        out["reason"] = f"the trampoline data at {end:#x} could not be read"
        return out, []
    words = list(struct.unpack(f"<{len(expected)}Q", raw))
    out["words"] = [f"0x{word:016x}" for word in words]
    remaining = list(expected)
    stray = []
    for index, word in enumerate(words):
        if word in remaining:
            remaining.remove(word)
        else:
            stray.append((index, word))
    if not stray:
        out["status"] = "matches"
        return out, []
    out["status"] = "does not match"
    indicators = []
    for index, word in stray:
        indicators.append({"part": "trampoline data", "cpu": None, "target": f"0x{word:016x}",
                           "symbol": lookup.name(word) or "", "where": _where(word, symbols, modules),
                           "detail": f"word {index} at __entry_tramp_text_end is not vectors, this_cpu_vector "
                                     "or the SDEI handler"})
    return out, indicators


def _describe(indicator: dict) -> str:
    who = f"CPU {indicator['cpu']}" if indicator["cpu"] is not None else "the trampoline data"
    named = f" ({indicator['symbol']})" if indicator["symbol"] else ""
    return f"{who} points at {indicator['target']}{named}, {indicator['where']}"


def check_exception_vectors(profile, ctx, modules=None) -> dict:
    """Check each CPU's recorded vector pointer and the KPTI trampoline data. Never raises for missing data."""
    arch_name = getattr(getattr(profile, "arch", None), "name", "arm64")
    if arch_name != "arm64":
        return _unknown(NOT_ARM64)
    symbols = getattr(profile, "symbols", None)
    if not isinstance(symbols, dict):
        return _unknown("the profile has no kernel symbols")
    for symbol in ("vectors", "this_cpu_vector"):
        if symbol not in symbols:
            reason = f"symbol {symbol} is not in the recovered kallsyms"
            if symbol == "this_cpu_vector":
                reason += " (it is a data symbol, listed only when the kernel is built with CONFIG_KALLSYMS_ALL)"
            return _unknown(reason)
    reader = _Reader(profile, ctx)
    cpus, reason = _possible_cpus(symbols, reader)
    if cpus is None:
        return _unknown(reason)
    notes = [CAVEAT]
    release = kernel_release(profile)
    if not release.startswith(VERIFIED_RELEASE):
        notes.append(NOT_VERIFIED.format(release=release or "unknown"))
    if modules is None:
        try:
            modules = modules_mod.list_modules(ctx)
        except Exception as error:  # noqa: BLE001 - a failure to list modules is reported, not hidden
            modules = []
            notes.append(f"the module list could not be read ({type(error).__name__}); "
                         "a target in a module would show as not explained")
    lookup = modules_mod.SymbolLookup(symbols, modules)
    rows, indicators = _check_cpus(symbols, reader, lookup, modules, cpus)
    tramp, tramp_indicators = _check_trampoline_data(symbols, reader, lookup, modules, release)
    indicators += tramp_indicators
    unknown_rows = [row for row in rows if row["verdict"] == UNKNOWN]
    for row in unknown_rows:
        notes.append(f"CPU {row['cpu']}: unknown ({row['detail']})")
    if tramp["status"] in (UNKNOWN, "not checked") and tramp["reason"]:
        notes.append(f"trampoline data: {tramp['status']} ({tramp['reason']})")
    tramp_unknown = 1 if tramp["status"] == UNKNOWN else 0
    flagged = sum(1 for row in rows if row["verdict"] == INDICATOR)
    checked = len(rows) - len(unknown_rows)
    counts = {"cpus_possible": len(rows), "cpus_checked": checked, "cpus_unknown": len(unknown_rows),
              "cpus_known_table": checked - flagged, "cpus_indicator": flagged,
              "trampoline_unknown": tramp_unknown}
    partial = bool(unknown_rows) or bool(tramp_unknown)
    result = {"status": UNKNOWN, "reason": "", "release": release, "indicators": indicators, "cpus": rows,
              "trampoline_data": tramp, "notes": notes, "caveat": CAVEAT, "sentences": [NOT_PROOF, OWN_KERNEL],
              "partial": partial, "counts": counts}
    scope = f"{checked} of {len(rows)} CPUs checked; {len(unknown_rows)} unknown"
    if indicators:
        result["status"] = FOUND
        text = f"{FOUND} ({scope}): " + "; ".join(_describe(i) for i in indicators)
    elif not checked:
        result["reason"] = "the vector pointer of every CPU could not be read or followed"
        text = f"{UNKNOWN} ({result['reason']}; {scope})"
    else:
        result["status"] = NONE_FOUND
        text = (f"{NONE_FOUND} ({scope}): {checked - flagged} CPUs point at a known vector table; "
                f"trampoline data: {tramp['status']}")
    if partial and result["status"] != UNKNOWN:
        parts = []
        if unknown_rows:
            parts.append(f"{len(unknown_rows)} CPUs unknown")
        if tramp_unknown:
            parts.append("trampoline data unknown")
        text += f"; partial: {' and '.join(parts)}, so an indicator there would not be seen"
    result["layout_verified"] = release.startswith(VERIFIED_RELEASE)
    if not result["layout_verified"] and result["status"] != UNKNOWN:
        text += "; not verified: " + NOT_VERIFIED.format(release=release or "unknown")
    result["result"] = result["summary"] = text
    return result
