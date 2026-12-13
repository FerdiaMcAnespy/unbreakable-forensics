"""Predict the kernel's alternative patching of its own text, from the clean file's records.

Stage 3. Every
fact below was read in Linux v6.1; the Android tag android14-6.1-2025-02_r5
has the same arch/arm64/kernel/alternative.c, arch/arm64/lib/insn.c and
arch/arm64/include/asm/insn.h byte for byte (compared on 30 November 2026).

Record (clean file): ``__alt_instructions .. __alt_instructions_end``, 12-byte
``struct alt_instr { s32 orig_offset; s32 alt_offset; u16 cpufeature; u8
orig_len; u8 alt_len; }``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/alternative.h,
lines 13 to 19); both offsets are relative to their own field
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/alternative.c,
lines 23 to 25). Bit 15 of ``cpufeature`` (ARM64_CB_BIT) marks a callback
entry; the capability is the other bits (alternative.c lines 27 to 28;
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/alternative-macros.h,
lines 15 to 16). A callback entry's ``alt_offset`` points to the callback and
its ``alt_len`` is 0 (alternative-macros.h lines 33 to 38 and 73 to 83).

Which entries ran (alternative.c lines 142 to 197): an entry is applied when
its capability is in the pass's mask and ``cpus_have_cap`` holds (lines 154 to
158); the boot pass uses ``boot_capabilities`` and the system-wide pass its
complement (lines 242 and 276); after each pass on the kernel image
``applied_alternatives |= mask; applied_alternatives &= cpu_hwcaps`` (lines
192 to 195). ``applied_alternatives`` is a static bitmap (line 33) and
``cpu_hwcaps`` a global one
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/cpufeature.c,
line 107). Both are read from the capture by kallsyms name. Because of the
``&=`` every applied bit must also be set in ``cpu_hwcaps``; if one is not,
the two records disagree and nothing is predicted. A capability bit decides
its entries only when the bitmap read is long enough to hold it.

The bitmap's length is the reference's symbol size where there is one, else
the gap to the next kallsyms name, which can take in a neighbouring variable
that has no name of its own. So only bits 0 to the highest capability number
in the clean file's ``__alt_instructions`` are checked against ``cpu_hwcaps``
(``ARM64_NCAPS`` is not read from the build); the basis says so.

The vDSO pass: ``apply_alternatives_all`` first calls
``apply_alternatives_vdso`` (alternative.c line 259), which runs
``__apply_alternatives`` over the vDSO's own table with every capability in
the mask (lines 207 and 220) and ``is_module`` false, so its
``applied_alternatives |= mask; applied_alternatives &= cpu_hwcaps`` (lines
192 to 195) leaves ``applied_alternatives`` equal to ``cpu_hwcaps`` as it was
then. The bitmap therefore records which capabilities the CPU had when the
system-wide pass ran, not which entries each kernel pass applied: a boot
capability first set in ``cpu_hwcaps`` after the boot pass would read as
applied although the boot pass (lines 276 to 277) did not patch its entries.
Boot capabilities are detected on the boot CPU before that pass, so this is
not expected; it is not checked here.

Rule for an ordinary entry whose bit is set (``patch_alternative`` and
``get_alt_insn``, lines 59 to 117): ``BUG_ON(alt_len != orig_len)`` (line
163), then for each of ``orig_len / 4`` words the replacement word ``r`` at
``repl + 4i`` (as it is in memory at that time, so after relocation and the
dynamic SCS rewrite) is copied to ``orig + 4i``, except that

- a branch with an immediate (B, BL, CBZ, CBNZ, TBZ, TBNZ, B.cond;
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/lib/insn.c,
  lines 71 to 77; masks in
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/insn.h,
  lines 399 to 405) whose target lies outside ``[repl, repl + alt_len]`` is
  re-encoded for the new place. Both ends are inclusive (alternative.c line
  54), so a branch to exactly ``repl + alt_len`` is kept as compiled. The
  offset is decoded and encoded as ``aarch64_get_branch_offset`` and
  ``aarch64_set_branch_offset`` do (insn.c lines 1371 to 1416), the encoding
  masking the offset to the field without a range check (insn.c lines 197 to
  231);
- an ADRP (mask 0x9F000000, value 0x90000000, insn.h line 330) is re-encoded
  so that it still reaches the same 4 KiB page (alternative.c lines 80 to 92;
  insn.c lines 1418 to 1429; the 21-bit immediate is read unsigned, shifted
  by 12 and kept as a signed 32-bit value, insn.c lines 173 to 195);
- another instruction that uses a PC-relative literal (LDR literal, LDRSW
  literal, PRFM literal, ADR; insn.c lines 79 to 87, insn.h lines 329, 332,
  349, 350 and 437) makes the kernel BUG (alternative.c lines 93 to 98), so a
  booted kernel cannot have applied it: the entry's record is unavailable.

Callbacks (alternative.c lines 169 to 174): named by resolving the callback
address against the reference's symbols, and every name in the build's own
table is listed with its count. The callbacks whose output the capture's
records decide are predicted by ``altcallbacks`` (stage 4: ``alt_cb_patch_nops``,
the Spectre-BHB callbacks, the SMCCC conduit, ``kasan_hw_tags_enable``,
``kvm_get_kimage_voffset`` and ``kvm_compute_final_ctr_el0``), from the
site's words as the predicted image holds them before the pass; where a
record they need cannot be read the site is "record unavailable". An applied
callback of any other name is "callback not modelled", with the reason; a
callback whose capability is clear did not run, so its site is predicted
unchanged.

Linux 5.15 (the OnePlus 11's android13-5.15 kernel; read in Linux v5.15 and
in the stable tag v5.15.197,
https://raw.githubusercontent.com/gregkh/linux/v5.15.197/arch/arm64/kernel/alternative.c,
on 3 December 2026). The entry layout and ``patch_alternative`` and
``get_alt_insn`` are the same as at v6.1 (alternative.c at v5.15 lines 20
to 22 and 53 to 111). Three things differ:

- a callback entry is marked by the capability number ``ARM64_CB_PATCH``,
  not by bit 15, and runs unconditionally (``callback_marking`` below);
- ``ARM64_CB_PATCH`` is never in ``boot_capabilities`` (only boot-scope
  capabilities are set there,
  https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/kernel/cpufeature.c,
  lines 107 to 108 and 2567), so every callback runs in the system-wide pass
  (alternative.c lines 212 to 218), as the ``ARM64_ALWAYS_SYSTEM``
  callbacks of v6.1 do;
- there is no vDSO pass. The boot pass and the system-wide pass between
  them cover every capability below ``ARM64_NCAPS`` (lines 212 to 218 and
  247), so after the second ``applied_alternatives |= mask;
  applied_alternatives &= cpu_hwcaps`` (lines 188 to 191) the bitmap again
  equals ``cpu_hwcaps`` as it was then, and the rule above holds unchanged.

The callback bodies that ``altcallbacks`` models were compared between
v5.15.197 and v6.1 on 3 December 2026: the Spectre-BHB callbacks,
``smccc_patch_fw_mitigation_conduit``, ``kvm_get_kimage_voffset`` and
``kvm_compute_final_ctr_el0`` are the same; ``spectre_bhb_patch_loop_iter``
writes the static ``max_bhb_k`` directly (proton-pack.c at v5.15.197, lines
978 and 1133 to 1150), the value ``spectre_bhb_loop_affected(SCOPE_SYSTEM)``
returns at v6.1, which the model reads under the name ``max_bhb_k``;
``kvm_update_va_mask`` tests ``has_vhe()`` instead of
``cpus_have_cap(ARM64_HAS_VIRT_HOST_EXTN)``, which the model does not read
(it decides from the layout records). ``alt_cb_patch_nops`` and
``kasan_hw_tags_enable`` do not exist in v5.15. A vendor kernel may add
callbacks of other names; each stays "callback not modelled".

Overlapping applied sites would depend on which of the two passes wrote
last; that order is not modelled, so such entries are "record unavailable".
The vDSO's own alternatives and module alternatives are outside kernel text.
"""

from __future__ import annotations

import struct

from . import altcallbacks
from .textmech import CALLBACK, DISAGREE, UNAVAILABLE, WORD, Prediction, word_offsets

NAME = "alternatives"
ENTRY = 12
CB_BIT = 0x8000
NOP = 0xD503201F
BITMAP_READ_CAP = 256      # bytes; ARM64_NCAPS is far below 2048 capabilities
PATCH_NOPS = "alt_cb_patch_nops"


# ---- instruction helpers, as arch/arm64/lib/insn.c at v6.1 ----

def _is(word: int, mask: int, value: int) -> bool:
    return word & mask == value


def is_b_or_bl(word: int) -> bool:
    return _is(word, 0xFC000000, 0x14000000) or _is(word, 0xFC000000, 0x94000000)


def is_imm19_branch(word: int) -> bool:
    """CBZ, CBNZ (mask 0x7F000000) or B.cond (mask 0xFF000010)."""
    return (_is(word, 0x7F000000, 0x34000000) or _is(word, 0x7F000000, 0x35000000)
            or _is(word, 0xFF000010, 0x54000000))


def is_imm14_branch(word: int) -> bool:
    """TBZ or TBNZ (mask 0x7F000000)."""
    return _is(word, 0x7F000000, 0x36000000) or _is(word, 0x7F000000, 0x37000000)


def is_branch_imm(word: int) -> bool:
    return is_b_or_bl(word) or is_imm19_branch(word) or is_imm14_branch(word)


def is_adrp(word: int) -> bool:
    return _is(word, 0x9F000000, 0x90000000)


def uses_literal(word: int) -> bool:
    """aarch64_insn_uses_literal: LDR literal, LDRSW literal, ADR or ADRP, PRFM literal."""
    return (_is(word, 0xBF000000, 0x18000000) or _is(word, 0xFF000000, 0x98000000)
            or _is(word, 0x1F000000, 0x10000000) or _is(word, 0xFF000000, 0xD8000000))


def _signed(value: int, bits: int) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if value >> (bits - 1) else value


def branch_offset(word: int) -> int:
    """aarch64_get_branch_offset: the byte offset of an immediate branch."""
    if is_b_or_bl(word):
        return _signed(word & 0x3FFFFFF, 26) * 4
    if is_imm19_branch(word):
        return _signed((word >> 5) & 0x7FFFF, 19) * 4
    return _signed((word >> 5) & 0x3FFF, 14) * 4


def set_branch_offset(word: int, offset: int) -> int:
    """aarch64_set_branch_offset: offset >> 2, masked to the field, no range check."""
    offset = _signed(offset, 32) >> 2
    if is_b_or_bl(word):
        return (word & ~0x3FFFFFF & 0xFFFFFFFF) | (offset & 0x3FFFFFF)
    if is_imm19_branch(word):
        return (word & ~(0x7FFFF << 5) & 0xFFFFFFFF) | ((offset & 0x7FFFF) << 5)
    return (word & ~(0x3FFF << 5) & 0xFFFFFFFF) | ((offset & 0x3FFF) << 5)


def adrp_offset(word: int) -> int:
    """aarch64_insn_adrp_get_offset: the unsigned 21-bit immediate << 12, kept as s32."""
    immlo = (word >> 29) & 0x3
    immhi = (word >> 5) & 0x7FFFF
    imm = (immhi << 2) | immlo
    return _signed(imm << 12, 32)


def set_adrp_offset(word: int, offset: int) -> int:
    """aarch64_insn_adrp_set_offset: (s32 offset) >> 12 into immlo and immhi."""
    imm = _signed(offset, 32) >> 12
    immlo = (imm & 0x3) << 29
    immhi = ((imm >> 2) & 0x7FFFF) << 5
    mask = (0x3 << 29) | (0x7FFFF << 5)
    return (word & ~mask & 0xFFFFFFFF) | immlo | immhi


def alt_insn(word: int, orig_va: int, repl_va: int, repl_start: int, alt_len: int):
    """get_alt_insn for one word: the word written at ``orig_va``, or None where the kernel would BUG."""
    if is_branch_imm(word):
        target = repl_va + branch_offset(word)
        if not repl_start <= target <= repl_start + alt_len:       # inclusive at both ends
            return set_branch_offset(word, target - orig_va)
        return word
    if is_adrp(word):
        target = (repl_va & ~0xFFF) + adrp_offset(word)
        return set_adrp_offset(word, target - (orig_va & ~0xFFF))
    if uses_literal(word):
        return None
    return word


# ---- the model ----

def _bitmap(records, name: str):
    """(bytes or None, reason when None, how the length was found)."""
    if records.address(name) is None:
        return None, f"{name} is not among the capture's symbols", ""
    size, source = records.size(name)
    if not size or size <= 0:
        return None, f"the size of {name} is not known (no reference size, no next symbol)", ""
    size = min(size, BITMAP_READ_CAP)
    data = records.read_named(name, size)
    if data is None:
        return None, f"{name} could not be read from the capture", ""
    return data, "", f"{size} bytes, from {source}"


def callback_marking(rows) -> tuple:
    """How the table marks a callback entry: (ARM64_CB_PATCH's number or None, a sentence for the state).

    ``rows`` are the unpacked entries (orig_offset, alt_offset, cpufeature, orig_len, alt_len). From Linux v6.1 a
    callback entry has bit 15 (ARM64_CB_BIT) set in ``cpufeature``. In Linux v5.15 there is no such bit:
    ``#define ARM64_CB_PATCH ARM64_NCAPS``
    (https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/include/asm/alternative-macros.h, line 8),
    and ``alternative_cb`` writes ARM64_CB_PATCH as the entry's capability with an alt_len of 0 (the same file,
    lines 77 and 147); ``__apply_alternatives`` runs an entry whose cpufeature equals ARM64_CB_PATCH as a
    callback, unconditionally, and BUGs unless its alt_len is 0
    (https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/kernel/alternative.c, lines 149 to 171).

    ARM64_NCAPS is fixed by the build and not recorded by name, so the 5.15 form is recognised from the table
    itself, and only when it is unambiguous: no entry has bit 15 set; the highest cpufeature number in the table
    is held only by entries with alt_len 0 and orig_len above 0 (a callback site); and every entry with alt_len 0
    and orig_len above 0 has that number. An ordinary entry with alt_len 0 and orig_len above 0 would make the
    kernel BUG (line 157), so a booted kernel's table has none; ARM64_NCAPS is above every capability, so the
    callback number is the highest. Otherwise the table is read as having no callback entries in the 5.15 form.
    """
    if any(feature & CB_BIT for _o, _a, feature, _ol, _al in rows):
        return None, "bit 15 of cpufeature (ARM64_CB_BIT, Linux v6.1 and later)"
    if not rows:
        return None, "no entries"
    highest = max(feature for _o, _a, feature, _ol, _al in rows)
    at_highest = [(orig_len, alt_len) for _o, _a, feature, orig_len, alt_len in rows if feature == highest]
    empty = [feature for _o, _a, feature, orig_len, alt_len in rows if alt_len == 0 and orig_len > 0]
    if all(orig_len > 0 and alt_len == 0 for orig_len, alt_len in at_highest) and set(empty) == {highest}:
        return highest, (f"ARM64_CB_PATCH, read as cpufeature {highest} (Linux v5.15 form: no entry has bit 15, and "
                         f"the {len(at_highest):,} entries with the highest number, and only they, have alt_len 0)")
    return None, ("no callback entries (no entry has bit 15, and the highest cpufeature number is not held by "
                  "callback-shaped entries alone)")


def _bit(bitmap: bytes, bit: int) -> bool:
    return bool(bitmap[bit // 8] >> (bit % 8) & 1)


def predict(clean, model: bytearray, start: int, end: int, records) -> Prediction:
    """Apply the alternatives the capture's records say were applied to ``model`` (the bytes of start .. end)."""
    state = {"state": "", "basis": "", "resolved": False, "entries": 0, "sites_in_text": 0,
             "entries_applied": 0, "entries_not_applied": 0, "entries_unavailable": 0,
             "words_predicted": 0, "capabilities": {}, "callbacks": {}, "callback_outcomes": {}, "notes": []}
    prediction = Prediction(state=state, resolved=False)
    bounds = clean.span("__alt_instructions", "__alt_instructions_end")
    if bounds is None:
        state["state"] = ("record unavailable (__alt_instructions .. __alt_instructions_end is not among the "
                          "reference's unique symbols)")
        state["basis"] = "no record table located"
        return prediction
    try:
        raw = clean.read(bounds[0], bounds[1] - bounds[0])
    except ValueError as error:
        state["state"] = f"record unavailable (__alt_instructions could not be read from the reference: {error})"
        state["basis"] = "__alt_instructions .. __alt_instructions_end"
        return prediction
    count = len(raw) // ENTRY
    state["entries"] = count
    if count == 0:
        state["state"] = "no records (the table is empty)"
        state["basis"] = "__alt_instructions .. __alt_instructions_end"
        state["resolved"] = prediction.resolved = True
        return prediction
    names: dict[int, str] = {}
    for name, value in clean.symbols.items():
        names.setdefault(value, name)

    rows = [struct.unpack_from("<iiHBB", raw, index * ENTRY) for index in range(count)]
    cb_patch, marking = callback_marking(rows)
    state["callback_marking"] = marking
    entries = []
    for index, (orig_offset, alt_offset, feature, orig_len, alt_len) in enumerate(rows):
        at = bounds[0] + index * ENTRY
        orig = at + orig_offset
        repl = at + 4 + alt_offset
        if cb_patch is None:
            cap = feature & ~CB_BIT
            callback = names.get(repl, f"{repl:#x}") if feature & CB_BIT else None
        else:
            cap = feature
            callback = names.get(repl, f"{repl:#x}") if feature == cb_patch else None
        if callback is not None:
            state["callbacks"][callback] = state["callbacks"].get(callback, 0) + 1
        sites = word_offsets(orig, orig_len, start, end)
        entries.append((index, orig, repl, cap, callback, orig_len, alt_len, sites))
        if sites:
            state["sites_in_text"] += 1

    applied, reason_a, length_a = _bitmap(records, "applied_alternatives")
    # Linux 6.6 renamed cpu_hwcaps to system_cpucaps with the same rule (alternative.c lines 191-194 at v6.6).
    caps_name = "cpu_hwcaps" if records.address("cpu_hwcaps") is not None else "system_cpucaps"
    hwcaps, reason_h, length_h = _bitmap(records, caps_name)

    def leave(status: str, note: str) -> Prediction:
        for _index, _orig, _repl, cap, callback, _ol, _al, sites in entries:
            label = f"capability {cap}" + (f", callback {callback}" if callback else "")
            for offset in sites:
                prediction.unresolved[offset] = (status, f"inside the patch site of alternative {label}; {note}")
        return prediction

    if applied is None or hwcaps is None:
        reason = "; ".join(r for r in (reason_a, reason_h) if r)
        state["state"] = f"record unavailable ({reason})"
        state["basis"] = f"{count:,} entries in the clean file's __alt_instructions; capability records not read"
        return leave(UNAVAILABLE, f"its record is unavailable: {reason}")
    # ARM64_CB_PATCH is not a capability: the kernel never sets its bit in applied_alternatives (alternative.c
    # at v5.15, lines 188 to 191 OR and AND only ARM64_NCAPS bits), so it is left out of the bits checked
    highest = max((entry[3] for entry in entries if entry[3] != cb_patch), default=0)
    checked = min(len(applied) * 8, highest + 1)
    extra = [bit for bit in range(checked)
             if _bit(applied, bit) and (bit >= len(hwcaps) * 8 or not _bit(hwcaps, bit))]
    bits_basis = (f"bits 0 to {checked - 1} checked, up to the highest capability number in __alt_instructions "
                  f"({highest}); ARM64_NCAPS is not read from the build")
    state["capability_records"] = {"applied_alternatives": applied.hex(), "applied_alternatives_length": length_a,
                                   "cpu_hwcaps": hwcaps.hex(), "cpu_hwcaps_length": length_h,
                                   "cpu_hwcaps_symbol": caps_name}
    if extra:
        listed = ", ".join(str(bit) for bit in extra[:16]) + (" ..." if len(extra) > 16 else "")
        state["state"] = (f"conditions disagree (applied_alternatives has capabilities that cpu_hwcaps lacks: "
                          f"{listed}; the kernel ANDs the first with the second after each pass)")
        state["basis"] = (f"{count:,} entries in the clean file's __alt_instructions; applied_alternatives, "
                          f"cpu_hwcaps; {bits_basis}")
        return leave(DISAGREE, "applied_alternatives and cpu_hwcaps disagree")

    bits = len(applied) * 8
    plans = []
    for index, orig, repl, cap, callback, orig_len, alt_len, sites in entries:
        info = state["capabilities"].setdefault(str(cap), {"entries": 0, "applied": None})
        info["entries"] += 1
        if not sites:
            continue
        label = f"capability {cap}" + (f", callback {callback}" if callback else "")
        if cap == cb_patch:
            # "Use ARM64_CB_PATCH as an unconditional patch" (alternative.c at v5.15, lines 149 to 152): every
            # callback entry runs, in the system-wide pass, as boot_capabilities never holds ARM64_CB_PATCH
            label = f"ARM64_CB_PATCH ({cap}), callback {callback}"
            info["applied"] = True
            plans.append((index, orig, repl, cap, callback, orig_len, alt_len, sites, label))
            continue
        if cap >= bits:
            state["entries_unavailable"] += 1
            for offset in sites:
                prediction.unresolved[offset] = (UNAVAILABLE, f"inside the patch site of alternative {label}; "
                                                 f"the capability is beyond the {bits} bits of applied_alternatives "
                                                 "read")
            continue
        on = _bit(applied, cap)
        info["applied"] = on
        if not on:
            state["entries_not_applied"] += 1
            for offset in sites:
                prediction.notes[offset] = (f"at a site of alternatives ({label}): capability {cap} is clear in "
                                            "applied_alternatives, so the site is predicted unchanged")
            continue
        plans.append((index, orig, repl, cap, callback, orig_len, alt_len, sites, label))

    # overlapping applied sites: which pass wrote last is not modelled
    spans = sorted((orig, orig + orig_len, index) for index, orig, _r, _c, _cb, orig_len, _a, _s, _l in plans)
    overlapping = set()
    reach, reach_index = None, None       # the furthest end so far, and the span that reaches it
    for b0, b1, bi in spans:
        if reach is not None and b0 < reach:
            overlapping.update((reach_index, bi))
        if reach is None or b1 > reach:
            reach, reach_index = b1, bi

    for index, orig, repl, cap, callback, orig_len, alt_len, sites, label in plans:
        def unavailable(status: str, note: str) -> None:
            state["entries_unavailable"] += 1
            for offset in sites:
                prediction.unresolved[offset] = (status, f"inside the patch site of alternative {label}; {note}")

        if index in overlapping:
            unavailable(UNAVAILABLE, "its site overlaps another applied alternative's, and which of the two passes "
                                     "wrote last is not modelled")
            continue
        words = orig_len // WORD
        if callback is not None:
            if alt_len != 0:
                unavailable(UNAVAILABLE, f"alt_len is {alt_len}, not 0, which the kernel BUGs on")
                continue
            if clean.symbols.get(callback) != repl:
                unavailable(CALLBACK, f"the callback at {repl:#x} is not a unique symbol of the reference")
                continue
            current = []
            for i in range(words):
                va = orig + WORD * i
                if not (start <= va and va + WORD <= end):
                    break
                current.append(struct.unpack_from("<I", model, va - start)[0])
            if len(current) != words:
                unavailable(UNAVAILABLE, "its site runs outside the compared range, so the words the callback "
                                         "reads are not all known")
                continue
            outcome = altcallbacks.run(callback, current, records)
            if outcome.status:
                unavailable(outcome.status, outcome.note)
                continue
            outcomes = state["callback_outcomes"].setdefault(callback, {})
            outcomes[outcome.basis] = outcomes.get(outcome.basis, 0) + 1
            if outcome.words is None:
                state["entries_applied"] += 1
                for offset in sites:
                    prediction.notes[offset] = (f"at a site of alternatives ({label}, applied; {outcome.basis}): "
                                                "the capture is not the predicted word")
                continue
            new = list(outcome.words)
        else:
            if alt_len != orig_len:
                unavailable(UNAVAILABLE, f"alt_len {alt_len} differs from orig_len {orig_len}, which the kernel "
                                         "BUGs on")
                continue
            new = []
            for i in range(words):
                source = repl + WORD * i
                if start <= source and source + WORD <= end:
                    r = struct.unpack_from("<I", model, source - start)[0]
                else:
                    try:
                        r = struct.unpack("<I", clean.read(source, WORD))[0]
                    except ValueError:
                        r = None
                if r is None:
                    break
                word = alt_insn(r, orig + WORD * i, source, repl, alt_len)
                if word is None:
                    r = None
                    break
                new.append(word)
            if len(new) != words:
                unavailable(UNAVAILABLE, "its replacement holds a PC-relative literal instruction the kernel BUGs "
                                         "on, or could not be read from the reference")
                continue
        state["entries_applied"] += 1
        for i, word in enumerate(new):
            va = orig + WORD * i
            if start <= va and va + WORD <= end:
                struct.pack_into("<I", model, va - start, word)
                prediction.written.add(va - start)
                state["words_predicted"] += 1
        for offset in sites:
            prediction.notes[offset] = (f"at a site of alternatives ({label}, applied): the capture is not the "
                                        "predicted word")

    unavailable_count = state["entries_unavailable"]
    state["state"] = "applied" + (f" ({unavailable_count:,} entr{'y' if unavailable_count == 1 else 'ies'} in text "
                                  "not predicted; their sites are listed with the reason)" if unavailable_count else "")
    state["basis"] = (f"{count:,} entries in the clean file's __alt_instructions; applied_alternatives "
                      f"({length_a}) checked against cpu_hwcaps ({length_h}): every applied bit is in cpu_hwcaps; "
                      f"{bits_basis}")
    state["resolved"] = prediction.resolved = True
    return prediction
