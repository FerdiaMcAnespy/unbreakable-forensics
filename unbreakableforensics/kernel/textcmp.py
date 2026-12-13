"""Compare the kernel text in a capture with the same build's clean kernel.

Stages 2 to 4 (sections 1,
3, 4, 5.1 to 5.6, 5.10, 5.11, 6.1 to 6.4 and 10). Input: a ``CleanKernel`` that
``cleanref.verify_build`` accepted for this capture, the slide it returned,
and a reader for the capture
(``kread.KernelReader`` or anything with the same ``read``). A reference that
was refused is never compared.

Compared ranges (section 1): kernel text, ``_stext`` .. ``_etext``, and the
code kept in read-only data, ``.rodata.text``: the KPTI trampoline
(``__entry_tramp_text_start`` .. ``__entry_tramp_text_end``), the hibernate
exit text and the kexec relocation text, each where the reference names its
bounds (linker script
https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/kernel/vmlinux.lds.S#117,
#126, #135 and #235; mainline v6.1 has the same block at line 194). The
image head, ``_text`` .. ``_stext``, is compared for information only and
never counts (section 5.11).

The model (section 4): the clean bytes from ``_text`` to the end of the last
compared range with the boot-time mechanisms applied in the kernel's order:
relocation for the slide, then the dynamic SCS rewrite (``dynscs``), the KVM
hypervisor relocations (``hyprelocs``), alternatives with the modelled
callbacks (``alternatives``, ``altcallbacks``), then the states that toggle at
run time: jump labels (``jumplabels``: a verified site gets the word its key
as read predicts, or both its words where the key cannot be read), ftrace
call sites (``ftracesites``) and kprobes (``kprobesites``). This is the
predicted image. It is compared with the capture once, page by page; only differing
64-byte blocks are examined word by word. Each 4-byte word gets one result:

- identical: the capture equals the clean file;
- explained (by relocation, dynamic SCS, hypervisor relocations, alternatives,
  jump labels, ftrace or kprobes): the
  capture differs from the clean file and equals the prediction, or is an
  allowed word at a verified jump label site. A mechanism explains a word only
  when its records were read and its conditions agree; never by default;
- not explained, kind ``changed`` (neither clean nor predicted) or
  ``unpatched`` (clean where a record predicted a change); at a site of a
  modelled mechanism whose prediction the capture does not match, the note
  names the mechanism, and hook shapes are tested as anywhere else;
- not explained (<mechanism>: record unavailable | conditions disagree |
  callback not modelled): a difference at a site of a modelled mechanism that
  could not decide the site, with the reason in the note;
- not explained (jump label disagrees with its key): a verified jump label
  site holding the NOP or its branch, but not the one its key's value as
  read and its default bit predict (the predicted image holds the expected
  word); the key, the value read and the default bit are in the note. Never
  explained, and it keeps the state from "none found";
- not explained (mechanism not yet modelled: <list>): kept in the result
  vocabulary and the counts for later mechanisms; from stage 4 every
  mechanism of the design is modelled, so no word gets it;
- possible inline hook: a not-explained run whose bytes have a hook shape
  (``hookshape``) with a target outside kernel text, on kernel text whose own
  bytes (the first four words at the target) are not explained, or on kernel
  text that was not compared. A statement about shape, not a finding. A word
  a mechanism explains is never part of one. A branch at a site that a
  mechanism could not decide (not yet modelled, record unavailable,
  conditions disagree), whose target differs only at such sites or was not
  compared, stays not explained with that mechanism and status, and the
  target in the note;
- not compared: the page could not be read from the capture. Never counted as
  identical.

A not-explained word whose clean word is one of the pointer authentication
hint instructions (PACIASP, AUTIASP and the other PAC and AUT forms in the
HINT space, below) and whose capture word is NOP keeps its result and note,
and its row gets the change shape "pointer authentication removed (NOP where
the clean kernel has <instruction>)". The shape changes no count and explains
nothing: it names a change the kernel's own records do not explain, of a kind
that weakens pointer authentication at that place. It does not say who made
the change. Encodings: HINT is 0xd503201f with CRm:op2 in bits 11:5
(``__AARCH64_INSN_FUNCS(hint, 0xFFFFF01F, 0xD503201F)``, line 411 of
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/insn.h),
and the PAC and AUT values of CRm:op2 are ``AARCH64_INSN_HINT_PACIA_1716`` to
``AARCH64_INSN_HINT_AUTIBSP`` in the same file, lines 51 to 62. XPACLRI (line
50) only strips a code and is not counted. One tool that writes this shape is
KernelPatch: ``select_map_area`` in tools/symbol.c at 0.13.9
(https://raw.githubusercontent.com/bmax121/KernelPatch/0.13.9/tools/symbol.c,
lines 161 to 232) NOPs every word in its 0x1000-byte area from tcp_init_sock
(or the next usable anchor) that matches ``(insn & 0xFFFFFD1F) == 0xD503211F``;
the rule here does not depend on it.

With page tables, each page is also translated through them. A page they map
elsewhere is an indicator row; the copy they map is what is counted, and the
kernel image copy is compared as well when it differs, as separate rows. A
page they do not map at all gets a row ("not mapped by the page tables") and
keeps the state from "none found".

Relocation, as ``__relocate_kernel`` does it at Linux v6.1
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/head.S,
lines 706 to 793):

- RELA (lines 716 to 724): 24-byte entries ``r_offset, r_info, r_addend``;
  where the low 32 bits of ``r_info`` are R_AARCH64_RELATIVE (1027,
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/elf.h,
  line 69) the word at ``r_offset`` becomes ``r_addend + slide``; other types
  are skipped by the kernel, so they are skipped and counted here;
- RELR (lines 761 to 787): an even entry is an address whose word gets
  ``+ slide``, and the cursor moves 8 bytes past it; an odd entry is a bitmap
  whose bit i (1 to 63) adds the slide to the word at ``cursor + 8 * (i - 1)``,
  after which the cursor moves on by ``8 * 63``.

Linux 5.15 names no ``__rela_start`` or ``__relr_start``: its linker script
defines the absolute ``__rela_offset``, ``__rela_size``, ``__relr_offset``
and ``__relr_size``, which kallsyms drops. For an Image reference that
names neither table, the bounds are read from the 32-bit literals that
``__relocate_kernel`` loads (``cleanref.relocation_tables_from_code``), and
the tables are applied by the same rules: ``__relocate_kernel`` at v5.15
(https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/kernel/head.S,
lines 753 to 855) writes ``r_addend`` plus the slide at ``r_offset`` plus
the slide for each R_AARCH64_RELATIVE entry and adds the slide at each RELR
place. When ``__relocate_kernel`` is not a unique symbol of the reference or
its code is not in that form, relocation stays "record unavailable" with the
reason. A vmlinux, or an Image whose symbols name the tables, is read by
symbol as before.

A vmlinux that names neither table (Google's 5.10 GKI build)
is read from its own section headers ``.rela.dyn`` and ``.relr.dyn``
first, and the bounds are checked against ``__relocate_kernel``'s literals
when those can be read; Linux v5.10 has the same four absolute symbols and
the same loads as v5.15
(https://github.com/torvalds/linux/blob/v5.10/arch/arm64/kernel/vmlinux.lds.S
lines 213 to 226;
https://github.com/torvalds/linux/blob/v5.10/arch/arm64/kernel/head.S
lines 853 to 955). With no usable section the literals alone are used
(``cleanref.vmlinux_relocation_tables``).

Kernel text ends at ``_etext``, after ``.got``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/vmlinux.lds.S,
lines 161, 174 and 186).

The rules, records and sources of each modelled mechanism are in the
docstrings of ``alternatives``, ``altcallbacks``, ``jumplabels``, ``dynscs``,
``hyprelocs``, ``ftracesites`` and ``kprobesites``. Where a mechanism could
not decide, a word with the form only it writes (PACIASP now the SCS push,
AUTIASP now the SCS pop, BRK #4, an ftrace entry) is named with the reason.
"""

from __future__ import annotations

import bisect
import csv
import hashlib
import json
import struct
import time
from pathlib import Path

from .. import tool_id
from . import alternatives, cleanref, dynscs, ftracesites, hookshape, hyprelocs, jumplabels, kprobesites
from .textmech import NOT_YET, OPPOSITE, CaptureRecords
from .syscalls import FOUND, INSTANT_NOTE, NONE_FOUND, NOT_PROOF, OWN_KERNEL, UNKNOWN

FORMAT = "unbreakableforensics-kernel-text/1"
ROW_CAP = 5000
HEX_CAP = 64
FUNCTION_LIST_CAP = 10000
PAGE = 4096
WORD = 4
BLOCK = 64
SHAPE_SCAN_WORDS = 64
DIRECT_WORDS = 2           # a direct branch counts within the first two words of a run
TARGET_WINDOW_WORDS = 4    # words at an in-text target checked for differences
MASK64 = (1 << 64) - 1
R_AARCH64_RELATIVE = 1027
REGION = "kernel text"
RODATA_REGION = "code kept in read-only data"
RODATA_TEXT_PARTS = (("__entry_tramp_text_start", "__entry_tramp_text_end", "KPTI trampoline"),
                     ("__hibernate_exit_text_start", "__hibernate_exit_text_end", "hibernate exit text"),
                     ("__relocate_new_kernel_start", "__relocate_new_kernel_end", "kexec relocation text"))

IDENTICAL = "identical"
EXPLAINED = "explained"
NOT_COMPARED = "not compared"
PENDING = "not explained (mechanism not yet modelled)"
UNRESOLVED = "not explained (a mechanism could not decide)"
DISAGREES = "not explained (jump label disagrees with its key)"
NOT_EXPLAINED = "not explained"
HOOK = "possible inline hook"
ELSEWHERE = "page tables map this kernel text page elsewhere"
UNMAPPED = "not mapped by the page tables"
ORDER = (HOOK, NOT_EXPLAINED, DISAGREES, UNRESOLVED, PENDING, NOT_COMPARED, EXPLAINED, IDENTICAL)

RELOCATION = "relocation"
ALTERNATIVES = "alternatives"
JUMP_LABELS = "jump labels"
SCS = "dynamic SCS"
FTRACE = "ftrace"
KPROBES = "kprobes"
HYP = "KVM hypervisor relocations"
KPROBES_TEXT_SYMBOLS = ("register_kprobe", "kprobe_breakpoint_handler")
KPROBE_EXPLAINED_NOTE = ("an armed kprobe is an in-kernel hook that the kernel's own table accounts for; its "
                         "handlers are judged by the hook tables check (kprobes part), so read that check too")
EXPLAINED_MEANING = ("\"explained\" means one of the kernel's own mechanisms (relocation, alternatives, jump labels, "
                     "dynamic SCS, ftrace, kprobes, the KVM relocations) accounts for the change; it is not judged "
                     "benign: an ftrace site or a kprobe is itself a hook, and where it leads is judged by the hook "
                     "tables check")
MODELLED = (SCS, ALTERNATIVES, JUMP_LABELS, FTRACE, KPROBES, HYP)
SITE_MECHANISMS = {JUMP_LABELS, ALTERNATIVES, SCS, KPROBES, FTRACE}   # sites where a mechanism writes branches
SLIDE_NOTE = "differs by exactly the slide; relocation table not available"
RESOLVED_PREFIXES = ("applied", "not applied", "not built", "no records")

NOP = 0xD503201F
# The HINT instructions that sign or authenticate a return address or pointer (insn.h at v6.1, lines 51 to 62):
# 0xd503201f | (CRm:op2 << 5). PACIASP 0xd503233f and AUTIASP 0xd50323bf are also the words patch-scs.c names.
PAC_HINTS = {
    0xD503211F: "PACIA1716", 0xD503215F: "PACIB1716", 0xD503219F: "AUTIA1716", 0xD50321DF: "AUTIB1716",
    0xD503231F: "PACIAZ", 0xD503233F: "PACIASP", 0xD503235F: "PACIBZ", 0xD503237F: "PACIBSP",
    0xD503239F: "AUTIAZ", 0xD50323BF: "AUTIASP", 0xD50323DF: "AUTIBZ", 0xD50323FF: "AUTIBSP",
}
PAC_REMOVED = "pointer authentication removed"
PAC_REMOVED_NOTE = ("pointer authentication removed: a NOP where the clean kernel has a PAC or AUT instruction. "
                    "The kernel's own records do not explain the change; it weakens pointer authentication at "
                    "that place. The shape does not say who made the change or why, and it explains nothing.")

COLUMNS = ("region", "address", "physical_address", "length", "symbol", "symbol_offset", "at_function_start",
           "result", "kind", "mechanism_note", "clean_hex", "predicted_hex", "ram_hex", "ram_sha256",
           "hook_shape", "hook_target", "hook_target_class", "page_table_copy_differs", "change_shape")

BASIS = ("predicted image = the clean kernel's bytes of _stext .. _etext and of the code kept in .rodata.text, with "
         "its RELA and RELR relocations applied for the slide, then the dynamic SCS rewrite replayed over its "
         ".eh_frame, its hypervisor relocations, its alternatives and the modelled alternative callbacks, each only "
         "as far as the capture's own records decide it; verified jump label sites hold the word their key as read "
         "predicts (either their NOP or their branch where the key cannot be read), ftrace sites the words their "
         "records give, and kprobe sites BRK #4 where the kernel's kprobe table has an armed probe whose saved "
         "instruction is the predicted word; compared word by word with the capture")
LIMITS = [
    "A difference shows that kernel code in RAM is not the published build's; it does not show who changed it "
    "or that the change is malicious.",
    "Only _stext .. _etext and the code kept in .rodata.text are compared; the image head (_text .. _stext) is "
    "reported for information only. Module text, BPF programs and anything in vmalloc space are not; an armed "
    "kprobe's instruction slot is read only to check its two words.",
    "Explained means the bytes equal what the record predicts; it does not mean the mechanism ran for a benign "
    "reason.",
    "Possible inline hook is a statement about the shape of bytes that are not explained. A hook that does not "
    "use a listed shape is reported as not explained.",
    "Where the page tables map a text page elsewhere, the word counts are of the copy they map; the kernel image "
    "copy is compared too and reported as rows only.",
    "Relocation, dynamic SCS, hypervisor relocations, alternatives, jump labels, ftrace and kprobes are "
    "predicted. Of the alternative callbacks, kvm_patch_vector_branch and "
    "spectre_v4_patch_fw_mitigation_enable are not modelled (they test capability numbers the capture does not "
    "record by name); a difference at their sites stays not explained with the callback named. "
    "kvm_update_va_mask is predicted from tag_lsb, tag_val and va_mask; whether the kernel runs at EL2 is taken "
    "from those records (all 0 means it does), not from the capability bit.",
    "Several explanations rest on records read from the same capture (applied_alternatives, cpu_hwcaps, static "
    "key values, dynamic_scs_enabled, the boot CPU's ID registers, system_bhb_mitigations, the SMCCC conduit, "
    "kimage_voffset, the sanitised CTR_EL0, the hypervisor layout, the ftrace records and the kprobe table). The "
    "tables that say where code may change come from the clean file, and the capture's jump table and ftrace "
    "records must equal the clean ones, so a changed record can at most choose between words the clean build "
    "already defines or the callbacks compute. The kprobe table is the exception: a kprobe is an in-kernel hook "
    "that the kernel's own table accounts for, so its handlers are judged by the hook tables check.",
    "kimage_voffset must equal the kernel image offset the profile found from its own anchors, and the "
    "hypervisor layout must be one kvm_compute_layout can produce, below 1 << VA_BITS. The sanitised CTR_EL0 "
    "(arm64_ftr_reg_ctrel0.sys_val), max_bhb_k and the mitigation choices (system_bhb_mitigations, the SMCCC "
    "version and conduit, kasan_flag_enabled) are read from the capture with no independent check: a changed one "
    "can at most choose a weaker mitigation or another cache type value, among the words the callbacks compute.",
    "Records are read as they are at the capture: a CPU brought online after the alternatives pass could have "
    "changed a value a callback read during the pass.",
    "Pointer authentication removed is a change shape on words that stay not explained: a NOP where the clean "
    "kernel has a PAC or AUT instruction. It weakens pointer authentication there. The tool does not decide who "
    "made the change or why; root tools such as KernelPatch write this shape, and so could other code.",
]


class TextCompareError(ValueError):
    """The comparison cannot be made (no verified reference, or no text bounds)."""


# ---- relocation ----

def _relocate(clean, model: bytearray, start: int, end: int, slide: int):
    """Apply RELA then RELR to ``model`` (the bytes of start .. end). Returns (state, explanation map)."""
    state = {"state": "", "basis": "", "rela_entries": 0, "rela_places": 0, "rela_skipped_other_types": 0,
             "relr_entries": 0, "relr_places": 0, "places_outside_compared_ranges": 0,
             "places_straddling_the_range_end": 0, "notes": []}
    explain: dict[int, str] = {}
    rela = clean.span("__rela_start", "__rela_end")
    relr = clean.span("__relr_start", "__relr_end")
    located = "symbols"
    if rela is None and relr is None and clean.kind == "Image":
        # Linux v5.15 names no __rela_start or __relr_start; an Image's tables are found from __relocate_kernel
        tables, reason = cleanref.image_relocation_tables(clean)
        if tables is None:
            state["state"] = ("record unavailable (neither __rela_start .. __rela_end nor __relr_start .. "
                              "__relr_end is among the reference's unique symbols, and the tables could not be "
                              f"found from {cleanref.RELOCATE_FUNCTION} in the Image: {reason})")
            state["basis"] = "no relocation table located"
            return state, explain, False
        rela, relr, located = tables["rela"], tables["relr"], "code"
        state["located_by"] = (f"the 32-bit literals that {cleanref.RELOCATE_FUNCTION} loads in the Image "
                               "(head.S at v5.15, lines 758, 759, 814 and 815), as the reference names no "
                               "__rela_start or __relr_start")
        if relr is None:
            state["notes"].append(f"{cleanref.RELOCATE_FUNCTION} loads only the RELA bounds, so the build has no "
                                  "RELR table (CONFIG_RELR not set)")
    elif rela is None and relr is None and clean.kind == "vmlinux":
        # Linux v5.10 and v5.15 name no __rela_start or __relr_start (v6.12 renames them __pi_rela_start and
        # __pi_relr_start); a vmlinux's own section headers give the tables, checked against __relocate_kernel
        tables, reason = cleanref.vmlinux_relocation_tables(clean)
        if tables is None:
            state["state"] = ("record unavailable (neither __rela_start .. __rela_end nor __relr_start .. "
                              "__relr_end is among the reference's unique symbols, and the tables could not be "
                              f"found from the vmlinux's section headers or {cleanref.RELOCATE_FUNCTION}: {reason})")
            state["basis"] = "no relocation table located"
            return state, explain, False
        rela, relr, located = tables["rela"], tables["relr"], tables["source"]
        state["located_by"] = tables["located_by"]
        state["notes"].extend(tables["notes"])
        if relr is None:
            state["notes"].append(("the vmlinux has no .relr.dyn section" if located == "sections" else
                                   f"{cleanref.RELOCATE_FUNCTION} loads only the RELA bounds") +
                                  ", so the build has no RELR table (CONFIG_RELR not set)")
    if rela is None and relr is None:
        state["state"] = ("record unavailable (neither __rela_start .. __rela_end nor __relr_start .. __relr_end "
                          "is among the reference's unique symbols)")
        state["basis"] = "no relocation table located"
        return state, explain, False

    def place(va: int, value, label: str) -> None:
        if va < start or va + 8 > end:
            if va < end and va + 8 > start:
                state["places_straddling_the_range_end"] += 1
            else:
                state["places_outside_compared_ranges"] += 1
            return
        offset = va - start
        current = struct.unpack_from("<Q", model, offset)[0]
        struct.pack_into("<Q", model, offset, value(current) & MASK64)
        first = offset - offset % WORD
        for word in range(first, offset + 8, WORD):
            explain[word] = label
        return

    parts = []
    if rela is not None:
        raw = clean.read(rela[0], rela[1] - rela[0])
        whole = len(raw) // 24
        if len(raw) % 24:
            state["notes"].append(f"the RELA table is {len(raw)} bytes, not whole 24-byte entries; "
                                  f"{whole} entries used")
        state["rela_entries"] = whole
        for index, (r_offset, r_info, r_addend) in enumerate(struct.iter_unpack("<QQq", raw[:whole * 24])):
            if r_info & 0xFFFFFFFF != R_AARCH64_RELATIVE:
                state["rela_skipped_other_types"] += 1
                continue
            state["rela_places"] += 1
            place(r_offset, lambda _current, a=r_addend: a + slide, f"RELA entry {index}")
        parts.append(f"RELA {rela[0]:#x} .. {rela[1]:#x}")
    elif located == "symbols":
        state["notes"].append("__rela_start .. __rela_end is not among the reference's symbols")
    if relr is not None:
        raw = clean.read(relr[0], relr[1] - relr[0])
        whole = len(raw) // 8
        if len(raw) % 8:
            state["notes"].append(f"the RELR table is {len(raw)} bytes, not whole 8-byte entries")
        state["relr_entries"] = whole
        cursor = None
        for index, (entry,) in enumerate(struct.iter_unpack("<Q", raw[:whole * 8])):
            label = f"RELR entry {index}"
            if not entry & 1:
                state["relr_places"] += 1
                place(entry, lambda current: current + slide, label)
                cursor = entry + 8
                continue
            if cursor is None:
                state["notes"].append(f"RELR entry {index} is a bitmap with no address before it; skipped")
                continue
            bits, position = entry >> 1, cursor
            while bits:
                if bits & 1:
                    state["relr_places"] += 1
                    place(position, lambda current: current + slide, label)
                bits >>= 1
                position += 8
            cursor += 8 * 63
        parts.append(f"RELR {relr[0]:#x} .. {relr[1]:#x}")
    elif located == "symbols":
        state["notes"].append("__relr_start .. __relr_end is not among the reference's symbols")
    state["state"] = "applied"
    if located == "symbols":
        state["basis"] = ("the clean file's " + " and ".join(parts) + f", with the slide {slide:#x}, as "
                          "__relocate_kernel does (head.S at v6.1, lines 706 to 793)")
    elif located == "sections":
        state["basis"] = ("the clean file's " + " and ".join(parts) + ", found from its section headers .rela.dyn "
                          f"and .relr.dyn, with the slide {slide:#x}, by the rules __relocate_kernel applies (head.S "
                          "at v5.10, lines 853 to 955, and at v6.1, lines 706 to 793; relocate_kernel in "
                          "arch/arm64/kernel/pi/relocate.c at v6.12, lines 15 to 63: RELA entries of type "
                          "R_AARCH64_RELATIVE get r_addend plus the slide, RELR places get the slide added)")
    else:
        state["basis"] = ("the clean file's " + " and ".join(parts) + f", found from {cleanref.RELOCATE_FUNCTION}'s "
                          f"literals, with the slide {slide:#x}, as __relocate_kernel does (head.S at v5.15, lines "
                          "753 to 855: RELA entries of type R_AARCH64_RELATIVE get r_addend plus the slide, RELR "
                          "places get the slide added, the same rules as at v6.1)")
    return state, explain, True


def _scs_form(clean_word: int, ram_word: int) -> bool:
    return ((clean_word == hookshape.PACIASP and ram_word == hookshape.SCS_PUSH)
            or (clean_word == hookshape.AUTIASP and ram_word == hookshape.SCS_POP))


def change_shape(clean_word: int, ram_word: int) -> str:
    """The change shape of a not-explained word, or "" when it has none (a statement about shape only)."""
    name = PAC_HINTS.get(clean_word)
    if name is not None and ram_word == NOP:
        return f"{PAC_REMOVED} (NOP where the clean kernel has {name})"
    return ""


def _result_text(pairs) -> str:
    """The row result for a run at sites of mechanisms that could not decide (pairs of name and status)."""
    if not pairs:
        return NOT_EXPLAINED
    waiting = sorted(name for name, status in pairs if status == NOT_YET)
    parts = (["mechanism not yet modelled: " + ", ".join(waiting)] if waiting else [])
    parts += sorted("jump label " + status if status == OPPOSITE else f"{name}: {status}"
                    for name, status in pairs if status != NOT_YET)
    return "not explained (" + "; ".join(parts) + ")"


# ---- reading the capture ----

class _Capture:
    """Reads a capture range: the kernel image copy and, where it can, the page-table copy too."""

    def __init__(self, reader):
        self.reader = reader
        ctx = getattr(reader, "ctx", None)
        profile = getattr(reader, "profile", None)
        self.ctx, self.profile = ctx, profile
        self.two_copies = (ctx is not None and profile is not None and hasattr(ctx, "kva")
                           and hasattr(ctx, "read_kva") and hasattr(profile, "image_pa")
                           and hasattr(profile, "memory"))

    def read(self, va: int, length: int):
        """(bytes or None, their physical address or None, page-table state, page-table copy or None,
        the page tables' physical address or None)."""
        if not self.two_copies:
            return self.reader.read(va, length, image=True), None, "not made", None, None
        try:
            physical = self.profile.image_pa(va)
            image = self.profile.memory.read(physical, length)
            if image is not None and len(image) != length:
                image = None
        except (ValueError, KeyError, TypeError):
            physical, image = None, None
        try:
            mapped = self.ctx.kva(va)
        except (ValueError, KeyError):
            mapped = None
        tables = self.ctx.read_kva(va, length) if mapped is not None else None
        if tables is not None and len(tables) != length:
            tables = None
        if image is None:
            return tables, mapped, "image copy unreadable", tables, mapped
        if mapped is None:
            return image, physical, "not mapped", None, None
        if mapped != physical:
            return image, physical, "elsewhere", tables, mapped
        return image, physical, "same", None, mapped


class _Functions:
    """Containing function of a link address, from CleanKernel.functions."""

    def __init__(self, functions, start: int, end: int):
        self.items = sorted((s, e, n) for s, e, n in functions if s < end and e > start and e > s)
        self.starts = [s for s, _e, _n in self.items]

    def at(self, va: int):
        index = bisect.bisect_right(self.starts, va) - 1
        best = None
        limit = max(-1, index - 64)
        while index > limit:
            s, e, n = self.items[index]
            if best is not None and s < best[0]:
                break
            if s <= va < e and (best is None or e < best[1]):
                best = (s, e, n)
            index -= 1
        return best


# ---- the comparison ----

def _require_verified(clean, checks, slide) -> None:
    if slide is None:
        raise TextCompareError("no slide: the reference was not verified against this capture")
    if not checks:
        raise TextCompareError("no build checks: verify_build must accept the reference before any comparison")
    failed = [c for c in checks if getattr(c, "failed", False) or getattr(c, "result", "") == "failed"]
    if failed:
        raise TextCompareError(cleanref.refusal_reason(checks) or "a build check failed")
    if slide % PAGE:
        raise TextCompareError(f"the slide {slide:#x} is not a multiple of 4 KiB")
    if "_stext" not in clean.symbols or "_etext" not in clean.symbols:
        raise TextCompareError("_stext or _etext is not among the reference's unique symbols")


def _hex(data) -> str:
    return bytes(data[:HEX_CAP]).hex()


def _code_ranges(clean, etext: int) -> list[tuple[str, int, int, str]]:
    """The compared ranges after kernel text: the code kept in read-only data (.rodata.text), by linker symbol.

    (region, link start, link end, part) for each part the reference names: the KPTI trampoline
    (__entry_tramp_text_start .. __entry_tramp_text_end), the hibernate exit text and the kexec relocation text.
    """
    out = []
    for low, high, part in RODATA_TEXT_PARTS:
        span = clean.span(low, high)
        if span is None or span[1] <= span[0] or span[0] < etext:
            continue
        s0 = span[0] - span[0] % WORD
        s1 = span[1] - span[1] % WORD
        if s1 > s0:
            out.append((RODATA_REGION, s0, s1, part))
    out.sort(key=lambda r: r[1])
    kept = []
    for item in out:
        if kept and item[1] < kept[-1][2]:
            continue   # overlapping parts are not compared twice
        kept.append(item)
    return kept


def _new_region(name: str, two_copies: bool) -> tuple[dict, dict]:
    counts = {"identical": 0, "explained": 0, "not_explained_changed": 0, "not_explained_unpatched": 0,
              "not_explained_mechanism_could_not_decide": 0, "not_explained_mechanism_not_yet_modelled": 0,
              "not_explained_jump_label_disagrees_with_key": 0, "possible_inline_hook": 0, "not_compared": 0,
              "total": 0}
    region = {"name": name, "pages": 0, "pages_identical_to_prediction": 0, "pages_not_in_capture": 0,
              "pages_mapped_elsewhere": 0, "pages_not_mapped_by_page_tables": 0,
              "pages_image_copy_unreadable": 0, "page_table_check": "made" if two_copies else "not made"}
    return counts, region


def compare(clean, checks, slide, reader, *, modules=(), areas=(), capture_symbols=None, progress=None,
            row_cap: int = ROW_CAP, field_offset=None, duplicates=(), type_size=None, image_offset=None,
            va_bits=None) -> dict:
    """Compare kernel text; ``checks`` and ``slide`` are what ``verify_build`` returned. Refuses otherwise.

    ``field_offset(struct, field)`` gives a structure field's byte offset (from the profile's BTF), or raises;
    ``type_size(struct)`` a structure's size; ``duplicates`` the names listed more than once in the capture's
    kallsyms or the reference (records with those names are not read); ``image_offset`` the kernel image offset
    the profile found from its anchors and ``va_bits`` its virtual address size (None when not known).
    """
    _require_verified(clean, checks, slide)
    started = time.monotonic()

    def step(message):
        if progress:
            progress(message)

    capture_symbols = dict(capture_symbols or {})
    stext = clean.symbols["_stext"]
    etext = clean.symbols["_etext"]
    if etext <= stext:
        raise TextCompareError("_etext is not after _stext in the reference")
    etext = stext + (etext - stext) // WORD * WORD
    head_start = clean.symbols.get("_text")
    if head_start is None or head_start > stext or (stext - head_start) % WORD:
        head_start = stext
    start = head_start                       # every offset below is from _text (or _stext without _text)
    ranges = [(REGION, stext, etext, "_stext .. _etext")] + _code_ranges(clean, etext)
    end = max(r[2] for r in ranges)
    length = end - start
    step("kernel text: building the predicted image")
    clean_bytes = clean.read(start, length)
    model = bytearray(clean_bytes)
    relocation, explain, have_tables = _relocate(clean, model, start, end, slide)
    records = CaptureRecords(reader, capture_symbols, clean.sizes, slide, field_offset,
                             set(duplicates or ()) | set(clean.duplicates or ()), type_size,
                             image_offset=image_offset, va_bits=va_bits)
    scs_built = "__eh_frame_start" in clean.symbols or any(
        name in capture_symbols for name in ("dynamic_scs_enabled", "scs_patch_vmlinux"))
    step("kernel text: dynamic SCS")
    scs = dynscs.predict(clean, model, start, end, records, scs_built)
    hyp = hyprelocs.predict(clean, model, start, end, records, have_tables)
    step("kernel text: alternatives and jump labels")
    alts = alternatives.predict(clean, model, start, end, records)
    jumps = jumplabels.predict(clean, start, end, slide, records)
    mechanism_of: dict[int, str] = {offset: RELOCATION for offset in explain}
    mechanism_of.update((offset, SCS) for offset in scs.written)
    mechanism_of.update((offset, HYP) for offset in hyp.written)
    mechanism_of.update((offset, ALTERNATIVES) for offset in alts.written)
    # the word a verified jump label site's key predicts goes into the predicted image (unless another mechanism
    # wrote that word), so that a site left at its clean word against its key differs from the prediction too
    for offset, (_words, expected, _note) in jumps.allowed.items():
        if expected is not None and offset not in mechanism_of:
            struct.pack_into("<I", model, offset, expected)
            mechanism_of[offset] = JUMP_LABELS
    step("kernel text: ftrace and kprobes")
    ftrace = ftracesites.predict(clean, model, start, end, slide, records, capture_symbols)
    mechanism_of.update((offset, FTRACE) for offset in ftrace.written)
    functions = _Functions(clean.functions, start, end)

    def name_of(link: int) -> str:
        found = functions.at(link)
        if found is None:
            return ""
        return found[2] + (f"+{link - found[0]:#x}" if link != found[0] else "")

    # kprobes are built when a kprobes text symbol is listed: text is in kallsyms whatever CONFIG_KALLSYMS_ALL
    kprobes_built = any(name in names for name in KPROBES_TEXT_SYMBOLS
                        for names in (clean.symbols, clean.duplicates or (), capture_symbols))
    image_end = clean.symbols.get("_end")
    image = (start + slide, image_end + slide) if image_end is not None and image_end > start else None
    blacklist = []
    for low_name, high_name in kprobesites.BLACKLIST:
        span = clean.span(low_name, high_name)
        if span is not None:
            blacklist.append((low_name[2:].rsplit("_start", 1)[0], span[0], span[1]))
    kprobes = kprobesites.predict(model, start, etext, slide, records,
                                  set(jumps.allowed) | set(jumps.unresolved), name_of, kprobes_built,
                                  image=image, blacklist=blacklist)
    mechanism_of.update((offset, KPROBES) for offset in kprobes.written)
    changed = sorted(o for o in mechanism_of if model[o:o + WORD] != clean_bytes[o:o + WORD])
    modelled = {SCS: scs, ALTERNATIVES: alts, JUMP_LABELS: jumps, FTRACE: ftrace, KPROBES: kprobes, HYP: hyp}
    later: dict[str, dict] = {}
    for name, prediction in modelled.items():
        later[name] = prediction.state
        prediction.state.update(words_explained=0, words_differing_at_sites=0)
        prediction.state.setdefault("resolved", prediction.resolved)
    site_notes: dict[int, list] = {}
    undecided: dict[int, dict] = {}   # word offset -> {mechanism: (status, note)}
    alternates: dict[int, list] = {}  # word offset -> [(mechanism, {word: (status, note)})]
    form_tests = []                   # (mechanism, test, status, note, the mechanism's own sites)
    form_ram_words: set = set()       # a capture word or a clean word in these sets is tested against form_tests
    form_clean_words: set = set()
    for name, prediction in modelled.items():
        for offset, note in prediction.notes.items():
            site_notes.setdefault(offset, []).append(note)
        for offset, (status, note) in prediction.unresolved.items():
            undecided.setdefault(offset, {})[name] = (status, note)
        for offset, words_map in prediction.alternates.items():
            alternates.setdefault(offset, []).append((name, words_map))
        for test, status, note, ram_words, clean_words in prediction.forms:
            form_tests.append((name, test, status, note, prediction.sites))
            form_ram_words.update(ram_words)
            form_clean_words.update(clean_words)
    allowed = jumps.allowed
    scs_form_status = scs.state.pop("form_status", "")
    scs_form_note = scs.state.pop("form_note", "")
    jump_explained: set = set()
    special = set(allowed) | set(site_notes) | set(undecided) | set(alternates)

    def judge(offset: int, rw: int, mw: int, cw: int, tally: bool):
        """None when an allowed jump label word explains ``rw``; else (kind, (name, status) pairs, note)."""
        entry = allowed.get(offset)
        opposite = False
        if entry is not None and rw in entry[0]:
            if entry[1] is None or rw == entry[1]:
                if rw != cw:
                    if tally:
                        jump_explained.add(offset)
                        jumps.state["words_explained"] += 1
                    return None
            else:
                opposite = True
        kind = "unpatched" if (mw != cw and rw == cw) else "changed"
        pairs = set()
        if opposite:
            jump_note = jumps.notes.get(offset)
            notes = [note for note in site_notes.get(offset, ()) if note != jump_note]
            notes.append(f"at a site of jump labels whose word is the opposite of what its key predicts: "
                         f"{jumps.keys.get(offset, 'key not recorded')}; word read {rw:#010x}, word predicted "
                         f"{entry[1]:#010x}; the capture is not taken in one instant, but a site against its key "
                         "is not explained")
            pairs.add((JUMP_LABELS, OPPOSITE))
            if tally:
                jumps.state["sites_opposite_to_key"] += 1
        else:
            notes = list(site_notes.get(offset, ()))
        for name, (status, note) in undecided.get(offset, {}).items():
            pairs.add((name, status))
            if note:
                notes.append(note)
        for name, words_map in alternates.get(offset, ()):
            found = words_map.get(rw)
            if found is not None:
                pairs.add((name, found[0]))
                notes.append(found[1])
        if kind == "changed":
            for name, test, status, note, own in form_tests:
                if offset not in own and test(cw, rw):
                    if status:
                        pairs.add((name, status))
                    notes.append(note)
            if scs_form_note and _scs_form(cw, rw):
                if scs_form_status:
                    pairs.add((SCS, scs_form_status))
                notes.append(scs_form_note)
        if tally:
            for name, _status in pairs:
                later[name]["words_differing_at_sites"] += 1
        return kind, tuple(sorted(pairs)), "; ".join(notes)

    step("kernel text: comparing with the capture")
    capture = _Capture(reader)
    ram = bytearray(length)
    # Pages are cut on virtual pages, so an offset o lies in virtual page (lead + o) // PAGE.
    lead = start % PAGE
    readable = bytearray((lead + length + PAGE - 1) // PAGE + 1)
    region_names = []
    region_counts: dict[str, dict] = {}
    region_stats: dict[str, dict] = {}
    for rname, _r0, _r1, _part in ranges:
        if rname not in region_counts:
            region_names.append(rname)
            region_counts[rname], region_stats[rname] = _new_region(rname, capture.two_copies)
    range_starts = [r0 - start for _n, r0, _r1, _p in ranges]

    def region_at(offset: int):
        index = bisect.bisect_right(range_starts, offset) - 1
        if index >= 0 and offset < ranges[index][2] - start:
            return ranges[index][0]
        return None

    explained_words: list[int] = []
    diffs: dict[int, tuple] = {}   # word offset -> (kind, mechanisms, note)
    not_compared: list[tuple[int, int]] = []
    chunk_info: list[tuple[int, int, object, str]] = []   # (o0, o1, physical of the bytes compared, page-table state)
    elsewhere_rows = []
    unmapped: list[list] = []      # [o0, o1, physical]: pages the page tables do not map; the image copy is compared
    image_pages = []               # (o0, o1, image copy, its physical address, physical of the copy that executes)
    unpack_words = struct.unpack
    for rname, r0, r1, _part in ranges:
        counts = region_counts[rname]
        region = region_stats[rname]
        counts["total"] += (r1 - r0) // WORD
        va = r0 - r0 % PAGE
        while va < r1:
            lo, hi = max(va, r0), min(va + PAGE, r1)
            o0, o1 = lo - start, hi - start
            va += PAGE
            region["pages"] += 1
            data, physical, table_state, other, mapped = capture.read(lo + slide, hi - lo)
            if table_state == "not mapped":
                region["pages_not_mapped_by_page_tables"] += 1
                if unmapped and unmapped[-1][1] == o0:
                    unmapped[-1][1] = o1
                else:
                    unmapped.append([o0, o1, physical])
            elif table_state == "image copy unreadable" and data is not None:
                region["pages_image_copy_unreadable"] += 1
            if data is None:
                region["pages_not_in_capture"] += 1
                counts["not_compared"] += (o1 - o0) // WORD
                if not_compared and not_compared[-1][1] == o0:
                    not_compared[-1] = (not_compared[-1][0], o1)
                else:
                    not_compared.append((o0, o1))
                continue
            if table_state == "elsewhere":
                region["pages_mapped_elsewhere"] += 1
                differs = other is not None and other != data
                image, image_physical = data, physical
                if other is not None:
                    data = other   # compare what the page tables map, which is what executes
                    physical = mapped
                elsewhere_rows.append((o0, o1, physical, other, image, differs, image_physical))
                if differs:
                    image_pages.append((o0, o1, image, image_physical, physical))
            readable[(lead + o0) // PAGE] = 1
            ram[o0:o1] = data
            chunk_info.append((o0, o1, physical, table_state))
            if data == model[o0:o1]:
                region["pages_identical_to_prediction"] += 1
                low, high = bisect.bisect_left(changed, o0), bisect.bisect_left(changed, o1)
                explained_words.extend(changed[low:high])
                counts["explained"] += high - low
                counts["identical"] += (o1 - o0) // WORD - (high - low)
                continue
            view = memoryview(data)
            for b0 in range(o0, o1, BLOCK):
                b1 = min(b0 + BLOCK, o1)
                if view[b0 - o0:b1 - o0] == model[b0:b1]:
                    low, high = bisect.bisect_left(changed, b0), bisect.bisect_left(changed, b1)
                    explained_words.extend(changed[low:high])
                    counts["explained"] += high - low
                    counts["identical"] += (b1 - b0) // WORD - (high - low)
                    continue
                n = (b1 - b0) // WORD
                fmt = f"<{n}I"
                ram_words = unpack_words(fmt, view[b0 - o0:b1 - o0])
                model_words = unpack_words(fmt, model[b0:b1])
                clean_words = unpack_words(fmt, clean_bytes[b0:b1])
                for i in range(n):
                    rw, mw, cw = ram_words[i], model_words[i], clean_words[i]
                    offset = b0 + WORD * i
                    if rw == mw:
                        if mw != cw:
                            counts["explained"] += 1
                            explained_words.append(offset)
                        else:
                            counts["identical"] += 1
                        continue
                    if offset in special or rw in form_ram_words or cw in form_clean_words or (
                            scs_form_note and (cw == hookshape.PACIASP or cw == hookshape.AUTIASP)):
                        verdict = judge(offset, rw, mw, cw, True)
                    else:   # no mechanism has anything to say about this word: the common case, kept cheap
                        verdict = ("unpatched" if (mw != cw and rw == cw) else "changed", (), "")
                    if verdict is None:
                        counts["explained"] += 1
                        explained_words.append(offset)
                        continue
                    diffs[offset] = verdict
    explained_words.sort()

    # The kernel image copy of a page the page tables map elsewhere, where it differs from the copy that executes:
    # compared word by word too, so that a change in either copy is reported. Not part of the word counts.
    image_diffs: dict[int, tuple] = {}
    image_ram = bytearray(ram) if image_pages else ram
    for o0, o1, image, _image_physical, _physical in image_pages:
        image_ram[o0:o1] = image
        for offset in range(o0, o1, WORD):
            rw = struct.unpack_from("<I", image, offset - o0)[0]
            mw = struct.unpack_from("<I", model, offset)[0]
            if rw == mw:
                continue
            cw = struct.unpack_from("<I", clean_bytes, offset)[0]
            verdict = judge(offset, rw, mw, cw, False)
            if verdict is not None:
                image_diffs[offset] = verdict

    if not have_tables:
        _slide_notes(diffs, ram, clean_bytes, start, length, slide, clean)
        _slide_notes(image_diffs, image_ram, clean_bytes, start, length, slide, clean)

    # the image head (_text .. _stext): compared for information only (design 5.11)
    image_head = _image_head(capture, model, start, stext, slide)

    step("kernel text: runs, functions and hook shapes")
    module_list = list(modules or ())
    area_list = list(areas or ())

    def symbol_of(link: int):
        found = functions.at(link)
        if found is None:
            return None, "", ""
        s, _e, n = found
        return found, n, f"{link - s:#x}"

    def readable_range(o: int, n: int) -> bool:
        if o < 0 or o + n > length:
            return False
        return all(readable[p] for p in range((lead + o) // PAGE, (lead + o + n - 1) // PAGE + 1))

    def classify(target: int, at_site: bool):
        """(class, whether the shape makes the run a possible inline hook)."""
        link_target = (target - slide) & MASK64
        rname = region_at(link_target - start) if start <= link_target < end else None
        if rname is not None:
            link_offset = (link_target - start) - (link_target - start) % WORD
            window = min(TARGET_WINDOW_WORDS * WORD, length - link_offset)
            plain, pending = False, set()
            for o in range(link_offset, link_offset + window, WORD):
                entry = diffs.get(o)
                if entry is not None:
                    if entry[1]:
                        pending.update(entry[1])
                    else:
                        plain = True
            if plain:
                return f"{rname}, on not-explained bytes", True
            # A branch written by a mechanism at its own located site may land on bytes another mechanism could not
            # decide, or on a page that was not read: that is left to that mechanism's status, not a hook.
            if pending:
                where = ", ".join(sorted(f"{name} ({status})" for name, status in pending))
                return f"{rname}, at a site of {where}", not at_site
            if not readable_range(link_offset, window):
                return f"{rname}, not compared", not at_site
            return rname, False
        for module in module_list:
            base, size = getattr(module, "core_base", 0), getattr(module, "core_size", 0)
            if size and base <= target < base + size:
                return f"module {module.name}", True
        if clean.text_va is not None and clean.end_va is not None and \
                clean.text_va + slide <= target < clean.end_va + slide:
            _found, name, offset = symbol_of(target - slide)
            return "kernel image outside the compared code" + (f" ({name}+{offset})" if name else ""), True
        for area in area_list:
            if getattr(area, "start", 0) <= target < getattr(area, "end", 0):
                caller = getattr(area, "caller", "")
                return "vmalloc area" + (f" ({caller})" if caller else ""), True
        try:
            probe = reader.read(target, WORD)
        except Exception:  # noqa: BLE001 - an unreadable target is a class, never a failure
            probe = None
        return ("not explained (outside kernel text, readable)" if probe is not None else "not readable"), True

    def make_runs(diff_map, buffer):
        """Runs of differing words with the same result, kind, mechanisms, note, change shape and function.

        A run is contiguous, and the compared ranges of different regions are not, so a run has one region.
        """
        made = []
        for offset in sorted(diff_map):
            kind, mechanisms, note = diff_map[offset]
            result = _label(mechanisms)
            found, _name, _off = symbol_of(start + offset)
            shape_text = ""
            if offset + WORD <= length:
                shape_text = change_shape(struct.unpack_from("<I", clean_bytes, offset)[0],
                                          struct.unpack_from("<I", buffer, offset)[0])
            key = (result, kind, mechanisms, note, found, shape_text)
            if made and made[-1]["end"] == offset and made[-1]["key"] == key:
                made[-1]["end"] = offset + WORD
                continue
            made.append({"start": offset, "end": offset + WORD, "key": key, "result": result, "kind": kind,
                         "mechanisms": set(mechanisms), "note": note, "shape": None, "target": None,
                         "target_class": "", "absorbed": False, "region": region_at(offset),
                         "change_shape": shape_text})
        return made

    def scan(runs, buffer, diff_map):
        """Test each run for hook shapes; a shape whose target is ordinary is noted and the scan goes on."""
        for index, run in enumerate(runs):
            if run["absorbed"]:
                continue
            at_site = bool({name for name, _status in run["mechanisms"]} & SITE_MECHANISMS)
            resume = run["start"]
            scan_end = min(run["end"], run["start"] + SHAPE_SCAN_WORDS * WORD)
            for offset in range(run["start"], scan_end, WORD):
                if offset < resume:
                    continue
                direct = offset - run["start"] < DIRECT_WORDS * WORD and \
                    SLIDE_NOTE not in diff_map.get(offset, ("", (), ""))[2]
                shape = hookshape.find(buffer, offset, start + slide + offset, direct)
                if shape is None or not readable_range(offset, shape.length):
                    continue
                target_class, is_hook = classify(shape.target, at_site)
                if not is_hook:
                    if run["shape"] is None:
                        run["shape"], run["target"], run["target_class"] = shape, shape.target, target_class
                    _f, name, off = symbol_of(shape.target - slide)
                    where = f"{name}+{off}" if name and off != "0x0" else (name or f"{shape.target:#x}")
                    if target_class in (REGION, RODATA_REGION):
                        said = f"decoded target {where} is ordinary {target_class}"
                    else:
                        said = f"decoded target {where} is on {target_class}"
                    run["note"] = _join(run["note"], said)
                    resume = offset + shape.length
                    continue
                run["shape"], run["target"], run["target_class"] = shape, shape.target, target_class
                run["result"] = HOOK
                shape_end = offset + shape.length
                for later_run in runs[index + 1:]:
                    if later_run["start"] >= max(shape_end, run["end"]):
                        break
                    later_run["absorbed"] = True
                    run["mechanisms"].update(later_run["mechanisms"])
                    run["end"] = max(run["end"], later_run["end"])
                run["end"] = max(run["end"], shape_end)
                break
        return [r for r in runs if not r["absorbed"]]

    runs = scan(make_runs(diffs, ram), ram, diffs)
    image_runs = scan(make_runs(image_diffs, image_ram), image_ram, image_diffs) if image_diffs else []

    # pointer authentication removed: a change shape on words that stay not explained (counted by function, in
    # the copy that is counted; kernel image copy rows carry the shape but are not counted)
    pac_by_function: dict[str, int] = {}
    pac_words = 0
    for run in runs:
        if run["result"] == HOOK or not run["change_shape"]:
            continue
        words_in_run = sum(1 for o in range(run["start"], run["end"], WORD) if o in diffs)
        _found, name, _off = symbol_of(start + run["start"])
        label = name or "(no symbol)"
        pac_by_function[label] = pac_by_function.get(label, 0) + words_in_run
        pac_words += words_in_run

    # word counts by result
    hook_words: list[int] = []
    pending_words: list[int] = []
    undecided_words: list[int] = []
    disagree_words: list[int] = []
    plain_words: list[int] = []
    site_names: set = set()
    for run in runs:
        counts = region_counts[run["region"] or REGION]
        for offset in range(run["start"], run["end"], WORD):
            entry = diffs.get(offset)
            if entry is None:
                continue
            if run["result"] == HOOK:
                hook_words.append(offset)
                counts["possible_inline_hook"] += 1
            elif entry[1]:
                site_names.update(name for name, _status in entry[1])
                if _label(entry[1]) == DISAGREES:
                    disagree_words.append(offset)
                    counts["not_explained_jump_label_disagrees_with_key"] += 1
                elif _label(entry[1]) == UNRESOLVED:
                    undecided_words.append(offset)
                    counts["not_explained_mechanism_could_not_decide"] += 1
                else:
                    pending_words.append(offset)
                    counts["not_explained_mechanism_not_yet_modelled"] += 1
            else:
                plain_words.append(offset)
                counts["not_explained_" + entry[0]] += 1
    image_hooks = sum(1 for r in image_runs if r["result"] == HOOK)

    # functions: those that overlap a compared range
    function_counts = {label: 0 for label in ORDER}
    with_findings = []
    nc_starts = [a for a, _b in not_compared]
    for s, e, name in functions.items:
        if not any(s < r1 and e > r0 for _n, r0, r1, _p in ranges):
            continue
        o0, o1 = max(s, start) - start, min(e, end) - start
        result = IDENTICAL
        for label, offsets in ((HOOK, hook_words), (NOT_EXPLAINED, plain_words), (DISAGREES, disagree_words),
                               (UNRESOLVED, undecided_words), (PENDING, pending_words)):
            if bisect.bisect_left(offsets, o1) > bisect.bisect_left(offsets, o0):
                result = label
                break
        else:
            position = bisect.bisect_right(nc_starts, o1 - 1) - 1
            if position >= 0 and not_compared[position][1] > o0:
                result = NOT_COMPARED
            elif bisect.bisect_left(explained_words, o1) > bisect.bisect_left(explained_words, o0):
                result = EXPLAINED
        function_counts[result] += 1
        if result != IDENTICAL:
            with_findings.append((ORDER.index(result), s, name, result))
    with_findings.sort()
    by_name = {}
    for _rank, _s, name, result in with_findings[:FUNCTION_LIST_CAP]:
        by_name.setdefault(name, result)

    # rows
    def chunk_of(offset: int, chunks, starts):
        position = bisect.bisect_right(starts, offset) - 1
        if position >= 0 and chunks[position][1] > offset:
            return chunks[position]
        return None

    chunk_starts = [c[0] for c in chunk_info]
    image_chunks = [(o0, o1, image_physical, "image copy") for o0, o1, _i, image_physical, _p in image_pages]
    image_starts = [c[0] for c in image_chunks]
    executing = {o0: physical for o0, _o1, _i, _ip, physical in image_pages}

    def run_row(run, buffer, image_copy: bool) -> dict:
        o0, o1 = run["start"], min(run["end"], length)
        link = start + o0
        found, name, offset = symbol_of(link)
        chunk = chunk_of(o0, image_chunks, image_starts) if image_copy else chunk_of(o0, chunk_info, chunk_starts)
        physical = ""
        if chunk is not None and chunk[2] is not None:
            physical = f"{chunk[2] + (o0 - chunk[0]):#x}"
        table_state = chunk[3] if chunk is not None else "not made"
        result_text = run["result"]
        if run["result"] in (PENDING, UNRESOLVED, DISAGREES):
            result_text = _result_text(run["mechanisms"])
        note = run["note"]
        waiting = sorted(name for name, status in run["mechanisms"] if status == NOT_YET)
        if waiting:
            note = _join(f"at a site of {', '.join(waiting)}, which this version does not predict", note)
        if image_copy:
            other = executing.get(chunk[0]) if chunk is not None else None
            where = f" (at {other:#x})" if other is not None else ""
            note = _join("kernel image copy of a page the page tables map elsewhere; this copy is not the one "
                         f"that executes{where}", note)
            differs_text = "yes (this row is the kernel image copy)"
        else:
            differs_text = _table_text(table_state, elsewhere_rows, o0)
        shape = run["shape"]
        anchor = start + (shape.offset if shape is not None else o0)
        anchor_function = functions.at(anchor)
        at_start = ""
        if anchor_function is not None:
            at_start = "yes" if anchor - anchor_function[0] in (0, 4, 8) else "no"
        return {
            "region": run["region"] or REGION, "address": f"0x{link + slide:016x}", "physical_address": physical,
            "length": o1 - o0, "symbol": name, "symbol_offset": offset, "at_function_start": at_start,
            "result": result_text, "kind": run["kind"], "mechanism_note": note,
            "clean_hex": _hex(clean_bytes[o0:o1]), "predicted_hex": _hex(model[o0:o1]),
            "ram_hex": _hex(buffer[o0:o1]), "ram_sha256": hashlib.sha256(buffer[o0:o1]).hexdigest(),
            "hook_shape": shape.name if shape is not None else "",
            "hook_target": f"0x{run['target']:016x}" if run["target"] is not None else "",
            "hook_target_class": run["target_class"],
            "page_table_copy_differs": differs_text,
            "change_shape": run["change_shape"] if run["result"] != HOOK else "",
            "_rank": 0 if run["result"] == HOOK else 2, "_offset": o0}

    rows = [run_row(run, ram, False) for run in runs]
    rows += [run_row(run, image_ram, True) for run in image_runs]
    for o0, o1, physical, other, image, differs, image_physical in elsewhere_rows:
        link = start + o0
        _found, name, offset = symbol_of(link)
        mapped = "unreadable" if other is None else ("different bytes" if differs else "the same bytes")
        image_at = "" if image_physical is None else f" (at {image_physical:#x})"
        rows.append({
            "region": region_at(o0) or REGION, "address": f"0x{link + slide:016x}",
            "physical_address": "" if physical is None else f"{physical:#x}", "length": o1 - o0,
            "symbol": name, "symbol_offset": offset, "at_function_start": "", "result": ELSEWHERE,
            "kind": "page table", "mechanism_note": f"the page tables map this page away from the kernel image "
                                                    f"copy{image_at}; the page-table copy holds {mapped}",
            "clean_hex": _hex(clean_bytes[o0:o1]), "predicted_hex": _hex(model[o0:o1]),
            "ram_hex": _hex(other if other is not None else image),
            "ram_sha256": hashlib.sha256(other if other is not None else image).hexdigest(),
            "hook_shape": "", "hook_target": "", "hook_target_class": "",
            "page_table_copy_differs": "yes" if differs else "no", "change_shape": "", "_rank": 1,
            "_offset": o0})
    for o0, o1, physical in unmapped:
        link = start + o0
        _found, name, offset = symbol_of(link)
        rows.append({
            "region": region_at(o0) or REGION, "address": f"0x{link + slide:016x}",
            "physical_address": "" if physical is None else f"{physical:#x}", "length": o1 - o0,
            "symbol": name, "symbol_offset": offset, "at_function_start": "", "result": UNMAPPED,
            "kind": "page table", "mechanism_note": "the page tables give no translation for this kernel text page; "
                                                    "the kernel image copy was compared, and what executes here, if "
                                                    "anything, was not read",
            "clean_hex": _hex(clean_bytes[o0:o1]), "predicted_hex": _hex(model[o0:o1]),
            "ram_hex": _hex(ram[o0:o1]), "ram_sha256": hashlib.sha256(ram[o0:o1]).hexdigest(),
            "hook_shape": "", "hook_target": "", "hook_target_class": "",
            "page_table_copy_differs": "not mapped by the page tables", "change_shape": "", "_rank": 1,
            "_offset": o0})
    for o0, o1 in not_compared:
        link = start + o0
        _found, name, offset = symbol_of(link)
        rows.append({
            "region": region_at(o0) or REGION, "address": f"0x{link + slide:016x}", "physical_address": "",
            "length": o1 - o0, "symbol": name, "symbol_offset": offset, "at_function_start": "",
            "result": NOT_COMPARED, "kind": "page not in the capture",
            "mechanism_note": "the page could not be read from the capture",
            "clean_hex": _hex(clean_bytes[o0:o1]), "predicted_hex": _hex(model[o0:o1]), "ram_hex": "",
            "ram_sha256": "", "hook_shape": "", "hook_target": "", "hook_target_class": "",
            "page_table_copy_differs": "", "change_shape": "", "_rank": 2, "_offset": o0})
    rows.sort(key=lambda r: (r["_rank"], r["_offset"]))
    total_rows = len(rows)
    for row in rows:
        del row["_rank"], row["_offset"]
    written = rows[:row_cap]

    by_mechanism_region: dict[str, dict] = {name: {} for name in region_names}
    for offset in explained_words:
        name = JUMP_LABELS if offset in jump_explained else mechanism_of.get(offset, RELOCATION)
        tally = by_mechanism_region[region_at(offset) or REGION]
        tally[name] = tally.get(name, 0) + 1
    by_mechanism: dict[str, int] = {}
    for tally in by_mechanism_region.values():
        for name, value in tally.items():
            by_mechanism[name] = by_mechanism.get(name, 0) + value
    for name, prediction in modelled.items():
        prediction.state["words_explained"] = by_mechanism.get(name, 0)
    kprobes.state["explained_addresses"] = [f"0x{start + offset + slide:016x}" for offset in explained_words
                                            if offset not in jump_explained and mechanism_of.get(offset) == KPROBES]
    hyp_span = clean.span("__hyp_text_start", "__hyp_text_end")
    if hyp_span is not None and stext <= hyp_span[0] < hyp_span[1] <= etext:
        h0, h1 = hyp_span[0] - start, hyp_span[1] - start
        pages = range((lead + h0) // PAGE, (lead + h1 - 1) // PAGE + 1)
        hyp.state["hyp_text_pages"] = len(pages)
        hyp.state["hyp_text_pages_not_compared"] = sum(1 for p in pages if not readable[p])
    image_copy_hooks: dict[str, int] = {name: 0 for name in region_names}
    image_copy_words: dict[str, int] = {name: 0 for name in region_names}
    for offset in image_diffs:
        image_copy_words[region_at(offset) or REGION] += 1
    for run in image_runs:
        if run["result"] == HOOK:
            image_copy_hooks[run["region"] or REGION] += 1
    image_page_counts: dict[str, int] = {name: 0 for name in region_names}
    for o0, _o1, _i, _ip, _p in image_pages:
        image_page_counts[region_at(o0) or REGION] += 1
    regions = []
    for rname in region_names:
        region = region_stats[rname]
        parts = [(r0, r1, part) for n, r0, r1, part in ranges if n == rname]
        first, last = parts[0][0], parts[-1][1]
        region.update(start=f"0x{first + slide:016x}", end=f"0x{last + slide:016x}",
                      link_start=f"0x{first:016x}", link_end=f"0x{last:016x}",
                      bytes=sum(r1 - r0 for r0, r1, _p in parts), words=region_counts[rname],
                      explained_by_mechanism=dict(sorted(by_mechanism_region[rname].items())),
                      image_copy={"pages_differing_from_the_copy_that_executes": image_page_counts[rname],
                                  "words_differing_from_the_prediction": image_copy_words[rname],
                                  "possible_inline_hooks": image_copy_hooks[rname],
                                  "basis": "pages the page tables map elsewhere: the word counts above are of the "
                                           "copy the page tables map; the kernel image copy is compared as well and "
                                           "its runs are rows, not counts"})
        if rname == RODATA_REGION:
            region["parts"] = [{"part": part, "link_start": f"0x{r0:016x}", "link_end": f"0x{r1:016x}",
                                "bytes": r1 - r0} for r0, r1, part in parts]
        regions.append(region)
    if not any(n == RODATA_REGION for n, _a, _b, _p in ranges):
        regions.append({"name": RODATA_REGION, "state": "not compared (the reference names none of "
                                                         + ", ".join(f"{a} .. {b}" for a, b, _p in RODATA_TEXT_PARTS)
                                                         + ")", "words": {"total": 0}})
    relocation["resolved"] = relocation["state"].startswith(RESOLVED_PREFIXES)
    # Relocation has its explained-word count too, so the counts by mechanism add up to "explained".
    relocation["words_explained"] = by_mechanism.get(RELOCATION, 0)
    mechanisms = {RELOCATION: relocation}
    mechanisms.update({name: later[name] for name in MODELLED})
    if not have_tables:
        mechanisms[RELOCATION]["notes"].append(
            "fallback: an aligned 8-byte word that differs by exactly the slide (or is 0 in the clean file and "
            "points into _text .. _end once the slide is removed) is noted, and stays not explained")
    total = _sum_counts(region_counts[n] for n in region_names)
    pages = _sum_counts(region_stats[n] for n in region_names)
    document = {
        "format": FORMAT, "tool": tool_id(), "basis": BASIS, "seconds": None,
        "slide": hex(slide), "regions": regions, "image_head": image_head, "mechanisms": mechanisms,
        "functions": {"counts": {_label_key(k): v for k, v in function_counts.items()},
                      "by_name": by_name, "by_name_total": len(with_findings),
                      "by_name_truncated": len(with_findings) > FUNCTION_LIST_CAP,
                      "by_name_cap": FUNCTION_LIST_CAP,
                      "symbol_source": clean.symbol_source},
        "words_all_regions": total,
        "explained_by_mechanism": dict(sorted(by_mechanism.items())),
        "pointer_authentication_removed": {
            "words": pac_words, "functions": len(pac_by_function),
            "by_function": dict(sorted(pac_by_function.items())), "note": PAC_REMOVED_NOTE},
        "rows_total": total_rows, "rows_written": len(written), "row_cap": row_cap,
        "truncated": total_rows > len(written), "hex_cap_bytes": HEX_CAP,
        "sentences": [NOT_PROOF, OWN_KERNEL, INSTANT_NOTE, EXPLAINED_MEANING], "limits": list(LIMITS),
    }
    if total_rows > len(written):
        document["truncated_note"] = (f"{total_rows:,} rows, {len(written):,} written (cap {row_cap:,}; possible "
                                      "inline hooks first, then by address). So many differences almost always "
                                      "mean a missing mechanism or a wrong reference. Every count is exact.")
    document["state"] = _state(total, pages, mechanisms, runs, image_hooks, site_names,
                               document["pointer_authentication_removed"])
    document["seconds"] = round(time.monotonic() - started, 2)
    # the clean and predicted images (link addresses from ``start``) for reverse-hook; never written by ram-map
    images = {"start": start, "clean": bytes(clean_bytes), "predicted": bytes(model)}
    return {"document": document, "rows": written, "all_rows_total": total_rows, "images": images}


def _sum_counts(items) -> dict:
    out: dict = {}
    for item in items:
        for key, value in item.items():
            if isinstance(value, int) and not isinstance(value, bool):
                out[key] = out.get(key, 0) + value
    return out


def _image_head(capture, model: bytearray, start: int, stext: int, slide: int) -> dict:
    """The image head (_text .. _stext): reported, never an indicator; the kernel does not keep it after boot."""
    length = stext - start
    basis = ("_text .. _stext (the Image header and head text) is not reserved or mapped after boot (arch/arm64/mm/"
             "init.c line 383 and mmu.c line 723 at v6.1), so a difference there cannot be told from page reuse")
    if length <= 0:
        return {"result": "not compared (the reference does not name _text before _stext)", "bytes": 0,
                "basis": basis}
    data = capture.read(start + slide, length)[0]
    if data is None:
        return {"result": "not compared (the range is not in the capture)", "bytes": length, "basis": basis}
    differing = sum(1 for o in range(0, length - length % WORD, WORD) if data[o:o + WORD] != model[o:o + WORD])
    if not differing:
        return {"result": "identical (equal to the clean file)", "bytes": length, "words_differing": 0,
                "basis": basis}
    return {"result": "not compared (the kernel does not keep this range after boot)", "bytes": length,
            "words_differing": differing, "basis": basis}


def _join(first: str, second: str) -> str:
    return "; ".join(part for part in (first, second) if part)


def _label_key(label: str) -> str:
    return {PENDING: "not explained (mechanism not yet modelled)"}.get(label, label)


def _label(pairs) -> str:
    """The result of a word from the (mechanism, status) pairs of the mechanisms that could not decide it."""
    if not pairs:
        return NOT_EXPLAINED
    if any(status == OPPOSITE for _name, status in pairs):
        return DISAGREES
    if all(status == NOT_YET for _name, status in pairs):
        return PENDING
    return UNRESOLVED


def _table_text(state: str, elsewhere_rows, offset: int) -> str:
    if state == "elsewhere":
        for o0, o1, _physical, _other, _image, differs, _image_physical in elsewhere_rows:
            if o0 <= offset < o1:
                return "yes" if differs else "no (mapped elsewhere, same bytes)"
    return {"same": "no", "not mapped": "not mapped by the page tables", "not made": "not checked",
            "image copy unreadable": "image copy unreadable; page-table copy used"}.get(state, state)


def _slide_notes(diffs: dict, ram, clean_bytes, start: int, length: int, slide: int, clean) -> None:
    """Without relocation tables: note words of an aligned 8-byte value that differs by exactly the slide."""
    note = SLIDE_NOTE
    low = clean.text_va
    high = clean.end_va
    for offset in list(diffs):
        kind, mechanisms, existing = diffs[offset]
        aligned = (start + offset) - (start + offset) % 8 - start
        if aligned < 0 or aligned + 8 > length:
            continue
        r = struct.unpack_from("<Q", ram, aligned)[0]
        c = struct.unpack_from("<Q", clean_bytes, aligned)[0]
        by_slide = (r - c) & MASK64 == slide & MASK64
        if not by_slide and c == 0 and low is not None and high is not None:
            by_slide = low <= (r - slide) & MASK64 < high
        if by_slide:
            diffs[offset] = (kind, mechanisms, _join(existing, note))


def _kprobe_text(mechanisms: dict) -> str:
    """The words explained by armed kprobes, with their addresses, or "" when there are none."""
    addresses = (mechanisms.get(KPROBES) or {}).get("explained_addresses") or []
    if not addresses:
        return ""
    shown = ", ".join(addresses[:16]) + (f" and {len(addresses) - 16:,} more" if len(addresses) > 16 else "")
    return (f"{len(addresses):,} word{'s' if len(addresses) != 1 else ''} explained by armed kprobes (at {shown}): "
            f"{KPROBE_EXPLAINED_NOTE}")


def _pac_text(pac) -> str:
    """The pointer authentication removed count with its functions, or "" when there is none."""
    words = (pac or {}).get("words") or 0
    if not words:
        return ""
    by_function = pac.get("by_function") or {}
    shown = ", ".join(f"{name} {count:,}" for name, count in list(by_function.items())[:16])
    if len(by_function) > 16:
        shown += f" and {len(by_function) - 16:,} more"
    functions = len(by_function)
    return (f"{words:,} of the not explained word{'s' if words != 1 else ''} {'have' if words != 1 else 'has'} "
            f"the shape {PAC_REMOVED} (NOP where the clean kernel has a PAC or AUT instruction), in "
            f"{functions:,} function{'s' if functions != 1 else ''} ({shown}); the tool does not decide who made "
            "the change")


def _state(counts: dict, region: dict, mechanisms: dict, runs, image_hooks: int = 0, site_names=(),
           pac=None) -> dict:
    hooks = sum(1 for r in runs if r["result"] == HOOK)
    unmapped = region["pages_not_mapped_by_page_tables"]
    elsewhere = region["pages_mapped_elsewhere"]
    disagree = counts.get("not_explained_jump_label_disagrees_with_key", 0)
    at_sites = (counts["not_explained_mechanism_not_yet_modelled"] + counts["not_explained_mechanism_could_not_decide"]
                + disagree)
    not_explained = counts["not_explained_changed"] + counts["not_explained_unpatched"] + at_sites
    compared = counts["total"] - counts["not_compared"]
    nc_pages = region["pages_not_in_capture"]
    nc_text = (f"{counts['not_compared']:,} words in {nc_pages:,} page{'s' if nc_pages != 1 else ''} not compared"
               if counts["not_compared"] else "every page read")
    kprobe_text = _kprobe_text(mechanisms)
    tally = (f"{counts['identical']:,} identical, {counts['explained']:,} explained, {not_explained:,} not "
             f"explained ({counts['not_explained_mechanism_not_yet_modelled']:,} at sites of mechanisms not yet "
             f"modelled, {counts['not_explained_mechanism_could_not_decide']:,} at sites a modelled mechanism could "
             f"not decide, {disagree:,} at jump label sites that disagree with their key), "
             f"{counts['possible_inline_hook']:,} in possible inline hooks; {nc_text}")
    if unmapped:
        tally += f"; {unmapped:,} text page{'s' if unmapped != 1 else ''} {UNMAPPED}"
    if kprobe_text:
        tally += f"; {kprobe_text}"
    pac_text = _pac_text(pac)
    if pac_text:
        tally += f"; {pac_text}"
    unresolved = [name for name, m in mechanisms.items()
                  if not m.get("resolved", str(m.get("state", "")).startswith(RESOLVED_PREFIXES))
                  or name in site_names]
    if hooks or elsewhere:
        parts = []
        if hooks:
            parts.append(f"{hooks:,} possible inline hook{'s' if hooks != 1 else ''}")
        if elsewhere:
            parts.append(f"{elsewhere:,} text page{'s' if elsewhere != 1 else ''} mapped elsewhere by the page "
                         "tables")
        if image_hooks:
            parts.append(f"{image_hooks:,} possible inline hook{'s' if image_hooks != 1 else ''} in the kernel image "
                         "copy of those pages")
        return {"status": FOUND, "reason": "", "summary": f"{FOUND}: " + ", ".join(parts) + f"; {tally}"}
    if compared == 0:
        reason = "no kernel text page could be read from the capture"
        return {"status": UNKNOWN, "reason": reason, "summary": f"{UNKNOWN} ({reason}); {tally}"}
    if not_explained:
        if unresolved:
            plain = counts["not_explained_changed"] + counts["not_explained_unpatched"]
            where = []
            if plain:
                where.append(f"{plain:,} at no site of any mechanism")
            if at_sites:
                where.append(f"{at_sites:,} at sites of {', '.join(sorted(site_names))}" if site_names
                             else f"{at_sites:,} at sites of mechanisms")
            reason = (f"{not_explained:,} word{' is' if not_explained == 1 else 's are'} not explained "
                      f"({', '.join(where)}); these mechanisms are not modelled in this version, have records "
                      "that are unavailable or disagree, or could not decide a site, so a word cannot be ruled "
                      "out as their effect: " + ", ".join(unresolved))
            return {"status": UNKNOWN, "reason": reason, "summary": f"{UNKNOWN} ({reason}); {tally}"}
        return {"status": FOUND, "reason": "", "summary": f"{FOUND}: {not_explained:,} words not explained with "
                                                          f"every mechanism resolved; {tally}"}
    if unmapped:
        reason = (f"{unmapped:,} kernel text page{'s are' if unmapped != 1 else ' is'} {UNMAPPED}; what executes "
                  "there, if anything, was not read")
        return {"status": UNKNOWN, "reason": reason, "summary": f"{UNKNOWN} ({reason}); {tally}"}
    return {"status": NONE_FOUND, "reason": "", "summary": f"{NONE_FOUND}: {tally}"}


# ---- verification, then comparison ----

def _checks_rows(checks) -> list[dict]:
    return [{"name": c.name, "result": c.result, "detail": c.detail} for c in checks]


def _level_text(clean, ran: bool) -> str:
    """The reference level said in every output: the level that ran, or why none did."""
    if clean is None or not ran:
        named = "" if clean is None or clean.level is None else f" (given as {clean.level_text})"
        return "no reference level ran: the comparison was refused" + named
    return clean.level_text


def refused(reason: str, checks=(), clean=None) -> dict:
    """The result when no comparison may be made."""
    document = {
        "format": FORMAT, "tool": tool_id(), "basis": BASIS, "seconds": 0.0, "slide": None,
        "reference": clean.describe() if clean is not None else None,
        "reference_level": None, "reference_level_text": _level_text(clean, False),
        "verification": {"result": "refused", "reason": reason, "checks": _checks_rows(checks), "slide": None},
        "regions": [], "mechanisms": {}, "functions": {"counts": {}, "by_name": {}},
        "rows_total": 0, "rows_written": 0, "row_cap": ROW_CAP, "truncated": False, "hex_cap_bytes": HEX_CAP,
        "state": {"status": UNKNOWN, "reason": reason, "summary": f"{UNKNOWN} ({reason})"},
        "sentences": [NOT_PROOF, OWN_KERNEL, INSTANT_NOTE, EXPLAINED_MEANING], "limits": list(LIMITS),
    }
    result = {"document": document, "rows": [], "checks": list(checks), "slide": None}
    result["section"] = check_section(result)
    return result


def run(clean, profile, reader, *, modules=(), areas=(), refusal: str = "", progress=None,
        row_cap: int = ROW_CAP) -> dict:
    """Verify the reference against the capture (stage 1), then compare kernel text (stages 2 to 4)."""
    if refusal:
        return refused(refusal, (), clean)
    checks, slide = cleanref.verify_build(clean, profile, reader)
    if slide is None:
        return refused(cleanref.refusal_reason(checks) or "the reference was not accepted", checks, clean)
    try:
        _unique, capture_duplicates, _absolute = cleanref._capture_symbols(profile)
        result = compare(clean, checks, slide, reader, modules=modules, areas=areas,
                         capture_symbols=getattr(profile, "symbols", {}), progress=progress, row_cap=row_cap,
                         field_offset=getattr(profile, "offset", None), duplicates=capture_duplicates,
                         type_size=getattr(profile, "size", None),
                         image_offset=getattr(profile, "image_offset", None),
                         va_bits=getattr(getattr(profile, "arch", None), "va_bits", None))
    except TextCompareError as error:
        return refused(str(error), checks, clean)
    document = result["document"]
    document["reference"] = clean.describe()
    document["reference_level"] = clean.level
    document["reference_level_text"] = _level_text(clean, True)
    document["verification"] = {"result": "accepted", "reason": "every build check passed or could not be made",
                                "checks": _checks_rows(checks), "slide": hex(slide)}
    result["checks"] = list(checks)
    result["slide"] = slide
    result["section"] = check_section(result)
    return result


def check_section(result: dict) -> dict:
    """The kernel_text section of kernel-checks.json."""
    document = result["document"]
    state = document["state"]
    indicators = []
    for row in result["rows"]:
        if row["result"] in (HOOK, ELSEWHERE):
            indicators.append({key: row[key] for key in ("address", "symbol", "symbol_offset", "result", "hook_shape",
                                                         "hook_target", "hook_target_class")})
    regions = document["regions"]
    counts = document.get("words_all_regions") or (regions[0].get("words", {}) if regions else {})
    unmapped = sum(r.get("pages_not_mapped_by_page_tables", 0) for r in regions)
    notes = [document["reference_level_text"]] if document.get("reference_level_text") else []
    if document.get("truncated"):
        notes.append(document.get("truncated_note", ""))
    if counts.get("not_compared"):
        notes.append(f"{counts['not_compared']:,} words not compared (pages not in the capture); never "
                     "counted as identical")
    if unmapped:
        notes.append(f"{unmapped:,} kernel text pages {UNMAPPED}; the kernel image copy was compared there")
    head = document.get("image_head")
    if head:
        notes.append(f"image head (_text .. _stext): {head['result']}; never an indicator")
    kprobe_text = _kprobe_text(document.get("mechanisms") or {})
    if kprobe_text:
        notes.append(kprobe_text)
    pac = document.get("pointer_authentication_removed") or {}
    if pac.get("words"):
        notes.append(PAC_REMOVED_NOTE)
    if state["status"] == FOUND and not indicators:
        indicators.append({"result": "not explained differences with every mechanism resolved",
                           "rows": document.get("rows_total", 0)})
    return {"status": state["status"], "result": state["summary"], "summary": state["summary"],
            "reason": state["reason"], "indicators": indicators, "counts": counts,
            "rows_total": document.get("rows_total", 0), "file": "kernel-text.json", "notes": notes,
            "reference_level": document.get("reference_level"),
            "pointer_authentication_removed": {key: pac[key] for key in ("words", "functions", "by_function")
                                               if key in pac},
            "sentences": [NOT_PROOF, OWN_KERNEL]}


def write_outputs(result: dict, out: Path) -> dict:
    """Write kernel-text.json and kernel-text-differences.csv in ``out``; never overwrites. Returns name -> path."""
    from ..report import csv_safe

    out = Path(out)
    json_path = out / "kernel-text.json"
    csv_path = out / "kernel-text-differences.csv"
    with open(json_path, "x", encoding="utf-8") as handle:
        json.dump(result["document"], handle, indent=2)
    with open(csv_path, "x", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(COLUMNS)
        for row in result["rows"]:
            writer.writerow([csv_safe(row[c]) if isinstance(row[c], str) else row[c] for c in COLUMNS])
    return {json_path.name: json_path, csv_path.name: csv_path}
