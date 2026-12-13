"""Allowed words at jump label (static key) sites, from the clean table checked against the capture's.

Stage 3.

A site is compiled as NOP or as ``B`` to its target
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/jump_label.h,
lines 18 to 50) and toggled at run time to ``B target`` or NOP
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/jump_label.c,
lines 13 to 28; the Android tag android14-6.1-2025-02_r5 splits this into
``arch_jump_label_transform_queue`` with the same two words,
https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/kernel/jump_label.c#14).
The branch is ``aarch64_insn_gen_branch_imm(code, target, NOLINK)``: offset
``target - code``, which must be word aligned and within [-128 MiB, 128 MiB),
else the kernel writes a fault instruction instead
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/lib/insn.c,
lines 326 to 370); such an entry is not predicted here.

Record: ``__start___jump_table .. __stop___jump_table``, 16-byte ``struct
jump_entry { s32 code; s32 target; long key; }``, each relative to its own
field; bit 0 of ``key`` is the branch default and bit 1 marks an init-text
site (https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/jump_label.h,
lines 117 to 167). The table stays in RAM and is sorted there at boot, the
swap moving each relative field by the distance moved so that the absolute
values do not change
(https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/jump_label.c,
lines 63 to 91 and 480), and ``jump_entry_set_init`` sets bit 1 (lines 491
and 614). So the capture's table, read at the slid address and turned into
absolute ``(code, target, key, bit 0)`` tuples with the slide removed and bit
1 ignored, must equal the clean table's tuples as a multiset. If it cannot
be read, or differs, the state is "record unavailable" and no site is
explained: a changed table must not explain a changed word.

Rule for a verified entry whose code is in kernel text: the allowed words
are NOP 0xd503201f and the branch above. The expected one is the branch
when ``static_key_enabled(key) XOR bit 0``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/jump_label.c,
lines 389 to 397), where ``static_key_enabled`` is ``static_key_count() > 0``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/jump_label.h,
lines 402 to 409) and ``static_key_count`` returns the first field
``enabled`` (an ``atomic_t`` at offset 0 of ``struct static_key``, lines 85
to 86), or 1 when it is negative (kernel/jump_label.c lines 104 to 114). So
the key is enabled when ``enabled != 0``; it is read from the capture at the
key's slid address. A key that cannot be read leaves both words allowed
with no expectation. A clean table the reference cannot read is "record
unavailable" too.

A site holding the other allowed word, the opposite of what its key and
default bit predict, is not explained: "not explained (jump label disagrees
with its key)", one row per site with the key's address, the ``enabled``
value read, the default bit, the word read and the word predicted, counted
in ``sites_opposite_to_key``. A capture is not taken in one instant, so this
can be a key read during its own update; it can equally be a branch turned
by hand, and the two are not told apart here. Its word is tested for hook
shapes as any other difference. The comparison (``textcmp``) writes the
expected word into the predicted image, so that a site left at its clean
word against its key is caught too.
"""

from __future__ import annotations

import struct
from collections import Counter

from .textmech import UNAVAILABLE, WORD, Prediction

NAME = "jump labels"
ENTRY = 16
NOP = 0xD503201F
RANGE = 128 * 1024 * 1024
MASK64 = (1 << 64) - 1


def branch(code: int, target: int):
    """aarch64_insn_gen_branch_imm(code, target, NOLINK), or None where the kernel would write a fault word."""
    offset = target - code
    if code & 3 or target & 3 or not -RANGE <= offset < RANGE:
        return None
    return 0x14000000 | ((offset >> 2) & 0x3FFFFFF)


def _tuples(raw: bytes, base: int, slide: int) -> list[tuple]:
    """Absolute (code, target, key, bit 0) of each entry in ``raw`` read at ``base``, minus ``slide``."""
    out = []
    for index in range(len(raw) // ENTRY):
        at = base + index * ENTRY
        code, target, key = struct.unpack_from("<iiq", raw, index * ENTRY)
        out.append((((at + code) - slide) & MASK64, ((at + 4 + target) - slide) & MASK64,
                    ((at + 8 + (key & ~3)) - slide) & MASK64, key & 1))
    return out


def predict(clean, start: int, end: int, slide: int, records) -> Prediction:
    """Allowed words at each jump label site in start .. end, when the capture's table equals the clean one."""
    state = {"state": "", "basis": "", "resolved": False, "entries": 0, "sites_in_text": 0, "keys_unread": 0,
             "entries_only_in_the_capture": 0, "entries_only_in_the_clean_file": 0, "entries_not_predicted": 0,
             "sites_opposite_to_key": 0, "notes": []}
    prediction = Prediction(state=state, resolved=False)
    bounds = clean.span("__start___jump_table", "__stop___jump_table")
    if bounds is None:
        state["state"] = ("record unavailable (__start___jump_table .. __stop___jump_table is not among the "
                          "reference's unique symbols)")
        state["basis"] = "no record table located"
        return prediction
    size = bounds[1] - bounds[0]
    try:
        raw = clean.read(bounds[0], size)
    except ValueError as error:
        state["state"] = f"record unavailable (__jump_table could not be read from the reference: {error})"
        state["basis"] = "__start___jump_table .. __stop___jump_table"
        return prediction
    clean_entries = _tuples(raw, bounds[0], 0)
    state["entries"] = len(clean_entries)
    if not clean_entries:
        state["state"] = "no records (the table is empty)"
        state["basis"] = "__start___jump_table .. __stop___jump_table"
        state["resolved"] = prediction.resolved = True
        return prediction
    in_text = [entry for entry in clean_entries if start <= entry[0] and entry[0] + WORD <= end]
    state["sites_in_text"] = len(in_text)

    def leave(reason: str) -> Prediction:
        state["state"] = f"record unavailable ({reason})"
        state["basis"] = f"{len(clean_entries):,} entries in the clean file's __jump_table"
        for code, target, _key, _bit in in_text:
            prediction.unresolved[code - start] = (UNAVAILABLE, f"at a site of jump labels (target {target:#x} in "
                                                                f"the clean file); {reason}")
        return prediction

    whole = len(raw) // ENTRY * ENTRY
    ram = records.read(bounds[0] + slide, whole)
    if ram is None:
        return leave("the capture's __jump_table could not be read, so it cannot be shown to equal the clean table")
    capture_entries = _tuples(ram, bounds[0] + slide, slide)
    in_capture, in_clean = Counter(capture_entries), Counter(clean_entries)
    if in_capture != in_clean:
        only_capture = sum((in_capture - in_clean).values())
        only_clean = sum((in_clean - in_capture).values())
        state["entries_only_in_the_capture"] = only_capture
        state["entries_only_in_the_clean_file"] = only_clean
        return leave(f"the capture's __jump_table differs from the clean kernel's: {only_capture:,} entr"
                     f"{'y' if only_capture == 1 else 'ies'} only in the capture, {only_clean:,} only in the "
                     "clean file")

    keys: dict[int, object] = {}
    values: dict[int, object] = {}
    by_code: dict[int, list] = {}
    for code, target, key, bit in in_text:
        by_code.setdefault(code, []).append((target, key, bit))
    for code, items in by_code.items():
        offset = code - start
        words, expected, notes, keys_read = {NOP}, set(), [], []
        usable = True
        for target, key, bit in items:
            word = branch(code, target)
            if word is None:
                usable = False
                break
            words.add(word)
            if key not in keys:
                enabled = records.s32(key + slide)
                keys[key] = None if enabled is None else enabled != 0
                values[key] = enabled
                if enabled is None:
                    state["keys_unread"] += 1
            keys_read.append(f"key {key + slide:#x} (enabled "
                             + ("not read" if values[key] is None else str(values[key]))
                             + f", default bit {bit}, target {target + slide:#x})")
            if keys[key] is None:
                expected.add(None)
            else:
                expected.add(word if keys[key] != bool(bit) else NOP)
            notes.append(f"target {target + slide:#x}, key {key + slide:#x}" + ("" if keys[key] is None else
                                                                 f" ({'enabled' if keys[key] else 'disabled'})"))
        if not usable:
            state["entries_not_predicted"] += 1
            prediction.unresolved[offset] = (UNAVAILABLE, "at a site of jump labels whose branch the kernel cannot "
                                                          "encode (misaligned or out of range)")
            continue
        single = expected.pop() if len(expected) == 1 else None
        prediction.allowed[offset] = (frozenset(words), single, "; ".join(notes))
        if single is not None:
            prediction.keys[offset] = "; ".join(keys_read)
        prediction.notes[offset] = ("at a site of jump labels (" + "; ".join(notes) + "): the capture holds neither "
                                    "the NOP nor the branch to the entry's target")
    state["state"] = "applied"
    state["basis"] = (f"{len(clean_entries):,} entries in the clean file's __jump_table; the capture's table equals "
                      "them as absolute (code, target, key, branch bit) tuples with the slide removed; keys read "
                      "from the capture")
    state["notes"].append("a site holding the word opposite to what its key's value as read and its default bit "
                          "predict is not explained (jump label disagrees with its key) and counted in "
                          "sites_opposite_to_key; the capture is not taken in one instant, so this can be a key "
                          "read during its own update, and it is still not explained")
    state["resolved"] = prediction.resolved = True
    return prediction
