"""kprobe sites in kernel text: the breakpoint the kernel's own kprobe table accounts for.

Stage 4. Facts
from Linux v6.1; the android14-6.1-2025-02_r5 copies of
arch/arm64/kernel/probes/kprobes.c, arch/arm64/include/asm/brk-imm.h and
arch/arm64/include/asm/insn-def.h are the same files. Its kernel/kprobes.c
differs in the optimised probe code and the kretprobe setup, which arm64
does not use for this, and in ``check_kprobe_address_safe``: it finds the
probed module first and refuses an address that is neither core kernel text
nor module text before the other tests, and it adds
``is_cfi_preamble_symbol``, which refuses an address whose symbol starts
with ``__cfi_`` or ``__pfx_`` (compared on 30 November 2026). Both only
refuse more addresses; a probe at a ``__cfi_`` or ``__pfx_`` symbol is
"conditions disagree" here.

Record (read from the capture, offsets from the profile's BTF):

- ``kprobe_table``: ``static struct hlist_head kprobe_table[KPROBE_TABLE_SIZE]``
  with ``KPROBE_HASH_BITS`` 6, so 64 lists
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/kprobes.c,
  lines 48, 49 and 61), and ``static bool kprobes_all_disarmed`` (line 64).
  Both are static, so they are named in kallsyms only with
  ``CONFIG_KALLSYMS_ALL``, which the GKI defconfig sets
  (https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/configs/gki_defconfig#44).
- each node is the ``hlist`` of a ``struct kprobe`` with ``addr``, ``opcode``
  (the saved instruction, a u32 on arm64,
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/probes.h,
  line 24) and ``flags``
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/kprobes.h,
  lines 60 to 95); ``KPROBE_FLAG_GONE`` 1, ``KPROBE_FLAG_DISABLED`` 2,
  ``KPROBE_FLAG_FTRACE`` 8 (lines 98, 99 and 105), and ``kprobe_disabled``
  is DISABLED or GONE (line 117). Several probes at one address share one
  aggregated probe in the table, which carries the same saved opcode
  (``copy_kprobe`` and ``init_aggr_kprobe``, kernel/kprobes.c lines 408 to 412
  and 1277 to 1280).

What the kernel writes (arm64): ``arch_prepare_kprobe`` saves the word at the
address into ``opcode`` when the probe is registered (``p->opcode =
le32_to_cpu(*p->addr)``,
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/probes/kprobes.c,
line 102), so after the boot-time mechanisms have run;
``arch_arm_kprobe`` writes ``BRK64_OPCODE_KPROBES`` (lines 140 to 146) and
``arch_disarm_kprobe`` writes the saved opcode back (lines 148 to 154).
``BRK64_OPCODE_KPROBES`` is ``AARCH64_BREAK_MON | (KPROBES_BRK_IMM << 5)``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/debug-monitors.h,
line 43), with ``AARCH64_BREAK_MON`` 0xd4200000
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/insn-def.h,
line 15) and ``KPROBES_BRK_IMM`` 4
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/brk-imm.h,
line 22): 0xd4200080, ``BRK #4``. ``__register_kprobe`` adds the probe to
the table and arms it unless ``kprobes_all_disarmed`` or the probe is
disabled (kernel/kprobes.c lines 1653 to 1656). A probe through ftrace
(``KPROBE_FLAG_FTRACE``) writes no breakpoint. ``check_kprobe_address_safe``
refuses an address that is a jump label site (line 1567). arm64 has no
optimised (jump) kprobes in 6.1.

Rule, for each probe whose address is a word in a compared range:

- the probe's saved opcode must equal the predicted word there (the clean
  word with the boot-time mechanisms applied, which is what the kernel saw at
  registration). If it does not, the site is "conditions disagree" and
  nothing is explained there: the record's saved instruction is not the clean
  kernel's;
- a probe at a jump label site is "conditions disagree" (the kernel refuses
  one there);
- otherwise, when ``kprobes_all_disarmed`` and the probe's flags were read,
  the probe is armed when neither is set (and it is not an ftrace probe): the
  predicted word is then ``BRK #4``, which is explained as "kprobes";
  disarmed, the predicted word stays the saved one. The word of the other
  state at the site (the saved word where an armed probe is expected, or
  ``BRK #4`` at a disarmed one) is "conditions disagree", never explained;
- with ``kprobes_all_disarmed`` unread, the site is "record unavailable".

A ``BRK #4`` with no probe at its address is not explained: "record
unavailable" while any part of the table could not be read (the probe could
be in the part not read), plain not explained when the whole table was read.

An explained kprobe site says only that the kernel's own table accounts for
the breakpoint. A kprobe is itself a way to hook the kernel: its handler
pointers are judged by the hook tables check (``kprobes`` part), not here.

What the breakpoint leads to. ``BRK #4`` is itself the entry: the kernel
finds the probe with ``get_kprobe(addr)`` in bucket ``hash_ptr(addr,
KPROBE_HASH_BITS)`` (kernel/kprobes.c lines 381 and 1654), then either
sets the PC to the instruction slot ``ainsn.api.insn`` or, with no slot,
calls ``ainsn.api.handler`` to simulate the instruction, and after the
step sets the PC to ``ainsn.api.restore`` when it is not 0
(arch/arm64/kernel/probes/kprobes.c lines 83 to 92, 215 to 224 and 251 to
256; ``struct arch_probe_insn`` with ``insn``, ``pstate_cc``, ``handler``
and ``restore``,
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/probes.h,
lines 16 to 22). ``arch_prepare_kprobe`` (lines 94 to 130) leaves one of
two forms:

- a slot: ``insn`` from ``get_insn_slot``, ``handler`` 0 (an instruction
  that ``arm_probe_decode_insn`` returns as INSN_GOOD gets no handler,
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/probes/decode-insn.c,
  lines 81 to 104), ``restore`` the probe address + 4 (lines 44 to 75), and
  the slot holds the saved opcode then ``BRK64_OPCODE_KPROBES_SS``
  (0xd42000c0, ``BRK #6``: debug-monitors.h line 44, brk-imm.h line 24).
  Slots are ``MAX_INSN_SIZE`` (2) words each
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/kprobes.h,
  line 19; kernel/kprobes.c lines 102 to 104 and 135), so 8-byte aligned,
  in pages from ``alloc_insn_page``, which is ``__vmalloc_node_range``
  over ``VMALLOC_START .. VMALLOC_END`` (kprobes.c lines 132 to 137), that
  is ``MODULES_END`` to ``VMEMMAP_START - SZ_256M``
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/pgtable.h,
  lines 24 and 25; ``MODULES_END = _PAGE_END(VA_BITS_MIN) + SZ_128M`` and
  ``VMEMMAP_START = -(1 << (VA_BITS - VMEMMAP_SHIFT))`` with
  ``VMEMMAP_SHIFT`` 6 for 4 KiB pages,
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/memory.h,
  lines 47 to 50 and 62); that range also holds the kernel image, and a
  slot is never inside it;
- a simulation: ``insn`` 0, ``restore`` 0 (lines 77 to 81) and
  ``handler`` one of the ``simulate_*`` functions (decode-insn.c lines 85
  to 104).

``pstate_cc`` is not used by v6.1 arm64 kprobes; it must be 0 or the start
of a kernel function. Rule, for an armed probe: ``ainsn`` must be one of
the two forms (the handler at the exact start of a function named
``simulate_``; the slot in the range above, outside the kernel image,
holding the saved opcode and ``BRK #6``), the probe must be in its own hash
bucket, and its address must not lie in a section the kprobe blacklist
covers (``__kprobes_text``, ``noinstr``, entry, irqentry, idmap, hyp and hyp
idmap text: kernel/kprobes.c lines 2563 to 2573 and
arch/arm64/kernel/probes/kprobes.c lines 392 to 415; the hyp idmap text is
not blacklisted on a kernel at EL2, but is refused here all the same);
otherwise "conditions disagree". A slot that cannot be read, or a virtual
address size that is not known, is "record unavailable". Which form an
instruction gets (simulated or stepped) is not decoded here, and functions
marked ``NOKPROBE_SYMBOL`` (the ``_kprobe_blacklist`` section) are not
read.
"""

from __future__ import annotations

import struct

from .textmech import DISAGREE, UNAVAILABLE, WORD, Prediction

NAME = "kprobes"
BRK_KPROBE = 0xD4200080
BRK_KPROBE_SS = 0xD42000C0
GOLDEN_RATIO_64 = 0x61C8864680B583EB
HASH_BITS = 6
MASK64 = (1 << 64) - 1
SLOT_BYTES = 8
SZ_128M = 128 * 1024 * 1024
SZ_256M = 256 * 1024 * 1024
VMEMMAP_SHIFT = 6
AINSN_FIELDS = (("insn", "ainsn.api.insn"), ("pstate_cc", "ainsn.api.pstate_cc"),
                ("handler", "ainsn.api.handler"), ("restore", "ainsn.api.restore"))
SIMULATE_PREFIX = "simulate_"
CFI_PREFIXES = ("__cfi_", "__pfx_")
# (start, end) symbol pairs of the sections the kprobe blacklist covers
BLACKLIST = (("__kprobes_text_start", "__kprobes_text_end"), ("__noinstr_text_start", "__noinstr_text_end"),
             ("__entry_text_start", "__entry_text_end"), ("__irqentry_text_start", "__irqentry_text_end"),
             ("__idmap_text_start", "__idmap_text_end"), ("__hyp_text_start", "__hyp_text_end"),
             ("__hyp_idmap_text_start", "__hyp_idmap_text_end"))
TABLE_SIZE = 64
FLAG_GONE = 1
FLAG_DISABLED = 2
FLAG_FTRACE = 8
MAX_PROBES = 4096          # a bound on the whole walk; a real system has a handful
BRK_ONLY = frozenset({BRK_KPROBE})
NONE = frozenset()


def _is_brk(_clean_word: int, ram_word: int) -> bool:
    return ram_word == BRK_KPROBE


HANDLER_NOTE = ("its pre_handler and post_handler pointers are judged by the hook tables check (kprobes part), "
                "not by the text comparison")

FIELDS = (("hlist_head", "first"), ("hlist_node", "next"), ("kprobe", "hlist"), ("kprobe", "addr"),
          ("kprobe", "opcode"), ("kprobe", "flags"))


def hash_ptr(address: int, bits: int = HASH_BITS) -> int:
    """hash_ptr on a 64-bit kernel: hash_long, then hash_64_generic, ``val * GOLDEN_RATIO_64 >> (64 - bits)``.

    include/linux/hash.h at v6.1, lines 18, 39, 66 to 83; arm64 defines no HAVE_ARCH_HASH_64, so hash_64 is
    hash_64_generic.
    """
    return ((address & MASK64) * GOLDEN_RATIO_64 & MASK64) >> (64 - bits)


def slot_area(va_bits):
    """(VMALLOC_START, VMALLOC_END) for a 39-bit or 48-bit kernel with 4 KiB pages, or None."""
    if va_bits not in (39, 48):
        return None
    modules_end = ((-(1 << (va_bits - 1))) & MASK64) + SZ_128M
    vmemmap_start = (-(1 << (va_bits - VMEMMAP_SHIFT))) & MASK64
    return modules_end, vmemmap_start - SZ_256M


def ainsn_problem(values: dict, addr: int, opcode: int, va_bits, image, function_at, slot_words):
    """(status, reason) when a probe's ``ainsn`` is not what arch_prepare_kprobe leaves, else ("", "").

    ``values`` holds insn, pstate_cc, handler and restore. ``image`` is (start, end) of the kernel image in the
    capture, or None. ``function_at(va)`` gives the name of the kernel function starting exactly at ``va``, "" for
    another place in kernel text, None outside kernel text. ``slot_words(va)`` gives the two words of a slot, or
    None when they cannot be read.
    """
    insn, handler, restore = values["insn"], values["handler"], values["restore"]
    pstate = values["pstate_cc"]
    if pstate and not function_at(pstate):
        return DISAGREE, f"its ainsn.api.pstate_cc {pstate:#x} is neither 0 nor the start of a kernel function"
    if not insn:
        if restore:
            return DISAGREE, (f"it has no instruction slot, so ainsn.api.restore must be 0 (a simulated "
                              f"instruction), but it is {restore:#x}")
        if not handler:
            return DISAGREE, "it has neither an instruction slot nor a simulation handler"
        name = function_at(handler)
        if name is None:
            return DISAGREE, f"its simulation handler {handler:#x} is not in kernel text"
        if not name.startswith(SIMULATE_PREFIX):
            return DISAGREE, (f"its simulation handler {handler:#x} is "
                              + (f"{name}, not a simulate_ function" if name else "not the start of a function"))
        return "", ""
    if handler:
        return DISAGREE, f"it has an instruction slot and also the handler {handler:#x}, which the kernel never sets"
    if restore != (addr + 4) & MASK64:
        return DISAGREE, f"its ainsn.api.restore {restore:#x} is not the probe address + 4"
    if insn % SLOT_BYTES:
        return DISAGREE, f"its instruction slot {insn:#x} is not 8-byte aligned"
    area = slot_area(va_bits)
    if area is None:
        return UNAVAILABLE, (f"the virtual address size is not known, so its instruction slot {insn:#x} cannot be "
                             "bounded")
    if not (area[0] <= insn and insn + SLOT_BYTES <= area[1]):
        return DISAGREE, (f"its instruction slot {insn:#x} is outside VMALLOC_START .. VMALLOC_END "
                          f"({area[0]:#x} .. {area[1]:#x}), where the kernel allocates slots")
    if image is None:
        return UNAVAILABLE, f"the kernel image bounds are not known, so its instruction slot {insn:#x} is not checked"
    if insn < image[1] and insn + SLOT_BYTES > image[0]:
        return DISAGREE, f"its instruction slot {insn:#x} is inside the kernel image"
    words = slot_words(insn)
    if words is None:
        return UNAVAILABLE, f"its instruction slot {insn:#x} could not be read"
    if tuple(words) != (opcode, BRK_KPROBE_SS):
        return DISAGREE, (f"its instruction slot {insn:#x} holds {words[0]:#010x} {words[1]:#010x}, not the saved "
                          f"instruction {opcode:#010x} and BRK #6 (0xd42000c0)")
    return "", ""


def read_table(read_u, table: int, offsets: dict, limit: int = MAX_PROBES):
    """Walk ``kprobe_table`` at ``table``. Shared form: ``read_u(va, size)`` returns an unsigned value or None.

    ``offsets`` maps each (struct, field) of FIELDS to its byte offset. Returns (probes, problems): each probe a
    dict with ``node`` (the struct kprobe address), ``addr``, ``opcode`` and ``flags``; each problem a string
    naming the bucket that could not be read in full. Walks stop on a repeated node and at ``limit`` probes.
    """
    probes, problems = [], []
    seen = set()
    first_at = offsets[("hlist_head", "first")]
    next_at = offsets[("hlist_node", "next")]
    hlist_at = offsets[("kprobe", "hlist")]
    for bucket in range(TABLE_SIZE):
        node = read_u(table + 8 * bucket + first_at, 8)
        if node is None:
            problems.append(f"kprobe_table[{bucket}] could not be read")
            continue
        while node:
            if node in seen:
                problems.append(f"kprobe_table[{bucket}] repeats the node at {node:#x}")
                break
            if len(probes) >= limit:
                problems.append(f"more than {limit} kprobes; the walk stopped at kprobe_table[{bucket}]")
                return probes, problems
            seen.add(node)
            probe = node - hlist_at
            addr = read_u(probe + offsets[("kprobe", "addr")], 8)
            opcode = read_u(probe + offsets[("kprobe", "opcode")], 4)
            flags = read_u(probe + offsets[("kprobe", "flags")], 4)
            following = read_u(node + next_at, 8)
            if addr is None or opcode is None or flags is None or following is None:
                problems.append(f"the kprobe at {probe:#x} in kprobe_table[{bucket}] could not be read")
                break
            probes.append({"node": probe, "addr": addr, "opcode": opcode, "flags": flags, "bucket": bucket})
            node = following
    return probes, problems


def predict(model: bytearray, start: int, end: int, slide: int, records, jump_sites, name_of=None,
            built: bool = True, image=None, blacklist=()) -> Prediction:
    """Predict kprobe sites in ``model`` (the bytes of link start .. end) from the capture's kprobe table.

    ``jump_sites`` holds the word offsets of jump label sites. ``name_of(link address)`` names a site (``name``
    at a function's start, ``name+0x..`` inside it, "" elsewhere). ``built`` is False when neither the capture's
    kallsyms nor the reference names a kprobes text symbol (``register_kprobe`` or ``kprobe_breakpoint_handler``,
    listed whatever CONFIG_KALLSYMS_ALL); the state is then "not built". ``image`` is (start, end) of the kernel
    image in the capture; ``blacklist`` holds (name, link start, link end) of each section the kprobe blacklist
    covers that the reference names.
    """
    state = {"state": "", "basis": "", "resolved": False, "kprobes_read": 0, "kprobes_in_compared_ranges": 0,
             "sites_armed": 0, "sites_disarmed": 0, "sites_not_predicted": 0, "kprobes_all_disarmed": "not read",
             "kprobes": [], "notes": [HANDLER_NOTE]}
    prediction = Prediction(state=state, resolved=False)
    if not built:
        state["state"] = ("not built (no register_kprobe or kprobe_breakpoint_handler in the capture or the "
                          "reference)")
        state["basis"] = "symbols"
        state["resolved"] = prediction.resolved = True
        prediction.forms.append((_is_brk, "", "BRK #4 (the kprobe breakpoint), in a kernel built without kprobes",
                                 BRK_ONLY, NONE))
        return prediction
    table = records.unique("kprobe_table")
    if table is None:
        built = records.address("kprobe_table") is not None
        reason = ("kprobe_table is listed more than once in the capture's kallsyms or the reference" if built else
                  "kprobe_table is not among the capture's symbols (static data, named only with "
                  "CONFIG_KALLSYMS_ALL)")
        state["state"] = f"record unavailable ({reason})"
        state["basis"] = "no kprobe table read"
        prediction.forms.append((_is_brk, UNAVAILABLE, f"has the form of an armed kprobe (BRK #4); {reason}",
                                 BRK_ONLY, NONE))
        return prediction
    offsets = {}
    for struct_name, field_name in FIELDS:
        value = records.offset(struct_name, field_name)
        if value is None:
            reason = f"the offset of {struct_name}.{field_name} is not in the BTF"
            state["state"] = f"record unavailable ({reason})"
            state["basis"] = "kprobe_table located, struct kprobe not placed"
            prediction.forms.append((_is_brk, UNAVAILABLE, f"has the form of an armed kprobe (BRK #4); {reason}",
                                 BRK_ONLY, NONE))
            return prediction
        offsets[(struct_name, field_name)] = value

    def read_u(va, size):
        # the table itself is in the kernel image; the probes are heap memory, read through the page tables
        if table <= va < table + 8 * TABLE_SIZE:
            return records.u(va, size)
        return records.u(va, size, mapped=True)

    ainsn_at = {key: records.offset("kprobe", path) for key, path in AINSN_FIELDS}
    missing_ainsn = [path for key, path in AINSN_FIELDS if ainsn_at[key] is None]

    def function_at(va):
        link = (va - slide) & MASK64
        if not start <= link < end:
            return None
        name = name_of(link) if name_of else ""
        return "" if "+" in name else name

    def slot_words(va):
        first, second = records.u(va, 4, mapped=True), records.u(va + 4, 4, mapped=True)
        return None if first is None or second is None else (first, second)

    def ainsn_of(probe):
        """(status, reason) for an armed probe's ainsn; ("", "") when it is one of the kernel's two forms."""
        if missing_ainsn:
            return UNAVAILABLE, f"the offset of kprobe.{missing_ainsn[0]} is not in the BTF, so ainsn is not read"
        values = {}
        for key, path in AINSN_FIELDS:
            value = read_u(probe["node"] + ainsn_at[key], 8)
            if value is None:
                return UNAVAILABLE, f"kprobe.{path} could not be read"
            values[key] = value
        return ainsn_problem(values, probe["addr"], probe["opcode"], records.va_bits, image, function_at,
                             slot_words)

    probes, problems = read_table(read_u, table, offsets)
    state["kprobes_read"] = len(probes)
    disarmed_at = records.unique("kprobes_all_disarmed")
    all_disarmed = None if disarmed_at is None else records.u(disarmed_at, 1)
    state["kprobes_all_disarmed"] = "not read" if all_disarmed is None else bool(all_disarmed)
    if problems:
        state["notes"].extend(problems[:16])
        reason = "part of kprobe_table could not be read: " + problems[0]
        prediction.forms.append((_is_brk, UNAVAILABLE, "has the form of an armed kprobe (BRK #4) with no probe "
                                                       f"read at its address; {reason}",
                                 BRK_ONLY, NONE))
    else:
        prediction.forms.append((_is_brk, "", "BRK #4 (the kprobe breakpoint) with no probe at its address in "
                                              "kprobe_table, which was read in full",
                                 BRK_ONLY, NONE))
    by_offset: dict[int, list] = {}
    for probe in probes:
        link = (probe["addr"] - slide) & 0xFFFFFFFFFFFFFFFF
        if link % WORD or not start <= link < end:
            continue
        by_offset.setdefault(link - start, []).append(probe)
    state["kprobes_in_compared_ranges"] = sum(len(v) for v in by_offset.values())
    for offset, items in sorted(by_offset.items()):
        link = start + offset
        where = name_of(link) if name_of else ""
        label = f"kprobe at {link + slide:#x}" + (f" ({where})" if where else "")
        prediction.sites.add(offset)
        model_word = struct.unpack_from("<I", model, offset)[0]
        row = {"address": f"{link + slide:#x}", "symbol": where, "saved_opcode": f"{items[0]['opcode']:#010x}",
               "predicted_word": f"{model_word:#010x}", "flags": items[0]["flags"], "state": ""}
        state["kprobes"].append(row)

        def undecided(status: str, note: str) -> None:
            state["sites_not_predicted"] += 1
            row["state"] = f"{status} ({note})"
            prediction.unresolved[offset] = (status, f"at a site of kprobes ({label}): {note}; {HANDLER_NOTE}")

        if len(items) > 1:
            undecided(DISAGREE, f"{len(items)} probes in kprobe_table at one address, where the kernel keeps one "
                                "aggregated probe")
            continue
        probe = items[0]
        bucket = hash_ptr(probe["addr"])
        if probe["bucket"] != bucket:
            undecided(DISAGREE, f"the probe is in kprobe_table[{probe['bucket']}], but hash_ptr puts its address in "
                                f"kprobe_table[{bucket}], where the kernel looks it up")
            continue
        listed = [name for name, low, high in blacklist if low <= link < high]
        if listed:
            undecided(DISAGREE, f"the address is in {listed[0]}, which the kprobe blacklist covers")
            continue
        if where.startswith(CFI_PREFIXES):
            undecided(DISAGREE, f"the address is in {where}, a CFI preamble symbol that android14-6.1 refuses "
                                "(is_cfi_preamble_symbol)")
            continue
        if offset in jump_sites:
            undecided(DISAGREE, "the address is a jump label site, which register_kprobe refuses "
                                "(check_kprobe_address_safe)")
            continue
        if probe["opcode"] != model_word:
            undecided(DISAGREE, f"the kprobe record's saved instruction {probe['opcode']:#010x} is not the clean "
                                f"kernel's {model_word:#010x} (after the boot-time mechanisms)")
            continue
        if all_disarmed is None:
            reason = ("kprobes_all_disarmed is not among the capture's symbols" if disarmed_at is None else
                      "kprobes_all_disarmed could not be read")
            undecided(UNAVAILABLE, f"whether the probe is armed is not known: {reason}")
            continue
        flags = probe["flags"]
        armed = not all_disarmed and not flags & (FLAG_DISABLED | FLAG_GONE) and not flags & FLAG_FTRACE
        why = ("kprobes_all_disarmed is set" if all_disarmed else
               f"its flags {flags:#x} mark it disabled or gone" if flags & (FLAG_DISABLED | FLAG_GONE) else
               f"its flags {flags:#x} mark an ftrace probe, which writes no breakpoint" if flags & FLAG_FTRACE
               else f"flags {flags:#x}, kprobes_all_disarmed clear")
        if armed:
            status, reason = ainsn_of(probe)
            if status:
                undecided(status, f"the probe is armed ({why}), but {reason}")
                continue
            struct.pack_into("<I", model, offset, BRK_KPROBE)
            prediction.written.add(offset)
            state["sites_armed"] += 1
            row["state"] = f"armed ({why})"
            prediction.alternates[offset] = {model_word: (DISAGREE, f"at a site of kprobes ({label}): the probe is "
                                                                    f"armed ({why}) but the saved instruction is in "
                                                                    "place")}
            prediction.notes[offset] = (f"at a site of kprobes ({label}, armed: {why}): the capture holds neither "
                                        f"BRK #4 nor the saved instruction; {HANDLER_NOTE}")
        else:
            state["sites_disarmed"] += 1
            row["state"] = f"disarmed ({why})"
            prediction.alternates[offset] = {BRK_KPROBE: (DISAGREE, f"at a site of kprobes ({label}): BRK #4 in "
                                                                    f"place but the probe is disarmed ({why})")}
            prediction.notes[offset] = (f"at a site of kprobes ({label}, disarmed: {why}): the capture is not the "
                                        f"saved instruction; {HANDLER_NOTE}")
    if problems:
        state["state"] = f"record unavailable (part of kprobe_table could not be read: {problems[0]})"
    else:
        state["state"] = "applied"
        state["resolved"] = prediction.resolved = True
    state["basis"] = (f"kprobe_table read from the capture ({len(probes)} probe{'s' if len(probes) != 1 else ''}"
                      f"{', ' + str(len(problems)) + ' part(s) unread' if problems else ''}); kprobes_all_disarmed "
                      f"{state['kprobes_all_disarmed']}; each saved opcode checked against the predicted word, and "
                      "each probe's hash bucket, address and (when armed) instruction slot or simulation handler "
                      "checked")
    return prediction
