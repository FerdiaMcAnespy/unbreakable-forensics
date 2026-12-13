"""ftrace call sites in kernel text, decided from the build's symbols and the capture's ftrace records.

Stage 4. Facts
from Linux v6.1; the android14-6.1-2025-02_r5 copies of
arch/arm64/kernel/ftrace.c, arch/arm64/include/asm/ftrace.h and
arch/arm64/kernel/entry-ftrace.S are the same files (compared on 30 November
2026).

Whether it is built. ``FUNCTION_TRACER`` has no default
(https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/kernel/trace/Kconfig#187,
lines 187 to 195) and ``DYNAMIC_FTRACE`` depends on it (#220 to #224); the
GKI defconfig sets neither, nor ``STACK_TRACER``, the one option that selects
``FUNCTION_TRACER`` (#287 to #290), as read in
https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/configs/gki_defconfig
on 30 November 2026. So a GKI kernel is expected to have no ftrace call sites.
That is not assumed: the state is "not built" only when ``ftrace_caller`` is
not in the capture's kallsyms and ``__start_mcount_loc`` is not in the
reference, and then no word is explained by ftrace.

If built, only the ``DYNAMIC_FTRACE_WITH_REGS`` form is modelled (the
reference must name ``ftrace_regs_caller``,
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/entry-ftrace.S,
lines 80 to 90). Each instrumented function starts with two NOPs
(``-fpatchable-function-entry=2``,
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/Makefile,
line 133). At boot the first becomes ``MOV X9, X30`` (0xaa1e03e9,
``ftrace_init_nop``,
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/ftrace.c,
lines 176 to 208); the second, at ``rec->ip``, is NOP while the record is
disabled and ``BL ftrace_caller`` or ``BL ftrace_regs_caller`` while it is
enabled (``ftrace_make_call``, lines 143 to 155; the entry is chosen by
``FTRACE_FL_REGS_EN``). Records: ``ftrace_pages_start``, a list of ``struct
ftrace_page { next; records; index; order; }``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/kernel/trace/ftrace.c,
lines 1084 to 1094) holding ``struct dyn_ftrace { ip; flags; }``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/ftrace.h,
lines 563 to 567); ``FTRACE_FL_ENABLED`` bit 31, ``REGS_EN`` 29,
``TRAMP_EN`` 27, ``DISABLED`` 25 and ``DIRECT_EN`` 23 (lines 547 to 555).
``ip`` is the address of the second word: ``ftrace_process_locs`` stores
``ftrace_call_adjust(*p)``, which adds 4 with ``WITH_REGS``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/ftrace.h,
lines 66 to 73; ftrace.c lines 6697 to 6721), for every entry of
``__start_mcount_loc .. __stop_mcount_loc``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/include/asm-generic/vmlinux.lds.h,
lines 186 to 191).

Rule. The clean entries (8-byte link addresses, read from the clean file with
its RELA addends where a RELA entry names the place, since the kernel is
linked with ``--no-apply-dynamic-relocs``) inside a compared range must equal
the capture's records inside it, ``ip - 4`` with the slide removed, as sets;
otherwise the state is "record unavailable" and nothing is explained. For an
agreeing record whose two clean words are NOPs: the first is predicted ``MOV
X9, X30``; the second is predicted ``BL`` to the entry its flags choose when
``ENABLED`` is set, and NOP otherwise; the other state's word is "conditions
disagree". A record with ``DISABLED``, ``TRAMP_EN`` or ``DIRECT_EN`` set is
"record unavailable" (not modelled). The words at ``ftrace_call`` and
``ftrace_graph_call`` (the tracer called from ``ftrace_caller``,
entry-ftrace.S line 98) are "record unavailable": the tracer function is not
read in this version.

An explained ftrace site says only that the kernel's own records account
for the call. An enabled record is itself how ftrace hooks a function: the
call leads to ``ftrace_caller`` or ``ftrace_regs_caller``, which calls the
tracer written at ``ftrace_call``: one registered ``ftrace_ops`` function,
or a function that walks ``ftrace_ops_list``. Neither is read here; the
hook tables check (kernel/hooktables.py, part 5) lists each registered
callback with where it lies and judges it and the tracer at ``ftrace_call``.

Without usable records, a word with an ftrace form (a clean NOP now ``MOV X9,
X30`` or a ``BL``) is not explained with the reason.
"""

from __future__ import annotations

import struct

from .textmech import DISAGREE, UNAVAILABLE, WORD, Prediction

NAME = "ftrace"
NOP = 0xD503201F
MOV_X9_X30 = 0xAA1E03E9
FL_ENABLED = 1 << 31
FL_REGS_EN = 1 << 29
FL_TRAMP_EN = 1 << 27
FL_DISABLED = 1 << 25
FL_DIRECT_EN = 1 << 23
MAX_PAGES = 4096
MAX_RECORDS = 1 << 20
BL_RANGE = 128 * 1024 * 1024
R_AARCH64_RELATIVE = 1027
MASK64 = (1 << 64) - 1
OPS_NOTE = ("an enabled ftrace record is how ftrace hooking works: the call goes to ftrace_caller or "
            "ftrace_regs_caller, which calls the tracer written at ftrace_call (one registered ftrace_ops function, "
            "or a function that walks ftrace_ops_list); neither is read here, so what an enabled site leads to is not "
            "judged here: the hook tables check (ftrace callbacks part) lists each registered callback with where it "
            "lies, and judges it and the tracer at ftrace_call")
FIELDS = (("ftrace_page", "next"), ("ftrace_page", "records"), ("ftrace_page", "index"), ("dyn_ftrace", "ip"),
          ("dyn_ftrace", "flags"))


def _ftrace_form(clean_word: int, ram_word: int) -> bool:
    return clean_word == NOP and (ram_word == MOV_X9_X30 or ram_word & 0xFC000000 == 0x94000000)


def bl(pc: int, target: int):
    """aarch64_insn_gen_branch_imm(pc, target, LINK), or None where the kernel cannot encode it."""
    offset = target - pc
    if pc & 3 or target & 3 or not -BL_RANGE <= offset < BL_RANGE:
        return None
    return 0x94000000 | ((offset >> 2) & 0x3FFFFFF)


def clean_sites(clean):
    """The link addresses in the clean file's __start_mcount_loc .. __stop_mcount_loc, or (None, reason)."""
    bounds = clean.span("__start_mcount_loc", "__stop_mcount_loc")
    if bounds is None:
        return None, "__start_mcount_loc .. __stop_mcount_loc is not among the reference's unique symbols"
    try:
        raw = clean.read(bounds[0], bounds[1] - bounds[0])
    except ValueError as error:
        return None, f"__start_mcount_loc could not be read from the reference: {error}"
    addends = {}
    rela = clean.span("__rela_start", "__rela_end")
    if rela is not None:
        table = clean.read(rela[0], rela[1] - rela[0])
        for r_offset, r_info, r_addend in struct.iter_unpack("<QQq", table[:len(table) // 24 * 24]):
            if r_info & 0xFFFFFFFF == R_AARCH64_RELATIVE and bounds[0] <= r_offset < bounds[1]:
                addends[r_offset] = r_addend & MASK64
    values = []
    for index in range(len(raw) // 8):
        place = bounds[0] + 8 * index
        value = addends.get(place, struct.unpack_from("<Q", raw, 8 * index)[0])
        if value:
            values.append(value)
    return values, ""


def _walk(records, head: int, offsets: dict, record_size: int):
    """(list of (ip, flags), problem or "") from ftrace_pages_start at ``head``."""
    out = []
    page = records.u(head, 8)
    if page is None:
        return out, "ftrace_pages_start could not be read"
    seen = set()
    while page:
        if page in seen or len(seen) >= MAX_PAGES:
            return out, f"the ftrace page list repeats or runs past {MAX_PAGES} pages at {page:#x}"
        seen.add(page)
        following = records.u(page + offsets[("ftrace_page", "next")], 8, mapped=True)
        base = records.u(page + offsets[("ftrace_page", "records")], 8, mapped=True)
        count = records.u(page + offsets[("ftrace_page", "index")], 4, mapped=True)
        if following is None or base is None or count is None:
            return out, f"the ftrace page at {page:#x} could not be read"
        if count >= 1 << 31 or len(out) + count > MAX_RECORDS:
            return out, f"the ftrace page at {page:#x} gives {count} records"
        raw = records.read_mapped(base, count * record_size) if count else b""
        if raw is None:
            return out, f"the records of the ftrace page at {page:#x} could not be read"
        for i in range(count):
            at = i * record_size
            ip = struct.unpack_from("<Q", raw, at + offsets[("dyn_ftrace", "ip")])[0]
            flags = struct.unpack_from("<Q", raw, at + offsets[("dyn_ftrace", "flags")])[0]
            out.append((ip, flags))
        page = following
    return out, ""


def predict(clean, model: bytearray, start: int, end: int, slide: int, records, capture_symbols) -> Prediction:
    """Predict ftrace call sites in ``model`` (the bytes of link start .. end)."""
    state = {"state": "", "basis": "", "resolved": False, "records_read": 0, "records_in_compared_ranges": 0,
             "records_enabled": 0, "sites_predicted": 0, "sites_not_predicted": 0, "notes": [OPS_NOTE]}
    prediction = Prediction(state=state, resolved=False)
    markers = [n for n in ("__start_mcount_loc",) if n in clean.symbols]
    markers += [n for n in ("ftrace_caller",) if n in capture_symbols]
    if not markers:
        state["state"] = "not built (no ftrace_caller in the capture, no __start_mcount_loc in the reference)"
        state["basis"] = "symbols"
        state["resolved"] = prediction.resolved = True
        return prediction

    def unavailable(reason: str) -> Prediction:
        state["state"] = f"record unavailable ({reason})"
        prediction.forms.append((_ftrace_form, UNAVAILABLE, f"has the form of an ftrace entry; {reason}",
                                 frozenset({MOV_X9_X30}), frozenset({NOP})))
        return prediction

    state["basis"] = "present: " + ", ".join(markers)
    callers = {name: clean.symbols.get(name) for name in ("ftrace_caller", "ftrace_regs_caller")}
    if callers["ftrace_regs_caller"] is None or callers["ftrace_caller"] is None:
        return unavailable("the reference does not name ftrace_caller and ftrace_regs_caller, so this is not the "
                           "DYNAMIC_FTRACE_WITH_REGS form this version models")
    for name in ("ftrace_call", "ftrace_graph_call"):
        link = clean.symbols.get(name)
        if link is not None and start <= link and link + WORD <= end:
            prediction.sites.add(link - start)
            prediction.unresolved[link - start] = (UNAVAILABLE, f"at {name} in ftrace_caller: the tracer function "
                                                                "written here is not read in this version")
    values, reason = clean_sites(clean)
    if values is None:
        return unavailable(reason)
    head = records.unique("ftrace_pages_start")
    if head is None:
        return unavailable("ftrace_pages_start is not listed once in the capture's kallsyms")
    offsets = {}
    for struct_name, field_name in FIELDS:
        value = records.offset(struct_name, field_name)
        if value is None:
            return unavailable(f"the offset of {struct_name}.{field_name} is not in the BTF")
        offsets[(struct_name, field_name)] = value
    size = records.size_of("dyn_ftrace")
    if size is None:
        return unavailable("the size of struct dyn_ftrace is not in the BTF")
    found, problem = _walk(records, head, offsets, size)
    state["records_read"] = len(found)
    if problem:
        return unavailable(problem)
    in_clean = {v for v in values if start <= v and v + 2 * WORD <= end}
    capture: dict[int, list] = {}
    for ip, flags in found:
        first = (ip - WORD - slide) & MASK64
        if start <= first and first + 2 * WORD <= end:
            capture.setdefault(first, []).append(flags)
    state["records_in_compared_ranges"] = sum(len(v) for v in capture.values())
    repeated = sum(1 for v in capture.values() if len(v) > 1)
    if set(capture) != in_clean or repeated:
        only_capture = len(set(capture) - in_clean)
        only_clean = len(in_clean - set(capture))
        return unavailable(f"the capture's ftrace records differ from the clean __mcount_loc: {only_capture} only "
                           f"in the capture, {only_clean} only in the clean file, {repeated} repeated")
    for first, (flags,) in sorted(capture.items()):
        o1, o2 = first - start, first + WORD - start
        prediction.sites.update((o1, o2))
        label = f"ftrace site at {first + slide:#x} (record ip {first + WORD + slide:#x}, flags {flags:#x})"
        w1, w2 = struct.unpack_from("<II", model, o1)
        if w1 != NOP or w2 != NOP:
            state["sites_not_predicted"] += 1
            for offset in (o1, o2):
                prediction.unresolved[offset] = (DISAGREE, f"at an {label}: the clean words {w1:#010x} "
                                                           f"{w2:#010x} are not the two NOPs of an ftrace entry")
            continue
        if flags & (FL_DISABLED | FL_TRAMP_EN | FL_DIRECT_EN):
            state["sites_not_predicted"] += 1
            for offset in (o1, o2):
                prediction.unresolved[offset] = (UNAVAILABLE, f"at an {label}: DISABLED, TRAMP_EN or DIRECT_EN is "
                                                              "set, which this version does not model")
            continue
        regs = callers["ftrace_regs_caller"]
        plain = callers["ftrace_caller"]
        to_regs, to_plain = bl(first + WORD, regs), bl(first + WORD, plain)
        if to_regs is None or to_plain is None:
            state["sites_not_predicted"] += 1
            for offset in (o1, o2):
                prediction.unresolved[offset] = (UNAVAILABLE, f"at an {label}: the BL to the ftrace entry is out "
                                                              "of range")
            continue
        struct.pack_into("<I", model, o1, MOV_X9_X30)
        prediction.written.add(o1)
        state["sites_predicted"] += 1
        if flags & FL_ENABLED:
            state["records_enabled"] += 1
            expected = to_regs if flags & FL_REGS_EN else to_plain
            other = to_plain if flags & FL_REGS_EN else to_regs
            struct.pack_into("<I", model, o2, expected)
            prediction.written.add(o2)
            prediction.alternates[o2] = {
                NOP: (DISAGREE, f"at an {label}: the record is enabled but the call is a NOP"),
                other: (DISAGREE, f"at an {label}: the call goes to the other ftrace entry than its flags choose")}
        else:
            prediction.alternates[o2] = {
                to_regs: (DISAGREE, f"at an {label}: the record is not enabled but the call is in place"),
                to_plain: (DISAGREE, f"at an {label}: the record is not enabled but the call is in place")}
        for offset in (o1, o2):
            prediction.notes[offset] = f"at an {label}: the capture is not the predicted word; {OPS_NOTE}"
    state["state"] = "applied"
    state["basis"] += (f"; {len(values):,} entries in the clean __mcount_loc; {len(found):,} records read from "
                       "ftrace_pages_start; the records in the compared ranges equal the clean entries")
    state["resolved"] = prediction.resolved = True
    return prediction
