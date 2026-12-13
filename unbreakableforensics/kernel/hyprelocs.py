"""KVM hypervisor relocations: kernel addresses in hypervisor code rewritten to hypervisor addresses at boot.

Stage 4. Facts
from Linux v6.1,
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kvm/va_layout.c;
android14-6.1-2025-02_r5 has the same ``kvm_apply_hyp_relocations`` and
``kvm_compute_layout`` and adds ``kvm_apply_hyp_module_relocations`` for
hypervisor modules, which are outside the kernel image (compared on 30
November 2026).

What the kernel does. ``hyp_mode_check``, from ``smp_cpus_done`` before the
system-wide alternatives, calls ``kvm_compute_layout`` then
``kvm_apply_hyp_relocations`` when KVM is built and the kernel is not
running at EL2
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/smp.c,
lines 421 to 442). ``__hyp_reloc_begin .. __hyp_reloc_end`` holds s32
offsets, each from its own entry to a 64-bit place (va_layout.c lines 89 to
110); the table is init data, so it is read from the clean file. Each place
gets ``__early_kern_hyp_va(lm_alias(*place))`` (line 108), where
``__early_kern_hyp_va(a) = (a & va_mask) | (tag_val << tag_lsb)`` (lines 29
to 34) and ``lm_alias(x) = __va(__pa_symbol(x))``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/mm.h,
line 118): ``__pa_symbol(x) = x - kimage_voffset`` and ``__va(p) = (p -
PHYS_OFFSET) | PAGE_OFFSET`` with ``PHYS_OFFSET = memstart_addr`` and
``PAGE_OFFSET = -(1 << VA_BITS)``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/memory.h,
lines 44, 45, 193, 278, 285, 292, 295, 325 and 327). ``va_mask`` is
``GENMASK_ULL(tag_lsb - 1, 0)`` (va_layout.c line 72) and ``tag_lsb`` is
``fls64`` of the XOR of two linear-map addresses (lines 69 to 70), which
share every bit from ``VA_BITS - 1`` up, so ``tag_lsb`` is at most
``VA_BITS - 1`` (line 75 tests for that value), ``PAGE_OFFSET & va_mask`` is
0 and the new value
is ``((x - kimage_voffset - memstart_addr) & va_mask) | (tag_val <<
tag_lsb)``. ``x`` is the place's value when the relocation runs: the clean
value with the kernel's own relocation for the slide, as the predicted image
holds it.

Linux 5.15: va_layout.c at v5.15
(https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/kvm/va_layout.c)
and at the stable tag v5.15.197 differ from v6.1 only at lines 172 and 196
(``has_vhe()`` for ``cpus_have_cap(ARM64_HAS_VIRT_HOST_EXTN)``); lines 19
to 110, ``kvm_compute_layout`` and ``kvm_apply_hyp_relocations``, are the
same, ``__hyp_reloc_begin .. __hyp_reloc_end`` is a section with ordinary
(not absolute) linker symbols
(https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/kernel/vmlinux.lds.S,
lines 32 to 37), so kallsyms lists it, and ``hyp_mode_check`` calls the two
at the same place (smp.c at v5.15, lines 421 to 443). Compared on 3 December
2026. What a 5.15 Image without ``__rela_start`` lacked was the kernel's
own relocation, which ``textcmp`` now finds from ``__relocate_kernel``
(``cleanref.relocation_tables_from_code``); with that applied, these places
are predicted as on 6.1.

Records read from the capture: ``tag_lsb`` (u8), ``tag_val`` and ``va_mask``
(u64), static variables of va_layout.c (lines 19 to 24), read only when each
name is listed once in the capture's kallsyms and not more than once in the
reference; ``kimage_voffset``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/mm/mmu.c,
line 56) and ``memstart_addr``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/mm/init.c,
line 55). States:

- "not built": no ``__hyp_reloc_begin`` in the reference;
- "record unavailable": a record cannot be read, or the kernel's own
  relocation for the slide could not be applied;
- "not applied": ``tag_lsb``, ``tag_val`` and ``va_mask`` are all 0, which
  is what they hold when ``kvm_compute_layout`` never ran (a kernel at EL2,
  with VHE); the places are predicted unchanged;
- "conditions disagree": the layout is not one ``kvm_compute_layout`` can
  produce (see below), ``memstart_addr`` is odd or -1, or ``kimage_voffset``
  is not the kernel image offset the profile found from its own anchors
  (the BTF, the banner and init_task);
- otherwise "applied", and each place in a compared range is predicted.

The layouts ``kvm_compute_layout`` can produce (va_layout.c lines 50 to 80),
with ``V`` = ``vabits_actual``, which is ``VA_BITS`` for the 39-bit and
48-bit kernels this version reads (memory.h lines 185 to 189;
``VA_BITS`` is the size the profile's page-table walk chose):

- ``tag_lsb`` is ``fls64`` of the XOR of two linear-map addresses, which
  lie in ``PAGE_OFFSET .. _PAGE_END(VA_BITS_MIN)`` and so share every bit
  from ``V - 1`` up (memory.h lines 45, 59, 62 and 80): ``1 <= tag_lsb <= V
  - 1`` for two different addresses;
- ``va_mask`` is ``GENMASK_ULL(tag_lsb - 1, 0)``;
- ``tag_val << tag_lsb`` is ``hyp_va_msb``, which is 0 or ``BIT(V - 1)``,
  with random bits ``GENMASK_ULL(V - 2, tag_lsb)``, so it has no bit below
  ``tag_lsb`` (the shift loses none) and none from ``V`` up: ``tag_val <
  1 << (V - tag_lsb)``;
- bit ``V - 1`` of ``tag_val << tag_lsb`` is the opposite of bit ``V - 1``
  of ``__pa_symbol(__hyp_idmap_text_start)`` (lines 66 to 67), checked when
  the reference names ``__hyp_idmap_text_start`` (its physical address is
  its link address plus the slide minus the profile's image offset).

Every value predicted is then below ``1 << V``: never a kernel image,
module, vmalloc or linear-map address, all of which have bit 63 set. A
changed record can at most move a hypervisor address within the
hypervisor's own half of the address space.

Whether a LEMON capture holds hypervisor text at all is UNVERIFIED: with
protected KVM the host may lose access to those pages. A page that could not
be read is "not compared", like any other.
"""

from __future__ import annotations

import struct

from .textmech import DISAGREE, UNAVAILABLE, WORD, Prediction

NAME = "KVM hypervisor relocations"
MASK64 = (1 << 64) - 1
STATICS = (("tag_lsb", 1), ("tag_val", 8), ("va_mask", 8), ("memstart_addr", 8))


def layout_problem(tag_lsb: int, tag_val: int, va_mask: int, va_bits: int, idmap_pa=None) -> str:
    """"" when kvm_compute_layout can produce this layout on a ``va_bits`` kernel, else the reason it cannot.

    ``idmap_pa`` is the physical address of __hyp_idmap_text_start, or None when it is not known (that bit is then
    not checked).
    """
    if va_bits not in (39, 48):
        return f"the virtual address size {va_bits} is not 39 or 48 bits"
    if not 1 <= tag_lsb <= va_bits - 1:
        return f"tag_lsb {tag_lsb} is not between 1 and VA_BITS - 1 ({va_bits - 1})"
    if va_mask != (1 << tag_lsb) - 1:
        return f"va_mask {va_mask:#x} is not GENMASK(tag_lsb - 1, 0) for tag_lsb {tag_lsb}"
    if tag_val >= 1 << (va_bits - tag_lsb):
        return (f"tag_val {tag_val:#x} shifted by tag_lsb {tag_lsb} reaches bit {va_bits} or above, which "
                "kvm_compute_layout never sets")
    if idmap_pa is not None:
        msb = (tag_val << tag_lsb) >> (va_bits - 1) & 1
        if msb == (idmap_pa >> (va_bits - 1)) & 1:
            return (f"bit {va_bits - 1} of tag_val << tag_lsb is {msb}, the same as in the physical address "
                    f"{idmap_pa:#x} of __hyp_idmap_text_start, where kvm_compute_layout sets the opposite")
    return ""


def predict(clean, model: bytearray, start: int, end: int, records, relocated: bool) -> Prediction:
    """Predict the hypervisor relocation places in ``model`` (the bytes of link start .. end)."""
    state = {"state": "", "basis": "", "resolved": False, "entries": 0, "places_in_compared_ranges": 0,
             "places_predicted": 0, "records": {}, "notes": []}
    prediction = Prediction(state=state, resolved=False)
    bounds = clean.span("__hyp_reloc_begin", "__hyp_reloc_end")
    if bounds is None:
        if "__hyp_reloc_begin" in clean.symbols or "__hyp_reloc_end" in clean.symbols:
            state["state"] = "record unavailable (__hyp_reloc_begin .. __hyp_reloc_end is not a valid range)"
            state["basis"] = "symbols"
            return prediction
        state["state"] = "not built (no __hyp_reloc_begin in the reference)"
        state["basis"] = "symbols"
        state["resolved"] = prediction.resolved = True
        return prediction
    raw = clean.read(bounds[0], bounds[1] - bounds[0])
    count = len(raw) // 4
    state["entries"] = count
    places = []
    for index in range(count):
        place = bounds[0] + 4 * index + struct.unpack_from("<i", raw, 4 * index)[0]
        if place % 8 == 0 and start <= place and place + 8 <= end:
            places.append(place)
    state["places_in_compared_ranges"] = len(places)
    state["basis"] = (f"{count:,} entries in the clean file's __hyp_reloc_begin .. __hyp_reloc_end; tag_lsb, "
                      "tag_val, va_mask, kimage_voffset and memstart_addr read from the capture")
    if count == 0:
        state["state"] = "no records (the table is empty)"
        state["resolved"] = prediction.resolved = True
        return prediction

    def leave(status: str, reason: str) -> Prediction:
        state["state"] = f"{status} ({reason})"
        for place in places:
            for offset in (place - start, place - start + WORD):
                prediction.sites.add(offset)
                prediction.unresolved[offset] = (status, f"at a hypervisor relocation place ({place:#x} in the "
                                                         f"clean file): {reason}")
        return prediction

    if not relocated:
        return leave(UNAVAILABLE, "the kernel's own relocation for the slide was not applied, so the value each "
                                  "place held when the hypervisor relocation ran is not known")
    values = {}
    for name, size in STATICS:
        address = records.unique(name)
        if address is None:
            listed = records.address(name) is not None
            return leave(UNAVAILABLE, f"{name} is listed more than once" if listed else
                         f"{name} is not among the capture's symbols")
        value = records.u(address, size)
        if value is None:
            return leave(UNAVAILABLE, f"{name} could not be read")
        values[name] = value
        state["records"][name] = hex(value)
    voffset, status, reason = records.kimage_voffset()
    if voffset is None:
        return leave(status, reason)
    state["records"]["kimage_voffset"] = hex(voffset)
    tag_lsb, tag_val, va_mask = values["tag_lsb"], values["tag_val"], values["va_mask"]
    memstart = values["memstart_addr"]
    if tag_lsb == 0 and tag_val == 0 and va_mask == 0:
        state["state"] = ("not applied (tag_lsb, tag_val and va_mask are 0: kvm_compute_layout did not run, as with "
                          "a kernel at EL2)")
        state["resolved"] = prediction.resolved = True
        for place in places:
            for offset in (place - start, place - start + WORD):
                prediction.sites.add(offset)
                prediction.notes[offset] = ("at a hypervisor relocation place, predicted unchanged (the layout "
                                            "records are 0): the capture is not the clean word")
        return prediction
    va_bits = records.va_bits
    if va_bits is None:
        return leave(UNAVAILABLE, "the virtual address size is not known, so the layout cannot be bounded")
    idmap = clean.symbols.get("__hyp_idmap_text_start")
    idmap_pa = None if idmap is None else (idmap + records.slide - voffset) & MASK64
    if idmap is None:
        state["notes"].append("__hyp_idmap_text_start is not in the reference, so the hyp_va_msb bit of tag_val is "
                              "not checked against it")
    problem = layout_problem(tag_lsb, tag_val, va_mask, va_bits, idmap_pa)
    if problem:
        return leave(DISAGREE, problem + " (not a layout kvm_compute_layout produces)")
    if memstart & 1 or memstart == MASK64:
        return leave(DISAGREE, f"memstart_addr {memstart:#x} is not a physical offset")
    for place in places:
        at = place - start
        x = struct.unpack_from("<Q", model, at)[0]
        new = ((x - voffset - memstart) & va_mask) | (tag_val << tag_lsb)
        struct.pack_into("<Q", model, at, new)
        state["places_predicted"] += 1
        for offset in (at, at + WORD):
            prediction.sites.add(offset)
            prediction.written.add(offset)
            prediction.notes[offset] = (f"at a hypervisor relocation place (predicted {new:#018x} from {x:#018x}): "
                                        "the capture is not the predicted word")
    state["state"] = "applied"
    state["resolved"] = prediction.resolved = True
    return prediction
