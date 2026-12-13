"""Predict the dynamic shadow call stack rewrite (PACIASP and AUTIASP into SCS push and pop).

Stage 3. This is
Android-only at 6.1: ``CONFIG_UNWIND_PATCH_PAC_INTO_SCS=y`` in the GKI
defconfig
(https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/configs/gki_defconfig#67),
and ``arch/arm64/kernel/patch-scs.c`` exists in that tree, not in mainline
v6.1. Line numbers below are of the android14-6.1-2025-02_r5 files, read on
30 November 2026.

Whether it ran: ``scs_patch_vmlinux`` is called from ``__primary_switched``
before ``start_kernel``
(https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/kernel/head.S#466)
and returns at once unless ``should_patch_pac_into_scs()``
(https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/kernel/patch-scs.c#249).
That is false when ``ID_AA64ISAR1_EL1.APA`` (bits 7:4) or ``.API`` (bits
11:8) or ``ID_AA64ISAR2_EL1.APA3`` (bits 15:12) is non-zero
(https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/include/asm/scs.h#36;
fields at
https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/tools/sysreg#463,
#471 and #504); a BTI test is added only with ``CONFIG_ARM64_BTI_KERNEL``,
which the GKI defconfig does not set (gki_defconfig#64), so the evaluation
here assumes that configuration and the key check below catches a kernel
built otherwise. Two records in RAM must agree before anything is predicted:

1. the static key ``dynamic_scs_enabled``
   (https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/kernel/scs.c#16),
   which ``dynamic_scs_init()`` enables under the same condition
   (scs.h#64, called from ``setup_arch``,
   https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/kernel/setup.c#320);
   enabled means its first field ``enabled`` is not 0 (see jumplabels);
2. the boot CPU's own register values in ``boot_cpu_data.reg_id_aa64isar1``
   and ``.reg_id_aa64isar2``
   (https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/kernel/cpuinfo.c#34,
   #427 and #428; fields at
   https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/include/asm/cpu.h#54),
   with the field offsets from the profile's BTF, from which the condition is
   evaluated here.

Linux 5.15: ``patch-scs.c`` is in neither Linux v5.15, v5.15.197 nor the
android13-5.15 branch (https://raw.githubusercontent.com/torvalds/linux/v5.15/arch/arm64/kernel/patch-scs.c
and https://raw.githubusercontent.com/gregkh/linux/v5.15.197/arch/arm64/kernel/patch-scs.c returned 404 on 3
December 2026; it is first in mainline at
https://raw.githubusercontent.com/torvalds/linux/v6.2/arch/arm64/kernel/patch-scs.c). On a 5.15 kernel the
state "not built" is therefore expected; it is a resolved state and never counts against the reference, and its
notes say so.

If either cannot be read the state is "record unavailable"; if they differ,
"conditions disagree"; if both say pointer authentication is present, "not
applied" and no rewrite is expected.

The replay copies ``scs_patch`` as written (patch-scs.c#206 to #247) over the
clean file's ``__eh_frame_start .. __eh_frame_end`` (the section is init data,
freed in RAM; linker script
https://android.googlesource.com/kernel/common/+/refs/tags/android14-6.1-2025-02_r5/arch/arm64/kernel/vmlinux.lds.S#148),
including where it differs from a full DWARF reader. Linux v6.12 moves
``scs_patch`` to ``arch/arm64/kernel/pi/patch-scs.c`` (lines 210 to 254 at
https://github.com/torvalds/linux/blob/v6.12/arch/arm64/kernel/pi/patch-scs.c)
with the same parsing (only ``noinstr``, an error message and the cache
maintenance changed), calls it after relocation from ``map_kernel``
(``pi/map_kernel.c`` lines 96 to 104; called from ``early_map_kernel`` at
line 252), and names the bounds
``__pi___eh_frame_start`` and ``__pi___eh_frame_end``; for a reference
without ``__eh_frame_start`` the bounds come from
``cleanref.eh_frame_without_symbols``. The 6.1 rules are:

- frames are ``u32 size, u32 cie_id_or_pointer``; the walk ends while 4 or
  fewer bytes remain, or at a size of 0, of 0xFFFFFFFF, or larger than what
  remains (#210 to #219);
- the two values taken from a CIE are declared inside the loop, so they are
  reset for every frame: each FDE is read with augmentation data present and
  a code alignment factor of 1, whatever its CIE said (#212, #213, #221 to
  #238);
- an FDE's location is the address of ``initial_loc`` plus its s32 value, its
  byte budget ``size - 12`` (#135 to #136); one augmentation length byte is
  skipped with that many bytes, and a length byte with bit 7 set fails
  (#139 to #149);
- opcodes (#155 to #202): 0x00, 0x0a, 0x0b nothing; 0x02 advance by one
  byte; 0x03 by two bytes, little-endian; 0x40 to 0x7f by the low six bits;
  0x0c and 0x05 skip two LEB128 values; 0x0e, 0x13, 0x0d, 0x08, 0x06 and 0x80
  to 0xbf skip one (#91 to #101); 0xc0 to 0xff nothing; 0x2d patches the word
  at ``loc - 4``; any other opcode returns an error, and the error stops the
  whole pass (#198 to #200, #239 to #240), so later frames are not patched;
- the patch (#61 to #85): PACIASP 0xd503233f becomes 0xf800865e, AUTIASP
  0xd50323bf becomes 0xf85f8e5e, any other word is left.

The replay runs on the model after relocation and before alternatives, the
order in which the kernel runs them (relocation in ``__primary_switch``,
head.S#823; alternatives later, from ``start_kernel``).
"""

from __future__ import annotations

import struct
import time

from . import cleanref
from .textmech import DISAGREE, UNAVAILABLE, WORD, Prediction

NAME = "dynamic SCS"
PACIASP = 0xD503233F
AUTIASP = 0xD50323BF
SCS_PUSH = 0xF800865E
SCS_POP = 0xF85F8E5E
NOT_IN_515 = ("on a 5.15 kernel this is the expected state, not a gap: the rewrite (arch/arm64/kernel/patch-scs.c) is "
              "in neither Linux v5.15, the stable tag v5.15.197 nor the android13-5.15 branch (each address returned "
              "404 on 3 December 2026), so a 5.15 kernel has no "
              "dynamic SCS sites and 'not built' leaves no word undecided")
TAIL = 256           # bytes after __eh_frame_end that the kernel's parser may read in its quirks
MASK64 = (1 << 64) - 1


class ReplayOverrun(Exception):
    """The replay needed bytes beyond what the reference gave."""


def pointer_auth(isar1: int, isar2: int) -> bool:
    """True when the ID registers show address authentication (APA, API or APA3 non-zero)."""
    return bool((isar1 >> 4) & 0xF or (isar1 >> 8) & 0xF or (isar2 >> 12) & 0xF)


def replay(data: bytes, base: int, size: int) -> dict:
    """Run scs_patch over ``data[:size]`` (read at link address ``base``; ``data`` may run on past ``size``).

    Returns the addresses of ``loc - 4`` in the order the kernel visits them, the frame counts and why it ended.
    """
    sites: list[int] = []
    frames = cies = fdes = 0
    p = 0
    remaining = size
    ended = "end of the section"
    stop = None
    n = len(data)
    try:
        while remaining > 4:
            if p + 8 > n:
                raise ReplayOverrun(f"frame header at {base + p:#x}")
            frame_size, cie_id = struct.unpack_from("<II", data, p)
            if frame_size == 0 or frame_size == 0xFFFFFFFF or frame_size > remaining:
                ended = ("a frame of size 0" if frame_size == 0 else
                         "a frame of size 0xffffffff" if frame_size == 0xFFFFFFFF else
                         "a frame larger than what remains")
                break
            frames += 1
            if cie_id == 0:
                cies += 1
            else:
                fdes += 1
                error = _fde(data, p, base, frame_size, sites)
                if error is not None:
                    stop = {"frame": frames, "address": f"{base + p:#x}", "reason": error}
                    ended = f"the kernel's own parser stops at frame {frames}: {error}"
                    break
            p += 4 + frame_size
            remaining -= 4 + frame_size
    except (IndexError, struct.error, ReplayOverrun) as error:
        return {"sites": sites, "frames": frames, "cies": cies, "fdes": fdes, "ended": "", "stop": None,
                "overrun": str(error) or "the parser read past the bytes available"}
    return {"sites": sites, "frames": frames, "cies": cies, "fdes": fdes, "ended": ended, "stop": stop,
            "overrun": ""}


def _fde(data: bytes, p: int, base: int, frame_size: int, sites: list):
    """scs_handle_fde_frame with augmentation data present and code alignment factor 1. Returns an error or None."""
    size = frame_size - 12
    loc = base + p + 8 + struct.unpack_from("<i", data, p + 8)[0]
    i = p + 16
    length = data[i]
    if length & 0x80:
        return f"augmentation length byte {length:#04x} has bit 7 set"
    i += 1 + length
    size -= length + 1
    while size > 0:
        size -= 1
        op = data[i]
        i += 1
        if op >= 0xC0:
            continue
        if op >= 0x80:                      # DW_CFA_offset: one LEB128
            while data[i] & 0x80:
                i += 1
                size -= 1
            i += 1
            size -= 1
            continue
        if op >= 0x40:                      # DW_CFA_advance_loc
            loc += op & 0x3F
            continue
        if op == 0x2D:                      # DW_CFA_negate_ra_state
            sites.append((loc - 4) & MASK64)
            continue
        if op == 0x00 or op == 0x0A or op == 0x0B:
            continue
        if op == 0x02:
            loc += data[i]
            i += 1
            size -= 1
            continue
        if op == 0x03:
            loc += data[i] + (data[i + 1] << 8)
            i += 2
            size -= 2
            continue
        if op == 0x0C or op == 0x05:
            skips = 2
        elif op == 0x0E or op == 0x13 or op == 0x0D or op == 0x08 or op == 0x06:
            skips = 1
        else:
            return f"unhandled opcode {op:#04x}"
        for _ in range(skips):
            while data[i] & 0x80:
                i += 1
                size -= 1
            i += 1
            size -= 1
    return None


def decide(records) -> tuple[str, str, dict]:
    """(status, detail, evidence): status is "applied", "not applied", UNAVAILABLE or DISAGREE."""
    evidence = {}
    key_address = records.address("dynamic_scs_enabled")
    key = None if key_address is None else records.s32(key_address)
    evidence["dynamic_scs_enabled"] = "not read" if key is None else key
    by_key = None if key is None else key != 0
    isar1 = isar2 = None
    o1 = records.offset("cpuinfo_arm64", "reg_id_aa64isar1")
    o2 = records.offset("cpuinfo_arm64", "reg_id_aa64isar2")
    if o1 is not None and o2 is not None:
        raw1 = records.read_named("boot_cpu_data", 8, o1)
        raw2 = records.read_named("boot_cpu_data", 8, o2)
        if raw1 is not None and raw2 is not None:
            isar1, isar2 = struct.unpack("<Q", raw1)[0], struct.unpack("<Q", raw2)[0]
    evidence["boot_cpu_data.reg_id_aa64isar1"] = "not read" if isar1 is None else f"{isar1:#018x}"
    evidence["boot_cpu_data.reg_id_aa64isar2"] = "not read" if isar2 is None else f"{isar2:#018x}"
    by_registers = None if isar1 is None else not pointer_auth(isar1, isar2)
    missing = []
    if by_key is None:
        missing.append("dynamic_scs_enabled could not be read" if key_address is not None
                       else "dynamic_scs_enabled is not among the capture's symbols")
    if by_registers is None:
        if records.address("boot_cpu_data") is None:
            missing.append("boot_cpu_data is not among the capture's symbols")
        elif o1 is None or o2 is None:
            missing.append("the offsets of cpuinfo_arm64.reg_id_aa64isar1 and reg_id_aa64isar2 are not in the BTF")
        else:
            missing.append("boot_cpu_data's ID registers could not be read")
    if missing:
        return UNAVAILABLE, "; ".join(missing), evidence
    key_text = "enabled" if by_key else "disabled"
    register_text = ("no pointer authentication (APA, API and APA3 are 0)" if by_registers
                     else "pointer authentication (APA, API or APA3 non-zero)")
    if by_key != by_registers:
        return DISAGREE, f"dynamic_scs_enabled is {key_text} but the boot CPU's ID registers show {register_text}", \
            evidence
    if not by_key:
        return "not applied", f"dynamic_scs_enabled is disabled and the boot CPU's ID registers show {register_text}", \
            evidence
    return "applied", f"dynamic_scs_enabled is enabled and the boot CPU's ID registers show {register_text}", evidence


def predict(clean, model: bytearray, start: int, end: int, records, built: bool) -> Prediction:
    """Decide from the capture's records, then replay scs_patch over the clean .eh_frame into ``model``."""
    state = {"state": "", "basis": "", "resolved": False, "evidence": {}, "frames": 0, "fdes": 0,
             "negate_ra_state_sites": 0, "sites_predicted": 0, "sites_outside_compared_range": 0,
             "seconds": 0.0, "notes": []}
    prediction = Prediction(state=state, resolved=False)
    if not built:
        state["state"] = ("not built (no __eh_frame_start in the reference, no dynamic_scs_enabled in the "
                          "capture)")
        state["basis"] = "symbols"
        state["notes"].append(NOT_IN_515)
        state["resolved"] = prediction.resolved = True
        return prediction
    status, detail, evidence = decide(records)
    state["evidence"] = evidence
    state["basis"] = "dynamic_scs_enabled and boot_cpu_data.reg_id_aa64isar1/isar2 read from the capture"
    if status in (UNAVAILABLE, DISAGREE):
        state["state"] = f"{status} ({detail})"
        state["form_status"] = status
        state["form_note"] = f"has the form of the dynamic SCS rewrite; {detail}"
        return prediction
    if status == "not applied":
        state["state"] = f"not applied ({detail})"
        state["resolved"] = prediction.resolved = True
        state["form_note"] = f"has the form of the dynamic SCS rewrite, but {detail}, so no rewrite is expected"
        return prediction
    bounds = clean.span("__eh_frame_start", "__eh_frame_end")
    label = "__eh_frame_start .. __eh_frame_end"
    if bounds is None:
        # Linux v6.12 names the bounds __pi___eh_frame_start; the section header .eh_frame gives them too
        bounds, located = cleanref.eh_frame_without_symbols(clean)
        if bounds is None:
            reason = f"__eh_frame_start .. __eh_frame_end is not among the reference's unique symbols, and {located}"
            state["state"] = f"{UNAVAILABLE} ({detail}, but {reason})"
            state["form_status"] = UNAVAILABLE
            state["form_note"] = f"has the form of the dynamic SCS rewrite; {reason}"
            return prediction
        label = f".eh_frame {bounds[0]:#x} .. {bounds[1]:#x}, found from {located}"
        state["located_by"] = located
    started = time.monotonic()
    size = bounds[1] - bounds[0]
    tail = max(0, min(TAIL, (clean.end_va or bounds[1]) - bounds[1]))
    try:
        data = clean.read(bounds[0], size + tail)
    except ValueError as error:
        reason = f"{label} could not be read from the reference: {error}"
        state["state"] = f"{UNAVAILABLE} ({detail}, but {reason})"
        state["form_status"] = UNAVAILABLE
        state["form_note"] = f"has the form of the dynamic SCS rewrite; {reason}"
        return prediction
    result = replay(data, bounds[0], size)
    state["seconds"] = round(time.monotonic() - started, 3)
    state["frames"], state["fdes"] = result["frames"], result["fdes"]
    state["negate_ra_state_sites"] = len(result["sites"])
    if result["overrun"]:
        reason = f"the replay of scs_patch read past the bytes the reference gives ({result['overrun']})"
        state["state"] = f"{UNAVAILABLE} ({reason})"
        state["form_status"] = UNAVAILABLE
        state["form_note"] = f"has the form of the dynamic SCS rewrite; {reason}"
        return prediction
    for va in result["sites"]:
        if va < start or va + WORD > end:
            state["sites_outside_compared_range"] += 1
            continue
        at = va - start
        word = struct.unpack_from("<I", model, at)[0]
        if word == PACIASP:
            new = SCS_PUSH
        elif word == AUTIASP:
            new = SCS_POP
        else:
            continue
        struct.pack_into("<I", model, at, new)
        state["sites_predicted"] += 1
        first = at - at % WORD
        for offset in {first, at + WORD - 1 - (at + WORD - 1) % WORD}:
            prediction.written.add(offset)
            prediction.notes[offset] = (f"at a dynamic SCS site ({'PACIASP' if word == PACIASP else 'AUTIASP'} "
                                        "predicted rewritten): the capture is not the predicted word")
    ended = result["ended"]
    if result["stop"] is not None:
        state["state"] = (f"applied up to where the kernel's own parser stopped at frame {result['stop']['frame']} "
                          f"({result['stop']['reason']}); sites in later frames were not patched ({detail})")
        state["stop"] = result["stop"]
    else:
        state["state"] = f"applied ({detail})"
    state["basis"] = (f"{state['basis']}; scs_patch replayed over the clean file's {label} "
                      f"({size:,} bytes, {result['frames']:,} frames, ended at {ended})")
    state["form_note"] = "has the form of the dynamic SCS rewrite, but the replay predicts no rewrite here"
    state["resolved"] = prediction.resolved = True
    return prediction
