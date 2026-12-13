"""The alternative callbacks whose output the capture's records decide exactly.

Stage 4 (the
callback table). An alternative callback entry runs
``alt_cb(alt, origptr, updptr, nr_inst)`` on the site instead of copying a
replacement
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/alternative.c,
lines 169 to 174); ``origptr`` holds the site's words as they are when the
pass runs (after relocation and the dynamic SCS rewrite), which is what the
predicted image holds. Every callback below runs in the system-wide pass
(``ARM64_ALWAYS_SYSTEM``), which ``smp_cpus_done`` starts after every boot
CPU is online and after ``kasan_init_hw_tags``
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/smp.c,
lines 436 to 442 and 466).

The callbacks a 6.1 arm64 kernel can name, found by searching
``alternative_cb`` and ``ALTERNATIVE_CB`` in arch/arm64 of Linux v6.1 and of
android14-6.1-2025-02_r5 (the same list in both), and what is done with each:

Modelled (the output is decided by records the capture holds):

- ``alt_cb_patch_nops``: every word becomes NOP 0xd503201f (alternative.c
  lines 295 to 300). No record beyond the capability bit.
- ``spectre_bhb_patch_loop_mitigation_enable`` and
  ``spectre_bhb_patch_fw_mitigation_enabled``: one word, NOP when bit
  BHB_LOOP (0) or BHB_FW (1) of ``system_bhb_mitigations`` is set, else
  unchanged
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/proton-pack.c,
  lines 836 to 842 and 1078 to 1098).
- ``spectre_bhb_patch_clearbhb``: two words, unchanged when bit BHB_INSN (3)
  is set, else both NOP (lines 1147 to 1158). The design's table had this the
  other way round; the source is followed.
- ``spectre_bhb_patch_loop_iter``: one word, ``MOVZ Xd, #k`` with ``d`` from
  the original word (bits 4:0) and ``k`` the ``max_bhb_k`` that
  ``spectre_bhb_loop_affected(SCOPE_SYSTEM)`` returns (lines 848 to 896 and
  1100 to 1119). The site exists only with
  ``CONFIG_MITIGATE_SPECTRE_BRANCH_HISTORY``
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/assembler.h,
  lines 878 to 889), so the callback's ``IS_ENABLED`` test holds wherever the
  site is. ``max_bhb_k`` is a function-local static: it is read only under one
  of the exact kallsyms names ``spectre_bhb_loop_affected.max_bhb_k`` or
  ``max_bhb_k``, listed once. Which form a given build uses is UNVERIFIED.
- ``spectre_bhb_patch_wa3``: one word, unchanged unless bit BHB_FW is set;
  then ``ORR Wd, WZR, #ARM_SMCCC_ARCH_WORKAROUND_3`` (lines 1121 to 1145).
  BHB_FW is set only after the ``CONFIG_MITIGATE_SPECTRE_BRANCH_HISTORY``
  test (lines 1016 and 1071), so the bit decides the whole condition.
  ``ARM_SMCCC_ARCH_WORKAROUND_3`` is 0x80003fff
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/arm-smccc.h,
  lines 20, 21 and 95 to 98), whose 32-bit logical immediate is N 0, immr 1,
  imms 14: the word is 0x32013be0 | d (checked against llvm-mc 18 for
  ``mov w0, #0x80003fff`` and ``mov w3, #0x80003fff``).
- ``smccc_patch_fw_mitigation_conduit``: one word, HVC #0 0xd4000002 or SMC
  #0 0xd4000003
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/insn.h,
  lines 407 and 408) by ``arm_smccc_1_1_get_conduit()``, unchanged for
  ``SMCCC_CONDUIT_NONE`` (proton-pack.c lines 600 to 620). The conduit is
  ``smccc_conduit`` when ``smccc_version`` is at least 0x10001, else NONE
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/drivers/firmware/smccc/smccc.c,
  lines 15, 16 and 32 to 38; enum values NONE 0, SMC 1, HVC 2,
  include/linux/arm-smccc.h lines 199 to 203).
- ``kasan_hw_tags_enable``: one word, NOP when the static key
  ``kasan_flag_enabled`` is enabled, else unchanged
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/mte.c,
  lines 243 to 255;
  https://raw.githubusercontent.com/torvalds/linux/v6.1/include/linux/kasan-enabled.h,
  lines 9 to 19). The key is enabled once, by ``kasan_init_hw_tags`` from
  ``smp_prepare_boot_cpu`` (smp.c line 466;
  https://raw.githubusercontent.com/torvalds/linux/v6.1/mm/kasan/hw_tags.c,
  lines 49 and 192), before the pass, and never disabled. Enabled means the
  key's ``enabled`` field is not 0 (see jumplabels).
- ``kvm_get_kimage_voffset``: four words, ``MOVZ Xd, #v[15:0]`` then ``MOVK
  Xd`` with v[31:16], v[47:32] and v[63:48] at shifts 16, 32 and 48, ``d``
  from the first original word, ``v`` = ``kimage_voffset``
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kvm/va_layout.c,
  lines 244 to 291; ``kimage_voffset`` is set before the pass and read-only
  after init,
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/mm/mmu.c,
  line 56). The value read must equal the kernel image offset the profile
  found from its own anchors (the BTF, the banner and init_task); otherwise
  "conditions disagree", so a changed ``kimage_voffset`` cannot choose the
  words.
- ``kvm_compute_final_ctr_el0``: the same four words with
  ``v = read_sanitised_ftr_reg(SYS_CTR_EL0)`` (va_layout.c lines 293 to 298),
  which is ``arm64_ftr_reg_ctrel0.sys_val``
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/cpufeature.c,
  lines 398, 714 and 1320 to 1327;
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/cpufeature.h,
  lines 94 to 102), with the field offset from the BTF.

- ``kvm_update_va_mask``: five words, the body of ``kern_hyp_va``
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/kvm_mmu.h,
  lines 65 to 73 and 127 to 138;
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kvm/va_layout.c,
  lines 112 to 186). The kernel BUGs unless there are five (line 159). For
  word ``i`` it writes NOP when ``cpus_have_cap(ARM64_HAS_VIRT_HOST_EXTN)``
  holds, or when ``tag_val`` is 0 and ``i`` is above 0 (line 172);
  otherwise, with ``rd`` (bits 4:0) and ``rn`` (bits 9:5) of original
  word ``i`` (lines 177 to 179):

  - word 0: ``AND Xd, Xn, #va_mask`` (lines 117 to 121);
  - word 1: ``EXTR Xd, Xn, Xn, #tag_lsb``, that is ROR (lines 123 to 128);
  - word 2: ``ADD Xd, Xn, #(tag_val & 0xfff)`` (lines 130 to 135);
  - word 3: ``ADD Xd, Xn, #(tag_val & 0xfff000)`` (lines 137 to 142);
  - word 4: ``EXTR Xd, Xn, Xn, #(64 - tag_lsb)`` (lines 144 to 148).

  The capability number of ``ARM64_HAS_VIRT_HOST_EXTN`` is fixed by the build
  and recorded by name in neither the capture nor the reference, so it is
  not read. The condition is decided from the layout records instead:
  ``tag_lsb``, ``tag_val`` and ``va_mask`` (statics, va_layout.c lines 19 to
  24) are written only by ``kvm_compute_layout`` (lines 60 to 82), which
  ``hyp_mode_check`` calls just before the system-wide pass exactly when
  ``is_kernel_in_hyp_mode()`` is false
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/smp.c,
  lines 421 to 442), and the capability is a strict boot CPU feature whose
  test is ``is_kernel_in_hyp_mode()``
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/kernel/cpufeature.c,
  lines 1938 to 1941 and 2202 to 2208;
  https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/virt.h,
  lines 113 to 116). A layout that was computed has ``tag_lsb`` of at least 1
  (``fls64`` of two different addresses, va_layout.c lines 69 to 70). So:

  - all three records 0: the layout was never computed, the kernel runs at
    EL2 (VHE), the capability is set and all five words are NOP;
  - otherwise the layout must be one ``kvm_compute_layout`` can produce
    (``hyprelocs.layout_problem``; the ``__hyp_idmap_text_start`` bit is
    checked by the hypervisor relocations, which read the same records), else
    "conditions disagree"; the kernel is then not at EL2 and the five words
    are computed, or word 0 computed and four NOPs when ``tag_val`` is 0.

  Encodings, each the kernel's own
  (https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/lib/insn.c):
  the AND is 0x12000000 with SF, and for ``va_mask`` = ``GENMASK(tag_lsb - 1,
  0)`` ``aarch64_encode_immediate`` gives N 1, immr 0 and imms ``tag_lsb -
  1`` (lines 1474 to 1568 and 1570 to 1599), so 0x92400000 | (tag_lsb - 1)
  << 10 | rn << 5 | rd; the EXTR is 0x13800000 with SF and N, the amount in
  bits 15:10 and ``rn`` also in bits 20:16 (lines 1601 to 1631), so
  0x93c00000 | rn << 16 | amount << 10 | rn << 5 | rd; the ADD is 0x11000000
  with SF, and an immediate with anything above bit 11 is shifted right by 12
  with ``AARCH64_INSN_LSL_12`` (bit 22) set (lines 889 to 948), so word 3 is
  0x91400000 | (tag_val >> 12 & 0xfff) << 10 | rn << 5 | rd when those tag
  bits are not 0 and plain ``ADD Xd, Xn, #0`` 0x91000000 | rn << 5 | rd when
  they are (the ``lsl 12`` of the compiled word is then gone). Instruction
  values: insn.h lines 360, 394 and 398. Checked against llvm-mc 18 for ``and
  x5, x5, #0x3fffffffff``, ``ror x5, x5, #38``, ``add x5, x5, #677``, ``add
  x5, x5, #3, lsl #12``, ``ror x5, x5, #26`` and ``ror x30, x29, #47``.
  android14-6.1-2025-02_r5 has the same ``compute_instruction`` and
  ``kvm_update_va_mask`` and the same insn.c (compared on 1 December 2026).

Each encoding is the kernel's own: ``aarch64_insn_gen_movewide`` gives MOVZ
0xd2800000 and MOVK 0xf2800000 for 64 bits, the shift / 16 in bits 22:21 and
the immediate in bits 20:5
(https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/lib/insn.c,
lines 1005 to 1059; MOVZ and MOVK values at
https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/insn.h,
lines 367 and 369, with the SF bit 31 for 64 bits); the register is bits
4:0 of the original (``aarch64_insn_decode_register``, insn.c lines 231 to
257). The values were
checked against llvm-mc 18.

Not modelled ("callback not modelled", with the reason):

- ``kvm_patch_vector_branch`` (va_layout.c lines 188 to 242): it tests
  ``cpus_have_cap(ARM64_SPECTRE_V3A)``, a capability number the build fixes
  but neither the capture nor the reference records by name.
- ``spectre_v4_patch_fw_mitigation_enable`` (proton-pack.c lines 580 to
  594): tests ``cpus_have_cap(ARM64_SSBS)`` (the same problem) and the
  command-line policy.
- any other name in the build's table: listed by name with its count.

Values are read as they are at the capture, which is after the pass: a CPU
brought online later could have added a bit to ``system_bhb_mitigations``, a
larger ``max_bhb_k`` or a narrower ``CTR_EL0`` that the pass did not see. A
prediction is then wrong and the site is not explained (never the reverse
unless the capture also holds exactly the later value's word).
"""

from __future__ import annotations

from .hyprelocs import layout_problem
from .textmech import CALLBACK, DISAGREE, UNAVAILABLE

NOP = 0xD503201F
HVC_0 = 0xD4000002
SMC_0 = 0xD4000003
MOVZ_64 = 0xD2800000
MOVK_64 = 0xF2800000
AND_X_IMM = 0x92400000          # and xd, xn, #imm with N 1, immr 0, imms 0
EXTR_X = 0x93C00000             # extr xd, xn, xm, #0
ADD_X_IMM = 0x91000000          # add xd, xn, #0
LSL_12 = 1 << 22
VA_LAYOUT = (("tag_lsb", 1), ("tag_val", 8), ("va_mask", 8))
ORR_W_WZR_WA3 = 0x32013BE0      # orr wd, wzr, #0x80003fff with d = 0
BHB_LOOP, BHB_FW, BHB_HW, BHB_INSN = 0, 1, 2, 3
SMCCC_VERSION_1_1 = 0x10001
CONDUIT_NONE, CONDUIT_SMC, CONDUIT_HVC = 0, 1, 2
MAX_BHB_K_NAMES = ("spectre_bhb_loop_affected.max_bhb_k", "max_bhb_k")

NOT_MODELLED = {
    "kvm_patch_vector_branch": "it tests cpus_have_cap(ARM64_SPECTRE_V3A), a capability number the build fixes "
                               "and neither the capture nor the reference records by name",
    "spectre_v4_patch_fw_mitigation_enable": "it tests cpus_have_cap(ARM64_SSBS), a capability number the build "
                                             "fixes and neither the capture nor the reference records by name, and "
                                             "the command-line mitigation policy",
}


class Outcome:
    """A callback's result: ``words`` written (None when it leaves the site as it was), or a status and note."""

    def __init__(self, words=None, status: str = "", note: str = "", basis: str = ""):
        self.words = words
        self.status = status
        self.note = note
        self.basis = basis


def movewide(rd: int, value: int, shift: int, keep: bool) -> int:
    """aarch64_insn_gen_movewide for 64 bits: MOVZ or MOVK Xd, #value, LSL #shift (value < 65536)."""
    return (MOVK_64 if keep else MOVZ_64) | ((shift // 16) << 21) | ((value & 0xFFFF) << 5) | (rd & 0x1F)


def mov_q(rd: int, value: int) -> list[int]:
    """generate_mov_q: MOVZ then three MOVK, 16 bits each."""
    return [movewide(rd, value, 0, False), movewide(rd, value >> 16, 16, True),
            movewide(rd, value >> 32, 32, True), movewide(rd, value >> 48, 48, True)]


def _count(n: int, expected: int, name: str):
    if n != expected:
        return Outcome(status=UNAVAILABLE, note=f"{name} has {n} instruction(s) where the kernel BUGs unless "
                                                f"there are {expected}")
    return None


def _bhb_bits(records):
    """(value, note) of system_bhb_mitigations, or (None, reason)."""
    address = records.unique("system_bhb_mitigations")
    if address is None:
        listed = records.address("system_bhb_mitigations") is not None
        return None, ("system_bhb_mitigations is listed more than once" if listed else
                      "system_bhb_mitigations is not among the capture's symbols")
    value = records.u(address, 8)
    if value is None:
        return None, "system_bhb_mitigations could not be read"
    return value, f"system_bhb_mitigations {value:#x}"


def _bit_nop(name: str, bit: int, label: str):
    def run(words, records):
        bad = _count(len(words), 1, name)
        if bad:
            return bad
        value, said = _bhb_bits(records)
        if value is None:
            return Outcome(status=UNAVAILABLE, note=said)
        if value >> bit & 1:
            return Outcome([NOP], basis=f"{said}: {label} set, so NOP")
        return Outcome(None, basis=f"{said}: {label} clear, so unchanged")
    return run


def _clearbhb(words, records):
    bad = _count(len(words), 2, "spectre_bhb_patch_clearbhb")
    if bad:
        return bad
    value, said = _bhb_bits(records)
    if value is None:
        return Outcome(status=UNAVAILABLE, note=said)
    if value >> BHB_INSN & 1:
        return Outcome(None, basis=f"{said}: BHB_INSN set, so the CLEARBHB and ISB stay")
    return Outcome([NOP, NOP], basis=f"{said}: BHB_INSN clear, so both words NOP")


def _loop_iter(words, records):
    bad = _count(len(words), 1, "spectre_bhb_patch_loop_iter")
    if bad:
        return bad
    found = [name for name in MAX_BHB_K_NAMES if records.unique(name) is not None]
    if not found:
        return Outcome(status=UNAVAILABLE, note="max_bhb_k (a function-local static) is not listed once in the "
                                                "capture's kallsyms under " + " or ".join(MAX_BHB_K_NAMES))
    value = records.u(records.unique(found[0]), 1)
    if value is None:
        return Outcome(status=UNAVAILABLE, note=f"{found[0]} could not be read")
    rd = words[0] & 0x1F
    return Outcome([movewide(rd, value, 0, False)], basis=f"{found[0]} {value}: movz x{rd}, #{value}")


def _wa3(words, records):
    bad = _count(len(words), 1, "spectre_bhb_patch_wa3")
    if bad:
        return bad
    value, said = _bhb_bits(records)
    if value is None:
        return Outcome(status=UNAVAILABLE, note=said)
    if not value >> BHB_FW & 1:
        return Outcome(None, basis=f"{said}: BHB_FW clear, so unchanged")
    rd = words[0] & 0x1F
    return Outcome([ORR_W_WZR_WA3 | rd], basis=f"{said}: BHB_FW set, so mov w{rd}, #0x80003fff")


def _conduit(words, records):
    bad = _count(len(words), 1, "smccc_patch_fw_mitigation_conduit")
    if bad:
        return bad
    version_at, conduit_at = records.unique("smccc_version"), records.unique("smccc_conduit")
    if version_at is None or conduit_at is None:
        return Outcome(status=UNAVAILABLE, note="smccc_version or smccc_conduit is not listed once in the capture's "
                                                "kallsyms")
    version, conduit = records.u(version_at, 4), records.u(conduit_at, 4)
    if version is None or conduit is None:
        return Outcome(status=UNAVAILABLE, note="smccc_version or smccc_conduit could not be read")
    said = f"smccc_version {version:#x}, smccc_conduit {conduit}"
    if version < SMCCC_VERSION_1_1:
        return Outcome(None, basis=f"{said}: below SMCCC 1.1, so no conduit and the word is unchanged")
    if conduit == CONDUIT_HVC:
        return Outcome([HVC_0], basis=f"{said}: HVC #0")
    if conduit == CONDUIT_SMC:
        return Outcome([SMC_0], basis=f"{said}: SMC #0")
    if conduit == CONDUIT_NONE:
        return Outcome(None, basis=f"{said}: no conduit, so unchanged")
    return Outcome(status=DISAGREE, note=f"{said}: the conduit is not a value of enum arm_smccc_conduit")


def _kasan(words, records):
    bad = _count(len(words), 1, "kasan_hw_tags_enable")
    if bad:
        return bad
    key = records.unique("kasan_flag_enabled")
    if key is None:
        return Outcome(status=UNAVAILABLE, note="kasan_flag_enabled is not listed once in the capture's kallsyms")
    enabled = records.s32(key)
    if enabled is None:
        return Outcome(status=UNAVAILABLE, note="kasan_flag_enabled could not be read")
    if enabled != 0:
        return Outcome([NOP], basis=f"kasan_flag_enabled enabled ({enabled}), so NOP")
    return Outcome(None, basis="kasan_flag_enabled disabled, so unchanged")


def _kimage_voffset(words, records):
    bad = _count(len(words), 4, "kvm_get_kimage_voffset")
    if bad:
        return bad
    value, status, reason = records.kimage_voffset()
    if value is None:
        return Outcome(status=status, note=reason)
    rd = words[0] & 0x1F
    return Outcome(mov_q(rd, value), basis=f"kimage_voffset {value:#x} into x{rd}")


def _ctr_el0(words, records):
    bad = _count(len(words), 4, "kvm_compute_final_ctr_el0")
    if bad:
        return bad
    address = records.unique("arm64_ftr_reg_ctrel0")
    field = records.offset("arm64_ftr_reg", "sys_val")
    if address is None or field is None:
        return Outcome(status=UNAVAILABLE, note="arm64_ftr_reg_ctrel0 is not listed once in the capture's kallsyms, "
                                                "or the offset of arm64_ftr_reg.sys_val is not in the BTF")
    value = records.u(address + field, 8)
    if value is None:
        return Outcome(status=UNAVAILABLE, note="arm64_ftr_reg_ctrel0.sys_val could not be read")
    rd = words[0] & 0x1F
    return Outcome(mov_q(rd, value), basis=f"arm64_ftr_reg_ctrel0.sys_val {value:#x} into x{rd}")


def _ror(rd: int, rn: int, amount: int) -> int:
    """aarch64_insn_gen_extr for 64 bits with Rm = Rn: ROR Xd, Xn, #amount (amount < 64)."""
    return EXTR_X | (rn << 16) | ((amount & 0x3F) << 10) | (rn << 5) | rd


def _add(rd: int, rn: int, imm: int) -> int:
    """aarch64_insn_gen_add_sub_imm for a 64-bit ADD: ``imm`` is below 1 << 24 with either half 0."""
    if imm & ~0xFFF:
        return ADD_X_IMM | LSL_12 | ((imm >> 12 & 0xFFF) << 10) | (rn << 5) | rd
    return ADD_X_IMM | ((imm & 0xFFF) << 10) | (rn << 5) | rd


def va_mask_words(words: list[int], tag_lsb: int, tag_val: int) -> list[int]:
    """What kvm_update_va_mask writes on a kernel that is not at EL2, for a layout kvm_compute_layout produces.

    ``va_mask`` is GENMASK(tag_lsb - 1, 0), so the AND's immediate is N 1, immr 0, imms tag_lsb - 1.
    """
    reg = [(word & 0x1F, word >> 5 & 0x1F) for word in words]
    first = AND_X_IMM | ((tag_lsb - 1) << 10) | (reg[0][1] << 5) | reg[0][0]
    if tag_val == 0:
        return [first, NOP, NOP, NOP, NOP]
    return [first,
            _ror(reg[1][0], reg[1][1], tag_lsb),
            _add(reg[2][0], reg[2][1], tag_val & 0xFFF),
            _add(reg[3][0], reg[3][1], tag_val & 0xFFF000),
            _ror(reg[4][0], reg[4][1], 64 - tag_lsb)]


def _va_mask(words, records):
    bad = _count(len(words), 5, "kvm_update_va_mask")
    if bad:
        return bad
    values = {}
    for name, size in VA_LAYOUT:
        address = records.unique(name)
        if address is None:
            listed = records.address(name) is not None
            return Outcome(status=UNAVAILABLE, note=f"{name} is listed more than once" if listed else
                           f"{name} is not among the capture's symbols")
        value = records.u(address, size)
        if value is None:
            return Outcome(status=UNAVAILABLE, note=f"{name} could not be read")
        values[name] = value
    tag_lsb, tag_val, va_mask = values["tag_lsb"], values["tag_val"], values["va_mask"]
    said = f"tag_lsb {tag_lsb}, tag_val {tag_val:#x}, va_mask {va_mask:#x}"
    if tag_lsb == 0 and tag_val == 0 and va_mask == 0:
        return Outcome([NOP] * 5, basis=f"{said}: kvm_compute_layout did not run, as with a kernel at EL2, so "
                                        "every word NOP")
    if records.va_bits is None:
        return Outcome(status=UNAVAILABLE, note=f"{said}: the virtual address size is not known, so the layout "
                                                "cannot be bounded")
    problem = layout_problem(tag_lsb, tag_val, va_mask, records.va_bits)
    if problem:
        return Outcome(status=DISAGREE, note=f"{problem} (not a layout kvm_compute_layout produces)")
    if tag_val == 0:
        return Outcome(va_mask_words(words, tag_lsb, tag_val), basis=f"{said}: the kernel is not at EL2 and the "
                       "tag is 0, so the mask then four NOPs")
    return Outcome(va_mask_words(words, tag_lsb, tag_val), basis=f"{said}: the kernel is not at EL2, so the mask, "
                   "the rotation, the two tag additions and the rotation back")


def _nops(words, records):
    return Outcome([NOP] * len(words), basis="every word NOP")


MODELLED = {
    "alt_cb_patch_nops": _nops,
    "spectre_bhb_patch_loop_mitigation_enable": _bit_nop("spectre_bhb_patch_loop_mitigation_enable", BHB_LOOP,
                                                         "BHB_LOOP"),
    "spectre_bhb_patch_fw_mitigation_enabled": _bit_nop("spectre_bhb_patch_fw_mitigation_enabled", BHB_FW, "BHB_FW"),
    "spectre_bhb_patch_clearbhb": _clearbhb,
    "spectre_bhb_patch_loop_iter": _loop_iter,
    "spectre_bhb_patch_wa3": _wa3,
    "smccc_patch_fw_mitigation_conduit": _conduit,
    "kasan_hw_tags_enable": _kasan,
    "kvm_get_kimage_voffset": _kimage_voffset,
    "kvm_compute_final_ctr_el0": _ctr_el0,
    "kvm_update_va_mask": _va_mask,
}


def run(name: str, words: list[int], records) -> Outcome:
    """The outcome of the callback ``name`` on a site holding ``words`` (as predicted before the pass)."""
    handler = MODELLED.get(name)
    if handler is None:
        reason = NOT_MODELLED.get(name, "it is not modelled in this version")
        return Outcome(status=CALLBACK, note=f"the callback {name} is not modelled: {reason}")
    return handler(list(words), records)
