//! arm64 disassembly of a range of the RAM image, for reading code in place.
//!
//! The examiner gives a start (physical, or kernel virtual through a translation the Python
//! tool recorded, as for a region export) and a length of at most 64 KiB. Each aligned 4-byte
//! little-endian word is decoded with yaxpeax-arm 0.5.0. A word that is not a valid instruction
//! is listed as `.word` with a note, never hidden. Decoding stops at the first address the image
//! does not hold, and says so: bytes are never decoded across a gap.
//!
//! PC-relative targets (branches, BC.cond, ADR, ADRP, and LDR, LDRSW and PRFM literal) are made
//! absolute only when the instruction's kernel virtual address is known, because they are
//! relative to the virtual PC. Symbol names come only from a saved `kallsyms` file; an address
//! outside the listed symbols gets no name. For LDR (literal) of a W or X register the loaded
//! value is shown when the literal lies inside the decoded range.
//!
//! The decoder can show some reserved encodings as instructions (in the llvm-objdump 18.1.3
//! cross-check, 5,916 of 200,000 random words, about 3%, after these fixes), so the listing says that data must not be read
//! as code from the listing alone. Words the crate marks with its own `invalid` opcode, and MTE
//! words it does not decode (STGP, ADDG, SUBG), are listed as `.word` and not valid.
//!
//! A known inline-hook shape is marked with a note. It is a shape, not a verdict: the same
//! instructions occur in code that is not a hook.

use crate::export::{AddressKind, Translation, PAGE};
use crate::image::{Format, Image};
use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Instruction, Opcode, Operand};

/// The most bytes one disassembly decodes.
pub const MAX_LENGTH: u64 = 64 * 1024;

/// `LDR X17, #8`, `BR X17` and `BTI JC` as KernelPatch writes them: `branch_absolute` in
/// https://github.com/bmax121/KernelPatch/blob/b51197aaba8f2272dd8a3e30c85698a29aa928c9/kernel/base/hook.c
/// lines 309-316 writes `0x58000051 // LDR X17, #8`, `0xd61f0220 // BR X17` and the 64-bit
/// address as two words; lines 561-567 put `ARM64_BTI_JC` first when the original first
/// instruction was PACIASP or PACIBSP. `ARM64_BTI_JC` is 0xd50324df in
/// https://github.com/bmax121/KernelPatch/blob/b51197aaba8f2272dd8a3e30c85698a29aa928c9/kernel/include/hook.h
/// line 56.
const LDR_X17_8: u32 = 0x5800_0051;
const BR_X17: u32 = 0xd61f_0220;
const BTI_JC: u32 = 0xd503_24df;

const HOOK_NOTE: &str = "an absolute jump through a literal (a pattern inline hooks use, for \
    example APatch's KernelPatch)";

/// The first row of every rendered listing. In the cross-check against llvm-objdump 18.1.3,
/// 5,916 of 200,000 random words (about 3%) that LLVM rejects are still shown here as
/// instructions (reserved shift amounts, immediates and fixed bits the crate does not check),
/// so the listing says so.
pub const CAUTION: &str =
    "arm64, decoded with yaxpeax-arm 0.5.0. The decoder can show some reserved \
    encodings as instructions, so do not read data as code from this listing alone.";

/// What the examiner asked to disassemble.
#[derive(Clone, Debug)]
pub struct Request {
    pub kind: AddressKind,
    pub start: u64,
    pub length: u64,
    /// The selected finding's virtual and physical page, if it has both. Needed for a virtual
    /// start; for a physical start it gives virtual addresses to lines inside that page.
    pub translation: Option<Translation>,
}

/// Symbols read from a saved `/proc/kallsyms` (lines `address type name [module]`).
#[derive(Clone, Debug, Default)]
pub struct Symbols {
    /// (address, name) in address order.
    pub list: Vec<(u64, String)>,
    pub note: String,
}

impl Symbols {
    /// Parse a kallsyms listing. A listing with every address zero (read while kptr_restrict was
    /// set) gives no symbols, with a note saying why.
    pub fn parse(text: &str) -> Symbols {
        let mut list = Vec::new();
        let mut bad = 0usize;
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            let address = (parts.len() >= 3 && parts[1].len() == 1)
                .then(|| u64::from_str_radix(parts[0], 16).ok())
                .flatten();
            match address {
                Some(a) => list.push((a, parts[2].to_string())),
                None => bad += 1,
            }
        }
        if !list.is_empty() && list.iter().all(|s| s.0 == 0) {
            return Symbols {
                list: Vec::new(),
                note: "Every address in the kallsyms file is zero (kptr_restrict was not 0 when \
                       it was read), so no symbol can be placed."
                    .into(),
            };
        }
        // Stable: symbols sharing an address keep the file's order.
        list.sort_by_key(|s| s.0);
        let mut note = format!("{} symbol(s) read from the kallsyms file.", list.len());
        if bad > 0 {
            note.push_str(&format!(
                " {bad} line(s) were not 'address type name' and were left out."
            ));
        }
        Symbols { list, note }
    }

    /// The first symbol listed at exactly this address.
    pub fn starting_at(&self, address: u64) -> Option<&str> {
        let i = self.list.partition_point(|s| s.0 < address);
        self.list
            .get(i)
            .filter(|s| s.0 == address)
            .map(|s| s.1.as_str())
    }

    /// `symbol+0xoff` for an address between two listed symbols. Below the first symbol or at or
    /// past the last one, kallsyms does not say where a symbol ends, so no name is given.
    pub fn describe(&self, address: u64) -> Option<String> {
        let above = self.list.partition_point(|s| s.0 <= address);
        if above == 0 || above == self.list.len() {
            return None;
        }
        let base = self.list[above - 1].0;
        let i = self.list.partition_point(|s| s.0 < base);
        let (a, name) = &self.list[i];
        Some(format!("{name}+{:#x}", address - a))
    }
}

/// One decoded word.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded {
    pub text: String,
    pub valid: bool,
    /// The absolute target of a PC-relative branch or address, when the PC is known.
    pub target: Option<u64>,
}

/// A system register encoding: (op0, op1, CRn, CRm, op2).
type Encoding = (u8, u8, u8, u8, u8);

/// Whether MRS, MSR or both may name a system register. LLVM names a read-only register only
/// for MRS and a write-only one only for MSR (RO/WO/RWSysReg in AArch64SystemOperands.td); the
/// other direction keeps the generic `sN_N_cN_cN_N` form, as here.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    Both,
}

/// System register names for MSR and MRS. Each encoding is checked against Linux v6.1,
/// https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/include/asm/sysreg.h
/// (field shifts at lines 28-37, sys_reg() at lines 39-42) or
/// https://raw.githubusercontent.com/torvalds/linux/v6.1/arch/arm64/tools/sysreg, and against
/// LLVM 18.1.3 (the version of the llvm-objdump cross-check),
/// https://raw.githubusercontent.com/llvm/llvm-project/llvmorg-18.1.3/llvm/lib/Target/AArch64/AArch64SystemOperands.td,
/// which also gives the access. The line in each source is given beside each entry. Where
/// neither Linux file defines the register, the LLVM line and the Arm Architecture Reference
/// Manual (DDI 0487, chapter D19) are the sources.
const SYSTEM_REGISTERS: &[(Encoding, &str, Access)] = &[
    // sysreg.h 135; LLVM 916.
    ((2, 0, 0, 2, 2), "mdscr_el1", Access::Both),
    // sysreg.h 153; LLVM 930.
    ((2, 0, 1, 3, 4), "osdlr_el1", Access::Both),
    // sysreg.h 164; LLVM 710.
    ((3, 0, 0, 0, 0), "midr_el1", Access::Read),
    // sysreg.h 165; LLVM 719.
    ((3, 0, 0, 0, 5), "mpidr_el1", Access::Read),
    // sysreg.h 166; LLVM 720.
    ((3, 0, 0, 0, 6), "revidr_el1", Access::Read),
    // tools/sysreg 49; LLVM 744.
    ((3, 0, 0, 4, 0), "id_aa64pfr0_el1", Access::Read),
    // tools/sysreg 338; LLVM 752.
    ((3, 0, 0, 6, 0), "id_aa64isar0_el1", Access::Read),
    // tools/sysreg 522; LLVM 756.
    ((3, 0, 0, 7, 0), "id_aa64mmfr0_el1", Access::Read),
    // tools/sysreg 733; LLVM 938.
    ((3, 0, 1, 0, 0), "sctlr_el1", Access::Both),
    // tools/sysreg 816; LLVM 937.
    ((3, 0, 1, 0, 2), "cpacr_el1", Access::Both),
    // sysreg.h 194; LLVM 1644.
    ((3, 0, 1, 0, 5), "rgsr_el1", Access::Both),
    // sysreg.h 195; LLVM 1643.
    ((3, 0, 1, 0, 6), "gcr_el1", Access::Both),
    // tools/sysreg 1041; LLVM 956.
    ((3, 0, 2, 0, 0), "ttbr0_el1", Access::Both),
    // tools/sysreg 1045; LLVM 966.
    ((3, 0, 2, 0, 1), "ttbr1_el1", Access::Both),
    // sysreg.h 199; LLVM 967.
    ((3, 0, 2, 0, 2), "tcr_el1", Access::Both),
    // sysreg.h 201; LLVM 1482.
    ((3, 0, 2, 1, 0), "apiakeylo_el1", Access::Both),
    // sysreg.h 202; LLVM 1483.
    ((3, 0, 2, 1, 1), "apiakeyhi_el1", Access::Both),
    // sysreg.h 203; LLVM 1484.
    ((3, 0, 2, 1, 2), "apibkeylo_el1", Access::Both),
    // sysreg.h 214; LLVM 972.
    ((3, 0, 4, 0, 0), "spsr_el1", Access::Both),
    // sysreg.h 215; LLVM 975.
    ((3, 0, 4, 0, 1), "elr_el1", Access::Both),
    // Not defined in Linux v6.1; LLVM 978.
    ((3, 0, 4, 1, 0), "sp_el0", Access::Both),
    // Not defined in Linux v6.1; LLVM 984.
    ((3, 0, 4, 2, 2), "currentel", Access::Read),
    // sysreg.h 221; LLVM 1002.
    ((3, 0, 5, 2, 0), "esr_el1", Access::Both),
    // sysreg.h 231; LLVM 1645.
    ((3, 0, 5, 6, 0), "tfsr_el1", Access::Both),
    // tools/sysreg 853; LLVM 1006.
    ((3, 0, 6, 0, 0), "far_el1", Access::Both),
    // sysreg.h 234; LLVM 1010.
    ((3, 0, 7, 4, 0), "par_el1", Access::Both),
    // sysreg.h 392; LLVM 1023.
    ((3, 0, 10, 2, 0), "mair_el1", Access::Both),
    // sysreg.h 395; LLVM 1029.
    ((3, 0, 12, 0, 0), "vbar_el1", Access::Both),
    // sysreg.h 417; LLVM 814.
    ((3, 0, 12, 12, 0), "icc_iar1_el1", Access::Read),
    // sysreg.h 418; LLVM 900.
    ((3, 0, 12, 12, 1), "icc_eoir1_el1", Access::Write),
    // sysreg.h 422; LLVM 1303.
    ((3, 0, 12, 12, 5), "icc_sre_el1", Access::Both),
    // tools/sysreg 862; LLVM 1035.
    ((3, 0, 13, 0, 1), "contextidr_el1", Access::Both),
    // tools/sysreg 866; LLVM 1040.
    ((3, 0, 13, 0, 4), "tpidr_el1", Access::Both),
    // tools/sysreg 911; LLVM 718.
    ((3, 3, 0, 0, 1), "ctr_el0", Access::Read),
    // tools/sysreg 932; LLVM 722.
    ((3, 3, 0, 0, 7), "dczid_el0", Access::Read),
    // Not defined in Linux v6.1; LLVM 844.
    ((3, 3, 2, 4, 0), "rndr", Access::Read),
    // Not defined in Linux v6.1; LLVM 982.
    ((3, 3, 4, 2, 0), "nzcv", Access::Both),
    // Not defined in Linux v6.1; LLVM 983.
    ((3, 3, 4, 2, 1), "daif", Access::Both),
    // Not defined in Linux v6.1; LLVM 990.
    ((3, 3, 4, 4, 0), "fpcr", Access::Both),
    // Not defined in Linux v6.1; LLVM 991.
    ((3, 3, 4, 4, 1), "fpsr", Access::Both),
    // sysreg.h 434; LLVM 1011.
    ((3, 3, 9, 12, 0), "pmcr_el0", Access::Both),
    // sysreg.h 442; LLVM 1016.
    ((3, 3, 9, 13, 0), "pmccntr_el0", Access::Both),
    // sysreg.h 448; LLVM 1036.
    ((3, 3, 13, 0, 2), "tpidr_el0", Access::Both),
    // sysreg.h 449; LLVM 1039.
    ((3, 3, 13, 0, 3), "tpidrro_el0", Access::Both),
    // sysreg.h 490; LLVM 1041.
    ((3, 3, 14, 0, 0), "cntfrq_el0", Access::Both),
    // Not defined in Linux v6.1; LLVM 768.
    ((3, 3, 14, 0, 1), "cntpct_el0", Access::Read),
    // Not defined in Linux v6.1; LLVM 769.
    ((3, 3, 14, 0, 2), "cntvct_el0", Access::Read),
    // sysreg.h 496; LLVM 1048.
    ((3, 3, 14, 2, 1), "cntp_ctl_el0", Access::Both),
    // sysreg.h 499; LLVM 1055.
    ((3, 3, 14, 3, 1), "cntv_ctl_el0", Access::Both),
    // sysreg.h 500; LLVM 1056.
    ((3, 3, 14, 3, 2), "cntv_cval_el0", Access::Both),
    // sysreg.h 514; LLVM 939.
    ((3, 4, 1, 0, 0), "sctlr_el2", Access::Both),
    // Not defined in Linux v6.1; LLVM 944.
    ((3, 4, 1, 1, 0), "hcr_el2", Access::Both),
    // Not defined in Linux v6.1; LLVM 960.
    ((3, 4, 2, 0, 0), "ttbr0_el2", Access::Both),
    // Not defined in Linux v6.1; LLVM 963.
    ((3, 4, 2, 1, 0), "vttbr_el2", Access::Both),
    // sysreg.h 522; LLVM 973.
    ((3, 4, 4, 0, 0), "spsr_el2", Access::Both),
    // sysreg.h 523; LLVM 976.
    ((3, 4, 4, 0, 1), "elr_el2", Access::Both),
    // sysreg.h 525; LLVM 1003.
    ((3, 4, 5, 2, 0), "esr_el2", Access::Both),
    // Not defined in Linux v6.1; LLVM 1030.
    ((3, 4, 12, 0, 0), "vbar_el2", Access::Both),
    // Not defined in Linux v6.1; LLVM 1037.
    ((3, 4, 13, 0, 2), "tpidr_el2", Access::Both),
    // sysreg.h 573; LLVM 1416.
    ((3, 5, 1, 0, 0), "sctlr_el12", Access::Both),
    // Not defined in Linux v6.1; LLVM 948.
    ((3, 6, 1, 1, 0), "scr_el3", Access::Both),
];

fn system_register(op0: u8, op1: u8, crn: u8, crm: u8, op2: u8) -> Option<(&'static str, Access)> {
    SYSTEM_REGISTERS
        .iter()
        .find(|(k, _, _)| *k == (op0, op1, crn, crm, op2))
        .map(|(_, n, a)| (*n, *a))
}

/// The name of a system register, if the table above has it (whatever its access).
pub fn system_register_name(op0: u8, op1: u8, crn: u8, crm: u8, op2: u8) -> Option<&'static str> {
    system_register(op0, op1, crn, crm, op2).map(|(n, _)| n)
}

fn x_register(n: u32) -> String {
    if n == 31 {
        "xzr".into()
    } else {
        format!("x{n}")
    }
}

/// MSR (register) and MRS, formatted from the word itself. yaxpeax-arm 0.5.0 takes Rt from 4
/// bits for MSR (`let Rt = word & 0b1111;`), so `msr vbar_el1, x30` would read as x14.
/// Encoding: 1101010100 L 1 o0 op1 CRn CRm op2 Rt, op0 = 2 + o0 (Arm ARM C6.2, MSR (register)
/// and MRS).
fn system_register_text(word: u32) -> Option<String> {
    if word & 0xffd0_0000 != 0xd510_0000 {
        return None;
    }
    let read = word & (1 << 21) != 0;
    let op0 = 2 + ((word >> 19) & 1) as u8;
    let op1 = ((word >> 16) & 7) as u8;
    let crn = ((word >> 12) & 0xf) as u8;
    let crm = ((word >> 8) & 0xf) as u8;
    let op2 = ((word >> 5) & 7) as u8;
    let rt = x_register(word & 0x1f);
    let wanted = if read { Access::Read } else { Access::Write };
    let name = system_register(op0, op1, crn, crm, op2)
        .filter(|(_, a)| *a == Access::Both || *a == wanted)
        .map(|(n, _)| n.to_string())
        .unwrap_or_else(|| format!("s{op0}_{op1}_c{crn}_c{crm}_{op2}"));
    Some(if read {
        format!("mrs {rt}, {name}")
    } else {
        format!("msr {name}, {rt}")
    })
}

/// Named hints, by number (CRm:op2). HINT is 11010101000000110010 CRm op2 11111 (Arm ARM C6.2,
/// HINT). Names and numbers from LLVM 18.1.3,
/// https://raw.githubusercontent.com/llvm/llvm-project/llvmorg-18.1.3/llvm/lib/Target/AArch64/AArch64InstrInfo.td
/// lines 1108-1116 (nop to csdb), 1127 and AArch64SystemOperands.td line 488 (psb csync, 0x11),
/// 1145 (tsb, CRm 2 op2 2), 1217 (gcsb dsync, 19), 1223-1226 (chkfeat x16, 40), 1527-1552
/// (pointer authentication and xpaclri), 1663 (pacm, 39), 9343 (clrbhb, 22), and 1121-1124 for
/// bti (32, then 34, 36, 38 from the BTI operand at AArch64SystemOperands.td lines 503-505). yaxpeax-arm 0.5.0 names only some of these and masks the number to 6
/// bits, so it shows hint #21 as `sevl` and hint #64 as `nop`; this table replaces its names
/// for the whole hint space.
const HINTS: &[(u32, &str)] = &[
    (0, "nop"),
    (1, "yield"),
    (2, "wfe"),
    (3, "wfi"),
    (4, "sev"),
    (5, "sevl"),
    (6, "dgh"),
    (7, "xpaclri"),
    (8, "pacia1716"),
    (10, "pacib1716"),
    (12, "autia1716"),
    (14, "autib1716"),
    (16, "esb"),
    (17, "psb csync"),
    (18, "tsb csync"),
    (19, "gcsb dsync"),
    (20, "csdb"),
    (22, "clrbhb"),
    (24, "paciaz"),
    (25, "paciasp"),
    (26, "pacibz"),
    (27, "pacibsp"),
    (28, "autiaz"),
    (29, "autiasp"),
    (30, "autibz"),
    (31, "autibsp"),
    (32, "bti"),
    (34, "bti c"),
    (36, "bti j"),
    (38, "bti jc"),
    (39, "pacm"),
    (40, "chkfeat x16"),
];

fn hint_text(word: u32) -> Option<String> {
    if word & 0xffff_f01f != 0xd503_201f {
        return None;
    }
    let n = (word >> 5) & 0x7f;
    Some(
        HINTS
            .iter()
            .find(|(k, _)| *k == n)
            .map(|(_, name)| name.to_string())
            .unwrap_or_else(|| format!("hint #{n:#x}")),
    )
}

/// MSR (immediate) to a PSTATE field: 1101010100000 op1 0100 CRm op2 11111 (Arm ARM C6.2, MSR
/// (immediate)). Field names from LLVM 18.1.3 AArch64SystemOperands.td lines 429-447
/// (PStateImm0_15: SPSel, DAIFSet, DAIFClr, PAN, UAO, DIT, SSBS, TCO); PAN, UAO, SSBS and TCO
/// agree with Linux v6.1 sysreg.h lines 94-97. CFINV, XAFLAG and AXFLAG share the space
/// (AArch64InstrInfo.td lines 1710-1734): CFINV has CRm 0; XAFLAG and AXFLAG mark CRm
/// unpredictable, so any CRm is shown by name, as LLVM does. Other fields keep yaxpeax-arm's
/// `pstate.0x..` text.
fn pstate_text(word: u32) -> Option<String> {
    if word & 0xfff8_f01f != 0xd500_401f {
        return None;
    }
    let op1 = (word >> 16) & 7;
    let crm = (word >> 8) & 0xf;
    let op2 = (word >> 5) & 7;
    let field = match (op1, op2) {
        (0, 0) if crm == 0 => return Some("cfinv".into()),
        (0, 1) => return Some("xaflag".into()),
        (0, 2) => return Some("axflag".into()),
        (0, 3) => "uao",
        (0, 4) => "pan",
        (0, 5) => "spsel",
        (3, 1) => "ssbs",
        (3, 2) => "dit",
        (3, 4) => "tco",
        (3, 6) => "daifset",
        (3, 7) => "daifclr",
        _ => return None,
    };
    Some(format!("msr {field}, #{crm:#x}"))
}

/// SYS aliases: (mnemonic, operation, op1, CRn, CRm, op2, takes a register). SYS is
/// 1101010100001 op1 CRn CRm op2 Rt (Arm ARM C6.2, SYS). Encodings from LLVM 18.1.3
/// AArch64SystemOperands.td: AT lines 58-73, DC lines 139-152 (DC and AT always take a
/// register), IC lines 198-200, TLBI lines 550-581 (NeedsReg as given there). DC ISW, CSW and
/// CISW agree with Linux v6.1 sysreg.h lines 113-115. Any other SYS word keeps the `sys` form.
const SYS_ALIASES: &[(&str, &str, u32, u32, u32, u32, bool)] = &[
    ("ic", "ialluis", 0, 7, 1, 0, false),
    ("ic", "iallu", 0, 7, 5, 0, false),
    ("ic", "ivau", 3, 7, 5, 1, true),
    ("dc", "zva", 3, 7, 4, 1, true),
    ("dc", "ivac", 0, 7, 6, 1, true),
    ("dc", "isw", 0, 7, 6, 2, true),
    ("dc", "cvac", 3, 7, 10, 1, true),
    ("dc", "csw", 0, 7, 10, 2, true),
    ("dc", "cvau", 3, 7, 11, 1, true),
    ("dc", "cvap", 3, 7, 12, 1, true),
    ("dc", "cvadp", 3, 7, 13, 1, true),
    ("dc", "civac", 3, 7, 14, 1, true),
    ("dc", "cisw", 0, 7, 14, 2, true),
    ("at", "s1e1r", 0, 7, 8, 0, true),
    ("at", "s1e1w", 0, 7, 8, 1, true),
    ("at", "s1e0r", 0, 7, 8, 2, true),
    ("at", "s1e0w", 0, 7, 8, 3, true),
    ("at", "s1e2r", 4, 7, 8, 0, true),
    ("at", "s1e2w", 4, 7, 8, 1, true),
    ("at", "s12e1r", 4, 7, 8, 4, true),
    ("at", "s12e1w", 4, 7, 8, 5, true),
    ("at", "s12e0r", 4, 7, 8, 6, true),
    ("at", "s12e0w", 4, 7, 8, 7, true),
    ("at", "s1e1rp", 0, 7, 9, 0, true),
    ("at", "s1e1wp", 0, 7, 9, 1, true),
    ("tlbi", "ipas2e1is", 4, 8, 0, 1, true),
    ("tlbi", "ipas2le1is", 4, 8, 0, 5, true),
    ("tlbi", "vmalle1is", 0, 8, 3, 0, false),
    ("tlbi", "alle2is", 4, 8, 3, 0, false),
    ("tlbi", "vae1is", 0, 8, 3, 1, true),
    ("tlbi", "vae2is", 4, 8, 3, 1, true),
    ("tlbi", "aside1is", 0, 8, 3, 2, true),
    ("tlbi", "vaae1is", 0, 8, 3, 3, true),
    ("tlbi", "alle1is", 4, 8, 3, 4, false),
    ("tlbi", "vale1is", 0, 8, 3, 5, true),
    ("tlbi", "vale2is", 4, 8, 3, 5, true),
    ("tlbi", "vmalls12e1is", 4, 8, 3, 6, false),
    ("tlbi", "vaale1is", 0, 8, 3, 7, true),
    ("tlbi", "vmalle1", 0, 8, 7, 0, false),
    ("tlbi", "alle2", 4, 8, 7, 0, false),
    ("tlbi", "vae1", 0, 8, 7, 1, true),
    ("tlbi", "aside1", 0, 8, 7, 2, true),
    ("tlbi", "vaae1", 0, 8, 7, 3, true),
    ("tlbi", "alle1", 4, 8, 7, 4, false),
    ("tlbi", "vale1", 0, 8, 7, 5, true),
    ("tlbi", "vmalls12e1", 4, 8, 7, 6, false),
    ("tlbi", "vaale1", 0, 8, 7, 7, true),
];

/// An operation that takes no register is named only when Rt is 31. LLVM 18 names it whatever
/// Rt is and drops the register; keeping the `sys` form here means no field is hidden.
fn sys_alias_text(word: u32) -> Option<String> {
    if word & 0xfff8_0000 != 0xd508_0000 {
        return None;
    }
    let op1 = (word >> 16) & 7;
    let crn = (word >> 12) & 0xf;
    let crm = (word >> 8) & 0xf;
    let op2 = (word >> 5) & 7;
    let rt = word & 0x1f;
    let &(mnemonic, operation, .., register) = SYS_ALIASES
        .iter()
        .find(|e| (e.2, e.3, e.4, e.5) == (op1, crn, crm, op2))?;
    if register {
        Some(format!("{mnemonic} {operation}, {}", x_register(rt)))
    } else if rt == 31 {
        Some(format!("{mnemonic} {operation}"))
    } else {
        None
    }
}

/// MTE words yaxpeax-arm 0.5.0 does not decode, named by class only. Encodings from LLVM
/// 18.1.3,
/// https://raw.githubusercontent.com/llvm/llvm-project/llvmorg-18.1.3/llvm/lib/Target/AArch64/AArch64InstrInfo.td
/// lines 2339-2340 (ADDG, SUBG) and 2383-2385 (STGP offset, pre- and post-index), with the
/// field layouts in
/// https://raw.githubusercontent.com/llvm/llvm-project/llvmorg-18.1.3/llvm/lib/Target/AArch64/AArch64InstrFormats.td
/// lines 2788-2800 and 3085-3096 (ADDG/SUBG: sf 1, op, S 0, 100011, 0, so bits 31-22 are
/// 1001000110 or 1101000110; bits 15-14 are unpredictable) and 4500-4512, 4549-4561 and
/// 4590-4602 (STGP: opc 01, 101, V 0, 001/010/011, L 0, so bits 31-22 are 0110100010,
/// 0110100100 or 0110100110). Every field inside those spaces decodes in LLVM.
fn mte_note(word: u32) -> Option<&'static str> {
    match word & 0xffc0_0000 {
        0x6880_0000 | 0x6900_0000 | 0x6980_0000 => Some("MTE store-pair tag, not decoded"),
        0x9180_0000 | 0xd180_0000 => Some("MTE instruction, not decoded"),
        _ => None,
    }
}

fn pc_offset(inst: &Instruction) -> Option<i64> {
    inst.operands.iter().find_map(|o| match o {
        Operand::PCOffset(off) => Some(*off),
        _ => None,
    })
}

/// The absolute target of a PC-relative operand. yaxpeax-arm 0.5.0 gives at most one
/// `Operand::PCOffset` per instruction (its docs on `Operand`); it is relative to the
/// instruction's own address for every instruction but ADRP, whose base is the 4 KiB page.
/// This covers branches, ADR, LDR/LDRSW/PRFM (literal) and BC.cond.
fn branch_target(inst: &Instruction, pc: u64) -> Option<u64> {
    let off = pc_offset(inst)? as u64;
    match inst.opcode {
        Opcode::ADRP => Some((pc & !0xfff).wrapping_add(off)),
        _ => Some(pc.wrapping_add(off)),
    }
}

/// LDR (literal) of a W or X register: opc 0x 011 V=0 00 imm19 Rt (Arm ARM C6.2, LDR
/// (literal)). Gives the byte offset and whether the load is 64-bit.
fn ldr_literal(word: u32) -> Option<(i64, bool)> {
    if word & 0xbf00_0000 != 0x1800_0000 {
        return None;
    }
    let imm19 = (((word >> 5) & 0x7ffff) << 13) as i32 >> 13;
    Some((i64::from(imm19) * 4, word & (1 << 30) != 0))
}

fn not_decoded(word: u32, why: &str) -> Decoded {
    Decoded {
        text: format!(".word {word:#010x} ({why})"),
        valid: false,
        target: None,
    }
}

/// Decode one little-endian word. `pc` is its kernel virtual address, when known.
pub fn decode_word(word: u32, pc: Option<u64>) -> Decoded {
    let own = system_register_text(word)
        .or_else(|| hint_text(word))
        .or_else(|| pstate_text(word))
        .or_else(|| sys_alias_text(word));
    if let Some(text) = own {
        return Decoded {
            text,
            valid: true,
            target: None,
        };
    }
    if let Some(why) = mte_note(word) {
        return not_decoded(word, why);
    }
    let bytes = word.to_le_bytes();
    let mut reader = U8Reader::new(&bytes);
    match InstDecoder::default().decode(&mut reader) {
        // The crate's own `invalid` opcode comes back as Ok; it is not an instruction.
        Ok(inst) if inst.opcode == Opcode::Invalid => {
            not_decoded(word, "not a valid instruction for this decoder")
        }
        Ok(inst) => Decoded {
            text: inst.to_string(),
            valid: true,
            target: pc.and_then(|pc| branch_target(&inst, pc)),
        },
        Err(_) => not_decoded(word, "not a valid instruction"),
    }
}

/// One line of the listing.
#[derive(Clone, Debug)]
pub struct Line {
    pub physical: u64,
    pub virtual_address: Option<u64>,
    pub word: u32,
    pub text: String,
    pub valid: bool,
    pub target: Option<u64>,
    /// `symbol+0xoff` for the target, from kallsyms only.
    pub target_name: Option<String>,
    /// A kallsyms symbol that starts at this line's virtual address.
    pub label: Option<String>,
    pub note: Option<String>,
    /// For LDR (literal) of a W or X register: the value it loads, when the literal lies inside
    /// the decoded range.
    pub literal: Option<u64>,
    /// `symbol+0xoff` for the loaded value, from kallsyms only.
    pub literal_name: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Listing {
    pub lines: Vec<Line>,
    /// Why decoding stopped before the end of the range, if it did.
    pub stopped: Option<String>,
    pub notes: Vec<String>,
}

/// The physical address the request starts at, and the page translation that applies, if any.
fn physical_start(req: &Request) -> Result<u64, String> {
    if req.kind == AddressKind::Physical {
        return Ok(req.start);
    }
    let Some(t) = &req.translation else {
        return Err(
            "A virtual address needs a translation the Python tool recorded (select a finding \
             that has both a virtual and a physical address); the viewer has no page tables."
                .into(),
        );
    };
    if t.virtual_page % PAGE != 0 || t.physical_page % PAGE != 0 {
        return Err("The recorded translation is not page aligned.".into());
    }
    if req.start < t.virtual_page || req.start - t.virtual_page >= PAGE {
        return Err(format!(
            "The start {:#x} is not inside the 4 KiB virtual page {:#x} whose translation was \
             recorded ({}).",
            req.start, t.virtual_page, t.source
        ));
    }
    Ok(t.physical_page + (req.start - t.virtual_page))
}

/// The virtual address of a physical address inside the translated page.
fn virtual_of(t: Option<&Translation>, physical: u64) -> Option<u64> {
    let t = t?;
    (physical >= t.physical_page && physical - t.physical_page < PAGE)
        .then(|| t.virtual_page + (physical - t.physical_page))
}

/// The four bytes at a physical address, or the first address in them the image does not hold.
fn read_word(img: &Image, physical: u64) -> Result<u32, u64> {
    let data = img.bytes();
    let mut bytes = [0u8; 4];
    for (k, b) in bytes.iter_mut().enumerate() {
        let at = physical + k as u64;
        let off = img.offset_of(at).ok_or(at)?;
        *b = *data.get(off as usize).ok_or(at)?;
    }
    Ok(u32::from_le_bytes(bytes))
}

fn gap_message(img: &Image, at: u64) -> String {
    let next = img.ranges.iter().map(|r| r.start).filter(|&s| s > at).min();
    match next {
        Some(n) => format!(
            "Decoding stopped at physical {at:#x}: the image does not hold {at:#x}..{n:#x} (a \
             gap of {:#x} bytes). Nothing is decoded across a gap.",
            n - at
        ),
        None => {
            format!("Decoding stopped at physical {at:#x}: the image holds nothing at or after it.")
        }
    }
}

/// The value each LDR (literal) of a W or X register loads, when its literal lies inside the
/// listing. The lines are consecutive words of one physical run (decoding stops at a gap), so
/// the literal's line follows from the offset alone, with or without a virtual address.
fn fill_literals(lines: &mut [Line], symbols: Option<&Symbols>) {
    for i in 0..lines.len() {
        let Some((offset, wide)) = ldr_literal(lines[i].word) else {
            continue;
        };
        let Some(at) = usize::try_from(i as i64 + offset / 4).ok() else {
            continue;
        };
        let low = lines.get(at).map(|l| u64::from(l.word));
        lines[i].literal = if wide {
            low.zip(lines.get(at + 1))
                .map(|(lo, hi)| lo | (u64::from(hi.word) << 32))
        } else {
            low
        };
        lines[i].literal_name = lines[i]
            .literal
            .and_then(|v| symbols.and_then(|s| s.describe(v)));
    }
}

/// Mark `LDR X17, #8; BR X17` (optionally after BTI JC) and the literal that follows it.
fn mark_hooks(lines: &mut [Line], symbols: Option<&Symbols>) {
    for i in 0..lines.len().saturating_sub(1) {
        if lines[i].word != LDR_X17_8 || lines[i + 1].word != BR_X17 {
            continue;
        }
        let bti = i > 0 && lines[i - 1].word == BTI_JC;
        let mut note = format!(
            "Note: LDR X17, #8 then BR X17{} is {HOOK_NOTE}. ",
            if bti { ", after BTI JC," } else { "" }
        );
        if i + 3 < lines.len() {
            let literal = u64::from(lines[i + 2].word) | (u64::from(lines[i + 3].word) << 32);
            note.push_str(&format!("The literal holds {literal:#x}"));
            match symbols.and_then(|s| s.describe(literal)) {
                Some(name) => note.push_str(&format!(" ({name}).")),
                None => note.push('.'),
            }
            lines[i + 2].note = Some("Low 32 bits of the literal read by LDR X17 above.".into());
            lines[i + 3].note = Some("High 32 bits of the literal read by LDR X17 above.".into());
        } else {
            note.push_str("The literal lies past the end of the decoded range.");
        }
        note.push_str(" This is a shape, not a verdict.");
        lines[i].note = Some(note);
    }
}

/// Decode the requested range. Refusals (bad length, unaligned start, no translation, a start the
/// image does not hold) return an error; a gap or the end of the translated page part way through
/// ends the listing with `stopped` saying why.
pub fn disassemble(
    img: &Image,
    req: &Request,
    symbols: Option<&Symbols>,
) -> Result<Listing, String> {
    if req.length == 0 || req.length > MAX_LENGTH {
        return Err(format!(
            "The length must be between 4 bytes and 64 KiB ({MAX_LENGTH:#x} bytes)."
        ));
    }
    if req.length < 4 {
        return Err("The length is shorter than one 4-byte instruction.".into());
    }
    if !req.start.is_multiple_of(4) {
        return Err(format!(
            "The start {:#x} is not aligned to 4; arm64 instructions are 4 bytes long and start \
             on 4-byte boundaries.",
            req.start
        ));
    }
    if req.start.checked_add(req.length).is_none() {
        return Err("The length runs past the end of the address space.".into());
    }
    if img.format != Format::Lime {
        return Err(
            "This image is a raw file with no LiME range headers, so it has no physical \
             addresses to disassemble by."
                .into(),
        );
    }
    let first = physical_start(req)?;
    if first.checked_add(req.length).is_none() {
        return Err("The length runs past the end of the address space.".into());
    }
    if img.offset_of(first).is_none() {
        return Err(format!("The image does not hold physical {first:#x}."));
    }
    let translation = req.translation.as_ref();
    let mut listing = Listing::default();
    for i in 0..req.length / 4 {
        let physical = first + 4 * i;
        let virtual_address = virtual_of(translation, physical);
        if req.kind == AddressKind::Virtual && virtual_address.is_none() {
            listing.stopped = Some(format!(
                "Decoding stopped at physical {physical:#x}: it is past the end of the 4 KiB \
                 page whose translation was recorded. The viewer has no page tables, so it \
                 cannot say where the next virtual page is held."
            ));
            break;
        }
        let word = match read_word(img, physical) {
            Ok(w) => w,
            Err(at) => {
                listing.stopped = Some(gap_message(img, at));
                break;
            }
        };
        let d = decode_word(word, virtual_address);
        let target_name = d.target.and_then(|t| symbols.and_then(|s| s.describe(t)));
        let label = virtual_address
            .and_then(|v| symbols.and_then(|s| s.starting_at(v)))
            .map(str::to_string);
        listing.lines.push(Line {
            physical,
            virtual_address,
            word,
            text: d.text,
            valid: d.valid,
            target: d.target,
            target_name,
            label,
            note: None,
            literal: None,
            literal_name: None,
        });
    }
    fill_literals(&mut listing.lines, symbols);
    mark_hooks(&mut listing.lines, symbols);
    if !req.length.is_multiple_of(4) {
        listing.notes.push(format!(
            "The last {} byte(s) of the range are less than one instruction and were not decoded.",
            req.length % 4
        ));
    }
    if listing.lines.iter().all(|l| l.virtual_address.is_none()) {
        listing.notes.push(
            "No virtual address is known for this range, so branch targets are shown relative \
             ($+0x..) and no symbols are placed."
                .into(),
        );
    }
    if let Some(s) = symbols {
        listing.notes.push(s.note.clone());
    }
    Ok(listing)
}

/// The listing as text rows for the viewer: a `name:` row where a symbol starts, then
/// `physical  virtual  word  instruction`, the target and its symbol after `;`, notes on their
/// own rows, and why decoding stopped at the end.
pub fn render(listing: &Listing) -> Vec<String> {
    let mut rows = vec![
        CAUTION.to_string(),
        format!(
            "{:<18}  {:<18}  {:<8}  instruction",
            "physical", "virtual", "word"
        ),
    ];
    for l in &listing.lines {
        if let Some(label) = &l.label {
            rows.push(format!("{label}:"));
        }
        let virtual_address = l
            .virtual_address
            .map(|v| format!("{v:#018x}"))
            .unwrap_or_else(|| "-".into());
        let mut row = format!(
            "{:#018x}  {virtual_address:<18}  {:08x}  {}",
            l.physical, l.word, l.text
        );
        if let Some(t) = l.target {
            row.push_str(&format!("  ; {t:#x}"));
            if let Some(name) = &l.target_name {
                row.push_str(&format!(" <{name}>"));
            }
        }
        if let Some(v) = l.literal {
            row.push_str(&format!("  ; loads {v:#x}"));
            if let Some(name) = &l.literal_name {
                row.push_str(&format!(" <{name}>"));
            }
        }
        rows.push(row);
        if let Some(note) = &l.note {
            rows.push(format!("    ; {note}"));
        }
    }
    if let Some(s) = &listing.stopped {
        rows.push(s.clone());
    }
    rows.extend(listing.notes.iter().cloned());
    rows
}
