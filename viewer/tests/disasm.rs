//! arm64 disassembly of a range of the image. Synthetic images and hand-assembled words only.
//!
//! Every word below was checked two ways: by the field layout in the Arm Architecture Reference
//! Manual (DDI 0487, section C6.2 for each instruction) and by decoding it with yaxpeax-arm 0.5.0
//! in a separate program. NOP d503201f, RET d65f03c0, BL 0x94000000 | imm26 (imm26 counts
//! words, so 94000010 is +0x40 and 97fffffe is -0x8), MSR (register) d518c000 = MSR VBAR_EL1, X0 (op0 3, op1 0, CRn 12, CRm 0, op2 0),
//! MOV X1, X0 aa0003e1 (ORR X1, XZR, X0), LDR X17, #8 58000051 and BR X17 d61f0220 (both as
//! KernelPatch writes them), BTI JC d50324df (HINT #38).

use std::path::Path;
use ufviewer::disasm::{
    decode_word, disassemble, render, system_register_name, Request, Symbols, MAX_LENGTH,
};
use ufviewer::export::{AddressKind, Translation};
use ufviewer::image::{Image, LIME_MAGIC};

const NOP: u32 = 0xd503201f;
const RET: u32 = 0xd65f03c0;
const BTI_JC: u32 = 0xd50324df;
const LDR_X17_8: u32 = 0x58000051;
const BR_X17: u32 = 0xd61f0220;

/// The kernel virtual page the tests map to physical 0x1000.
const VPAGE: u64 = 0xffff_ffc0_0801_0000;

fn header(start: u64, end: u64) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&LIME_MAGIC.to_le_bytes());
    h.extend_from_slice(&1u32.to_le_bytes());
    h.extend_from_slice(&start.to_le_bytes());
    h.extend_from_slice(&end.to_le_bytes());
    h.extend_from_slice(&[0u8; 8]);
    h
}

/// A LiME range at `start` holding `words` (little-endian), padded with NOPs to `len` bytes.
fn range(start: u64, len: u64, words: &[u32]) -> Vec<u8> {
    let mut data = header(start, start + len - 1);
    let mut body: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    while (body.len() as u64) < len {
        body.extend_from_slice(&NOP.to_le_bytes());
    }
    body.truncate(len as usize);
    data.extend(body);
    data
}

/// Each call writes its own file: Windows refuses to rewrite a file that an open Image still maps.
fn open(dir: &Path, data: &[u8]) -> Image {
    static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = COUNT.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let path = dir.join(format!("capture-{n}.lime"));
    std::fs::write(&path, data).unwrap();
    Image::open(&path).unwrap()
}

fn translation() -> Option<Translation> {
    Some(Translation {
        virtual_page: VPAGE,
        physical_page: 0x1000,
        source: "finding #3".into(),
    })
}

fn virtual_request(start: u64, length: u64) -> Request {
    Request {
        kind: AddressKind::Virtual,
        start,
        length,
        translation: translation(),
    }
}

fn physical_request(start: u64, length: u64) -> Request {
    Request {
        kind: AddressKind::Physical,
        start,
        length,
        translation: None,
    }
}

fn kallsyms() -> Symbols {
    Symbols::parse(&format!(
        "{:016x} T caller\n{:016x} T target_fn\n{:016x} t hook_replacement\n{:016x} T end_marker\n",
        VPAGE,
        VPAGE + 0x40,
        VPAGE + 0x100,
        VPAGE + 0x200
    ))
}

#[test]
fn nop_and_ret_decode_by_name() {
    let nop = decode_word(NOP, None);
    assert_eq!(nop.text, "nop");
    assert!(nop.valid);
    let ret = decode_word(RET, None);
    assert_eq!(ret.text, "ret");
    assert!(ret.valid);
    assert_eq!(ret.target, None);
}

#[test]
fn a_general_register_is_shown_by_name() {
    let mov = decode_word(0xaa0003e1, None);
    assert_eq!(mov.text, "mov x1, x0");
}

#[test]
fn an_invalid_word_is_shown_not_hidden() {
    let bad = decode_word(0xffffffff, None);
    assert!(!bad.valid);
    assert_eq!(bad.text, ".word 0xffffffff (not a valid instruction)");
}

#[test]
fn a_bl_gets_an_absolute_target_only_when_the_address_is_known() {
    let known = decode_word(0x94000010, Some(VPAGE));
    assert_eq!(known.target, Some(VPAGE + 0x40));
    let backwards = decode_word(0x97fffffe, Some(VPAGE + 0x10));
    assert_eq!(backwards.target, Some(VPAGE + 0x8));
    let unknown = decode_word(0x94000010, None);
    assert_eq!(unknown.target, None);
    assert!(unknown.text.starts_with("bl "));
}

#[test]
fn conditional_and_test_branches_and_adr_get_targets() {
    // B.EQ #8, CBZ X0 #8, TBZ W0 #1 #8, ADR X0 #8.
    assert_eq!(decode_word(0x54000040, Some(VPAGE)).target, Some(VPAGE + 8));
    assert_eq!(decode_word(0xb4000040, Some(VPAGE)).target, Some(VPAGE + 8));
    assert_eq!(decode_word(0x35000040, Some(VPAGE)).target, Some(VPAGE + 8));
    assert_eq!(decode_word(0x36080040, Some(VPAGE)).target, Some(VPAGE + 8));
    assert_eq!(decode_word(0xb7f80040, Some(VPAGE)).target, Some(VPAGE + 8));
    assert_eq!(
        decode_word(0x10000040, Some(VPAGE + 4)).target,
        Some(VPAGE + 12)
    );
    // ADRP X1, one page on, from inside a page: the target is page aligned.
    assert_eq!(
        decode_word(0xb0000001, Some(VPAGE + 0x24)).target,
        Some(VPAGE + 0x1000)
    );
}

#[test]
fn msr_vbar_el1_is_named_and_keeps_its_register() {
    assert_eq!(decode_word(0xd518c000, None).text, "msr vbar_el1, x0");
    // X30: yaxpeax-arm 0.5.0 masks Rt with 4 bits for MSR and would say x14.
    assert_eq!(decode_word(0xd518c01e, None).text, "msr vbar_el1, x30");
    assert_eq!(decode_word(0xd538c01e, None).text, "mrs x30, vbar_el1");
}

#[test]
fn bti_jc_is_named() {
    assert_eq!(decode_word(BTI_JC, None).text, "bti jc");
}

#[test]
fn the_system_register_table_matches_linux_and_llvm() {
    assert_eq!(system_register_name(3, 0, 12, 0, 0), Some("vbar_el1"));
    assert_eq!(system_register_name(3, 0, 2, 0, 0), Some("ttbr0_el1"));
    assert_eq!(system_register_name(3, 0, 2, 0, 1), Some("ttbr1_el1"));
    assert_eq!(system_register_name(3, 0, 1, 0, 0), Some("sctlr_el1"));
    assert_eq!(system_register_name(3, 0, 2, 0, 2), Some("tcr_el1"));
    assert_eq!(system_register_name(3, 0, 4, 0, 1), Some("elr_el1"));
    assert_eq!(system_register_name(3, 0, 4, 0, 0), Some("spsr_el1"));
    assert_eq!(system_register_name(3, 0, 5, 2, 0), Some("esr_el1"));
    assert_eq!(system_register_name(3, 0, 6, 0, 0), Some("far_el1"));
    assert_eq!(system_register_name(3, 0, 4, 1, 0), Some("sp_el0"));
    assert_eq!(system_register_name(3, 0, 13, 0, 4), Some("tpidr_el1"));
    assert_eq!(system_register_name(3, 0, 10, 2, 0), Some("mair_el1"));
    assert_eq!(system_register_name(3, 0, 13, 0, 1), Some("contextidr_el1"));
    assert_eq!(system_register_name(3, 7, 15, 15, 7), None);
}

#[test]
fn a_bl_in_a_virtual_range_names_its_target_and_labels_symbol_starts() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(dir.path(), &range(0x1000, 0x1000, &[0x94000010, RET]));
    let symbols = kallsyms();
    let listing = disassemble(&img, &virtual_request(VPAGE, 8), Some(&symbols)).unwrap();
    assert_eq!(listing.lines.len(), 2);
    let bl = &listing.lines[0];
    assert_eq!(bl.physical, 0x1000);
    assert_eq!(bl.virtual_address, Some(VPAGE));
    assert_eq!(bl.word, 0x94000010);
    assert_eq!(bl.label.as_deref(), Some("caller"));
    assert_eq!(bl.target, Some(VPAGE + 0x40));
    assert_eq!(bl.target_name.as_deref(), Some("target_fn+0x0"));
    let ret = &listing.lines[1];
    assert_eq!(ret.text, "ret");
    assert_eq!(ret.label, None);
    assert!(listing.stopped.is_none());
}

#[test]
fn a_target_inside_a_symbol_gets_an_offset() {
    let symbols = kallsyms();
    assert_eq!(
        symbols.describe(VPAGE + 0x44).as_deref(),
        Some("target_fn+0x4")
    );
    assert_eq!(symbols.starting_at(VPAGE + 0x40), Some("target_fn"));
    assert_eq!(symbols.starting_at(VPAGE + 0x44), None);
}

#[test]
fn no_symbol_is_guessed_outside_kallsyms() {
    let symbols = kallsyms();
    // Below the first symbol and past the last one: kallsyms says nothing about these.
    assert_eq!(symbols.describe(VPAGE - 4), None);
    assert_eq!(symbols.describe(VPAGE + 0x204), None);
    // A listing read with kptr_restrict set has every address zero: no symbols at all.
    let zeroed = Symbols::parse("0000000000000000 T a\n0000000000000000 T b\n");
    assert!(zeroed.list.is_empty());
    assert!(zeroed.note.contains("zero"));
    assert_eq!(zeroed.describe(0), None);
}

#[test]
fn a_physical_range_without_a_translation_has_no_targets() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(dir.path(), &range(0x1000, 0x1000, &[0x94000010]));
    let symbols = kallsyms();
    let listing = disassemble(&img, &physical_request(0x1000, 4), Some(&symbols)).unwrap();
    let bl = &listing.lines[0];
    assert_eq!(bl.virtual_address, None);
    assert_eq!(bl.target, None);
    assert_eq!(bl.target_name, None);
    assert_eq!(bl.label, None);
}

#[test]
fn a_physical_range_with_a_translation_shows_virtual_addresses() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(dir.path(), &range(0x1000, 0x1000, &[0x94000010]));
    let mut req = physical_request(0x1000, 4);
    req.translation = translation();
    let listing = disassemble(&img, &req, Some(&kallsyms())).unwrap();
    assert_eq!(listing.lines[0].virtual_address, Some(VPAGE));
    assert_eq!(
        listing.lines[0].target_name.as_deref(),
        Some("target_fn+0x0")
    );
}

#[test]
fn the_ldr_x17_br_x17_hook_shape_is_noted_with_its_literal() {
    let dir = tempfile::tempdir().unwrap();
    let literal = VPAGE + 0x100;
    let words = [
        BTI_JC,
        LDR_X17_8,
        BR_X17,
        literal as u32,
        (literal >> 32) as u32,
        RET,
    ];
    let img = open(dir.path(), &range(0x1000, 0x1000, &words));
    let listing = disassemble(&img, &virtual_request(VPAGE, 24), Some(&kallsyms())).unwrap();
    assert_eq!(listing.lines.len(), 6);
    let ldr = &listing.lines[1];
    assert_eq!(ldr.text, "ldr x17, $+0x8");
    let note = ldr.note.as_deref().unwrap();
    assert!(note.contains(
        "an absolute jump through a literal (a pattern inline hooks use, for example \
         APatch's KernelPatch)"
    ));
    assert!(note.contains("after BTI JC"));
    assert!(note.contains(&format!("{literal:#x}")));
    assert!(note.contains("hook_replacement+0x0"));
    assert_eq!(listing.lines[2].text, "br x17");
    // The literal's words are still shown, with a note saying what they are.
    assert_eq!(listing.lines[3].word, literal as u32);
    assert!(listing.lines[3]
        .note
        .as_deref()
        .unwrap()
        .contains("literal"));
    assert!(listing.lines[4]
        .note
        .as_deref()
        .unwrap()
        .contains("literal"));
    assert_eq!(listing.lines[5].text, "ret");
}

#[test]
fn the_hook_shape_without_bti_is_noted_too() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(
        dir.path(),
        &range(0x1000, 0x1000, &[LDR_X17_8, BR_X17, 0x1234, 0]),
    );
    let listing = disassemble(&img, &physical_request(0x1000, 16), None).unwrap();
    let note = listing.lines[0].note.as_deref().unwrap();
    assert!(note.contains("an absolute jump through a literal"));
    assert!(!note.contains("BTI"));
    assert!(note.contains("0x1234"));
}

#[test]
fn an_invalid_word_in_a_range_is_listed() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(dir.path(), &range(0x1000, 0x1000, &[NOP, 0xffffffff, RET]));
    let listing = disassemble(&img, &physical_request(0x1000, 12), None).unwrap();
    assert_eq!(listing.lines.len(), 3);
    assert_eq!(
        listing.lines[1].text,
        ".word 0xffffffff (not a valid instruction)"
    );
    assert!(!listing.lines[1].valid);
}

#[test]
fn an_unaligned_start_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(dir.path(), &range(0x1000, 0x1000, &[]));
    let err = disassemble(&img, &physical_request(0x1002, 8), None).unwrap_err();
    assert!(err.contains("aligned to 4"), "{err}");
}

#[test]
fn a_gap_stops_decoding_and_is_shown() {
    let dir = tempfile::tempdir().unwrap();
    let mut data = range(0x1000, 0x1000, &[]);
    data.extend(range(0x3000, 0x1000, &[]));
    let img = open(dir.path(), &data);
    let listing = disassemble(&img, &physical_request(0x1ff8, 0x10), None).unwrap();
    assert_eq!(listing.lines.len(), 2);
    assert_eq!(listing.lines[1].physical, 0x1ffc);
    let stopped = listing.stopped.as_deref().unwrap();
    assert!(stopped.contains("0x2000"), "{stopped}");
    assert!(stopped.contains("gap"), "{stopped}");
}

#[test]
fn adjacent_ranges_are_not_a_gap() {
    let dir = tempfile::tempdir().unwrap();
    let mut data = range(0x1000, 0x1000, &[]);
    data.extend(range(0x2000, 0x1000, &[RET]));
    let img = open(dir.path(), &data);
    let listing = disassemble(&img, &physical_request(0x1ffc, 8), None).unwrap();
    assert_eq!(listing.lines.len(), 2);
    assert_eq!(listing.lines[1].text, "ret");
    assert!(listing.stopped.is_none());
}

#[test]
fn a_virtual_range_stops_at_the_end_of_the_translated_page() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(dir.path(), &range(0x1000, 0x2000, &[]));
    let listing = disassemble(&img, &virtual_request(VPAGE + 0xff8, 0x10), None).unwrap();
    assert_eq!(listing.lines.len(), 2);
    assert!(listing.stopped.as_deref().unwrap().contains("page"));
}

#[test]
fn at_most_64_kib_is_decoded() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(dir.path(), &range(0x10000, 0x20000, &[]));
    assert_eq!(MAX_LENGTH, 0x10000);
    let err = disassemble(&img, &physical_request(0x10000, MAX_LENGTH + 4), None).unwrap_err();
    assert!(err.contains("64 KiB"), "{err}");
    let listing = disassemble(&img, &physical_request(0x10000, MAX_LENGTH), None).unwrap();
    assert_eq!(listing.lines.len(), 0x4000);
}

#[test]
fn the_listing_renders_labels_targets_and_invalid_words() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(
        dir.path(),
        &range(0x1000, 0x1000, &[0x94000010, 0xffffffff]),
    );
    let listing = disassemble(&img, &virtual_request(VPAGE, 8), Some(&kallsyms())).unwrap();
    let rows = render(&listing);
    assert!(rows.contains(&"caller:".to_string()), "{rows:?}");
    assert!(
        rows.contains(
            &"0x0000000000001000  0xffffffc008010000  94000010  bl $+0x40  ; \
              0xffffffc008010040 <target_fn+0x0>"
                .to_string()
        ),
        "{rows:?}"
    );
    assert!(rows
        .iter()
        .any(|r| r.ends_with("ffffffff  .word 0xffffffff (not a valid instruction)")));
}

#[test]
fn a_start_outside_the_image_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(dir.path(), &range(0x1000, 0x1000, &[]));
    let err = disassemble(&img, &physical_request(0x8000, 8), None).unwrap_err();
    assert!(err.contains("does not hold"), "{err}");
}

// Cross-check against llvm-objdump 18.1.3. Each word below was also decoded with
// `llvm-mc --disassemble -triple=aarch64 -mattr=+all` (LLVM 18.1.3); its text is in the comment.

#[test]
fn the_decoders_own_invalid_opcode_is_not_valid() {
    // yaxpeax-arm 0.5.0 decodes this as `invalid w7, #0xa20f, lsl #48`; llvm: invalid.
    let d = decode_word(0x32f441e7, Some(VPAGE));
    assert!(!d.valid);
    assert_eq!(
        d.text,
        ".word 0x32f441e7 (not a valid instruction for this decoder)"
    );
    assert_eq!(d.target, None);
}

#[test]
fn stgp_words_are_marked_as_mte_and_not_decoded() {
    // llvm: stgp x3, x29, [x9, #-512]! (pre-index).
    let pre = decode_word(0x69b07523, None);
    assert!(!pre.valid);
    assert_eq!(
        pre.text,
        ".word 0x69b07523 (MTE store-pair tag, not decoded)"
    );
    // llvm: stgp x0, x0, [x0] (signed offset).
    let offset = decode_word(0x69000000, None);
    assert!(!offset.valid);
    assert_eq!(
        offset.text,
        ".word 0x69000000 (MTE store-pair tag, not decoded)"
    );
    // llvm: stgp x22, x15, [x22], #-752 (post-index).
    let post = decode_word(0x68a8bed6, None);
    assert!(!post.valid);
    assert_eq!(
        post.text,
        ".word 0x68a8bed6 (MTE store-pair tag, not decoded)"
    );
    // llvm: ldp x3, x29, [x9] (opc 10, L 1), next to the STGP space, still decodes.
    assert!(decode_word(0xa9407523, None).valid);
}

#[test]
fn addg_and_subg_are_marked_as_mte_and_not_decoded() {
    // llvm: addg x0, x1, #16, #1.
    let addg = decode_word(0x91810420, None);
    assert!(!addg.valid);
    assert_eq!(addg.text, ".word 0x91810420 (MTE instruction, not decoded)");
    // llvm: subg x0, x1, #16, #1.
    let subg = decode_word(0xd1810420, None);
    assert!(!subg.valid);
    assert_eq!(subg.text, ".word 0xd1810420 (MTE instruction, not decoded)");
    // llvm: addg x14, x27, #576, #14 (bits 15-14 are 01, which LLVM marks unpredictable).
    let other = decode_word(0x91a47b6e, None);
    assert!(!other.valid);
    assert_eq!(
        other.text,
        ".word 0x91a47b6e (MTE instruction, not decoded)"
    );
    // llvm: add x0, x1, #16 (shift 00), next to the ADDG space, still decodes.
    assert_eq!(decode_word(0x91004020, None).text, "add x0, x1, #0x10");
}

#[test]
fn literal_loads_prefetches_and_bc_cond_get_targets() {
    // llvm: ldr x0, #256.
    assert_eq!(
        decode_word(0x58000800, Some(VPAGE)).target,
        Some(VPAGE + 0x100)
    );
    // llvm: ldr w0, #64.
    assert_eq!(
        decode_word(0x18000200, Some(VPAGE)).target,
        Some(VPAGE + 0x40)
    );
    // llvm: prfm pldl1keep, #64.
    assert_eq!(
        decode_word(0xd8000200, Some(VPAGE)).target,
        Some(VPAGE + 0x40)
    );
    // llvm: ldrsw x0, #8.
    assert_eq!(decode_word(0x98000040, Some(VPAGE)).target, Some(VPAGE + 8));
    // llvm: bc.eq #8.
    assert_eq!(decode_word(0x54000050, Some(VPAGE)).target, Some(VPAGE + 8));
    // llvm: ldr d20, #8.
    assert_eq!(decode_word(0x5c000054, Some(VPAGE)).target, Some(VPAGE + 8));
    // Backwards: the report's 5cb306f4 is ldr d20, $-0x99f24.
    assert_eq!(
        decode_word(0x5cb306f4, Some(0x100000)).target,
        Some(0x100000 - 0x99f24)
    );
    assert_eq!(decode_word(0x58000800, None).target, None);
}

#[test]
fn the_hook_literal_load_names_its_target_and_shows_the_loaded_value() {
    let dir = tempfile::tempdir().unwrap();
    let literal = VPAGE + 0x100;
    let words = [
        BTI_JC,
        LDR_X17_8,
        BR_X17,
        literal as u32,
        (literal >> 32) as u32,
        RET,
    ];
    let img = open(dir.path(), &range(0x1000, 0x1000, &words));
    let listing = disassemble(&img, &virtual_request(VPAGE, 24), Some(&kallsyms())).unwrap();
    let ldr = &listing.lines[1];
    assert_eq!(ldr.target, Some(VPAGE + 0xc));
    assert_eq!(ldr.target_name.as_deref(), Some("caller+0xc"));
    assert_eq!(ldr.literal, Some(literal));
    let rows = render(&listing);
    assert!(
        rows.iter().any(|r| r.ends_with(
            "ldr x17, $+0x8  ; 0xffffffc00801000c <caller+0xc>  ; loads 0xffffffc008010100 \
             <hook_replacement+0x0>"
        )),
        "{rows:?}"
    );
}

#[test]
fn a_literal_value_is_shown_without_a_virtual_address() {
    let dir = tempfile::tempdir().unwrap();
    // LDR W0, #8 (18000040) reads the word two on.
    let words = [0x18000040, NOP, 0xdeadbeef];
    let img = open(dir.path(), &range(0x1000, 0x1000, &words));
    let listing = disassemble(&img, &physical_request(0x1000, 12), None).unwrap();
    assert_eq!(listing.lines[0].target, None);
    assert_eq!(listing.lines[0].literal, Some(0xdeadbeef));
    let rows = render(&listing);
    assert!(
        rows.iter()
            .any(|r| r.ends_with("ldr w0, $+0x8  ; loads 0xdeadbeef")),
        "{rows:?}"
    );
}

#[test]
fn a_literal_past_the_decoded_range_has_no_value() {
    let dir = tempfile::tempdir().unwrap();
    // LDR X1, #8 (58000041): the literal is the third and fourth words.
    let img = open(
        dir.path(),
        &range(0x1000, 0x1000, &[0x58000041, NOP, 0x1111, 0x2222]),
    );
    let short = disassemble(&img, &physical_request(0x1000, 12), None).unwrap();
    assert_eq!(short.lines[0].literal, None);
    let full = disassemble(&img, &physical_request(0x1000, 16), None).unwrap();
    assert_eq!(full.lines[0].literal, Some(0x2222_0000_1111));
    // Backwards past the start of the range.
    let back = decode_word(0x58ffffe1, None);
    assert!(back.text.starts_with("ldr x1, $-"), "{}", back.text);
    let img = open(dir.path(), &range(0x1000, 0x1000, &[0x58ffffe1]));
    let listing = disassemble(&img, &physical_request(0x1000, 4), None).unwrap();
    assert_eq!(listing.lines[0].literal, None);
}

#[test]
fn more_system_registers_are_named() {
    assert_eq!(system_register_name(3, 3, 13, 0, 3), Some("tpidrro_el0"));
    assert_eq!(system_register_name(3, 3, 13, 0, 2), Some("tpidr_el0"));
    assert_eq!(system_register_name(3, 3, 4, 2, 1), Some("daif"));
    assert_eq!(system_register_name(3, 3, 4, 2, 0), Some("nzcv"));
    assert_eq!(system_register_name(3, 0, 4, 2, 2), Some("currentel"));
    assert_eq!(system_register_name(3, 0, 0, 0, 5), Some("mpidr_el1"));
    assert_eq!(system_register_name(3, 0, 0, 0, 0), Some("midr_el1"));
    assert_eq!(system_register_name(3, 3, 14, 0, 2), Some("cntvct_el0"));
    assert_eq!(system_register_name(3, 3, 14, 0, 0), Some("cntfrq_el0"));
    assert_eq!(system_register_name(3, 0, 1, 0, 2), Some("cpacr_el1"));
    assert_eq!(system_register_name(3, 0, 13, 0, 1), Some("contextidr_el1"));
    assert_eq!(system_register_name(3, 0, 7, 4, 0), Some("par_el1"));
    assert_eq!(system_register_name(3, 4, 1, 1, 0), Some("hcr_el2"));
    assert_eq!(system_register_name(3, 4, 12, 0, 0), Some("vbar_el2"));
    assert_eq!(system_register_name(3, 4, 5, 2, 0), Some("esr_el2"));
    assert_eq!(system_register_name(3, 4, 4, 0, 1), Some("elr_el2"));
    assert_eq!(system_register_name(3, 4, 4, 0, 0), Some("spsr_el2"));
    assert_eq!(system_register_name(3, 4, 1, 0, 0), Some("sctlr_el2"));
    assert_eq!(system_register_name(3, 4, 2, 0, 0), Some("ttbr0_el2"));
    assert_eq!(system_register_name(3, 4, 2, 1, 0), Some("vttbr_el2"));
    assert_eq!(system_register_name(3, 4, 13, 0, 2), Some("tpidr_el2"));
    // llvm: mrs x0, TPIDRRO_EL0.
    assert_eq!(decode_word(0xd53bd060, None).text, "mrs x0, tpidrro_el0");
    // llvm: msr DAIF, x0.
    assert_eq!(decode_word(0xd51b4220, None).text, "msr daif, x0");
    // llvm: mrs x0, CurrentEL.
    assert_eq!(decode_word(0xd5384240, None).text, "mrs x0, currentel");
    // llvm: mrs x0, ID_AA64PFR0_EL1.
    assert_eq!(
        decode_word(0xd5380400, None).text,
        "mrs x0, id_aa64pfr0_el1"
    );
    // llvm: mrs x0, MDSCR_EL1 (op0 2).
    assert_eq!(decode_word(0xd5300240, None).text, "mrs x0, mdscr_el1");
}

#[test]
fn a_read_only_register_written_or_a_write_only_register_read_keeps_the_generic_name() {
    // llvm: msr S3_0_C0_C0_0, x0 (MIDR_EL1 is read-only).
    assert_eq!(decode_word(0xd5180000, None).text, "msr s3_0_c0_c0_0, x0");
    // llvm: mrs x0, S3_0_C12_C12_1 (ICC_EOIR1_EL1 is write-only).
    assert_eq!(decode_word(0xd538cc20, None).text, "mrs x0, s3_0_c12_c12_1");
    // llvm: msr ICC_EOIR1_EL1, x0.
    assert_eq!(decode_word(0xd518cc20, None).text, "msr icc_eoir1_el1, x0");
}

#[test]
fn pstate_writes_are_named() {
    // llvm: msr DAIFSet, #2; msr DAIFClr, #3; msr DAIFSet, #0xf; msr SPSel, #1; msr PAN, #1;
    // msr UAO, #0; msr SSBS, #1; msr DIT, #1; msr TCO, #1; cfinv; axflag; xaflag.
    assert_eq!(decode_word(0xd50342df, None).text, "msr daifset, #0x2");
    assert_eq!(decode_word(0xd50343ff, None).text, "msr daifclr, #0x3");
    assert_eq!(decode_word(0xd5034fdf, None).text, "msr daifset, #0xf");
    assert_eq!(decode_word(0xd50041bf, None).text, "msr spsel, #0x1");
    assert_eq!(decode_word(0xd500419f, None).text, "msr pan, #0x1");
    assert_eq!(decode_word(0xd500407f, None).text, "msr uao, #0x0");
    assert_eq!(decode_word(0xd503413f, None).text, "msr ssbs, #0x1");
    assert_eq!(decode_word(0xd503415f, None).text, "msr dit, #0x1");
    assert_eq!(decode_word(0xd503419f, None).text, "msr tco, #0x1");
    assert_eq!(decode_word(0xd500401f, None).text, "cfinv");
    assert_eq!(decode_word(0xd500405f, None).text, "axflag");
    assert_eq!(decode_word(0xd500403f, None).text, "xaflag");
}

#[test]
fn cache_and_tlb_maintenance_and_address_translation_are_named() {
    // Words and llvm text from the cross-check's kernel list.
    assert_eq!(decode_word(0xd508751f, None).text, "ic iallu");
    assert_eq!(decode_word(0xd508711f, None).text, "ic ialluis");
    assert_eq!(decode_word(0xd50b7520, None).text, "ic ivau, x0");
    assert_eq!(decode_word(0xd50b7e20, None).text, "dc civac, x0");
    assert_eq!(decode_word(0xd50b7b21, None).text, "dc cvau, x1");
    assert_eq!(decode_word(0xd5087622, None).text, "dc ivac, x2");
    assert_eq!(decode_word(0xd50b7423, None).text, "dc zva, x3");
    assert_eq!(decode_word(0xd50b7a20, None).text, "dc cvac, x0");
    assert_eq!(decode_word(0xd5087640, None).text, "dc isw, x0");
    assert_eq!(decode_word(0xd5087a40, None).text, "dc csw, x0");
    assert_eq!(decode_word(0xd508871f, None).text, "tlbi vmalle1");
    assert_eq!(decode_word(0xd508831f, None).text, "tlbi vmalle1is");
    assert_eq!(decode_word(0xd5088320, None).text, "tlbi vae1is, x0");
    assert_eq!(decode_word(0xd50883a0, None).text, "tlbi vale1is, x0");
    assert_eq!(decode_word(0xd5088340, None).text, "tlbi aside1is, x0");
    assert_eq!(decode_word(0xd5088360, None).text, "tlbi vaae1is, x0");
    assert_eq!(decode_word(0xd50c879f, None).text, "tlbi alle1");
    assert_eq!(decode_word(0xd50c8020, None).text, "tlbi ipas2e1is, x0");
    assert_eq!(decode_word(0xd5087800, None).text, "at s1e1r, x0");
    assert_eq!(decode_word(0xd5087860, None).text, "at s1e0w, x0");
    // llvm: dc zva, xzr (DC always takes a register).
    assert_eq!(decode_word(0xd50b743f, None).text, "dc zva, xzr");
    // IC IALLU takes no register. llvm prints `ic iallu` and drops the x0; this view keeps the
    // sys form so the register field is not hidden.
    assert_eq!(
        decode_word(0xd5087500, None).text,
        "sys #0x0, c7, c5, #0x0, x0"
    );
    // llvm: sys #0, c3, c1, #0, x0 (no named operation).
    assert_eq!(
        decode_word(0xd5083100, None).text,
        "sys #0x0, c3, c1, #0x0, x0"
    );
}

#[test]
fn named_hints_are_shown_by_name() {
    // llvm: sevl, clrbhb, chkfeat x16, yield, wfe, wfi, sev, dgh, xpaclri, esb, psb csync,
    // tsb csync, gcsb dsync, csdb, pacia1716, autib1716, paciasp, pacm, bti c.
    assert_eq!(decode_word(0xd50320bf, None).text, "sevl");
    assert_eq!(decode_word(0xd50322df, None).text, "clrbhb");
    assert_eq!(decode_word(0xd503251f, None).text, "chkfeat x16");
    assert_eq!(decode_word(0xd503203f, None).text, "yield");
    assert_eq!(decode_word(0xd503205f, None).text, "wfe");
    assert_eq!(decode_word(0xd503207f, None).text, "wfi");
    assert_eq!(decode_word(0xd503209f, None).text, "sev");
    assert_eq!(decode_word(0xd50320df, None).text, "dgh");
    assert_eq!(decode_word(0xd50320ff, None).text, "xpaclri");
    assert_eq!(decode_word(0xd503221f, None).text, "esb");
    assert_eq!(decode_word(0xd503223f, None).text, "psb csync");
    assert_eq!(decode_word(0xd503225f, None).text, "tsb csync");
    assert_eq!(decode_word(0xd503227f, None).text, "gcsb dsync");
    assert_eq!(decode_word(0xd503229f, None).text, "csdb");
    assert_eq!(decode_word(0xd503211f, None).text, "pacia1716");
    assert_eq!(decode_word(0xd50321df, None).text, "autib1716");
    assert_eq!(decode_word(0xd503233f, None).text, "paciasp");
    assert_eq!(decode_word(0xd50324ff, None).text, "pacm");
    assert_eq!(decode_word(0xd503245f, None).text, "bti c");
}

#[test]
fn unnamed_hints_keep_their_number() {
    // llvm: hint #21, hint #64, hint #33. yaxpeax-arm 0.5.0 calls #21 `sevl` and #64 `nop`.
    assert_eq!(decode_word(0xd50322bf, None).text, "hint #0x15");
    assert_eq!(decode_word(0xd503281f, None).text, "hint #0x40");
    assert_eq!(decode_word(0xd503243f, None).text, "hint #0x21");
}

#[test]
fn the_listing_says_reserved_encodings_can_look_like_instructions() {
    let dir = tempfile::tempdir().unwrap();
    let img = open(dir.path(), &range(0x1000, 0x1000, &[RET]));
    let listing = disassemble(&img, &physical_request(0x1000, 4), None).unwrap();
    let rows = render(&listing);
    assert!(
        rows[0].contains("can show some reserved encodings as instructions"),
        "{rows:?}"
    );
    assert!(rows[0].contains("from this listing alone"), "{rows:?}");
}
