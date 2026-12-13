//! Bundle format /6 and the Kernel code view's logic. Synthetic data only.
//!
//! The words are the ones tests/disasm.rs checked against the Arm ARM and yaxpeax-arm 0.5.0:
//! NOP d503201f, LDR X17, #8 58000051 and BR X17 d61f0220.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use ufviewer::bundle::{check_title, Bundle, KernelCheck, KernelTextRow, ProcessIndicator};
use ufviewer::kcode::{
    kernel_code_counts, notes_text, or_none, shape_text, side_by_side, target_text, threat_counts,
    Placement, HEX_CAP,
};

fn python() -> Option<String> {
    std::env::var("UF_PYTHON").ok()
}

fn skip() -> bool {
    if python().is_none() {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return true;
    }
    false
}

/// The rich fixture with the clean-kernel outputs (`--kernel-text`).
fn make_kernel_text(out: &std::path::Path) -> (PathBuf, PathBuf) {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("make_fixture.py");
    let made = Command::new(python().unwrap())
        .arg(&script)
        .arg(out)
        .arg("--rich")
        .arg("--kernel-text")
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let text = String::from_utf8(made.stdout).unwrap();
    let mut lines = text.lines();
    (
        PathBuf::from(lines.next().unwrap()),
        PathBuf::from(lines.next().unwrap()),
    )
}

#[test]
fn a_format_6_bundle_has_a_kernel_text_row_and_addresses() {
    if skip() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make_kernel_text(&dir.path().join("k"));
    let b = Bundle::open(&bundle_path).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/12");
    let checks = b.kernel_checks();
    assert_eq!(checks.len(), 9);
    let text = &checks[7];
    assert_eq!(text.check, "kernel_text");
    assert_eq!(text.indicators, Some(1));
    assert_eq!(text.address, Some(0xffff_ffc0_0800_1000));
    assert!(text.address_what.contains("possible inline hook"));
    assert_eq!(checks[5].address, Some(0xffff_ffc0_0800_1800));
    assert_eq!(checks[0].address, Some(0xffff_ffc0_0040_2000));
    assert_eq!(checks[1].address, None);
    assert_eq!(b.meta["kimage_voffset"], "0xffffffc007c00000");
}

#[test]
fn kernel_text_rows_come_hooks_first() {
    if skip() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make_kernel_text(&dir.path().join("k"));
    let b = Bundle::open(&bundle_path).unwrap();
    let rows = b.kernel_text_rows();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].result, "possible inline hook");
    assert_eq!(rows[0].address, Some(0xffff_ffc0_0800_1000));
    assert_eq!(rows[0].physical_address, Some(0x401000));
    assert_eq!(rows[0].symbol, "invoke_syscall");
    assert_eq!(rows[0].hook_target, Some(0xffff_ffc0_0040_1000));
    assert_eq!(rows[0].hook_target_class, "module evil");
    assert_eq!(rows[1].length, Some(128));
    assert!(rows[1].result.starts_with("not explained"));
    assert!(rows[1].source.ends_with("kernel-text-differences.csv"));
}

#[test]
fn a_format_5_bundle_still_opens_without_addresses_or_kernel_text_rows() {
    if skip() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make_kernel_text(&dir.path().join("k"));
    {
        let db = rusqlite::Connection::open(&bundle_path).unwrap();
        db.execute_batch(
            "CREATE TABLE old AS SELECT check_name, state, detail, indicators, source FROM kernel_checks;
             DROP TABLE kernel_checks;
             ALTER TABLE old RENAME TO kernel_checks;
             DROP TABLE kernel_text_rows;
             UPDATE meta SET value = 'unbreakableforensics-viewer/5' WHERE key = 'format';",
        )
        .unwrap();
    }
    let b = Bundle::open(&bundle_path).unwrap();
    let checks = b.kernel_checks();
    assert_eq!(checks.len(), 9);
    assert!(checks.iter().all(|c| c.address.is_none()));
    assert!(b.kernel_text_rows().is_empty());
}

#[test]
fn a_format_8_bundle_carries_the_change_shape_of_a_row() {
    if skip() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make_kernel_text(&dir.path().join("k"));
    let b = Bundle::open(&bundle_path).unwrap();
    let rows = b.kernel_text_rows();
    let pac = rows
        .iter()
        .find(|r| r.symbol == "tcp_init_sock")
        .expect("the PACIASP row");
    assert_eq!(pac.result, "not explained");
    assert_eq!(
        pac.change_shape,
        "pointer authentication removed (NOP where the clean kernel has PACIASP)"
    );
    assert_eq!(shape_text(pac), pac.change_shape);
    assert!(rows[0].change_shape.is_empty());
}

#[test]
fn a_format_7_bundle_still_opens_and_its_rows_have_no_change_shape() {
    if skip() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make_kernel_text(&dir.path().join("k"));
    {
        let db = rusqlite::Connection::open(&bundle_path).unwrap();
        db.execute_batch(
            "ALTER TABLE kernel_text_rows DROP COLUMN change_shape;
             UPDATE meta SET value = 'unbreakableforensics-viewer/7' WHERE key = 'format';",
        )
        .unwrap();
    }
    let b = Bundle::open(&bundle_path).unwrap();
    let rows = b.kernel_text_rows();
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.change_shape.is_empty()));
}

fn text_row(hook_shape: &str, target: Option<u64>, change_shape: &str) -> KernelTextRow {
    KernelTextRow {
        result: "not explained".into(),
        hook_shape: hook_shape.into(),
        hook_target: target,
        hook_target_class: if target.is_some() {
            "module evil".into()
        } else {
            String::new()
        },
        change_shape: change_shape.into(),
        ..KernelTextRow::default()
    }
}

#[test]
fn the_shape_column_shows_the_change_shape_when_there_is_no_hook_shape() {
    let shape = "pointer authentication removed (NOP where the clean kernel has AUTIASP)";
    assert_eq!(shape_text(&text_row("", None, shape)), shape);
}

#[test]
fn the_shape_column_shows_a_hook_shape_with_its_target_first() {
    let row = text_row("literal jump", Some(0xffff_ffc0_0040_1000), "");
    assert_eq!(
        shape_text(&row),
        "literal jump to 0xffffffc000401000 (module evil)"
    );
}

#[test]
fn the_shape_column_is_empty_without_either_shape() {
    assert_eq!(shape_text(&text_row("", None, "")), "");
}

#[test]
fn a_newer_format_is_refused() {
    if skip() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make_kernel_text(&dir.path().join("k"));
    {
        let db = rusqlite::Connection::open(&bundle_path).unwrap();
        db.execute_batch(
            "UPDATE meta SET value = 'unbreakableforensics-viewer/13' WHERE key = 'format';",
        )
        .unwrap();
    }
    let err = Bundle::open(&bundle_path).err().unwrap();
    assert!(err.contains("not one this viewer reads"));
}

#[test]
fn the_kernel_text_check_has_a_plain_title() {
    assert_eq!(check_title("kernel_text"), "Kernel code (clean comparison)");
    assert_eq!(check_title("exception_vectors"), "Exception vectors");
    assert_eq!(check_title("hook_tables"), "Kernel hook tables");
}

fn meta(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn an_address_inside_kernel_text_is_placed_with_kimage_voffset() {
    let p = Placement::from_meta(&meta(&[
        ("kimage_voffset", "0xffffffc007c00000"),
        ("kernel_text_start", "0xffffffc008000000"),
        ("kernel_text_end", "0xffffffc008020000"),
    ]));
    let placed = p.place(0xffff_ffc0_0800_1000).unwrap();
    assert_eq!(placed.physical, 0x401000);
    assert!(placed.caution.is_none());
}

#[test]
fn an_address_outside_kernel_text_is_not_placed() {
    let p = Placement::from_meta(&meta(&[
        ("kimage_voffset", "0xffffffc007c00000"),
        ("kernel_text_start", "0xffffffc008000000"),
        ("kernel_text_end", "0xffffffc008020000"),
    ]));
    let err = p.place(0xffff_ffc0_0040_2000).unwrap_err();
    assert!(err.contains("cannot be placed"), "{err}");
    assert!(err.contains("outside the kernel text"), "{err}");
}

#[test]
fn without_kimage_voffset_an_address_cannot_be_placed() {
    let p = Placement::from_meta(&meta(&[]));
    let err = p.place(0xffff_ffc0_0800_1000).unwrap_err();
    assert!(err.contains("cannot be placed"), "{err}");
    assert!(err.contains("kimage_voffset"), "{err}");
}

#[test]
fn without_text_bounds_the_placement_carries_a_caution() {
    let p = Placement::from_meta(&meta(&[("kimage_voffset", "0xffffffc007c00000")]));
    let placed = p.place(0xffff_ffc0_0800_1000).unwrap();
    assert_eq!(placed.physical, 0x401000);
    assert!(placed
        .caution
        .unwrap()
        .contains("only inside the kernel image"));
}

#[test]
fn an_address_outside_the_kernel_image_is_not_placed() {
    let p = Placement::from_meta(&meta(&[
        ("kimage_voffset", "0xffffffc007c00000"),
        ("kernel_image_start", "0xffffffc008000000"),
        ("kernel_image_end", "0xffffffc00a000000"),
    ]));
    let err = p.place(0xffff_ffc0_0040_2000).unwrap_err();
    assert!(err.contains("outside the kernel image"), "{err}");
    let err = p.place(0xffff_ffc0_0a00_0000).unwrap_err();
    assert!(err.contains("outside the kernel image"), "{err}");
}

#[test]
fn an_address_inside_the_kernel_image_is_placed_without_a_caution() {
    let p = Placement::from_meta(&meta(&[
        ("kimage_voffset", "0xffffffc007c00000"),
        ("kernel_image_start", "0xffffffc008000000"),
        ("kernel_image_end", "0xffffffc00a000000"),
    ]));
    let placed = p.place(0xffff_ffc0_0900_1000).unwrap();
    assert_eq!(placed.physical, 0x1401000);
    assert!(placed.caution.is_none());
}

#[test]
fn the_text_bounds_still_apply_inside_the_kernel_image() {
    let p = Placement::from_meta(&meta(&[
        ("kimage_voffset", "0xffffffc007c00000"),
        ("kernel_image_start", "0xffffffc008000000"),
        ("kernel_image_end", "0xffffffc00a000000"),
        ("kernel_text_start", "0xffffffc008000000"),
        ("kernel_text_end", "0xffffffc008020000"),
    ]));
    let err = p.place(0xffff_ffc0_0900_1000).unwrap_err();
    assert!(err.contains("outside the kernel text"), "{err}");
}

#[test]
fn an_address_below_the_offset_cannot_be_placed() {
    let p = Placement::from_meta(&meta(&[("kimage_voffset", "0xffffffc007c00000")]));
    assert!(p.place(0x1000).unwrap_err().contains("cannot be placed"));
}

fn hook_row() -> KernelTextRow {
    KernelTextRow {
        address: Some(0xffff_ffc0_0800_1000),
        length: Some(16),
        symbol: "invoke_syscall".into(),
        result: "possible inline hook".into(),
        clean_hex: "1f2003d51f2003d51f2003d51f2003d5".into(),
        predicted_hex: "1f2003d51f2003d51f2003d51f2003d5".into(),
        ram_hex: "5100005820021fd600104000c0ffffff".into(),
        ..Default::default()
    }
}

#[test]
fn three_columns_decode_clean_predicted_and_ram_words() {
    let view = side_by_side(&hook_row());
    assert_eq!(view.lines.len(), 4);
    let first = &view.lines[0];
    assert_eq!(first.address, Some(0xffff_ffc0_0800_1000));
    assert!(first.columns[0].contains("nop"), "{:?}", first.columns);
    assert!(first.columns[1].contains("nop"));
    assert!(first.columns[2].contains("ldr"), "{:?}", first.columns);
    assert!(first.differs);
    assert!(view.lines[1].columns[2].contains("br"));
    assert!(view.notes.iter().all(|n| !n.contains("first 64")));
}

#[test]
fn an_identical_word_is_not_marked() {
    let mut row = hook_row();
    row.ram_hex = row.clean_hex.clone();
    let view = side_by_side(&row);
    assert!(view.lines.iter().all(|l| !l.differs));
}

#[test]
fn a_run_longer_than_the_hex_cap_says_so() {
    let mut row = hook_row();
    row.length = Some(128);
    let words = "1f2003d5".repeat(16);
    row.clean_hex = words.clone();
    row.predicted_hex = words.clone();
    row.ram_hex = words;
    let view = side_by_side(&row);
    assert_eq!(HEX_CAP, 64);
    assert_eq!(view.lines.len(), 16);
    assert!(view
        .notes
        .iter()
        .any(|n| n.contains("first 64 of 128 bytes")));
}

#[test]
fn an_empty_ram_column_says_not_read() {
    let mut row = hook_row();
    row.ram_hex = String::new();
    let view = side_by_side(&row);
    assert!(view.lines[0].columns[2].contains("not read"));
    assert!(view.notes.iter().any(|n| n.contains("RAM")));
}

fn jump_row(address: u64, ram: &[u32]) -> KernelTextRow {
    let hex: String = ram
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .map(|b| format!("{b:02x}"))
        .collect();
    KernelTextRow {
        result: "possible inline hook".into(),
        address: Some(address),
        hook_shape: "literal jump (LDR X17, #8; BR X17)".into(),
        ram_hex: hex.clone(),
        clean_hex: hex,
        ..KernelTextRow::default()
    }
}

#[test]
fn the_hook_target_line_shows_only_the_target_and_its_class() {
    let mut row = text_row(
        "literal jump (LDR X17, #8; BR X17)",
        Some(0xffff_ffea_e370_11c0),
        "",
    );
    row.hook_target_class = "not readable".into();
    assert_eq!(target_text(&row), "0xffffffeae37011c0 (not readable)");
    row.hook_target_class = "in a module: evil".into();
    assert_eq!(target_text(&row), "0xffffffeae37011c0 (in a module: evil)");
    assert!(!target_text(&row).contains("LDR"));
}

#[test]
fn a_hook_target_line_without_a_target_says_none() {
    assert_eq!(target_text(&text_row("", None, "")), "none");
}

#[test]
fn a_blank_detail_line_says_none() {
    assert_eq!(or_none(""), "none");
    assert_eq!(or_none("  "), "none");
    assert_eq!(
        or_none("pointer authentication removed"),
        "pointer authentication removed"
    );
}

#[test]
fn the_literal_after_a_literal_jump_is_labelled_not_decoded() {
    let target = 0xffff_ffea_e370_11c0u64;
    let row = jump_row(
        0xffff_ffc0_0800_1000,
        &[
            0x5800_0051,
            0xd61f_0220,
            target as u32,
            (target >> 32) as u32,
        ],
    );
    let view = side_by_side(&row);
    assert_eq!(view.lines.len(), 4);
    assert!(view.lines[0].columns[2].contains("ldr"));
    let low = &view.lines[2].columns[2];
    let high = &view.lines[3].columns[2];
    assert!(
        low.starts_with("e37011c0  literal: jump target 0xffffffeae37011c0"),
        "{low}"
    );
    assert!(
        high.starts_with("ffffffea  literal: jump target 0xffffffeae37011c0"),
        "{high}"
    );
    assert!(!low.contains(".word") && !high.contains(".word"));
}

#[test]
fn a_literal_that_differs_from_the_recorded_target_says_so() {
    let target = 0xffff_ffea_e370_11c0u64;
    let words = [
        0x5800_0051,
        0xd61f_0220,
        target as u32,
        (target >> 32) as u32,
    ];
    let mut row = jump_row(0xffff_ffc0_0800_1000, &words);
    row.hook_target = Some(target);
    let same = side_by_side(&row);
    assert!(!same.lines[2].columns[2].contains("differs"));
    assert!(!same.lines[3].columns[2].contains("differs"));
    row.hook_target = Some(target + 0x10);
    let view = side_by_side(&row);
    assert!(
        view.lines[2].columns[2].ends_with("(low word) (differs from the recorded target)"),
        "{}",
        view.lines[2].columns[2]
    );
    assert!(
        view.lines[3].columns[2].ends_with("(high word) (differs from the recorded target)"),
        "{}",
        view.lines[3].columns[2]
    );
    assert!(!view.lines[0].columns[2].contains("differs"));
}

#[test]
fn words_of_a_row_that_is_not_a_literal_jump_are_still_decoded() {
    let mut row = jump_row(
        0xffff_ffc0_0800_1000,
        &[0x5800_0051, 0xd61f_0220, 0xffff_ffff, 0xffff_ffff],
    );
    row.hook_shape = String::new();
    let view = side_by_side(&row);
    assert!(view.lines[2].columns[2].contains(".word"));
}

#[test]
fn a_hook_note_comes_first_in_the_notes_column() {
    let mut row = text_row("literal jump (LDR X17, #8; BR X17)", None, "");
    row.result = "possible inline hook".into();
    row.mechanism_note = "shadow call stack patching".into();
    assert_eq!(
        notes_text(&row),
        "possible inline hook: literal jump. shadow call stack patching"
    );
    row.result = "not explained".into();
    assert_eq!(notes_text(&row), "shadow call stack patching");
}

#[test]
fn the_status_counts_follow_the_kernel_code_rows() {
    let mut a = text_row("", None, "");
    a.result = "possible inline hook".into();
    let b = text_row("", None, "");
    assert_eq!(
        kernel_code_counts(&[a, b]),
        "Rows: 2  Possible inline hooks: 1"
    );
    assert_eq!(kernel_code_counts(&[]), "Rows: 0  Possible inline hooks: 0");
}

#[test]
fn the_status_counts_follow_the_threat_checks() {
    let with = KernelCheck {
        indicators: Some(2),
        ..KernelCheck::default()
    };
    let without = KernelCheck {
        indicators: Some(0),
        ..KernelCheck::default()
    };
    let process = ProcessIndicator::default();
    assert_eq!(
        threat_counts(&[with, without], &[process]),
        "Checks: 2  With indicators: 1  Process rows: 1"
    );
}

#[test]
fn a_format_10_bundle_carries_a_changed_code_page_and_a_format_9_bundle_still_opens() {
    if skip() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make_kernel_text(&dir.path().join("k"));
    {
        let b = Bundle::open(&bundle_path).unwrap();
        let pages = b.code_pages();
        assert_eq!(pages.len(), 1);
        let p = &pages[0];
        assert_eq!(p.pid, Some(4242));
        assert_eq!(p.arch, "arm64");
        assert_eq!(p.address, Some(0x7a1c001000));
        assert_eq!(p.window_offset, Some(0x1c0));
        let view = ufviewer::codeview::code_view(p);
        assert_eq!(view.lines.len(), 3);
        assert!(view.lines[1].differs);
        assert!(view.lines[1].columns[1].starts_with("14000000"));
    }
    {
        let db = rusqlite::Connection::open(&bundle_path).unwrap();
        db.execute_batch(
            "DROP TABLE code_pages;
             UPDATE meta SET value = 'unbreakableforensics-viewer/9' WHERE key = 'format';",
        )
        .unwrap();
    }
    let b = Bundle::open(&bundle_path).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/9");
    assert!(b.code_pages().is_empty());
    assert_eq!(b.kernel_text_rows().len(), 3);
}
