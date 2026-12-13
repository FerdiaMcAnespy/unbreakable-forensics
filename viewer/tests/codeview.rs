//! The code view's model: a changed code page before and after. Synthetic data only.

use ufviewer::bundle::CodePageRow;
use ufviewer::codeview::{before_title, code_view, WINDOW};

fn row(arch: &str, before: &str, after: &str) -> CodePageRow {
    CodePageRow {
        pid: Some(700),
        process: "app".into(),
        file: "/data/app/x/lib/libx.so".into(),
        file_offset: Some(0x101000),
        address: Some(0x11000),
        state: "private copy of file code".into(),
        explanation: "not explained: no armed uprobe, no tracer and no uprobe mark for this page"
            .into(),
        zygote: "made in this process: its Zygote maps another page at this address".into(),
        arch: arch.into(),
        window_offset: Some(0x1c0),
        before_source: "the Zygote's page at the same address".into(),
        before_hex: before.into(),
        after_hex: after.into(),
        source: "04-ram-map/code-pages.csv".into(),
    }
}

/// NOP, NOP then RET before; NOP, B . (00000014) then RET after.
const BEFORE: &str = "1f2003d51f2003d5c0035fd6";
const AFTER: &str = "1f2003d500000014c0035fd6";

#[test]
fn arm64_words_are_decoded_side_by_side_at_their_addresses() {
    let v = code_view(&row("arm64", BEFORE, AFTER));
    assert!(v.decoded);
    assert_eq!(v.lines.len(), 3);
    assert_eq!(v.lines[0].address, Some(0x11000 + 0x1c0));
    assert_eq!(v.lines[1].offset, 0x1c4);
    assert!(v.lines[0].columns[0].starts_with("d503201f"));
    assert!(v.lines[1].columns[1].starts_with("14000000"));
    assert_eq!(
        v.lines.iter().map(|l| l.differs).collect::<Vec<_>>(),
        [false, true, false]
    );
    assert_eq!(v.titles[0], "Before (the Zygote's page)");
    assert_eq!(v.titles[1], "After (RAM)");
    assert!(v.notes.iter().any(|n| n.contains("1 of 3 lines")));
}

#[test]
fn x86_64_is_shown_as_hex_bytes_only() {
    let v = code_view(&row("x86_64", &"90".repeat(20), &"cc".repeat(20)));
    assert!(!v.decoded);
    assert_eq!(v.lines.len(), 2);
    assert_eq!(v.lines[0].columns[0], vec!["90"; 16].join(" "));
    assert_eq!(v.lines[1].columns[1], "cc cc cc cc");
    assert!(v.notes[0].contains("x86_64") && v.notes[0].contains("hex bytes only"));
}

#[test]
fn no_other_side_shows_ram_alone_with_the_reason() {
    let mut r = row("arm64", "", AFTER);
    r.before_source =
        "none: the file was not pulled and no comparison: no ancestor runs app_process".into();
    let v = code_view(&r);
    assert_eq!(before_title(&r), "Before (none)");
    assert!(v
        .lines
        .iter()
        .all(|l| l.columns[0] == "(none)" && !l.differs));
    assert!(v
        .notes
        .iter()
        .any(|n| n.contains("no ancestor runs app_process")));
}

#[test]
fn more_than_the_window_or_bad_hex_is_not_shown() {
    let long = "00".repeat(WINDOW + 64);
    let v = code_view(&row("x86_64", &long, &long));
    assert_eq!(v.lines.len(), WINDOW / 16);
    let v = code_view(&row("arm64", "zz", AFTER));
    assert!(v.lines.iter().all(|l| l.columns[0] == "(none)"));
}

#[test]
fn the_view_shows_bytes_and_instructions_and_adds_no_judgement() {
    for arch in ["arm64", "x86_64", ""] {
        let v = code_view(&row(arch, BEFORE, AFTER));
        let mut text: Vec<String> = v.notes.clone();
        text.extend(v.titles.iter().cloned());
        for l in &v.lines {
            text.extend(l.columns.iter().cloned());
        }
        let all = text.join("\n").to_lowercase();
        for word in [
            "malicious",
            "suspicious",
            "hook",
            "inject",
            "tamper",
            "attack",
            "rootkit",
            "compromis",
            "benign",
            "safe",
        ] {
            assert!(!all.contains(word), "{arch}: {word}");
        }
    }
}
