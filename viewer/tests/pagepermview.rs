//! The kernel page-permission view's model. Synthetic data only.

use std::path::PathBuf;
use std::process::Command;
use ufviewer::bundle::{check_title, Bundle, PagePermRow};
use ufviewer::pagepermview::{
    filter, found, not_judged, physical_text, range_text, state_counts, STATES, STATE_FILTERS,
};

fn row(result: &str, writable: &str, executable: &str, section: &str) -> PagePermRow {
    PagePermRow {
        result: result.into(),
        virtual_start: Some(0xffff_ffc0_0800_0000),
        virtual_end: Some(0xffff_ffc0_0800_2000),
        physical_address: Some(0x4000_0000),
        bytes: Some(0x2000),
        mappings: Some(2),
        level: Some(3),
        writable: writable.into(),
        executable: executable.into(),
        section: section.into(),
        expected: if section.is_empty() {
            String::new()
        } else {
            "read-only and executable".into()
        },
        ram_map_class: "kernel_image".into(),
        reason: String::new(),
        source: "04-ram-map/kernel-page-permissions.csv".into(),
    }
}

fn rows() -> Vec<PagePermRow> {
    let mut unknown = row("unknown", "", "", "");
    unknown.physical_address = None;
    unknown.reason = "a table could not be read".into();
    vec![
        row("writable and executable", "yes", "yes", ""),
        row("differs from the clean build", "yes", "no", ".text"),
        row("as expected", "no", "yes", ".text"),
        row("not compared", "no", "no", ""),
        unknown,
    ]
}

#[test]
fn found_uses_the_tools_words_and_unknown_when_not_recorded() {
    let r = rows();
    assert_eq!(found(&r[0]), "writable and executable");
    assert_eq!(found(&r[1]), "writable and not executable");
    assert_eq!(found(&r[2]), "read-only and executable");
    assert_eq!(found(&r[3]), "read-only and not executable");
    assert_eq!(found(&r[4]), "unknown");
}

#[test]
fn the_range_and_physical_address_are_shown_or_said_to_be_unknown() {
    let r = rows();
    assert_eq!(range_text(&r[0]), "0xffffffc008000000 - 0xffffffc008002000");
    assert_eq!(physical_text(&r[0]), "0x40000000");
    assert_eq!(physical_text(&r[4]), "unknown");
    let mut open = r[0].clone();
    open.virtual_end = None;
    assert!(range_text(&open).ends_with(" - ?"));
}

#[test]
fn each_state_is_counted_in_the_tools_order() {
    assert_eq!(state_counts(&rows()), [1, 1, 1, 1, 1]);
    assert_eq!(STATE_FILTERS[0], "every state");
    assert_eq!(&STATE_FILTERS[1..], &STATES[..]);
}

#[test]
fn the_filter_keeps_bundle_order_by_state_and_by_text() {
    let r = rows();
    assert_eq!(filter(&r, 0, ""), vec![0, 1, 2, 3, 4]);
    assert_eq!(filter(&r, 1, ""), vec![0]);
    assert_eq!(filter(&r, 5, ""), vec![4]);
    assert_eq!(filter(&r, 0, "  .TEXT "), vec![1, 2]);
    assert_eq!(filter(&r, 3, ".text"), vec![2]);
    assert_eq!(filter(&r, 0, "table could not"), vec![4]);
    assert_eq!(filter(&r, 0, "not executable"), vec![1, 3]);
    assert_eq!(filter(&r, 0, "ffffffc008002000").len(), 5);
    assert_eq!(filter(&r, 2, "kernel_image"), vec![1]);
}

#[test]
fn the_check_has_a_plain_title() {
    assert_eq!(
        check_title("kernel_page_permissions"),
        "Kernel page permissions"
    );
}

fn python() -> Option<String> {
    std::env::var("UF_PYTHON").ok()
}

#[test]
fn a_format_11_bundle_has_the_rows_and_the_check() {
    let Some(py) = python() else {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("make_fixture.py");
    let made = Command::new(py)
        .arg(&script)
        .arg(dir.path().join("k"))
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
    let b = Bundle::open(&PathBuf::from(text.lines().next().unwrap())).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/12");
    let rows = b.kernel_page_permissions();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].result, "writable and executable");
    assert_eq!(rows[0].virtual_start, Some(0xffff_ffc0_0a00_0000));
    assert_eq!(rows[0].physical_address, Some(0x60_0000));
    assert_eq!(found(&rows[0]), "writable and executable");
    assert_eq!(rows[1].section, ".rodata");
    assert_eq!(rows[1].expected, "read-only and not executable");
    assert_eq!(found(&rows[1]), "writable and not executable");
    assert_eq!(rows[2].result, "unknown");
    assert_eq!(rows[2].physical_address, None);
    let check = b
        .kernel_checks()
        .into_iter()
        .find(|c| c.check == "kernel_page_permissions")
        .unwrap();
    assert_eq!(check.state, "found an indicator");
    assert_eq!(check.indicators, Some(2));
    assert_eq!(not_judged(&check.detail), Some("1"));
}

#[test]
fn the_not_judged_count_is_read_from_the_summary_and_absent_when_none() {
    assert_eq!(
        not_judged(
            "none found in what was read; 1,024 not judged (3 of them in tables ...): 0 kernel"
        ),
        Some("1,024")
    );
    assert_eq!(
        not_judged("none found in what was read: 0 kernel mappings writable and executable"),
        None
    );
    assert_eq!(not_judged("not judged"), None);
}

#[test]
fn a_format_10_bundle_still_opens_with_no_page_permission_rows() {
    let Some(py) = python() else {
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("make_fixture.py");
    let made = Command::new(py)
        .arg(&script)
        .arg(dir.path().join("k"))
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
    let path = PathBuf::from(text.lines().next().unwrap());
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(
            "DROP TABLE kernel_page_permissions;
             DELETE FROM kernel_checks WHERE check_name = 'kernel_page_permissions';
             UPDATE meta SET value = 'unbreakableforensics-viewer/10' WHERE key = 'format';",
        )
        .unwrap();
    }
    let b = Bundle::open(&path).unwrap();
    assert!(b.kernel_page_permissions().is_empty());
    assert_eq!(b.code_pages().len(), 1);
}
