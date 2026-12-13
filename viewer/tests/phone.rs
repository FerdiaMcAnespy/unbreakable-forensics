//! Phone storage and RAM-to-storage links, on synthetic data only.

use std::path::PathBuf;
use std::process::Command;
use ufviewer::bundle::{Bundle, LinkRow, PhoneRecord};
use ufviewer::phone;

fn link(status: &str, value: &str) -> LinkRow {
    LinkRow {
        status: status.into(),
        value: value.into(),
        label: "message or typed text".into(),
        ..LinkRow::default()
    }
}

#[test]
fn statuses_are_shortened_and_counted() {
    let ram_only =
        "in RAM only (not in the collected storage files: may have been deleted, never saved, \
                    in a file not collected, or a false candidate)";
    let links = vec![
        link(phone::BOTH, "a"),
        link(ram_only, "b"),
        link(ram_only, "c"),
        link(phone::STORAGE_ONLY, "d"),
    ];
    assert_eq!(phone::status_counts(&links), [1, 2, 1]);
    assert_eq!(phone::short_status(ram_only), "In RAM only");
    assert!(phone::link_matches(&links[1], 2, ""));
    assert!(!phone::link_matches(&links[0], 2, ""));
    assert!(phone::link_matches(&links[0], 0, "a"));
    assert!(!phone::link_matches(&links[0], 0, "zzz"));
}

#[test]
fn passwords_and_keys_are_hidden_until_asked_for() {
    let r = PhoneRecord {
        fields: r#"{"SSID": "\"SyntheticNet\"", "PreSharedKey": "\"synthetic-key\""}"#.into(),
        sensitive: r#"["PreSharedKey"]"#.into(),
        ..PhoneRecord::default()
    };
    let hidden = phone::field_pairs(&r, false);
    assert!(hidden
        .iter()
        .any(|(k, v)| k == "PreSharedKey" && v == phone::HIDDEN));
    assert!(hidden
        .iter()
        .any(|(k, v)| k == "SSID" && v == "\"SyntheticNet\""));
    let shown = phone::field_pairs(&r, true);
    assert!(shown
        .iter()
        .any(|(k, v)| k == "PreSharedKey" && v == "\"synthetic-key\""));
}

/// A combined bundle from the Python tool: phone records, files and links come through.
#[test]
fn reads_the_phone_tables_of_a_combined_bundle() {
    let Ok(py) = std::env::var("UF_PYTHON") else {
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
    let made = Command::new(&py)
        .arg(&script)
        .arg(dir.path().join("rich"))
        .arg("--rich")
        .arg("--phone")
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
    let records = b.phone_records();
    assert_eq!(records.len(), 4);
    assert_eq!(records[0].time_utc, "2026-11-01T09:15:00.000Z");
    let files = b.phone_files();
    assert_eq!(files.len(), 2);
    // The saved copies are opened through the phone run the bundle recorded.
    let bundle_dir = PathBuf::from(text.lines().next().unwrap())
        .parent()
        .unwrap()
        .to_path_buf();
    assert!(files[0].saved_as.starts_with("files/"));
    assert!(phone::saved_copy(&bundle_dir, &b.meta, &files[0].saved_as).is_some());
    let links = b.links();
    assert_eq!(phone::status_counts(&links), [3, 11, 3]);
    let late = links
        .iter()
        .find(|l| l.value == "Running late, see you at the station")
        .unwrap();
    assert_eq!(late.status, phone::BOTH);
    assert_eq!(late.how, "exact and partial");
    assert_eq!(late.ram_count, 2);
    assert_eq!(late.phone_record_ids, vec![1]);
    let wifi = records.iter().find(|r| r.artefact == "wifi").unwrap();
    assert!(phone::field_pairs(wifi, false)
        .iter()
        .any(|(_, v)| v == phone::HIDDEN));
    let rows = ufviewer::model::rows(b.findings().unwrap());
    // 13 rows as before, plus the 4 location candidates the --rich fixture now plants.
    assert_eq!(rows.len(), 17);
}

/// The Images page's "Open image": the saved copy is found under the phone run the bundle recorded,
/// never under a path that climbs out of it, and not found when no file is there.
#[test]
fn a_saved_copy_is_found_under_the_recorded_phone_run() {
    use std::collections::BTreeMap;
    let dir = tempfile::tempdir().unwrap();
    let bundle_dir = dir.path().join("combined");
    let run = dir.path().join("02-phone").join("02-processing");
    std::fs::create_dir_all(run.join("files/data/media")).unwrap();
    std::fs::create_dir_all(&bundle_dir).unwrap();
    std::fs::write(run.join("files/data/media/a.jpg"), b"synthetic").unwrap();
    std::fs::write(dir.path().join("outside.jpg"), b"synthetic").unwrap();
    let mut meta = BTreeMap::new();
    meta.insert(
        "phone_run_path".to_string(),
        "../02-phone/02-processing".to_string(),
    );
    let found = phone::saved_copy(&bundle_dir, &meta, "files/data/media/a.jpg").unwrap();
    assert!(found.is_file());
    assert_eq!(
        phone::saved_copy(&bundle_dir, &meta, "files/data/media/b.jpg"),
        None
    );
    assert_eq!(
        phone::saved_copy(&bundle_dir, &meta, "../../outside.jpg"),
        None
    );
    assert_eq!(phone::saved_copy(&bundle_dir, &meta, ""), None);
    // A bundle made before phone_run_path: the run folder beside the bundle's folder, else not found.
    let mut old = BTreeMap::new();
    old.insert("phone_run_folder".to_string(), "02-phone".to_string());
    assert!(phone::saved_copy(&bundle_dir, &old, "02-processing/files/data/media/a.jpg").is_some());
    assert_eq!(
        phone::saved_copy(&bundle_dir, &BTreeMap::new(), "files/data/media/a.jpg"),
        None
    );
}
