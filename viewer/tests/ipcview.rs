//! The Channels page's model: a hand-built channels folder. Synthetic data only.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use ufviewer::ipcview::{load, COLUMNS, FORMAT};
use ufviewer::triageview::filter;

fn folder(dir: &Path, format: &str) -> Vec<u8> {
    let doc = json!({
        "format": format, "tool": "unbreakableforensics test",
        "image": {"name": "synthetic.lime", "sha256": "ab", "unchanged": true},
        "wording": "An edge says that a process holds a reference to an object",
        "parts": {"shared_objects": {"state": "read", "edges": 1, "widely_held": 1},
                  "binder": {"state": "not read: binder field binder_ref.node missing", "edges": 0}},
        "process_list_warning": "",
        "warnings": ["This kernel's results are experimental: synthetic.",
                     "Capture trust: every edge here is built on records that were not consistent as copied."],
        "notes": ["2 names withheld: they look like PC data."],
        "processes_with_open_files": 3, "processes_without_edges": 1,
        "edges": [{"kind": "same object", "category": "pipe", "holder_pid": 100, "holder_process": "writer",
                   "holder_fd": 3, "other_pid": 200, "other_process": "reader", "other_fd": 3,
                   "object": "pipe", "record": "struct inode", "record_address": "0xffff888000010000",
                   "other_record": "", "other_record_address": "", "detail": "two struct file records, one inode",
                   "statement": "process writer (PID 100), fd 3, has the same object open as process reader (PID 200), fd 3"}],
        "widely_held": [{"category": "file", "object": "/system/fonts/Roboto.ttf", "record": "struct inode",
                         "record_address": "0xffff888000020000", "processes": 17, "pids": [1, 2],
                         "statement": "17 processes have the same object open"}]
    });
    let raw = serde_json::to_vec_pretty(&doc).unwrap();
    std::fs::write(dir.join("channels.json"), &raw).unwrap();
    std::fs::write(
        dir.join("SHA256SUMS"),
        format!("{:x}  channels.json\n", Sha256::digest(&raw)),
    )
    .unwrap();
    raw
}

#[test]
fn the_edges_and_the_widely_held_objects_make_one_table() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    let opened = load(dir.path()).unwrap();
    assert_eq!(opened.edges.columns.len(), COLUMNS.len());
    assert_eq!(opened.edges.rows.len(), 2);
    let first = &opened.edges.rows[0];
    assert_eq!(first[0], "same object");
    assert_eq!(first[2], "100");
    assert_eq!(first[9], "0xffff888000010000");
    assert!(first[12].contains("has the same object open as"));
    let wide = &opened.edges.rows[1];
    assert_eq!(wide[0], "widely held");
    assert_eq!(wide[11], "17 processes");
    assert_eq!(opened.image_unchanged, Some(true));
    assert_eq!(
        opened.without_edges,
        "1 of 3 processes with open files are in no edge"
    );
    assert!(opened
        .parts
        .contains(&"binder: not read: binder field binder_ref.node missing, 0 edges".to_string()));
}

#[test]
fn the_filter_keeps_rows_with_the_text_in_any_column() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    let opened = load(dir.path()).unwrap();
    assert_eq!(filter(&opened.edges, "READER"), vec![0]);
    assert_eq!(filter(&opened.edges, "roboto"), vec![1]);
    assert_eq!(filter(&opened.edges, ""), vec![0, 1]);
}

#[test]
fn a_changed_channels_json_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut raw = folder(dir.path(), FORMAT);
    raw.push(b' ');
    std::fs::write(dir.path().join("channels.json"), &raw).unwrap();
    let error = load(dir.path()).unwrap_err();
    assert!(error.contains("does not match its SHA-256"), "{error}");
}

#[test]
fn another_format_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), "unbreakableforensics-channels/0");
    let error = load(dir.path()).unwrap_err();
    assert!(
        error.contains("not unbreakableforensics-channels/1"),
        "{error}"
    );
}

#[test]
fn a_folder_without_sums_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    std::fs::remove_file(dir.path().join("SHA256SUMS")).unwrap();
    assert!(load(dir.path()).is_err());
}

#[test]
fn the_experimental_label_the_trust_mark_and_the_guard_note_are_read_for_the_page() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    let opened = load(dir.path()).unwrap();
    assert_eq!(opened.warnings.len(), 2);
    assert!(opened.warnings[0].contains("experimental"));
    assert!(opened.warnings[1].starts_with("Capture trust"));
    assert_eq!(opened.notes, vec!["2 names withheld: they look like PC data."]);
}
