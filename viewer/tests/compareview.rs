//! The Compare runs page's logic: a hand-built compare-runs folder. Synthetic data only.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use ufviewer::compareview::{filter, load, parse, FORMAT};

fn folder(dir: &Path, format: &str) {
    let doc = json!({
        "format": format, "tool": "unbreakableforensics test",
        "wording": "Each row is a difference between two readings.",
        "first": {"folder": "run-a", "checked_against": "SHA256SUMS", "read_first": [],
                  "capture_trust": {"state": "agree", "disagreeing": [], "marked_results": []}},
        "second": {"folder": "run-b", "checked_against": "SHA256SUMS",
                   "read_first": ["This kernel's results are experimental: synthetic."],
                   "capture_trust": {"state": "disagree", "disagreeing": ["task_list_and_pid_table"],
                                     "marked_results": ["hidden_processes", "processes"]}},
        "run_record": [{"field": "kernel build (banner)", "state": "same"},
                       {"field": "phone identity", "state": "not recorded"}],
        "notes": ["No phone identity is recorded for both runs."],
        "tables": [{"table": "processes", "state": "compared", "differences": 1},
                   {"table": "channels", "state": "not in either run", "differences": 0}],
        "differences": [
            {"table": "processes", "key": "pid=12 name=app.three start_seconds=1.0",
             "difference": "only in the second reading", "field": "", "first": "", "second": ""},
            {"table": "code pages", "key": "pid=10 process=app.one", "difference": "read differently",
             "field": "state", "first": "differs from the file", "second": "matches the file"}]
    });
    let raw = serde_json::to_vec_pretty(&doc).unwrap();
    std::fs::write(dir.join("compare.json"), &raw).unwrap();
    std::fs::write(dir.join("differences.csv"), b"table,key\n").unwrap();
    let sums = format!(
        "{:x}  compare.json\n{:x}  differences.csv\n",
        Sha256::digest(&raw),
        Sha256::digest(b"table,key\n")
    );
    std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
}

#[test]
fn the_differences_come_from_compare_json_once_every_file_matches_its_sum() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    let c = load(dir.path()).unwrap();
    assert_eq!(c.first, "run-a (SHA256SUMS)");
    assert_eq!(c.rows.len(), 2);
    assert_eq!(c.rows[1].field, "state");
    assert_eq!(c.rows[1].second, "matches the file");
    assert_eq!(
        c.record[1],
        ("phone identity".to_string(), "not recorded".to_string())
    );
    assert_eq!(c.tables[0].2, 1);
    assert_eq!(c.notes.len(), 1);
}

#[test]
fn the_filter_matches_any_column_in_any_case() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    let c = load(dir.path()).unwrap();
    assert_eq!(filter(&c.rows, "APP.THREE"), vec![0]);
    assert_eq!(filter(&c.rows, "matches the file"), vec![1]);
    assert_eq!(filter(&c.rows, "  "), vec![0, 1]);
    assert!(filter(&c.rows, "nothing like this").is_empty());
}

#[test]
fn a_changed_or_unknown_file_or_another_format_refuses_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    std::fs::write(dir.path().join("differences.csv"), b"changed\n").unwrap();
    assert!(load(dir.path())
        .unwrap_err()
        .contains("differences.csv does not match"));

    let other = tempfile::tempdir().unwrap();
    folder(other.path(), "something-else/1");
    assert!(load(other.path())
        .unwrap_err()
        .contains("not unbreakableforensics-compare/1"));

    let extra = tempfile::tempdir().unwrap();
    folder(extra.path(), FORMAT);
    let mut sums = std::fs::read_to_string(extra.path().join("SHA256SUMS")).unwrap();
    sums.push_str(&format!("{:x}  ../outside.txt\n", Sha256::digest(b"x")));
    std::fs::write(extra.path().join("SHA256SUMS"), sums).unwrap();
    assert!(load(extra.path())
        .unwrap_err()
        .contains("not a compare file"));

    let missing = tempfile::tempdir().unwrap();
    assert!(load(missing.path()).is_err());
}

#[test]
fn an_empty_comparison_has_no_rows() {
    let doc = json!({"format": FORMAT, "differences": []});
    let c = parse(&serde_json::to_vec(&doc).unwrap()).unwrap();
    assert!(c.rows.is_empty());
    assert!(filter(&c.rows, "").is_empty());
}

#[test]
fn each_runs_warnings_and_capture_trust_are_lines_for_the_page() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    let c = load(dir.path()).unwrap();
    assert_eq!(
        c.read_first,
        vec![
            "First run: capture trust: agree".to_string(),
            "Second run: This kernel's results are experimental: synthetic.".to_string(),
            "Second run: capture trust: disagree (task_list_and_pid_table); results carrying the \
             mark: hidden_processes, processes"
                .to_string(),
        ]
    );
    let old = parse(br#"{"format": "unbreakableforensics-compare/1", "first": {}, "second": {}}"#).unwrap();
    assert_eq!(old.read_first[0], "First run: no run status is recorded");
    assert_eq!(old.read_first[1], "First run: capture trust: not recorded");
}
