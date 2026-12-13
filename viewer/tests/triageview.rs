//! The Process triage page's logic: a hand-built reverse-process folder. Synthetic data only.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use ufviewer::triageview::{filter, load, FORMAT};

fn folder(dir: &Path, format: &str) {
    let doc = json!({
        "format": format, "tool": "unbreakableforensics test",
        "capture_kind": {"kind": "emulator", "basis": "the device reported ro.kernel.qemu = 1 at capture"},
        "export": {"folder": "18-process-export", "process": {"pid": 4242, "name": "com.example.app"},
                   "source": {"image": "memory.lime"}},
        "objects": [{"address": "0x7a1c000000", "kind": "ELF", "state": "read", "detail": "libexample.so"},
                    {"address": "0x10000000", "kind": "DEX", "state": "read", "detail": "classes.dex"}],
        "sensitive_apis": [{"object": "0x10000000", "family": "SMS", "class": "android.telephony.SmsManager",
                            "member": "sendTextMessage", "basis": "method reference", "wording": "references",
                            "reference": "yes", "checked": "name only"}],
        "references": [], "strings": [{"object": "0x10000000", "string": "https://example.invalid/x"}],
        "indicator_hits": [],
        "not_analysed": [{"what": "0x30000000", "reason": "container_not_supported: VDEX"}],
        "not_analysed_note": "Nothing can be concluded from the absence of rows",
        "notes": ["first note"],
        "wording": "every row is an indicator to investigate; a reference is not a call"
    });
    let raw = serde_json::to_vec_pretty(&doc).unwrap();
    std::fs::write(dir.join("triage.json"), &raw).unwrap();
    std::fs::write(dir.join("objects.csv"), b"address,kind,state,detail\n").unwrap();
    let sums = format!(
        "{:x}  objects.csv\n{:x}  triage.json\n",
        Sha256::digest(b"address,kind,state,detail\n"),
        Sha256::digest(&raw)
    );
    std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
}

#[test]
fn the_tables_come_from_triage_json_once_every_file_matches_its_sum() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    let t = load(dir.path()).unwrap();
    assert_eq!(t.process, "PID 4242 com.example.app");
    assert_eq!(t.export, "18-process-export");
    assert_eq!(t.source, "memory.lime");
    assert_eq!(
        t.capture_kind,
        "emulator (the device reported ro.kernel.qemu = 1 at capture)"
    );
    assert!(t.wording.contains("indicator to investigate"));
    let titles: Vec<&str> = t.tables.iter().map(|x| x.title.as_str()).collect();
    assert_eq!(titles[0], "Code objects");
    assert_eq!(*titles.last().unwrap(), "Not analysed");
    assert_eq!(t.tables[0].rows.len(), 2);
    assert_eq!(t.tables[1].rows[0][3], "sendTextMessage");
    assert_eq!(t.tables[5].rows[0][1], "container_not_supported: VDEX");
    assert_eq!(filter(&t.tables[0], "ELF"), vec![0]);
    assert_eq!(filter(&t.tables[0], "  "), vec![0, 1]);
    assert_eq!(filter(&t.tables[0], "classes.DEX"), vec![1]);
}

#[test]
fn a_changed_file_or_another_format_refuses_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    std::fs::write(dir.path().join("objects.csv"), b"changed\n").unwrap();
    assert!(load(dir.path())
        .unwrap_err()
        .contains("objects.csv does not match"));

    let other = tempfile::tempdir().unwrap();
    folder(other.path(), "something-else/1");
    assert!(load(other.path())
        .unwrap_err()
        .contains("not unbreakableforensics-reverse-triage/1"));
}

#[test]
fn an_unlisted_file_or_a_missing_triage_json_refuses_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path(), FORMAT);
    std::fs::write(dir.path().join("strings.csv"), b"object,string\n").unwrap();
    assert!(load(dir.path())
        .unwrap_err()
        .contains("strings.csv is not listed"));

    let gone = tempfile::tempdir().unwrap();
    folder(gone.path(), FORMAT);
    std::fs::remove_file(gone.path().join("triage.json")).unwrap();
    assert!(load(gone.path())
        .unwrap_err()
        .contains("triage.json is listed in SHA256SUMS but missing"));
}

/// A job folder as `reverse-handover` leaves it after a Ghidra run, with its SHA256SUMS.
fn job_folder(dir: &Path, with_ghidra: bool) {
    std::fs::create_dir_all(dir.join("output")).unwrap();
    let job = json!({
        "format": ufviewer::triageview::JOB_FORMAT, "state": "finished",
        "tool": {"name": "ghidra", "version": "12.2", "sha256": "ab".repeat(32)},
        "input": {"file": "input/elf-0000007a1c000000.bin", "bytes": 4096, "sha256": "cd".repeat(32),
                  "object": "0x7a1c000000", "kind": "ELF", "unchanged": true},
        "started_utc": "2026-12-10T10:00:00Z", "ended_utc": "2026-12-10T10:05:00Z", "exit_code": 0,
        "results": {"state": "read"}, "image_sha256": "ef".repeat(32)
    });
    let mut files = vec![("job.json", serde_json::to_vec_pretty(&job).unwrap())];
    if with_ghidra {
        let ghidra = json!({
            "format": ufviewer::triageview::GHIDRA_FORMAT,
            "functions": [{"entry": "7a1c000100", "name": "FUN_7a1c000100", "bytes": 64}],
            "imports": [{"name": "open", "library": "libc.so"}],
            "strings": [],
            "api_names": [{"name": "sendTextMessage", "string_at": "7a1c000800",
                           "referenced_from": ["7a1c000110", "7a1c000120"]}],
            "api_names_basis": "a defined string holding the name; not a call",
            "truncated": false, "cancelled": false
        });
        files.push((
            "output/ghidra.json",
            serde_json::to_vec_pretty(&ghidra).unwrap(),
        ));
    }
    let mut sums = String::new();
    for (name, bytes) in &files {
        std::fs::write(dir.join(name), bytes).unwrap();
        sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(bytes)));
    }
    std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
}

#[test]
fn a_job_beside_its_object_shows_the_record_and_ghidras_results() {
    let root = tempfile::tempdir().unwrap();
    let triage = root.path().join("19-reverse-process");
    std::fs::create_dir_all(&triage).unwrap();
    job_folder(
        &root
            .path()
            .join("jobs")
            .join("ghidra-0x7a1c000000-1765360000"),
        true,
    );
    job_folder(
        &root
            .path()
            .join("jobs")
            .join("ghidra-0x10000000-1765360000"),
        true,
    );
    let jobs = ufviewer::triageview::jobs_for(&triage, "0x7a1c000000");
    assert_eq!(jobs.len(), 1);
    let job = jobs[0].1.as_ref().unwrap();
    assert_eq!(job.folder, "ghidra-0x7a1c000000-1765360000");
    let record: std::collections::BTreeMap<_, _> = job.record.iter().cloned().collect();
    assert_eq!(record["Tool"], "ghidra");
    assert_eq!(record["Object"], "0x7a1c000000");
    assert_eq!(record["Input unchanged after the run"], "true");
    assert_eq!(record["Exit code"], "0");
    let titles: Vec<&str> = job.results.iter().map(|t| t.title.as_str()).collect();
    assert_eq!(titles, ["Functions", "Imports", "API names in strings"]);
    assert_eq!(
        job.results[0].rows[0],
        ["7a1c000100", "FUN_7a1c000100", "64"]
    );
    assert_eq!(job.results[2].rows[0][2], "7a1c000110 7a1c000120");
    assert!(job.notes.iter().any(|n| n.contains("not a call")));
}

#[test]
fn a_changed_job_is_refused_and_a_job_without_ghidra_json_says_so() {
    let root = tempfile::tempdir().unwrap();
    let changed = root.path().join("jobs").join("ghidra-0x7a1c000000-1");
    job_folder(&changed, true);
    std::fs::write(changed.join("output").join("ghidra.json"), b"{}").unwrap();
    let job = ufviewer::triageview::load_job(&changed).unwrap();
    assert!(job.results.is_empty());
    assert!(job.notes[0].contains("does not match its SHA-256"));
    std::fs::write(changed.join("job.json"), b"{}").unwrap();
    assert!(ufviewer::triageview::load_job(&changed)
        .unwrap_err()
        .contains("job.json does not match"));

    let jadx = root.path().join("jobs").join("jadx-0x10000000-1");
    job_folder(&jadx, false);
    let job = ufviewer::triageview::load_job(&jadx).unwrap();
    assert_eq!(job.notes, ["No output/ghidra.json in this job folder."]);
    assert!(ufviewer::triageview::jobs_for(&root.path().join("none"), "0x99").is_empty());
}
