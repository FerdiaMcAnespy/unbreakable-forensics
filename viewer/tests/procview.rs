//! The per-process page's model (procview.rs) and the format 7 bundle columns it reads.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use ufviewer::bundle::{Bundle, HiddenProcessRow, IndicatorMatch, OpenFile, Process};
use ufviewer::procview::{self, ChainLink, IndicatorState};

fn process(pid: i64, ppid: Option<i64>, name: &str) -> Process {
    Process {
        pid: Some(pid),
        ppid,
        name: name.to_string(),
        ..Process::default()
    }
}

#[test]
fn chain_links_give_each_pid_and_keep_the_reason_at_the_end() {
    let links =
        procview::chain_links("950 > 4000 (not in the process list; its parents are unknown)");
    assert_eq!(
        links,
        vec![
            ChainLink {
                pid: Some(950),
                text: "950".into()
            },
            ChainLink {
                pid: None,
                text: "4000 (not in the process list; its parents are unknown)".into()
            },
        ]
    );
    assert!(procview::chain_links("").is_empty());
}

#[test]
fn a_chain_built_from_ppid_stops_at_init_and_kthreadd() {
    let all = vec![
        process(0, Some(0), "swapper/0"),
        process(1, Some(0), "init"),
        process(2, Some(0), "kthreadd"),
        process(700, Some(1), "zygote64"),
        process(4242, Some(700), "app"),
        process(50, Some(2), "kworker"),
    ];
    let chains: Vec<String> = all
        .iter()
        .map(|p| procview::chain_from_ppid(p, &all))
        .collect();
    assert_eq!(
        chains,
        [procview::CHAIN_FIRST, "0", "0", "1", "700 > 1", "2"]
    );
}

#[test]
fn a_chain_built_from_ppid_names_a_loop_a_missing_parent_and_an_unread_one() {
    let all = vec![
        process(900, Some(901), "a"),
        process(901, Some(900), "b"),
        process(950, Some(4000), "orphan"),
        process(960, None, "unread"),
    ];
    assert_eq!(
        procview::chain_from_ppid(&all[0], &all),
        "901 > loop (back to 900)"
    );
    assert_eq!(
        procview::chain_from_ppid(&all[2], &all),
        "4000 (not in the process list; its parents are unknown)"
    );
    assert_eq!(
        procview::chain_from_ppid(&all[3], &all),
        procview::CHAIN_NOT_READ
    );
}

#[test]
fn the_bundle_chain_is_used_when_there_is_one() {
    let mut p = process(4242, Some(702), "app");
    p.parent_chain = "700 > 1".into();
    assert_eq!(procview::chain_of(&p, std::slice::from_ref(&p)), "700 > 1");
}

fn recorded(age: Option<f64>, start: Option<f64>, basis: &str) -> Process {
    Process {
        pid: Some(4242),
        per_process: true,
        start_seconds: start,
        age_seconds: age,
        uptime_basis: basis.into(),
        ..Process::default()
    }
}

#[test]
fn the_age_is_shown_with_its_basis() {
    let clock = "phone clock: time since boot read just before the capture (acquisition.json)";
    let p = recorded(Some(7000.0), Some(200.5), clock);
    assert_eq!(
        procview::age_text(&p),
        format!("1 h 56 min (basis: {clock})")
    );
    let bound = "lower bound: counted from the newest process start in the RAM map";
    let p = recorded(Some(3600.0), Some(100.0), bound);
    assert_eq!(
        procview::age_text(&p),
        format!("at least 1 h 0 min (basis: {bound})")
    );
    assert_eq!(
        procview::start_text(&p),
        "100.0 s after boot (1 min 40 s after boot)"
    );
}

#[test]
fn an_unknown_age_says_why_and_an_old_bundle_says_it_was_not_recorded() {
    let unknown = "unknown: no time since boot at the capture";
    let p = recorded(None, Some(10.0), unknown);
    assert_eq!(
        procview::age_text(&p),
        format!("unknown (basis: {unknown})")
    );
    let p = recorded(None, None, unknown);
    assert_eq!(procview::age_text(&p), "unknown (start time not read)");
    assert_eq!(procview::start_text(&p), "unknown (start time not read)");
    let old = process(4242, Some(1), "app");
    assert_eq!(procview::age_text(&old), procview::NOT_RECORDED);
    assert_eq!(procview::exe_text(&old), procview::NOT_RECORDED);
    assert_eq!(procview::package_text(&old), procview::NOT_RECORDED);
}

#[test]
fn the_package_is_always_labelled_as_a_guess_from_the_name() {
    let mut p = recorded(None, None, "");
    p.package_guess = "com.android.chrome".into();
    assert_eq!(
        procview::package_text(&p),
        "com.android.chrome (guessed from the name)"
    );
    p.package_guess.clear();
    assert!(procview::package_text(&p).starts_with("none (guessed from the name"));
}

#[test]
fn no_detail_line_is_ever_blank() {
    for p in [
        Process::default(),
        Process {
            per_process: true,
            ..Process::default()
        },
    ] {
        for (label, value) in procview::detail_lines(&p) {
            assert!(!value.trim().is_empty(), "{label} is blank");
        }
    }
    let p = Process {
        per_process: true,
        exe_path: "not read (kernel thread: it has no memory of its own)".into(),
        ..Process::default()
    };
    let lines = procview::detail_lines(&p);
    let exe = lines.iter().find(|(l, _)| *l == "Started from").unwrap();
    assert_eq!(
        exe.1,
        "not read (kernel thread: it has no memory of its own)"
    );
}

#[test]
fn open_files_are_listed_or_counted_and_unknown_is_not_zero() {
    let files = vec![
        OpenFile {
            pid: Some(4242),
            fd: Some(9),
            kind: "file".into(),
            name: "/b".into(),
        },
        OpenFile {
            pid: Some(4242),
            fd: Some(3),
            kind: "file".into(),
            name: "/a".into(),
        },
        OpenFile {
            pid: Some(5),
            fd: Some(1),
            kind: "pipe".into(),
            name: "pipe".into(),
        },
    ];
    let listed = procview::open_files_of(4242, &files);
    assert_eq!(
        listed.iter().map(|f| f.fd).collect::<Vec<_>>(),
        [Some(3), Some(9)]
    );
    let mut p = recorded(None, None, "");
    p.open_file_count = Some(3);
    assert_eq!(
        procview::open_files_text(&p, 2, true),
        "3 (listed below: 2; the others were hidden as possible data from the PC)"
    );
    assert_eq!(
        procview::open_files_text(&p, 0, false),
        "3 (count only: this run has no open-files.csv list)"
    );
    p.open_file_count = None;
    assert_eq!(
        procview::open_files_text(&p, 0, false),
        "unknown (not recorded)"
    );
}

#[test]
fn a_hidden_process_row_reads_as_one_line() {
    let row = HiddenProcessRow {
        pid: Some(6001),
        kind: "in the task list but not in the PID table".into(),
        indicator: "yes".into(),
        comm: "x".into(),
        detail: "synthetic row".into(),
        timing: String::new(),
    };
    assert_eq!(
        procview::hidden_line(&row),
        "in the task list but not in the PID table (indicator): synthetic row"
    );
    assert_eq!(
        procview::hidden_of(6001, std::slice::from_ref(&row)).len(),
        1
    );
    assert!(procview::hidden_of(1, &[row]).is_empty());
}

// ---- bundles made by the Python tool ----------------------------------------------------------------

fn python() -> Option<String> {
    std::env::var("UF_PYTHON").ok()
}

fn make_rich(out: &std::path::Path) -> PathBuf {
    make_rich_with(out, &[])
}

fn make_rich_with(out: &std::path::Path, extra: &[&str]) -> PathBuf {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("make_fixture.py");
    let made = Command::new(python().unwrap())
        .arg(&script)
        .arg(out)
        .arg("--rich")
        .args(extra)
        .output()
        .unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    PathBuf::from(
        String::from_utf8(made.stdout)
            .unwrap()
            .lines()
            .next()
            .unwrap(),
    )
}

fn fixture_needed() -> bool {
    if python().is_some() {
        return true;
    }
    assert!(
        std::env::var("UF_REQUIRE_FIXTURE").is_err(),
        "UF_PYTHON is needed for the shared fixture"
    );
    eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
    false
}

#[test]
fn a_format_7_bundle_has_the_per_process_columns_open_files_and_hidden_rows() {
    if !fixture_needed() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let b = Bundle::open(&make_rich(&dir.path().join("rich"))).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/12");
    let procs = b.processes();
    let keyboard = procs.iter().find(|p| p.pid == Some(4242)).unwrap();
    assert!(keyboard.per_process);
    assert_eq!(keyboard.parent_chain, "700 > 1");
    assert_eq!(keyboard.exe_path, "/system/bin/app_process64");
    assert_eq!(keyboard.start_seconds, Some(61.0));
    assert_eq!(keyboard.package_guess, "com.samsung.android.honeyboard");
    assert_eq!(keyboard.open_file_count, Some(4));
    assert!(keyboard.uptime_basis.starts_with("lower bound"));
    assert_eq!(keyboard.age_seconds, Some(7239.0));
    let kthreadd = procs.iter().find(|p| p.pid == Some(2)).unwrap();
    assert!(kthreadd.exe_path.starts_with("not read"));
    assert_eq!(kthreadd.package_guess, "");
    let files = b.open_files();
    assert_eq!(procview::open_files_of(4242, &files).len(), 4);
    let hidden = b.hidden_process_rows();
    assert_eq!(hidden.len(), 1);
    assert_eq!(hidden[0].pid, Some(6001));
    assert_eq!(hidden[0].indicator, "yes");
}

#[test]
fn a_format_6_bundle_still_opens_and_its_processes_say_not_recorded() {
    if !fixture_needed() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = make_rich(&dir.path().join("rich"));
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE old_processes (pid INTEGER, ppid INTEGER, name TEXT, uid INTEGER, state TEXT,
                 threads INTEGER, kernel_thread TEXT, source TEXT);
             INSERT INTO old_processes SELECT pid, ppid, name, uid, state, threads, kernel_thread, source
                 FROM processes;
             DROP TABLE processes;
             ALTER TABLE old_processes RENAME TO processes;
             DROP TABLE open_files;
             DROP TABLE hidden_process_rows;
             UPDATE meta SET value = 'unbreakableforensics-viewer/6' WHERE key = 'format';",
        )
        .unwrap();
    }
    let b = Bundle::open(&path).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/6");
    let procs = b.processes();
    assert_eq!(procs.len(), 6);
    let keyboard = procs.iter().find(|p| p.pid == Some(4242)).unwrap();
    assert!(!keyboard.per_process);
    assert_eq!(keyboard.threads, Some(31));
    assert!(keyboard.parent_chain.is_empty());
    assert_eq!(procview::chain_of(keyboard, &procs), "700 > 1");
    assert_eq!(procview::exe_text(keyboard), procview::NOT_RECORDED);
    assert_eq!(
        procview::open_files_text(keyboard, 0, false),
        procview::NOT_RECORDED
    );
    assert!(b.open_files().is_empty());
    assert!(b.hidden_process_rows().is_empty());
}

// ---- Indicator file hits (bundle format 9) -------------------------------------------------------

fn meta_of(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn hit(pid: i64, origin: &str) -> IndicatorMatch {
    IndicatorMatch {
        pid: Some(pid),
        process: "com.invented.app".into(),
        kind: "domain-name:value".into(),
        value: "invented.example".into(),
        basis: "exact host".into(),
        where_found: "memory (single-byte text)".into(),
        matched_text: "invented.example".into(),
        collections: "Invented family".into(),
        origin: origin.into(),
        ..IndicatorMatch::default()
    }
}

#[test]
fn a_format_9_bundle_holds_the_hits_and_the_page_finds_those_of_one_process() {
    if !fixture_needed() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let b = Bundle::open(&make_rich_with(&dir.path().join("rich"), &["--indicators"])).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/12");
    let all = b.indicator_matches();
    assert_eq!(all.len(), 3);
    let honeyboard = procview::indicator_matches_of(4242, &all);
    assert_eq!(honeyboard.len(), 2);
    assert!(honeyboard
        .iter()
        .any(|m| m.kind == "app:id" && m.origin == "ram-map"));
    let text = honeyboard
        .iter()
        .find(|m| m.origin == "app-memory")
        .unwrap();
    assert_eq!(text.value, "invented.example");
    assert_eq!(text.region, "[anon:dalvik-main space]");
    let chrome = procview::indicator_matches_of(5150, &all);
    assert_eq!(chrome.len(), 1);
    assert!(chrome[0].note.contains("by name only"));
    assert!(procview::indicator_matches_of(1, &all).is_empty());
    assert_eq!(procview::indicator_state(&b.meta), IndicatorState::Given);
}

#[test]
fn a_hit_line_names_the_kind_the_value_how_it_matched_and_who_listed_it() {
    let line = procview::indicator_match_line(&hit(7, "app-memory"));
    assert!(line.starts_with("domain-name:value: invented.example (exact host; memory"));
    assert!(line.contains("matched text invented.example"));
    assert!(line.contains("listed under Invented family"));
    let mut name_only = hit(7, "ram-map");
    name_only.collections = String::new();
    name_only.note = "by name only; a process chooses its own name".into();
    let line = procview::indicator_match_line(&name_only);
    assert!(line.contains("no collection named"));
    assert!(line.ends_with("by name only; a process chooses its own name"));
}

#[test]
fn the_hit_wording_says_not_proof_and_a_text_hit_adds_the_memory_note() {
    let records = procview::indicator_hit_wording(&[hit(7, "ram-map")]);
    assert_eq!(records, vec![procview::HIT_NOTE]);
    assert!(procview::HIT_NOTE.starts_with("An indicator to investigate, not proof."));
    let text = procview::indicator_hit_wording(&[hit(7, "ram-map"), hit(7, "app-memory")]);
    assert_eq!(text, vec![procview::HIT_NOTE, procview::HIT_TEXT_NOTE]);
    assert!(procview::HIT_TEXT_NOTE.contains("does not show who wrote them"));
}

#[test]
fn a_bundle_without_an_indicator_file_says_so_plainly_and_shows_no_limits() {
    let meta = meta_of(&[("indicator_state", "no indicator file given")]);
    let state = procview::indicator_state(&meta);
    assert_eq!(state, IndicatorState::NoFile);
    let line = procview::indicator_status_line(state, 0).unwrap();
    assert!(line.starts_with("No indicator file was given for this run"));
    assert!(line.contains("not a clean result and not a no-hit result"));
    assert!(procview::indicator_limits(&meta).is_empty());
}

#[test]
fn a_run_whose_indicator_file_could_not_be_read_is_not_a_no_hit() {
    let meta = meta_of(&[(
        "indicator_state",
        "indicator file given but none could be read",
    )]);
    let state = procview::indicator_state(&meta);
    assert_eq!(state, IndicatorState::Unreadable);
    assert_eq!(
        procview::indicator_status_line(state, 0),
        Some(procview::INDICATOR_UNREADABLE)
    );
}

#[test]
fn a_process_with_no_hit_in_a_run_with_a_file_is_not_called_clean() {
    let meta = meta_of(&[("indicator_state", "indicator file given")]);
    let state = procview::indicator_state(&meta);
    let line = procview::indicator_status_line(state, 0).unwrap();
    assert!(line.contains("not a clean result"));
    assert!(line.contains("zram is not decompressed"));
    assert_eq!(procview::indicator_status_line(state, 2), None);
}

#[test]
fn the_limits_text_is_the_bundles_own_or_the_two_fixed_sentences() {
    let own = meta_of(&[
        ("indicator_state", "indicator file given"),
        ("indicator_limits", "first limit\nsecond limit\n"),
        ("indicator_kinds_not_checked", "app:cert.sha1: not decoded"),
    ]);
    assert_eq!(
        procview::indicator_limits(&own),
        vec!["first limit".to_string(), "second limit".to_string()]
    );
    assert_eq!(
        procview::indicator_kinds_not_checked(&own),
        vec!["app:cert.sha1: not decoded".to_string()]
    );
    let bare = meta_of(&[("indicator_state", "indicator file given")]);
    let fixed = procview::indicator_limits(&bare);
    assert_eq!(fixed.len(), 2);
    assert!(fixed[0].contains("zram is not decompressed"));
    assert!(fixed[1].contains("is a gap"));
}

#[test]
fn a_format_9_fixture_carries_the_limits_and_the_kinds_not_checked() {
    if !fixture_needed() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let b = Bundle::open(&make_rich_with(&dir.path().join("rich"), &["--indicators"])).unwrap();
    let limits = procview::indicator_limits(&b.meta);
    assert!(limits
        .iter()
        .any(|l| l.contains("zram is not decompressed")));
    assert!(limits.iter().any(|l| l.contains("is a gap")));
    let kinds = procview::indicator_kinds_not_checked(&b.meta);
    assert!(kinds.iter().any(|k| k.starts_with("file:hashes.sha256")));
    assert!(!kinds.iter().any(|k| k.starts_with("domain-name:value")));
}

#[test]
fn a_format_9_bundle_made_without_an_indicator_file_says_so() {
    if !fixture_needed() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let b = Bundle::open(&make_rich(&dir.path().join("rich"))).unwrap();
    assert!(b.indicator_matches().is_empty());
    assert_eq!(procview::indicator_state(&b.meta), IndicatorState::NoFile);
    assert_eq!(b.meta["indicator_state"], "no indicator file given");
}

#[test]
fn a_format_8_bundle_still_opens_and_has_no_indicator_results() {
    if !fixture_needed() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let path = make_rich_with(&dir.path().join("rich"), &["--indicators"]);
    {
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(
            "DROP TABLE indicator_matches;
             DELETE FROM meta WHERE key LIKE 'indicator%';
             UPDATE meta SET value = 'unbreakableforensics-viewer/8' WHERE key = 'format';",
        )
        .unwrap();
    }
    let b = Bundle::open(&path).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/8");
    assert!(b.indicator_matches().is_empty());
    let state = procview::indicator_state(&b.meta);
    assert_eq!(state, IndicatorState::NotRecorded);
    let line = procview::indicator_status_line(state, 0).unwrap();
    assert!(line.contains("made before format 9"));
    assert!(line.contains("not a clean result"));
    assert!(procview::indicator_limits(&b.meta).is_empty());
    assert_eq!(b.processes().len(), 6);
}
