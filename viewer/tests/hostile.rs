//! Hostile-input tests for the bundle reader and the LiME header reader. Synthetic data only.

use rusqlite::Connection;
use sha2::{Digest, Sha256};
use std::path::Path;
use ufviewer::bundle::{
    parse_address, Bundle, CodePageRow, Finding, KernelTextRow, PageRun, PhoneRecord,
};
use ufviewer::image::{parse_lime, Image, LIME_MAGIC, MAX_RANGES};
use ufviewer::{
    codeview, compareview, disasm, export, hex, hookview, ipcview, kcode, memview, model, pageview,
    passwords, search, signatures, tags, triageview,
};

fn lime_header(start: u64, end: u64) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&LIME_MAGIC.to_le_bytes());
    h.extend_from_slice(&1u32.to_le_bytes());
    h.extend_from_slice(&start.to_le_bytes());
    h.extend_from_slice(&end.to_le_bytes());
    h.extend_from_slice(&[0u8; 8]);
    h
}

fn refusal(path: &Path) -> String {
    match Bundle::open(path) {
        Ok(_) => panic!("the bundle should have been refused"),
        Err(message) => message,
    }
}

fn sqlite_with_meta(path: &Path, format: Option<&str>) {
    let db = Connection::open(path).unwrap();
    db.execute("CREATE TABLE meta (key TEXT, value TEXT)", [])
        .unwrap();
    if let Some(format) = format {
        db.execute("INSERT INTO meta VALUES ('format', ?1)", [format])
            .unwrap();
    }
}

#[test]
fn an_empty_bundle_file_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    std::fs::write(&path, b"").unwrap();
    assert!(refusal(&path).contains("not a viewer bundle"));
}

#[test]
fn a_file_that_is_not_sqlite_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    std::fs::write(&path, vec![0xA5u8; 4096]).unwrap();
    assert!(!refusal(&path).is_empty());
}

#[test]
fn a_missing_bundle_file_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    assert!(refusal(&dir.path().join("none.sqlite")).contains("cannot open"));
}

#[test]
fn a_bundle_cut_short_is_refused_or_reads_as_empty() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, Some("unbreakableforensics-viewer/8"));
    let whole = std::fs::read(&path).unwrap();
    for cut in [0usize, 1, 15, 99, 100, 101, whole.len() / 2] {
        let cut_path = dir.path().join(format!("cut-{cut}.sqlite"));
        std::fs::write(&cut_path, &whole[..cut]).unwrap();
        if let Ok(bundle) = Bundle::open(&cut_path) {
            assert!(bundle.processes().is_empty());
        }
    }
}

#[test]
fn a_bundle_without_a_meta_table_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    Connection::open(&path)
        .unwrap()
        .execute("CREATE TABLE other (a TEXT)", [])
        .unwrap();
    assert!(refusal(&path).contains("not a viewer bundle"));
}

#[test]
fn a_bundle_with_no_format_row_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, None);
    assert!(refusal(&path).contains("is not one this viewer reads"));
}

#[test]
fn a_bundle_of_an_unknown_format_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, Some("unbreakableforensics-viewer/999999999999"));
    assert!(refusal(&path).contains("is not one this viewer reads"));
}

#[test]
fn a_bundle_with_every_table_missing_reads_as_empty_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, Some("unbreakableforensics-viewer/8"));
    let bundle = Bundle::open(&path).unwrap();
    assert!(bundle.findings().is_err());
    assert!(bundle.processes().is_empty());
    assert!(bundle.open_files().is_empty());
    assert!(bundle.kernel_checks().is_empty());
    assert!(bundle.kernel_text_rows().is_empty());
    assert!(bundle.regions().is_empty());
    assert!(bundle.page_runs().is_empty());
    assert!(bundle.sources().is_empty());
    assert!(bundle.phone_records().is_empty());
    assert!(bundle.links().is_empty());
    assert!(bundle.locations().is_empty());
    assert!(bundle.page_run_at(u64::MAX).is_none());
}

#[test]
fn an_address_that_does_not_fit_64_bits_is_not_a_number() {
    assert_eq!(parse_address("0x1FFFFFFFFFFFFFFFF"), None);
    assert_eq!(parse_address("0x"), None);
    assert_eq!(parse_address("0x-1"), None);
    assert_eq!(parse_address(""), None);
    assert_eq!(parse_address("ffff"), None);
    assert_eq!(parse_address("0xFFFFFFFFFFFFFFFF"), Some(u64::MAX));
}

#[test]
fn a_lime_header_chain_that_is_empty_or_cut_short_does_not_panic() {
    assert!(parse_lime(&[]).0.is_empty());
    let header = lime_header(0x1000, 0x1fff);
    for cut in [1usize, 4, 31] {
        assert!(parse_lime(&header[..cut]).0.is_empty());
    }
}

#[test]
fn a_lime_range_with_no_data_after_its_header_does_not_panic() {
    let (ranges, warnings) = parse_lime(&lime_header(0, 0xfff));
    assert_eq!(warnings.len(), 1);
    assert!(ranges.len() <= 1);
}

#[test]
fn a_lime_range_that_covers_the_whole_address_space_does_not_panic() {
    let (ranges, warnings) = parse_lime(&lime_header(0, u64::MAX));
    assert!(ranges.len() <= 1);
    assert!(!warnings.is_empty());
}

#[test]
fn a_lime_range_that_ends_before_it_starts_is_named() {
    let (ranges, warnings) = parse_lime(&lime_header(0x2000, 0x1000));
    assert!(ranges.is_empty());
    assert!(warnings[0].contains("ends before it starts"));
}

#[test]
fn a_lime_range_far_past_the_end_of_the_file_is_cut_short() {
    let mut data = lime_header(0x1000, 0x1000 + (1 << 40));
    data.extend(vec![1u8; 64]);
    let (ranges, warnings) = parse_lime(&data);
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0].end, 0x1000 + 63);
    assert!(warnings[0].contains("cut short"));
}

#[test]
fn a_lime_image_with_more_ranges_than_the_limit_stops_at_the_limit_and_says_so() {
    let mut data = Vec::new();
    for i in 0..=MAX_RANGES as u64 {
        data.extend(lime_header(i * 0x1000, i * 0x1000));
        data.push(1);
    }
    let (ranges, warnings) = parse_lime(&data);
    assert_eq!(ranges.len(), MAX_RANGES);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("range limit reached"));
    assert!(warnings[0].contains(&MAX_RANGES.to_string()));
}

/// A file of `len` bytes made with `set_len`, so nothing is written to fill it.
fn file_of_length(path: &Path, len: u64) {
    std::fs::File::create(path).unwrap().set_len(len).unwrap();
}

#[test]
fn a_bundle_hash_file_larger_than_the_limit_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, Some("unbreakableforensics-viewer/8"));
    file_of_length(
        &dir.path().join("viewer.sqlite.sha256"),
        ufviewer::bundle::MAX_HASH_FILE + 1,
    );
    let message = Bundle::open(&path).unwrap().check_hash().unwrap_err();
    assert!(message.contains("viewer.sqlite.sha256"), "{message}");
    assert!(message.contains("limit"), "{message}");
}

#[test]
fn a_tags_file_larger_than_the_limit_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(tags::FILE_NAME);
    file_of_length(&path, tags::MAX_TAGS_FILE + 1);
    for message in [
        tags::load_labelled(&path).unwrap_err(),
        tags::load(&path).unwrap_err(),
    ] {
        assert!(message.contains(tags::FILE_NAME), "{message}");
        assert!(message.contains("limit"), "{message}");
    }
}

#[test]
fn a_kallsyms_file_larger_than_the_limit_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kallsyms");
    file_of_length(&path, export::MAX_KALLSYMS + 1);
    let message = export::read_kallsyms(&path).unwrap_err();
    assert!(message.contains("kallsyms"), "{message}");
    assert!(message.contains("limit"), "{message}");
}

// hostile values inside a bundle or a side folder. Hand-built bytes only.

fn page_run(first: u64, end: u64) -> PageRun {
    PageRun {
        first,
        end,
        class: "anon".into(),
        detail: "1 init".into(),
        memory_label: String::new(),
        pages: 1,
    }
}

/// A side folder holding one file and a SHA256SUMS that matches it.
fn summed_folder(dir: &Path, name: &str, bytes: &[u8]) {
    std::fs::write(dir.join(name), bytes).unwrap();
    let sums = format!("{:x}  {name}\n", Sha256::digest(bytes));
    std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
}

#[test]
fn a_date_with_text_that_is_not_ascii_is_not_a_date() {
    assert_eq!(model::parse_iso("2026-11-01T12:30:0\u{e9}"), None);
    assert_eq!(model::parse_iso("2026-11-01T12:30:\u{20ac}"), None);
    assert_eq!(model::parse_iso("2026-11-01T12:30:00+a\u{20ac}"), None);
    assert!(model::parse_iso("2026-11-01T12:30:00Z").is_some());
}

#[test]
fn hex_text_that_is_not_ascii_is_not_hex() {
    assert_eq!(hex::parse_hex_bytes("a\u{e9}1"), None);
    assert_eq!(hex::parse_hex_bytes("ff d8"), Some(vec![0xff, 0xd8]));
    let row = KernelTextRow {
        ram_hex: "a\u{e9}1".into(),
        clean_hex: "\u{20ac}\u{20ac}".into(),
        ..KernelTextRow::default()
    };
    assert!(kcode::side_by_side(&row).lines.is_empty());
}

#[test]
fn page_runs_at_the_top_of_the_address_space_do_not_overflow() {
    for runs in [
        [page_run(0xFFFF_FFFF_FFF0_0000, u64::MAX)],
        [page_run(0, u64::MAX)],
    ] {
        let sq = pageview::squares(&runs).unwrap();
        let s = pageview::summaries(&runs, &sq);
        assert_eq!(s.len(), sq.count);
        assert_eq!(sq.range(sq.count - 1).1, u64::MAX);
    }
    let info = pageview::page_info(&[], &[], u64::MAX - 100, 4096, None);
    let lines = pageview::page_lines(&info, 4096);
    assert!(lines[0].ends_with("to 0xffffffffffffffff"), "{}", lines[0]);
    let cells = pageview::cells(&[], u64::MAX - 8191, u64::MAX, 1 << 63);
    assert_eq!(cells.len(), 1);
}

#[test]
fn a_candidate_in_the_last_page_of_the_address_space_is_counted_in_it() {
    let rows = model::rows(vec![Finding {
        finder: "sms".into(),
        physical_address: Some(u64::MAX - 1),
        ..Finding::default()
    }]);
    let info = pageview::page_info(&[], &rows, u64::MAX - 4095, 4096, None);
    assert_eq!(info.candidates.len(), 1);
}

#[test]
fn byte_totals_stop_at_the_largest_number_instead_of_overflowing() {
    let runs = vec![page_run(0, 1 << 63); 600];
    let sq = pageview::squares(&runs).unwrap();
    let s = pageview::summaries(&runs, &sq);
    assert_eq!(s[0].classes["anon"], u64::MAX);
    assert_eq!(
        pageview::group_total(&s, "process 1 init"),
        (u64::MAX, sq.count)
    );
    let whole = [page_run(0, u64::MAX), page_run(0, u64::MAX)];
    assert_eq!(memview::groups(&whole, &[])[0].bytes, u64::MAX);
}

#[test]
fn a_treemap_of_two_groups_of_the_largest_size_is_cut_in_half() {
    let cells = memview::layout(&[u64::MAX, u64::MAX], [0.0, 0.0, 100.0, 50.0]);
    assert_eq!(cells, vec![[0.0, 0.0, 50.0, 50.0], [50.0, 0.0, 50.0, 50.0]]);
}

#[test]
fn a_square_of_too_many_pages_is_not_opened_page_by_page() {
    assert!(pageview::cells(&[], 0, 1 << 50, 4096).len() <= pageview::MAX_CELLS);
    assert!(pageview::too_many_pages(0, 1 << 50, 4096));
    assert!(!pageview::too_many_pages(0, 32 << 20, 4096));
}

#[test]
fn a_search_hit_at_the_end_of_the_address_space_shows_no_bytes() {
    assert_eq!(search::preview(&[0u8; 16], u64::MAX, 1, 48), "");
    let hit = search::Hit {
        offset: u64::MAX,
        len: 1,
    };
    assert_eq!(search::decoded(&[0u8; 16], hit, search::Mode::Ascii), "");
}

#[test]
fn a_hook_with_too_many_hops_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut hops = vec![serde_json::json!({"address": "0x1000"}); hookview::MAX_HOPS];
    let doc = serde_json::json!({"format": hookview::FORMAT, "hooks": [{"hops": hops}]});
    summed_folder(dir.path(), "hook.json", &serde_json::to_vec(&doc).unwrap());
    let folder = hookview::load(dir.path()).unwrap();
    assert_eq!(folder.hooks[0].hops.len(), hookview::MAX_HOPS);
    hops.resize(100, serde_json::json!({"address": "0x1000"}));
    let doc = serde_json::json!({"format": hookview::FORMAT, "hooks": [{"hops": hops}]});
    summed_folder(dir.path(), "hook.json", &serde_json::to_vec(&doc).unwrap());
    let refused = hookview::load(dir.path()).unwrap_err();
    assert!(refused.contains("100 hops"), "{refused}");
}

#[test]
fn a_kernel_code_row_with_more_hex_than_the_cap_is_cut_and_says_so() {
    let row = KernelTextRow {
        ram_hex: "1f2003d5".repeat(100_000),
        ..KernelTextRow::default()
    };
    let view = kcode::side_by_side(&row);
    assert_eq!(view.lines.len(), kcode::HEX_CAP / 4);
    assert!(view.notes.iter().any(|n| n.contains("more than 64 bytes")));
}

#[test]
fn a_bundle_that_holds_a_view_or_a_trigger_is_refused_by_name() {
    let dir = tempfile::tempdir().unwrap();
    let view = dir.path().join("view.sqlite");
    Connection::open(&view)
        .unwrap()
        .execute_batch(
            "CREATE TABLE m (key TEXT, value TEXT);
             INSERT INTO m VALUES ('format', 'unbreakableforensics-viewer/8');
             CREATE VIEW meta AS SELECT key, value FROM m;",
        )
        .unwrap();
    assert!(refusal(&view).contains("a view or a trigger"));
    let trigger = dir.path().join("trigger.sqlite");
    sqlite_with_meta(&trigger, Some("unbreakableforensics-viewer/8"));
    Connection::open(&trigger)
        .unwrap()
        .execute_batch("CREATE TRIGGER t AFTER INSERT ON meta BEGIN DELETE FROM meta; END;")
        .unwrap();
    assert!(refusal(&trigger).contains("a view or a trigger"));
}

#[test]
fn a_code_page_with_hostile_hex_and_addresses_does_not_panic() {
    let row = CodePageRow {
        arch: "arm64".into(),
        address: Some(u64::MAX),
        window_offset: Some(i64::MAX),
        before_hex: "a\u{e9}1".into(),
        after_hex: "1f2003d51f".into(),
        ..CodePageRow::default()
    };
    let v = codeview::code_view(&row);
    assert_eq!(v.lines.len(), 2);
    assert_eq!(v.lines[0].address, None);
    assert_eq!(v.lines[1].columns[1], "-");
    let long = CodePageRow {
        after_hex: "00".repeat(100_000),
        window_offset: Some(-1),
        ..CodePageRow::default()
    };
    let v = codeview::code_view(&long);
    assert_eq!(v.lines.len(), codeview::WINDOW / codeview::HEX_LINE);
    assert_eq!(v.lines[0].offset, 0);
}

// Readers that were sound already: malformed input gives an error or nothing, never a panic.

#[test]
fn processes_with_cells_of_the_wrong_type_do_not_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, Some("unbreakableforensics-viewer/8"));
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE processes (pid, ppid, name, uid, state, threads, kernel_thread, source);
             INSERT INTO processes VALUES ('abc', 1, x'00ff', 0, 'S', 1, 'no', 'processes.csv');",
        )
        .unwrap();
    assert!(Bundle::open(&path).unwrap().processes().is_empty());
}

#[test]
fn a_process_row_with_text_in_its_pid_is_counted_as_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, Some("unbreakableforensics-viewer/8"));
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE processes (pid, ppid, name, uid, state, threads, kernel_thread, source);
             INSERT INTO processes VALUES (7, 1, 'good', 0, 'S', 1, 'no', 'processes.csv');
             INSERT INTO processes VALUES ('abc', 1, 'hidden', 0, 'S', 1, 'no', 'processes.csv');",
        )
        .unwrap();
    let bundle = Bundle::open(&path).unwrap();
    assert!(bundle.not_read_lines().is_empty());
    let processes = bundle.processes();
    assert_eq!(processes.len(), 1);
    assert_eq!(processes[0].name, "good");
    assert_eq!(bundle.not_read_counts().get("processes"), Some(&1));
    assert_eq!(
        bundle.not_read_lines(),
        vec![
            "processes: 1 row not read (a cell of the wrong type or an unreadable row)".to_string()
        ]
    );
}

#[test]
fn page_runs_with_text_and_null_cells_do_not_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, Some("unbreakableforensics-viewer/8"));
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE pages (first_physical_address, end_physical_address, class, detail,
                                 memory_label, pages);
             INSERT INTO pages VALUES ('abc', NULL, 1, 2, 3, 'x');
             INSERT INTO pages VALUES (NULL, 'abc', NULL, NULL, NULL, NULL);",
        )
        .unwrap();
    let bundle = Bundle::open(&path).unwrap();
    assert!(bundle.page_runs().is_empty());
    assert!(bundle.page_run_at(0).is_none());
}

#[test]
fn a_finding_whose_id_is_text_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, Some("unbreakableforensics-viewer/8"));
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE findings (id, finder, source, row_number, physical_address, file_offset,
                                    range_index, kind, value, fields);
             CREATE TABLE provenance (finding_id, memory_label);
             INSERT INTO findings VALUES ('abc', 'sms', 's', 1, 0, 0, 0, 'k', 'v', '{}');",
        )
        .unwrap();
    assert!(Bundle::open(&path).unwrap().findings().is_err());
}

#[test]
fn a_bundle_whose_format_is_null_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, None);
    Connection::open(&path)
        .unwrap()
        .execute("INSERT INTO meta VALUES ('format', NULL)", [])
        .unwrap();
    assert!(!refusal(&path).is_empty());
}

#[test]
fn finding_fields_that_are_not_a_json_object_are_shown_as_one_field() {
    for text in ["{".to_string(), "[1,2]".to_string(), "[".repeat(200)] {
        let f = Finding {
            fields: text.clone(),
            ..Finding::default()
        };
        assert_eq!(model::fields_of(&f), vec![("fields".to_string(), text)]);
    }
}

#[test]
fn kernel_code_hex_that_is_not_hex_or_is_odd_gives_no_lines() {
    for ram in ["zz", "abc"] {
        let row = KernelTextRow {
            ram_hex: ram.into(),
            ..KernelTextRow::default()
        };
        assert!(kcode::side_by_side(&row).lines.is_empty());
    }
}

#[test]
fn a_hook_json_that_is_a_list_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    summed_folder(dir.path(), "hook.json", b"[]");
    assert!(hookview::load(dir.path()).unwrap_err().contains("format"));
}

#[test]
fn a_hook_function_of_five_bytes_decodes_one_word_without_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("hook-001")).unwrap();
    let ram = [0x1fu8, 0x20, 0x03, 0xd5, 0xff];
    let doc = serde_json::json!({"format": hookview::FORMAT, "hooks": [{
        "files": {"function_ram": "hook-001/function-ram.bin"}}]});
    let raw = serde_json::to_vec(&doc).unwrap();
    std::fs::write(dir.path().join("hook.json"), &raw).unwrap();
    std::fs::write(dir.path().join("hook-001/function-ram.bin"), ram).unwrap();
    let sums = format!(
        "{:x}  hook.json\n{:x}  hook-001/function-ram.bin\n",
        Sha256::digest(&raw),
        Sha256::digest(ram)
    );
    std::fs::write(dir.path().join("SHA256SUMS"), sums).unwrap();
    let folder = hookview::load(dir.path()).unwrap();
    assert_eq!(hookview::function_lines(&folder.hooks[0]).len(), 1);
}

#[test]
fn a_triage_json_cut_short_is_refused_as_not_json() {
    let dir = tempfile::tempdir().unwrap();
    summed_folder(dir.path(), "triage.json", b"{\"format\": ");
    let refused = triageview::load(dir.path()).unwrap_err();
    assert!(refused.contains("is not JSON"), "{refused}");
}

#[test]
fn a_channels_json_cut_short_is_refused_as_not_json() {
    let dir = tempfile::tempdir().unwrap();
    summed_folder(dir.path(), "channels.json", b"{\"format\": ");
    let refused = ipcview::load(dir.path()).unwrap_err();
    assert!(refused.contains("is not JSON"), "{refused}");
}

#[test]
fn a_compare_json_cut_short_empty_or_a_list_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    summed_folder(dir.path(), "compare.json", b"{\"format\": ");
    let refused = compareview::load(dir.path()).unwrap_err();
    assert!(refused.contains("is not JSON"), "{refused}");
    assert!(compareview::parse(b"").unwrap_err().contains("is not JSON"));
    assert!(compareview::parse(b"[]").unwrap_err().contains("format"));
}

#[test]
fn kallsyms_lines_that_are_not_symbols_are_left_out() {
    let text = "zz T name\n\nffff\n\u{e9} \u{e9} \u{e9}\nfffffffffffffffff T big\n1000 TT two\n";
    let symbols = disasm::Symbols::parse(text);
    assert!(symbols.list.is_empty());
    assert!(symbols.note.contains("5 line(s)"), "{}", symbols.note);
    assert_eq!(symbols.describe(u64::MAX), None);
}

#[test]
fn a_phone_record_with_malformed_sensitive_and_fields_gives_no_password() {
    let records = [
        PhoneRecord {
            sensitive: "{".into(),
            fields: "[]".into(),
            ..PhoneRecord::default()
        },
        PhoneRecord {
            sensitive: "[\"password\"]".into(),
            fields: "[]".into(),
            ..PhoneRecord::default()
        },
    ];
    assert!(passwords::collect(&records, &[]).is_empty());
}

#[test]
fn a_tags_file_that_is_not_text_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(tags::FILE_NAME);
    std::fs::write(&path, [0xffu8, 0xfe]).unwrap();
    assert!(tags::load_labelled(&path).is_err());
    assert!(tags::load(&path).is_err());
}

#[test]
fn a_signature_search_from_past_the_end_finds_nothing() {
    assert_eq!(signatures::find_next(&[], b"a", u64::MAX), None);
    assert_eq!(signatures::find_next(b"aaa", b"a", u64::MAX), None);
    assert_eq!(signatures::find_prev(&[], b"a", u64::MAX), None);
}

#[test]
fn a_lime_range_of_one_byte_at_the_top_of_the_address_space_does_not_panic() {
    let mut data = lime_header(u64::MAX, u64::MAX);
    data.push(0x41);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("top.lime");
    std::fs::write(&path, &data).unwrap();
    let image = Image::open(&path).unwrap();
    assert_eq!(image.ranges.len(), 1);
    assert!(image.spans_for_physical(0, u64::MAX).is_empty());
    assert_eq!(image.offset_of(u64::MAX), Some(32));
    assert_eq!(image.physical_of(32), Some(u64::MAX));
    assert_eq!(image.data_spans(), vec![(32, 33)]);
}

/// The Python tool keeps a number that does not fit SQLite's signed INTEGER as 0x text (an arm64 kernel
/// address is above 2^63). The viewer reads that text back as the same number in every address column.
#[test]
fn a_kernel_address_kept_as_hex_text_is_read_back_in_full() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("viewer.sqlite");
    sqlite_with_meta(&path, Some("unbreakableforensics-viewer/10"));
    Connection::open(&path)
        .unwrap()
        .execute_batch(
            "CREATE TABLE pages (first_physical_address INTEGER, end_physical_address INTEGER, pages INTEGER,
                                 class TEXT, detail TEXT, memory_label TEXT);
             INSERT INTO pages VALUES ('0x8000000000000000', '0x8000000000001000', 1, 'anon', '12 app', 'App');
             INSERT INTO pages VALUES (4096, 8192, 1, 'anon', '12 app', 'App');
             CREATE TABLE regions (pid INTEGER, process TEXT, start INTEGER, end INTEGER, permissions TEXT,
                                   name TEXT, source TEXT);
             INSERT INTO regions VALUES (1, 'init', '0xffffffc008000000', '0xffffffc008001000', 'r-x', 'k', 's');
             CREATE TABLE findings (id INTEGER PRIMARY KEY, finder TEXT, source TEXT, row_number INTEGER,
                                    physical_address INTEGER, virtual_address INTEGER, file_offset INTEGER,
                                    range_index INTEGER, kind TEXT, value TEXT, fields TEXT);
             CREATE TABLE provenance (finding_id INTEGER PRIMARY KEY, memory_label TEXT);
             INSERT INTO findings VALUES (1, 'app-memory', 's', 1, 4096, '0xffffffc008000000', NULL, NULL,
                                          'url', 'v', '{}');",
        )
        .unwrap();
    let bundle = Bundle::open(&path).unwrap();
    let runs = bundle.page_runs();
    assert_eq!(runs.len(), 2);
    assert!(runs
        .iter()
        .any(|r| r.first == 0x8000_0000_0000_0000 && r.end == 0x8000_0000_0000_1000));
    let regions = bundle.regions();
    assert_eq!(regions[0].start, Some(0xffff_ffc0_0800_0000));
    assert_eq!(regions[0].end, Some(0xffff_ffc0_0800_1000));
    let findings = bundle.findings().unwrap();
    assert_eq!(findings[0].physical_address, Some(4096));
    assert_eq!(findings[0].virtual_address, Some(0xffff_ffc0_0800_0000));
    // the finding's detail pane prints the address with this format
    assert_eq!(
        format!("{:#x}", findings[0].virtual_address.unwrap()),
        "0xffffffc008000000"
    );
}
