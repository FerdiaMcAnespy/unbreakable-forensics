//! Tests on synthetic data only.

use ufviewer::bundle::Finding;
use ufviewer::model::{self, Category, Column, Filter};

fn finding(id: i64, finder: &str, kind: &str, value: &str) -> Finding {
    Finding {
        id,
        finder: finder.into(),
        kind: kind.into(),
        value: value.into(),
        ..Finding::default()
    }
}

#[test]
fn keyboard_rows_split_into_typing_clipboard_and_logins() {
    assert_eq!(
        model::category_of(&finding(1, "keyboard", "typed-word", "a")),
        Category::Typing
    );
    assert_eq!(
        model::category_of(&finding(1, "keyboard", "clipboard", "a")),
        Category::Clipboard
    );
    assert_eq!(
        model::category_of(&finding(1, "keyboard", "password", "a")),
        Category::Logins
    );
    assert_eq!(
        model::category_of(&finding(1, "keyboard", "pin", "a")),
        Category::Logins
    );
    assert_eq!(
        model::category_of(&finding(1, "sms", "deliver", "a")),
        Category::Sms
    );
    assert_eq!(
        model::category_of(&finding(1, "nothing-known", "", "a")),
        Category::Other
    );
}

#[test]
fn app_memory_follows_the_app_role() {
    let mut f = finding(1, "app-memory", "utf16le", "a");
    f.app_role = "keyboard".into();
    assert_eq!(model::category_of(&f), Category::Typing);
    f.app_role = "browser".into();
    assert_eq!(model::category_of(&f), Category::SearchWeb);
    f.app_role = "other".into();
    assert_eq!(model::category_of(&f), Category::AppMemory);
}

#[test]
fn iso_times_are_read_with_their_offset_and_nothing_else_is_guessed() {
    assert_eq!(model::parse_iso("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(model::parse_iso("1970-01-01T01:00:00+01:00"), Some(0));
    assert_eq!(
        model::parse_iso("2026-11-01T09:15:00+00:00"),
        Some(1_793_524_500)
    );
    assert_eq!(
        model::parse_iso("2026-11-01 09:15:00.250"),
        Some(1_793_524_500)
    );
    assert_eq!(model::parse_iso("yesterday"), None);
    assert_eq!(model::parse_iso("2026-13-01T00:00:00Z"), None);
    assert_eq!(model::format_utc(1_793_524_500), "2026-11-01 09:15:00 UTC");
    assert_eq!(model::format_day(0), "1970-01-01");
}

#[test]
fn source_fields_come_from_the_stored_json() {
    let mut f = finding(1, "sms", "deliver", "hi");
    f.fields =
        r#"{"sender": "+447700900111", "timestamp": "2026-11-01T09:15:00+00:00", "length": 7}"#
            .into();
    assert_eq!(model::field(&f, "sender").as_deref(), Some("+447700900111"));
    assert_eq!(model::byte_length(&f), 7);
    assert_eq!(model::timestamp_of(&f), Some(1_793_524_500));
    f.fields = "not json".into();
    assert_eq!(
        model::fields_of(&f),
        vec![("fields".to_string(), "not json".to_string())]
    );
    assert_eq!(model::byte_length(&f), 2);
}

fn sample() -> Vec<model::Row> {
    let mut a = finding(1, "keyboard", "password", "Synthetic-Pass-01");
    a.memory_label = "physical RAM".into();
    a.temporary = "memory only".into();
    a.pid = Some(4242);
    a.app = "Samsung Keyboard (Honeyboard)".into();
    a.physical_address = Some(0x5000);
    let mut b = finding(2, "sms", "deliver", "Bring the parcel");
    b.memory_label = "page cache".into();
    b.temporary = "copy of a file".into();
    b.physical_address = Some(0x100);
    b.fields = r#"{"sender": "+447700900111", "timestamp": "2026-11-02T18:02:00+00:00"}"#.into();
    let mut c = finding(3, "sms", "deliver", "Ok");
    c.fields = r#"{"sender": "+447700900111", "timestamp": "2026-11-01T09:16:30+00:00"}"#.into();
    model::rows(vec![a, b, c])
}

#[test]
fn filters_combine_and_describe_themselves() {
    let rows = sample();
    let f = Filter {
        categories: vec![Category::Logins],
        ..Filter::default()
    };
    assert!(f.matches(&rows[0], false) && !f.matches(&rows[1], false));
    let f = Filter {
        memory_labels: vec!["page cache".into()],
        ..Filter::default()
    };
    assert!(!f.matches(&rows[0], false) && f.matches(&rows[1], false));
    let f = Filter {
        text: "PARCEL".into(),
        ..Filter::default()
    };
    assert!(f.matches(&rows[1], false) && !f.matches(&rows[0], false));
    let f = Filter {
        pid: Some(4242),
        ..Filter::default()
    };
    assert!(f.matches(&rows[0], false) && !f.matches(&rows[1], false));
    let f = Filter {
        tagged_only: true,
        ..Filter::default()
    };
    assert!(f.matches(&rows[0], true) && !f.matches(&rows[0], false));
    let day = model::parse_iso("2026-11-02T00:00:00Z").unwrap() / 86400;
    let f = Filter {
        day: Some(day),
        ..Filter::default()
    };
    assert!(f.matches(&rows[1], false) && !f.matches(&rows[2], false));
    assert_eq!(Filter::default().describe(), "none");
    let f = Filter {
        categories: vec![Category::Clipboard],
        text: "x".into(),
        ..Filter::default()
    };
    assert_eq!(f.describe(), "category in [Clipboard], text contains \"x\"");
}

#[test]
fn sorting_puts_numbers_in_order_and_blanks_last() {
    let rows = sample();
    let mut order = vec![0, 1, 2];
    model::sort(&rows, &mut order, Column::Physical, true);
    assert_eq!(order, vec![1, 0, 2]);
    model::sort(&rows, &mut order, Column::Physical, false);
    assert_eq!(order, vec![0, 1, 2]);
    model::sort(&rows, &mut order, Column::Time, true);
    assert_eq!(order, vec![2, 1, 0]);
    model::sort(&rows, &mut order, Column::Value, true);
    assert_eq!(order, vec![1, 2, 0]);
}

#[test]
fn conversations_group_by_sender_in_time_order() {
    let rows = sample();
    let convs = model::conversations(&rows);
    assert_eq!(convs.len(), 1);
    assert_eq!(convs[0].0, "+447700900111");
    assert_eq!(convs[0].1, vec![2, 1]);
    let days = model::per_day(&rows);
    assert_eq!(days.len(), 2);
    assert!(days[0].0 < days[1].0);
}

#[test]
fn the_service_centre_is_its_own_field_and_never_the_sender() {
    let mut b = finding(1, "sms", "deliver", "Bring the parcel");
    b.fields = r#"{"sender": "+447700900111", "smsc": "+447700900999", "smsc_basis": "inferred"}"#.into();
    let mut c = finding(2, "sms", "deliver", "Ok");
    c.fields = r#"{"sender": "+447700900111", "smsc": "", "smsc_basis": "inferred (empty field)"}"#.into();
    let mut d = finding(3, "sms", "deliver", "No service centre");
    d.fields = r#"{"sender": "+447700900111", "smsc": "", "smsc_basis": ""}"#.into();
    let mut e = finding(4, "keyboard", "typed-word", "smsc");
    e.fields = r#"{"smsc": "+447700900999"}"#.into();
    let rows = model::rows(vec![b, c, d, e]);
    assert_eq!(
        model::service_centre(&rows[0]).as_deref(),
        Some("+447700900999 (inferred)")
    );
    assert_eq!(rows[0].sender, "+447700900111");
    assert_eq!(
        model::service_centre(&rows[1]).as_deref(),
        Some("inferred (empty field)")
    );
    assert_eq!(model::service_centre(&rows[2]), None);
    assert_eq!(model::service_centre(&rows[3]), None);
}

#[test]
fn csv_export_quotes_and_keeps_one_record_per_line() {
    assert_eq!(model::csv_field("plain"), "plain");
    assert_eq!(model::csv_field("a,b"), "\"a,b\"");
    assert_eq!(model::csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
    assert_eq!(model::csv_field("two\nlines"), "two\\x0alines");
    let rows = sample();
    let text = model::export_findings(
        &rows,
        &[0, 1],
        &[("image_sha256", "abc".into()), ("filter", "none".into())],
    );
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "# image_sha256: abc");
    assert_eq!(lines[1], "# filter: none");
    assert!(lines[2].starts_with("#,Category,Kind,Value"));
    assert_eq!(lines.len(), 5);
    assert!(lines[3].contains("Synthetic-Pass-01") && lines[3].contains("0x5000"));
}

#[test]
fn noise_is_os_paths_library_classes_and_schema_text() {
    for v in [
        "/apex/com.android.art/lib64/libart.so",
        "androidx.core.app.NotificationCompat",
        "CREATE TABLE sms (_id INTEGER)",
        "create trigger t after insert",
    ] {
        assert!(model::is_noise(&finding(1, "appdb", "text", v)), "{v}");
    }
    for v in ["see you at 8", "INSERT INTO sms", "com.whatsapp"] {
        assert!(!model::is_noise(&finding(1, "appdb", "text", v)), "{v}");
    }
    let rows = model::rows(vec![
        finding(1, "appdb", "text", "CREATE TABLE x (a)"),
        finding(2, "sms", "deliver", "hello"),
    ]);
    let hide = Filter {
        hide_noise: true,
        ..Filter::default()
    };
    assert!(!hide.matches(&rows[0], false));
    assert!(hide.matches(&rows[1], false));
}

#[test]
fn identical_rows_group_into_one_in_order() {
    let rows = model::rows(vec![
        finding(1, "cell", "tower", "EE 234-30"),
        finding(2, "sms", "deliver", "hello"),
        finding(3, "cell", "tower", "EE 234-30"),
        finding(4, "cell", "tower", "EE 234-30"),
        finding(5, "sms", "submit", "hello"),
    ]);
    let order = vec![0, 1, 2, 3, 4];
    let (heads, members) = model::group(&rows, &order);
    assert_eq!(heads, vec![0, 1, 4]);
    assert_eq!(members[&0], vec![0, 2, 3]);
    assert_eq!(members[&1], vec![1]);
    assert_eq!(members[&4], vec![4]);

    let blank = model::rows(vec![
        finding(1, "location", "nmea-fix", ""),
        finding(2, "location", "nmea-fix", ""),
    ]);
    let (heads, _) = model::group(&blank, &[0, 1]);
    assert_eq!(heads, vec![0, 1], "rows with no value are never merged");
}

#[test]
fn rows_fall_into_the_reports_assessment_sections() {
    let with = |id, verdict: &str| Finding {
        verdict: verdict.into(),
        ..finding(id, "sms", "deliver", "hello")
    };
    let rows = model::rows(vec![
        with(1, "believable"),
        with(2, "uncertain"),
        with(3, "unlikely"),
        with(4, ""),
        with(5, "something-new"),
    ]);
    let sections: Vec<usize> = rows
        .iter()
        .map(|r| model::verdict_index(&r.finding))
        .collect();
    assert_eq!(
        sections,
        vec![0, 1, 2, 3, 3],
        "empty or unknown is not assessed"
    );

    let unlikely = Filter {
        verdict: Some(2),
        ..Filter::default()
    };
    let kept: Vec<i64> = rows
        .iter()
        .filter(|r| unlikely.matches(r, false))
        .map(|r| r.finding.id)
        .collect();
    assert_eq!(kept, vec![3]);
    assert!(unlikely.describe().contains("assessment = Unlikely"));

    let not_assessed = Filter {
        verdict: Some(3),
        ..Filter::default()
    };
    let kept: Vec<i64> = rows
        .iter()
        .filter(|r| not_assessed.matches(r, false))
        .map(|r| r.finding.id)
        .collect();
    assert_eq!(
        kept,
        vec![4, 5],
        "an empty verdict is never counted as unlikely"
    );
    assert!(rows.iter().all(|r| Filter::default().matches(r, false)));
}

#[test]
fn what_this_is_lists_readings_then_why_the_value_is_not_text() {
    let f = Finding {
        readings: "search on www.google.com for \"leeds ram\"\nphone number +447700900123\n".into(),
        unreadable_why: "mostly symbols".into(),
        ..finding(1, "search", "url", "x")
    };
    assert_eq!(
        model::what_this_is(&f),
        vec![
            "search on www.google.com for \"leeds ram\"".to_string(),
            "phone number +447700900123".to_string(),
            "Does not read as text: mostly symbols.".to_string(),
        ]
    );
    assert!(model::what_this_is(&finding(2, "sms", "deliver", "hello")).is_empty());
}

#[test]
fn app_database_and_location_rows_get_their_record_time() {
    let mut row = finding(1, "appdb", "sms-row", "received sms");
    row.fields = r#"{"date_utc": "2026-11-01 09:15:00 UTC"}"#.into();
    assert_eq!(model::timestamp_of(&row), Some(1_793_524_500));
    let mut place = finding(2, "location", "nmea-fix", "");
    place.fields = r#"{"time_utc": "2026-11-01T09:15:00Z"}"#.into();
    assert_eq!(model::timestamp_of(&place), Some(1_793_524_500));
    let mut none = finding(3, "appdb", "table-row", "x");
    none.fields = r#"{"date_utc": ""}"#.into();
    assert_eq!(model::timestamp_of(&none), None);
    assert_eq!(model::parse_iso("2026-11-01 09:15:00 GMT"), None);
}

#[test]
fn app_database_sms_rows_join_the_conversation_with_their_party() {
    let mut rows = sample();
    let mut db = finding(
        4,
        "appdb",
        "sms-row",
        "received sms from +447700900111: Bring the parcel",
    );
    db.fields =
        r#"{"party": "+447700900111", "direction": "received", "date_utc": "2026-11-01 09:16:00 UTC"}"#
            .into();
    let mut other = finding(5, "appdb", "table-row", "not an sms");
    other.fields = r#"{"party": "+447700900999"}"#.into();
    rows.extend(model::rows(vec![db, other]));
    let convs = model::conversations(&rows);
    assert_eq!(convs.len(), 1, "a table-row is not a message");
    assert_eq!(convs[0].0, "+447700900111");
    assert_eq!(
        convs[0].1,
        vec![3, 2, 1],
        "in time order: 09:16:00, 09:16:30, then 2 Nov"
    );
    assert_eq!(model::party_of(&rows[4]), None);
}

#[test]
fn assessment_signs_keep_every_sign_with_its_effect() {
    let f = Finding {
        verdict: "unlikely".into(),
        verdict_signs: "for: its text reads as ordinary text\nagainst: its time stamp is after the capture started\n\
neutral: no RAM map in this run\nsomething: an effect this viewer does not know\n\n"
            .into(),
        ..finding(1, "sms", "deliver", "hello")
    };
    assert_eq!(
        model::assessment_signs(&f),
        vec![
            "For: its text reads as ordinary text".to_string(),
            "Against: its time stamp is after the capture started".to_string(),
            "Neither: no RAM map in this run".to_string(),
            "something: an effect this viewer does not know".to_string(),
        ]
    );
    assert!(model::assessment_signs(&finding(2, "hits", "LRMARK", "LRMARK")).is_empty());
}

#[test]
fn the_messages_and_timeline_cache_is_built_once_per_bundle() {
    let mut a = finding(1, "sms", "deliver", "hello");
    a.fields = r#"{"sender": "+447700900123", "timestamp": "2026-11-08T00:40:57+00:00"}"#.into();
    let mut b = finding(2, "sms", "deliver", "again");
    b.fields = r#"{"sender": "+447700900123", "timestamp": "2026-11-09T10:00:00+00:00"}"#.into();
    let rows = model::rows(vec![a.clone(), b]);
    let mut cache = model::ViewCache::default();
    assert_eq!(cache.builds(), 0);
    cache.refresh(&rows);
    assert_eq!(*cache.conversations(), model::conversations(&rows));
    assert_eq!(*cache.per_day(), model::per_day(&rows));
    assert_eq!(cache.per_day().len(), 2);
    // Filter changes call refresh again; the cache is not rebuilt until the rows change.
    cache.refresh(&rows);
    cache.refresh(&rows);
    assert_eq!(cache.builds(), 1);
    let fewer = model::rows(vec![a]);
    cache.invalidate();
    cache.refresh(&fewer);
    assert_eq!(cache.builds(), 2);
    assert_eq!(cache.per_day().len(), 1);
    assert_eq!(cache.conversations()[0].1, vec![0]);
}

#[test]
fn per_day_counts_by_utc_day_including_times_before_1970() {
    let mut rows = model::rows(vec![
        finding(1, "sms", "deliver", "a"),
        finding(2, "sms", "deliver", "b"),
        finding(3, "sms", "deliver", "c"),
        finding(4, "sms", "deliver", "d"),
    ]);
    rows[0].when = Some(-1);
    rows[1].when = Some(0);
    rows[2].when = Some(86_399);
    rows[3].when = None;
    assert_eq!(model::per_day(&rows), vec![(-1, 1), (0, 2)]);
}

#[test]
fn the_overview_names_candidate_files_found_in_more_than_one_folder() {
    let mut meta = std::collections::BTreeMap::new();
    assert!(model::repeated_files_lines(&meta).is_empty());
    meta.insert("repeated_candidate_files".to_string(), String::new());
    assert!(model::repeated_files_lines(&meta).is_empty());
    meta.insert(
        "repeated_candidate_files".to_string(),
        r#"{"search_candidates.csv": ["(run folder)", "03-search", "09-old; a, b"], "sms_candidates.csv": ["02-sms", "07-sms"]}"#
            .to_string(),
    );
    assert_eq!(
        model::repeated_files_lines(&meta),
        vec![
            "search_candidates.csv is in 3 folders: (run folder) | 03-search | 09-old; a, b"
                .to_string(),
            "sms_candidates.csv is in 2 folders: 02-sms | 07-sms".to_string(),
        ]
    );
    // A value this viewer cannot read is shown as stored rather than hidden.
    meta.insert(
        "repeated_candidate_files".to_string(),
        "not json".to_string(),
    );
    assert_eq!(
        model::repeated_files_lines(&meta),
        vec!["Recorded as: not json".to_string()]
    );
    // Folder lists the Python tool never writes are shown as stored, not counted.
    meta.insert(
        "repeated_candidate_files".to_string(),
        r#"{"a.csv": "03-a", "b.csv": ["02-b", 7], "c.csv": ["only-one"]}"#.to_string(),
    );
    assert_eq!(
        model::repeated_files_lines(&meta),
        vec![
            "a.csv: recorded as \"03-a\"".to_string(),
            "b.csv: recorded as [\"02-b\",7]".to_string(),
            "c.csv: recorded as [\"only-one\"]".to_string(),
        ]
    );
}

#[test]
fn the_overview_says_when_an_emulator_capture_had_pc_data_hidden() {
    let mut meta = std::collections::BTreeMap::new();
    assert!(model::host_guard_lines(&meta).is_empty());
    meta.insert("capture_kind".to_string(), "phone".to_string());
    meta.insert(
        "host_data_hidden".to_string(),
        r#"{"email": 2}"#.to_string(),
    );
    assert!(model::host_guard_lines(&meta).is_empty());
    meta.insert("capture_kind".to_string(), "emulator".to_string());
    meta.insert(
        "capture_kind_basis".to_string(),
        "marked with --emulator".to_string(),
    );
    meta.insert(
        "host_data_notice".to_string(),
        "This is an emulator capture.".to_string(),
    );
    meta.insert(
        "host_data_hidden".to_string(),
        r#"{"email": 2, "sms": 1}"#.to_string(),
    );
    assert_eq!(
        model::host_guard_lines(&meta),
        vec![
            "This is an emulator capture.".to_string(),
            "Why this is treated as an emulator capture: marked with --emulator.".to_string(),
            "email: 2 results hidden: they may hold data from the PC the emulator ran on"
                .to_string(),
            "sms: 1 result hidden: it may hold data from the PC the emulator ran on".to_string(),
        ]
    );
    meta.insert(
        "clipboard_hidden".to_string(),
        r#"{"keyboard": 3}"#.to_string(),
    );
    assert_eq!(
        model::host_guard_lines(&meta)[2],
        "keyboard: 3 clipboard results hidden: on an emulator they may be text copied on the PC"
    );
    meta.insert("clipboard_hidden".to_string(), "{}".to_string());
    meta.insert("host_data_hidden".to_string(), "{}".to_string());
    assert_eq!(
        model::host_guard_lines(&meta)[2],
        "No result was clipboard content or looked like PC data, so nothing was hidden."
    );
}

fn assessed(id: i64, finder: &str, kind: &str, value: &str, verdict: &str) -> Finding {
    Finding {
        verdict: verdict.into(),
        ..finding(id, finder, kind, value)
    }
}

#[test]
fn automatic_tags_say_why_and_suggest_only_assessed_key_evidence() {
    let rows = model::rows(vec![
        assessed(1, "sms", "deliver", "Running late", "believable"),
        assessed(2, "keyboard", "password", "Synthetic-Pass-01", "uncertain"),
        assessed(3, "location", "nmea-fix", "", "believable"),
        assessed(4, "sms", "deliver", "@@@", "unlikely"),
        assessed(5, "search", "query", "running late", "uncertain"),
        Finding {
            readings: "phone number +447700900123".into(),
            ..assessed(6, "appdb", "table-row", "07700900123", "uncertain")
        },
        finding(7, "hits", "LRMARK", "LRMARK"),
    ]);
    let seen = model::corroborated(&rows);
    let names = |i: usize| -> Vec<&str> {
        model::auto_tags(&rows[i], &seen)
            .iter()
            .map(|t| t.name)
            .collect()
    };
    assert_eq!(
        names(0),
        vec!["Message", "Seen by more than one finder", "Believable"]
    );
    assert_eq!(names(1), vec!["Login or secret"]);
    assert_eq!(names(2), vec!["Place", "Believable"]);
    assert_eq!(names(3), vec!["Message"]);
    assert_eq!(names(5), vec!["Contact identifier"]);
    assert!(names(6).is_empty());
    for t in model::auto_tags(&rows[0], &seen) {
        assert!(!t.why.is_empty());
    }
    let suggested: Vec<i64> = rows
        .iter()
        .filter(|r| model::is_suggested(r, &seen))
        .map(|r| r.finding.id)
        .collect();
    // Believable messages, logins and places, or any of those seen by two finders and not unlikely.
    // An unlikely message (4) is never suggested; an uncertain login (2) needs a second finder.
    assert_eq!(suggested, vec![1, 3]);
}

#[test]
fn tag_filters_select_suggested_rows_and_one_label() {
    let f = model::Filter {
        suggested_only: true,
        ..model::Filter::default()
    };
    assert!(f.passes_tags(None, true) && !f.passes_tags(None, false));
    let key = ufviewer::tags::Tag {
        label: "Key evidence".into(),
        note: String::new(),
    };
    let f = model::Filter {
        tag_label: Some("Key evidence".into()),
        ..model::Filter::default()
    };
    assert!(f.passes_tags(Some(&key), false));
    assert!(!f.passes_tags(None, true));
    let old = ufviewer::tags::Tag::default();
    assert!(!f.passes_tags(Some(&old), false));
    assert!(model::Filter::default().passes_tags(None, false));
}

#[test]
fn the_same_bytes_or_a_short_value_is_not_corroboration() {
    let at = |id: i64, finder: &str, value: &str, address: u64| Finding {
        physical_address: Some(address),
        ..finding(id, finder, "x", value)
    };
    let rows = model::rows(vec![
        at(1, "sms", "meet at the station", 0x1000),
        at(2, "hits", "meet at the station", 0x1000),
        at(3, "keyboard", "1234", 0x2000),
        at(4, "search", "1234", 0x3000),
        at(5, "keyboard", "parcel code", 0x4000),
        at(6, "search", "Parcel Code", 0x5000),
    ]);
    let seen = model::corroborated(&rows);
    // Two finders on the same bytes are one copy; four characters are too common to compare.
    assert!(!seen.contains("meet at the station"));
    assert!(!seen.contains("1234"));
    assert!(seen.contains("parcel code"));
}

#[test]
fn read_first_lines_come_from_the_run_status_and_are_absent_for_an_older_bundle() {
    use std::collections::BTreeMap;
    let mut meta = BTreeMap::new();
    assert_eq!(model::read_first_lines(&meta), None);
    meta.insert(
        "read_first".to_string(),
        r#"["The capture is partial: LEMON exited with code 2."]"#.to_string(),
    );
    assert_eq!(
        model::read_first_lines(&meta),
        Some(vec![
            "The capture is partial: LEMON exited with code 2.".to_string()
        ])
    );
    meta.insert("read_first".to_string(), "[]".to_string());
    assert!(model::read_first_lines(&meta).unwrap()[0].starts_with("Nothing in this run"));
    meta.insert("read_first".to_string(), "not json".to_string());
    assert!(
        model::read_first_lines(&meta).unwrap()[0].starts_with("The run status could not be read")
    );
}
