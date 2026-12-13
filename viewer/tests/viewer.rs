//! Tests on synthetic data only.

use std::path::PathBuf;
use std::process::Command;
use ufviewer::bundle::{Bundle, HashCheck};
use ufviewer::hex;
use ufviewer::image::{parse_lime, Image, LIME_MAGIC};
use ufviewer::signatures::{find_next, find_prev, BUILT_IN};

fn header(start: u64, end: u64) -> Vec<u8> {
    let mut h = Vec::new();
    h.extend_from_slice(&LIME_MAGIC.to_le_bytes());
    h.extend_from_slice(&1u32.to_le_bytes());
    h.extend_from_slice(&start.to_le_bytes());
    h.extend_from_slice(&end.to_le_bytes());
    h.extend_from_slice(&[0u8; 8]);
    h
}

#[test]
fn lime_ranges_and_address_mapping() {
    let mut data = header(0x1000, 0x10ff);
    data.extend(vec![0u8; 0x100]);
    data.extend(header(0x8000, 0x800f));
    data.extend(vec![7u8; 0x10]);
    let (ranges, warnings) = parse_lime(&data);
    assert!(warnings.is_empty());
    assert_eq!(ranges.len(), 2);
    assert_eq!(ranges[1].data_offset, 32 + 0x100 + 32);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.lime");
    std::fs::write(&path, &data).unwrap();
    let img = Image::open(&path).unwrap();
    assert_eq!(img.physical_of(32), Some(0x1000));
    assert_eq!(img.physical_of(0), None);
    assert_eq!(img.physical_of(32 + 0x100), None);
    assert_eq!(img.offset_of(0x8005), Some(32 + 0x100 + 32 + 5));
    assert_eq!(img.offset_of(0x2000), None);
}

#[test]
fn a_cut_short_range_is_reported() {
    let mut data = header(0x1000, 0x1fff);
    data.extend(vec![0u8; 0x10]);
    let (ranges, warnings) = parse_lime(&data);
    assert_eq!(ranges[0].end, 0x100f);
    assert!(warnings[0].contains("cut short"));
}

#[test]
fn a_file_without_headers_is_raw() {
    let (ranges, warnings) = parse_lime(b"just bytes, no header at all, at least thirty-two");
    assert!(ranges.is_empty() && warnings.is_empty());
}

#[test]
fn hex_rows_and_number_parsing() {
    let row = hex::row(0x10, b"AB\x00\xffcdefghijklmn");
    assert!(row.starts_with("000000000010  41 42 00 ff"));
    assert!(row.ends_with("|AB..cdefghijklmn|"));
    assert!(hex::row(0, b"x").ends_with("|x|"));
    assert_eq!(hex::parse_number("0x1F"), Some(31));
    assert_eq!(hex::parse_number("1_000"), Some(1000));
    assert_eq!(hex::parse_number("zz"), None);
    assert_eq!(
        hex::parse_hex_bytes("FF D8 ff"),
        Some(vec![0xff, 0xd8, 0xff])
    );
    assert_eq!(hex::parse_hex_bytes("F"), None);
}

#[test]
fn stepping_through_headers_both_ways() {
    let mut data = vec![0u8; 64];
    data[5..8].copy_from_slice(&[0xff, 0xd8, 0xff]);
    data[40..43].copy_from_slice(&[0xff, 0xd8, 0xff]);
    let jpeg = BUILT_IN[0].header;
    assert_eq!(find_next(&data, jpeg, 0), Some(5));
    assert_eq!(find_next(&data, jpeg, 6), Some(40));
    assert_eq!(find_next(&data, jpeg, 41), None);
    assert_eq!(find_prev(&data, jpeg, 40), Some(5));
    assert_eq!(find_prev(&data, jpeg, 5), None);
    assert_eq!(find_prev(&data, jpeg, 64), Some(40));
}

fn python() -> Option<String> {
    std::env::var("UF_PYTHON").ok()
}

/// Reads a bundle written by the Python tool, so the two programs agree on the format.
/// Needs UF_PYTHON (a Python with the package installed); CI sets UF_REQUIRE_FIXTURE=1 so it cannot skip there.
#[test]
fn reads_a_bundle_made_by_the_python_tool() {
    let Some(py) = python() else {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("fixture");
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("make_fixture.py");
    let made = Command::new(py).arg(&script).arg(&out).output().unwrap();
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let text = String::from_utf8(made.stdout).unwrap();
    let mut lines = text.lines();
    let bundle_path = PathBuf::from(lines.next().unwrap());
    let image_path = PathBuf::from(lines.next().unwrap());

    let b = Bundle::open(&bundle_path).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/12");
    assert!(b.phone_records().is_empty() && b.links().is_empty() && b.phone_files().is_empty());
    assert_eq!(b.check_hash().unwrap(), HashCheck::Matches);
    assert_eq!(b.findings_by_finder(), vec![("sms".to_string(), 1)]);
    assert_eq!(
        b.findings_by_memory_label(),
        vec![("physical RAM".to_string(), 1)]
    );
    assert_eq!(
        b.findings_by_temporary(),
        vec![("memory only".to_string(), 1)]
    );

    let img = Image::open(&image_path).unwrap();
    let sha = ufviewer::image::sha256_file(&image_path, |_, _| {}).unwrap();
    assert_eq!(b.meta["image_sha256"], sha);
    let at = find_next(img.bytes(), BUILT_IN[0].header, 0).unwrap();
    assert_eq!(img.physical_of(at), Some(0x1010));
    let run = b.page_run_at(0x1010).unwrap();
    assert_eq!(run.memory_label, "physical RAM");
    assert!(run.detail.contains("honeyboard"));
    assert!(b.page_run_at(0x10000).is_none());

    // Opening read-only left both files as they were.
    assert_eq!(
        ufviewer::image::sha256_file(&image_path, |_, _| {}).unwrap(),
        sha
    );
    assert_eq!(b.check_hash().unwrap(), HashCheck::Matches);
}

#[test]
fn a_file_that_is_not_a_bundle_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("x.sqlite");
    std::fs::write(&path, b"not sqlite").unwrap();
    assert!(Bundle::open(&path).is_err());
}

fn make(py: &str, out: &std::path::Path, rich: bool) -> (PathBuf, PathBuf) {
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("make_fixture.py");
    let mut cmd = Command::new(py);
    cmd.arg(&script).arg(out);
    if rich {
        cmd.arg("--rich");
    }
    let made = cmd.output().unwrap();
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

/// The rich fixture: every view's data comes through the Python bundle intact.
#[test]
fn reads_every_table_of_a_rich_bundle() {
    use ufviewer::model::{self, Category};
    use ufviewer::search::{self, Mode, Progress};
    let Some(py) = python() else {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, image_path) = make(&py, &dir.path().join("rich"), true);
    let b = Bundle::open(&bundle_path).unwrap();
    let rows = model::rows(b.findings().unwrap());
    // 13 rows as before, plus the 4 location candidates the --rich fixture now plants.
    assert_eq!(rows.len(), 17);
    let counts = model::count_by(&rows, |r| r.category);
    assert_eq!(counts[&Category::Typing], 4);
    assert_eq!(counts[&Category::Clipboard], 1);
    assert_eq!(counts[&Category::Logins], 2);
    assert_eq!(counts[&Category::Sms], 4);

    let password = rows.iter().find(|r| r.finding.kind == "password").unwrap();
    assert_eq!(password.finding.memory_label, "physical RAM");
    assert_eq!(password.finding.temporary, "memory only");
    assert_eq!(password.finding.pid, Some(4242));
    assert_eq!(password.finding.app, "Samsung Keyboard (Honeyboard)");
    let utf16 = rows
        .iter()
        .find(|r| r.finding.finder == "app-memory")
        .unwrap();
    assert_eq!(utf16.finding.virtual_address, Some(0x7000_1400));
    assert_eq!(utf16.category, Category::Typing);

    let convs = model::conversations(&rows);
    assert_eq!(convs[0].1.len(), 3);
    assert!(rows[convs[0].1[0]].when < rows[convs[0].1[2]].when);
    assert!(rows.iter().any(|r| r.finding.memory_label == "page cache"));

    let procs = b.processes();
    assert_eq!(procs.len(), 6);
    assert_eq!(
        procs.iter().find(|p| p.pid == Some(4242)).unwrap().threads,
        Some(31)
    );
    assert_eq!(b.regions().len(), 2);
    assert_eq!(b.page_runs().len(), 7);
    // The carved picture (format /12) with its saved file; the truncated one is left out.
    let carved = b.carved_pictures();
    assert_eq!(carved.len(), 1);
    assert_eq!(carved[0].address, Some(0xC000));
    assert_eq!((carved[0].kind.as_str(), carved[0].status.as_str()), ("png", "complete"));
    assert_eq!(carved[0].file_check, "SHA-256 matches carve.json");
    assert!(bundle_path.parent().unwrap().join(&carved[0].saved_as).is_file());
    // The service centre stays apart from the sender.
    let centres: Vec<String> = rows.iter().filter_map(model::service_centre).collect();
    assert_eq!(centres, vec!["+447700900999 (inferred)".to_string()]);
    // The memory views on the bundle's planted page runs: owner groups and page size.
    let runs = b.page_runs();
    assert_eq!(ufviewer::pageview::page_size(&runs), 4096);
    let groups = ufviewer::memview::groups(&runs, &[]);
    let size_of = |name: &str| groups.iter().find(|g| g.name == name).map(|g| g.bytes);
    assert_eq!(
        size_of("process 4242 com.samsung.android.honeyboard"),
        Some(0x8000)
    );
    assert_eq!(size_of("file cache and shared memory"), Some(0x16000));
    assert_eq!(size_of("compressed swap"), Some(0x10000));
    assert_eq!(size_of("kernel"), Some(0x10000));
    assert_eq!(size_of("not explained"), None);
    assert!(b.sources().iter().all(|s| s.sha256.len() == 64));

    // The bytes the finder points at are where it says, by physical address.
    let img = Image::open(&image_path).unwrap();
    let pa = password.finding.physical_address.unwrap();
    let off = img.offset_of(pa).unwrap() as usize;
    assert_eq!(&img.bytes()[off..off + 9], b"password=");
    assert_eq!(password.finding.file_offset, Some(off as u64));

    // A user search for UTF-16LE text lands in the keyboard's page.
    let re = search::compile(Mode::Utf16Le, "see you at", false).unwrap();
    let (hits, _) = search::run(
        img.bytes(),
        &re,
        &img.data_spans(),
        10,
        &Progress::default(),
    );
    assert_eq!(hits.len(), 1);
    let hp = img.physical_of(hits[0].offset).unwrap();
    assert_eq!(Some(hp), utf16.finding.physical_address);
    assert!(b.page_run_at(hp).unwrap().detail.contains("honeyboard"));

    // Scoping by label searches only those pages.
    let zram: Vec<_> = b
        .page_runs()
        .into_iter()
        .filter(|r| r.memory_label == "zram")
        .collect();
    let spans: Vec<_> = zram
        .iter()
        .flat_map(|r| img.spans_for_physical(r.first, r.end))
        .collect();
    let re = search::compile(Mode::Ascii, "password", false).unwrap();
    assert!(
        search::run(img.bytes(), &re, &spans, 10, &Progress::default())
            .0
            .is_empty()
    );

    // Tags go to their own file; the bundle is unchanged.
    let before = ufviewer::image::sha256_file(&bundle_path, |_, _| {}).unwrap();
    let tag_path = ufviewer::tags::path_for(&bundle_path);
    let mut tags = std::collections::BTreeMap::new();
    tags.insert(
        password.finding.id,
        "check against the lock screen".to_string(),
    );
    ufviewer::tags::save(&tag_path, &tags, &before).unwrap();
    assert_eq!(ufviewer::tags::load(&tag_path).unwrap(), tags);
    assert_eq!(
        ufviewer::image::sha256_file(&bundle_path, |_, _| {}).unwrap(),
        before
    );
}

#[test]
fn spans_for_physical_clip_to_each_range() {
    let mut data = header(0x1000, 0x1fff);
    data.extend(vec![0u8; 0x1000]);
    data.extend(header(0x8000, 0x8fff));
    data.extend(vec![0u8; 0x1000]);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.lime");
    std::fs::write(&path, &data).unwrap();
    let img = Image::open(&path).unwrap();
    assert_eq!(
        img.data_spans(),
        vec![
            (32, 32 + 0x1000),
            (32 + 0x1000 + 32, 32 + 0x1000 + 32 + 0x1000)
        ]
    );
    assert_eq!(
        img.spans_for_physical(0x1800, 0x8100),
        vec![(32 + 0x800, 32 + 0x1000), (0x1040, 0x1040 + 0x100)]
    );
    assert!(img.spans_for_physical(0x3000, 0x4000).is_empty());
}

#[test]
fn a_missing_tags_file_is_no_tags_and_a_bad_one_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("viewer-tags.json");
    assert!(ufviewer::tags::load(&p).unwrap().is_empty());
    std::fs::write(&p, "{broken").unwrap();
    assert!(ufviewer::tags::load(&p).is_err());
}

/// The headless check the installer's tests run: hashes match, then a changed
/// image and a missing sidecar are each reported.
#[test]
fn the_check_reports_matching_and_changed_files() {
    let Some(py) = python() else {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, image_path) = make(&py, &dir.path().join("rich"), true);
    let ok = ufviewer::check::run(&bundle_path, Some(&image_path));
    assert_eq!(ok.status, 0, "{:?}", ok.lines);
    assert!(ok.lines.contains(&"findings: 17".to_string()));
    assert!(ok.lines.iter().any(|l| l.ends_with("matches the bundle")));

    let changed = dir.path().join("changed.lime");
    let mut bytes = std::fs::read(&image_path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&changed, &bytes).unwrap();
    let bad = ufviewer::check::run(&bundle_path, Some(&changed));
    assert_eq!(bad.status, 1);
    assert!(bad
        .lines
        .iter()
        .any(|l| l.starts_with("image sha256: DIFFERS")));

    std::fs::remove_file(bundle_path.with_extension("sqlite.sha256")).unwrap();
    assert_eq!(ufviewer::check::run(&bundle_path, None).status, 1);
    assert_eq!(
        ufviewer::check::run(&dir.path().join("none.sqlite"), None).status,
        2
    );
}

#[test]
fn labelled_tags_round_trip_and_old_files_load_with_no_label() {
    use ufviewer::tags::{self, Tag};
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("viewer-tags.json");
    let mut t = std::collections::BTreeMap::new();
    t.insert(
        3,
        Tag {
            label: "Key evidence".into(),
            note: "check the sender".into(),
        },
    );
    tags::save_labelled(&p, &t, "abc").unwrap();
    assert_eq!(tags::load_labelled(&p).unwrap(), t);
    // A file written before 1.0.0 (format /1, notes only) still loads, with an empty label.
    let mut old = std::collections::BTreeMap::new();
    old.insert(5, "a note".to_string());
    tags::save(&p, &old, "abc").unwrap();
    let loaded = tags::load_labelled(&p).unwrap();
    assert_eq!(
        loaded[&5],
        Tag {
            label: String::new(),
            note: "a note".into()
        }
    );
    assert_eq!(tags::shown(&loaded[&5].label), "Tagged");
    assert_eq!(tags::colour_of("Key evidence"), [230, 80, 80]);
}

/// The rich fixture carries a kernel-checks.json, so a format 5 bundle has one row per kernel check.
#[test]
fn a_format_5_bundle_has_its_kernel_check_rows() {
    let Some(py) = python() else {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make(&py, &dir.path().join("rich"), true);
    let b = Bundle::open(&bundle_path).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/12");
    let checks = b.kernel_checks();
    let names: Vec<&str> = checks.iter().map(|c| c.check.as_str()).collect();
    assert_eq!(
        names,
        [
            "syscall_table",
            "selinux",
            "hidden_processes",
            "module_checks",
            "permissive_domains",
            "exception_vectors",
            "hook_tables"
        ]
    );
    assert_eq!(checks[0].state, "none found in what was read");
    assert_eq!(checks[0].indicators, Some(0));
    assert_eq!(checks[1].state, "not enforcing (indicator)");
    assert_eq!(checks[1].indicators, Some(1));
    assert_eq!(checks[2].state, "unknown (no pid table)");
    assert_eq!(checks[2].indicators, None);
    assert_eq!(checks[3].indicators, Some(1));
    assert!(checks[0].source.ends_with("kernel-checks.json"));
}

/// A kernel check whose indicator count is not an integer is shown as unknown, not dropped.
#[test]
fn a_non_integer_indicator_count_is_unknown_not_dropped() {
    let Some(py) = python() else {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make(&py, &dir.path().join("plain"), false);
    {
        let db = rusqlite::Connection::open(&bundle_path).unwrap();
        db.execute_batch(
            "INSERT INTO kernel_checks (check_name, state, detail, indicators, source) VALUES ('selinux', 'enforcing', '', 'many', 'kernel-checks.json');",
        )
        .unwrap();
    }
    let b = Bundle::open(&bundle_path).unwrap();
    let checks = b.kernel_checks();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].indicators, None);
}

/// A bundle made before format 5 still opens; it has no kernel checks, and its process indicators read.
#[test]
fn a_format_4_bundle_still_opens_without_kernel_checks() {
    let Some(py) = python() else {
        assert!(
            std::env::var("UF_REQUIRE_FIXTURE").is_err(),
            "UF_PYTHON is needed for the shared fixture"
        );
        eprintln!("skipped: set UF_PYTHON to run the shared-fixture test");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (bundle_path, _) = make(&py, &dir.path().join("plain"), false);
    {
        let db = rusqlite::Connection::open(&bundle_path).unwrap();
        db.execute_batch(
            "DROP TABLE kernel_checks;
             UPDATE meta SET value = 'unbreakableforensics-viewer/4' WHERE key = 'format';
             INSERT INTO process_indicators VALUES (500, 1, 'synthetic.app', 'root_app', 'indicator', 'high', 'runs as root', '', 'processes.csv');",
        )
        .unwrap();
    }
    let b = Bundle::open(&bundle_path).unwrap();
    assert_eq!(b.meta["format"], "unbreakableforensics-viewer/4");
    assert!(b.kernel_checks().is_empty());
    let found = b.process_indicators();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].pid, Some(500));
    assert_eq!(found[0].rule, "root_app");
    assert_eq!(found[0].kind, "indicator");
}
