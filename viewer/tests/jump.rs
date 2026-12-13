//! Finding to raw bytes: where a double-click jumps and what the "where to look" line says.
//! Synthetic findings only.

use ufviewer::bundle::{Finding, Region};
use ufviewer::hex;
use ufviewer::model;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn at_and_len_are_taken_out_of_the_command_line() {
    let (rest, at) =
        hex::split_at_args(args(&["b.sqlite", "--at", "0x40", "i.lime", "--len", "8"]));
    assert_eq!(rest, args(&["b.sqlite", "i.lime"]));
    assert_eq!(at, Some((0x40, 8)));
}

#[test]
fn at_without_len_highlights_one_byte_and_decimal_works() {
    let (rest, at) = hex::split_at_args(args(&["b.sqlite", "i.lime", "--at", "64"]));
    assert_eq!(rest, args(&["b.sqlite", "i.lime"]));
    assert_eq!(at, Some((64, 1)));
}

#[test]
fn a_bad_at_value_gives_no_jump_and_plain_arguments_pass_through() {
    let (_, at) = hex::split_at_args(args(&["b.sqlite", "--at", "zz"]));
    assert_eq!(at, None);
    let (rest, at) = hex::split_at_args(args(&["b.sqlite", "i.lime"]));
    assert_eq!(rest, args(&["b.sqlite", "i.lime"]));
    assert_eq!(at, None);
}

fn located() -> Finding {
    Finding {
        id: 1,
        physical_address: Some(0x4000_1234),
        file_offset: Some(0x99),
        value: "abcd".into(),
        ..Finding::default()
    }
}

#[test]
fn the_jump_uses_the_physical_address_when_the_image_holds_it() {
    let at = model::raw_target(&located(), |pa| Some(pa - 0x4000_0000 + 32));
    assert_eq!(at, Some((0x1234 + 32, 4)));
}

#[test]
fn the_jump_falls_back_to_the_recorded_file_offset() {
    assert_eq!(model::raw_target(&located(), |_| None), Some((0x99, 4)));
    let bare = Finding {
        value: "x".into(),
        ..Finding::default()
    };
    assert_eq!(model::raw_target(&bare, |_| Some(0)), None);
}

#[test]
fn where_to_look_names_process_region_backing_file_and_page() {
    let f = Finding {
        pid: Some(42),
        process: "com.example.app".into(),
        virtual_address: Some(0x7000_0010),
        ..located()
    };
    let region = Region {
        pid: Some(42),
        start: Some(0x7000_0000),
        end: Some(0x7000_2000),
        permissions: "r--p".into(),
        name: "/data/app/example/base.apk".into(),
        ..Region::default()
    };
    let line = model::where_to_look(&f, Some(&region));
    assert!(line.contains("process com.example.app (pid 42)"), "{line}");
    assert!(
        line.contains("region r--p 0x70000000..0x70002000"),
        "{line}"
    );
    assert!(
        line.contains("backed by /data/app/example/base.apk"),
        "{line}"
    );
    assert!(line.contains("physical page 0x40001000"), "{line}");
}

#[test]
fn where_to_look_names_the_file_of_a_page_cache_page() {
    let f = Finding {
        memory_label: "page cache".into(),
        page_detail: "/data/data/example/databases/a.db".into(),
        ..located()
    };
    let line = model::where_to_look(&f, None);
    assert!(line.contains("no single owning process"), "{line}");
    assert!(
        line.contains("file cache: /data/data/example/databases/a.db"),
        "{line}"
    );
}

#[test]
fn where_to_look_keeps_unknowns_unknown() {
    let line = model::where_to_look(&Finding::default(), None);
    assert!(line.contains("no single owning process"), "{line}");
    assert!(line.contains("physical page unknown"), "{line}");
}
