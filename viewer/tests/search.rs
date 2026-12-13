//! Tests on synthetic data only.

use ufviewer::search::{self, Hit, Mode, Progress, OVERLAP, PIECE};

fn find(data: &[u8], mode: Mode, q: &str, ignore_case: bool) -> Vec<u64> {
    let re = search::compile(mode, q, ignore_case).unwrap();
    let (hits, _) = search::run(
        data,
        &re,
        &[(0, data.len() as u64)],
        1000,
        &Progress::default(),
    );
    hits.iter().map(|h| h.offset).collect()
}

#[test]
fn ascii_search_with_and_without_case() {
    let data = b"..Password=abc..password=xyz..";
    assert_eq!(find(data, Mode::Ascii, "password", false), vec![16]);
    assert_eq!(find(data, Mode::Ascii, "password", true), vec![2, 16]);
    assert!(search::compile(Mode::Ascii, "caf\u{e9}", false).is_err());
    assert!(search::compile(Mode::Ascii, "", false).is_err());
}

#[test]
fn ascii_special_characters_are_literal() {
    let data = b"a.b axb a.b";
    assert_eq!(find(data, Mode::Ascii, "a.b", false), vec![0, 8]);
}

#[test]
fn utf16le_search_finds_java_strings() {
    let mut data = vec![0u8; 8];
    data.extend("station".encode_utf16().flat_map(|u| u.to_le_bytes()));
    data.extend([0u8; 4]);
    assert_eq!(find(&data, Mode::Utf16Le, "station", false), vec![8]);
    assert_eq!(find(&data, Mode::Utf16Le, "STATION", true), vec![8]);
    assert!(find(&data, Mode::Ascii, "station", false).is_empty());
}

#[test]
fn hex_search_with_wildcards() {
    let data = [0u8, 0xff, 0xd8, 0xff, 0xe0, 0, 0xff, 0xd8, 0xff, 0xe1];
    assert_eq!(find(&data, Mode::Hex, "FF D8 FF ??", false), vec![1, 6]);
    assert_eq!(find(&data, Mode::Hex, "ffd8ffe1", false), vec![6]);
    assert!(search::compile(Mode::Hex, "FF D", false).is_err());
    assert!(search::compile(Mode::Hex, "GG", false).is_err());
}

#[test]
fn regex_search_over_bytes() {
    let data = b"xx typedWord=hello\x00 typedWord=a\x00";
    assert_eq!(
        find(data, Mode::Regex, "typedWord=[a-z]{3,}", false),
        vec![3]
    );
    assert!(search::compile(Mode::Regex, "(unclosed", false).is_err());
}

#[test]
fn a_match_across_a_piece_join_is_found_once() {
    let start = PIECE as usize - 3;
    let mut data = vec![0u8; PIECE as usize + OVERLAP as usize];
    data[start..start + 6].copy_from_slice(b"secret");
    assert_eq!(
        find(&data, Mode::Ascii, "secret", false),
        vec![start as u64]
    );
}

#[test]
fn ranges_are_searched_apart_and_the_limit_stops_early() {
    let data = b"abcabcabc";
    let re = search::compile(Mode::Ascii, "ca", false).unwrap();
    // Two spans that split "ca" at offset 3: no match may join them.
    let (hits, _) = search::run(data, &re, &[(0, 3), (3, 9)], 10, &Progress::default());
    assert_eq!(hits, vec![Hit { offset: 5, len: 2 }]);
    let re = search::compile(Mode::Ascii, "a", false).unwrap();
    let (hits, limited) = search::run(data, &re, &[(0, 9)], 2, &Progress::default());
    assert_eq!(hits.len(), 2);
    assert!(limited);
}

#[test]
fn a_cancelled_search_stops() {
    let p = Progress::default();
    p.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
    let re = search::compile(Mode::Ascii, "a", false).unwrap();
    let (hits, limited) = search::run(b"aaaa", &re, &[(0, 4)], 10, &p);
    assert!(hits.is_empty() && !limited);
}

#[test]
fn previews_show_printable_text_only() {
    let data = b"\x00\x01hello\xff";
    assert_eq!(search::preview(data, 2, 5, 2), "..hello.");
    let utf16: Vec<u8> = "hi".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    assert_eq!(
        search::decoded(&utf16, Hit { offset: 0, len: 4 }, Mode::Utf16Le),
        "hi"
    );
}
