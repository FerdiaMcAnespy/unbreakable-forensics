//! The info-circle texts: every view and Inspector section has one, short and plain.

use ufviewer::help;

#[test]
fn every_view_and_inspector_section_has_an_info_text() {
    for topic in [
        "Overview",
        "Findings",
        "Messages",
        "Timeline",
        "Map",
        "Processes",
        "Threat checks",
        "Kernel code",
        "Hook triage",
        "Process triage",
        "Compare runs",
        "Channels",
        "Memory map",
        "Search",
        "Raw data",
        "Phone storage",
        "Images & media",
        "Passwords & logins",
        "RAM and storage",
        "Sources",
        "Rebuild in emulator",
        "External tools",
        "Jobs",
        "What this is",
        "Assessment",
        "Suggested tags",
        "Tag and note",
        "Found in",
        "Where in memory",
    ] {
        let text = help::text(topic);
        assert!(!text.is_empty(), "no info text for {topic}");
        assert!(text.len() <= 420, "{topic} is too long to read on hover");
        assert!(!text.contains('!'), "{topic} has an exclamation mark");
        assert!(text.is_ascii(), "{topic} is not ASCII");
    }
    assert_eq!(help::text("no such topic"), "");
}

#[test]
fn status_short_keeps_a_short_message_whole() {
    let (s, cut) = help::status_short("Image opened read-only and hashed.");
    assert_eq!(s, "Image opened read-only and hashed.");
    assert!(!cut);
}

#[test]
fn status_short_keeps_only_the_first_sentence() {
    let msg = "0xffffffc008001000 cannot be placed: it is outside the kernel text. Use Go to with a physical address instead.";
    let (s, cut) = help::status_short(msg);
    assert_eq!(
        s,
        "0xffffffc008001000 cannot be placed: it is outside the kernel text."
    );
    assert!(cut);
}

#[test]
fn status_short_does_not_split_inside_a_number() {
    let (s, cut) = help::status_short("Version 1.2 is open");
    assert_eq!(s, "Version 1.2 is open");
    assert!(!cut);
}

#[test]
fn status_short_cuts_a_long_sentence_at_a_word() {
    let msg = "word ".repeat(60);
    let (s, cut) = help::status_short(&msg);
    assert!(cut);
    assert!(s.ends_with("..."));
    assert!(s.chars().count() <= help::STATUS_SHORT_MAX + 3);
}

#[test]
fn spaced_list_puts_a_space_after_each_comma() {
    assert_eq!(
        help::spaced_list("euid,real_cred_differs,cap_effective"),
        "euid, real_cred_differs, cap_effective"
    );
    assert_eq!(help::spaced_list(""), "");
}
