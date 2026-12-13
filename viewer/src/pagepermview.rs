//! The kernel page-permission view's model: the rows ram-map read
//! from the kernel's own page tables, with a filter by state and by text.
//!
//! Each row's state is one of the Python tool's five words (`kernel/pageperms.py`); the view shows
//! them as written and adds no judgement. No user interface code here.

use crate::bundle::PagePermRow;

/// The tool's states in its own order; the filter's first choice, index 0, is every state.
pub const STATES: [&str; 5] = [
    "writable and executable",
    "differs from the clean build",
    "as expected",
    "not compared",
    "unknown",
];
/// The filter's choices: every state, then each state.
pub const STATE_FILTERS: [&str; 6] = [
    "every state",
    STATES[0],
    STATES[1],
    STATES[2],
    STATES[3],
    STATES[4],
];

/// The permissions found, in the tool's words ("read-only and executable"); "unknown" when the
/// row does not record them (a table that could not be read).
pub fn found(row: &PagePermRow) -> String {
    let w = match row.writable.trim() {
        "yes" => "writable",
        "no" => "read-only",
        _ => return "unknown".into(),
    };
    let x = match row.executable.trim() {
        "yes" => "executable",
        "no" => "not executable",
        _ => return "unknown".into(),
    };
    format!("{w} and {x}")
}

/// The virtual range as "start - end", or what is known of it.
pub fn range_text(row: &PagePermRow) -> String {
    let at = |v: Option<u64>| {
        v.map(|a| format!("{a:#018x}"))
            .unwrap_or_else(|| "?".into())
    };
    format!("{} - {}", at(row.virtual_start), at(row.virtual_end))
}

/// The physical address, or "unknown" when the row records none.
pub fn physical_text(row: &PagePermRow) -> String {
    row.physical_address
        .map(|a| format!("{a:#x}"))
        .unwrap_or_else(|| "unknown".into())
}

/// How many rows have each state, in the order of `STATES`.
pub fn state_counts(rows: &[PagePermRow]) -> [usize; 5] {
    let mut counts = [0; 5];
    for r in rows {
        if let Some(i) = STATES.iter().position(|s| *s == r.result) {
            counts[i] += 1;
        }
    }
    counts
}

/// The indexes of the rows with the chosen state (`state` indexes `STATE_FILTERS`; 0 is every
/// state) that hold `needle` in any shown field, ignoring case; in bundle order.
pub fn filter(rows: &[PagePermRow], state: usize, needle: &str) -> Vec<usize> {
    let wanted = state.checked_sub(1).and_then(|i| STATES.get(i)).copied();
    let needle = needle.trim().to_lowercase();
    rows.iter()
        .enumerate()
        .filter(|(_, r)| wanted.is_none_or(|s| r.result == s))
        .filter(|(_, r)| {
            needle.is_empty()
                || [
                    r.result.clone(),
                    range_text(r),
                    physical_text(r),
                    r.section.clone(),
                    r.expected.clone(),
                    found(r),
                    r.ram_map_class.clone(),
                    r.reason.clone(),
                ]
                .iter()
                .any(|f| f.to_lowercase().contains(&needle))
        })
        .map(|(i, _)| i)
        .collect()
}

/// The count in "N not judged", which the Python tool puts in the check's summary when it judged
/// no permission for some mappings (a table it could not read, or a table read during the copy,
/// where one bad entry can hide a real change); None when the summary has none.
pub fn not_judged(detail: &str) -> Option<&str> {
    let before = &detail[..detail.find(" not judged")?];
    let n = before.rsplit(' ').next()?;
    (!n.is_empty() && n.chars().all(|c| c.is_ascii_digit() || c == ',')).then_some(n)
}
