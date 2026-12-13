//! The per-process page: what the viewer shows for one process, worked out from the bundle's rows.
//! No user interface code here, so all of it can be tested.
//!
//! Every value is shown as recorded, and every line has text: a value that is not known says
//! "unknown" and why, and one that was never read says "not read". Nothing is guessed, except the
//! app package, which the Python tool guesses from the name and which is always labelled as a guess.

use crate::bundle::{HiddenProcessRow, IndicatorMatch, OpenFile, Process, ProcessIndicator};
use std::collections::BTreeMap;

pub const CHAIN_FIRST: &str = "none (the first task)";
pub const CHAIN_NOT_READ: &str = "unknown (parent not read)";
pub const CHAIN_SEPARATOR: &str = " > ";
pub const MAX_CHAIN: usize = 64;
pub const NOT_RECORDED: &str = "unknown (not recorded: the bundle was made before 1.19.0)";
pub const PACKAGE_LABEL: &str = "guessed from the name";

/// One part of a parent chain: a PID that can be jumped to, or text saying why the chain stops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainLink {
    pub pid: Option<i64>,
    pub text: String,
}

/// The parts of a chain as the bundle stores it ("700 > 1"); a part that is not a bare PID has no PID.
pub fn chain_links(chain: &str) -> Vec<ChainLink> {
    chain
        .split(CHAIN_SEPARATOR)
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(|part| ChainLink {
            pid: part.parse::<i64>().ok(),
            text: part.to_string(),
        })
        .collect()
}

/// The chain of parents built from the ppid column, with the same rules as the Python tool's
/// `process_view.chain_for`: it stops at PID 0, 1 or 2, names a loop, and says when a parent is not
/// in the list or was not read.
pub fn chain_from_ppid(p: &Process, all: &[Process]) -> String {
    if p.pid == Some(0) {
        return CHAIN_FIRST.to_string();
    }
    let mut parent_of: BTreeMap<i64, Option<i64>> = BTreeMap::new();
    for q in all {
        if let Some(pid) = q.pid {
            parent_of.entry(pid).or_insert(q.ppid);
        }
    }
    let mut parts: Vec<String> = Vec::new();
    let mut seen: Vec<i64> = p.pid.into_iter().collect();
    let mut parent = p.ppid;
    for _ in 0..MAX_CHAIN {
        let Some(id) = parent else {
            parts.push(CHAIN_NOT_READ.to_string());
            return parts.join(CHAIN_SEPARATOR);
        };
        if seen.contains(&id) {
            parts.push(format!("loop (back to {id})"));
            return parts.join(CHAIN_SEPARATOR);
        }
        if id != 0 && !parent_of.contains_key(&id) {
            parts.push(format!(
                "{id} (not in the process list; its parents are unknown)"
            ));
            return parts.join(CHAIN_SEPARATOR);
        }
        parts.push(id.to_string());
        if matches!(id, 0..=2) {
            return parts.join(CHAIN_SEPARATOR);
        }
        seen.push(id);
        parent = parent_of.get(&id).copied().flatten();
    }
    parts.push(format!("unknown (chain longer than {MAX_CHAIN} parents)"));
    parts.join(CHAIN_SEPARATOR)
}

/// The chain to show: the bundle's own, or one built from ppid for a bundle made before format 7.
pub fn chain_of(p: &Process, all: &[Process]) -> String {
    if p.parent_chain.trim().is_empty() {
        chain_from_ppid(p, all)
    } else {
        p.parent_chain.clone()
    }
}

/// A length of time as a person reads it: 45 s, 12 min 5 s, 3 h 4 min, 2 d 5 h.
pub fn duration(seconds: f64) -> String {
    let whole = if seconds.is_finite() && seconds > 0.0 {
        seconds as u64
    } else {
        0
    };
    let (days, rest) = (whole / 86_400, whole % 86_400);
    let (hours, rest) = (rest / 3600, rest % 3600);
    let (minutes, secs) = (rest / 60, rest % 60);
    if days > 0 {
        format!("{days} d {hours} h")
    } else if hours > 0 {
        format!("{hours} h {minutes} min")
    } else if minutes > 0 {
        format!("{minutes} min {secs} s")
    } else {
        format!("{secs} s")
    }
}

/// When the process started, counted from boot.
pub fn start_text(p: &Process) -> String {
    if !p.per_process {
        return NOT_RECORDED.to_string();
    }
    match p.start_seconds {
        Some(s) if s < 60.0 => format!("{s:.1} s after boot"),
        Some(s) => format!("{s:.1} s after boot ({} after boot)", duration(s)),
        None => "unknown (start time not read)".to_string(),
    }
}

/// The age at the capture with its basis, or why it is unknown.
pub fn age_text(p: &Process) -> String {
    if !p.per_process {
        return NOT_RECORDED.to_string();
    }
    let basis = if p.uptime_basis.is_empty() {
        "unknown"
    } else {
        p.uptime_basis.as_str()
    };
    match p.age_seconds {
        Some(a) if basis.starts_with("lower bound") => {
            format!("at least {} (basis: {basis})", duration(a))
        }
        Some(a) => format!("{} (basis: {basis})", duration(a)),
        None if p.start_seconds.is_none() => "unknown (start time not read)".to_string(),
        None => format!("unknown (basis: {basis})"),
    }
}

/// The started-from file, or why it is not known.
pub fn exe_text(p: &Process) -> String {
    if !p.per_process {
        return NOT_RECORDED.to_string();
    }
    if p.exe_path.trim().is_empty() {
        "unknown (not recorded)".to_string()
    } else {
        p.exe_path.clone()
    }
}

/// The app package, always labelled as a guess from the name.
pub fn package_text(p: &Process) -> String {
    if !p.per_process {
        return NOT_RECORDED.to_string();
    }
    if p.package_guess.is_empty() {
        format!("none ({PACKAGE_LABEL}: the name does not look like an app package)")
    } else {
        format!("{} ({PACKAGE_LABEL})", p.package_guess)
    }
}

/// The open files listed for this process, by descriptor.
pub fn open_files_of(pid: i64, files: &[OpenFile]) -> Vec<OpenFile> {
    let mut out: Vec<OpenFile> = files
        .iter()
        .filter(|f| f.pid == Some(pid))
        .cloned()
        .collect();
    out.sort_by_key(|f| f.fd);
    out
}

/// How many open files, with where the number comes from.
pub fn open_files_text(p: &Process, listed: usize, bundle_has_list: bool) -> String {
    if bundle_has_list {
        let total = p.open_file_count.unwrap_or(listed as i64);
        if total > listed as i64 {
            return format!(
                "{total} (listed below: {listed}; the others were hidden as possible data from the PC)"
            );
        }
        return format!("{total}");
    }
    if !p.per_process {
        return NOT_RECORDED.to_string();
    }
    match p.open_file_count {
        Some(n) => format!("{n} (count only: this run has no open-files.csv list)"),
        None => "unknown (not recorded)".to_string(),
    }
}

/// The plain text for a value that may be missing.
pub fn known_or(value: Option<i64>, missing: &str) -> String {
    value
        .map(|v| v.to_string())
        .unwrap_or_else(|| missing.to_string())
}

/// The process's own lines for the per-process page: (label, value). No value is ever empty.
pub fn detail_lines(p: &Process) -> Vec<(&'static str, String)> {
    let text = |s: &str, missing: &str| {
        if s.trim().is_empty() {
            missing.to_string()
        } else {
            s.to_string()
        }
    };
    vec![
        ("Name", text(&p.name, "unknown (name not read)")),
        ("PID", known_or(p.pid, "unknown (not read)")),
        ("User ID", known_or(p.uid, "unknown (not read)")),
        ("Threads", known_or(p.threads, "unknown (not read)")),
        ("State", text(&p.state, "unknown (not read)")),
        (
            "Kernel thread",
            text(&p.kernel_thread, "unknown (not recorded)"),
        ),
        ("Started from", exe_text(p)),
        ("App package", package_text(p)),
        ("Started", start_text(p)),
        ("Age at the capture", age_text(p)),
    ]
}

/// The rule matches for this process (Threat checks' process indicators).
pub fn indicators_of(pid: i64, all: &[ProcessIndicator]) -> Vec<ProcessIndicator> {
    all.iter().filter(|i| i.pid == Some(pid)).cloned().collect()
}

/// The hidden process check's rows for this PID.
pub fn hidden_of(pid: i64, rows: &[HiddenProcessRow]) -> Vec<HiddenProcessRow> {
    rows.iter()
        .filter(|r| r.pid == Some(pid))
        .cloned()
        .collect()
}

/// A hidden process row as one line.
pub fn hidden_line(row: &HiddenProcessRow) -> String {
    let mut line = row.kind.clone();
    if row.indicator == "yes" {
        line.push_str(" (indicator)");
    }
    if !row.detail.is_empty() {
        line.push_str(&format!(": {}", row.detail));
    }
    if !row.timing.is_empty() {
        line.push_str(&format!("; timing: {}", row.timing));
    }
    line
}

// ---- Indicator file hits (bundle format 9) -------------------------------------------------------

pub const INDICATOR_STATE_KEY: &str = "indicator_state";
pub const STATE_NO_FILE: &str = "no indicator file given";
pub const STATE_UNREADABLE: &str = "indicator file given but none could be read";
pub const INDICATOR_NOT_RECORDED: &str =
    "Not recorded: this bundle was made before format 9, so it holds no indicator file results. \
     That is not a clean result.";
pub const INDICATOR_NO_FILE: &str =
    "No indicator file was given for this run, so no indicator check was made. That is not a clean \
     result and not a no-hit result: nothing was compared with any list.";
pub const INDICATOR_UNREADABLE: &str =
    "An indicator file was given, but none of the files could be read, so nothing was matched. That \
     is not a clean result and not a no-hit result.";
pub const INDICATOR_NO_HIT: &str =
    "No indicator from the file matched this process. That is not a clean result: the kinds listed \
     below were not checked, zram is not decompressed, pages the image does not hold are gaps, and a \
     list only knows what its authors published.";
pub const HIT_NOTE: &str =
    "An indicator to investigate, not proof. This value from the indicator file equals a value the \
     tool read from the RAM image. It does not show that the phone is compromised, that the app or \
     process is malware, or that a connection was made.";
pub const HIT_TEXT_NOTE: &str =
    "Bytes with this value were in memory this process maps at the capture. That does not show who \
     wrote them, when, or that the name was ever contacted.";
/// Used when a /9 bundle has an indicator state but no limits row.
pub const DEFAULT_LIMITS: [&str; 2] = [
    "zram is not decompressed: a page swapped to zram is a gap for this check.",
    "A page that is not present, or that the image does not hold, is a gap.",
];
pub const ORIGIN_APP_MEMORY: &str = "app-memory";

/// What the bundle says about the indicator file for the whole run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndicatorState {
    /// A bundle made before format 9: no result either way.
    NotRecorded,
    NoFile,
    Unreadable,
    Given,
}

/// The run's indicator file state, from the bundle's meta rows.
pub fn indicator_state(meta: &BTreeMap<String, String>) -> IndicatorState {
    match meta.get(INDICATOR_STATE_KEY).map(String::as_str) {
        None => IndicatorState::NotRecorded,
        Some(STATE_NO_FILE) => IndicatorState::NoFile,
        Some(STATE_UNREADABLE) => IndicatorState::Unreadable,
        Some(_) => IndicatorState::Given,
    }
}

/// The hits for this process.
pub fn indicator_matches_of(pid: i64, all: &[IndicatorMatch]) -> Vec<IndicatorMatch> {
    all.iter().filter(|m| m.pid == Some(pid)).cloned().collect()
}

/// One hit as one line: the kind and the listed value, how it matched, where, and who listed it.
pub fn indicator_match_line(m: &IndicatorMatch) -> String {
    let mut line = format!("{}: {} ({}; {}", m.kind, m.value, m.basis, m.where_found);
    if !m.matched_text.is_empty() {
        line.push_str(&format!("; matched text {}", m.matched_text));
    }
    line.push(')');
    if !m.region.is_empty() {
        let at = if m.virtual_address.is_empty() {
            "unknown address"
        } else {
            &m.virtual_address
        };
        line.push_str(&format!("; region {} at {at}", m.region));
    }
    if m.collections.is_empty() {
        line.push_str("; no collection named");
    } else {
        line.push_str(&format!("; listed under {}", m.collections));
    }
    if !m.note.is_empty() {
        line.push_str(&format!("; {}", m.note));
    }
    line
}

/// The wording that goes with the hits: always the first, and the memory one when a hit came from text.
pub fn indicator_hit_wording(hits: &[IndicatorMatch]) -> Vec<&'static str> {
    let mut out = vec![HIT_NOTE];
    if hits.iter().any(|h| h.origin == ORIGIN_APP_MEMORY) {
        out.push(HIT_TEXT_NOTE);
    }
    out
}

/// The line that says what the run's indicator check was, when it was not a check with hits to list.
/// None when the check ran and this process has hits: their own wording is shown then.
pub fn indicator_status_line(state: IndicatorState, hits: usize) -> Option<&'static str> {
    match state {
        IndicatorState::NotRecorded => Some(INDICATOR_NOT_RECORDED),
        IndicatorState::NoFile => Some(INDICATOR_NO_FILE),
        IndicatorState::Unreadable => Some(INDICATOR_UNREADABLE),
        IndicatorState::Given if hits == 0 => Some(INDICATOR_NO_HIT),
        IndicatorState::Given => None,
    }
}

fn meta_lines(meta: &BTreeMap<String, String>, key: &str) -> Vec<String> {
    meta.get(key)
        .map(|text| {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The limits of the check, as the bundle recorded them; the two fixed ones when it recorded none.
/// Empty when the run had no indicator check, because there is nothing to limit.
pub fn indicator_limits(meta: &BTreeMap<String, String>) -> Vec<String> {
    match indicator_state(meta) {
        IndicatorState::NotRecorded | IndicatorState::NoFile => Vec::new(),
        IndicatorState::Unreadable | IndicatorState::Given => {
            let lines = meta_lines(meta, "indicator_limits");
            if lines.is_empty() {
                DEFAULT_LIMITS.iter().map(|l| l.to_string()).collect()
            } else {
                lines
            }
        }
    }
}

/// The kinds the run did not check, one line each ("kind: reason").
pub fn indicator_kinds_not_checked(meta: &BTreeMap<String, String>) -> Vec<String> {
    meta_lines(meta, "indicator_kinds_not_checked")
}
