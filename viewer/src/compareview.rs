//! The Compare runs page: a `compare-runs` folder opened read-only.
//!
//! The Python tool writes `compare.json`, `differences.csv` and `SHA256SUMS`. This module checks
//! every listed file against `SHA256SUMS` before using any of them, then reads the differences
//! from `compare.json`. A difference is a difference between two readings; nothing here says what
//! happened between the two captures or why. No user interface code here.

use crate::hookview::{read_capped, sums};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

pub const FORMAT: &str = "unbreakableforensics-compare/1";
pub const MAX_FILE: u64 = 256 * 1024 * 1024;
/// The files a compare folder holds besides SHA256SUMS; `compare.json` must be listed.
const FILES: [&str; 2] = ["compare.json", "differences.csv"];
/// The column titles of the differences table, in the order of `Difference::cells`.
pub const COLUMNS: [&str; 6] = ["Table", "Key", "Difference", "Field", "First", "Second"];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Difference {
    pub table: String,
    pub key: String,
    pub difference: String,
    pub field: String,
    pub first: String,
    pub second: String,
}

impl Difference {
    pub fn cells(&self) -> [&str; 6] {
        [
            &self.table,
            &self.key,
            &self.difference,
            &self.field,
            &self.first,
            &self.second,
        ]
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CompareFolder {
    pub tool: String,
    pub first: String,
    pub second: String,
    pub wording: String,
    pub notes: Vec<String>,
    /// What to read first about each run: its warnings (the experimental label among them) and
    /// its capture trust state, each line starting with the run it is about.
    pub read_first: Vec<String>,
    /// (field, state) for each run record field: same, differ or not recorded.
    pub record: Vec<(String, String)>,
    /// (table, state, differences) for each table compared or not.
    pub tables: Vec<(String, String, u64)>,
    pub rows: Vec<Difference>,
}

fn text(v: &Value, key: &str) -> String {
    match v.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

fn list<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

/// One run's "read this first" lines: its warnings, then its capture trust state.
fn side_lines(name: &str, side: &Value) -> Vec<String> {
    let mut lines: Vec<String> = match side.get("read_first").and_then(Value::as_array) {
        Some(warnings) => warnings
            .iter()
            .filter_map(|w| w.as_str().map(|w| format!("{name} run: {w}")))
            .collect(),
        None => vec![format!("{name} run: no run status is recorded")],
    };
    let trust = side.get("capture_trust").cloned().unwrap_or(Value::Null);
    let names = |key: &str| {
        list(&trust, key)
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let state = match text(&trust, "state") {
        s if s.is_empty() => "not recorded".to_string(),
        s => s,
    };
    let detail = if names("disagreeing").is_empty() {
        String::new()
    } else {
        format!(
            " ({}); results carrying the mark: {}",
            names("disagreeing"),
            names("marked_results")
        )
    };
    lines.push(format!("{name} run: capture trust: {state}{detail}"));
    lines
}

/// Read `compare.json` into the page model.
pub fn parse(raw: &[u8]) -> Result<CompareFolder, String> {
    let doc: Value =
        serde_json::from_slice(raw).map_err(|e| format!("compare.json is not JSON: {e}"))?;
    if text(&doc, "format") != FORMAT {
        return Err(format!(
            "compare.json has format {:?}, not {FORMAT}",
            text(&doc, "format")
        ));
    }
    let side = |name: &str| {
        let s = doc.get(name).cloned().unwrap_or(Value::Null);
        format!("{} ({})", text(&s, "folder"), text(&s, "checked_against"))
    };
    let mut read_first = Vec::new();
    for (name, key) in [("First", "first"), ("Second", "second")] {
        read_first.extend(side_lines(name, doc.get(key).unwrap_or(&Value::Null)));
    }
    Ok(CompareFolder {
        read_first,
        tool: text(&doc, "tool"),
        first: side("first"),
        second: side("second"),
        wording: text(&doc, "wording"),
        notes: list(&doc, "notes")
            .filter_map(|n| n.as_str().map(str::to_string))
            .collect(),
        record: list(&doc, "run_record")
            .map(|r| (text(r, "field"), text(r, "state")))
            .collect(),
        tables: list(&doc, "tables")
            .map(|t| {
                (
                    text(t, "table"),
                    text(t, "state"),
                    t.get("differences").and_then(Value::as_u64).unwrap_or(0),
                )
            })
            .collect(),
        rows: list(&doc, "differences")
            .map(|d| Difference {
                table: text(d, "table"),
                key: text(d, "key"),
                difference: text(d, "difference"),
                field: text(d, "field"),
                first: text(d, "first"),
                second: text(d, "second"),
            })
            .collect(),
    })
}

/// Open a compare folder. Every listed file is checked against `SHA256SUMS` first; a missing,
/// unknown, oversized or changed file refuses the whole folder, with the reason.
pub fn load(folder: &Path) -> Result<CompareFolder, String> {
    let sums_raw = read_capped(&folder.join("SHA256SUMS"), MAX_FILE)?;
    let listed = sums(&String::from_utf8_lossy(&sums_raw));
    if !listed.contains_key("compare.json") {
        return Err("compare.json is not listed in SHA256SUMS".to_string());
    }
    let mut json = Vec::new();
    for (name, want) in &listed {
        if !FILES.contains(&name.as_str()) {
            return Err(format!(
                "SHA256SUMS names {name:?}, which is not a compare file"
            ));
        }
        let data = read_capped(&folder.join(name), MAX_FILE)?;
        if &format!("{:x}", Sha256::digest(&data)) != want {
            return Err(format!(
                "{name} does not match its SHA-256 in SHA256SUMS: the folder was changed"
            ));
        }
        if name == "compare.json" {
            json = data;
        }
    }
    parse(&json)
}

/// The rows whose cells contain the filter text (any case); every row when the filter is blank.
pub fn filter(rows: &[Difference], needle: &str) -> Vec<usize> {
    let needle = needle.trim().to_lowercase();
    (0..rows.len())
        .filter(|&i| {
            needle.is_empty()
                || rows[i]
                    .cells()
                    .iter()
                    .any(|c| c.to_lowercase().contains(&needle))
        })
        .collect()
}
