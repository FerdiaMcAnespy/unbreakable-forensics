//! Phone storage records and RAM-to-storage links in a format /3 bundle (made by
//! `unbreakableforensics combine`). The phone side follows Kai's reiko_acquisition
//! (https://github.com/Kaito-Yuzus/reiko_acquisition).

use crate::bundle::{LinkRow, PhoneRecord};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

pub const BOTH: &str = "in RAM and on storage";
pub const STORAGE_ONLY: &str = "on storage only";
/// The start of the "in RAM only" status; the full text explains what it can mean.
pub const RAM_ONLY_PREFIX: &str = "in RAM only";
pub const HIDDEN: &str = "[a password or key: tick \"Show passwords and keys\"]";

/// The three statuses, short, for filters and tiles.
pub const STATUS_FILTERS: &[&str] = &[
    "All",
    "In RAM and on storage",
    "In RAM only",
    "On storage only",
];

pub fn short_status(status: &str) -> &'static str {
    if status == BOTH {
        "In RAM and on storage"
    } else if status.starts_with(RAM_ONLY_PREFIX) {
        "In RAM only"
    } else if status == STORAGE_ONLY {
        "On storage only"
    } else {
        "Unknown"
    }
}

/// A record's fields as (name, value) pairs; passwords and keys are hidden unless `show_secrets`.
pub fn field_pairs(record: &PhoneRecord, show_secrets: bool) -> Vec<(String, String)> {
    let sensitive: Vec<String> = serde_json::from_str(&record.sensitive).unwrap_or_default();
    match serde_json::from_str::<serde_json::Value>(&record.fields) {
        Ok(serde_json::Value::Object(map)) => map
            .into_iter()
            .map(|(k, v)| {
                let text = match v {
                    serde_json::Value::String(s) => s,
                    serde_json::Value::Null => String::new(),
                    other => other.to_string(),
                };
                let text = if !show_secrets && sensitive.contains(&k) && !text.is_empty() {
                    HIDDEN.to_string()
                } else {
                    text
                };
                (k, text)
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// Whether a record's app, artefact, path, summary or time holds `needle` (lower case).
pub fn record_matches(record: &PhoneRecord, needle: &str) -> bool {
    needle.is_empty()
        || [
            &record.app,
            &record.artefact,
            &record.phone_path,
            &record.summary,
            &record.time_utc,
            &record.category,
        ]
        .iter()
        .any(|s| s.to_lowercase().contains(needle))
}

/// Whether a link passes the status filter (an index into `STATUS_FILTERS`) and the text filter.
pub fn link_matches(link: &LinkRow, status: usize, needle: &str) -> bool {
    let wanted = STATUS_FILTERS.get(status).copied().unwrap_or("All");
    (wanted == "All" || short_status(&link.status) == wanted)
        && (needle.is_empty()
            || link.value.to_lowercase().contains(needle)
            || link.label.to_lowercase().contains(needle))
}

/// Counts for the three statuses, in `STATUS_FILTERS` order after "All".
pub fn status_counts(links: &[LinkRow]) -> [usize; 3] {
    let mut out = [0; 3];
    for l in links {
        match short_status(&l.status) {
            "In RAM and on storage" => out[0] += 1,
            "In RAM only" => out[1] += 1,
            "On storage only" => out[2] += 1,
            _ => {}
        }
    }
    out
}

/// The saved copy of a phone file, when it is on disk: `saved_as` (relative to the phone run folder)
/// under the phone run the bundle recorded, `phone_run_path` relative to the bundle's folder, or for a
/// bundle made before that key, `phone_run_folder` beside the bundle's folder. None when the bundle
/// names no phone run, `saved_as` is empty or climbs out of the run, or no file is there.
pub fn saved_copy(
    bundle_dir: &Path,
    meta: &BTreeMap<String, String>,
    saved_as: &str,
) -> Option<PathBuf> {
    let saved = Path::new(saved_as);
    if saved_as.is_empty()
        || !saved
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return None;
    }
    let recorded = |k: &str| meta.get(k).filter(|v| !v.is_empty());
    let run = match recorded("phone_run_path") {
        Some(rel) => bundle_dir.join(rel),
        None => bundle_dir.parent()?.join(recorded("phone_run_folder")?),
    };
    Some(run.join(saved)).filter(|p| p.is_file())
}
