//! The Channels page: a `channels` folder opened read-only.
//!
//! The Python tool writes `channels.json`, `channels.csv` and `SHA256SUMS`: who holds a channel
//! to whom, as edges between processes, each with the address of the kernel record that shows
//! it. This module checks `channels.json` against `SHA256SUMS`, then lays the edges out as one
//! table, the widely held objects at its end. An edge says that a process holds a reference to an
//! object or has the same object open as another; the page adds nothing to that. No user
//! interface code here.

use crate::hookview::{read_capped, sums};
use crate::triageview::Table;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;

pub const FORMAT: &str = "unbreakableforensics-channels/1";
/// The largest `channels.json` read.
pub const MAX_JSON: u64 = 256 * 1024 * 1024;
/// The table's columns, in the order of `channels.csv` without the two record names.
pub const COLUMNS: &[&str] = &[
    "kind",
    "category",
    "holder_pid",
    "holder_process",
    "holder_fd",
    "other_pid",
    "other_process",
    "other_fd",
    "object",
    "record_address",
    "other_record_address",
    "detail",
    "statement",
];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChannelsFolder {
    pub tool: String,
    pub image_name: String,
    pub image_sha256: String,
    pub image_unchanged: Option<bool>,
    pub wording: String,
    /// One line per part: "binder: read, 4 edges" or why it was not read.
    pub parts: Vec<String>,
    pub process_list_warning: String,
    /// What to read first: the experimental label of the kernel and the capture trust mark.
    pub warnings: Vec<String>,
    /// How capture trust came out, and how many names the PC-data guard withheld.
    pub notes: Vec<String>,
    /// "N of M processes with open files are in no edge", or "not recorded".
    pub without_edges: String,
    pub edges: Table,
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn field(v: &Value, key: &str) -> String {
    v.get(key).map(text).unwrap_or_default()
}

/// One table row from an edge, in COLUMNS order.
pub fn edge_row(edge: &Value) -> Vec<String> {
    COLUMNS.iter().map(|c| field(edge, c)).collect()
}

/// One table row from a widely held object: its count goes in the detail column.
pub fn widely_held_row(item: &Value) -> Vec<String> {
    COLUMNS
        .iter()
        .map(|c| match *c {
            "kind" => "widely held".to_string(),
            "detail" => format!("{} processes", field(item, "processes")),
            other => field(item, other),
        })
        .collect()
}

/// Open a `channels` folder. `channels.json` must be listed in `SHA256SUMS` and match it, and be
/// of this format; otherwise the whole folder is refused, with the reason.
pub fn load(folder: &Path) -> Result<ChannelsFolder, String> {
    let listed = sums(&String::from_utf8_lossy(&read_capped(
        &folder.join("SHA256SUMS"),
        1024 * 1024,
    )?));
    let raw = read_capped(&folder.join("channels.json"), MAX_JSON)?;
    let want = listed
        .get("channels.json")
        .ok_or("channels.json is not listed in SHA256SUMS")?;
    if &format!("{:x}", Sha256::digest(&raw)) != want {
        return Err(
            "channels.json does not match its SHA-256 in SHA256SUMS: the folder was changed".into(),
        );
    }
    let doc: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("channels.json is not JSON: {e}"))?;
    let format = field(&doc, "format");
    if format != FORMAT {
        return Err(format!("channels.json has format {format:?}, not {FORMAT}"));
    }
    let image = doc.get("image").cloned().unwrap_or(Value::Null);
    let parts = doc
        .get("parts")
        .and_then(Value::as_object)
        .map(|parts| {
            parts
                .iter()
                .map(|(name, part)| {
                    format!(
                        "{}: {}, {} edges",
                        name.replace('_', " "),
                        field(part, "state"),
                        field(part, "edges")
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let list = |key: &str| {
        doc.get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let mut rows: Vec<Vec<String>> = list("edges").iter().map(edge_row).collect();
    rows.extend(list("widely_held").iter().map(widely_held_row));
    let without_edges = match (
        doc.get("processes_without_edges").and_then(Value::as_u64),
        doc.get("processes_with_open_files").and_then(Value::as_u64),
    ) {
        (Some(none), Some(all)) => {
            format!("{none} of {all} processes with open files are in no edge")
        }
        _ => "not recorded".to_string(),
    };
    let lines = |key: &str| -> Vec<String> {
        list(key)
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect()
    };
    Ok(ChannelsFolder {
        warnings: lines("warnings"),
        notes: lines("notes"),
        tool: field(&doc, "tool"),
        image_name: field(&image, "name"),
        image_sha256: field(&image, "sha256"),
        image_unchanged: image.get("unchanged").and_then(Value::as_bool),
        wording: field(&doc, "wording"),
        parts,
        process_list_warning: field(&doc, "process_list_warning"),
        without_edges,
        edges: Table {
            title: "Channels".into(),
            columns: COLUMNS.iter().map(|c| c.to_string()).collect(),
            rows,
        },
    })
}
