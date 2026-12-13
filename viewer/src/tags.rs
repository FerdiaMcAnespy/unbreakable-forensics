//! The examiner's tags and notes. They are kept in `viewer-tags.json` beside the
//! bundle, never in the bundle or the image, and written through a temporary
//! file and a rename so a failed save leaves the last good copy in place.
//!
//! From 1.0.0 each tag also has a label, one of `LABELS`, in the style of the
//! review tags in commercial mobile forensic viewers. A file written before
//! 1.0.0 has no labels; its tags load with an empty label, shown as "Tagged".

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const FILE_NAME: &str = "viewer-tags.json";

/// Far above any real tags file (one short line per tagged finding); a larger file is refused.
pub const MAX_TAGS_FILE: u64 = 64 << 20;

/// The tags file's text: `None` when there is no file, an error when it is too large or not text.
fn read_text(path: &Path) -> Result<Option<String>, String> {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(_) => {}
    }
    let bytes = crate::hookview::read_capped(path, MAX_TAGS_FILE)?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| format!("{} is not UTF-8 text", path.display()))
}

pub fn path_for(bundle: &Path) -> PathBuf {
    bundle.with_file_name(FILE_NAME)
}

/// Finding ID to note. A missing file gives no tags; an unreadable one is an error.
pub fn load(path: &Path) -> Result<BTreeMap<i64, String>, String> {
    let Some(text) = read_text(path)? else {
        return Ok(BTreeMap::new());
    };
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = BTreeMap::new();
    if let Some(items) = v.get("tags").and_then(|t| t.as_array()) {
        for item in items {
            if let Some(id) = item.get("finding_id").and_then(|i| i.as_i64()) {
                out.insert(
                    id,
                    item.get("note")
                        .and_then(|n| n.as_str())
                        .unwrap_or("")
                        .to_string(),
                );
            }
        }
    }
    Ok(out)
}

pub fn save(path: &Path, tags: &BTreeMap<i64, String>, bundle_sha256: &str) -> Result<(), String> {
    let items: Vec<_> = tags
        .iter()
        .map(|(id, note)| serde_json::json!({"finding_id": id, "note": note}))
        .collect();
    let doc = serde_json::json!({
        "format": "unbreakableforensics-viewer-tags/1",
        "bundle_sha256": bundle_sha256,
        "tags": items,
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    let partial = path.with_extension("json.partial");
    std::fs::write(&partial, text + "\n").map_err(|e| e.to_string())?;
    std::fs::rename(&partial, path).map_err(|e| e.to_string())
}

/// The examiner's labels, most important first, with the colour each is shown in.
pub const LABELS: &[(&str, [u8; 3])] = &[
    ("Key evidence", [230, 80, 80]),
    ("Relevant", [240, 200, 60]),
    ("Check further", [70, 150, 220]),
    ("Not relevant", [150, 150, 150]),
];

/// The colour of a label; an empty or unknown label (a tag from before 1.0.0) is yellow.
pub fn colour_of(label: &str) -> [u8; 3] {
    LABELS
        .iter()
        .find(|(name, _)| *name == label)
        .map(|(_, c)| *c)
        .unwrap_or([240, 200, 60])
}

/// What a label is shown as: an empty label is "Tagged".
pub fn shown(label: &str) -> &str {
    if label.is_empty() {
        "Tagged"
    } else {
        label
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Tag {
    pub label: String,
    pub note: String,
}

/// Finding ID to tag, with its label. A missing file gives no tags; an unreadable one is an error.
pub fn load_labelled(path: &Path) -> Result<BTreeMap<i64, Tag>, String> {
    let Some(text) = read_text(path)? else {
        return Ok(BTreeMap::new());
    };
    let v: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = BTreeMap::new();
    if let Some(items) = v.get("tags").and_then(|t| t.as_array()) {
        for item in items {
            if let Some(id) = item.get("finding_id").and_then(|i| i.as_i64()) {
                let text = |k: &str| {
                    item.get(k)
                        .and_then(|n| n.as_str())
                        .unwrap_or("")
                        .to_string()
                };
                out.insert(
                    id,
                    Tag {
                        label: text("label"),
                        note: text("note"),
                    },
                );
            }
        }
    }
    Ok(out)
}

/// Write the tags with their labels (format `unbreakableforensics-viewer-tags/2`).
pub fn save_labelled(
    path: &Path,
    tags: &BTreeMap<i64, Tag>,
    bundle_sha256: &str,
) -> Result<(), String> {
    let items: Vec<_> = tags
        .iter()
        .map(|(id, t)| serde_json::json!({"finding_id": id, "label": t.label, "note": t.note}))
        .collect();
    let doc = serde_json::json!({
        "format": "unbreakableforensics-viewer-tags/2",
        "bundle_sha256": bundle_sha256,
        "tags": items,
    });
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    let partial = path.with_extension("json.partial");
    std::fs::write(&partial, text + "\n").map_err(|e| e.to_string())?;
    std::fs::rename(&partial, path).map_err(|e| e.to_string())
}
