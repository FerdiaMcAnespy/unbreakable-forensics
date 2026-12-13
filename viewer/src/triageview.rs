//! The Process triage page: a `reverse-process` folder opened read-only.
//!
//! The Python tool writes `triage.json`, the same rows as CSV files, `triage.html` and
//! `SHA256SUMS`. This module checks every file it knows against `SHA256SUMS` before using any of
//! them, then reads the tables from `triage.json`. Every row is an indicator to investigate; the
//! page adds no judgement. No user interface code here.

use crate::hookview::{read_capped, sums};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const FORMAT: &str = "unbreakableforensics-reverse-triage/1";
/// The largest file read: the Python tool keeps at most 500,000 strings and references.
pub const MAX_FILE: u64 = 512 * 1024 * 1024;

/// The files a triage folder holds besides SHA256SUMS; `triage.json` must be listed.
pub const FILES: [&str; 8] = [
    "triage.json",
    "triage.html",
    "objects.csv",
    "sensitive-apis.csv",
    "references.csv",
    "strings.csv",
    "not-analysed.csv",
    "indicator-hits.csv",
];

/// (title on the page, key in triage.json, columns), in the order the page lists them.
pub const TABLES: [(&str, &str, &[&str]); 6] = [
    (
        "Code objects",
        "objects",
        &["address", "kind", "state", "detail"],
    ),
    (
        "Sensitive API references",
        "sensitive_apis",
        &[
            "object",
            "family",
            "class",
            "member",
            "basis",
            "wording",
            "reference",
            "checked",
        ],
    ),
    (
        "Indicator file matches",
        "indicator_hits",
        &["kind", "value", "basis", "listed"],
    ),
    ("References", "references", &["object", "class", "member"]),
    ("Strings", "strings", &["object", "string"]),
    ("Not analysed", "not_analysed", &["what", "reason"]),
];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table {
    pub title: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TriageFolder {
    /// "PID 1234 name", from the export's own record.
    pub process: String,
    pub export: String,
    pub source: String,
    pub tool: String,
    /// "emulator (basis)", "phone (basis)" or "unknown (...)": the capture's kind as the triage
    /// recorded it; an older triage without it reads "not recorded".
    pub capture_kind: String,
    pub wording: String,
    /// Why the absence of rows proves nothing, as the Python tool wrote it.
    pub not_analysed_note: String,
    pub notes: Vec<String>,
    pub tables: Vec<Table>,
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Open a `reverse-process` folder. Every known file present is checked against SHA256SUMS
/// first; a missing `triage.json`, an unlisted or changed file, or another format refuses the
/// whole folder, with the reason.
pub fn load(folder: &Path) -> Result<TriageFolder, String> {
    let listed = sums(&String::from_utf8_lossy(&read_capped(
        &folder.join("SHA256SUMS"),
        1024 * 1024,
    )?));
    if !listed.contains_key("triage.json") {
        return Err("triage.json is not listed in SHA256SUMS".to_string());
    }
    let mut raw_json = Vec::new();
    for name in FILES {
        let path = folder.join(name);
        if !path.is_file() {
            if listed.contains_key(name) {
                return Err(format!("{name} is listed in SHA256SUMS but missing"));
            }
            continue;
        }
        let bytes = read_capped(&path, MAX_FILE)?;
        let want = listed
            .get(name)
            .ok_or_else(|| format!("{name} is not listed in SHA256SUMS"))?;
        if &format!("{:x}", Sha256::digest(&bytes)) != want {
            return Err(format!(
                "{name} does not match its SHA-256 in SHA256SUMS: the folder was changed"
            ));
        }
        if name == "triage.json" {
            raw_json = bytes;
        }
    }
    let doc: Value =
        serde_json::from_slice(&raw_json).map_err(|e| format!("triage.json is not JSON: {e}"))?;
    let format = doc.get("format").map(text).unwrap_or_default();
    if format != FORMAT {
        return Err(format!("triage.json has format {format:?}, not {FORMAT}"));
    }
    let export = doc.get("export").cloned().unwrap_or(Value::Null);
    let process = export.get("process").cloned().unwrap_or(Value::Null);
    let pid = process.get("pid").map(text).unwrap_or_default();
    let name = process
        .get("name")
        .or_else(|| process.get("comm"))
        .map(text)
        .unwrap_or_default();
    let source = export.get("source").cloned().unwrap_or(Value::Null);
    let mut out = TriageFolder {
        process: if pid.is_empty() {
            "not recorded".to_string()
        } else {
            format!("PID {pid} {name}").trim().to_string()
        },
        export: export.get("folder").map(text).unwrap_or_default(),
        source: source
            .get("image")
            .or_else(|| source.get("kind"))
            .map(text)
            .unwrap_or_default(),
        tool: doc.get("tool").map(text).unwrap_or_default(),
        capture_kind: match doc.get("capture_kind") {
            Some(kind) if kind.get("kind").is_some() => {
                let basis = kind.get("basis").map(text).unwrap_or_default();
                let name = kind.get("kind").map(text).unwrap_or_default();
                if basis.is_empty() {
                    name
                } else {
                    format!("{name} ({basis})")
                }
            }
            _ => "not recorded (a triage made by an older version)".to_string(),
        },
        wording: doc.get("wording").map(text).unwrap_or_default(),
        not_analysed_note: doc.get("not_analysed_note").map(text).unwrap_or_default(),
        notes: doc
            .get("notes")
            .and_then(Value::as_array)
            .map(|a| a.iter().map(text).collect())
            .unwrap_or_default(),
        tables: Vec::new(),
    };
    for (title, key, columns) in TABLES {
        let rows = doc
            .get(key)
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .map(|row| {
                        columns
                            .iter()
                            .map(|c| row.get(*c).map(text).unwrap_or_default())
                            .collect()
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.tables.push(Table {
            title: title.to_string(),
            columns: columns.iter().map(|c| c.to_string()).collect(),
            rows,
        });
    }
    Ok(out)
}

/// The rows any of whose cells contains `needle`, case ignored; all rows when it is empty.
pub fn filter(table: &Table, needle: &str) -> Vec<usize> {
    let needle = needle.trim().to_lowercase();
    (0..table.rows.len())
        .filter(|&i| {
            needle.is_empty()
                || table.rows[i]
                    .iter()
                    .any(|c| c.to_lowercase().contains(&needle))
        })
        .collect()
}

/// The job record format `reverse-handover` writes (`reverse/handover.py`).
pub const JOB_FORMAT: &str = "unbreakableforensics-reverse-job/1";
/// The format of the Ghidra script's output (`ghidra_scripts/UFExport.java`).
pub const GHIDRA_FORMAT: &str = "unbreakableforensics-ghidra/1";
/// The most rows of each Ghidra list kept for the panel; the notes give the full counts.
pub const MAX_SHOWN: usize = 500;

/// One handover job beside its code object: what `job.json` recorded and, when the
/// job ran Ghidra, the script's `output/ghidra.json`. Both are checked against the job folder's
/// SHA256SUMS first. Ghidra's names are its labels for the bytes; the panel adds no judgement.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HandoverJob {
    /// The job folder's name.
    pub folder: String,
    /// (label, value) lines from job.json, in a fixed order.
    pub record: Vec<(String, String)>,
    /// Functions, imports and API name strings from ghidra.json (at most MAX_SHOWN rows each).
    pub results: Vec<Table>,
    /// Why ghidra.json is not shown, or how many rows each list holds.
    pub notes: Vec<String>,
}

fn path_text(doc: &Value, path: &[&str]) -> String {
    let mut at = doc;
    for key in path {
        match at.get(*key) {
            Some(v) => at = v,
            None => return String::new(),
        }
    }
    text(at)
}

fn checked(
    folder: &Path,
    listed: &BTreeMap<String, String>,
    name: &str,
) -> Result<Vec<u8>, String> {
    let bytes = read_capped(&folder.join(name), MAX_FILE)?;
    let want = listed
        .get(name)
        .ok_or_else(|| format!("{name} is not listed in SHA256SUMS"))?;
    if &format!("{:x}", Sha256::digest(&bytes)) != want {
        return Err(format!(
            "{name} does not match its SHA-256 in SHA256SUMS: the job folder was changed"
        ));
    }
    Ok(bytes)
}

/// (title, key in ghidra.json, columns) of the lists the panel shows.
const GHIDRA_LISTS: [(&str, &str, &[&str]); 3] = [
    ("Functions", "functions", &["entry", "name", "bytes"]),
    ("Imports", "imports", &["name", "library"]),
    (
        "API names in strings",
        "api_names",
        &["name", "string_at", "referenced_from"],
    ),
];

/// The job.json fields the panel shows, with their labels, in this order.
const JOB_FIELDS: [(&str, &[&str]); 15] = [
    ("Tool", &["tool", "name"]),
    ("Tool version", &["tool", "version"]),
    ("Tool SHA-256", &["tool", "sha256"]),
    ("State", &["state"]),
    ("Object", &["input", "object"]),
    ("Kind", &["input", "kind"]),
    ("Input file", &["input", "file"]),
    ("Input bytes", &["input", "bytes"]),
    ("Input SHA-256", &["input", "sha256"]),
    ("Input unchanged after the run", &["input", "unchanged"]),
    ("Started (UTC)", &["started_utc"]),
    ("Ended (UTC)", &["ended_utc"]),
    ("Exit code", &["exit_code"]),
    ("Results", &["results", "state"]),
    ("Image SHA-256", &["image_sha256"]),
];

/// Read one job folder. A missing or changed job.json refuses the job, with the reason; a
/// missing or unreadable ghidra.json is a note, since a JADX job or a failed run has none.
pub fn load_job(folder: &Path) -> Result<HandoverJob, String> {
    let listed = sums(&String::from_utf8_lossy(&read_capped(
        &folder.join("SHA256SUMS"),
        1024 * 1024,
    )?));
    let doc: Value = serde_json::from_slice(&checked(folder, &listed, "job.json")?)
        .map_err(|e| format!("job.json is not JSON: {e}"))?;
    if path_text(&doc, &["format"]) != JOB_FORMAT {
        return Err(format!("job.json is not in the format {JOB_FORMAT}"));
    }
    let mut job = HandoverJob {
        folder: folder
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
        ..HandoverJob::default()
    };
    for (label, path) in JOB_FIELDS {
        let value = path_text(&doc, path);
        let value = if value.is_empty() {
            "not recorded".to_string()
        } else {
            value
        };
        job.record.push((label.to_string(), value));
    }
    let name = "output/ghidra.json";
    if !folder.join(name).is_file() {
        job.notes.push(format!("No {name} in this job folder."));
        return Ok(job);
    }
    let results = checked(folder, &listed, name).and_then(|raw| {
        serde_json::from_slice::<Value>(&raw).map_err(|e| format!("{name} is not JSON: {e}"))
    });
    let results = match results {
        Ok(r) if path_text(&r, &["format"]) == GHIDRA_FORMAT => r,
        Ok(_) => {
            job.notes
                .push(format!("{name} is not in the format {GHIDRA_FORMAT}."));
            return Ok(job);
        }
        Err(e) => {
            job.notes.push(format!("{name} is not shown: {e}"));
            return Ok(job);
        }
    };
    for (title, key, columns) in GHIDRA_LISTS {
        let list = results
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let cut = if list.len() > MAX_SHOWN {
            format!(", the first {MAX_SHOWN} shown")
        } else {
            String::new()
        };
        job.notes
            .push(format!("{title}: {} rows in {name}{cut}.", list.len()));
        let rows = list
            .iter()
            .take(MAX_SHOWN)
            .map(|row| {
                columns
                    .iter()
                    .map(|c| match row.get(*c) {
                        Some(Value::Array(items)) => {
                            items.iter().map(text).collect::<Vec<_>>().join(" ")
                        }
                        Some(v) => text(v),
                        None => String::new(),
                    })
                    .collect()
            })
            .collect();
        job.results.push(Table {
            title: title.to_string(),
            columns: columns.iter().map(|c| c.to_string()).collect(),
            rows,
        });
    }
    let basis = path_text(&results, &["api_names_basis"]);
    if !basis.is_empty() {
        job.notes.push(format!("API names: {basis}."));
    }
    if results.get("truncated") == Some(&Value::Bool(true)) {
        job.notes
            .push("The script stopped at its row limit; the lists are not complete.".into());
    }
    Ok(job)
}

/// One job folder's name and the job read from it, or why it was refused.
pub type JobEntry = (String, Result<HandoverJob, String>);

/// The handover jobs for one code object: every folder in the `jobs` folder beside the triage
/// folder whose name is `<tool>-<address>-<time>` (as the viewer names them), each read with
/// `load_job`. A refused job is kept with its reason, so the panel can say so.
pub fn jobs_for(triage: &Path, address: &str) -> Vec<JobEntry> {
    let jobs = triage.parent().unwrap_or(Path::new(".")).join("jobs");
    let Ok(entries) = std::fs::read_dir(&jobs) else {
        return Vec::new();
    };
    let mut found: Vec<JobEntry> = entries
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let ours = ["ghidra", "jadx"]
                .iter()
                .any(|tool| name.starts_with(&format!("{tool}-{address}-")));
            ours.then(|| (name, load_job(&e.path())))
        })
        .collect();
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}
