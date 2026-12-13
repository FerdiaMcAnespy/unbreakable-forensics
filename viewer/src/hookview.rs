//! The Hook triage page: a `reverse-hook` folder opened read-only.
//!
//! The Python tool writes, for each possible inline hook, the hooked function's bytes as they were
//! in RAM and, with a clean kernel, as the clean kernel has them and as predicted, and the bytes at
//! each hop of the chain from the hook's target, with `hook.json` and `SHA256SUMS`. This module
//! checks every file against `SHA256SUMS` before using it, then lines the function up in the same
//! three columns as the Kernel code view and lists each hop, every line with its virtual address
//! and the physical address of its page as the Python tool recorded it. It decodes only; whether a
//! hook exists, and who placed it, are not decided here. No user interface code here.

use crate::disasm::{decode_word, CAUTION};
use crate::kcode::{word_lines, WordLine};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;

pub const FORMAT: &str = "unbreakableforensics-reverse-hook/1";
/// The largest `hook.json` read, and the largest byte file (the Python tool writes at most 64 KiB).
pub const MAX_JSON: u64 = 16 * 1024 * 1024;
pub const MAX_FILE: u64 = 64 * 1024;
pub const MAX_HOOKS: usize = 10_000;
/// The most hops of one hook (the Python tool follows at most 4).
pub const MAX_HOPS: usize = 16;

/// One page the Python tool read: its virtual page and physical page, when the page tables gave one.
pub type Page = (u64, Option<u64>);

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hop {
    pub address: Option<u64>,
    pub owner: String,
    pub shape: String,
    pub next: String,
    pub ends: String,
    pub bytes: Vec<u8>,
    pub pages: Vec<Page>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Hook {
    pub address: Option<u64>,
    pub symbol: String,
    pub shape: String,
    pub start: Option<u64>,
    pub end: Option<u64>,
    pub name: String,
    /// Why the clean and predicted sides are there or not, as the Python tool wrote it.
    pub sides_state: String,
    /// Clean, predicted and RAM bytes; empty when not written.
    pub sides: [Vec<u8>; 3],
    pub pages: Vec<Page>,
    pub hops: Vec<Hop>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct HookFolder {
    pub tool: String,
    pub image_name: String,
    pub image_sha256: String,
    pub image_unchanged: Option<bool>,
    pub ram_map: String,
    pub clean_kernel: String,
    pub wording: String,
    pub hooks: Vec<Hook>,
}

/// One line of a hop listing: virtual and physical address and the decoded word.
#[derive(Clone, Debug, PartialEq)]
pub struct HopLine {
    pub address: u64,
    pub physical: Option<u64>,
    pub text: String,
}

fn text(v: &Value, key: &str) -> String {
    v.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn address(v: &Value, key: &str) -> Option<u64> {
    let s = v.get(key)?.as_str()?;
    u64::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
}

fn pages(v: &Value) -> Vec<Page> {
    let Some(list) = v.get("pages").and_then(Value::as_array) else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|p| {
            let pair = p.as_array()?;
            let hex = |x: &Value| {
                x.as_str()
                    .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            };
            Some((hex(pair.first()?)?, pair.get(1).and_then(hex)))
        })
        .collect()
}

/// A file name the Python tool writes, and nothing else: no folder above, no other folder.
fn allowed_name(name: &str) -> bool {
    let Some((folder, file)) = name.split_once('/') else {
        return false;
    };
    let numbered = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let folder_ok = folder
        .strip_prefix("hook-")
        .is_some_and(|n| n.len() == 3 && numbered(n));
    let file_ok = matches!(file, "function-ram.bin" | "clean.bin" | "predicted.bin")
        || file
            .strip_prefix("hop-")
            .and_then(|f| f.strip_suffix(".bin"))
            .is_some_and(numbered);
    folder_ok && file_ok
}

/// Read a file, refusing one larger than `cap` bytes.
pub(crate) fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, String> {
    let size = std::fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    if size > cap {
        return Err(format!(
            "{} is {size} bytes, above the {cap}-byte limit",
            path.display()
        ));
    }
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The SHA256SUMS lines: name to lower-case hex digest.
pub(crate) fn sums(raw: &str) -> BTreeMap<String, String> {
    raw.lines()
        .filter_map(|line| {
            let (digest, name) = line.split_once("  ")?;
            Some((name.trim().to_string(), digest.trim().to_ascii_lowercase()))
        })
        .collect()
}

/// Open a `reverse-hook` folder. Every file is checked against `SHA256SUMS` first; a missing,
/// unlisted, oversized or changed file refuses the whole folder, with the reason.
pub fn load(folder: &Path) -> Result<HookFolder, String> {
    let sums_raw = read_capped(&folder.join("SHA256SUMS"), MAX_JSON)?;
    let listed = sums(&String::from_utf8_lossy(&sums_raw));
    let check = |name: &str, bytes: &[u8]| -> Result<(), String> {
        let want = listed
            .get(name)
            .ok_or_else(|| format!("{name} is not listed in SHA256SUMS"))?;
        let got = format!("{:x}", Sha256::digest(bytes));
        if &got != want {
            return Err(format!(
                "{name} does not match its SHA-256 in SHA256SUMS: the folder was changed"
            ));
        }
        Ok(())
    };
    let raw = read_capped(&folder.join("hook.json"), MAX_JSON)?;
    check("hook.json", &raw)?;
    let doc: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("hook.json is not JSON: {e}"))?;
    if text(&doc, "format") != FORMAT {
        return Err(format!(
            "hook.json has format {:?}, not {FORMAT}",
            text(&doc, "format")
        ));
    }
    let bytes_of = |name: &str| -> Result<Vec<u8>, String> {
        if !allowed_name(name) {
            return Err(format!(
                "hook.json names {name:?}, which is not a hook file"
            ));
        }
        let data = read_capped(&folder.join(name), MAX_FILE)?;
        check(name, &data)?;
        Ok(data)
    };
    let image = doc.get("image").cloned().unwrap_or(Value::Null);
    let clean = doc.get("clean_kernel").cloned().unwrap_or(Value::Null);
    let clean_kernel = if clean.is_null() {
        "not given".to_string()
    } else {
        let reason = text(&clean, "reason");
        format!(
            "{}{}",
            text(&clean, "verification"),
            if reason.is_empty() {
                String::new()
            } else {
                format!(" ({reason})")
            }
        )
    };
    let mut out = HookFolder {
        tool: text(&doc, "tool"),
        image_name: text(&image, "name"),
        image_sha256: text(&image, "sha256"),
        image_unchanged: image.get("unchanged").and_then(Value::as_bool),
        ram_map: text(&doc, "ram_map"),
        clean_kernel,
        wording: text(&doc, "wording"),
        hooks: Vec::new(),
    };
    let empty = Vec::new();
    let list = doc.get("hooks").and_then(Value::as_array).unwrap_or(&empty);
    if list.len() > MAX_HOOKS {
        return Err(format!(
            "{} hooks, above the limit of {MAX_HOOKS}",
            list.len()
        ));
    }
    for h in list {
        let function = h.get("function").cloned().unwrap_or(Value::Null);
        let files = h.get("files").cloned().unwrap_or(Value::Null);
        let side = |key: &str| -> Result<Vec<u8>, String> {
            match files.get(key).and_then(Value::as_str) {
                Some(name) => bytes_of(name),
                None => Ok(Vec::new()),
            }
        };
        let mut hops = Vec::new();
        let hop_list = h.get("hops").and_then(Value::as_array).unwrap_or(&empty);
        if hop_list.len() > MAX_HOPS {
            return Err(format!(
                "a hook has {} hops, above the limit of {MAX_HOPS}",
                hop_list.len()
            ));
        }
        for hop in hop_list {
            let bytes = match hop.get("file").and_then(Value::as_str) {
                Some(name) => bytes_of(name)?,
                None => Vec::new(),
            };
            hops.push(Hop {
                address: address(hop, "address"),
                owner: text(hop, "owner"),
                shape: text(hop, "shape"),
                next: text(hop, "next"),
                ends: text(hop, "ends"),
                bytes,
                pages: pages(hop),
            });
        }
        out.hooks.push(Hook {
            address: address(h, "address"),
            symbol: text(h, "symbol"),
            shape: text(h, "shape"),
            start: address(&function, "start"),
            end: address(&function, "end"),
            name: text(&function, "name"),
            sides_state: text(&function, "clean_and_predicted"),
            sides: [
                side("function_clean")?,
                side("function_predicted")?,
                side("function_ram")?,
            ],
            pages: pages(&function),
            hops,
        });
    }
    Ok(out)
}

fn words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect()
}

/// The physical address of a virtual address, from the pages the Python tool recorded.
pub fn physical(pages: &[Page], virtual_address: u64) -> Option<u64> {
    let page = virtual_address & !0xFFF;
    pages
        .iter()
        .find(|(v, _)| *v == page)
        .and_then(|(_, p)| *p)
        .map(|p| (p & !0xFFF) + (virtual_address & 0xFFF))
}

/// The hooked function in three columns (clean, predicted, RAM), from its start address.
pub fn function_lines(hook: &Hook) -> Vec<WordLine> {
    let w: Vec<Vec<u32>> = hook.sides.iter().map(|b| words(b)).collect();
    word_lines(
        hook.start,
        [&w[0], &w[1], &w[2]],
        [
            hook.sides[0].is_empty(),
            hook.sides[1].is_empty(),
            hook.sides[2].is_empty(),
        ],
        hook.shape.starts_with("literal jump"),
        None,
    )
}

/// One hop's bytes decoded word by word, at most `limit` lines.
pub fn hop_lines(hop: &Hop, limit: usize) -> Vec<HopLine> {
    let Some(start) = hop.address else {
        return Vec::new();
    };
    words(&hop.bytes)
        .into_iter()
        .take(limit)
        .enumerate()
        .map(|(i, w)| {
            let at = start.wrapping_add(4 * i as u64);
            let d = decode_word(w, Some(at));
            let mut text = format!("{w:08x}  {}", d.text);
            if let Some(t) = d.target {
                text.push_str(&format!("  ; {t:#x}"));
            }
            HopLine {
                address: at,
                physical: physical(&hop.pages, at),
                text,
            }
        })
        .collect()
}

/// The notes shown under a hook: the decoder's caution and what the three sides are.
pub fn notes(hook: &Hook) -> Vec<String> {
    let mut out = vec![
        CAUTION.to_string(),
        "Read from the hook folder's files, each checked against its SHA256SUMS. Words that are \
         data are decoded as if they were instructions; the 8-byte literal after a literal jump \
         in the RAM column is labelled."
            .to_string(),
    ];
    if !hook.sides_state.is_empty() {
        out.push(format!("Clean and predicted: {}", hook.sides_state));
    }
    out
}
