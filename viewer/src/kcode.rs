//! The Kernel code view (bundle format 6): the clean kernel comparison's rows, shown side by side.
//!
//! The Python tool compares kernel text in the capture with a clean copy of the same build and
//! writes one row per run of words that is not explained, a possible inline hook, or not
//! compared. Each row carries the clean, predicted and RAM bytes as hex, at most 64 bytes each.
//! This module decodes those three hex fields word by word with the 1.9.2 disassembler, so the
//! columns line up by address. It decodes only what the bundle holds: it does not read the image,
//! and it makes no judgement of its own. The result and notes come from the bundle.
//!
//! It also turns a kernel virtual address that a check names into a physical address, using the
//! kernel image's `kimage_voffset` that ram-map recorded. That offset holds only inside the kernel
//! image; a module or vmalloc address is mapped by page tables the viewer does not have.

use crate::bundle::{parse_address, KernelCheck, KernelTextRow, ProcessIndicator};
use crate::disasm::{decode_word, CAUTION};
use crate::hex::parse_hex_bytes;
use std::collections::BTreeMap;

/// The most bytes of each column the bundle holds for one row.
pub const HEX_CAP: usize = 64;

/// What the bundle recorded for placing a kernel image address.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Placement {
    /// The kernel image's virtual minus physical offset, from ram-map.json.
    pub voffset: Option<u64>,
    /// Kernel text start and end (virtual) that the clean comparison covered, from kernel-text.json.
    pub text: Option<(u64, u64)>,
    /// The whole kernel image (`_text` to `_end`, virtual), from ram-map.json, when it recorded both.
    pub image: Option<(u64, u64)>,
}

/// A placed address: its physical address, and a caution when the bundle could not show that the
/// offset applies.
#[derive(Clone, Debug, PartialEq)]
pub struct Placed {
    pub physical: u64,
    pub caution: Option<String>,
}

impl Placement {
    pub fn from_meta(meta: &BTreeMap<String, String>) -> Placement {
        let get = |k: &str| meta.get(k).and_then(|v| parse_address(v));
        let text = match (get("kernel_text_start"), get("kernel_text_end")) {
            (Some(s), Some(e)) if s < e => Some((s, e)),
            _ => None,
        };
        let image = match (get("kernel_image_start"), get("kernel_image_end")) {
            (Some(s), Some(e)) if s < e => Some((s, e)),
            _ => None,
        };
        Placement {
            voffset: get("kimage_voffset"),
            text,
            image,
        }
    }

    /// The physical address of a kernel virtual address, or why it cannot be placed.
    pub fn place(&self, virtual_address: u64) -> Result<Placed, String> {
        let va = virtual_address;
        let Some(voffset) = self.voffset else {
            return Err(format!(
                "The address {va:#x} cannot be placed: the bundle records no kimage_voffset (the \
                 kernel image's virtual-to-physical offset), and the viewer has no page tables of \
                 its own."
            ));
        };
        if let Some((start, end)) = self.image {
            if va < start || va >= end {
                return Err(format!(
                    "The address {va:#x} cannot be placed: it is outside the kernel image \
                     ({start:#x}..{end:#x}). kimage_voffset applies only inside the kernel \
                     image; a module or vmalloc address is mapped by page tables the viewer \
                     does not have."
                ));
            }
        }
        if let Some((start, end)) = self.text {
            if va < start || va >= end {
                return Err(format!(
                    "The address {va:#x} cannot be placed: it is outside the kernel text the \
                     clean comparison covered ({start:#x}..{end:#x}). kimage_voffset applies \
                     only inside the kernel image; a module or vmalloc address is mapped by \
                     page tables the viewer does not have."
                ));
            }
        }
        let Some(physical) = va.checked_sub(voffset) else {
            return Err(format!(
                "The address {va:#x} cannot be placed: it is below the kernel image offset \
                 {voffset:#x}, so it is not a kernel image address."
            ));
        };
        match self.text.or(self.image) {
            Some(_) => Ok(Placed {
                physical,
                caution: None,
            }),
            None => Ok(Placed {
                physical,
                caution: Some(format!(
                    "Placed {va:#x} at physical {physical:#x} with kimage_voffset, which applies \
                     only inside the kernel image. The bundle does not record where kernel text \
                     ends, so check the address is in the kernel image: a module or vmalloc \
                     address placed this way shows unrelated bytes."
                )),
            }),
        }
    }
}

/// One word position of a row: its address, the three columns' text and whether RAM differs.
#[derive(Clone, Debug, PartialEq)]
pub struct WordLine {
    /// Kernel virtual address of the word, when the row records one.
    pub address: Option<u64>,
    /// Byte offset from the start of the row.
    pub offset: u64,
    /// Clean, predicted and RAM: `word  instruction`.
    pub columns: [String; 3],
    /// The RAM word is not the predicted word (or the clean word, when no prediction is held).
    pub differs: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SideBySide {
    pub lines: Vec<WordLine>,
    pub notes: Vec<String>,
}

pub const COLUMN_TITLES: [&str; 3] = ["Clean", "Predicted", "RAM"];

/// The words of one hex column, its byte count, and whether it held more than `HEX_CAP` bytes
/// (the bytes past the cap are dropped).
fn words_of(hex: &str) -> (Vec<u32>, usize, bool) {
    let mut bytes = if hex.trim().is_empty() {
        Vec::new()
    } else {
        parse_hex_bytes(hex).unwrap_or_default()
    };
    let cut = bytes.len() > HEX_CAP;
    bytes.truncate(HEX_CAP);
    let words = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| u32::from_le_bytes(*c))
        .collect();
    (words, bytes.len(), cut)
}

fn cell(words: &[u32], i: usize, empty: bool, pc: Option<u64>) -> String {
    if empty {
        return "(not read)".into();
    }
    let Some(&w) = words.get(i) else {
        return "-".into();
    };
    let d = decode_word(w, pc);
    let mut text = format!("{w:08x}  {}", d.text);
    if let Some(t) = d.target {
        text.push_str(&format!("  ; {t:#x}"));
    }
    text
}

/// The word lines of three columns (clean, predicted, RAM), lined up by address from `address`.
/// An empty column shows "(not read)". With `literal_jump`, the 8-byte literal after a literal
/// jump in the RAM column is labelled as data, and compared with `recorded_target` when given.
/// A line differs when the RAM word is not the predicted word (or the clean word, when no
/// prediction is held).
pub fn word_lines(
    address: Option<u64>,
    words: [&[u32]; 3],
    empty: [bool; 3],
    literal_jump: bool,
    recorded_target: Option<u64>,
) -> Vec<WordLine> {
    let count = words.iter().map(|w| w.len()).max().unwrap_or(0);
    let literal = if literal_jump {
        literal_at(words[2])
    } else {
        None
    };
    let mut lines = Vec::with_capacity(count);
    for i in 0..count {
        let offset = 4 * i as u64;
        let pc = address.and_then(|a| a.checked_add(offset));
        let mut columns = [0, 1, 2].map(|c| cell(words[c], i, empty[c], pc));
        if let Some(at) = literal.filter(|at| i == *at || i == at + 1) {
            let ram = words[2];
            let value = u64::from(ram[at]) | (u64::from(ram[at + 1]) << 32);
            let part = if i == at { "low" } else { "high" };
            let differs = recorded_target.is_some_and(|recorded| recorded != value);
            let note = if differs {
                " (differs from the recorded target)"
            } else {
                ""
            };
            columns[2] = format!(
                "{:08x}  literal: jump target {value:#018x} ({part} word){note}",
                ram[i]
            );
        }
        let ram = words[2].get(i);
        let expected = words[1].get(i).or_else(|| words[0].get(i));
        let differs = matches!((ram, expected), (Some(r), Some(e)) if r != e);
        lines.push(WordLine {
            address: pc,
            offset,
            columns,
            differs,
        });
    }
    lines
}

/// The shape column of the Kernel code view: the hook shape with its target and the target's class
/// when the row has one, else the change shape the Python tool named (for example pointer
/// authentication removed), else empty. Both come from the bundle; the viewer adds no judgement.
pub fn shape_text(row: &KernelTextRow) -> String {
    if !row.hook_shape.is_empty() {
        return match row.hook_target {
            Some(t) => format!("{} to {t:#x} ({})", row.hook_shape, row.hook_target_class),
            None => row.hook_shape.clone(),
        };
    }
    row.change_shape.clone()
}

/// The hook target alone, with its class as the bundle gives it (for example "(not readable)" or
/// "(in a module: name)"); "none" when the row has no target.
pub fn target_text(row: &KernelTextRow) -> String {
    match row.hook_target {
        Some(t) if row.hook_target_class.trim().is_empty() => format!("{t:#x}"),
        Some(t) => format!("{t:#x} ({})", row.hook_target_class),
        None => "none".into(),
    }
}

/// A detail line's text, or "none" when it is blank, so no line is left empty.
pub fn or_none(text: &str) -> String {
    if text.trim().is_empty() {
        "none".into()
    } else {
        text.to_string()
    }
}

/// The Notes column: for a possible inline hook the hook comes first (for example "possible inline
/// hook: literal jump"), then the mechanism note, so a mechanism note does not read as the
/// explanation. Other rows show the mechanism note.
pub fn notes_text(row: &KernelTextRow) -> String {
    if row.result != "possible inline hook" {
        return row.mechanism_note.clone();
    }
    let name = row
        .hook_shape
        .split(" (")
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let head = if name.is_empty() {
        "possible inline hook".to_string()
    } else {
        format!("possible inline hook: {name}")
    };
    if row.mechanism_note.trim().is_empty() {
        head
    } else {
        format!("{head}. {}", row.mechanism_note)
    }
}

/// The word index of the 8-byte literal of a literal jump (`LDR Xn, #k; BR Xn`, also BLR or RET)
/// found in `words`; None when the words hold no such pair or the literal is not all there.
fn literal_at(words: &[u32]) -> Option<usize> {
    for i in 0..words.len().saturating_sub(1) {
        let load = words[i];
        if load & 0xFF00_0000 != 0x5800_0000 {
            continue;
        }
        let register = load & 0x1F;
        let bytes = ((load >> 5) & 0x7_FFFF) as usize * 4;
        let next = words[i + 1];
        let branch = matches!(next & 0xFFFF_FC1F, 0xD61F_0000 | 0xD63F_0000 | 0xD65F_0000);
        if !branch || (next >> 5) & 0x1F != register || bytes < 8 {
            continue;
        }
        let at = i + bytes / 4;
        if at + 1 < words.len() {
            return Some(at);
        }
    }
    None
}

/// What the Threat checks view shows in the status bar: the checks and process rows it lists.
pub fn threat_counts(checks: &[KernelCheck], indicators: &[ProcessIndicator]) -> String {
    let with = checks
        .iter()
        .filter(|c| c.indicators.unwrap_or(0) > 0)
        .count();
    format!(
        "Checks: {}  With indicators: {with}  Process rows: {}",
        checks.len(),
        indicators.len()
    )
}

/// What the Kernel code view shows in the status bar: its rows and how many are possible hooks.
pub fn kernel_code_counts(rows: &[KernelTextRow]) -> String {
    let hooks = rows
        .iter()
        .filter(|r| r.result == "possible inline hook")
        .count();
    format!("Rows: {}  Possible inline hooks: {hooks}", rows.len())
}

/// The row's clean, predicted and RAM words, decoded side by side from the bundle's hex fields.
pub fn side_by_side(row: &KernelTextRow) -> SideBySide {
    let fields = [&row.clean_hex, &row.predicted_hex, &row.ram_hex];
    let parsed: Vec<(Vec<u32>, usize, bool)> = fields.iter().map(|h| words_of(h)).collect();
    let empty: Vec<bool> = fields.iter().map(|h| h.trim().is_empty()).collect();
    let mut view = SideBySide {
        lines: word_lines(
            row.address,
            [&parsed[0].0, &parsed[1].0, &parsed[2].0],
            [empty[0], empty[1], empty[2]],
            row.hook_shape.starts_with("literal jump"),
            row.hook_target,
        ),
        notes: Vec::new(),
    };
    view.notes.push(CAUTION.to_string());
    view.notes.push(format!(
        "Decoded from the hex the bundle holds (at most {HEX_CAP} bytes of each column), not \
         read from the image. Other words that are data are decoded here as if they were \
         instructions; the 8-byte literal after a literal jump in the RAM column is labelled."
    ));
    if parsed.iter().any(|p| p.2) {
        view.notes.push(format!(
            "A column's hex held more than {HEX_CAP} bytes, which the Python tool never writes; \
             only its first {HEX_CAP} bytes are shown."
        ));
    }
    let shown = parsed.iter().map(|p| p.1).max().unwrap_or(0);
    if let Some(length) = row.length.and_then(|n| usize::try_from(n).ok()) {
        if length > shown {
            view.notes.push(format!(
                "Showing the first {shown} of {length} bytes: the bundle holds at most \
                 {HEX_CAP} bytes of each column. The whole run's SHA-256 is in the row."
            ));
        }
    }
    if empty[2] {
        view.notes.push(
            "The RAM column is empty: the capture did not hold these bytes, so they were not \
             compared."
                .into(),
        );
    }
    if parsed.iter().any(|p| p.1 % 4 != 0) {
        view.notes.push(
            "A column's hex is not a whole number of 4-byte words; the bytes left over were not \
             decoded."
                .into(),
        );
    }
    view
}
