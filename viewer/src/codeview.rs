//! The code view: a changed code page in a process, shown before
//! and after, side by side.
//!
//! The Python tool keeps up to 256 bytes of RAM around the first byte that differs, and the same
//! bytes of the pulled file or of the Zygote's own page at that address. This module lines the two
//! sides up by address, as the Kernel code view does (`kcode.rs`): arm64 words are decoded with the
//! viewer's disassembler (`disasm.rs`); x86_64 and any other architecture are shown as hex bytes
//! only, because the viewer has no x86 decoder. It decodes only what the bundle holds and shows
//! bytes and instructions; it adds no judgement. No user interface code here.

use crate::bundle::CodePageRow;
use crate::disasm::{decode_word, CAUTION};
use crate::hex::parse_hex_bytes;

/// The most bytes of each side the bundle holds for one page.
pub const WINDOW: usize = 256;
/// Bytes on one line when the bytes are shown as hex.
pub const HEX_LINE: usize = 16;

/// One line of the view: the same place in the page on both sides.
#[derive(Clone, Debug, PartialEq)]
pub struct CodeLine {
    /// The user-space virtual address of the line, when the row records the page's address.
    pub address: Option<u64>,
    /// Offset of the line in the page.
    pub offset: u64,
    /// Before (the pulled file or the Zygote's page) and after (RAM).
    pub columns: [String; 2],
    /// The two sides hold different bytes on this line.
    pub differs: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CodeView {
    /// True when the lines are decoded arm64 words; false when they are hex bytes.
    pub decoded: bool,
    pub titles: [String; 2],
    pub lines: Vec<CodeLine>,
    pub notes: Vec<String>,
}

fn bytes_of(hex: &str) -> Vec<u8> {
    let hex = hex.trim();
    if hex.is_empty() {
        return Vec::new();
    }
    let mut bytes = parse_hex_bytes(hex).unwrap_or_default();
    bytes.truncate(WINDOW);
    bytes
}

/// The title of the before column, from what the bundle says the bytes were taken from.
pub fn before_title(row: &CodePageRow) -> String {
    let source = row.before_source.trim();
    if row.before_hex.trim().is_empty() || source.starts_with("none") {
        "Before (none)".into()
    } else if source.contains("Zygote") {
        "Before (the Zygote's page)".into()
    } else if source.contains("pulled file") {
        "Before (the pulled file)".into()
    } else {
        "Before".into()
    }
}

fn arm64_cell(bytes: &[u8], at: usize, pc: Option<u64>) -> String {
    let Some(word) = bytes.get(at..at + 4) else {
        return "-".into();
    };
    let w = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
    let d = decode_word(w, pc);
    let mut text = format!("{w:08x}  {}", d.text);
    if let Some(t) = d.target {
        text.push_str(&format!("  ; {t:#x}"));
    }
    text
}

fn hex_cell(bytes: &[u8], at: usize) -> String {
    match bytes.get(at..(at + HEX_LINE).min(bytes.len())) {
        Some(line) if !line.is_empty() => line
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
        _ => "-".into(),
    }
}

/// The two sides of one changed page, lined up by address.
pub fn code_view(row: &CodePageRow) -> CodeView {
    let before = bytes_of(&row.before_hex);
    let after = bytes_of(&row.after_hex);
    let decoded = row.arch.trim() == "arm64";
    let step = if decoded { 4 } else { HEX_LINE };
    let start = row
        .window_offset
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0);
    let count = before.len().max(after.len()).div_ceil(step);
    let mut lines = Vec::with_capacity(count);
    for i in 0..count {
        let at = i * step;
        let offset = start + at as u64;
        let address = row.address.and_then(|a| a.checked_add(offset));
        let side = |bytes: &[u8], empty: bool| {
            if empty {
                "(none)".to_string()
            } else if decoded {
                arm64_cell(bytes, at, address)
            } else {
                hex_cell(bytes, at)
            }
        };
        let end = at + step;
        let differs = !before.is_empty()
            && before.get(at..end.min(before.len())) != after.get(at..end.min(after.len()));
        lines.push(CodeLine {
            address,
            offset,
            columns: [side(&before, before.is_empty()), side(&after, false)],
            differs,
        });
    }
    let mut notes = Vec::new();
    if decoded {
        notes.push(CAUTION.to_string());
    } else {
        let arch = if row.arch.trim().is_empty() {
            "not recorded"
        } else {
            row.arch.trim()
        };
        notes.push(format!(
            "Architecture: {arch}. Shown as hex bytes only: the viewer has no decoder for this \
             architecture."
        ));
    }
    notes.push(format!(
        "Decoded from the hex the bundle holds (at most {WINDOW} bytes of each side, from offset \
         {start:#x} in the page), not read from the image."
    ));
    notes.push(format!("Before: {}.", row.before_source.trim()));
    let differing = lines.iter().filter(|l| l.differs).count();
    if !before.is_empty() {
        notes.push(format!(
            "{differing} of {} lines hold different bytes on the two sides.",
            lines.len()
        ));
    }
    if decoded && (!before.len().is_multiple_of(4) || !after.len().is_multiple_of(4)) {
        notes.push(
            "A side's hex is not a whole number of 4-byte words; the bytes left over were not \
             decoded."
                .into(),
        );
    }
    CodeView {
        decoded,
        titles: [before_title(row), "After (RAM)".into()],
        lines,
        notes,
    }
}
