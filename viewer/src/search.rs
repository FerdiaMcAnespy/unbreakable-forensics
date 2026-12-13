//! The user's own search over the image: ASCII, UTF-16LE, hex bytes with `??`
//! wildcards, or a regular expression over bytes. Every search is read-only.
//!
//! The image is searched in 16 MiB pieces that overlap by 4 KiB, so a match up
//! to 4 KiB long is found even where two pieces meet. Each LiME range is
//! searched on its own: a match never joins the end of one range to the start
//! of the next, because those bytes were not next to each other in RAM.

use regex::bytes::{Regex, RegexBuilder};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

pub const PIECE: u64 = 16 * 1024 * 1024;
pub const OVERLAP: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Ascii,
    Utf16Le,
    Hex,
    Regex,
}

pub const MODES: &[Mode] = &[Mode::Ascii, Mode::Utf16Le, Mode::Hex, Mode::Regex];

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Ascii => "ASCII text",
            Mode::Utf16Le => "UTF-16LE text",
            Mode::Hex => "Hex bytes (?? = any byte)",
            Mode::Regex => "Regular expression (bytes)",
        }
    }
}

fn escape_byte(b: u8) -> String {
    format!("\\x{b:02x}")
}

/// The byte pattern a query stands for, as a regular expression.
pub fn pattern(mode: Mode, query: &str, ignore_case: bool) -> Result<String, String> {
    if query.is_empty() {
        return Err("type something to search for".into());
    }
    let flags = if ignore_case { "(?s-u)(?i)" } else { "(?s-u)" };
    let body = match mode {
        Mode::Ascii => {
            if !query.is_ascii() {
                return Err(
                    "ASCII search takes ASCII text only; use UTF-16LE or hex for other text".into(),
                );
            }
            query.bytes().map(escape_byte).collect::<String>()
        }
        Mode::Utf16Le => {
            let mut s = String::new();
            for unit in query.encode_utf16() {
                let [lo, hi] = unit.to_le_bytes();
                s.push_str(&escape_byte(lo));
                s.push_str(&escape_byte(hi));
            }
            s
        }
        Mode::Hex => {
            let mut s = String::new();
            let cleaned: String = query
                .chars()
                .filter(|c| !c.is_whitespace() && *c != ',')
                .collect();
            if !cleaned.len().is_multiple_of(2) {
                return Err("hex needs two characters per byte, for example FF D8 ?? E0".into());
            }
            for pair in cleaned.as_bytes().chunks(2) {
                let p = std::str::from_utf8(pair).unwrap_or("");
                if p == "??" {
                    s.push('.');
                } else {
                    let b = u8::from_str_radix(p, 16)
                        .map_err(|_| format!("{p:?} is not a hex byte"))?;
                    s.push_str(&escape_byte(b));
                }
            }
            return Ok(format!("(?s-u){s}"));
        }
        Mode::Regex => query.to_string(),
    };
    Ok(format!("{flags}{body}"))
}

pub fn compile(mode: Mode, query: &str, ignore_case: bool) -> Result<Regex, String> {
    let p = pattern(mode, query, ignore_case)?;
    RegexBuilder::new(&p)
        .unicode(false)
        .size_limit(64 << 20)
        .build()
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hit {
    pub offset: u64,
    pub len: u64,
}

/// Progress shared with the window while a search runs in the background.
#[derive(Default)]
pub struct Progress {
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub cancel: AtomicBool,
}

/// Every match in `spans` of `data`, in file order, stopping at `limit` matches.
/// Returns the hits and whether the limit stopped the search early.
pub fn run(
    data: &[u8],
    re: &Regex,
    spans: &[(u64, u64)],
    limit: usize,
    progress: &Progress,
) -> (Vec<Hit>, bool) {
    let total: u64 = spans.iter().map(|(a, b)| b - a).sum();
    progress.total.store(total, Ordering::Relaxed);
    let mut hits = Vec::new();
    let mut done = 0u64;
    for &(start, end) in spans {
        let end = end.min(data.len() as u64);
        let mut at = start;
        while at < end {
            if progress.cancel.load(Ordering::Relaxed) {
                return (hits, false);
            }
            let piece_end = (at + PIECE).min(end);
            let read_end = (piece_end + OVERLAP).min(end);
            let slice = &data[at as usize..read_end as usize];
            for m in re.find_iter(slice) {
                if m.start() == m.end() {
                    continue;
                }
                let offset = at + m.start() as u64;
                // A match that starts in the overlap belongs to the next piece.
                if offset >= piece_end {
                    break;
                }
                hits.push(Hit {
                    offset,
                    len: (m.end() - m.start()) as u64,
                });
                if hits.len() >= limit {
                    progress.done.store(total, Ordering::Relaxed);
                    return (hits, true);
                }
            }
            done += piece_end - at;
            progress.done.store(done, Ordering::Relaxed);
            at = piece_end;
        }
    }
    (hits, false)
}

/// Printable text for a match and some bytes either side: ASCII as is, others as dots.
pub fn preview(data: &[u8], offset: u64, len: u64, context: u64) -> String {
    let lo = offset.saturating_sub(context) as usize;
    let end = offset.saturating_add(len.min(256)).saturating_add(context);
    let hi = (end as usize).min(data.len());
    data[lo.min(hi)..hi]
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}

/// A match decoded as text for the results table: UTF-16LE for that mode, else 8-bit.
pub fn decoded(data: &[u8], hit: Hit, mode: Mode) -> String {
    let lo = hit.offset as usize;
    let hi = (hit.offset.saturating_add(hit.len.min(512)) as usize).min(data.len());
    let bytes = &data[lo.min(hi)..hi];
    if mode == Mode::Utf16Le {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        return String::from_utf16_lossy(&units)
            .chars()
            .map(|c| if c.is_control() { '.' } else { c })
            .collect();
    }
    bytes
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}
