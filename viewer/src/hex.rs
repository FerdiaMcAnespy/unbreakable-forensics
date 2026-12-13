//! Hex and ASCII rows, 16 bytes each, as an expert would read them.

pub const ROW: u64 = 16;

/// Rows shown at once. A scroll area over every row of a 6 GB image loses f32 precision,
/// so the reader shows one 64 KiB window and moves the window instead.
pub const WINDOW_ROWS: u64 = 4096;
pub const WINDOW_BYTES: u64 = ROW * WINDOW_ROWS;

/// Index of the window that holds this file offset.
pub fn window_of(offset: u64) -> u64 {
    offset / WINDOW_BYTES
}

/// How many windows a file of `len` bytes needs (at least one, so an empty file still has a view).
pub fn window_count(len: u64) -> u64 {
    len.div_ceil(WINDOW_BYTES).max(1)
}

/// One row: offset, hex bytes in two groups of eight, and printable ASCII ('.' otherwise).
pub fn row(offset: u64, bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(52);
    for i in 0..ROW as usize {
        if i == 8 {
            hex.push(' ');
        }
        match bytes.get(i) {
            Some(b) => hex.push_str(&format!("{b:02x} ")),
            None => hex.push_str("   "),
        }
    }
    let text: String = bytes
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    format!("{offset:012x}  {hex} |{text}|")
}

/// Parse an offset or address typed by the user: 0x hex, or decimal.
pub fn parse_number(text: &str) -> Option<u64> {
    let t = text.trim().replace('_', "");
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse().ok()
    }
}

/// Parse hex bytes such as "FF D8 FF" or "ffd8ff".
pub fn parse_hex_bytes(text: &str) -> Option<Vec<u8>> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    // Not ASCII is not hex, and the two-byte slices below need ASCII.
    if clean.is_empty() || !clean.is_ascii() || !clean.len().is_multiple_of(2) {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

/// What the find bar can look for, in the order its list shows them.
pub const FIND_MODES: [&str; 3] = ["ASCII", "UTF-16LE", "Hex bytes"];

/// The bytes to look for: typed text as ASCII or UTF-16LE, or hex such as "FF D8 FF".
pub fn find_bytes(text: &str, mode: usize) -> Option<Vec<u8>> {
    if text.is_empty() {
        return None;
    }
    match mode {
        0 => Some(text.as_bytes().to_vec()),
        1 => Some(text.encode_utf16().flat_map(u16::to_le_bytes).collect()),
        _ => parse_hex_bytes(text),
    }
}

/// Live decoded interpretations of the bytes starting at the selected offset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DataInspection {
    pub u8_val: Option<u8>,
    pub u16_le: Option<u16>,
    pub u32_le: Option<u32>,
    pub u64_le: Option<u64>,
    pub utf8_preview: String,
    pub utf16le_preview: String,
    pub gsm7_preview: String,
    pub unix_time: Option<String>,
}

/// Format a Unix epoch second count (UTC) as YYYY-MM-DD HH:MM:SS UTC.
/// Uses Howard Hinnant's civil-from-days algorithm (no external crates).
pub fn format_unix_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Unpack up to `max_chars` 7-bit GSM-7 septets from `bytes` into printable ASCII.
pub fn unpack_gsm7(bytes: &[u8], max_chars: usize) -> String {
    let mut out = String::new();
    let total_bits = bytes.len() * 8;
    let mut bit = 0usize;
    while bit + 7 <= total_bits && out.len() < max_chars {
        let byte_idx = bit / 8;
        let bit_off = bit % 8;
        let mut val = (bytes[byte_idx] >> bit_off) & 0x7f;
        if bit_off > 1 && byte_idx + 1 < bytes.len() {
            val |= (bytes[byte_idx + 1] << (8 - bit_off)) & 0x7f;
        }
        let ch = if (0x20..0x7f).contains(&val) {
            val as char
        } else {
            '.'
        };
        out.push(ch);
        bit += 7;
    }
    out
}

/// Decode bytes at the cursor for the Raw Hex Live Data Inspector.
pub fn inspect_bytes(bytes: &[u8]) -> DataInspection {
    let u8_val = bytes.first().copied();
    let u16_le = bytes.get(0..2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let u32_le = bytes
        .get(0..4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let u64_le = bytes
        .get(0..8)
        .map(|b| u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]));

    let utf8_preview: String = String::from_utf8_lossy(&bytes[..bytes.len().min(48)])
        .chars()
        .take(40)
        .map(|c| if c.is_control() { '.' } else { c })
        .collect();

    let utf16_units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .take(32)
        .map(|&c| u16::from_le_bytes(c))
        .take_while(|&u| u != 0)
        .collect();
    let utf16le_preview: String = String::from_utf16_lossy(&utf16_units)
        .chars()
        .map(|c| if c.is_control() { '.' } else { c })
        .collect();

    let gsm7_preview = unpack_gsm7(&bytes[..bytes.len().min(28)], 32);

    // Plausible range: 2000-01-01 .. 2040-01-01
    const MIN_S: u64 = 946_684_800;
    const MAX_S: u64 = 2_208_988_800;
    let unix_time = if let Some(v) = u64_le {
        if (MIN_S..=MAX_S).contains(&v) {
            Some(format!("{} (u64 s)", format_unix_utc(v as i64)))
        } else if (MIN_S * 1_000..=MAX_S * 1_000).contains(&v) {
            Some(format!("{} (u64 ms)", format_unix_utc((v / 1_000) as i64)))
        } else {
            None
        }
    } else {
        None
    }
    .or_else(|| {
        u32_le.and_then(|v| {
            let v64 = u64::from(v);
            if (MIN_S..=MAX_S).contains(&v64) {
                Some(format!("{} (u32 s)", format_unix_utc(v64 as i64)))
            } else {
                None
            }
        })
    });

    DataInspection {
        u8_val,
        u16_le,
        u32_le,
        u64_le,
        utf8_preview,
        utf16le_preview,
        gsm7_preview,
        unix_time,
    }
}

/// Take `--at OFFSET` and `--len N` out of the viewer's command line: the image file offset to open the
/// raw view at, and how many bytes to highlight (1 when not given). A value that is not a number gives no
/// jump. Every other argument is returned in its order.
pub fn split_at_args(args: Vec<String>) -> (Vec<String>, Option<(u64, u64)>) {
    let mut rest = Vec::new();
    let (mut at, mut len, mut bad) = (None, None, false);
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--at" | "--len" => {
                let value = it.next().as_deref().and_then(parse_number);
                bad |= value.is_none();
                if a == "--at" {
                    at = value;
                } else {
                    len = value;
                }
            }
            _ => rest.push(a),
        }
    }
    let jump = if bad {
        None
    } else {
        at.map(|o| (o, len.unwrap_or(1).max(1)))
    };
    (rest, jump)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inspect_decodes_utf16_and_unix_timestamp() {
        // 2026-11-28 00:00:00 UTC = 1795824000
        let ts: u64 = 1_795_824_000;
        let bytes = ts.to_le_bytes();
        let info = inspect_bytes(&bytes);
        assert_eq!(info.u64_le, Some(ts));
        assert!(info
            .unix_time
            .as_deref()
            .unwrap_or("")
            .starts_with("2026-11-28 00:00:00 UTC"));

        let hi: Vec<u8> = "Hello".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let info2 = inspect_bytes(&hi);
        assert_eq!(info2.utf16le_preview, "Hello");
    }

    #[test]
    fn windows_cover_a_large_image_exactly() {
        let len: u64 = 6_100_000_000;
        assert_eq!(WINDOW_BYTES, 65_536);
        assert_eq!(window_of(0), 0);
        assert_eq!(window_of(WINDOW_BYTES - 1), 0);
        assert_eq!(window_of(WINDOW_BYTES), 1);
        let n = window_count(len);
        assert_eq!(window_of(len - 1), n - 1);
        // The last window starts inside the file and every row in it is a small, exact number.
        assert!((n - 1) * WINDOW_BYTES < len);
        assert!(((n - 1) as f64) < 2f64.powi(24));
        assert_eq!(window_count(0), 1);
    }

    #[test]
    fn find_bytes_encodes_each_mode() {
        assert_eq!(find_bytes("Hi", 0), Some(b"Hi".to_vec()));
        assert_eq!(find_bytes("Hi", 1), Some(vec![b'H', 0, b'i', 0]));
        assert_eq!(find_bytes("ff d8 FF", 2), Some(vec![0xff, 0xd8, 0xff]));
        assert_eq!(find_bytes("f", 2), None);
        assert_eq!(find_bytes("", 0), None);
    }

    #[test]
    fn unpack_gsm7_hello() {
        // "hellohello" packed in GSM-7 = E8 32 9B FD 46 97 D9 EC 37
        let packed = [0xE8, 0x32, 0x9B, 0xFD, 0x46, 0x97, 0xD9, 0xEC, 0x37];
        assert_eq!(unpack_gsm7(&packed, 10), "hellohello");
    }
}
