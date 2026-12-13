//! Byte signatures an expert steps through in the raw data, and the search for them.

use memchr::memmem;

pub struct Signature {
    pub name: &'static str,
    pub header: &'static [u8],
    pub footer: Option<&'static [u8]>,
}

impl Signature {
    /// Uppercase space-separated hex bytes for filling the Search view.
    pub fn header_hex(&self) -> String {
        self.header
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Common file headers and footers. The user can also type any bytes of their own.
pub const BUILT_IN: &[Signature] = &[
    Signature {
        name: "JPEG",
        header: &[0xFF, 0xD8, 0xFF],
        footer: Some(&[0xFF, 0xD9]),
    },
    Signature {
        name: "PNG",
        header: &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
        footer: Some(&[b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82]),
    },
    Signature {
        name: "SQLite",
        header: b"SQLite format 3\0",
        footer: None,
    },
    Signature {
        name: "ZIP",
        header: &[b'P', b'K', 3, 4],
        footer: Some(&[b'P', b'K', 5, 6]),
    },
    Signature {
        name: "PDF",
        header: b"%PDF-",
        footer: Some(b"%%EOF"),
    },
    Signature {
        name: "ELF",
        header: &[0x7F, b'E', b'L', b'F'],
        footer: None,
    },
    Signature {
        name: "DEX",
        header: b"dex\n",
        footer: None,
    },
    Signature {
        name: "GZIP",
        header: &[0x1F, 0x8B, 0x08],
        footer: None,
    },
    Signature {
        name: "XML",
        header: b"<?xml",
        footer: None,
    },
];

/// The first match at or after `from`.
pub fn find_next(data: &[u8], needle: &[u8], from: u64) -> Option<u64> {
    let from = from as usize;
    if needle.is_empty() || from >= data.len() {
        return None;
    }
    memmem::find(&data[from..], needle).map(|i| (from + i) as u64)
}

/// The last match that starts before `before`.
pub fn find_prev(data: &[u8], needle: &[u8], before: u64) -> Option<u64> {
    let end = (before as usize)
        .saturating_add(needle.len().saturating_sub(1))
        .min(data.len());
    if needle.is_empty() || end < needle.len() {
        return None;
    }
    memmem::rfind(&data[..end], needle)
        .map(|i| i as u64)
        .filter(|&i| i < before)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_headers_format_as_valid_hex() {
        assert!(BUILT_IN.len() >= 9);
        let elf = BUILT_IN.iter().find(|s| s.name == "ELF").unwrap();
        assert_eq!(elf.header_hex(), "7F 45 4C 46");
        let dex = BUILT_IN.iter().find(|s| s.name == "DEX").unwrap();
        assert_eq!(dex.header_hex(), "64 65 78 0A");
        let gzip = BUILT_IN.iter().find(|s| s.name == "GZIP").unwrap();
        assert_eq!(gzip.header_hex(), "1F 8B 08");
    }
}
