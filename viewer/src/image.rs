//! A RAM image file: LiME (with range headers) or a raw file, mapped read-only.

use memmap2::Mmap;
use std::fs::File;
use std::path::Path;

pub const LIME_MAGIC: u32 = 0x4C69_4D45;
pub const HEADER_LEN: u64 = 32;

/// One physical range: `start..=end` physical addresses held at `data_offset` in the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Range {
    pub start: u64,
    pub end: u64,
    pub data_offset: u64,
}

impl Range {
    pub fn len(&self) -> u64 {
        (self.end - self.start).saturating_add(1)
    }
    pub fn is_empty(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Lime,
    Raw,
}

pub struct Image {
    map: Option<Mmap>,
    pub ranges: Vec<Range>,
    pub format: Format,
    pub warnings: Vec<String>,
}

/// Most LiME range headers read from one image, as in the Python tool's `lime.MAX_RANGES`; real
/// captures have had 2 to 14.
pub const MAX_RANGES: usize = 100_000;

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

fn u64_at(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
}

/// Parse LiME range headers from the start of `data`. An empty list means the file is not LiME.
pub fn parse_lime(data: &[u8]) -> (Vec<Range>, Vec<String>) {
    let mut ranges = Vec::new();
    let mut warnings = Vec::new();
    let mut at: u64 = 0;
    let size = data.len() as u64;
    while at + HEADER_LEN <= size {
        let i = at as usize;
        if u32_at(data, i) != LIME_MAGIC {
            if !ranges.is_empty() {
                warnings.push(format!(
                    "no LiME header at file offset {at:#x}; reading stopped"
                ));
            }
            break;
        }
        if ranges.len() >= MAX_RANGES {
            warnings.push(format!(
                "range limit reached: the image has more than {MAX_RANGES} LiME range headers (the \
                 next is at file offset {at:#x}); reading stopped"
            ));
            break;
        }
        let start = u64_at(data, i + 8);
        let end = u64_at(data, i + 16);
        if end < start {
            warnings.push(format!(
                "range header at {at:#x} ends before it starts; reading stopped"
            ));
            break;
        }
        let range = Range {
            start,
            end,
            data_offset: at + HEADER_LEN,
        };
        let next = range.data_offset.saturating_add(range.len());
        if next > size {
            if range.data_offset >= size {
                warnings.push(format!(
                    "range at {at:#x} has no data after its header; it is left out"
                ));
                break;
            }
            warnings.push(format!(
                "range at {at:#x} runs past the end of the file; it is cut short"
            ));
            ranges.push(Range {
                end: start + (size - range.data_offset) - 1,
                ..range
            });
            break;
        }
        ranges.push(range);
        at = next;
    }
    (ranges, warnings)
}

impl Image {
    /// Map a file read-only. LiME headers give physical addresses; any other file is
    /// shown as raw bytes with no physical addresses.
    pub fn open(path: &Path) -> std::io::Result<Image> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        // Safety: the map is read-only; another program changing the file while it is open
        // would change what is shown, which the hash check on opening is there to catch.
        let map = if size == 0 {
            None
        } else {
            Some(unsafe { Mmap::map(&file)? })
        };
        let data: &[u8] = map.as_deref().unwrap_or(&[]);
        let (ranges, warnings) = parse_lime(data);
        let format = if ranges.is_empty() {
            Format::Raw
        } else {
            Format::Lime
        };
        Ok(Image {
            map,
            ranges,
            format,
            warnings,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        self.map.as_deref().unwrap_or(&[])
    }

    pub fn len(&self) -> u64 {
        self.bytes().len() as u64
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The physical address held at a file offset, or None (header bytes, gaps, raw files).
    pub fn physical_of(&self, offset: u64) -> Option<u64> {
        self.ranges.iter().find_map(|r| {
            (offset >= r.data_offset && offset < r.data_offset + r.len())
                .then(|| r.start + (offset - r.data_offset))
        })
    }

    /// The file offset that holds a physical address, or None when it is not in the image.
    /// The file spans `(start, end_exclusive)` that hold memory: every range's data for a
    /// LiME image (headers left out), or the whole file for a raw one.
    pub fn data_spans(&self) -> Vec<(u64, u64)> {
        if self.format == Format::Lime {
            self.ranges
                .iter()
                .map(|r| (r.data_offset, r.data_offset + r.len()))
                .collect()
        } else {
            vec![(0, self.len())]
        }
    }

    /// The file spans that hold physical addresses `first..end` (end exclusive).
    pub fn spans_for_physical(&self, first: u64, end: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for r in &self.ranges {
            let lo = first.max(r.start);
            let hi = end.min(r.end.saturating_add(1));
            if lo < hi {
                out.push((
                    r.data_offset + (lo - r.start),
                    r.data_offset + (hi - r.start),
                ));
            }
        }
        out
    }

    pub fn offset_of(&self, physical: u64) -> Option<u64> {
        self.ranges.iter().find_map(|r| {
            (physical >= r.start && physical <= r.end).then(|| r.data_offset + (physical - r.start))
        })
    }
}

/// SHA-256 of a file, reporting progress as (bytes done, total).
pub fn sha256_file(path: &Path, mut progress: impl FnMut(u64, u64)) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = File::open(path)?;
    let total = file.metadata()?.len();
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut done = 0u64;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        done += n as u64;
        progress(done, total);
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}
