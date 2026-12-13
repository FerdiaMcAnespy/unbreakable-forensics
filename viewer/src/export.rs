//! Export a region of the RAM image for Ghidra or IDA.
//!
//! The examiner gives a start address (physical, or kernel virtual) and a length. The viewer
//! writes a new folder holding `region.bin` (the bytes exactly as captured), `region.json`
//! (where they came from and their hashes) and symbol files for Ghidra and IDA, built only
//! from a `kallsyms` file saved with the capture.
//!
//! A range that touches any address the image does not hold (a gap between LiME ranges) is
//! refused with a message, and nothing is written. Recording a gap and leaving its bytes out
//! would shift every later byte to the wrong load address in Ghidra or IDA; filling it would
//! put bytes in the file that were never captured. Either would misrepresent the evidence, so
//! the examiner exports the parts on either side as separate regions instead.
//!
//! The viewer has no page tables. A virtual export therefore needs a translation the Python
//! tool recorded (a finding's virtual and physical address) and stays inside that one 4 KiB
//! page, because the next virtual page may map anywhere in physical memory.

use crate::image::{Format, Image};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Whether the examiner's start address is physical or kernel virtual.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressKind {
    Physical,
    Virtual,
}

impl AddressKind {
    fn word(self) -> &'static str {
        match self {
            AddressKind::Physical => "physical",
            AddressKind::Virtual => "virtual",
        }
    }
}

/// A virtual page and the physical page it maps to, as the Python tool recorded them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Translation {
    pub virtual_page: u64,
    pub physical_page: u64,
    /// Where the pair came from, for example "finding #7".
    pub source: String,
}

/// What the examiner asked to export.
#[derive(Clone, Debug)]
pub struct Request {
    pub kind: AddressKind,
    pub start: u64,
    pub length: u64,
    /// Needed for a virtual start address; ignored for a physical one.
    pub translation: Option<Translation>,
    pub image_path: PathBuf,
    /// The SHA-256 of the whole image, as the viewer computed it on opening.
    pub image_sha256: String,
    /// The Python tool and version that made the bundle (bundle meta `tool`); empty if unknown.
    pub tool: String,
    pub kallsyms: Option<PathBuf>,
    /// The folder the examiner chose; the export folder is made inside it.
    pub parent: PathBuf,
    pub folder_name: String,
    pub now_unix: i64,
}

pub const PAGE: u64 = 0x1000;
/// Larger than any arm64 kernel image the project has met; keeps one export in memory.
pub const MAX_LENGTH: u64 = 256 << 20;

const NOTE: &str = "The bytes in region.bin are exactly as captured in the image; unknown bytes \
    are not filled in. A range that touches an address the image does not hold is refused, so \
    this region has no gaps.";

/// Far above any real `/proc/kallsyms` (a few MiB to some tens of MiB); a larger file is refused.
pub const MAX_KALLSYMS: u64 = 256 << 20;

/// The kallsyms file's bytes, refused by name when it is larger than `MAX_KALLSYMS`.
pub fn read_kallsyms(path: &Path) -> Result<Vec<u8>, String> {
    crate::hookview::read_capped(path, MAX_KALLSYMS)
}

/// The `kallsyms` file saved beside the image by `acquire lemon --profile-inputs`, if there is one.
pub fn kallsyms_beside(image: &Path) -> Option<PathBuf> {
    let path = image.parent()?.join("kallsyms");
    path.is_file().then_some(path)
}

/// The folder name the viewer suggests for an export.
pub fn folder_name(kind: AddressKind, start: u64, length: u64) -> String {
    format!("region-{}-{start:#x}-{length:#x}", kind.word())
}

fn hex_sha256(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The physical address the request starts at.
fn physical_start(req: &Request) -> Result<u64, String> {
    if req.kind == AddressKind::Physical {
        return Ok(req.start);
    }
    let Some(t) = &req.translation else {
        return Err(
            "A virtual address needs a translation the Python tool recorded (select a \
             finding that has both a virtual and a physical address); the viewer has no page \
             tables. Nothing was written."
                .into(),
        );
    };
    if t.virtual_page % PAGE != 0 || t.physical_page % PAGE != 0 {
        return Err("The recorded translation is not page aligned. Nothing was written.".into());
    }
    let last = req.start + (req.length - 1);
    if req.start < t.virtual_page || last - t.virtual_page >= PAGE {
        return Err(format!(
            "The range {:#x}..{:#x} is not inside the 4 KiB virtual page {:#x} whose translation \
             was recorded ({}). The viewer has no page tables, so it cannot say where the next \
             page is held. Nothing was written.",
            req.start,
            last + 1,
            t.virtual_page,
            t.source
        ));
    }
    Ok(t.physical_page + (req.start - t.virtual_page))
}

/// The file spans `(offset, length)` holding physical `first..first+length`, or a refusal
/// naming every gap by its offset in the region and its length.
fn spans(img: &Image, first: u64, length: u64) -> Result<Vec<(u64, u64)>, String> {
    let end = first + length;
    let mut out = Vec::new();
    let mut gaps = Vec::new();
    let mut at = first;
    while at < end {
        match img.ranges.iter().find(|r| at >= r.start && at <= r.end) {
            Some(r) => {
                let stop = end.min(r.end.saturating_add(1));
                out.push((r.data_offset + (at - r.start), stop - at));
                at = stop;
            }
            None => {
                let next = img
                    .ranges
                    .iter()
                    .map(|r| r.start)
                    .filter(|&s| s > at)
                    .min()
                    .unwrap_or(end)
                    .min(end);
                gaps.push((at - first, next - at));
                at = next;
            }
        }
    }
    if !gaps.is_empty() {
        let list: Vec<String> = gaps
            .iter()
            .map(|(off, len)| {
                format!(
                    "physical {:#x} (offset {off:#x} in the region), {len:#x} bytes",
                    first + off
                )
            })
            .collect();
        return Err(format!(
            "The range crosses a gap the image does not hold: {}. Unknown bytes are never filled \
             in; export the parts on either side separately. Nothing was written.",
            list.join("; ")
        ));
    }
    if out.iter().any(|&(off, len)| off + len > img.len()) {
        return Err(
            "Part of the range lies past the end of the image file and cannot be read. \
             Nothing was written."
                .into(),
        );
    }
    Ok(out)
}

struct Symbols {
    /// (address, name, is_text) in address order.
    list: Vec<(u64, String, bool)>,
    file: Option<(String, String)>,
    note: String,
}

/// Symbols from a saved `/proc/kallsyms` (lines `address type name [module]`) that fall in the
/// virtual range `start..start+length`. Nothing is guessed: no file, a physical region or a
/// listing with every address zero gives no symbols and a note saying why.
fn symbols(req: &Request) -> Symbols {
    let none = |note: String, file| Symbols {
        list: Vec::new(),
        file,
        note,
    };
    let Some(path) = &req.kallsyms else {
        return none(
            "No kallsyms file was found beside the image (it is saved by acquire lemon \
             --profile-inputs)."
                .into(),
            None,
        );
    };
    let data = match read_kallsyms(path) {
        Ok(d) => d,
        Err(e) => return none(format!("The kallsyms file could not be read: {e}"), None),
    };
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let file = Some((name, hex_sha256(&data)));
    if req.kind == AddressKind::Physical {
        return none(
            "kallsyms gives kernel virtual addresses and this region is addressed by physical \
             address; the viewer has no page tables to place them, so none were used."
                .into(),
            file,
        );
    }
    let text = String::from_utf8_lossy(&data);
    let mut parsed = Vec::new();
    let (mut bad, mut unsafe_names) = (0usize, 0usize);
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.is_empty() {
            continue;
        }
        let address = (parts.len() >= 3 && parts[1].len() == 1)
            .then(|| u64::from_str_radix(parts[0], 16).ok())
            .flatten();
        let Some(address) = address else {
            bad += 1;
            continue;
        };
        parsed.push((address, parts[1], parts[2]));
    }
    if !parsed.is_empty() && parsed.iter().all(|s| s.0 == 0) {
        return none(
            "Every address in the kallsyms file is zero (kptr_restrict was not 0 when it was \
             read), so no symbol can be placed."
                .into(),
            file,
        );
    }
    let end = req.start + req.length;
    let mut list = Vec::new();
    for (address, kind, name) in parsed {
        if address < req.start || address >= end {
            continue;
        }
        // Names go inside quotes in the IDC script and as one word in Ghidra's file.
        if !name
            .chars()
            .all(|c| c.is_ascii_graphic() && c != '"' && c != '\\')
        {
            unsafe_names += 1;
            continue;
        }
        list.push((address, name.to_string(), kind.eq_ignore_ascii_case("t")));
    }
    list.sort();
    let mut note = format!(
        "{} symbol(s) from the kallsyms file fall in this range.",
        list.len()
    );
    if bad > 0 {
        note.push_str(&format!(
            " {bad} line(s) were not 'address type name' and were left out."
        ));
    }
    if unsafe_names > 0 {
        note.push_str(&format!(
            " {unsafe_names} name(s) in range had characters an IDC string cannot hold \
             unescaped and were left out."
        ));
    }
    Symbols { list, file, note }
}

/// Ghidra's ImportSymbolsScript.py reads one symbol per line as `name address [f|l]` ("f" makes
/// a function, "l" a label), splitting on whitespace. It has no comment syntax: every line,
/// even a blank one, is read as a symbol, so a file with no symbols is left empty and the reason
/// is in region.json. Format checked against
/// https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_11.4.2_build/Ghidra/Features/Jython/ghidra_scripts/ImportSymbolsScript.py
fn ghidra_text(symbols: &Symbols) -> String {
    symbols
        .list
        .iter()
        .map(|(a, n, text)| format!("{n} {a:#x} {}\n", if *text { "f" } else { "l" }))
        .collect()
}

/// An IDC script that names each address with `set_name(ea, name, flags)`; SN_CHECK makes a call
/// fail rather than change a name with characters IDA does not allow. Checked against
/// https://python.docs.hex-rays.com/idc/index.html (idc.set_name(ea, name, flags=ida_name.SN_CHECK))
/// and https://docs.hex-rays.com/8.4/developer-guide/idc/idc-api-reference/alphabetical-list-of-idc-functions/203
/// (IDC: set_name(long ea, string name, long flags=SN_CHECK)). MakeName is the pre-7.0 name.
fn ida_text(symbols: &Symbols) -> String {
    let mut out = String::new();
    if symbols.list.is_empty() {
        out.push_str(&format!(
            "// No kernel symbols were available for this region. {}\n",
            symbols.note
        ));
    } else {
        out.push_str(
            "// Kernel symbols for region.bin, from the kallsyms file named in region.json.\n",
        );
    }
    out.push_str("#include <idc.idc>\n\nstatic main()\n{\n");
    for (a, n, _) in &symbols.list {
        out.push_str(&format!("  set_name({a:#x}, \"{n}\", SN_CHECK);\n"));
    }
    out.push_str("}\n");
    out
}

fn hex(n: u64) -> String {
    format!("{n:#x}")
}

/// Write the export folder. Every check runs before the folder is made, so a refusal writes
/// nothing. Returns the folder written.
pub fn export(img: &Image, req: &Request) -> Result<PathBuf, String> {
    if req.length == 0 || req.length > MAX_LENGTH {
        return Err(format!(
            "The length must be between 1 byte and {MAX_LENGTH:#x} bytes. Nothing was written."
        ));
    }
    if req.start.checked_add(req.length).is_none() {
        return Err(
            "The length runs past the end of the address space. Nothing was written.".into(),
        );
    }
    if req.image_sha256.len() != 64 || !req.image_sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(
            "The image's SHA-256 is not ready yet; wait for the hash to finish. Nothing was \
             written."
                .into(),
        );
    }
    if img.format != Format::Lime {
        return Err(
            "This image is a raw file with no LiME range headers, so it has no physical \
             addresses to export by. Nothing was written."
                .into(),
        );
    }
    let first = physical_start(req)?;
    if first.checked_add(req.length).is_none() {
        return Err(
            "The length runs past the end of the address space. Nothing was written.".into(),
        );
    }
    let spans = spans(img, first, req.length)?;
    let folder = req.parent.join(&req.folder_name);
    if req.folder_name.is_empty() || folder.exists() {
        return Err(format!(
            "{} already exists; nothing was written.",
            folder.display()
        ));
    }

    let data = img.bytes();
    let mut bytes = Vec::with_capacity(req.length as usize);
    for &(off, len) in &spans {
        bytes.extend_from_slice(&data[off as usize..(off + len) as usize]);
    }
    let symbols = symbols(req);
    let image_name = req
        .image_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    let record = serde_json::json!({
        "format": "ufviewer-region/1",
        "image": {"file_name": image_name, "sha256": req.image_sha256},
        "address_kind": req.kind.word(),
        "start_address": hex(req.start),
        "physical_start": hex(first),
        "length": req.length,
        "translation": req.translation.as_ref().filter(|_| req.kind == AddressKind::Virtual).map(|t| serde_json::json!({
            "virtual_page": hex(t.virtual_page),
            "physical_page": hex(t.physical_page),
            "source": t.source,
        })),
        "file_spans": spans.iter().map(|&(o, l)| [hex(o), hex(l)]).collect::<Vec<_>>(),
        "gaps": [],
        "region_sha256": hex_sha256(&bytes),
        "tool": if req.tool.is_empty() { "unknown" } else { req.tool.as_str() },
        "viewer": format!("ufviewer {}", env!("CARGO_PKG_VERSION")),
        "exported_utc": crate::hex::format_unix_utc(req.now_unix),
        "note": NOTE,
        "symbols": {
            "file_name": symbols.file.as_ref().map(|f| f.0.clone()),
            "sha256": symbols.file.as_ref().map(|f| f.1.clone()),
            "count": symbols.list.len(),
            "note": symbols.note,
            "ghidra": "ghidra-symbols.txt (ImportSymbolsScript.py)",
            "ida": "ida-symbols.idc (File > Script file)",
        },
    });
    let json = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?;

    // create_dir, not create_dir_all: it fails if the folder appeared since the check above.
    std::fs::create_dir(&folder).map_err(|e| {
        format!(
            "Cannot make {}: {e}. Nothing was written.",
            folder.display()
        )
    })?;
    let write = |name: &str, contents: &[u8]| {
        std::fs::write(folder.join(name), contents)
            .map_err(|e| format!("Could not write {}: {e}", folder.join(name).display()))
    };
    write("region.bin", &bytes)?;
    write("ghidra-symbols.txt", ghidra_text(&symbols).as_bytes())?;
    write("ida-symbols.idc", ida_text(&symbols).as_bytes())?;
    write("region.json", format!("{json}\n").as_bytes())?;
    Ok(folder)
}
