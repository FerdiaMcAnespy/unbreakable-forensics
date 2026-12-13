//! A check without the window: open a bundle (and an image, if given), verify the
//! hashes and count what is there. The installer's tests use it to show that the
//! installed viewer reads a bundle the installed Python tool made. Read-only.

use crate::bundle::{Bundle, HashCheck};
use crate::image::{self, Image};
use std::path::Path;

/// What the check found. `status` is the process exit code: 0 when the bundle
/// opened and every hash that can be checked matches, 1 when a hash differs or
/// has no record, 2 when a file cannot be opened.
pub struct Report {
    pub lines: Vec<String>,
    pub status: i32,
}

pub fn run(bundle_path: &Path, image_path: Option<&Path>) -> Report {
    let mut lines = Vec::new();
    let mut status = 0;
    let b = match Bundle::open(bundle_path) {
        Ok(b) => b,
        Err(e) => {
            return Report {
                lines: vec![format!("bundle: {e}")],
                status: 2,
            }
        }
    };
    lines.push(format!(
        "bundle: {} ({})",
        bundle_path.display(),
        b.meta.get("format").cloned().unwrap_or_default()
    ));
    match b.check_hash() {
        Ok(HashCheck::Matches) => lines.push("bundle sha256: matches viewer.sqlite.sha256".into()),
        Ok(HashCheck::Differs { recorded, actual }) => {
            lines.push(format!(
                "bundle sha256: DIFFERS (recorded {recorded}, now {actual})"
            ));
            status = 1;
        }
        Ok(HashCheck::NoRecord) => {
            lines.push("bundle sha256: no viewer.sqlite.sha256 beside it".into());
            status = 1;
        }
        Err(e) => {
            lines.push(format!("bundle sha256: {e}"));
            return Report { lines, status: 2 };
        }
    }
    match b.findings() {
        Ok(f) => lines.push(format!("findings: {}", f.len())),
        Err(e) => {
            lines.push(format!("findings: {e}"));
            return Report { lines, status: 2 };
        }
    }
    lines.push(format!(
        "processes: {}, page runs: {}, source files: {}",
        b.processes().len(),
        b.page_runs().len(),
        b.sources().len()
    ));
    lines.extend(b.not_read_lines());
    if let Some(p) = image_path {
        let img = match Image::open(p) {
            Ok(i) => i,
            Err(e) => {
                lines.push(format!("image: cannot open {}: {e}", p.display()));
                return Report { lines, status: 2 };
            }
        };
        lines.push(format!(
            "image: {} bytes, {} ranges",
            img.len(),
            img.ranges.len()
        ));
        let actual = match image::sha256_file(p, |_, _| {}) {
            Ok(h) => h,
            Err(e) => {
                lines.push(format!("image sha256: {e}"));
                return Report { lines, status: 2 };
            }
        };
        let recorded = b.meta.get("image_sha256").cloned().unwrap_or_default();
        if recorded.is_empty() {
            lines.push(format!("image sha256: {actual} (the bundle has no record)"));
            status = 1;
        } else if recorded.eq_ignore_ascii_case(&actual) {
            lines.push(format!("image sha256: {actual} matches the bundle"));
        } else {
            lines.push(format!(
                "image sha256: DIFFERS (bundle {recorded}, image {actual})"
            ));
            status = 1;
        }
    }
    Report { lines, status }
}
