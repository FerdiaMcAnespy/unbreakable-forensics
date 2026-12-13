//! Bounded, read-only auto-discovery of local RAM images and evidence bundles.
//!
//! Looks near the currently opened bundle (where the capture was stored) and
//! in common user folders (`Documents`, `Desktop`, `Downloads`, and any
//! `captures`/`cases`/`UnbreakableForensics` subfolders) without ever writing
//! to disk or recursing deeply into system trees.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemKind {
    Bundle,
    Image,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredItem {
    pub kind: ItemKind,
    pub path: PathBuf,
    pub label: String,
    pub size_bytes: u64,
    pub from_bundle_dir: bool,
}

const IMAGE_EXTS: &[&str] = &["lime", "ram", "raw", "img"];
const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "AppData",
    "Library",
    ".cache",
    ".cargo",
    ".rustup",
    ".venv",
    ".venv-ci",
    "__pycache__",
];

fn is_image_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| IMAGE_EXTS.contains(&e.to_ascii_lowercase().as_str()))
        .unwrap_or(false)
}

fn is_bundle_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .map(|n| n.eq_ignore_ascii_case("viewer.sqlite"))
        .unwrap_or(false)
}

fn make_label(path: &Path, kind: &ItemKind) -> String {
    let parent = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    match kind {
        ItemKind::Bundle if !parent.is_empty() => format!("{parent} ({name})"),
        _ if !parent.is_empty() => format!("{parent}/{name}"),
        _ => name.to_string(),
    }
}

fn scan_dir(
    root: &Path,
    max_depth: usize,
    from_bundle_dir: bool,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<DiscoveredItem>,
    limit: usize,
) {
    if out.len() >= limit || !root.is_dir() {
        return;
    }
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        if out.len() >= limit {
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if out.len() >= limit {
                break;
            }
            let path = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.is_dir() {
                if depth < max_depth {
                    let skip = path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| SKIP_DIRS.contains(&n) || n.starts_with('.'))
                        .unwrap_or(true);
                    if !skip {
                        stack.push((path, depth + 1));
                    }
                }
                continue;
            }
            if !meta.is_file() || meta.len() == 0 {
                continue;
            }
            let kind = if is_bundle_file(&path) {
                Some(ItemKind::Bundle)
            } else if is_image_file(&path) {
                Some(ItemKind::Image)
            } else {
                None
            };
            let Some(kind) = kind else {
                continue;
            };
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.insert(key) {
                let label = make_label(&path, &kind);
                out.push(DiscoveredItem {
                    kind,
                    path,
                    label,
                    size_bytes: meta.len(),
                    from_bundle_dir,
                });
            }
        }
    }
}

/// Default local roots to search (bounded depth) on the current PC.
/// Whether the PC folder scan runs. `UFVIEWER_NO_DISCOVERY` set to 1, true, yes or on turns it off, for a recorded
/// demonstration or a screen share, so case folder names on this PC are not shown.
pub fn discovery_enabled(no_discovery: Option<&str>) -> bool {
    !matches!(
        no_discovery
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

pub fn default_roots() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        roots.push(cwd);
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from);
    if let Some(h) = home {
        for sub in [
            "UnbreakableForensics",
            "captures",
            "cases",
            "Documents",
            "Desktop",
            "Downloads",
        ] {
            let p = h.join(sub);
            if p.is_dir() {
                roots.push(p);
            }
        }
    }
    roots
}

/// Discover RAM images and bundles near `context_dir` (e.g. an open bundle's
/// folder and its parent) and in `extra_roots`, returning at most `limit` items.
pub fn discover_local(
    context_dir: Option<&Path>,
    extra_roots: &[PathBuf],
    limit: usize,
) -> Vec<DiscoveredItem> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if let Some(dir) = context_dir {
        scan_dir(dir, 2, true, &mut seen, &mut out, limit);
        if let Some(parent) = dir.parent() {
            scan_dir(parent, 2, true, &mut seen, &mut out, limit);
        }
    }
    for root in extra_roots {
        scan_dir(root, 3, false, &mut seen, &mut out, limit);
    }
    out.sort_by(|a, b| {
        b.from_bundle_dir
            .cmp(&a.from_bundle_dir)
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_folder_scan_is_off_only_when_asked() {
        assert!(discovery_enabled(None));
        assert!(discovery_enabled(Some("")));
        assert!(discovery_enabled(Some("0")));
        for off in ["1", "true", "YES", " on "] {
            assert!(!discovery_enabled(Some(off)), "{off}");
        }
    }

    #[test]
    fn finds_images_and_bundles_near_case_dir() {
        let dir = tempfile::tempdir().unwrap();
        let cap = dir.path().join("01-capture");
        let combined = dir.path().join("combined-20261128");
        fs::create_dir_all(&cap).unwrap();
        fs::create_dir_all(&combined).unwrap();
        fs::write(cap.join("memory.lime"), b"EMiL1234").unwrap();
        fs::write(combined.join("viewer.sqlite"), b"SQLite format 3").unwrap();
        fs::write(cap.join("empty.raw"), b"").unwrap();

        let items = discover_local(Some(&combined), &[], 20);
        assert_eq!(items.len(), 2);
        assert!(items
            .iter()
            .any(|i| i.kind == ItemKind::Image && i.path.ends_with("memory.lime")));
        assert!(items
            .iter()
            .any(|i| i.kind == ItemKind::Bundle && i.path.ends_with("viewer.sqlite")));
        assert!(items.iter().all(|i| i.from_bundle_dir));
    }
}
