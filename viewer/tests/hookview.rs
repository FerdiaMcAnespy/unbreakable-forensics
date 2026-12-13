//! The Hook triage page's logic: a hand-built reverse-hook folder. Synthetic data only.
//!
//! Words: NOP d503201f, LDR X17, #8 58000051 and BR X17 d61f0220 (checked in tests/disasm.rs).

use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;
use ufviewer::hookview::{function_lines, hop_lines, load, physical, FORMAT};

const START: u64 = 0xffff_ffc0_0801_1000;
const PHYS: u64 = 0x8_0801_1000;
const TARGET: u64 = 0xffff_ffc0_0100_0000;
const NOP: u32 = 0xd503_201f;

fn le(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

/// A folder with one hook: the RAM function starts with a literal jump to TARGET; clean and
/// predicted are NOPs; one hop of NOPs, whose page has no physical address.
fn folder(dir: &Path) {
    let clean = le(&[NOP; 8]);
    let mut ram = le(&[0x5800_0051, 0xd61f_0220]);
    ram.extend_from_slice(&TARGET.to_le_bytes());
    ram.extend(le(&[NOP; 4]));
    let hop = le(&[NOP; 4]);
    std::fs::create_dir_all(dir.join("hook-001")).unwrap();
    let files = [
        ("hook-001/clean.bin", clean.clone()),
        ("hook-001/predicted.bin", clean),
        ("hook-001/function-ram.bin", ram),
        ("hook-001/hop-1.bin", hop),
    ];
    let doc = json!({
        "format": FORMAT, "tool": "unbreakableforensics test",
        "image": {"name": "memory.lime", "sha256": "ab", "unchanged": true},
        "ram_map": "D6", "wording": "a shape, not proof",
        "clean_kernel": {"verification": "accepted", "reason": "", "slide": "0x0"},
        "hooks": [{
            "address": format!("{START:#018x}"), "symbol": "hooked", "shape": "literal jump (LDR X17, #8; BR X17)",
            "function": {"start": format!("{START:#018x}"), "end": format!("{:#018x}", START + 32),
                         "name": "hooked", "clean_and_predicted": "written", "ram_bytes": 32,
                         "pages": [[format!("{START:#018x}"), format!("{PHYS:#x}")]]},
            "files": {"function_ram": "hook-001/function-ram.bin", "function_clean": "hook-001/clean.bin",
                      "function_predicted": "hook-001/predicted.bin"},
            "hops": [{"address": format!("{TARGET:#018x}"), "owner": "module kpm", "shape": "", "next": "",
                      "ends": "the chain ends here: no recognised jump shape", "file": "hook-001/hop-1.bin",
                      "bytes": 16, "pages": [[format!("{TARGET:#018x}"), null]]}]
        }]
    });
    let raw = serde_json::to_vec_pretty(&doc).unwrap();
    std::fs::write(dir.join("hook.json"), &raw).unwrap();
    let mut sums = format!("{:x}  hook.json\n", Sha256::digest(&raw));
    for (name, bytes) in &files {
        std::fs::write(dir.join(name), bytes).unwrap();
        sums.push_str(&format!("{:x}  {name}\n", Sha256::digest(bytes)));
    }
    std::fs::write(dir.join("SHA256SUMS"), sums).unwrap();
}

#[test]
fn the_function_lines_up_in_three_columns_with_the_jump_marked() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path());
    let hooks = load(dir.path()).unwrap();
    assert_eq!(hooks.image_unchanged, Some(true));
    assert_eq!(hooks.clean_kernel, "accepted");
    let hook = &hooks.hooks[0];
    let lines = function_lines(hook);
    assert_eq!(lines.len(), 8);
    assert_eq!(lines[0].address, Some(START));
    let differing: Vec<bool> = lines.iter().map(|l| l.differs).collect();
    assert_eq!(
        differing,
        [true, true, true, true, false, false, false, false]
    );
    assert!(lines[2].columns[2].contains("literal: jump target 0xffffffc001000000 (low word)"));
    assert!(lines[0].columns[0].contains("nop"));
    assert_eq!(physical(&hook.pages, START + 8), Some(PHYS + 8));
}

#[test]
fn a_hop_lists_each_word_and_says_when_its_page_has_no_physical_address() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path());
    let hooks = load(dir.path()).unwrap();
    let hop = &hooks.hooks[0].hops[0];
    assert_eq!(hop.owner, "module kpm");
    let lines = hop_lines(hop, 100);
    assert_eq!(lines.len(), 4);
    assert_eq!(lines[1].address, TARGET + 4);
    assert_eq!(lines[1].physical, None);
    assert_eq!(hop_lines(hop, 2).len(), 2);
}

#[test]
fn a_changed_file_refuses_the_folder() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path());
    std::fs::write(dir.path().join("hook-001/hop-1.bin"), le(&[0; 4])).unwrap();
    let error = load(dir.path()).unwrap_err();
    assert!(
        error.contains("hook-001/hop-1.bin does not match"),
        "{error}"
    );
}

#[test]
fn a_file_name_outside_the_hook_folders_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path());
    let path = dir.path().join("hook.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap()
        .replace("hook-001/hop-1.bin", "../outside.bin");
    std::fs::write(&path, &raw).unwrap();
    let sums = std::fs::read_to_string(dir.path().join("SHA256SUMS")).unwrap();
    let first = sums.lines().next().unwrap().split_once("  ").unwrap().0;
    let new_digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
    std::fs::write(
        dir.path().join("SHA256SUMS"),
        sums.replacen(first, &new_digest, 1),
    )
    .unwrap();
    let error = load(dir.path()).unwrap_err();
    assert!(error.contains("not a hook file"), "{error}");
}

#[test]
fn another_format_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path());
    let path = dir.path().join("hook.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap()
        .replace(FORMAT, "something-else/1");
    std::fs::write(&path, &raw).unwrap();
    let sums = std::fs::read_to_string(dir.path().join("SHA256SUMS")).unwrap();
    let first = sums.lines().next().unwrap().split_once("  ").unwrap().0;
    let new_digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
    std::fs::write(
        dir.path().join("SHA256SUMS"),
        sums.replacen(first, &new_digest, 1),
    )
    .unwrap();
    assert!(load(dir.path())
        .unwrap_err()
        .contains("not unbreakableforensics-reverse-hook/1"));
}

#[test]
fn a_folder_without_sha256sums_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    folder(dir.path());
    std::fs::remove_file(dir.path().join("SHA256SUMS")).unwrap();
    assert!(load(dir.path()).is_err());
}
