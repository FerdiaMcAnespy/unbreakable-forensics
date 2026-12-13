//! Put the viewer's Minotaur icon (assets/ufviewer.ico) into ufviewer.exe, for Explorer, the taskbar pin and the
//! installer's shortcut. No crate: the icon's images are written as a compiled resource file (.res) by hand and
//! given to the MSVC linker, which takes .res files as input. Other targets are left without an exe icon.

use std::path::PathBuf;

const ICO: &str = "assets/ufviewer.ico";

/// One resource in the 32-bit .res format: a 32-byte header with numeric type and name, then the data padded to 4.
fn resource(kind: u16, name: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend((data.len() as u32).to_le_bytes()); // DataSize
    out.extend(32u32.to_le_bytes()); // HeaderSize
    out.extend([0xff, 0xff]);
    out.extend(kind.to_le_bytes());
    out.extend([0xff, 0xff]);
    out.extend(name.to_le_bytes());
    out.extend(0u32.to_le_bytes()); // DataVersion
    out.extend(if kind == 0 { 0u16 } else { 0x1030u16 }.to_le_bytes()); // MemoryFlags: moveable, pure, discardable
    out.extend(if kind == 0 { 0u16 } else { 0x0409u16 }.to_le_bytes()); // LanguageId
    out.extend(0u32.to_le_bytes()); // Version
    out.extend(0u32.to_le_bytes()); // Characteristics
    out.extend(data);
    out.resize(out.len().div_ceil(4) * 4, 0);
    out
}

/// The .res for an .ico file: one RT_ICON (3) per image, then the RT_GROUP_ICON (14) directory naming them.
fn res_from_ico(ico: &[u8]) -> Vec<u8> {
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    let mut res = resource(0, 0, &[]); // the empty first entry every .res starts with
    let mut group = vec![0, 0, 1, 0];
    group.extend((count as u16).to_le_bytes());
    for i in 0..count {
        let entry = &ico[6 + 16 * i..22 + 16 * i];
        let size = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
        let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
        res.extend(resource(3, i as u16 + 1, &ico[offset..offset + size]));
        group.extend(&entry[..12]); // width, height, colours, reserved, planes, bit count, size
        group.extend((i as u16 + 1).to_le_bytes());
    }
    res.extend(resource(14, 1, &group));
    res
}

fn main() {
    println!("cargo:rerun-if-changed={ICO}");
    println!("cargo:rerun-if-changed=build.rs");
    let windows = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if !(windows && msvc) {
        return;
    }
    let ico = std::fs::read(ICO).expect("viewer/assets/ufviewer.ico");
    assert!(
        ico.len() > 6 && ico[..4] == [0, 0, 1, 0],
        "{ICO} is not an icon file"
    );
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("ufviewer-icon.res");
    std::fs::write(&out, res_from_ico(&ico)).expect("write the icon resource");
    println!("cargo:rustc-link-arg-bins={}", out.display());
}
