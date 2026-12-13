//! The viewer's own Minotaur icon: the .ico the build puts into ufviewer.exe (the window icon is tested in main.rs).

const ICO: &[u8] = include_bytes!("../assets/ufviewer.ico");

fn entries() -> Vec<(u32, &'static [u8])> {
    let count = u16::from_le_bytes([ICO[4], ICO[5]]) as usize;
    (0..count)
        .map(|i| {
            let e = &ICO[6 + 16 * i..22 + 16 * i];
            let size = u32::from_le_bytes(e[8..12].try_into().unwrap()) as usize;
            let at = u32::from_le_bytes(e[12..16].try_into().unwrap()) as usize;
            let side = if e[0] == 0 { 256 } else { e[0] as u32 };
            (side, &ICO[at..at + size])
        })
        .collect()
}

#[test]
fn the_icon_file_holds_the_usual_windows_sizes() {
    assert_eq!(&ICO[..4], &[0, 0, 1, 0]);
    let sides: Vec<u32> = entries().iter().map(|e| e.0).collect();
    for want in [16, 24, 32, 48, 256] {
        assert!(sides.contains(&want), "no {want} px image in {sides:?}");
    }
}

#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn the_exe_carries_the_icon_images() {
    let exe = std::fs::read(env!("CARGO_BIN_EXE_ufviewer")).expect("the built viewer");
    for (side, image) in entries() {
        let found = exe.windows(image.len()).any(|w| w == image);
        assert!(found, "the {side} px icon image is not in ufviewer.exe");
    }
}
