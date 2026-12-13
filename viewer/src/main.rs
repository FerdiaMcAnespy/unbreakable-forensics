//! Unbreakable Forensics viewer: a read-only window onto a bundle and its RAM image.
//!
//! Usage: ufviewer [viewer.sqlite] [image.lime] [--at OFFSET [--len N]]
//!        (--at opens the raw view at that image file offset, 0x hex or decimal, highlighting N bytes)
//!        ufviewer --check viewer.sqlite [image.lime]   (no window; exit 0, 1 or 2)
//!        ufviewer --version
//!        ufviewer --where-main   (prints where the main program is; exit 0 or 1)

#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod app;
mod ui;

use eframe::egui;

fn main() -> eframe::Result<()> {
    let all: Vec<String> = std::env::args().skip(1).collect();
    match all.first().map(String::as_str) {
        Some("--version") => {
            println!("ufviewer {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Some("--where-main") => match ufviewer::launch::find_main_here() {
            Some(p) => {
                println!("{}", p.display());
                return Ok(());
            }
            None => {
                println!("{} not found", ufviewer::launch::MAIN_NAME);
                std::process::exit(1);
            }
        },
        Some("--check") => {
            let Some(bundle) = all.get(1) else {
                println!("usage: ufviewer --check viewer.sqlite [image.lime]");
                std::process::exit(2);
            };
            let report = ufviewer::check::run(
                std::path::Path::new(bundle),
                all.get(2).map(std::path::Path::new),
            );
            for line in &report.lines {
                println!("{line}");
            }
            std::process::exit(report.status);
        }
        _ => {}
    }
    let (rest, at) = ufviewer::hex::split_at_args(all);
    let mut args = rest.into_iter();
    let bundle = args.next();
    let image = args.next();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1480.0, 900.0])
            .with_min_inner_size([900.0, 560.0])
            .with_title("Unbreakable Forensics viewer")
            .with_icon(window_icon(include_bytes!("../assets/ufviewer.ico")))
            .with_drag_and_drop(true),
        ..Default::default()
    };
    eframe::run_native(
        "Unbreakable Forensics viewer",
        options,
        Box::new(move |cc| {
            app::style(&cc.egui_ctx);
            let mut app = app::App::new(bundle, image);
            if let Some((off, len)) = at {
                app.open_at(off, len);
            }
            Ok(Box::new(app))
        }),
    )
}

/// The window icon: the 64 px image of the viewer's .ico, a 32-bit BMP (scripts/art/build_art.py), so no PNG
/// decoder is needed. An empty icon if the file holds no such image.
fn window_icon(ico: &[u8]) -> egui::IconData {
    let n = 64usize;
    let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
    for i in 0..count {
        let e = &ico[6 + 16 * i..22 + 16 * i];
        let at = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        let bmp = &ico[at..];
        // BITMAPINFOHEADER: 40 bytes, width 64, height 128 (image and mask), 32 bits a pixel.
        if e[0] as usize != n || bmp.len() < 40 + n * n * 4 || bmp[..4] != [40, 0, 0, 0] || bmp[14] != 32 {
            continue;
        }
        let mut rgba = Vec::with_capacity(n * n * 4);
        for y in (0..n).rev() {
            for p in bmp[40 + y * n * 4..40 + (y + 1) * n * 4].chunks(4) {
                rgba.extend([p[2], p[1], p[0], p[3]]);
            }
        }
        return egui::IconData { rgba, width: 64, height: 64 };
    }
    egui::IconData::default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_window_icon_is_the_64_px_image_of_the_ico_and_not_blank() {
        let icon = super::window_icon(include_bytes!("../assets/ufviewer.ico"));
        assert_eq!((icon.width, icon.height, icon.rgba.len()), (64, 64, 64 * 64 * 4));
        let opaque = icon.rgba.chunks(4).filter(|p| p[3] == 255).count();
        assert!(opaque > 64 * 64 / 2, "only {opaque} opaque pixels");
        // The tile's corner is transparent and its centre is not: the rows are the right way up.
        assert_eq!(icon.rgba[3], 0);
        assert_eq!(icon.rgba[(32 * 64 + 32) * 4 + 3], 255);
    }

    #[test]
    fn an_icon_without_a_64_px_bmp_gives_an_empty_window_icon() {
        assert!(super::window_icon(&[0, 0, 1, 0, 0, 0]).rgba.is_empty());
    }
}
