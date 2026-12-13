//! The Images & media page.

use crate::app::*;

impl App {
    pub(in crate::app) fn images(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see recovered images and media.");
            return;
        }
        ui.horizontal(|ui| {
            icons::paint(ui, Icon::Image, ACCENT);
            ui.label(RichText::new("Images & media").strong().size(16.0));
        });
        ui.label(
            RichText::new(
                "Pictures carved from memory, image files recorded in the phone image and photo references \
                 found in RAM.",
            )
            .small()
            .color(MUTED),
        );
        ui.separator();

        let img_files: Vec<PhoneFile> = self
            .phone_files
            .iter()
            .filter(|f| Self::is_image_file(f))
            .cloned()
            .collect();
        let photo_rows: Vec<usize> = self
            .rows
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                let s = r.finding.value.to_ascii_lowercase();
                s.contains(".jpg")
                    || s.contains(".jpeg")
                    || s.contains(".png")
                    || s.contains(".webp")
                    || s.contains("dcim/")
            })
            .map(|(i, _)| i)
            .collect();

        if self.carved.is_empty() && img_files.is_empty() && photo_rows.is_empty() {
            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    "No picture was carved from memory, no image files were listed in this bundle and no \
                     image reference was found in RAM. \
                     The default phone profile collects no camera or photo folders (DCIM or Pictures): an \
                     image file is listed here only when a collected app folder holds a file whose name ends \
                     in an image extension.",
                )
                .color(MUTED),
            );
            return;
        }

        let bundle_dir = Path::new(&self.bundle_path).parent().map(Path::to_path_buf);

        egui::ScrollArea::vertical()
            .id_salt("images_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if !self.carved.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "Pictures carved from memory ({})",
                            self.carved.len()
                        ))
                        .strong(),
                    );
                    ui.label(
                        RichText::new(
                            "Carved from RAM, not files from the phone's storage. Each passed structure \
                             checks; it may be a thumbnail, an icon or a cached copy, and does not show \
                             that the phone took, viewed, sent or received it. Memory holds no file name, \
                             so each is named by the address it was carved from.",
                        )
                        .small()
                        .color(MUTED),
                    );
                    ui.add_space(4.0);
                    for c in &self.carved {
                        egui::Frame::new()
                            .fill(ui.visuals().faint_bg_color)
                            .stroke(Stroke::new(1.0, theme::BORDER))
                            .corner_radius(6.0)
                            .inner_margin(8.0)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    icons::paint(ui, Icon::Ram, ACCENT);
                                    ui.label(
                                        RichText::new(format!(
                                            "Carved from memory: {} at {}",
                                            c.kind.to_ascii_uppercase(),
                                            hex_opt(c.address)
                                        ))
                                        .strong(),
                                    );
                                    let saved = bundle_dir
                                        .as_deref()
                                        .filter(|_| !c.saved_as.is_empty())
                                        .map(|dir| dir.join(&c.saved_as))
                                        .filter(|path| path.is_file());
                                    match saved {
                                        Some(path) => {
                                            if ui.small_button("Open picture").clicked() {
                                                let _ = open_in_os(&path);
                                            }
                                        }
                                        None => {
                                            ui.label(
                                                RichText::new("saved file not found")
                                                    .small()
                                                    .color(MUTED),
                                            );
                                        }
                                    }
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "{}  |  file offset {}  |  {} bytes  |  SHA-256: {}",
                                        c.status,
                                        c.file_offset
                                            .map(|o| o.to_string())
                                            .unwrap_or_else(|| "-".into()),
                                        c.size
                                            .map(|b| b.to_string())
                                            .unwrap_or_else(|| "-".into()),
                                        or_dash(&c.sha256)
                                    ))
                                    .small()
                                    .color(MUTED),
                                );
                                ui.label(
                                    RichText::new(format!(
                                        "Saved file: {}  ({})  |  from {}",
                                        or_dash(&c.saved_as),
                                        c.file_check,
                                        c.source
                                    ))
                                    .small()
                                    .color(MUTED),
                                );
                            });
                        ui.add_space(4.0);
                    }
                    ui.add_space(8.0);
                }
                if !img_files.is_empty() {
                    ui.label(
                        RichText::new(format!("Phone image files ({})", img_files.len())).strong(),
                    );
                    ui.add_space(4.0);
                    for f in &img_files {
                        egui::Frame::new()
                            .fill(ui.visuals().faint_bg_color)
                            .stroke(Stroke::new(1.0, theme::BORDER))
                            .corner_radius(6.0)
                            .inner_margin(8.0)
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    icons::paint(ui, Icon::Image, GOOD);
                                    ui.label(RichText::new(&f.phone_path).strong());
                                    if let Some(b) = f.bytes {
                                        ui.label(
                                            RichText::new(format!("({} B)", b))
                                                .small()
                                                .color(MUTED),
                                        );
                                    }
                                    let copy = bundle_dir.as_deref().and_then(|dir| {
                                        let meta = &self.bundle.as_ref()?.meta;
                                        ufviewer::phone::saved_copy(dir, meta, &f.saved_as)
                                    });
                                    match copy {
                                        Some(path) => {
                                            if ui.small_button("Open image").clicked() {
                                                let _ = open_in_os(&path);
                                            }
                                        }
                                        None => {
                                            ui.label(
                                                RichText::new("saved copy not found")
                                                    .small()
                                                    .color(MUTED),
                                            );
                                        }
                                    }
                                });
                                ui.label(
                                    RichText::new(format!(
                                        "Modified: {}  |  SHA-256: {}",
                                        or_dash(&f.modified_utc),
                                        if f.sha256.len() > 16 {
                                            &f.sha256[..16]
                                        } else {
                                            or_dash(&f.sha256)
                                        }
                                    ))
                                    .small()
                                    .color(MUTED),
                                );
                            });
                        ui.add_space(4.0);
                    }
                }

                if !photo_rows.is_empty() {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(format!("Image references in RAM ({})", photo_rows.len()))
                            .strong(),
                    );
                    if photo_rows.len() > 200 {
                        ui.label(
                            RichText::new(format!(
                                "The first 200 of {} are shown.",
                                photo_rows.len()
                            ))
                            .color(MUTED),
                        );
                    }
                    ui.add_space(4.0);
                    for idx in photo_rows.iter().take(200) {
                        let r = &self.rows[*idx];
                        ui.horizontal(|ui| {
                            icons::paint(ui, Icon::Ram, ACCENT);
                            if ui
                                .selectable_label(
                                    self.selection == Selection::Finding(*idx),
                                    or_dash(&r.finding.value),
                                )
                                .clicked()
                            {
                                self.selection = Selection::Finding(*idx);
                                self.inspector_open = true;
                            }
                        });
                    }
                }
            });
    }
}
