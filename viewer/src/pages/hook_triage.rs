//! The Hook triage page.

use crate::app::*;

impl App {
    fn open_hook_folder(&mut self) {
        let path = PathBuf::from(self.hook_path.trim());
        match hookview::load(&path) {
            Ok(folder) => {
                self.message = format!(
                    "Opened {} possible inline hooks from {}; every file matched its SHA256SUMS.",
                    folder.hooks.len(),
                    path.display()
                );
                self.hooks = Some(folder);
                self.hook_selected = 0;
            }
            Err(error) => {
                self.message = format!("The hook folder was not opened: {error}");
            }
        }
    }

    /// The Hook triage page: a reverse-hook folder, the function on three sides and each hop.
    pub(in crate::app) fn hook_triage_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new("Hook triage").strong().size(15.0));
        ui.add(
            egui::Label::new(
                RichText::new(
                    "A folder written by reverse-hook: for each possible inline hook, the whole \
                     function as the clean kernel has it, as predicted and as it was in RAM, and \
                     the bytes at each hop of the chain from its target. Every file is checked \
                     against SHA256SUMS before it is shown. A possible inline hook is a shape, not \
                     proof; the page does not say who placed it.",
                )
                .color(MUTED),
            )
            .wrap(),
        );
        ui.horizontal(|ui| {
            ui.label("Folder");
            ui.add(
                egui::TextEdit::singleline(&mut self.hook_path)
                    .desired_width(360.0)
                    .hint_text("a reverse-hook output folder"),
            );
            #[cfg(windows)]
            if ui.button("Browse  ").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    self.hook_path = p.display().to_string();
                }
            }
            if ui.button("Open").clicked() {
                self.open_hook_folder();
            }
        });
        let Some(folder) = self.hooks.clone() else {
            ui.label("Open a reverse-hook folder to see its hooks.");
            return;
        };
        ui.separator();
        egui::Grid::new("hook_folder")
            .striped(true)
            .num_columns(2)
            .show(ui, |ui| {
                let unchanged = match folder.image_unchanged {
                    Some(true) => "yes".to_string(),
                    Some(false) => "no: the image changed while it was read".to_string(),
                    None => "not recorded".to_string(),
                };
                for (k, v) in [
                    ("Image", folder.image_name.clone()),
                    ("Image SHA-256", folder.image_sha256.clone()),
                    ("Image unchanged by the run", unchanged),
                    ("RAM map", folder.ram_map.clone()),
                    ("Clean kernel", folder.clean_kernel.clone()),
                    ("Made by", folder.tool.clone()),
                ] {
                    ui.label(RichText::new(k).color(MUTED));
                    ui.add(egui::Label::new(v).wrap());
                    ui.end_row();
                }
            });
        if folder.hooks.is_empty() {
            ui.label("The folder lists no possible inline hooks.");
            return;
        }
        self.hook_selected = self.hook_selected.min(folder.hooks.len() - 1);
        ui.horizontal_wrapped(|ui| {
            for (i, h) in folder.hooks.iter().enumerate() {
                let label = format!(
                    "{} {}",
                    i + 1,
                    if h.symbol.is_empty() { "?" } else { &h.symbol }
                );
                if ui
                    .selectable_label(i == self.hook_selected, label)
                    .clicked()
                {
                    self.hook_selected = i;
                }
            }
        });
        let hook = &folder.hooks[self.hook_selected];
        ui.separator();
        egui::Grid::new("hook_detail")
            .striped(true)
            .num_columns(2)
            .show(ui, |ui| {
                let range = match (hook.start, hook.end) {
                    (Some(s), Some(e)) => format!("{s:#018x} .. {e:#018x}"),
                    _ => "not recorded".into(),
                };
                for (k, v) in [
                    ("Address", hex_opt(hook.address)),
                    ("Function", format!("{} ({range})", hook.name)),
                    ("Shape", hook.shape.clone()),
                    ("Clean and predicted", hook.sides_state.clone()),
                ] {
                    ui.label(RichText::new(k).color(MUTED));
                    ui.add(egui::Label::new(v).wrap());
                    ui.end_row();
                }
            });
        let lines = hookview::function_lines(hook);
        let text_h = egui::TextStyle::Monospace.resolve(ui.style()).size + 6.0;
        ui.add_space(6.0);
        ui.label(RichText::new("The function").strong());
        // Clipped columns keep each row one line high; the table scrolls sideways when the
        // window is narrower than its columns.
        egui::ScrollArea::horizontal()
            .id_salt(("hook_function_h", self.hook_selected))
            .show(ui, |ui| {
                ui.push_id(("hook_function", self.hook_selected), |ui| {
                    TableBuilder::new(ui)
                        .striped(true)
                        .resizable(true)
                        .max_scroll_height(360.0)
                        .column(TCol::initial(160.0).clip(true))
                        .column(TCol::initial(110.0).clip(true))
                        .column(TCol::initial(250.0).clip(true))
                        .column(TCol::initial(250.0).clip(true))
                        .column(TCol::initial(330.0).clip(true))
                        .column(TCol::initial(100.0).clip(true))
                        .header(text_h, |mut h| {
                            for t in ["Virtual", "Physical", "Clean", "Predicted", "RAM", ""] {
                                h.col(|ui| {
                                    ui.strong(t);
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(text_h, lines.len(), |mut row| {
                                let line = &lines[row.index()];
                                row.col(|ui| {
                                    ui.monospace(hex_opt(line.address));
                                });
                                row.col(|ui| {
                                    let p = line
                                        .address
                                        .and_then(|a| hookview::physical(&hook.pages, a));
                                    ui.monospace(
                                        p.map(|p| format!("{p:#x}")).unwrap_or_else(|| "-".into()),
                                    );
                                });
                                for (c, text) in line.columns.iter().enumerate() {
                                    row.col(|ui| {
                                        let mut t = RichText::new(text).monospace();
                                        if line.differs && c == 2 {
                                            t = t.color(BAD);
                                        }
                                        ui.add(egui::Label::new(t).truncate());
                                    });
                                }
                                row.col(|ui| {
                                    ui.label(if line.differs { "RAM differs" } else { "" });
                                });
                            });
                        });
                })
            });
        for note in hookview::notes(hook) {
            ui.add(egui::Label::new(RichText::new(note).color(MUTED)).wrap());
        }
        for (n, hop) in hook.hops.iter().enumerate() {
            let title = format!("Hop {}: {} at {}", n + 1, hop.owner, hex_opt(hop.address));
            egui::CollapsingHeader::new(title)
                .id_salt(("hook_hop", self.hook_selected, n))
                .show(ui, |ui| {
                    if !hop.shape.is_empty() {
                        ui.label(format!("Shape {} leads to {}", hop.shape, hop.next));
                    }
                    if !hop.ends.is_empty() {
                        ui.label(RichText::new(&hop.ends).color(MUTED));
                    }
                    let listing = hookview::hop_lines(hop, HOP_LINES);
                    if listing.is_empty() {
                        ui.label("No bytes: the target could not be read.");
                    }
                    ui.push_id(("hop_table", self.hook_selected, n), |ui| {
                        TableBuilder::new(ui)
                            .striped(true)
                            .max_scroll_height(240.0)
                            .column(TCol::initial(160.0).clip(true))
                            .column(TCol::initial(110.0).clip(true))
                            .column(TCol::remainder().clip(true))
                            .header(text_h, |mut h| {
                                for t in ["Virtual", "Physical", "Word and instruction"] {
                                    h.col(|ui| {
                                        ui.strong(t);
                                    });
                                }
                            })
                            .body(|body| {
                                body.rows(text_h, listing.len(), |mut row| {
                                    let l = &listing[row.index()];
                                    row.col(|ui| {
                                        ui.monospace(format!("{:#018x}", l.address));
                                    });
                                    row.col(|ui| {
                                        ui.monospace(
                                            l.physical
                                                .map(|p| format!("{p:#x}"))
                                                .unwrap_or_else(|| "-".into()),
                                        );
                                    });
                                    row.col(|ui| {
                                        ui.monospace(&l.text);
                                    });
                                });
                            });
                    });
                });
        }
    }
}
