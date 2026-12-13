//! The Compare runs page.

use crate::app::*;

impl App {
    fn open_compare_folder(&mut self) {
        let path = PathBuf::from(self.compare_path.trim());
        match compareview::load(&path) {
            Ok(folder) => {
                self.message = format!(
                    "Opened {} differences from {}; every file matched its SHA256SUMS.",
                    folder.rows.len(),
                    path.display()
                );
                self.compare_shown = (String::new(), compareview::filter(&folder.rows, ""));
                self.compare_filter.clear();
                self.compare = Some(folder);
            }
            Err(error) => {
                self.message = format!("The compare folder was not opened: {error}");
            }
        }
    }

    /// The Compare runs page: a compare-runs folder, its run record and its differences.
    pub(in crate::app) fn compare_runs_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new("Compare runs").strong().size(15.0));
        ui.add(
            egui::Label::new(
                RichText::new(
                    "A folder written by compare-runs: the differences between the saved outputs \
                     of two runs of the same phone. Every file is checked against SHA256SUMS \
                     before it is shown. A difference is a difference between two readings; the \
                     page does not say what happened between them or why.",
                )
                .color(MUTED),
            )
            .wrap(),
        );
        ui.horizontal(|ui| {
            ui.label("Folder");
            ui.add(
                egui::TextEdit::singleline(&mut self.compare_path)
                    .desired_width(360.0)
                    .hint_text("a compare-runs output folder"),
            );
            #[cfg(windows)]
            if ui.button("Browse  ").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    self.compare_path = p.display().to_string();
                }
            }
            if ui.button("Open").clicked() {
                self.open_compare_folder();
            }
        });
        let Some(folder) = self.compare.clone() else {
            ui.label("Open a compare-runs folder to see its differences.");
            return;
        };
        ui.separator();
        egui::Grid::new("compare_folder")
            .striped(true)
            .num_columns(2)
            .show(ui, |ui| {
                let mut pairs = vec![
                    ("First run".to_string(), folder.first.clone()),
                    ("Second run".to_string(), folder.second.clone()),
                ];
                pairs.extend(folder.record.iter().cloned());
                pairs.extend(
                    folder
                        .tables
                        .iter()
                        .map(|(t, s, n)| (format!("Table {t}"), format!("{s}; {n} differences"))),
                );
                pairs.push(("Made by".to_string(), folder.tool.clone()));
                for (k, v) in pairs {
                    ui.label(RichText::new(k).color(MUTED));
                    ui.add(egui::Label::new(v).wrap());
                    ui.end_row();
                }
            });
        for line in &folder.read_first {
            ui.add(egui::Label::new(RichText::new(line).color(WARN)).wrap());
        }
        for note in &folder.notes {
            ui.add(egui::Label::new(RichText::new(note).color(WARN)).wrap());
        }
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(
                egui::TextEdit::singleline(&mut self.compare_filter)
                    .desired_width(280.0)
                    .hint_text("text in any column"),
            );
        });
        if self.compare_shown.0 != self.compare_filter {
            self.compare_shown = (
                self.compare_filter.clone(),
                compareview::filter(&folder.rows, &self.compare_filter),
            );
        }
        let shown = &self.compare_shown.1;
        ui.label(
            RichText::new(format!(
                "{} of {} differences shown",
                shown.len(),
                folder.rows.len()
            ))
            .color(MUTED),
        );
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        egui::ScrollArea::horizontal()
            .id_salt("compare_h")
            .show(ui, |ui| {
                let mut builder = TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(420.0);
                for c in compareview::COLUMNS {
                    let width = if c == "Key" { 380.0 } else { 160.0 };
                    builder = builder.column(TCol::initial(width).clip(true));
                }
                builder
                    .header(text_h, |mut h| {
                        for c in compareview::COLUMNS {
                            h.col(|ui| {
                                ui.strong(c);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(text_h, shown.len(), |mut row| {
                            let d = &folder.rows[shown[row.index()]];
                            for cell in d.cells() {
                                row.col(|ui| {
                                    ui.add(egui::Label::new(cell).truncate());
                                });
                            }
                        });
                    });
            });
        ui.add(egui::Label::new(RichText::new(&folder.wording).color(MUTED)).wrap());
    }
}
