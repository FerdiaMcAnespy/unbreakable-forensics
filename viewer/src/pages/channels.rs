//! The Channels page.

use crate::app::*;

impl App {
    fn open_channels_folder(&mut self) {
        let path = PathBuf::from(self.channels_path.trim());
        match ipcview::load(&path) {
            Ok(folder) => {
                self.message = format!(
                    "Opened {} channel rows from {}; channels.json matched its SHA256SUMS.",
                    folder.edges.rows.len(),
                    path.display()
                );
                self.channels = Some(folder);
                self.channels_shown = None;
            }
            Err(error) => {
                self.message = format!("The channels folder was not opened: {error}");
            }
        }
    }

    /// The Channels page: a channels folder, one table of edges with a filter.
    pub(in crate::app) fn channels_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new("Channels").strong().size(15.0));
        ui.add(
            egui::Label::new(
                RichText::new(
                    "A folder written by the channels command: the same file, pipe, socket pair \
                     or shared-memory object open in two processes, and each process's Binder \
                     references to nodes another process owns, each with the address of the \
                     kernel record. channels.json is checked against SHA256SUMS before it is \
                     shown. A channel that exists is not a sign that anything passed through it.",
                )
                .color(MUTED),
            )
            .wrap(),
        );
        ui.horizontal(|ui| {
            ui.label("Folder");
            ui.add(
                egui::TextEdit::singleline(&mut self.channels_path)
                    .desired_width(360.0)
                    .hint_text("a channels output folder"),
            );
            #[cfg(windows)]
            if ui.button("Browse  ").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    self.channels_path = p.display().to_string();
                }
            }
            if ui.button("Open").clicked() {
                self.open_channels_folder();
            }
        });
        let Some(folder) = self.channels.clone() else {
            ui.label("Open a channels folder to see its edges.");
            return;
        };
        ui.separator();
        egui::Grid::new("channels_folder")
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
                    ("Parts", folder.parts.join("; ")),
                    ("Processes in no edge", folder.without_edges.clone()),
                    ("Made by", folder.tool.clone()),
                ] {
                    ui.label(RichText::new(k).color(MUTED));
                    ui.add(egui::Label::new(v).wrap());
                    ui.end_row();
                }
            });
        ui.add(egui::Label::new(RichText::new(&folder.wording).strong()).wrap());
        if !folder.process_list_warning.is_empty() {
            ui.add(
                egui::Label::new(RichText::new(&folder.process_list_warning).color(WARN)).wrap(),
            );
        }
        for warning in &folder.warnings {
            ui.add(egui::Label::new(RichText::new(warning).color(WARN)).wrap());
        }
        for note in &folder.notes {
            ui.add(egui::Label::new(RichText::new(note).color(MUTED)).wrap());
        }
        let table = &folder.edges;
        ui.horizontal(|ui| {
            ui.label("Filter");
            ui.add(
                egui::TextEdit::singleline(&mut self.channels_filter)
                    .desired_width(280.0)
                    .hint_text("text in any column, for example a PID or binder"),
            );
        });
        if self.channels_shown.as_ref().map(|s| &s.0) != Some(&self.channels_filter) {
            self.channels_shown = Some((
                self.channels_filter.clone(),
                triageview::filter(table, &self.channels_filter),
            ));
        }
        let shown: &[usize] = self.channels_shown.as_ref().map_or(&[], |s| s.1.as_slice());
        ui.label(
            RichText::new(format!(
                "{} of {} rows shown",
                shown.len(),
                table.rows.len()
            ))
            .color(MUTED),
        );
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        egui::ScrollArea::horizontal()
            .id_salt("channels_h")
            .show(ui, |ui| {
                let mut builder = TableBuilder::new(ui)
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(480.0);
                for c in &table.columns {
                    let width = if c == "statement" || c == "object" {
                        420.0
                    } else {
                        120.0
                    };
                    builder = builder.column(TCol::initial(width).clip(true));
                }
                builder
                    .header(text_h, |mut h| {
                        for c in &table.columns {
                            h.col(|ui| {
                                ui.strong(c);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(text_h, shown.len(), |mut row| {
                            let cells = &table.rows[shown[row.index()]];
                            for cell in cells {
                                row.col(|ui| {
                                    ui.add(egui::Label::new(cell.as_str()).truncate());
                                });
                            }
                        });
                    });
            });
    }
}
