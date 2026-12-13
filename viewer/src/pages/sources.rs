//! The Sources page.

use crate::app::*;

impl App {
    pub(in crate::app) fn sources_view(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see what it was made from.");
            return;
        }
        ui.label(RichText::new("Sources").strong().size(15.0));
        ui.label(RichText::new("Every file the bundle was made from, with the SHA-256 the Python tool recorded when it read it.").color(MUTED));
        ui.separator();
        egui::Grid::new("sources")
            .striped(true)
            .num_columns(4)
            .show(ui, |ui| {
                for t in ["File", "Kind", "Rows", "SHA-256"] {
                    ui.strong(t);
                }
                ui.end_row();
                for s in &self.sources {
                    ui.label(&s.path);
                    ui.label(&s.kind);
                    ui.label(s.rows.map(|r| r.to_string()).unwrap_or_default());
                    ui.monospace(&s.sha256);
                    ui.end_row();
                }
            });
        ui.add_space(8.0);
        ui.label(RichText::new("Bundle metadata").strong());
        if let Some(b) = &self.bundle {
            egui::Grid::new("meta")
                .striped(true)
                .num_columns(2)
                .show(ui, |ui| {
                    for (k, v) in &b.meta {
                        kv(ui, k, v.clone());
                    }
                    kv(ui, "bundle SHA-256 (now)", self.bundle_sha.clone());
                });
        }
    }
}
