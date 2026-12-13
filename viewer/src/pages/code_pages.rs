//! The code view on the Kernel code page: changed code pages in processes, each shown
//! before and after, side by side.

use crate::app::*;
use ufviewer::codeview;

impl App {
    pub(in crate::app) fn code_pages_section(&mut self, ui: &mut egui::Ui) {
        let title = format!(
            "Changed code pages in processes ({})",
            self.code_pages.len()
        );
        egui::CollapsingHeader::new(RichText::new(title).strong())
            .id_salt("code_pages_section")
            .show(ui, |ui| self.code_pages_body(ui));
        ui.separator();
    }

    fn code_pages_body(&mut self, ui: &mut egui::Ui) {
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Private copies of file code in a process, from code-pages.csv. Each row \
                     shows up to 256 bytes of RAM around the first byte that differs, beside the \
                     same bytes of the pulled file or of the Zygote's page at the same address. \
                     arm64 is decoded; x86_64 is shown as hex bytes. The state and explanation \
                     come from the bundle; the view shows bytes and instructions only.",
                )
                .color(MUTED),
            )
            .wrap(),
        );
        if self.code_pages.is_empty() {
            ui.label(
                RichText::new(
                    "This bundle has no changed code pages. It was made before bundle format 10, \
                     or the run found none.",
                )
                .color(MUTED),
            );
            return;
        }
        let mut pick = self.code_page_pick;
        egui::ScrollArea::both()
            .id_salt("code_pages_rows")
            .max_height(200.0)
            .show(ui, |ui| {
                egui::Grid::new("code_pages_grid")
                    .striped(true)
                    .num_columns(6)
                    .show(ui, |ui| {
                        for t in [
                            "PID",
                            "Process",
                            "File",
                            "File offset",
                            "State",
                            "Explanation",
                        ] {
                            ui.strong(t);
                        }
                        ui.end_row();
                        for (i, r) in self.code_pages.iter().enumerate() {
                            let pid = r.pid.map(|p| p.to_string()).unwrap_or_default();
                            if ui.selectable_label(pick == Some(i), pid).clicked() {
                                pick = Some(i);
                            }
                            ui.label(&r.process);
                            ui.label(&r.file);
                            ui.label(
                                RichText::new(
                                    r.file_offset.map(|o| format!("{o:#x}")).unwrap_or_default(),
                                )
                                .monospace(),
                            );
                            ui.label(&r.state);
                            ui.label(&r.explanation);
                            ui.end_row();
                        }
                    });
            });
        self.code_page_pick = pick;
        let Some(r) = pick.and_then(|i| self.code_pages.get(i)).cloned() else {
            ui.label(RichText::new("Select a row to see its bytes side by side.").color(MUTED));
            return;
        };
        let view = codeview::code_view(&r);
        egui::ScrollArea::horizontal()
            .id_salt("code_pages_lines")
            .show(ui, |ui| {
                egui::Grid::new("code_pages_lines_grid")
                    .striped(true)
                    .num_columns(3)
                    .show(ui, |ui| {
                        ui.strong("Address");
                        ui.strong(&view.titles[0]);
                        ui.strong(&view.titles[1]);
                        ui.end_row();
                        for line in &view.lines {
                            let at = line
                                .address
                                .map(|a| format!("{a:#x}"))
                                .unwrap_or_else(|| format!("+{:#x}", line.offset));
                            ui.label(RichText::new(at).monospace());
                            ui.label(RichText::new(&line.columns[0]).monospace());
                            let mut after = RichText::new(&line.columns[1]).monospace();
                            if line.differs {
                                after = after.color(WARN);
                            }
                            ui.label(after);
                            ui.end_row();
                        }
                    });
            });
        for note in &view.notes {
            ui.add(egui::Label::new(RichText::new(note).color(MUTED)).wrap());
        }
    }
}
