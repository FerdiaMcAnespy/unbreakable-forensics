//! The Phone storage page.

use crate::app::*;

impl App {
    pub(in crate::app) fn no_phone(&self, ui: &mut egui::Ui) -> bool {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see phone storage records.");
            return true;
        }
        if self.phone_records.is_empty() && self.phone_files.is_empty() && self.links.is_empty() {
            ui.label("This bundle has no phone storage run. Make one with `unbreakableforensics phone-capture` \
                      (or `phone-process` on a saved archive), then `unbreakableforensics combine RAM_RUN PHONE_RUN` \
                      and open the combined folder's viewer.sqlite.");
            return true;
        }
        false
    }

    pub(in crate::app) fn phone_view(&mut self, ui: &mut egui::Ui) {
        if self.no_phone(ui) {
            return;
        }
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "Phone storage: {} records from {} files",
                    self.phone_records.len(),
                    self.phone_files.len()
                ))
                .strong()
                .size(15.0),
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.phone_filter)
                    .hint_text("filter by app, path, text or time")
                    .desired_width(240.0),
            );
            ui.checkbox(&mut self.show_secrets, "Show passwords and keys");
        });
        ui.label(
            RichText::new(
                "Read from the phone's saved app files (databases and settings). Times are UTC. \
                 Collection method after Kai's reiko_acquisition.",
            )
            .color(MUTED),
        );
        ui.separator();
        let needle = self.phone_filter.to_lowercase();
        let shown: Vec<usize> = (0..self.phone_records.len())
            .filter(|&i| phone::record_matches(&self.phone_records[i], &needle))
            .collect();
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        let mut clicked = None;
        let height = (ui.available_height() * 0.55).max(120.0);
        egui::Frame::NONE.show(ui, |ui| {
            ui.set_max_height(height);
            TableBuilder::new(ui)
                .id_salt("phone_records")
                .striped(true)
                .resizable(true)
                .sense(Sense::click())
                .max_scroll_height(height)
                .column(TCol::initial(50.0))
                .column(TCol::initial(170.0))
                .column(TCol::initial(160.0).clip(true))
                .column(TCol::initial(320.0).clip(true))
                .column(TCol::remainder().clip(true))
                .header(text_h, |mut h| {
                    for t in ["#", "Time (UTC)", "App", "Summary", "Phone path"] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|body| {
                    body.rows(text_h, shown.len(), |mut row| {
                        let i = shown[row.index()];
                        let r = &self.phone_records[i];
                        row.set_selected(self.phone_pick == Some(i));
                        row.col(|ui| {
                            ui.label(r.id.to_string());
                        });
                        row.col(|ui| {
                            ui.label(&r.time_utc);
                        });
                        row.col(|ui| {
                            ui.label(&r.app);
                        });
                        row.col(|ui| {
                            ui.label(&r.summary);
                        });
                        row.col(|ui| {
                            ui.label(RichText::new(&r.phone_path).color(MUTED));
                        });
                        if row.response().clicked() {
                            clicked = Some(i);
                        }
                    });
                });
        });
        if let Some(i) = clicked {
            self.phone_pick = Some(i);
        }
        ui.separator();
        egui::ScrollArea::vertical()
            .id_salt("phone_detail")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                match self.phone_pick.and_then(|i| self.phone_records.get(i)) {
                    None => {
                        ui.label(
                            RichText::new("Click a record to see all its fields.").color(MUTED),
                        );
                    }
                    Some(r) => {
                        section(ui, &format!("Record {}: {} ({})", r.id, r.app, r.artefact));
                        egui::Grid::new("phone_fields")
                            .striped(true)
                            .num_columns(2)
                            .show(ui, |ui| {
                                kv(ui, "phone path", r.phone_path.clone());
                                kv(ui, "table or element", r.source.clone());
                                kv(ui, "row", r.row_number.clone());
                                for (k, v) in phone::field_pairs(r, self.show_secrets) {
                                    kv(ui, &k, v);
                                }
                            });
                        let linked: Vec<&LinkRow> = self
                            .links
                            .iter()
                            .filter(|l| l.phone_record_ids.contains(&r.id))
                            .collect();
                        if !linked.is_empty() {
                            section(ui, "Linked values");
                            for l in linked {
                                ui.label(format!(
                                    "{} \"{}\": {}",
                                    l.label,
                                    l.value,
                                    phone::short_status(&l.status)
                                ));
                            }
                        }
                    }
                }
            });
    }
}
