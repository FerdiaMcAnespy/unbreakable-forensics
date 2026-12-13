//! The RAM and storage page.

use crate::app::*;

impl App {
    pub(in crate::app) fn linked_view(&mut self, ui: &mut egui::Ui) {
        if self.no_phone(ui) {
            return;
        }
        let counts = phone::status_counts(&self.links);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("RAM and storage: {} values", self.links.len()))
                    .strong()
                    .size(15.0),
            );
            egui::ComboBox::from_id_salt("link_status")
                .selected_text(phone::STATUS_FILTERS[self.link_status])
                .show_ui(ui, |ui| {
                    for (i, name) in phone::STATUS_FILTERS.iter().enumerate() {
                        let n = if i == 0 {
                            self.links.len()
                        } else {
                            counts[i - 1]
                        };
                        ui.selectable_value(&mut self.link_status, i, format!("{name} ({n})"));
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut self.link_filter)
                    .hint_text("filter by value or kind")
                    .desired_width(220.0),
            );
        });
        ui.label(
            RichText::new(
                "\"In RAM only\" means the value was not in the storage files that were collected: it may have been \
                 deleted, never saved, kept in a file that was not collected, or be a false candidate. \
                 Nothing here says that anything was deleted.",
            )
            .color(WARN),
        );
        ui.separator();
        let needle = self.link_filter.to_lowercase();
        let shown: Vec<usize> = (0..self.links.len())
            .filter(|&i| phone::link_matches(&self.links[i], self.link_status, &needle))
            .collect();
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        let mut clicked = None;
        let height = (ui.available_height() * 0.55).max(120.0);
        egui::Frame::NONE.show(ui, |ui| {
            ui.set_max_height(height);
            TableBuilder::new(ui)
                .id_salt("links")
                .striped(true)
                .resizable(true)
                .sense(Sense::click())
                .max_scroll_height(height)
                .column(TCol::initial(170.0))
                .column(TCol::initial(150.0).clip(true))
                .column(TCol::initial(300.0).clip(true))
                .column(TCol::initial(110.0))
                .column(TCol::initial(60.0))
                .column(TCol::remainder())
                .header(text_h, |mut h| {
                    for t in ["Status", "Kind", "Value", "Match", "RAM", "Storage"] {
                        h.col(|ui| {
                            ui.strong(t);
                        });
                    }
                })
                .body(|body| {
                    body.rows(text_h, shown.len(), |mut row| {
                        let i = shown[row.index()];
                        let l = &self.links[i];
                        row.set_selected(self.link_pick == Some(i));
                        let short = phone::short_status(&l.status);
                        let col = match short {
                            "In RAM and on storage" => GOOD,
                            "In RAM only" => WARN,
                            _ => MUTED,
                        };
                        row.col(|ui| {
                            ui.label(RichText::new(short).color(col));
                        });
                        row.col(|ui| {
                            ui.label(&l.label);
                        });
                        row.col(|ui| {
                            ui.label(&l.value);
                        });
                        row.col(|ui| {
                            ui.label(&l.how);
                        });
                        row.col(|ui| {
                            ui.label(l.ram_count.to_string());
                        });
                        row.col(|ui| {
                            ui.label(l.phone_count.to_string());
                        });
                        if row.response().clicked() {
                            clicked = Some(i);
                        }
                    });
                });
        });
        if let Some(i) = clicked {
            self.link_pick = Some(i);
        }
        ui.separator();
        let mut go_finding = None;
        let mut go_record = None;
        egui::ScrollArea::vertical()
            .id_salt("link_detail")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                match self.link_pick.and_then(|i| self.links.get(i)) {
                    None => {
                        ui.label(
                            RichText::new("Click a value to see where it was found.").color(MUTED),
                        );
                    }
                    Some(l) => {
                        section(ui, &format!("{}: {}", l.label, l.value));
                        ui.label(&l.status);
                        if !l.finding_ids.is_empty() {
                            section(
                                ui,
                                &format!(
                                    "In RAM ({} findings{})",
                                    l.ram_count,
                                    if l.ram_count as usize > l.finding_ids.len() {
                                        ", first 50 listed"
                                    } else {
                                        ""
                                    }
                                ),
                            );
                            for id in &l.finding_ids {
                                if let Some(pos) =
                                    self.rows.iter().position(|r| r.finding.id == *id)
                                {
                                    let f = &self.rows[pos].finding;
                                    let at = f
                                        .physical_address
                                        .map(|a| format!("{a:#x}"))
                                        .unwrap_or_else(|| "no address".into());
                                    if ui
                                        .link(format!(
                                            "#{} {} at {} ({})",
                                            f.id, f.finder, at, f.memory_label
                                        ))
                                        .clicked()
                                    {
                                        go_finding = Some(pos);
                                    }
                                }
                            }
                        }
                        if !l.phone_record_ids.is_empty() {
                            section(ui, &format!("On storage ({} records)", l.phone_count));
                            for id in &l.phone_record_ids {
                                if let Some(pos) =
                                    self.phone_records.iter().position(|r| r.id == *id)
                                {
                                    let r = &self.phone_records[pos];
                                    if ui
                                        .link(format!(
                                            "#{} {}: {} {}",
                                            r.id, r.app, r.phone_path, r.time_utc
                                        ))
                                        .clicked()
                                    {
                                        go_record = Some(pos);
                                    }
                                }
                            }
                        }
                    }
                }
            });
        if let Some(pos) = go_finding {
            self.filter = Filter::default();
            self.dirty = true;
            self.select_finding(pos);
            self.view = View::Findings;
        }
        if let Some(pos) = go_record {
            self.phone_filter.clear();
            self.phone_pick = Some(pos);
            self.view = View::Phone;
        }
    }
}
