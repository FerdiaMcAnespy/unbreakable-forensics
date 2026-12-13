//! The Findings page.

use crate::app::*;

impl App {
    pub(in crate::app) fn findings_table(
        &mut self,
        ui: &mut egui::Ui,
        order: &[usize],
        id: &str,
        sortable: bool,
    ) {
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        let seen = self.view_cache.corroborated();
        let mut clicked_row = None;
        let mut double_row = None;
        let mut sort_click = None;
        let selected = match self.selection {
            Selection::Finding(i) => Some(i),
            _ => None,
        };
        let mut table = TableBuilder::new(ui)
            .id_salt(id)
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(TCol::exact(22.0));
        for c in COLUMNS {
            table = table.column(match c {
                Column::Id => TCol::initial(50.0),
                Column::Value => TCol::initial(260.0).clip(true),
                Column::Category => TCol::initial(140.0).clip(true),
                // Wide enough for a whole "YYYY-MM-DD HH:MM:SS" time.
                Column::Time => TCol::initial(160.0).clip(true),
                Column::Source => TCol::remainder().clip(true),
                _ => TCol::initial(110.0).clip(true),
            });
        }
        if let Some(pos) = self.scroll_table_to.take() {
            table = table.scroll_to_row(pos, Some(egui::Align::Center));
        }
        table
            .header(text_h, |mut h| {
                h.col(|ui| {
                    ui.label("");
                });
                for c in COLUMNS {
                    h.col(|ui| {
                        let arrow = if sortable && self.sort_col == *c {
                            if self.sort_asc {
                                " ^"
                            } else {
                                " v"
                            }
                        } else {
                            ""
                        };
                        let r = ui.add(
                            egui::Label::new(
                                RichText::new(format!("{}{arrow}", c.name())).strong(),
                            )
                            .sense(Sense::click()),
                        );
                        if sortable && r.clicked() {
                            sort_click = Some(*c);
                        }
                    });
                }
            })
            .body(|body| {
                body.rows(text_h, order.len(), |mut row| {
                    let i = order[row.index()];
                    let r = &self.rows[i];
                    row.set_selected(selected == Some(i));
                    row.col(|ui| {
                        let (rect, _) =
                            ui.allocate_exact_size(Vec2::new(4.0, text_h - 4.0), Sense::hover());
                        ui.painter()
                            .rect_filled(rect, 0.0, rgb(r.category.colour()));
                        if let Some(t) = self.tags.get(&r.finding.id) {
                            ui.label(
                                RichText::new(tags::shown(&t.label).chars().next().unwrap_or('T'))
                                    .color(rgb(tags::colour_of(&t.label)))
                                    .strong(),
                            )
                            .on_hover_text(format!("Tagged by me: {}", tags::shown(&t.label)));
                        } else if model::is_suggested(r, &seen) {
                            ui.label(RichText::new("S").color(MUTED))
                                .on_hover_text("Suggested as key evidence by the automatic rules");
                        }
                    });
                    for c in COLUMNS {
                        row.col(|ui| {
                            let t = c.text(r);
                            match c {
                                Column::Label => {
                                    ui.label(
                                        RichText::new(t)
                                            .color(label_colour(&r.finding.memory_label)),
                                    );
                                }
                                Column::Physical | Column::Virtual | Column::Value => {
                                    let n = if *c == Column::Value && id == "findings" {
                                        self.copies.get(&i).map_or(1, Vec::len)
                                    } else {
                                        1
                                    };
                                    ui.horizontal(|ui| {
                                        if n > 1 {
                                            theme::pill(ui, &format!("x{n}"), WARN);
                                        }
                                        ui.add(
                                            egui::Label::new(RichText::new(t).monospace())
                                                .truncate(),
                                        );
                                    });
                                }
                                _ => {
                                    ui.add(egui::Label::new(t).truncate());
                                }
                            }
                        });
                    }
                    let response = row.response();
                    if response.double_clicked() {
                        double_row = Some(i);
                    } else if response.clicked() {
                        clicked_row = Some(i);
                    }
                });
            });
        if let Some(c) = sort_click {
            if self.sort_col == c {
                self.sort_asc = !self.sort_asc;
            } else {
                self.sort_col = c;
                self.sort_asc = true;
            }
            self.dirty = true;
        }
        if let Some(i) = clicked_row {
            self.select_finding(i);
        }
        if let Some(i) = double_row {
            self.jump_to_finding(i);
        }
    }

    pub(in crate::app) fn findings(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see its findings.");
            return;
        }
        ui.horizontal(|ui| {
            ui.label(RichText::new("Findings").strong().size(15.0));
            ui.separator();
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.filter.text)
                    .hint_text("filter: text in any column")
                    .desired_width(240.0),
            );
            if r.changed() {
                self.dirty = true;
            }
            ui.label(
                RichText::new(if self.group_copies {
                    format!(
                        "Rows: {} ({} of {} items)",
                        self.shown.len(),
                        self.order.len(),
                        self.rows.len()
                    )
                } else {
                    format!("Items: {}/{}", self.order.len(), self.rows.len())
                })
                .color(MUTED),
            );
            if ui
                .checkbox(&mut self.group_copies, "Group identical")
                .on_hover_text("One row per value, with a count; the Inspector lists every copy")
                .changed()
                || ui
                    .checkbox(&mut self.filter.hide_noise, "Hide OS/schema noise")
                    .on_hover_text(
                        "Hide /apex/com.android.* paths, androidx.* classes and SQLite CREATE text. \
                         Nothing is deleted; Export CSV says it was hidden.",
                    )
                    .changed()
            {
                self.dirty = true;
            }
            if ui.button("Export CSV").clicked() {
                let header = self.export_header("findings", self.filter.describe());
                let text = model::export_findings(&self.rows, &self.order, &header);
                self.export("findings-export", text);
            }
            if !self.filter.is_empty() {
                ui.label(
                    RichText::new(format!("Filter: {}", self.filter.describe()))
                        .small()
                        .color(WARN),
                );
            }
        });
        // The report's assessment sections: one button each, with its size under the other filters.
        ui.horizontal_wrapped(|ui| {
            let total: usize = self.verdict_counts.iter().sum();
            if ui
                .selectable_label(self.filter.verdict.is_none(), format!("All ({total})"))
                .clicked()
            {
                self.filter.verdict = None;
                self.dirty = true;
            }
            for (i, (_, name)) in model::VERDICTS.iter().enumerate() {
                let colour = [theme::OK, WARN, MUTED, MUTED][i];
                let text =
                    RichText::new(format!("{name} ({})", self.verdict_counts[i])).color(colour);
                if ui
                    .selectable_label(self.filter.verdict == Some(i), text)
                    .clicked()
                {
                    self.filter.verdict = Some(i);
                    self.dirty = true;
                }
            }
            ui.label(RichText::new("?").color(MUTED))
                .on_hover_text(model::VERDICT_NOTE);
        });
        // Keyboard: up and down move the selection through the table.
        let (up, down) = ui.input(|i| {
            (
                i.key_pressed(egui::Key::ArrowUp),
                i.key_pressed(egui::Key::ArrowDown),
            )
        });
        // Enter opens the selected finding's bytes in the raw view, as a double-click does.
        if ui.input(|i| i.key_pressed(egui::Key::Enter)) && !ui.ctx().egui_wants_keyboard_input() {
            if let Selection::Finding(i) = self.selection {
                self.jump_to_finding(i);
            }
        }
        if (up || down) && !self.shown.is_empty() && !ui.ctx().egui_wants_keyboard_input() {
            let pos = match self.selection {
                Selection::Finding(i) => self.shown.iter().position(|&x| x == i),
                _ => None,
            };
            let next = match (pos, down) {
                (None, _) => 0,
                (Some(p), true) => (p + 1).min(self.shown.len() - 1),
                (Some(p), false) => p.saturating_sub(1),
            };
            self.select_finding(self.shown[next]);
            self.scroll_table_to = Some(next);
        }
        ui.separator();
        let order = self.shown.clone();
        self.findings_table(ui, &order, "findings", true);
    }
}
