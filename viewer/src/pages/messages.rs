//! The Messages page.

use crate::app::*;

impl App {
    pub(in crate::app) fn messages(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see its messages.");
            return;
        }
        let convs = self.view_cache.conversations();
        if self.conversation.is_none() {
            if let Some((first, _)) = convs.first() {
                self.conversation = Some(first.clone());
            }
        }
        egui::Panel::left("conversations").resizable(true).default_size(260.0).show(ui, |ui| {
            ui.horizontal(|ui| {
                icons::paint(ui, Icon::Sms, ACCENT);
                ui.label(RichText::new(format!("Conversations: {}", convs.len())).strong());
            });
            ui.label(RichText::new("SMS PDUs (by their sender) and app database SMS rows (by their other party), grouped by number.").small().color(MUTED));
            ui.separator();
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                for (sender, list) in convs.iter() {
                    let sel = self.conversation.as_deref() == Some(sender.as_str());
                    let shown = if sender.is_empty() { "(no sender)" } else { sender };
                    if tree_row(ui, rgb(Category::Sms.colour()), shown, list.len(), sel) {
                        self.conversation = Some(sender.clone());
                    }
                }
                let markers = self.rows.iter().filter(|r| r.category == Category::MessagingApps).count();
                if markers > 0 {
                    ui.add_space(8.0);
                    ui.label(RichText::new(format!("{markers} messaging-app items")).strong());
                    ui.label(RichText::new("These have no sender or time, so they are in Findings, not here.").small().color(MUTED));
                    if ui.button("Show them").clicked() {
                        self.filter = Filter { categories: vec![Category::MessagingApps], ..Filter::default() };
                        self.dirty = true;
                        self.view = View::Findings;
                    }
                }
            });
        });
        let Some(sender) = self.conversation.clone() else {
            ui.label(RichText::new("Choose a conversation.").color(MUTED));
            return;
        };
        let Some((_, list)) = convs.iter().find(|(s, _)| *s == sender) else {
            self.conversation = None;
            return;
        };
        ui.label(
            RichText::new(if sender.is_empty() {
                "(no sender)".to_string()
            } else {
                sender.clone()
            })
            .strong()
            .size(15.0),
        );
        ui.label(RichText::new("Each bubble is one PDU or one app database row found in memory. Repeats are separate copies, not separate messages.").small().color(MUTED));
        ui.separator();
        let selected = match self.selection {
            Selection::Finding(i) => Some(i),
            _ => None,
        };
        let mut clicked = None;
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut last_day = None;
                for &i in list {
                    let r = &self.rows[i];
                    let day = r.when.map(|w| w.div_euclid(86400));
                    if day != last_day {
                        ui.add_space(4.0);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(
                                    day.map(model::format_day)
                                        .unwrap_or_else(|| "no time recorded".into()),
                                )
                                .strong()
                                .color(MUTED),
                            );
                        });
                        last_day = day;
                    }
                    let stroke = if selected == Some(i) {
                        Stroke::new(2.0, ACCENT)
                    } else {
                        Stroke::new(1.0, GOOD.gamma_multiply(0.6))
                    };
                    let resp = egui::Frame::new()
                        .fill(ui.visuals().faint_bg_color)
                        .stroke(stroke)
                        .corner_radius(8.0)
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            ui.set_max_width(520.0);
                            ui.add(
                                egui::Label::new(
                                    RichText::new(or_dash(&r.finding.value)).size(14.0),
                                )
                                .wrap(),
                            );
                            ui.label(
                                RichText::new(format!(
                                    "{}  |  {}  |  {}",
                                    r.when
                                        .map(model::format_utc)
                                        .unwrap_or_else(|| "no time".into()),
                                    hex_opt(r.finding.physical_address),
                                    or_dash(&r.finding.memory_label)
                                ))
                                .small()
                                .color(MUTED),
                            );
                            if let Some(smsc) = model::service_centre(r) {
                                ui.label(
                                    RichText::new(format!(
                                        "Service centre (not the sender): {smsc}"
                                    ))
                                    .small()
                                    .color(MUTED),
                                );
                            }
                        })
                        .response
                        .interact(Sense::click());
                    if resp.clicked() {
                        clicked = Some(i);
                    }
                    ui.add_space(4.0);
                }
            });
        if let Some(i) = clicked {
            self.select_finding(i);
        }
    }
}
