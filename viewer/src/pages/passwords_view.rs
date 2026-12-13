//! The Passwords & logins page.

use crate::app::*;

impl App {
    pub(in crate::app) fn passwords_view(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see recovered passwords and logins.");
            return;
        }
        let entries = passwords::collect(&self.phone_records, &self.rows);
        ui.horizontal(|ui| {
            icons::paint(ui, Icon::Key, ACCENT);
            ui.label(
                RichText::new(format!("Passwords & logins ({})", entries.len()))
                    .strong()
                    .size(16.0),
            );
            ui.add_space(12.0);
            ui.checkbox(&mut self.show_secrets, "Show passwords");
        });
        ui.label(
            RichText::new(
                "Each value with what the tool recorded beside it: a Wi-Fi network or site from the same record, or the app or process whose memory held it. \"Text near it in memory\" is only what sat close by in RAM, not proof of what the value is for.",
            )
            .small()
            .color(MUTED),
        );
        ui.separator();

        if entries.is_empty() {
            ui.add_space(8.0);
            ui.label(
                RichText::new("No passwords, PINs, or login tokens found in this bundle.")
                    .color(MUTED),
            );
            return;
        }

        egui::ScrollArea::vertical()
            .id_salt("passwords_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for entry in &entries {
                    egui::Frame::new()
                        .fill(ui.visuals().faint_bg_color)
                        .stroke(Stroke::new(1.0, theme::BORDER))
                        .corner_radius(6.0)
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let ic = if entry.target.starts_with("Wi-Fi:") {
                                    Icon::Wifi
                                } else {
                                    Icon::Key
                                };
                                icons::paint(ui, ic, ACCENT);
                                ui.label(RichText::new("For:").small().color(MUTED));
                                ui.label(RichText::new(&entry.target).strong());
                                if !entry.account.is_empty() {
                                    ui.label(RichText::new("  |  Account:").small().color(MUTED));
                                    ui.label(RichText::new(&entry.account));
                                }
                                ui.label(
                                    RichText::new(format!("  [{}]", entry.kind))
                                        .small()
                                        .color(WARN),
                                );
                            });
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Password / Value:").small().color(MUTED));
                                let shown = if entry.is_secret && !self.show_secrets {
                                    "********".to_string()
                                } else {
                                    entry.secret.clone()
                                };
                                ui.label(RichText::new(shown).monospace().strong());
                                if ui.small_button("Copy").clicked() {
                                    ui.ctx().copy_text(entry.secret.clone());
                                }
                                ui.add_space(8.0);
                                let src_label = match entry.physical_address {
                                    Some(addr) => format!("{} (0x{addr:x})", entry.source),
                                    None => entry.source.clone(),
                                };
                                ui.label(RichText::new(src_label).small().color(MUTED));
                                if let Some(idx) = entry.ram_row {
                                    if ui.small_button("Inspect").clicked() {
                                        self.selection = Selection::Finding(idx);
                                        self.inspector_open = true;
                                    }
                                }
                            });
                        });
                    ui.add_space(4.0);
                }
            });
    }
}
