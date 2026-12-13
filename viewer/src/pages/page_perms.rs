//! The kernel page-permission section on the Kernel code page.

use crate::app::*;
use ufviewer::pagepermview::{self, STATE_FILTERS};

impl App {
    pub(in crate::app) fn page_perms_section(&mut self, ui: &mut egui::Ui) {
        let title = format!("Kernel page permissions ({})", self.page_perms.len());
        egui::CollapsingHeader::new(RichText::new(title).strong())
            .id_salt("page_perms_section")
            .show(ui, |ui| self.page_perms_body(ui));
        ui.separator();
    }

    fn page_perms_body(&mut self, ui: &mut egui::Ui) {
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Kernel mappings read from the kernel's own page tables, from \
                     kernel-page-permissions.csv. Each row's state, the permissions expected from \
                     the clean build's section and the permissions found are the bundle's; the \
                     view adds no judgement. A row is an indicator to investigate or a record of \
                     what was read, never proof.",
                )
                .color(MUTED),
            )
            .wrap(),
        );
        if let Some(c) = self
            .kernel_checks
            .iter()
            .find(|c| c.check == "kernel_page_permissions")
        {
            let unjudged = pagepermview::not_judged(&c.detail)
                .map(|n| format!("; {n} not judged"))
                .unwrap_or_default();
            ui.add(
                egui::Label::new(format!("{}: {}{unjudged}", check_title(&c.check), c.state))
                    .wrap(),
            );
        }
        if self.page_perms.is_empty() {
            ui.label(
                RichText::new(
                    "This bundle has no kernel page-permission rows. It was made before bundle \
                     format 11, its ram-map did not run the check, or the check listed no row.",
                )
                .color(MUTED),
            );
            return;
        }
        let counts = pagepermview::state_counts(&self.page_perms);
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("page_perm_state")
                .selected_text(STATE_FILTERS[self.page_perm_state])
                .show_ui(ui, |ui| {
                    for (i, name) in STATE_FILTERS.iter().enumerate() {
                        let n = if i == 0 {
                            self.page_perms.len()
                        } else {
                            counts[i - 1]
                        };
                        ui.selectable_value(&mut self.page_perm_state, i, format!("{name} ({n})"));
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut self.page_perm_filter)
                    .hint_text("filter by address, section or reason")
                    .desired_width(260.0),
            );
        });
        let shown = pagepermview::filter(
            &self.page_perms,
            self.page_perm_state,
            &self.page_perm_filter,
        );
        ui.label(
            RichText::new(format!(
                "{} of {} rows shown",
                shown.len(),
                self.page_perms.len()
            ))
            .color(MUTED),
        );
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        let rows = &self.page_perms;
        egui::ScrollArea::horizontal()
            .id_salt("page_perms_h")
            .show(ui, |ui| {
                TableBuilder::new(ui)
                    .id_salt("page_perms")
                    .striped(true)
                    .resizable(true)
                    .max_scroll_height(260.0)
                    // State, section, expected and found first, so they are in view beside the Inspector;
                    // the long address range and the reason follow.
                    .column(TCol::initial(190.0).clip(true))
                    .column(TCol::initial(130.0).clip(true))
                    .column(TCol::initial(190.0).clip(true))
                    .column(TCol::initial(190.0).clip(true))
                    .column(TCol::initial(330.0).clip(true))
                    .column(TCol::initial(110.0).clip(true))
                    .column(TCol::initial(420.0).clip(true))
                    .header(text_h, |mut h| {
                        for t in [
                            "State",
                            "Section",
                            "Expected",
                            "Found",
                            "Virtual range",
                            "Physical",
                            "Reason",
                        ] {
                            h.col(|ui| {
                                ui.strong(t);
                            });
                        }
                    })
                    .body(|body| {
                        body.rows(text_h, shown.len(), |mut row| {
                            let r = &rows[shown[row.index()]];
                            row.col(|ui| {
                                let text = RichText::new(&r.result);
                                ui.label(match state_colour(&r.result) {
                                    Some(colour) => text.color(colour),
                                    None => text,
                                });
                            });
                            row.col(|ui| {
                                ui.label(&r.section);
                            });
                            row.col(|ui| {
                                ui.label(&r.expected);
                            });
                            row.col(|ui| {
                                ui.label(pagepermview::found(r));
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(pagepermview::range_text(r)).monospace());
                            });
                            row.col(|ui| {
                                ui.label(RichText::new(pagepermview::physical_text(r)).monospace());
                            });
                            row.col(|ui| {
                                ui.label(&r.reason).on_hover_text(&r.reason);
                            });
                        });
                    });
            });
    }
}

/// The State column's colour, as the Kernel code page colours its Result column: red for a
/// writable and executable mapping, orange for one that differs from the clean build, and the
/// ordinary text colour for every other state. The colour repeats the tool's word; it adds no judgement.
fn state_colour(state: &str) -> Option<Color32> {
    match pagepermview::STATES.iter().position(|s| *s == state) {
        Some(0) => Some(BAD),
        Some(1) => Some(WARN),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_column_colours_only_the_two_states_to_look_at() {
        assert_eq!(state_colour("writable and executable"), Some(BAD));
        assert_eq!(state_colour("differs from the clean build"), Some(WARN));
        for plain in ["as expected", "not compared", "unknown", "a word the tool never writes"] {
            assert_eq!(state_colour(plain), None, "{plain}");
        }
    }
}
