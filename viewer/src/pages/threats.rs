//! The Threat checks page.

use crate::app::*;

impl App {
    /// What the sidebar counts: checks that found an indicator plus indicator-kind process rows (labels are
    /// not counted). None when there are none, so a zero is not shown as a clean result.
    pub(in crate::app) fn threat_count(&self) -> Option<usize> {
        let n = self
            .kernel_checks
            .iter()
            .filter(|c| c.indicators.unwrap_or(0) > 0)
            .count()
            + self
                .process_indicators
                .iter()
                .filter(|p| p.kind == "indicator")
                .count();
        if n == 0 {
            None
        } else {
            Some(n)
        }
    }

    /// How many process rule checks could not be made, from the meta rows of a format 5 bundle.
    fn unchecked_note(&self) -> Option<String> {
        let meta = &self.bundle.as_ref()?.meta;
        let n: u64 = meta.get("process_indicators_unchecked")?.parse().ok()?;
        let missing = meta
            .get("process_indicators_columns_missing")
            .map(String::as_str)
            .unwrap_or("");
        if n == 0 && missing.is_empty() {
            return None;
        }
        let why = if missing.is_empty() {
            "a process, its parent or a value a rule needs was not there".to_string()
        } else {
            format!(
                "old RAM map without these columns: {}",
                help::spaced_list(missing)
            )
        };
        Some(format!("{n} rule checks could not be made: {why}."))
    }

    pub(in crate::app) fn threats_view(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see its threat checks.");
            return;
        }
        if self.kernel_checks.is_empty() && self.process_indicators.is_empty() {
            ui.label("This bundle has no threat checks. It was made before the kernel checks and process indicators were added, or its run has no kernel-checks.json or process list.");
            return;
        }
        ui.label(
            RichText::new("Each result is an indicator to look into, not proof. A rooted test phone is expected to trigger some; known root tools are labelled.")
                .color(MUTED),
        );
        ui.add_space(6.0);
        ui.label(RichText::new("Kernel checks").strong().size(15.0));
        if self.kernel_checks.is_empty() {
            ui.label(RichText::new("This bundle has no kernel checks.").color(MUTED));
        } else {
            let mut action: Option<(u64, AddressAction)> = None;
            egui::Grid::new("kernel_checks")
                .striped(true)
                .num_columns(5)
                .show(ui, |ui| {
                    for t in ["Check", "State", "Indicators", "Address", "Detail"] {
                        ui.strong(t);
                    }
                    ui.end_row();
                    for c in &self.kernel_checks {
                        ui.label(check_title(&c.check));
                        ui.label(&c.state);
                        ui.label(
                            c.indicators
                                .map(|n| n.to_string())
                                .unwrap_or_else(|| "unknown".into()),
                        );
                        match c.address {
                            Some(va) => {
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(format!("{va:#018x}")).monospace())
                                        .on_hover_text(&c.address_what);
                                    ui.horizontal(|ui| {
                                        if ui
                                            .small_button("Go to")
                                            .on_hover_text(
                                                "Raw data at this address, placed with the kernel \
                                                 image's kimage_voffset from the bundle",
                                            )
                                            .clicked()
                                        {
                                            action = Some((va, AddressAction::GoTo));
                                        }
                                        if ui.small_button("Disassemble here").clicked() {
                                            action = Some((va, AddressAction::Disassemble));
                                        }
                                        if ui
                                            .small_button("Export for Ghidra/IDA")
                                            .on_hover_text(
                                                "Fill in the Raw data view's export row with \
                                                 this address",
                                            )
                                            .clicked()
                                        {
                                            action = Some((va, AddressAction::Export));
                                        }
                                    });
                                });
                            }
                            None => {
                                ui.label("");
                            }
                        }
                        ui.add(egui::Label::new(&c.detail).wrap());
                        ui.end_row();
                    }
                });
            if let Some((va, what)) = action {
                self.at_kernel_address(va, what);
            }
        }
        ui.add_space(12.0);
        ui.label(RichText::new("Process indicators").strong().size(15.0));
        if let Some(note) = self.unchecked_note() {
            ui.label(RichText::new(note).color(MUTED));
        }
        if self.process_indicators.is_empty() {
            ui.label(
                RichText::new("No process matched the rules that could be checked.").color(MUTED),
            );
        } else {
            egui::Grid::new("process_indicators")
                .striped(true)
                .num_columns(6)
                .show(ui, |ui| {
                    for t in ["PID", "Name", "Rule", "Kind", "Strength", "What"] {
                        ui.strong(t);
                    }
                    ui.end_row();
                    for p in &self.process_indicators {
                        ui.label(p.pid.map(|n| n.to_string()).unwrap_or_default());
                        ui.label(&p.name);
                        ui.label(&p.rule);
                        ui.label(&p.kind);
                        ui.label(&p.strength);
                        ui.add(egui::Label::new(&p.what).wrap());
                        ui.end_row();
                    }
                });
        }
    }
}
