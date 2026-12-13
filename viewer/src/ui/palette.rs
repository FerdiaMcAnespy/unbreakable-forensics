//! Ctrl+K Command Palette for fast keyboard navigation, pivots, and quick open.

use eframe::egui::{self, Align2, Key, RichText};
use std::path::PathBuf;
use ufviewer::discover::{DiscoveredItem, ItemKind};
use ufviewer::hex;

use super::theme;

#[derive(Debug, Clone)]
pub enum PaletteAction {
    GoView(&'static str),
    JumpPhysical(u64),
    JumpPid(u32),
    OpenBundle(PathBuf),
    OpenImage(PathBuf),
    ToggleInspector,
    RefreshDiscovery,
}

#[derive(Default)]
pub struct CommandPalette {
    pub open: bool,
    pub query: String,
    pub focus_input: bool,
}

impl CommandPalette {
    pub fn toggle(&mut self) {
        self.open = !self.open;
        if self.open {
            self.query.clear();
            self.focus_input = true;
        }
    }

    pub fn close(&mut self) {
        self.open = false;
        self.query.clear();
        self.focus_input = false;
    }

    /// Show the command palette modal if open, returning an action if chosen.
    pub fn show(
        &mut self,
        ctx: &egui::Context,
        discovered: &[DiscoveredItem],
    ) -> Option<PaletteAction> {
        if !self.open {
            return None;
        }
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.close();
            return None;
        }

        let mut chosen: Option<PaletteAction> = None;
        egui::Window::new("Command Palette")
            .collapsible(false)
            .resizable(false)
            .title_bar(false)
            .anchor(Align2::CENTER_TOP, [0.0, 64.0])
            .default_width(520.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Go to...").strong());
                    let resp = ui.add_sized(
                        [380.0, 24.0],
                        egui::TextEdit::singleline(&mut self.query)
                            .hint_text("View, 0xAddress, pid:1234, image name, or command"),
                    );
                    if self.focus_input {
                        resp.request_focus();
                        self.focus_input = false;
                    }
                    if ui.small_button("Esc").clicked() {
                        self.close();
                    }
                });
                ui.separator();

                let q = self.query.trim();
                let q_low = q.to_ascii_lowercase();

                // Direct parse: physical address 0x...
                if q_low.starts_with("0x") {
                    if let Some(addr) = hex::parse_number(q) {
                        if ui
                            .selectable_label(false, format!("Jump to Raw Hex at 0x{addr:x}"))
                            .clicked()
                            || ctx.input(|i| i.key_pressed(Key::Enter))
                        {
                            chosen = Some(PaletteAction::JumpPhysical(addr));
                        }
                    }
                }

                // Direct parse: pid:1234
                if let Some(rest) = q_low.strip_prefix("pid:") {
                    if let Ok(pid) = rest.trim().parse::<u32>() {
                        if ui
                            .selectable_label(false, format!("Jump to Process PID {pid}"))
                            .clicked()
                            || ctx.input(|i| i.key_pressed(Key::Enter))
                        {
                            chosen = Some(PaletteAction::JumpPid(pid));
                        }
                    }
                }

                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        let views: &[(&str, &str)] = &[
                            ("overview", "View: Overview"),
                            ("findings", "View: Findings"),
                            ("messages", "View: Messages (SMS)"),
                            ("timeline", "View: Timeline"),
                            ("map", "View: Map (Locations)"),
                            ("processes", "View: Processes"),
                            ("threats", "View: Threat checks"),
                            ("kernel_code", "View: Kernel code"),
                            ("hook_triage", "View: Hook triage"),
                            ("process_triage", "View: Process triage"),
                            ("compare_runs", "View: Compare runs"),
                            ("channels", "View: Channels"),
                            ("memory_map", "View: Memory Map"),
                            ("search", "View: Search RAM"),
                            ("raw", "View: Raw Hex"),
                            ("phone", "View: Phone Storage"),
                            ("linked", "View: Linked (RAM + phone)"),
                            ("sources", "View: Sources & Files"),
                            ("external_tools", "View: External tools"),
                            ("jobs", "View: Jobs"),
                        ];
                        for &(key, label) in views {
                            if (q_low.is_empty() || label.to_ascii_lowercase().contains(&q_low))
                                && ui.selectable_label(false, label).clicked()
                            {
                                chosen = Some(PaletteAction::GoView(key));
                            }
                        }

                        ui.separator();
                        let commands: &[(&str, PaletteAction)] = &[
                            (
                                "Toggle Inspector Drawer (Ctrl+I)",
                                PaletteAction::ToggleInspector,
                            ),
                            (
                                "Rescan PC for RAM Images & Bundles",
                                PaletteAction::RefreshDiscovery,
                            ),
                        ];
                        for (label, act) in commands {
                            if (q_low.is_empty() || label.to_ascii_lowercase().contains(&q_low))
                                && ui.selectable_label(false, *label).clicked()
                            {
                                chosen = Some(act.clone());
                            }
                        }

                        if !discovered.is_empty() {
                            ui.separator();
                            ui.label(
                                RichText::new("Detected on this PC")
                                    .size(10.5)
                                    .strong()
                                    .color(theme::MUTED),
                            );
                            for item in discovered.iter().take(15) {
                                let prefix = match item.kind {
                                    ItemKind::Bundle => "[Bundle]",
                                    ItemKind::Image => "[RAM Image]",
                                };
                                let text = format!("{prefix} {}", item.label);
                                if (q_low.is_empty() || text.to_ascii_lowercase().contains(&q_low))
                                    && ui.selectable_label(false, text).clicked()
                                {
                                    chosen = Some(match item.kind {
                                        ItemKind::Bundle => {
                                            PaletteAction::OpenBundle(item.path.clone())
                                        }
                                        ItemKind::Image => {
                                            PaletteAction::OpenImage(item.path.clone())
                                        }
                                    });
                                }
                            }
                        }
                    });
            });

        if chosen.is_some() {
            self.close();
        }
        chosen
    }
}
