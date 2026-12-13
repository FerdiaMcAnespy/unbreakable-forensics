//! The Kernel code page.

use crate::app::*;

impl App {
    /// Place a kernel virtual address that a check names, then go to it, disassemble there or
    /// fill in the export row. The viewer has no page tables: only kimage_voffset from the
    /// bundle is used, and an address it cannot place is said to be so.
    pub(in crate::app) fn at_kernel_address(&mut self, va: u64, what: AddressAction) {
        let placed = match self.placement.place(va) {
            Ok(p) => p,
            Err(e) => {
                self.message = e;
                return;
            }
        };
        self.use_kernel_page(va, placed.physical, "kimage_voffset in the bundle", what);
        if let Some(c) = placed.caution {
            self.message = format!("{} {c}", self.message);
        }
    }

    /// Go to, disassemble at or fill in the export row for a physical address whose kernel
    /// virtual address is known; the pair gives the disassembly its virtual addresses.
    fn use_kernel_page(&mut self, va: u64, physical: u64, source: &str, what: AddressAction) {
        use ufviewer::export::{Translation, PAGE};
        if self.image.is_none() {
            self.message = format!(
                "{va:#x} is at physical {physical:#x}. Open the RAM image to see the bytes there."
            );
            return;
        }
        self.pinned_translation = Some(Translation {
            virtual_page: va & !(PAGE - 1),
            physical_page: physical & !(PAGE - 1),
            source: source.to_string(),
        });
        self.export_start = format!("{:#x}", physical & !3);
        self.export_len = "0x100".into();
        self.export_virtual = false;
        self.go_raw_physical(physical, 4);
        if self.view != View::Raw {
            return; // go_raw_physical said why
        }
        match what {
            AddressAction::GoTo => {
                self.message = format!("{va:#x} is at physical {physical:#x} ({source}).");
            }
            AddressAction::Disassemble => {
                if let Some(img) = self.image.clone() {
                    self.disassemble(&img);
                }
            }
            AddressAction::Export => {
                self.message = format!(
                    "The export row below the hex view is filled in for {va:#x} (physical \
                     {physical:#x}); check the length and press Export region."
                );
            }
        }
    }

    pub(in crate::app) fn kernel_code_view(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see its kernel code comparison.");
            return;
        }
        ui.add_space(4.0);
        self.code_pages_section(ui);
        self.page_perms_section(ui);
        ui.label(
            RichText::new("Kernel code (clean comparison)")
                .strong()
                .size(15.0),
        );
        ui.add(
            egui::Label::new(
                RichText::new(
                    "Runs of kernel code in the capture that differ from a clean copy of the same \
                 build and are not explained, possible inline hooks first. A possible inline \
                 hook is a shape, not proof. Pointer authentication removed (a NOP where the \
                 clean kernel has PACIASP, AUTIASP or another PAC or AUT instruction) is a \
                 change shape on words that stay not explained; it does not say who made the \
                 change. Unknown and not explained are expected until the boot-time mechanisms \
                 (alternatives, jump labels, dynamic SCS, ftrace, kprobes) are modelled. The \
                 result and notes come from the bundle; the viewer adds no judgement.",
                )
                .color(MUTED),
            )
            .wrap(),
        );
        if let Some(c) = self.kernel_checks.iter().find(|c| c.check == "kernel_text") {
            ui.label(format!("{}: {}", check_title(&c.check), c.state));
        }
        if self.kernel_text_rows.is_empty() {
            ui.label(
                RichText::new(
                    "This bundle has no kernel code rows. It was made before bundle format 6, \
                     ram-map was not given a clean kernel, or every word compared was identical \
                     or explained.",
                )
                .color(MUTED),
            );
            return;
        }
        ui.add_space(6.0);
        ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
        let mut pick = self.kernel_text_pick;
        egui::ScrollArea::both()
            .id_salt("kernel_text_rows")
            .max_height(260.0)
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| {
                egui::Grid::new("kernel_text_grid")
                    .striped(true)
                    .num_columns(6)
                    .show(ui, |ui| {
                        for t in ["Result", "Symbol", "Length", "Address", "Shape", "Notes"] {
                            ui.strong(t);
                        }
                        ui.end_row();
                        for (i, r) in self.kernel_text_rows.iter().enumerate() {
                            let colour = if r.result == "possible inline hook" {
                                BAD
                            } else {
                                WARN
                            };
                            let clicked = ui
                                .scope(|ui| {
                                    ui.set_max_width(150.0);
                                    ui.add(
                                        egui::Button::selectable(
                                            pick == Some(i),
                                            RichText::new(&r.result).color(colour),
                                        )
                                        .wrap(),
                                    )
                                    .clicked()
                                })
                                .inner;
                            if clicked {
                                pick = Some(i);
                            }
                            ui.label(symbol_text(r));
                            ui.label(r.length.map(|n| n.to_string()).unwrap_or_default());
                            ui.label(
                                RichText::new(
                                    r.address.map(|a| format!("{a:#018x}")).unwrap_or_default(),
                                )
                                .monospace(),
                            );
                            let shape = kcode::shape_text(r);
                            ui.scope(|ui| {
                                ui.set_max_width(180.0);
                                ui.add(egui::Label::new(&shape).wrap())
                                    .on_hover_text(&shape);
                            });
                            let note = kcode::notes_text(r);
                            ui.scope(|ui| {
                                ui.set_max_width(160.0);
                                ui.add(egui::Label::new(&note).wrap()).on_hover_text(&note);
                            });
                            ui.end_row();
                        }
                    });
            });
        if pick != self.kernel_text_pick {
            // The inspector must not keep showing a selection from another view.
            self.selection = Selection::None;
        }
        self.kernel_text_pick = pick;
        let Some(r) = pick.and_then(|i| self.kernel_text_rows.get(i)).cloned() else {
            ui.label(RichText::new("Select a row to see its words side by side.").color(MUTED));
            return;
        };
        ui.separator();
        ui.label(RichText::new(format!("{}  {}", r.result, symbol_text(&r))).strong());
        egui::Grid::new("kernel_text_detail")
            .num_columns(2)
            .show(ui, |ui| {
                let pairs = [
                    ("Kind", kcode::or_none(&r.kind)),
                    ("At function start", kcode::or_none(&r.at_function_start)),
                    ("Mechanism note", kcode::or_none(&r.mechanism_note)),
                    ("Hook shape", kcode::or_none(&r.hook_shape)),
                    ("Hook target", kcode::target_text(&r)),
                    ("Change shape", kcode::or_none(&r.change_shape)),
                    (
                        "Page table copy differs",
                        kcode::or_none(&r.page_table_copy_differs),
                    ),
                    ("RAM SHA-256 (whole run)", kcode::or_none(&r.ram_sha256)),
                    (
                        "Physical address",
                        r.physical_address
                            .map(|p| format!("{p:#x}"))
                            .unwrap_or_else(|| "not recorded".into()),
                    ),
                    ("Source", kcode::or_none(&r.source)),
                ];
                for (k, v) in pairs {
                    ui.label(RichText::new(k).color(MUTED));
                    ui.add(egui::Label::new(v).wrap());
                    ui.end_row();
                }
            });
        let mut action: Option<AddressAction> = None;
        let mut target = false;
        ui.horizontal(|ui| {
            if ui.button("Go to in Raw data").clicked() {
                action = Some(AddressAction::GoTo);
            }
            if ui.button("Disassemble here").clicked() {
                action = Some(AddressAction::Disassemble);
            }
            if ui.button("Export for Ghidra/IDA").clicked() {
                action = Some(AddressAction::Export);
            }
            if r.hook_target.is_some()
                && ui
                    .button("Go to hook target")
                    .on_hover_text("Placed with kimage_voffset; a module address cannot be placed")
                    .clicked()
            {
                target = true;
            }
        });
        if let Some(what) = action {
            match (r.address, r.physical_address) {
                (Some(va), Some(p)) => {
                    self.use_kernel_page(va, p, "the kernel code row's own addresses", what)
                }
                (Some(va), None) => self.at_kernel_address(va, what),
                _ => self.message = "This row records no address.".into(),
            }
        }
        if target {
            if let Some(t) = r.hook_target {
                self.at_kernel_address(t, AddressAction::GoTo);
            }
        }
        ui.add_space(6.0);
        let view = kcode::side_by_side(&r);
        egui::ScrollArea::horizontal()
            .id_salt("kernel_text_words")
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
            .show(ui, |ui| {
                egui::Grid::new("kernel_text_words_grid")
                    .striped(true)
                    .num_columns(5)
                    .show(ui, |ui| {
                        ui.strong("Address");
                        for t in kcode::COLUMN_TITLES {
                            ui.strong(t);
                        }
                        ui.strong("");
                        ui.end_row();
                        for line in &view.lines {
                            let at = line
                                .address
                                .map(|a| format!("{a:#018x}"))
                                .unwrap_or_else(|| format!("+{:#x}", line.offset));
                            ui.label(RichText::new(at).monospace());
                            for (c, text) in line.columns.iter().enumerate() {
                                let mut t = RichText::new(text).monospace();
                                if line.differs && c == 2 {
                                    t = t.color(BAD);
                                }
                                ui.label(t);
                            }
                            ui.label(if line.differs { "RAM differs" } else { "" });
                            ui.end_row();
                        }
                    });
            });
        for note in &view.notes {
            ui.add(egui::Label::new(RichText::new(note).color(MUTED)).wrap());
        }
    }
}

/// `symbol+0xoff` for a kernel code row, or the symbol alone.
fn symbol_text(r: &KernelTextRow) -> String {
    match r.symbol_offset {
        Some(o) if !r.symbol.is_empty() => format!("{}+{o:#x}", r.symbol),
        _ => r.symbol.clone(),
    }
}
