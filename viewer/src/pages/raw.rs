//! The Raw data page.

use crate::app::*;

impl App {
    fn needle(&self, footer: bool) -> Result<Vec<u8>, String> {
        match BUILT_IN.get(self.signature) {
            Some(s) if footer => s
                .footer
                .map(|f| f.to_vec())
                .ok_or_else(|| format!("{} has no footer", s.name)),
            Some(s) => Ok(s.header.to_vec()),
            None if footer => Err("your own bytes have no footer".into()),
            None => hex::parse_hex_bytes(&self.custom)
                .ok_or_else(|| "type hex bytes, for example FF D8 FF".into()),
        }
    }

    fn step(&mut self, step: Step) {
        let Some(img) = self.image.clone() else {
            return;
        };
        let footer = matches!(step, Step::PrevFooter | Step::NextFooter);
        let needle = match self.needle(footer) {
            Ok(n) => n,
            Err(e) => {
                self.message = e;
                return;
            }
        };
        let data = img.bytes();
        let found = match step {
            Step::NextHeader | Step::NextFooter => {
                signatures::find_next(data, &needle, self.cursor.saturating_add(1))
            }
            Step::PrevHeader | Step::PrevFooter => {
                signatures::find_prev(data, &needle, self.cursor)
            }
        };
        match found {
            Some(at) => {
                self.cursor = at;
                self.highlight = Some((at, needle.len() as u64));
                self.scroll_to = Some(at);
                self.message = format!("found at file offset {at:#x}");
            }
            None => self.message = "no more matches in that direction".into(),
        }
    }

    /// Start a find from the cursor on a worker thread, so a 6 GB image does not freeze the window.
    fn find(&mut self, forward: bool) {
        let Some(img) = self.image.clone() else {
            return;
        };
        if self.find_job.is_some() {
            return;
        }
        let Some(needle) = hex::find_bytes(&self.find_text, self.find_mode) else {
            self.message = if self.find_mode == 2 {
                "Type hex bytes, for example FF D8 FF.".into()
            } else {
                "Type something to find.".into()
            };
            return;
        };
        let slot = Arc::new(Mutex::new(None));
        let (out, from) = (slot.clone(), self.cursor);
        std::thread::spawn(move || {
            let at = if forward {
                signatures::find_next(img.bytes(), &needle, from.saturating_add(1))
            } else {
                signatures::find_prev(img.bytes(), &needle, from)
            };
            if let Ok(mut s) = out.lock() {
                *s = Some((at, needle.len() as u64));
            }
        });
        self.find_job = Some(slot);
        self.message = "Finding...".into();
    }

    fn poll_find(&mut self, ctx: &egui::Context) {
        let Some(job) = &self.find_job else { return };
        let Some((at, len)) = job.lock().ok().and_then(|mut s| s.take()) else {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
            return;
        };
        self.find_job = None;
        match at {
            Some(at) => {
                self.cursor = at;
                self.highlight = Some((at, len));
                self.scroll_to = Some(at);
                self.message = format!("found at file offset {at:#x}");
            }
            None => self.message = "no more matches in that direction".into(),
        }
    }

    /// One row under the hex position bar: export a region of the image for Ghidra or IDA.
    fn export_region_row(&mut self, ui: &mut egui::Ui, img: &Image) {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Export for Ghidra/IDA").strong());
            ui.label("start");
            ui.add(
                egui::TextEdit::singleline(&mut self.export_start)
                    .desired_width(150.0)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("0x80000000"),
            );
            ui.label("length");
            ui.add(
                egui::TextEdit::singleline(&mut self.export_len)
                    .desired_width(80.0)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("0x1000"),
            );
            if ui
                .button("Use cursor")
                .on_hover_text("Start at the cursor's physical address; length of the highlight")
                .clicked()
            {
                let (at, len) = self.highlight.unwrap_or((self.cursor, 0x1000));
                match img.physical_of(at) {
                    Some(p) => {
                        self.export_start = format!("{p:#x}");
                        self.export_len = format!("{len:#x}");
                        self.export_virtual = false;
                    }
                    None => self.message = "The cursor is not on a physical address.".into(),
                }
            }
            ui.checkbox(&mut self.export_virtual, "virtual")
                .on_hover_text(
                    "A kernel virtual start address, read through the selected finding's recorded \
                     virtual and physical page; the range must stay inside that 4 KiB page",
                );
            ui.label("into");
            ui.add(
                egui::TextEdit::singleline(&mut self.export_parent)
                    .desired_width(180.0)
                    .hint_text("the image's folder"),
            );
            #[cfg(windows)]
            if ui.button("Browse  ").clicked() {
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    self.export_parent = p.display().to_string();
                }
            }
            if ui.button("Export region").clicked() {
                self.export_region(img);
            }
            if ui
                .button("Disassemble")
                .on_hover_text(
                    "Decode the start and length as little-endian arm64 instructions (at most \
                     64 KiB, start aligned to 4); stops at a gap in the capture",
                )
                .clicked()
            {
                self.disassemble(img);
            }
        });
        if !self.disasm_rows.is_empty() {
            let mut close = false;
            egui::CollapsingHeader::new("Disassembly")
                .default_open(true)
                .show(ui, |ui| {
                    close = ui.button("Close").clicked();
                    egui::ScrollArea::both()
                        .id_salt("disasm")
                        .max_height(320.0)
                        .show_rows(ui, 16.0, self.disasm_rows.len(), |ui, rows| {
                            for row in &self.disasm_rows[rows] {
                                ui.label(RichText::new(row).monospace());
                            }
                        });
                });
            if close {
                self.disasm_rows.clear();
            }
        }
    }

    /// The selected finding's virtual and physical page, when it records both, or the page of a
    /// kernel address the examiner went to from Threat checks or Kernel code.
    fn selected_translation(&self) -> Option<ufviewer::export::Translation> {
        use ufviewer::export::{Translation, PAGE};
        if let Some(t) = &self.pinned_translation {
            return Some(t.clone());
        }
        match self.selection {
            Selection::Finding(i) => self.rows.get(i).and_then(|r| {
                let f = &r.finding;
                Some(Translation {
                    virtual_page: f.virtual_address? & !(PAGE - 1),
                    physical_page: f.physical_address? & !(PAGE - 1),
                    source: format!("finding #{}", f.id),
                })
            }),
            _ => None,
        }
    }

    pub(in crate::app) fn disassemble(&mut self, img: &Image) {
        use ufviewer::disasm::{self, Request, Symbols};
        use ufviewer::export::{self, AddressKind};
        let (Some(start), Some(length)) = (
            hex::parse_number(&self.export_start),
            hex::parse_number(&self.export_len),
        ) else {
            self.message = "Type a start address and a length, for example 0x1000.".into();
            return;
        };
        let request = Request {
            kind: if self.export_virtual {
                AddressKind::Virtual
            } else {
                AddressKind::Physical
            },
            start,
            length,
            translation: self.selected_translation(),
        };
        let mut refused = String::new();
        let symbols = export::kallsyms_beside(Path::new(self.image_path.trim()))
            .and_then(|p| match export::read_kallsyms(&p) {
                Ok(d) => Some(d),
                Err(e) => {
                    refused = format!(" No symbol names: the kallsyms file was not read ({e}).");
                    None
                }
            })
            .map(|d| Symbols::parse(&String::from_utf8_lossy(&d)));
        match disasm::disassemble(img, &request, symbols.as_ref()) {
            Ok(listing) => {
                self.message = format!("Decoded {} word(s).{refused}", listing.lines.len());
                self.disasm_rows = disasm::render(&listing);
            }
            Err(e) => {
                self.message = e;
                self.disasm_rows.clear();
            }
        }
    }

    fn export_region(&mut self, img: &Image) {
        use ufviewer::export::{self, AddressKind, Request};
        let (Some(start), Some(length)) = (
            hex::parse_number(&self.export_start),
            hex::parse_number(&self.export_len),
        ) else {
            self.message = "Type a start address and a length, for example 0x1000.".into();
            return;
        };
        let kind = if self.export_virtual {
            AddressKind::Virtual
        } else {
            AddressKind::Physical
        };
        let translation = self.selected_translation();
        let image_path = PathBuf::from(self.image_path.trim());
        let parent = if self.export_parent.trim().is_empty() {
            image_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default()
        } else {
            PathBuf::from(self.export_parent.trim())
        };
        let request = Request {
            kind,
            start,
            length,
            translation,
            kallsyms: export::kallsyms_beside(&image_path),
            image_path,
            image_sha256: self.image_sha(),
            tool: self
                .bundle
                .as_ref()
                .and_then(|b| b.meta.get("tool").cloned())
                .unwrap_or_default(),
            parent,
            folder_name: export::folder_name(kind, start, length),
            now_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        };
        self.message = match export::export(img, &request) {
            Ok(folder) => format!("Wrote {}", folder.display()),
            Err(e) => e,
        };
    }

    pub(in crate::app) fn raw(&mut self, ui: &mut egui::Ui) {
        let Some(img) = self.image.clone() else {
            ui.label("Open an image to see its raw data.");
            return;
        };
        self.poll_find(ui.ctx());
        ui.horizontal(|ui| {
            ui.label("Find");
            egui::ComboBox::from_id_salt("hex_find_mode")
                .selected_text(hex::FIND_MODES[self.find_mode])
                .show_ui(ui, |ui| {
                    for (i, m) in hex::FIND_MODES.iter().enumerate() {
                        ui.selectable_value(&mut self.find_mode, i, *m);
                    }
                });
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.find_text)
                    .desired_width(220.0)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Ctrl+F, then Enter / Shift+Enter"),
            );
            if ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::F)) {
                r.request_focus();
            }
            let busy = self.find_job.is_some();
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                let back = ui.input(|i| i.modifiers.shift);
                self.find(!back);
                r.request_focus();
            }
            if ui.add_enabled(!busy, egui::Button::new("< Prev")).clicked() {
                self.find(false);
            }
            if ui.add_enabled(!busy, egui::Button::new("Next >")).clicked() {
                self.find(true);
            }
            if busy {
                ui.spinner();
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("Raw data").strong().size(15.0));
            ui.separator();
            ui.label("Go to");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.jump)
                    .desired_width(160.0)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("0x1000"),
            );
            ui.checkbox(&mut self.jump_physical, "is a physical address");
            if ui.button("Go").clicked()
                || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
            {
                match hex::parse_number(&self.jump) {
                    Some(n) => {
                        let target = if self.jump_physical {
                            img.offset_of(n)
                        } else {
                            (n < img.len()).then_some(n)
                        };
                        match target {
                            Some(t) => {
                                self.cursor = t;
                                self.highlight = None;
                                self.scroll_to = Some(t);
                                self.message.clear();
                            }
                            None => self.message = "That address is not in this image.".into(),
                        }
                    }
                    None => self.message = "Type a number, for example 0x1000.".into(),
                }
            }
        });
        ui.horizontal(|ui| {
            let selected = BUILT_IN
                .get(self.signature)
                .map(|s| s.name)
                .unwrap_or("my bytes");
            egui::ComboBox::from_label("signature")
                .selected_text(selected)
                .show_ui(ui, |ui| {
                    for (i, s) in BUILT_IN.iter().enumerate() {
                        ui.selectable_value(&mut self.signature, i, s.name);
                    }
                    ui.selectable_value(&mut self.signature, BUILT_IN.len(), "my bytes");
                });
            if self.signature == BUILT_IN.len() {
                ui.label("hex");
                ui.add(
                    egui::TextEdit::singleline(&mut self.custom)
                        .desired_width(160.0)
                        .font(egui::TextStyle::Monospace),
                );
            }
            for (label, step) in [
                ("< header", Step::PrevHeader),
                ("header >", Step::NextHeader),
                ("< footer", Step::PrevFooter),
                ("footer >", Step::NextFooter),
            ] {
                if ui.button(label).clicked() {
                    self.step(step);
                }
            }
        });
        let windows = hex::window_count(img.len());
        self.hex_window = self.hex_window.min(windows - 1);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(self.hex_window > 0, egui::Button::new("< Prev 64 KiB"))
                .clicked()
            {
                self.scroll_to = Some((self.hex_window - 1) * hex::WINDOW_BYTES);
            }
            if ui
                .add_enabled(
                    self.hex_window + 1 < windows,
                    egui::Button::new("Next 64 KiB >"),
                )
                .clicked()
            {
                self.scroll_to = Some((self.hex_window + 1) * hex::WINDOW_BYTES);
            }
            let mut w = self.hex_window;
            ui.spacing_mut().slider_width = 260.0;
            if ui
                .add(egui::Slider::new(&mut w, 0..=windows - 1).show_value(false))
                .on_hover_text("Position in the whole file")
                .changed()
            {
                self.scroll_to = Some(w * hex::WINDOW_BYTES);
            }
            let first = self.hex_window * hex::WINDOW_BYTES;
            ui.label(
                RichText::new(format!(
                    "{first:#x}..{:#x} of {:#x}",
                    (first + hex::WINDOW_BYTES).min(img.len()),
                    img.len()
                ))
                .monospace(),
            );
            if !img.ranges.is_empty() {
                egui::ComboBox::from_id_salt("hex_lime_range")
                    .selected_text("LiME range")
                    .show_ui(ui, |ui| {
                        for (i, r) in img.ranges.iter().enumerate() {
                            let text = format!("#{i}  {:#x}-{:#x}", r.start, r.end);
                            if ui.selectable_label(false, text).clicked() {
                                self.cursor = r.data_offset;
                                self.scroll_to = Some(r.data_offset);
                            }
                        }
                    });
            }
        });

        let physical = img.physical_of(self.cursor);
        let owner = physical.and_then(|p| self.bundle.as_ref().and_then(|b| b.page_run_at(p)));
        egui::Frame::new()
            .fill(ui.visuals().faint_bg_color)
            .corner_radius(4.0)
            .inner_margin(6.0)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("File offset {:#x}", self.cursor)).monospace());
                    ui.separator();
                    ui.label(
                        RichText::new(format!(
                            "Physical {}",
                            physical
                                .map(|p| format!("{p:#x}"))
                                .unwrap_or_else(|| "none (header, gap or raw file)".into())
                        ))
                        .monospace(),
                    );
                    ui.separator();
                    match &owner {
                        Some(run) => {
                            ui.label(
                                RichText::new(&run.memory_label)
                                    .color(label_colour(&run.memory_label))
                                    .strong(),
                            );
                            ui.label(format!("{} {}", run.class, run.detail));
                        }
                        None => {
                            ui.label(RichText::new("not in the bundle's RAM map").color(MUTED));
                        }
                    }
                    let here: Vec<i64> = physical
                        .map(|p| {
                            let page = p & !0xfff;
                            self.rows
                                .iter()
                                .filter(|r| {
                                    r.finding
                                        .physical_address
                                        .is_some_and(|a| a & !0xfff == page)
                                })
                                .map(|r| r.finding.id)
                                .take(5)
                                .collect()
                        })
                        .unwrap_or_default();
                    if !here.is_empty() {
                        ui.separator();
                        ui.label(format!(
                            "findings on this page: {}",
                            here.iter()
                                .map(|i| format!("#{i}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        ));
                    }
                });
            });
        self.export_region_row(ui, &img);
        if let Some((at, line)) = &self.where_line {
            if self.highlight == Some(*at) {
                ui.label(
                    RichText::new(format!(
                        "Offset {:#x} ({}), {} bytes. {line}",
                        at.0, at.0, at.1
                    ))
                    .color(ACCENT),
                );
            }
        }
        ui.separator();

        let data = img.bytes();
        // Live Data Inspector for bytes at the current cursor offset
        let cur = (self.cursor as usize).min(data.len());
        let slice = &data[cur..data.len().min(cur + 64)];
        let insp = hex::inspect_bytes(slice);
        egui::Frame::new()
            .fill(theme::SURFACE)
            .stroke(Stroke::new(1.0, theme::BORDER))
            .corner_radius(4.0)
            .inner_margin(egui::Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Data inspector")
                            .strong()
                            .color(theme::ACCENT),
                    );
                    if let Some(v) = insp.u8_val {
                        ui.label(RichText::new(format!("u8: {v} (0x{v:02x})")).monospace());
                    }
                    if let Some(v) = insp.u16_le {
                        ui.label(RichText::new(format!("u16le: {v}")).monospace());
                    }
                    if let Some(v) = insp.u32_le {
                        ui.label(RichText::new(format!("u32le: {v}")).monospace());
                    }
                    if let Some(v) = insp.u64_le {
                        ui.label(RichText::new(format!("u64le: {v}")).monospace());
                    }
                    if let Some(ts) = &insp.unix_time {
                        theme::pill(ui, ts, theme::OK);
                    }
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("UTF-8: {}", insp.utf8_preview))
                            .monospace()
                            .size(11.5),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!("UTF-16LE: {}", insp.utf16le_preview))
                            .monospace()
                            .size(11.5),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!("GSM-7: {}", insp.gsm7_preview))
                            .monospace()
                            .size(11.5),
                    );
                });
            });
        ui.separator();
        let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
        let mut area = egui::ScrollArea::vertical().auto_shrink([false, false]);
        if let Some(at) = self.scroll_to.take() {
            self.hex_window = hex::window_of(at).min(windows - 1);
            let target = (at / ROW - self.hex_window * hex::WINDOW_ROWS).saturating_sub(4);
            area = area
                .vertical_scroll_offset(target as f32 * (row_height + ui.spacing().item_spacing.y));
        }
        let first = self.hex_window * hex::WINDOW_BYTES;
        let rows = ((first + hex::WINDOW_BYTES).min(img.len()) - first).div_ceil(ROW) as usize;
        let cursor_row = self.cursor / ROW;
        let mono = egui::TextStyle::Monospace.resolve(ui.style());
        let normal = ui.visuals().text_color();
        let hl = self.highlight;
        area.show_rows(ui, row_height, rows, |ui, range| {
            for r in range {
                let start = first + r as u64 * ROW;
                let end = (start + ROW).min(img.len());
                let bytes = &data[start as usize..end as usize];
                let job = hex_job(
                    start,
                    bytes,
                    hl,
                    start / ROW == cursor_row,
                    &mono,
                    normal,
                    img.physical_of(start).is_none(),
                );
                if ui
                    .add(egui::Label::new(job).sense(Sense::click()))
                    .clicked()
                {
                    self.cursor = start;
                }
            }
        });
    }
}

/// One hex row with the highlighted bytes coloured and the cursor row underlined.
fn hex_job(
    offset: u64,
    bytes: &[u8],
    hl: Option<(u64, u64)>,
    cursor: bool,
    font: &egui::FontId,
    normal: Color32,
    unmapped: bool,
) -> egui::text::LayoutJob {
    use egui::text::{LayoutJob, TextFormat};
    let mut job = LayoutJob::default();
    let base = TextFormat {
        font_id: font.clone(),
        color: if unmapped { MUTED } else { normal },
        underline: if cursor {
            Stroke::new(1.0, ACCENT)
        } else {
            Stroke::NONE
        },
        ..Default::default()
    };
    let hi = TextFormat {
        background: WARN.gamma_multiply(0.7),
        color: Color32::BLACK,
        ..base.clone()
    };
    let addr = TextFormat {
        color: ACCENT,
        ..base.clone()
    };
    // The highlight comes from a finding's offset and length in the bundle: no overflow.
    let in_hl = |i: usize| {
        let at = offset.saturating_add(i as u64);
        hl.is_some_and(|(s, l)| at >= s && at < s.saturating_add(l))
    };
    job.append(&format!("{offset:012x}  "), 0.0, addr);
    for i in 0..ROW as usize {
        if i == 8 {
            job.append(" ", 0.0, base.clone());
        }
        match bytes.get(i) {
            Some(b) => {
                job.append(
                    &format!("{b:02x}"),
                    0.0,
                    if in_hl(i) { hi.clone() } else { base.clone() },
                );
                job.append(" ", 0.0, base.clone());
            }
            None => job.append("   ", 0.0, base.clone()),
        }
    }
    job.append(" |", 0.0, base.clone());
    for (i, &b) in bytes.iter().enumerate() {
        let c = if (0x20..0x7f).contains(&b) {
            b as char
        } else {
            '.'
        };
        job.append(
            &c.to_string(),
            0.0,
            if in_hl(i) { hi.clone() } else { base.clone() },
        );
    }
    job.append("|", 0.0, base);
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_highlight_that_runs_past_the_end_of_the_address_space_does_not_overflow() {
        let font = egui::FontId::default();
        let hl = Some((8, u64::MAX));
        let job = hex_job(0, &[0u8; 16], hl, false, &font, Color32::WHITE, false);
        let lit = job
            .sections
            .iter()
            .filter(|s| s.format.background != Color32::TRANSPARENT)
            .map(|s| job.text[s.byte_range.start.0..s.byte_range.end.0].len())
            .sum::<usize>();
        // Bytes 8 to 15: two hex characters each, then one character of text each.
        assert_eq!(lit, 24);
    }
}
