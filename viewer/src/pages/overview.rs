//! The Overview page.

use crate::app::*;

impl App {
    pub(in crate::app) fn overview(&mut self, ui: &mut egui::Ui) {
        let Some(b) = &self.bundle else {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                ui.heading("Unbreakable Forensics evidence viewer");
                ui.label("Open a viewer bundle (viewer.sqlite, made by `unbreakableforensics bundle`) and its RAM image.");
                ui.label("You can also drop either file on this window.");
            });
            return;
        };
        let meta = b.meta.clone();
        ui.heading(format!(
            "Run folder: {}",
            meta.get("run_folder").cloned().unwrap_or_default()
        ));
        ui.label(
            RichText::new(format!(
                "Bundle made by {} at {}",
                meta.get("tool").cloned().unwrap_or_default(),
                meta.get("created_utc").cloned().unwrap_or_default()
            ))
            .color(MUTED),
        );
        if let Some(lines) = model::read_first_lines(&meta) {
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new("Read this first").strong());
                for line in lines {
                    ui.label(RichText::new(line).color(WARN));
                }
            });
        }
        for line in model::host_guard_lines(&meta) {
            ui.label(RichText::new(line).color(WARN));
        }
        let repeated = model::repeated_files_lines(&meta);
        if !repeated.is_empty() {
            ui.label(
                RichText::new(
                    "Some candidate files are in more than one folder of the run. This bundle holds \
                     every copy; the run report reads at most one, from the folder its processing \
                     record names, so the two can differ.",
                )
                .color(WARN),
            );
            for line in &repeated {
                ui.label(RichText::new(line.as_str()).color(WARN));
            }
        }
        ui.add_space(6.0);

        // Integrity first, as a report would.
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Integrity").strong());
            let (text, col) = match &self.bundle_check {
                Some(Ok(HashCheck::Matches)) => (
                    "Bundle SHA-256 matches viewer.sqlite.sha256.".to_string(),
                    GOOD,
                ),
                Some(Ok(HashCheck::Differs { recorded, actual })) => (
                    format!("Bundle SHA-256 {actual} does not match the recorded {recorded}."),
                    BAD,
                ),
                Some(Ok(HashCheck::NoRecord)) => (
                    "No viewer.sqlite.sha256 beside the bundle.".to_string(),
                    WARN,
                ),
                Some(Err(e)) => (format!("Bundle hash not checked: {e}"), WARN),
                None => (String::new(), MUTED),
            };
            ui.label(RichText::new(text).color(col));
            for line in b.not_read_lines() {
                ui.label(RichText::new(line).color(WARN));
            }
            let h = self
                .image_hash
                .lock()
                .map(|s| s.clone())
                .unwrap_or_default();
            let expected = meta.get("image_sha256").cloned().unwrap_or_default();
            match (&self.image, h.result) {
                (None, _) => {
                    ui.label(
                        RichText::new("No image open: raw data, search and byte previews need it.")
                            .color(WARN),
                    );
                }
                (Some(_), None) => {
                    let part = if h.total > 0 {
                        h.done as f32 / h.total as f32
                    } else {
                        0.0
                    };
                    ui.add(egui::ProgressBar::new(part).text("hashing the image"));
                    ui.ctx().request_repaint();
                }
                (Some(_), Some(Ok(sum))) => {
                    ui.label(RichText::new(format!("Image SHA-256 {sum}")).monospace());
                    if expected.is_empty() {
                        ui.label(
                            RichText::new(
                                "The bundle records no single image hash to compare with.",
                            )
                            .color(WARN),
                        );
                    } else if expected == sum {
                        ui.label(
                            RichText::new("Matches the image hash recorded in the bundle.")
                                .color(GOOD),
                        );
                    } else {
                        ui.label(
                            RichText::new(format!(
                                "The bundle records {expected}: this is a different image."
                            ))
                            .color(BAD),
                        );
                    }
                }
                (Some(_), Some(Err(e))) => {
                    ui.label(RichText::new(format!("Image not hashed: {e}")).color(WARN));
                }
            }
        });

        ui.add_space(8.0);
        ui.label(RichText::new("Findings by category").strong());
        let counts = model::count_by(&self.rows, |r| r.category);
        let mut clicked = None;
        let present: Vec<(Category, usize)> = CATEGORIES
            .iter()
            .filter_map(|c| counts.get(c).map(|n| (*c, *n)))
            .filter(|(_, n)| *n > 0)
            .collect();
        let tile_w = 190.0;
        let per_row = ((ui.available_width() / (tile_w + 8.0)).floor() as usize).max(1);
        for chunk in present.chunks(per_row) {
            ui.horizontal(|ui| {
                for (c, n) in chunk {
                    let resp = egui::Frame::new()
                        .fill(ui.visuals().faint_bg_color)
                        .stroke(Stroke::new(1.0, rgb(c.colour())))
                        .corner_radius(6.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.set_width(tile_w - 20.0);
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(n.to_string())
                                        .size(22.0)
                                        .strong()
                                        .color(rgb(c.colour())),
                                );
                                ui.add(egui::Label::new(c.name()).truncate());
                            });
                        })
                        .response
                        .interact(Sense::click())
                        .on_hover_text("Show these in Findings");
                    if resp.clicked() {
                        clicked = Some(*c);
                    }
                }
            });
        }
        if let Some(c) = clicked {
            self.filter = Filter {
                categories: vec![c],
                ..Filter::default()
            };
            self.dirty = true;
            self.view = View::Findings;
        }
        if counts.is_empty() {
            ui.label(RichText::new("This bundle holds no findings.").color(MUTED));
        }

        if !self.links.is_empty() || !self.phone_records.is_empty() {
            ui.add_space(8.0);
            ui.label(RichText::new("RAM and phone storage").strong());
            let c = phone::status_counts(&self.links);
            let mut go = None;
            ui.horizontal(|ui| {
                let tiles = [
                    (
                        format!("{}", self.phone_records.len()),
                        "Phone records".to_string(),
                        MUTED,
                        None,
                    ),
                    (
                        c[0].to_string(),
                        "In RAM and on storage".to_string(),
                        GOOD,
                        Some(1),
                    ),
                    (c[1].to_string(), "In RAM only".to_string(), WARN, Some(2)),
                    (
                        c[2].to_string(),
                        "On storage only".to_string(),
                        MUTED,
                        Some(3),
                    ),
                ];
                for (n, name, col, status) in tiles {
                    let resp = egui::Frame::new()
                        .fill(ui.visuals().faint_bg_color)
                        .stroke(Stroke::new(1.0, col))
                        .corner_radius(6.0)
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.set_width(170.0);
                            ui.vertical(|ui| {
                                ui.label(RichText::new(n).size(22.0).strong().color(col));
                                ui.add(egui::Label::new(name).truncate());
                            });
                        })
                        .response
                        .interact(Sense::click())
                        .on_hover_text("Show these");
                    if resp.clicked() {
                        go = Some(status);
                    }
                }
            });
            match go {
                Some(None) => self.view = View::Phone,
                Some(Some(s)) => {
                    self.link_status = s;
                    self.view = View::Linked;
                }
                None => {}
            }
            ui.label(
                RichText::new(format!(
                    "Phone run {}: \"in RAM only\" is a lead to check, not a finding that anything was deleted.",
                    meta.get("phone_run_folder").cloned().unwrap_or_default()
                ))
                .color(MUTED),
            );
            if ufviewer::launch::can_rebuild(Path::new(self.bundle_path.trim()))
                && ui.button("Rebuild phone in emulator...").clicked()
            {
                self.view = View::Rebuild;
            }
        }

        ui.add_space(8.0);
        ui.columns(2, |cols| {
            cols[0].label(RichText::new("Where in memory").strong());
            let labels = model::count_by(&self.rows, |r| r.finding.memory_label.clone());
            let total = self.rows.len().max(1) as f32;
            for (l, n) in &labels {
                let ui = &mut cols[0];
                ui.horizontal(|ui| {
                    ui.add_sized([140.0, 18.0], egui::Label::new(or_dash(l)));
                    let (rect, _) = ui.allocate_exact_size(Vec2::new(180.0, 12.0), Sense::hover());
                    ui.painter()
                        .rect_filled(rect, 2.0, ui.visuals().extreme_bg_color);
                    let mut fill = rect;
                    fill.set_width(rect.width() * (*n as f32 / total));
                    ui.painter().rect_filled(fill, 2.0, label_colour(l));
                    ui.label(n.to_string());
                });
            }
            cols[1].label(RichText::new("Temporary data").strong());
            for (t, n) in model::count_by(&self.rows, |r| r.finding.temporary.clone()) {
                cols[1].label(format!(
                    "{}: {n}",
                    if t.is_empty() { "(not recorded)" } else { &t }
                ));
            }
            cols[1].add_space(6.0);
            cols[1].label(RichText::new("Recovered structure").strong());
            cols[1].label(format!(
                "{} processes, {} mappings, {} page runs",
                self.processes.len(),
                self.regions.len(),
                self.runs.len()
            ));
            cols[1].label(format!(
                "{} source files, {} tagged",
                self.sources.len(),
                self.tags.len()
            ));
        });

        if let Some(img) = &self.image {
            ui.add_space(8.0);
            ui.label(RichText::new("Image").strong());
            ui.label(format!(
                "{} ({} bytes), {}",
                size_text(img.len()),
                img.len(),
                if img.format == Format::Lime {
                    format!("LiME, {} ranges", img.ranges.len())
                } else {
                    "raw file (no physical addresses)".to_string()
                }
            ));
            for w in &img.warnings {
                ui.label(RichText::new(format!("Warning: {w}")).color(WARN));
            }
        }
        ui.add_space(10.0);
        ui.label(
            RichText::new(
                "Every row is a candidate the Python tool found and recorded; this viewer adds no interpretation. Keyboard \
                 text is raw text in the order it sits in memory, not a decoded typing history.",
            )
            .small()
            .color(MUTED),
        );
    }
}
