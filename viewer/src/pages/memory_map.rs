//! The Memory map page.

use crate::app::*;

impl App {
    pub(in crate::app) fn memory_map(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see its RAM map.");
            return;
        }
        if self.runs.is_empty() {
            ui.label("This run has no RAM map (page-runs.csv), so no page can be labelled.");
            return;
        }
        ui.label(RichText::new("Memory map").strong().size(15.0));
        ui.horizontal(|ui| {
            for (i, t) in ["Page runs", "Where the memory went", "Page explorer"]
                .into_iter()
                .enumerate()
            {
                ui.selectable_value(&mut self.mem.tab, i, t);
            }
        });
        if self.mem.tab > 0 {
            let image = self.image.clone();
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    if self.mem.tab == 1 {
                        ufviewer::pageview::where_ui(ui, &mut self.mem, &self.runs, &self.rows);
                    } else {
                        ufviewer::pageview::explorer_ui(
                            ui,
                            &mut self.mem,
                            &self.runs,
                            &self.rows,
                            image.as_deref(),
                            &class_colour,
                        );
                    }
                });
            return;
        }
        ui.label(RichText::new("Each bar is one physical memory range; colour shows what the RAM map says each page held.").color(MUTED));

        // Totals by class and by label.
        let mut by_class: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_label: BTreeMap<String, u64> = BTreeMap::new();
        for r in &self.runs {
            let n = r.end.saturating_sub(r.first);
            *by_class.entry(r.class.clone()).or_insert(0) += n;
            *by_label.entry(r.memory_label.clone()).or_insert(0) += n;
        }
        ui.horizontal_wrapped(|ui| {
            for (c, n) in &by_class {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(12.0, 12.0), Sense::hover());
                ui.painter().rect_filled(rect, 2.0, class_colour(c));
                ui.label(format!("{c} {}", size_text(*n)));
                ui.add_space(8.0);
            }
        });
        ui.horizontal_wrapped(|ui| {
            for (l, n) in &by_label {
                ui.label(
                    RichText::new(format!("{}: {}", or_dash(l), size_text(*n)))
                        .color(label_colour(l)),
                );
                ui.add_space(8.0);
            }
        });
        ui.add_space(4.0);

        // One bar per span of physical addresses: LiME ranges when the image is open, else the runs' own extent.
        let spans: Vec<(u64, u64)> = match &self.image {
            Some(img) if img.format == Format::Lime => {
                img.ranges.iter().map(|r| (r.start, r.end + 1)).collect()
            }
            _ => vec![(
                self.runs.first().map(|r| r.first).unwrap_or(0),
                self.runs.iter().map(|r| r.end).max().unwrap_or(0),
            )],
        };
        let mut clicked_run = None;
        for (si, (lo, hi)) in spans.iter().enumerate() {
            let width = ui.available_width();
            ui.label(
                RichText::new(format!("{lo:#x} .. {hi:#x} ({})", size_text(hi - lo)))
                    .small()
                    .color(MUTED),
            );
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(width, 26.0), Sense::click());
            let p = ui.painter_at(rect);
            p.rect_filled(rect, 2.0, Color32::from_rgb(30, 30, 32));
            let scale = rect.width() as f64 / (hi - lo).max(1) as f64;
            let first_run = self.runs.partition_point(|r| r.end <= *lo);
            for r in self.runs[first_run..].iter().take_while(|r| r.first < *hi) {
                let a = r.first.max(*lo);
                let b = r.end.min(*hi);
                let x0 = rect.left() + ((a - lo) as f64 * scale) as f32;
                let x1 = (rect.left() + ((b - lo) as f64 * scale) as f32).max(x0 + 0.5);
                p.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(x0, rect.top()),
                        egui::pos2(x1, rect.bottom()),
                    ),
                    0.0,
                    class_colour(&r.class),
                );
            }
            // Findings as ticks above the bar.
            for row in &self.rows {
                if let Some(pa) = row.finding.physical_address {
                    if *lo <= pa && pa < *hi {
                        let x = rect.left() + ((pa - lo) as f64 * scale) as f32;
                        p.line_segment(
                            [egui::pos2(x, rect.top()), egui::pos2(x, rect.top() + 6.0)],
                            Stroke::new(1.0, Color32::WHITE),
                        );
                    }
                }
            }
            if let Some(pos) = resp.hover_pos() {
                let addr = lo + ((pos.x - rect.left()) as f64 / scale) as u64;
                let found = self.runs.partition_point(|r| r.end <= addr);
                let tip = match self.runs.get(found).filter(|r| r.first <= addr) {
                    Some(r) => format!("{addr:#x}: {} ({}) {}", r.memory_label, r.class, r.detail),
                    None => format!("{addr:#x}: not in the RAM map"),
                };
                if resp.clicked() {
                    clicked_run = self
                        .runs
                        .get(found)
                        .filter(|r| r.first <= addr)
                        .map(|_| found);
                }
                resp.on_hover_text(tip);
            }
            let _ = si;
        }
        if let Some(i) = clicked_run {
            self.selection = Selection::Run(i);
        }

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new(format!("Page runs: {}", self.runs.len())).strong());
            ui.add(
                egui::TextEdit::singleline(&mut self.run_filter)
                    .hint_text("filter: class, label or owner")
                    .desired_width(240.0),
            );
        });
        let needle = self.run_filter.to_lowercase();
        let idx: Vec<usize> = (0..self.runs.len())
            .filter(|&i| {
                let r = &self.runs[i];
                needle.is_empty()
                    || r.class.to_lowercase().contains(&needle)
                    || r.memory_label.to_lowercase().contains(&needle)
                    || r.detail.to_lowercase().contains(&needle)
            })
            .collect();
        let text_h = egui::TextStyle::Body.resolve(ui.style()).size + 6.0;
        let selected = match self.selection {
            Selection::Run(i) => Some(i),
            _ => None,
        };
        let mut clicked = None;
        TableBuilder::new(ui)
            .id_salt("runs")
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .column(TCol::initial(150.0))
            .column(TCol::initial(150.0))
            .column(TCol::initial(90.0))
            .column(TCol::initial(120.0))
            .column(TCol::initial(120.0))
            .column(TCol::remainder().clip(true))
            .header(text_h, |mut h| {
                for t in [
                    "First physical",
                    "End",
                    "Size",
                    "Class",
                    "Memory",
                    "Owner or detail",
                ] {
                    h.col(|ui| {
                        ui.strong(t);
                    });
                }
            })
            .body(|body| {
                body.rows(text_h, idx.len(), |mut row| {
                    let i = idx[row.index()];
                    let r = &self.runs[i];
                    row.set_selected(selected == Some(i));
                    row.col(|ui| {
                        ui.monospace(format!("{:#x}", r.first));
                    });
                    row.col(|ui| {
                        ui.monospace(format!("{:#x}", r.end));
                    });
                    row.col(|ui| {
                        ui.label(size_text(r.end.saturating_sub(r.first)));
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(&r.class).color(class_colour(&r.class)));
                    });
                    row.col(|ui| {
                        ui.label(
                            RichText::new(&r.memory_label).color(label_colour(&r.memory_label)),
                        );
                    });
                    row.col(|ui| {
                        ui.add(egui::Label::new(&r.detail).truncate());
                    });
                    if row.response().clicked() {
                        clicked = Some(i);
                    }
                });
            });
        if let Some(i) = clicked {
            self.selection = Selection::Run(i);
        }
    }
}
