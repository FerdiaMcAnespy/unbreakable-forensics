//! The Timeline page.

use crate::app::*;

impl App {
    pub(in crate::app) fn timeline(&mut self, ui: &mut egui::Ui) {
        if self.bundle.is_none() {
            ui.label("Open a bundle to see its timeline.");
            return;
        }
        let days = self.view_cache.per_day();
        ui.horizontal(|ui| {
            ui.label(RichText::new("Timeline").strong().size(15.0));
            ui.label(RichText::new("Only findings whose own record holds a time (SMS PDU timestamps). Times are shown in UTC.").color(MUTED));
        });
        if days.is_empty() {
            ui.label("No finding in this bundle records a time.");
            return;
        }
        let max = days.iter().map(|d| d.1).max().unwrap_or(1) as f32;
        let (first, last) = (days[0].0, days[days.len() - 1].0);
        let span = (last - first + 1) as f32;
        let (rect, resp) =
            ui.allocate_exact_size(Vec2::new(ui.available_width(), 120.0), Sense::click());
        let p = ui.painter_at(rect);
        p.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);
        let plot = rect.shrink2(Vec2::new(10.0, 18.0));
        let bar_w = (plot.width() / span).max(2.0);
        for (d, n) in days.iter() {
            let x = plot.left() + (d - first) as f32 / span * plot.width();
            let h = plot.height() * (*n as f32 / max);
            // The chosen day in the strongest text colour: the warning orange was too close to the bronze.
            let col = if self.filter.day == Some(*d) {
                ui.visuals().strong_text_color()
            } else {
                ACCENT
            };
            p.rect_filled(
                egui::Rect::from_min_max(
                    egui::pos2(x, plot.bottom() - h),
                    egui::pos2(x + bar_w - 1.0, plot.bottom()),
                ),
                1.0,
                col,
            );
        }
        let font = egui::FontId::proportional(11.0);
        p.text(
            rect.left_bottom() + Vec2::new(10.0, -4.0),
            egui::Align2::LEFT_BOTTOM,
            model::format_day(first),
            font.clone(),
            MUTED,
        );
        p.text(
            rect.right_bottom() + Vec2::new(-10.0, -4.0),
            egui::Align2::RIGHT_BOTTOM,
            model::format_day(last),
            font.clone(),
            MUTED,
        );
        p.text(
            rect.left_top() + Vec2::new(10.0, 4.0),
            egui::Align2::LEFT_TOP,
            format!("most in one day: {max}"),
            font,
            MUTED,
        );
        if let Some(pos) = resp.interact_pointer_pos() {
            if resp.clicked() {
                let d = first + ((pos.x - plot.left()) / plot.width() * span).floor() as i64;
                if days.iter().any(|x| x.0 == d) {
                    self.filter.day = if self.filter.day == Some(d) {
                        None
                    } else {
                        Some(d)
                    };
                    self.dirty = true;
                }
            }
        }
        if let Some(hover) = resp.hover_pos() {
            let d = first + ((hover.x - plot.left()) / plot.width() * span).floor() as i64;
            if let Some((_, n)) = days.iter().find(|x| x.0 == d) {
                resp.on_hover_text(format!(
                    "{}: {n} findings (click to filter)",
                    model::format_day(d)
                ));
            }
        }
        ui.horizontal(|ui| {
            if let Some(d) = self.filter.day {
                ui.label(RichText::new(format!("Showing {}", model::format_day(d))).color(WARN));
                if ui.small_button("All days").clicked() {
                    self.filter.day = None;
                    self.dirty = true;
                }
            }
        });
        ui.label(
            RichText::new(
                "First column: the bar's colour is the category; S = suggested as key evidence by the \
                 automatic rules; a coloured letter = a tag of mine (hover for its name).",
            )
            .color(MUTED),
        );
        let mut order: Vec<usize> = self
            .order
            .iter()
            .copied()
            .filter(|&i| self.rows[i].when.is_some())
            .collect();
        order.sort_by_key(|&i| (self.rows[i].when, self.rows[i].finding.id));
        self.findings_table(ui, &order, "timeline", false);
    }
}
