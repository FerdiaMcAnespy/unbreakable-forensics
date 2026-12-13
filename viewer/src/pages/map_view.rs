//! The Map page.

use crate::app::*;

impl App {
    /// The Map view: every location candidate as a pin, one shape and colour per
    /// kind of record, with the selected pin's details and a Google Maps link.
    /// Clicking a pin also selects the finding, so the details pane shows its record.
    pub(in crate::app) fn map_view(&mut self, ui: &mut egui::Ui) {
        let points = match self.bundle.as_ref() {
            Some(bundle) => bundle.locations(),
            None => {
                ui.label("Open a bundle to see its map.");
                return;
            }
        };
        ui.horizontal(|ui| {
            ui.label(RichText::new("MAP").strong().size(15.0));
            ui.label(RichText::new("Location candidates only.").color(MUTED));
        });
        ui.label(RichText::new(
            "A pin is a position in a known layout in RAM: it does not prove the phone was at that place, or when. Times are UTC when the record holds one.",
        ).color(MUTED));
        if points.is_empty() {
            ui.label(
                "No location candidates in this bundle. Run the location step on the RAM image first (or tick it in the window's processing choices).",
            );
            return;
        }
        let shown: Vec<&map::MapPoint> = points
            .iter()
            .filter(|point| !self.map_hidden.contains(&point.kind))
            .collect();
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for point in &points {
            *counts.entry(point.kind.as_str()).or_default() += 1;
        }
        ui.vertical(|ui| {
            for (kind, count) in &counts {
                let mut on = !self.map_hidden.contains(*kind);
                let label = format!("{} ({})", map::label_for(kind), count);
                let text = RichText::new(label).color(map::colour_for(kind));
                if ui.checkbox(&mut on, text).changed() {
                    if on {
                        self.map_hidden.remove(*kind);
                    } else {
                        self.map_hidden.insert((*kind).to_string());
                        if self
                            .map_selected
                            .is_some_and(|id| points.iter().any(|p| p.id == id && p.kind == *kind))
                        {
                            self.map_selected = None;
                        }
                    }
                }
            }
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if ui.button("Write a street map page and open it").clicked() {
                let path =
                    std::path::Path::new(&self.bundle_path).with_file_name("viewer-map.html");
                match std::fs::write(&path, map::street_map_html(&points)) {
                    Ok(()) => {
                        self.message = format!("Street map page written: {}", path.display());
                        let url = format!("file:///{}", path.display()).replace('\\', "/");
                        ui.ctx().open_url(egui::OpenUrl::new_tab(url));
                    }
                    Err(error) => {
                        self.message = format!("cannot write the street map page: {error}");
                    }
                }
            }
        });
        ui.label(RichText::new(
            "The button writes viewer-map.html beside the bundle and opens it in your browser. The page loads map pictures from OpenStreetMap, which sends the area to OpenStreetMap; nothing is loaded until you open it.",
        ).color(MUTED));
        // The selected pin's details sit above the map, where they are always visible.
        let picked = shown
            .iter()
            .find(|point| Some(point.id) == self.map_selected)
            .copied();
        if let Some(point) = picked {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(map::label_for(&point.kind))
                        .strong()
                        .color(map::colour_for(&point.kind)),
                );
                ui.label(format!(
                    "latitude {:.6}, longitude {:.6}",
                    point.latitude, point.longitude
                ));
            });
            ui.horizontal(|ui| {
                if !point.provider.is_empty() {
                    ui.label(format!("Provider: {}", point.provider));
                }
                if !point.time_utc.is_empty() {
                    ui.label(format!("Time (UTC): {}", point.time_utc));
                }
                ui.label(format!(
                    "Held in: {}",
                    if point.memory_label.is_empty() {
                        "unknown"
                    } else {
                        &point.memory_label
                    }
                ));
                if let Some(address) = point.physical_address {
                    ui.label(format!("Physical address: {address:#x}"));
                }
            });
            ui.horizontal(|ui| {
                ui.hyperlink_to(
                    "Open in Google Maps",
                    map::google_maps_url(point.latitude, point.longitude),
                );
            });
            ui.label(RichText::new(
                "The link opens Google Maps in your browser at the candidate's coordinates; nothing about the case is sent beyond opening the page.",
            ).color(MUTED));
        } else {
            ui.add_space(6.0);
            ui.label(
                RichText::new("Click a pin to see its record and its Google Maps link.")
                    .color(MUTED),
            );
        }
        ui.add_space(4.0);
        let size = ui.available_size();
        let (response, painter) = ui.allocate_painter(size, Sense::click());
        let rect = response.rect.shrink(8.0);
        painter.rect_stroke(
            rect,
            4.0,
            Stroke::new(1.0, MUTED),
            egui::StrokeKind::Outside,
        );
        // Pins are projected inside a further margin so none sits on the border.
        let plot = rect.shrink(14.0);
        let mut positions = Vec::with_capacity(shown.len());
        for point in &shown {
            let position = map::project(point.latitude, point.longitude, &points, plot);
            positions.push(position);
        }
        for (point, position) in shown.iter().zip(&positions) {
            map::draw_pin(
                &painter,
                *position,
                map::shape_for(&point.kind),
                map::colour_for(&point.kind),
                Stroke::new(1.0, Color32::BLACK),
                6.0,
            );
        }
        let selected = shown
            .iter()
            .zip(&positions)
            .find(|(point, _)| Some(point.id) == self.map_selected);
        if let Some((_, position)) = selected {
            painter.circle_stroke(*position, 12.0, Stroke::new(2.0, ACCENT));
        }
        if response.clicked() {
            if let Some(click) = response.interact_pointer_pos() {
                let mut best: Option<(f32, i64)> = None;
                for (point, position) in shown.iter().zip(&positions) {
                    let distance = position.distance(click);
                    if distance <= 14.0 && best.is_none_or(|(found, _)| distance < found) {
                        best = Some((distance, point.id));
                    }
                }
                self.map_selected = best.map(|(_, id)| id);
                if let Some(id) = self.map_selected {
                    if let Some(i) = self.rows.iter().position(|r| r.finding.id == id) {
                        self.select_finding(i);
                    }
                }
            }
        }
        if let Some((_, position)) = selected {
            let near = response.hovered()
                && response
                    .interact_pointer_pos()
                    .is_some_and(|pos| pos.distance(*position) <= 14.0);
            response.on_hover_cursor(if near {
                egui::CursorIcon::PointingHand
            } else {
                egui::CursorIcon::Default
            });
        }
    }
}
