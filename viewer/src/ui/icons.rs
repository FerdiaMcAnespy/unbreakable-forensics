//! Crisp 14x14 vector mini-icons drawn with egui::Painter (no font-glyph dependency).

use eframe::egui::{self, Color32, Pos2, Rect, Sense, Stroke, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Ram,
    Phone,
    Combined,
    Wifi,
    Bluetooth,
    Sms,
    Image,
    Map,
    Process,
    Shield,
    Timeline,
    Search,
    Hex,
    Key,
}

/// Paint a 14x14 vector icon inline and return its response.
pub fn paint(ui: &mut egui::Ui, icon: Icon, colour: Color32) -> egui::Response {
    let size = Vec2::splat(14.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    let s = Stroke::new(1.3, colour);
    let c = rect.center();
    let l = rect.left();
    let r = rect.right();
    let t = rect.top();
    let b = rect.bottom();

    match icon {
        Icon::Ram => {
            let body = Rect::from_min_max(Pos2::new(l + 1.5, t + 3.5), Pos2::new(r - 1.5, b - 3.5));
            p.rect_stroke(body, 1.5, s, egui::StrokeKind::Middle);
            for dx in [-3.0, 0.0, 3.0] {
                p.line_segment(
                    [Pos2::new(c.x + dx, b - 3.5), Pos2::new(c.x + dx, b - 1.0)],
                    s,
                );
            }
        }
        Icon::Phone => {
            let body = Rect::from_min_max(Pos2::new(l + 3.0, t + 1.0), Pos2::new(r - 3.0, b - 1.0));
            p.rect_stroke(body, 2.0, s, egui::StrokeKind::Middle);
            p.circle_filled(Pos2::new(c.x, b - 3.0), 1.0, colour);
        }
        Icon::Combined => {
            p.circle_stroke(Pos2::new(c.x - 2.5, c.y), 3.5, s);
            p.circle_stroke(Pos2::new(c.x + 2.5, c.y), 3.5, s);
        }
        Icon::Wifi => {
            p.circle_filled(Pos2::new(c.x, b - 2.5), 1.3, colour);
            p.line_segment([Pos2::new(c.x - 3.0, b - 5.2), Pos2::new(c.x, b - 6.8)], s);
            p.line_segment([Pos2::new(c.x, b - 6.8), Pos2::new(c.x + 3.0, b - 5.2)], s);
            p.line_segment([Pos2::new(c.x - 5.2, b - 8.2), Pos2::new(c.x, b - 10.5)], s);
            p.line_segment([Pos2::new(c.x, b - 10.5), Pos2::new(c.x + 5.2, b - 8.2)], s);
        }
        Icon::Bluetooth => {
            let x = c.x;
            p.line_segment([Pos2::new(x, t + 1.5), Pos2::new(x, b - 1.5)], s);
            p.line_segment([Pos2::new(x, t + 1.5), Pos2::new(x + 3.5, c.y - 2.2)], s);
            p.line_segment(
                [Pos2::new(x + 3.5, c.y - 2.2), Pos2::new(x - 3.0, c.y + 2.2)],
                s,
            );
            p.line_segment(
                [Pos2::new(x - 3.0, c.y - 2.2), Pos2::new(x + 3.5, c.y + 2.2)],
                s,
            );
            p.line_segment([Pos2::new(x + 3.5, c.y + 2.2), Pos2::new(x, b - 1.5)], s);
        }
        Icon::Sms => {
            let bubble =
                Rect::from_min_max(Pos2::new(l + 1.5, t + 2.0), Pos2::new(r - 1.5, b - 4.0));
            p.rect_stroke(bubble, 2.5, s, egui::StrokeKind::Middle);
            p.line_segment(
                [Pos2::new(l + 4.0, b - 4.0), Pos2::new(l + 2.5, b - 1.2)],
                s,
            );
            p.line_segment(
                [Pos2::new(l + 2.5, b - 1.2), Pos2::new(l + 6.5, b - 4.0)],
                s,
            );
        }
        Icon::Image => {
            let frame =
                Rect::from_min_max(Pos2::new(l + 1.5, t + 2.0), Pos2::new(r - 1.5, b - 2.0));
            p.rect_stroke(frame, 1.5, s, egui::StrokeKind::Middle);
            p.circle_filled(Pos2::new(l + 4.5, t + 5.0), 1.2, colour);
            p.line_segment([Pos2::new(l + 2.5, b - 2.5), Pos2::new(c.x, c.y)], s);
            p.line_segment([Pos2::new(c.x, c.y), Pos2::new(r - 2.5, b - 2.5)], s);
        }
        Icon::Map => {
            p.circle_stroke(Pos2::new(c.x, t + 5.0), 3.2, s);
            p.line_segment([Pos2::new(c.x - 2.5, t + 7.2), Pos2::new(c.x, b - 1.5)], s);
            p.line_segment([Pos2::new(c.x + 2.5, t + 7.2), Pos2::new(c.x, b - 1.5)], s);
        }
        Icon::Process => {
            p.circle_stroke(c, 3.8, s);
            p.circle_filled(c, 1.3, colour);
        }
        Icon::Shield => {
            // A shield: flat top, sides that meet at a point.
            let pts = [
                Pos2::new(l + 2.0, t + 2.0),
                Pos2::new(r - 2.0, t + 2.0),
                Pos2::new(r - 2.0, c.y + 1.0),
                Pos2::new(c.x, b - 1.5),
                Pos2::new(l + 2.0, c.y + 1.0),
                Pos2::new(l + 2.0, t + 2.0),
            ];
            for w in pts.windows(2) {
                p.line_segment([w[0], w[1]], s);
            }
        }
        Icon::Timeline => {
            p.circle_stroke(c, 5.2, s);
            p.line_segment([c, Pos2::new(c.x, t + 4.0)], s);
            p.line_segment([c, Pos2::new(c.x + 3.0, c.y + 1.5)], s);
        }
        Icon::Search => {
            p.circle_stroke(Pos2::new(c.x - 1.5, c.y - 1.5), 3.8, s);
            p.line_segment(
                [Pos2::new(c.x + 1.2, c.y + 1.2), Pos2::new(r - 1.5, b - 1.5)],
                s,
            );
        }
        Icon::Hex => {
            let box_r =
                Rect::from_min_max(Pos2::new(l + 2.0, t + 2.0), Pos2::new(r - 2.0, b - 2.0));
            p.rect_stroke(box_r, 1.0, s, egui::StrokeKind::Middle);
            p.line_segment([Pos2::new(c.x, t + 2.0), Pos2::new(c.x, b - 2.0)], s);
            p.line_segment([Pos2::new(l + 2.0, c.y), Pos2::new(r - 2.0, c.y)], s);
        }
        Icon::Key => {
            p.circle_stroke(Pos2::new(l + 4.5, c.y), 2.8, s);
            p.line_segment([Pos2::new(l + 7.3, c.y), Pos2::new(r - 1.5, c.y)], s);
            p.line_segment([Pos2::new(r - 3.5, c.y), Pos2::new(r - 3.5, c.y + 2.8)], s);
            p.line_segment([Pos2::new(r - 1.5, c.y), Pos2::new(r - 1.5, c.y + 2.8)], s);
        }
    }
    resp
}
