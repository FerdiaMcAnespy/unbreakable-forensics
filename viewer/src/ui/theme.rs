//! Visual theme tokens for the dark forensic theme, and reusable badge/header widgets.

use eframe::egui::{self, Color32, RichText, Stroke, Vec2};

/// The accent the desktop window uses too: bone (`IVORY` and `BRONZE` in unbreakableforensics/gui/art.py), as
/// in the shared dark design system (Night). Red is kept for threats and failures alone.
pub const ACCENT: Color32 = Color32::from_rgb(0xf1, 0xeb, 0xe0);
/// Found, done, verified (`GREEN` in art.py).
pub const OK: Color32 = Color32::from_rgb(0x5c, 0xc9, 0x8a);
/// Night tokens (`SECONDARY`, `PANEL`, `HOVER`, `BG`, `FIELD` and `GREY` in art.py).
pub const MUTED: Color32 = Color32::from_rgb(0x9c, 0x96, 0x8c);
pub const SURFACE: Color32 = Color32::from_rgb(0x15, 0x15, 0x16);
pub const BORDER: Color32 = Color32::from_rgb(0x2a, 0x2a, 0x2c);
const PANEL_FILL: Color32 = Color32::from_rgb(0x0b, 0x0b, 0x0c);
const FIELD: Color32 = Color32::from_rgb(0x1e, 0x1e, 0x20);
const LINE: Color32 = Color32::from_rgb(0x77, 0x71, 0x6a);

/// Apply the dark forensic styling to the egui context. The viewer has no light mode.
pub fn apply_theme(ctx: &egui::Context) {
    // Pin egui to dark, so a light system theme (or any light preference) never switches the palette.
    ctx.set_theme(egui::Theme::Dark);
    let mut visuals = egui::Visuals::dark();
    visuals.selection.bg_fill = ACCENT.gamma_multiply(0.45);
    visuals.hyperlink_color = ACCENT;
    visuals.panel_fill = PANEL_FILL;
    visuals.window_fill = SURFACE;
    visuals.extreme_bg_color = FIELD;
    visuals.faint_bg_color = Color32::from_rgb(0x19, 0x19, 0x1a); // alternate table rows
    visuals.selection.stroke = Stroke::new(2.0, ACCENT); // the focus ring is bone, never red
    let w = &mut visuals.widgets;
    w.noninteractive.bg_fill = SURFACE;
    w.noninteractive.bg_stroke = Stroke::new(1.0, BORDER);
    w.noninteractive.fg_stroke = Stroke::new(1.0, ACCENT);
    for state in [&mut w.inactive, &mut w.open] {
        state.bg_fill = FIELD;
        state.weak_bg_fill = FIELD;
        state.bg_stroke = Stroke::new(1.0, LINE);
        state.fg_stroke = Stroke::new(1.0, ACCENT);
    }
    for state in [&mut w.hovered, &mut w.active] {
        state.bg_fill = BORDER;
        state.weak_bg_fill = BORDER;
        state.bg_stroke = Stroke::new(1.0, ACCENT);
    }
    ctx.set_visuals_of(egui::Theme::Dark, visuals);
    ctx.global_style_mut(|s| {
        s.spacing.item_spacing = Vec2::new(8.0, 5.0);
        s.spacing.button_padding = Vec2::new(8.0, 4.0);
    });
}

/// Draw a small semantic pill badge (e.g. Verified, Read-only, Count).
pub fn pill(ui: &mut egui::Ui, text: &str, colour: Color32) {
    egui::Frame::new()
        .fill(colour.gamma_multiply(0.18))
        .stroke(Stroke::new(1.0, colour.gamma_multiply(0.65)))
        .corner_radius(4.0)
        .inner_margin(egui::Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(colour).size(11.0).strong());
        });
}

/// Draw a subtle group header in the left navigation rail, in sentence case like every heading.
pub fn nav_group_header(ui: &mut egui::Ui, title: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(title).size(10.5).strong().color(MUTED));
    ui.add_space(2.0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_theme_is_applied() {
        let ctx = egui::Context::default();
        apply_theme(&ctx);
        assert_eq!(ctx.theme(), egui::Theme::Dark);
        assert!(ctx.global_style().visuals.dark_mode);
        assert_eq!(ctx.global_style().visuals.panel_fill, PANEL_FILL);
    }

    #[test]
    fn old_light_preference_loads_as_dark() {
        let ctx = egui::Context::default();
        // A light preference left over from before light mode was removed, or from the system.
        ctx.set_theme(egui::ThemePreference::Light);
        apply_theme(&ctx);
        assert_eq!(
            ctx.options(|o| o.theme_preference),
            egui::ThemePreference::Dark
        );
        assert_eq!(ctx.theme(), egui::Theme::Dark);
        assert_eq!(ctx.global_style().visuals.panel_fill, PANEL_FILL);
    }

    #[test]
    fn the_dark_theme_uses_the_shared_night_tokens() {
        let ctx = egui::Context::default();
        apply_theme(&ctx);
        let v = ctx.global_style().visuals.clone();
        assert_eq!(v.panel_fill, PANEL_FILL);
        assert_eq!(v.window_fill, SURFACE);
        assert_eq!(v.extreme_bg_color, FIELD);
        assert_eq!(v.selection.stroke.color, ACCENT);
        assert_eq!(v.widgets.inactive.weak_bg_fill, FIELD);
    }
}
