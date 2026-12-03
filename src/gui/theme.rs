//! Colors and Windows 98 theme: flat gray, square corners, no shadows
//! nor gradients. The constants are the project's whole palette.

use eframe::egui;

pub const WIN_BG: egui::Color32 = egui::Color32::from_rgb(0xC0, 0xC0, 0xC0);
pub const PANEL_BG: egui::Color32 = egui::Color32::from_rgb(0xC0, 0xC0, 0xC0);
pub const SUNKEN_BG: egui::Color32 = egui::Color32::WHITE;
pub const BEVEL_DARK: egui::Color32 = egui::Color32::from_rgb(0x80, 0x80, 0x80);
pub const BEVEL_LIGHT: egui::Color32 = egui::Color32::from_rgb(0xFF, 0xFF, 0xFF);
pub const LIGHT_FACE: egui::Color32 = egui::Color32::from_rgb(0xDF, 0xDF, 0xDF);
pub const TITLE_BG: egui::Color32 = egui::Color32::from_rgb(0x00, 0x00, 0x80);
pub const TEXT: egui::Color32 = egui::Color32::BLACK;
pub const DANGER: egui::Color32 = egui::Color32::from_rgb(0xA0, 0x00, 0x00);
pub const DISABLED: egui::Color32 = egui::Color32::from_rgb(0x40, 0x40, 0x40);

pub const BODY_FONT: f32 = 13.0;
pub const SMALL_FONT: f32 = 12.0;

/// Win98 sunken panel: dark border with inner glow and air
/// between the border and the content.
pub fn sunken(
    ui: &mut egui::Ui,
    fill: egui::Color32,
    full_width: bool,
    content: impl FnOnce(&mut egui::Ui),
) {
    egui::Frame::default()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0_f32, BEVEL_DARK))
        .inner_margin(4.0)
        .outer_margin(egui::Margin::same(0))
        .show(ui, |ui| {
            if full_width {
                ui.set_min_width(ui.available_width());
            }
            egui::Frame::default()
                .stroke(egui::Stroke::new(1.0_f32, BEVEL_LIGHT))
                .inner_margin(6.0)
                .show(ui, content);
        });
}

/// Applies the Win98 theme to the context. Call once at startup.
pub fn apply_win98_style(ctx: &egui::Context) {
    let mut style = (*ctx.style()).clone();
    let visuals = &mut style.visuals;
    visuals.panel_fill = PANEL_BG;
    visuals.window_fill = WIN_BG;
    visuals.window_stroke = egui::Stroke::new(2.0_f32, egui::Color32::from_rgb(0x40, 0x40, 0x40));
    visuals.override_text_color = Some(TEXT);
    for widgets in [
        &mut visuals.widgets.inactive,
        &mut visuals.widgets.hovered,
        &mut visuals.widgets.active,
        &mut visuals.widgets.noninteractive,
    ] {
        widgets.corner_radius = egui::CornerRadius::ZERO;
        widgets.bg_stroke = egui::Stroke::new(1.0_f32, BEVEL_DARK);
        widgets.bg_fill = WIN_BG;
        widgets.weak_bg_fill = WIN_BG;
        widgets.fg_stroke = egui::Stroke::new(1.0_f32, TEXT);
    }
    visuals.widgets.hovered.weak_bg_fill = egui::Color32::from_rgb(0xD4, 0xD0, 0xC8);
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(0xD4, 0xD0, 0xC8);
    visuals.widgets.active.weak_bg_fill = egui::Color32::from_rgb(0xB4, 0xB4, 0xB4);
    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(0xB4, 0xB4, 0xB4);
    visuals.selection.bg_fill = TITLE_BG;
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, BEVEL_LIGHT);
    visuals.extreme_bg_color = SUNKEN_BG;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    ctx.set_style(style);
}
