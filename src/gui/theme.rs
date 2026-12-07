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
/// Yellow of the «revisar» badge (classic Win98 warning tone).
pub const REVIEW_YELLOW: egui::Color32 = egui::Color32::from_rgb(0xB8, 0x86, 0x00);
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
    // No `override_text_color` here: it would repaint the selected
    // glyphs black over the navy selection background. Widget text
    // stays black through the `fg_stroke` colors below.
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
    // egui checkboxes are the only stock widgets we show; their box
    // takes `bg_fill`, so they read as white, not as panel gray.
    visuals.widgets.inactive.bg_fill = SUNKEN_BG;
    visuals.widgets.hovered.bg_fill = SUNKEN_BG;
    visuals.widgets.active.bg_fill = SUNKEN_BG;
    visuals.widgets.inactive.weak_bg_fill = SUNKEN_BG;
    visuals.widgets.hovered.weak_bg_fill = SUNKEN_BG;
    visuals.widgets.active.weak_bg_fill = SUNKEN_BG;
    // Placeholder (hint) text of the text inputs: gray, like Win98.
    visuals.weak_text_color = Some(BEVEL_DARK);
    // Solid scroll bars, always at full width: the retro look has no
    // hover-widening animation. `foreground_color` paints the handle
    // with the text color: the stock alternative takes `bg_fill`, and
    // that one is white (checkboxes) over a white track.
    style.spacing.scroll = egui::style::ScrollStyle::solid();
    style.spacing.scroll.bar_width = 16.0;
    style.spacing.scroll.bar_inner_margin = 2.0;
    style.spacing.scroll.bar_outer_margin = 2.0;
    style.spacing.scroll.foreground_color = true;
    // Selectable labels keep their normal glyph color (egui paints
    // the selection rect behind the text), so a navy background would
    // turn black glyphs unreadable. The palette gray keeps black text
    // readable, like the Windows inactive selection.
    visuals.selection.bg_fill = BEVEL_DARK;
    // Selected glyphs stay black: the selection background is the
    // palette gray, and egui paints the text with this stroke, so a
    // dark stroke made the active combo row unreadable.
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, TEXT);
    visuals.extreme_bg_color = SUNKEN_BG;
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    ctx.set_style(style);
}
