//! Win98 controls hand-painted over egui's `Painter`.
//! Pure painting: none of them knows the application state.

use eframe::egui;

use crate::gui::theme::{
    self, BEVEL_DARK, BEVEL_LIGHT, BODY_FONT, DISABLED, LIGHT_FACE, PANEL_BG, SMALL_FONT,
    SUNKEN_BG, TEXT, TITLE_BG, WIN_BG,
};

/// Windows 98-style beveled box: two bevel pixels per side.
/// `sunken` = pressed or inner panel.
pub fn paint98_box(ui: &egui::Ui, rect: egui::Rect, sunken: bool, face: egui::Color32) {
    let painter = ui.painter();
    painter.rect_filled(rect, 0.0, face);
    let (outer_light, inner_light, outer_dark, inner_dark) = if sunken {
        (BEVEL_DARK, BEVEL_DARK, BEVEL_LIGHT, BEVEL_LIGHT)
    } else {
        (LIGHT_FACE, BEVEL_LIGHT, egui::Color32::BLACK, BEVEL_DARK)
    };
    let (l, t, r, b) = (rect.left(), rect.top(), rect.right(), rect.bottom());
    // top-left side: outer + inner border
    painter.line_segment(
        [egui::pos2(l, t), egui::pos2(r, t)],
        egui::Stroke::new(1.0_f32, outer_light),
    );
    painter.line_segment(
        [egui::pos2(l, t + 1.0), egui::pos2(r, t + 1.0)],
        egui::Stroke::new(1.0_f32, inner_light),
    );
    painter.line_segment(
        [egui::pos2(l, t), egui::pos2(l, b)],
        egui::Stroke::new(1.0_f32, outer_light),
    );
    painter.line_segment(
        [egui::pos2(l + 1.0, t), egui::pos2(l + 1.0, b)],
        egui::Stroke::new(1.0_f32, inner_light),
    );
    // bottom-right side: inner + outer border
    painter.line_segment(
        [egui::pos2(l, b - 2.0), egui::pos2(r, b - 2.0)],
        egui::Stroke::new(1.0_f32, inner_dark),
    );
    painter.line_segment(
        [egui::pos2(l, b - 1.0), egui::pos2(r, b - 1.0)],
        egui::Stroke::new(1.0_f32, outer_dark),
    );
    painter.line_segment(
        [egui::pos2(r - 2.0, t), egui::pos2(r - 2.0, b)],
        egui::Stroke::new(1.0_f32, inner_dark),
    );
    painter.line_segment(
        [egui::pos2(r - 1.0, t), egui::pos2(r - 1.0, b)],
        egui::Stroke::new(1.0_f32, outer_dark),
    );
}

/// Win98 button with a real bevel. Returns true when pressed.
pub fn button98(ui: &mut egui::Ui, text: &str, min_size: egui::Vec2, enabled: bool) -> bool {
    button98_colored(ui, text, min_size, enabled, TEXT)
}

/// Like `button98`, but with its own text color (e.g. a warning).
pub fn button98_colored(
    ui: &mut egui::Ui,
    text: &str,
    min_size: egui::Vec2,
    enabled: bool,
    text_color: egui::Color32,
) -> bool {
    button98_face(ui, text, min_size, enabled, WIN_BG, text_color)
}

/// Beveled button with a selectable face (for active tabs).
pub fn button98_face(
    ui: &mut egui::Ui,
    text: &str,
    min_size: egui::Vec2,
    enabled: bool,
    face_override: egui::Color32,
    text_color: egui::Color32,
) -> bool {
    button98_sized(
        ui,
        text,
        min_size,
        enabled,
        face_override,
        text_color,
        BODY_FONT,
    )
}

/// Like `button98_face`, with an explicit font size (one point less
/// for the compact footer button).
pub fn button98_sized(
    ui: &mut egui::Ui,
    text: &str,
    min_size: egui::Vec2,
    enabled: bool,
    face_override: egui::Color32,
    text_color: egui::Color32,
    font_size: f32,
) -> bool {
    let font = egui::FontId::proportional(font_size);
    let text_size = ui
        .painter()
        .layout_no_wrap(text.to_string(), font, TEXT)
        .size();
    let desired = egui::vec2(
        min_size.x.max(text_size.x + 20.0),
        min_size.y.max(text_size.y + 10.0),
    );
    let (rect, response) = ui.allocate_at_least(desired, egui::Sense::click());
    let pressed = enabled && response.is_pointer_button_down_on();
    let face = if !enabled {
        PANEL_BG
    } else if pressed {
        egui::Color32::from_rgb(0xB4, 0xB4, 0xB4)
    } else if response.hovered() && face_override == WIN_BG {
        egui::Color32::from_rgb(0xD4, 0xD0, 0xC8)
    } else {
        face_override
    };
    paint98_box(ui, rect, pressed, face);
    let color = if enabled { text_color } else { DISABLED };
    ui.painter().text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::proportional(font_size),
        color,
    );
    enabled && response.clicked()
}

/// Win98 combo button. Returns (pressed, rect, hovered).
pub fn combo_button98(ui: &mut egui::Ui, text: &str, open: bool) -> (bool, egui::Rect, bool) {
    let font = egui::FontId::proportional(BODY_FONT);
    let text_size = ui
        .painter()
        .layout_no_wrap(text.to_string(), font.clone(), TEXT)
        .size();
    let desired = egui::vec2((text_size.x + 44.0).max(160.0), 24.0);
    let (rect, response) = ui.allocate_at_least(desired, egui::Sense::click());
    let pressed = response.is_pointer_button_down_on() || (open && response.hovered());
    paint98_box(ui, rect, pressed, WIN_BG);
    let painter = ui.painter();
    painter.text(
        egui::pos2(rect.left() + 8.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        text,
        font,
        TEXT,
    );
    // classic arrow at the far right
    let ax = rect.right() - 12.0;
    let ay = rect.center().y;
    let arrow = [
        egui::pos2(ax - 4.0, ay - 2.0),
        egui::pos2(ax + 4.0, ay - 2.0),
        egui::pos2(ax, ay + 3.0),
    ];
    painter.add(egui::Shape::convex_polygon(
        arrow.to_vec(),
        TEXT,
        egui::Stroke::NONE,
    ));
    (response.clicked(), rect, response.hovered())
}

/// Dropdown row. `selected` marks the active option; hover
/// highlight is computed here. Returns true when pressed.
pub fn combo_row(ui: &mut egui::Ui, width: f32, label: &str, selected: bool) -> bool {
    let (row, response) = ui.allocate_exact_size(egui::vec2(width, 16.0), egui::Sense::click());
    let highlighted = selected || response.hovered();
    let face = if highlighted { TITLE_BG } else { SUNKEN_BG };
    ui.painter().rect_filled(row, 0.0, face);
    ui.painter().text(
        egui::pos2(row.left() + 4.0, row.center().y),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(SMALL_FONT),
        if highlighted { BEVEL_LIGHT } else { TEXT },
    );
    response.clicked()
}

/// Retro title strip: navy bar with white bold text. Used by the
/// confirmation and about dialogs.
pub fn title_strip(ui: &mut egui::Ui, text: &str) {
    let height = 20.0;
    let (rect, _) = ui.allocate_exact_size(
        egui::vec2(ui.available_width(), height),
        egui::Sense::hover(),
    );
    ui.painter().rect_filled(rect, 0.0, TITLE_BG);
    ui.painter().text(
        egui::pos2(rect.left() + 6.0, rect.center().y),
        egui::Align2::LEFT_CENTER,
        text,
        egui::FontId::proportional(BODY_FONT),
        egui::Color32::WHITE,
    );
}

/// Win98 progress bar: white sunken well filled with navy blocks.
/// `None` draws the classic indeterminate marquee, for operations
/// whose total the program cannot know in advance (the scan).
pub fn progress_bar98(ui: &mut egui::Ui, width: f32, height: f32, fraction: Option<f32>) {
    const BLOCK: f32 = 10.0;
    const GAP: f32 = 2.0;
    const BORDER: f32 = 3.0;

    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, height), egui::Sense::hover());
    paint98_box(ui, rect, true, SUNKEN_BG);
    let inner = rect.shrink(BORDER);
    let capacity = ((inner.width() + GAP) / (BLOCK + GAP)).floor().max(1.0);
    let painter = ui.painter();
    let block = |index: f32| {
        let bar = egui::Rect::from_min_size(
            egui::pos2(inner.left() + index * (BLOCK + GAP), inner.top()),
            egui::vec2(BLOCK, inner.height()),
        );
        painter.rect_filled(bar.intersect(inner), 0.0, TITLE_BG);
    };
    match fraction {
        Some(fraction) => {
            let filled = (fraction.clamp(0.0, 1.0) * capacity).round() as i32;
            for index in 0..filled {
                block(index as f32);
            }
        }
        None => {
            // Marquee: a train of five blocks enters from the left,
            // crosses the well and repeats, like the old copy dialogs.
            const TRAIN: i32 = 5;
            let period = capacity + TRAIN as f32;
            let head = ((ui.input(|i| i.time) * 8.0) % period as f64).floor() as i32;
            for step in 0..TRAIN {
                let index = head - step;
                if index >= 0 && (index as f32) < capacity {
                    block(index as f32);
                }
            }
        }
    }
}

/// The classic Win98 "Flying Windows" screensaver, used as the busy
/// state: little windows drift toward the upper-left corner, bigger
/// as they get "closer", wrapping around the canvas. It keeps the
/// panel background untouched and repaints from `time` alone, no
/// app state.
pub fn flying_windows98(ui: &mut egui::Ui) {
    const TITLE: egui::Color32 = TITLE_BG;
    const FACE: egui::Color32 = WIN_BG;
    const LINE: egui::Color32 = egui::Color32::from_rgb(0x80, 0x80, 0x80);

    let canvas = ui.available_rect_before_wrap();
    ui.allocate_rect(canvas, egui::Sense::hover());
    let painter = ui.painter();

    let time = ui.input(|i| i.time);
    // One window per row of the field: depth fixes its size and
    // speed, phase fixes where it starts, so the loop needs no state.
    const FIELDS: usize = 5;
    const PER_FIELD: usize = 6;
    let total_windows = (FIELDS * PER_FIELD) as f32;
    for field in 0..FIELDS {
        let depth = field as f32 / (FIELDS - 1) as f32;
        let unit = 14.0 + 22.0 * depth; // window width grows with depth
        let speed = 26.0 + 60.0 * depth;
        let spread = 70.0 + 110.0 * depth;
        for slot in 0..PER_FIELD {
            // One even lane of the canvas height per window, plus a
            // golden-ratio phase so x never lines up in columns.
            let index = field * PER_FIELD + slot;
            let lane = index as f32 / total_windows;
            let seed = index as f64 * 0.618;
            let x_travel = canvas.width() + spread + unit;
            let y_travel = x_travel * 0.4;
            let period = x_travel / speed;
            let t = ((time + seed) % period as f64 / period as f64) as f32;
            // From the right edge to beyond the left one.
            let x = canvas.right() + spread * 0.5 - t * x_travel;
            // Diagonal drift up, wrapping vertically across the whole
            // canvas so every band of the hero keeps traffic.
            let span = canvas.height() + 2.0 * unit;
            let y = canvas.top() - unit
                + ((lane * span) - t * y_travel).rem_euclid(span);
            let rect = egui::Rect::from_min_size(
                egui::pos2(x, y),
                egui::vec2(unit, unit * 0.8),
            );
            if !rect.intersects(canvas) {
                continue;
            }
            // The window itself: beveled gray face, navy title bar
            // with the three buttons, a couple of content lines.
            paint98_box(ui, rect, false, FACE);
            let bar = egui::Rect::from_min_size(rect.min, egui::vec2(rect.width(), 4.0));
            painter.rect_filled(bar, 0.0, TITLE);
            for k in 0..3 {
                let bx = rect.right() - 3.0 - k as f32 * 4.0;
                painter.rect_filled(
                    egui::Rect::from_min_size(
                        egui::pos2(bx, bar.center().y - 1.5),
                        egui::vec2(3.0, 3.0),
                    ),
                    0.0,
                    WIN_BG,
                );
            }
            let line_w = rect.width() * 0.7;
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(rect.left() + 3.0, rect.top() + 7.0),
                    egui::vec2(line_w, 2.0),
                ),
                0.0,
                LINE,
            );
            painter.rect_filled(
                egui::Rect::from_min_size(
                    egui::pos2(rect.left() + 3.0, rect.top() + 11.0),
                    egui::vec2(line_w * 0.6, 2.0),
                ),
                0.0,
                LINE,
            );
        }
    }

    // The status bar below explains what is running; the field
    // carries no caption of its own.
}

/// Informative text without a box, for empty states.
pub fn hint(ui: &mut egui::Ui, text: &str) {
    ui.add_space(8.0);
    ui.label(egui::RichText::new(text).color(TEXT));
    ui.add_space(8.0);
}

/// Informative text no longer used directly; reserved in case
/// tooltips are added with the same typography.
#[allow(dead_code)]
pub fn body_font() -> egui::FontId {
    egui::FontId::proportional(theme::BODY_FONT)
}
