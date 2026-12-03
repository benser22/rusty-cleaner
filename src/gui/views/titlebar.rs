//! Retro title bar for the undecorated window: icon, title, the
//! minimize/maximize/close buttons, window dragging, double-click
//! maximize and edge resizing. No native frame remains.

use eframe::egui;

use crate::gui::state::App;
use crate::gui::theme::{self, DANGER, TITLE_BG, WIN_BG};
use crate::gui::widgets;

const TITLE_H: f32 = 26.0;

enum Glyph {
    Minimize,
    Maximize,
    Restore,
    Close,
}

pub fn title_bar(app: &mut App, ctx: &egui::Context) {
    repaint_after_restore(app, ctx);

    egui::TopBottomPanel::top("titlebar")
        .frame(
            egui::Frame::default()
                .fill(TITLE_BG)
                .inner_margin(egui::Margin::same(2)),
        )
        .show(ctx, |ui| {
            // Buttons first, from the right edge; the rest is the
            // draggable title area.
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if title_button(ui, Glyph::Close) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                if title_button(
                    ui,
                    if maximized(ctx) {
                        Glyph::Restore
                    } else {
                        Glyph::Maximize
                    },
                ) {
                    toggle_maximized(ctx);
                }
                if title_button(ui, Glyph::Minimize) {
                    // Arm a repaint watch before the window goes away:
                    // while minimized and during the restore animation,
                    // Windows sends no events that make eframe repaint
                    // after the final resize (a lone `Resized` does not
                    // trigger a repaint), so the last frame painted with
                    // an intermediate size would stay on screen. The
                    // pending repaint timer keeps frames flowing, and
                    // every frame re-reads the real window size.
                    app.minimize_clicked(ctx);
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }

                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let (rect, response) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), TITLE_H),
                        egui::Sense::click_and_drag(),
                    );
                    egui::Image::new(&app.icon_texture)
                        .fit_to_exact_size(egui::vec2(16.0, 16.0))
                        .paint_at(
                            ui,
                            egui::Rect::from_min_size(
                                egui::pos2(rect.left() + 6.0, rect.top() + 5.0),
                                egui::vec2(16.0, 16.0),
                            ),
                        );
                    ui.painter().text(
                        egui::pos2(rect.left() + 28.0, rect.center().y),
                        egui::Align2::LEFT_CENTER,
                        "Rusty-Cleaner",
                        egui::FontId::proportional(theme::BODY_FONT),
                        egui::Color32::WHITE,
                    );

                    if response.drag_started() && !maximized(ctx) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                    }
                    if response.double_clicked() {
                        toggle_maximized(ctx);
                    }
                });
            });
        });

    resize_zones(ctx);
}

/// One square title-bar button with a hand-painted glyph.
fn title_button(ui: &mut egui::Ui, glyph: Glyph) -> bool {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(24.0, 18.0), egui::Sense::click());
    let pressed = response.is_pointer_button_down_on();
    let close_hover = matches!(glyph, Glyph::Close) && response.hovered();
    let face = if close_hover { DANGER } else { WIN_BG };
    widgets::paint98_box(ui, rect, pressed, face);

    let color = if close_hover {
        egui::Color32::WHITE
    } else {
        theme::TEXT
    };
    let c = rect.center();
    let stroke = egui::Stroke::new(1.0_f32, color);
    match glyph {
        Glyph::Minimize => {
            ui.painter().line_segment(
                [
                    egui::pos2(c.x - 4.0, c.y + 3.0),
                    egui::pos2(c.x + 4.0, c.y + 3.0),
                ],
                stroke,
            );
        }
        Glyph::Maximize => rect_outline(
            ui,
            egui::Rect::from_center_size(c, egui::vec2(9.0, 8.0)),
            color,
        ),
        Glyph::Restore => {
            rect_outline(
                ui,
                egui::Rect::from_center_size(c, egui::vec2(9.0, 8.0)),
                color,
            );
            rect_outline(
                ui,
                egui::Rect::from_min_max(
                    egui::pos2(c.x - 2.0, c.y - 4.0),
                    egui::pos2(c.x + 4.0, c.y + 1.0),
                ),
                color,
            );
        }
        Glyph::Close => {
            ui.painter().line_segment(
                [
                    egui::pos2(c.x - 4.0, c.y - 4.0),
                    egui::pos2(c.x + 4.0, c.y + 4.0),
                ],
                stroke,
            );
            ui.painter().line_segment(
                [
                    egui::pos2(c.x + 4.0, c.y - 4.0),
                    egui::pos2(c.x - 4.0, c.y + 4.0),
                ],
                stroke,
            );
        }
    }
    response.clicked()
}

fn rect_outline(ui: &mut egui::Ui, rect: egui::Rect, color: egui::Color32) {
    let stroke = egui::Stroke::new(1.0_f32, color);
    let painter = ui.painter();
    painter.line_segment([rect.left_top(), rect.right_top()], stroke);
    painter.line_segment([rect.left_bottom(), rect.right_bottom()], stroke);
    painter.line_segment([rect.left_top(), rect.left_bottom()], stroke);
    painter.line_segment([rect.right_top(), rect.right_bottom()], stroke);
}

fn maximized(ctx: &egui::Context) -> bool {
    ctx.input(|i| i.viewport().maximized.unwrap_or(false))
}

/// Keep frames flowing through a minimize/restore cycle. Windows
/// does not deliver any event after the final restore resize that
/// makes eframe repaint, so the layout would stay frozen at an
/// intermediate animation size. While minimized we repaint slowly to
/// stay alive; once restored, we burst at 50 ms until the size
/// settles.
fn repaint_after_restore(app: &mut App, ctx: &egui::Context) {
    let minimized_now = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
    if minimized_now {
        app.was_minimized = true;
        // Keep-alive: egui does not run any frame while minimized
        // unless something requests one.
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
    } else if app.was_minimized {
        // Restore observed: burst until the deadline expires.
        let until = app.restore_repaint_until.get_or_insert_with(|| {
            std::time::Instant::now() + std::time::Duration::from_millis(1500)
        });
        if std::time::Instant::now() < *until {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        } else {
            app.restore_repaint_until = None;
            app.was_minimized = false;
        }
    } else if let Some(until) = app.restore_repaint_until {
        // Armed by the minimize button click, before the first
        // minimized frame: keep the burst alive across the cycle.
        if std::time::Instant::now() < until {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        } else {
            app.restore_repaint_until = None;
        }
    }
}

fn toggle_maximized(ctx: &egui::Context) {
    ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(!maximized(ctx)));
}

/// Invisible resize borders: click (or drag) near an edge resizes
/// the window, with the matching cursor icon.
fn resize_zones(ctx: &egui::Context) {
    use egui::{CursorIcon, ResizeDirection, ViewportCommand};

    let screen = ctx.screen_rect();
    let edge = 5.0;
    let Some(pos) = ctx.input(|i| i.pointer.latest_pos()) else {
        return;
    };
    let north = pos.y - screen.top() < edge;
    let south = screen.bottom() - pos.y < edge;
    let west = pos.x - screen.left() < edge;
    let east = screen.right() - pos.x < edge;

    let direction = match (north, south, east, west) {
        (true, false, false, false) => Some(ResizeDirection::North),
        (false, true, false, false) => Some(ResizeDirection::South),
        (false, false, true, false) => Some(ResizeDirection::East),
        (false, false, false, true) => Some(ResizeDirection::West),
        (true, false, true, false) => Some(ResizeDirection::NorthEast),
        (true, false, false, true) => Some(ResizeDirection::NorthWest),
        (false, true, true, false) => Some(ResizeDirection::SouthEast),
        (false, true, false, true) => Some(ResizeDirection::SouthWest),
        _ => None,
    };
    let Some(direction) = direction else { return };

    let cursor = match direction {
        ResizeDirection::North => CursorIcon::ResizeNorth,
        ResizeDirection::South => CursorIcon::ResizeSouth,
        ResizeDirection::East => CursorIcon::ResizeEast,
        ResizeDirection::West => CursorIcon::ResizeWest,
        ResizeDirection::NorthEast => CursorIcon::ResizeNorthEast,
        ResizeDirection::NorthWest => CursorIcon::ResizeNorthWest,
        ResizeDirection::SouthEast => CursorIcon::ResizeSouthEast,
        ResizeDirection::SouthWest => CursorIcon::ResizeSouthWest,
    };
    if ctx.input(|i| i.pointer.any_click()) {
        ctx.send_viewport_cmd(ViewportCommand::BeginResize(direction));
    } else {
        ctx.set_cursor_icon(cursor);
    }
}
