//! Board surface seen from the front: the whole results area is light
//! gray with a very quiet checker texture. Also holds the cell-to-screen
//! mapping used by the renderer.

use eframe::egui::{self, Color32, Pos2, Rect};

use crate::gui::animation::config::SnakeConfig;

const CHECKER_ALPHA: u8 = 5;

/// Screen geometry of the board.
pub struct BoardView {
    pub field: Rect,
    pub cell_w: f32,
    pub cell_h: f32,
}

impl BoardView {
    pub fn fit(canvas: Rect, cols: usize, rows: usize) -> Self {
        let field = canvas;
        Self {
            field,
            cell_w: field.width() / cols as f32,
            cell_h: field.height() / rows as f32,
        }
    }

    /// Board cells to screen points.
    pub fn to_screen(&self, cell_pos: Pos2) -> Pos2 {
        self.field.min + egui::vec2(cell_pos.x * self.cell_w, cell_pos.y * self.cell_h)
    }

    pub fn radius(&self, cells: f32) -> f32 {
        cells * self.cell_w.min(self.cell_h)
    }
}

pub fn paint(painter: &egui::Painter, view: &BoardView, config: &SnakeConfig) {
    let board_gray = config.board_gray;
    let surface = Color32::from_rgb(
        board_gray.saturating_add(3),
        board_gray.saturating_add(2),
        board_gray,
    );
    painter.rect_filled(view.field, 0.0, surface);

    // The reference surface has a barely visible checker, not a grid.
    let step = view.radius(0.5).max(4.0);
    let tint = Color32::from_rgba_unmultiplied(0, 0, 0, CHECKER_ALPHA);
    let columns = (view.field.width() / step).ceil() as usize;
    let rows = (view.field.height() / step).ceil() as usize;
    for y in 0..rows {
        for x in 0..columns {
            if (x + y) % 2 == 0 {
                let min = egui::pos2(
                    view.field.left() + x as f32 * step,
                    view.field.top() + y as f32 * step,
                );
                painter.rect_filled(Rect::from_min_size(min, egui::vec2(step, step)), 0.0, tint);
            }
        }
    }
}
