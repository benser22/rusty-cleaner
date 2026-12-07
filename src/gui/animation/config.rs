//! Tuning knobs for the waiting snake. Every magic number of the
//! animation lives here, not in the simulation or the renderer.

#[derive(Clone, Copy, Debug)]
pub struct SnakeConfig {
    /// Board columns used until the first frame fits the canvas.
    pub cols: usize,
    /// Board rows used until the first frame fits the canvas.
    pub rows: usize,
    /// Preferred cell size in points. The grid grows or shrinks to fill
    /// the available area with cells close to this size.
    pub cell: f32,
    /// Head speed in cells per second.
    pub speed: f32,
    /// Initial body length as a fraction of the route.
    pub body_fraction: f32,
    /// Hard cap for the body length as a fraction of the route.
    pub max_body_fraction: f32,
    /// Cells gained each time the food is eaten.
    pub growth: f32,
    /// Body radius as a fraction of a cell.
    pub body_radius: f32,
    /// Head radius as a fraction of a cell.
    pub head_radius: f32,
    /// Food radius as a fraction of a cell.
    pub food_radius: f32,
    /// Corner radius of the route as a fraction of a cell (max 0.5).
    pub corner_radius: f32,
    /// How far ahead of the head the food is placed, in cells.
    pub food_ahead: f32,
    /// Minimum uncovered route left between the tail and the head.
    pub min_tail_gap: f32,
    /// Seconds the food takes to shrink once it is reached.
    pub eat_seconds: f32,
    /// Largest time step accepted after a stall, in seconds.
    pub max_dt: f32,
    /// Repaint interval while the animation is visible, in ms.
    pub frame_ms: u64,
    /// Base gray of the body, 0..=255.
    pub body_gray: u8,
    /// Gray of the board surface, 0..=255.
    pub board_gray: u8,
}

impl SnakeConfig {
    /// Picks the grid that fills `width` x `height` with cells close to
    /// `cell` points. Columns are a multiple of four and rows even, as
    /// the woven route requires.
    pub fn grid_for(&self, width: f32, height: f32) -> (usize, usize) {
        let columns = ((width / self.cell).round() as usize).clamp(8, 48);
        let rows = ((height / self.cell).round() as usize).clamp(6, 32);
        ((columns + 3) & !3, rows + (rows & 1))
    }
}

impl Default for SnakeConfig {
    fn default() -> Self {
        Self {
            cols: 20,
            rows: 12,
            cell: 42.0,
            speed: 6.0,
            body_fraction: 0.22,
            max_body_fraction: 0.86,
            growth: 2.5,
            body_radius: 0.22,
            head_radius: 0.32,
            food_radius: 0.22,
            corner_radius: 0.36,
            food_ahead: 14.0,
            min_tail_gap: 14.0,
            eat_seconds: 0.28,
            max_dt: 0.10,
            frame_ms: 16,
            body_gray: 160,
            board_gray: 0xC9,
        }
    }
}
