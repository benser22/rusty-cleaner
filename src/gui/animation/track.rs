//! Closed route of the snake: a Hamiltonian cycle over the board
//! grid, rounded so the body turns with wide arcs instead of right
//! angles. Distances are measured in cells along the route.

use eframe::egui::{pos2, vec2, Pos2, Vec2};

/// Samples per rounded corner.
const ARC_STEPS: usize = 8;

/// Position and direction of the route at a given distance.
#[derive(Clone, Copy, Debug)]
pub struct Pose {
    pub pos: Pos2,
    pub tangent: Vec2,
}

/// Route and its arc-length table.
pub struct Track {
    points: Vec<Pos2>,
    cumulative: Vec<f32>,
    length: f32,
}

impl Track {
    /// Builds a closed route that visits every cell of an even grid,
    /// then rounds its corners. When the grid divides into 2x2 blocks
    /// with an even number of block columns it uses the woven route;
    /// otherwise it falls back to the plain serpentine.
    pub fn closed(cols: usize, rows: usize, corner_radius: f32) -> Self {
        debug_assert!(
            cols >= 4 && rows >= 4 && cols.is_multiple_of(2) && rows.is_multiple_of(2),
            "grid side must be even and >= 4"
        );
        let cells = woven_cells(cols, rows).unwrap_or_else(|| serpentine_cells(cols, rows));
        Self::from_points(rounded_loop(&cells, corner_radius))
    }

    fn from_points(points: Vec<Pos2>) -> Self {
        let mut cumulative = Vec::with_capacity(points.len());
        cumulative.push(0.0);
        for pair in points.windows(2) {
            let step = pair[1] - pair[0];
            cumulative.push(cumulative.last().copied().unwrap_or(0.0) + step.length());
        }
        let closing = (points[0] - points[points.len() - 1]).length();
        let length = cumulative.last().copied().unwrap_or(0.0) + closing;
        Self {
            points,
            cumulative,
            length,
        }
    }

    pub fn length(&self) -> f32 {
        self.length
    }

    /// Position and forward direction at `distance`, wrapping around
    /// the closed route.
    pub fn pose_at(&self, distance: f32) -> Pose {
        let wrapped = distance.rem_euclid(self.length);
        let index = self
            .cumulative
            .partition_point(|&value| value <= wrapped)
            .saturating_sub(1)
            .min(self.points.len() - 1);
        let start = self.points[index];
        let end = self.points[(index + 1) % self.points.len()];
        let segment_start = self.cumulative[index];
        let segment_length = if index + 1 < self.points.len() {
            self.cumulative[index + 1] - segment_start
        } else {
            self.length - segment_start
        };
        let t = if segment_length > f32::EPSILON {
            ((wrapped - segment_start) / segment_length).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let tangent = (end - start).normalized();
        Pose {
            pos: start.lerp(end, t),
            tangent,
        }
    }
}

/// Cell centers of the serpentine cycle: down the first column, then
/// alternating up and down the remaining columns, and back along the
/// top row. Needs an even number of columns.
fn serpentine_cells(cols: usize, rows: usize) -> Vec<Pos2> {
    let center = |x: usize, y: usize| pos2(x as f32 + 0.5, y as f32 + 0.5);
    let mut cells = Vec::with_capacity(cols * rows);

    cells.push(center(0, 0));
    for y in 1..rows {
        cells.push(center(0, y));
    }
    for x in 1..cols {
        let ys: Box<dyn Iterator<Item = usize>> = if x % 2 == 1 {
            Box::new((1..rows).rev())
        } else {
            Box::new(1..rows)
        };
        for y in ys {
            cells.push(center(x, y));
        }
    }
    // The top row is the return lane, closing the cycle at (0, 0).
    cells.push(center(cols - 1, 0));
    for x in (1..cols - 1).rev() {
        cells.push(center(x, 0));
    }
    cells
}

/// Directed Hamiltonian paths of a 2x2 block, in the order the weave
/// search tries them. All of them are three sides of the square.
const LOCAL_PATHS: [[(i32, i32); 4]; 8] = [
    [(0, 0), (1, 0), (1, 1), (0, 1)],
    [(0, 0), (0, 1), (1, 1), (1, 0)],
    [(1, 0), (0, 0), (0, 1), (1, 1)],
    [(1, 0), (1, 1), (0, 1), (0, 0)],
    [(0, 1), (0, 0), (1, 0), (1, 1)],
    [(0, 1), (1, 1), (1, 0), (0, 0)],
    [(1, 1), (1, 0), (0, 0), (0, 1)],
    [(1, 1), (0, 1), (0, 0), (1, 0)],
];

/// A woven route: 2x2 blocks traversed with small U turns, joined into
/// one closed loop. That is the dense labyrinth look of the reference
/// instead of long parallel lanes.
fn woven_cells(cols: usize, rows: usize) -> Option<Vec<Pos2>> {
    let block_cols = cols / 2;
    let block_rows = rows / 2;
    if block_cols < 2 || !block_cols.is_multiple_of(2) || block_rows < 2 {
        return None;
    }
    let blocks = block_cycle(block_cols, block_rows);
    let moves: Vec<(i32, i32)> = (0..blocks.len())
        .map(|i| {
            let next = blocks[(i + 1) % blocks.len()];
            (next.0 - blocks[i].0, next.1 - blocks[i].1)
        })
        .collect();

    for start in [(0, 0), (1, 0), (0, 1), (1, 1)] {
        let mut chosen = Vec::with_capacity(blocks.len());
        if weave(0, start, &blocks, &moves, start, &mut chosen) {
            let mut cells = Vec::with_capacity(cols * rows);
            for (block, path) in blocks.iter().zip(&chosen) {
                for local in path {
                    cells.push(pos2(
                        (block.0 * 2 + local.0) as f32 + 0.5,
                        (block.1 * 2 + local.1) as f32 + 0.5,
                    ));
                }
            }
            if valid_cycle(&cells, cols, rows) {
                return Some(cells);
            }
        }
    }
    None
}

fn weave(
    index: usize,
    entry: (i32, i32),
    blocks: &[(i32, i32)],
    moves: &[(i32, i32)],
    first: (i32, i32),
    chosen: &mut Vec<[(i32, i32); 4]>,
) -> bool {
    let exit = exit_side(moves[index]);
    for path in LOCAL_PATHS {
        if path[0] != entry || !on_side(path[3], exit) {
            continue;
        }
        chosen.push(path);
        if index + 1 == blocks.len() {
            let block = blocks[index];
            let last = (block.0 * 2 + path[3].0, block.1 * 2 + path[3].1);
            let origin = blocks[0];
            let start = (origin.0 * 2 + first.0, origin.1 * 2 + first.1);
            if manhattan(last, start) == 1 {
                return true;
            }
        } else {
            let block = blocks[index];
            let last = (block.0 * 2 + path[3].0, block.1 * 2 + path[3].1);
            let next_block = blocks[index + 1];
            let next_entry = (
                last.0 + moves[index].0 - next_block.0 * 2,
                last.1 + moves[index].1 - next_block.1 * 2,
            );
            if weave(index + 1, next_entry, blocks, moves, first, chosen) {
                return true;
            }
        }
        chosen.pop();
    }
    false
}

#[derive(Clone, Copy)]
enum Side {
    Left,
    Right,
    Top,
    Bottom,
}

fn exit_side(movement: (i32, i32)) -> Side {
    match movement {
        (1, 0) => Side::Right,
        (-1, 0) => Side::Left,
        (0, 1) => Side::Bottom,
        _ => Side::Top,
    }
}

fn on_side(cell: (i32, i32), side: Side) -> bool {
    match side {
        Side::Left => cell.0 == 0,
        Side::Right => cell.0 == 1,
        Side::Top => cell.1 == 0,
        Side::Bottom => cell.1 == 1,
    }
}

fn manhattan(a: (i32, i32), b: (i32, i32)) -> i32 {
    (a.0 - b.0).abs() + (a.1 - b.1).abs()
}

fn valid_cycle(cells: &[Pos2], cols: usize, rows: usize) -> bool {
    if cells.len() != cols * rows {
        return false;
    }
    let mut seen = vec![false; cols * rows];
    for cell in cells {
        let x = cell.x.floor() as usize;
        let y = cell.y.floor() as usize;
        if x >= cols || y >= rows || seen[y * cols + x] {
            return false;
        }
        seen[y * cols + x] = true;
    }
    for i in 0..cells.len() {
        let a = cells[i];
        let b = cells[(i + 1) % cells.len()];
        if ((a.x - b.x).abs() + (a.y - b.y).abs() - 1.0).abs() > 1e-4 {
            return false;
        }
    }
    true
}

/// Block-level serpentine: same construction as `serpentine_cells`,
/// but over the 2x2 blocks. Needs an even number of block columns.
fn block_cycle(cols: usize, rows: usize) -> Vec<(i32, i32)> {
    let w = cols as i32;
    let h = rows as i32;
    let mut blocks = Vec::with_capacity(cols * rows);
    blocks.push((0, 0));
    for y in 1..h {
        blocks.push((0, y));
    }
    for x in 1..w {
        let ys: Vec<i32> = if x % 2 == 1 {
            (1..h).rev().collect()
        } else {
            (1..h).collect()
        };
        for y in ys {
            blocks.push((x, y));
        }
    }
    blocks.push((w - 1, 0));
    for x in (1..w - 1).rev() {
        blocks.push((x, 0));
    }
    blocks
}

/// Replaces every 90-degree corner with a circular arc of `radius`.
fn rounded_loop(cells: &[Pos2], radius: f32) -> Vec<Pos2> {
    let radius = radius.max(0.01);
    let n = cells.len();
    let mut points = Vec::with_capacity(n + n / 4 * ARC_STEPS);
    for i in 0..n {
        let previous = cells[(i + n - 1) % n];
        let current = cells[i];
        let next = cells[(i + 1) % n];
        let incoming = (current - previous).normalized();
        let outgoing = (next - current).normalized();
        if incoming.dot(outgoing) > 0.999 {
            points.push(current);
            continue;
        }

        let start = current - incoming * radius;
        let end = current + outgoing * radius;
        let center = start + outgoing * radius;
        let from = start - center;
        let to = end - center;
        let start_angle = from.y.atan2(from.x);
        let end_angle = to.y.atan2(to.x);
        let mut sweep = (end_angle - start_angle).rem_euclid(std::f32::consts::TAU);
        if sweep > std::f32::consts::PI {
            sweep -= std::f32::consts::TAU;
        }
        for step in 0..=ARC_STEPS {
            let angle = start_angle + sweep * (step as f32 / ARC_STEPS as f32);
            points.push(center + vec2(angle.cos(), angle.sin()) * radius);
        }
    }
    points
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn serpentine_visits_every_cell_once() {
        for (cols, rows) in [(4, 4), (6, 8), (12, 6), (12, 12)] {
            let cells = serpentine_cells(cols, rows);
            assert_eq!(cells.len(), cols * rows);
            let unique: HashSet<(i32, i32)> =
                cells.iter().map(|p| (p.x as i32, p.y as i32)).collect();
            assert_eq!(unique.len(), cols * rows);
            for i in 0..cells.len() {
                let a = cells[i];
                let b = cells[(i + 1) % cells.len()];
                let manhattan = (a.x - b.x).abs() + (a.y - b.y).abs();
                assert!((manhattan - 1.0).abs() < 1e-4);
            }
        }
    }

    #[test]
    fn woven_route_is_a_closed_cycle() {
        for (cols, rows) in [(8, 8), (12, 12), (20, 12), (16, 10), (24, 8)] {
            let cells = woven_cells(cols, rows).expect("woven route");
            assert!(valid_cycle(&cells, cols, rows));
        }
    }

    #[test]
    fn rounded_route_stays_inside_the_board() {
        let (cols, rows) = (20, 12);
        let track = Track::closed(cols, rows, 0.36);
        assert!(track.length() > 0.0);
        for step in 0..64 {
            let pose = track.pose_at(track.length() * step as f32 / 64.0);
            assert!(pose.pos.x >= 0.0 && pose.pos.y >= 0.0);
            assert!(pose.pos.x <= cols as f32 && pose.pos.y <= rows as f32);
        }
    }

    #[test]
    fn pose_wraps_at_the_route_length() {
        let track = Track::closed(6, 8, 0.46);
        let first = track.pose_at(0.0);
        let wrapped = track.pose_at(track.length());
        assert!((first.pos - wrapped.pos).length() < 1e-3);
    }
}
