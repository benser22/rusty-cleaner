//! Waiting snake animation, inspired by the 3D reference video.
//! The simulation runs in board cells and the renderer maps it to a
//! board that fills the available area.

mod board;
mod config;
mod food;
mod render;
mod snake;
mod track;

pub use config::SnakeConfig;

use eframe::egui;

use crate::gui::animation::food::Food;
use crate::gui::animation::snake::Snake;
use crate::gui::animation::track::Track;

/// The whole waiting animation: route, snake and food.
pub struct SnakeScene {
    config: SnakeConfig,
    track: Track,
    snake: Snake,
    food: Food,
    grid: (usize, usize),
}

impl Default for SnakeScene {
    fn default() -> Self {
        Self::new(SnakeConfig::default())
    }
}

impl SnakeScene {
    pub fn new(config: SnakeConfig) -> Self {
        let grid = (config.cols, config.rows);
        let track = Track::closed(grid.0, grid.1, config.corner_radius);
        let snake = Snake::new(&track, &config);
        let food = Food::ahead_of(
            snake.head(),
            track.length() - snake.length(),
            track.length(),
            &config,
        );
        Self {
            config,
            track,
            snake,
            food,
            grid,
        }
    }

    /// Restarts snake and food on the current route, used when the
    /// canvas forces a new grid.
    fn reset(&mut self) {
        self.snake = Snake::new(&self.track, &self.config);
        self.food = Food::ahead_of(
            self.snake.head(),
            self.track.length() - self.snake.length(),
            self.track.length(),
            &self.config,
        );
    }

    /// Advances the simulation and paints the board. Called only while
    /// the scan is running and the table has no rows yet.
    pub fn show(&mut self, ui: &mut egui::Ui) {
        let canvas = ui.available_rect_before_wrap();
        let grid = self
            .config
            .grid_for(canvas.width().max(1.0), canvas.height().max(1.0));
        if grid != self.grid {
            self.track = Track::closed(grid.0, grid.1, self.config.corner_radius);
            self.grid = grid;
            self.reset();
        }

        let dt = ui.input(|i| i.stable_dt).min(self.config.max_dt);
        self.update(dt);

        ui.allocate_rect(canvas, egui::Sense::hover());
        render::paint(ui, canvas, self);

        // The animation drives its own clock so it stays fluid even if
        // the scan worker sends no messages for a while.
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(self.config.frame_ms));
    }

    fn update(&mut self, dt: f32) {
        let length = self.track.length();
        let previous_head = self.snake.head();
        self.snake.advance(dt, &self.track, &self.config);

        if self.food.is_visible() {
            let ahead = (self.food.distance() - previous_head).rem_euclid(length);
            let travelled = (self.snake.head() - previous_head).rem_euclid(length);
            if ahead <= travelled + self.config.body_radius * 0.5 {
                self.snake.eat(&self.track, &self.config);
                self.food.start_eating();
            }
        }

        if self.food.tick(dt, &self.config) {
            let gap = (length - self.snake.length()).max(0.0);
            self.food
                .place_ahead(self.snake.head(), gap, length, &self.config);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small_config() -> SnakeConfig {
        SnakeConfig {
            cols: 8,
            rows: 8,
            speed: 4.0,
            growth: 1.0,
            food_ahead: 4.0,
            min_tail_gap: 4.0,
            ..SnakeConfig::default()
        }
    }

    #[test]
    fn head_advances_at_configured_speed() {
        let mut scene = SnakeScene::new(small_config());
        let start = scene.snake.head();
        scene.update(0.5);
        let expected = (start + 2.0) % scene.track.length();
        assert!((scene.snake.head() - expected).abs() < 1e-4);
    }

    #[test]
    fn food_is_eaten_and_the_body_grows() {
        let mut scene = SnakeScene::new(small_config());
        let initial = scene.snake.length();
        for _ in 0..600 {
            scene.update(1.0 / 60.0);
        }
        assert!(scene.snake.length() > initial);
        assert!(
            scene.snake.length() <= scene.track.length() * scene.config.max_body_fraction + 1e-3
        );
    }

    #[test]
    fn food_always_waits_inside_the_empty_stretch() {
        let mut scene = SnakeScene::new(small_config());
        for _ in 0..600 {
            scene.update(1.0 / 60.0);
            if !scene.food.is_visible() {
                continue;
            }
            let gap = (scene.track.length() - scene.snake.length()).max(0.0);
            let ahead =
                (scene.food.distance() - scene.snake.head()).rem_euclid(scene.track.length());
            assert!(ahead <= gap + 1e-3);
            assert!(ahead > 0.0);
        }
    }

    #[test]
    fn body_never_exceeds_the_route() {
        let mut scene = SnakeScene::new(small_config());
        for _ in 0..1200 {
            scene.update(1.0 / 30.0);
        }
        assert!(scene.snake.length() < scene.track.length());
    }
}
