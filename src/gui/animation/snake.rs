//! Snake state: how far the head has travelled along the route and
//! how long the body is. The body always follows the same route, so
//! no trail history or per-segment state is needed.

use crate::gui::animation::config::SnakeConfig;
use crate::gui::animation::track::Track;

/// Shortest body kept even if the config asks for less.
const MIN_BODY: f32 = 4.0;

pub struct Snake {
    head: f32,
    length: f32,
}

impl Snake {
    pub fn new(track: &Track, config: &SnakeConfig) -> Self {
        let cap = body_cap(track, config);
        Self {
            head: 0.0,
            length: (track.length() * config.body_fraction).clamp(MIN_BODY, cap),
        }
    }

    pub fn head(&self) -> f32 {
        self.head
    }

    pub fn length(&self) -> f32 {
        self.length
    }

    /// Moves the head at a constant speed and wraps around the route.
    pub fn advance(&mut self, dt: f32, track: &Track, config: &SnakeConfig) {
        self.head = (self.head + config.speed * dt).rem_euclid(track.length());
    }

    /// Grows the body, never past the configured cap nor the route
    /// space left by `min_tail_gap`.
    pub fn eat(&mut self, track: &Track, config: &SnakeConfig) {
        self.length = (self.length + config.growth).min(body_cap(track, config));
    }

    /// Tail and head, both as route distances.
    pub fn body_range(&self, track_length: f32) -> (f32, f32) {
        let tail = (self.head - self.length).rem_euclid(track_length);
        (tail, self.head)
    }
}

fn body_cap(track: &Track, config: &SnakeConfig) -> f32 {
    let free = (track.length() - config.min_tail_gap).max(MIN_BODY);
    let cap = track.length() * config.max_body_fraction;
    cap.min(free).max(MIN_BODY)
}
