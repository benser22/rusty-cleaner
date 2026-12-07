//! Food: a dark sphere placed on the empty stretch of the route,
//! always ahead of the head and reachable before the tail gets there.

use crate::gui::animation::config::SnakeConfig;

#[derive(Clone, Copy, PartialEq)]
enum State {
    Visible,
    /// Seconds elapsed since the head reached the food.
    Eating(f32),
}

pub struct Food {
    distance: f32,
    state: State,
}

impl Food {
    pub fn ahead_of(head: f32, gap: f32, route: f32, config: &SnakeConfig) -> Self {
        Self {
            distance: (head + distance_ahead(gap, config)).rem_euclid(route),
            state: State::Visible,
        }
    }

    pub fn distance(&self) -> f32 {
        self.distance
    }

    pub fn is_visible(&self) -> bool {
        matches!(self.state, State::Visible)
    }

    pub fn start_eating(&mut self) {
        self.state = State::Eating(0.0);
    }

    /// Advances the shrink animation. Returns true on the frame it
    /// finishes, so the scene can place a new food.
    pub fn tick(&mut self, dt: f32, config: &SnakeConfig) -> bool {
        match &mut self.state {
            State::Visible => false,
            State::Eating(elapsed) => {
                *elapsed += dt;
                if *elapsed >= config.eat_seconds {
                    self.state = State::Visible;
                    true
                } else {
                    false
                }
            }
        }
    }

    /// 1 while visible; shrinks to 0 during the eating animation.
    pub fn scale(&self, config: &SnakeConfig) -> f32 {
        match self.state {
            State::Visible => 1.0,
            State::Eating(elapsed) => (1.0 - elapsed / config.eat_seconds).clamp(0.0, 1.0),
        }
    }

    /// 0..1 progress of the eating animation; `None` while visible.
    pub fn eat_progress(&self, config: &SnakeConfig) -> Option<f32> {
        match self.state {
            State::Visible => None,
            State::Eating(elapsed) => Some((elapsed / config.eat_seconds).clamp(0.0, 1.0)),
        }
    }

    pub fn place_ahead(&mut self, head: f32, gap: f32, route: f32, config: &SnakeConfig) {
        self.distance = (head + distance_ahead(gap, config)).rem_euclid(route);
        self.state = State::Visible;
    }
}

/// Food travels most of the empty stretch, never all of it.
fn distance_ahead(gap: f32, config: &SnakeConfig) -> f32 {
    config.food_ahead.min(gap * 0.65).max(0.75)
}
