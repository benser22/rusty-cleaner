//! Paints the scene: board, food, tubular body with a soft shadow and
//! the head with its two eyes. All geometry is rebuilt from the route
//! every frame; nothing is stored between paints.

use eframe::egui::{self, vec2, Color32, Mesh, Pos2, Rect, Shape, Stroke, Vec2};

use crate::gui::animation::board::{self, BoardView};
use crate::gui::animation::config::SnakeConfig;
use crate::gui::animation::track::{Pose, Track};
use crate::gui::animation::SnakeScene;

/// Cross-section bands across the tube. More bands, smoother light.
const BANDS: [f32; 9] = [-1.0, -0.75, -0.5, -0.25, 0.0, 0.25, 0.5, 0.75, 1.0];

/// Screen-sample step as a fraction of the body radius.
const SAMPLE_STEP: f32 = 0.8;

const EDGE: Color32 = Color32::from_rgb(0x38, 0x39, 0x3B);
const SHADOW: Color32 = Color32::from_black_alpha(30);

struct Sample {
    pos: Pos2,
    normal: Vec2,
}

pub fn paint(ui: &egui::Ui, canvas: Rect, scene: &SnakeScene) {
    let painter = ui.painter();
    let view = BoardView::fit(canvas, scene.grid.0, scene.grid.1);
    board::paint(painter, &view, &scene.config);

    let route = scene.track.length();
    let (tail, head) = scene.snake.body_range(route);
    let radius = view.radius(scene.config.body_radius);
    let step = (scene.config.body_radius * SAMPLE_STEP).max(0.05);
    let samples = body_samples(&scene.track, tail, head, step, &view);

    paint_food(painter, &view, scene);

    let shadow = shadow_mesh(&samples, radius + 1.0);
    painter.add(Shape::mesh(shadow));

    let points: Vec<Pos2> = samples.iter().map(|sample| sample.pos).collect();
    painter.add(Shape::line(points, Stroke::new(radius * 2.0 + 1.4, EDGE)));
    painter.add(Shape::mesh(body_mesh(&samples, radius, &scene.config)));

    if let Some(first) = samples.first() {
        paint_sphere(painter, first.pos, radius, scene.config.body_gray);
    }

    let head_pose = scene.track.pose_at(head);
    paint_head(
        painter,
        &view,
        head_pose,
        scene.config.head_radius,
        scene.config.body_gray,
    );
}

fn body_samples(track: &Track, tail: f32, head: f32, step: f32, view: &BoardView) -> Vec<Sample> {
    let route = track.length();
    let span = (head - tail).rem_euclid(route);
    let count = ((span / step).ceil() as usize).max(1);
    let points: Vec<Pos2> = (0..=count)
        .map(|i| {
            let distance = tail + span * (i as f32 / count as f32);
            view.to_screen(track.pose_at(distance).pos)
        })
        .collect();

    // Normals come from the mapped path itself, so a cell that is wider
    // than tall still gets a perpendicular tube.
    let last = points.len() - 1;
    points
        .iter()
        .enumerate()
        .map(|(i, &pos)| {
            let direction = (points[(i + 1).min(last)] - points[i.saturating_sub(1)]).normalized();
            Sample {
                pos,
                normal: vec2(-direction.y, direction.x),
            }
        })
        .collect()
}

fn shadow_mesh(samples: &[Sample], radius: f32) -> Mesh {
    let mut mesh = Mesh::default();
    let offset = vec2(3.0, 4.0);
    for sample in samples {
        mesh.colored_vertex(sample.pos + offset - sample.normal * radius, SHADOW);
        mesh.colored_vertex(sample.pos + offset + sample.normal * radius, SHADOW);
    }
    for i in 0..samples.len().saturating_sub(1) {
        let base = (i * 2) as u32;
        mesh.add_triangle(base, base + 2, base + 3);
        mesh.add_triangle(base, base + 3, base + 1);
    }
    mesh
}

fn body_mesh(samples: &[Sample], radius: f32, config: &SnakeConfig) -> Mesh {
    let mut mesh = Mesh::default();
    let per_sample = BANDS.len();
    for sample in samples {
        for offset in BANDS {
            let pos = sample.pos + sample.normal * (offset * radius);
            mesh.colored_vertex(pos, shade(offset, config));
        }
    }
    for i in 0..samples.len().saturating_sub(1) {
        let base = i * per_sample;
        let next = (i + 1) * per_sample;
        for band in 0..per_sample - 1 {
            mesh.add_triangle(
                (base + band) as u32,
                (next + band) as u32,
                (next + band + 1) as u32,
            );
            mesh.add_triangle(
                (base + band) as u32,
                (next + band + 1) as u32,
                (base + band + 1) as u32,
            );
        }
    }
    mesh
}

/// Gray across the visible half of the tube: dark rim, wide body,
/// bright specular stripe toward the upper-left.
fn shade(offset: f32, config: &SnakeConfig) -> Color32 {
    let facing = (1.0 - offset * offset).max(0.0).sqrt();
    let specular = (1.0 - ((offset + 0.30) / 0.42).abs()).max(0.0).powi(3) * 0.28;
    let light = 0.38 + 0.50 * facing.sqrt() + specular;
    let value = (config.body_gray as f32 * light).clamp(0.0, 255.0) as u8;
    Color32::from_rgb(value.saturating_sub(3), value, value.saturating_add(4))
}

fn paint_sphere(painter: &egui::Painter, center: Pos2, radius: f32, gray: u8) {
    let tone = |factor: f32| {
        let value = (gray as f32 * factor).clamp(0.0, 255.0) as u8;
        Color32::from_rgb(value.saturating_sub(2), value, value.saturating_add(2))
    };
    let shade_at = |dx: f32, dy: f32| center + vec2(radius * dx, radius * dy);

    painter.circle_filled(
        shade_at(0.12, 0.16),
        radius * 1.06,
        Color32::from_black_alpha(22),
    );
    painter.circle_filled(center, radius, tone(0.42));
    painter.circle_filled(shade_at(-0.05, -0.07), radius * 0.90, tone(0.64));
    painter.circle_filled(shade_at(-0.13, -0.16), radius * 0.70, tone(0.84));
    painter.circle_filled(shade_at(-0.25, -0.30), radius * 0.36, tone(1.02));
}

fn paint_head(painter: &egui::Painter, view: &BoardView, pose: Pose, head_radius: f32, gray: u8) {
    let center = view.to_screen(pose.pos);
    let radius = view.radius(head_radius);
    paint_sphere(painter, center, radius, gray);

    let forward = vec2(pose.tangent.x * view.cell_w, pose.tangent.y * view.cell_h).normalized();
    let side = vec2(-forward.y, forward.x);
    let eye_center = center + forward * (radius * 0.10);
    for sign in [-1.0_f32, 1.0] {
        let eye = eye_center + side * (sign * radius * 0.38);
        painter.circle_filled(eye, radius * 0.35, Color32::from_rgb(0x3E, 0x3F, 0x41));
        painter.circle_filled(eye, radius * 0.29, Color32::WHITE);
        painter.circle_filled(
            eye + forward * (radius * 0.09),
            radius * 0.13,
            Color32::from_rgb(0x0A, 0x0A, 0x0C),
        );
        painter.circle_filled(
            eye + forward * (radius * 0.03) - side * (sign * radius * 0.03),
            radius * 0.035,
            Color32::from_white_alpha(210),
        );
    }
}

fn paint_food(painter: &egui::Painter, view: &BoardView, scene: &SnakeScene) {
    let pose = scene.track.pose_at(scene.food.distance());
    let center = view.to_screen(pose.pos);
    if let Some(progress) = scene.food.eat_progress(&scene.config) {
        painter.circle_stroke(
            center,
            view.radius(scene.config.food_radius) * (1.0 + progress * 1.8),
            Stroke::new(
                1.4_f32,
                Color32::from_white_alpha(((1.0 - progress) * 80.0) as u8),
            ),
        );
    }

    let scale = scene.food.scale(&scene.config);
    let radius = view.radius(scene.config.food_radius) * scale;
    if radius < 0.4 {
        return;
    }
    let shift = |dx: f32, dy: f32| center + vec2(radius * dx, radius * dy);
    painter.circle_filled(
        shift(0.18, 0.28),
        radius * 1.04,
        Color32::from_black_alpha(35),
    );
    painter.circle_filled(center, radius, Color32::from_rgb(0x32, 0x32, 0x36));
    painter.circle_filled(
        shift(-0.06, -0.08),
        radius * 0.84,
        Color32::from_rgb(0x4A, 0x4A, 0x50),
    );
    painter.circle_filled(
        shift(-0.18, -0.24),
        radius * 0.52,
        Color32::from_rgb(0x6C, 0x6C, 0x72),
    );
    painter.circle_filled(
        shift(-0.28, -0.36),
        radius * 0.20,
        Color32::from_rgb(0xA8, 0xA8, 0xAE),
    );
}
