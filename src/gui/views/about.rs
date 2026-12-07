//! About dialog: version, purpose and safety promises.

use eframe::egui;

use crate::gui::state::App;
use crate::gui::theme::{self, PANEL_BG};
use crate::gui::widgets;

const ABOUT_PAGE_ID: &str = "about-page";
const ABOUT_DIALOG_SIZE: egui::Vec2 = egui::vec2(480.0, 440.0);
const ABOUT_PAGE_CONTENT_HEIGHT: f32 = 170.0;
const ABOUT_PAGES: [(&str, [&str; 3]); 4] = [
    (
        "Encuentra lo que suele quedar atrás",
        [
            "Restos de aplicaciones desinstaladas, temporales y cachés de Windows.",
            "También busca en apps, juegos y herramientas de desarrollo.",
            "Detecta registros huérfanos, accesos rotos e instaladores antiguos.",
        ],
    ),
    (
        "Entiende cada hallazgo",
        [
            "Cada resultado explica por qué apareció y qué podrías perder.",
            "Conoce si vuelve a generarse, debe descargarse o requiere reconstruirse.",
            "Las recomendaciones distinguen entre Seguro, Revisar y Conservar.",
        ],
    ),
    (
        "Tus datos, siempre protegidos",
        [
            "El escaneo es de solo lectura. No cambia nada en tu equipo.",
            "La lista segura y los datos personales o en uso prevalecen.",
            "Solo lo Seguro puede preseleccionarse; Conservar nunca se limpia.",
        ],
    ),
    (
        "Tú decides. Y puedes dar marcha atrás.",
        [
            "Confirmas la limpieza. Los elementos van a la Papelera por defecto.",
            "Usa «Restaurar última limpieza» para recuperarlos.",
            "Informes y aprendizaje son locales: sin telemetría.",
        ],
    ),
];

fn numbered_detail(index: usize, detail: &str) -> String {
    format!("{}. {detail}", index + 1)
}

fn next_about_page(page: usize, delta: isize) -> usize {
    page.saturating_add_signed(delta)
        .min(ABOUT_PAGES.len().saturating_sub(1))
}

fn chevron_points(center: egui::Pos2, direction: f32) -> [egui::Pos2; 3] {
    [
        center + egui::vec2(direction * 4.0, 0.0),
        center + egui::vec2(-direction * 3.0, -5.0),
        center + egui::vec2(-direction * 3.0, 5.0),
    ]
}

fn pager_button(ui: &mut egui::Ui, direction: f32, enabled: bool) -> bool {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(28.0, 28.0), egui::Sense::click());
    let pressed = enabled && response.is_pointer_button_down_on();
    let face = if !enabled {
        PANEL_BG
    } else if pressed {
        egui::Color32::from_rgb(0xB4, 0xB4, 0xB4)
    } else if response.hovered() {
        theme::LIGHT_FACE
    } else {
        PANEL_BG
    };
    widgets::paint98_box(ui, rect, pressed, face);

    let center = rect.center();
    let points = chevron_points(center, direction);
    let color = if enabled {
        theme::TEXT
    } else {
        theme::DISABLED
    };
    let stroke = egui::Stroke::new(1.8_f32, color);
    let painter = ui.painter();
    painter.line_segment([points[0], points[1]], stroke);
    painter.line_segment([points[0], points[2]], stroke);
    enabled && response.clicked()
}

fn glint_progress(time: f64) -> f32 {
    let phase = (time.rem_euclid(2.8) / 1.4) as f32;
    if phase <= 1.0 {
        phase
    } else {
        2.0 - phase
    }
}

fn draw_animated_icon(ui: &mut egui::Ui, app: &App, time: f64) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(44.0, 44.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.image(
        app.icon_texture.id(),
        rect,
        egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1.0, 1.0)),
        egui::Color32::WHITE,
    );

    let scale = rect.width() / 32.0;
    let x = rect.left() + (7.0 + glint_progress(time) * 18.0) * scale;
    let y = rect.top() + 6.5 * scale;
    let glint = egui::Color32::from_rgb(0xFF, 0xFF, 0xA0);
    painter.rect_filled(
        egui::Rect::from_center_size(egui::pos2(x, y), egui::vec2(5.0 * scale, scale)),
        0.0,
        glint,
    );
    painter.rect_filled(
        egui::Rect::from_center_size(egui::pos2(x, y), egui::vec2(scale, 5.0 * scale)),
        0.0,
        glint,
    );
    painter.rect_filled(
        egui::Rect::from_center_size(egui::pos2(x, y), egui::vec2(scale, scale)),
        0.0,
        egui::Color32::WHITE,
    );
}

pub fn dialog(app: &mut App, ctx: &egui::Context) {
    if !app.about_open {
        return;
    }
    let mut close = false;

    let time = ctx.input(|input| input.time);
    ctx.request_repaint_after(std::time::Duration::from_millis(40));
    let page_id = egui::Id::new(ABOUT_PAGE_ID);
    let mut page = ctx
        .data(|data| data.get_temp::<usize>(page_id))
        .unwrap_or(0)
        .min(ABOUT_PAGES.len() - 1);
    let mut page_delta = 0;

    egui::Window::new(egui::RichText::new("Acerca de Rusty-Cleaner").strong())
        .collapsible(false)
        .resizable(false)
        .title_bar(false)
        .fixed_size(egui::vec2(ABOUT_DIALOG_SIZE.x, ABOUT_DIALOG_SIZE.y))
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .frame(
            egui::Frame::default()
                .fill(PANEL_BG)
                .stroke(egui::Stroke::new(
                    2.0_f32,
                    egui::Color32::from_rgb(0x40, 0x40, 0x40),
                ))
                .inner_margin(10.0),
        )
        .show(ctx, |ui| {
            widgets::title_strip(ui, "Acerca de Rusty-Cleaner");
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                draw_animated_icon(ui, app, time);
                ui.add_space(4.0);
                ui.vertical(|ui| {
                    ui.label(egui::RichText::new("Rusty-Cleaner").strong().size(17.0));
                    ui.add_space(1.0);
                    ui.label(
                        egui::RichText::new(format!("Versión {}", env!("CARGO_PKG_VERSION")))
                            .color(theme::DISABLED),
                    );
                    ui.add_space(3.0);
                    ui.label("Limpieza segura para Windows");
                });
            });
            ui.add_space(16.0);
            let (title, details) = ABOUT_PAGES[page];
            ui.allocate_ui_with_layout(
                egui::vec2(ui.available_width(), ABOUT_PAGE_CONTENT_HEIGHT),
                egui::Layout::top_down(egui::Align::Min).with_main_wrap(true),
                |ui| {
                    ui.with_layout(
                        egui::Layout::top_down(egui::Align::Min).with_main_wrap(true),
                        |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(egui::RichText::new(title).strong().size(16.0));
                            ui.add_space(12.0);
                            for (index, detail) in details.iter().enumerate() {
                                ui.add(
                                    egui::Label::new(numbered_detail(index, detail))
                                        .wrap()
                                        .halign(egui::Align::Min),
                                );
                                if index + 1 < details.len() {
                                    ui.add_space(10.0);
                                }
                            }
                        },
                    );
                },
            );
            ui.add_space(12.0);
            let (rule, _) =
                ui.allocate_exact_size(egui::vec2(ui.available_width(), 2.0), egui::Sense::hover());
            ui.painter().hline(
                rule.x_range(),
                rule.center().y,
                egui::Stroke::new(1.0_f32, theme::BEVEL_DARK),
            );
            ui.painter().hline(
                rule.x_range(),
                rule.center().y + 1.0,
                egui::Stroke::new(1.0_f32, theme::BEVEL_LIGHT),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if pager_button(ui, -1.0, page > 0) {
                    page_delta = -1;
                }
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(format!("Página {} de {}", page + 1, ABOUT_PAGES.len()))
                        .color(theme::DISABLED),
                );
                ui.add_space(6.0);
                if pager_button(ui, 1.0, page + 1 < ABOUT_PAGES.len()) {
                    page_delta = 1;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if widgets::button98(ui, "Cerrar", egui::vec2(0.0, 24.0), true) {
                        close = true;
                    }
                });
            });
        });

    if page_delta != 0 {
        page = next_about_page(page, page_delta);
        ctx.data_mut(|data| data.insert_temp(page_id, page));
    }

    if close || ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.about_open = false;
        ctx.data_mut(|data| data.insert_temp(page_id, 0_usize));
    }
}

#[cfg(test)]
mod tests {
    use super::{
        chevron_points, glint_progress, next_about_page, numbered_detail, ABOUT_DIALOG_SIZE,
        ABOUT_PAGES,
    };
    use eframe::egui;

    #[test]
    fn glint_travels_back_and_forth_over_the_icon() {
        assert!(glint_progress(0.0).abs() < 1e-6);
        assert!((glint_progress(0.7) - 0.5).abs() < 1e-6);
        assert!((glint_progress(1.4) - 1.0).abs() < 1e-6);
        assert!((glint_progress(2.1) - 0.5).abs() < 1e-6);
        assert!(glint_progress(2.8).abs() < 1e-6);
    }

    #[test]
    fn about_pages_cover_discovery_explanations_and_reversible_cleaning() {
        let copy = ABOUT_PAGES
            .iter()
            .flat_map(|(title, details)| std::iter::once(*title).chain(details.iter().copied()))
            .collect::<Vec<_>>()
            .join(" ");

        for phrase in [
            "cachés",
            "Seguro, Revisar y Conservar",
            "qué podrías perder",
            "Papelera",
            "Restaurar última limpieza",
            "sin telemetría",
        ] {
            assert!(copy.contains(phrase), "missing copy: {phrase}");
        }
    }

    #[test]
    fn pager_chevrons_point_in_the_requested_direction() {
        let center = egui::pos2(12.0, 12.0);
        let left = chevron_points(center, -1.0);
        let right = chevron_points(center, 1.0);

        assert!(left[0].x < center.x);
        assert!(left[1].x > center.x);
        assert!(right[0].x > center.x);
        assert!(right[1].x < center.x);
        assert_eq!(left[1].y, right[1].y);
        assert_eq!(left[2].y, right[2].y);
    }

    #[test]
    fn numbered_details_share_a_left_aligned_prefix() {
        assert_eq!(numbered_detail(0, "Primer texto"), "1. Primer texto");
        assert_eq!(numbered_detail(1, "Segundo texto"), "2. Segundo texto");
        assert_eq!(numbered_detail(2, "Tercer texto"), "3. Tercer texto");
    }

    #[test]
    fn about_dialog_uses_a_fixed_window_size() {
        assert_eq!(ABOUT_DIALOG_SIZE.x, 480.0);
        assert_eq!(ABOUT_DIALOG_SIZE.y, 440.0);
    }

    #[test]
    fn about_page_navigation_stays_within_the_four_pages() {
        assert_eq!(next_about_page(0, -1), 0);
        assert_eq!(next_about_page(0, 1), 1);
        assert_eq!(next_about_page(3, 1), 3);
        assert_eq!(next_about_page(3, -1), 2);
    }
}
