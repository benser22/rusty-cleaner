//! Graphical interface with a Windows 98 look.
//! Reuses the engine (scan, deep, find, clean, whitelist); the CLI stays the same.
//!
//! Split: `theme` (colors and styles), `widgets` (hand-painted
//! controls), `state` (state, threads and channels) and `views` (screens).

pub mod state;
pub mod theme;
pub mod views;
pub mod widgets;

use eframe::egui;

use state::{App, Tab};

pub fn run() -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("rusty-cleaner")
            .with_inner_size([820.0, 560.0])
            .with_icon(load_icon()),
        ..Default::default()
    };
    eframe::run_native(
        "rusty-cleaner",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}

/// Icon generated on the fly: blue square with a border, no external file.
fn load_icon() -> egui::IconData {
    let (w, h) = (32u32, 32u32);
    let mut pixels = Vec::with_capacity((w * h * 4) as usize);
    for y in 0..h {
        for x in 0..w {
            let (r, g, b) = if x < 2 || x >= w - 2 || y < 2 || y >= h - 2 {
                (0, 0, 128)
            } else {
                (192, 192, 192)
            };
            pixels.extend_from_slice(&[r, g, b, 255]);
        }
    }
    egui::IconData {
        width: w,
        height: h,
        rgba: pixels,
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_messages();
        views::tabs(self, ctx);
        match self.tab {
            Tab::Scan => views::scan::toolbar(self, ctx),
            Tab::Deep => views::deep::toolbar(self, ctx),
            Tab::Find => views::find::controls(self, ctx),
            Tab::Whitelist => views::whitelist::bar(self, ctx),
        }
        views::results(self, ctx);
        views::status_bar(self, ctx);
        views::confirm::dialog(self, ctx);
    }
}
