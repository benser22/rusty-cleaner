//! Graphical interface with a Windows 98 look.
//! Reuses the engine (scan, deep, find, clean, whitelist); the CLI stays the same.
//!
//! Split: `theme` (colors and styles), `widgets` (hand-painted
//! controls), `state` (state, threads and channels) and `views` (screens).

pub mod animation;
pub mod state;
pub mod theme;
pub mod views;
pub mod widgets;

use eframe::egui;

use state::{App, Tab};

pub fn run(admin: bool) -> Result<(), eframe::Error> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Rusty-Cleaner")
            .with_inner_size([1024.0, 620.0])
            .with_icon(load_icon())
            // The native frame is replaced by the retro title bar in
            // `views::titlebar`.
            .with_decorations(false),
        ..Default::default()
    };
    eframe::run_native(
        "Rusty-Cleaner",
        options,
        Box::new(|cc| {
            disable_rounded_corners(cc);
            Ok(Box::new(App::new(cc, admin)))
        }),
    )
}

/// Windows 11 rounds window corners by default; Windows 98 did not.
/// Asks DWM not to round them, binding `dwmapi.dll` at runtime so no
/// new linking dependency is needed.
/// The FFI calls live here and nowhere else in the crate.
#[allow(unsafe_code)]
fn disable_rounded_corners(cc: &eframe::CreationContext<'_>) {
    #[cfg(windows)]
    {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};

        let Ok(handle) = cc.window_handle() else {
            return;
        };
        let Ok(handle) = handle.window_handle() else {
            return;
        };
        let RawWindowHandle::Win32(win32) = handle.as_raw() else {
            return;
        };
        let hwnd = win32.hwnd.get();

        type DwmSetWindowAttributeFn =
            unsafe extern "system" fn(isize, u32, *const u32, u32) -> i32;
        // DWMWA_WINDOW_CORNER_PREFERENCE and DWMWCP_DONOTROUND.
        const CORNER_PREFERENCE: u32 = 33;
        const DO_NOT_ROUND: u32 = 1;

        unsafe extern "system" {
            fn LoadLibraryA(name: *const i8) -> isize;
            fn GetProcAddress(module: isize, name: *const i8) -> isize;
        }

        unsafe {
            let module = LoadLibraryA(c"dwmapi.dll".as_ptr());
            if module == 0 {
                return;
            }
            let address = GetProcAddress(module, c"DwmSetWindowAttribute".as_ptr());
            if address == 0 {
                return;
            }
            let set = std::mem::transmute::<isize, DwmSetWindowAttributeFn>(address);
            let preference = DO_NOT_ROUND;
            let _ = set(hwnd, CORNER_PREFERENCE, &preference, 4);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = cc;
    }
}

/// The raw RGBA pixels of the icon, shared by the window icon and
/// the title bar texture.
pub(crate) fn icon_pixels() -> Vec<u8> {
    const W: u32 = 32;
    const H: u32 = 32;
    const NAVY: [u8; 4] = [0x00, 0x00, 0x80, 0xFF];
    const FACE: [u8; 4] = [0xC0, 0xC0, 0xC0, 0xFF];
    const DARK: [u8; 4] = [0x80, 0x80, 0x80, 0xFF];
    const WHITE: [u8; 4] = [0xFF, 0xFF, 0xFF, 0xFF];

    let mut pixels = vec![0u8; (W * H * 4) as usize];
    let mut fill = |x0: i32, y0: i32, x1: i32, y1: i32, color: [u8; 4]| {
        for y in y0..=y1 {
            for x in x0..=x1 {
                if x < 0 || y < 0 || x >= W as i32 || y >= H as i32 {
                    continue;
                }
                let index = ((y * W as i32 + x) * 4) as usize;
                pixels[index..index + 4].copy_from_slice(&color);
            }
        }
    };

    // Lid handle and lid, white face with navy bevel edges.
    fill(13, 2, 18, 4, NAVY);
    fill(6, 5, 25, 8, NAVY);
    fill(7, 5, 24, 7, FACE);
    fill(7, 5, 24, 5, WHITE);

    // Body: navy outline, gray face, dark vertical stripes.
    fill(8, 8, 23, 28, NAVY);
    fill(9, 9, 22, 27, FACE);
    fill(13, 9, 13, 27, DARK);
    fill(18, 9, 18, 27, DARK);

    pixels
}

/// Window icon generated on the fly: a retro trash can, pixel by
/// pixel. No external file; transparent background.
fn load_icon() -> egui::IconData {
    egui::IconData {
        width: 32,
        height: 32,
        rgba: icon_pixels(),
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // A close with a pending session asks first (plan section 6.6).
        self.handle_exit_request(ctx);
        // The Rendimiento sampler rests only while the window is minimized.
        let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        self.resources
            .paused
            .store(minimized, std::sync::atomic::Ordering::Relaxed);
        self.poll_messages(ctx);
        self.refresh_bin_status(ctx);
        views::titlebar::title_bar(self, ctx);
        views::tabs(self, ctx);
        match self.tab {
            Tab::Scan => views::scan::toolbar(self, ctx),
            Tab::Analyze => views::analysis::bar(self, ctx),
            Tab::Resources => views::resources::bar(self, ctx),
            Tab::Apps => views::apps::bar(self, ctx),
            Tab::Whitelist => views::whitelist::bar(self, ctx),
        }
        // Panels first, CentralPanel last: otherwise the status bar
        // overlaps the bottom of the snake canvas and it looks cut.
        views::status_bar(self, ctx);
        views::results(self, ctx);
        views::warnings_dialog(self, ctx);
        views::confirm::dialog(self, ctx);
        views::analysis::confirm_dialog_public(self, ctx);
        views::apps::confirm_dialog_public(self, ctx);
        views::about::dialog(self, ctx);
        views::resources::detail_dialog(self, ctx);
        views::resources::group_detail_dialog(self, ctx);
        views::resources::restore_dialog(self, ctx);
        views::resources::close_dialog(self, ctx);
        views::resources::stop_dialog(self, ctx);
        views::exit::dialog(self, ctx);
    }
}
