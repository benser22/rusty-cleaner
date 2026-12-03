//! Application state, worker threads and result channels.
//! The GUI never runs business logic on the paint thread.

use eframe::egui;
use std::collections::BTreeSet;
use std::sync::mpsc::{self, Receiver};

use crate::domain::finding::Finding;
use crate::domain::rule::Category;
use crate::engine::{cleaner, deep, safety, scanner};
use crate::ports::{env, trash::SystemTrash};
use crate::storage::whitelist;
use crate::util;

/// A message a worker thread delivers to the paint thread.
pub enum Msg {
    Scan {
        findings: Vec<Finding>,
        warnings: Vec<String>,
    },
    Clean {
        moved: usize,
        bytes: u64,
        moved_paths: Vec<String>,
        errors: Vec<String>,
    },
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tab {
    Scan,
    Whitelist,
}

pub struct App {
    /// Window icon as a texture, shown in the retro title bar.
    pub icon_texture: egui::TextureHandle,
    pub tab: Tab,
    pub busy: bool,
    pub status: String,

    // Category selector of the unified scan tab
    pub categories: BTreeSet<Category>,

    // Whitelist
    pub whitelist_paths: Vec<String>,
    pub whitelist_input: String,

    // Results and selection
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub checked: Vec<bool>,
    pub confirm_open: bool,
    pub about_open: bool,

    pub receiver: Option<Receiver<Msg>>,

    // Keep repainting through a minimize/restore cycle, so egui
    // re-reads the real window size (a lone `Resized` event does not
    // trigger an eframe repaint on Windows).
    pub was_minimized: bool,
    pub restore_repaint_until: Option<std::time::Instant>,
}

impl App {
    /// The user pressed our minimize button: arm the repaint watch
    /// that keeps frames flowing while minimized.
    pub fn minimize_clicked(&mut self, ctx: &egui::Context) {
        self.was_minimized = true;
        self.restore_repaint_until = None;
        ctx.request_repaint_after(std::time::Duration::from_millis(100));
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply_win98_style(&cc.egui_ctx);
        let whitelist_paths = match whitelist::default_path() {
            Ok(path) => whitelist::load_from(&path),
            Err(_) => Vec::new(),
        };

        let mut categories = BTreeSet::new();
        categories.insert(Category::Temp);
        categories.insert(Category::BrowserCache);

        let icon_image =
            egui::ColorImage::from_rgba_unmultiplied([32, 32], &crate::gui::icon_pixels());
        let icon_texture =
            cc.egui_ctx
                .load_texture("app-icon", icon_image, egui::TextureOptions::NEAREST);

        Self {
            icon_texture,
            tab: Tab::Scan,
            busy: false,
            status: "Solo lectura: escanear no modifica nada.".into(),
            categories,
            whitelist_paths,
            whitelist_input: String::new(),
            findings: Vec::new(),
            warnings: Vec::new(),
            checked: Vec::new(),
            confirm_open: false,
            about_open: false,
            was_minimized: false,
            restore_repaint_until: None,
            receiver: None,
        }
    }

    pub fn load_whitelist(&self) -> Vec<String> {
        match whitelist::default_path() {
            Ok(path) => whitelist::load_from(&path),
            Err(_) => Vec::new(),
        }
    }

    pub fn selected_indices(&self) -> Vec<usize> {
        self.checked
            .iter()
            .enumerate()
            .filter(|(_, &on)| on)
            .map(|(i, _)| i)
            .collect()
    }

    pub fn selected_bytes(&self) -> u64 {
        self.selected_indices()
            .iter()
            .filter_map(|&i| self.findings.get(i))
            .map(|f| f.size_bytes)
            .sum()
    }

    /// Applies a result batch and clears the selection. The whitelist
    /// has priority: nothing from it ever appears.
    pub fn set_results(&mut self, findings: Vec<Finding>, warnings: Vec<String>, origin: &str) {
        self.warnings = warnings;
        let blocked = self.load_whitelist();
        self.findings = findings
            .into_iter()
            .filter(|f| !safety::is_excluded(&f.path, &blocked))
            .collect();
        scanner::dedupe_findings(&mut self.findings);
        self.checked = vec![false; self.findings.len()];
        self.status = scan_status_summary(&self.findings, &self.warnings, origin);
    }

    pub fn start_scan(&mut self, ctx: &egui::Context) {
        self.busy = true;
        self.status = "Escaneando las categorías marcadas…".into();
        self.findings.clear();
        self.checked.clear();
        let categories: Vec<Category> = self.categories.iter().copied().collect();
        let whitelisted = self.load_whitelist();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let rules = crate::domain::rule::catalog();
            let vars = env::system_vars();
            let context = scanner::ScanContext {
                vars: &vars,
                now: std::time::SystemTime::now(),
            };
            let mut findings = Vec::new();
            let mut warnings = Vec::new();

            // Shallow categories: fixed rules, measured read-only.
            let shallow: Vec<Category> = categories
                .iter()
                .copied()
                .filter(|c| *c != Category::AppLeftover)
                .collect();
            if !shallow.is_empty() {
                findings.extend(scanner::collect_categories(
                    &context,
                    &rules,
                    &shallow,
                    &mut warnings,
                ));
            }

            // Restos of apps: the deep footprint engine; only orphans
            // become cleanable findings.
            if categories.contains(&Category::AppLeftover) {
                // The deep engine always sees the whole catalog: no
                // app filter in the GUI.
                let deep_findings =
                    deep::scan_deep(&vars, None, &whitelisted, &whitelisted, &mut warnings);
                let residual = deep_findings
                    .iter()
                    .filter(|f| f.status == deep::OrphanStatus::Residual)
                    .count();
                let unverified = deep_findings
                    .iter()
                    .filter(|f| f.status == deep::OrphanStatus::Unverified)
                    .count();
                if residual > 0 {
                    warnings.push(format!(
                        "{residual} hallazgo(s) con la app aún instalada: solo evidencia, no se limpian"
                    ));
                }
                if unverified > 0 {
                    warnings.push(format!(
                        "{unverified} hallazgo(s) sin prueba de desinstalación: no se recomienda borrarlos"
                    ));
                }
                findings.extend(deep::orphan_findings(&deep_findings));
            }

            let _ = tx.send(Msg::Scan { findings, warnings });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    pub fn start_clean(&mut self, ctx: &egui::Context, indices: Vec<usize>) {
        let items: Vec<Finding> = indices
            .iter()
            .filter_map(|&i| self.findings.get(i).cloned())
            .collect();
        self.confirm_open = false;
        self.busy = true;
        self.status = format!("Moviendo {} elemento(s) a la Papelera…", items.len());
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let outcome = (|| -> Result<_, String> {
                let roots = env::profile_roots(&env::system_vars()).map_err(|e| e.to_string())?;
                let whitelisted = whitelist::default_path()
                    .map(|path| whitelist::load_from(&path))
                    .unwrap_or_default();
                let (valid, rejected) = cleaner::revalidate(&items, &roots, &whitelisted);
                let errors: Vec<String> = rejected
                    .iter()
                    .map(|r| format!("{}: {}", r.path, r.error.clone().unwrap_or_default()))
                    .collect();
                let (moved_paths, bytes, move_errors) =
                    cleaner::move_to_trash(&valid, &SystemTrash);
                Ok((moved_paths, bytes, errors, move_errors))
            })();

            let msg =
                match outcome {
                    Ok((moved_paths, bytes, mut errors, move_errors)) => {
                        errors.extend(move_errors.iter().map(|r| {
                            format!("{}: {}", r.path, r.error.clone().unwrap_or_default())
                        }));
                        Msg::Clean {
                            moved: moved_paths.len(),
                            bytes,
                            moved_paths,
                            errors,
                        }
                    }
                    Err(e) => Msg::Clean {
                        moved: 0,
                        bytes: 0,
                        moved_paths: Vec::new(),
                        errors: vec![e],
                    },
                };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    pub fn whitelist_save(&mut self) {
        let Some(path) = whitelist::default_path().ok() else {
            self.status = "No se pudo resolver la ruta de la whitelist.".into();
            return;
        };
        let wl = whitelist::Whitelist {
            schema_version: 1,
            paths: self.whitelist_paths.clone(),
        };
        match whitelist::save_to(&path, &wl) {
            Ok(()) => self.status = format!("Whitelist guardada en {}", path.display()),
            Err(e) => self.status = e.to_string(),
        }
    }

    /// Consumes thread messages and updates state. Called at the
    /// beginning of each frame.
    pub fn poll_messages(&mut self) {
        let Some(rx) = &self.receiver else { return };
        match rx.try_recv() {
            Ok(Msg::Scan { findings, warnings }) => {
                self.busy = false;
                self.receiver = None;
                self.set_results(findings, warnings, "Escaneo");
            }
            Ok(Msg::Clean {
                moved,
                bytes,
                moved_paths,
                errors,
            }) => {
                self.busy = false;
                self.receiver = None;
                self.findings.retain(|f| !moved_paths.contains(&f.path));
                self.checked = vec![false; self.findings.len()];
                if errors.is_empty() {
                    self.status = format!(
                        "Listo: {moved} elemento(s) movidos a la Papelera ({}).",
                        util::human(bytes)
                    );
                } else {
                    self.warnings = errors.clone();
                    self.status = format!(
                        "Listo con avisos: {moved} movido(s), {} error(es).",
                        errors.len()
                    );
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                self.receiver = None;
                self.busy = false;
            }
            Err(mpsc::TryRecvError::Empty) => {}
        }
    }
}

use crate::gui::theme;

/// Status-bar summary with totals per category. The review count
/// goes inside the same list, so no sentence shows a loose suffix.
fn scan_status_summary(findings: &[Finding], warnings: &[String], origin: &str) -> String {
    if findings.is_empty() {
        return format!(
            "{origin}: sin resultados ({} aviso(s)). Solo lectura.",
            warnings.len()
        );
    }
    let mut parts: Vec<String> = Vec::new();
    for category in [
        Category::Temp,
        Category::BrowserCache,
        Category::DevCache,
        Category::AppCache,
        Category::AppLeftover,
    ] {
        let group: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.category == Some(category))
            .collect();
        if group.is_empty() {
            continue;
        }
        let bytes: u64 = group.iter().map(|f| f.size_bytes).sum();
        parts.push(format!(
            "{} {} ({})",
            group.len(),
            crate::presentation::labels::category_label(Some(category)),
            util::human(bytes)
        ));
    }
    let review = findings.iter().filter(|f| f.review).count();
    if review > 0 {
        parts.push(format!("{review} Grande (> 2 GB)"));
    }

    format!(
        "{origin}: {} hallazgo(s) — {}. Marca los que quieras limpiar.",
        findings.len(),
        parts.join(", "),
    )
}

impl App {
    /// Bold selection segment of the status bar, recomputed every
    /// frame from the checkbox state. `None` when nothing is checked.
    pub fn selection_line(&self) -> Option<String> {
        if self.busy || self.findings.is_empty() {
            return None;
        }
        let selected = self.selected_indices().len();
        if selected == 0 {
            return None;
        }
        Some(format!(
            "Marcados: {selected} de {} ({}).",
            self.findings.len(),
            util::human(self.selected_bytes())
        ))
    }

    /// Event segment of the status bar. While the user is selecting,
    /// the «marca los que quieras limpiar» instruction is dropped.
    pub fn status_line(&self) -> String {
        if self.busy || self.findings.is_empty() || self.selection_line().is_none() {
            return self.status.clone();
        }
        match self.status.strip_suffix(" Marca los que quieras limpiar.") {
            Some(base) => format!("{base}."),
            None => self.status.clone(),
        }
    }
}

/// Exposes the `egui` type to the `App` methods in `views`.
pub type Ctx = egui::Context;
