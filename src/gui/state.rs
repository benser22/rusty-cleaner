//! Application state, worker threads and result channels.
//! The GUI never runs business logic on the paint thread.

use eframe::egui;
use std::sync::mpsc::{self, Receiver};

use crate::domain::finding::Finding;
use crate::engine::{cleaner, deep, find, safety, scanner};
use crate::ports::{env, trash::SystemTrash};
use crate::storage::whitelist;
use crate::util;

/// A message a worker thread delivers to the paint thread.
pub enum Msg {
    Scan {
        findings: Vec<Finding>,
        warnings: Vec<String>,
    },
    Deep {
        findings: Vec<deep::DeepFinding>,
        warnings: Vec<String>,
    },
    Find {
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
    Deep,
    Find,
    Whitelist,
}

pub struct App {
    pub tab: Tab,
    pub busy: bool,
    pub status: String,

    // App selector shared by Scan and Orphans
    pub selected_app: Option<String>,
    pub apps: Vec<String>,
    pub combo_open: bool,

    // Find files
    pub find_path: String,
    pub find_min_size: String,
    pub find_age: String,

    // Whitelist
    pub whitelist_paths: Vec<String>,
    pub whitelist_input: String,

    // Results and selection
    pub findings: Vec<Finding>,
    pub deep_findings: Vec<deep::DeepFinding>,
    pub warnings: Vec<String>,
    pub checked: Vec<bool>,
    pub confirm_open: bool,

    pub receiver: Option<Receiver<Msg>>,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply_win98_style(&cc.egui_ctx);
        let whitelist_paths = match whitelist::default_path() {
            Ok(path) => whitelist::load_from(&path),
            Err(_) => Vec::new(),
        };

        Self {
            tab: Tab::Scan,
            busy: false,
            status: "Solo lectura: escanear no modifica nada.".into(),
            selected_app: None,
            apps: crate::domain::rule::catalog()
                .into_iter()
                .map(|r| r.app)
                .collect(),
            combo_open: false,
            find_path: "%USERPROFILE%\\Downloads".into(),
            find_min_size: String::new(),
            find_age: String::new(),
            whitelist_paths,
            whitelist_input: String::new(),
            findings: Vec::new(),
            deep_findings: Vec::new(),
            warnings: Vec::new(),
            checked: Vec::new(),
            confirm_open: false,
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
        self.checked = vec![false; self.findings.len()];
        let total: u64 = self.findings.iter().map(|f| f.size_bytes).sum();
        self.status = if self.findings.is_empty() {
            format!("{origin}: sin resultados.")
        } else {
            format!(
                "{origin}: {} hallazgo(s), {}. Marca los que quieras limpiar.",
                self.findings.len(),
                util::human(total)
            )
        };
    }

    pub fn start_scan(&mut self, ctx: &egui::Context) {
        self.busy = true;
        self.status = "Escaneando ubicaciones del catálogo…".into();
        self.findings.clear();
        self.checked.clear();
        let app = self.selected_app.clone();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let rules = crate::domain::rule::catalog();
            let selected: Vec<_> = match &app {
                Some(name) => rules
                    .into_iter()
                    .filter(|r| r.app.eq_ignore_ascii_case(name))
                    .collect(),
                None => rules,
            };
            let vars = env::system_vars();
            let mut findings = Vec::new();
            let mut warnings = Vec::new();
            for r in &selected {
                for path in &r.paths {
                    let expanded = crate::domain::rule::expand_path(path, &vars);
                    if let Some(finding) = scanner::collect(r, &expanded, &mut warnings) {
                        findings.push(finding);
                    }
                }
            }
            let _ = tx.send(Msg::Scan { findings, warnings });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    pub fn start_deep_scan(&mut self, ctx: &egui::Context) {
        self.busy = true;
        self.status = "Analizando huellas por varias raíces (solo lectura)…".into();
        self.deep_findings.clear();
        let app = self.selected_app.clone();
        let whitelisted = self.load_whitelist();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let vars = env::system_vars();
            let mut warnings = Vec::new();
            let findings = deep::scan_deep(
                &vars,
                app.as_deref(),
                &whitelisted,
                &whitelisted,
                &mut warnings,
            );
            let _ = tx.send(Msg::Deep { findings, warnings });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    pub fn start_find(&mut self, ctx: &egui::Context) {
        let mut opts = find::FindOptions::default();
        if !self.find_min_size.trim().is_empty() {
            match util::parse_size(&self.find_min_size) {
                Ok(bytes) => opts.min_size = Some(bytes),
                Err(e) => {
                    self.status = e;
                    return;
                }
            }
        }
        if !self.find_age.trim().is_empty() {
            match util::parse_age(&self.find_age) {
                Ok(d) => opts.older_than = Some(std::time::SystemTime::now() - d),
                Err(e) => {
                    self.status = e;
                    return;
                }
            }
        }

        let path = self.find_path.clone();
        self.busy = true;
        self.status = format!("Buscando en {}…", path);
        self.findings.clear();
        self.checked.clear();
        let excluded = self.load_whitelist();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut warnings = Vec::new();
            let findings =
                find::find_files(std::path::Path::new(&path), &opts, &excluded, &mut warnings);
            let _ = tx.send(Msg::Find { findings, warnings });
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
            Ok(Msg::Deep { findings, warnings }) => {
                self.busy = false;
                self.receiver = None;
                self.deep_findings = findings;
                self.warnings = warnings;
                self.status = deep_status_summary(&self.deep_findings, &self.warnings);
            }
            Ok(Msg::Find { findings, warnings }) => {
                self.busy = false;
                self.receiver = None;
                self.set_results(findings, warnings, "Búsqueda");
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

/// Summary of a deep round for the status bar.
fn deep_status_summary(findings: &[deep::DeepFinding], warnings: &[String]) -> String {
    if findings.is_empty() {
        return format!(
            "Profundo: sin resultados ({} aviso(s)). Solo lectura.",
            warnings.len()
        );
    }
    let orphans = findings
        .iter()
        .filter(|finding| finding.status == deep::OrphanStatus::Orphan)
        .count();
    let unverified = findings
        .iter()
        .filter(|finding| finding.status == deep::OrphanStatus::Unverified)
        .count();
    let total: u64 = findings.iter().map(|finding| finding.size_bytes).sum();
    format!(
        "Profundo: {} hallazgo(s), {} huérfano(s), {} dudoso(s), {}. Solo lectura.",
        findings.len(),
        orphans,
        unverified,
        util::human(total)
    )
}

/// Exposes the `egui` type to the `App` methods in `views`.
pub type Ctx = egui::Context;
