//! Application state, worker threads and result channels.
//! The GUI never runs business logic on the paint thread.

pub mod resources;

use eframe::egui;
use std::collections::{BTreeSet, HashSet};
use std::sync::mpsc::{self, Receiver};

use crate::domain::assessment::Recommendation;
use crate::domain::finding::Finding;
use crate::domain::report::ReportSummary;
use crate::domain::rule::Category;
use crate::engine::{
    cleaner, disable, discovery, inventory, leftovers, restore_clean, safety, scanner,
};
use crate::gui::animation::SnakeScene;
use crate::ports::{env, trash::SystemTrash};
use crate::storage::decision_history::{self, Decision, DecisionHistory};
use crate::storage::{clean_manifest, system_actions, whitelist};
use crate::util;

/// True when an OS error looks like missing elevation.
pub fn is_access_denied(error: &str) -> bool {
    error.to_lowercase().contains("denied")
        || error.contains("acceso denegado")
        || error.contains("Acceso denegado")
}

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
    /// Interim clean progress: items already processed and total
    /// planned, delivered repeatedly while the worker works.
    Progress { done: usize, total: usize },
    /// The app inventory of the Apps tab, collected read-only.
    Apps { inventory: inventory::Inventory },
    /// System entries disabled with their report of backups.
    DisableDone {
        moved: Vec<String>,
        errors: Vec<String>,
        needs_admin: bool,
    },
    /// The last disable batch restored, best effort.
    RestoreDone {
        restored: Vec<String>,
        errors: Vec<String>,
    },
    /// The last cleaning batch moved back from the Recycle Bin.
    RestoreCleanDone {
        restored: Vec<String>,
        errors: Vec<String>,
    },
    /// The Recycle Bin was emptied (or the attempt failed).
    EmptyDone { error: Option<String> },
    /// Recycle Bin summary plus whether each restore has a pending
    /// batch, for the tab-bar tooltip and the restore buttons.
    BinStatus {
        items: usize,
        bytes: u64,
        clean_restorable: usize,
        disable_pending: bool,
        elevated: bool,
    },
    /// The UAC relaunch failed or was cancelled: nothing happened.
    ElevateFailed { error: String },
    /// The uninstaller launch for one app finished.
    UninstallDone { name: String, error: Option<String> },
    /// The disk analysis finished.
    Analysis {
        findings: Vec<Finding>,
        /// Duplicate groups as indices into `findings` (empty when
        /// the run was the large/old listing).
        groups: Vec<Vec<usize>>,
        /// Bytes recoverable by keeping one copy per duplicate group.
        wasted: u64,
        error: Option<String>,
    },
    /// Selected analysis items were moved to the Recycle Bin.
    AnalysisClean {
        moved: usize,
        bytes: u64,
        moved_paths: Vec<String>,
        errors: Vec<String>,
    },
    /// One stored session was replayed; the manifest leaves disk only
    /// when nothing needs a retry.
    SessionRestored {
        session_id: String,
        message: String,
        needs_retry: bool,
        error: Option<String>,
    },
    /// One graceful app close finished and was written to the history.
    AppCloseDone {
        name: String,
        message: String,
        error: Option<String>,
    },
    /// WSL2 or Docker was asked to stop (plan section 9, MVP).
    ServiceStopDone {
        target: StopTarget,
        ok: bool,
        message: String,
    },
    /// Returning the power plan before exiting finished (plan 6.6).
    ExitRestoreDone { error: Option<String> },
}

/// What the confirm dialog will actually do.
#[derive(Clone, Copy, PartialEq)]
pub enum ConfirmKind {
    /// Move the selected findings to the trash.
    Clean,
    /// Disable one system entry reversibly.
    Disable,
    /// Empty the Recycle Bin of every drive (irreversible).
    EmptyTrash,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tab {
    Scan,
    /// Disk analysis: large and old files, read-only listing.
    Analyze,
    /// Rendimiento: live memory/CPU/processes view, read-only.
    Resources,
    Whitelist,
    Apps,
}

/// Column the Apps table is sorted by.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppsSort {
    Name,
    Version,
    Running,
    /// By install location or first executable path.
    Path,
}

/// Sortable columns of the Rendimiento consumers table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourcesSort {
    Name,
    Processes,
    Memory,
    Cpu,
    Window,
}

/// One app close awaiting confirmation from the Rendimiento tab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosePrompt {
    pub name: String,
    pub pid: u32,
}

/// Service the Rendimiento tab can stop once the user confirms (A2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopTarget {
    Wsl,
    Docker,
}

impl StopTarget {
    /// Name shown in the dialog and in the status bar.
    pub fn label(self) -> &'static str {
        match self {
            StopTarget::Wsl => "WSL2",
            StopTarget::Docker => "Docker",
        }
    }
}

/// Outcome of an analysis worker: findings, duplicate groups as
/// finding indices, and wasted bytes for duplicates.
type AnalysisOutcome = Result<(Vec<Finding>, Vec<Vec<usize>>, u64), String>;

/// What the Análisis tab looks for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AnalysisMode {
    /// Large and old files.
    LargeOld,
    /// Exact duplicates by content hash.
    Duplicates,
}

/// Column the analysis table is sorted by.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum AnalysisSort {
    Tag,
    Size,
    Modified,
    Path,
    /// Duplicate groups, one after another.
    Group,
}

/// Column the findings table is sorted by; `None` keeps scan order.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum SortKey {
    Path,
    Category,
    Kind,
    Size,
    Modified,
}

pub struct App {
    /// Window icon as a texture, shown in the retro title bar.
    pub icon_texture: egui::TextureHandle,
    /// Self-running snake shown while a scan has no rows yet.
    pub snake: SnakeScene,
    pub tab: Tab,
    pub busy: bool,
    pub status: String,

    // Category selector of the unified scan tab
    pub categories: BTreeSet<Category>,

    // Whitelist
    pub whitelist_paths: Vec<String>,
    pub whitelist_input: String,

    // Disk analysis results (Analyze tab)
    pub analysis: Vec<Finding>,
    pub analysis_checked: Vec<bool>,
    /// Thresholds for the analysis, chosen in the tab bar.
    pub analysis_limits: crate::engine::analysis::AnalysisLimits,
    pub analysis_sort: Option<AnalysisSort>,
    pub analysis_sort_desc: bool,
    /// What the Análisis tab should look for next.
    pub analysis_mode: AnalysisMode,
    /// Duplicate groups as indices into `analysis`; empty unless the
    /// last run was the duplicate search.
    pub dup_groups: Vec<Vec<usize>>,
    /// Bytes recoverable by keeping one copy per duplicate group.
    pub dup_wasted: u64,
    /// For each analysis item, its duplicate group index; `None`
    /// when the item is not a duplicate.
    pub dup_group_of: Vec<Option<usize>>,
    pub apps_sort: Option<AppsSort>,
    pub apps_sort_desc: bool,
    /// Selected app row, as an index into the inventory; it drives
    /// the bar's Desinstalar button and the selection band.
    pub apps_selected: Option<usize>,
    /// App row waiting for the uninstaller confirmation dialog.
    pub pending_uninstall: Option<usize>,
    /// Confirm dialog for launching an uninstaller.
    pub apps_confirm_open: bool,
    pub analysis_confirm_open: bool,

    // Local decision history and what it suggests this scan
    pub history: DecisionHistory,
    /// Paths already counted in the current scan, so one checkbox
    /// flicker is one decision, not ten.
    pub decided_paths: HashSet<String>,
    /// Whitelist candidates: paths kept three times, never cleaned.
    pub wl_suggestions: Vec<String>,

    // Results and selection
    pub findings: Vec<Finding>,
    pub warnings: Vec<String>,
    pub checked: Vec<bool>,
    /// Live (done, total) of the running clean; `None` when idle or
    /// scanning (the scan total is unknown until it finishes).
    pub progress: Option<(usize, usize)>,
    /// Finding shown in the detail panel (the row under the pointer).
    pub detail: Option<usize>,
    /// Active table sort and direction; `None` keeps scan order.
    pub sort_key: Option<SortKey>,
    pub sort_desc: bool,
    /// Row order of the table: `order[row]` is the findings index
    /// shown at that row. Rebuilt whenever findings or sort change.
    pub order: Vec<usize>,
    pub confirm_open: bool,
    /// Which action the confirm dialog will run.
    pub confirm_kind: ConfirmKind,
    /// The finding the Disable confirm targets.
    pub pending_disable: Option<usize>,
    /// Recycle Bin summary for the empty-trash tooltip: item count
    /// and total original size; `None` until first read.
    pub bin_status: Option<(usize, u64)>,
    /// Items of the last cleaning batch still in the Recycle Bin.
    pub clean_restorable: Option<usize>,
    /// Whether the process runs with administrator rights; decided
    /// once in the startup snapshot.
    pub elevated: bool,
    /// Findings moved to the bin since the current scan; a restore
    /// puts them back in the table without re-scanning.
    cleaned_since_scan: Vec<Finding>,
    /// Whether the system-actions manifest has a batch to restore.
    pub disable_pending: Option<bool>,
    /// One-shot guard: the bin summary is read once at startup.
    bin_status_read: bool,
    pub about_open: bool,
    /// App inventory of the Apps tab; `None` until first read.
    pub inventory: Option<inventory::Inventory>,
    /// Apps tab filter: only apps with a running process.
    pub apps_running_only: bool,
    /// Modal listing the warnings of the last scan and the per-path
    /// errors of the last clean; auto-opens when a clean has errors.
    pub errors_open: bool,

    pub receiver: Option<Receiver<Msg>>,

    // Keep repainting through a minimize/restore cycle, so egui
    // re-reads the real window size (a lone `Resized` event does not
    // trigger an eframe repaint on Windows).
    pub was_minimized: bool,
    pub restore_repaint_until: Option<std::time::Instant>,
    /// Live state of the Rendimiento tab, shared with its sampler.
    pub resources: std::sync::Arc<resources::ResourcesShared>,
    /// Insight index shown in the detail modal of the Rendimiento tab.
    pub resources_detail: Option<usize>,
    /// Frozen order of the consumers table (None = sort on next frame).
    pub resources_order: Option<Vec<String>>,
    /// Active consumers-table sort column (arrow in the header).
    pub resources_sort: Option<ResourcesSort>,
    pub resources_sort_desc: bool,
    /// Selected group name in the consumers table.
    pub resources_selected: Option<String>,
    /// Group name shown in the group detail modal.
    pub resources_group_detail: Option<String>,
    /// Session id awaiting restore confirmation in the Rendimiento tab.
    pub resources_restore_confirm: Option<String>,
    /// App close awaiting confirmation in the Rendimiento tab.
    pub resources_close_confirm: Option<ClosePrompt>,
    /// WSL2/Docker stop awaiting confirmation in the Rendimiento tab.
    pub resources_stop_confirm: Option<StopTarget>,
    /// First click of «Borrar historial»; the second one deletes.
    pub resources_clear_armed: bool,
    /// Text being typed for a new exclusion in the Rendimiento tab.
    pub resources_exclusion_input: String,
    /// One-shot guard: the sampler thread starts on the first visit.
    pub resources_sampler_started: bool,
    /// Exit notice open: a close with a pending session (plan 6.6).
    pub exit_notice: Option<ExitNotice>,
    /// Set once the user accepted the exit: the next close goes through.
    pub exit_allowed: bool,
    /// A worker is returning the power plan before closing.
    pub exit_pending: bool,
    /// Why the power plan could not be returned on exit.
    pub exit_error: Option<String>,
}

/// One stored change listed by the exit notice. `kind` is the token the
/// view maps to its Spanish label, so there is a single wording.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitChange {
    pub pid: Option<u32>,
    pub name: String,
    pub kind: &'static str,
}

/// What a close would leave applied (plan section 6.6): only the power
/// plan returns on exit; process adjustments expire with their process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitNotice {
    pub changes: Vec<ExitChange>,
    pub power_plan: bool,
    pub processes: usize,
    pub sessions: usize,
}

/// Builds the exit notice from the pending manifests. `None` when nothing
/// is stored: closing without a session never asks anything.
pub fn exit_notice(manifests: &[crate::domain::session::SessionManifest]) -> Option<ExitNotice> {
    use crate::domain::session::SessionChange;

    let mut notice = ExitNotice {
        sessions: manifests.len(),
        ..ExitNotice::default()
    };
    for manifest in manifests {
        for change in &manifest.changes {
            notice.changes.push(ExitChange {
                pid: change.pid(),
                name: change
                    .process()
                    .map(|adjust| adjust.name.clone())
                    .unwrap_or_default(),
                kind: change.kind(),
            });
            match change {
                SessionChange::PowerPlan(_) => notice.power_plan = true,
                SessionChange::EfficiencyMode(_) | SessionChange::LowPriority(_) => {
                    notice.processes += 1;
                }
            }
        }
    }
    (!notice.changes.is_empty()).then_some(notice)
}

/// Returns the power plan of every stored session to the previous one
/// (plan section 6.6). Process adjustments are not touched: they expire
/// with their process. Oldest manifest first, so the plan from before the
/// first session ends up active. On failure the manifest stays on disk
/// for a retry and the reason is returned.
pub fn restore_power_on_exit(
    dir: &std::path::Path,
    power: &dyn crate::ports::actions::PowerPlanControl,
) -> Result<(), String> {
    for (path, manifest) in crate::storage::sessions::load_all(dir).into_iter().rev() {
        if !manifest.has_power_plan() {
            continue;
        }
        let report = crate::engine::session::restore_power(power, &manifest);
        let reason = report
            .changes
            .iter()
            .find_map(|change| match &change.status {
                crate::engine::session::ChangeStatus::Failed(reason) => Some(reason.clone()),
                _ => None,
            });
        if let Some(reason) = reason {
            return Err(format!(
                "no se pudo devolver el plan de energía: {reason}. La sesión queda guardada para reintentarlo."
            ));
        }
        crate::storage::sessions::drop_power_changes(dir, &path, &manifest)
            .map_err(|error| format!("no se pudo actualizar {}: {error}", path.display()))?;
    }
    Ok(())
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
    pub fn new(cc: &eframe::CreationContext<'_>, admin: bool) -> Self {
        theme::apply_win98_style(&cc.egui_ctx);
        let whitelist_paths = match whitelist::default_path() {
            Ok(path) => whitelist::load_from(&path),
            Err(_) => Vec::new(),
        };

        // No category is preselected: the user chooses what to scan.
        // The `--admin` relaunch (UAC) asks for the system category
        // checkbox to be there, still unticked.
        let mut categories = BTreeSet::new();
        if admin {
            categories.insert(Category::System);
        }

        let icon_image =
            egui::ColorImage::from_rgba_unmultiplied([32, 32], &crate::gui::icon_pixels());
        let icon_texture =
            cc.egui_ctx
                .load_texture("app-icon", icon_image, egui::TextureOptions::NEAREST);
        let history = decision_history::default_path()
            .map(|path| decision_history::load_from(&path))
            .unwrap_or_default();

        Self {
            icon_texture,
            snake: SnakeScene::default(),
            tab: Tab::Scan,
            busy: false,
            status: "Solo lectura: escanear no modifica nada.".into(),
            categories,
            whitelist_paths,
            whitelist_input: String::new(),
            analysis: Vec::new(),
            analysis_checked: Vec::new(),
            analysis_limits: Default::default(),
            analysis_sort: None,
            analysis_sort_desc: false,
            analysis_mode: AnalysisMode::LargeOld,
            dup_groups: Vec::new(),
            dup_wasted: 0,
            dup_group_of: Vec::new(),
            apps_sort: None,
            apps_sort_desc: false,
            apps_selected: None,
            pending_uninstall: None,
            apps_confirm_open: false,
            analysis_confirm_open: false,
            history,
            decided_paths: HashSet::new(),
            wl_suggestions: Vec::new(),
            findings: Vec::new(),
            warnings: Vec::new(),
            checked: Vec::new(),
            progress: None,
            detail: None,
            sort_key: None,
            sort_desc: false,
            order: Vec::new(),
            confirm_open: false,
            confirm_kind: ConfirmKind::Clean,
            pending_disable: None,
            bin_status: None,
            clean_restorable: None,
            elevated: false,
            cleaned_since_scan: Vec::new(),
            disable_pending: None,
            bin_status_read: false,
            about_open: false,
            inventory: None,
            apps_running_only: false,
            errors_open: false,
            was_minimized: false,
            restore_repaint_until: None,
            receiver: None,
            resources: std::sync::Arc::new(resources::ResourcesShared::new()),
            resources_sampler_started: false,
            resources_detail: None,
            resources_order: None,
            resources_sort: None,
            resources_sort_desc: false,
            resources_selected: None,
            resources_group_detail: None,
            resources_restore_confirm: None,
            resources_close_confirm: None,
            resources_stop_confirm: None,
            resources_clear_armed: false,
            resources_exclusion_input: String::new(),
            exit_notice: None,
            exit_allowed: false,
            exit_pending: false,
            exit_error: None,
        }
    }

    /// Starts the Rendimiento sampler on the first visit to the tab.
    pub fn ensure_resources_sampler(&mut self) {
        if !self.resources_sampler_started {
            self.resources_sampler_started = true;
            resources::start_sampler(&self.resources);
        }
        self.resources
            .active
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    /// Marks the tab as inactive so the sampler slows to 5 s.
    pub fn leave_resources(&mut self) {
        self.resources_clear_armed = false;
        if self.resources_sampler_started {
            self.resources
                .active
                .store(false, std::sync::atomic::Ordering::Relaxed);
        }
    }

    /// Deletes the action history file (the second click of «Borrar
    /// historial»). Sessions and exclusions are not touched.
    pub fn clear_resources_history(&mut self) {
        self.resources_clear_armed = false;
        let result = crate::storage::audit::default_path()
            .map_err(|error| error.to_string())
            .and_then(|path| {
                crate::storage::audit::clear(&path).map_err(|error| error.to_string())
            });
        self.status = match result {
            Ok(()) => {
                self.resources.request_reload();
                String::from("Historial de acciones borrado.")
            }
            Err(error) => format!("No se pudo borrar el historial: {error}"),
        };
    }

    /// Plan S9: with the app elevated (`--admin`) the Rendimiento tab only
    /// reads. An action started from an elevated process could reach
    /// processes the normal user cannot touch, and anything it launches
    /// would run elevated too.
    pub fn resources_can_act(&self) -> bool {
        !self.busy && !self.elevated
    }

    /// Entry-point guard for every action of the tab. Returns true (and
    /// says why in the status bar) when the action must not run.
    fn resources_read_only(&mut self) -> bool {
        if self.elevated {
            self.status =
                String::from("Modo administrador: la pestaña Rendimiento es de solo lectura.");
        }
        self.elevated
    }

    /// Restores one stored session in a worker thread: the engine replays
    /// its changes in reverse and the manifest leaves disk only when
    /// nothing needs a retry. The user already confirmed in the dialog.
    pub fn start_restore_session(&mut self, ctx: &egui::Context, session_id: String) {
        use crate::ports::actions::{WindowsPowerPlanControl, WindowsProcessControl};

        self.resources_restore_confirm = None;
        if self.resources_read_only() {
            return;
        }
        self.busy = true;
        self.status = format!("Restaurando la sesión {session_id}…");
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let dir = match crate::storage::sessions::default_dir() {
                Ok(dir) => dir,
                Err(error) => {
                    let _ = tx.send(Msg::SessionRestored {
                        session_id,
                        message: format!("no se pudo leer la carpeta de sesiones: {error}"),
                        needs_retry: true,
                        error: None,
                    });
                    ctx.request_repaint();
                    return;
                }
            };
            let msg = match crate::storage::sessions::find_by_id(&dir, &session_id) {
                Some((path, manifest)) => {
                    let report = crate::engine::session::restore(
                        &WindowsProcessControl,
                        &WindowsPowerPlanControl,
                        &manifest,
                    );
                    // A failed change keeps the manifest for a retry.
                    let removed = if report.needs_retry() {
                        Ok(())
                    } else {
                        crate::storage::sessions::remove(&path)
                    };
                    Msg::SessionRestored {
                        session_id,
                        message: report.message(),
                        needs_retry: report.needs_retry(),
                        error: removed
                            .err()
                            .map(|error| format!("no se pudo borrar {}: {error}", path.display())),
                    }
                }
                None => Msg::SessionRestored {
                    session_id,
                    message: String::from("ya no existe en la carpeta de sesiones."),
                    needs_retry: false,
                    error: None,
                },
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Handles a window close request (plan section 6.6): with changes
    /// still stored, the close is canceled and a notice lists what would
    /// stay applied. Without a pending session it closes without asking.
    pub fn handle_exit_request(&mut self, ctx: &egui::Context) {
        if !ctx.input(|i| i.viewport().close_requested()) || self.exit_allowed {
            return;
        }
        if self.exit_notice.is_some() {
            // The notice is already open: keep the window alive.
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            return;
        }
        if let Ok(dir) = crate::storage::sessions::default_dir() {
            if let Some(notice) = exit_notice(&crate::storage::sessions::pending(&dir)) {
                self.exit_error = None;
                self.exit_notice = Some(notice);
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                return;
            }
        }
        self.exit_allowed = true;
    }

    /// «Salir» from the notice: returns the power plan of every pending
    /// manifest, drops those changes from the files and closes. Process
    /// adjustments are left alone because they expire with their process.
    /// The restore runs in a worker (`powercfg` launches a process); on
    /// failure the notice stays open with the reason: nothing is hidden.
    pub fn confirm_exit(&mut self, ctx: &egui::Context) {
        if self.elevated {
            // S9: an elevated window never acts; close without touching.
            self.exit_notice = None;
            self.exit_allowed = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if self.exit_pending || self.busy {
            return;
        }
        self.exit_pending = true;
        self.exit_error = None;
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = crate::storage::sessions::default_dir()
                .map_err(|error| format!("no se pudo leer la carpeta de sesiones: {error}"))
                .and_then(|dir| {
                    restore_power_on_exit(&dir, &crate::ports::actions::WindowsPowerPlanControl)
                });
            let _ = tx.send(Msg::ExitRestoreDone {
                error: result.err(),
            });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// «Cancelar» from the notice: the session stays as it is.
    pub fn cancel_exit(&mut self) {
        if self.exit_pending {
            return;
        }
        self.exit_notice = None;
        self.exit_error = None;
    }

    /// Asks one app to close gracefully (A2) in a worker thread. The port
    /// revalidates identity, focus and criticality against fresh state, and
    /// the result is written to the local audit trail either way.
    pub fn start_close_app(&mut self, ctx: &egui::Context, prompt: ClosePrompt) {
        use crate::domain::audit::{AuditEntry, CloseKind, SCHEMA_VERSION};
        use crate::ports::actions::{
            ProcessControl as _, WindowsAppControl, WindowsProcessControl,
        };

        self.resources_close_confirm = None;
        if self.resources_read_only() {
            return;
        }
        self.busy = true;
        self.status = format!("Pidiendo a {} que se cierre…", prompt.name);
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let process = WindowsProcessControl;
            let app = WindowsAppControl;
            let seen = match process.target_state(prompt.pid) {
                Ok(seen) if seen.name.eq_ignore_ascii_case(&prompt.name) => seen,
                Ok(_) => {
                    let _ = tx.send(Msg::AppCloseDone {
                        name: prompt.name,
                        message: String::from(
                            "el PID ahora es otro programa: no se tocó nada. Vuelve a intentarlo.",
                        ),
                        error: None,
                    });
                    ctx.request_repaint();
                    return;
                }
                Err(error) => {
                    let _ = tx.send(Msg::AppCloseDone {
                        name: prompt.name,
                        message: error.to_string(),
                        error: None,
                    });
                    ctx.request_repaint();
                    return;
                }
            };
            let outcome = crate::engine::actions::close_app(&process, &app, &seen, true);
            let entry = AuditEntry {
                schema_version: SCHEMA_VERSION,
                timestamp: chrono::Utc::now().to_rfc3339(),
                kind: CloseKind::CloseApp,
                pid: seen.pid,
                name: seen.name.clone(),
                exe: seen.exe.clone(),
                start_time: seen.start_time,
                result: outcome.result,
                message: outcome.message.clone(),
            };
            let error = match crate::storage::audit::default_path() {
                Ok(path) => crate::storage::audit::append(&path, &entry)
                    .err()
                    .map(|error| format!("no se pudo escribir el historial: {error}")),
                Err(error) => Some(format!("no se pudo resolver el historial: {error}")),
            };
            let _ = tx.send(Msg::AppCloseDone {
                name: seen.name,
                message: outcome.message,
                error,
            });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Stops WSL2 or Docker (A2) in a worker thread. The dialog already
    /// confirmed; the engine reads the external state again and refuses
    /// when containers appeared since the recommendation (stale plan).
    pub fn start_stop_service(&mut self, ctx: &egui::Context, target: StopTarget) {
        use crate::ports::actions::{ExternalControl as _, WindowsControl};

        self.resources_stop_confirm = None;
        if self.resources_read_only() {
            return;
        }
        self.busy = true;
        self.status = format!("Deteniendo {}…", target.label());
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let control = WindowsControl;
            let seen = control.context();
            let outcome = match target {
                StopTarget::Wsl => crate::engine::actions::stop_wsl(&control, &seen, true),
                StopTarget::Docker => crate::engine::actions::stop_docker(&control, &seen, true),
            };
            let kind = match target {
                StopTarget::Wsl => crate::domain::audit::CloseKind::StopWsl,
                StopTarget::Docker => crate::domain::audit::CloseKind::StopDocker,
            };
            let entry = crate::domain::audit::AuditEntry::service_stop(
                kind,
                outcome.ok,
                &outcome.message,
                chrono::Utc::now().to_rfc3339(),
            );
            let warning = match crate::storage::audit::default_path() {
                Ok(path) => crate::storage::audit::append(&path, &entry)
                    .err()
                    .map(|error| format!("no se pudo escribir el historial: {error}")),
                Err(error) => Some(format!("no se pudo resolver el historial: {error}")),
            };
            let mut message = outcome.message;
            if let Some(warning) = warning {
                message.push_str(&format!(" Aviso: {warning}."));
            }
            let _ = tx.send(Msg::ServiceStopDone {
                target,
                ok: outcome.ok,
                message,
            });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Reopens an app closed earlier, using the exe recorded in the
    /// audit trail. Launching is immediate; the outcome goes to the
    /// status bar (nothing else is restored).
    pub fn reopen_app(&mut self, name: &str, exe: &str) {
        if self.resources_read_only() {
            return;
        }
        match crate::ports::actions::spawn_detached(exe) {
            Ok(()) => self.status = format!("Reabriendo {name}…"),
            Err(error) => self.status = format!("{name}: {error}"),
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

    /// True when the finding may be selected. `Keep` is user data or a
    /// hard-protected path.
    pub fn is_selectable(&self, index: usize) -> bool {
        self.findings.get(index).is_some_and(Finding::is_selectable)
    }

    /// Marks only the `Safe` findings; `Review` and `Keep` stay off.
    pub fn select_safe(&mut self) {
        self.checked = self
            .findings
            .iter()
            .map(|finding| {
                finding.is_selectable() && finding.recommendation() == Recommendation::Safe
            })
            .collect();
    }

    /// Flips or sets the table sort and recomputes the row order.
    pub fn toggle_sort(&mut self, key: SortKey) {
        if self.sort_key == Some(key) {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_key = Some(key);
            self.sort_desc = false;
        }
        self.rebuild_order();
    }

    /// Flips or sets the Apps table sort.
    pub fn toggle_apps_sort(&mut self, key: AppsSort) {
        if self.apps_sort == Some(key) {
            self.apps_sort_desc = !self.apps_sort_desc;
        } else {
            self.apps_sort = Some(key);
            self.apps_sort_desc = false;
        }
    }

    /// Flips or sets the consumers sort; returns the new direction.
    /// The view materializes the row order once, so the table stays
    /// frozen while reading (plan appendix D) until the next click.
    pub fn toggle_resources_sort(&mut self, key: ResourcesSort) -> bool {
        if self.resources_sort == Some(key) {
            self.resources_sort_desc = !self.resources_sort_desc;
        } else {
            self.resources_sort = Some(key);
            self.resources_sort_desc = false;
        }
        self.resources_sort_desc
    }

    /// The inventory in display order (stable, sorted when active).
    /// The path an app row shows: install location or first
    /// executable, lowercase for sorting.
    fn app_path(app: &crate::domain::app::InstalledApp) -> String {
        app.install_location
            .as_ref()
            .map(|path| path.display().to_string())
            .or_else(|| {
                app.executables
                    .first()
                    .map(|path| path.display().to_string())
            })
            .unwrap_or_default()
            .to_lowercase()
    }

    /// The inventory in display order as `(index, app)` pairs; the
    /// index points back into the inventory for selection.
    pub fn sorted_apps(&self) -> Vec<(usize, &crate::domain::app::InstalledApp)> {
        let mut apps: Vec<(usize, &crate::domain::app::InstalledApp)> = self
            .inventory
            .as_ref()
            .map(|inv| inv.apps.iter().enumerate().collect())
            .unwrap_or_default();
        if let Some(key) = self.apps_sort {
            let desc = self.apps_sort_desc;
            apps.sort_by(|(_, a), (_, b)| {
                let ord = match key {
                    AppsSort::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                    AppsSort::Version => a
                        .version
                        .as_deref()
                        .unwrap_or("")
                        .cmp(b.version.as_deref().unwrap_or("")),
                    AppsSort::Running => a.running.cmp(&b.running),
                    AppsSort::Path => Self::app_path(a).cmp(&Self::app_path(b)),
                };
                if desc {
                    ord.reverse()
                } else {
                    ord
                }
            });
        }
        apps
    }

    /// Flips or sets the analysis table sort.
    pub fn toggle_analysis_sort(&mut self, key: AnalysisSort) {
        if self.analysis_sort == Some(key) {
            self.analysis_sort_desc = !self.analysis_sort_desc;
        } else {
            self.analysis_sort = Some(key);
            self.analysis_sort_desc = false;
        }
    }

    /// Checks every copy of every duplicate group except the first
    /// (the suggested keeper). Only touches duplicates.
    pub fn mark_extra_copies(&mut self) {
        for members in &self.dup_groups {
            for &index in members.iter().skip(1) {
                if let Some(checked) = self.analysis_checked.get_mut(index) {
                    *checked = true;
                }
            }
        }
    }

    /// Indices of the analysis items in display order.
    pub fn analysis_order(&self) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.analysis.len()).collect();
        if let Some(key) = self.analysis_sort {
            let desc = self.analysis_sort_desc;
            order.sort_by(|&a, &b| {
                let (x, y) = (&self.analysis[a], &self.analysis[b]);
                let ord = match key {
                    AnalysisSort::Tag => x.review.cmp(&y.review),
                    AnalysisSort::Size => x.size_bytes.cmp(&y.size_bytes),
                    AnalysisSort::Modified => x.modified.cmp(&y.modified),
                    AnalysisSort::Path => x.path.to_lowercase().cmp(&y.path.to_lowercase()),
                    AnalysisSort::Group => {
                        // Groups first (loose copies last), then paths
                        // inside each group.
                        (
                            self.dup_group_of[a].unwrap_or(usize::MAX),
                            x.path.to_lowercase(),
                        )
                            .cmp(&(
                                self.dup_group_of[b].unwrap_or(usize::MAX),
                                y.path.to_lowercase(),
                            ))
                    }
                };
                if desc {
                    ord.reverse()
                } else {
                    ord
                }
            });
        }
        order
    }

    /// Recomputes the row order for the active sort; with no sort,
    /// the scan order is kept. Stable sort, so ties keep scan order.
    pub fn rebuild_order(&mut self) {
        let mut order: Vec<usize> = (0..self.findings.len()).collect();
        // With no user sort, paths cleaned three times and never
        // kept come first. Order only: the recommendation is intact.
        if self.sort_key.is_none() {
            let boost = self.history.prioritized();
            order.sort_by_key(|&i| {
                !boost.contains(&decision_history::normalized(&self.findings[i].path))
            });
        }
        if let Some(key) = self.sort_key {
            let findings = &self.findings;
            let desc = self.sort_desc;
            order.sort_by(|&a, &b| {
                let ord = match key {
                    SortKey::Path => findings[a]
                        .path
                        .to_lowercase()
                        .cmp(&findings[b].path.to_lowercase()),
                    SortKey::Category => findings[a].category.cmp(&findings[b].category),
                    SortKey::Kind => findings[a].kind.cmp(&findings[b].kind),
                    SortKey::Size => findings[a].size_bytes.cmp(&findings[b].size_bytes),
                    SortKey::Modified => findings[a].modified.cmp(&findings[b].modified),
                };
                if desc {
                    ord.reverse()
                } else {
                    ord
                }
            });
        }
        self.order = order;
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
        self.cleaned_since_scan.clear();
        self.warnings = warnings;
        let blocked = self.load_whitelist();
        self.findings = findings
            .into_iter()
            .filter(|f| !safety::is_excluded(&f.path, &blocked))
            .collect();
        scanner::dedupe_findings(&mut self.findings);
        self.checked = vec![false; self.findings.len()];
        self.detail = None;
        self.decided_paths.clear();
        let blocked_keys: HashSet<String> = blocked.iter().map(|p| p.to_lowercase()).collect();
        self.wl_suggestions = self
            .history
            .suggests_whitelist()
            .into_iter()
            .map(|(key, _)| key)
            .filter(|key| !blocked_keys.contains(key))
            .collect();
        self.select_safe();
        self.rebuild_order();
        self.status = scan_status_summary(&self.findings, &self.warnings, origin);
    }

    pub fn start_scan(&mut self, ctx: &egui::Context) {
        self.busy = true;
        self.status = "Escaneando las categorías marcadas…".into();
        self.findings.clear();
        self.checked.clear();
        self.detail = None;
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

            // Built once: cache discovery and orphan discovery share it.
            let inventory = (categories.contains(&Category::AppCache)
                || categories.contains(&Category::AppLeftover))
            .then(|| inventory::collect(&vars));
            if let Some(inventory) = inventory.as_ref() {
                warnings.extend(inventory.warnings.iter().cloned());
            }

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
                // Generic discovery: caches and logs with the app
                // caches category, stale project artifacts with the
                // dev caches category.
                if shallow.contains(&Category::DevCache) {
                    findings.extend(discovery::projects::scan(&context, &mut warnings));
                }
                if shallow.contains(&Category::System) {
                    if crate::ports::elevation::is_elevated() {
                        let wuauserv = crate::ports::elevation::wuauserv_running();
                        findings.extend(discovery::system::scan(&context, wuauserv, &mut warnings));
                    } else {
                        warnings.push(
                            "La categoría sistema necesita el modo administrador: actívalo para explorar esas rutas.".into(),
                        );
                    }
                }
                if shallow.contains(&Category::AppCache) {
                    if let Some(inventory) = inventory.as_ref() {
                        findings.extend(discovery::caches::scan(
                            &context,
                            inventory,
                            &mut warnings,
                        ));
                        findings.extend(discovery::logs::scan(&context, inventory, &mut warnings));
                        findings.extend(discovery::installers::scan(
                            &context,
                            inventory,
                            &mut warnings,
                        ));
                        findings.extend(discovery::game_caches::scan(
                            &context,
                            inventory,
                            &mut warnings,
                        ));
                    }
                }
            }

            // Restos of apps: the deep footprint engine plus generic
            // orphans, shared with the CLI. The GUI has no app filter.
            if categories.contains(&Category::AppLeftover) {
                if let Some(inventory) = inventory.as_ref() {
                    let options = leftovers::Options {
                        app: None,
                        excludes: &whitelisted,
                        whitelisted: &whitelisted,
                        excluded: &whitelisted,
                    };
                    findings.extend(leftovers::scan(
                        &context,
                        inventory,
                        &options,
                        &mut warnings,
                    ));
                    // System autostart and uninstall entries: read-only.
                    findings.extend(discovery::startup::scan(
                        &context,
                        inventory,
                        &whitelisted,
                        &mut warnings,
                    ));
                }
            }

            let _ = tx.send(Msg::Scan { findings, warnings });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    pub fn start_apps(&mut self, ctx: &egui::Context) {
        self.busy = true;
        self.status = "Leyendo el inventario de apps instaladas…".into();
        let running_only = self.apps_running_only;
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let vars = env::system_vars();
            let mut inventory = inventory::collect(&vars);
            if running_only {
                inventory.apps.retain(|app| app.running);
            }
            inventory.apps.sort_by_key(|a| a.name.to_lowercase());
            let _ = tx.send(Msg::Apps { inventory });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Launches one app's own uninstaller, in a worker thread. The
    /// action is external and irreversible; the dialog must have
    /// confirmed it before this runs.
    pub fn start_uninstall(&mut self, ctx: &egui::Context, index: usize) {
        let Some(inventory) = self.inventory.as_ref() else {
            return;
        };
        let Some(app_entry) = inventory.apps.get(index).cloned() else {
            return;
        };
        self.apps_confirm_open = false;
        self.busy = true;
        self.status = format!("Lanzando el desinstalador de '{}'…", app_entry.name);
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let outcome = match crate::ports::uninstall::target(&app_entry) {
                Some(target) => crate::ports::uninstall::launch(&target),
                None => Err(
                    "Esta app no expone un desinstalador; usa Configuración de Windows."
                        .to_string(),
                ),
            };
            let msg = match outcome {
                Ok(()) => Msg::UninstallDone {
                    name: app_entry.name.clone(),
                    error: None,
                },
                Err(error) => Msg::UninstallDone {
                    name: app_entry.name.clone(),
                    error: Some(error),
                },
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Runs the analysis the Análisis tab has selected, in a worker
    /// thread. Read-only: nothing is touched.
    pub fn start_analysis(&mut self, ctx: &egui::Context) {
        self.busy = true;
        let mode = self.analysis_mode;
        self.status = match mode {
            AnalysisMode::LargeOld => "Analizando la carpeta de usuario (solo lectura)…".into(),
            AnalysisMode::Duplicates => {
                "Buscando duplicados en la carpeta de usuario (solo lectura)…".into()
            }
        };
        let limits = self.analysis_limits;
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let outcome: AnalysisOutcome = (|| {
                let profile = std::env::var("USERPROFILE")
                    .map(std::path::PathBuf::from)
                    .map_err(|_| "variable de entorno USERPROFILE no disponible".to_string())?;
                let blocked = whitelist::default_path()
                    .map(|path| whitelist::load_from(&path))
                    .unwrap_or_default();
                match mode {
                    AnalysisMode::LargeOld => {
                        let mut findings = crate::engine::analysis::analyze(
                            &[profile],
                            std::time::SystemTime::now(),
                            &limits,
                        );
                        findings.retain(|finding| !safety::is_excluded(&finding.path, &blocked));
                        Ok((findings, Vec::new(), 0))
                    }
                    AnalysisMode::Duplicates => {
                        let report = crate::engine::duplicates::find_duplicates(
                            &[profile],
                            &crate::engine::duplicates::DuplicateLimits::default(),
                        );
                        let report = report.filtered(|path| !safety::is_excluded(path, &blocked));
                        let wasted = report.wasted_bytes();
                        let (findings, groups) = crate::engine::duplicates::findings(&report);
                        Ok((findings, groups, wasted))
                    }
                }
            })();
            let msg = match outcome {
                Ok((findings, groups, wasted)) => Msg::Analysis {
                    findings,
                    groups,
                    wasted,
                    error: None,
                },
                Err(error) => Msg::Analysis {
                    findings: Vec::new(),
                    groups: Vec::new(),
                    wasted: 0,
                    error: Some(error),
                },
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Sends selected analysis items to the Recycle Bin, in a worker
    /// thread, with the same reversible flow as the scan cleaning.
    pub fn start_analysis_clean(&mut self, ctx: &egui::Context) {
        let items: Vec<Finding> = self
            .analysis
            .iter()
            .zip(&self.analysis_checked)
            .filter(|(_, checked)| **checked)
            .map(|(finding, _)| finding.clone())
            .collect();
        self.confirm_open = false;
        self.busy = true;
        self.status = format!("Moviendo {} elemento(s) a la Papelera…", items.len());
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let outcome = (|| -> Result<_, String> {
                let vars = env::system_vars();
                let roots = env::clean_roots(
                    &vars,
                    crate::ports::registry::steam_install_root().as_deref(),
                )
                .map_err(|e| e.to_string())?;
                let forbidden = crate::engine::safety::blocked_roots(&vars);
                let whitelisted = whitelist::default_path()
                    .map(|path| whitelist::load_from(&path))
                    .unwrap_or_default();
                let (valid, rejected) =
                    crate::engine::cleaner::revalidate(&items, &roots, &forbidden, &whitelisted);
                let (moved_paths, bytes, move_errors) = crate::engine::cleaner::move_to_trash(
                    &valid,
                    &crate::ports::trash::SystemTrash,
                );
                let mut errors: Vec<String> = move_errors
                    .into_iter()
                    .map(|r| format!("{}: {}", r.path, r.error.clone().unwrap_or_default()))
                    .collect();
                errors.extend(rejected.into_iter().map(|r| {
                    format!(
                        "omitido: {} ({})",
                        r.path,
                        r.error.clone().unwrap_or_default()
                    )
                }));
                if !moved_paths.is_empty() {
                    crate::engine::restore_clean::record("análisis de disco", &moved_paths);
                }
                Ok((moved_paths, bytes, errors))
            })();
            let msg = match outcome {
                Ok((moved_paths, bytes, errors)) => Msg::AnalysisClean {
                    moved: moved_paths.len(),
                    bytes,
                    moved_paths,
                    errors,
                },
                Err(error) => Msg::AnalysisClean {
                    moved: 0,
                    bytes: 0,
                    moved_paths: Vec::new(),
                    errors: vec![error],
                },
            };
            let _ = tx.send(msg);
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Disables one system entry reversibly, in a worker thread.
    pub fn start_disable(&mut self, ctx: &egui::Context, index: usize) {
        let Some(finding) = self.findings.get(index).cloned() else {
            return;
        };
        self.confirm_open = false;
        self.pending_disable = None;
        self.busy = true;
        self.status = if self.elevated {
            "Creando punto de restauración y deshabilitando la entrada…"
        } else {
            "Deshabilitando la entrada del sistema…"
        }
        .into();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let manifest = system_actions::default_path();
            let (moved, errors, needs_admin) = match manifest {
                Ok(path) => {
                    // Safety net before touching the system: one
                    // restore point, so even a bad .reg replay can be
                    // rolled back. A failure is a warning, not a
                    // blocker: the .reg backups still exist.
                    let mut warnings: Vec<String> = Vec::new();
                    if crate::ports::elevation::is_elevated() {
                        if let Err(error) = crate::ports::restore_point::create(
                            "rusty-cleaner: antes de deshabilitar entradas",
                        ) {
                            warnings.push(error);
                        }
                    }
                    let (done, failed) =
                        disable::disable_all(std::slice::from_ref(&finding), &path);
                    let needs_admin = failed
                        .iter()
                        .any(|outcome| outcome.error.as_deref().is_some_and(is_access_denied));
                    (
                        done.into_iter().map(|outcome| outcome.target).collect(),
                        warnings
                            .into_iter()
                            .chain(failed.into_iter().map(|outcome| {
                                format!("{}: {}", outcome.target, outcome.error.unwrap_or_default())
                            }))
                            .collect(),
                        needs_admin,
                    )
                }
                Err(error) => (
                    Vec::new(),
                    vec![format!(
                        "{}: no se pudo resolver el manifiesto: {error}",
                        finding.path
                    )],
                    false,
                ),
            };
            let _ = tx.send(Msg::DisableDone {
                moved,
                errors,
                needs_admin,
            });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Asks for the opt-in admin mode: relaunches this exe through
    /// UAC with `--admin`. A cancelled prompt just reports; nothing
    /// else changes.
    pub fn start_elevate(&mut self, ctx: &egui::Context) {
        self.busy = true;
        self.status = "Esperando el aviso de UAC…".into();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = std::env::current_exe()
                .map_err(|error| format!("no se pudo resolver el ejecutable: {error}"))
                .and_then(|exe| {
                    crate::ports::elevation::relaunch_elevated(exe.as_os_str(), &["--admin"])
                });
            let _ = tx.send(Msg::ElevateFailed {
                error: match result {
                    Ok(()) => {
                        // The elevated instance is up: this one quits.
                        std::thread::sleep(std::time::Duration::from_millis(400));
                        std::process::exit(0);
                    }
                    Err(error) => error,
                },
            });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Restores the last cleaning batch from the Recycle Bin, in a
    /// worker thread.
    pub fn start_restore_clean(&mut self, ctx: &egui::Context) {
        self.busy = true;
        self.status = "Restaurando la última limpieza…".into();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let (restored, errors) = match clean_manifest::default_path() {
                Ok(path) => match restore_clean::restore_last(&path) {
                    Ok(outcomes) => {
                        let restored: Vec<String> = outcomes
                            .iter()
                            .filter(|outcome| outcome.error.is_none())
                            .map(|outcome| outcome.target.clone())
                            .collect();
                        let errors: Vec<String> = outcomes
                            .into_iter()
                            .filter_map(|outcome| {
                                outcome
                                    .error
                                    .map(|error| format!("{}: {error}", outcome.target))
                            })
                            .collect();
                        (restored, errors)
                    }
                    Err(error) => (Vec::new(), vec![error]),
                },
                Err(error) => (
                    Vec::new(),
                    vec![format!("no se pudo resolver el manifiesto: {error}")],
                ),
            };
            let _ = tx.send(Msg::RestoreCleanDone { restored, errors });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Reads the Recycle Bin summary in a light worker thread, once
    /// at startup and after every action that changes the bin.
    pub fn refresh_bin_status(&mut self, ctx: &egui::Context) {
        // Never race a running worker: the shared channel is one at
        // a time, and a busy app will refresh after its action lands.
        if self.busy || self.receiver.is_some() || self.bin_status_read {
            return;
        }
        self.bin_status_read = true;
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut warnings = Vec::new();
            let (items, bytes) = crate::ports::recycle::bin_stats(&mut warnings);
            let clean_restorable = restore_clean::restorable_in_last();
            let disable_pending = system_actions::default_path()
                .ok()
                .is_some_and(|path| system_actions::has_pending(&path));
            let elevated = crate::ports::elevation::is_elevated();
            let _ = tx.send(Msg::BinStatus {
                items,
                bytes,
                clean_restorable,
                disable_pending,
                elevated,
            });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Empties the Recycle Bin, in a worker thread.
    pub fn start_empty_trash(&mut self, ctx: &egui::Context) {
        self.confirm_open = false;
        self.busy = true;
        self.status = "Vaciando la Papelera de reciclaje…".into();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let error = crate::ports::recycle::empty_all().err();
            let _ = tx.send(Msg::EmptyDone { error });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    /// Restores the last disable batch, in a worker thread.
    pub fn start_restore(&mut self, ctx: &egui::Context) {
        self.busy = true;
        self.status = "Restaurando la última deshabilitación…".into();
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let (restored, errors) = match system_actions::default_path() {
                Ok(path) => match disable::restore_last(&path) {
                    Ok(outcomes) => {
                        let restored: Vec<String> = outcomes
                            .iter()
                            .filter(|outcome| outcome.error.is_none())
                            .map(|outcome| outcome.target.clone())
                            .collect();
                        let errors: Vec<String> = outcomes
                            .into_iter()
                            .filter_map(|outcome| {
                                outcome
                                    .error
                                    .map(|error| format!("{}: {error}", outcome.target))
                            })
                            .collect();
                        (restored, errors)
                    }
                    Err(error) => (Vec::new(), vec![error]),
                },
                Err(error) => (
                    Vec::new(),
                    vec![format!("no se pudo resolver el manifiesto: {error}")],
                ),
            };
            let _ = tx.send(Msg::RestoreDone { restored, errors });
            ctx.request_repaint();
        });
        self.receiver = Some(rx);
    }

    pub fn start_clean(&mut self, ctx: &egui::Context, indices: Vec<usize>) {
        let items: Vec<Finding> = indices
            .iter()
            .filter_map(|&i| self.findings.get(i).cloned())
            .filter(Finding::is_selectable)
            .collect();
        self.confirm_open = false;
        self.busy = true;
        self.progress = Some((0, items.len()));
        self.status = format!("Moviendo {} elemento(s) a la Papelera…", items.len());
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        let from_report = "sesión de la GUI".to_string();
        std::thread::spawn(move || {
            let outcome = (|| -> Result<_, String> {
                let vars = env::system_vars();
                let roots = env::clean_roots(
                    &vars,
                    crate::ports::registry::steam_install_root().as_deref(),
                )
                .map_err(|e| e.to_string())?;
                let forbidden = crate::engine::safety::blocked_roots(&vars);
                let whitelisted = whitelist::default_path()
                    .map(|path| whitelist::load_from(&path))
                    .unwrap_or_default();
                let (valid, rejected) =
                    cleaner::revalidate(&items, &roots, &forbidden, &whitelisted);
                let errors: Vec<String> = rejected
                    .iter()
                    .map(|r| format!("{}: {}", r.path, r.error.clone().unwrap_or_default()))
                    .collect();
                // Revalidate may trim the plan; the progress count and
                // the bar are anchored to what will actually be moved.
                let progress_tx = tx.clone();
                let total = valid.len();
                let _ = tx.send(Msg::Progress { done: 0, total });
                let (moved_paths, bytes, move_errors) =
                    cleaner::move_to_trash_with_progress(&valid, &SystemTrash, |done| {
                        let _ = progress_tx.send(Msg::Progress { done, total });
                    });
                if !moved_paths.is_empty() {
                    restore_clean::record(&from_report, &moved_paths);
                }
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

    /// Records one user decision about a path, once per scan, and
    /// persists it best-effort.
    pub fn record_decision(&mut self, path: &str, decision: Decision) {
        let key = decision_history::normalized(path);
        if !self.decided_paths.insert(key) {
            return;
        }
        self.history.record(path, decision);
        if let Ok(disk) = decision_history::default_path() {
            let _ = decision_history::save_to(&disk, &self.history);
        }
    }

    /// Applies a whitelist suggestion: adds the path, forgets the
    /// history entry and drops matching rows from the table.
    pub fn accept_suggestion(&mut self, path: &str) {
        if !self
            .whitelist_paths
            .iter()
            .any(|p| p.eq_ignore_ascii_case(path))
        {
            self.whitelist_paths.push(path.to_string());
            self.whitelist_save();
        }
        self.forget_suggestion(path);
        self.findings
            .retain(|finding| !finding.path.eq_ignore_ascii_case(path));
        self.checked = vec![false; self.findings.len()];
        self.rebuild_order();
    }

    /// Forgets a suggestion: the learning about that path is erased.
    pub fn forget_suggestion(&mut self, path: &str) {
        self.history.forget(path);
        if let Ok(disk) = decision_history::default_path() {
            let _ = decision_history::save_to(&disk, &self.history);
        }
        self.wl_suggestions
            .retain(|p| !p.eq_ignore_ascii_case(path));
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
    /// beginning of each frame. Progress messages are drained to the
    /// latest one, so a burst of updates paints a single frame; the
    /// terminal message ends the round.
    pub fn poll_messages(&mut self, ctx: &egui::Context) {
        let Some(rx) = self.receiver.as_ref() else {
            return;
        };
        let mut terminal = None;
        let mut disconnected = false;
        loop {
            match rx.try_recv() {
                Ok(Msg::Progress { done, total }) => {
                    self.progress = Some((done, total));
                    self.status = format!("Moviendo {done}/{total} elemento(s) a la Papelera…");
                }
                Ok(
                    msg @ (Msg::Scan { .. }
                    | Msg::Clean { .. }
                    | Msg::Apps { .. }
                    | Msg::DisableDone { .. }
                    | Msg::RestoreDone { .. }
                    | Msg::ElevateFailed { .. }
                    | Msg::RestoreCleanDone { .. }
                    | Msg::EmptyDone { .. }
                    | Msg::BinStatus { .. }
                    | Msg::UninstallDone { .. }
                    | Msg::Analysis { .. }
                    | Msg::AnalysisClean { .. }
                    | Msg::SessionRestored { .. }
                    | Msg::AppCloseDone { .. }
                    | Msg::ServiceStopDone { .. }
                    | Msg::ExitRestoreDone { .. }),
                ) => {
                    terminal = Some(msg);
                    break;
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        if disconnected {
            self.receiver = None;
            self.busy = false;
        }

        match terminal {
            Some(Msg::Scan { findings, warnings }) => {
                self.busy = false;
                self.progress = None;
                self.receiver = None;
                self.set_results(findings, warnings, "Escaneo");
            }
            // The drain loop breaks on terminal messages only, so a
            // bare `Progress` never reaches this match.
            Some(Msg::Progress { .. }) => unreachable!(),
            Some(Msg::Apps { inventory }) => {
                self.busy = false;
                self.receiver = None;
                let total = inventory.apps.len();
                let running = inventory.apps.iter().filter(|app| app.running).count();
                self.inventory = Some(inventory);
                self.status = format!(
                    "Inventario: {total} app(s), {running} en uso. Solo lectura: nada se modifica."
                );
            }
            Some(Msg::Clean {
                moved,
                bytes,
                moved_paths,
                errors,
            }) => {
                for path in &moved_paths {
                    self.record_decision(path, Decision::Clean);
                }
                self.busy = false;
                self.progress = None;
                self.receiver = None;
                self.bin_status_read = false;
                self.cleaned_since_scan.extend(
                    self.findings
                        .iter()
                        .filter(|f| moved_paths.contains(&f.path))
                        .cloned(),
                );
                self.findings.retain(|f| !moved_paths.contains(&f.path));
                self.checked = vec![false; self.findings.len()];
                self.detail = None;
                self.rebuild_order();
                if errors.is_empty() {
                    self.status = format!(
                        "Listo: {moved} elemento(s) movidos a la Papelera ({}). El espacio se libera al vaciar la Papelera.",
                        util::human(bytes)
                    );
                } else {
                    self.warnings = errors.clone();
                    self.errors_open = true;
                    self.status = format!(
                        "Listo con avisos: {moved} movido(s), {} error(es).",
                        errors.len()
                    );
                }
            }
            Some(Msg::DisableDone {
                moved,
                errors,
                needs_admin,
            }) => {
                self.busy = false;
                self.receiver = None;
                self.bin_status_read = false;
                self.findings.retain(|f| !moved.contains(&f.path));
                self.checked = vec![false; self.findings.len()];
                self.detail = None;
                self.rebuild_order();
                if errors.is_empty() {
                    self.status = format!(
                        "Deshabilitado(s): {}. Todo en el manifiesto: «Restaurar último» lo deshace.",
                        moved.len()
                    );
                } else {
                    let mut all = errors.clone();
                    if needs_admin {
                        all.push(
                            "hay elementos que requieren permisos de administrador; ejecuta de nuevo elevado."
                                .into(),
                        );
                    }
                    self.warnings = all;
                    self.errors_open = true;
                    self.status = format!(
                        "Deshabilitado(s): {}. {} aviso(s).",
                        moved.len(),
                        errors.len()
                    );
                }
            }
            Some(Msg::RestoreCleanDone { restored, errors }) => {
                self.busy = false;
                self.receiver = None;
                self.bin_status_read = false;
                // Restored items are leftovers again: they come back
                // to the table straight from the scan they belonged
                // to, no re-scan needed.
                let mut back: Vec<Finding> = Vec::new();
                self.cleaned_since_scan.retain(|f| {
                    if restored.contains(&f.path) {
                        back.push(f.clone());
                        false
                    } else {
                        true
                    }
                });
                self.findings.extend(back);
                self.checked = vec![false; self.findings.len()];
                self.detail = None;
                self.rebuild_order();
                if errors.is_empty() {
                    self.status = format!(
                        "Restaurado(s) {} elemento(s) a su sitio original.",
                        restored.len()
                    );
                } else {
                    self.warnings = errors.clone();
                    self.errors_open = true;
                    self.status = format!(
                        "Restaurado(s): {} de {}. Los avisos detallan lo que no se pudo.",
                        restored.len(),
                        restored.len() + errors.len()
                    );
                }
            }
            Some(Msg::RestoreDone { restored, errors }) => {
                self.busy = false;
                self.receiver = None;
                self.bin_status_read = false;
                if errors.is_empty() {
                    self.status = format!(
                        "Restaurado(s): {}. La entrada vuelve a su sitio.",
                        restored.len()
                    );
                } else {
                    self.warnings = errors.clone();
                    self.errors_open = true;
                    self.status = format!(
                        "Restaurado(s): {} de {}. Revisa los avisos.",
                        restored.len(),
                        restored.len() + errors.len()
                    );
                }
            }
            Some(Msg::BinStatus {
                items,
                bytes,
                clean_restorable,
                disable_pending,
                elevated,
            }) => {
                self.receiver = None;
                self.bin_status = Some((items, bytes));
                self.clean_restorable = Some(clean_restorable);
                self.disable_pending = Some(disable_pending);
                self.elevated = elevated;
            }
            Some(Msg::UninstallDone { name, error }) => {
                self.busy = false;
                self.progress = None;
                self.receiver = None;
                match error {
                    None => {
                        self.status = format!(
                            "Desinstalador de '{name}' lanzado: sigue su propia ventana. La lista no se actualiza sola; pulsa «Actualizar» al terminar."
                        );
                        self.pending_uninstall = None;
                        self.apps_selected = None;
                    }
                    Some(error) => {
                        self.warnings = vec![error];
                        self.errors_open = true;
                        self.status = "No se pudo lanzar el desinstalador.".into();
                    }
                }
            }
            Some(Msg::Analysis {
                findings,
                groups,
                wasted,
                error,
            }) => {
                self.busy = false;
                self.progress = None;
                self.receiver = None;
                match error {
                    None => {
                        self.analysis = findings;
                        self.analysis_checked = vec![false; self.analysis.len()];
                        self.dup_groups = groups;
                        self.dup_wasted = wasted;
                        self.dup_group_of = vec![None; self.analysis.len()];
                        for (group, members) in self.dup_groups.iter().enumerate() {
                            for &index in members {
                                self.dup_group_of[index] = Some(group);
                            }
                        }
                        let bytes: u64 = self.analysis.iter().map(|f| f.size_bytes).sum();
                        self.status = if self.analysis.is_empty() {
                            match self.analysis_mode {
                                AnalysisMode::LargeOld => "Análisis: nada grande ni viejo en la carpeta de usuario. Solo lectura.".into(),
                                AnalysisMode::Duplicates => "Análisis: ningún duplicado en la carpeta de usuario. Solo lectura.".into(),
                            }
                        } else if self.analysis_mode == AnalysisMode::Duplicates {
                            format!(
                                "Análisis: {} grupo(s) duplicado(s), {} recuperables. Solo lectura: nada se marca solo.",
                                self.dup_groups.len(),
                                crate::util::human(wasted)
                            )
                        } else {
                            format!(
                                "Análisis: {} elemento(s), {}. Solo lectura: nada se marca solo.",
                                self.analysis.len(),
                                crate::util::human(bytes)
                            )
                        };
                    }
                    Some(error) => {
                        self.analysis.clear();
                        self.analysis_checked.clear();
                        self.dup_groups.clear();
                        self.dup_group_of.clear();
                        self.dup_wasted = 0;
                        self.warnings = vec![error];
                        self.errors_open = true;
                        self.status = "El análisis terminó con avisos.".into();
                    }
                }
            }
            Some(Msg::AnalysisClean {
                moved,
                bytes,
                moved_paths,
                errors,
            }) => {
                for path in &moved_paths {
                    self.record_decision(path, Decision::Clean);
                }
                self.busy = false;
                self.receiver = None;
                self.bin_status_read = false;
                self.analysis
                    .retain(|finding| !moved_paths.contains(&finding.path));
                self.analysis_checked = vec![false; self.analysis.len()];
                if errors.is_empty() {
                    self.status = format!(
                        "Listo: {moved} elemento(s) movidos a la Papelera ({}).",
                        crate::util::human(bytes)
                    );
                } else {
                    self.warnings = errors.clone();
                    self.errors_open = true;
                    self.status = format!(
                        "Listo con avisos: {moved} movido(s), {} error(es).",
                        errors.len()
                    );
                }
            }
            Some(Msg::ElevateFailed { error }) => {
                self.busy = false;
                self.receiver = None;
                self.status = error;
            }
            Some(Msg::EmptyDone { error }) => {
                self.busy = false;
                self.receiver = None;
                self.bin_status_read = false;
                match error {
                    Some(error) => {
                        self.warnings = vec![error.clone()];
                        self.errors_open = true;
                        self.status = "No se pudo vaciar la Papelera; revisa los avisos.".into();
                    }
                    None => {
                        self.status = "Papelera de reciclaje vaciada.".into();
                    }
                }
            }
            Some(Msg::SessionRestored {
                session_id,
                message,
                needs_retry,
                error,
            }) => {
                self.busy = false;
                self.receiver = None;
                // The sampler paints the new list on its next tick.
                self.resources.request_reload();
                let mut status = format!("Sesión {session_id}: {message}");
                if needs_retry {
                    status.push_str(" Queda guardada para reintentar.");
                }
                if let Some(error) = error {
                    status.push_str(&format!(" Aviso: {error}."));
                }
                self.status = status;
            }
            Some(Msg::AppCloseDone {
                name,
                message,
                error,
            }) => {
                self.busy = false;
                self.receiver = None;
                // The table and the history panel refresh on the next tick.
                self.resources.request_reload();
                let mut status = format!("{name}: {message}");
                if let Some(error) = error {
                    status.push_str(&format!(" Aviso: {error}."));
                }
                self.status = status;
            }
            Some(Msg::ServiceStopDone {
                target,
                ok,
                message,
            }) => {
                self.busy = false;
                self.receiver = None;
                // Distros, containers and the insights refresh on the next tick.
                self.resources.request_reload();
                self.status = if ok {
                    format!("{}: {message}", target.label())
                } else {
                    format!("{}: no se detuvo. {message}", target.label())
                };
            }
            Some(Msg::ExitRestoreDone { error }) => {
                self.receiver = None;
                self.exit_pending = false;
                match error {
                    // The notice stays open with the reason: nothing is hidden.
                    Some(error) => self.exit_error = Some(error),
                    None => {
                        self.exit_notice = None;
                        self.exit_error = None;
                        self.exit_allowed = true;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
            }
            None => {}
        }

        // While a worker runs, keep frames flowing: the live counter,
        // the progress bar and the disabled controls stay animated
        // even when the mouse is still.
        if self.busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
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
    let summary = ReportSummary::from_findings(findings);
    parts.push(format!("{} seguro(s)", summary.safe.count));
    if summary.review.count > 0 {
        parts.push(format!("{} a revisar", summary.review.count));
    }
    if summary.keep.count > 0 {
        parts.push(format!("{} protegido(s)", summary.keep.count));
    }

    format!(
        "{origin}: {} hallazgo(s) — {}. Los seguros ya están marcados; revisa el resto.",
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
        match self
            .status
            .strip_suffix(" Los seguros ya están marcados; revisa el resto.")
        {
            Some(base) => format!("{base}."),
            None => self.status.clone(),
        }
    }
}

/// Exposes the `egui` type to the `App` methods in `views`.
pub type Ctx = egui::Context;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::session::{
        OnAppExit, PowerPlanAdjust, ProcessAdjust, SessionChange, SessionManifest, ThrottlingState,
        BELOW_NORMAL_PRIORITY_CLASS, SCHEMA_VERSION,
    };
    use crate::ports::actions::{ActionError, PowerPlanControl, PowerPlanInfo};
    use std::cell::RefCell;

    const BALANCED: &str = "381b4222-f694-41f0-9685-ff5bb260df2e";
    const HIGH_PERF: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
    const SAVER: &str = "a1841308-3541-4fab-bc81-f71556f20b4a";

    struct FakePower {
        active: RefCell<String>,
        plans: Vec<&'static str>,
        sets: std::cell::Cell<usize>,
    }

    impl FakePower {
        fn new(active: &str, plans: &[&'static str]) -> Self {
            Self {
                active: RefCell::new(active.into()),
                plans: plans.to_vec(),
                sets: std::cell::Cell::new(0),
            }
        }

        fn info(guid: &str) -> PowerPlanInfo {
            PowerPlanInfo {
                guid: guid.into(),
                name: String::new(),
                active: false,
            }
        }
    }

    impl PowerPlanControl for FakePower {
        fn active_plan(&self) -> Result<PowerPlanInfo, ActionError> {
            Ok(Self::info(&self.active.borrow()))
        }

        fn list_plans(&self) -> Result<Vec<PowerPlanInfo>, ActionError> {
            Ok(self.plans.iter().map(|guid| Self::info(guid)).collect())
        }

        fn set_active(&self, guid: &str) -> Result<(), ActionError> {
            *self.active.borrow_mut() = guid.into();
            self.sets.set(self.sets.get() + 1);
            Ok(())
        }
    }

    fn manifest(id: &str, changes: Vec<SessionChange>) -> SessionManifest {
        SessionManifest {
            schema_version: SCHEMA_VERSION,
            session_id: id.into(),
            preset: String::from("custom"),
            started_at: String::from("2026-12-14T10:14:03-03:00"),
            expires_at: None,
            changes,
        }
    }

    fn power_change(previous: &str, applied: &str) -> SessionChange {
        SessionChange::PowerPlan(PowerPlanAdjust {
            previous: previous.into(),
            applied: applied.into(),
            on_app_exit: OnAppExit::Restore,
        })
    }

    fn process_change(pid: u32) -> SessionChange {
        SessionChange::EfficiencyMode(ProcessAdjust {
            pid,
            name: String::from("chrome.exe"),
            exe: String::from(r"C:\apps\chrome.exe"),
            start_time: 1_000 + pid as u64,
            previous_priority: 32,
            applied_priority: BELOW_NORMAL_PRIORITY_CLASS,
            previous_throttling: ThrottlingState {
                control: 0,
                state: 0,
            },
            applied_throttling: ThrottlingState {
                control: 1,
                state: 1,
            },
            on_app_exit: OnAppExit::ExpiresWithProcess,
        })
    }

    #[test]
    fn exit_restores_the_plan_and_keeps_the_process_change() {
        let tmp = tempfile::TempDir::new().unwrap();
        let stored = manifest(
            "20261214-101403-aaaa",
            vec![power_change(BALANCED, HIGH_PERF), process_change(10)],
        );
        let path = crate::storage::sessions::save(tmp.path(), &stored).unwrap();
        let power = FakePower::new(HIGH_PERF, &[BALANCED, HIGH_PERF]);

        restore_power_on_exit(tmp.path(), &power).unwrap();

        assert_eq!(*power.active.borrow(), BALANCED);
        assert_eq!(power.sets.get(), 1);
        let kept = crate::storage::sessions::load(&path).unwrap();
        assert_eq!(kept.changes.len(), 1);
        assert!(kept.has_pid(10));
    }

    #[test]
    fn a_power_only_manifest_leaves_disk_after_the_restore() {
        let tmp = tempfile::TempDir::new().unwrap();
        let stored = manifest(
            "20261214-101500-bbbb",
            vec![power_change(BALANCED, HIGH_PERF)],
        );
        let path = crate::storage::sessions::save(tmp.path(), &stored).unwrap();
        let power = FakePower::new(HIGH_PERF, &[BALANCED, HIGH_PERF]);

        restore_power_on_exit(tmp.path(), &power).unwrap();

        assert_eq!(*power.active.borrow(), BALANCED);
        assert!(!path.exists());
    }

    #[test]
    fn a_failed_restore_keeps_the_manifest_and_names_the_reason() {
        let tmp = tempfile::TempDir::new().unwrap();
        // The previous plan is gone: restoring must not invent one.
        let stored = manifest("20261214-101600-cccc", vec![power_change(SAVER, HIGH_PERF)]);
        let path = crate::storage::sessions::save(tmp.path(), &stored).unwrap();
        let power = FakePower::new(HIGH_PERF, &[BALANCED, HIGH_PERF]);

        let error = restore_power_on_exit(tmp.path(), &power).unwrap_err();

        assert!(error.contains("no se pudo devolver el plan de energía"));
        assert_eq!(*power.active.borrow(), HIGH_PERF);
        assert_eq!(power.sets.get(), 0);
        assert!(path.exists());
    }

    #[test]
    fn the_oldest_previous_plan_ends_up_active() {
        let tmp = tempfile::TempDir::new().unwrap();
        // Older session: Balanced -> High performance. Newer: High -> Saver.
        let older = manifest(
            "20261214-100000-aaaa",
            vec![power_change(BALANCED, HIGH_PERF)],
        );
        let newer = manifest("20261214-110000-bbbb", vec![power_change(HIGH_PERF, SAVER)]);
        crate::storage::sessions::save(tmp.path(), &older).unwrap();
        crate::storage::sessions::save(tmp.path(), &newer).unwrap();
        let power = FakePower::new(SAVER, &[BALANCED, HIGH_PERF, SAVER]);

        restore_power_on_exit(tmp.path(), &power).unwrap();

        assert_eq!(*power.active.borrow(), BALANCED);
        assert_eq!(power.sets.get(), 2);
        assert!(crate::storage::sessions::load_all(tmp.path())
            .iter()
            .all(|(_, manifest)| !manifest.has_power_plan()));
    }
}
