use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use crate::domain::assessment::Value;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
// Medium and High are reserved for future catalog rules
#[allow(dead_code)]
pub enum Risk {
    Low,
    Medium,
    High,
}

/// What kind of content a rule targets. It sets the default recommendation
/// and the default `Value` of the findings it produces.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum RuleClass {
    /// Regenerates instantly: thumbnails, icons, shaders, font cache.
    InstantCache,
    /// Redownloaded: package stores, browser caches, test browsers.
    DownloadableCache,
    /// Local copy of cloud data: Office file cache, sync clients.
    SyncCache,
    /// Rebuilt by compiling: target dirs, indexes, build caches.
    RebuildableCache,
    /// Historical diagnostics: logs, WER, crash dumps.
    DiagnosticLog,
    /// Leftovers of an app that is no longer installed.
    OrphanData,
    /// Installers and download caches.
    Installer,
    /// AI models and other large redownloadable data.
    ModelData,
    /// Never delete automatically.
    UserData,
    /// System path: requires elevation and review.
    SystemData,
    /// History, cookies, sessions: explicit opt-in only.
    PrivacyData,
    /// Not enough evidence.
    Unknown,
}

/// Extra protection on top of the global hard vetoes.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "snake_case")]
pub enum Protection {
    #[default]
    None,
    UserContent,
    Shared,
    System,
    Never,
}

/// Trash category of a rule. The GUI and the CLI let the user pick
/// which categories to scan; every finding belongs to exactly one.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// User temporaries.
    Temp,
    /// Browser caches, regenerable by the browser itself.
    BrowserCache,
    /// Development tool caches, regenerable by the toolchain.
    DevCache,
    /// Application caches, crash dumps and old logs.
    AppCache,
    /// Leftovers of uninstalled apps (the deep footprint engine).
    AppLeftover,
    /// Fixed system locations (system Temp, Windows Update cache,
    /// previous installs, servicing logs, dumps). Only scanned in the
    /// admin mode; never preselected.
    System,
}

/// Special scan behaviors that a plain path pattern cannot express.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Special {
    /// `target/` dirs of Rust projects untouched for 90 days.
    CargoTargetDirs,
}

/// What kind of location a deep finding is.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum LocationKind {
    Catalog,
    InstallDir,
    Data,
    Logs,
    Telemetry,
    Shortcut,
}

/// Auxiliary location declared by the deep catalog.
#[derive(Serialize, Clone, Debug)]
pub struct DeepLocation {
    pub path: String,
    pub kind: LocationKind,
    pub note: &'static str,
}

/// Verifiable data about an app for the deep mode.
#[derive(Serialize, Clone, Debug, Default)]
pub struct DeepRule {
    /// Folders where the app would be installed.
    pub install_roots: Vec<String>,
    /// Files whose existence proves the app is installed.
    pub anchors: Vec<String>,
    /// Expected executable names inside the installation.
    pub executables: Vec<String>,
    /// Auxiliary data, log or telemetry paths.
    pub locations: Vec<DeepLocation>,
}

#[derive(Serialize, Clone, Debug)]
pub struct Rule {
    pub id: String,
    pub app: String,
    pub category: Category,
    pub description: String,
    /// Why this location is trash; tooltip and report text (Spanish UI).
    pub justify: String,
    pub paths: Vec<String>,
    pub risk: Risk,
    /// Default recommendation and value of the rule's findings.
    pub class: RuleClass,
    /// Overrides the class default when the rule knows better.
    pub value: Option<Value>,
    /// Official command that performs the cleanup better, if it exists.
    pub native_command: Option<&'static str>,
    /// Requires elevation; never preselected.
    pub requires_admin: bool,
    /// Extra protection on top of the global hard vetoes.
    pub protection: Protection,
    /// Only list findings at least this old; the instant is injected.
    pub min_age: Option<Duration>,
    pub deep: DeepRule,
    pub special: Option<Special>,
}

/// File and folder names never listed as browser trash, even by
/// accident: sessions, credentials and history are out of scope.
pub const BROWSER_BLACKLIST: &[&str] = &[
    "Cookies",
    "Login Data",
    "Web Data",
    "History",
    "Places.sqlite",
    "Bookmarks",
    "Key4.db",
    "Cookies.sqlite",
    "Form History",
    "ScriptCache",
    // Chromium and Firefox session data: the login state lives here.
    "Network",
    "Local Storage",
    "Session Storage",
    "IndexedDB",
    "Sessions",
    "Sessions_Encrypted",
    "Extension Cookies",
    "Local State",
    "Preferences",
    "Secure Preferences",
    "logins.json",
];

/// Internal rule catalog. Only known, verifiable paths.
/// Each rule targets locations inside the user profile; never
/// nor global system paths.
pub fn catalog() -> Vec<Rule> {
    let loc = |path: &str, kind: LocationKind, note: &'static str| DeepLocation {
        path: path.into(),
        kind,
        note,
    };

    // Leftover rule of the old catalog: whole app folders verified
    // by the deep footprint engine.
    let leftover = |id: &str,
                    app: &str,
                    description: &str,
                    justify: &str,
                    paths: &[&str],
                    risk: Risk,
                    deep: DeepRule| Rule {
        deep,
        ..base(
            id,
            app,
            Category::AppLeftover,
            description,
            justify,
            paths,
            risk,
        )
    };

    // General cache rule: fixed paths inside the user profile.
    let cache =
        |id: &str,
         app: &str,
         category: Category,
         description: &str,
         justify: &str,
         paths: &[&str]| base(id, app, category, description, justify, paths, Risk::Low);

    let mut rules = vec![
        // --- Temp ---
        cache(
            "user-temp",
            "temp",
            Category::Temp,
            "Temporales del usuario (%TEMP%)",
            "Archivos y carpetas temporales del usuario; si un proceso los está usando, el intento de limpieza falla por ítem y el resto continúa.",
            &["%TEMP%/*"],
        ),
        cache(
            "local-temp",
            "temp",
            Category::Temp,
            "Temporales en %LOCALAPPDATA%\\Temp",
            "Duplicado habitual de %TEMP%; se cubre por si el equipo tiene las dos carpetas separadas.",
            &["%LOCALAPPDATA%/Temp/*"],
        ),
        cache(
            "temp-tmp-files",
            "temp",
            Category::Temp,
            "Archivos *.tmp temporales",
            "Archivos con extensión .tmp: temporales por definición.",
            &["%LOCALAPPDATA%/Temp/*.tmp"],
        ),
        // --- BrowserCache (Chromium per-profile) ---
        browser_cache(
            "chrome-cache",
            "chrome",
            "Caches de Chrome",
            &[
                "%LOCALAPPDATA%/Google/Chrome/User Data/*/Cache",
                "%LOCALAPPDATA%/Google/Chrome/User Data/*/Code Cache",
                "%LOCALAPPDATA%/Google/Chrome/User Data/*/GPUCache",
                "%LOCALAPPDATA%/Google/Chrome/User Data/*/Media Cache",
            ],
        ),
        browser_cache(
            "edge-cache",
            "edge",
            "Caches de Edge",
            &[
                "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Cache",
                "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Code Cache",
                "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/GPUCache",
                "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Media Cache",
            ],
        ),
        browser_cache(
            "brave-cache",
            "brave",
            "Caches de Brave",
            &[
                "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/Cache",
                "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/Code Cache",
                "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/GPUCache",
            ],
        ),
        browser_cache(
            "opera-cache",
            "opera",
            "Caches de Opera",
            &[
                "%LOCALAPPDATA%/Opera Software/*/Cache",
                "%LOCALAPPDATA%/Opera Software/*/Code Cache",
                "%LOCALAPPDATA%/Opera Software/*/GPUCache",
            ],
        ),
        browser_cache(
            "vivaldi-cache",
            "vivaldi",
            "Caches de Vivaldi",
            &[
                "%LOCALAPPDATA%/Vivaldi/User Data/*/Cache",
                "%LOCALAPPDATA%/Vivaldi/User Data/*/Code Cache",
                "%LOCALAPPDATA%/Vivaldi/User Data/*/GPUCache",
            ],
        ),
        browser_cache(
            "firefox-cache",
            "firefox",
            "Caches de Firefox",
            &[
                "%LOCALAPPDATA%/Mozilla/Firefox/Profiles/*/cache2",
                "%LOCALAPPDATA%/Mozilla/Firefox/Profiles/*/startupCache",
            ],
        ),
        // Service Worker Cache API. It holds no cookies or sessions, but some
        // installed web apps (PWA) keep their offline data here.
        Rule {
            class: RuleClass::Unknown,
            ..cache(
                "browser-service-worker-cache",
                "browsers",
                Category::BrowserCache,
                "Cache de Service Workers de los navegadores (revisar)",
                "Cache API de los Service Workers. No guarda cookies ni sesiones, pero algunas apps web instaladas (PWA) guardan ahí datos sin conexión. Siempre se lista como Revisar.",
                &[
                    "%LOCALAPPDATA%/Google/Chrome/User Data/*/Service Worker/CacheStorage",
                    "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Service Worker/CacheStorage",
                    "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/Service Worker/CacheStorage",
                    "%LOCALAPPDATA%/Opera Software/*/Service Worker/CacheStorage",
                    "%LOCALAPPDATA%/Vivaldi/User Data/*/Service Worker/CacheStorage",
                ],
            )
        },
        // --- DevCache ---
        Rule {
            native_command: Some("npm cache clean --force"),
            ..cache(
                "npm-cache",
                "npm",
                Category::DevCache,
                "Cache de npm",
                "Paquetes ya descargados por npm; `npm cache clean --force` borra exactamente esto.",
                &["%LOCALAPPDATA%/npm-cache"],
            )
        },
        Rule {
            native_command: Some("pip cache purge"),
            ..cache(
                "pip-cache",
                "pip",
                Category::DevCache,
                "Cache de pip",
                "Wheels y respuestas HTTP ya descargadas por pip; se vuelven a descargar al reinstalar.",
                &["%LOCALAPPDATA%/pip/cache"],
            )
        },
        Rule {
            class: RuleClass::RebuildableCache,
            native_command: Some("go clean -cache"),
            ..cache(
                "go-build-cache",
                "go",
                Category::DevCache,
                "Cache de compilación de Go",
                "Cache de compilación de Go; `go clean -cache` borra lo mismo y la próxima compilación la regenera.",
                &["%LOCALAPPDATA%/go-build"],
            )
        },
        cache(
            "cargo-registry",
            "cargo",
            Category::DevCache,
            "Registro de crates de Cargo",
            "Crates ya descargados y sus fuentes en ~/.cargo/registry (cache y src); se vuelven a descargar al compilar.",
            &["%USERPROFILE%/.cargo/registry"],
        ),
        Rule {
            class: RuleClass::RebuildableCache,
            ..cache(
                "gradle-caches",
                "gradle",
                Category::DevCache,
                "Caches de Gradle",
                "Artefactos y caches de builds de Gradle; se regeneran en la siguiente compilación.",
                &["%USERPROFILE%/.gradle/caches"],
            )
        },
        cache(
            "maven-repository",
            "maven",
            Category::DevCache,
            "Repositorio local de Maven",
            "Dependencias ya descargadas en ~/.m2/repository; se vuelven a descargar al compilar.",
            &["%USERPROFILE%/.m2/repository"],
        ),
        Rule {
            native_command: Some("nuget locals all -clear"),
            ..cache(
                "nuget-packages",
                "nuget",
                Category::DevCache,
                "Cache de paquetes NuGet",
                "Paquetes NuGet ya descargados; `nuget locals all -clear` borra lo mismo.",
                &["%USERPROFILE%/.nuget/packages"],
            )
        },
        Rule {
            class: RuleClass::RebuildableCache,
            special: Some(Special::CargoTargetDirs),
            native_command: Some("cargo clean (en cada proyecto)"),
            ..cache(
                "cargo-target-dirs",
                "cargo",
                Category::DevCache,
                "Carpetas target/ de proyectos Rust",
                "Carpetas target/ de proyectos Rust sin cambios en 90 días; `cargo clean` las regenera.",
                &["%USERPROFILE%"],
            )
        },
        Rule {
            native_command: Some("pnpm store prune"),
            ..cache(
                "pnpm-store",
                "pnpm",
                Category::DevCache,
                "Store de pnpm",
                "Paquetes ya descargados en el store content-addressable de pnpm; `pnpm store prune` elimina los que ningún proyecto usa.",
                &["%LOCALAPPDATA%/pnpm/store", "%LOCALAPPDATA%/pnpm-cache"],
            )
        },
        Rule {
            native_command: Some("npx playwright uninstall --all"),
            ..cache(
                "playwright-browsers",
                "playwright",
                Category::DevCache,
                "Navegadores de Playwright",
                "Chromium, Firefox y WebKit descargados por Playwright; `npx playwright uninstall --all` los quita y se vuelven a instalar con `npx playwright install`.",
                &["%LOCALAPPDATA%/ms-playwright"],
            )
        },
        Rule {
            native_command: Some("yarn cache clean"),
            ..cache(
                "yarn-cache",
                "yarn",
                Category::DevCache,
                "Cache global de Yarn",
                "Paquetes ya descargados por Yarn; `yarn cache clean` vacía la misma caché y se repuebla en la siguiente instalación.",
                &[
                    "%LOCALAPPDATA%/Yarn/Cache",
                    "%LOCALAPPDATA%/Yarn/Berry/cache",
                ],
            )
        },
        cache(
            "puppeteer-browsers",
            "puppeteer",
            Category::DevCache,
            "Navegadores de Puppeteer",
            "Chromium descargado por Puppeteer; se vuelve a descargar al instalar de nuevo el navegador.",
            &["%USERPROFILE%/.cache/puppeteer"],
        ),
        cache(
            "electron-cache",
            "electron",
            Category::DevCache,
            "Cache de descargas de Electron",
            "Binarios de Electron ya descargados; se vuelven a descargar al instalar o compilar.",
            &["%LOCALAPPDATA%/electron/Cache"],
        ),
        cache(
            "electron-builder-cache",
            "electron",
            Category::DevCache,
            "Cache de electron-builder",
            "Binarios y herramientas descargadas por electron-builder; se recuperan en la siguiente compilación.",
            &["%LOCALAPPDATA%/electron-builder/Cache"],
        ),
        // --- Dev tools and AI models (phase 1b) ---
        Rule {
            native_command: Some("bun pm cache rm"),
            ..cache(
                "bun-cache",
                "bun",
                Category::DevCache,
                "Cache global de Bun",
                "Paquetes ya descargados por Bun; `bun pm cache rm` vacía la misma caché y se repuebla en la siguiente instalación.",
                &["%USERPROFILE%/.bun/install/cache"],
            )
        },
        Rule {
            native_command: Some("uv cache clean"),
            ..cache(
                "uv-cache",
                "uv",
                Category::DevCache,
                "Cache de uv",
                "Paquetes y wheels ya descargados por uv; `uv cache clean` vacía la misma caché.",
                &["%LOCALAPPDATA%/uv/cache"],
            )
        },
        Rule {
            native_command: Some("poetry cache clear --all pypi"),
            ..cache(
                "poetry-cache",
                "poetry",
                Category::DevCache,
                "Cache de Poetry",
                "Paquetes y metadatos ya descargados por Poetry (artifacts y cache); se vuelven a descargar al instalar dependencias. La carpeta virtualenvs, que está al lado, no se toca: son los entornos de tus proyectos.",
                &[
                    "%LOCALAPPDATA%/pypoetry/Cache/artifacts",
                    "%LOCALAPPDATA%/pypoetry/Cache/cache",
                ],
            )
        },
        Rule {
            native_command: Some("npx cypress cache clear"),
            ..cache(
                "cypress-cache",
                "cypress",
                Category::DevCache,
                "Binarios de Cypress",
                "Binarios de Cypress ya descargados; se vuelven a descargar con `npx cypress install`.",
                &["%LOCALAPPDATA%/Cypress/Cache"],
            )
        },
        cache(
            "rustup-downloads",
            "rustup",
            Category::DevCache,
            "Descargas temporales de rustup",
            "Archivos que rustup descarga al instalar o actualizar toolchains. Las toolchains instaladas (toolchains/) y settings.toml no se tocan.",
            &[
                "%USERPROFILE%/.rustup/downloads",
                "%USERPROFILE%/.rustup/tmp",
            ],
        ),
        Rule {
            class: RuleClass::RebuildableCache,
            ..cache(
                "visualstudio-component-cache",
                "visualstudio",
                Category::DevCache,
                "Cache de componentes de Visual Studio",
                "ComponentModelCache de cada versión de Visual Studio; el IDE la reconstruye al abrirse, con un arranque más lento.",
                &["%LOCALAPPDATA%/Microsoft/VisualStudio/*/ComponentModelCache"],
            )
        },
        Rule {
            class: RuleClass::ModelData,
            native_command: Some("huggingface-cli delete-cache"),
            ..cache(
                "huggingface-cache",
                "huggingface",
                Category::DevCache,
                "Modelos y datasets de Hugging Face",
                "Modelos y datasets descargados por las librerías de Hugging Face; se descargan de nuevo al usarlos, pero pueden ocupar decenas de GB. Siempre se revisa.",
                &["%USERPROFILE%/.cache/huggingface"],
            )
        },
        Rule {
            class: RuleClass::ModelData,
            ..cache(
                "torch-cache",
                "torch",
                Category::DevCache,
                "Modelos de PyTorch (torch hub)",
                "Pesos de modelos descargados por PyTorch; se descargan de nuevo al usarlos. Siempre se revisa.",
                &["%USERPROFILE%/.cache/torch"],
            )
        },
        Rule {
            class: RuleClass::ModelData,
            ..cache(
                "whisper-models",
                "whisper",
                Category::DevCache,
                "Modelos de Whisper",
                "Modelos de Whisper descargados; se descargan de nuevo al usarlos. Siempre se revisa.",
                &["%USERPROFILE%/.cache/whisper"],
            )
        },
        // Large redownloadable data: always reviewed, hence `ModelData`.
        Rule {
            class: RuleClass::ModelData,
            native_command: Some("conda clean --all"),
            ..cache(
                "conda-pkgs",
                "conda",
                Category::DevCache,
                "Cache de paquetes de Conda",
                "Paquetes ya descargados y extraídos por Conda (pkgs); `conda clean --all` vacía lo mismo. Los entornos (envs) no se tocan. El espacio liberado puede ser menor: los entornos comparten archivos con pkgs.",
                &[
                    "%USERPROFILE%/.conda/pkgs",
                    "%USERPROFILE%/miniconda3/pkgs",
                    "%USERPROFILE%/anaconda3/pkgs",
                ],
            )
        },
        // --- AppCache ---
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "explorer-thumbcache",
                "windows",
                Category::AppCache,
                "Miniaturas del Explorador",
                "Caché de miniaturas (thumbcache_*.db) del Explorador; se regenera al volver a navegar las carpetas.",
                &["%LOCALAPPDATA%/Microsoft/Windows/Explorer/thumbcache_*.db"],
            )
        },
        Rule {
            class: RuleClass::DiagnosticLog,
            ..cache(
                "crash-dumps",
                "windows",
                Category::AppCache,
                "Volcados de error (*.dmp)",
                "Volcados de diagnóstico puntual; una vez resuelto el fallo no tienen valor a largo plazo.",
                &["%LOCALAPPDATA%/CrashDumps/*.dmp"],
            )
        },
        cache(
            "discord-cache",
            "discord",
            Category::AppCache,
            "Caches de Discord",
            "Caches HTTP, de código, GPU y Service Worker de Discord; se regeneran al abrir la app.",
            &[
                "%APPDATA%/discord/Cache",
                "%APPDATA%/discord/Code Cache",
                "%APPDATA%/discord/GPUCache",
                "%APPDATA%/discord/Service Worker/CacheStorage",
            ],
        ),
        cache(
            "slack-cache",
            "slack",
            Category::AppCache,
            "Caches de Slack",
            "Caches HTTP, de código, GPU y Service Worker de Slack; se regeneran al abrir la app.",
            &[
                "%APPDATA%/Slack/Cache",
                "%APPDATA%/Slack/Code Cache",
                "%APPDATA%/Slack/GPUCache",
                "%APPDATA%/Slack/Service Worker/CacheStorage",
            ],
        ),
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "steam-htmlcache",
                "steam",
                Category::AppCache,
                "Caché web de Steam",
                "Caché del navegador interno de Steam (htmlcache); se regenera al abrir la tienda, la biblioteca o la comunidad.",
                &["%LOCALAPPDATA%/Steam/htmlcache"],
            )
        },
        Rule {
            class: RuleClass::RebuildableCache,
            ..cache(
                "jetbrains-caches",
                "jetbrains",
                Category::AppCache,
                "Caches de IDEs JetBrains",
                "Caches e índices en system/caches de cada IDE; NUNCA toca config ni plugins.",
                &["%LOCALAPPDATA%/JetBrains/*/system/caches"],
            )
        },
        Rule {
            class: RuleClass::DiagnosticLog,
            ..cache(
                "ollama-logs",
                "ollama",
                Category::AppCache,
                "Logs de Ollama",
                "Logs del servidor y la app de Ollama; solo diagnóstico.",
                &["%LOCALAPPDATA%/Ollama/logs"],
            )
        },
        cache(
            "postman-cache",
            "postman",
            Category::AppCache,
            "Cache de Postman",
            "Cache HTTP de Postman; se regenera al abrir la app.",
            &["%LOCALAPPDATA%/Postman/Cache"],
        ),
        Rule {
            class: RuleClass::DiagnosticLog,
            min_age: Some(days(14)),
            ..cache(
                "app-logs-old",
                "apps",
                Category::AppCache,
                "Logs antiguos de aplicaciones",
                "Logs de apps conocidas con más de 14 días sin escribirse; ya solo son diagnóstico histórico.",
                &[
                    "%APPDATA%/Cursor/logs",
                    "%APPDATA%/Kiro/logs",
                    "%APPDATA%/Windsurf/logs",
                    "%APPDATA%/Claude/logs",
                    "%APPDATA%/discord/logs",
                    "%APPDATA%/Slack/logs",
                    "%APPDATA%/Notion/logs",
                    "%APPDATA%/Postman/logs",
                ],
            )
        },
        cache(
            "ai-apps-cache",
            "apps",
            Category::AppCache,
            "Caches de apps de IA",
            "Caches HTTP de las apps de IA del catálogo; se regeneran al abrir la app.",
            &[
                "%APPDATA%/Cursor/Cache",
                "%APPDATA%/Kiro/Cache",
                "%APPDATA%/Windsurf/Cache",
                "%APPDATA%/Claude/Cache",
            ],
        ),
        // --- Apps, games and installers (phase 1b) ---
        Rule {
            class: RuleClass::DiagnosticLog,
            min_age: Some(days(14)),
            ..cache(
                "zoom-logs",
                "zoom",
                Category::AppCache,
                "Logs de Zoom",
                "Logs de Zoom con más de 14 días; solo diagnóstico.",
                &["%APPDATA%/Zoom/logs"],
            )
        },
        // No Telegram rule on purpose: `tdata` mixes caches with the session
        // keys, and the app's own "Manage local storage" clears it safely.
        chromium_app_cache(
            "signal-cache",
            "signal",
            "Caches de Signal Desktop",
            "%APPDATA%/Signal",
        ),
        chromium_app_cache(
            "element-cache",
            "element",
            "Caches de Element Desktop",
            "%APPDATA%/Element",
        ),
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "epic-webcache",
                "epic",
                Category::AppCache,
                "Caché web de Epic Games Launcher",
                "Caché del navegador interno del launcher de Epic; se regenera al abrirlo.",
                &["%LOCALAPPDATA%/EpicGamesLauncher/Saved/webcache*"],
            )
        },
        Rule {
            class: RuleClass::DiagnosticLog,
            min_age: Some(days(14)),
            ..cache(
                "epic-logs",
                "epic",
                Category::AppCache,
                "Logs de Epic Games Launcher",
                "Logs del launcher de Epic con más de 14 días; solo diagnóstico.",
                &["%LOCALAPPDATA%/EpicGamesLauncher/Saved/Logs"],
            )
        },
        Rule {
            class: RuleClass::DownloadableCache,
            ..cache(
                "squirrel-temp",
                "squirrel",
                Category::AppCache,
                "Temporales de actualizaciones Squirrel",
                "Paquetes de actualización descargados por apps con instalador Squirrel (Discord, Slack...); se descargan de nuevo en la próxima actualización.",
                &["%LOCALAPPDATA%/SquirrelTemp"],
            )
        },
        Rule {
            class: RuleClass::Installer,
            min_age: Some(days(60)),
            ..cache(
                "downloads-installers",
                "downloads",
                Category::AppCache,
                "Instaladores antiguos en Descargas (revisar)",
                "Instaladores .exe y .msi en la raíz de Descargas con más de 60 días. Pueden ser el único instalador que tienes de un programa; por eso siempre se revisan. Las subcarpetas no se tocan.",
                &[
                    "%USERPROFILE%/Downloads/*.exe",
                    "%USERPROFILE%/Downloads/*.msi",
                ],
            )
        },
        chromium_app_cache(
            "teams-classic-cache",
            "teams",
            "Caches de Teams clásico",
            "%APPDATA%/Microsoft/Teams",
        ),
        Rule {
            class: RuleClass::DiagnosticLog,
            min_age: Some(days(30)),
            ..cache(
                "onedrive-logs",
                "onedrive",
                Category::AppCache,
                "Logs de OneDrive",
                "Logs de sincronización de OneDrive con más de 30 días; solo diagnóstico. Las carpetas de cuenta (Business1, Personal) y sus ajustes no se tocan.",
                &["%LOCALAPPDATA%/Microsoft/OneDrive/logs/*/*"],
            )
        },
        Rule {
            class: RuleClass::DiagnosticLog,
            min_age: Some(days(14)),
            ..cache(
                "riot-logs",
                "riot",
                Category::AppCache,
                "Logs de Riot Client",
                "Logs del cliente de Riot con más de 14 días; solo diagnóstico.",
                &["%LOCALAPPDATA%/Riot Games/Riot Client/Logs"],
            )
        },
        // Docker data disk: protected on purpose. It is listed so the user
        // sees the space it takes and the right command, never to delete it.
        Rule {
            class: RuleClass::UserData,
            native_command: Some("docker system prune"),
            ..cache(
                "docker-data-disk",
                "docker",
                Category::AppCache,
                "Disco de datos de Docker (no se borra; el archivo solo encoge al compactarlo)",
                "Imágenes, contenedores y volúmenes de Docker Desktop en un único .vhdx. Borrarlo destruye todo. `docker system prune` libera espacio dentro del disco, pero el archivo no encoge hasta compactarlo.",
                &["%LOCALAPPDATA%/Docker/wsl/disk/docker_data.vhdx"],
            )
        },
        // --- Windows, GPU, Store and Office (phase 1a) ---
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "explorer-iconcache",
                "windows",
                Category::AppCache,
                "Caché de iconos del Explorador",
                "Caché de iconos (iconcache_*.db e IconCache.db); el Explorador la reconstruye sola. Si está en uso, el borrado falla por ítem y el resto continúa.",
                &[
                    "%LOCALAPPDATA%/Microsoft/Windows/Explorer/iconcache_*.db",
                    "%LOCALAPPDATA%/IconCache.db",
                ],
            )
        },
        Rule {
            class: RuleClass::DownloadableCache,
            ..cache(
                "inet-cache-ie",
                "windows",
                Category::AppCache,
                "Caché de Internet heredada (INetCache\\IE)",
                "Caché web heredada del sistema; se vuelve a descargar al navegar. Content.Outlook, Content.Word y Content.MSO se dejan fuera a propósito: pueden contener copias temporales de documentos abiertos.",
                &["%LOCALAPPDATA%/Microsoft/Windows/INetCache/IE"],
            )
        },
        Rule {
            class: RuleClass::DiagnosticLog,
            min_age: Some(days(30)),
            ..cache(
                "wer-reports",
                "windows",
                Category::AppCache,
                "Informes de errores de Windows (WER)",
                "Informes de fallos archivados o en cola con más de 30 días; solo sirven como diagnóstico histórico.",
                &[
                    "%LOCALAPPDATA%/Microsoft/Windows/WER/ReportArchive/*",
                    "%LOCALAPPDATA%/Microsoft/Windows/WER/ReportQueue/*",
                ],
            )
        },
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "d3d-shader-cache",
                "windows",
                Category::AppCache,
                "Caché de shaders de DirectX",
                "Shaders compilados por DirectX (D3DSCache); juegos y apps los recompilan en el siguiente arranque, con algún tirón al principio.",
                &["%LOCALAPPDATA%/D3DSCache"],
            )
        },
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "amd-shader-cache",
                "amd",
                Category::AppCache,
                "Cachés de shaders de AMD",
                "Shaders compilados por el driver de AMD (DirectX, Vulkan y OpenGL); el driver los regenera al ejecutar juegos.",
                &[
                    "%LOCALAPPDATA%/AMD/DxCache",
                    "%LOCALAPPDATA%/AMD/DxcCache",
                    "%LOCALAPPDATA%/AMD/VkCache",
                    "%LOCALAPPDATA%/AMD/OglCache",
                ],
            )
        },
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "nvidia-shader-cache",
                "nvidia",
                Category::AppCache,
                "Cachés de shaders de NVIDIA",
                "Shaders compilados por el driver de NVIDIA (DirectX y OpenGL); el driver los regenera al ejecutar juegos.",
                &[
                    "%LOCALAPPDATA%/NVIDIA/DXCache",
                    "%LOCALAPPDATA%/NVIDIA/GLCache",
                ],
            )
        },
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "intel-shader-cache",
                "intel",
                Category::AppCache,
                "Caché de shaders de Intel",
                "Shaders compilados por el driver gráfico de Intel; el driver los regenera al ejecutar juegos.",
                &["%LOCALAPPDATA%/Intel/ShaderCache"],
            )
        },
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "store-temp-state",
                "store",
                Category::AppCache,
                "Estado temporal de apps de la Tienda",
                "Carpeta TempState de cada app empaquetada (MSIX/UWP): temporales que la app recrea al abrirse.",
                &["%LOCALAPPDATA%/Packages/*/TempState"],
            )
        },
        Rule {
            class: RuleClass::InstantCache,
            ..cache(
                "store-ac-temp",
                "store",
                Category::AppCache,
                "Temporales de apps de la Tienda (AC\\Temp)",
                "Carpeta temporal del contenedor de cada app empaquetada; la app la recrea al abrirse.",
                &["%LOCALAPPDATA%/Packages/*/AC/Temp"],
            )
        },
        Rule {
            class: RuleClass::Unknown,
            ..cache(
                "store-local-cache",
                "store",
                Category::AppCache,
                "LocalCache de apps de la Tienda (revisar)",
                "LocalCache es heterogéneo: en unas apps es caché pura y en otras guarda estado o datos del usuario (apps de escritorio empaquetadas, Python de la Tienda, etc.). Siempre se lista como Revisar.",
                &["%LOCALAPPDATA%/Packages/*/LocalCache"],
            )
        },
        Rule {
            class: RuleClass::DiagnosticLog,
            min_age: Some(days(30)),
            ..cache(
                "office-telemetry",
                "office",
                Category::AppCache,
                "Telemetría de Office (OTele)",
                "Archivos de telemetría de Office con más de 30 días; no contienen documentos. Se dejan fuera las bases .db activas y UnsavedFiles.",
                &["%LOCALAPPDATA%/Microsoft/Office/OTele/*OTele.dat"],
            )
        },
        Rule {
            class: RuleClass::SyncCache,
            ..cache(
                "office-file-cache",
                "office",
                Category::AppCache,
                "Caché de archivos de Office (OfficeFileCache)",
                "Copia local de documentos abiertos desde la nube o SharePoint. No es el original: se vuelve a sincronizar, pero la próxima apertura tarda. Siempre se revisa.",
                &[
                    "%LOCALAPPDATA%/Microsoft/Office/16.0/OfficeFileCache",
                    "%LOCALAPPDATA%/Microsoft/Office/15.0/OfficeFileCache",
                ],
            )
        },
    ];

    // Leftover rules of the app catalog (the deep engine's input).
    rules.push(leftover(
        "cursor-residual",
        "cursor",
        "Carpetas y datos de Cursor (configs, caché, extensiones)",
        "Datos que quedan de Cursor cuando la app ya no está instalada o su carpeta de instalación perdió el ejecutable.",
        &[
            "%APPDATA%/Cursor",
            "%LOCALAPPDATA%/Programs/cursor",
            "%USERPROFILE%/.cursor",
        ],
        Risk::Low,
        DeepRule {
            install_roots: vec![
                "%LOCALAPPDATA%/Programs/cursor".into(),
                "%PROGRAMFILES%/Cursor".into(),
                "%PROGRAMFILES(X86)%/Cursor".into(),
            ],
            anchors: vec![
                "%LOCALAPPDATA%/Programs/cursor/Cursor.exe".into(),
                "%PROGRAMFILES%/Cursor/Cursor.exe".into(),
                "%PROGRAMFILES(X86)%/Cursor/Cursor.exe".into(),
            ],
            executables: vec!["Cursor.exe".into()],
            locations: vec![
                loc("%APPDATA%/Cursor/logs", LocationKind::Logs, "logs de Cursor"),
                loc(
                    "%APPDATA%/Cursor/Cache",
                    LocationKind::Data,
                    "caché de Cursor",
                ),
                loc(
                    "%APPDATA%/Cursor/Crashpad",
                    LocationKind::Telemetry,
                    "informes de fallos (Crashpad)",
                ),
                loc(
                    "%USERPROFILE%/.cursor/extensions",
                    LocationKind::Data,
                    "extensiones instaladas",
                ),
            ],
        },
    ));
    rules.push(leftover(
        "kiro-residual",
        "kiro",
        "Carpetas y datos de Kiro (configs, caché, extensiones)",
        "Datos que quedan de Kiro cuando la app ya no está instalada o su carpeta de instalación perdió el ejecutable.",
        &[
            "%APPDATA%/Kiro",
            "%LOCALAPPDATA%/Programs/kiro",
            "%USERPROFILE%/.kiro",
        ],
        Risk::Low,
        DeepRule {
            install_roots: vec!["%LOCALAPPDATA%/Programs/Kiro".into()],
            anchors: vec!["%LOCALAPPDATA%/Programs/Kiro/Kiro.exe".into()],
            executables: vec!["Kiro.exe".into()],
            locations: vec![
                loc("%APPDATA%/Kiro/logs", LocationKind::Logs, "logs de Kiro"),
                loc("%APPDATA%/Kiro/Cache", LocationKind::Data, "caché de Kiro"),
                loc(
                    "%APPDATA%/Kiro/Crashpad",
                    LocationKind::Telemetry,
                    "informes de fallos (Crashpad)",
                ),
            ],
        },
    ));
    rules.push(leftover(
        "discord-residual",
        "discord",
        "Carpetas y caché de Discord",
        "Datos que quedan de Discord cuando la app ya no está instalada.",
        &["%APPDATA%/discord", "%LOCALAPPDATA%/Discord"],
        Risk::Low,
        DeepRule {
            install_roots: vec![
                "%LOCALAPPDATA%/Discord".into(),
                "%PROGRAMFILES%/Discord".into(),
            ],
            anchors: vec![
                "%LOCALAPPDATA%/Discord/Update.exe".into(),
                "%PROGRAMFILES%/Discord/Discord.exe".into(),
            ],
            executables: vec!["Discord.exe".into(), "Update.exe".into()],
            locations: vec![
                loc(
                    "%APPDATA%/discord/logs",
                    LocationKind::Logs,
                    "logs de Discord",
                ),
                loc(
                    "%APPDATA%/discord/Cache",
                    LocationKind::Data,
                    "caché de Discord",
                ),
                loc(
                    "%APPDATA%/discord/Crashpad",
                    LocationKind::Telemetry,
                    "informes de fallos (Crashpad)",
                ),
            ],
        },
    ));
    rules.push(leftover(
        "slack-residual",
        "slack",
        "Carpetas y caché de Slack",
        "Datos que quedan de Slack cuando la app ya no está instalada.",
        &["%APPDATA%/Slack", "%LOCALAPPDATA%/slack"],
        Risk::Low,
        DeepRule {
            install_roots: vec!["%LOCALAPPDATA%/slack".into(), "%PROGRAMFILES%/Slack".into()],
            anchors: vec![
                "%LOCALAPPDATA%/slack/Update.exe".into(),
                "%PROGRAMFILES%/Slack/slack.exe".into(),
            ],
            executables: vec!["slack.exe".into(), "Update.exe".into()],
            locations: vec![
                loc("%APPDATA%/Slack/logs", LocationKind::Logs, "logs de Slack"),
                loc(
                    "%APPDATA%/Slack/Cache",
                    LocationKind::Data,
                    "caché de Slack",
                ),
            ],
        },
    ));
    rules.push(leftover(
        "notion-residual",
        "notion",
        "Carpetas y caché de Notion",
        "Datos que quedan de Notion cuando la app ya no está instalada.",
        &["%APPDATA%/Notion", "%LOCALAPPDATA%/Programs/Notion"],
        Risk::Low,
        DeepRule {
            install_roots: vec![
                "%LOCALAPPDATA%/Programs/Notion".into(),
                "%PROGRAMFILES%/Notion".into(),
            ],
            anchors: vec![
                "%LOCALAPPDATA%/Programs/Notion/Notion.exe".into(),
                "%PROGRAMFILES%/Notion/Notion.exe".into(),
            ],
            executables: vec!["Notion.exe".into()],
            locations: vec![
                loc(
                    "%APPDATA%/Notion/logs",
                    LocationKind::Logs,
                    "logs de Notion",
                ),
                loc(
                    "%APPDATA%/Notion/Cache",
                    LocationKind::Data,
                    "caché de Notion",
                ),
            ],
        },
    ));
    rules.push(leftover(
        "postman-residual",
        "postman",
        "Carpetas y caché de Postman",
        "Datos que quedan de Postman cuando la app ya no está instalada.",
        &["%APPDATA%/Postman", "%LOCALAPPDATA%/Postman"],
        Risk::Low,
        DeepRule {
            install_roots: vec![
                "%LOCALAPPDATA%/Postman".into(),
                "%PROGRAMFILES%/Postman".into(),
            ],
            anchors: vec![
                "%LOCALAPPDATA%/Postman/Postman.exe".into(),
                "%PROGRAMFILES%/Postman/Postman.exe".into(),
            ],
            executables: vec!["Postman.exe".into()],
            locations: vec![
                loc(
                    "%APPDATA%/Postman/logs",
                    LocationKind::Logs,
                    "logs de Postman",
                ),
                loc(
                    "%APPDATA%/Postman/Cache",
                    LocationKind::Data,
                    "caché de Postman",
                ),
            ],
        },
    ));
    rules.push(leftover(
        "claude-residual",
        "claude",
        "Carpetas y caché de Claude Desktop/CLI",
        "Datos que quedan de Claude cuando la app ya no está instalada.",
        &["%APPDATA%/Claude", "%USERPROFILE%/.claude"],
        Risk::Low,
        DeepRule {
            install_roots: vec!["%LOCALAPPDATA%/AnthropicClaude".into()],
            anchors: vec![
                "%LOCALAPPDATA%/AnthropicClaude/Update.exe".into(),
                "%LOCALAPPDATA%/Packages/Claude_pzs8sxrjxfjjc".into(),
            ],
            executables: vec!["Claude.exe".into()],
            locations: vec![
                loc(
                    "%APPDATA%/Claude/logs",
                    LocationKind::Logs,
                    "logs de Claude",
                ),
                loc(
                    "%APPDATA%/Claude/Cache",
                    LocationKind::Data,
                    "caché de Claude",
                ),
            ],
        },
    ));
    rules.push(leftover(
        "ollama-residual",
        "ollama",
        "Modelos y datos de Ollama (puede ocupar mucho)",
        "Datos que quedan de Ollama cuando la app ya no está instalada; los modelos pueden ocupar mucho.",
        &["%USERPROFILE%/.ollama"],
        Risk::Low,
        DeepRule {
            install_roots: vec![
                "%LOCALAPPDATA%/Programs/Ollama".into(),
                "%PROGRAMFILES%/Ollama".into(),
            ],
            anchors: vec![
                "%LOCALAPPDATA%/Programs/Ollama/ollama.exe".into(),
                "%PROGRAMFILES%/Ollama/ollama.exe".into(),
            ],
            executables: vec!["ollama.exe".into(), "ollama app.exe".into()],
            locations: vec![loc(
                "%LOCALAPPDATA%/Ollama",
                LocationKind::Logs,
                "logs server.log y app.log",
            )],
        },
    ));
    rules.push(leftover(
        "jetbrains-residual",
        "jetbrains",
        "Configs, caché y logs de IDEs JetBrains",
        "Datos que quedan de IDEs JetBrains cuando la app ya no está instalada.",
        &["%APPDATA%/JetBrains", "%LOCALAPPDATA%/JetBrains"],
        Risk::Low,
        DeepRule {
            install_roots: vec!["%LOCALAPPDATA%/JetBrains/Toolbox".into()],
            anchors: vec!["%LOCALAPPDATA%/JetBrains/Toolbox/bin/jetbrains-toolbox.exe".into()],
            executables: vec![
                "jetbrains-toolbox.exe".into(),
                "idea64.exe".into(),
                "pycharm64.exe".into(),
                "webstorm64.exe".into(),
                "goland64.exe".into(),
                "clion64.exe".into(),
                "rider64.exe".into(),
                "studio64.exe".into(),
            ],
            locations: vec![loc(
                "%LOCALAPPDATA%/JetBrains/Toolbox/logs",
                LocationKind::Logs,
                "logs de JetBrains Toolbox",
            )],
        },
    ));
    rules.push(leftover(
        "docker-residual",
        "docker",
        "Datos de Docker Desktop (imágenes, vhdx)",
        "Datos que quedan de Docker Desktop cuando la app ya no está instalada; puede incluir imágenes grandes.",
        &["%LOCALAPPDATA%/Docker", "%APPDATA%/Docker"],
        Risk::Medium,
        DeepRule {
            install_roots: vec!["%PROGRAMFILES%/Docker/Docker".into()],
            anchors: vec!["%PROGRAMFILES%/Docker/Docker/Docker Desktop.exe".into()],
            executables: vec![
                "Docker Desktop.exe".into(),
                "com.docker.backend.exe".into(),
                "com.docker.build.exe".into(),
            ],
            locations: vec![
                loc("%PROGRAMDATA%/Docker", LocationKind::Data, "datos de Docker"),
                loc(
                    "%PROGRAMDATA%/DockerDesktop",
                    LocationKind::Data,
                    "datos de Docker Desktop",
                ),
                loc(
                    "%LOCALAPPDATA%/Docker/log",
                    LocationKind::Logs,
                    "logs de Docker Desktop",
                ),
            ],
        },
    ));
    rules.push(leftover(
        "windsurf-residual",
        "windsurf",
        "Carpetas y datos de Windsurf (configs, caché, extensiones)",
        "Datos que quedan de Windsurf cuando la app ya no está instalada o su carpeta de instalación perdió el ejecutable.",
        &[
            "%APPDATA%/Windsurf",
            "%LOCALAPPDATA%/Programs/windsurf",
            "%USERPROFILE%/.windsurf",
        ],
        Risk::Low,
        DeepRule {
            install_roots: vec![
                "%LOCALAPPDATA%/Programs/Windsurf".into(),
                "%PROGRAMFILES%/Windsurf".into(),
            ],
            anchors: vec![
                "%LOCALAPPDATA%/Programs/Windsurf/Windsurf.exe".into(),
                "%PROGRAMFILES%/Windsurf/Windsurf.exe".into(),
            ],
            executables: vec!["Windsurf.exe".into()],
            locations: vec![
                loc(
                    "%APPDATA%/Windsurf/logs",
                    LocationKind::Logs,
                    "logs de Windsurf",
                ),
                loc(
                    "%APPDATA%/Windsurf/Cache",
                    LocationKind::Data,
                    "caché de Windsurf",
                ),
                loc(
                    "%APPDATA%/Windsurf/Crashpad",
                    LocationKind::Telemetry,
                    "informes de fallos (Crashpad)",
                ),
            ],
        },
    ));

    rules
}

/// Base rule with the shared defaults; deep details are filled by
/// the leftover rules and stay empty for the general categories.
fn base(
    id: &str,
    app: &str,
    category: Category,
    description: &str,
    justify: &str,
    paths: &[&str],
    risk: Risk,
) -> Rule {
    let class = match category {
        Category::Temp => RuleClass::InstantCache,
        Category::BrowserCache => RuleClass::DownloadableCache,
        Category::DevCache => RuleClass::DownloadableCache,
        Category::AppCache => RuleClass::DownloadableCache,
        Category::AppLeftover => RuleClass::OrphanData,
        // System locations have no catalog rules; this only keeps the
        // match exhaustive.
        Category::System => RuleClass::DiagnosticLog,
    };
    Rule {
        id: id.into(),
        app: app.into(),
        category,
        description: description.into(),
        justify: justify.into(),
        paths: paths.iter().map(|p| p.to_string()).collect(),
        risk,
        class,
        value: None,
        native_command: None,
        requires_admin: false,
        protection: Protection::None,
        min_age: None,
        deep: DeepRule::default(),
        special: None,
    }
}

/// Browser cache rule: one rule per vendor, regenerable caches only.
fn browser_cache(id: &str, app: &str, description: &str, paths: &[&str]) -> Rule {
    base(
        id,
        app,
        Category::BrowserCache,
        description,
        "Caches del navegador (HTTP, código, GPU, multimedia o Service Worker); el navegador las regenera al navegar.",
        paths,
        Risk::Low,
    )
}

/// Age filter helper: `days(14)` reads better than raw seconds.
fn days(count: u64) -> Duration {
    Duration::from_secs(count * 24 * 60 * 60)
}

/// Cache rule for a Chromium-based desktop app (Electron and similar):
/// the three standard cache folders under the app data root. Session
/// folders (Local Storage, IndexedDB, Network...) are never listed.
fn chromium_app_cache(id: &str, app: &str, description: &str, root: &str) -> Rule {
    let paths = ["Cache", "Code Cache", "GPUCache"].map(|name| format!("{root}/{name}"));
    let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
    base(
        id,
        app,
        Category::AppCache,
        description,
        "Caches HTTP, de código y GPU de una app basada en Chromium; se regeneran al abrir la app.",
        &paths,
        Risk::Low,
    )
}

/// Expands `%VAR%` in a path using the given map. Unknown
/// variables are left as-is, without failing.
pub fn expand_path(path: &str, vars: &BTreeMap<String, String>) -> PathBuf {
    let mut out = String::new();
    let mut name = String::new();
    let mut in_var = false;

    for ch in path.chars() {
        if ch == '%' {
            if in_var {
                match vars.get(&name) {
                    Some(value) => out.push_str(value),
                    None => {
                        out.push('%');
                        out.push_str(&name);
                        out.push('%');
                    }
                }
                name.clear();
            }
            in_var = !in_var;
        } else if in_var {
            name.push(ch);
        } else {
            out.push(ch);
        }
    }
    if in_var && !name.is_empty() {
        out.push('%');
        out.push_str(&name);
    }

    // Windows: uniform separator for the readable report
    PathBuf::from(out.replace('/', "\\"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> BTreeMap<String, String> {
        BTreeMap::from([
            ("APPDATA".to_string(), r"C:\u\AppData\Roaming".to_string()),
            (
                "LOCALAPPDATA".to_string(),
                r"C:\u\AppData\Local".to_string(),
            ),
        ])
    }

    /// Builds a finding for a rule at the given path.
    fn finding_for(rule: &Rule, path: &str) -> crate::domain::finding::Finding {
        use crate::domain::finding::{Finding, Kind};

        Finding {
            rule_id: rule.id.clone(),
            app: rule.app.clone(),
            category: Some(rule.category),
            path: path.into(),
            kind: Kind::Directory,
            size_bytes: 1,
            review: false,
            modified: None,
            assessment: None,
        }
    }

    /// Asserts the assessed recommendation of catalog rules by id.
    fn assert_recommendations(expected: &[(&str, crate::domain::assessment::Recommendation)]) {
        use crate::engine::score::assess_fixed;

        let rules = catalog();
        for (id, recommendation) in expected {
            let rule = rules
                .iter()
                .find(|rule| rule.id == *id)
                .unwrap_or_else(|| panic!("falta la regla {id}"));
            let finding = finding_for(rule, r"C:\Users\ana\AppData\Local\x");
            assert_eq!(
                assess_fixed(rule, &finding).recommendation,
                *recommendation,
                "{id}"
            );
        }
    }

    #[test]
    fn expands_known_vars() {
        assert_eq!(
            expand_path("%APPDATA%/Cursor", &vars()),
            PathBuf::from(r"C:\u\AppData\Roaming\Cursor")
        );
    }

    #[test]
    fn keeps_unknown_vars() {
        assert_eq!(
            expand_path("%OTHER%/x", &vars()),
            PathBuf::from("%OTHER%\\x")
        );
    }

    #[test]
    fn plain_path_untouched() {
        assert_eq!(expand_path("C:/tmp/a", &vars()), PathBuf::from(r"C:\tmp\a"));
    }

    #[test]
    fn every_category_has_at_least_one_rule() {
        for category in [
            Category::Temp,
            Category::BrowserCache,
            Category::DevCache,
            Category::AppCache,
            Category::AppLeftover,
        ] {
            assert!(
                catalog().iter().any(|rule| rule.category == category),
                "{category:?} sin reglas"
            );
        }
    }

    #[test]
    fn browser_blacklist_never_appears_in_catalog() {
        for rule in catalog() {
            for path in rule
                .paths
                .iter()
                .chain(rule.deep.locations.iter().map(|l| &l.path))
            {
                let lower = path.to_lowercase();
                for blocked in BROWSER_BLACKLIST {
                    assert!(
                        !lower.contains(&blocked.to_lowercase()),
                        "{}: {} menciona «{blocked}» de la lista negra",
                        rule.id,
                        path
                    );
                }
            }
        }
    }

    #[test]
    fn justify_is_always_present() {
        for rule in catalog() {
            assert!(!rule.justify.trim().is_empty(), "{} sin justify", rule.id);
        }
    }

    #[test]
    fn leftover_rules_keep_deep_contract() {
        for rule in catalog()
            .into_iter()
            .filter(|r| r.category == Category::AppLeftover)
        {
            assert!(!rule.paths.is_empty(), "{} sin rutas", rule.id);
            assert!(
                !rule.deep.install_roots.is_empty(),
                "{} sin instalación",
                rule.id
            );
            assert!(!rule.deep.anchors.is_empty(), "{} sin anclas", rule.id);
            assert!(
                !rule.deep.executables.is_empty(),
                "{} sin ejecutables",
                rule.id
            );
            assert!(
                !rule.deep.locations.is_empty(),
                "{} sin ubicaciones",
                rule.id
            );
            for path in &rule.paths {
                assert!(path.starts_with('%'), "{}: ruta fuera del perfil", rule.id);
            }
            for location in &rule.deep.locations {
                assert!(
                    location.path.starts_with('%'),
                    "{}: ubicación sin variable",
                    rule.id
                );
            }
        }
    }

    #[test]
    fn general_rules_stay_in_the_user_profile() {
        let allowed_vars = ["APPDATA", "LOCALAPPDATA", "USERPROFILE", "TEMP"];
        for rule in catalog()
            .into_iter()
            .filter(|r| r.category != Category::AppLeftover)
        {
            for path in &rule.paths {
                let var = path
                    .split('%')
                    .nth(1)
                    .unwrap_or_else(|| panic!("{}: ruta sin variable: {path}", rule.id));
                assert!(
                    allowed_vars.contains(&var),
                    "{}: variable no permitida en {path}",
                    rule.id
                );
            }
        }
    }

    #[test]
    fn catalog_rules_are_well_formed() {
        let rules = catalog();
        assert!(!rules.is_empty());
        for rule in &rules {
            assert!(!rule.paths.is_empty(), "{} sin rutas", rule.id);
        }
        let mut ids: Vec<_> = rules.iter().map(|r| r.id.clone()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), rules.len(), "ids duplicados");
    }

    #[test]
    fn deep_paths_stay_out_of_system() {
        for rule in catalog() {
            let mut paths = rule.deep.install_roots.clone();
            paths.extend(rule.deep.anchors.clone());
            paths.extend(rule.deep.locations.iter().map(|l| l.path.clone()));
            for path in paths {
                let lower = path.to_lowercase();
                assert!(!lower.contains("%systemroot%"), "{}: {}", rule.id, path);
                assert!(!lower.contains("windowsapps"), "{}: {}", rule.id, path);
                assert!(!lower.contains("common files"), "{}: {}", rule.id, path);
                assert!(!lower.contains("system32"), "{}: {}", rule.id, path);
                assert!(!lower.contains(".."), "{}: {}", rule.id, path);
                assert!(
                    !path.contains('*') && !path.contains('?'),
                    "{}: {}",
                    rule.id,
                    path
                );
            }
        }
    }

    #[test]
    fn phase_1a_rules_have_the_expected_recommendation() {
        use crate::domain::assessment::Recommendation::{Review, Safe};

        assert_recommendations(&[
            ("explorer-iconcache", Safe),
            ("inet-cache-ie", Safe),
            ("wer-reports", Safe),
            ("d3d-shader-cache", Safe),
            ("amd-shader-cache", Safe),
            ("nvidia-shader-cache", Safe),
            ("intel-shader-cache", Safe),
            ("store-temp-state", Safe),
            ("store-ac-temp", Safe),
            ("store-local-cache", Review),
            ("office-telemetry", Safe),
        ]);
    }

    #[test]
    fn phase_1b_rules_have_the_expected_recommendation() {
        use crate::domain::assessment::Recommendation::{Keep, Review, Safe};

        assert_recommendations(&[
            ("bun-cache", Safe),
            ("uv-cache", Safe),
            ("poetry-cache", Safe),
            ("cypress-cache", Safe),
            ("rustup-downloads", Safe),
            ("visualstudio-component-cache", Review),
            ("huggingface-cache", Review),
            ("torch-cache", Review),
            ("whisper-models", Review),
            ("zoom-logs", Safe),
            ("signal-cache", Safe),
            ("element-cache", Safe),
            ("epic-webcache", Safe),
            ("epic-logs", Safe),
            ("squirrel-temp", Safe),
            ("downloads-installers", Review),
            ("conda-pkgs", Review),
            ("teams-classic-cache", Safe),
            ("onedrive-logs", Safe),
            ("riot-logs", Safe),
            ("docker-data-disk", Keep),
        ]);
    }

    #[test]
    fn rules_near_credentials_only_target_known_cache_folders() {
        // These apps keep keys, sessions or toolchains next to their caches.
        let expected: [(&str, &[&str]); 7] = [
            ("poetry-cache", &["artifacts", "cache"]),
            ("signal-cache", &["Cache", "Code Cache", "GPUCache"]),
            ("element-cache", &["Cache", "Code Cache", "GPUCache"]),
            ("rustup-downloads", &["downloads", "tmp"]),
            ("downloads-installers", &["*.exe", "*.msi"]),
            ("teams-classic-cache", &["Cache", "Code Cache", "GPUCache"]),
            ("conda-pkgs", &["pkgs"]),
        ];
        let rules = catalog();
        for (id, folders) in expected {
            let rule = rules
                .iter()
                .find(|rule| rule.id == id)
                .unwrap_or_else(|| panic!("falta la regla {id}"));
            for path in &rule.paths {
                let last = path.rsplit('/').next().unwrap_or_default();
                assert!(
                    folders.contains(&last),
                    "{id}: {path} no termina en una carpeta conocida"
                );
            }
        }
    }

    #[test]
    fn office_file_cache_is_sync_cache_and_review() {
        use crate::domain::assessment::Recommendation;
        use crate::domain::finding::{Finding, Kind};
        use crate::engine::score::assess_fixed;

        let rule = catalog()
            .into_iter()
            .find(|rule| rule.id == "office-file-cache")
            .expect("falta la regla office-file-cache");
        assert_eq!(rule.class, RuleClass::SyncCache);
        let finding = Finding {
            rule_id: rule.id.clone(),
            app: rule.app.clone(),
            category: Some(rule.category),
            path: r"C:\Users\ana\AppData\Local\Microsoft\Office\16.0\OfficeFileCache".into(),
            kind: Kind::Directory,
            size_bytes: 1,
            review: false,
            modified: None,
            assessment: None,
        };
        assert_eq!(
            assess_fixed(&rule, &finding).recommendation,
            Recommendation::Review
        );
    }

    #[test]
    fn browser_rules_only_target_cache_folders() {
        // Closed list: every browser path must end in a cache folder.
        // Session folders (Network, Local Storage, IndexedDB...) never enter.
        let allowed = [
            "cache",
            "code cache",
            "gpucache",
            "media cache",
            "cache2",
            "startupcache",
            "cachestorage",
        ];
        for rule in catalog()
            .into_iter()
            .filter(|rule| rule.category == Category::BrowserCache)
        {
            for path in &rule.paths {
                let last = path
                    .rsplit(['/', '\\'])
                    .next()
                    .unwrap_or_default()
                    .to_lowercase();
                assert!(
                    allowed.contains(&last.as_str()),
                    "{}: {path} no termina en una carpeta de caché",
                    rule.id
                );
            }
        }
    }

    #[test]
    fn service_worker_cache_is_always_review() {
        use crate::domain::assessment::Recommendation::Review;

        assert_recommendations(&[("browser-service-worker-cache", Review)]);
    }

    #[test]
    fn store_and_office_rules_leave_user_state_alone() {
        let forbidden = [
            "unsavedfiles",
            "localstate",
            "roamingstate",
            "content.outlook",
            "content.word",
            "content.mso",
        ];
        for rule in catalog()
            .into_iter()
            .filter(|rule| rule.app == "store" || rule.app == "office")
        {
            for path in &rule.paths {
                let lower = path.to_lowercase();
                for name in forbidden {
                    assert!(!lower.contains(name), "{}: {path} toca {name}", rule.id);
                }
            }
        }
    }

    #[test]
    fn discord_paths_are_pinned() {
        let discord = catalog()
            .into_iter()
            .find(|r| r.id == "discord-residual")
            .unwrap();
        assert_eq!(
            discord.paths,
            vec![
                "%APPDATA%/discord".to_string(),
                "%LOCALAPPDATA%/Discord".to_string()
            ]
        );
    }
}
