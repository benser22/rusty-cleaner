use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
// Medium and High are reserved for future catalog rules
#[allow(dead_code)]
pub enum Risk {
    Low,
    Medium,
    High,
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
                "%LOCALAPPDATA%/Google/Chrome/User Data/*/Service Worker/CacheStorage",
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
                "%LOCALAPPDATA%/Microsoft/Edge/User Data/*/Service Worker/CacheStorage",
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
                "%LOCALAPPDATA%/BraveSoftware/Brave-Browser/User Data/*/Service Worker/CacheStorage",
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
                "%LOCALAPPDATA%/Opera Software/*/Service Worker/CacheStorage",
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
                "%LOCALAPPDATA%/Vivaldi/User Data/*/Service Worker/CacheStorage",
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
        // --- DevCache ---
        cache(
            "npm-cache",
            "npm",
            Category::DevCache,
            "Cache de npm",
            "Paquetes ya descargados por npm; `npm cache clean --force` borra exactamente esto.",
            &["%LOCALAPPDATA%/npm-cache"],
        ),
        cache(
            "pip-cache",
            "pip",
            Category::DevCache,
            "Cache de pip",
            "Wheels y respuestas HTTP ya descargadas por pip; se vuelven a descargar al reinstalar.",
            &["%LOCALAPPDATA%/pip/cache"],
        ),
        cache(
            "go-build-cache",
            "go",
            Category::DevCache,
            "Cache de compilación de Go",
            "Cache de compilación de Go; `go clean -cache` borra lo mismo y la próxima compilación la regenera.",
            &["%LOCALAPPDATA%/go-build"],
        ),
        cache(
            "cargo-registry",
            "cargo",
            Category::DevCache,
            "Registro de crates de Cargo",
            "Crates ya descargados y sus fuentes en ~/.cargo/registry (cache y src); se vuelven a descargar al compilar.",
            &["%USERPROFILE%/.cargo/registry"],
        ),
        cache(
            "gradle-caches",
            "gradle",
            Category::DevCache,
            "Caches de Gradle",
            "Artefactos y caches de builds de Gradle; se regeneran en la siguiente compilación.",
            &["%USERPROFILE%/.gradle/caches"],
        ),
        cache(
            "maven-repository",
            "maven",
            Category::DevCache,
            "Repositorio local de Maven",
            "Dependencias ya descargadas en ~/.m2/repository; se vuelven a descargar al compilar.",
            &["%USERPROFILE%/.m2/repository"],
        ),
        cache(
            "nuget-packages",
            "nuget",
            Category::DevCache,
            "Cache de paquetes NuGet",
            "Paquetes NuGet ya descargados; `nuget locals all -clear` borra lo mismo.",
            &["%USERPROFILE%/.nuget/packages"],
        ),
        Rule {
            special: Some(Special::CargoTargetDirs),
            ..cache(
                "cargo-target-dirs",
                "cargo",
                Category::DevCache,
                "Carpetas target/ de proyectos Rust",
                "Carpetas target/ de proyectos Rust sin cambios en 90 días; `cargo clean` las regenera.",
                &["%USERPROFILE%"],
            )
        },
        // --- AppCache ---
        cache(
            "explorer-thumbcache",
            "windows",
            Category::AppCache,
            "Miniaturas del Explorador",
            "Caché de miniaturas (thumbcache_*.db) del Explorador; se regenera al volver a navegar las carpetas.",
            &["%LOCALAPPDATA%/Microsoft/Windows/Explorer/thumbcache_*.db"],
        ),
        cache(
            "crash-dumps",
            "windows",
            Category::AppCache,
            "Volcados de error (*.dmp)",
            "Volcados de diagnóstico puntual; una vez resuelto el fallo no tienen valor a largo plazo.",
            &["%LOCALAPPDATA%/CrashDumps/*.dmp"],
        ),
        cache(
            "discord-cache",
            "discord",
            Category::AppCache,
            "Caches de Discord",
            "Caches HTTP, de código y GPU de Discord; se regeneran al abrir la app.",
            &[
                "%APPDATA%/discord/Cache",
                "%APPDATA%/discord/Code Cache",
                "%APPDATA%/discord/GPUCache",
            ],
        ),
        cache(
            "slack-cache",
            "slack",
            Category::AppCache,
            "Cache de Slack",
            "Cache HTTP de Slack; se regenera al abrir la app.",
            &["%APPDATA%/Slack/Cache"],
        ),
        cache(
            "jetbrains-caches",
            "jetbrains",
            Category::AppCache,
            "Caches de IDEs JetBrains",
            "Caches e índices en system/caches de cada IDE; NUNCA toca config ni plugins.",
            &["%LOCALAPPDATA%/JetBrains/*/system/caches"],
        ),
        cache(
            "ollama-logs",
            "ollama",
            Category::AppCache,
            "Logs de Ollama",
            "Logs del servidor y la app de Ollama; solo diagnóstico.",
            &["%LOCALAPPDATA%/Ollama/logs"],
        ),
        cache(
            "postman-cache",
            "postman",
            Category::AppCache,
            "Cache de Postman",
            "Cache HTTP de Postman; se regenera al abrir la app.",
            &["%LOCALAPPDATA%/Postman/Cache"],
        ),
        Rule {
            min_age: Some(Duration::from_secs(14 * 24 * 60 * 60)),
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
    Rule {
        id: id.into(),
        app: app.into(),
        category,
        description: description.into(),
        justify: justify.into(),
        paths: paths.iter().map(|p| p.to_string()).collect(),
        risk,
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
