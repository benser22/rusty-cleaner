use serde::Serialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
// Medium and High are reserved for future catalog rules
#[allow(dead_code)]
pub enum Risk {
    Low,
    Medium,
    High,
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
    pub description: String,
    pub paths: Vec<String>,
    pub risk: Risk,
    pub deep: DeepRule,
}

/// Internal rule catalog. Only known, verifiable paths.
/// Each rule targets locations inside the user profile; never
/// nor global system paths.
pub fn catalog() -> Vec<Rule> {
    let loc = |path: &str, kind: LocationKind, note: &'static str| DeepLocation {
        path: path.into(),
        kind,
        note,
    };

    vec![
        Rule {
            id: "cursor-residual".into(),
            app: "cursor".into(),
            description: "Carpetas y datos de Cursor (configs, caché, extensiones)".into(),
            paths: vec![
                "%APPDATA%/Cursor".into(),
                "%LOCALAPPDATA%/Programs/cursor".into(),
                "%USERPROFILE%/.cursor".into(),
            ],
            risk: Risk::Low,
            deep: DeepRule {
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
                    loc(
                        "%APPDATA%/Cursor/logs",
                        LocationKind::Logs,
                        "logs de Cursor",
                    ),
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
        },
        Rule {
            id: "kiro-residual".into(),
            app: "kiro".into(),
            description: "Carpetas y datos de Kiro (configs, caché, extensiones)".into(),
            paths: vec![
                "%APPDATA%/Kiro".into(),
                "%LOCALAPPDATA%/Programs/kiro".into(),
                "%USERPROFILE%/.kiro".into(),
            ],
            risk: Risk::Low,
            deep: DeepRule {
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
        },
        Rule {
            id: "discord-residual".into(),
            app: "discord".into(),
            description: "Carpetas y caché de Discord".into(),
            paths: vec!["%APPDATA%/discord".into(), "%LOCALAPPDATA%/Discord".into()],
            risk: Risk::Low,
            deep: DeepRule {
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
        },
        Rule {
            id: "slack-residual".into(),
            app: "slack".into(),
            description: "Carpetas y caché de Slack".into(),
            paths: vec!["%APPDATA%/Slack".into(), "%LOCALAPPDATA%/slack".into()],
            risk: Risk::Low,
            deep: DeepRule {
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
        },
        Rule {
            id: "notion-residual".into(),
            app: "notion".into(),
            description: "Carpetas y caché de Notion".into(),
            paths: vec![
                "%APPDATA%/Notion".into(),
                "%LOCALAPPDATA%/Programs/Notion".into(),
            ],
            risk: Risk::Low,
            deep: DeepRule {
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
        },
        Rule {
            id: "postman-residual".into(),
            app: "postman".into(),
            description: "Carpetas y caché de Postman".into(),
            paths: vec!["%APPDATA%/Postman".into(), "%LOCALAPPDATA%/Postman".into()],
            risk: Risk::Low,
            deep: DeepRule {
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
        },
        Rule {
            id: "claude-residual".into(),
            app: "claude".into(),
            description: "Carpetas y caché de Claude Desktop/CLI".into(),
            paths: vec!["%APPDATA%/Claude".into(), "%USERPROFILE%/.claude".into()],
            risk: Risk::Low,
            deep: DeepRule {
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
        },
        Rule {
            id: "ollama-residual".into(),
            app: "ollama".into(),
            description: "Modelos y datos de Ollama (puede ocupar mucho)".into(),
            paths: vec!["%USERPROFILE%/.ollama".into()],
            risk: Risk::Low,
            deep: DeepRule {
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
        },
        Rule {
            id: "jetbrains-residual".into(),
            app: "jetbrains".into(),
            description: "Configs, caché y logs de IDEs JetBrains".into(),
            paths: vec![
                "%APPDATA%/JetBrains".into(),
                "%LOCALAPPDATA%/JetBrains".into(),
            ],
            risk: Risk::Low,
            deep: DeepRule {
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
        },
        Rule {
            id: "docker-residual".into(),
            app: "docker".into(),
            description: "Datos de Docker Desktop (imágenes, vhdx)".into(),
            paths: vec!["%LOCALAPPDATA%/Docker".into(), "%APPDATA%/Docker".into()],
            risk: Risk::Medium,
            deep: DeepRule {
                install_roots: vec!["%PROGRAMFILES%/Docker/Docker".into()],
                anchors: vec!["%PROGRAMFILES%/Docker/Docker/Docker Desktop.exe".into()],
                executables: vec![
                    "Docker Desktop.exe".into(),
                    "com.docker.backend.exe".into(),
                    "com.docker.build.exe".into(),
                ],
                locations: vec![
                    loc(
                        "%PROGRAMDATA%/Docker",
                        LocationKind::Data,
                        "datos de Docker",
                    ),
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
        },
        Rule {
            id: "windsurf-residual".into(),
            app: "windsurf".into(),
            description: "Carpetas y datos de Windsurf (configs, caché, extensiones)".into(),
            paths: vec![
                "%APPDATA%/Windsurf".into(),
                "%LOCALAPPDATA%/Programs/windsurf".into(),
                "%USERPROFILE%/.windsurf".into(),
            ],
            risk: Risk::Low,
            deep: DeepRule {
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
        },
    ]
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
    fn catalog_rules_are_well_formed() {
        let rules = catalog();
        assert!(!rules.is_empty());
        for rule in &rules {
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
        let discord = catalog().into_iter().find(|r| r.app == "discord").unwrap();
        assert_eq!(
            discord.paths,
            vec![
                "%APPDATA%/discord".to_string(),
                "%LOCALAPPDATA%/Discord".to_string()
            ]
        );
    }
}
