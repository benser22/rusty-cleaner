//! Installed-app inventory: pure model and name normalization.
//!
//! The inventory is built once per scan and reused by every discovery rule.
//! It never cleans: it only says which apps exist and where they live.

use std::path::PathBuf;

use serde::Serialize;

/// Where an inventory record came from. More sources mean more confidence.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "snake_case")]
pub enum AppSource {
    /// Uninstall key in HKLM or HKCU.
    Registry,
    /// Registered executable under `App Paths`.
    AppPath,
    /// Start Menu or Desktop shortcut.
    Shortcut,
    /// Process running right now.
    Process,
    /// App installed by a package manager (Scoop, Chocolatey, WinGet).
    Package,
    /// MSIX or Microsoft Store package.
    Store,
}

impl AppSource {
    pub fn label(self) -> &'static str {
        match self {
            AppSource::Registry => "registro",
            AppSource::AppPath => "App Paths",
            AppSource::Shortcut => "acceso directo",
            AppSource::Process => "proceso",
            AppSource::Package => "paquete",
            AppSource::Store => "Store",
        }
    }
}

/// One raw source record. The engine merges these into `InstalledApp`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppRecord {
    pub name: String,
    pub version: Option<String>,
    pub install_location: Option<PathBuf>,
    pub executable: Option<PathBuf>,
    pub source: AppSource,
    /// Raw uninstall command from the registry, when the record
    /// comes from an uninstall key.
    pub uninstall: Option<String>,
}

/// One app after merging all its sources.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct InstalledApp {
    pub name: String,
    /// Normalized key used for matching; never shown to the user.
    pub normalized: String,
    pub version: Option<String>,
    pub install_location: Option<PathBuf>,
    pub executables: Vec<PathBuf>,
    pub sources: Vec<AppSource>,
    pub running: bool,
    /// Raw uninstall command from the registry; `None` for apps
    /// without one (Store apps and other sources).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uninstall: Option<String>,
}

/// Lowercase, no bracketed tags, no version tokens, no punctuation and
/// no trailing vendor suffix. Used only for matching, never for display.
pub fn normalize_name(name: &str) -> String {
    let mut text = name.to_lowercase();
    if let Some(stem) = text.strip_suffix(".exe") {
        text = stem.to_string();
    }
    text = remove_brackets(&text);

    // Drop whole version words first, so `120.0.1` does not leave `0` and `1`.
    let mut tokens: Vec<String> = Vec::new();
    for word in text.split_whitespace() {
        let cleaned = word.trim_matches(|ch: char| !ch.is_alphanumeric() && ch != '.');
        if is_version_word(cleaned) {
            continue;
        }
        tokens.extend(
            word.split(|ch: char| !ch.is_alphanumeric())
                .filter(|token| !token.is_empty())
                .map(str::to_string),
        );
    }
    tokens.retain(|token| !is_platform_token(token));
    while tokens
        .last()
        .is_some_and(|token| is_vendor_suffix(token.as_str()))
    {
        tokens.pop();
    }
    tokens.join(" ")
}

fn remove_brackets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut depth = 0u32;
    for ch in text.chars() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn is_version_word(word: &str) -> bool {
    if word == "version" {
        return true;
    }
    let (digits, explicit) = match word.strip_prefix('v') {
        Some(rest) => (rest, true),
        None => (word, false),
    };
    !digits.is_empty()
        && digits.chars().all(|ch| ch.is_ascii_digit() || ch == '.')
        && digits.chars().any(|ch| ch.is_ascii_digit())
        && (explicit || digits.contains('.') || digits.len() >= 2)
}

fn is_platform_token(token: &str) -> bool {
    matches!(
        token,
        "x64" | "x86" | "win32" | "win64" | "amd64" | "arm64" | "bit" | "bits"
    )
}

fn is_vendor_suffix(token: &str) -> bool {
    matches!(
        token,
        "inc" | "ltd" | "llc" | "corp" | "corporation" | "gmbh" | "co" | "company"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_tags_versions_and_vendor_suffixes() {
        assert_eq!(normalize_name("Microsoft Teams (x64)"), "microsoft teams");
        assert_eq!(normalize_name("7-Zip 23.01 (x64)"), "7 zip");
        assert_eq!(normalize_name("Mozilla Firefox 120.0.1"), "mozilla firefox");
        assert_eq!(normalize_name("Acme Tools, Inc."), "acme tools");
        assert_eq!(normalize_name("Google Chrome.exe"), "google chrome");
        assert_eq!(normalize_name("  Foo   Bar  "), "foo bar");
    }

    #[test]
    fn keeps_meaningful_words() {
        assert_eq!(normalize_name("Visual Studio Code"), "visual studio code");
        assert_eq!(normalize_name("Windows Terminal"), "windows terminal");
    }

    #[test]
    fn empty_and_punctuation_only_names_are_empty() {
        assert_eq!(normalize_name(""), "");
        assert_eq!(normalize_name("(...)"), "");
        assert_eq!(normalize_name("---"), "");
    }
}
