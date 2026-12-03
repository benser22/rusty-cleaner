//! `rusty-cleaner scan [--app X] [--deep]`: read-only scan.

use std::path::PathBuf;

use crate::cli::args::Format;
use crate::cli::output::{emit, emit_deep};
use crate::domain::rule;
use crate::engine::{deep, safety, scanner};
use crate::ports::env;
use crate::storage::whitelist;

/// Classic catalog scan.
pub fn run(app: Option<String>, format: Format, output: Option<PathBuf>, excludes: Vec<String>) {
    check_known_app(app.as_deref());
    let vars = env::system_vars();
    let excluded = merged_exclusions(&excludes, &vars);

    let mut findings = Vec::new();
    let mut warnings = Vec::new();

    let selected = catalog_selected(app.as_deref());
    for rule in &selected {
        for path in &rule.paths {
            let expanded = rule::expand_path(path, &vars);
            if let Some(finding) = scanner::collect(rule, &expanded, &mut warnings) {
                if safety::is_excluded(&finding.path, &excluded) {
                    eprintln!("aviso: excluido por --exclude: {}", finding.path);
                    continue;
                }
                findings.push(finding);
            }
        }
    }

    print_warnings(&warnings);
    emit(&findings, &warnings, format, output);
}

/// Deep scan by footprint. Read-only; its report is not cleanable.
pub fn run_deep(
    app: Option<String>,
    format: Format,
    output: Option<PathBuf>,
    excludes: Vec<String>,
) {
    check_known_app(app.as_deref());
    let vars = env::system_vars();
    let user_excludes: Vec<String> = excludes
        .iter()
        .map(|path| rule::expand_path(path, &vars).display().to_string())
        .collect();
    let whitelisted = whitelist::load_from(&whitelist::default_path().unwrap_or_default());

    let mut warnings = Vec::new();
    let findings = deep::scan_deep(
        &vars,
        app.as_deref(),
        &user_excludes,
        &whitelisted,
        &mut warnings,
    );

    print_warnings(&warnings);
    emit_deep(&findings, &warnings, format, output);
}

fn catalog_selected(app: Option<&str>) -> Vec<rule::Rule> {
    match app {
        Some(name) => rule::catalog()
            .into_iter()
            .filter(|rule| rule.app.eq_ignore_ascii_case(name))
            .collect(),
        None => rule::catalog(),
    }
}

fn check_known_app(app: Option<&str>) {
    let Some(name) = app else { return };
    let rules = rule::catalog();
    if !rules.iter().any(|rule| rule.app.eq_ignore_ascii_case(name)) {
        let mut available: Vec<String> = rules.iter().map(|rule| rule.app.clone()).collect();
        available.sort();
        eprintln!(
            "App desconocida: {name}. Disponibles: {}",
            available.join(", ")
        );
        std::process::exit(2);
    }
}

fn merged_exclusions(
    excludes: &[String],
    vars: &std::collections::BTreeMap<String, String>,
) -> Vec<String> {
    let mut excluded: Vec<String> = excludes
        .iter()
        .map(|p| rule::expand_path(p, vars).display().to_string())
        .collect();
    excluded.extend(whitelist::load_from(
        &whitelist::default_path().unwrap_or_default(),
    ));
    excluded
}

fn print_warnings(warnings: &[String]) {
    for warning in warnings {
        eprintln!("aviso: {warning}");
    }
}
