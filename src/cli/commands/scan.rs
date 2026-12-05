//! `rusty-cleaner scan [--category X]`: read-only scan by category.
//! `--deep` remains an alias of `--category app-leftover`.

use std::path::PathBuf;
use std::time::SystemTime;

use crate::cli::args::{CategoryArg, Format, RecommendationArg};
use crate::cli::output::emit;
use crate::domain::rule::{self, Category};
use crate::engine::{deep, discovery, inventory, safety, scanner};
use crate::ports::env;
use crate::storage::whitelist;

/// Resolves the CLI selection into domain categories: `--deep`
/// adds the restos category, and no selection means all of them.
fn resolve_categories(categories: Vec<CategoryArg>, deep_alias: bool) -> Vec<Category> {
    let mut selected: Vec<CategoryArg> = categories;
    if deep_alias && !selected.contains(&CategoryArg::AppLeftover) {
        selected.push(CategoryArg::AppLeftover);
    }
    if selected.is_empty() {
        selected = CategoryArg::all();
    }
    selected.iter().map(|c| c.category()).collect()
}

/// Everything `scan` and `explain` need. A struct keeps the argument
/// list short and makes the dispatch in `main` self-documenting.
pub struct Options {
    pub app: Option<String>,
    pub categories: Vec<CategoryArg>,
    pub format: Format,
    pub output: Option<PathBuf>,
    pub excludes: Vec<String>,
    pub deep_alias: bool,
    pub recommendation: Option<RecommendationArg>,
    pub explain: bool,
}

/// Category scan: shallow collection plus, when requested, the deep
/// footprint engine for the restos of apps.
pub fn run(options: Options) {
    let Options {
        app,
        categories,
        format,
        output,
        excludes,
        deep_alias,
        recommendation,
        explain,
    } = options;
    let categories = resolve_categories(categories, deep_alias);

    check_known_app(app.as_deref());
    let vars = env::system_vars();
    let excluded = merged_exclusions(&excludes, &vars);

    let mut findings = Vec::new();
    let mut warnings = Vec::new();

    // Shallow categories: fixed rules measured in read-only mode.
    let shallow: Vec<Category> = categories
        .iter()
        .copied()
        .filter(|c| *c != Category::AppLeftover)
        .collect();
    if !shallow.is_empty() {
        if app.is_some() {
            eprintln!(
                "aviso: --app solo se aplica a restos de apps; las demás categorías lo ignoran"
            );
        }
        let context = scanner::ScanContext {
            vars: &vars,
            now: SystemTime::now(),
        };
        let rules = rule::catalog();
        findings.extend(scanner::collect_categories(
            &context,
            &rules,
            &shallow,
            &mut warnings,
        ));
        // Generic discovery complements the catalog rules: it only
        // runs when the app caches category is selected.
        if shallow.contains(&Category::AppCache) {
            let inventory = inventory::collect(&vars);
            findings.extend(discovery::caches::scan(&context, &inventory, &mut warnings));
            findings.extend(discovery::logs::scan(&context, &inventory, &mut warnings));
        }
        findings.retain(|finding| {
            if safety::is_excluded(&finding.path, &excluded) {
                eprintln!("aviso: excluido: {}", finding.path);
                false
            } else {
                true
            }
        });
    }

    // Restos of apps: deep footprint engine; only orphans become
    // cleanable findings.
    if categories.contains(&Category::AppLeftover) {
        let user_excludes: Vec<String> = excludes
            .iter()
            .map(|path| rule::expand_path(path, &vars).display().to_string())
            .collect();
        let whitelisted = whitelist::load_from(&whitelist::default_path().unwrap_or_default());
        let deep_findings = deep::scan_deep(
            &vars,
            app.as_deref(),
            &user_excludes,
            &whitelisted,
            &mut warnings,
        );
        summarize_not_cleanable(&deep_findings, &mut warnings);
        findings.extend(deep::orphan_findings(&deep_findings));
    }

    scanner::dedupe_findings(&mut findings);
    if let Some(filter) = recommendation {
        findings.retain(|finding| finding.recommendation() == filter.recommendation());
    }
    print_warnings(&warnings);
    emit(&findings, &warnings, format, output, explain);
}

/// Counts what the deep engine saw but did not turn into cleanable
/// findings, so the evidence stays visible in the console.
fn summarize_not_cleanable(deep_findings: &[deep::DeepFinding], warnings: &mut Vec<String>) {
    let residual = deep_findings
        .iter()
        .filter(|finding| finding.status == deep::OrphanStatus::Residual)
        .count();
    let unverified = deep_findings
        .iter()
        .filter(|finding| finding.status == deep::OrphanStatus::Unverified)
        .count();
    if residual > 0 {
        warnings.push(format!(
            "{residual} hallazgo(s) con la app aún instalada: se listan como evidencia, no se pueden limpiar"
        ));
    }
    if unverified > 0 {
        warnings.push(format!(
            "{unverified} hallazgo(s) sin prueba de desinstalación: no se recomienda borrarlos"
        ));
    }
}

fn check_known_app(app: Option<&str>) {
    let Some(name) = app else { return };
    let rules = rule::catalog();
    if !rules
        .iter()
        .any(|rule| rule.category == Category::AppLeftover && rule.app.eq_ignore_ascii_case(name))
    {
        let mut available: Vec<String> = rules
            .iter()
            .filter(|rule| rule.category == Category::AppLeftover)
            .map(|rule| rule.app.clone())
            .collect();
        available.sort();
        available.dedup();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_selection_means_every_category() {
        assert_eq!(
            resolve_categories(Vec::new(), false).len(),
            CategoryArg::all().len()
        );
    }

    #[test]
    fn deep_alias_selects_only_app_leftover() {
        let resolved = resolve_categories(Vec::new(), true);
        assert_eq!(resolved, vec![Category::AppLeftover]);
    }

    #[test]
    fn deep_alias_does_not_duplicate_app_leftover() {
        let resolved = resolve_categories(vec![CategoryArg::AppLeftover], true);
        assert_eq!(resolved, vec![Category::AppLeftover]);
    }

    #[test]
    fn explicit_categories_are_respected() {
        let resolved = resolve_categories(vec![CategoryArg::Temp, CategoryArg::DevCache], false);
        assert_eq!(resolved, vec![Category::Temp, Category::DevCache]);
    }
}
