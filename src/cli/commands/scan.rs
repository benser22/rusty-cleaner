//! `rusty-cleaner scan [--category X]`: read-only scan by category.
//! `--deep` remains an alias of `--category app-leftover`.

use std::path::PathBuf;
use std::time::SystemTime;

use crate::cli::args::{CategoryArg, Format, RecommendationArg};
use crate::cli::output::emit;
use crate::domain::rule::{self, Category};
use crate::engine::{discovery, inventory, leftovers, safety, scanner};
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
    let context = scanner::ScanContext {
        vars: &vars,
        now: SystemTime::now(),
    };

    // Shallow categories: fixed rules measured in read-only mode.
    let shallow: Vec<Category> = categories
        .iter()
        .copied()
        .filter(|c| *c != Category::AppLeftover)
        .collect();

    // Built once: both cache discovery and orphan discovery use it.
    let inventory =
        if shallow.contains(&Category::AppCache) || categories.contains(&Category::AppLeftover) {
            let inventory = inventory::collect(&vars);
            warnings.extend(inventory.warnings.iter().cloned());
            Some(inventory)
        } else {
            None
        };

    if !shallow.is_empty() {
        if app.is_some() {
            eprintln!(
                "aviso: --app solo se aplica a restos de apps; las demás categorías lo ignoran"
            );
        }
        let rules = rule::catalog();
        findings.extend(scanner::collect_categories(
            &context,
            &rules,
            &shallow,
            &mut warnings,
        ));
        // Generic discovery complements the catalog rules: caches and
        // logs only run when the app caches category is selected;
        // stale project artifacts with the dev caches category.
        if shallow.contains(&Category::DevCache) {
            findings.extend(discovery::projects::scan(&context, &mut warnings));
        }
        if let Some(inventory) = inventory.as_ref() {
            findings.extend(discovery::caches::scan(&context, inventory, &mut warnings));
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
        // Fixed system locations: the admin mode only, never
        // autoselected. Without elevation there is nothing to read.
        if shallow.contains(&Category::System) {
            if crate::ports::elevation::is_elevated() {
                let wuauserv = crate::ports::elevation::wuauserv_running();
                findings.extend(discovery::system::scan(&context, wuauserv, &mut warnings));
            } else {
                eprintln!(
                    "aviso: la categoría sistema requiere permisos de administrador; ejecuta la consola elevada para explorarla"
                );
            }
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

    // Restos of apps: deep footprint engine first, then generic orphans.
    // Deep findings win when both report the same path.
    if categories.contains(&Category::AppLeftover) {
        if let Some(inventory) = inventory.as_ref() {
            let whitelisted = whitelist::load_from(&whitelist::default_path().unwrap_or_default());
            let options = leftovers::Options {
                app: app.as_deref(),
                excludes: &excludes,
                whitelisted: &whitelisted,
                excluded: &excluded,
            };
            findings.extend(leftovers::scan(
                &context,
                inventory,
                &options,
                &mut warnings,
            ));
            // System autostart and uninstall entries: read-only
            // registry sources, skipped for single-app searches.
            if app.is_none() {
                findings.extend(discovery::startup::scan(
                    &context,
                    inventory,
                    &excluded,
                    &mut warnings,
                ));
            }
        }
    }

    scanner::dedupe_findings(&mut findings);
    if let Some(filter) = recommendation {
        findings.retain(|finding| finding.recommendation() == filter.recommendation());
    }
    print_warnings(&warnings);
    emit(&findings, &warnings, format, output, explain);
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
