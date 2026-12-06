//! Restos of apps: the deep footprint engine plus the generic orphan
//! discovery. The CLI and the GUI both call it, so they scan alike.

use std::collections::BTreeMap;

use crate::domain::finding::Finding;
use crate::domain::rule;
use crate::engine::inventory::Inventory;
use crate::engine::{deep, discovery, safety, scanner};

/// Inputs of a leftovers scan besides the scan context.
pub struct Options<'a> {
    /// Limits the scan to one catalog app; generic orphans do not run then.
    pub app: Option<&'a str>,
    /// User exclusions as typed; they may contain `%VAR%`.
    pub excludes: &'a [String],
    /// Whitelisted paths: never reported.
    pub whitelisted: &'a [String],
    /// Expanded exclusions plus the whitelist, applied to generic orphans.
    pub excluded: &'a [String],
}

/// Deep catalog leftovers first, then generic orphans. The order matters:
/// `dedupe_findings` keeps the first finding of a path, so the catalog
/// finding wins over the generic one.
pub fn scan(
    ctx: &scanner::ScanContext<'_>,
    inventory: &Inventory,
    options: &Options<'_>,
    warnings: &mut Vec<String>,
) -> Vec<Finding> {
    let user_excludes: Vec<String> = options
        .excludes
        .iter()
        .map(|path| rule::expand_path(path, ctx.vars).display().to_string())
        .collect();
    let deep_findings = deep::scan_deep(
        ctx.vars,
        options.app,
        &user_excludes,
        options.whitelisted,
        warnings,
    );
    summarize_not_cleanable(&deep_findings, warnings);
    let mut findings = deep::orphan_findings(&deep_findings);

    if options.app.is_none() {
        let catalog = catalog_paths(ctx.vars);
        findings.extend(
            discovery::orphans::scan(ctx, inventory, &catalog, warnings)
                .into_iter()
                .filter(|finding| !safety::is_excluded(&finding.path, options.excluded)),
        );
        findings.extend(
            discovery::shortcuts::scan(ctx, options.excluded, warnings)
                .into_iter()
                .filter(|finding| !safety::is_excluded(&finding.path, options.excluded)),
        );
        findings.extend(
            discovery::versions::scan(ctx, warnings)
                .into_iter()
                .filter(|finding| !safety::is_excluded(&finding.path, options.excluded)),
        );
    }
    findings
}

/// Expanded catalog locations, cut at the first wildcard. Generic orphans
/// skip a candidate that contains one: the catalog already knows that tree.
fn catalog_paths(vars: &BTreeMap<String, String>) -> Vec<String> {
    let mut paths = Vec::new();
    for rule in rule::catalog() {
        for pattern in rule
            .paths
            .iter()
            .chain(rule.deep.locations.iter().map(|location| &location.path))
        {
            let expanded = rule::expand_path(pattern, vars).display().to_string();
            let prefix = literal_prefix(&expanded);
            if !prefix.is_empty() {
                paths.push(prefix);
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

fn literal_prefix(path: &str) -> String {
    match path.split_once('*') {
        Some((prefix, _)) => prefix.trim_end_matches(['\\', '/']).to_string(),
        None => path.to_string(),
    }
}

/// Counts what the deep engine saw but did not turn into cleanable
/// findings, so the evidence stays visible to the user.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;
    use std::time::SystemTime;
    use tempfile::TempDir;

    fn fixture() -> (TempDir, BTreeMap<String, String>) {
        let tmp = TempDir::new().unwrap();
        let mut vars = BTreeMap::new();
        for (key, dir) in [
            ("APPDATA", "Roaming"),
            ("LOCALAPPDATA", "Local"),
            ("USERPROFILE", "Perfil"),
            ("PROGRAMDATA", "PD"),
        ] {
            let path = tmp.path().join(dir);
            fs::create_dir_all(&path).unwrap();
            vars.insert(key.to_string(), path.display().to_string());
        }
        (tmp, vars)
    }

    /// Options with no exclusions, limited to `app` when given.
    fn options(app: Option<&str>) -> Options<'_> {
        Options {
            app,
            excludes: &[],
            whitelisted: &[],
            excluded: &[],
        }
    }

    fn context(vars: &BTreeMap<String, String>) -> scanner::ScanContext<'_> {
        scanner::ScanContext {
            vars,
            now: SystemTime::now(),
        }
    }

    /// One orphan candidate with a `Cache` folder inside.
    fn write_leftover(vars: &BTreeMap<String, String>) -> PathBuf {
        let app_dir = PathBuf::from(&vars["APPDATA"]).join("leftoverapp");
        let cache = app_dir.join("Cache");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("data.bin"), b"x").unwrap();
        app_dir
    }

    fn leftover_findings(app: Option<&str>) -> Vec<Finding> {
        let (_tmp, vars) = fixture();
        write_leftover(&vars);
        let inventory = Inventory::build(Vec::new());
        scan(&context(&vars), &inventory, &options(app), &mut Vec::new())
    }

    #[test]
    fn generic_orphans_join_app_leftover_findings() {
        let findings = leftover_findings(None);
        assert!(
            findings
                .iter()
                .any(|finding| finding.rule_id == "discovery-orphans"),
            "{findings:?}"
        );
    }

    #[test]
    fn app_filter_skips_generic_orphans() {
        let findings = leftover_findings(Some("discord"));
        assert!(
            !findings
                .iter()
                .any(|finding| finding.rule_id == "discovery-orphans"),
            "{findings:?}"
        );
    }

    #[test]
    fn orphan_and_its_nested_cache_are_reported_once() {
        let (_tmp, vars) = fixture();
        let app_dir = write_leftover(&vars);
        let context = context(&vars);
        let inventory = Inventory::build(Vec::new());

        // Same sources and order as the scans: leftovers first, then the
        // cache discovery that also sees `leftoverapp\Cache`.
        let mut findings = scan(&context, &inventory, &options(None), &mut Vec::new());
        findings.extend(discovery::caches::scan(
            &context,
            &inventory,
            &mut Vec::new(),
        ));
        scanner::dedupe_findings(&mut findings);

        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule_id, "discovery-orphans");
        assert_eq!(findings[0].path, app_dir.display().to_string());
    }
}
