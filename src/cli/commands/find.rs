//! `rusty-cleaner find`: search for large or old files.

use std::path::PathBuf;
use std::time::SystemTime;

use crate::cli::args::Format;
use crate::cli::output::emit;
use crate::domain::rule;
use crate::engine::find::{self, FindOptions};
use crate::ports::env;
use crate::storage::whitelist;
use crate::util;

pub fn run(
    path: PathBuf,
    older_than: Option<String>,
    min_size: Option<String>,
    format: Format,
    output: Option<PathBuf>,
    excludes: Vec<String>,
) {
    let mut opts = FindOptions::default();
    if let Some(age) = &older_than {
        match util::parse_age(age) {
            // The clock is read here, at the edge: the engine receives an already-cut instant.
            Ok(duration) => opts.older_than = Some(SystemTime::now() - duration),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(2);
            }
        }
    }
    if let Some(size) = &min_size {
        match util::parse_size(size) {
            Ok(bytes) => opts.min_size = Some(bytes),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(2);
            }
        }
    }

    let vars = env::system_vars();
    let mut excluded: Vec<String> = excludes
        .iter()
        .map(|p| rule::expand_path(p, &vars).display().to_string())
        .collect();
    excluded.extend(whitelist::load_from(
        &whitelist::default_path().unwrap_or_default(),
    ));

    let mut warnings = Vec::new();
    let findings = find::find_files(&path, &opts, &excluded, &mut warnings);

    for warning in &warnings {
        eprintln!("aviso: {warning}");
    }

    emit(&findings, &warnings, format, output);
}
