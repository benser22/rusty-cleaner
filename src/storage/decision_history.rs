//! Local decision history: what the user keeps and what they clean,
//! per normalized path. It never leaves the machine.
//!
//! The learning can only lower a suggestion (toward the whitelist);
//! it never raises a recommendation to `Safe`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::CleanerError;

/// How many `Keep` decisions before suggesting the whitelist.
pub const KEEP_THRESHOLD: u32 = 3;
/// How many `Clean` decisions before prioritizing the row.
pub const CLEAN_THRESHOLD: u32 = 3;

/// What the user decided about one path.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Deliberately left out of a cleaning.
    Keep,
    /// Sent to the Recycle Bin.
    Clean,
}

#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq)]
pub struct DecisionRecord {
    /// Path as last seen, for display.
    pub display: String,
    pub keeps: u32,
    pub cleans: u32,
}

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct DecisionHistory {
    pub schema_version: u32,
    /// Keyed by the normalized path (lowercase, no trailing slash).
    pub records: BTreeMap<String, DecisionRecord>,
}

/// Folds a path into its map key: lowercase, no trailing separator.
pub fn normalized(path: &str) -> String {
    path.trim_end_matches(['\\', '/']).to_lowercase()
}

pub fn default_path() -> Result<PathBuf, CleanerError> {
    match std::env::var("APPDATA") {
        Ok(appdata) if !appdata.is_empty() => Ok(PathBuf::from(appdata)
            .join("rusty-cleaner")
            .join("decision-history.json")),
        _ => Err(CleanerError::Config(
            "variable de entorno APPDATA no disponible".into(),
        )),
    }
}

impl DecisionHistory {
    pub fn record(&mut self, path: &str, decision: Decision) {
        let key = normalized(path);
        let record = self.records.entry(key).or_insert_with(|| DecisionRecord {
            display: path.to_string(),
            keeps: 0,
            cleans: 0,
        });
        record.display = path.to_string();
        match decision {
            Decision::Keep => record.keeps += 1,
            Decision::Clean => record.cleans += 1,
        }
    }

    /// Forgets one path: the user can undo every suggestion.
    pub fn forget(&mut self, path: &str) {
        self.records.remove(&normalized(path));
    }

    /// Paths kept often and never cleaned: whitelist candidates.
    pub fn suggests_whitelist(&self) -> Vec<(String, DecisionRecord)> {
        self.records
            .iter()
            .filter(|(_, record)| record.keeps >= KEEP_THRESHOLD && record.cleans == 0)
            .map(|(key, record)| (key.clone(), record.clone()))
            .collect()
    }

    /// Normalized keys the table should put first: cleaned often,
    /// never kept. Order only; the recommendation stays.
    pub fn prioritized(&self) -> HashSet<String> {
        self.records
            .iter()
            .filter(|(_, record)| record.cleans >= CLEAN_THRESHOLD && record.keeps == 0)
            .map(|(key, _)| key.clone())
            .collect()
    }
}

pub fn load_from(path: &Path) -> DecisionHistory {
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<DecisionHistory>(&text) {
            Ok(history) if history.schema_version == 1 => history,
            _ => {
                eprintln!(
                    "aviso: historial ilegible o con otra versión ({}), se ignora",
                    path.display()
                );
                DecisionHistory {
                    schema_version: 1,
                    records: BTreeMap::new(),
                }
            }
        },
        Err(_) => DecisionHistory {
            schema_version: 1,
            records: BTreeMap::new(),
        },
    }
}

pub fn save_to(path: &Path, history: &DecisionHistory) -> Result<(), CleanerError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            CleanerError::Config(format!("no se pudo crear {}: {e}", parent.display()))
        })?;
    }
    let json = serde_json::to_string_pretty(history).expect("historial siempre serializable");
    fs::write(path, format!("{json}\n"))
        .map_err(|e| CleanerError::Config(format!("no se pudo escribir {}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn record_counts_both_decisions() {
        let mut history = DecisionHistory {
            schema_version: 1,
            records: BTreeMap::new(),
        };
        history.record("C:\\una\\Carpeta\\", Decision::Keep);
        history.record("c:\\una\\carpeta", Decision::Keep);
        history.record("C:\\una\\carpeta", Decision::Clean);
        let records = history.suggests_whitelist();
        // Two keeps, one clean: the clean vetoes the suggestion.
        assert!(records.is_empty());
        assert!(history.prioritized().is_empty());

        history.record("C:\\una\\carpeta", Decision::Keep);
        // Still vetoed: one clean is enough to discard it.
        assert!(history.suggests_whitelist().is_empty());

        history.record("C:\\otra\\carpeta", Decision::Keep);
        history.record("C:\\otra\\carpeta", Decision::Keep);
        history.record("C:\\otra\\carpeta", Decision::Keep);
        let suggestions = history.suggests_whitelist();
        assert_eq!(suggestions.len(), 1);
        assert_eq!(suggestions[0].1.keeps, 3);
        assert_eq!(suggestions[0].1.cleans, 0);
    }

    #[test]
    fn prioritized_requires_three_cleans_and_no_keeps() {
        let mut history = DecisionHistory {
            schema_version: 1,
            records: BTreeMap::new(),
        };
        history.record("C:\\cache", Decision::Clean);
        assert!(history.prioritized().is_empty());
        history.record("C:\\cache", Decision::Clean);
        history.record("C:\\cache", Decision::Clean);
        assert!(history.prioritized().contains(&normalized("C:\\cache")));
        // One keep is enough to drop the priority: learning only
        // lowers.
        history.record("C:\\cache", Decision::Keep);
        assert!(history.prioritized().is_empty());
    }

    #[test]
    fn forget_removes_the_record() {
        let mut history = DecisionHistory {
            schema_version: 1,
            records: BTreeMap::new(),
        };
        history.record("C:\\cache", Decision::Keep);
        history.forget("c:\\CACHE\\");
        assert!(history.records.is_empty());
    }

    #[test]
    fn round_trips_through_disk() {
        let dir = TempDir::new().expect("temp dir");
        let path = dir.path().join("decision-history.json");
        let mut history = load_from(&path);
        history.record("C:\\cache", Decision::Clean);
        save_to(&path, &history).expect("save");
        let reloaded = load_from(&path);
        assert_eq!(reloaded.records["c:\\cache"].cleans, 1);
    }
}
