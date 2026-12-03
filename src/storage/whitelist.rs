use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

use crate::error::CleanerError;

/// Paths the user marks to never suggest.
/// It takes priority over any catalog rule.
#[derive(Serialize, Deserialize, Debug, Default, PartialEq)]
pub struct Whitelist {
    pub schema_version: u32,
    pub paths: Vec<String>,
}

/// Whitelist file under %APPDATA%/rusty-cleaner.
pub fn default_path() -> Result<PathBuf, CleanerError> {
    match std::env::var("APPDATA") {
        Ok(appdata) if !appdata.is_empty() => Ok(PathBuf::from(appdata)
            .join("rusty-cleaner")
            .join("whitelist.json")),
        _ => Err(CleanerError::Config(
            "variable de entorno APPDATA no disponible".into(),
        )),
    }
}

pub fn load_from(path: &Path) -> Vec<String> {
    match fs::read_to_string(path) {
        Ok(text) => match serde_json::from_str::<Whitelist>(&text) {
            Ok(wl) if wl.schema_version == 1 => wl.paths,
            _ => {
                eprintln!(
                    "aviso: whitelist ilegible o con otra versión ({}), se ignora",
                    path.display()
                );
                Vec::new()
            }
        },
        Err(_) => Vec::new(),
    }
}

pub fn save_to(path: &Path, whitelist: &Whitelist) -> Result<(), CleanerError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            CleanerError::Config(format!("no se pudo crear {}: {e}", parent.display()))
        })?;
    }
    let json = serde_json::to_string_pretty(whitelist).expect("whitelist siempre serializable");
    fs::write(path, format!("{json}\n"))
        .map_err(|e| CleanerError::Config(format!("no se pudo escribir {}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn temp_file(dir: &Path) -> PathBuf {
        dir.join("whitelist.json")
    }

    #[test]
    fn missing_file_means_empty() {
        let tmp = TempDir::new().unwrap();
        assert!(load_from(&temp_file(tmp.path())).is_empty());
    }

    #[test]
    fn roundtrip() {
        let tmp = TempDir::new().unwrap();
        let file = temp_file(tmp.path());
        let wl = Whitelist {
            schema_version: 1,
            paths: vec![r"C:\u\Datos".into()],
        };
        save_to(&file, &wl).unwrap();
        assert_eq!(load_from(&file), vec![r"C:\u\Datos".to_string()]);
    }

    #[test]
    fn wrong_schema_is_ignored() {
        let tmp = TempDir::new().unwrap();
        let file = temp_file(tmp.path());
        fs::write(&file, r#"{"schema_version":9,"paths":["C:\\x"]}"#).unwrap();
        assert!(load_from(&file).is_empty());
    }
}
