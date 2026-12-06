//! Access to the Windows environment variables used by the project.
//! The only place in the crate that reads them; everything else receives them as a parameter.

use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::error::CleanerError;

/// Relevant variables present in the current environment.
pub fn system_vars() -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    for key in [
        "APPDATA",
        "LOCALAPPDATA",
        "USERPROFILE",
        "TEMP",
        "TMP",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMDATA",
        "PUBLIC",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "SCOOP",
        "ChocolateyInstall",
    ] {
        if let Ok(value) = std::env::var(key) {
            vars.insert(key.to_string(), value);
        }
    }
    vars
}

/// Roots inside which cleaning is allowed: the user profile only.
pub fn profile_roots(vars: &BTreeMap<String, String>) -> Result<Vec<PathBuf>, CleanerError> {
    let mut roots = Vec::new();
    for key in ["APPDATA", "LOCALAPPDATA", "USERPROFILE"] {
        match vars.get(key) {
            Some(value) if !value.is_empty() => roots.push(PathBuf::from(value)),
            _ => {
                return Err(CleanerError::Config(format!(
                    "variable de entorno {key} no disponible"
                )))
            }
        }
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_roots_requires_user_profile_vars() {
        let vars = BTreeMap::from([
            ("APPDATA".to_string(), r"C:\u\AppData\Roaming".to_string()),
            (
                "LOCALAPPDATA".to_string(),
                r"C:\u\AppData\Local".to_string(),
            ),
            ("USERPROFILE".to_string(), r"C:\u".to_string()),
        ]);
        assert_eq!(profile_roots(&vars).unwrap().len(), 3);

        let mut incomplete = vars.clone();
        incomplete.remove("USERPROFILE");
        assert!(profile_roots(&incomplete).is_err());
    }
}
