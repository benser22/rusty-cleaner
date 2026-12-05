//! Recycle Bin port: the engine never calls the `trash` crate
//! directly, but to this abstraction, so cleaning can be tested
//! without touching the real Recycle Bin.

use std::cell::RefCell;
use std::path::Path;

use crate::error::CleanerError;

/// An operation sending one item to the Recycle Bin.
pub trait TrashOps {
    /// Moves `path` to the system Recycle Bin.
    fn delete(&self, path: &Path) -> Result<(), CleanerError>;
}

/// Real implementation over the `trash` crate.
pub struct SystemTrash;

impl TrashOps for SystemTrash {
    fn delete(&self, path: &Path) -> Result<(), CleanerError> {
        trash::delete(path).map_err(|e| CleanerError::Trash(friendly_trash_error(&e.to_string())))
    }
}

/// Rewrites the raw `trash` crate debug text into a human sentence.
/// The Windows shell codes seen in practice are translated; unknown
/// ones keep the crate's own description.
fn friendly_trash_error(raw: &str) -> String {
    const IN_USE: &str = "0x80270027";
    const DENIED: &str = "0x80270021";
    if raw.contains(IN_USE) {
        format!(
            "está en uso por otro proceso ({IN_USE}); cierra la aplicación que lo tiene abierto e inténtalo de nuevo"
        )
    } else if raw.contains(DENIED) {
        format!("acceso denegado ({DENIED}); está en uso o requiere permisos adicionales")
    } else if let Some(start) = raw.find("description: \"") {
        let after = &raw[start + "description: \"".len()..];
        let inner = after.trim_end_matches("\" }");
        inner
            .strip_prefix("windows error: ")
            .unwrap_or(inner)
            .to_string()
    } else {
        raw.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_use_code_is_translated() {
        let raw = "Error during a `trash` operation: Os { code: -2144927705, \
                   description: \"windows error: C:\\Temp\\x.tmp: the source \
                   is in use by another process (0x80270027)\" }";
        let text = friendly_trash_error(raw);
        assert!(text.contains("en uso por otro proceso"));
        assert!(text.contains("0x80270027"));
        assert!(!text.contains("Error during"));
    }

    #[test]
    fn denied_code_is_translated() {
        let raw = "Error during a `trash` operation: Os { code: -2144927711, \
                   description: \"windows error: C:\\Temp\\x: access denied \
                   to the source (0x80270021)\" }";
        let text = friendly_trash_error(raw);
        assert!(text.contains("acceso denegado"));
        assert!(text.contains("0x80270021"));
    }

    #[test]
    fn unknown_code_keeps_description() {
        let raw = "Error during a `trash` operation: Os { code: 1, \
                   description: \"windows error: C:\\Temp\\x: something odd (0x12345678)\" }";
        let text = friendly_trash_error(raw);
        assert_eq!(text, "C:\\Temp\\x: something odd (0x12345678)");
    }

    #[test]
    fn plain_text_passes_through() {
        assert_eq!(
            friendly_trash_error("fallo simulado: C:\\x"),
            "fallo simulado: C:\\x"
        );
    }
}

/// Test implementation: never touches the system and records what moved.
/// Tests only; shareable by reference thanks to `RefCell`.
#[derive(Default)]
pub struct FakeTrash {
    pub deleted: RefCell<Vec<String>>,
    /// Paths that fail on purpose, to test partial errors.
    pub fail_paths: Vec<String>,
}

impl FakeTrash {
    /// Paths moved so far, in order.
    pub fn deleted(&self) -> Vec<String> {
        self.deleted.borrow().clone()
    }
}

impl TrashOps for FakeTrash {
    fn delete(&self, path: &Path) -> Result<(), CleanerError> {
        let text = path.display().to_string();
        if self
            .fail_paths
            .iter()
            .any(|p| p.eq_ignore_ascii_case(&text))
        {
            return Err(CleanerError::Trash(format!("fallo simulado: {text}")));
        }
        self.deleted.borrow_mut().push(text);
        Ok(())
    }
}
