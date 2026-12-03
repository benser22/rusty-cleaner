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
        trash::delete(path).map_err(|e| CleanerError::Trash(e.to_string()))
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
