//! `rusty-cleaner restore-clean`: undoes the last cleaning batch,
//! moving every item back from the Recycle Bin to its original path.

use crate::engine::restore_clean;
use crate::storage::clean_manifest;

/// Runs the restore. Returns the process exit code.
pub fn run() -> i32 {
    let Some(manifest) = clean_manifest::default_path().ok() else {
        eprintln!("error: no se pudo resolver el manifiesto de limpieza");
        return 1;
    };
    match restore_clean::restore_last(&manifest) {
        Ok(outcomes) => {
            for outcome in &outcomes {
                match &outcome.error {
                    Some(error) => eprintln!("aviso: {}: {error}", outcome.target),
                    None => println!("restaurado: {}", outcome.target),
                }
            }
            if outcomes.iter().all(|outcome| outcome.error.is_none()) {
                println!("Restauración completa.");
                0
            } else {
                1
            }
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}
