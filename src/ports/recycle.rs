//! Recycle Bin port: reads the `$I` metadata files of the current
//! user's recycle bin and restores items to their original paths.
//!
//! Windows moves a deleted item to `<drive>\$Recycle.Bin\<SID>\$R…`
//! and writes an `$I…` file next to it with the original path. Only
//! the caller's own SID directory is readable without elevation, so
//! unreadable directories are skipped: nothing is touched without
//! permission.

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::CleanerError;

/// One restorable item of the Recycle Bin.
#[derive(Clone)]
pub struct RecycleEntry {
    /// `$I…` metadata file.
    pub i_file: PathBuf,
    /// `$R…` actual item (file or directory).
    pub r_file: PathBuf,
    /// Original path the item came from, as recorded in `$I`.
    pub original: String,
    /// Original size, recorded in `$I` by every known layout.
    pub size_bytes: u64,
}

/// Lists every restorable entry the process can read.
pub fn entries(warnings: &mut Vec<String>) -> Vec<RecycleEntry> {
    let mut found = Vec::new();
    for letter in b'A'..=b'Z' {
        let root = PathBuf::from(format!("{}:\\", letter as char));
        if !root.exists() {
            continue;
        }
        let bin = root.join("$Recycle.Bin");
        let Ok(sids) = fs::read_dir(&bin) else {
            continue;
        };
        for sid in sids.filter_map(Result::ok) {
            if !sid.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                continue;
            }
            match read_side(sid.path(), &mut found, warnings) {
                Ok(()) => {}
                // Another user's bin: denied is the normal case.
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {}
                Err(e) => {
                    warnings.push(format!("no se pudo leer {} ({})", sid.path().display(), e))
                }
            }
        }
    }
    found
}

fn read_side(
    side: PathBuf,
    found: &mut Vec<RecycleEntry>,
    warnings: &mut Vec<String>,
) -> std::io::Result<()> {
    for file in fs::read_dir(side)?.filter_map(Result::ok) {
        let name = file.file_name().to_string_lossy().to_lowercase();
        if !name.starts_with("$i") {
            continue;
        }
        if let Some(entry) = parse_i_file(&file.path(), warnings) {
            found.push(entry);
        }
    }
    Ok(())
}

/// Parses an `$I` file and pairs it with its `$R` item. Malformed or
/// alien-format files are skipped.
fn parse_i_file(path: &Path, warnings: &mut Vec<String>) -> Option<RecycleEntry> {
    let Ok(bytes) = fs::read(path) else {
        return None;
    };
    if bytes.len() < 24 {
        return None;
    }
    let version = u64::from_le_bytes(bytes[0..8].try_into().ok()?);
    // Version 1 (Vista/7): time, size, path; path starts at 24.
    // Version 2 (Win10): time, size, flags; path starts at 32.
    // Windows 11 24H2 reuses v2 but stores the size at 8, the path
    // length as u32 at 24 and the path from 28; a length is never 0
    // or 1, while the old flags only are, so the two are separable.
    if version != 1 && version != 2 {
        return None;
    }
    let (size_bytes, path_offset) = match version {
        1 => (u64::from_le_bytes(bytes[16..24].try_into().ok()?), 24),
        2 => {
            let leading = u32::from_le_bytes(bytes[24..28].try_into().ok()?);
            if leading <= 1 {
                (u64::from_le_bytes(bytes[16..24].try_into().ok()?), 32)
            } else {
                (u64::from_le_bytes(bytes[8..16].try_into().ok()?), 28)
            }
        }
        _ => return None,
    };
    if bytes.len() <= path_offset {
        return None;
    }
    let path_bytes = &bytes[path_offset..];
    let utf16: Vec<u16> = path_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .take_while(|chunk| **chunk != [0u8, 0])
        .map(|chunk| u16::from_le_bytes(*chunk))
        .collect();
    let original = String::from_utf16(&utf16).ok()?;
    let original = original
        .trim_start_matches(r"\\?\")
        .trim_end_matches('\0')
        .to_string();
    if original.is_empty() {
        return None;
    }
    // `$I<id>` pairs with `$R<id>`, keeping the original id casing.
    let file_name = path.file_name()?.to_string_lossy();
    if file_name.len() <= 2 {
        return None;
    }
    let r_file = path.with_file_name(format!("$R{}", &file_name[2..]));
    if !r_file.exists() {
        warnings.push(format!("la Papelera no tiene el elemento de {}", original));
        return None;
    }
    Some(RecycleEntry {
        i_file: path.to_path_buf(),
        r_file,
        original,
        size_bytes,
    })
}

/// Moves one item back to its original path and removes the `$I`
/// metadata. Fails when the original path already exists.
pub fn restore_entry(entry: &RecycleEntry) -> Result<(), CleanerError> {
    let original = PathBuf::from(&entry.original);
    if original.exists() {
        return Err(CleanerError::Trash(format!(
            "el destino ya existe: {}",
            original.display()
        )));
    }
    if let Some(parent) = original.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            CleanerError::Trash(format!("no se pudo reconstruir la carpeta destino: {e}"))
        })?;
    }
    fs::rename(&entry.r_file, &original).map_err(|e| {
        CleanerError::Trash(format!(
            "no se pudo restaurar {} desde {}: {e}",
            entry.original,
            entry.r_file.display()
        ))
    })?;
    let removed_i = fs::remove_file(&entry.i_file);
    // The shell caches the bin view: without this it keeps showing
    // the restored row until the user presses F5.
    crate::ports::shell_notify::notify_recycle_changed(&entry.i_file);
    let _ = removed_i;
    Ok(())
}

/// Item count and total original size of the readable entries: the
/// tooltip of the empty-trash button. Read-only, current user only.
pub fn bin_stats(warnings: &mut Vec<String>) -> (usize, u64) {
    let items = entries(warnings);
    let bytes = items.iter().map(|entry| entry.size_bytes).sum();
    (items.len(), bytes)
}

/// Empties every drive's Recycle Bin through PowerShell's
/// `Clear-RecycleBin -Force`: no unsafe Win32 in this crate. This is
/// the one irreversible action of the app; the caller must confirm
/// before invoking it.
pub fn empty_all() -> Result<(), String> {
    let mut command = std::process::Command::new("powershell");
    command.args([
        "-NoProfile",
        "-Command",
        "Clear-RecycleBin -Force -ErrorAction Stop",
    ]);
    crate::ports::sysproc::hidden(&mut command);
    let output = command
        .output()
        .map_err(|error| format!("no se pudo ejecutar Clear-RecycleBin: {error}"))?;
    interpret_empty_output(
        output.status.success(),
        &String::from_utf8_lossy(&output.stderr),
    )
    .or_else(|error| {
        // "File not found" and friends also happen on an already
        // empty bin. Trust the bin itself: no restorable entries
        // means there is nothing to empty.
        let mut warnings = Vec::new();
        if entries(&mut warnings).is_empty() {
            Ok(())
        } else {
            Err(error)
        }
    })
}

/// Classifies the PowerShell output: an empty bin raises an error the
/// app treats as success, anything else is reported verbatim.
fn interpret_empty_output(success: bool, stderr: &str) -> Result<(), String> {
    if success {
        return Ok(());
    }
    let text = stderr.trim();
    let lowered = text.to_lowercase();
    if lowered.contains("0x80270000")
        || lowered.contains("0x80070002")
        || lowered.contains("cannot find the file specified")
        || lowered.contains("no puede encontrar el archivo especificado")
    {
        // "No objects found": the bin was already empty.
        return Ok(());
    }
    Err(if text.is_empty() {
        "Clear-RecycleBin falló sin explicación".into()
    } else {
        text.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a v2 `$I` file body around an original path, like
    /// Windows writes it.
    fn i_body_v2(original: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&2u64.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes()); // deletion time
        body.extend_from_slice(&0u64.to_le_bytes()); // size
        body.extend_from_slice(&0u64.to_le_bytes()); // flags
        body.extend_from_slice(
            &original
                .encode_utf16()
                .flat_map(|unit| unit.to_le_bytes())
                .collect::<Vec<u8>>(),
        );
        body.extend_from_slice(&[0, 0]);
        body
    }

    fn write_i(dir: &Path, stem: &str, body: &[u8]) -> PathBuf {
        let path = dir.join(format!("$I{stem}"));
        fs::write(&path, body).unwrap();
        path
    }

    #[test]
    fn v1_metadata_points_to_the_item() {
        let tmp = tempfile::TempDir::new().unwrap();
        let original = tmp.path().join("original.txt");
        fs::write(&original, b"x").unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&1u64.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        let wide: Vec<u8> = original
            .display()
            .to_string()
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        body.extend_from_slice(&wide);
        body.extend_from_slice(&[0, 0]);

        let i_file = write_i(tmp.path(), "AAAA11", &body);
        let r_file = tmp.path().join("$RAAAA11");
        fs::write(&r_file, b"x").unwrap();

        let mut warnings = Vec::new();
        let entry = parse_i_file(&i_file, &mut warnings).unwrap();
        assert_eq!(entry.original, original.display().to_string());
        assert_eq!(entry.r_file, r_file);
        assert!(warnings.is_empty());
    }

    #[test]
    fn v2_metadata_ignores_the_flags_field() {
        let tmp = tempfile::TempDir::new().unwrap();
        let original = tmp.path().join("carpeta");
        fs::create_dir_all(&original).unwrap();
        fs::write(original.join("f.txt"), b"x").unwrap();
        let body = i_body_v2(&original.display().to_string());
        let i_file = write_i(tmp.path(), "BBBB22", &body);
        let r_file = tmp.path().join("$RBBBB22");
        fs::create_dir_all(&r_file).unwrap();

        let mut warnings = Vec::new();
        let entry = parse_i_file(&i_file, &mut warnings).unwrap();
        assert_eq!(entry.original, original.display().to_string());
    }

    #[test]
    fn an_item_without_r_file_is_not_restorable() {
        let tmp = tempfile::TempDir::new().unwrap();
        let body = i_body_v2(r"C:\gone\thing.txt");
        let i_file = write_i(tmp.path(), "CCCC33", &body);
        let mut warnings = Vec::new();
        assert!(parse_i_file(&i_file, &mut warnings).is_none());
        assert_eq!(warnings.len(), 1);
    }

    /// Windows 11 24H2 writes the path length as u32 at 24 and the
    /// path from 28 (verified against a real recycle bin).
    #[test]
    fn win11_layout_keeps_the_full_path() {
        let tmp = tempfile::TempDir::new().unwrap();
        let original = tmp.path().join("x.txt");
        fs::write(&original, b"x").unwrap();
        let mut body = Vec::new();
        body.extend_from_slice(&2u64.to_le_bytes()); // version
        body.extend_from_slice(&1u64.to_le_bytes()); // size
        body.extend_from_slice(&0u64.to_le_bytes()); // time
        let path = original.display().to_string();
        body.extend_from_slice(&((path.chars().count() as u32 + 1).to_le_bytes()));
        body.extend_from_slice(
            &path
                .encode_utf16()
                .flat_map(|u| u.to_le_bytes())
                .collect::<Vec<u8>>(),
        );
        body.extend_from_slice(&[0, 0]);
        let i_file = write_i(tmp.path(), "FFFF66", &body);
        let r_file = tmp.path().join("$RFFFF66");
        fs::write(&r_file, b"x").unwrap();

        let mut warnings = Vec::new();
        let entry = parse_i_file(&i_file, &mut warnings).unwrap();
        assert_eq!(entry.original, original.display().to_string());
        assert_eq!(entry.size_bytes, 1);
        assert!(warnings.is_empty());
    }

    #[test]
    fn restore_moves_the_item_back_and_clears_the_metadata() {
        let tmp = tempfile::TempDir::new().unwrap();
        let original = tmp.path().join("deep").join("x.txt");
        let r_file = tmp.path().join("$RDDDD44");
        fs::write(&r_file, b"contenido").unwrap();
        let body = i_body_v2(&original.display().to_string());
        let i_file = write_i(tmp.path(), "DDDD44", &body);

        let entry = RecycleEntry {
            i_file,
            r_file,
            original: original.display().to_string(),
            size_bytes: 0,
        };
        restore_entry(&entry).unwrap();
        assert_eq!(fs::read(&original).unwrap(), b"contenido");
        assert!(!entry.i_file.exists());
    }

    #[test]
    fn restore_refuses_to_overwrite() {
        let tmp = tempfile::TempDir::new().unwrap();
        let original = tmp.path().join("x.txt");
        fs::write(&original, b"vivo").unwrap();
        let r_file = tmp.path().join("$REEEE55");
        fs::write(&r_file, b"viejo").unwrap();
        let body = i_body_v2(&original.display().to_string());
        let i_file = write_i(tmp.path(), "EEEE55", &body);

        let entry = RecycleEntry {
            i_file,
            r_file,
            original: original.display().to_string(),
            size_bytes: 0,
        };
        assert!(restore_entry(&entry).is_err());
    }
}

#[test]
fn an_already_empty_bin_is_a_success() {
    assert!(
        interpret_empty_output(false, "Clear-RecycleBin : (0x80270000) No hay objetos").is_ok()
    );
    // Windows 11 also reports an empty bin as file-not-found.
    assert!(interpret_empty_output(
        false,
        "Clear-RecycleBin : El sistema no puede encontrar el archivo especificado"
    )
    .is_ok());
}

#[test]
fn real_failures_come_through_verbatim() {
    let error = interpret_empty_output(false, "acceso denegado").unwrap_err();
    assert_eq!(error, "acceso denegado");
    assert!(interpret_empty_output(false, "").is_err());
}
