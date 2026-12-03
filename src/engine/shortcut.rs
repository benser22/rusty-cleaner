//! Scoped parsing of `.lnk` shortcuts (read-only).
//!
//! Implements a subset of the Shell Link Binary File Format
//! (MS-SHLLINK): header, `LinkInfo` with ANSI or Unicode `LocalBasePath`, and,
//! or the relative path as a fallback. If the file cannot be parsed, it
//! returns an error and the engine skips the shortcut. Never guessed.
//! Neither links nor reparse points are followed.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const MAX_LNK_BYTES: usize = 64 * 1024;
const HEADER_SIZE: u32 = 0x4C;
const LINK_FLAG_ID_LIST: u32 = 0x1;
const LINK_FLAG_LINK_INFO: u32 = 0x2;
const LINK_FLAG_HAS_NAME: u32 = 0x4;
const LINK_FLAG_RELATIVE_PATH: u32 = 0x8;
const LINK_FLAG_UNICODE: u32 = 0x80;

/// CLSID {00021401-0000-0000-C000-000000000046}.
const LINK_CLSID: [u8; 16] = [
    0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];

/// Start Menu and Desktop folders where `.lnk` files are searched.
pub fn scope_patterns() -> &'static [&'static str] {
    &[
        "%APPDATA%/Microsoft/Windows/Start Menu/Programs",
        "%PROGRAMDATA%/Microsoft/Windows/Start Menu/Programs",
        "%USERPROFILE%/Desktop",
        "%PUBLIC%/Desktop",
    ]
}

/// Extracts the target of a `.lnk`. Returns `Ok(None)` when there is no target
/// usable local path and `Err` when the file is not a valid shortcut.
pub fn target(lnk: &Path) -> Result<Option<PathBuf>, String> {
    let meta =
        fs::symlink_metadata(lnk).map_err(|e| format!("no se pudo leer {}: {e}", lnk.display()))?;
    if meta.file_type().is_symlink() {
        return Err("es un enlace, se ignora".into());
    }

    let mut file =
        fs::File::open(lnk).map_err(|e| format!("no se pudo abrir {}: {e}", lnk.display()))?;
    let mut buffer = Vec::new();
    file.by_ref()
        .take(MAX_LNK_BYTES as u64 + 1)
        .read_to_end(&mut buffer)
        .map_err(|e| format!("no se pudo leer {}: {e}", lnk.display()))?;
    if buffer.len() > MAX_LNK_BYTES {
        return Err("archivo .lnk demasiado grande".into());
    }

    parse(&buffer, lnk.parent()).map_err(|reason| format!("{}: {reason}", lnk.display()))
}

fn parse(bytes: &[u8], base_dir: Option<&Path>) -> Result<Option<PathBuf>, &'static str> {
    if bytes.len() < HEADER_SIZE as usize {
        return Err("cabecera incompleta");
    }
    if u32_at(bytes, 0) != Some(HEADER_SIZE) {
        return Err("cabecera desconocida");
    }
    let Some(clsid) = bytes.get(4..20) else {
        return Err("cabecera incompleta");
    };
    if clsid != LINK_CLSID {
        return Err("no es un acceso directo .lnk");
    }
    let flags = u32_at(bytes, 0x14).ok_or("cabecera incompleta")?;

    let mut offset = HEADER_SIZE as usize;
    if flags & LINK_FLAG_ID_LIST != 0 {
        let size = u16_at(bytes, offset).ok_or("lista de destino truncada")? as usize;
        offset = offset
            .checked_add(2 + size)
            .ok_or("lista de destino truncada")?;
        if offset > bytes.len() {
            return Err("lista de destino truncada");
        }
    }

    let mut local = None;
    if flags & LINK_FLAG_LINK_INFO != 0 {
        local = parse_link_info(bytes, offset)?;
        let size = u32_at(bytes, offset).ok_or("LinkInfo truncada")? as usize;
        offset = offset.checked_add(size).ok_or("LinkInfo truncada")?;
        if offset > bytes.len() {
            return Err("LinkInfo truncada");
        }
    }

    let unicode = flags & LINK_FLAG_UNICODE != 0;
    let mut relative = None;
    if flags & LINK_FLAG_HAS_NAME != 0 {
        let (_, next) = read_counted_string(bytes, offset, unicode)?;
        offset = next;
    }
    if flags & LINK_FLAG_RELATIVE_PATH != 0 {
        let (text, next) = read_counted_string(bytes, offset, unicode)?;
        relative = Some(text);
        offset = next;
    }
    let _ = offset;

    let chosen = local
        .filter(|text| !text.is_empty())
        .or(relative.filter(|text| !text.is_empty()));

    let Some(text) = chosen else {
        return Ok(None);
    };
    let path = PathBuf::from(text);
    if path.is_absolute() {
        return Ok(Some(path));
    }
    match base_dir {
        Some(dir) => Ok(Some(dir.join(path))),
        None => Ok(None),
    }
}

fn parse_link_info(bytes: &[u8], start: usize) -> Result<Option<String>, &'static str> {
    let size = u32_at(bytes, start).ok_or("LinkInfo truncada")? as usize;
    if size < 0x1C {
        return Err("LinkInfo inválida");
    }
    let end = start.checked_add(size).ok_or("LinkInfo truncada")?;
    if end > bytes.len() {
        return Err("LinkInfo truncada");
    }
    let header_size = u32_at(bytes, start + 4).ok_or("LinkInfo truncada")? as usize;
    if header_size < 0x1C || header_size > size {
        return Err("LinkInfo con cabecera inválida");
    }
    let flags = u32_at(bytes, start + 8).ok_or("LinkInfo truncada")?;
    if flags & 0x1 == 0 {
        return Ok(None);
    }
    if flags & 0x2 != 0 {
        return Ok(None);
    }

    let ansi_base_offset = u32_at(bytes, start + 0x10).ok_or("LinkInfo truncada")?;
    let suffix_offset = u32_at(bytes, start + 0x18).ok_or("LinkInfo truncada")?;

    let mut unicode_base_offset = 0;
    let mut unicode_suffix_offset = 0;
    if header_size >= 0x24 {
        unicode_base_offset = u32_at(bytes, start + 0x1C).ok_or("LinkInfo truncada")?;
        unicode_suffix_offset = u32_at(bytes, start + 0x20).ok_or("LinkInfo truncada")?;
    }

    let offset_to = |offset: u32| -> Option<usize> {
        if offset == 0 {
            return None;
        }
        let absolute = start.checked_add(offset as usize)?;
        if absolute < end {
            Some(absolute)
        } else {
            None
        }
    };

    let mut base = None;
    let mut suffix = String::new();

    if let Some(absolute) = offset_to(unicode_base_offset) {
        base = Some(read_utf16z(bytes, absolute, end)?);
        if let Some(suffix_at) = offset_to(unicode_suffix_offset) {
            suffix = read_utf16z(bytes, suffix_at, end)?;
        }
    } else if let Some(absolute) = offset_to(ansi_base_offset) {
        base = Some(read_ansiz(bytes, absolute, end)?);
        if let Some(suffix_at) = offset_to(suffix_offset) {
            suffix = read_ansiz(bytes, suffix_at, end)?;
        }
    }

    let Some(mut text) = base else {
        return Ok(None);
    };
    text.push_str(&suffix);
    Ok(Some(text))
}

fn read_utf16z(bytes: &[u8], start: usize, end: usize) -> Result<String, &'static str> {
    let mut units = Vec::new();
    let mut index = start;
    while index + 2 <= end {
        let slice = bytes.get(index..index + 2).ok_or("cadena truncada")?;
        let unit = u16::from_le_bytes([slice[0], slice[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
        index += 2;
    }
    Ok(String::from_utf16_lossy(&units))
}

fn read_ansiz(bytes: &[u8], start: usize, end: usize) -> Result<String, &'static str> {
    let slice = bytes.get(start..end).ok_or("cadena truncada")?;
    let slice = match slice.iter().position(|byte| *byte == 0) {
        Some(position) => &slice[..position],
        None => slice,
    };
    Ok(String::from_utf8_lossy(slice).to_string())
}

fn read_counted_string(
    bytes: &[u8],
    offset: usize,
    unicode: bool,
) -> Result<(String, usize), &'static str> {
    let count = u16_at(bytes, offset).ok_or("cadena truncada")? as usize;
    let start = offset.checked_add(2).ok_or("cadena truncada")?;
    if unicode {
        let len = count.checked_mul(2).ok_or("cadena truncada")?;
        let end = start.checked_add(len).ok_or("cadena truncada")?;
        let slice = bytes.get(start..end).ok_or("cadena truncada")?;
        Ok((decode_utf16_lossy(slice), end))
    } else {
        let end = start.checked_add(count).ok_or("cadena truncada")?;
        let slice = bytes.get(start..end).ok_or("cadena truncada")?;
        Ok((decode_ansi_lossy(slice), end))
    }
}

fn decode_utf16_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .filter(|unit| *unit != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

fn decode_ansi_lossy(bytes: &[u8]) -> String {
    let slice = match bytes.iter().position(|byte| *byte == 0) {
        Some(position) => &bytes[..position],
        None => bytes,
    };
    String::from_utf8_lossy(slice).to_string()
}

/// Walks a folder and collects the `.lnk` files found. Never follows links.
pub fn collect_links(
    dir: &Path,
    excludes: &[String],
    warnings: &mut Vec<String>,
    out: &mut Vec<PathBuf>,
) {
    collect_recursive(dir, excludes, warnings, 0, out);
}

const MAX_SCOPE_DEPTH: u32 = 6;

fn collect_recursive(
    dir: &Path,
    excludes: &[String],
    warnings: &mut Vec<String>,
    depth: u32,
    out: &mut Vec<PathBuf>,
) {
    if depth > MAX_SCOPE_DEPTH {
        warnings.push(format!(
            "{}: profundidad máxima superada, se omite",
            dir.display()
        ));
        return;
    }

    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            warnings.push(format!("{}: {}", dir.display(), e));
            return;
        }
    };

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                warnings.push(format!("{}: {}", dir.display(), e));
                continue;
            }
        };
        let path = entry.path();
        if crate::engine::safety::is_excluded(&path.display().to_string(), excludes) {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) => {
                warnings.push(format!("{}: {}", path.display(), e));
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_recursive(&path, excludes, warnings, depth + 1, out);
        } else if meta.is_file() && is_link_shortcut(&path) {
            out.push(path);
        }
    }
}

fn is_link_shortcut(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("lnk"))
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let slice = bytes.get(offset..end)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice = bytes.get(offset..end)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[cfg(test)]
fn header(flags: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; HEADER_SIZE as usize];
    bytes[0..4].copy_from_slice(&HEADER_SIZE.to_le_bytes());
    bytes[4..20].copy_from_slice(&LINK_CLSID);
    bytes[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
    bytes
}

#[cfg(test)]
pub(crate) fn synthetic_ansi_link(local_base: &str) -> Vec<u8> {
    let mut bytes = header(LINK_FLAG_LINK_INFO);
    let mut link_info = vec![0u8; 0x1C];
    let path_bytes = local_base.as_bytes();
    link_info.extend_from_slice(path_bytes);
    link_info.push(0);
    let size = link_info.len() as u32;
    link_info[0..4].copy_from_slice(&size.to_le_bytes());
    link_info[4..8].copy_from_slice(&0x1C_u32.to_le_bytes());
    link_info[8..12].copy_from_slice(&0x1_u32.to_le_bytes());
    link_info[0x10..0x14].copy_from_slice(&0x1C_u32.to_le_bytes());
    bytes.extend_from_slice(&link_info);
    bytes
}

#[cfg(test)]
fn synthetic_ansi_link_with_suffix(local_base: &str, suffix: &str) -> Vec<u8> {
    let mut bytes = header(LINK_FLAG_LINK_INFO);
    let mut link_info = vec![0u8; 0x1C];
    let base_start = link_info.len();
    link_info.extend_from_slice(local_base.as_bytes());
    link_info.push(0);
    let suffix_start = link_info.len();
    link_info.extend_from_slice(suffix.as_bytes());
    link_info.push(0);
    let size = link_info.len() as u32;
    link_info[0..4].copy_from_slice(&size.to_le_bytes());
    link_info[4..8].copy_from_slice(&0x1C_u32.to_le_bytes());
    link_info[8..12].copy_from_slice(&0x1_u32.to_le_bytes());
    link_info[0x10..0x14].copy_from_slice(&(base_start as u32).to_le_bytes());
    link_info[0x18..0x1C].copy_from_slice(&(suffix_start as u32).to_le_bytes());
    bytes.extend_from_slice(&link_info);
    bytes
}

#[cfg(test)]
fn synthetic_unicode_link(local_base: &str) -> Vec<u8> {
    let mut bytes = header(LINK_FLAG_LINK_INFO | LINK_FLAG_UNICODE);
    let units: Vec<u16> = local_base.encode_utf16().collect();
    let mut link_info = vec![0u8; 0x24];
    let size = (0x24 + (units.len() + 1) * 2) as u32;
    link_info[0..4].copy_from_slice(&size.to_le_bytes());
    link_info[4..8].copy_from_slice(&0x24_u32.to_le_bytes());
    link_info[8..12].copy_from_slice(&0x1_u32.to_le_bytes());
    link_info[0x1C..0x20].copy_from_slice(&0x24_u32.to_le_bytes());
    bytes.extend_from_slice(&link_info);
    for unit in units {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes
}

#[cfg(test)]
fn synthetic_relative_link(relative: &str) -> Vec<u8> {
    let mut bytes = header(LINK_FLAG_RELATIVE_PATH);
    let len = relative.len() as u16;
    bytes.extend_from_slice(&len.to_le_bytes());
    bytes.extend_from_slice(relative.as_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn write_link(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::create_dir_all(dir).unwrap();
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn ansi_local_base_is_read() {
        let tmp = TempDir::new().unwrap();
        let link = write_link(
            tmp.path(),
            "a.lnk",
            &synthetic_ansi_link(r"C:\Apps\Demo\demo.exe"),
        );
        assert_eq!(
            target(&link).unwrap(),
            Some(PathBuf::from(r"C:\Apps\Demo\demo.exe"))
        );
    }

    #[test]
    fn unicode_local_base_is_read() {
        let tmp = TempDir::new().unwrap();
        let link = write_link(
            tmp.path(),
            "u.lnk",
            &synthetic_unicode_link(r"C:\Apps\Ünïcode\demo.exe"),
        );
        assert_eq!(
            target(&link).unwrap(),
            Some(PathBuf::from(r"C:\Apps\Ünïcode\demo.exe"))
        );
    }

    #[test]
    fn common_suffix_is_appended() {
        let tmp = TempDir::new().unwrap();
        let link = write_link(
            tmp.path(),
            "s.lnk",
            &synthetic_ansi_link_with_suffix(r"C:\Apps\Demo", r"\demo.exe"),
        );
        assert_eq!(
            target(&link).unwrap(),
            Some(PathBuf::from(r"C:\Apps\Demo\demo.exe"))
        );
    }

    #[test]
    fn relative_path_uses_link_directory() {
        let tmp = TempDir::new().unwrap();
        let link = write_link(
            tmp.path(),
            "r.lnk",
            &synthetic_relative_link(r"..\Apps\demo.exe"),
        );
        assert_eq!(
            target(&link).unwrap(),
            Some(tmp.path().join(r"..\Apps\demo.exe"))
        );
    }

    #[test]
    fn truncated_lnk_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let mut bytes = synthetic_ansi_link(r"C:\Apps\demo.exe");
        bytes.truncate(0x30);
        let link = write_link(tmp.path(), "t.lnk", &bytes);
        assert!(target(&link).is_err());
    }

    #[test]
    fn garbage_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let link = write_link(tmp.path(), "g.lnk", b"esto no es un acceso directo");
        assert!(target(&link).is_err());
    }

    #[test]
    fn wrong_clsid_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let mut bytes = synthetic_ansi_link(r"C:\Apps\demo.exe");
        bytes[4] = 0xFF;
        let link = write_link(tmp.path(), "c.lnk", &bytes);
        assert!(target(&link).is_err());
    }

    #[test]
    fn no_target_is_none() {
        let tmp = TempDir::new().unwrap();
        let link = write_link(tmp.path(), "n.lnk", &header(0));
        assert_eq!(target(&link).unwrap(), None);
    }

    #[test]
    fn oversized_lnk_is_rejected() {
        let tmp = TempDir::new().unwrap();
        let link = write_link(tmp.path(), "big.lnk", &vec![0u8; MAX_LNK_BYTES + 1]);
        assert!(target(&link).is_err());
    }

    #[test]
    fn collect_links_finds_only_lnk_and_respects_excludes() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("Programs");
        let sub = root.join("Carpeta");
        fs::create_dir_all(&sub).unwrap();
        fs::write(root.join("a.lnk"), synthetic_ansi_link(r"C:\A\a.exe")).unwrap();
        fs::write(sub.join("b.LNK"), synthetic_ansi_link(r"C:\B\b.exe")).unwrap();
        fs::write(root.join("nota.txt"), b"texto").unwrap();
        fs::write(
            root.join("ignorado.lnk"),
            synthetic_ansi_link(r"C:\I\i.exe"),
        )
        .unwrap();

        let excludes = vec![root.join("ignorado.lnk").display().to_string()];
        let mut warnings = Vec::new();
        let mut out = Vec::new();
        collect_links(&root, &excludes, &mut warnings, &mut out);

        let names: Vec<String> = out
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().to_string())
            .collect();
        assert_eq!(names, vec!["a.lnk", "b.LNK"]);
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[cfg(windows)]
    #[test]
    fn collect_links_skips_symlinks() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("Programs");
        let real = tmp.path().join("real");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&real).unwrap();
        fs::write(real.join("real.lnk"), synthetic_ansi_link(r"C:\R\r.exe")).unwrap();
        let link = root.join("enlace");
        if std::os::windows::fs::symlink_dir(&real, &link).is_err() {
            return;
        }
        let mut warnings = Vec::new();
        let mut out = Vec::new();
        collect_links(&root, &[], &mut warnings, &mut out);
        assert!(out.is_empty());
    }
}
