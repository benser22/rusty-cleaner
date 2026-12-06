//! Content sniffing: reads the first bytes of a file and classifies it
//! by its magic number. A folder full of documents or databases is user
//! data even when its name looks like a cache. Heuristic and cheap:
//! when in doubt, the caller treats the content as user content.

use std::fs;
use std::io::Read;
use std::path::Path;

/// How many bytes are read for the probe.
const SAMPLE_BYTES: usize = 4096;

/// What the first bytes of a file reveal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ContentKind {
    /// SQLite database (`SQLite format 3`).
    Database,
    /// ZIP container (a project, a docx, an export).
    Archive,
    /// Windows executable or DLL (`MZ`).
    Executable,
    /// OLE compound file (Office binary formats, .msi).
    Ole,
    /// Document or image by magic number (PDF, PNG, JPEG).
    Document,
    /// Nothing recognizable: plain bytes or text.
    Unknown,
}

/// Classifies one file by its first bytes. Unreadable files are
/// `Unknown`: sniffing never blocks a scan.
pub fn classify(path: &Path) -> ContentKind {
    let Ok(mut file) = fs::File::open(path) else {
        return ContentKind::Unknown;
    };
    let mut sample = [0u8; 16];
    let read = file
        .by_ref()
        .take(SAMPLE_BYTES as u64)
        .read(&mut sample)
        .unwrap_or(0);
    classify_bytes(&sample[..read.min(sample.len())])
}

/// Classifies a byte sample. Kept public for tests and callers that
/// already hold the bytes.
pub fn classify_bytes(sample: &[u8]) -> ContentKind {
    if sample.starts_with(b"SQLite format 3\0") {
        return ContentKind::Database;
    }
    if sample.starts_with(b"PK\x03\x04") {
        return ContentKind::Archive;
    }
    if sample.starts_with(b"MZ") {
        return ContentKind::Executable;
    }
    if sample.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]) {
        return ContentKind::Ole;
    }
    if sample.starts_with(b"%PDF")
        || sample.starts_with(&[0x89, b'P', b'N', b'G'])
        || sample.starts_with(&[0xFF, 0xD8, 0xFF])
    {
        return ContentKind::Document;
    }
    ContentKind::Unknown
}

/// True when the magic number marks personal content: databases,
/// documents, images and OLE files. Executables and archives are
/// `false`: they are normal inside install folders and caches.
pub fn is_user_content(path: &Path) -> bool {
    matches!(
        classify(path),
        ContentKind::Database | ContentKind::Ole | ContentKind::Document
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn written(sample: &[u8]) -> (TempDir, std::path::PathBuf) {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("muestra.bin");
        fs::write(&path, sample).unwrap();
        (tmp, path)
    }

    #[test]
    fn sqlite_header_is_a_database() {
        let (_tmp, path) = written(b"SQLite format 3\0\x10\x00");
        assert_eq!(classify(&path), ContentKind::Database);
        assert!(is_user_content(&path));
    }

    #[test]
    fn zip_and_pe_are_not_user_content() {
        let (tmp, zip) = written(b"PK\x03\x04rest");
        assert_eq!(classify(&zip), ContentKind::Archive);
        let pe = tmp.path().join("app.exe");
        fs::write(&pe, b"MZ\x90\x00").unwrap();
        assert_eq!(classify(&pe), ContentKind::Executable);
        assert!(!is_user_content(&zip));
        assert!(!is_user_content(&pe));
    }

    #[test]
    fn documents_and_images_are_user_content() {
        let (tmp, pdf) = written(b"%PDF-1.7 ");
        assert_eq!(classify(&pdf), ContentKind::Document);
        let png = tmp.path().join("i.png");
        fs::write(&png, [0x89, b'P', b'N', b'G', 0x0D, 0x0A]).unwrap();
        assert!(is_user_content(&png));
        let jpg = tmp.path().join("i.jpg");
        fs::write(&jpg, [0xFF, 0xD8, 0xFF, 0xE0]).unwrap();
        assert!(is_user_content(&jpg));
        let ole = tmp.path().join("d.doc");
        fs::write(&ole, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1]).unwrap();
        assert!(is_user_content(&ole));
    }

    #[test]
    fn unreadable_files_are_unknown() {
        assert_eq!(
            classify(Path::new("Z:/no/existe.bin")),
            ContentKind::Unknown
        );
        assert!(!is_user_content(Path::new("Z:/no/existe.bin")));
    }

    #[test]
    fn short_samples_still_classify() {
        assert_eq!(classify_bytes(b"MZ"), ContentKind::Executable);
        assert_eq!(classify_bytes(b"PK"), ContentKind::Unknown);
    }
}
