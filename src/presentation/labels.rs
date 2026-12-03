//! Spanish labels shared by the terminal table and the GUI.

use crate::domain::finding::Kind;
use crate::domain::rule::Category;

/// Spanish name of a trash category; `None` is a manual search.
pub fn category_label(category: Option<Category>) -> &'static str {
    match category {
        Some(Category::Temp) => "Temporales",
        Some(Category::BrowserCache) => "Cachés de navegador",
        Some(Category::DevCache) => "Cachés de desarrollo",
        Some(Category::AppCache) => "Cachés de apps",
        Some(Category::AppLeftover) => "Restos de apps",
        None => "Búsqueda",
    }
}

pub fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Directory => "Carpeta",
        Kind::File => "Archivo",
    }
}

/// Modification date formatted for table columns.
pub fn modified_label(modified: Option<std::time::SystemTime>) -> String {
    modified
        .map(|t| {
            let dt: chrono::DateTime<chrono::Local> = t.into();
            dt.format("%Y-%m-%d %H:%M").to_string()
        })
        .unwrap_or_else(|| "-".into())
}
