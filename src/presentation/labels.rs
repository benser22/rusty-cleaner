//! Spanish labels shared by the terminal table and the GUI.

use crate::domain::assessment::{Confidence, Recommendation, Value};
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
        Some(Category::System) => "Sistema (admin)",
        None => "Búsqueda",
    }
}

/// Spanish name of a recommendation. Old findings without an assessment
/// are shown as «Revisar»: the conservative default.
pub fn recommendation_label(recommendation: Option<Recommendation>) -> &'static str {
    match recommendation.unwrap_or(Recommendation::Review) {
        Recommendation::Safe => "Seguro",
        Recommendation::Review => "Revisar",
        Recommendation::Keep => "Conservar",
    }
}

/// What is lost if the finding is deleted.
pub fn value_label(value: Value) -> &'static str {
    match value {
        Value::RegeneratesInstantly => "se regenera al instante",
        Value::RegeneratesOnDownload => "se vuelve a descargar",
        Value::RegeneratesOnRebuild => "se regenera al compilar",
        Value::LosesSettings => "se pierden ajustes o sesiones",
        Value::UserData => "datos de usuario",
        Value::Unknown => "valor desconocido",
    }
}

/// How strong the evidence is.
pub fn confidence_label(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::High => "alta",
        Confidence::Medium => "media",
        Confidence::Low => "baja",
    }
}

pub fn kind_label(kind: Kind) -> &'static str {
    match kind {
        Kind::Directory => "Carpeta",
        Kind::File => "Archivo",
        Kind::Registry => "Entrada del sistema",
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
