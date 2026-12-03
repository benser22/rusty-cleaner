use crate::domain::finding::{Finding, Kind};
use crate::engine::deep::{Confidence, DeepFinding, OrphanStatus};
use crate::util::{escape_html, human};

/// Self-contained HTML report, styled after Windows 98.
/// It is a presentation layer: data and risks are shown unambiguously.
pub fn html(findings: &[Finding], warnings: &[String]) -> String {
    let total_bytes: u64 = findings.iter().map(|f| f.size_bytes).sum();
    let generated = chrono::Local::now();

    let mut rows = String::new();
    for finding in findings {
        let kind = match finding.kind {
            Kind::Directory => "carpeta",
            Kind::File => "archivo",
        };
        let modified = finding
            .modified
            .map(|t| {
                let dt: chrono::DateTime<chrono::Local> = t.into();
                dt.format("%Y-%m-%d %H:%M").to_string()
            })
            .unwrap_or_else(|| "-".into());
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&finding.rule_id),
            kind,
            human(finding.size_bytes),
            escape_html(&modified),
            escape_html(&finding.path),
        ));
    }

    let warnings_html = if warnings.is_empty() {
        String::new()
    } else {
        let list: String = warnings
            .iter()
            .map(|w| format!("<li>{}</li>", escape_html(w)))
            .collect();
        format!("<div class=\"panel\"><h2>Avisos</h2><ul>{list}</ul></div>")
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>rusty-cleaner — informe</title>
<style>
  body {{ background: #c0c0c0; color: #000; font: 14px/1.5 "MS Sans Serif", "Segoe UI", sans-serif; margin: 0; padding: 24px; }}
  h1 {{ font-size: 15px; margin: 0; color: #fff; }}
  .titlebar {{ background: #000080; padding: 6px 10px; display: flex; justify-content: space-between; align-items: center;
               border: 2px solid; border-color: #dfdfdf #808080 #808080 #dfdfdf; }}
  .titlebar span {{ background: #c0c0c0; color: #000; padding: 0 8px; border: 2px solid; border-color: #fff #808080 #808080 #fff; }}
  .panel {{ background: #c0c0c0; border: 2px solid; border-color: #fff #808080 #808080 #fff; padding: 12px; margin-top: 12px; }}
  .summary {{ display: flex; gap: 24px; }}
  .summary b {{ font-size: 20px; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff; font-size: 13px; }}
  th {{ background: #000080; color: #fff; text-align: left; padding: 4px 8px; font-weight: normal; }}
  td {{ padding: 4px 8px; border-bottom: 1px solid #d8d8d8; word-break: break-all; }}
  tr:nth-child(even) td {{ background: #f0f0f0; }}
  td:nth-child(3) {{ text-align: right; white-space: nowrap; }}
  .nota {{ margin-top: 10px; font-size: 12px; }}
  code {{ font-family: Consolas, monospace; }}
  ul {{ margin: 4px 0; padding-left: 20px; }}
</style>
</head>
<body>
<div class="titlebar"><h1>rusty-cleaner — informe de hallazgos</h1><span>_</span></div>
<div class="panel resumen">
  <div><b>{}</b><br>hallazgos</div>
  <div><b>{}</b><br>en total</div>
  <div><b>{}</b><br>avisos</div>
</div>
<div class="panel">
  <table>
    <thead><tr><th>Regla</th><th>Tipo</th><th>Tamaño</th><th>Modificado</th><th>Ruta</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</div>
{warnings_html}
<p class="nota">Generado el {} por rusty-cleaner {}. Informe de solo lectura: ningún archivo fue modificado.
Para limpiar, usa <code>rusty-cleaner clean --from informe.json</code>.</p>
</body>
</html>
"#,
        findings.len(),
        escape_html(&human(total_bytes)),
        warnings.len(),
        generated.format("%Y-%m-%d %H:%M"),
        env!("CARGO_PKG_VERSION"),
    )
}

/// Deep-mode HTML report. It offers no cleaning actions.
pub fn html_deep(findings: &[DeepFinding], warnings: &[String]) -> String {
    let total_bytes: u64 = findings.iter().map(|f| f.size_bytes).sum();
    let orphans = findings
        .iter()
        .filter(|finding| finding.status == OrphanStatus::Orphan)
        .count();
    let unverified = findings
        .iter()
        .filter(|finding| finding.status == OrphanStatus::Unverified)
        .count();

    let mut rows = String::new();
    for finding in findings {
        let kind = match finding.kind {
            Kind::Directory => "carpeta",
            Kind::File => "archivo",
        };
        let status = match finding.status {
            OrphanStatus::Orphan => "huérfano",
            OrphanStatus::Residual => "residual",
            OrphanStatus::Unverified => "dudoso",
        };
        let confidence = match finding.confidence {
            Confidence::High => "alta",
            Confidence::Medium => "media",
            Confidence::Low => "baja",
        };
        let modified = finding
            .modified
            .map(|t| {
                let dt: chrono::DateTime<chrono::Local> = t.into();
                dt.format("%Y-%m-%d %H:%M").to_string()
            })
            .unwrap_or_else(|| "-".into());
        let signals: String = finding
            .evidence
            .signals
            .iter()
            .map(|signal| {
                format!(
                    "<div class=\"sig\"><code>{}</code> {}</div>",
                    escape_html(&signal.code),
                    escape_html(&signal.detail)
                )
            })
            .collect();
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><div>{}</div>{}</td><td>{}</td></tr>",
            escape_html(status),
            escape_html(confidence),
            escape_html(&finding.rule_id),
            kind,
            escape_html(&human(finding.size_bytes)),
            escape_html(&modified),
            escape_html(&finding.evidence.summary),
            signals,
            escape_html(&finding.path),
        ));
    }

    let warnings_html = if warnings.is_empty() {
        String::new()
    } else {
        let list: String = warnings
            .iter()
            .map(|warning| format!("<li>{}</li>", escape_html(warning)))
            .collect();
        format!("<div class=\"panel\"><h2>Avisos</h2><ul>{list}</ul></div>")
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>rusty-cleaner — informe profundo</title>
<style>
body {{ background: #c0c0c0; color: #000; font: 14px/1.5 "MS Sans Serif", "Segoe UI", sans-serif; margin: 0; padding: 24px; }}
h1 {{ font-size: 15px; margin: 0; color: #fff; }}
h2 {{ font-size: 13px; margin: 0 0 6px; }}
.titlebar {{ background: #000080; padding: 6px 10px; display: flex; justify-content: space-between; align-items: center;
border: 2px solid; border-color: #dfdfdf #808080 #808080 #dfdfdf; }}
.titlebar span {{ background: #c0c0c0; color: #000; padding: 0 8px; border: 2px solid; border-color: #fff #808080 #808080 #fff; }}
.panel {{ background: #c0c0c0; border: 2px solid; border-color: #fff #808080 #808080 #fff; padding: 12px; margin-top: 12px; }}
.summary {{ display: flex; gap: 24px; }}
.summary b {{ font-size: 20px; }}
table {{ border-collapse: collapse; width: 100%; background: #fff; font-size: 13px; }}
th {{ background: #000080; color: #fff; text-align: left; padding: 4px 8px; font-weight: normal; }}
td {{ padding: 4px 8px; border-bottom: 1px solid #d8d8d8; word-break: break-all; vertical-align: top; }}
tr:nth-child(even) td {{ background: #f0f0f0; }}
td:nth-child(5) {{ text-align: right; white-space: nowrap; }}
.sig {{ font-size: 11px; color: #404040; }}
.nota {{ margin-top: 10px; font-size: 12px; background: #ffffcc; border: 2px solid; border-color: #fff #808080 #808080 #fff; padding: 8px; }}
code {{ font-family: Consolas, monospace; }}
ul {{ margin: 4px 0; padding-left: 20px; }}
</style>
</head>
<body>
<div class="titlebar"><h1>rusty-cleaner — informe profundo (solo lectura)</h1><span>_</span></div>
<div class="panel resumen">
<div><b>{}</b><br>hallazgos</div>
<div><b>{}</b><br>huérfanos</div>
<div><b>{}</b><br>dudosos</div>
<div><b>{}</b><br>en total</div>
<div><b>{}</b><br>avisos</div>
</div>
<div class="panel">
<table>
<thead><tr><th>Estado</th><th>Confianza</th><th>Regla</th><th>Tipo</th><th>Tamaño</th><th>Modificado</th><th>Evidencia</th><th>Ruta</th></tr></thead>
<tbody>{rows}</tbody>
</table>
</div>
{warnings_html}
<p class="nota"><b>Solo lectura.</b> El modo profundo no se puede limpiar desde este informe. No se modificó ningún archivo.
Para limpiar restos clásicos, genera un informe normal con <code>rusty-cleaner scan</code>.</p>
</body>
</html>
"#,
        findings.len(),
        orphans,
        unverified,
        escape_html(&human(total_bytes)),
        warnings.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_paths() {
        let finding = Finding {
            rule_id: "x".into(),
            app: "x".into(),
            path: r#"C:\u\<script>alert(1)</script>"#.into(),
            kind: Kind::File,
            size_bytes: 1,
            modified: None,
        };
        let page = html(&[finding], &[]);
        assert!(!page.contains("<script>alert(1)"));
        assert!(page.contains("&lt;script&gt;"));
    }

    #[test]
    fn html_is_self_contained() {
        let page = html(&[], &[]);
        assert!(page.contains("<!DOCTYPE html>"));
        assert!(page.contains("</html>"));
        assert!(!page.contains("http://"));
        assert!(!page.contains("https://"));
    }

    #[test]
    fn deep_html_is_read_only_and_shows_evidence() {
        let finding = DeepFinding {
            rule_id: "discord-residual".into(),
            app: "discord".into(),
            path: r"C:\Users\u\AppData\Roaming\discord".into(),
            kind: Kind::Directory,
            size_bytes: 10,
            modified: None,
            location: crate::domain::rule::LocationKind::Catalog,
            status: OrphanStatus::Orphan,
            confidence: Confidence::High,
            risk: crate::domain::rule::Risk::Low,
            evidence: crate::engine::deep::Evidence {
                summary: "La app no está instalada y quedan testigos.".into(),
                witnesses: 3,
                signals: vec![crate::engine::deep::Signal {
                    code: "catalog_residue".into(),
                    detail: "testigo".into(),
                }],
            },
        };
        let page = html_deep(&[finding], &[]);
        assert!(page.contains("solo lectura"));
        assert!(page.contains("huérfano"));
        assert!(page.contains("catalog_residue"));
        assert!(!page.contains("clean --from"));
    }
}
