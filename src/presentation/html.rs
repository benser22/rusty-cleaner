use crate::domain::finding::{Finding, Kind};
use crate::domain::rule::Category;
use crate::presentation::labels;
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
        let review = if finding.review {
            "<span class=\"chip\" title=\"Supera 2 GB: se lista para que tú decidas, nunca se preselecciona\">Grande (&gt; 2 GB)</span>"
        } else {
            ""
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&finding.rule_id),
            labels::category_label(finding.category),
            kind,
            human(finding.size_bytes),
            escape_html(&modified),
            escape_html(&finding.path),
            review,
        ));
    }

    let categories_html = category_totals_html(findings);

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
<title>Rusty-Cleaner — informe</title>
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
  td:nth-child(4) {{ text-align: right; white-space: nowrap; }}
  .chip {{ background: #b88600; color: #fff; padding: 1px 6px; white-space: nowrap; }}
  .cats {{ margin-top: 8px; font-size: 13px; }}
  .nota {{ margin-top: 10px; font-size: 12px; }}
  code {{ font-family: Consolas, monospace; }}
  ul {{ margin: 4px 0; padding-left: 20px; }}
</style>
</head>
<body>
<div class="titlebar"><h1>Rusty-Cleaner — informe de hallazgos</h1><span>_</span></div>
<div class="panel resumen">
  <div><b>{}</b><br>hallazgos</div>
  <div><b>{}</b><br>en total</div>
  <div><b>{}</b><br>avisos</div>
</div>
<div class="panel">
  <table>
    <thead><tr><th>Regla</th><th>Categoría</th><th>Tipo</th><th>Tamaño</th><th>Modificado</th><th>Ruta</th><th>Aviso</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
  <div class="cats">{categories_html}</div>
</div>
{warnings_html}
<p class="nota">Generado el {} por Rusty-Cleaner {}. Informe de solo lectura: ningún archivo fue modificado.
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

/// Per-category totals, in catalog order, as a small list.
fn category_totals_html(findings: &[Finding]) -> String {
    let mut items = Vec::new();
    for category in [
        Category::Temp,
        Category::BrowserCache,
        Category::DevCache,
        Category::AppCache,
        Category::AppLeftover,
    ] {
        let group: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.category == Some(category))
            .collect();
        if group.is_empty() {
            continue;
        }
        let bytes: u64 = group.iter().map(|f| f.size_bytes).sum();
        items.push(format!(
            "<li>{}: {} hallazgo(s), {}</li>",
            labels::category_label(Some(category)),
            group.len(),
            human(bytes)
        ));
    }
    if items.is_empty() {
        return String::new();
    }
    format!("<b>Totales por categoría:</b><ul>{}</ul>", items.join(""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_paths() {
        let finding = Finding {
            rule_id: "x".into(),
            app: "x".into(),
            category: None,
            path: r#"C:\u\<script>alert(1)</script>"#.into(),
            kind: Kind::File,
            size_bytes: 1,
            review: false,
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
    fn html_shows_category_and_review_chip() {
        let finding = Finding {
            rule_id: "user-temp".into(),
            app: "temp".into(),
            category: Some(crate::domain::rule::Category::Temp),
            path: r"C:\u\Temp\a".into(),
            kind: Kind::Directory,
            size_bytes: 3 * 1024 * 1024 * 1024,
            review: true,
            modified: None,
        };
        let page = html(&[finding], &[]);
        assert!(page.contains("Temporales"));
        assert!(page.contains("Grande (&gt; 2 GB)"));
        assert!(page.contains("Totales por categoría"));
    }
}
