use crate::domain::assessment::Recommendation;
use crate::domain::finding::{Finding, Kind};
use crate::domain::report::ReportSummary;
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
            Kind::Registry => "entrada del sistema",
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
        let (recommendation, recommendation_color) = match finding.recommendation() {
            crate::domain::assessment::Recommendation::Safe => ("Seguro", "#007800"),
            crate::domain::assessment::Recommendation::Review => ("Revisar", "#b88600"),
            crate::domain::assessment::Recommendation::Keep => ("Conservar", "#a00000"),
        };
        let path_cell = format!(
            "{}{}",
            escape_html(&finding.path),
            explanation_html(finding)
        );
        rows.push_str(&format!(
            "<tr><td>{}</td><td><b style=\"color:{}\">{}</b></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape_html(&finding.rule_id),
            recommendation_color,
            recommendation,
            labels::category_label(finding.category),
            kind,
            human(finding.size_bytes),
            escape_html(&modified),
            path_cell,
            review,
        ));
    }

    let categories_html = category_totals_html(findings);
    let summary_html = recommendation_summary_html(findings);
    let protected_html = protected_html(findings);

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
  h2 {{ font-size: 14px; margin: 8px 0 4px; }}
  .summary {{ display: flex; gap: 24px; }}
  .summary b {{ font-size: 20px; }}
  table {{ border-collapse: collapse; width: 100%; background: #fff; font-size: 13px; }}
  th {{ background: #000080; color: #fff; text-align: left; padding: 4px 8px; font-weight: normal; }}
  td {{ padding: 4px 8px; border-bottom: 1px solid #d8d8d8; word-break: break-all; }}
  tr:nth-child(even) td {{ background: #f0f0f0; }}
  td:nth-child(5) {{ text-align: right; white-space: nowrap; }}
  .chip {{ background: #b88600; color: #fff; padding: 1px 6px; white-space: nowrap; }}
  .cats {{ margin-top: 8px; font-size: 13px; }}
  .nota {{ margin-top: 10px; font-size: 12px; }}
  code {{ font-family: Consolas, monospace; }}
  ul {{ margin: 4px 0; padding-left: 20px; }}
  details {{ margin-top: 4px; font-size: 12px; }}
</style>
</head>
<body>
<div class="titlebar"><h1>Rusty-Cleaner — informe de hallazgos</h1><span>_</span></div>
<div class="panel resumen">
  <div><b>{}</b><br>hallazgos</div>
  <div><b>{}</b><br>en total</div>
  <div><b>{}</b><br>avisos</div>
</div>
{summary_html}
<div class="panel">
  <table>
    <thead><tr><th>Regla</th><th>Recomendación</th><th>Categoría</th><th>Tipo</th><th>Tamaño</th><th>Modificado</th><th>Ruta</th><th>Aviso</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
  <div class="cats">{categories_html}</div>
</div>
{protected_html}
{warnings_html}
<p class="nota">Generado el {} por Rusty-Cleaner {}. Informe de solo lectura: ningún archivo fue modificado.
Para limpiar, usa <code>rusty-cleaner clean --from informe.json</code>.
Puedes restaurar lo movido desde la Papelera de reciclaje de Windows.</p>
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

/// Totals by recommendation and by value, plus the recoverable/liberated
/// distinction. `Keep` is never counted as recoverable.
fn recommendation_summary_html(findings: &[Finding]) -> String {
    let summary = ReportSummary::from_findings(findings);

    let recommendation_items: String = [
        Recommendation::Safe,
        Recommendation::Review,
        Recommendation::Keep,
    ]
    .iter()
    .filter_map(|recommendation| {
        let totals = summary.totals(*recommendation);
        (totals.count > 0).then(|| {
            format!(
                "<li>{}: {} hallazgo(s), {}</li>",
                labels::recommendation_label(Some(*recommendation)),
                totals.count,
                human(totals.bytes)
            )
        })
    })
    .collect();

    let value_items: String = summary
        .by_value
        .iter()
        .map(|(value, totals)| {
            format!(
                "<li>{}: {} hallazgo(s), {}</li>",
                labels::value_label(*value),
                totals.count,
                human(totals.bytes)
            )
        })
        .collect();

    format!(
        "<div class=\"panel\"><h2>Resumen por recomendación</h2><ul>{recommendation_items}</ul>\
         <h2>Resumen por valor</h2><ul>{value_items}</ul>\
         <p><b>Espacio recuperable:</b> {} (a la Papelera). \
         <b>Espacio liberado:</b> 0 B hasta vaciar la Papelera.</p></div>",
        human(summary.recoverable_bytes)
    )
}

/// Collapsible block with the value, the what-if and the reasons of one
/// finding. Everything is escaped: reasons can quote paths.
fn explanation_html(finding: &Finding) -> String {
    let Some(assessment) = &finding.assessment else {
        return "<details><summary>Por qué</summary>Sin evaluación: se trata como Revisar (informe antiguo).</details>".into();
    };
    let mut lines = vec![
        format!(
            "Valor: {}. Confianza: {}.",
            labels::value_label(assessment.value),
            labels::confidence_label(assessment.confidence)
        ),
        format!("Si lo borras: {}", assessment.what_if),
    ];
    if let Some(regenerate) = &assessment.regenerate {
        lines.push(format!("Vuelve: {regenerate}."));
    }
    if let Some(command) = &assessment.native_command {
        lines.push(format!("Comando nativo: {command}"));
    }
    lines.extend(
        assessment
            .reasons
            .iter()
            .map(|reason| reason.detail.clone()),
    );

    let items: String = lines
        .iter()
        .map(|line| format!("<li>{}</li>", escape_html(line)))
        .collect();
    format!("<details><summary>Por qué</summary><ul>{items}</ul></details>")
}

/// Findings marked `Keep`: shown with the reason, never as cleanable.
fn protected_html(findings: &[Finding]) -> String {
    let protected: Vec<&Finding> = findings
        .iter()
        .filter(|finding| finding.recommendation() == Recommendation::Keep)
        .collect();
    if protected.is_empty() {
        return String::new();
    }
    let items: String = protected
        .iter()
        .map(|finding| {
            let reason = finding
                .assessment
                .as_ref()
                .map(|assessment| assessment.what_if.as_str())
                .unwrap_or("Informe antiguo sin evaluación: se trata como Revisar.");
            format!(
                "<li><code>{}</code> — {}</li>",
                escape_html(&finding.path),
                escape_html(reason)
            )
        })
        .collect();
    format!(
        "<div class=\"panel\"><h2>Protegidos (no limpiar)</h2>\
         <p>Estos hallazgos no se pueden limpiar desde la app. Se listan para que sepas qué se conserva.</p>\
         <ul>{items}</ul></div>"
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
    fn html_shows_the_explanation_of_a_finding() {
        use crate::domain::assessment::{Assessment, Confidence, Reason, Signal, Value};

        let finding = Finding {
            rule_id: "pnpm-store".into(),
            app: "pnpm".into(),
            category: Some(Category::DevCache),
            path: r"C:\u\pnpm\store".into(),
            kind: Kind::Directory,
            size_bytes: 10,
            review: false,
            modified: None,
            assessment: Some(Assessment {
                recommendation: Recommendation::Safe,
                confidence: Confidence::High,
                value: Value::RegeneratesOnDownload,
                score: None,
                reasons: vec![Reason {
                    code: Signal::KnownFixedRule,
                    detail: "Regla del catálogo".into(),
                    weight: 0,
                }],
                what_if: "Se vuelve a descargar.".into(),
                regenerate: None,
                native_command: Some("pnpm store prune".into()),
                requires_admin: false,
            }),
        };
        let page = html(&[finding], &[]);
        assert!(page.contains("Si lo borras: Se vuelve a descargar."));
        assert!(page.contains("Comando nativo: pnpm store prune"));
        assert!(page.contains("Regla del catálogo"));
    }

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
            assessment: None,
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
            assessment: None,
        };
        let page = html(&[finding], &[]);
        assert!(page.contains("Temporales"));
        assert!(page.contains("Grande (&gt; 2 GB)"));
        assert!(page.contains("Totales por categoría"));
    }
}
