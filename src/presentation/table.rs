//! Terminal tables for `scan` and `find`.

use crate::domain::assessment::Recommendation;
use crate::domain::finding::Finding;
use crate::domain::rule::Category;
use crate::presentation::labels;
use crate::util::human;

pub fn print_table(findings: &[Finding], footer: &str) {
    print_table_impl(findings, footer, false);
}

/// Same table plus one reason block per finding (`scan --explain`).
pub fn print_explained_table(findings: &[Finding], footer: &str) {
    print_table_impl(findings, footer, true);
}

fn print_table_impl(findings: &[Finding], footer: &str, explain: bool) {
    if findings.is_empty() {
        println!("No se han encontrado restos. El disco está limpio para las categorías elegidas.");
        return;
    }

    println!("RECOM. CATEGORIA TIPO TAMAÑO MODIFICADO RUTA");
    for finding in findings {
        println!(
            "{:<8} {:<20} {:<12} {:>10} {:<16} {}",
            labels::recommendation_label(Some(finding.recommendation())),
            labels::category_label(finding.category),
            labels::kind_label(finding.kind),
            human(finding.size_bytes),
            labels::modified_label(finding.modified),
            finding.path,
        );
        if finding.review {
            println!("  Grande: más de 2 GB; se lista para que tú decidas, nunca se preselecciona");
        }
        if explain {
            print_explanation(finding);
        }
    }
    print_category_totals(findings);
    print_recommendation_totals(findings);
    if !footer.is_empty() {
        println!("\n{footer}");
    }
}

/// Reason block of one finding.
fn print_explanation(finding: &Finding) {
    let Some(assessment) = &finding.assessment else {
        println!("  Sin evaluación: se trata como Revisar (informe antiguo).");
        return;
    };
    println!(
        "  Valor: {}. Confianza: {}.",
        labels::value_label(assessment.value),
        labels::confidence_label(assessment.confidence)
    );
    println!("  Si lo borras: {}", assessment.what_if);
    if let Some(regenerate) = &assessment.regenerate {
        println!("  Vuelve: {regenerate}.");
    }
    if let Some(command) = &assessment.native_command {
        println!("  Comando nativo: {command}");
    }
    for reason in &assessment.reasons {
        if reason.weight == 0 {
            println!("  - {}", reason.detail);
        } else {
            println!("  - {} (peso {})", reason.detail, reason.weight);
        }
    }
}

/// Recoverable vs selected space: only `Safe` is preselected.
fn print_recommendation_totals(findings: &[Finding]) {
    let sum = |recommendation: Recommendation| -> u64 {
        findings
            .iter()
            .filter(|f| f.recommendation() == recommendation)
            .map(|f| f.size_bytes)
            .sum()
    };
    let safe = sum(Recommendation::Safe);
    let review = sum(Recommendation::Review);
    let keep = sum(Recommendation::Keep);
    println!("\nEspacio por recomendación:");
    println!("  Seguro (preseleccionable): {}", human(safe));
    println!("  Revisar (confirmar antes): {}", human(review));
    println!("  Conservar (no limpiar): {}", human(keep));
}

/// One line per category with its count and size, in catalog order.
fn print_category_totals(findings: &[Finding]) {
    let mut lines = Vec::new();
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
        lines.push(format!(
            "  {}: {} hallazgo(s), {}",
            labels::category_label(Some(category)),
            group.len(),
            human(bytes)
        ));
    }
    if !lines.is_empty() {
        println!("\nTotales por categoría:");
        for line in lines {
            println!("{line}");
        }
    }
}
