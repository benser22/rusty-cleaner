//! Terminal tables for `scan` and `find`.

use crate::domain::finding::Finding;
use crate::domain::rule::Category;
use crate::presentation::labels;
use crate::util::human;

pub fn print_table(findings: &[Finding], footer: &str) {
    if findings.is_empty() {
        println!("No se han encontrado restos. El disco está limpio para las categorías elegidas.");
        return;
    }

    println!("REGLA CATEGORIA TIPO TAMAÑO MODIFICADO RUTA");
    for finding in findings {
        println!(
            "{:<18} {:<20} {:<12} {:>10} {:<16} {}",
            finding.rule_id,
            labels::category_label(finding.category),
            labels::kind_label(finding.kind),
            human(finding.size_bytes),
            labels::modified_label(finding.modified),
            finding.path,
        );
        if finding.review {
            println!("  Grande: más de 2 GB; se lista para que tú decidas, nunca se preselecciona");
        }
    }
    print_category_totals(findings);
    if !footer.is_empty() {
        println!("\n{footer}");
    }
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
