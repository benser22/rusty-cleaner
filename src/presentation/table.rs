//! Terminal tables for `scan`, `find` and `scan --deep`.

use crate::domain::finding::Finding;
use crate::engine::deep::DeepFinding;
use crate::presentation::labels;
use crate::util::human;

pub fn print_table(findings: &[Finding], footer: &str) {
    if findings.is_empty() {
        println!("No se han encontrado restos. El disco está limpio para este catálogo.");
        return;
    }

    println!("REGLA TIPO TAMAÑO MODIFICADO RUTA");
    for finding in findings {
        println!(
            "{:<18} {:<12} {:>10} {:<16} {}",
            finding.rule_id,
            labels::kind_label(finding.kind),
            human(finding.size_bytes),
            labels::modified_label(finding.modified),
            finding.path,
        );
    }
    if !footer.is_empty() {
        println!("\n{footer}");
    }
}

pub fn print_deep_table(findings: &[DeepFinding], footer: &str) {
    if findings.is_empty() {
        println!("No se han encontrado restos profundos para este catálogo.");
        if !footer.is_empty() {
            println!("\n{footer}");
        }
        return;
    }

    println!(
        "{:<10} {:<9} {:<18} {:<10} {:>10} {:<16} RUTA",
        "ESTADO", "CONFIANZA", "REGLA", "TIPO", "TAMAÑO", "MODIFICADO"
    );
    for finding in findings {
        println!(
            "{:<10} {:<9} {:<18} {:<10} {:>10} {:<16} {}",
            labels::deep_status_label(finding.status),
            labels::deep_confidence_label(finding.confidence),
            finding.rule_id,
            labels::kind_label(finding.kind),
            human(finding.size_bytes),
            labels::modified_label(finding.modified),
            finding.path,
        );
        println!(
            " evidencia ({}): {}",
            finding.evidence.witnesses, finding.evidence.summary
        );
        for signal in &finding.evidence.signals {
            println!(" {}: {}", signal.code, signal.detail);
        }
    }
    println!("\n{footer}");
}
