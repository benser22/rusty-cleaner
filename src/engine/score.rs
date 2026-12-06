//! Explainable scoring and assessment.
//!
//! Two paths, deliberately separate:
//! - Fixed rules with an anchor use the base recommendation of their
//!   `RuleClass`; this module can only degrade it.
//! - Generic discovery uses additive signals and never reaches `Safe`.

use crate::domain::assessment::{Assessment, Confidence, Reason, Recommendation, Signal, Value};
use crate::domain::finding::Finding;
use crate::domain::rule::{Protection, Rule, RuleClass};
use crate::engine::protect;

/// Findings above this size are listed, but never preselected.
pub const LARGE_REVIEW_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Base recommendation of an anchored fixed rule.
pub fn recommendation_for_class(class: RuleClass) -> Recommendation {
    match class {
        RuleClass::InstantCache | RuleClass::DownloadableCache | RuleClass::DiagnosticLog => {
            Recommendation::Safe
        }
        RuleClass::RebuildableCache
        | RuleClass::SyncCache
        | RuleClass::OrphanData
        | RuleClass::Installer
        | RuleClass::ModelData
        | RuleClass::SystemData
        | RuleClass::PrivacyData
        | RuleClass::Unknown => Recommendation::Review,
        RuleClass::UserData => Recommendation::Keep,
    }
}

/// Default value of a fixed rule, when the rule does not override it.
pub fn value_for_class(class: RuleClass) -> Value {
    match class {
        RuleClass::InstantCache => Value::RegeneratesInstantly,
        RuleClass::DownloadableCache | RuleClass::ModelData | RuleClass::SyncCache => {
            Value::RegeneratesOnDownload
        }
        RuleClass::RebuildableCache => Value::RegeneratesOnRebuild,
        RuleClass::PrivacyData => Value::LosesSettings,
        RuleClass::UserData => Value::UserData,
        RuleClass::DiagnosticLog
        | RuleClass::OrphanData
        | RuleClass::Installer
        | RuleClass::SystemData
        | RuleClass::Unknown => Value::Unknown,
    }
}

/// «What happens if you delete it» for a fixed rule class.
pub fn what_if_for_class(class: RuleClass) -> &'static str {
    match class {
        RuleClass::InstantCache => {
            "Se regenera sola. No pierdes nada; como mucho, la primera apertura tarda un poco más."
        }
        RuleClass::DownloadableCache => {
            "Se vuelve a descargar. No pierdes código ni configuración, pero necesitarás conexión y tiempo."
        }
        RuleClass::RebuildableCache => {
            "Se regenera al compilar. No pierdes código, pero la próxima compilación será más lenta."
        }
        RuleClass::SyncCache => {
            "Se vuelve a sincronizar desde la nube. No pierdes documentos, pero la próxima sincronización tardará."
        }
        RuleClass::DiagnosticLog => {
            "Solo contiene diagnóstico histórico. No afecta al funcionamiento de la app."
        }
        RuleClass::OrphanData => {
            "Son datos de una app que ya no está instalada. Pueden incluir ajustes, partidas o credenciales; revísalos."
        }
        RuleClass::Installer => {
            "Es un instalador. Puede que ya no lo necesites, pero no se autoselecciona."
        }
        RuleClass::ModelData => "Se vuelve a descargar. Puede ocupar varios GB.",
        RuleClass::UserData => "Contiene datos personales. No se debe borrar.",
        RuleClass::SystemData => "Ruta del sistema. Requiere administrador y revisión.",
        RuleClass::PrivacyData => {
            "Historial o sesiones. No es basura; puedes perder sesiones y privacidad."
        }
        RuleClass::Unknown => "No hay evidencia suficiente. Revísalo antes de borrar.",
    }
}

/// How a fixed finding comes back, when it does.
pub fn regenerate_for_class(class: RuleClass) -> Option<&'static str> {
    match class {
        RuleClass::InstantCache => Some("Se regenera al usar la app"),
        RuleClass::DownloadableCache => Some("La app lo descarga de nuevo"),
        RuleClass::RebuildableCache => Some("La próxima compilación"),
        RuleClass::SyncCache => Some("La próxima sincronización con la nube"),
        RuleClass::ModelData => Some("Se descarga de nuevo"),
        RuleClass::DiagnosticLog
        | RuleClass::OrphanData
        | RuleClass::Installer
        | RuleClass::UserData
        | RuleClass::SystemData
        | RuleClass::PrivacyData
        | RuleClass::Unknown => None,
    }
}

/// Assessment of a finding produced by an anchored fixed rule.
pub fn assess_fixed(rule: &Rule, finding: &Finding) -> Assessment {
    let mut recommendation = recommendation_for_class(rule.class);
    let mut reasons = vec![Reason {
        code: Signal::KnownFixedRule,
        detail: format!("Regla del catálogo: {}", rule.description),
        weight: 0,
    }];

    match rule.protection {
        Protection::Never | Protection::UserContent => {
            recommendation = Recommendation::Keep;
            reasons.push(Reason {
                code: Signal::UserContent,
                detail: "La regla está marcada como dato de usuario o protegida.".into(),
                weight: 0,
            });
        }
        Protection::System | Protection::Shared => {
            if recommendation != Recommendation::Keep {
                recommendation = recommendation.max(Recommendation::Review);
            }
            reasons.push(Reason {
                code: Signal::SharedRoot,
                detail: "Ruta compartida o del sistema: se revisa, no se autoselecciona.".into(),
                weight: 0,
            });
        }
        Protection::None => {}
    }

    // Heuristic rules (for example stale `target/` projects) still walk
    // user folders, so they must obey the hard vetoes.
    if rule.special.is_some() {
        if let Some(reason) = protect::is_forbidden(&finding.path) {
            recommendation = Recommendation::Keep;
            reasons.push(Reason {
                code: Signal::UserContent,
                detail: format!("Veto duro: {reason}."),
                weight: 0,
            });
        }
    }

    if finding.size_bytes > LARGE_REVIEW_BYTES && recommendation != Recommendation::Keep {
        recommendation = recommendation.max(Recommendation::Review);
        reasons.push(Reason {
            code: Signal::LargeReview,
            detail: format!(
                "{}: supera el umbral de 2 GB y se limita a Revisar.",
                crate::util::human(finding.size_bytes)
            ),
            weight: 0,
        });
    }

    if rule.requires_admin && recommendation != Recommendation::Keep {
        recommendation = recommendation.max(Recommendation::Review);
        reasons.push(Reason {
            code: Signal::RequiresAdmin,
            detail: "Requiere elevación: se reporta, no se autoselecciona.".into(),
            weight: 0,
        });
    }

    if let Some(command) = rule.native_command {
        reasons.push(Reason {
            code: Signal::NativeCommand,
            detail: format!("Comando nativo recomendado: {command}"),
            weight: 0,
        });
    }

    // Anchored catalog rules are authoritative; only the wildcard
    // heuristics (stale `target/` projects) lower the confidence.
    let confidence = if rule.special.is_some() {
        Confidence::Medium
    } else {
        Confidence::High
    };

    Assessment {
        recommendation,
        confidence,
        value: rule.value.unwrap_or_else(|| value_for_class(rule.class)),
        score: None,
        reasons,
        what_if: what_if_for_class(rule.class).into(),
        regenerate: regenerate_for_class(rule.class).map(str::to_string),
        native_command: rule.native_command.map(str::to_string),
        requires_admin: rule.requires_admin,
    }
}

/// Assessment of a leftover found by the deep engine. Orphans never reach
/// `Safe`, and a hard veto turns them into `Keep`.
pub fn assess_orphan(finding: &Finding, confidence: Confidence, witnesses: u8) -> Assessment {
    let forbidden = protect::is_forbidden(&finding.path);
    let recommendation = if forbidden.is_some() {
        Recommendation::Keep
    } else {
        Recommendation::Review
    };

    let mut reasons = vec![Reason {
        code: Signal::OrphanEvidence,
        detail: format!("App ausente con {witnesses} testigo(s) independiente(s)."),
        weight: 0,
    }];
    if let Some(reason) = forbidden {
        reasons.push(Reason {
            code: Signal::UserContent,
            detail: reason.into(),
            weight: 0,
        });
    }

    Assessment {
        recommendation,
        confidence,
        value: if forbidden.is_some() {
            Value::UserData
        } else {
            Value::Unknown
        },
        score: None,
        reasons,
        what_if: if forbidden.is_some() {
            "Contiene datos de usuario o una ruta protegida. No se debe borrar desde la app.".into()
        } else {
            "Son datos de una app que ya no está instalada. Pueden incluir ajustes, partidas o credenciales; revísalos antes de borrar.".into()
        },
        regenerate: None,
        native_command: None,
        requires_admin: false,
    }
}

/// Assessment of a generic discovery candidate. It never returns `Safe`.
/// The hard vetoes of the path apply here, so callers only pass the
/// signals of their own evidence.
pub fn assess_generic(finding: &Finding, signals: &[Signal]) -> Assessment {
    let forbidden = protect::is_forbidden(&finding.path);
    let veto = forbidden.is_some() || signals.iter().any(|signal| is_veto(*signal));
    let score: i16 = signals.iter().map(|signal| weight(*signal)).sum();
    let recommendation = generic_recommendation(score, veto);

    let mut reasons: Vec<Reason> = signals
        .iter()
        .map(|signal| Reason {
            code: *signal,
            detail: signal_label(*signal).into(),
            weight: weight(*signal),
        })
        .collect();
    if let Some(reason) = forbidden {
        reasons.push(Reason {
            code: Signal::UserContent,
            detail: format!("Veto duro: {reason}."),
            weight: 0,
        });
    }

    Assessment {
        recommendation,
        confidence: Confidence::Medium,
        value: if veto {
            Value::UserData
        } else {
            Value::Unknown
        },
        score: Some(score),
        reasons,
        what_if: if veto {
            "Contiene datos de usuario o una ruta protegida. No se debe borrar.".into()
        } else {
            "No hay una regla del catálogo que lo respalde. Revísalo antes de borrar.".into()
        },
        regenerate: None,
        native_command: None,
        requires_admin: false,
    }
}

/// Generic decision: keep below the threshold, review above it. Never safe.
pub fn generic_recommendation(score: i16, veto: bool) -> Recommendation {
    if veto || score < 30 {
        Recommendation::Keep
    } else {
        Recommendation::Review
    }
}

/// True for the signals that force `Keep` regardless of the score.
pub fn is_veto(signal: Signal) -> bool {
    matches!(
        signal,
        Signal::UserContent | Signal::Credentials | Signal::ProjectOrSave | Signal::VirtualDisk
    )
}

/// Weight of each signal. Caps and vetoes use weight 0: they change the
/// decision, not the total.
pub fn weight(signal: Signal) -> i16 {
    match signal {
        Signal::KnownFixedRule
        | Signal::UserContent
        | Signal::Credentials
        | Signal::ProjectOrSave
        | Signal::VirtualDisk
        | Signal::LargeReview
        | Signal::RequiresAdmin
        | Signal::Unknown => 0,
        Signal::KnownCache => 40,
        Signal::OrphanEvidence => 30,
        Signal::DiagnosticOld => 20,
        Signal::AppAbsent => 20,
        Signal::Stale => 10,
        Signal::NativeCommand => 10,
        Signal::SizeHigh => 5,
        Signal::AppInUse => -60,
        Signal::AppInstalled => -40,
        Signal::SharedRoot => -30,
        Signal::GenericUncertain => -30,
        Signal::RecentlyUsed => -15,
        Signal::SingleWitness => -15,
    }
}

fn signal_label(signal: Signal) -> &'static str {
    match signal {
        Signal::KnownFixedRule => "Regla fija del catálogo.",
        Signal::KnownCache => "Nombre de caché conocido dentro de una carpeta de app.",
        Signal::DiagnosticOld => "Log o volcado antiguo.",
        Signal::OrphanEvidence => "App ausente con varios testigos.",
        Signal::AppAbsent => "No hay instalación, acceso, proceso ni launcher.",
        Signal::Stale => "Sin cambios en 90 días.",
        Signal::NativeCommand => "Existe un comando oficial que limpia mejor.",
        Signal::SizeHigh => "Más de 100 MB.",
        Signal::UserContent => "Contiene datos de usuario.",
        Signal::Credentials => "Contiene credenciales o secretos.",
        Signal::ProjectOrSave => "Contiene un proyecto, partida o base de datos.",
        Signal::VirtualDisk => "Es un disco virtual: dato de app, no caché.",
        Signal::AppInUse => "La app está en uso o el archivo está bloqueado.",
        Signal::AppInstalled => "La app está instalada y la ruta es de datos.",
        Signal::SharedRoot => "Raíz compartida o del sistema.",
        Signal::GenericUncertain => "Heurística por nombre sin evidencia de instalación.",
        Signal::LargeReview => "Supera el umbral de tamaño.",
        Signal::RequiresAdmin => "Requiere administrador.",
        Signal::RecentlyUsed => "Usado hace menos de 30 días.",
        Signal::SingleWitness => "Solo hay un testigo de que la app no está instalada.",
        Signal::Unknown => "Señal desconocida.",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::finding::Kind;
    use crate::domain::rule::{Category, DeepRule, RuleClass};

    fn finding(size_bytes: u64) -> Finding {
        Finding {
            rule_id: "test".into(),
            app: "test".into(),
            category: Some(Category::DevCache),
            path: r"C:\Users\ana\AppData\Local\npm-cache".into(),
            kind: Kind::Directory,
            size_bytes,
            review: false,
            modified: None,
            assessment: None,
        }
    }

    fn rule(class: RuleClass) -> Rule {
        Rule {
            id: "test".into(),
            app: "test".into(),
            category: Category::DevCache,
            description: "prueba".into(),
            justify: "prueba".into(),
            paths: vec!["%LOCALAPPDATA%/npm-cache".into()],
            risk: crate::domain::rule::Risk::Low,
            class,
            value: None,
            native_command: None,
            requires_admin: false,
            protection: Protection::None,
            min_age: None,
            deep: DeepRule::default(),
            special: None,
        }
    }

    #[test]
    fn instant_and_downloadable_caches_are_safe() {
        assert_eq!(
            assess_fixed(&rule(RuleClass::InstantCache), &finding(1)).recommendation,
            Recommendation::Safe
        );
        assert_eq!(
            assess_fixed(&rule(RuleClass::DownloadableCache), &finding(1)).recommendation,
            Recommendation::Safe
        );
    }

    #[test]
    fn rebuildable_and_user_data_are_not_safe() {
        assert_eq!(
            assess_fixed(&rule(RuleClass::RebuildableCache), &finding(1)).recommendation,
            Recommendation::Review
        );
        assert_eq!(
            assess_fixed(&rule(RuleClass::UserData), &finding(1)).recommendation,
            Recommendation::Keep
        );
    }

    #[test]
    fn large_cache_is_capped_to_review() {
        let assessment = assess_fixed(
            &rule(RuleClass::DownloadableCache),
            &finding(3 * 1024 * 1024 * 1024),
        );
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::LargeReview));
    }

    #[test]
    fn admin_rule_is_capped_to_review() {
        let mut rule = rule(RuleClass::DownloadableCache);
        rule.requires_admin = true;
        let assessment = assess_fixed(&rule, &finding(1));
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::RequiresAdmin));
    }

    #[test]
    fn generic_discovery_never_returns_safe() {
        let assessment = assess_generic(
            &finding(1),
            &[Signal::KnownCache, Signal::DiagnosticOld, Signal::Stale],
        );
        assert_eq!(assessment.recommendation, Recommendation::Review);
        assert!(assessment.score.is_some_and(|score| score >= 70));
    }

    #[test]
    fn generic_veto_returns_keep() {
        let assessment = assess_generic(&finding(1), &[Signal::KnownCache, Signal::VirtualDisk]);
        assert_eq!(assessment.recommendation, Recommendation::Keep);
    }

    #[test]
    fn forbidden_path_is_a_veto_on_its_own() {
        let mut protected = finding(1);
        protected.path = r"C:\Users\ana\Documents\app\Cache".into();
        let assessment = assess_generic(&protected, &[Signal::KnownCache]);
        assert_eq!(assessment.recommendation, Recommendation::Keep);
        assert!(assessment
            .reasons
            .iter()
            .any(|reason| reason.code == Signal::UserContent));
    }

    #[test]
    fn orphan_is_review_or_keep_but_never_safe() {
        let assessment = assess_orphan(&finding(1), Confidence::High, 3);
        assert_eq!(assessment.recommendation, Recommendation::Review);

        let mut protected = finding(1);
        protected.path = r"C:\Users\ana\Documents\resto".into();
        let assessment = assess_orphan(&protected, Confidence::High, 3);
        assert_eq!(assessment.recommendation, Recommendation::Keep);
    }

    #[test]
    fn fixed_rules_never_improve_their_base() {
        let classes = [
            RuleClass::InstantCache,
            RuleClass::DownloadableCache,
            RuleClass::SyncCache,
            RuleClass::RebuildableCache,
            RuleClass::DiagnosticLog,
            RuleClass::OrphanData,
            RuleClass::Installer,
            RuleClass::ModelData,
            RuleClass::UserData,
            RuleClass::SystemData,
            RuleClass::PrivacyData,
            RuleClass::Unknown,
        ];
        for class in classes {
            let base = recommendation_for_class(class);
            let assessed = assess_fixed(&rule(class), &finding(1)).recommendation;
            assert!(
                assessed >= base,
                "{class:?} mejoró de {base:?} a {assessed:?}"
            );
        }
    }

    #[test]
    fn fixed_rule_ignores_generic_vetoes() {
        let mut protected_path = finding(1);
        protected_path.path = r"C:\Users\ana\Documents\cache-temporal".into();
        let assessment = assess_fixed(&rule(RuleClass::DownloadableCache), &protected_path);
        assert_eq!(assessment.recommendation, Recommendation::Safe);
    }

    #[test]
    fn keep_is_never_selectable() {
        let mut user_data = finding(1);
        user_data.assessment = Some(assess_fixed(&rule(RuleClass::UserData), &user_data));
        assert_eq!(user_data.recommendation(), Recommendation::Keep);
        assert!(!user_data.is_selectable());
    }

    #[test]
    fn cargo_target_inside_a_personal_folder_is_keep() {
        let mut cargo_target = rule(RuleClass::RebuildableCache);
        cargo_target.special = Some(crate::domain::rule::Special::CargoTargetDirs);

        let mut in_documents = finding(1);
        in_documents.path = r"C:\Users\ana\Documents\proyecto\target".into();
        assert_eq!(
            assess_fixed(&cargo_target, &in_documents).recommendation,
            Recommendation::Keep
        );

        let mut in_onedrive = finding(1);
        in_onedrive.path = r"C:\Users\ana\OneDrive\proyecto\target".into();
        assert_eq!(
            assess_fixed(&cargo_target, &in_onedrive).recommendation,
            Recommendation::Keep
        );

        let mut in_dev = finding(1);
        in_dev.path = r"C:\Users\ana\dev\proyecto\target".into();
        assert_eq!(
            assess_fixed(&cargo_target, &in_dev).recommendation,
            Recommendation::Review
        );
    }
}
