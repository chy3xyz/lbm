#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Harmony Sema: executable three-source harmony verification (ARCH-003 §7).
//!
//! The engine answers H1–H7 over a KSIR module and returns one of
//! `Valid`, `Invalid` or `Undetermined` per check. `Undetermined` is never
//! silently promoted to `Valid`, and external facts are never forged as
//! static proofs.

use knot_diagnostics::{DiagnosticCode, Span};
use knot_ksir::{HarmonyConstraint, HarmonyRelation, HarmonyRelationKind, KsirModule};
use knot_material::MaterialNode;
use knot_meaning::{MeaningAuthority, MeaningNode};
use knot_symbol::{RepresentationKind, SymbolNode};
use knot_types::effect_compatible;

/// One of the seven Harmony checks (§7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HarmonyCheck {
    /// H1: material validity.
    MaterialValidity,
    /// H2: symbol validity.
    SymbolValidity,
    /// H3: meaning validity.
    MeaningValidity,
    /// H4: material-symbol consistency.
    MaterialSymbolConsistency,
    /// H5: symbol-meaning consistency.
    SymbolMeaningConsistency,
    /// H6: material-meaning consistency.
    MaterialMeaningConsistency,
    /// H7: global harmony consistency.
    GlobalHarmonyConsistency,
}

impl HarmonyCheck {
    /// Stable name of this check.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::MaterialValidity => "H1_material_validity",
            Self::SymbolValidity => "H2_symbol_validity",
            Self::MeaningValidity => "H3_meaning_validity",
            Self::MaterialSymbolConsistency => "H4_material_symbol_consistency",
            Self::SymbolMeaningConsistency => "H5_symbol_meaning_consistency",
            Self::MaterialMeaningConsistency => "H6_material_meaning_consistency",
            Self::GlobalHarmonyConsistency => "H7_global_harmony_consistency",
        }
    }

    /// All checks in canonical order.
    pub const ALL: [Self; 7] = [
        Self::MaterialValidity,
        Self::SymbolValidity,
        Self::MeaningValidity,
        Self::MaterialSymbolConsistency,
        Self::SymbolMeaningConsistency,
        Self::MaterialMeaningConsistency,
        Self::GlobalHarmonyConsistency,
    ];

    /// Stable diagnostic code associated with this check.
    pub const fn code(self) -> DiagnosticCode {
        match self {
            Self::MaterialValidity => DiagnosticCode::K401,
            Self::SymbolValidity => DiagnosticCode::K501,
            Self::MeaningValidity => DiagnosticCode::K601,
            Self::MaterialSymbolConsistency => DiagnosticCode::K701,
            Self::SymbolMeaningConsistency => DiagnosticCode::K702,
            Self::MaterialMeaningConsistency => DiagnosticCode::K703,
            Self::GlobalHarmonyConsistency => DiagnosticCode::K704,
        }
    }
}

/// Three-valued verification status (§7.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HarmonyStatus {
    /// Holds under the current rules and evidence.
    Valid,
    /// An explicit rule violation was found.
    Invalid,
    /// Insufficient information to decide; never promoted to `Valid`.
    Undetermined,
}

impl HarmonyStatus {
    /// Stable spelling of the status.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "Valid",
            Self::Invalid => "Invalid",
            Self::Undetermined => "Undetermined",
        }
    }
}

/// A structured diagnostic emitted by Harmony Sema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyDiagnostic {
    /// Check that produced the diagnostic.
    pub check: HarmonyCheck,
    /// Status of the checked rule.
    pub status: HarmonyStatus,
    /// Stable compiler diagnostic code.
    pub code: DiagnosticCode,
    /// Human-readable explanation.
    pub message: String,
    /// Optional source span.
    pub span: Option<Span>,
    /// Actionable hint.
    pub help: Option<String>,
}

/// Evidence describing a check outcome and its runtime requirements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyEvidence {
    /// Check this evidence belongs to.
    pub check: HarmonyCheck,
    /// Outcome of the check.
    pub status: HarmonyStatus,
    /// Subject node or relation id.
    pub subject: String,
    /// Effect bits required by the check.
    pub required_effect: u64,
    /// Capability index required, if any.
    pub required_capability: Option<u32>,
    /// Whether a runtime check strategy is required.
    pub require_runtime_check: bool,
}

/// Full Harmony Sema result (§7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyResult {
    /// True only when every mandatory rule is `Valid`.
    pub passed: bool,
    /// True when at least one rule is `Undetermined`.
    pub has_undetermined: bool,
    /// Deterministic check outcomes in canonical order.
    pub statuses: Vec<(HarmonyCheck, HarmonyStatus)>,
    /// Structured diagnostics for every `Invalid` or `Undetermined` outcome.
    pub diagnostics: Vec<HarmonyDiagnostic>,
    /// Evidence records for every evaluated subject.
    pub evidence: Vec<HarmonyEvidence>,
}

/// Run H1–H7 on `module`.
pub fn verify(module: &KsirModule) -> HarmonyResult {
    let mut result = HarmonyResult {
        passed: false,
        has_undetermined: false,
        statuses: Vec::new(),
        diagnostics: Vec::new(),
        evidence: Vec::new(),
    };

    // H1: material validity.
    let mut h1 = HarmonyStatus::Valid;
    for material in &module.materials {
        if !material_valid(material) {
            h1 = HarmonyStatus::Invalid;
            report(
                HarmonyEvidence {
                    check: HarmonyCheck::MaterialValidity,
                    status: HarmonyStatus::Invalid,
                    subject: material.id.0.to_string(),
                    required_effect: material.effects,
                    required_capability: None,
                    require_runtime_check: false,
                },
                Some(format!(
                    "material `{}` lacks typed properties or a declared state",
                    material.id.0
                )),
                Some(material.span),
                Some("declare `state` and at least one typed `property`".into()),
                &mut result,
            );
        } else {
            report(
                HarmonyEvidence {
                    check: HarmonyCheck::MaterialValidity,
                    status: HarmonyStatus::Valid,
                    subject: material.id.0.to_string(),
                    required_effect: material.effects,
                    required_capability: None,
                    require_runtime_check: false,
                },
                None,
                None,
                None,
                &mut result,
            );
        }
    }
    result.statuses.push((HarmonyCheck::MaterialValidity, h1));

    // H2: symbol validity.
    let mut h2 = HarmonyStatus::Valid;
    for symbol in &module.symbols {
        if !symbol.has_valid_structure() {
            h2 = HarmonyStatus::Invalid;
            report(
                HarmonyEvidence {
                    check: HarmonyCheck::SymbolValidity,
                    status: HarmonyStatus::Invalid,
                    subject: symbol.id.0.to_string(),
                    required_effect: 0,
                    required_capability: None,
                    require_runtime_check: false,
                },
                Some(format!(
                    "symbol `{}` lacks a valid representation or typed properties",
                    symbol.id.0
                )),
                Some(symbol.span),
                Some("declare `representation` and typed `property` fields".into()),
                &mut result,
            );
        } else {
            report(
                HarmonyEvidence {
                    check: HarmonyCheck::SymbolValidity,
                    status: HarmonyStatus::Valid,
                    subject: symbol.id.0.to_string(),
                    required_effect: 0,
                    required_capability: None,
                    require_runtime_check: false,
                },
                None,
                None,
                None,
                &mut result,
            );
        }
    }
    result.statuses.push((HarmonyCheck::SymbolValidity, h2));

    // H3: meaning validity.
    let mut h3 = HarmonyStatus::Valid;
    for meaning in &module.meanings {
        if meaning.authority == MeaningAuthority::Verified {
            h3 = HarmonyStatus::Invalid;
            report(
                HarmonyEvidence {
            check: HarmonyCheck::MeaningValidity,
            status: HarmonyStatus::Invalid,
            subject: meaning.id.0.to_string(),
            required_effect: meaning.evidence_policy.allowed_effects,
            required_capability: None,
            require_runtime_check: false,
        },
                Some(format!(
                    "meaning `{}` declares `Verified` authority; the compiler MUST NOT assign Verified from source text",
                    meaning.id.0
                )),
                Some(meaning.span),
                Some("use `Declared`, `Derived` or `Authorized` and record verification evidence separately".into()),
                &mut result,
            );
        } else if !meaning.has_valid_structure() {
            h3 = HarmonyStatus::Invalid;
            report(
                HarmonyEvidence {
                    check: HarmonyCheck::MeaningValidity,
                    status: HarmonyStatus::Invalid,
                    subject: meaning.id.0.to_string(),
                    required_effect: meaning.evidence_policy.allowed_effects,
                    required_capability: None,
                    require_runtime_check: false,
                },
                Some(format!(
                    "meaning `{}` lacks an intent, scope or explicit condition",
                    meaning.id.0
                )),
                Some(meaning.span),
                Some("declare `intent`, `scope` and at least one `condition`".into()),
                &mut result,
            );
        } else {
            report(
                HarmonyEvidence {
                    check: HarmonyCheck::MeaningValidity,
                    status: HarmonyStatus::Valid,
                    subject: meaning.id.0.to_string(),
                    required_effect: meaning.evidence_policy.allowed_effects,
                    required_capability: None,
                    require_runtime_check: meaning.evidence_policy.require_runtime_check,
                },
                None,
                None,
                None,
                &mut result,
            );
        }
    }
    result.statuses.push((HarmonyCheck::MeaningValidity, h3));

    // H4: material-symbol consistency.
    let mut h4 = HarmonyStatus::Valid;
    for relation in relations_of(module, HarmonyRelationKind::MaterialSymbol) {
        let status = check_material_symbol(module, relation, &mut result);
        if status != HarmonyStatus::Valid {
            h4 = merge_status(h4, status);
        }
    }
    result
        .statuses
        .push((HarmonyCheck::MaterialSymbolConsistency, h4));

    // H5: symbol-meaning consistency.
    let mut h5 = HarmonyStatus::Valid;
    for relation in relations_of(module, HarmonyRelationKind::SymbolMeaning) {
        let status = check_symbol_meaning(module, relation, &mut result);
        if status != HarmonyStatus::Valid {
            h5 = merge_status(h5, status);
        }
    }
    result
        .statuses
        .push((HarmonyCheck::SymbolMeaningConsistency, h5));

    // H6: material-meaning consistency.
    let mut h6 = HarmonyStatus::Valid;
    for relation in relations_of(module, HarmonyRelationKind::MaterialMeaning) {
        let status = check_material_meaning(module, relation, &mut result);
        if status != HarmonyStatus::Valid {
            h6 = merge_status(h6, status);
        }
    }
    result
        .statuses
        .push((HarmonyCheck::MaterialMeaningConsistency, h6));

    // H7: global harmony consistency.
    let h7 = check_global(module, &mut result);
    result
        .statuses
        .push((HarmonyCheck::GlobalHarmonyConsistency, h7));

    result.passed = result
        .statuses
        .iter()
        .all(|(_, status)| *status == HarmonyStatus::Valid)
        && result.diagnostics.is_empty();
    result
}

fn merge_status(current: HarmonyStatus, next: HarmonyStatus) -> HarmonyStatus {
    match (current, next) {
        (HarmonyStatus::Invalid, _) | (_, HarmonyStatus::Invalid) => HarmonyStatus::Invalid,
        (HarmonyStatus::Undetermined, _) | (_, HarmonyStatus::Undetermined) => {
            HarmonyStatus::Undetermined
        }
        _ => HarmonyStatus::Valid,
    }
}

fn material_valid(material: &MaterialNode) -> bool {
    material.has_valid_structure()
}

fn relations_of(
    module: &KsirModule,
    kind: HarmonyRelationKind,
) -> impl Iterator<Item = &HarmonyRelation> {
    module
        .relations
        .iter()
        .filter(move |relation| relation.kind == kind)
}

fn find_material<'a>(module: &'a KsirModule, name: &str) -> Option<&'a MaterialNode> {
    module.materials.iter().find(|node| node.id.0 == name)
}

fn find_symbol<'a>(module: &'a KsirModule, name: &str) -> Option<&'a SymbolNode> {
    module.symbols.iter().find(|node| node.id.0 == name)
}

fn find_meaning<'a>(module: &'a KsirModule, name: &str) -> Option<&'a MeaningNode> {
    module.meanings.iter().find(|node| node.id.0 == name)
}

fn record(
    evidence: HarmonyEvidence,
    diagnostic: Option<HarmonyDiagnostic>,
    result: &mut HarmonyResult,
) {
    if let Some(diagnostic) = diagnostic {
        result.diagnostics.push(diagnostic);
    }
    result.has_undetermined |= evidence.status == HarmonyStatus::Undetermined;
    result.evidence.push(evidence);
}

fn report(
    evidence: HarmonyEvidence,
    message: Option<String>,
    span: Option<Span>,
    help: Option<String>,
    result: &mut HarmonyResult,
) {
    let diagnostic = message.map(|message| HarmonyDiagnostic {
        check: evidence.check,
        status: evidence.status,
        code: evidence.check.code(),
        message,
        span,
        help,
    });
    record(evidence, diagnostic, result);
}

fn emit(
    evidence: HarmonyEvidence,
    message: impl Into<String>,
    span: Option<Span>,
    help: Option<String>,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let status = evidence.status;
    let diagnostic = HarmonyDiagnostic {
        check: evidence.check,
        status,
        code: evidence.check.code(),
        message: message.into(),
        span,
        help,
    };
    record(evidence, Some(diagnostic), result);
    status
}

fn check_material_symbol(
    module: &KsirModule,
    relation: &HarmonyRelation,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::MaterialSymbolConsistency;
    let Some(material) = find_material(module, &relation.source.0) else {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: 0,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "material-symbol source `{}` is not declared",
                relation.source.0
            ),
            Some(relation.span),
            None,
            result,
        );
    };
    let Some(symbol) = find_symbol(module, &relation.target.0) else {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: material.effects,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "material-symbol target `{}` is not declared",
                relation.target.0
            ),
            Some(relation.span),
            None,
            result,
        );
    };
    if !relation.mapping.declared || relation.mapping.rule.is_empty() {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: material.effects,
                required_capability: None,
                require_runtime_check: false,
            },
            format!("relation `{}` has no explicit mapping rule", relation.id.0),
            Some(relation.span),
            Some("add `mapping \"...\";` inside the harmony block".into()),
            result,
        );
    }
    if let Some(source) = &symbol.source {
        if source != &material.id {
            return emit(
                HarmonyEvidence {
                    check,
                    status: HarmonyStatus::Invalid,
                    subject: relation.id.0.to_string(),
                    required_effect: material.effects,
                    required_capability: None,
                    require_runtime_check: false,
                },
                format!(
                    "symbol `{}` declares source `{}`, conflicting with material `{}`",
                    symbol.id.0, source.0, material.id.0
                ),
                Some(symbol.span),
                None,
                result,
            );
        }
    }
    let representation_compatible = match symbol.representation {
        RepresentationKind::Scalar => material
            .properties
            .iter()
            .any(|property| property.value_type.is_lbm_executable()),
        RepresentationKind::Text | RepresentationKind::StructuredData => true,
        _ => !material.properties.is_empty(),
    };
    if !representation_compatible {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: material.effects,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "representation {:?} cannot map from material `{}`",
                symbol.representation, material.id.0
            ),
            Some(relation.span),
            None,
            result,
        );
    }
    // External effects cannot be proven as real-world facts statically.
    if material.effects != 0 {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Undetermined,
                subject: relation.id.0.to_string(),
                required_effect: material.effects,
                required_capability: None,
                require_runtime_check: true,
            },
            format!(
                "material `{}` depends on external effects; its representation cannot be statically proven true",
                material.id.0
            ),
            Some(relation.span),
            Some("provide a runtime check requirement and explicit capability".into()),
            result,
        );
    }
    result.evidence.push(HarmonyEvidence {
        check,
        status: HarmonyStatus::Valid,
        subject: relation.id.0.clone(),
        required_effect: material.effects,
        required_capability: None,
        require_runtime_check: false,
    });
    HarmonyStatus::Valid
}

fn check_symbol_meaning(
    module: &KsirModule,
    relation: &HarmonyRelation,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::SymbolMeaningConsistency;
    let Some(symbol) = find_symbol(module, &relation.source.0) else {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: 0,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "symbol-meaning source `{}` is not declared",
                relation.source.0
            ),
            Some(relation.span),
            None,
            result,
        );
    };
    let Some(meaning) = find_meaning(module, &relation.target.0) else {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: 0,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "symbol-meaning target `{}` is not declared",
                relation.target.0
            ),
            Some(relation.span),
            None,
            result,
        );
    };
    if !relation.mapping.declared || meaning.conditions.is_empty() {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: meaning.evidence_policy.allowed_effects,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "meaning `{}` has no checkable assignment condition for symbol `{}`",
                meaning.id.0, symbol.id.0
            ),
            Some(relation.span),
            Some("declare `condition \"...\";` in the harmony and meaning blocks".into()),
            result,
        );
    }
    let scope_matches = meaning.intent.scope.target == symbol.id
        || symbol
            .source
            .as_ref()
            .is_some_and(|source| source == &meaning.intent.scope.target);
    if !scope_matches {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: meaning.evidence_policy.allowed_effects,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "meaning `{}` scope `{}` does not cover symbol `{}`",
                meaning.id.0, meaning.intent.scope.target.0, symbol.id.0
            ),
            Some(meaning.span),
            None,
            result,
        );
    }
    // AI-derived or declared meaning is not authorization for side effects.
    if (meaning.authority == MeaningAuthority::Declared
        || meaning.authority == MeaningAuthority::Derived)
        && meaning.evidence_policy.allowed_effects != 0
    {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Undetermined,
                subject: relation.id.0.to_string(),
                required_effect: meaning.evidence_policy.allowed_effects,
                required_capability: None,
                require_runtime_check: true,
            },
            format!(
                "meaning `{}` has {} authority but requests effects; an explicit capability grant is required",
                meaning.id.0,
                meaning.authority.as_str()
            ),
            Some(meaning.span),
            Some("declare an explicit capability and host authorization".into()),
            result,
        );
    }
    result.evidence.push(HarmonyEvidence {
        check,
        status: HarmonyStatus::Valid,
        subject: relation.id.0.clone(),
        required_effect: meaning.evidence_policy.allowed_effects,
        required_capability: None,
        require_runtime_check: meaning.evidence_policy.require_runtime_check,
    });
    HarmonyStatus::Valid
}

fn check_material_meaning(
    module: &KsirModule,
    relation: &HarmonyRelation,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::MaterialMeaningConsistency;
    let Some(material) = find_material(module, &relation.source.0) else {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: 0,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "material-meaning source `{}` is not declared",
                relation.source.0
            ),
            Some(relation.span),
            None,
            result,
        );
    };
    let Some(meaning) = find_meaning(module, &relation.target.0) else {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: material.effects,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "material-meaning target `{}` is not declared",
                relation.target.0
            ),
            Some(relation.span),
            None,
            result,
        );
    };
    if meaning.intent.scope.target != material.id {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: material.effects,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "meaning `{}` scope `{}` does not apply to material `{}`",
                meaning.id.0, meaning.intent.scope.target.0, material.id.0
            ),
            Some(meaning.span),
            None,
            result,
        );
    }
    if !effect_compatible(module.effects, material.effects) {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: material.effects,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "material `{}` requires effects not declared by the module",
                material.id.0
            ),
            Some(material.span),
            None,
            result,
        );
    }
    if !effect_compatible(material.effects, meaning.evidence_policy.allowed_effects) {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: relation.id.0.to_string(),
                required_effect: meaning.evidence_policy.allowed_effects,
                required_capability: None,
                require_runtime_check: false,
            },
            format!(
                "meaning `{}` requires effects outside material `{}` declaration",
                meaning.id.0, material.id.0
            ),
            Some(meaning.span),
            None,
            result,
        );
    }
    let required_capability =
        find_capability_for_effect(module, meaning.evidence_policy.allowed_effects);
    if meaning.evidence_policy.allowed_effects != 0 && required_capability.is_none() {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Undetermined,
                subject: relation.id.0.to_string(),
                required_effect: meaning.evidence_policy.allowed_effects,
                required_capability: None,
                require_runtime_check: true,
            },
            format!(
                "meaning `{}` depends on external facts; no explicit runtime capability was declared",
                meaning.id.0
            ),
            Some(meaning.span),
            Some("declare a matching capability grant or keep the module pure".into()),
            result,
        );
    }
    result.evidence.push(HarmonyEvidence {
        check,
        status: HarmonyStatus::Valid,
        subject: relation.id.0.clone(),
        required_effect: meaning.evidence_policy.allowed_effects,
        required_capability,
        require_runtime_check: meaning.evidence_policy.require_runtime_check,
    });
    HarmonyStatus::Valid
}

fn find_capability_for_effect(module: &KsirModule, effect: u64) -> Option<u32> {
    if effect == 0 {
        return None;
    }
    module
        .capabilities
        .iter()
        .position(|capability| {
            effect_for_operation(&capability.operation).is_some_and(|bits| (effect & !bits) == 0)
        })
        .map(|index| index as u32)
}

fn effect_for_operation(operation: &str) -> Option<u64> {
    Some(match operation {
        "FILE_READ" => 1 << 0,
        "FILE_WRITE" => 1 << 1,
        "NET_CONNECT" => 1 << 2,
        "CLOCK_READ" => 1 << 4,
        "CRYPTO_SIGN" => 1 << 7,
        "HASH_COMPUTE" | "MEMORY_ALLOC" | "OUTPUT_EMIT" => 0,
        _ => return None,
    })
}

fn check_global(module: &KsirModule, result: &mut HarmonyResult) -> HarmonyStatus {
    let check = HarmonyCheck::GlobalHarmonyConsistency;
    let mut status = HarmonyStatus::Valid;
    let required_kinds = [
        HarmonyRelationKind::MaterialSymbol,
        HarmonyRelationKind::SymbolMeaning,
        HarmonyRelationKind::MaterialMeaning,
    ];
    for kind in required_kinds {
        if relations_of(module, kind).next().is_none() {
            status = emit(
                HarmonyEvidence {
                    check,
                    status: HarmonyStatus::Invalid,
                    subject: "module".to_string(),
                    required_effect: 0,
                    required_capability: None,
                    require_runtime_check: false,
                },
                format!("missing mandatory `{}` harmony relation", kind.as_str()),
                None,
                Some("declare all three material/symbol/meaning relations".into()),
                result,
            );
        }
    }
    for constraint in &module.constraints {
        let constraint_status = check_constraint(module, constraint, result);
        if constraint_status != HarmonyStatus::Valid {
            status = merge_status(status, constraint_status);
        }
    }
    if status == HarmonyStatus::Valid {
        result.evidence.push(HarmonyEvidence {
            check,
            status: HarmonyStatus::Valid,
            subject: "module".into(),
            required_effect: module.effects,
            required_capability: None,
            require_runtime_check: false,
        });
    }
    status
}

fn check_constraint(
    module: &KsirModule,
    constraint: &HarmonyConstraint,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::GlobalHarmonyConsistency;
    if !constraint.mandatory {
        return HarmonyStatus::Valid;
    }
    if !effect_compatible(module.effects, constraint.required_effect) {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Invalid,
                subject: constraint.id.0.to_string(),
                required_effect: constraint.required_effect,
                required_capability: constraint.required_capability,
                require_runtime_check: false,
            },
            format!(
                "constraint `{}` requires effects not declared by the module",
                constraint.id.0
            ),
            Some(constraint.span),
            None,
            result,
        );
    }
    if let Some(index) = constraint.required_capability {
        let Some(capability) = module.capabilities.get(index as usize) else {
            return emit(
                HarmonyEvidence {
                    check,
                    status: HarmonyStatus::Invalid,
                    subject: constraint.id.0.to_string(),
                    required_effect: constraint.required_effect,
                    required_capability: Some(index),
                    require_runtime_check: false,
                },
                format!(
                    "constraint `{}` references undeclared capability {index}",
                    constraint.id.0
                ),
                Some(constraint.span),
                None,
                result,
            );
        };
        let Some(operation_effect) = effect_for_operation(&capability.operation) else {
            return emit(
                HarmonyEvidence {
                    check,
                    status: HarmonyStatus::Invalid,
                    subject: constraint.id.0.to_string(),
                    required_effect: constraint.required_effect,
                    required_capability: Some(index),
                    require_runtime_check: false,
                },
                format!("unknown capability operation `{}`", capability.operation),
                Some(constraint.span),
                None,
                result,
            );
        };
        if !effect_compatible(operation_effect, constraint.required_effect) {
            return emit(
                HarmonyEvidence {
                    check,
                    status: HarmonyStatus::Invalid,
                    subject: constraint.id.0.to_string(),
                    required_effect: constraint.required_effect,
                    required_capability: Some(index),
                    require_runtime_check: false,
                },
                format!("capability {index} does not cover required effects"),
                Some(constraint.span),
                None,
                result,
            );
        }
    }
    // Undetermined external facts require an explicit runtime check strategy.
    if constraint.required_effect != 0
        && constraint.required_capability.is_none()
        && constraint.condition.is_none()
    {
        return emit(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Undetermined,
                subject: constraint.id.0.to_string(),
                required_effect: constraint.required_effect,
                required_capability: None,
                require_runtime_check: true,
            },
            format!(
                "constraint `{}` depends on external facts without a runtime check strategy",
                constraint.id.0
            ),
            Some(constraint.span),
            Some("attach a capability or an explicit runtime check condition".into()),
            result,
        );
    }
    result.evidence.push(HarmonyEvidence {
        check,
        status: HarmonyStatus::Valid,
        subject: constraint.id.0.clone(),
        required_effect: constraint.required_effect,
        required_capability: constraint.required_capability,
        require_runtime_check: constraint.required_effect != 0,
    });
    HarmonyStatus::Valid
}
