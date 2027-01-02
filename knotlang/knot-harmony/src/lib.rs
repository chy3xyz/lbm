#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! Harmony Sema: executable three-source harmony verification (ARCH-003 §7).
//!
//! The engine answers H1–H7 over a KSIR module and returns one of
//! `Valid`, `Invalid` or `Undetermined` per check. `Undetermined` is never
//! silently promoted to `Valid`, and external facts are never forged as
//! static proofs (§7.5, §11.3.5-6).

use std::collections::BTreeMap;

use knot_diagnostics::{DiagnosticCode, Span};
use knot_ksir::{
    ConstraintId, HarmonyConstraint, HarmonyRelation, HarmonyRelationKind, KsirExpr, KsirModule,
    KsirStmt, RelationId,
};
use knot_material::{MaterialNode, MaterialState};
use knot_meaning::{MeaningAuthority, MeaningCondition, MeaningNode};
use knot_symbol::{RepresentationKind, SymbolNode};
use knot_types::{
    NodeId, SemanticDomain, SemanticRelationKind, SemanticType, SemanticTypeRegistry,
    effect_compatible,
};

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
    /// Per-relation outcomes of H4–H6, used by H7 combination checks.
    pub relation_statuses: Vec<(RelationId, HarmonyStatus)>,
}

/// Coverage of a single capability index referenced by KSIR `cap` calls.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapabilityCoverage {
    /// Capability table index of the `cap` call(s).
    pub capability_index: u32,
    /// Declared capability id; empty when `capability_index` is out of bounds.
    pub capability_id: String,
    /// Declared capability operation; empty when `capability_index` is out of bounds.
    pub operation: String,
    /// Number of `KsirExpr::CapCall` occurrences with this index.
    pub call_count: u32,
    /// True when at least one `Valid` Harmony evidence record covers this capability.
    pub covered: bool,
    /// Deduplicated covering checks in canonical `HarmonyCheck::ALL` order.
    pub covering_evidence: Vec<HarmonyCheck>,
}

/// Deterministic, fail-closed coverage of KSIR `cap` calls by Harmony evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HarmonyCoverage {
    /// True only when `result.passed`, no `Undetermined` status and every cap call is covered.
    pub passed: bool,
    /// Total number of `KsirExpr::CapCall` occurrences across all functions.
    pub total_cap_calls: u32,
    /// Number of cap calls whose capability index has `Valid` covering evidence.
    pub covered_cap_calls: u32,
    /// Sorted capability indices referenced by cap calls without covering evidence.
    pub uncovered_capabilities: Vec<u32>,
    /// Coverage entries in ascending capability index order (one per called index).
    pub capabilities: Vec<CapabilityCoverage>,
    /// Per-relation outcomes from `result`, in canonical order.
    pub relation_statuses: Vec<(RelationId, HarmonyStatus)>,
}

/// Compute deterministic coverage of `cap` calls in `module` against `Valid` evidence in `result`.
///
/// A declared capability is covered when at least one `HarmonyStatus::Valid`
/// evidence record either names its index via `required_capability` or requires
/// an effect bit of its operation. Out-of-bounds indices, uncovered calls and
/// any non-passing or `Undetermined` `result` fail closed.
pub fn coverage(module: &KsirModule, result: &HarmonyResult) -> HarmonyCoverage {
    let mut counts: BTreeMap<u32, u32> = BTreeMap::new();
    for function in &module.functions {
        for stmt in &function.body {
            collect_stmt_cap_calls(stmt, &mut counts);
        }
    }

    let valid_evidence: Vec<&HarmonyEvidence> = result
        .evidence
        .iter()
        .filter(|evidence| evidence.status == HarmonyStatus::Valid)
        .collect();

    let mut capabilities = Vec::with_capacity(counts.len());
    let mut uncovered_capabilities = Vec::new();
    let mut total_cap_calls: u32 = 0;
    let mut covered_cap_calls: u32 = 0;

    for (index, call_count) in counts {
        total_cap_calls = total_cap_calls.saturating_add(call_count);
        let declared = module.capabilities.get(index as usize);
        let capability_id = declared.map_or_else(String::new, |cap| cap.id.clone());
        let operation = declared.map_or_else(String::new, |cap| cap.operation.clone());
        let effect_bits = declared
            .and_then(|cap| effect_for_operation(&cap.operation))
            .unwrap_or(0);

        let mut covering_evidence: Vec<HarmonyCheck> = Vec::new();
        if declared.is_some() {
            for evidence in &valid_evidence {
                let matches_capability = evidence.required_capability == Some(index);
                let matches_effect =
                    effect_bits != 0 && (evidence.required_effect & effect_bits) != 0;
                if matches_capability || matches_effect {
                    covering_evidence.push(evidence.check);
                }
            }
            covering_evidence.sort_by_key(|check| {
                HarmonyCheck::ALL
                    .iter()
                    .position(|candidate| candidate == check)
                    .unwrap_or(usize::MAX)
            });
            covering_evidence.dedup();
        }

        let covered = !covering_evidence.is_empty();
        if covered {
            covered_cap_calls = covered_cap_calls.saturating_add(call_count);
        } else {
            uncovered_capabilities.push(index);
        }
        capabilities.push(CapabilityCoverage {
            capability_index: index,
            capability_id,
            operation,
            call_count,
            covered,
            covering_evidence,
        });
    }

    let passed = result.passed && !result.has_undetermined && covered_cap_calls == total_cap_calls;
    HarmonyCoverage {
        passed,
        total_cap_calls,
        covered_cap_calls,
        uncovered_capabilities,
        capabilities,
        relation_statuses: result.relation_statuses.clone(),
    }
}

fn collect_stmt_cap_calls(stmt: &KsirStmt, counts: &mut BTreeMap<u32, u32>) {
    match stmt {
        KsirStmt::Let { value, .. }
        | KsirStmt::Return {
            value: Some(value), ..
        } => {
            collect_expr_cap_calls(value, counts);
        }
        KsirStmt::Return { value: None, .. } => {}
        KsirStmt::If {
            condition,
            then_body,
            else_body,
            ..
        } => {
            collect_expr_cap_calls(condition, counts);
            for nested in then_body.iter().chain(else_body.iter()) {
                collect_stmt_cap_calls(nested, counts);
            }
        }
    }
}

fn collect_expr_cap_calls(expr: &KsirExpr, counts: &mut BTreeMap<u32, u32>) {
    match expr {
        KsirExpr::CapCall { index, arg, .. } => {
            *counts.entry(*index).or_insert(0) += 1;
            collect_expr_cap_calls(arg, counts);
        }
        KsirExpr::Unary { expr, .. }
        | KsirExpr::Hash(expr, ..)
        | KsirExpr::StructGet(expr, ..)
        | KsirExpr::EnumCase(expr, ..)
        | KsirExpr::TupleGet(expr, ..)
        | KsirExpr::EnumPayload(expr, ..) => collect_expr_cap_calls(expr, counts),
        KsirExpr::Binary { lhs, rhs, .. }
        | KsirExpr::ArrayGet(lhs, rhs, ..)
        | KsirExpr::BitOp { lhs, rhs, .. } => {
            collect_expr_cap_calls(lhs, counts);
            collect_expr_cap_calls(rhs, counts);
        }
        KsirExpr::Call { args, .. } | KsirExpr::BytesBuiltin { args, .. } => {
            for arg in args {
                collect_expr_cap_calls(arg, counts);
            }
        }
        KsirExpr::StructPack(_, fields, ..) => {
            for (_, value) in fields {
                collect_expr_cap_calls(value, counts);
            }
        }
        KsirExpr::EnumMake(_, _, payload, ..) => {
            if let Some(payload) = payload {
                collect_expr_cap_calls(payload, counts);
            }
        }
        KsirExpr::TuplePack(items, ..) | KsirExpr::ArrayNew(items, ..) => {
            for item in items {
                collect_expr_cap_calls(item, counts);
            }
        }
        KsirExpr::ArraySet(target, index, value, ..) => {
            collect_expr_cap_calls(target, counts);
            collect_expr_cap_calls(index, counts);
            collect_expr_cap_calls(value, counts);
        }
        KsirExpr::Int(..)
        | KsirExpr::Bool(..)
        | KsirExpr::Str(..)
        | KsirExpr::Bytes(..)
        | KsirExpr::Var(..) => {}
    }
}

/// Run H1–H7 on `module`.
pub fn verify(module: &KsirModule) -> HarmonyResult {
    let mut result = HarmonyResult {
        passed: false,
        has_undetermined: false,
        statuses: Vec::new(),
        diagnostics: Vec::new(),
        evidence: Vec::new(),
        relation_statuses: Vec::new(),
    };

    // H1: material validity.
    let mut h1 = HarmonyStatus::Valid;
    for material in &module.materials {
        let status = check_material(module, material, &mut result);
        h1 = merge_status(h1, status);
    }
    result.statuses.push((HarmonyCheck::MaterialValidity, h1));

    // H2: symbol validity.
    let mut h2 = HarmonyStatus::Valid;
    for symbol in &module.symbols {
        let status = check_symbol(module, symbol, &mut result);
        h2 = merge_status(h2, status);
    }
    result.statuses.push((HarmonyCheck::SymbolValidity, h2));

    // H3: meaning validity.
    let mut h3 = HarmonyStatus::Valid;
    for meaning in &module.meanings {
        let status = check_meaning(module, meaning, &mut result);
        h3 = merge_status(h3, status);
    }
    result.statuses.push((HarmonyCheck::MeaningValidity, h3));

    // §5.4–5.5 / §6.7: typed semantic identities and explicit relation rules.
    let registry = build_semantic_registry(module);

    // H4: material-symbol consistency.
    let mut h4 = HarmonyStatus::Valid;
    for relation in relations_of(module, HarmonyRelationKind::MaterialSymbol) {
        let status = check_material_symbol(module, relation, &registry, &mut result);
        result.relation_statuses.push((relation.id.clone(), status));
        h4 = merge_status(h4, status);
    }
    result
        .statuses
        .push((HarmonyCheck::MaterialSymbolConsistency, h4));

    // H5: symbol-meaning consistency.
    let mut h5 = HarmonyStatus::Valid;
    for relation in relations_of(module, HarmonyRelationKind::SymbolMeaning) {
        let status = check_symbol_meaning(module, relation, &registry, &mut result);
        result.relation_statuses.push((relation.id.clone(), status));
        h5 = merge_status(h5, status);
    }
    result
        .statuses
        .push((HarmonyCheck::SymbolMeaningConsistency, h5));

    // H6: material-meaning consistency.
    let mut h6 = HarmonyStatus::Valid;
    for relation in relations_of(module, HarmonyRelationKind::MaterialMeaning) {
        let status = check_material_meaning(module, relation, &registry, &mut result);
        result.relation_statuses.push((relation.id.clone(), status));
        h6 = merge_status(h6, status);
    }
    result
        .statuses
        .push((HarmonyCheck::MaterialMeaningConsistency, h6));

    // H7: global harmony consistency (includes CrossSource combination checks).
    let h7 = check_global(module, &registry, &mut result);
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

fn find_constraint<'a>(module: &'a KsirModule, id: &ConstraintId) -> Option<&'a HarmonyConstraint> {
    module
        .constraints
        .iter()
        .find(|constraint| &constraint.id == id)
}

fn semantic_relation_kind(kind: HarmonyRelationKind) -> SemanticRelationKind {
    match kind {
        HarmonyRelationKind::MaterialSymbol => SemanticRelationKind::MaterialSymbol,
        HarmonyRelationKind::SymbolMeaning => SemanticRelationKind::SymbolMeaning,
        HarmonyRelationKind::MaterialMeaning => SemanticRelationKind::MaterialMeaning,
        HarmonyRelationKind::CrossSource => SemanticRelationKind::CrossSource,
    }
}

/// Build the typed semantic registry for `module` (§5.4–5.5, §6.7).
///
/// Every declared node contributes its `(domain, type_id)` identity. Declared
/// pairwise `HarmonyRelation`s are collected as explicit type relations; they
/// also provide the explicit typed link required for cross-source combinations
/// over the same endpoints. A `CrossSource` declaration itself is never
/// self-registered: §6.7 forbids treating a relation declaration as its own
/// proof, so H7 requires an explicit pairwise relation or a derivation chain.
fn build_semantic_registry(module: &KsirModule) -> SemanticTypeRegistry {
    let mut registry = SemanticTypeRegistry::new();
    for material in &module.materials {
        let _ = registry.register_node(
            material.id.clone(),
            SemanticType {
                domain: SemanticDomain::Material,
                type_id: material.type_id.clone(),
            },
        );
    }
    for symbol in &module.symbols {
        let _ = registry.register_node(
            symbol.id.clone(),
            SemanticType {
                domain: SemanticDomain::Symbol,
                type_id: symbol.type_id.clone(),
            },
        );
    }
    for meaning in &module.meanings {
        let _ = registry.register_node(
            meaning.id.clone(),
            SemanticType {
                domain: SemanticDomain::Meaning,
                type_id: meaning.type_id.clone(),
            },
        );
    }
    for relation in &module.relations {
        let kind = semantic_relation_kind(relation.kind);
        if kind == SemanticRelationKind::CrossSource {
            continue;
        }
        let (Some(left), Some(right)) = (
            registry.node_type(&relation.source).cloned(),
            registry.node_type(&relation.target).cloned(),
        ) else {
            continue;
        };
        let _ = registry.register_relation(left.clone(), right.clone(), kind);
        let _ = registry.register_relation(left, right, SemanticRelationKind::CrossSource);
    }
    registry
}

fn semantic_types_compatible(
    registry: &SemanticTypeRegistry,
    left: &NodeId,
    right: &NodeId,
    kind: SemanticRelationKind,
) -> bool {
    match (registry.node_type(left), registry.node_type(right)) {
        (Some(left_ty), Some(right_ty)) => {
            registry.semantic_relation_compatible(&left_ty.type_id, &right_ty.type_id, kind)
        }
        _ => false,
    }
}

fn incompatible_type_message(
    registry: &SemanticTypeRegistry,
    relation: &HarmonyRelation,
    kind: SemanticRelationKind,
) -> String {
    let spelling = |node: &NodeId| match registry.node_type(node) {
        Some(ty) => format!("{}::{}", ty.domain.as_str(), ty.type_id.0),
        None => "<unregistered>".to_string(),
    };
    format!(
        "relation `{}` has incompatible semantic types for `{}`: `{}` ({}) -> `{}` ({})",
        relation.id.0,
        kind.as_str(),
        relation.source.0,
        spelling(&relation.source),
        relation.target.0,
        spelling(&relation.target),
    )
}

/// Any declared semantic node, used to verify endpoint existence across domains.
#[derive(Clone, Copy)]
enum NodeRef<'a> {
    Material(&'a MaterialNode),
    Symbol(&'a SymbolNode),
    Meaning(&'a MeaningNode),
}

impl<'a> NodeRef<'a> {
    fn id(&self) -> &'a NodeId {
        match self {
            Self::Material(node) => &node.id,
            Self::Symbol(node) => &node.id,
            Self::Meaning(node) => &node.id,
        }
    }

    fn effects(&self) -> u64 {
        match self {
            Self::Material(node) => node.effects,
            Self::Symbol(_) => 0,
            Self::Meaning(node) => node.evidence_policy.allowed_effects,
        }
    }

    fn needs_runtime_observation(&self) -> bool {
        match self {
            Self::Material(node) => node.declares_external_resource(),
            Self::Symbol(_) => false,
            Self::Meaning(node) => {
                node.evidence_policy.allowed_effects != 0
                    || node.evidence_policy.require_runtime_check
            }
        }
    }
}

fn find_node<'a>(module: &'a KsirModule, name: &str) -> Option<NodeRef<'a>> {
    if let Some(material) = find_material(module, name) {
        return Some(NodeRef::Material(material));
    }
    if let Some(symbol) = find_symbol(module, name) {
        return Some(NodeRef::Symbol(symbol));
    }
    find_meaning(module, name).map(NodeRef::Meaning)
}

fn record(
    mut evidence: HarmonyEvidence,
    diagnostic: Option<HarmonyDiagnostic>,
    module: &KsirModule,
    result: &mut HarmonyResult,
) {
    // §7.5 / §11.3.6: every effectful evidence record must name the capability
    // needed for its runtime check, even when no grant was declared.
    if evidence.required_effect != 0 && evidence.required_capability.is_none() {
        evidence.required_capability = find_capability_for_effect(module, evidence.required_effect);
    }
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
    module: &KsirModule,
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
    record(evidence, diagnostic, module, result);
}

fn emit(
    evidence: HarmonyEvidence,
    message: impl Into<String>,
    span: Option<Span>,
    help: Option<String>,
    module: &KsirModule,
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
    record(evidence, Some(diagnostic), module, result);
    status
}

fn check_material(
    module: &KsirModule,
    material: &MaterialNode,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::MaterialValidity;
    let evidence = |status: HarmonyStatus, require_runtime_check: bool| HarmonyEvidence {
        check,
        status,
        subject: material.id.0.clone(),
        required_effect: material.effects,
        required_capability: None,
        require_runtime_check,
    };
    if !material.has_valid_structure() {
        return emit(
            evidence(HarmonyStatus::Invalid, false),
            format!(
                "material `{}` lacks typed properties, unique property ids or a declared state",
                material.id.0
            ),
            Some(material.span),
            Some("declare `state` and at least one uniquely named typed `property`".into()),
            module,
            result,
        );
    }
    if !effect_compatible(module.effects, material.effects) {
        return emit(
            evidence(HarmonyStatus::Invalid, false),
            format!(
                "material `{}` requires effects not declared by the module",
                material.id.0
            ),
            Some(material.span),
            None,
            module,
            result,
        );
    }
    let provenance_complete = material.provenance.as_ref().is_some_and(|provenance| {
        !provenance.source.is_empty() && !provenance.description.is_empty()
    });
    if material.provenance.is_some() && !provenance_complete {
        return emit(
            evidence(HarmonyStatus::Invalid, false),
            format!(
                "material `{}` declares incomplete external provenance",
                material.id.0
            ),
            Some(material.span),
            Some("record both the external source and its provenance description".into()),
            module,
            result,
        );
    }
    if material.provenance.is_some() && material.effects == 0 {
        return emit(
            evidence(HarmonyStatus::Invalid, false),
            format!(
                "material `{}` declares an external resource without any effect",
                material.id.0
            ),
            Some(material.span),
            Some("declare the effect required to observe or mutate the external resource".into()),
            module,
            result,
        );
    }
    // §6.4 / §7.5: an effectful external resource needs both provenance and a
    // matching capability; lacking either one cannot be statically proven.
    if material.effects != 0 && material.provenance.is_none() {
        return emit(
            evidence(HarmonyStatus::Undetermined, true),
            format!(
                "material `{}` has external effects but no provenance for the external resource",
                material.id.0
            ),
            Some(material.span),
            Some("declare provenance and a matching capability for the external resource".into()),
            module,
            result,
        );
    }
    if material.effects != 0 && find_capability_for_effect(module, material.effects).is_none() {
        return emit(
            evidence(HarmonyStatus::Undetermined, true),
            format!(
                "material `{}` depends on external effects without a matching capability",
                material.id.0
            ),
            Some(material.span),
            Some("declare a capability covering the material effects".into()),
            module,
            result,
        );
    }
    report(
        evidence(HarmonyStatus::Valid, false),
        None,
        None,
        None,
        module,
        result,
    );
    HarmonyStatus::Valid
}

fn check_symbol(
    module: &KsirModule,
    symbol: &SymbolNode,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::SymbolValidity;
    let source_material = symbol
        .source
        .as_ref()
        .and_then(|source| find_material(module, &source.0));
    let required_effect = source_material.map_or(0, |material| material.effects);
    let evidence = |status: HarmonyStatus, require_runtime_check: bool| HarmonyEvidence {
        check,
        status,
        subject: symbol.id.0.clone(),
        required_effect,
        required_capability: None,
        require_runtime_check,
    };
    if !symbol.has_valid_structure() {
        return emit(
            evidence(HarmonyStatus::Invalid, false),
            format!(
                "symbol `{}` lacks a valid type, unique typed properties or legal property types",
                symbol.id.0
            ),
            Some(symbol.span),
            Some("declare unique property identifiers with LBM-executable types".into()),
            module,
            result,
        );
    }
    if !symbol.representation.is_known() {
        return emit(
            evidence(HarmonyStatus::Undetermined, true),
            format!(
                "symbol `{}` uses unknown representation {:?}; no static mapping rule exists",
                symbol.id.0, symbol.representation
            ),
            Some(symbol.span),
            Some("declare a known RepresentationKind variant".into()),
            module,
            result,
        );
    }
    if let Some(source) = &symbol.source {
        match find_node(module, &source.0) {
            None => {
                return emit(
                    evidence(HarmonyStatus::Invalid, false),
                    format!(
                        "symbol `{}` declares undeclared source `{}`",
                        symbol.id.0, source.0
                    ),
                    Some(symbol.span),
                    Some("point `source` to a declared material node".into()),
                    module,
                    result,
                );
            }
            Some(NodeRef::Material(_)) => {}
            Some(other) => {
                return emit(
                    evidence(HarmonyStatus::Invalid, false),
                    format!(
                        "symbol `{}` source `{}` must refer to a declared material",
                        symbol.id.0,
                        other.id().0
                    ),
                    Some(symbol.span),
                    None,
                    module,
                    result,
                );
            }
        }
    }
    report(
        evidence(HarmonyStatus::Valid, false),
        None,
        None,
        None,
        module,
        result,
    );
    HarmonyStatus::Valid
}

fn check_meaning(
    module: &KsirModule,
    meaning: &MeaningNode,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::MeaningValidity;
    let evidence = |status: HarmonyStatus, require_runtime_check: bool| HarmonyEvidence {
        check,
        status,
        subject: meaning.id.0.clone(),
        required_effect: meaning.evidence_policy.allowed_effects,
        required_capability: None,
        require_runtime_check,
    };
    if meaning.authority == MeaningAuthority::Verified {
        return emit(
            evidence(HarmonyStatus::Invalid, false),
            format!(
                "meaning `{}` declares `Verified` authority; the compiler MUST NOT assign Verified from source text",
                meaning.id.0
            ),
            Some(meaning.span),
            Some("use `Declared`, `Derived` or `Authorized` and record verification evidence separately".into()),
            module,
            result,
        );
    }
    if !meaning.has_valid_structure() {
        return emit(
            evidence(HarmonyStatus::Invalid, false),
            format!(
                "meaning `{}` lacks an intent, scope or explicit condition",
                meaning.id.0
            ),
            Some(meaning.span),
            Some("declare `intent`, `scope` and at least one `condition`".into()),
            module,
            result,
        );
    }
    if find_node(module, &meaning.intent.scope.target.0).is_none() {
        return emit(
            evidence(HarmonyStatus::Invalid, false),
            format!(
                "meaning `{}` intent scope `{}` is not declared",
                meaning.id.0, meaning.intent.scope.target.0
            ),
            Some(meaning.span),
            Some("point `scope` to a declared material, symbol or meaning node".into()),
            module,
            result,
        );
    }
    // §6.6 / H3: `Authorized` asserts an external grant. Natural-language
    // conditions are documentation and never establish traceable authority.
    if meaning.authority.requires_external_grant() {
        let grant = find_capability_for_effect(module, meaning.evidence_policy.allowed_effects)
            .and_then(|index| module.capabilities.get(index as usize));
        let traceable = grant
            .is_some_and(|capability| !capability.id.is_empty() && !capability.resource.is_empty())
            && meaning.evidence_policy.allowed_effects != 0;
        if !traceable {
            return emit(
                evidence(HarmonyStatus::Undetermined, true),
                format!(
                    "meaning `{}` declares `Authorized` authority without a traceable capability grant",
                    meaning.id.0
                ),
                Some(meaning.span),
                Some("declare a capability with an explicit id and target resource covering the meaning effects".into()),
                module,
                result,
            );
        }
    }
    report(
        evidence(
            HarmonyStatus::Valid,
            meaning.evidence_policy.require_runtime_check,
        ),
        None,
        None,
        None,
        module,
        result,
    );
    HarmonyStatus::Valid
}

fn check_material_symbol(
    module: &KsirModule,
    relation: &HarmonyRelation,
    registry: &SemanticTypeRegistry,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::MaterialSymbolConsistency;
    let mut required_effect = 0;
    let evidence =
        |status: HarmonyStatus, effect: u64, require_runtime_check: bool| HarmonyEvidence {
            check,
            status,
            subject: relation.id.0.to_string(),
            required_effect: effect,
            required_capability: None,
            require_runtime_check,
        };
    if !semantic_types_compatible(
        registry,
        &relation.source,
        &relation.target,
        SemanticRelationKind::MaterialSymbol,
    ) {
        return emit(
            evidence(HarmonyStatus::Invalid, 0, false),
            incompatible_type_message(registry, relation, SemanticRelationKind::MaterialSymbol),
            Some(relation.span),
            Some("declare compatible semantic types or an explicit typed relation".into()),
            module,
            result,
        );
    }
    let Some(material) = find_material(module, &relation.source.0) else {
        return emit(
            evidence(HarmonyStatus::Invalid, 0, false),
            format!(
                "material-symbol source `{}` is not declared",
                relation.source.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    };
    required_effect |= material.effects;
    let Some(symbol) = find_symbol(module, &relation.target.0) else {
        return emit(
            evidence(HarmonyStatus::Invalid, required_effect, false),
            format!(
                "material-symbol target `{}` is not declared",
                relation.target.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    };
    if !relation.mapping.declared || relation.mapping.rule.is_empty() {
        return emit(
            evidence(HarmonyStatus::Invalid, required_effect, false),
            format!("relation `{}` has no explicit mapping rule", relation.id.0),
            Some(relation.span),
            Some("add `mapping \"...\";` inside the harmony block".into()),
            module,
            result,
        );
    }
    if !effect_compatible(module.effects, required_effect) {
        return emit(
            evidence(HarmonyStatus::Invalid, required_effect, false),
            format!(
                "material `{}` requires effects not declared by the module",
                material.id.0
            ),
            Some(material.span),
            None,
            module,
            result,
        );
    }
    if let Some(source) = &symbol.source {
        if source != &material.id {
            return emit(
                evidence(HarmonyStatus::Invalid, required_effect, false),
                format!(
                    "symbol `{}` declares source `{}`, conflicting with material `{}`",
                    symbol.id.0, source.0, material.id.0
                ),
                Some(symbol.span),
                None,
                module,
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
            evidence(HarmonyStatus::Invalid, required_effect, false),
            format!(
                "representation {:?} cannot map from material `{}`",
                symbol.representation, material.id.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    }
    // §7.5 / §11.3.5: descriptive mapping text never discharges external facts.
    // An effectful or provenance-bearing material always stays Undetermined and
    // names the capability required for the runtime check.
    if material.declares_external_resource() {
        let capability = find_capability_for_effect(module, required_effect);
        let message = if capability.is_none() && required_effect != 0 {
            format!(
                "material `{}` depends on external effects with no matching capability; representation cannot be statically proven",
                material.id.0
            )
        } else {
            format!(
                "material `{}` depends on external facts; its representation requires runtime verification",
                material.id.0
            )
        };
        return emit(
            evidence(HarmonyStatus::Undetermined, required_effect, true),
            message,
            Some(relation.span),
            Some("declare explicit provenance and a matching capability, then supply runtime evidence".into()),
            module,
            result,
        );
    }
    report(
        evidence(HarmonyStatus::Valid, required_effect, false),
        None,
        None,
        None,
        module,
        result,
    );
    HarmonyStatus::Valid
}

fn check_symbol_meaning(
    module: &KsirModule,
    relation: &HarmonyRelation,
    registry: &SemanticTypeRegistry,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::SymbolMeaningConsistency;
    let evidence =
        |status: HarmonyStatus, effect: u64, require_runtime_check: bool| HarmonyEvidence {
            check,
            status,
            subject: relation.id.0.to_string(),
            required_effect: effect,
            required_capability: None,
            require_runtime_check,
        };
    if !semantic_types_compatible(
        registry,
        &relation.source,
        &relation.target,
        SemanticRelationKind::SymbolMeaning,
    ) {
        return emit(
            evidence(HarmonyStatus::Invalid, 0, false),
            incompatible_type_message(registry, relation, SemanticRelationKind::SymbolMeaning),
            Some(relation.span),
            Some("declare compatible semantic types or an explicit typed relation".into()),
            module,
            result,
        );
    }
    let Some(symbol) = find_symbol(module, &relation.source.0) else {
        return emit(
            evidence(HarmonyStatus::Invalid, 0, false),
            format!(
                "symbol-meaning source `{}` is not declared",
                relation.source.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    };
    let Some(meaning) = find_meaning(module, &relation.target.0) else {
        return emit(
            evidence(HarmonyStatus::Invalid, 0, false),
            format!(
                "symbol-meaning target `{}` is not declared",
                relation.target.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    };
    if !relation.mapping.declared
        || relation.mapping.rule.is_empty()
        || meaning.conditions.is_empty()
    {
        return emit(
            evidence(
                HarmonyStatus::Invalid,
                meaning.evidence_policy.allowed_effects,
                false,
            ),
            format!(
                "meaning `{}` has no checkable assignment condition for symbol `{}`",
                meaning.id.0, symbol.id.0
            ),
            Some(relation.span),
            Some("declare `condition \"...\";` in the harmony and meaning blocks".into()),
            module,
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
            evidence(
                HarmonyStatus::Invalid,
                meaning.evidence_policy.allowed_effects,
                false,
            ),
            format!(
                "meaning `{}` scope `{}` does not cover symbol `{}`",
                meaning.id.0, meaning.intent.scope.target.0, symbol.id.0
            ),
            Some(meaning.span),
            None,
            module,
            result,
        );
    }
    let source_material = symbol
        .source
        .as_ref()
        .and_then(|source| find_material(module, &source.0));
    let required_effect = meaning.evidence_policy.allowed_effects
        | source_material.map_or(0, |material| material.effects);
    if !effect_compatible(module.effects, required_effect) {
        return emit(
            evidence(HarmonyStatus::Invalid, required_effect, false),
            format!(
                "symbol `{}` / meaning `{}` require effects not declared by the module",
                symbol.id.0, meaning.id.0
            ),
            Some(meaning.span),
            None,
            module,
            result,
        );
    }
    // AI-derived or declared meaning is never authorization for side effects.
    if (meaning.authority == MeaningAuthority::Declared
        || meaning.authority == MeaningAuthority::Derived)
        && meaning.evidence_policy.allowed_effects != 0
    {
        return emit(
            evidence(HarmonyStatus::Undetermined, required_effect, true),
            format!(
                "meaning `{}` has {} authority but requests effects; an explicit capability grant is required",
                meaning.id.0,
                meaning.authority.as_str()
            ),
            Some(meaning.span),
            Some("declare an explicit capability and host authorization".into()),
            module,
            result,
        );
    }
    // §7.5: natural-language `conditions` and `mapping.rule` are documentation,
    // never static proofs of effectful or external-resource assignments.
    let depends_on_external_facts = required_effect != 0
        || meaning.evidence_policy.require_runtime_check
        || source_material.is_some_and(|material| material.declares_external_resource());
    if depends_on_external_facts {
        return emit(
            evidence(HarmonyStatus::Undetermined, required_effect, true),
            format!(
                "meaning `{}` assignment to symbol `{}` depends on external facts; condition text is not a static proof",
                meaning.id.0, symbol.id.0
            ),
            Some(relation.span),
            Some("supply a matching capability and a runtime check strategy".into()),
            module,
            result,
        );
    }
    report(
        evidence(HarmonyStatus::Valid, required_effect, false),
        None,
        None,
        None,
        module,
        result,
    );
    HarmonyStatus::Valid
}

/// Outcome of evaluating declared meaning conditions against a material state.
enum StateCheck {
    Satisfied,
    Conflict(String),
    Ambiguous(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StatePredicate {
    Equals(String),
    NotEquals(String),
    /// The condition explicitly mentions state but has no parseable predicate.
    MentionsState,
    /// No state predicate; descriptive documentation only.
    None,
}

fn parse_state_predicate(condition: &MeaningCondition) -> StatePredicate {
    let text = condition.description.trim();
    let lower = text.to_ascii_lowercase();
    let keyword = if lower.contains("state") {
        "state"
    } else if lower.contains("状态") {
        "状态"
    } else {
        return StatePredicate::None;
    };
    let Some(position) = lower.find(keyword) else {
        return StatePredicate::None;
    };
    let mut rest = text[position + keyword.len()..].trim_start();
    let mut negated = false;
    let mut explicit_predicate = false;
    if let Some(after) = rest.strip_prefix("!=") {
        negated = true;
        explicit_predicate = true;
        rest = after.trim_start();
    } else if let Some(after) = rest.strip_prefix("==").or_else(|| rest.strip_prefix('=')) {
        explicit_predicate = true;
        rest = after.trim_start();
    } else if let Some(after) = rest.strip_prefix(':') {
        explicit_predicate = true;
        rest = after.trim_start();
    }
    for prefix in [
        "is not ",
        "must not be ",
        "should not be ",
        "不是",
        "is ",
        "must be ",
        "should be ",
        "equals ",
        "be ",
        "是",
        "为",
        "not ",
    ] {
        if rest
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        {
            negated |= prefix.contains("not") || prefix == "不是";
            explicit_predicate = true;
            rest = rest[prefix.len()..].trim_start();
            break;
        }
    }
    let state: String = rest
        .chars()
        .take_while(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
        .collect();
    // Descriptive prose mentioning `state` is not a static proof of a state
    // predicate; fail closed to an undecidable condition instead of guessing.
    if !explicit_predicate || state.is_empty() {
        return StatePredicate::MentionsState;
    }
    if negated {
        StatePredicate::NotEquals(state)
    } else {
        StatePredicate::Equals(state)
    }
}

fn check_state_conditions(material: &MaterialNode, meaning: &MeaningNode) -> StateCheck {
    let mut ambiguous: Option<String> = None;
    for condition in &meaning.conditions {
        match parse_state_predicate(condition) {
            StatePredicate::Equals(expected) => match &material.state {
                MaterialState::Declared(actual) if actual == &expected => {}
                MaterialState::Declared(actual) => {
                    return StateCheck::Conflict(format!(
                        "meaning `{}` requires state `{}` but material `{}` is in state `{}`",
                        meaning.id.0, expected, material.id.0, actual
                    ));
                }
                MaterialState::Undeclared => {
                    return StateCheck::Conflict(format!(
                        "meaning `{}` requires state `{}` but material `{}` has no declared state",
                        meaning.id.0, expected, material.id.0
                    ));
                }
            },
            StatePredicate::NotEquals(forbidden) => {
                if matches!(&material.state, MaterialState::Declared(actual) if actual == &forbidden)
                {
                    return StateCheck::Conflict(format!(
                        "meaning `{}` forbids state `{}` which material `{}` currently declares",
                        meaning.id.0, forbidden, material.id.0
                    ));
                }
            }
            StatePredicate::MentionsState => {
                ambiguous.get_or_insert_with(|| {
                    format!(
                        "meaning `{}` condition `{}` mentions state without a statically checkable predicate",
                        meaning.id.0, condition.description
                    )
                });
            }
            StatePredicate::None => {}
        }
    }
    match ambiguous {
        Some(message) => StateCheck::Ambiguous(message),
        None => StateCheck::Satisfied,
    }
}

fn check_material_meaning(
    module: &KsirModule,
    relation: &HarmonyRelation,
    registry: &SemanticTypeRegistry,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::MaterialMeaningConsistency;
    let evidence =
        |status: HarmonyStatus, effect: u64, require_runtime_check: bool| HarmonyEvidence {
            check,
            status,
            subject: relation.id.0.to_string(),
            required_effect: effect,
            required_capability: None,
            require_runtime_check,
        };
    if !semantic_types_compatible(
        registry,
        &relation.source,
        &relation.target,
        SemanticRelationKind::MaterialMeaning,
    ) {
        return emit(
            evidence(HarmonyStatus::Invalid, 0, false),
            incompatible_type_message(registry, relation, SemanticRelationKind::MaterialMeaning),
            Some(relation.span),
            Some("declare compatible semantic types or an explicit typed relation".into()),
            module,
            result,
        );
    }
    let Some(material) = find_material(module, &relation.source.0) else {
        return emit(
            evidence(HarmonyStatus::Invalid, 0, false),
            format!(
                "material-meaning source `{}` is not declared",
                relation.source.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    };
    let Some(meaning) = find_meaning(module, &relation.target.0) else {
        return emit(
            evidence(HarmonyStatus::Invalid, material.effects, false),
            format!(
                "material-meaning target `{}` is not declared",
                relation.target.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    };
    if meaning.intent.scope.target != material.id {
        return emit(
            evidence(HarmonyStatus::Invalid, material.effects, false),
            format!(
                "meaning `{}` scope `{}` does not apply to material `{}`",
                meaning.id.0, meaning.intent.scope.target.0, material.id.0
            ),
            Some(meaning.span),
            None,
            module,
            result,
        );
    }
    if !effect_compatible(module.effects, material.effects) {
        return emit(
            evidence(HarmonyStatus::Invalid, material.effects, false),
            format!(
                "material `{}` requires effects not declared by the module",
                material.id.0
            ),
            Some(material.span),
            None,
            module,
            result,
        );
    }
    if !effect_compatible(material.effects, meaning.evidence_policy.allowed_effects) {
        return emit(
            evidence(
                HarmonyStatus::Invalid,
                meaning.evidence_policy.allowed_effects,
                false,
            ),
            format!(
                "meaning `{}` requires effects outside material `{}` declaration",
                meaning.id.0, material.id.0
            ),
            Some(meaning.span),
            None,
            module,
            result,
        );
    }
    // §7.3 H6 / §13.2 T4: check declared conditions against material state.
    let required_effect = material.effects | meaning.evidence_policy.allowed_effects;
    match check_state_conditions(material, meaning) {
        StateCheck::Conflict(message) => {
            return emit(
                evidence(HarmonyStatus::Invalid, required_effect, false),
                message,
                Some(material.span),
                Some("align the meaning conditions with the declared material state".into()),
                module,
                result,
            );
        }
        StateCheck::Ambiguous(message) => {
            // Descriptive conditions in a purely static module carry no external
            // facts; once effects/provenance are involved they cannot be proven.
            if material.declares_external_resource()
                || meaning.evidence_policy.allowed_effects != 0
                || meaning.evidence_policy.require_runtime_check
            {
                return emit(
                    evidence(HarmonyStatus::Undetermined, required_effect, true),
                    message,
                    Some(material.span),
                    Some("state a statically checkable `state = <Name>` condition or provide runtime evidence".into()),
                    module,
                    result,
                );
            }
        }
        StateCheck::Satisfied => {}
    }
    let required_capability = find_capability_for_effect(module, required_effect);
    let depends_on_external_facts = material.declares_external_resource()
        || meaning.evidence_policy.allowed_effects != 0
        || meaning.evidence_policy.require_runtime_check;
    if depends_on_external_facts {
        let message = if required_effect != 0 && required_capability.is_none() {
            format!(
                "meaning `{}` depends on external facts; no explicit runtime capability was declared",
                meaning.id.0
            )
        } else {
            format!(
                "meaning `{}` depends on external facts of material `{}`; runtime verification is required",
                meaning.id.0, material.id.0
            )
        };
        return emit(
            evidence(HarmonyStatus::Undetermined, required_effect, true),
            message,
            Some(meaning.span),
            Some("declare a matching capability grant or keep the module pure".into()),
            module,
            result,
        );
    }
    report(
        evidence(HarmonyStatus::Valid, required_effect, false),
        None,
        None,
        None,
        module,
        result,
    );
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

fn relation_connects(relation: &HarmonyRelation, left: &NodeId, right: &NodeId) -> bool {
    (&relation.source == left && &relation.target == right)
        || (&relation.source == right && &relation.target == left)
}

fn check_global(
    module: &KsirModule,
    registry: &SemanticTypeRegistry,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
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
                module,
                result,
            );
        }
    }
    // §6.7 / §7.3 H7: CrossSource relations participate in global harmony and
    // are checked for endpoint existence, declared mapping and combination
    // constraint consistency.
    for relation in relations_of(module, HarmonyRelationKind::CrossSource) {
        let cross_status = check_cross_source(module, relation, registry, result);
        status = merge_status(status, cross_status);
    }
    for constraint in &module.constraints {
        let constraint_status = check_constraint(module, constraint, result);
        if constraint_status != HarmonyStatus::Valid {
            status = merge_status(status, constraint_status);
        }
    }
    if status == HarmonyStatus::Valid {
        report(
            HarmonyEvidence {
                check,
                status: HarmonyStatus::Valid,
                subject: "module".into(),
                required_effect: module.effects,
                required_capability: None,
                require_runtime_check: false,
            },
            None,
            None,
            None,
            module,
            result,
        );
    }
    status
}

fn check_cross_source(
    module: &KsirModule,
    relation: &HarmonyRelation,
    registry: &SemanticTypeRegistry,
    result: &mut HarmonyResult,
) -> HarmonyStatus {
    let check = HarmonyCheck::GlobalHarmonyConsistency;
    let evidence =
        |status: HarmonyStatus, effect: u64, require_runtime_check: bool| HarmonyEvidence {
            check,
            status,
            subject: relation.id.0.to_string(),
            required_effect: effect,
            required_capability: None,
            require_runtime_check,
        };
    let Some(source) = find_node(module, &relation.source.0) else {
        return emit(
            evidence(HarmonyStatus::Invalid, 0, false),
            format!(
                "cross-source endpoint `{}` is not declared",
                relation.source.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    };
    let Some(target) = find_node(module, &relation.target.0) else {
        return emit(
            evidence(HarmonyStatus::Invalid, source.effects(), false),
            format!(
                "cross-source endpoint `{}` is not declared",
                relation.target.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    };
    if !semantic_types_compatible(
        registry,
        &relation.source,
        &relation.target,
        SemanticRelationKind::CrossSource,
    ) {
        return emit(
            evidence(HarmonyStatus::Invalid, 0, false),
            incompatible_type_message(registry, relation, SemanticRelationKind::CrossSource),
            Some(relation.span),
            Some(
                "declare an explicit typed relation or a derivation chain across the domains"
                    .into(),
            ),
            module,
            result,
        );
    }
    if !relation.mapping.declared || relation.mapping.rule.is_empty() {
        return emit(
            evidence(
                HarmonyStatus::Invalid,
                source.effects() | target.effects(),
                false,
            ),
            format!(
                "cross-source relation `{}` has no explicit mapping rule",
                relation.id.0
            ),
            Some(relation.span),
            Some(
                "declare an explicit `mapping` or `condition` for the cross-source relation".into(),
            ),
            module,
            result,
        );
    }
    // Combination check: a cross-source relation cannot override or contradict
    // an already-invalid pairwise relation over the same endpoints.
    let conflicting_relation = module.relations.iter().find(|other| {
        other.kind != HarmonyRelationKind::CrossSource
            && relation_connects(other, &relation.source, &relation.target)
            && (!other.mapping.declared
                || result
                    .relation_statuses
                    .iter()
                    .any(|(id, status)| id == &other.id && *status == HarmonyStatus::Invalid))
    });
    if let Some(other) = conflicting_relation {
        return emit(
            evidence(
                HarmonyStatus::Invalid,
                source.effects() | target.effects(),
                false,
            ),
            format!(
                "cross-source relation `{}` conflicts with pairwise relation `{}`",
                relation.id.0, other.id.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    }
    let mut attached_constraints: Vec<&HarmonyConstraint> = Vec::new();
    for id in &relation.constraints {
        let Some(constraint) = find_constraint(module, id) else {
            return emit(
                evidence(
                    HarmonyStatus::Invalid,
                    source.effects() | target.effects(),
                    false,
                ),
                format!(
                    "cross-source relation `{}` references undeclared constraint `{}`",
                    relation.id.0, id.0
                ),
                Some(relation.span),
                None,
                module,
                result,
            );
        };
        attached_constraints.push(constraint);
    }
    for constraint in module.constraints.iter().filter(|constraint| {
        constraint.subject == relation.source || constraint.subject == relation.target
    }) {
        if !attached_constraints
            .iter()
            .any(|candidate| candidate.id == constraint.id)
        {
            attached_constraints.push(constraint);
        }
    }
    let mut required_effect = source.effects() | target.effects();
    for constraint in &attached_constraints {
        required_effect |= constraint.required_effect;
        if !constraint.mandatory {
            continue;
        }
        if !effect_compatible(module.effects, constraint.required_effect) {
            return emit(
                evidence(HarmonyStatus::Invalid, required_effect, false),
                format!(
                    "constraint `{}` attached to cross-source relation `{}` conflicts with module effects",
                    constraint.id.0, relation.id.0
                ),
                Some(constraint.span),
                None,
                module,
                result,
            );
        }
        if let Some(index) = constraint.required_capability {
            let covered = module
                .capabilities
                .get(index as usize)
                .and_then(|capability| effect_for_operation(&capability.operation))
                .is_some_and(|bits| effect_compatible(bits, constraint.required_effect));
            if !covered {
                return emit(
                    evidence(HarmonyStatus::Invalid, required_effect, false),
                    format!(
                        "constraint `{}` on cross-source relation `{}` has a conflicting capability {index}",
                        constraint.id.0, relation.id.0
                    ),
                    Some(constraint.span),
                    None,
                    module,
                    result,
                );
            }
        }
    }
    if !effect_compatible(module.effects, required_effect) {
        return emit(
            evidence(HarmonyStatus::Invalid, required_effect, false),
            format!(
                "cross-source relation `{}` combines effects not declared by the module",
                relation.id.0
            ),
            Some(relation.span),
            None,
            module,
            result,
        );
    }
    // External facts in a combined relation stay Undetermined; the evidence
    // names the capability required for the runtime check (§7.5).
    if source.needs_runtime_observation()
        || target.needs_runtime_observation()
        || required_effect != 0
    {
        return emit(
            evidence(HarmonyStatus::Undetermined, required_effect, true),
            format!(
                "cross-source relation `{}` combines external facts that cannot be statically proven",
                relation.id.0
            ),
            Some(relation.span),
            Some("declare matching capabilities and supply runtime check evidence".into()),
            module,
            result,
        );
    }
    report(
        evidence(HarmonyStatus::Valid, required_effect, false),
        None,
        None,
        None,
        module,
        result,
    );
    HarmonyStatus::Valid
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
    let evidence = |status: HarmonyStatus, require_runtime_check: bool| HarmonyEvidence {
        check,
        status,
        subject: constraint.id.0.to_string(),
        required_effect: constraint.required_effect,
        required_capability: constraint.required_capability,
        require_runtime_check,
    };
    if !effect_compatible(module.effects, constraint.required_effect) {
        return emit(
            evidence(HarmonyStatus::Invalid, false),
            format!(
                "constraint `{}` requires effects not declared by the module",
                constraint.id.0
            ),
            Some(constraint.span),
            None,
            module,
            result,
        );
    }
    if let Some(index) = constraint.required_capability {
        let Some(capability) = module.capabilities.get(index as usize) else {
            return emit(
                evidence(HarmonyStatus::Invalid, false),
                format!(
                    "constraint `{}` references undeclared capability {index}",
                    constraint.id.0
                ),
                Some(constraint.span),
                None,
                module,
                result,
            );
        };
        let Some(operation_effect) = effect_for_operation(&capability.operation) else {
            return emit(
                evidence(HarmonyStatus::Invalid, false),
                format!("unknown capability operation `{}`", capability.operation),
                Some(constraint.span),
                None,
                module,
                result,
            );
        };
        if !effect_compatible(operation_effect, constraint.required_effect) {
            return emit(
                evidence(HarmonyStatus::Invalid, false),
                format!("capability {index} does not cover required effects"),
                Some(constraint.span),
                None,
                module,
                result,
            );
        }
    }
    // §7.5 / §11.3.5: a natural-language `condition` is documentation only and
    // never proves an external fact. Mandatory effectful constraints remain
    // Undetermined, carrying the capability index needed for runtime checking.
    if constraint.required_effect != 0 {
        return emit(
            evidence(HarmonyStatus::Undetermined, true),
            format!(
                "constraint `{}` depends on external facts without a static proof",
                constraint.id.0
            ),
            Some(constraint.span),
            Some("attach an explicit capability and runtime check evidence".into()),
            module,
            result,
        );
    }
    report(
        evidence(HarmonyStatus::Valid, false),
        None,
        None,
        None,
        module,
        result,
    );
    HarmonyStatus::Valid
}
