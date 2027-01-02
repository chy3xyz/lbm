#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! KSIR to BSIR lowering (ARCH-003 §8).
//!
//! Lowering translates semantic graph structures into executable, verifiable
//! LBM 0.1 BSIR. Unsupported semantics are rejected explicitly and never
//! silently downgraded into plain data or comments.

mod sc;
mod ssa;

pub use sc::STAGE_A_REJECTION;

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_harmony::{HarmonyCheck, HarmonyResult, HarmonyStatus};
use knot_ksir::{
    CapabilitySpec, KsirBinaryOp, KsirExpr, KsirFunction, KsirModule, KsirStmt, ksir_hash,
};
use knot_types::{PrimitiveType, Type};
use lbm_capability::{grant_covers, is_supported_operation, operation_effect};
use lbm_core::{ABI_VERSION, EffectSet, Hash256, ModuleVersion};
use lbm_hash::{schema_hash, sha256};
use lbm_ir::{
    CapabilityGrant, CapabilityTable, EffectTable, IntentContract, Module, ModuleHeader, ModuleId,
    ResourceBudget,
};
use lbm_types::{TypeDefinition, TypeKind, TypeTable};

/// Target protocol version of lowering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetVersion {
    /// LBM 0.1 / Magic LBM0 / ABI 1.
    Lbm01,
    /// LBM 0.2 Semantic Contract / Magic LBM02SC\\0 / ABI 2 (ADR-034 Stage A).
    Lbm02Sc,
}

impl TargetVersion {
    /// Numeric ABI version of this target.
    pub const fn abi(self) -> u16 {
        match self {
            Self::Lbm01 => ABI_VERSION,
            Self::Lbm02Sc => sc::SC_ABI_VERSION,
        }
    }
}

/// Mapping from KnotLang type names to LBM type ids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeMap {
    /// Canonical type name to LBM `TypeId` (raw u32).
    pub entries: HashMap<String, u32>,
}

/// Capability policy imposed by the host (ARCH-003 §9.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilityPolicy {
    /// Allowed capability operation names (legacy operation-name policy).
    pub allowed_operations: Vec<String>,
    /// Host-side grants that must cover every declared module capability.
    ///
    /// When non-empty, delegation is checked with `lbm_capability::grant_covers`
    /// and `allowed_operations` is not consulted. When empty, the legacy
    /// `allowed_operations` check applies so existing callers keep working.
    pub grants: Vec<CapabilityGrant>,
}

/// Ceilings imposed by the host on module resource budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourcePolicy {
    /// Maximum fuel limit a module may declare.
    pub max_fuel: u64,
    /// Maximum memory limit a module may declare.
    pub max_memory: u64,
    /// Maximum input size a module may declare.
    pub max_input: u64,
    /// Maximum capability call budget a module may declare.
    pub max_capcalls: u32,
}

impl Default for ResourcePolicy {
    fn default() -> Self {
        Self {
            max_fuel: 1_000_000,
            max_memory: 1 << 20,
            max_input: 1 << 20,
            max_capcalls: 16,
        }
    }
}

/// Context controlling one KSIR → BSIR lowering pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweringContext {
    /// Target protocol version.
    pub target: TargetVersion,
    /// Type mapping table (filled deterministically by lowering).
    pub type_map: TypeMap,
    /// Host capability policy.
    pub capability_policy: CapabilityPolicy,
    /// Host resource policy.
    pub resource_policy: ResourcePolicy,
    /// Canonical semantic contract hash of an ABI 2 lowering, when applicable.
    pub semantic_contract_hash: Option<lbm_sc_core::ScHash>,
}

impl Default for LoweringContext {
    fn default() -> Self {
        Self {
            target: TargetVersion::Lbm01,
            type_map: TypeMap::default(),
            capability_policy: CapabilityPolicy::default(),
            resource_policy: ResourcePolicy::default(),
            semantic_contract_hash: None,
        }
    }
}

/// One semantic node's traceable correspondence in the BSIR module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemanticMapping {
    /// KSIR node, constraint or relation identity.
    pub ksir_node: String,
    /// How it is represented in BSIR or non-executable metadata.
    pub lbm_representation: String,
    /// Whether the mapping is executable.
    pub executable: bool,
}

/// Semantic fidelity metadata attached to every lowering result (§8.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweringMetadata {
    /// SHA-256 of the KnotLang source text.
    pub source_module_hash: Hash256,
    /// SHA-256 of the canonical KSIR bytes.
    pub ksir_hash: Hash256,
    /// Target LBM ABI version.
    pub target_abi: u16,
    /// Explicit mapping of every important KSIR node and constraint.
    pub semantic_mapping: Vec<SemanticMapping>,
    /// Semantic constraints that LBM 0.1 cannot preserve executably (§8.5).
    pub dropped_semantics: Vec<String>,
    /// Canonical semantic contract hash of an ABI 2 lowering, when applicable.
    pub semantic_contract_hash: Option<lbm_sc_core::ScHash>,
}

/// Result of a successful lowering pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweringResult {
    /// BSIR module ready for LBM encoding and independent verification.
    pub module: Module,
    /// Semantic fidelity metadata.
    pub metadata: LoweringMetadata,
}

/// Failure of a lowering pass, carrying every lowering diagnostic
/// (`K801` for KSIR/BSIR mismatches, `K1001` for uncovered capabilities).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweringError {
    /// Structured diagnostics explaining each refusal.
    pub diagnostics: Vec<Diagnostic>,
}

impl fmt::Display for LoweringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "lowering rejected with {} diagnostic(s)",
            self.diagnostics.len()
        )?;
        for diagnostic in &self.diagnostics {
            write!(f, "\n  - {diagnostic}")?;
        }
        Ok(())
    }
}

impl std::error::Error for LoweringError {}

/// Lower `ksir` under `context`, refusing unsupported semantics (§8.2–§8.4).
pub fn lower_ksir(
    ksir: &KsirModule,
    harmony: &HarmonyResult,
    context: &LoweringContext,
) -> Result<LoweringResult, LoweringError> {
    let mut diagnostics = Vec::new();
    let reject = |message: String, span: Option<Span>| {
        Diagnostic::error(DiagnosticCode::K801, message, span)
    };

    // Rule 7: target ABI support and strict effect bitset decoding.
    if ksir.header.target_abi != ABI_VERSION || context.target.abi() != ABI_VERSION {
        diagnostics.push(reject(
            "target LBM ABI does not support the requested structure".into(),
            None,
        ));
        // ADR-034: structured Stage A expressions must be refused with K301 on
        // the ABI 1 path, never downgraded to bytes or dropped.
        for function in &ksir.functions {
            for stmt in &function.body {
                reject_stage_a_stmts(stmt, &mut diagnostics);
            }
        }
    }
    let module_effects = match EffectSet::from_bits(ksir.effects) {
        Some(effects) => effects,
        None => {
            diagnostics.push(reject(
                format!(
                    "module declares unknown effect bits 0x{:x}; refusing to degrade to PURE",
                    ksir.effects
                ),
                None,
            ));
            EffectSet::PURE
        }
    };

    // §8.2: re-verify the supplied harmony evidence against the KSIR itself.
    validate_harmony(ksir, harmony, module_effects, &mut diagnostics, &reject);

    // Rules 2 & 7: capability vocabulary, host policy and meaning authorization.
    validate_capabilities(ksir, context, module_effects, &mut diagnostics, &reject);

    // Rule 6: runtime checks must be backed by an effect-matching capability.
    validate_runtime_checks(ksir, harmony, module_effects, &mut diagnostics, &reject);

    // Rule 5: budget bounds and a conservative static fuel lower bound.
    validate_budget(ksir, context, &mut diagnostics, &reject);

    // Rules 3 & 4: executable types, call graph, and propagated effects.
    for function in &ksir.functions {
        for param in &function.params {
            if !param.ty.is_lbm_executable() {
                diagnostics.push(reject(
                    format!(
                        "type {} of parameter `{}` cannot be mapped safely",
                        param.ty.display(),
                        param.name
                    ),
                    Some(function.span),
                ));
            }
        }
        for ty in &function.returns {
            if !ty.is_lbm_executable() {
                diagnostics.push(reject(
                    format!("return type {} cannot be mapped safely", ty.display()),
                    Some(function.span),
                ));
            }
        }
        check_stmt_types(&function.body, &mut diagnostics);
    }
    let effective_effects =
        compute_effective_effects(ksir, module_effects, &mut diagnostics, &reject);

    if !diagnostics.is_empty() {
        return Err(LoweringError { diagnostics });
    }

    let mut types = TypeTable::new();
    let mut type_map = context.type_map.clone();
    for ty in [
        Type::unit(),
        Type::bool(),
        Type::u64(),
        Type::Primitive(PrimitiveType::Bytes),
        Type::Hash256,
    ] {
        let id = types.push(TypeDefinition::new(lbm_type_kind(&ty)));
        type_map.entries.insert(ty.display(), id.0);
    }

    let mut semantic_mapping = Vec::new();
    let mut dropped_semantics = Vec::new();
    map_three_source_nodes(
        ksir,
        &mut types,
        &mut semantic_mapping,
        &mut dropped_semantics,
    );

    // §9.3 / §11.3.3–4: authorization_source is traceable evidence only; it is
    // never executable and never widens the declared capability.
    for capability in &ksir.capabilities {
        if !capability.authorization_source.is_empty() {
            semantic_mapping.push(SemanticMapping {
                ksir_node: capability.id.clone(),
                lbm_representation: format!(
                    "authorization_source={}",
                    capability.authorization_source
                ),
                executable: false,
            });
            dropped_semantics.push(format!(
                "capability `{}`: authorization_source `{}` is evidence only and does not expand authority",
                capability.id, capability.authorization_source
            ));
        }
    }

    let capabilities = CapabilityTable {
        entries: ksir.capabilities.iter().map(module_grant).collect(),
    };
    let goals: Vec<String> = ksir
        .meanings
        .iter()
        .map(|meaning| meaning.intent.goal.description.clone())
        .collect();
    let policy_hash = if context.capability_policy.grants.is_empty() {
        None
    } else {
        Some(host_grants_hash(&context.capability_policy.grants))
    };
    let intent = IntentContract {
        intent_id: ksir.header.module_id.clone(),
        goal: goals.join("; "),
        input_contract: "declared function parameters".into(),
        output_contract: "declared function return values".into(),
        policy_hash,
    };

    // §8.3 / §9.4: LBM 0.1 enters at `FunctionId(0)`. When `main` is declared,
    // lower it first so helper functions may precede it in source order; all
    // other functions keep their deterministic source order and call ids.
    let ordered_functions = entry_first_functions(&ksir.functions);
    let mut functions = Vec::new();
    for (index, function) in ordered_functions.iter().enumerate() {
        match ssa::lower_function(
            function,
            index as u32,
            &ordered_functions,
            &type_map,
            &capabilities,
            &effective_effects,
            &mut diagnostics,
        ) {
            Ok(lowered) => functions.push(lowered),
            Err(mut errors) => diagnostics.append(&mut errors),
        }
    }
    if !diagnostics.is_empty() {
        return Err(LoweringError { diagnostics });
    }

    let module = Module {
        header: ModuleHeader {
            version: ModuleVersion::CURRENT,
            abi_version: ABI_VERSION,
            module_id: ModuleId::new(&ksir.header.module_id),
            schema_hash: schema_hash(),
        },
        intent,
        types,
        functions,
        effects: EffectTable {
            declared: module_effects,
        },
        capabilities,
        resources: ResourceBudget {
            fuel_limit: ksir.budget.fuel,
            memory_limit: ksir.budget.memory,
            timeout_ms: ksir.budget.timeout,
            input_limit: ksir.budget.input,
            output_limit: ksir.budget.output,
            capability_call_limit: ksir.budget.capcalls,
        },
    };

    let metadata = LoweringMetadata {
        source_module_hash: parse_hex_hash(&ksir.header.source_hash),
        ksir_hash: Hash256(ksir_hash(ksir)),
        target_abi: ABI_VERSION,
        semantic_mapping,
        dropped_semantics,
        semantic_contract_hash: context.semantic_contract_hash,
    };

    Ok(LoweringResult { module, metadata })
}

/// ADR-034: emit one `K301` diagnostic per Stage A expression encountered on
/// the ABI 1 path, naming ADR-034 and `--target lbm02-sc`.
fn reject_stage_a_stmts(stmt: &KsirStmt, diagnostics: &mut Vec<Diagnostic>) {
    match stmt {
        KsirStmt::Let { value, .. } => reject_stage_a_expr(value, diagnostics),
        KsirStmt::Return { value, .. } => {
            if let Some(expr) = value {
                reject_stage_a_expr(expr, diagnostics);
            }
        }
        KsirStmt::If {
            condition,
            then_body,
            else_body,
            ..
        } => {
            reject_stage_a_expr(condition, diagnostics);
            for inner in then_body.iter().chain(else_body.iter()) {
                reject_stage_a_stmts(inner, diagnostics);
            }
        }
    }
}

fn reject_stage_a_expr(expr: &KsirExpr, diagnostics: &mut Vec<Diagnostic>) {
    if sc::is_adr038_expr(expr) {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::K301,
            sc::ADR_038_REJECTION,
            Some(expr.span()),
        ));
    } else if sc::is_stage_a_expr(expr) {
        diagnostics.push(sc::reject_stage_a(
            "structured expression",
            Some(expr.span()),
        ));
    }
    match expr {
        KsirExpr::StructPack(_, fields, _, _) => {
            for (_, field) in fields {
                reject_stage_a_expr(field, diagnostics);
            }
        }
        KsirExpr::StructGet(inner, _, _, _)
        | KsirExpr::EnumCase(inner, _, _)
        | KsirExpr::TupleGet(inner, _, _, _)
        | KsirExpr::Hash(inner, _, _) => reject_stage_a_expr(inner, diagnostics),
        KsirExpr::EnumMake(_, _, payload, _, _) => {
            if let Some(payload) = payload {
                reject_stage_a_expr(payload, diagnostics);
            }
        }
        KsirExpr::EnumPayload(inner, _, _, _, _) | KsirExpr::Unary { expr: inner, .. } => {
            reject_stage_a_expr(inner, diagnostics)
        }
        KsirExpr::TuplePack(items, _, _) | KsirExpr::ArrayNew(items, _, _) => {
            for item in items {
                reject_stage_a_expr(item, diagnostics);
            }
        }
        KsirExpr::ArrayGet(items, index, _, _) => {
            reject_stage_a_expr(items, diagnostics);
            reject_stage_a_expr(index, diagnostics);
        }
        KsirExpr::ArraySet(items, index, value, _, _) => {
            reject_stage_a_expr(items, diagnostics);
            reject_stage_a_expr(index, diagnostics);
            reject_stage_a_expr(value, diagnostics);
        }
        KsirExpr::Binary { lhs, rhs, .. } | KsirExpr::BitOp { lhs, rhs, .. } => {
            reject_stage_a_expr(lhs, diagnostics);
            reject_stage_a_expr(rhs, diagnostics);
        }
        KsirExpr::CapCall { arg, .. } => reject_stage_a_expr(arg, diagnostics),
        KsirExpr::Call { args, .. } | KsirExpr::BytesBuiltin { args, .. } => {
            for arg in args {
                reject_stage_a_expr(arg, diagnostics);
            }
        }
        KsirExpr::Int(_, _, _)
        | KsirExpr::Bool(_, _, _)
        | KsirExpr::Str(_, _, _)
        | KsirExpr::Bytes(_, _, _)
        | KsirExpr::Var(_, _, _) => {}
    }
}

/// §8.3 / §9.4: place `main` at BSIR `FunctionId(0)` (the LBM 0.1 entry point)
/// while keeping every other function in stable source order. Call targets are
/// resolved against this same order in `ssa`, so internal call ids stay aligned.
fn entry_first_functions(functions: &[KsirFunction]) -> Vec<&KsirFunction> {
    let mut ordered: Vec<&KsirFunction> = functions
        .iter()
        .filter(|function| function.name == "main")
        .collect();
    ordered.extend(functions.iter().filter(|function| function.name != "main"));
    ordered
}

/// §8.2: never trust the incoming `HarmonyResult` blindly. Recompute H1–H7
/// from the KSIR, cross-check every reported status and explicitly audit all
/// mandatory constraints.
fn validate_harmony(
    ksir: &KsirModule,
    harmony: &HarmonyResult,
    module_effects: EffectSet,
    diagnostics: &mut Vec<Diagnostic>,
    reject: &impl Fn(String, Option<Span>) -> Diagnostic,
) {
    let recomputed = knot_harmony::verify(ksir);

    // Rule 1: unresolved mandatory harmony constraints.
    for (check, status) in &harmony.statuses {
        let expected = recomputed
            .statuses
            .iter()
            .find(|(candidate, _)| candidate == check)
            .map(|(_, expected)| *expected);
        if expected != Some(*status) {
            diagnostics.push(reject(
                format!(
                    "harmony status {} ({}) disagrees with KSIR verification ({})",
                    check.as_str(),
                    status.as_str(),
                    expected.map(HarmonyStatus::as_str).unwrap_or("missing")
                ),
                None,
            ));
        }
        if *status != HarmonyStatus::Valid {
            diagnostics.push(reject(
                format!(
                    "unresolved mandatory harmony check {}: {}",
                    check.as_str(),
                    status.as_str()
                ),
                None,
            ));
        }
    }
    if harmony.passed {
        if !recomputed.passed {
            diagnostics.push(reject(
                "harmony.passed is inconsistent with KSIR verification".into(),
                None,
            ));
        }
        for check in HarmonyCheck::ALL {
            if !harmony
                .statuses
                .iter()
                .any(|(candidate, _)| *candidate == check)
            {
                diagnostics.push(reject(
                    format!("harmony evidence omits mandatory check {}", check.as_str()),
                    None,
                ));
            }
        }
    }
    for diagnostic in &harmony.diagnostics {
        diagnostics.push(reject(
            format!("[{}] {}", diagnostic.status.as_str(), diagnostic.message),
            diagnostic.span,
        ));
    }
    for constraint in &ksir.constraints {
        if !constraint.mandatory {
            continue;
        }
        let Some(required) = EffectSet::from_bits(constraint.required_effect) else {
            diagnostics.push(reject(
                format!(
                    "mandatory constraint `{}` declares unknown effect bits 0x{:x}",
                    constraint.id.0, constraint.required_effect
                ),
                Some(constraint.span),
            ));
            continue;
        };
        if !module_effects.contains(required) {
            diagnostics.push(reject(
                format!(
                    "mandatory constraint `{}` requires effects not declared by the module",
                    constraint.id.0
                ),
                Some(constraint.span),
            ));
        }
        if let Some(index) = constraint.required_capability {
            let Some(capability) = ksir.capabilities.get(index as usize) else {
                diagnostics.push(reject(
                    format!(
                        "mandatory constraint `{}` references undeclared capability {index}",
                        constraint.id.0
                    ),
                    Some(constraint.span),
                ));
                continue;
            };
            let covers = is_supported_operation(&capability.operation)
                && operation_effect(&capability.operation).is_some_and(|effect| {
                    if required.is_pure() {
                        effect.is_pure()
                    } else {
                        effect.contains(required)
                    }
                });
            if !covers {
                diagnostics.push(reject(
                    format!(
                        "mandatory constraint `{}` capability {index} does not match required effect",
                        constraint.id.0
                    ),
                    Some(constraint.span),
                ));
            }
        } else if !required.is_pure() && constraint.condition.is_none() {
            diagnostics.push(reject(
                format!(
                    "mandatory constraint `{}` has no capability or runtime check condition",
                    constraint.id.0
                ),
                Some(constraint.span),
            ));
        }
    }
}

/// §8.4 rules 2 & 7: every capability must belong to the LBM 0.1 vocabulary,
/// be permitted by the host policy, and match declared effects; meanings
/// requesting authorization need a matching capability.
fn validate_capabilities(
    ksir: &KsirModule,
    context: &LoweringContext,
    module_effects: EffectSet,
    diagnostics: &mut Vec<Diagnostic>,
    reject: &impl Fn(String, Option<Span>) -> Diagnostic,
) {
    for capability in &ksir.capabilities {
        if !is_supported_operation(&capability.operation) {
            diagnostics.push(reject(
                format!(
                    "capability `{}` requests operation `{}` outside the LBM 0.1 ABI vocabulary",
                    capability.id, capability.operation
                ),
                None,
            ));
            continue;
        }
        match operation_effect(&capability.operation) {
            Some(effect) if module_effects.contains(effect) => {}
            Some(effect) => diagnostics.push(reject(
                format!(
                    "capability `{}` requires effect {effect} not declared by the module",
                    capability.id
                ),
                None,
            )),
            None => diagnostics.push(reject(
                format!(
                    "capability `{}` operation `{}` has no effect classification",
                    capability.id, capability.operation
                ),
                None,
            )),
        }
        // §9.3 / §11.3.3–4: with host grants, delegation can only narrow;
        // authorization_source is evidence and never grants authority itself.
        let host_grants = &context.capability_policy.grants;
        if host_grants.is_empty() {
            if !context.capability_policy.allowed_operations.is_empty()
                && !context
                    .capability_policy
                    .allowed_operations
                    .contains(&capability.operation)
            {
                diagnostics.push(reject(
                    format!(
                        "capability `{}` operation `{}` is not allowed by the host policy",
                        capability.id, capability.operation
                    ),
                    None,
                ));
            }
        } else {
            let declared = module_grant(capability);
            if !host_grants.iter().any(|host| grant_covers(host, &declared)) {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K1001,
                    format!(
                        "capability `{}` ({} on {}) is not covered by any host grant",
                        capability.id, capability.operation, capability.resource
                    ),
                    None,
                ));
            }
        }
    }
    for meaning in &ksir.meanings {
        let Some(required) = EffectSet::from_bits(meaning.evidence_policy.allowed_effects) else {
            diagnostics.push(reject(
                format!(
                    "meaning `{}` declares unknown evidence effect bits 0x{:x}",
                    meaning.id.0, meaning.evidence_policy.allowed_effects
                ),
                Some(meaning.span),
            ));
            continue;
        };
        if !required.is_pure() && !module_effects.contains(required) {
            diagnostics.push(reject(
                format!(
                    "meaning `{}` requires effects not declared by the module",
                    meaning.id.0
                ),
                Some(meaning.span),
            ));
        }
        if !required.is_pure()
            && !ksir.capabilities.iter().any(|capability| {
                is_supported_operation(&capability.operation)
                    && operation_effect(&capability.operation)
                        .is_some_and(|effect| effect.contains(required))
            })
        {
            diagnostics.push(reject(
                format!(
                    "meaning `{}` requires authorization but no matching capability is declared",
                    meaning.id.0
                ),
                Some(meaning.span),
            ));
        }
    }
}

/// Build the BSIR capability grant from the KSIR declaration without widening
/// scope, expiry, quota, delegation policy or revocation identity (§9.3).
fn module_grant(capability: &CapabilitySpec) -> CapabilityGrant {
    CapabilityGrant {
        capability_id: capability.id.clone(),
        resource_id: capability.resource.clone(),
        operation: capability.operation.clone(),
        scope: capability.scope.clone(),
        quota: capability.quota,
        expiry: capability.expiry,
        delegation_policy: capability.delegation_policy,
        revocation_id: capability.revocation_id.clone(),
    }
}

/// Stable, order-independent SHA-256 of the host grants. Uses the same
/// `cap=` canonical line format as `lbm_verifier::VerifyPolicy::hash`, with a
/// KnotLang-specific domain prefix (§9.3 / §10.1).
fn host_grants_hash(grants: &[CapabilityGrant]) -> Hash256 {
    let mut lines: Vec<String> = grants
        .iter()
        .map(|grant| {
            format!(
                "{}|{}|{}|{}|{}|{}|{}|{}",
                grant.capability_id,
                grant.resource_id,
                grant.operation,
                grant.scope,
                grant.quota,
                grant.expiry,
                grant.delegation_policy,
                grant.revocation_id
            )
        })
        .collect();
    lines.sort();
    let mut material = String::from("LBM-KNOT-CAPABILITY-POLICY-V0.1\n");
    for line in lines {
        material.push_str("cap=");
        material.push_str(&line);
        material.push('\n');
    }
    sha256(material.as_bytes())
}

/// §8.4 rule 6: a `require_runtime_check` evidence is only implemented when
/// its capability exists and its operation effect matches `required_effect`.
fn validate_runtime_checks(
    ksir: &KsirModule,
    harmony: &HarmonyResult,
    module_effects: EffectSet,
    diagnostics: &mut Vec<Diagnostic>,
    reject: &impl Fn(String, Option<Span>) -> Diagnostic,
) {
    for evidence in &harmony.evidence {
        let Some(required) = EffectSet::from_bits(evidence.required_effect) else {
            diagnostics.push(reject(
                format!(
                    "runtime check for {} / {} declares unknown effect bits 0x{:x}",
                    evidence.check.as_str(),
                    evidence.subject,
                    evidence.required_effect
                ),
                None,
            ));
            continue;
        };
        if !required.is_pure() && !module_effects.contains(required) {
            diagnostics.push(reject(
                format!(
                    "runtime check for {} / {} requires undeclared effect {required}",
                    evidence.check.as_str(),
                    evidence.subject
                ),
                None,
            ));
        }
        if !evidence.require_runtime_check {
            continue;
        }
        match evidence.required_capability {
            Some(index) => {
                let Some(capability) = ksir.capabilities.get(index as usize) else {
                    diagnostics.push(reject(
                        format!(
                            "runtime check for {} / {} references undeclared capability {index}",
                            evidence.check.as_str(),
                            evidence.subject
                        ),
                        None,
                    ));
                    continue;
                };
                let matches_effect = is_supported_operation(&capability.operation)
                    && operation_effect(&capability.operation).is_some_and(|effect| {
                        if required.is_pure() {
                            effect.is_pure()
                        } else {
                            effect.contains(required) && module_effects.contains(effect)
                        }
                    });
                if !matches_effect {
                    diagnostics.push(reject(
                        format!(
                            "runtime check for {} / {} capability {index} operation `{}` does not match required effect {required}",
                            evidence.check.as_str(),
                            evidence.subject,
                            capability.operation
                        ),
                        None,
                    ));
                }
            }
            None if !required.is_pure() => diagnostics.push(reject(
                format!(
                    "runtime check for {} / {} has no explicit capability or condition",
                    evidence.check.as_str(),
                    evidence.subject
                ),
                None,
            )),
            None => {}
        }
    }
}

/// §8.4 rule 5: validate every budget field, host ceilings, static capability
/// calls, constant payloads and a conservative lower bound on fuel.
fn validate_budget(
    ksir: &KsirModule,
    context: &LoweringContext,
    diagnostics: &mut Vec<Diagnostic>,
    reject: &impl Fn(String, Option<Span>) -> Diagnostic,
) {
    let budget = ksir.budget;
    let policy = context.resource_policy;
    let mut min_fuel: u64 = ksir.functions.len() as u64;
    let mut cap_calls: u64 = 0;
    let mut constant_bytes: u64 = 0;
    for function in &ksir.functions {
        min_fuel = min_fuel.saturating_add(estimate_body_fuel(&function.body));
        cap_calls = cap_calls.saturating_add(count_cap_calls(&function.body) as u64);
        constant_bytes = constant_bytes.saturating_add(count_constant_bytes(&function.body));
    }
    if budget.fuel == 0
        || budget.memory == 0
        || budget.timeout == 0
        || budget.input == 0
        || budget.output == 0
        || budget.capcalls == 0
        || budget.fuel > policy.max_fuel
        || budget.memory > policy.max_memory
        || budget.input > policy.max_input
        || budget.capcalls > policy.max_capcalls
        || min_fuel > budget.fuel
        || min_fuel > policy.max_fuel
        || cap_calls > u64::from(budget.capcalls)
        || constant_bytes > budget.memory
    {
        diagnostics.push(reject(
            format!(
                "resource budget cannot satisfy target execution requirements \
                 (static fuel lower bound {min_fuel}, capcalls {cap_calls}/{}, constant bytes {constant_bytes})",
                budget.capcalls
            ),
            None,
        ));
    }
}

fn estimate_body_fuel(body: &[KsirStmt]) -> u64 {
    body.iter()
        .map(|stmt| match stmt {
            KsirStmt::Let { value, .. } => estimate_expr_fuel(value),
            KsirStmt::Return { value, .. } => value
                .as_ref()
                .map_or(1, |expr| estimate_expr_fuel(expr).saturating_add(1)),
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                ..
            } => 1u64
                .saturating_add(estimate_expr_fuel(condition))
                .saturating_add(estimate_body_fuel(then_body))
                .saturating_add(estimate_body_fuel(else_body)),
        })
        .fold(0u64, u64::saturating_add)
}

fn estimate_expr_fuel(expr: &KsirExpr) -> u64 {
    match expr {
        KsirExpr::Int(_, _, _) => 1,
        KsirExpr::Bool(_, _, _) => 3, // two CONST.U64 plus LT.U64
        KsirExpr::Bytes(bytes, _, _) => 1u64.saturating_add(bytes.len() as u64),
        KsirExpr::Str(text, _, _) => 1u64.saturating_add(text.len() as u64),
        KsirExpr::Var(_, _, _) => 0,
        KsirExpr::Unary { expr, .. } => {
            // COND_BRANCH(1) + 2 * bool constant(3) + 2 * BRANCH(2) = 9.
            estimate_expr_fuel(expr).saturating_add(9)
        }
        KsirExpr::Binary { op, lhs, rhs, .. } => {
            let operands = estimate_expr_fuel(lhs).saturating_add(estimate_expr_fuel(rhs));
            let op_fuel = match op {
                KsirBinaryOp::Add | KsirBinaryOp::Sub | KsirBinaryOp::Eq | KsirBinaryOp::Lt => 1,
                KsirBinaryOp::Mul | KsirBinaryOp::Div => 2,
                // DIV.U64(2) + MUL.U64(2) + SUB.U64(1).
                KsirBinaryOp::Rem => 5,
                // EQ/LT.U64(1) + COND_BRANCH(1) + 2 * bool constant(3 + 3)
                // + 2 * BRANCH(2).
                KsirBinaryOp::Ne | KsirBinaryOp::Le | KsirBinaryOp::Ge => 10,
                // COND_BRANCH(1) + one bool constant(3) + 2 * BRANCH(2).
                KsirBinaryOp::And | KsirBinaryOp::Or => 6,
            };
            operands.saturating_add(op_fuel)
        }
        KsirExpr::Hash(inner, _, _) => estimate_expr_fuel(inner).saturating_add(6),
        KsirExpr::CapCall { arg, .. } => estimate_expr_fuel(arg).saturating_add(10),
        KsirExpr::Call { args, .. } => args
            .iter()
            .map(estimate_expr_fuel)
            .fold(1u64, u64::saturating_add),
        // ADR-034 Stage A expressions are rejected with K301 before fuel
        // estimation is reached on the ABI 1 path; never degrade them here.
        KsirExpr::StructPack(_, _, _, _)
        | KsirExpr::StructGet(_, _, _, _)
        | KsirExpr::EnumMake(_, _, _, _, _)
        | KsirExpr::EnumCase(_, _, _)
        | KsirExpr::EnumPayload(_, _, _, _, _)
        | KsirExpr::TuplePack(_, _, _)
        | KsirExpr::TupleGet(_, _, _, _)
        | KsirExpr::ArrayNew(_, _, _)
        | KsirExpr::ArrayGet(_, _, _, _)
        | KsirExpr::ArraySet(_, _, _, _, _)
        | KsirExpr::BitOp { .. }
        | KsirExpr::BytesBuiltin { .. } => 0,
    }
}

fn count_cap_calls(body: &[KsirStmt]) -> usize {
    body.iter()
        .map(|stmt| match stmt {
            KsirStmt::Let { value, .. } => count_expr_cap_calls(value),
            KsirStmt::Return { value, .. } => value.as_ref().map_or(0, count_expr_cap_calls),
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                ..
            } => {
                count_expr_cap_calls(condition)
                    + count_cap_calls(then_body)
                    + count_cap_calls(else_body)
            }
        })
        .sum()
}

fn count_expr_cap_calls(expr: &KsirExpr) -> usize {
    match expr {
        KsirExpr::CapCall { arg, .. } => 1 + count_expr_cap_calls(arg),
        KsirExpr::Unary { expr, .. } => count_expr_cap_calls(expr),
        KsirExpr::Hash(inner, _, _) => count_expr_cap_calls(inner),
        KsirExpr::Binary { lhs, rhs, .. } => count_expr_cap_calls(lhs) + count_expr_cap_calls(rhs),
        KsirExpr::Call { args, .. } => args.iter().map(count_expr_cap_calls).sum(),
        _ => 0,
    }
}

fn count_constant_bytes(body: &[KsirStmt]) -> u64 {
    body.iter()
        .map(|stmt| match stmt {
            KsirStmt::Let { value, .. } => count_expr_constant_bytes(value),
            KsirStmt::Return { value, .. } => value.as_ref().map_or(0, count_expr_constant_bytes),
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                ..
            } => {
                count_expr_constant_bytes(condition)
                    + count_constant_bytes(then_body)
                    + count_constant_bytes(else_body)
            }
        })
        .fold(0u64, u64::saturating_add)
}

fn count_expr_constant_bytes(expr: &KsirExpr) -> u64 {
    match expr {
        KsirExpr::Bytes(bytes, _, _) => bytes.len() as u64,
        KsirExpr::Str(text, _, _) => text.len() as u64,
        KsirExpr::Unary { expr, .. } => count_expr_constant_bytes(expr),
        KsirExpr::Hash(inner, _, _) | KsirExpr::CapCall { arg: inner, .. } => {
            count_expr_constant_bytes(inner)
        }
        KsirExpr::Binary { lhs, rhs, .. } => {
            count_expr_constant_bytes(lhs).saturating_add(count_expr_constant_bytes(rhs))
        }
        KsirExpr::Call { args, .. } => args
            .iter()
            .map(count_expr_constant_bytes)
            .fold(0u64, u64::saturating_add),
        _ => 0,
    }
}

/// Propagate capability and callee effects transitively; reject unknown effect
/// bits, undeclared capabilities, undefined callees and call cycles (fail-closed).
fn compute_effective_effects(
    ksir: &KsirModule,
    module_effects: EffectSet,
    diagnostics: &mut Vec<Diagnostic>,
    reject: &impl Fn(String, Option<Span>) -> Diagnostic,
) -> Vec<EffectSet> {
    let count = ksir.functions.len();
    let mut effective: Vec<EffectSet> = Vec::with_capacity(count);
    for function in &ksir.functions {
        let declared = match EffectSet::from_bits(function.effects) {
            Some(effects) => effects,
            None => {
                diagnostics.push(reject(
                    format!(
                        "function `{}` declares unknown effect bits 0x{:x}",
                        function.name, function.effects
                    ),
                    Some(function.span),
                ));
                EffectSet::PURE
            }
        };
        let mut computed = declared;
        for index in collect_cap_calls(&function.body) {
            let Some(capability) = ksir.capabilities.get(index as usize) else {
                diagnostics.push(reject(
                    format!(
                        "function `{}` calls undeclared capability {index}",
                        function.name
                    ),
                    Some(function.span),
                ));
                continue;
            };
            match operation_effect(&capability.operation) {
                Some(effect) => computed.insert(effect),
                None => diagnostics.push(reject(
                    format!(
                        "capability operation `{}` has no effect classification",
                        capability.operation
                    ),
                    Some(function.span),
                )),
            }
        }
        effective.push(computed);
    }

    let mut edges: Vec<Vec<usize>> = Vec::with_capacity(count);
    for function in &ksir.functions {
        let mut targets = Vec::new();
        for name in collect_calls(&function.body) {
            match ksir
                .functions
                .iter()
                .position(|candidate| candidate.name == name)
            {
                Some(index) => targets.push(index),
                None => diagnostics.push(reject(
                    format!(
                        "function `{}` calls undefined function `{name}`",
                        function.name
                    ),
                    Some(function.span),
                )),
            }
        }
        edges.push(targets);
    }
    if has_call_cycle(&edges) {
        diagnostics.push(reject(
            "recursive call graph cannot be lowered to LBM 0.1".into(),
            None,
        ));
    }

    for _ in 0..count {
        let mut changed = false;
        for (caller, targets) in edges.iter().enumerate() {
            for &callee in targets {
                let before = effective[caller];
                let callee_effects = effective[callee];
                effective[caller].insert(callee_effects);
                if before != effective[caller] {
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    for (index, function) in ksir.functions.iter().enumerate() {
        if !module_effects.contains(effective[index]) {
            diagnostics.push(reject(
                format!(
                    "function `{}` propagates effects {} not declared by the module",
                    function.name, effective[index]
                ),
                Some(function.span),
            ));
        }
    }
    effective
}

fn has_call_cycle(edges: &[Vec<usize>]) -> bool {
    let mut state = vec![0u8; edges.len()];
    fn visit(node: usize, edges: &[Vec<usize>], state: &mut [u8]) -> bool {
        if state[node] == 1 {
            return true;
        }
        if state[node] == 2 {
            return false;
        }
        state[node] = 1;
        for &target in &edges[node] {
            if visit(target, edges, state) {
                return true;
            }
        }
        state[node] = 2;
        false
    }
    (0..edges.len()).any(|node| visit(node, edges, &mut state))
}

fn collect_cap_calls(body: &[KsirStmt]) -> Vec<u32> {
    let mut indices = Vec::new();
    for stmt in body {
        match stmt {
            KsirStmt::Let { value, .. } => collect_expr_cap_calls(value, &mut indices),
            KsirStmt::Return { value, .. } => {
                if let Some(expr) = value {
                    collect_expr_cap_calls(expr, &mut indices);
                }
            }
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                ..
            } => {
                collect_expr_cap_calls(condition, &mut indices);
                indices.extend(collect_cap_calls(then_body));
                indices.extend(collect_cap_calls(else_body));
            }
        }
    }
    indices
}

fn collect_expr_cap_calls(expr: &KsirExpr, out: &mut Vec<u32>) {
    match expr {
        KsirExpr::CapCall { index, arg, .. } => {
            out.push(*index);
            collect_expr_cap_calls(arg, out);
        }
        KsirExpr::Unary { expr, .. } => collect_expr_cap_calls(expr, out),
        KsirExpr::Hash(inner, _, _) => collect_expr_cap_calls(inner, out),
        KsirExpr::Binary { lhs, rhs, .. } => {
            collect_expr_cap_calls(lhs, out);
            collect_expr_cap_calls(rhs, out);
        }
        KsirExpr::Call { args, .. } => {
            for arg in args {
                collect_expr_cap_calls(arg, out);
            }
        }
        _ => {}
    }
}

fn collect_calls(body: &[KsirStmt]) -> Vec<String> {
    let mut names = Vec::new();
    for stmt in body {
        match stmt {
            KsirStmt::Let { value, .. } => collect_expr_calls(value, &mut names),
            KsirStmt::Return { value, .. } => {
                if let Some(expr) = value {
                    collect_expr_calls(expr, &mut names);
                }
            }
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                ..
            } => {
                collect_expr_calls(condition, &mut names);
                names.extend(collect_calls(then_body));
                names.extend(collect_calls(else_body));
            }
        }
    }
    names
}

fn collect_expr_calls(expr: &KsirExpr, out: &mut Vec<String>) {
    match expr {
        KsirExpr::Call { name, args, .. } => {
            out.push(name.clone());
            for arg in args {
                collect_expr_calls(arg, out);
            }
        }
        KsirExpr::CapCall { arg, .. } | KsirExpr::Hash(arg, _, _) => {
            collect_expr_calls(arg, out);
        }
        KsirExpr::Unary { expr, .. } => collect_expr_calls(expr, out),
        KsirExpr::Binary { lhs, rhs, .. } => {
            collect_expr_calls(lhs, out);
            collect_expr_calls(rhs, out);
        }
        _ => {}
    }
}

/// §8.5: material/symbol/meaning semantic identities are preserved as real
/// `TypeDefinition::semantic_tag` fields; anything BSIR 0.1 cannot execute is
/// listed explicitly in `dropped_semantics` instead of being silently dropped.
fn map_three_source_nodes(
    ksir: &KsirModule,
    types: &mut TypeTable,
    semantic_mapping: &mut Vec<SemanticMapping>,
    dropped_semantics: &mut Vec<String>,
) {
    let mut used_tags: BTreeMap<String, TypeKind> = BTreeMap::new();
    for material in &ksir.materials {
        let base = material
            .properties
            .iter()
            .find(|property| property.value_type.is_lbm_executable())
            .map_or(TypeKind::Unit, |property| {
                lbm_type_kind(&property.value_type)
            });
        let (tag, exact) = unique_semantic_tag(
            "material",
            &material.type_id.0,
            base.clone(),
            &mut used_tags,
        );
        let id = types.push(TypeDefinition::new(base.clone()).with_semantic_tag(tag.clone()));
        semantic_mapping.push(SemanticMapping {
            ksir_node: material.id.0.clone(),
            lbm_representation: format!("types[{}].semantic_tag={}", id.raw(), tag),
            executable: false,
        });
        if !exact {
            dropped_semantics.push(format!(
                "material `{}`: semantic type id `{}` was sanitized to BSIR semantic_tag `{tag}`",
                material.id.0, material.type_id.0
            ));
        }
        dropped_semantics.push(format!(
            "material `{}`: properties, state, provenance and effects are descriptive only in BSIR 0.1",
            material.id.0
        ));
    }
    for symbol in &ksir.symbols {
        let base = symbol
            .properties
            .iter()
            .find(|property| property.value_type.is_lbm_executable())
            .map_or(TypeKind::Unit, |property| {
                lbm_type_kind(&property.value_type)
            });
        let (tag, exact) =
            unique_semantic_tag("symbol", &symbol.type_id.0, base.clone(), &mut used_tags);
        let id = types.push(TypeDefinition::new(base).with_semantic_tag(tag.clone()));
        semantic_mapping.push(SemanticMapping {
            ksir_node: symbol.id.0.clone(),
            lbm_representation: format!("types[{}].semantic_tag={}", id.raw(), tag),
            executable: false,
        });
        if !exact {
            dropped_semantics.push(format!(
                "symbol `{}`: semantic type id `{}` was sanitized to BSIR semantic_tag `{tag}`",
                symbol.id.0, symbol.type_id.0
            ));
        }
        dropped_semantics.push(format!(
            "symbol `{}`: representation, source mapping and properties are descriptive only in BSIR 0.1",
            symbol.id.0
        ));
    }
    for meaning in &ksir.meanings {
        let (tag, exact) = unique_semantic_tag(
            "meaning",
            &meaning.type_id.0,
            TypeKind::Unit,
            &mut used_tags,
        );
        let id = types.push(
            TypeDefinition::new(TypeKind::Unit)
                .with_semantic_tag(tag.clone())
                .with_invariant(format!("authority={}", meaning.authority.as_str())),
        );
        semantic_mapping.push(SemanticMapping {
            ksir_node: meaning.id.0.clone(),
            lbm_representation: format!(
                "types[{}].semantic_tag={} + intent_contract.goal",
                id.raw(),
                tag
            ),
            executable: false,
        });
        if !exact {
            dropped_semantics.push(format!(
                "meaning `{}`: semantic type id `{}` was sanitized to BSIR semantic_tag `{tag}`",
                meaning.id.0, meaning.type_id.0
            ));
        }
        dropped_semantics.push(format!(
            "meaning `{}`: intent scope, priority, authority, conditions and evidence policy are not executable in BSIR 0.1",
            meaning.id.0
        ));
    }
    for relation in &ksir.relations {
        semantic_mapping.push(SemanticMapping {
            ksir_node: relation.id.0.clone(),
            lbm_representation: "non-executable metadata (dropped)".into(),
            executable: false,
        });
        dropped_semantics.push(format!(
            "relation `{}` ({}): mapping `{}` has no executable BSIR 0.1 representation",
            relation.id.0,
            relation.kind.as_str(),
            relation.mapping.rule
        ));
    }
    for constraint in &ksir.constraints {
        let representation = match constraint.required_capability {
            Some(index) if ksir.capabilities.get(index as usize).is_some() => {
                format!("capability_table[{index}].operation + effects.declared")
            }
            _ => "effects.declared".into(),
        };
        semantic_mapping.push(SemanticMapping {
            ksir_node: constraint.id.0.clone(),
            lbm_representation: representation,
            executable: false,
        });
        dropped_semantics.push(format!(
            "constraint `{}`: mandatory={}, effect verification and condition are not enforced by BSIR 0.1 alone",
            constraint.id.0, constraint.mandatory
        ));
    }
    for function in &ksir.functions {
        semantic_mapping.push(SemanticMapping {
            ksir_node: function.name.clone(),
            lbm_representation: format!("function:{}", function.id.0),
            executable: true,
        });
    }
    if !ksir.meanings.is_empty() {
        dropped_semantics.push(
            "harmony evidence: required runtime checks are not encoded as executable BSIR 0.1 checks"
                .into(),
        );
    }
}

/// Produce a verifier-legal semantic tag (identifier-like ASCII, ≤64 bytes)
/// without silently renaming the semantic identity.
fn unique_semantic_tag(
    domain: &str,
    type_id: &str,
    kind: TypeKind,
    used: &mut BTreeMap<String, TypeKind>,
) -> (String, bool) {
    let raw = format!("{domain}.{type_id}");
    let mut sanitized = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | ':' | '-') {
            sanitized.push(ch);
        } else {
            sanitized.push('_');
        }
    }
    sanitized.truncate(64);
    if sanitized.is_empty() || !sanitized.as_bytes()[0].is_ascii_alphabetic() {
        sanitized.insert_str(0, domain);
        sanitized.truncate(64);
    }
    let exact = sanitized == raw;
    let mut candidate = sanitized.clone();
    let mut suffix = 2u32;
    while let Some(existing) = used.get(&candidate) {
        if *existing == kind {
            return (candidate, exact);
        }
        let tail = format!("_{suffix}");
        let prefix_len = sanitized.len().min(64 - tail.len());
        candidate = format!("{}{}", &sanitized[..prefix_len], tail);
        suffix += 1;
    }
    used.insert(candidate.clone(), kind);
    (candidate, exact)
}

fn parse_hex_hash(text: &str) -> Hash256 {
    let bytes = text.as_bytes();
    let mut out = [0u8; 32];
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        _ => 0,
    };
    for (index, byte) in out.iter_mut().enumerate() {
        let hi = bytes.get(index * 2).copied().unwrap_or(b'0');
        let lo = bytes.get(index * 2 + 1).copied().unwrap_or(b'0');
        *byte = (nibble(hi) << 4) | nibble(lo);
    }
    Hash256(out)
}

pub(crate) fn lbm_type_kind(ty: &Type) -> TypeKind {
    match ty {
        Type::Primitive(PrimitiveType::Unit) => TypeKind::Unit,
        Type::Primitive(PrimitiveType::Bool) => TypeKind::Bool,
        Type::Primitive(PrimitiveType::U64) => TypeKind::U64,
        Type::Primitive(PrimitiveType::Bytes) => TypeKind::Bytes { max_len: None },
        Type::Primitive(PrimitiveType::String) => TypeKind::String { max_len: None },
        Type::Hash256 => TypeKind::Hash256,
        _ => TypeKind::Unit,
    }
}

fn check_stmt_types(body: &[KsirStmt], diagnostics: &mut Vec<Diagnostic>) {
    for stmt in body {
        match stmt {
            KsirStmt::Let {
                ty, value, span, ..
            } => {
                if !ty.is_lbm_executable() || !value.ty().is_lbm_executable() {
                    diagnostics.push(Diagnostic::error(
                        DiagnosticCode::K801,
                        format!("type {} cannot be mapped safely to LBM 0.1", ty.display()),
                        Some(*span),
                    ));
                }
                check_expr_types(value, diagnostics);
            }
            KsirStmt::Return { value, span } => {
                if let Some(expr) = value {
                    if !expr.ty().is_lbm_executable() {
                        diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K801,
                            format!(
                                "return type {} cannot be mapped safely",
                                expr.ty().display()
                            ),
                            Some(*span),
                        ));
                    }
                    check_expr_types(expr, diagnostics);
                }
            }
            KsirStmt::If {
                condition,
                then_body,
                else_body,
                span,
            } => {
                if *condition.ty() != Type::bool() {
                    diagnostics.push(Diagnostic::error(
                        DiagnosticCode::K801,
                        format!(
                            "conditional branch requires bool condition, got {}",
                            condition.ty().display()
                        ),
                        Some(*span),
                    ));
                }
                check_expr_types(condition, diagnostics);
                check_stmt_types(then_body, diagnostics);
                check_stmt_types(else_body, diagnostics);
            }
        }
    }
}

fn check_expr_types(expr: &KsirExpr, diagnostics: &mut Vec<Diagnostic>) {
    if !expr.ty().is_lbm_executable() {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::K801,
            format!(
                "expression type {} cannot be mapped safely to LBM 0.1",
                expr.ty().display()
            ),
            Some(expr.span()),
        ));
    }
    match expr {
        KsirExpr::Unary { expr, .. } => check_expr_types(expr, diagnostics),
        KsirExpr::Binary { lhs, rhs, .. } => {
            check_expr_types(lhs, diagnostics);
            check_expr_types(rhs, diagnostics);
        }
        KsirExpr::Hash(inner, _, _) | KsirExpr::CapCall { arg: inner, .. } => {
            check_expr_types(inner, diagnostics);
        }
        KsirExpr::Call { args, .. } => {
            for arg in args {
                check_expr_types(arg, diagnostics);
            }
        }
        _ => {}
    }
}
