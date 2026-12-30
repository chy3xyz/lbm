#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! KSIR to BSIR lowering (ARCH-003 §8).
//!
//! Lowering translates semantic graph structures into executable, verifiable
//! LBM 0.1 BSIR. Unsupported semantics are rejected explicitly and never
//! silently downgraded into plain data or comments.

mod ssa;

use std::collections::HashMap;
use std::fmt;

use knot_diagnostics::{Diagnostic, DiagnosticCode, Span};
use knot_harmony::{HarmonyResult, HarmonyStatus};
use knot_ksir::{KsirExpr, KsirModule, KsirStmt, ksir_hash};
use knot_types::{PrimitiveType, Type};
use lbm_core::{ABI_VERSION, EffectSet, Hash256, ModuleVersion};
use lbm_hash::schema_hash;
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
}

impl TargetVersion {
    /// Numeric ABI version of this target.
    pub const fn abi(self) -> u16 {
        ABI_VERSION
    }
}

/// Mapping from KnotLang type names to LBM type ids.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TypeMap {
    /// Canonical type name to LBM `TypeId` (raw u32).
    pub entries: HashMap<String, u32>,
}

/// Capability operations accepted by the host policy.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CapabilityPolicy {
    /// Allowed capability operation names.
    pub allowed_operations: Vec<String>,
}

/// Ceilings imposed by the host on module resource budgets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourcePolicy {
    /// Maximum fuel limit a module may declare.
    pub max_fuel: u64,
    /// Maximum memory limit a module may declare.
    pub max_memory: u64,
}

impl Default for ResourcePolicy {
    fn default() -> Self {
        Self {
            max_fuel: 1_000_000,
            max_memory: 1 << 20,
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
}

impl Default for LoweringContext {
    fn default() -> Self {
        Self {
            target: TargetVersion::Lbm01,
            type_map: TypeMap::default(),
            capability_policy: CapabilityPolicy::default(),
            resource_policy: ResourcePolicy::default(),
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
}

/// Result of a successful lowering pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoweringResult {
    /// BSIR module ready for LBM encoding and independent verification.
    pub module: Module,
    /// Semantic fidelity metadata.
    pub metadata: LoweringMetadata,
}

/// Failure of a lowering pass, carrying every K801 diagnostic.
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

    // Rule 7: target ABI support.
    if ksir.header.target_abi != ABI_VERSION || context.target.abi() != ABI_VERSION {
        diagnostics.push(reject(
            "target LBM ABI does not support the requested structure".into(),
            None,
        ));
    }

    // Rule 1: unresolved mandatory harmony constraints.
    for (check, status) in &harmony.statuses {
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
    if !harmony.passed {
        for diagnostic in &harmony.diagnostics {
            diagnostics.push(reject(
                format!("[{}] {}", diagnostic.status.as_str(), diagnostic.message),
                diagnostic.span,
            ));
        }
    }

    // Rule 2: meaning requires authorization without a capability.
    for meaning in &ksir.meanings {
        if meaning.evidence_policy.allowed_effects != 0
            && !ksir.capabilities.iter().any(|capability| {
                knot_types::effect_compatible(
                    effect_for_operation(&capability.operation),
                    meaning.evidence_policy.allowed_effects,
                )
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

    // Rule 6: required runtime checks must have an explicit implementation.
    for evidence in &harmony.evidence {
        if evidence.require_runtime_check
            && evidence.required_capability.is_none()
            && evidence.required_effect != 0
        {
            diagnostics.push(reject(
                format!(
                    "runtime check for {} / {} has no explicit capability or condition",
                    evidence.check.as_str(),
                    evidence.subject
                ),
                None,
            ));
        }
    }

    // Rule 5: resource budget can satisfy target execution requirements.
    let budget = ksir.budget;
    if budget.fuel == 0
        || budget.memory == 0
        || budget.timeout == 0
        || budget.output == 0
        || budget.fuel > context.resource_policy.max_fuel
        || budget.memory > context.resource_policy.max_memory
    {
        diagnostics.push(reject(
            "resource budget cannot satisfy target execution requirements".into(),
            None,
        ));
    }

    // Rule 3 & 4: every operation and type used in functions must map safely.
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

    let effects = EffectSet::from_bits(ksir.effects).unwrap_or(EffectSet::PURE);
    let capabilities = CapabilityTable {
        entries: ksir
            .capabilities
            .iter()
            .map(|capability| CapabilityGrant {
                capability_id: capability.id.clone(),
                resource_id: capability.resource.clone(),
                operation: capability.operation.clone(),
                scope: ksir.header.module_id.clone(),
                quota: capability.quota,
                expiry: 0,
                delegation_policy: 0,
                revocation_id: String::new(),
            })
            .collect(),
    };
    let goals: Vec<String> = ksir
        .meanings
        .iter()
        .map(|meaning| meaning.intent.goal.description.clone())
        .collect();
    let intent = IntentContract {
        intent_id: ksir.header.module_id.clone(),
        goal: goals.join("; "),
        input_contract: "declared function parameters".into(),
        output_contract: "declared function return values".into(),
        policy_hash: None,
    };

    let function_names: Vec<String> = ksir
        .functions
        .iter()
        .map(|function| function.name.clone())
        .collect();
    let mut functions = Vec::new();
    for (index, function) in ksir.functions.iter().enumerate() {
        match ssa::lower_function(
            function,
            index as u32,
            &function_names,
            &type_map,
            &capabilities,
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
        effects: EffectTable { declared: effects },
        capabilities,
        resources: ResourceBudget {
            fuel_limit: budget.fuel,
            memory_limit: budget.memory,
            timeout_ms: budget.timeout,
            input_limit: budget.input,
            output_limit: budget.output,
            capability_call_limit: budget.capcalls,
        },
    };

    let mut semantic_mapping = Vec::new();
    for material in &ksir.materials {
        semantic_mapping.push(SemanticMapping {
            ksir_node: material.id.0.clone(),
            lbm_representation: format!("type:semantic_tag:{}", material.type_id.0),
            executable: false,
        });
    }
    for symbol in &ksir.symbols {
        semantic_mapping.push(SemanticMapping {
            ksir_node: symbol.id.0.clone(),
            lbm_representation: format!("type:semantic_tag:{}", symbol.type_id.0),
            executable: false,
        });
    }
    for meaning in &ksir.meanings {
        semantic_mapping.push(SemanticMapping {
            ksir_node: meaning.id.0.clone(),
            lbm_representation: "intent_contract.goal + evidence_metadata".into(),
            executable: false,
        });
    }
    for relation in &ksir.relations {
        semantic_mapping.push(SemanticMapping {
            ksir_node: relation.id.0.clone(),
            lbm_representation: "evidence_metadata.harmony_relation".into(),
            executable: false,
        });
    }
    for constraint in &ksir.constraints {
        semantic_mapping.push(SemanticMapping {
            ksir_node: constraint.id.0.clone(),
            lbm_representation: if constraint.required_capability.is_some() {
                "capability_table + effect_declaration".into()
            } else {
                "effect_declaration".into()
            },
            executable: constraint.required_capability.is_some(),
        });
    }
    for function in &ksir.functions {
        semantic_mapping.push(SemanticMapping {
            ksir_node: function.name.clone(),
            lbm_representation: format!("function:{}", function.id.0),
            executable: true,
        });
    }

    let metadata = LoweringMetadata {
        source_module_hash: parse_hex_hash(&ksir.header.source_hash),
        ksir_hash: Hash256(ksir_hash(ksir)),
        target_abi: ABI_VERSION,
        semantic_mapping,
    };

    Ok(LoweringResult { module, metadata })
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

fn lbm_type_kind(ty: &Type) -> TypeKind {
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
                ..
            } => {
                check_expr_types(condition, diagnostics);
                check_stmt_types(then_body, diagnostics);
                check_stmt_types(else_body, diagnostics);
            }
        }
    }
}

fn check_expr_types(expr: &KsirExpr, diagnostics: &mut Vec<Diagnostic>) {
    match expr {
        KsirExpr::Binary { lhs, rhs, span, .. } => {
            if !expr.ty().is_lbm_executable() {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K801,
                    format!(
                        "expression type {} cannot be mapped safely",
                        expr.ty().display()
                    ),
                    Some(*span),
                ));
            }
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

fn effect_for_operation(operation: &str) -> u64 {
    match operation {
        "FILE_READ" => 1 << 0,
        "FILE_WRITE" => 1 << 1,
        "NET_CONNECT" => 1 << 2,
        "CLOCK_READ" => 1 << 4,
        "CRYPTO_SIGN" => 1 << 7,
        _ => 0,
    }
}
