#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! High-level semantic analysis dispatch (ARCH-003 §2.2).
//!
//! Resolves names, checks types, effects and capability constraints, builds
//! KSIR from the AST, and invokes Harmony Sema on the resulting semantic graph.

mod expr;

use std::collections::HashMap;

use knot_ast::{BinOp, HarmonyKind, Item, Module};
use knot_diagnostics::{Diagnostic, DiagnosticCode};
use knot_harmony::{HarmonyResult, verify as verify_harmony};
use knot_ksir::{
    BudgetSpec, CapabilitySpec, FunctionId, HarmonyConstraint, HarmonyRelation,
    HarmonyRelationKind, KSIR_VERSION, KsirFunction, KsirHeader, KsirModule, KsirParam,
    constraint_id, node_id, relation_id, semantic_type_id,
};
use knot_material::{MaterialNode, MaterialProperty, MaterialState, Mutability};
use knot_meaning::{
    EvidencePolicy, Goal, Intent, IntentScope, MeaningAuthority, MeaningCondition, MeaningNode,
    Priority,
};
use knot_resolver::resolve;
use knot_symbol::{RepresentationKind, SymbolNode, SymbolProperty};
use knot_types::{BinaryOp, Type, effect_compatible, parse_effect};

/// Configuration for one semantic analysis pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemaConfig {
    /// SHA-256 hex digest of the source text.
    pub source_hash: String,
    /// Target LBM ABI version.
    pub target_abi: u16,
}

/// Outcome of semantic analysis.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemaOutcome {
    /// Constructed KSIR graph, when the AST was structurally complete.
    pub ksir: Option<KsirModule>,
    /// Harmony Sema result when KSIR was constructed.
    pub harmony: Option<HarmonyResult>,
    /// Resolution, type, effect and harmony diagnostics.
    pub diagnostics: Vec<Diagnostic>,
}

/// Analyze `module` and produce KSIR plus Harmony verification results.
pub fn analyze(module: &Module, config: &SemaConfig) -> SemaOutcome {
    let (_, mut diagnostics) = resolve(module);
    let mut effects = 0u64;
    for name in &module.header.effects {
        match parse_effect(&name.text) {
            Some(bits) => effects |= bits,
            None => diagnostics.push(Diagnostic::error(
                DiagnosticCode::K301,
                format!("unknown effect `{}`", name.text),
                Some(name.span),
            )),
        }
    }

    let mut capabilities = Vec::new();
    for declaration in &module.header.capabilities {
        let capability_effect = match operation_effect(&declaration.operation.text) {
            Some(bits) => bits,
            None => {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K301,
                    format!(
                        "unknown capability operation `{}`",
                        declaration.operation.text
                    ),
                    Some(declaration.operation.span),
                ));
                0
            }
        };
        if !effect_compatible(effects, capability_effect) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K601,
                format!(
                    "capability `{}` requires effect `{}` not declared by the module",
                    declaration.id.text, declaration.operation.text
                ),
                Some(declaration.span),
            ));
        }
        capabilities.push(CapabilitySpec {
            id: declaration.id.text.clone(),
            operation: declaration.operation.text.clone(),
            resource: declaration.resource.text.clone(),
            quota: declaration.quota,
        });
    }

    let budget = module
        .header
        .budget
        .as_ref()
        .map_or_else(BudgetSpec::default, |decl| BudgetSpec {
            fuel: decl.fuel,
            memory: decl.memory,
            timeout: decl.timeout,
            input: decl.input,
            output: decl.output,
            capcalls: decl.capcalls,
        });

    let mut materials = Vec::new();
    let mut symbols = Vec::new();
    let mut meanings = Vec::new();
    let mut relations = Vec::new();
    let mut constraints = Vec::new();
    let mut function_signatures: HashMap<String, (Vec<Type>, Vec<Type>)> = HashMap::new();

    for item in &module.items {
        match item {
            Item::Material(decl) => {
                let mut material_effects = 0u64;
                for effect in &decl.effects {
                    match parse_effect(&effect.text) {
                        Some(bits) => material_effects |= bits,
                        None => diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K301,
                            format!("unknown effect `{}`", effect.text),
                            Some(effect.span),
                        )),
                    }
                }
                if !effect_compatible(effects, material_effects) {
                    diagnostics.push(Diagnostic::error(
                        DiagnosticCode::K401,
                        format!(
                            "material `{}` requires effects not declared by the module",
                            decl.name.text
                        ),
                        Some(decl.span),
                    ));
                }
                let mut properties = Vec::new();
                for property in &decl.properties {
                    match Type::parse_name(&property.ty.name) {
                        Some(ty) => properties.push(MaterialProperty {
                            property_id: property.name.text.clone(),
                            value_type: ty,
                            mutability: if property.mutable {
                                Mutability::Mutable
                            } else {
                                Mutability::Immutable
                            },
                        }),
                        None => diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K301,
                            format!("unknown property type `{}`", property.ty.name),
                            Some(property.ty.span),
                        )),
                    }
                }
                materials.push(MaterialNode {
                    id: node_id(&decl.name.text),
                    type_id: semantic_type_id(&decl.name.text),
                    properties,
                    state: match &decl.state {
                        Some(state) => MaterialState::Declared(state.text.clone()),
                        None => MaterialState::Undeclared,
                    },
                    provenance: None,
                    effects: material_effects,
                    span: decl.span,
                });
            }
            Item::Symbol(decl) => {
                let mut properties = Vec::new();
                for property in &decl.properties {
                    match Type::parse_name(&property.ty.name) {
                        Some(ty) => properties.push(SymbolProperty {
                            property_id: property.name.text.clone(),
                            value_type: ty,
                        }),
                        None => diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K301,
                            format!("unknown property type `{}`", property.ty.name),
                            Some(property.ty.span),
                        )),
                    }
                }
                symbols.push(SymbolNode {
                    id: node_id(&decl.name.text),
                    type_id: semantic_type_id(&decl.name.text),
                    representation: RepresentationKind::parse_name(&decl.representation.text)
                        .unwrap_or(RepresentationKind::Custom(decl.representation.text.clone())),
                    source: decl.source.as_ref().map(|word| node_id(&word.text)),
                    properties,
                    span: decl.span,
                });
            }
            Item::Meaning(decl) => {
                let authority = match MeaningAuthority::parse_name(&decl.authority.text) {
                    Some(MeaningAuthority::Verified) => {
                        diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K601,
                            format!(
                                "meaning `{}` cannot declare `Verified` authority; the compiler MUST NOT assign Verified from source text",
                                decl.name.text
                            ),
                            Some(decl.authority.span),
                        ));
                        MeaningAuthority::Declared
                    }
                    Some(authority) => authority,
                    None => {
                        diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K601,
                            format!("unknown authority `{}`", decl.authority.text),
                            Some(decl.authority.span),
                        ));
                        MeaningAuthority::Declared
                    }
                };
                let mut evidence_effects = 0u64;
                for evidence in &decl.evidence {
                    match parse_effect(&evidence.text) {
                        Some(bits) => evidence_effects |= bits,
                        None => diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K601,
                            format!("unknown evidence effect `{}`", evidence.text),
                            Some(evidence.span),
                        )),
                    }
                }
                meanings.push(MeaningNode {
                    id: node_id(&decl.name.text),
                    type_id: semantic_type_id(&decl.name.text),
                    intent: Intent {
                        goal: Goal {
                            description: decl.intent.clone(),
                        },
                        scope: IntentScope {
                            target: node_id(&decl.scope.text),
                        },
                        priority: Priority(decl.priority),
                    },
                    conditions: decl
                        .conditions
                        .iter()
                        .map(|condition| MeaningCondition {
                            description: condition.text.clone(),
                        })
                        .collect(),
                    authority,
                    evidence_policy: EvidencePolicy {
                        allowed_effects: evidence_effects,
                        require_runtime_check: evidence_effects != 0,
                    },
                    span: decl.span,
                });
            }
            Item::Harmony(decl) => {
                let kind = match decl.kind {
                    HarmonyKind::MaterialSymbol => HarmonyRelationKind::MaterialSymbol,
                    HarmonyKind::SymbolMeaning => HarmonyRelationKind::SymbolMeaning,
                    HarmonyKind::MaterialMeaning => HarmonyRelationKind::MaterialMeaning,
                    HarmonyKind::CrossSource => HarmonyRelationKind::CrossSource,
                };
                let index = relations.len();
                let mapping_rule = decl.mapping.clone().or_else(|| decl.condition.clone());
                let id = relation_id(index);
                relations.push(HarmonyRelation {
                    id: id.clone(),
                    source: node_id(&decl.source.text),
                    target: node_id(&decl.target.text),
                    kind,
                    mapping: knot_ksir::MappingDefinition {
                        rule: mapping_rule.unwrap_or_default(),
                        declared: decl.mapping.is_some() || decl.condition.is_some(),
                    },
                    constraints: Vec::new(),
                    span: decl.span,
                });
                let required_effect = match kind {
                    HarmonyRelationKind::MaterialMeaning => meanings
                        .iter()
                        .find(|meaning| meaning.id.0 == decl.target.text)
                        .map_or(0, |meaning| meaning.evidence_policy.allowed_effects),
                    HarmonyRelationKind::MaterialSymbol => materials
                        .iter()
                        .find(|material| material.id.0 == decl.source.text)
                        .map_or(0, |material| material.effects),
                    _ => 0,
                };
                let constraint = constraint_id(constraints.len());
                if let Some(relation) = relations.last_mut() {
                    relation.constraints.push(constraint.clone());
                }
                constraints.push(HarmonyConstraint {
                    id: constraint,
                    subject: node_id(&id.0),
                    required_effect,
                    required_capability: find_capability_for_effect(&capabilities, required_effect),
                    condition: decl.condition.clone(),
                    mandatory: true,
                    evidence_policy: required_effect,
                    span: decl.span,
                });
            }
            Item::Function(decl) => {
                let mut params = Vec::new();
                let mut param_types = Vec::new();
                for param in &decl.params {
                    match Type::parse_name(&param.ty.name) {
                        Some(ty) => {
                            params.push(KsirParam {
                                name: param.name.text.clone(),
                                ty: ty.clone(),
                            });
                            param_types.push(ty);
                        }
                        None => diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K301,
                            format!("unknown parameter type `{}`", param.ty.name),
                            Some(param.ty.span),
                        )),
                    }
                }
                let return_types = match Type::parse_name(&decl.returns.name) {
                    Some(Type::Primitive(knot_types::PrimitiveType::Unit)) => Vec::new(),
                    Some(ty) => vec![ty],
                    None => {
                        diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K301,
                            format!("unknown return type `{}`", decl.returns.name),
                            Some(decl.returns.span),
                        ));
                        Vec::new()
                    }
                };
                function_signatures
                    .insert(decl.name.text.clone(), (param_types, return_types.clone()));
            }
        }
    }

    let mut functions = Vec::new();
    for (index, item) in module.items.iter().enumerate() {
        if let Item::Function(decl) = item {
            let params: Vec<KsirParam> = decl
                .params
                .iter()
                .filter_map(|param| {
                    Type::parse_name(&param.ty.name).map(|ty| KsirParam {
                        name: param.name.text.clone(),
                        ty,
                    })
                })
                .collect();
            let mut checker = expr::FunctionChecker::new(
                &function_signatures,
                &capabilities,
                effects,
                &mut diagnostics,
            );
            let expected_returns = Type::parse_name(&decl.returns.name)
                .map(|ty| {
                    if ty == Type::unit() {
                        Vec::new()
                    } else {
                        vec![ty]
                    }
                })
                .unwrap_or_default();
            let body = checker.check_body(&params, &decl.body, &expected_returns, decl.span);
            let function_effects = checker.effects;
            if !effect_compatible(effects, function_effects) {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K301,
                    format!(
                        "function `{}` exercises effects not declared by the module",
                        decl.name.text
                    ),
                    Some(decl.span),
                ));
            }
            let returns = Type::parse_name(&decl.returns.name)
                .map(|ty| {
                    if ty == Type::unit() {
                        Vec::new()
                    } else {
                        vec![ty]
                    }
                })
                .unwrap_or_default();
            functions.push(KsirFunction {
                id: FunctionId(index as u32),
                name: decl.name.text.clone(),
                params,
                returns,
                effects: function_effects,
                body,
                span: decl.span,
            });
        }
    }

    let ksir = KsirModule {
        header: KsirHeader {
            ksir_version: KSIR_VERSION.to_string(),
            module_id: module.header.name.clone(),
            source_hash: config.source_hash.clone(),
            target_abi: config.target_abi,
        },
        effects,
        capabilities,
        budget,
        materials,
        symbols,
        meanings,
        relations,
        constraints,
        functions,
    };
    let harmony = verify_harmony(&ksir);
    for diagnostic in &harmony.diagnostics {
        let mut converted = Diagnostic::error(
            diagnostic.code,
            format!("[{}] {}", diagnostic.status.as_str(), diagnostic.message),
            diagnostic.span,
        );
        if let Some(help) = &diagnostic.help {
            converted = converted.with_help(help.clone());
        }
        diagnostics.push(converted);
    }
    diagnostics.sort_by_key(|diagnostic| {
        (
            diagnostic.span.map(|span| span.start).unwrap_or(u32::MAX),
            diagnostic.code as u16,
        )
    });

    SemaOutcome {
        ksir: Some(ksir),
        harmony: Some(harmony),
        diagnostics,
    }
}

fn operation_effect(operation: &str) -> Option<u64> {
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

fn find_capability_for_effect(capabilities: &[CapabilitySpec], effect: u64) -> Option<u32> {
    if effect == 0 {
        return None;
    }
    capabilities
        .iter()
        .position(|capability| {
            operation_effect(&capability.operation).is_some_and(|bits| (effect & !bits) == 0)
        })
        .map(|index| index as u32)
}

/// Convert an AST binary operator to the type-checker operator.
pub(crate) fn binary_op(op: BinOp) -> (BinaryOp, knot_ksir::KsirBinaryOp) {
    match op {
        BinOp::Add => (BinaryOp::Add, knot_ksir::KsirBinaryOp::Add),
        BinOp::Sub => (BinaryOp::Sub, knot_ksir::KsirBinaryOp::Sub),
        BinOp::Mul => (BinaryOp::Mul, knot_ksir::KsirBinaryOp::Mul),
        BinOp::Div => (BinaryOp::Div, knot_ksir::KsirBinaryOp::Div),
        BinOp::Eq => (BinaryOp::Eq, knot_ksir::KsirBinaryOp::Eq),
        BinOp::Lt => (BinaryOp::Lt, knot_ksir::KsirBinaryOp::Lt),
    }
}
