#![forbid(unsafe_code)]
#![deny(missing_docs)]

//! High-level semantic analysis dispatch (ARCH-003 §2.2).
//!
//! Resolves names, checks types, effects and capability constraints, builds
//! KSIR from the AST, and invokes Harmony Sema on the resulting semantic graph.

mod expr;
mod generics;

use std::collections::{HashMap, HashSet};

use knot_ast::{
    BinOp, ExportKind, ExportTable, HarmonyKind, Item, Module, PropertyDecl, StructuredType,
    TypeExpression, Visibility,
};
use knot_diagnostics::{Diagnostic, DiagnosticCode, RelatedDiagnostic, Span};
use knot_harmony::{HarmonyResult, verify as verify_harmony};
use knot_ksir::{
    BudgetSpec, CapabilitySpec, FunctionId, HarmonyConstraint, HarmonyRelation,
    HarmonyRelationKind, KSIR_VERSION, KsirFunction, KsirHeader, KsirModule, KsirParam,
    constraint_id, node_id, relation_id, semantic_type_id,
};
use knot_material::{MaterialNode, MaterialProperty, MaterialState, Mutability, Provenance};
use knot_meaning::{
    EvidencePolicy, Goal, Intent, IntentScope, MeaningAuthority, MeaningCondition, MeaningNode,
    Priority,
};
use knot_resolver::resolve_with_imports;
use knot_symbol::{RepresentationKind, SymbolNode, SymbolProperty};
use knot_types::{BinaryOp, EnumType, StructType, Type, effect_compatible, parse_effect};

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

/// Visibility policy derived from the linker's deterministic export table
/// (ADR-036 D2 / D3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VisibilityCheck {
    /// Link-time export table in topological declaration order.
    pub exports: ExportTable,
    /// When true, cross-module references must be explicitly `pub`.
    pub require_pub: bool,
}

impl VisibilityCheck {
    /// Emit `K201` when `name` is not visible from the module owning `ref_span`.
    pub fn check(
        &self,
        name: &str,
        kind: ExportKind,
        ref_span: Span,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        let Some(entry) = self.exports.get(name) else {
            return;
        };
        if entry.kind != kind {
            return;
        }
        let Some(ref_owner) = self.exports.owner_of(ref_span) else {
            return;
        };
        if ref_owner == entry.owner_module {
            return;
        }
        let allowed = match entry.visibility {
            Visibility::Pub => true,
            Visibility::Private => false,
            Visibility::Inherited => !self.require_pub,
        };
        if allowed {
            return;
        }
        let noun = match kind {
            ExportKind::Function => "function",
            ExportKind::Type => "type",
        };
        let reason = if self.require_pub {
            "requires an explicit `pub` annotation for cross-module use (--require-pub)"
        } else {
            "is `private` and cannot be referenced from another module"
        };
        let declared_as = match entry.visibility {
            Visibility::Pub => "pub",
            Visibility::Private => "private",
            Visibility::Inherited => "unannotated",
        };
        let diagnostic = Diagnostic::error(
            DiagnosticCode::K201,
            format!("{noun} `{name}` {reason}"),
            Some(ref_span),
        )
        .with_related(RelatedDiagnostic {
            code: DiagnosticCode::K201,
            message: format!(
                "declared as `{declared_as} {noun} {name}` in module `{}`",
                entry.owner_module
            ),
            span: Some(entry.span),
        })
        .with_help(format!(
            "annotate `{name}` with `pub` in module `{}` to allow cross-module references (ADR-036)",
            entry.owner_module
        ));
        diagnostics.push(diagnostic);
    }
}

/// Analyze `module` and produce KSIR plus Harmony verification results.
///
/// Uses an empty known-module catalog, matching `knot_resolver::resolve`:
/// empty/duplicate imports and duplicate type declarations produce `K201`,
/// while unknown module paths are only rejected when a catalog is provided
/// through [`analyze_with_imports`].
pub fn analyze(module: &Module, config: &SemaConfig) -> SemaOutcome {
    analyze_with_imports(module, config, &HashSet::new())
}

/// Analyze `module` against a catalog of known imported modules.
///
/// A non-empty `known_modules` catalog enables the `K201` unknown-module check
/// in `knot_resolver::resolve_imports`; duplicate and empty imports as well as
/// duplicate type declarations are always rejected (ARCH-003 §4.3).
pub fn analyze_with_imports(
    module: &Module,
    config: &SemaConfig,
    known_modules: &HashSet<String>,
) -> SemaOutcome {
    analyze_with_visibility(module, config, known_modules, None)
}

/// Analyze a merged compilation unit with its link-time visibility policy
/// (ADR-036 D2 / D3). Passing `None` keeps the original flat semantics.
pub fn analyze_with_visibility(
    module: &Module,
    config: &SemaConfig,
    known_modules: &HashSet<String>,
    visibility: Option<&VisibilityCheck>,
) -> SemaOutcome {
    let (_, mut diagnostics) = resolve_with_imports(module, &module.imports, known_modules);
    let declared = declared_types(module, config.target_abi, visibility, &mut diagnostics);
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
        if declaration.id.text.trim().is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K601,
                "capability id must not be empty",
                Some(declaration.id_span),
            ));
        }
        if declaration.resource.text.trim().is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K601,
                "capability resource must not be empty",
                Some(
                    declaration
                        .resource_span
                        .unwrap_or(declaration.resource.span),
                ),
            ));
        }
        if !effect_compatible(effects, capability_effect) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K601,
                format!(
                    "capability `{}` requires effect `{}` not declared by the module",
                    declaration.id.text, declaration.operation.text
                ),
                Some(declaration.id_span),
            ));
        }
        let scope = declaration
            .scope
            .clone()
            .unwrap_or_else(|| module.header.name.clone());
        if scope.trim().is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K601,
                format!(
                    "capability `{}` scope must not be empty",
                    declaration.id.text
                ),
                Some(declaration.span),
            ));
        }
        let expiry = declaration.expiry.unwrap_or(0);
        let declared_policy = declaration.delegation_policy.unwrap_or(0);
        let delegation_policy = if declared_policy > 0x0F {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K601,
                format!(
                    "capability `{}` delegation_policy `{declared_policy}` exceeds 0x0F",
                    declaration.id.text
                ),
                Some(declaration.span),
            ));
            0
        } else {
            declared_policy
        };
        capabilities.push(CapabilitySpec {
            id: declaration.id.text.clone(),
            operation: declaration.operation.text.clone(),
            resource: declaration.resource.text.clone(),
            quota: declaration.quota,
            scope,
            expiry,
            delegation_policy,
            revocation_id: declaration.revocation_id.clone().unwrap_or_default(),
            authorization_source: declaration.authorization_source.clone().unwrap_or_default(),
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
    let mut mono = generics::Monomorphizer::new();
    let mut function_types: Vec<Option<(Vec<KsirParam>, Vec<Type>)>> =
        vec![None; module.items.len()];

    for (index, item) in module.items.iter().enumerate() {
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
                if let Some(expr) = &decl.type_expr {
                    resolve_type_expr_with(
                        expr,
                        &declared,
                        config.target_abi,
                        visibility,
                        &mut diagnostics,
                    );
                }
                let mut properties = Vec::new();
                for property in &decl.properties {
                    if let Some(ty) = property_type(
                        property,
                        &declared,
                        config.target_abi,
                        visibility,
                        &mut diagnostics,
                    ) {
                        properties.push(MaterialProperty {
                            property_id: property.name.text.clone(),
                            value_type: ty,
                            mutability: if property.mutable {
                                Mutability::Mutable
                            } else {
                                Mutability::Immutable
                            },
                        });
                    }
                }
                let provenance = decl.provenance.as_ref().map(|prov| Provenance {
                    source: prov.source.clone(),
                    description: prov.description.clone(),
                });
                materials.push(MaterialNode {
                    id: node_id(&decl.name.text),
                    type_id: semantic_type_id(&decl.name.text),
                    properties,
                    state: match &decl.state {
                        Some(state) => MaterialState::Declared(state.text.clone()),
                        None => MaterialState::Undeclared,
                    },
                    provenance,
                    effects: material_effects,
                    span: decl.span,
                });
            }
            Item::Symbol(decl) => {
                if let Some(expr) = &decl.type_expr {
                    resolve_type_expr_with(
                        expr,
                        &declared,
                        config.target_abi,
                        visibility,
                        &mut diagnostics,
                    );
                }
                let mut properties = Vec::new();
                for property in &decl.properties {
                    if let Some(ty) = property_type(
                        property,
                        &declared,
                        config.target_abi,
                        visibility,
                        &mut diagnostics,
                    ) {
                        properties.push(SymbolProperty {
                            property_id: property.name.text.clone(),
                            value_type: ty,
                        });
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
                let authority = resolve_authority(
                    decl,
                    &capabilities,
                    &module.header.capabilities,
                    &mut diagnostics,
                );
                if decl.intent.trim().is_empty() {
                    diagnostics.push(Diagnostic::error(
                        DiagnosticCode::K601,
                        format!("meaning `{}` requires a non-empty intent", decl.name.text),
                        Some(decl.intent_span),
                    ));
                }
                if decl.conditions.is_empty() {
                    diagnostics.push(Diagnostic::error(
                        DiagnosticCode::K601,
                        format!(
                            "meaning `{}` requires at least one explicit condition",
                            decl.name.text
                        ),
                        Some(decl.conditions_span.unwrap_or(decl.span)),
                    ));
                }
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
                        require_runtime_check: evidence_effects != 0 || decl.require_runtime_check,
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
                check_harmony_text_spans(decl, kind, &mut diagnostics);
                let relation_span = decl
                    .mapping_span
                    .or(decl.condition_span)
                    .unwrap_or(decl.span);
                let constraint_span = decl
                    .condition_span
                    .or(decl.mapping_span)
                    .unwrap_or(decl.span);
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
                    span: relation_span,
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
                    span: constraint_span,
                });
            }
            Item::Function(decl) => {
                if !decl.type_params.is_empty() {
                    mono.register(decl, index, &mut diagnostics);
                    continue;
                }
                let mut params = Vec::new();
                let mut param_types = Vec::new();
                for param in &decl.params {
                    let (ty, span) = match &param.type_expr {
                        Some(expr) => (
                            resolve_type_expr_with(
                                expr,
                                &declared,
                                config.target_abi,
                                visibility,
                                &mut diagnostics,
                            ),
                            expr.span,
                        ),
                        None => {
                            check_type_visibility(
                                &param.ty.name,
                                param.ty.span,
                                visibility,
                                &mut diagnostics,
                            );
                            (Type::parse_name(&param.ty.name), param.ty.span)
                        }
                    };
                    if let Some(ty) = ty {
                        check_executable_type(
                            &ty,
                            span,
                            &format!("parameter `{}`", param.name.text),
                            config.target_abi,
                            &mut diagnostics,
                        );
                        params.push(KsirParam {
                            name: param.name.text.clone(),
                            ty: ty.clone(),
                        });
                        param_types.push(ty);
                    } else if param.type_expr.is_none() {
                        diagnostics.push(Diagnostic::error(
                            DiagnosticCode::K301,
                            format!("unknown parameter type `{}`", param.ty.name),
                            Some(span),
                        ));
                    }
                }
                let return_types = match (&decl.type_expr, decl.return_type_explicit) {
                    (Some(expr), _) => resolve_type_expr_with(
                        expr,
                        &declared,
                        config.target_abi,
                        visibility,
                        &mut diagnostics,
                    )
                    .map(|ty| {
                        check_executable_type(
                            &ty,
                            decl.return_type_span,
                            "return type",
                            config.target_abi,
                            &mut diagnostics,
                        );
                        normalize_returns(ty)
                    })
                    .unwrap_or_default(),
                    (None, true) => {
                        check_type_visibility(
                            &decl.returns.name,
                            decl.return_type_span,
                            visibility,
                            &mut diagnostics,
                        );
                        Type::parse_name(&decl.returns.name)
                            .map(|ty| {
                                check_executable_type(
                                    &ty,
                                    decl.return_type_span,
                                    "return type",
                                    config.target_abi,
                                    &mut diagnostics,
                                );
                                normalize_returns(ty)
                            })
                            .unwrap_or_else(|| {
                                diagnostics.push(Diagnostic::error(
                                    DiagnosticCode::K301,
                                    format!("unknown return type `{}`", decl.returns.name),
                                    Some(decl.return_type_span),
                                ));
                                Vec::new()
                            })
                    }
                    (None, false) => Vec::new(),
                };
                mono.signatures
                    .insert(decl.name.text.clone(), (param_types, return_types.clone()));
                function_types[index] = Some((params, return_types));
            }
        }
    }

    let mut functions = Vec::new();
    for (index, item) in module.items.iter().enumerate() {
        if let Item::Function(decl) = item {
            let Some((params, returns)) = function_types[index].clone() else {
                continue;
            };
            let mut checker = expr::FunctionChecker::new(
                &mut mono,
                &declared,
                &capabilities,
                effects,
                config.target_abi,
                visibility,
                &mut diagnostics,
                None,
            );
            let body = checker.check_body(&params, &decl.body, &returns, decl.span);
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

    // ADR-039: check monomorphized instance bodies in deterministic discovery order.
    let mut instance_ordinal = 0usize;
    while let Some(instance) = mono.pop_queue() {
        let Item::Function(decl) = &module.items[instance.decl_index] else {
            continue;
        };
        let type_params: HashSet<String> = instance.bindings.keys().cloned().collect();
        mono.push_active(instance.name.clone());
        let mut checker = expr::FunctionChecker::new(
            &mut mono,
            &declared,
            &capabilities,
            effects,
            config.target_abi,
            visibility,
            &mut diagnostics,
            Some((type_params, instance.bindings.clone())),
        );
        let body = checker.check_body(&instance.params, &decl.body, &instance.returns, decl.span);
        let function_effects = checker.effects;
        mono.pop_active();
        if !effect_compatible(effects, function_effects) {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K301,
                format!(
                    "function `{}` exercises effects not declared by the module",
                    instance.name
                ),
                Some(decl.span),
            ));
        }
        functions.push(KsirFunction {
            id: FunctionId((module.items.len() + instance_ordinal) as u32),
            name: instance.name,
            params: instance.params,
            returns: instance.returns,
            effects: function_effects,
            body,
            span: decl.span,
        });
        instance_ordinal += 1;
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

/// Build the `knot-types` representation of declared top-level types so that
/// `TypeExpression` nodes can refer to them (§5.4, §5.5).
fn declared_types(
    module: &Module,
    target_abi: u16,
    visibility: Option<&VisibilityCheck>,
    diagnostics: &mut Vec<Diagnostic>,
) -> HashMap<String, Type> {
    let mut declared = HashMap::new();
    for decl in &module.type_decls {
        let name = decl.name.text.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let ty = if !decl.variants.is_empty() {
            let mut variants = Vec::new();
            for variant in &decl.variants {
                let payload: Vec<Type> = variant
                    .payload
                    .as_ref()
                    .and_then(|payload| {
                        resolve_type_expr_with(
                            payload,
                            &declared,
                            target_abi,
                            visibility,
                            diagnostics,
                        )
                    })
                    .into_iter()
                    .collect();
                variants.push((variant.name.text.clone(), payload));
            }
            Type::Enum(EnumType {
                name: name.clone(),
                variants,
            })
        } else {
            let mut fields = Vec::new();
            for field in &decl.fields {
                if let Some(field_ty) = resolve_type_expr_with(
                    &field.ty,
                    &declared,
                    target_abi,
                    visibility,
                    diagnostics,
                ) {
                    fields.push((field.name.text.clone(), field_ty));
                }
            }
            Type::Struct(StructType {
                name: name.clone(),
                fields,
            })
        };
        declared.insert(name, ty);
    }
    declared
}

fn check_type_visibility(
    name: &str,
    span: Span,
    visibility: Option<&VisibilityCheck>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if let Some(check) = visibility {
        check.check(name, ExportKind::Type, span, diagnostics);
    }
}

/// Resolve a structured AST type expression through `Type::parse_expr`,
/// falling back to declared top-level types and emitting `K301` on failure.
fn resolve_type_expr(
    expr: &TypeExpression,
    declared: &HashMap<String, Type>,
    visibility: Option<&VisibilityCheck>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Type> {
    let spelling = expr.kind.display();
    if let Some(ty) = Type::parse_expr(&spelling) {
        return Some(ty);
    }
    if let StructuredType::Base(name) = &expr.kind {
        check_type_visibility(name, expr.span, visibility, diagnostics);
        if let Some(ty) = declared.get(name) {
            return Some(ty.clone());
        }
    }
    if let StructuredType::Applied(name, _) = &expr.kind {
        check_type_visibility(name, expr.span, visibility, diagnostics);
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::K301,
            format!(
                "generic type `{name}<...>` is not supported; only `Option<T>` and `Result<T, E>` are built in"
            ),
            Some(expr.span),
        ));
        return None;
    }
    diagnostics.push(Diagnostic::error(
        DiagnosticCode::K301,
        format!("unknown or unsupported type `{spelling}`"),
        Some(expr.span),
    ));
    None
}

/// ABI 2 type resolution: recursively resolves declared types inside composite
/// type expressions (`Option<Point>`, `[Point; 4]`, `(Point, u64)`), while ABI 1
/// keeps the frozen resolution path verbatim.
pub(crate) fn resolve_type_expr_with(
    expr: &TypeExpression,
    declared: &HashMap<String, Type>,
    target_abi: u16,
    visibility: Option<&VisibilityCheck>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Type> {
    if target_abi != 2 {
        return resolve_type_expr(expr, declared, visibility, diagnostics);
    }
    let spelling = expr.kind.display();
    if let Some(ty) =
        resolve_structured_type(&expr.kind, declared, 0, expr.span, visibility, diagnostics)
    {
        return Some(ty);
    }
    if let Some(ty) = Type::parse_expr(&spelling) {
        return Some(ty);
    }
    if let StructuredType::Applied(name, _) = &expr.kind {
        check_type_visibility(name, expr.span, visibility, diagnostics);
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::K301,
            format!(
                "generic type `{name}<...>` is not supported; only `Option<T>` and `Result<T, E>` are built in"
            ),
            Some(expr.span),
        ));
        return None;
    }
    diagnostics.push(Diagnostic::error(
        DiagnosticCode::K301,
        format!("unknown or unsupported type `{spelling}`"),
        Some(expr.span),
    ));
    None
}

pub(crate) fn resolve_structured_type(
    expr: &StructuredType,
    declared: &HashMap<String, Type>,
    depth: usize,
    ref_span: Span,
    visibility: Option<&VisibilityCheck>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Type> {
    const MAX_TYPE_DEPTH: usize = knot_types::STAGE_A_MAX_DEPTH;
    if depth > MAX_TYPE_DEPTH {
        return None;
    }
    let next = depth + 1;
    match expr {
        StructuredType::Base(name) => {
            check_type_visibility(name, ref_span, visibility, diagnostics);
            Type::parse_expr(name).or_else(|| declared.get(name).cloned())
        }
        StructuredType::Tuple(items) => {
            let mut resolved = Vec::with_capacity(items.len());
            for item in items {
                resolved.push(resolve_structured_type(
                    item,
                    declared,
                    next,
                    ref_span,
                    visibility,
                    diagnostics,
                )?);
            }
            Some(Type::Tuple(resolved))
        }
        StructuredType::Array(inner, len) => Some(Type::Array(
            Box::new(resolve_structured_type(
                inner,
                declared,
                next,
                ref_span,
                visibility,
                diagnostics,
            )?),
            *len,
        )),
        StructuredType::Option(inner) => Some(Type::Option(Box::new(resolve_structured_type(
            inner,
            declared,
            next,
            ref_span,
            visibility,
            diagnostics,
        )?))),
        StructuredType::Result(ok, err) => Some(Type::Result(
            Box::new(resolve_structured_type(
                ok,
                declared,
                next,
                ref_span,
                visibility,
                diagnostics,
            )?),
            Box::new(resolve_structured_type(
                err,
                declared,
                next,
                ref_span,
                visibility,
                diagnostics,
            )?),
        )),
        StructuredType::Reference(inner) => Some(Type::Reference(Box::new(
            resolve_structured_type(inner, declared, next, ref_span, visibility, diagnostics)?,
        ))),
        StructuredType::Applied(name, args) => {
            check_type_visibility(name, ref_span, visibility, diagnostics);
            // Generic type applications are parsed generically but no generic
            // type declarations exist in ABI 1 or Stage A; only `Option` and
            // `Result` are built in and they are normalized to their own
            // `StructuredType` variants by the parser.
            let _ = args;
            None
        }
    }
}

fn property_type(
    property: &PropertyDecl,
    declared: &HashMap<String, Type>,
    target_abi: u16,
    visibility: Option<&VisibilityCheck>,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Type> {
    let (ty, span) = match &property.type_expr {
        Some(expr) => (
            resolve_type_expr_with(expr, declared, target_abi, visibility, diagnostics),
            expr.span,
        ),
        None => {
            check_type_visibility(&property.ty.name, property.ty.span, visibility, diagnostics);
            (Type::parse_name(&property.ty.name), property.ty.span)
        }
    };
    if let Some(ty) = ty {
        check_executable_type(
            &ty,
            span,
            &format!("property `{}`", property.name.text),
            target_abi,
            diagnostics,
        );
        Some(ty)
    } else if property.type_expr.is_none() {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::K301,
            format!("unknown property type `{}`", property.ty.name),
            Some(span),
        ));
        None
    } else {
        None
    }
}

pub(crate) fn check_executable_type(
    ty: &Type,
    span: Span,
    label: &str,
    target_abi: u16,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let executable = if target_abi == 2 {
        ty.is_stage_a_executable()
    } else {
        ty.is_lbm_executable()
    };
    if !executable {
        let message = if target_abi == 2 {
            format!(
                "{label} has non-executable Stage A type {} (ADR-034; Stage B constructs require a separate decision)",
                ty.display()
            )
        } else {
            // Frozen 0.1 diagnostic text must stay byte-identical.
            format!("{label} has non-executable type {}", ty.display())
        };
        diagnostics.push(Diagnostic::error(DiagnosticCode::K301, message, Some(span)));
    }
}

fn normalize_returns(ty: Type) -> Vec<Type> {
    if ty == Type::unit() {
        Vec::new()
    } else {
        vec![ty]
    }
}

/// Resolve meaning authority from `authority_kind` and `authorized_by`.
///
/// `Authorized` is only accepted when `authorized_by` matches a declared
/// capability's id or resource; otherwise the meaning stays `Declared` so
/// source text cannot forge a static authorization (ARCH-003 §6.6 / H3).
fn resolve_authority(
    decl: &knot_ast::MeaningDecl,
    capabilities: &[CapabilitySpec],
    capability_decls: &[knot_ast::CapabilityDecl],
    diagnostics: &mut Vec<Diagnostic>,
) -> MeaningAuthority {
    if decl.authority.text == "Verified" {
        diagnostics.push(Diagnostic::error(
            DiagnosticCode::K601,
            format!(
                "meaning `{}` cannot declare `Verified` authority; the compiler MUST NOT assign Verified from source text",
                decl.name.text
            ),
            Some(decl.authority.span),
        ));
        return MeaningAuthority::Declared;
    }
    match decl.authority_kind.as_deref() {
        Some("Declared") => MeaningAuthority::Declared,
        Some("Derived") => MeaningAuthority::Derived,
        Some("Authorized") => {
            let grant = decl
                .authorized_by
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty());
            let matched = grant.and_then(|id| {
                capabilities
                    .iter()
                    .find(|capability| capability.id == id || capability.resource == id)
            });
            if matched.is_some() {
                MeaningAuthority::Authorized
            } else {
                let mut diagnostic = Diagnostic::error(
                    DiagnosticCode::K601,
                    format!(
                        "meaning `{}` declares `Authorized` authority without a traceable capability grant{}",
                        decl.name.text,
                        grant
                            .map(|id| format!(" matching `{id}`"))
                            .unwrap_or_default()
                    ),
                    Some(decl.authorized_by_span.unwrap_or(decl.authority.span)),
                );
                if let Some(capability) = capabilities.first() {
                    let span = capability_decls
                        .iter()
                        .find(|declared_cap| declared_cap.id.text == capability.id)
                        .map(|declared_cap| {
                            declared_cap.resource_span.unwrap_or(declared_cap.id_span)
                        });
                    diagnostic = diagnostic.with_related(RelatedDiagnostic {
                        code: DiagnosticCode::K601,
                        message: format!(
                            "declared capability `{}` targets `{}`",
                            capability.id, capability.resource
                        ),
                        span,
                    });
                }
                diagnostics.push(diagnostic);
                MeaningAuthority::Declared
            }
        }
        Some(other) => {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K601,
                format!("unknown authority kind `{other}`"),
                Some(decl.authority.span),
            ));
            MeaningAuthority::Declared
        }
        None => match MeaningAuthority::parse_name(&decl.authority.text) {
            Some(authority) => authority,
            None => {
                diagnostics.push(Diagnostic::error(
                    DiagnosticCode::K601,
                    format!("unknown authority `{}`", decl.authority.text),
                    Some(decl.authority.span),
                ));
                MeaningAuthority::Declared
            }
        },
    }
}

fn check_harmony_text_spans(
    decl: &knot_ast::HarmonyDecl,
    kind: HarmonyRelationKind,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if let (Some(text), Some(span)) = (&decl.mapping, decl.mapping_span) {
        if text.trim().is_empty() {
            diagnostics.push(Diagnostic::error(
                DiagnosticCode::K701,
                "mapping rule must not be empty",
                Some(span),
            ));
        }
    }
    if let (Some(text), Some(span)) = (&decl.condition, decl.condition_span) {
        if text.trim().is_empty() {
            let code = match kind {
                HarmonyRelationKind::SymbolMeaning => DiagnosticCode::K702,
                HarmonyRelationKind::MaterialMeaning => DiagnosticCode::K703,
                _ => DiagnosticCode::K701,
            };
            diagnostics.push(Diagnostic::error(
                code,
                "condition must not be empty",
                Some(span),
            ));
        }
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
        BinOp::Rem => (BinaryOp::Rem, knot_ksir::KsirBinaryOp::Rem),
        BinOp::Eq => (BinaryOp::Eq, knot_ksir::KsirBinaryOp::Eq),
        BinOp::Ne => (BinaryOp::Ne, knot_ksir::KsirBinaryOp::Ne),
        BinOp::Lt => (BinaryOp::Lt, knot_ksir::KsirBinaryOp::Lt),
        BinOp::Le => (BinaryOp::Le, knot_ksir::KsirBinaryOp::Le),
        BinOp::Ge => (BinaryOp::Ge, knot_ksir::KsirBinaryOp::Ge),
        BinOp::And => (BinaryOp::And, knot_ksir::KsirBinaryOp::And),
        BinOp::Or => (BinaryOp::Or, knot_ksir::KsirBinaryOp::Or),
        // `>` is flipped to `<` with swapped operands before reaching this map.
        BinOp::Gt => (BinaryOp::Lt, knot_ksir::KsirBinaryOp::Lt),
    }
}

/// Convert an AST unary operator to the type-checker operator.
pub(crate) fn unary_op(op: knot_ast::UnaryOp) -> (knot_types::UnaryOp, knot_ksir::KsirUnaryOp) {
    match op {
        knot_ast::UnaryOp::Not => (knot_types::UnaryOp::Not, knot_ksir::KsirUnaryOp::Not),
    }
}
