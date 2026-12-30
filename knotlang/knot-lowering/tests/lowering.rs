//! Lowering refusal rules (ARCH-003 §8.2–§8.5) and deterministic SSA join order (§11.1).

use knot_diagnostics::{DiagnosticCode, Span};
use knot_harmony::{HarmonyCheck, HarmonyEvidence, HarmonyResult, HarmonyStatus, verify};
use knot_ksir::{
    BudgetSpec, CapabilitySpec, ConstraintId, FunctionId, HarmonyConstraint, HarmonyRelation,
    HarmonyRelationKind, KSIR_VERSION, KsirBinaryOp, KsirExpr, KsirFunction, KsirHeader,
    KsirModule, KsirParam, KsirStmt, MappingDefinition, RelationId, canonical_bytes,
};
use knot_lowering::{LoweringContext, LoweringError, lower_ksir};
use knot_material::{MaterialNode, MaterialProperty, MaterialState, Mutability};
use knot_meaning::{
    EvidencePolicy, Goal, Intent, IntentScope, MeaningAuthority, MeaningCondition, MeaningNode,
    Priority,
};
use knot_symbol::{RepresentationKind, SymbolNode, SymbolProperty};
use knot_types::{NodeId, PrimitiveType, SemanticTypeId, Type};
use lbm_verifier::VerifyPolicy;

const FS_READ: u64 = 1 << 0;

fn span() -> Span {
    Span::default()
}

fn u64_lit(value: u64) -> KsirExpr {
    KsirExpr::Int(value, Type::u64(), span())
}

fn var(name: &str) -> KsirExpr {
    KsirExpr::Var(name.into(), Type::u64(), span())
}

fn let_u64(name: &str, value: KsirExpr) -> KsirStmt {
    KsirStmt::Let {
        name: name.into(),
        ty: Type::u64(),
        value,
        span: span(),
    }
}

fn binary(op: KsirBinaryOp, lhs: KsirExpr, rhs: KsirExpr, ty: Type) -> KsirExpr {
    KsirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
        span: span(),
    }
}

fn base_module() -> KsirModule {
    KsirModule {
        header: KsirHeader {
            ksir_version: KSIR_VERSION.into(),
            module_id: "knot.test.lowering".into(),
            source_hash: "00".repeat(32),
            target_abi: 1,
        },
        effects: 0,
        capabilities: Vec::new(),
        budget: BudgetSpec::default(),
        materials: vec![MaterialNode {
            id: NodeId("Counter".into()),
            type_id: SemanticTypeId("CounterType".into()),
            properties: vec![MaterialProperty {
                property_id: "value".into(),
                value_type: Type::u64(),
                mutability: Mutability::Immutable,
            }],
            state: MaterialState::Declared("Ready".into()),
            provenance: None,
            effects: 0,
            span: span(),
        }],
        symbols: vec![SymbolNode {
            id: NodeId("CountView".into()),
            type_id: SemanticTypeId("CountViewType".into()),
            representation: RepresentationKind::Scalar,
            source: Some(NodeId("Counter".into())),
            properties: vec![SymbolProperty {
                property_id: "view".into(),
                value_type: Type::u64(),
            }],
            span: span(),
        }],
        meanings: vec![MeaningNode {
            id: NodeId("Compute".into()),
            type_id: SemanticTypeId("ComputeType".into()),
            intent: Intent {
                goal: Goal {
                    description: "compute deterministic result".into(),
                },
                scope: IntentScope {
                    target: NodeId("Counter".into()),
                },
                priority: Priority(1),
            },
            conditions: vec![MeaningCondition {
                description: "pure state".into(),
            }],
            authority: MeaningAuthority::Declared,
            evidence_policy: EvidencePolicy {
                allowed_effects: 0,
                require_runtime_check: false,
            },
            span: span(),
        }],
        relations: vec![
            HarmonyRelation {
                id: RelationId("rel_material_symbol".into()),
                source: NodeId("Counter".into()),
                target: NodeId("CountView".into()),
                kind: HarmonyRelationKind::MaterialSymbol,
                mapping: MappingDefinition {
                    rule: "scalar projection".into(),
                    declared: true,
                },
                constraints: Vec::new(),
                span: span(),
            },
            HarmonyRelation {
                id: RelationId("rel_symbol_meaning".into()),
                source: NodeId("CountView".into()),
                target: NodeId("Compute".into()),
                kind: HarmonyRelationKind::SymbolMeaning,
                mapping: MappingDefinition {
                    rule: "declared intent".into(),
                    declared: true,
                },
                constraints: Vec::new(),
                span: span(),
            },
            HarmonyRelation {
                id: RelationId("rel_material_meaning".into()),
                source: NodeId("Counter".into()),
                target: NodeId("Compute".into()),
                kind: HarmonyRelationKind::MaterialMeaning,
                mapping: MappingDefinition {
                    rule: "pure state".into(),
                    declared: true,
                },
                constraints: Vec::new(),
                span: span(),
            },
        ],
        constraints: Vec::new(),
        functions: vec![simple_main()],
    }
}

fn simple_main() -> KsirFunction {
    KsirFunction {
        id: FunctionId(0),
        name: "main".into(),
        params: Vec::new(),
        returns: vec![Type::u64()],
        effects: 0,
        body: vec![
            let_u64("a", u64_lit(1024)),
            KsirStmt::Return {
                value: Some(var("a")),
                span: span(),
            },
        ],
        span: span(),
    }
}

fn assert_k801_contains(error: &LoweringError, needle: &str) {
    assert!(
        error
            .diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K801 && d.message.contains(needle)),
        "expected K801 containing `{needle}`, got: {error}"
    );
}

fn lower_with_fresh_harmony(
    ksir: &KsirModule,
) -> Result<knot_lowering::LoweringResult, LoweringError> {
    let harmony = verify(ksir);
    lower_ksir(ksir, &harmony, &LoweringContext::default())
}

fn forged_passing_harmony() -> HarmonyResult {
    HarmonyResult {
        passed: true,
        has_undetermined: false,
        statuses: HarmonyCheck::ALL
            .iter()
            .map(|check| (*check, HarmonyStatus::Valid))
            .collect(),
        diagnostics: Vec::new(),
        evidence: Vec::new(),
        relation_statuses: Vec::new(),
    }
}

fn canonical_binary(module: &lbm_ir::Module) -> Vec<u8> {
    let canonical = lbm_encoder::encode_to_canonical(module.clone()).expect("canonical encoding");
    lbm_encoder::encode_canonical(&canonical).to_vec()
}

#[test]
fn rule1_rejects_unresolved_mandatory_constraint_and_forged_harmony() {
    let mut ksir = base_module();
    ksir.constraints.push(HarmonyConstraint {
        id: ConstraintId("must_read".into()),
        subject: NodeId("Counter".into()),
        required_effect: FS_READ,
        required_capability: None,
        condition: None,
        mandatory: true,
        evidence_policy: FS_READ,
        span: span(),
    });
    let error = lower_ksir(
        &ksir,
        &forged_passing_harmony(),
        &LoweringContext::default(),
    )
    .expect_err("forged harmony must not bypass mandatory constraint check");
    assert_k801_contains(&error, "mandatory constraint");
    assert_k801_contains(&error, "inconsistent with KSIR verification");
}

#[test]
fn rule2_rejects_meaning_authorization_without_matching_capability() {
    let mut ksir = base_module();
    ksir.effects = FS_READ;
    ksir.meanings[0].evidence_policy.allowed_effects = FS_READ;
    ksir.meanings[0].authority = MeaningAuthority::Authorized;
    let error = lower_with_fresh_harmony(&ksir)
        .expect_err("meaning requiring effects without a capability must be rejected");
    assert_k801_contains(&error, "requires authorization but no matching capability");
}

#[test]
fn rule3_rejects_ill_typed_equality() {
    let mut ksir = base_module();
    ksir.functions[0].body = vec![
        KsirStmt::Let {
            name: "flag".into(),
            ty: Type::bool(),
            value: binary(
                KsirBinaryOp::Eq,
                KsirExpr::Bytes(b"a".to_vec(), Type::Primitive(PrimitiveType::Bytes), span()),
                KsirExpr::Bytes(b"b".to_vec(), Type::Primitive(PrimitiveType::Bytes), span()),
                Type::bool(),
            ),
            span: span(),
        },
        KsirStmt::Return {
            value: Some(u64_lit(1)),
            span: span(),
        },
    ];
    let error =
        lower_with_fresh_harmony(&ksir).expect_err("EQ on bytes has no legal BSIR 0.1 opcode");
    assert_k801_contains(&error, "requires u64 operands");
}

#[test]
fn rule3_rejects_unknown_or_mismatched_call_and_unpropagated_effects() {
    let mut ksir = base_module();
    ksir.functions.push(KsirFunction {
        id: FunctionId(1),
        name: "helper".into(),
        params: vec![KsirParam {
            name: "x".into(),
            ty: Type::u64(),
        }],
        returns: vec![Type::u64()],
        effects: FS_READ,
        body: vec![KsirStmt::Return {
            value: Some(var("x")),
            span: span(),
        }],
        span: span(),
    });
    // Unknown callee.
    ksir.functions[0].body = vec![KsirStmt::Return {
        value: Some(KsirExpr::Call {
            name: "missing".into(),
            args: vec![u64_lit(1)],
            ty: Type::u64(),
            span: span(),
        }),
        span: span(),
    }];
    let error = lower_with_fresh_harmony(&ksir).expect_err("undefined call must be rejected");
    assert_k801_contains(&error, "calls undefined function");

    // Wrong argument type (module declares the callee's effect so the call
    // itself is reached in SSA lowering).
    ksir.effects = FS_READ;
    ksir.functions[0].body = vec![KsirStmt::Return {
        value: Some(KsirExpr::Call {
            name: "helper".into(),
            args: vec![KsirExpr::Bytes(
                b"x".to_vec(),
                Type::Primitive(PrimitiveType::Bytes),
                span(),
            )],
            ty: Type::u64(),
            span: span(),
        }),
        span: span(),
    }];
    let error = lower_with_fresh_harmony(&ksir).expect_err("mismatched call must be rejected");
    assert_k801_contains(&error, "expects (u64)");

    // Callee effects cannot be propagated beyond the module declaration.
    ksir.effects = 0;
    ksir.functions[0].body = vec![KsirStmt::Return {
        value: Some(KsirExpr::Call {
            name: "helper".into(),
            args: vec![u64_lit(1)],
            ty: Type::u64(),
            span: span(),
        }),
        span: span(),
    }];
    let error = lower_with_fresh_harmony(&ksir).expect_err("unpropagated effects must be rejected");
    assert_k801_contains(&error, "propagates effects");
}

#[test]
fn rule4_rejects_budget_fields_ceilings_and_static_fuel_lower_bound() {
    let cases: [(BudgetSpec, &str); 6] = [
        (
            BudgetSpec {
                input: 0,
                ..BudgetSpec::default()
            },
            "resource budget",
        ),
        (
            BudgetSpec {
                capcalls: 0,
                ..BudgetSpec::default()
            },
            "resource budget",
        ),
        (
            BudgetSpec {
                fuel: 1,
                ..BudgetSpec::default()
            },
            "static fuel lower bound",
        ),
        (
            BudgetSpec {
                fuel: u64::MAX,
                ..BudgetSpec::default()
            },
            "resource budget",
        ),
        (
            BudgetSpec {
                capcalls: u32::MAX,
                ..BudgetSpec::default()
            },
            "resource budget",
        ),
        (
            BudgetSpec {
                input: u64::MAX,
                ..BudgetSpec::default()
            },
            "resource budget",
        ),
    ];
    for (budget, needle) in cases {
        let mut ksir = base_module();
        ksir.budget = budget;
        let error = lower_with_fresh_harmony(&ksir).expect_err("invalid budget must be rejected");
        assert_k801_contains(&error, needle);
    }
}

#[test]
fn rule5_rejects_unsupported_abi_capability_operation_and_effect_bits() {
    let mut ksir = base_module();
    ksir.header.target_abi = 2;
    let error = lower_with_fresh_harmony(&ksir).expect_err("unsupported ABI must be rejected");
    assert_k801_contains(&error, "target LBM ABI does not support");

    let mut ksir = base_module();
    ksir.effects = 1 << 8; // STATE_MUTATE declared, no capability
    ksir.capabilities.push(CapabilitySpec {
        id: "cap.spawn".into(),
        operation: "PROCESS_SPAWN".into(),
        resource: "process".into(),
        quota: 1,
    });
    let error = lower_with_fresh_harmony(&ksir).expect_err("unknown operation must be rejected");
    assert_k801_contains(&error, "outside the LBM 0.1 ABI vocabulary");

    let mut ksir = base_module();
    ksir.effects = 1 << 40;
    let error = lower_with_fresh_harmony(&ksir).expect_err("unknown effect bits must be rejected");
    assert_k801_contains(&error, "refusing to degrade to PURE");
}

#[test]
fn rule6_rejects_runtime_check_with_operation_effect_mismatch() {
    let mut ksir = base_module();
    ksir.effects = FS_READ;
    ksir.capabilities.push(CapabilitySpec {
        id: "cap.pure".into(),
        operation: "HASH_COMPUTE".into(),
        resource: "hash".into(),
        quota: 1,
    });
    let mut harmony = verify(&ksir);
    harmony.evidence.push(HarmonyEvidence {
        check: HarmonyCheck::MaterialSymbolConsistency,
        status: HarmonyStatus::Undetermined,
        subject: "rel_material_symbol".into(),
        required_effect: FS_READ,
        required_capability: Some(0),
        require_runtime_check: true,
    });
    let error = lower_ksir(&ksir, &harmony, &LoweringContext::default())
        .expect_err("pure capability cannot satisfy FS_READ runtime check");
    assert_k801_contains(&error, "does not match required effect");
}

#[test]
fn rule7_rejects_runtime_check_without_explicit_capability() {
    let mut ksir = base_module();
    ksir.effects = FS_READ;
    let mut harmony = verify(&ksir);
    harmony.evidence.push(HarmonyEvidence {
        check: HarmonyCheck::MaterialSymbolConsistency,
        status: HarmonyStatus::Undetermined,
        subject: "rel_material_symbol".into(),
        required_effect: FS_READ,
        required_capability: None,
        require_runtime_check: true,
    });
    let error = lower_ksir(&ksir, &harmony, &LoweringContext::default())
        .expect_err("runtime check without capability must be rejected");
    assert_k801_contains(&error, "has no explicit capability or condition");
}

fn multi_variable_branch_module() -> KsirModule {
    let mut ksir = base_module();
    ksir.functions[0] = KsirFunction {
        id: FunctionId(0),
        name: "main".into(),
        params: vec![
            KsirParam {
                name: "a".into(),
                ty: Type::u64(),
            },
            KsirParam {
                name: "b".into(),
                ty: Type::u64(),
            },
        ],
        returns: vec![Type::u64()],
        effects: 0,
        body: vec![
            let_u64(
                "x",
                binary(KsirBinaryOp::Add, var("a"), u64_lit(1), Type::u64()),
            ),
            let_u64(
                "y",
                binary(KsirBinaryOp::Add, var("b"), u64_lit(2), Type::u64()),
            ),
            let_u64(
                "z",
                binary(KsirBinaryOp::Mul, var("a"), var("b"), Type::u64()),
            ),
            KsirStmt::If {
                condition: binary(KsirBinaryOp::Lt, var("x"), var("y"), Type::bool()),
                then_body: vec![
                    let_u64(
                        "x",
                        binary(KsirBinaryOp::Add, var("x"), u64_lit(3), Type::u64()),
                    ),
                    let_u64(
                        "y",
                        binary(KsirBinaryOp::Add, var("y"), u64_lit(4), Type::u64()),
                    ),
                ],
                else_body: vec![
                    let_u64(
                        "x",
                        binary(KsirBinaryOp::Add, var("x"), u64_lit(5), Type::u64()),
                    ),
                    let_u64(
                        "y",
                        binary(KsirBinaryOp::Add, var("y"), u64_lit(6), Type::u64()),
                    ),
                ],
                span: span(),
            },
            KsirStmt::Return {
                value: Some(binary(
                    KsirBinaryOp::Add,
                    binary(KsirBinaryOp::Add, var("x"), var("y"), Type::u64()),
                    var("z"),
                    Type::u64(),
                )),
                span: span(),
            },
        ],
        span: span(),
    };
    ksir
}

#[test]
fn multi_variable_join_is_deterministic_and_verifies() {
    let ksir = multi_variable_branch_module();
    let harmony = verify(&ksir);
    assert!(harmony.passed, "fixture must pass harmony");
    let input_bytes = canonical_bytes(&ksir);
    let mut expected: Option<Vec<u8>> = None;
    for _ in 0..20 {
        let result = lower_ksir(&ksir, &harmony, &LoweringContext::default())
            .expect("multi-variable branch lowering");
        let bytes = canonical_binary(&result.module);
        match &expected {
            None => expected = Some(bytes),
            Some(first) => assert_eq!(first, &bytes, "canonical bytes changed between runs"),
        }
        let canonical = lbm_encoder::encode_to_canonical(result.module.clone()).unwrap();
        lbm_verifier::verify(&canonical, &VerifyPolicy::default())
            .expect("LBM 0.1 verifier must accept lowered BSIR");
        assert!(
            result
                .metadata
                .semantic_mapping
                .iter()
                .any(|mapping| mapping.lbm_representation.contains("types[")
                    && mapping.lbm_representation.contains(".semantic_tag=")),
            "semantic mapping must reference real BSIR type tags"
        );
        assert!(
            result
                .metadata
                .dropped_semantics
                .iter()
                .any(|entry| entry.contains("material")),
            "unrepresentable semantics must be recorded"
        );
    }
    assert_eq!(canonical_bytes(&ksir), input_bytes);
}

#[test]
fn semantic_tags_are_attached_to_three_source_types() {
    let ksir = base_module();
    let result = lower_with_fresh_harmony(&ksir).expect("base module lowers");
    let tags: Vec<&str> = result
        .module
        .types
        .iter()
        .filter_map(|(_, definition)| definition.semantic_tag.as_deref())
        .collect();
    assert_eq!(
        tags,
        vec![
            "material.CounterType",
            "symbol.CountViewType",
            "meaning.ComputeType"
        ]
    );
    assert!(!result.metadata.dropped_semantics.is_empty());
}
