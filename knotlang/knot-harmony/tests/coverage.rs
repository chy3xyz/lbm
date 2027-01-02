//! P1-4: deterministic coverage of KSIR `cap` calls by Harmony evidence.

use knot_diagnostics::Span;
use knot_harmony::{HarmonyCheck, HarmonyEvidence, HarmonyResult, HarmonyStatus, coverage, verify};
use knot_ksir::{
    BudgetSpec, CapabilitySpec, ConstraintId, HarmonyConstraint, HarmonyRelation,
    HarmonyRelationKind, KsirBinaryOp, KsirExpr, KsirFunction, KsirHeader, KsirModule, KsirStmt,
    MappingDefinition, RelationId,
};
use knot_material::{MaterialNode, MaterialProperty, MaterialState, Mutability, Provenance};
use knot_meaning::{
    EvidencePolicy, Goal, Intent, IntentScope, MeaningAuthority, MeaningCondition, MeaningNode,
    Priority,
};
use knot_symbol::{RepresentationKind, SymbolNode, SymbolProperty};
use knot_types::{NodeId, SemanticTypeId, Type};

fn span() -> Span {
    Span::default()
}

fn node(name: &str) -> NodeId {
    NodeId::new(name)
}

fn type_id(name: &str) -> SemanticTypeId {
    SemanticTypeId::new(name)
}

fn material(name: &str) -> MaterialNode {
    MaterialNode {
        id: node(name),
        type_id: type_id(name),
        properties: vec![MaterialProperty {
            property_id: "value".into(),
            value_type: Type::u64(),
            mutability: Mutability::Immutable,
        }],
        state: MaterialState::Declared("Ready".into()),
        provenance: None,
        effects: 0,
        span: span(),
    }
}

fn symbol(name: &str, source: &str) -> SymbolNode {
    SymbolNode {
        id: node(name),
        type_id: type_id(name),
        representation: RepresentationKind::Scalar,
        source: Some(node(source)),
        properties: vec![SymbolProperty {
            property_id: "value".into(),
            value_type: Type::u64(),
        }],
        span: span(),
    }
}

fn meaning(name: &str, scope: &str) -> MeaningNode {
    MeaningNode {
        id: node(name),
        type_id: type_id(name),
        intent: Intent {
            goal: Goal {
                description: "deterministic meaning".into(),
            },
            scope: IntentScope {
                target: node(scope),
            },
            priority: Priority(1),
        },
        conditions: vec![MeaningCondition {
            description: "state = Ready".into(),
        }],
        authority: MeaningAuthority::Declared,
        evidence_policy: EvidencePolicy {
            allowed_effects: 0,
            require_runtime_check: false,
        },
        span: span(),
    }
}

fn relation(id: &str, source: &str, target: &str, kind: HarmonyRelationKind) -> HarmonyRelation {
    HarmonyRelation {
        id: RelationId(id.into()),
        source: node(source),
        target: node(target),
        kind,
        mapping: MappingDefinition {
            rule: "explicit mapping".into(),
            declared: true,
        },
        constraints: Vec::new(),
        span: span(),
    }
}

fn capability(id: &str, operation: &str) -> CapabilitySpec {
    CapabilitySpec {
        id: id.into(),
        operation: operation.into(),
        resource: "example.txt".into(),
        quota: 1,
        scope: "knot.example".into(),
        expiry: 0,
        delegation_policy: 0,
        revocation_id: String::new(),
        authorization_source: String::new(),
    }
}

fn int(value: u64) -> KsirExpr {
    KsirExpr::Int(value, Type::u64(), span())
}

fn cap_call(index: u32) -> KsirExpr {
    KsirExpr::CapCall {
        index,
        arg: Box::new(int(1)),
        ty: Type::u64(),
        span: span(),
    }
}

fn baseline() -> KsirModule {
    KsirModule {
        header: KsirHeader {
            ksir_version: "0.1".into(),
            module_id: "harmony.coverage".into(),
            source_hash: "00".repeat(32),
            target_abi: 1,
        },
        effects: 0,
        capabilities: Vec::new(),
        budget: BudgetSpec::default(),
        materials: vec![material("Counter")],
        symbols: vec![symbol("CountView", "Counter")],
        meanings: vec![meaning("Compute", "Counter")],
        relations: vec![
            relation(
                "r_ms",
                "Counter",
                "CountView",
                HarmonyRelationKind::MaterialSymbol,
            ),
            relation(
                "r_sm",
                "CountView",
                "Compute",
                HarmonyRelationKind::SymbolMeaning,
            ),
            relation(
                "r_mm",
                "Counter",
                "Compute",
                HarmonyRelationKind::MaterialMeaning,
            ),
        ],
        constraints: Vec::new(),
        functions: Vec::new(),
    }
}

fn constraint(index: u32, required_effect: u64) -> HarmonyConstraint {
    HarmonyConstraint {
        id: ConstraintId(format!("c_cap_{index}")),
        subject: node("Counter"),
        required_effect,
        required_capability: Some(index),
        condition: Some("runtime check".into()),
        mandatory: true,
        evidence_policy: required_effect,
        span: span(),
    }
}

fn function(name: &str, body: Vec<KsirStmt>) -> KsirFunction {
    KsirFunction {
        id: knot_ksir::FunctionId(0),
        name: name.into(),
        params: Vec::new(),
        returns: vec![Type::u64()],
        effects: 0,
        body,
        span: span(),
    }
}

fn return_call(index: u32) -> KsirStmt {
    KsirStmt::Return {
        value: Some(cap_call(index)),
        span: span(),
    }
}

#[test]
fn valid_capability_declaration_and_harmony_relation_give_full_coverage() {
    let mut ksir = baseline();
    ksir.capabilities = vec![capability("cap-read", "FILE_READ")];
    ksir.constraints.push(constraint(0, 0));
    ksir.functions.push(function(
        "read",
        vec![KsirStmt::If {
            condition: KsirExpr::Bool(true, Type::bool(), span()),
            then_body: vec![return_call(0)],
            else_body: vec![KsirStmt::Let {
                name: "v".into(),
                ty: Type::u64(),
                value: KsirExpr::Binary {
                    op: KsirBinaryOp::Add,
                    lhs: Box::new(cap_call(0)),
                    rhs: Box::new(int(1)),
                    ty: Type::u64(),
                    span: span(),
                },
                span: span(),
            }],
            span: span(),
        }],
    ));

    let result = verify(&ksir);
    assert!(result.passed, "diagnostics: {:?}", result.diagnostics);
    assert!(!result.has_undetermined);
    let cov = coverage(&ksir, &result);
    assert!(cov.passed);
    assert_eq!(cov.total_cap_calls, 2);
    assert_eq!(cov.covered_cap_calls, 2);
    assert!(cov.uncovered_capabilities.is_empty());
    assert_eq!(
        cov.capabilities,
        vec![knot_harmony::CapabilityCoverage {
            capability_index: 0,
            capability_id: "cap-read".into(),
            operation: "FILE_READ".into(),
            call_count: 2,
            covered: true,
            covering_evidence: vec![HarmonyCheck::GlobalHarmonyConsistency],
        }]
    );
    assert_eq!(cov.relation_statuses, result.relation_statuses);
}

#[test]
fn cap_call_without_valid_evidence_is_uncovered_and_fails_closed() {
    let mut ksir = baseline();
    ksir.capabilities = vec![capability("cap-read", "FILE_READ")];
    ksir.functions.push(function("read", vec![return_call(0)]));

    let result = verify(&ksir);
    assert!(result.passed, "diagnostics: {:?}", result.diagnostics);
    let cov = coverage(&ksir, &result);
    assert!(!cov.passed);
    assert_eq!(cov.total_cap_calls, 1);
    assert_eq!(cov.covered_cap_calls, 0);
    assert_eq!(cov.uncovered_capabilities, vec![0]);
    assert_eq!(cov.capabilities.len(), 1);
    assert!(!cov.capabilities[0].covered);
    assert!(cov.capabilities[0].covering_evidence.is_empty());
}

#[test]
fn out_of_bounds_cap_index_fails_closed() {
    let mut ksir = baseline();
    ksir.functions.push(function("ghost", vec![return_call(7)]));

    let result = verify(&ksir);
    assert!(result.passed, "diagnostics: {:?}", result.diagnostics);
    let cov = coverage(&ksir, &result);
    assert!(!cov.passed);
    assert_eq!(cov.total_cap_calls, 1);
    assert_eq!(cov.covered_cap_calls, 0);
    assert_eq!(cov.uncovered_capabilities, vec![7]);
    assert_eq!(cov.capabilities.len(), 1);
    assert_eq!(cov.capabilities[0].capability_index, 7);
    assert_eq!(cov.capabilities[0].capability_id, "");
    assert_eq!(cov.capabilities[0].operation, "");
    assert_eq!(cov.capabilities[0].call_count, 1);
    assert!(!cov.capabilities[0].covered);
}

#[test]
fn undetermined_harmony_forces_coverage_failure_even_when_calls_are_covered() {
    let mut ksir = baseline();
    ksir.effects = 1 << 0;
    ksir.capabilities = vec![capability("cap-read", "FILE_READ")];
    ksir.materials[0].effects = 1 << 0;
    ksir.materials[0].provenance = Some(Provenance {
        source: "example.txt".into(),
        description: "external read source".into(),
    });
    ksir.meanings[0].evidence_policy = EvidencePolicy {
        allowed_effects: 1 << 0,
        require_runtime_check: true,
    };
    ksir.constraints.push(constraint(0, 0));
    ksir.functions.push(function("read", vec![return_call(0)]));

    let result = verify(&ksir);
    assert!(result.has_undetermined);
    assert!(!result.passed);
    let cov = coverage(&ksir, &result);
    assert!(!cov.passed);
    assert_eq!(cov.covered_cap_calls, cov.total_cap_calls);
    assert!(cov.capabilities[0].covered);
}

#[test]
fn zero_cap_calls_uses_result_passed() {
    let ksir = baseline();
    let result = verify(&ksir);
    assert!(result.passed);
    let cov = coverage(&ksir, &result);
    assert!(cov.passed);
    assert_eq!(cov.total_cap_calls, 0);
    assert_eq!(cov.covered_cap_calls, 0);
    assert!(cov.capabilities.is_empty());
    assert!(cov.uncovered_capabilities.is_empty());
    assert_eq!(cov.relation_statuses, result.relation_statuses);

    let mut failing = baseline();
    failing.relations.clear();
    let result = verify(&failing);
    assert!(!result.passed);
    let cov = coverage(&failing, &result);
    assert_eq!(cov.passed, result.passed);
    assert_eq!(cov.total_cap_calls, 0);
}

#[test]
fn coverage_is_deterministic_and_evidence_is_canonical() {
    let mut ksir = baseline();
    ksir.capabilities = vec![
        capability("cap-read", "FILE_READ"),
        capability("cap-write", "FILE_WRITE"),
        capability("cap-hash", "HASH_COMPUTE"),
    ];
    ksir.functions.push(function(
        "mixed",
        vec![
            return_call(2),
            KsirStmt::Return {
                value: Some(KsirExpr::Call {
                    name: "helper".into(),
                    args: vec![cap_call(0), cap_call(1), cap_call(0)],
                    ty: Type::u64(),
                    span: span(),
                }),
                span: span(),
            },
        ],
    ));
    let result = verify(&ksir);

    let first = coverage(&ksir, &result);
    let second = coverage(&ksir, &result);
    assert_eq!(first, second);
    assert_eq!(first.total_cap_calls, 4);
    assert_eq!(first.covered_cap_calls, 0);
    assert_eq!(first.uncovered_capabilities, vec![0, 1, 2]);
    assert_eq!(
        first
            .capabilities
            .iter()
            .map(|entry| (entry.capability_index, entry.call_count))
            .collect::<Vec<_>>(),
        vec![(0, 2), (1, 1), (2, 1)]
    );

    // Effect-bit intersection covers capability 0; explicit capability covers 2.
    let synthetic = HarmonyResult {
        passed: true,
        has_undetermined: false,
        statuses: Vec::new(),
        diagnostics: Vec::new(),
        evidence: vec![
            HarmonyEvidence {
                check: HarmonyCheck::GlobalHarmonyConsistency,
                status: HarmonyStatus::Valid,
                subject: "r_mm".into(),
                required_effect: 1 << 0,
                required_capability: None,
                require_runtime_check: false,
            },
            HarmonyEvidence {
                check: HarmonyCheck::MaterialMeaningConsistency,
                status: HarmonyStatus::Valid,
                subject: "c_hash".into(),
                required_effect: 0,
                required_capability: Some(2),
                require_runtime_check: false,
            },
            HarmonyEvidence {
                check: HarmonyCheck::GlobalHarmonyConsistency,
                status: HarmonyStatus::Valid,
                subject: "dup".into(),
                required_effect: 1 << 0,
                required_capability: None,
                require_runtime_check: false,
            },
            HarmonyEvidence {
                check: HarmonyCheck::GlobalHarmonyConsistency,
                status: HarmonyStatus::Valid,
                subject: "c_hash_again".into(),
                required_effect: 0,
                required_capability: Some(2),
                require_runtime_check: false,
            },
            HarmonyEvidence {
                check: HarmonyCheck::MaterialSymbolConsistency,
                status: HarmonyStatus::Undetermined,
                subject: "ignored".into(),
                required_effect: 1 << 1,
                required_capability: Some(1),
                require_runtime_check: true,
            },
        ],
        relation_statuses: result.relation_statuses.clone(),
    };
    let cov = coverage(&ksir, &synthetic);
    assert_eq!(cov, coverage(&ksir, &synthetic));
    assert!(!cov.passed);
    assert_eq!(cov.covered_cap_calls, 3);
    assert_eq!(cov.uncovered_capabilities, vec![1]);
    assert_eq!(
        cov.capabilities[0].covering_evidence,
        vec![HarmonyCheck::GlobalHarmonyConsistency]
    );
    assert_eq!(
        cov.capabilities[2].covering_evidence,
        vec![
            HarmonyCheck::MaterialMeaningConsistency,
            HarmonyCheck::GlobalHarmonyConsistency,
        ]
    );
}
