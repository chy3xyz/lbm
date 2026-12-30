//! Harmony Sema regression tests (ARCH-003 §6.4–6.7, §7.3–7.5, §11.3.5–6, §13.2 T4).

use knot_diagnostics::{DiagnosticCode, Span};
use knot_harmony::{HarmonyCheck, HarmonyResult, HarmonyStatus, verify};
use knot_ksir::{
    BudgetSpec, CapabilitySpec, ConstraintId, HarmonyConstraint, HarmonyRelation,
    HarmonyRelationKind, KsirHeader, KsirModule, MappingDefinition, RelationId,
};
use knot_material::{MaterialNode, MaterialProperty, MaterialState, Mutability, Provenance};
use knot_meaning::{
    EvidencePolicy, Goal, Intent, IntentScope, MeaningAuthority, MeaningCondition, MeaningNode,
    Priority,
};
use knot_symbol::{RepresentationKind, SymbolNode, SymbolProperty};
use knot_types::{NodeId, PrimitiveType, SemanticTypeId, Type};

fn span() -> Span {
    Span::default()
}

fn node(name: &str) -> NodeId {
    NodeId::new(name)
}

fn type_id(name: &str) -> SemanticTypeId {
    SemanticTypeId::new(name)
}

fn property(name: &str) -> MaterialProperty {
    MaterialProperty {
        property_id: name.into(),
        value_type: Type::u64(),
        mutability: Mutability::Immutable,
    }
}

fn material(name: &str) -> MaterialNode {
    MaterialNode {
        id: node(name),
        type_id: type_id(name),
        properties: vec![property("value")],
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

fn capability() -> CapabilitySpec {
    CapabilitySpec {
        id: "cap-read".into(),
        operation: "FILE_READ".into(),
        resource: "example.txt".into(),
        quota: 1,
        scope: "knot.example".into(),
        expiry: 0,
        delegation_policy: 0,
        revocation_id: String::new(),
        authorization_source: String::new(),
    }
}

fn baseline() -> KsirModule {
    KsirModule {
        header: KsirHeader {
            ksir_version: "0.1".into(),
            module_id: "harmony.test".into(),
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

fn status_of(result: &HarmonyResult, check: HarmonyCheck) -> HarmonyStatus {
    result
        .statuses
        .iter()
        .find(|(candidate, _)| *candidate == check)
        .map(|(_, status)| *status)
        .expect("every check has a status")
}

fn has_code(result: &HarmonyResult, code: DiagnosticCode) -> bool {
    result
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == code)
}

fn external_module() -> KsirModule {
    let mut ksir = baseline();
    ksir.effects = 1 << 0;
    ksir.capabilities = vec![capability()];
    ksir.materials[0].effects = 1 << 0;
    ksir.materials[0].provenance = Some(Provenance {
        source: "example.txt".into(),
        description: "external read source".into(),
    });
    ksir.meanings[0].evidence_policy = EvidencePolicy {
        allowed_effects: 1 << 0,
        require_runtime_check: true,
    };
    ksir
}

#[test]
fn baseline_pure_module_is_valid_and_records_relation_statuses() {
    let result = verify(&baseline());
    assert!(result.passed, "diagnostics: {:?}", result.diagnostics);
    assert!(!result.has_undetermined);
    assert!(
        result
            .statuses
            .iter()
            .all(|(_, s)| *s == HarmonyStatus::Valid)
    );
    assert_eq!(
        result.relation_statuses,
        vec![
            (RelationId("r_ms".into()), HarmonyStatus::Valid),
            (RelationId("r_sm".into()), HarmonyStatus::Valid),
            (RelationId("r_mm".into()), HarmonyStatus::Valid),
        ]
    );
}

#[test]
fn p0_cross_source_participates_in_h7_when_valid() {
    let mut ksir = baseline();
    ksir.relations.push(relation(
        "r_cross",
        "Counter",
        "Compute",
        HarmonyRelationKind::CrossSource,
    ));
    let result = verify(&ksir);
    assert!(result.passed, "diagnostics: {:?}", result.diagnostics);
    assert_eq!(
        status_of(&result, HarmonyCheck::GlobalHarmonyConsistency),
        HarmonyStatus::Valid
    );
    assert!(
        result.evidence.iter().any(
            |evidence| evidence.subject == "r_cross" && evidence.status == HarmonyStatus::Valid
        )
    );
}

#[test]
fn p0_cross_source_rejects_undeclared_endpoint_and_missing_mapping() {
    let mut ksir = baseline();
    ksir.relations.push(relation(
        "r_cross",
        "Counter",
        "Ghost",
        HarmonyRelationKind::CrossSource,
    ));
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::GlobalHarmonyConsistency),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K704));
    assert!(!result.passed);

    let mut ksir = baseline();
    let mut cross = relation(
        "r_cross",
        "Counter",
        "CountView",
        HarmonyRelationKind::CrossSource,
    );
    cross.mapping.declared = false;
    cross.mapping.rule.clear();
    ksir.relations.push(cross);
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::GlobalHarmonyConsistency),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K704));
}

#[test]
fn p0_cross_source_rejects_conflicting_combination_constraints() {
    let mut ksir = baseline();
    let mut cross = relation(
        "r_cross",
        "Counter",
        "Compute",
        HarmonyRelationKind::CrossSource,
    );
    let constraint = HarmonyConstraint {
        id: ConstraintId("c_cross".into()),
        subject: node("r_cross"),
        required_effect: 1 << 0,
        required_capability: None,
        condition: Some("runtime check".into()),
        mandatory: true,
        evidence_policy: 1 << 0,
        span: span(),
    };
    cross.constraints.push(constraint.id.clone());
    ksir.constraints.push(constraint);
    ksir.relations.push(cross);
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::GlobalHarmonyConsistency),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K704));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.message.contains("conflicts with module effects"))
    );
}

#[test]
fn p0_cross_source_rejects_conflict_with_invalid_pairwise_relation() {
    let mut ksir = baseline();
    ksir.relations[0].mapping.declared = false;
    ksir.relations[0].mapping.rule.clear();
    ksir.relations.push(relation(
        "r_cross",
        "Counter",
        "CountView",
        HarmonyRelationKind::CrossSource,
    ));
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialSymbolConsistency),
        HarmonyStatus::Invalid
    );
    assert_eq!(
        status_of(&result, HarmonyCheck::GlobalHarmonyConsistency),
        HarmonyStatus::Invalid
    );
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic
            .message
            .contains("conflicts with pairwise relation")
    }));
}

#[test]
fn p0_cross_source_external_facts_stay_undetermined_with_capability_evidence() {
    let mut ksir = external_module();
    ksir.relations.push(relation(
        "r_cross",
        "Counter",
        "Compute",
        HarmonyRelationKind::CrossSource,
    ));
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::GlobalHarmonyConsistency),
        HarmonyStatus::Undetermined
    );
    assert!(result.has_undetermined);
    assert!(!result.passed);
    let cross_evidence = result
        .evidence
        .iter()
        .find(|evidence| evidence.subject == "r_cross")
        .expect("cross-source evidence recorded");
    assert_eq!(cross_evidence.required_effect, 1 << 0);
    assert_eq!(cross_evidence.required_capability, Some(0));
    assert!(cross_evidence.require_runtime_check);
}

#[test]
fn p0_h4_external_effects_are_never_static_proofs() {
    let ksir = external_module();
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialSymbolConsistency),
        HarmonyStatus::Undetermined,
        "mapping rule text cannot prove external representation"
    );
    assert!(has_code(&result, DiagnosticCode::K701));
    let evidence = result
        .evidence
        .iter()
        .find(|evidence| {
            evidence.check == HarmonyCheck::MaterialSymbolConsistency && evidence.subject == "r_ms"
        })
        .expect("H4 evidence");
    assert_eq!(evidence.required_capability, Some(0));
    assert!(evidence.require_runtime_check);

    let mut no_capability = ksir;
    no_capability.capabilities.clear();
    let result = verify(&no_capability);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialSymbolConsistency),
        HarmonyStatus::Undetermined
    );
    let evidence = result
        .evidence
        .iter()
        .find(|evidence| {
            evidence.check == HarmonyCheck::MaterialSymbolConsistency && evidence.subject == "r_ms"
        })
        .expect("H4 evidence");
    assert_eq!(evidence.required_capability, None);
}

#[test]
fn p0_h5_condition_text_cannot_discharge_external_effects() {
    let mut ksir = external_module();
    ksir.meanings[0].authority = MeaningAuthority::Authorized;
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::SymbolMeaningConsistency),
        HarmonyStatus::Undetermined,
        "natural-language conditions are not static proof of effects"
    );
    assert_eq!(
        status_of(&result, HarmonyCheck::MeaningValidity),
        HarmonyStatus::Valid
    );
    assert!(has_code(&result, DiagnosticCode::K702));

    // Declared/Derived authority is still never authorization for side effects.
    let mut derived = ksir;
    derived.meanings[0].authority = MeaningAuthority::Derived;
    let result = verify(&derived);
    assert_eq!(
        status_of(&result, HarmonyCheck::SymbolMeaningConsistency),
        HarmonyStatus::Undetermined
    );
    // Derived authority is not `Authorized`, so H3 itself stays Valid; H5
    // still refuses to treat it as authorization for effects.
    assert_eq!(
        status_of(&result, HarmonyCheck::MeaningValidity),
        HarmonyStatus::Valid
    );
}

#[test]
fn p0_undetermined_constraint_evidence_carries_required_capability() {
    let mut ksir = baseline();
    ksir.effects = 1 << 0;
    ksir.capabilities = vec![capability()];
    ksir.constraints.push(HarmonyConstraint {
        id: ConstraintId("c_external".into()),
        subject: node("Counter"),
        required_effect: 1 << 0,
        required_capability: None,
        condition: Some("runtime check confirms external state".into()),
        mandatory: true,
        evidence_policy: 1 << 0,
        span: span(),
    });
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::GlobalHarmonyConsistency),
        HarmonyStatus::Undetermined
    );
    let evidence = result
        .evidence
        .iter()
        .find(|evidence| evidence.subject == "c_external")
        .expect("constraint evidence");
    assert_eq!(evidence.required_effect, 1 << 0);
    assert_eq!(evidence.required_capability, Some(0));
    assert!(evidence.require_runtime_check);
    assert!(
        result
            .evidence
            .iter()
            .filter(|evidence| evidence.required_effect != 0)
            .all(|evidence| evidence.required_capability.is_some())
    );
}

#[test]
fn p1_h2_rejects_undeclared_source_unknown_representation_and_illegal_properties() {
    assert_eq!(
        RepresentationKind::parse_name("Scalar"),
        Some(RepresentationKind::Scalar)
    );
    assert_eq!(RepresentationKind::parse_name("Unregistered"), None);

    let mut ksir = baseline();
    ksir.symbols[0].source = Some(node("Ghost"));
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::SymbolValidity),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K501));

    let mut ksir = baseline();
    ksir.symbols[0].representation = RepresentationKind::Custom("Widget".into());
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::SymbolValidity),
        HarmonyStatus::Undetermined
    );
    assert!(has_code(&result, DiagnosticCode::K501));

    let mut ksir = baseline();
    ksir.symbols[0].properties.push(SymbolProperty {
        property_id: "value".into(),
        value_type: Type::u64(),
    });
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::SymbolValidity),
        HarmonyStatus::Invalid
    );

    let mut ksir = baseline();
    ksir.symbols[0].properties[0].value_type = Type::primitive(PrimitiveType::I32);
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::SymbolValidity),
        HarmonyStatus::Invalid
    );
}

#[test]
fn p1_h3_scope_target_and_authorizer_grant_are_required() {
    let mut ksir = baseline();
    ksir.meanings[0].intent.scope.target = node("Ghost");
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MeaningValidity),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K601));

    let mut ksir = baseline();
    ksir.meanings[0].authority = MeaningAuthority::Authorized;
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MeaningValidity),
        HarmonyStatus::Undetermined
    );

    let mut ksir = external_module();
    ksir.meanings[0].authority = MeaningAuthority::Authorized;
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MeaningValidity),
        HarmonyStatus::Valid
    );

    // Authorized + external effects without a capability must not be Valid.
    let mut no_capability = ksir;
    no_capability.capabilities.clear();
    let result = verify(&no_capability);
    assert_eq!(
        status_of(&result, HarmonyCheck::MeaningValidity),
        HarmonyStatus::Undetermined
    );
}

#[test]
fn p1_h6_checks_meaning_conditions_against_material_state() {
    let mut ksir = baseline();
    ksir.meanings[0].conditions = vec![MeaningCondition {
        description: "state = Busy".into(),
    }];
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialMeaningConsistency),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K703));

    let mut ksir = baseline();
    ksir.meanings[0].conditions = vec![MeaningCondition {
        description: "state != Ready".into(),
    }];
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialMeaningConsistency),
        HarmonyStatus::Invalid
    );

    let mut ksir = baseline();
    ksir.meanings[0].conditions = vec![MeaningCondition {
        description: "state is Ready".into(),
    }];
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialMeaningConsistency),
        HarmonyStatus::Valid
    );

    // Ambiguous external state predicate cannot be statically decided.
    let mut ksir = external_module();
    ksir.meanings[0].conditions = vec![MeaningCondition {
        description: "state of external resource".into(),
    }];
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialMeaningConsistency),
        HarmonyStatus::Undetermined
    );
    assert!(has_code(&result, DiagnosticCode::K703));
}

#[test]
fn p1_h1_property_uniqueness_and_external_resource_requirements() {
    let mut ksir = baseline();
    ksir.materials[0].properties.push(property("value"));
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialValidity),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K401));

    let mut ksir = baseline();
    ksir.materials[0].effects = 1 << 0;
    ksir.effects = 1 << 0;
    ksir.capabilities = vec![capability()];
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialValidity),
        HarmonyStatus::Undetermined
    );
    assert!(has_code(&result, DiagnosticCode::K401));

    let mut ksir = baseline();
    ksir.materials[0].provenance = Some(Provenance {
        source: "example.txt".into(),
        description: "external read source".into(),
    });
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialValidity),
        HarmonyStatus::Invalid
    );

    let mut ksir = external_module();
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialValidity),
        HarmonyStatus::Valid
    );

    ksir.capabilities.clear();
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialValidity),
        HarmonyStatus::Undetermined
    );
    let evidence = result
        .evidence
        .iter()
        .find(|evidence| {
            evidence.check == HarmonyCheck::MaterialValidity && evidence.subject == "Counter"
        })
        .expect("H1 evidence");
    assert_eq!(evidence.required_capability, None);
    assert!(evidence.require_runtime_check);
}

#[test]
fn p1_h4_rejects_incompatible_semantic_types() {
    let mut ksir = baseline();
    // A material-symbol relation must connect Material -> Symbol typed nodes.
    ksir.relations[0].source = node("CountView");
    ksir.relations[0].target = node("Compute");
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialSymbolConsistency),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K701));
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == DiagnosticCode::K701
                && diagnostic.message.contains("incompatible semantic types")
        }),
        "diagnostics: {:?}",
        result.diagnostics
    );
    assert!(!result.passed);
}

#[test]
fn p1_h5_rejects_incompatible_semantic_types() {
    let mut ksir = baseline();
    // A symbol-meaning relation must connect Symbol -> Meaning typed nodes.
    ksir.relations[1].source = node("Counter");
    ksir.relations[1].target = node("CountView");
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::SymbolMeaningConsistency),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K702));
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == DiagnosticCode::K702
                && diagnostic.message.contains("incompatible semantic types")
        }),
        "diagnostics: {:?}",
        result.diagnostics
    );
    assert!(!result.passed);
}

#[test]
fn p1_h6_rejects_incompatible_semantic_types() {
    let mut ksir = baseline();
    // A material-meaning relation must connect Material -> Meaning typed nodes.
    ksir.relations[2].source = node("CountView");
    ksir.relations[2].target = node("Counter");
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialMeaningConsistency),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K703));
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == DiagnosticCode::K703
                && diagnostic.message.contains("incompatible semantic types")
        }),
        "diagnostics: {:?}",
        result.diagnostics
    );
    assert!(!result.passed);
}

#[test]
fn p1_cross_source_rejects_missing_explicit_relation() {
    let mut ksir = baseline();
    ksir.materials.push(material("Other"));
    ksir.relations.push(relation(
        "r_cross",
        "Other",
        "Compute",
        HarmonyRelationKind::CrossSource,
    ));
    let result = verify(&ksir);
    assert_eq!(
        status_of(&result, HarmonyCheck::GlobalHarmonyConsistency),
        HarmonyStatus::Invalid
    );
    assert!(has_code(&result, DiagnosticCode::K704));
    assert!(
        result.diagnostics.iter().any(|diagnostic| {
            diagnostic.code == DiagnosticCode::K704
                && diagnostic.message.contains("incompatible semantic types")
        }),
        "diagnostics: {:?}",
        result.diagnostics
    );
    assert!(!result.passed);
}

#[test]
fn p1_semantic_type_compatible_three_sources_and_cross_source() {
    let mut ksir = baseline();
    let shared = type_id("Shared");
    ksir.materials[0].type_id = shared.clone();
    ksir.symbols[0].type_id = shared.clone();
    ksir.meanings[0].type_id = shared.clone();
    ksir.relations.push(relation(
        "r_cross",
        "Counter",
        "Compute",
        HarmonyRelationKind::CrossSource,
    ));
    let result = verify(&ksir);
    assert!(result.passed, "diagnostics: {:?}", result.diagnostics);
    assert!(result.diagnostics.is_empty());
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialSymbolConsistency),
        HarmonyStatus::Valid
    );
    assert_eq!(
        status_of(&result, HarmonyCheck::SymbolMeaningConsistency),
        HarmonyStatus::Valid
    );
    assert_eq!(
        status_of(&result, HarmonyCheck::MaterialMeaningConsistency),
        HarmonyStatus::Valid
    );
    assert_eq!(
        status_of(&result, HarmonyCheck::GlobalHarmonyConsistency),
        HarmonyStatus::Valid
    );
}
