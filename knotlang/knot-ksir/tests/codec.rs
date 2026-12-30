//! KSIR canonical encoding/decoding round-trip and untrusted-input tests (§15 Phase 3).

use knot_diagnostics::Span;
use knot_ksir::{
    BudgetSpec, CapabilitySpec, ConstraintId, HarmonyConstraint, HarmonyRelation,
    HarmonyRelationKind, KsirBinaryOp, KsirExpr, KsirFunction, KsirHeader, KsirModule, KsirParam,
    KsirStmt, MappingDefinition, canonical_bytes, constraint_id, from_canonical_bytes, ksir_hash,
    ksir_hash_hex, node_id, relation_id, semantic_type_id,
};
use knot_material::{MaterialNode, MaterialProperty, MaterialState, Mutability, Provenance};
use knot_meaning::{
    EvidencePolicy, Goal, Intent, IntentScope, MeaningAuthority, MeaningCondition, MeaningNode,
    Priority,
};
use knot_source::SourceId;
use knot_symbol::{RepresentationKind, SymbolNode, SymbolProperty};
use knot_types::{
    CapabilityType, EnumType, FunctionType, NodeId, PrimitiveType, SemanticDomain, SemanticType,
    StructType, Type,
};

fn span(start: u32, end: u32) -> Span {
    Span {
        source_id: SourceId(1),
        start,
        end,
    }
}

fn rich_module() -> KsirModule {
    let u64_ty = Type::Primitive(PrimitiveType::U64);
    let bool_ty = Type::Primitive(PrimitiveType::Bool);
    let types = vec![
        u64_ty.clone(),
        Type::Tuple(vec![u64_ty.clone(), bool_ty.clone()]),
        Type::Array(Box::new(u64_ty.clone()), 4),
        Type::Vector(Box::new(u64_ty.clone())),
        Type::Struct(StructType {
            name: "Record".into(),
            fields: vec![("a".into(), u64_ty.clone())],
        }),
        Type::Enum(EnumType {
            name: "Choice".into(),
            variants: vec![
                ("None".into(), vec![]),
                ("Some".into(), vec![u64_ty.clone()]),
            ],
        }),
        Type::Option(Box::new(u64_ty.clone())),
        Type::Result(
            Box::new(u64_ty.clone()),
            Box::new(Type::Primitive(PrimitiveType::String)),
        ),
        Type::Function(FunctionType {
            params: vec![u64_ty.clone()],
            returns: Box::new(u64_ty.clone()),
        }),
        Type::Reference(Box::new(u64_ty.clone())),
        Type::Capability(CapabilityType {
            operation: "FILE_READ".into(),
            resource: "example.txt".into(),
        }),
        Type::Semantic(SemanticType {
            domain: SemanticDomain::Material,
            type_id: semantic_type_id("Material.U64"),
        }),
        Type::Hash256,
    ];

    let material = MaterialNode {
        id: node_id("Counter"),
        type_id: semantic_type_id("Material.U64"),
        properties: vec![MaterialProperty {
            property_id: "value".into(),
            value_type: u64_ty.clone(),
            mutability: Mutability::Mutable,
        }],
        state: MaterialState::Declared("active".into()),
        provenance: Some(Provenance {
            source: "host".into(),
            description: "host-provided counter".into(),
        }),
        effects: 0,
        span: span(0, 10),
    };
    let symbol = SymbolNode {
        id: node_id("CountView"),
        type_id: semantic_type_id("Symbol.Scalar"),
        representation: RepresentationKind::Custom("Widget".into()),
        source: Some(NodeId("Counter".into())),
        properties: vec![SymbolProperty {
            property_id: "view".into(),
            value_type: u64_ty.clone(),
        }],
        span: span(11, 20),
    };
    let meaning = MeaningNode {
        id: node_id("Compute"),
        type_id: semantic_type_id("Meaning.Goal"),
        intent: Intent {
            goal: Goal {
                description: "compute deterministic result".into(),
            },
            scope: IntentScope {
                target: node_id("Counter"),
            },
            priority: Priority(1),
        },
        conditions: vec![MeaningCondition {
            description: "result is bounded".into(),
        }],
        authority: MeaningAuthority::Authorized,
        evidence_policy: EvidencePolicy {
            allowed_effects: 0,
            require_runtime_check: false,
        },
        span: span(21, 30),
    };
    let relation = HarmonyRelation {
        id: relation_id(0),
        source: node_id("Counter"),
        target: node_id("CountView"),
        kind: HarmonyRelationKind::MaterialSymbol,
        mapping: MappingDefinition {
            rule: "explicit scalar projection".into(),
            declared: true,
        },
        constraints: vec![ConstraintId("constraint.0".into())],
        span: span(31, 40),
    };
    let constraint = HarmonyConstraint {
        id: constraint_id(0),
        subject: node_id("Counter"),
        required_effect: 1 << 0,
        required_capability: Some(0),
        condition: Some("host authorizes read".into()),
        mandatory: true,
        evidence_policy: 1 << 0,
        span: span(41, 50),
    };

    let lhs = KsirExpr::Int(1024, u64_ty.clone(), span(60, 64));
    let rhs = KsirExpr::Int(1024, u64_ty.clone(), span(67, 71));
    let call = KsirExpr::Call {
        name: "helper".into(),
        args: vec![
            KsirExpr::Bool(true, bool_ty.clone(), span(80, 84)),
            KsirExpr::Str(
                "text".into(),
                Type::Primitive(PrimitiveType::String),
                span(85, 91),
            ),
            KsirExpr::Bytes(
                vec![1, 2, 3],
                Type::Primitive(PrimitiveType::Bytes),
                span(92, 99),
            ),
            KsirExpr::Var("x".into(), u64_ty.clone(), span(100, 101)),
            KsirExpr::Binary {
                op: KsirBinaryOp::Add,
                lhs: Box::new(lhs.clone()),
                rhs: Box::new(rhs.clone()),
                ty: u64_ty.clone(),
                span: span(102, 110),
            },
            KsirExpr::Hash(Box::new(lhs.clone()), Type::Hash256, span(111, 120)),
            KsirExpr::CapCall {
                index: 0,
                arg: Box::new(KsirExpr::Bytes(
                    vec![0xab],
                    Type::Primitive(PrimitiveType::Bytes),
                    span(121, 125),
                )),
                ty: Type::Hash256,
                span: span(126, 140),
            },
        ],
        ty: u64_ty.clone(),
        span: span(150, 160),
    };
    let body = vec![
        KsirStmt::Let {
            name: "x".into(),
            ty: u64_ty.clone(),
            value: lhs,
            span: span(160, 170),
        },
        KsirStmt::If {
            condition: KsirExpr::Bool(false, bool_ty.clone(), span(171, 175)),
            then_body: vec![KsirStmt::Return {
                value: Some(rhs.clone()),
                span: span(176, 185),
            }],
            else_body: vec![KsirStmt::Return {
                value: Some(call),
                span: span(186, 195),
            }],
            span: span(170, 200),
        },
        KsirStmt::Return {
            value: None,
            span: span(201, 207),
        },
    ];

    KsirModule {
        header: KsirHeader {
            ksir_version: knot_ksir::KSIR_VERSION.into(),
            module_id: "knot.example.codec".into(),
            source_hash: ksir_hash_hex_placeholder(),
            target_abi: 1,
        },
        effects: 1 << 0,
        capabilities: vec![CapabilitySpec {
            id: "read".into(),
            operation: "FILE_READ".into(),
            resource: "example.txt".into(),
            quota: 3,
        }],
        budget: BudgetSpec {
            fuel: 100_000,
            memory: 65_536,
            timeout: 1_000,
            input: 4_096,
            output: 4_096,
            capcalls: 4,
        },
        materials: types
            .into_iter()
            .enumerate()
            .map(|(index, ty)| MaterialNode {
                id: node_id(&format!("Material{index}")),
                type_id: semantic_type_id(&format!("Material.Type{index}")),
                properties: vec![MaterialProperty {
                    property_id: "p".into(),
                    value_type: ty,
                    mutability: Mutability::Immutable,
                }],
                state: MaterialState::Declared("ready".into()),
                provenance: None,
                effects: 0,
                span: span(0, 10),
            })
            .chain(std::iter::once(material))
            .collect(),
        symbols: vec![symbol],
        meanings: vec![meaning],
        relations: vec![relation],
        constraints: vec![constraint],
        functions: vec![
            KsirFunction {
                id: knot_ksir::FunctionId(0),
                name: "helper".into(),
                params: vec![KsirParam {
                    name: "n".into(),
                    ty: u64_ty.clone(),
                }],
                returns: vec![u64_ty.clone()],
                effects: 0,
                body: vec![KsirStmt::Return {
                    value: Some(rhs),
                    span: span(210, 220),
                }],
                span: span(200, 225),
            },
            KsirFunction {
                id: knot_ksir::FunctionId(1),
                name: "main".into(),
                params: vec![],
                returns: vec![u64_ty.clone()],
                effects: 1 << 0,
                body,
                span: span(230, 300),
            },
        ],
    }
}

fn ksir_hash_hex_placeholder() -> String {
    "00".repeat(32)
}

#[test]
fn rich_ksir_module_round_trips_exactly() {
    let module = rich_module();
    let bytes = canonical_bytes(&module);
    let decoded = from_canonical_bytes(&bytes).expect("canonical KSIR must decode");
    assert_eq!(decoded, module);
    assert_eq!(canonical_bytes(&decoded), bytes);
    assert_eq!(ksir_hash(&decoded), ksir_hash(&module));
    assert_eq!(knot_ksir::ksir_hash_hex(&decoded), ksir_hash_hex(&module));
}

#[test]
fn untrusted_bytes_are_rejected_fail_closed() {
    let bytes = canonical_bytes(&rich_module());
    assert!(from_canonical_bytes(&[]).is_err());
    assert!(from_canonical_bytes(b"KNOT-KSIR-V0.1\n").is_err());
    assert!(from_canonical_bytes(b"LBM0wrong-domain").is_err());

    // Every strict prefix must be rejected as truncated input.
    for len in 1..bytes.len() {
        assert!(
            from_canonical_bytes(&bytes[..len]).is_err(),
            "prefix of length {len} must be rejected"
        );
    }

    // Trailing bytes must be rejected.
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(from_canonical_bytes(&trailing).is_err());

    // Oversized length prefix must be rejected without attempting allocation.
    let mut huge = bytes.clone();
    let header_tag = b"header\n".len();
    let prefix = b"KNOT-KSIR-V0.1\n".len() + header_tag;
    huge[prefix..prefix + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(from_canonical_bytes(&huge).is_err());
}
