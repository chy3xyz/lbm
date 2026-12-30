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
            scope: "knot.example.codec".into(),
            expiry: 0,
            delegation_policy: 0,
            revocation_id: String::new(),
            authorization_source: String::new(),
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
fn capability_authorization_chain_round_trips_exactly() {
    let mut module = rich_module();
    module.capabilities = vec![CapabilitySpec {
        id: "read".into(),
        operation: "FILE_READ".into(),
        resource: "example.txt".into(),
        quota: 3,
        scope: "tenant:a/read".into(),
        expiry: 1_700_000_000,
        delegation_policy: 0x0F,
        revocation_id: "rev-2026-12".into(),
        authorization_source: "authz://root/grant/42".into(),
    }];
    let bytes = canonical_bytes(&module);
    let decoded = from_canonical_bytes(&bytes).expect("authorized capability must decode");
    assert_eq!(decoded, module);
    assert_eq!(canonical_bytes(&decoded), bytes);
    assert_eq!(ksir_hash(&decoded), ksir_hash(&module));

    // Every authorization-chain field must contribute to the canonical hash.
    let mut changed = module.clone();
    changed.capabilities[0].delegation_policy = 0x0E;
    assert_ne!(ksir_hash(&changed), ksir_hash(&module));

    // Delegation policy bits outside 0x00..=0x0F must be rejected fail-closed.
    let cap = &module.capabilities[0];
    let policy_offset = find_subsequence(&bytes, b"capability\n")
        + b"capability\n".len()
        + 8
        + cap.id.len()
        + 8
        + cap.operation.len()
        + 8
        + cap.resource.len()
        + 8
        + 8
        + cap.scope.len()
        + 8;
    assert_eq!(bytes[policy_offset], 0x0F);
    let mut bad_policy = bytes.clone();
    bad_policy[policy_offset] = 0x10;
    assert_rejected(&bad_policy, "delegation_policy 16 exceeds 0x0F");

    // Invalid UTF-8 in an authorization-chain string must be rejected.
    let source_offset = find_subsequence(&bytes, b"authz://root/grant/42");
    let mut bad_utf8 = bytes.clone();
    bad_utf8[source_offset] = 0xff;
    assert_rejected(&bad_utf8, "invalid UTF-8 in string field");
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

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("needle present in canonical bytes")
}

fn assert_rejected(bytes: &[u8], reason: &str) {
    let error = from_canonical_bytes(bytes).expect_err("malformed canonical KSIR must be rejected");
    assert!(error.message.contains(reason), "unexpected error: {error}");
}

fn golden_module() -> KsirModule {
    KsirModule {
        header: KsirHeader {
            ksir_version: knot_ksir::KSIR_VERSION.into(),
            module_id: "knot.example.golden".into(),
            source_hash: ksir_hash_hex_placeholder(),
            target_abi: 1,
        },
        effects: 0,
        capabilities: vec![],
        budget: BudgetSpec::default(),
        materials: vec![],
        symbols: vec![],
        meanings: vec![],
        relations: vec![],
        constraints: vec![],
        functions: vec![],
    }
}

/// Lock the canonical byte layout and SHA-256 hash (§14.2, §15 Phase 3).
/// Any change to tags, discriminants, field order or the version-bound domain
/// prefix must be an explicit KSIR version bump accompanied by a new golden.
#[test]
fn golden_hash_is_stable() {
    let module = golden_module();
    let bytes = canonical_bytes(&module);
    let domain = format!("KNOT-KSIR-V{}\n", knot_ksir::KSIR_VERSION);
    assert!(bytes.starts_with(domain.as_bytes()));
    assert_eq!(bytes.len(), 251);
    assert_eq!(
        ksir_hash_hex(&module),
        "7fe5b15d2de9f28365aeb8843abb4578ffc1db5ac32f0156efdd2e4c24965d20"
    );
    assert_eq!(ksir_hash(&module).len(), 32);
    assert_eq!(
        from_canonical_bytes(&bytes).expect("golden decodes"),
        module
    );
}

#[test]
fn unknown_ksir_version_is_rejected() {
    let bytes = canonical_bytes(&rich_module());
    let version_field = find_subsequence(&bytes, b"\x03\x00\x00\x00\x00\x00\x00\x000.1");
    let mut unknown = bytes.clone();
    unknown[version_field + 8..version_field + 11].copy_from_slice(b"0.2");
    assert_rejected(&unknown, "unsupported KSIR version");

    let mut future = bytes.clone();
    future[version_field + 10] = b'9';
    assert_rejected(&future, "unsupported KSIR version");
}

#[test]
fn reversed_span_is_rejected() {
    let bytes = canonical_bytes(&rich_module());
    // First material span: source_id=1, start=0, end=10.
    let span_offset = find_subsequence(&bytes, &[1, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0]);
    let mut reversed = bytes.clone();
    reversed[span_offset + 4..span_offset + 8].copy_from_slice(&20u32.to_le_bytes());
    assert_rejected(&reversed, "span start 20 exceeds span end 10");
}

#[test]
fn unknown_representation_is_rejected_instead_of_becoming_custom() {
    let bytes = canonical_bytes(&rich_module());
    let custom_offset = find_subsequence(&bytes, b"\x06\x00\x00\x00\x00\x00\x00\x00Custom");
    let mut unknown = bytes.clone();
    unknown[custom_offset + 8..custom_offset + 14].copy_from_slice(b"Unknow");
    assert_rejected(&unknown, "invalid representation");
}

#[test]
fn invalid_fields_are_rejected_fail_closed() {
    let bytes = canonical_bytes(&rich_module());

    // Invalid boolean discriminant in the material-symbol relation.
    let mut declared = 1u32.to_le_bytes().to_vec();
    declared.extend_from_slice(&1u64.to_le_bytes());
    declared.extend_from_slice(&12u64.to_le_bytes());
    declared.extend_from_slice(b"constraint.0");
    let declared_offset = find_subsequence(&bytes, &declared);
    let mut bad_bool = bytes.clone();
    bad_bool[declared_offset..declared_offset + 4].copy_from_slice(&2u32.to_le_bytes());
    assert_rejected(&bad_bool, "invalid boolean discriminant 2");

    // Invalid UTF-8 in the module id string.
    let module_id_offset = find_subsequence(&bytes, b"knot.example.codec");
    let mut bad_utf8 = bytes.clone();
    bad_utf8[module_id_offset] = 0xff;
    assert_rejected(&bad_utf8, "invalid UTF-8 in string field");

    // Unknown type discriminant.
    let type_offset = find_subsequence(&bytes, b"type\n\x00\x00\x00\x00");
    let mut bad_type = bytes.clone();
    bad_type[type_offset + 5..type_offset + 9].copy_from_slice(&99u32.to_le_bytes());
    assert_rejected(&bad_type, "unknown type discriminant 99");

    // Unknown primitive label.
    let primitive_offset = find_subsequence(&bytes, b"\x03\x00\x00\x00\x00\x00\x00\x00u64");
    let mut bad_primitive = bytes.clone();
    bad_primitive[primitive_offset + 8..primitive_offset + 11].copy_from_slice(b"u99");
    assert_rejected(&bad_primitive, "unknown primitive type `u99`");

    // Unknown meaning authority label.
    let authority_offset = find_subsequence(&bytes, b"\x0a\x00\x00\x00\x00\x00\x00\x00Authorized");
    let mut bad_authority = bytes.clone();
    bad_authority[authority_offset + 8..authority_offset + 18].copy_from_slice(b"Unknowxxxx");
    assert_rejected(&bad_authority, "unknown authority");

    // Sequence count exceeding MAX_ITEMS (capabilities count right after budget).
    let budget_offset = find_subsequence(&bytes, b"budget\n");
    let count_offset = budget_offset + b"budget\n".len() + 5 * 8 + 4;
    let mut huge_count = bytes.clone();
    huge_count[count_offset..count_offset + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_rejected(&huge_count, "sequence length exceeds limit");
}

#[test]
fn single_byte_deletions_are_fail_closed() {
    let bytes = canonical_bytes(&rich_module());
    for index in 0..bytes.len() {
        let mut deleted = bytes.clone();
        deleted.remove(index);
        if let Ok(decoded) = from_canonical_bytes(&deleted) {
            assert_eq!(
                canonical_bytes(&decoded),
                deleted,
                "accepted mutated bytes at index {index} must re-encode identically"
            );
        }
    }
}
