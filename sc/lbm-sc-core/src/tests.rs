//! Unit tests for canonical encoding, fail-closed decoding and hash binding.

use super::*;
use crate::types::EvidenceBinding;

fn sample_type_table() -> Vec<TypeDescriptor> {
    vec![
        TypeDescriptor::Struct {
            name: "Point".into(),
            fields: vec![("x".into(), ScType::U64), ("y".into(), ScType::Bytes)],
        },
        TypeDescriptor::Enum {
            name: "MaybeU64".into(),
            variants: vec![("None".into(), None), ("Some".into(), Some(ScType::U64))],
        },
        TypeDescriptor::Alias {
            name: "Word".into(),
            ty: ScType::U64,
        },
    ]
}

fn sample_contract() -> SemanticContract {
    SemanticContract {
        ksir_hash: [0xA1; 32],
        semantic_type_registry: vec![SemanticTypeEntry {
            node_id: "n1".into(),
            domain: SemanticDomain::Material,
            type_id: "KNot/Person".into(),
            type_index: 0,
        }],
        harmony_relations: vec![HarmonyEvidence {
            relation_id: "h1".into(),
            kind: "H1".into(),
            endpoints: vec!["n1".into(), "n2".into()],
            status: HarmonyStatus::Valid,
            evidence: "verified by Harmony Sema".into(),
            span: Some(ScSpan { start: 3, end: 17 }),
        }],
        harmony_constraints: vec![HarmonyConstraint {
            expression: "authority(n1)".into(),
            status: HarmonyStatus::Valid,
            span: None,
        }],
        provenance: vec![ProvenanceEntry {
            node_id: "n1".into(),
            origin: "source.k".into(),
            span: Some(ScSpan { start: 0, end: 5 }),
        }],
        authority: vec![AuthorityEntry {
            node_id: "n1".into(),
            declared: "explicit".into(),
            authorized_by: Some("operator".into()),
        }],
    }
}

fn sample_module() -> ScModule {
    let type_table = sample_type_table();
    let constant_pool = vec![
        ScValue::Unit,
        ScValue::Bool(true),
        ScValue::U64(0xDEAD_BEEF_CAFE_BABE),
        ScValue::Bytes(vec![0, 1, 2, 255]),
        ScValue::Hash256([0x5A; 32]),
        ScValue::Struct(0, vec![ScValue::U64(7), ScValue::Bytes(vec![8, 9])]),
        ScValue::Enum(1, 0, None),
        ScValue::Enum(1, 1, Some(Box::new(ScValue::U64(99)))),
        ScValue::Tuple(vec![ScValue::Bool(false), ScValue::U64(12)]),
        ScValue::Array(2, vec![ScValue::U64(3), ScValue::U64(4), ScValue::U64(5)]),
    ];
    let mut module = ScModule {
        header: ScHeader {
            module_name: "test.module".into(),
            source_hash: [0x11; 32],
            entry_function: 0,
        },
        type_table,
        constant_pool,
        functions: vec![ScFunction {
            name: "main".into(),
            params: vec![],
            returns: vec![ScType::U64],
            blocks: vec![ScBlock {
                input_types: vec![],
                instructions: vec![
                    ScInstr {
                        op: ScOp::Const { index: 5 },
                        span: Some(ScSpan { start: 1, end: 9 }),
                    },
                    ScInstr {
                        op: ScOp::StructGet {
                            type_index: 0,
                            field_index: 0,
                        },
                        span: None,
                    },
                    ScInstr {
                        op: ScOp::TuplePack { count: 1 },
                        span: None,
                    },
                    ScInstr {
                        op: ScOp::Return,
                        span: None,
                    },
                ],
            }],
        }],
        contract: sample_contract(),
        budget: ScBudget::default(),
        effects: ScEffectTable {
            effects: 0b1010,
            grants: vec![ScCapabilityGrant {
                name: "read".into(),
                operation: "GET".into(),
                resource: "kv/items".into(),
                quota: 3,
                revocation_id: "rev-1".into(),
                expiry: 9999,
            }],
        },
        evidence_binding: EvidenceBinding {
            ksir_hash: [0; 32],
            semantic_contract_hash: [0; 32],
            module_hash: [0; 32],
        },
    };
    module.evidence_binding = compute_evidence_binding(&module).expect("valid sample module");
    module
}

fn deep_tuple(depth: usize) -> ScValue {
    let mut value = ScValue::U64(1);
    for _ in 1..depth {
        value = ScValue::Tuple(vec![value]);
    }
    value
}

fn deep_type(depth: usize) -> ScType {
    let mut ty = ScType::U64;
    for _ in 1..depth {
        ty = ScType::Tuple(vec![ty]);
    }
    ty
}

#[test]
fn scalar_encodings_are_canonical() {
    assert_eq!(encode_value(&ScValue::Unit, &[]).unwrap(), vec![0x00]);
    assert_eq!(
        encode_value(&ScValue::Bool(false), &[]).unwrap(),
        vec![0x01, 0]
    );
    assert_eq!(
        encode_value(&ScValue::Bool(true), &[]).unwrap(),
        vec![0x01, 1]
    );
    assert_eq!(
        encode_value(&ScValue::U64(0x0102_0304_0506_0708), &[]).unwrap(),
        vec![0x02, 8, 7, 6, 5, 4, 3, 2, 1]
    );
    assert_eq!(
        encode_value(&ScValue::Bytes(vec![0xAA, 0xBB]), &[]).unwrap(),
        vec![0x03, 2, 0, 0, 0, 0, 0, 0, 0, 0xAA, 0xBB]
    );
    let mut expected = vec![0x04];
    expected.extend_from_slice(&[0x33; 32]);
    assert_eq!(
        encode_value(&ScValue::Hash256([0x33; 32]), &[]).unwrap(),
        expected
    );
}

#[test]
fn scalar_roundtrips() {
    let values = vec![
        ScValue::Unit,
        ScValue::Bool(false),
        ScValue::Bool(true),
        ScValue::U64(0),
        ScValue::U64(u64::MAX),
        ScValue::Bytes(vec![]),
        ScValue::Bytes((0..=255).collect()),
        ScValue::Hash256([0xAB; 32]),
    ];
    for value in values {
        let encoded = encode_value(&value, &[]).unwrap();
        assert_eq!(decode_value_exact(&encoded, &[]).unwrap(), value);
    }
}

#[test]
fn struct_roundtrip_and_canonical_bytes() {
    let table = sample_type_table();
    let value = ScValue::Struct(0, vec![ScValue::U64(7), ScValue::Bytes(vec![8, 9])]);
    let encoded = encode_value(&value, &table).unwrap();
    let mut expected = vec![0x05, 0, 0, 0, 0];
    expected.extend_from_slice(&encode_value(&ScValue::U64(7), &[]).unwrap());
    expected.extend_from_slice(&encode_value(&ScValue::Bytes(vec![8, 9]), &[]).unwrap());
    assert_eq!(encoded, expected);
    assert_eq!(decode_value_exact(&encoded, &table).unwrap(), value);
}

#[test]
fn enum_roundtrip_unit_and_payload_variants() {
    let table = sample_type_table();
    for (variant, payload, encoded_tail) in [
        (0u32, None, vec![0, 0, 0, 0]),
        (
            1,
            Some(Box::new(ScValue::U64(99))),
            vec![1, 0, 0, 0, 0x02, 99, 0, 0, 0, 0, 0, 0, 0],
        ),
    ] {
        let value = ScValue::Enum(1, variant, payload.clone());
        let encoded = encode_value(&value, &table).unwrap();
        let mut expected = vec![0x06, 1, 0, 0, 0];
        expected.extend_from_slice(&encoded_tail);
        assert_eq!(encoded, expected);
        assert_eq!(decode_value_exact(&encoded, &table).unwrap(), value);
    }
}

#[test]
fn tuple_roundtrip_and_order_sensitivity() {
    let value = ScValue::Tuple(vec![ScValue::Bool(false), ScValue::U64(12)]);
    let encoded = encode_value(&value, &[]).unwrap();
    assert_eq!(encoded[0], 0x07);
    assert_eq!(decode_value_exact(&encoded, &[]).unwrap(), value);
    let swapped = ScValue::Tuple(vec![ScValue::U64(12), ScValue::Bool(false)]);
    assert_ne!(encoded, encode_value(&swapped, &[]).unwrap());
}

#[test]
fn array_roundtrip_and_length_prefix() {
    let table = sample_type_table();
    let value = ScValue::Array(2, vec![ScValue::U64(3), ScValue::U64(4)]);
    let encoded = encode_value(&value, &table).unwrap();
    assert_eq!(&encoded[..6], &[0x08, 2, 0, 0, 0, 2]);
    assert_eq!(decode_value_exact(&encoded, &table).unwrap(), value);
}

#[test]
fn nested_structured_value_roundtrip() {
    let table = sample_type_table();
    let value = ScValue::Tuple(vec![
        ScValue::Struct(0, vec![ScValue::U64(1), ScValue::Bytes(vec![2])]),
        ScValue::Enum(1, 1, Some(Box::new(ScValue::U64(42)))),
        ScValue::Array(2, vec![ScValue::U64(9)]),
    ]);
    let encoded = encode_value(&value, &table).unwrap();
    assert_eq!(decode_value_exact(&encoded, &table).unwrap(), value);
    assert_eq!(
        encode_value(&decode_value_exact(&encoded, &table).unwrap(), &table).unwrap(),
        encoded
    );
}

#[test]
fn canonical_determinism_for_all_sample_values() {
    let module = sample_module();
    for value in &module.constant_pool {
        let first = encode_value(value, &module.type_table).unwrap();
        let second = encode_value(value, &module.type_table).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            decode_value_exact(&first, &module.type_table).unwrap(),
            *value
        );
    }
}

#[test]
fn dominant_hash_vectors_are_stable() {
    // Pinned vectors computed independently with SHA-256 over domain || canonical bytes.
    assert_eq!(
        hex_hash(&value_hash(&ScValue::Unit, &[]).unwrap()),
        "4617c93d7d6326d470ae40307416a23e12c2bcd01f0ea2869ed0a1fabacd1aa7"
    );
    assert_eq!(
        hex_hash(&value_hash(&ScValue::Bool(true), &[]).unwrap()),
        "2559c6dc3cb9d01aed5b28c5ac2c5b2671278154f14a5eac0bdee6a5dd5acf06"
    );
    assert_eq!(
        hex_hash(&value_hash(&ScValue::U64(0), &[]).unwrap()),
        "7981fc8a156f0ebcf36fb6027a5b6280536d269cd55a0a9bebcc6cab1a75d809"
    );
    assert_eq!(
        hex_hash(&value_hash(&ScValue::U64(42), &[]).unwrap()),
        "d8a15486eae3cd8eab6ba28aa8d2117d4b538c99ee0d9442aa140c1eb70970b8"
    );
    let module = sample_module();
    let contract_bytes = canonical_contract_bytes(&module.contract).unwrap();
    assert_eq!(
        hex_hash(&semantic_contract_hash(&module.contract).unwrap()),
        hex_hash(&sha256_domain("LBM02SC-CONTRACT-V0.1", &contract_bytes))
    );
    assert_eq!(hex_hash(&module.evidence_binding.module_hash).len(), 64);
}

#[test]
fn pinned_sha256_domain_vector() {
    assert_eq!(
        hex_hash(&sha256_domain(
            "LBM02SC-VALUE-V0.1",
            &[0x02, 0, 0, 0, 0, 0, 0, 0, 0]
        )),
        "7981fc8a156f0ebcf36fb6027a5b6280536d269cd55a0a9bebcc6cab1a75d809"
    );
    assert_eq!(
        hex_hash(&sha256_domain("LBM02SC-OUTPUTS-V0.1", &[0, 0, 0, 0])),
        "4fd1a5d974c665f5399e9cd3afa800b6b70649480887bac23e33771ae386629d"
    );
}

#[test]
fn tampering_with_encoded_value_changes_hash_or_fails_decode() {
    let table = sample_type_table();
    let value = ScValue::Struct(0, vec![ScValue::U64(7), ScValue::Bytes(vec![8, 9])]);
    let original = encode_value(&value, &table).unwrap();
    let original_hash = value_hash(&value, &table).unwrap();
    for i in 0..original.len() {
        let mut tampered = original.clone();
        tampered[i] ^= 0x01;
        if let Ok(decoded) = decode_value_exact(&tampered, &table) {
            assert_ne!(value_hash(&decoded, &table).unwrap(), original_hash);
        }
    }
}

#[test]
fn truncated_values_fail_closed() {
    let table = sample_type_table();
    let value = ScValue::Struct(0, vec![ScValue::U64(7), ScValue::Bytes(vec![8, 9])]);
    let encoded = encode_value(&value, &table).unwrap();
    for cut in 0..encoded.len() {
        assert!(decode_value_exact(&encoded[..cut], &table).is_err());
    }
}

#[test]
fn trailing_bytes_fail_closed() {
    for value in [
        ScValue::Unit,
        ScValue::Bool(true),
        ScValue::U64(1),
        ScValue::Bytes(vec![1]),
        ScValue::Tuple(vec![ScValue::Unit]),
    ] {
        let mut encoded = encode_value(&value, &[]).unwrap();
        encoded.push(0);
        assert!(matches!(
            decode_value_exact(&encoded, &[]),
            Err(ScError::TrailingBytes)
        ));
    }
}

#[test]
fn unknown_tag_fails_closed() {
    assert_eq!(decode_value_exact(&[0x09], &[]), Err(ScError::InvalidTag));
    assert_eq!(decode_value_exact(&[0xFF], &[]), Err(ScError::InvalidTag));
    assert_eq!(decode_value_exact(&[], &[]), Err(ScError::UnexpectedEof));
}

#[test]
fn invalid_bool_byte_fails_closed() {
    for byte in [2u8, 0x7F, 0xFF] {
        assert_eq!(
            decode_value_exact(&[0x01, byte], &[]),
            Err(ScError::InvalidBool)
        );
    }
}

#[test]
fn length_overflow_fails_closed() {
    let huge_len = u64::MAX.to_le_bytes();
    let mut bytes = vec![0x03];
    bytes.extend_from_slice(&huge_len);
    assert!(decode_value_exact(&bytes, &[]).is_err());
    let mut array = vec![0x08, 0, 0, 0, 0];
    array.extend_from_slice(&huge_len);
    assert!(decode_value_exact(&array, &[]).is_err());
    let mut over_max = vec![0x08, 2, 0, 0, 0];
    over_max.extend_from_slice(&(MAX_ARRAY_LEN + 1).to_le_bytes());
    assert_eq!(
        decode_value_exact(&over_max, &sample_type_table()),
        Err(ScError::LimitExceeded)
    );
}

#[test]
fn depth_overflow_fails_closed() {
    let ok = deep_tuple(MAX_DEPTH);
    let encoded_ok = encode_value(&ok, &[]).unwrap();
    assert_eq!(decode_value_exact(&encoded_ok, &[]).unwrap(), ok);

    let too_deep = deep_tuple(MAX_DEPTH + 1);
    assert_eq!(encode_value(&too_deep, &[]), Err(ScError::DepthExceeded));
    // Crafted bytes bypassing encoder must also be rejected by the decoder.
    let mut crafted = vec![0x07, 1, 0, 0, 0];
    for _ in 1..=MAX_DEPTH {
        crafted.extend_from_slice(&[0x07, 1, 0, 0, 0]);
    }
    crafted.extend_from_slice(&[0x00]);
    assert_eq!(
        decode_value_exact(&crafted, &[]),
        Err(ScError::DepthExceeded)
    );
}

#[test]
fn type_index_bounds_fail_closed() {
    let table = sample_type_table();
    for bad_index in [3u32, u32::MAX] {
        let bytes = encode_value(&ScValue::Struct(bad_index, vec![]), &table);
        assert_eq!(bytes, Err(ScError::InvalidTypeIndex));
        let mut crafted = vec![0x05];
        crafted.extend_from_slice(&bad_index.to_le_bytes());
        crafted.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(
            decode_value_exact(&crafted, &table),
            Err(ScError::InvalidTypeIndex)
        );
    }
}

#[test]
fn struct_shape_and_enum_variant_fail_closed() {
    let table = sample_type_table();
    let bad_struct = ScValue::Struct(0, vec![ScValue::U64(1)]);
    assert_eq!(
        encode_value(&bad_struct, &table),
        Err(ScError::TypeMismatch)
    );
    let bad_variant = ScValue::Enum(1, 2, None);
    assert_eq!(
        encode_value(&bad_variant, &table),
        Err(ScError::TypeMismatch)
    );
    let unit_payload = ScValue::Enum(1, 0, Some(Box::new(ScValue::U64(1))));
    assert_eq!(
        encode_value(&unit_payload, &table),
        Err(ScError::TypeMismatch)
    );
}

#[test]
fn value_matches_type_checks_all_shapes() {
    let table = sample_type_table();
    assert!(value_matches_type(&ScValue::Unit, &ScType::Unit, &table).unwrap());
    assert!(!value_matches_type(&ScValue::U64(1), &ScType::Bool, &table).unwrap());
    assert!(
        value_matches_type(
            &ScValue::Struct(0, vec![ScValue::U64(1), ScValue::Bytes(vec![])]),
            &ScType::Struct(0),
            &table
        )
        .unwrap()
    );
    assert!(
        !value_matches_type(
            &ScValue::Struct(0, vec![ScValue::U64(1)]),
            &ScType::Struct(0),
            &table
        )
        .unwrap()
    );
    assert!(
        value_matches_type(
            &ScValue::Enum(1, 1, Some(Box::new(ScValue::U64(5)))),
            &ScType::Enum(1),
            &table
        )
        .unwrap()
    );
    assert!(
        value_matches_type(
            &ScValue::Array(2, vec![ScValue::U64(1)]),
            &ScType::Array(Box::new(ScType::U64), 1),
            &table
        )
        .unwrap()
    );
    assert!(
        !value_matches_type(
            &ScValue::Array(2, vec![ScValue::U64(1)]),
            &ScType::Array(Box::new(ScType::U64), 2),
            &table
        )
        .unwrap()
    );
}

#[test]
fn type_depth_and_cycle_detection() {
    let table = sample_type_table();
    assert_eq!(type_depth(&ScType::U64, &table).unwrap(), 1);
    assert_eq!(type_depth(&deep_type(3), &table).unwrap(), 3);
    assert_eq!(type_depth(&ScType::Struct(0), &table).unwrap(), 3);
    assert_eq!(descriptor_depth(&table[0], &table).unwrap(), 2);
    assert_eq!(
        type_depth(&deep_type(MAX_DEPTH + 1), &table),
        Err(ScError::DepthExceeded)
    );
    assert_eq!(
        type_depth(&ScType::Struct(99), &table),
        Err(ScError::InvalidTypeIndex)
    );

    let cyclic = vec![TypeDescriptor::Struct {
        name: "Loop".into(),
        fields: vec![("self".into(), ScType::Struct(0))],
    }];
    assert_eq!(
        descriptor_depth(&cyclic[0], &cyclic),
        Err(ScError::InvalidContract)
    );
}

#[test]
fn digest_outputs_is_deterministic_and_order_sensitive() {
    let outputs = vec![ScValue::U64(1), ScValue::Bool(true)];
    let first = digest_outputs(&outputs, &[]).unwrap();
    assert_eq!(first, digest_outputs(&outputs, &[]).unwrap());
    let reordered = vec![ScValue::Bool(true), ScValue::U64(1)];
    assert_ne!(first, digest_outputs(&reordered, &[]).unwrap());
    assert_eq!(
        hex_hash(&digest_outputs(&[], &[]).unwrap()),
        hex_hash(&sha256_domain("LBM02SC-OUTPUTS-V0.1", &[0, 0, 0, 0]))
    );
    // Structured values must byte-match the assembled canonical payload.
    let table = sample_type_table();
    let structured = vec![
        ScValue::Struct(0, vec![ScValue::U64(9), ScValue::Bytes(vec![7, 8])]),
        ScValue::Enum(1, 1, Some(Box::new(ScValue::U64(12)))),
        ScValue::Tuple(vec![ScValue::Bool(false), ScValue::Hash256([0x11; 32])]),
        ScValue::Array(2, vec![ScValue::U64(3), ScValue::U64(4)]),
    ];
    let mut payload = Vec::new();
    payload.extend_from_slice(&(structured.len() as u32).to_le_bytes());
    for output in &structured {
        let encoded = encode_value(output, &table).unwrap();
        payload.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        payload.extend_from_slice(&encoded);
    }
    let expected = sha256_domain("LBM02SC-OUTPUTS-V0.1", &payload);
    assert_eq!(digest_outputs(&structured, &table).unwrap(), expected);
}

#[test]
fn trap_codes_and_budget_default() {
    assert_eq!(ScTrap::OutOfBounds.code(), "SC-T001");
    assert_eq!(ScTrap::DepthOverflow.code(), "SC-T002");
    assert_eq!(ScTrap::BudgetExhausted.code(), "SC-T003");
    assert_eq!(ScTrap::TypeMismatch.code(), "SC-T004");
    assert_eq!(ScTrap::InvalidCase.code(), "SC-T005");
    assert_eq!(ScTrap::DivideByZero.code(), "SC-T006");
    assert_eq!(ScTrap::ArithmeticOverflow.code(), "SC-T007");
    assert_eq!(
        ScBudget::default(),
        ScBudget {
            fuel: 1_000_000,
            memory: 65536,
            timeout: 1000,
            input: 4096,
            output: 4096,
            capcalls: 0,
        }
    );
}

#[test]
fn canonical_contract_bytes_and_hash_are_deterministic() {
    let contract = sample_contract();
    let first = canonical_contract_bytes(&contract).unwrap();
    assert_eq!(first, canonical_contract_bytes(&contract).unwrap());
    assert_eq!(
        semantic_contract_hash(&contract).unwrap(),
        sha256_domain("LBM02SC-CONTRACT-V0.1", &first)
    );
    let mut mutated = contract.clone();
    mutated.harmony_constraints[0].status = HarmonyStatus::Undetermined;
    assert_ne!(first, canonical_contract_bytes(&mutated).unwrap());
    assert_ne!(
        semantic_contract_hash(&contract).unwrap(),
        semantic_contract_hash(&mutated).unwrap()
    );
}

#[test]
fn section_framing_roundtrip() {
    let sections = vec![
        (SECTION_HEADER, vec![1, 2, 3]),
        (SECTION_BUDGET, vec![4, 5]),
    ];
    let framed = encode_sections(&sections).unwrap();
    assert_eq!(decode_sections(&framed).unwrap(), sections);
    assert_eq!(decode_sections(&[]).unwrap(), vec![]);
}

#[test]
fn section_order_duplicate_unknown_and_trailing_rejected() {
    let wrong_order = vec![(SECTION_BUDGET, vec![]), (SECTION_HEADER, vec![])];
    assert_eq!(encode_sections(&wrong_order), Err(ScError::SectionOrder));
    // Descending distinct codes trigger SectionOrder.
    let descending = vec![(SECTION_TYPE_TABLE, vec![]), (SECTION_HEADER, vec![])];
    assert_eq!(encode_sections(&descending), Err(ScError::SectionOrder));
    let duplicate = vec![(SECTION_HEADER, vec![]), (SECTION_HEADER, vec![])];
    assert_eq!(encode_sections(&duplicate), Err(ScError::DuplicateSection));
    let unknown = vec![(99, vec![])];
    assert_eq!(encode_sections(&unknown), Err(ScError::UnknownSection));

    let framed = encode_sections(&[(SECTION_HEADER, vec![1])]).unwrap();
    assert_eq!(
        decode_sections(&framed[..framed.len() - 1]),
        Err(ScError::UnexpectedEof)
    );
    let mut trailing = framed.clone();
    trailing.push(0);
    assert_eq!(decode_sections(&trailing), Err(ScError::UnexpectedEof));
    let mut huge_len = framed.clone();
    huge_len[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(decode_sections(&huge_len).is_err());
}

#[test]
fn module_encode_decode_roundtrip() {
    let module = sample_module();
    let bytes = encode_module(&module).unwrap();
    assert!(bytes.starts_with(MAGIC));
    assert_eq!(&bytes[8..14], &[5, b'0', b'.', b'2', b'.', b'0']);
    assert_eq!(&bytes[14..16], &2u16.to_le_bytes());
    let decoded = decode_module(&bytes).unwrap();
    assert_eq!(decoded, module);
    assert_eq!(encode_module(&decoded).unwrap(), bytes);
    let sections = decode_sections(&bytes[16..]).unwrap();
    assert_eq!(sections.len(), 8);
    assert_eq!(sections.first().unwrap().0, SECTION_HEADER);
    assert_eq!(sections.last().unwrap().0, SECTION_EVIDENCE_BINDING);
}

#[test]
fn encode_module_rejects_binding_mismatch() {
    let mut module = sample_module();
    module.evidence_binding.module_hash[0] ^= 1;
    assert_eq!(encode_module(&module), Err(ScError::HashMismatch));

    let mut module = sample_module();
    module.evidence_binding.semantic_contract_hash[3] ^= 0x80;
    assert_eq!(encode_module(&module), Err(ScError::HashMismatch));

    let mut module = sample_module();
    module.evidence_binding.ksir_hash = [0; 32];
    assert_eq!(encode_module(&module), Err(ScError::HashMismatch));
}

#[test]
fn decode_module_rejects_wrong_magic_version_and_abi() {
    let bytes = encode_module(&sample_module()).unwrap();
    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert_eq!(decode_module(&bad_magic), Err(ScError::InvalidMagic));
    assert_eq!(decode_module(b"LBM0xxxx"), Err(ScError::UnsupportedFormat));

    let mut bad_version = bytes.clone();
    bad_version[10] = b'1';
    assert_eq!(decode_module(&bad_version), Err(ScError::InvalidVersion));

    let mut bad_abi = bytes.clone();
    bad_abi[14..16].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(decode_module(&bad_abi), Err(ScError::InvalidVersion));
}

#[test]
fn decode_module_rejects_tampered_sections() {
    let bytes = encode_module(&sample_module()).unwrap();
    // Flip bits in section payloads (header name, contract evidence, budgets).
    for offset in [20, bytes.len() / 3, bytes.len() / 2, bytes.len() - 120] {
        let mut tampered = bytes.clone();
        tampered[offset] ^= 0x01;
        assert!(
            decode_module(&tampered).is_err(),
            "offset {offset} accepted"
        );
    }
    let mut truncated = bytes.clone();
    truncated.pop();
    assert!(decode_module(&truncated).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(decode_module(&trailing).is_err());
}

#[test]
fn decode_module_rejects_missing_section() {
    let bytes = encode_module(&sample_module()).unwrap();
    let sections = decode_sections(&bytes[16..]).unwrap();
    let subset: Vec<(u32, Vec<u8>)> = sections[..7].to_vec();
    let truncated_module = {
        let mut out = bytes[..16].to_vec();
        out.extend_from_slice(&encode_sections(&subset).unwrap());
        out
    };
    assert_eq!(
        decode_module(&truncated_module),
        Err(ScError::MissingSection(SECTION_EVIDENCE_BINDING))
    );
}

#[test]
fn decode_module_rejects_unknown_opcode() {
    let mut module = sample_module();
    module.functions[0].blocks[0].instructions[0].op = ScOp::Pop;
    module.functions[0].blocks[0].instructions[0].span = None;
    module.evidence_binding = compute_evidence_binding(&module).unwrap();
    let bytes = encode_module(&module).unwrap();
    let sections = decode_sections(&bytes[16..]).unwrap();
    let payload = sections
        .iter()
        .find(|(c, _)| *c == SECTION_FUNCTIONS)
        .unwrap()
        .1
        .clone();
    // Pop (0x02) with no span (0x00), followed by StructGet (0x15).
    let pos = payload
        .windows(3)
        .position(|w| w == [0x02, 0x00, 0x15])
        .unwrap();
    let mut mutated_payload = payload.clone();
    mutated_payload[pos] = 0xFE;
    let mut new_sections = sections.clone();
    new_sections
        .iter_mut()
        .find(|(c, _)| *c == SECTION_FUNCTIONS)
        .unwrap()
        .1 = mutated_payload;
    let mut image = bytes[..16].to_vec();
    image.extend_from_slice(&encode_sections(&new_sections).unwrap());
    assert!(decode_module(&image).is_err());
}

#[test]
fn decode_module_rejects_invalid_contract_status() {
    let bytes = encode_module(&sample_module()).unwrap();
    let sections = decode_sections(&bytes[16..]).unwrap();
    let payload = sections
        .iter()
        .find(|(c, _)| *c == SECTION_SEMANTIC_CONTRACT)
        .unwrap()
        .1
        .clone();
    let mut prefix = Vec::new();
    prefix.extend_from_slice(&[0xA1; 32]);
    prefix.extend_from_slice(&1u32.to_le_bytes());
    prefix.extend_from_slice(&2u32.to_le_bytes());
    prefix.extend_from_slice(b"n1");
    prefix.push(1); // Material
    prefix.extend_from_slice(&11u32.to_le_bytes());
    prefix.extend_from_slice(b"KNot/Person");
    prefix.extend_from_slice(&0u32.to_le_bytes());
    prefix.extend_from_slice(&1u32.to_le_bytes());
    prefix.extend_from_slice(&2u32.to_le_bytes());
    prefix.extend_from_slice(b"h1");
    prefix.extend_from_slice(&2u32.to_le_bytes());
    prefix.extend_from_slice(b"H1");
    prefix.extend_from_slice(&2u32.to_le_bytes());
    prefix.extend_from_slice(&2u32.to_le_bytes());
    prefix.extend_from_slice(b"n1");
    prefix.extend_from_slice(&2u32.to_le_bytes());
    prefix.extend_from_slice(b"n2");
    let status_pos = prefix.len();
    assert_eq!(&payload[..status_pos], prefix.as_slice());
    let mut mutated = payload.clone();
    mutated[status_pos] = 0x77;
    let mut new_sections = sections.clone();
    new_sections
        .iter_mut()
        .find(|(c, _)| *c == SECTION_SEMANTIC_CONTRACT)
        .unwrap()
        .1 = mutated;
    let mut image = bytes[..16].to_vec();
    image.extend_from_slice(&encode_sections(&new_sections).unwrap());
    assert!(decode_module(&image).is_err());
}

#[test]
#[allow(clippy::type_complexity)]
fn public_api_signatures_match_contract() {
    let _: &[u8; 8] = MAGIC;
    let _: &str = FORMAT_VERSION;
    let _: u16 = ABI_VERSION;
    let _: fn(&ScValue, &[TypeDescriptor]) -> Result<Vec<u8>, ScError> = encode_value;
    let _: fn(&[u8], &[TypeDescriptor]) -> Result<ScValue, ScError> = decode_value_exact;
    let _: fn(&ScValue, &[TypeDescriptor]) -> Result<ScHash, ScError> = value_hash;
    let _: fn(&ScValue, &ScType, &[TypeDescriptor]) -> Result<bool, ScError> = value_matches_type;
    let _: fn(&ScType, &[TypeDescriptor]) -> Result<usize, ScError> = type_depth;
    let _: fn(&TypeDescriptor, &[TypeDescriptor]) -> Result<usize, ScError> = descriptor_depth;
    let _: fn(&SemanticContract) -> Result<Vec<u8>, ScError> = canonical_contract_bytes;
    let _: fn(&SemanticContract) -> Result<ScHash, ScError> = semantic_contract_hash;
    let _: fn(&ScModule) -> Result<EvidenceBinding, ScError> = compute_evidence_binding;
    let _: fn(&ScModule) -> Result<Vec<u8>, ScError> = encode_module;
    let _: fn(&[u8]) -> Result<ScModule, ScError> = decode_module;
    let _: fn(&[u8]) -> Result<Vec<(u32, Vec<u8>)>, ScError> = decode_sections;
    let _: fn(&[(u32, Vec<u8>)]) -> Result<Vec<u8>, ScError> = encode_sections;
    let _: fn(&str, &[u8]) -> ScHash = sha256_domain;
    let _: fn(&ScHash) -> String = hex_hash;
    let _: fn(&[ScValue], &[TypeDescriptor]) -> Result<ScHash, ScError> = digest_outputs;
    assert_eq!(&MAGIC[..7], b"LBM02SC");
}

#[test]
fn deterministic_garbage_inputs_never_panic() {
    let table = sample_type_table();
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for _ in 0..256 {
        let mut bytes = Vec::new();
        for _ in 0..32 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            bytes.push((state >> 33) as u8);
        }
        let _ = decode_value_exact(&bytes, &table);
        let _ = decode_sections(&bytes);
        let _ = decode_module(&bytes);
    }
}

#[test]
fn local_slot_opcodes_roundtrip_and_unknown_opcode_rejected() {
    let mut module = sample_module();
    module.functions[0].blocks[0].instructions = vec![
        ScInstr {
            op: ScOp::StoreLocal { index: 3 },
            span: Some(ScSpan { start: 2, end: 6 }),
        },
        ScInstr {
            op: ScOp::LoadLocal { index: 3 },
            span: None,
        },
        ScInstr {
            op: ScOp::Return,
            span: None,
        },
    ];
    module.evidence_binding = compute_evidence_binding(&module).expect("binding");
    let bytes = encode_module(&module).expect("local opcodes encode");
    assert_eq!(decode_module(&bytes).expect("local opcodes decode"), module);

    // Append-only opcode 34 = StoreLocal (see module.rs).
    let needle = [34u8, 3, 0, 0, 0];
    let position = bytes
        .windows(needle.len())
        .position(|window| window == needle)
        .expect("StoreLocal opcode present");
    let mut tampered = bytes.clone();
    // 35..=43 are Stage A append-only opcodes (ADR-038); 44 remains unknown.
    tampered[position] = 44;
    assert_eq!(decode_module(&tampered), Err(ScError::InvalidOpcode));
}

#[test]
fn typed_inputs_decode_all_stage_a_shapes_and_reject_malformed() {
    let mut module = sample_module();
    module.type_table.push(TypeDescriptor::Alias {
        name: "Elem_U64".into(),
        ty: ScType::U64,
    });
    let elem_alias = u32::try_from(module.type_table.len() - 1).unwrap();
    module.functions[0].blocks[0].instructions.insert(
        0,
        ScInstr {
            op: ScOp::ArrayGet {
                elem_type_index: elem_alias,
            },
            span: None,
        },
    );
    module.functions[0].params = vec![
        ScType::Unit,
        ScType::Bool,
        ScType::U64,
        ScType::Bytes,
        ScType::Hash256,
        ScType::Struct(0),
        ScType::Enum(1),
        ScType::Tuple(vec![ScType::U64, ScType::Bool]),
        ScType::Array(Box::new(ScType::U64), 2),
    ];
    let json = r#"[
        null,
        true,
        18446744073709551615,
        "0x00ff",
        "0x5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a",
        {"y": "0x0102", "x": 7},
        {"case": "Some", "payload": 42},
        [3, false],
        [10, 20]
    ]"#;
    let values = parse_typed_inputs(json, &module).expect("structured inputs decode");
    assert_eq!(values[0], ScValue::Unit);
    assert_eq!(values[1], ScValue::Bool(true));
    assert_eq!(values[2], ScValue::U64(u64::MAX));
    assert_eq!(values[3], ScValue::Bytes(vec![0x00, 0xff]));
    assert_eq!(values[4], ScValue::Hash256([0x5a; 32]));
    assert_eq!(
        values[5],
        ScValue::Struct(0, vec![ScValue::U64(7), ScValue::Bytes(vec![1, 2])])
    );
    assert_eq!(
        values[6],
        ScValue::Enum(1, 1, Some(Box::new(ScValue::U64(42))))
    );
    assert_eq!(
        values[7],
        ScValue::Tuple(vec![ScValue::U64(3), ScValue::Bool(false)])
    );
    assert_eq!(
        values[8],
        ScValue::Array(elem_alias, vec![ScValue::U64(10), ScValue::U64(20)])
    );

    // Every input is canonicalized and re-encoded within format limits.
    for value in &values {
        assert!(encode_value(value, &module.type_table).is_ok());
    }

    let base: serde_json::Value = serde_json::from_str(json).expect("valid base JSON");
    let mut bad_cases = Vec::new();
    bad_cases.push(serde_json::json!({}));
    bad_cases.push(serde_json::json!([]));
    let mut case = base.clone();
    case[2] = serde_json::json!(-1);
    bad_cases.push(case);
    let mut case = base.clone();
    case[2] = serde_json::json!(1.5);
    bad_cases.push(case);
    let mut case = base.clone();
    case[3] = serde_json::json!("0x0");
    bad_cases.push(case);
    let mut case = base.clone();
    case[3] = serde_json::json!("00ff"); // bare hex is not canonical JSON
    bad_cases.push(case);
    let mut case = base.clone();
    case[3] = serde_json::json!("0X00ff"); // uppercase prefix is rejected
    bad_cases.push(case);
    let mut case = base.clone();
    case[5]["y"] = serde_json::json!("0102"); // nested bare hex is rejected
    bad_cases.push(case);
    let mut case = base.clone();
    case[4] = serde_json::json!("0x5a");
    bad_cases.push(case);
    let mut case = base.clone();
    case[4] = serde_json::json!("5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a");
    bad_cases.push(case);
    let mut case = base.clone();
    case[5]["z"] = serde_json::json!(1);
    bad_cases.push(case);
    let mut case = base.clone();
    case[5].as_object_mut().unwrap().remove("x");
    bad_cases.push(case);
    let mut case = base.clone();
    case[6] = serde_json::json!({"case": "None", "payload": 42});
    bad_cases.push(case);
    let mut case = base.clone();
    case[6] = serde_json::json!({"case": "Some"});
    bad_cases.push(case);
    let mut case = base.clone();
    case[6]["extra"] = serde_json::json!(0);
    bad_cases.push(case);
    let mut case = base.clone();
    case[7] = serde_json::json!([3]);
    bad_cases.push(case);
    let mut case = base.clone();
    case[8] = serde_json::json!([10]);
    bad_cases.push(case);
    let mut case = base.clone();
    case[1] = serde_json::json!(1);
    bad_cases.push(case);

    for bad in bad_cases {
        let encoded = bad.to_string();
        assert!(
            parse_typed_inputs(&encoded, &module).is_err(),
            "expected fail-closed rejection for `{encoded}`"
        );
    }
}

#[test]
fn entry_signature_and_input_template_roundtrip_all_stage_a_types() {
    let mut module = sample_module();
    module.type_table.push(TypeDescriptor::Alias {
        name: "Elem_U64".into(),
        ty: ScType::U64,
    });
    let elem_alias = u32::try_from(module.type_table.len() - 1).unwrap();
    module.functions[0].blocks[0].instructions.insert(
        0,
        ScInstr {
            op: ScOp::ArrayGet {
                elem_type_index: elem_alias,
            },
            span: None,
        },
    );
    module.functions[0].params = vec![
        ScType::Unit,
        ScType::Bool,
        ScType::U64,
        ScType::Bytes,
        ScType::Hash256,
        ScType::Struct(0),
        ScType::Enum(1),
        ScType::Tuple(vec![ScType::U64, ScType::Bool]),
        ScType::Array(Box::new(ScType::U64), 2),
    ];
    let signature = entry_signature(&module).expect("entry signature derives");
    assert_eq!(signature.entry_function, 0);
    assert_eq!(signature.name, "main");
    assert_eq!(
        signature.params,
        vec![
            "unit",
            "bool",
            "u64",
            "bytes",
            "hash256",
            "Point",
            "MaybeU64",
            "(u64, bool)",
            "[u64; 2]",
        ]
    );
    assert_eq!(signature.returns, "u64");
    let template = input_template(&module).expect("input template derives");
    assert_eq!(template[0], serde_json::json!(null));
    assert_eq!(template[1], serde_json::json!(false));
    assert_eq!(template[2], serde_json::json!(0));
    assert_eq!(template[3], serde_json::json!("0x"));
    assert_eq!(
        template[4],
        serde_json::json!(format!("0x{}", "00".repeat(32)))
    );
    assert_eq!(template[5], serde_json::json!({"x": 0, "y": "0x"}));
    assert_eq!(template[6], serde_json::json!({"case": "None"}));
    assert_eq!(template[7], serde_json::json!([0, false]));
    assert_eq!(template[8], serde_json::json!([0, 0]));
    let json_text = input_template_json(&module).expect("template serializes");
    assert_eq!(input_template_json(&module).unwrap(), json_text);
    let values = parse_typed_inputs(&json_text, &module).expect("template must roundtrip");
    assert_eq!(values.len(), 9);
    assert_eq!(
        values[5],
        ScValue::Struct(0, vec![ScValue::U64(0), ScValue::Bytes(vec![])])
    );
    assert_eq!(values[6], ScValue::Enum(1, 0, None));
    assert_eq!(
        values[8],
        ScValue::Array(elem_alias, vec![ScValue::U64(0), ScValue::U64(0)])
    );
}

#[test]
fn entry_signature_and_template_fail_closed_on_malformed_metadata() {
    let mut module = sample_module();
    module.header.entry_function = 1;
    assert!(entry_signature(&module).is_err());
    assert!(input_template(&module).is_err());
    assert!(parse_typed_inputs("[]", &module).is_err());
    assert!(
        parse_typed_inputs("[]", &module)
            .unwrap_err()
            .contains("functions[0]")
    );
    module.header.entry_function = 0;
    module.functions[0].returns = vec![ScType::Struct(99)];
    assert!(entry_signature(&module).is_err());
    module.functions[0].returns = vec![ScType::U64];
    module.functions[0].params = vec![ScType::Enum(0)];
    assert!(entry_signature(&module).is_err());
    assert!(input_template(&module).is_err());
    module.type_table[2] = TypeDescriptor::Struct {
        name: "Other".into(),
        fields: vec![],
    };
    module.functions[0].params = vec![ScType::Array(Box::new(ScType::U64), 2)];
    assert!(entry_signature(&module).is_ok());
    assert!(input_template(&module).is_err());
    module.functions[0].params = vec![ScType::Array(Box::new(ScType::U64), MAX_ARRAY_LEN + 1)];
    assert!(entry_signature(&module).is_err());
    assert!(input_template(&module).is_err());
}

#[test]
fn zero_allocation_length_and_canonical_equality_match_encoding() {
    let table = sample_type_table();
    let values = vec![
        ScValue::Unit,
        ScValue::Bool(false),
        ScValue::Bool(true),
        ScValue::U64(0),
        ScValue::U64(u64::MAX),
        ScValue::Bytes(vec![]),
        ScValue::Bytes(vec![1, 2, 3]),
        ScValue::Hash256([0xAB; 32]),
        ScValue::Struct(0, vec![ScValue::U64(7), ScValue::Bytes(vec![9])]),
        ScValue::Enum(1, 0, None),
        ScValue::Enum(1, 1, Some(Box::new(ScValue::U64(42)))),
        ScValue::Tuple(vec![ScValue::Unit, ScValue::Bool(true), ScValue::U64(5)]),
        ScValue::Array(2, vec![ScValue::U64(1), ScValue::U64(2)]),
    ];
    for value in &values {
        let encoded = encode_value(value, &table).expect("canonical value encodes");
        assert_eq!(
            value_encoded_len(value, &table).expect("zero-allocation length"),
            encoded.len(),
            "length mismatch for {value:?}"
        );
        assert!(canonical_eq_values(value, value));
        for other in &values {
            assert_eq!(
                canonical_eq_values(value, other),
                encoded == encode_value(other, &table).expect("other encodes"),
                "canonical equality mismatch for {value:?} vs {other:?}"
            );
        }
    }
    // Invalid values must fail on both paths with the same error class.
    let invalid = vec![
        ScValue::Struct(0, vec![ScValue::U64(1)]),
        ScValue::Enum(1, 1, None),
        ScValue::Array(2, vec![ScValue::Bool(true)]),
        ScValue::Array(99, vec![]),
    ];
    for value in &invalid {
        assert_eq!(
            value_encoded_len(value, &table).err(),
            encode_value(value, &table).err(),
            "error mismatch for {value:?}"
        );
    }
}

#[test]
fn encode_module_with_binding_matches_separate_calls() {
    let module = sample_module();
    let (bytes, binding) = encode_module_with_binding(&module).expect("canonical encoding");
    assert_eq!(bytes, encode_module(&module).expect("separate encoding"));
    assert_eq!(
        binding,
        compute_evidence_binding(&module).expect("separate binding")
    );
    assert_eq!(binding.module_hash, module.evidence_binding.module_hash);
    assert_eq!(
        binding.semantic_contract_hash,
        module.evidence_binding.semantic_contract_hash
    );
    assert_eq!(decode_module(&bytes).expect("roundtrip"), module);
    let mut forged = module;
    forged.evidence_binding.module_hash = [0u8; 32];
    assert_eq!(
        encode_module_with_binding(&forged).err(),
        Some(ScError::HashMismatch)
    );
}

#[test]
fn typed_inputs_require_canonical_hex_prefix() {
    let mut module = sample_module();
    module.functions[0].params = vec![ScType::Bytes, ScType::Hash256];
    let upper_digits = serde_json::json!(["0xAbCd", format!("0x{}", "AB".repeat(32))]).to_string();
    let decoded = parse_typed_inputs(&upper_digits, &module).expect("upper hex digits decode");
    assert_eq!(decoded[0], ScValue::Bytes(vec![0xAB, 0xCD]));
    assert_eq!(decoded[1], ScValue::Hash256([0xAB; 32]));
    // Canonical encoding validation remains allocation-free and equivalent.
    for value in &decoded {
        assert_eq!(
            value_encoded_len(value, &module.type_table).expect("length"),
            encode_value(value, &module.type_table)
                .expect("encode")
                .len()
        );
    }

    for bare in [
        serde_json::json!([
            "AbCd",
            "0xABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD"
        ]),
        serde_json::json!([
            "0XAbCd",
            "0xABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD"
        ]),
        serde_json::json!([
            "0xAbCd",
            "ABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCDEFABCD"
        ]),
    ] {
        let raw = bare.to_string();
        let error = parse_typed_inputs(&raw, &module)
            .expect_err("bare hex or uppercase prefix must be rejected");
        assert!(
            error.contains("must start with `0x`"),
            "unexpected error: {error}"
        );
    }
}

#[test]
fn stage_a_append_only_trap_codes_and_max_bytes_len() {
    assert_eq!(MAX_BYTES_LEN, MAX_CONSTANT_BYTES);
    assert_eq!(MAX_BYTES_LEN, 64 * 1024);
    assert_eq!(ScTrap::OutOfBounds as u8, 1);
    assert_eq!(ScTrap::ArithmeticOverflow as u8, 7);
    assert_eq!(ScTrap::ShiftOverflow as u8, 8);
    assert_eq!(ScTrap::ShiftOverflow.code(), "SC-T008");
    assert_eq!(ScTrap::BytesLimitExceeded as u8, 9);
    assert_eq!(ScTrap::BytesLimitExceeded.code(), "SC-T009");
}

#[test]
fn stage_a_bitwise_and_bytes_opcodes_roundtrip_and_unknown_opcode_rejected() {
    let new_ops = [
        (35u8, ScOp::BitAndU64),
        (36, ScOp::BitOrU64),
        (37, ScOp::BitXorU64),
        (38, ScOp::ShlU64),
        (39, ScOp::ShrU64),
        (40, ScOp::BytesLen),
        (41, ScOp::BytesGet),
        (42, ScOp::BytesSlice),
        (43, ScOp::BytesConcat),
    ];
    for (expected_opcode, op) in new_ops {
        let mut module = sample_module();
        module.functions[0].blocks[0].instructions = vec![
            ScInstr {
                op,
                span: Some(ScSpan { start: 4, end: 10 }),
            },
            ScInstr {
                op: ScOp::Return,
                span: None,
            },
        ];
        module.evidence_binding = compute_evidence_binding(&module).expect("binding");
        let bytes = encode_module(&module).expect("stage A opcode encodes");
        assert_eq!(
            decode_module(&bytes).expect("stage A opcode decodes"),
            module
        );
        // Opcode byte followed by span tag 1, span start 4, span end 10, then Return (32).
        let mut needle = vec![expected_opcode, 1];
        needle.extend_from_slice(&4u32.to_le_bytes());
        needle.extend_from_slice(&10u32.to_le_bytes());
        needle.push(32);
        assert!(
            bytes.windows(needle.len()).any(|w| w == needle),
            "expected canonical opcode {expected_opcode} encoding for {op:?}"
        );
        let mut unknown = bytes.clone();
        let pos = bytes
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("needle present");
        unknown[pos] = 44;
        assert_eq!(decode_module(&unknown), Err(ScError::InvalidOpcode));
    }

    // Canonical bytes for existing opcodes 1..=34 must not drift.
    let mut legacy = sample_module();
    legacy.functions[0].blocks[0].instructions = vec![
        ScInstr {
            op: ScOp::LoadLocal { index: 3 },
            span: None,
        },
        ScInstr {
            op: ScOp::StoreLocal { index: 3 },
            span: None,
        },
        ScInstr {
            op: ScOp::Return,
            span: None,
        },
    ];
    legacy.evidence_binding = compute_evidence_binding(&legacy).expect("binding");
    let bytes = encode_module(&legacy).expect("legacy opcodes encode");
    let legacy_needle = [33u8, 3, 0, 0, 0, 0, 34, 3, 0, 0, 0, 0, 32];
    assert!(
        bytes
            .windows(legacy_needle.len())
            .any(|w| w == legacy_needle)
    );
    assert_eq!(
        decode_module(&bytes).expect("legacy opcodes decode"),
        legacy
    );
}
