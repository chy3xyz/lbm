//! Unit tests for V1–V9 verification rules.

use lbm_sc_core::{
    ABI_VERSION, AuthorityEntry, FORMAT_VERSION, HarmonyConstraint, HarmonyEvidence, HarmonyStatus,
    MAGIC, MAX_ARRAY_LEN, MAX_DEPTH, MAX_LOCAL_SLOTS, ProvenanceEntry, ScBlock, ScBudget,
    ScCapabilityGrant, ScEffectTable, ScFunction, ScHash, ScHeader, ScInstr, ScModule, ScOp,
    ScSpan, ScType, ScValue, SemanticContract, SemanticDomain, SemanticTypeEntry, TypeDescriptor,
    compute_evidence_binding, decode_module, decode_module_with_binding, decode_sections,
    encode_module, encode_sections, encode_value, sha256_domain,
};

use crate::checks::{self, MAX_FUEL_CEILING};
use crate::{
    VERIFIER_VERSION, VerificationReport, VerifiedModule, VerifyPolicy, verify, verify_module,
};

const GET: &str = "GET";
const PUT: &str = "PUT";

fn policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_capabilities: vec![GET.to_string(), PUT.to_string()],
        allowed_effects: u64::MAX,
        max_fuel: 1_000_000,
        max_memory: 1_048_576,
    }
}

/// Build a minimal canonical `LBM02SC` image to obtain a valid `EvidenceBinding`
/// value without naming core's unexported binding type.
fn minimal_image() -> Vec<u8> {
    let mut header = Vec::new();
    header.extend_from_slice(&1u32.to_le_bytes());
    header.push(b'm');
    header.extend_from_slice(&[0u8; 32]);
    header.extend_from_slice(&0u32.to_le_bytes());

    let mut functions = Vec::new();
    functions.extend_from_slice(&1u32.to_le_bytes());
    functions.extend_from_slice(&4u32.to_le_bytes());
    functions.extend_from_slice(b"main");
    functions.extend_from_slice(&0u32.to_le_bytes()); // params
    functions.extend_from_slice(&1u32.to_le_bytes()); // returns
    functions.push(0x02); // ScType::U64
    functions.extend_from_slice(&1u32.to_le_bytes()); // blocks
    functions.extend_from_slice(&0u32.to_le_bytes()); // input_types
    functions.extend_from_slice(&1u32.to_le_bytes()); // instructions
    functions.push(0x20); // Return
    functions.push(0x00); // no span

    let budget = ScBudget::default();
    let mut budget_bytes = Vec::new();
    for value in [
        budget.fuel,
        budget.memory,
        budget.timeout,
        budget.input,
        budget.output,
        budget.capcalls,
    ] {
        budget_bytes.extend_from_slice(&value.to_le_bytes());
    }

    let mut contract_bytes = [0u8; 32].to_vec();
    for _ in 0..5 {
        contract_bytes.extend_from_slice(&0u32.to_le_bytes());
    }
    let content = vec![
        (1, header),
        (2, 0u32.to_le_bytes().to_vec()),
        (3, 0u32.to_le_bytes().to_vec()),
        (4, functions),
        (5, contract_bytes.clone()),
        (6, budget_bytes),
        (
            7,
            8u64.to_le_bytes()
                .into_iter()
                .chain(0u32.to_le_bytes())
                .collect::<Vec<_>>(),
        ),
    ];
    let contract_hash = sha256_domain("LBM02SC-CONTRACT-V0.1", &contract_bytes);
    let module_hash = sha256_domain(
        "LBM02SC-MODULE-V0.1",
        &encode_sections(&content).expect("minimal content"),
    );
    let mut binding = Vec::new();
    binding.extend_from_slice(&[0u8; 32]);
    binding.extend_from_slice(&contract_hash);
    binding.extend_from_slice(&module_hash);
    let mut all = content;
    all.push((8, binding));
    let mut image = MAGIC.to_vec();
    image.push(FORMAT_VERSION.len() as u8);
    image.extend_from_slice(FORMAT_VERSION.as_bytes());
    image.extend_from_slice(&ABI_VERSION.to_le_bytes());
    image.extend_from_slice(&encode_sections(&all).expect("minimal sections"));
    image
}

fn type_table() -> Vec<TypeDescriptor> {
    vec![
        TypeDescriptor::Struct {
            name: "Pair".into(),
            fields: vec![("a".into(), ScType::U64), ("b".into(), ScType::Bool)],
        },
        TypeDescriptor::Enum {
            name: "OptionU64".into(),
            variants: vec![("None".into(), None), ("Some".into(), Some(ScType::U64))],
        },
        TypeDescriptor::Enum {
            name: "ResultU64".into(),
            variants: vec![
                ("Ok".into(), Some(ScType::U64)),
                ("Err".into(), Some(ScType::Bytes)),
            ],
        },
        TypeDescriptor::Alias {
            name: "Word".into(),
            ty: ScType::U64,
        },
    ]
}

fn contract() -> SemanticContract {
    let relations = (1..=7)
        .map(|h| HarmonyEvidence {
            relation_id: format!("H{h}"),
            kind: format!("H{h}"),
            endpoints: vec!["n1".into(), "n2".into()],
            status: HarmonyStatus::Valid,
            evidence: "harmony sema verified".into(),
            span: Some(ScSpan { start: 0, end: 8 }),
        })
        .collect();
    SemanticContract {
        ksir_hash: [0xA1; 32],
        semantic_type_registry: vec![SemanticTypeEntry {
            node_id: "n1".into(),
            domain: SemanticDomain::Material,
            type_id: "Material/Word".into(),
            type_index: 3,
        }],
        harmony_relations: relations,
        harmony_constraints: vec![HarmonyConstraint {
            expression: "H1 && H7".into(),
            status: HarmonyStatus::Valid,
            span: None,
        }],
        provenance: vec![ProvenanceEntry {
            node_id: "n1".into(),
            origin: "source.k".into(),
            span: None,
        }],
        authority: vec![AuthorityEntry {
            node_id: "n1".into(),
            declared: "explicit".into(),
            authorized_by: Some("operator-1".into()),
        }],
    }
}

fn rebind(mut module: ScModule) -> ScModule {
    module.evidence_binding = compute_evidence_binding(&module).expect("canonical module");
    module
}

fn module() -> ScModule {
    // Start from a canonical decoded module so the unexported `EvidenceBinding`
    // value is inherited without naming its type; every other field is replaced.
    let mut m = decode_module(&minimal_image()).expect("minimal canonical image");
    m.header = ScHeader {
        module_name: "verify.fixture".into(),
        source_hash: [0x11; 32],
        entry_function: 0,
    };
    m.type_table = type_table();
    m.constant_pool = vec![
        ScValue::U64(10),
        ScValue::U64(3),
        ScValue::Bool(true),
        ScValue::Bytes(vec![1, 2, 3]),
        ScValue::Struct(0, vec![ScValue::U64(7), ScValue::Bool(false)]),
        ScValue::Enum(1, 1, Some(Box::new(ScValue::U64(9)))),
        ScValue::Tuple(vec![ScValue::U64(4), ScValue::Bool(true)]),
        ScValue::Array(3, vec![ScValue::U64(5), ScValue::U64(6)]),
    ];
    m.functions = vec![ScFunction {
        name: "main".into(),
        params: vec![],
        returns: vec![ScType::U64],
        blocks: vec![ScBlock {
            input_types: vec![],
            instructions: vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::AddU64),
                instr(ScOp::Return),
            ],
        }],
    }];
    m.contract = contract();
    m.budget = ScBudget::default();
    m.effects = ScEffectTable {
        effects: 0b101,
        grants: vec![ScCapabilityGrant {
            name: "read".into(),
            operation: GET.into(),
            resource: "kv/items".into(),
            quota: 2,
            revocation_id: "rev-1".into(),
            expiry: 9999,
        }],
    };
    rebind(m)
}

fn instr(op: ScOp) -> ScInstr {
    ScInstr { op, span: None }
}

fn encoded(m: &ScModule) -> Vec<u8> {
    encode_module(m).expect("canonical encoded module")
}

fn fails_with_prefix(results: Result<VerifiedModule, Vec<String>>, prefix: &str) -> Vec<String> {
    let failures = results.expect_err("expected verification failure");
    assert!(
        failures.iter().any(|f| f.starts_with(prefix)),
        "expected a {prefix} failure, got {failures:?}"
    );
    failures
}

fn check_module(f: impl FnOnce(&mut ScModule)) -> Vec<String> {
    let mut m = module();
    f(&mut m);
    fails_with_prefix(verify_module(&m, &policy()), "V")
}

fn raw_sections(sections: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (code, payload) in sections {
        out.extend_from_slice(&code.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out.extend_from_slice(payload);
    }
    out
}

fn tamper_section8(bytes: &[u8], offset: usize) -> Vec<u8> {
    let header_end = 8 + 1 + FORMAT_VERSION.len() + 2;
    let mut sections = decode_sections(&bytes[header_end..]).expect("sections");
    let last = sections.last_mut().expect("section 8");
    assert_eq!(last.0, 8);
    last.1[offset] ^= 0x01;
    let mut out = bytes[..header_end].to_vec();
    out.extend_from_slice(&encode_sections(&sections).expect("reencoded"));
    out
}

#[test]
fn public_api_contract_and_default_policy() {
    assert_eq!(VERIFIER_VERSION, "0.2.0");
    let default = VerifyPolicy::default();
    assert_eq!(
        default,
        VerifyPolicy {
            allowed_capabilities: vec![],
            allowed_effects: 0,
            max_fuel: 1_000_000,
            max_memory: 1_048_576,
        }
    );
    let _: fn(&[u8], &VerifyPolicy) -> Result<VerifiedModule, Vec<String>> = verify;
    let _: fn(&ScModule, &VerifyPolicy) -> Result<VerifiedModule, Vec<String>> = verify_module;
    let _: fn(&VerifiedModule) -> &ScModule = VerifiedModule::module;
    let _: fn(&VerifiedModule) -> &VerificationReport = VerifiedModule::report;
}

#[test]
fn valid_module_passes_verify_and_report() {
    let m = module();
    let bytes = encoded(&m);
    let vm = verify(&bytes, &policy()).expect("valid binary");
    assert!(vm.report().accepted);
    assert!(vm.report().failures.is_empty());
    assert_eq!(
        vm.report().module_hash,
        compute_evidence_binding(&m).unwrap().module_hash
    );
    assert_eq!(
        vm.report().semantic_contract_hash,
        lbm_sc_core::semantic_contract_hash(&m.contract).unwrap()
    );
    assert_eq!(vm.module(), &m);
    assert_eq!(verify_module(&m, &policy()).unwrap().report(), vm.report());
}

#[test]
fn default_policy_denies_effects_and_grants() {
    let failures = fails_with_prefix(verify(&encoded(&module()), &VerifyPolicy::default()), "V7");
    assert!(
        failures
            .iter()
            .any(|f| f.contains("undeclared effect bits"))
    );
    assert!(failures.iter().any(|f| f.contains("operation")));
}

#[test]
fn v1_rejects_lbm0_binary_with_unsupported_format() {
    let mut bytes = vec![
        b'L', b'B', b'M', b'0', b'\0', 0, 0, 0, 5, b'0', b'.', b'1', b'.', b'0', 1, 0,
    ];
    bytes.extend_from_slice(&[0u8; 16]);
    let failures = fails_with_prefix(verify(&bytes, &policy()), "V1");
    assert!(failures.iter().any(|f| f.contains("unsupported-format")));
}

#[test]
fn v1_rejects_invalid_magic_version_and_abi() {
    let bytes = encoded(&module());
    let mut magic = bytes.clone();
    magic[0] = b'X';
    fails_with_prefix(verify(&magic, &policy()), "V1");

    let mut version = bytes.clone();
    version[10] = b'1';
    let failures = fails_with_prefix(verify(&version, &policy()), "V1");
    assert!(failures.iter().any(|f| f.contains("version")));

    let mut abi = bytes.clone();
    abi[14..16].copy_from_slice(&1u16.to_le_bytes());
    let failures = fails_with_prefix(verify(&abi, &policy()), "V1");
    assert!(failures.iter().any(|f| f.contains("ABI")));
}

#[test]
fn v1_rejects_duplicate_unknown_out_of_order_sections_and_trailing_bytes() {
    let bytes = encoded(&module());
    let header_end = 16;
    let sections = decode_sections(&bytes[header_end..]).unwrap();

    let mut with_duplicate = sections.clone();
    with_duplicate.insert(1, sections[0].clone());
    let mut image = bytes[..header_end].to_vec();
    image.extend_from_slice(&raw_sections(&with_duplicate));
    fails_with_prefix(verify(&image, &policy()), "V1");

    let mut with_unknown = sections.clone();
    with_unknown.push((9, vec![]));
    let mut image = bytes[..header_end].to_vec();
    image.extend_from_slice(&raw_sections(&with_unknown));
    fails_with_prefix(verify(&image, &policy()), "V1");

    let swapped = vec![sections[1].clone(), sections[0].clone()];
    let mut image = bytes[..header_end].to_vec();
    image.extend_from_slice(&raw_sections(&swapped));
    fails_with_prefix(verify(&image, &policy()), "V1");

    let mut trailing = bytes.clone();
    trailing.push(0);
    fails_with_prefix(verify(&trailing, &policy()), "V1");
    fails_with_prefix(verify(&bytes[..bytes.len() - 1], &policy()), "V1");
}

#[test]
fn v2_rejects_duplicate_type_field_and_variant_names() {
    let failures = check_module(|m| {
        m.type_table.push(TypeDescriptor::Alias {
            name: "Pair".into(),
            ty: ScType::U64,
        });
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V2") && f.contains("duplicate"))
    );

    let failures = check_module(|m| {
        if let TypeDescriptor::Struct { fields, .. } = &mut m.type_table[0] {
            fields.push(("a".into(), ScType::U64));
        }
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V2") && f.contains("duplicate member"))
    );

    let failures = check_module(|m| {
        if let TypeDescriptor::Enum { variants, .. } = &mut m.type_table[2] {
            variants.push(("Ok".into(), None));
        }
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V2") && f.contains("duplicate member"))
    );
}

#[test]
fn v2_rejects_cyclic_descriptors_and_excessive_depth() {
    let failures = check_module(|m| {
        m.type_table.push(TypeDescriptor::Struct {
            name: "Loop".into(),
            fields: vec![("next".into(), ScType::Struct(4))],
        });
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V2") && f.contains("cyclic"))
    );

    let mut deep = ScType::U64;
    for _ in 1..=MAX_DEPTH {
        deep = ScType::Tuple(vec![deep]);
    }
    let failures = check_module(|m| {
        m.type_table.push(TypeDescriptor::Alias {
            name: "TooDeep".into(),
            ty: deep,
        });
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V2") && f.contains("depth"))
    );
}

#[test]
fn v2_rejects_array_length_and_static_size_over_budget() {
    let failures = check_module(|m| {
        m.type_table.push(TypeDescriptor::Alias {
            name: "BigArray".into(),
            ty: ScType::Array(Box::new(ScType::U64), MAX_ARRAY_LEN + 1),
        });
    });
    assert!(failures.iter().any(|f| f.starts_with("V2")));

    let failures = check_module(|m| {
        m.type_table.push(TypeDescriptor::Alias {
            name: "Huge".into(),
            ty: ScType::Array(Box::new(ScType::Hash256), 64),
        });
        m.budget.memory = 64;
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V2") && f.contains("static size"))
    );
}

#[test]
fn v3_rejects_operand_type_mismatch_and_implicit_conversion() {
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions[0] = instr(ScOp::Const { index: 2 });
        // Bool
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("expected U64"))
    );

    let failures = check_module(|m| {
        let instrs = &mut m.functions[0].blocks[0].instructions;
        instrs.pop(); // Return
        instrs.push(instr(ScOp::Const { index: 2 })); // Bool
        instrs.push(instr(ScOp::Eq)); // U64 vs Bool
        instrs.push(instr(ScOp::Pop));
        instrs.push(instr(ScOp::Const { index: 0 }));
        instrs.push(instr(ScOp::Return));
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("no implicit conversion"))
    );
}

#[test]
fn v3_rejects_return_stack_mismatch_and_missing_terminator() {
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions.pop(); // remove Return
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("terminator"))
    );

    let failures = check_module(|m| {
        m.functions[0].returns = vec![ScType::Bool]; // Return stack is [U64]
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("Return"))
    );
}

#[test]
fn v3_rejects_out_of_bounds_jump_and_branch_input_mismatch() {
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions[3] = instr(ScOp::Jump { target: 9 });
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("out-of-bounds block target"))
    );

    let failures = check_module(|m| {
        let block = &mut m.functions[0].blocks[0];
        block.instructions[0] = instr(ScOp::Const { index: 0 }); // U64
        block.instructions[1] = instr(ScOp::Const { index: 2 }); // Bool
        block.instructions[2] = instr(ScOp::BranchIf { target: 1 });
        block.instructions.pop();
        m.functions[0].blocks.push(ScBlock {
            input_types: vec![ScType::Bool],
            instructions: vec![
                instr(ScOp::Pop),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Return),
            ],
        });
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("input_types"))
    );
}

#[test]
fn v3_rejects_branch_without_fallthrough_and_checks_unreachable_blocks() {
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::Const { index: 2 }), // Bool
            instr(ScOp::BranchIf { target: 0 }),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("fallthrough"))
    );

    let failures = check_module(|m| {
        m.functions[0].blocks.push(ScBlock {
            input_types: vec![],
            instructions: vec![instr(ScOp::Pop)], // underflow in unreachable block
        });
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("block[1]"))
    );
}

#[test]
fn v3_rejects_bad_const_and_struct_operands() {
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions[0] = instr(ScOp::Const { index: 999 });
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("constant pool"))
    );

    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::Const { index: 4 }), // Struct(0)
            instr(ScOp::StructGet {
                type_index: 0,
                field_index: 9,
            }),
            instr(ScOp::Pop),
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::Return),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("field_index"))
    );

    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::Const { index: 2 }),
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::StructPack { type_index: 0 }), // expects U64,Bool
            instr(ScOp::Pop),
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::Return),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("expected Bool"))
    );
}

#[test]
fn v3_rejects_bad_enum_tuple_array_and_capcall_operands() {
    // EnumMake invalid variant_index
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::EnumMake {
                type_index: 1,
                variant_index: 7,
            }),
            instr(ScOp::Pop),
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::Return),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("variant_index"))
    );

    // EnumPayload on unit variant
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::EnumMake {
                type_index: 1,
                variant_index: 0,
            }),
            instr(ScOp::EnumPayload {
                type_index: 1,
                variant_index: 0,
            }),
            instr(ScOp::Return),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("unit payload"))
    );

    // TupleGet out of bounds
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::Const { index: 6 }), // Tuple(U64,Bool)
            instr(ScOp::TupleGet { index: 4 }),
            instr(ScOp::Return),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("tuple index"))
    );

    // ArrayNew length/element mismatch
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::ArrayNew {
                elem_type_index: 3,
                len: 2,
            }),
            instr(ScOp::Pop),
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::Return),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("stack underflow"))
    );

    // ArrayGet wrong elem_type_index
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::Const { index: 7 }), // Array(3, [U64, U64])
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::ArrayGet { elem_type_index: 1 }),
            instr(ScOp::Return),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("Array"))
    );

    // CapCall expects Bytes
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::Const { index: 0 }), // U64, not Bytes
            instr(ScOp::CapCall { index: 0 }),
            instr(ScOp::Pop),
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::Return),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V3") && f.contains("expected Bytes"))
    );
}

#[test]
fn v3_accepts_all_structured_operations_and_branching() {
    let mut m = module();
    m.functions[0].blocks = vec![
        ScBlock {
            input_types: vec![],
            instructions: vec![
                instr(ScOp::Const { index: 0 }), // 10 (field a: U64)
                instr(ScOp::Const { index: 2 }), // true (field b: Bool)
                instr(ScOp::StructPack { type_index: 0 }),
                instr(ScOp::Dup),
                instr(ScOp::StructGet {
                    type_index: 0,
                    field_index: 0,
                }),
                instr(ScOp::Pop),
                instr(ScOp::StructGet {
                    type_index: 0,
                    field_index: 0,
                }),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::ArrayNew {
                    elem_type_index: 3,
                    len: 2,
                }),
                instr(ScOp::Dup),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::ArraySet { elem_type_index: 3 }),
                instr(ScOp::Pop),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::ArrayGet { elem_type_index: 3 }),
                instr(ScOp::EnumMake {
                    type_index: 1,
                    variant_index: 1,
                }),
                instr(ScOp::Dup),
                instr(ScOp::EnumCase { type_index: 1 }),
                instr(ScOp::Pop),
                instr(ScOp::EnumPayload {
                    type_index: 1,
                    variant_index: 1,
                }),
                instr(ScOp::Pop), // drop the first payload
                instr(ScOp::EnumPayload {
                    type_index: 1,
                    variant_index: 1,
                }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::Eq),
                instr(ScOp::BranchIf { target: 1 }),
            ],
        },
        ScBlock {
            input_types: vec![],
            instructions: vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::TuplePack { count: 2 }),
                instr(ScOp::TupleGet { index: 0 }),
                instr(ScOp::Return),
            ],
        },
    ];
    let m = rebind(m);
    assert!(
        verify(&encoded(&m), &policy()).is_ok(),
        "{:?}",
        verify_module(&m, &policy()).err()
    );
}

#[test]
fn v4_checks_constant_roundtrip_and_ceilings() {
    let m = module();
    let mut failures = Vec::new();
    checks::check_v4(&m, &mut failures);
    assert!(failures.is_empty());

    let mut too_deep = ScValue::U64(1);
    for _ in 1..=MAX_DEPTH {
        too_deep = ScValue::Tuple(vec![too_deep]);
    }
    let mut bad = m.clone();
    bad.constant_pool.push(too_deep);
    failures.clear();
    checks::check_v4(&bad, &mut failures);
    assert!(failures.iter().any(|f| f.starts_with("V4")));

    let mut big = m.clone();
    big.constant_pool.push(ScValue::Bytes(vec![0u8; 70_000]));
    failures.clear();
    checks::check_v4(&big, &mut failures);
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V4") && f.contains("MAX_CONSTANT_BYTES"))
    );
}

#[test]
fn v5_rejects_ksir_and_contract_hash_mismatch() {
    let mut m = module();
    m.evidence_binding.ksir_hash[0] ^= 1;
    let f1 = fails_with_prefix(verify_module(&m, &policy()), "V5");
    assert!(f1.iter().any(|f| f.contains("ksir_hash")));

    let mut m = module();
    m.evidence_binding.semantic_contract_hash[0] ^= 1;
    let f2 = fails_with_prefix(verify_module(&m, &policy()), "V5");
    assert!(f2.iter().any(|f| f.contains("semantic_contract_hash")));
}

#[test]
fn v5_rejects_invalid_registry_index_and_domain_incompatibility() {
    let failures = check_module(|m| m.contract.semantic_type_registry[0].type_index = 99);
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V5") && f.contains("type_index"))
    );

    let failures = check_module(|m| {
        m.contract.semantic_type_registry[0] = SemanticTypeEntry {
            node_id: "n1".into(),
            domain: SemanticDomain::Meaning,
            type_id: "Meaning/Word".into(),
            type_index: 3, // Word = U64, not a composed type
        };
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V5") && f.contains("incompatible"))
    );

    let failures = check_module(|m| {
        m.contract.semantic_type_registry[0].type_id = "Symbol/Word".into();
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V5") && f.contains("conflicts"))
    );

    let failures = check_module(|m| {
        m.contract.semantic_type_registry[0].type_id = "Material/Bool".into();
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V5") && f.contains("primitive"))
    );
}

#[test]
fn v6_requires_h1_through_h7_relation_evidence() {
    let failures = check_module(|m| {
        m.contract.harmony_relations.pop();
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V6") && f.contains("H7"))
    );

    let failures = check_module(|m| {
        for rel in &mut m.contract.harmony_relations {
            rel.kind = "H1".into();
        }
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V6") && f.contains("H2"))
    );
}

#[test]
fn v6_rejects_invalid_and_undetermined_statuses() {
    let failures =
        check_module(|m| m.contract.harmony_relations[0].status = HarmonyStatus::Invalid);
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V6") && f.contains("Invalid"))
    );

    let failures =
        check_module(|m| m.contract.harmony_relations[3].status = HarmonyStatus::Undetermined);
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V6") && f.contains("Undetermined"))
    );

    let failures =
        check_module(|m| m.contract.harmony_constraints[0].status = HarmonyStatus::Undetermined);
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V6") && f.contains("constraints"))
    );
}

#[test]
fn v6_rejects_asserted_authority_and_natural_language_authorization() {
    let failures = check_module(|m| m.contract.authority[0].declared = "Verified".into());
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V6") && f.contains("authority"))
    );

    let failures = check_module(|m| {
        m.contract.authority[0].authorized_by = Some("the operator intended this mapping".into());
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V6") && f.contains("natural-language"))
    );
}

#[test]
fn v6_accepts_equivalent_harmony_names() {
    let mut m = module();
    let labels = [
        "Harmony-H1",
        "H2:material-symbol",
        "H3_RELATION",
        "check H4",
        "H5",
        "H6;constraint",
        "H7",
    ];
    for (rel, label) in m.contract.harmony_relations.iter_mut().zip(labels) {
        rel.kind = label.into();
    }
    let m = rebind(m);
    assert!(verify(&encoded(&m), &policy()).is_ok());
}

#[test]
fn v7_rejects_undeclared_effects_and_unlisted_grants() {
    let failures = fails_with_prefix(
        verify(
            &encoded(&module()),
            &VerifyPolicy {
                allowed_effects: 0b1,
                ..policy()
            },
        ),
        "V7",
    );
    assert!(
        failures
            .iter()
            .any(|f| f.contains("undeclared effect bits"))
    );

    let failures = fails_with_prefix(
        verify(
            &encoded(&module()),
            &VerifyPolicy {
                allowed_capabilities: vec![PUT.into()],
                ..policy()
            },
        ),
        "V7",
    );
    assert!(
        failures
            .iter()
            .any(|f| f.contains("not in allowed_capabilities"))
    );
}

#[test]
fn v7_checks_capcall_indices_and_grant_coverage() {
    let failures = check_module(|m| {
        m.functions[0].blocks[0].instructions = vec![
            instr(ScOp::Const { index: 3 }),
            instr(ScOp::CapCall { index: 99 }),
            instr(ScOp::Pop),
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::Return),
        ];
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V7") && f.contains("out of grant bounds"))
    );

    let failures = fails_with_prefix(
        verify(
            &encoded(&rebind({
                let mut m = module();
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: 3 }),
                    instr(ScOp::CapCall { index: 0 }),
                    instr(ScOp::Pop),
                    instr(ScOp::Const { index: 0 }),
                    instr(ScOp::Return),
                ];
                m
            })),
            &VerifyPolicy {
                allowed_capabilities: vec![PUT.into()],
                ..policy()
            },
        ),
        "V7",
    );
    assert!(failures.iter().any(|f| f.contains("CapCall")));
}

#[test]
fn v8_rejects_budgets_over_policy_and_core_ceilings() {
    let failures = fails_with_prefix(
        verify(
            &encoded(&rebind({
                let mut m = module();
                m.budget.fuel = policy().max_fuel + 1;
                m
            })),
            &policy(),
        ),
        "V8",
    );
    assert!(failures.iter().any(|f| f.contains("max_fuel")));

    let failures = fails_with_prefix(
        verify(
            &encoded(&rebind({
                let mut m = module();
                m.budget.memory = policy().max_memory + 1;
                m
            })),
            &policy(),
        ),
        "V8",
    );
    assert!(failures.iter().any(|f| f.contains("max_memory")));

    let failures = fails_with_prefix(
        verify(
            &encoded(&rebind({
                let mut m = module();
                m.budget.fuel = MAX_FUEL_CEILING + 1;
                m
            })),
            &VerifyPolicy {
                max_fuel: u64::MAX,
                ..policy()
            },
        ),
        "V8",
    );
    assert!(failures.iter().any(|f| f.contains("core ceiling")));
}

#[test]
fn v8_requires_functions_zero_as_entry_with_nonempty_returns() {
    let failures = check_module(|m| m.header.entry_function = 1);
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V8") && f.contains("entry_function"))
    );

    let failures = check_module(|m| {
        m.functions[0].returns.clear();
        m.functions[0].blocks[0].instructions.pop(); // Return
        m.functions[0].blocks[0].instructions.push(instr(ScOp::Pop));
        m.functions[0].blocks[0]
            .instructions
            .push(instr(ScOp::Return));
    });
    assert!(
        failures
            .iter()
            .any(|f| f.starts_with("V8") && f.contains("non-empty returns"))
    );
}

#[test]
fn v9_rejects_tampered_module_hash() {
    let bytes = encoded(&module());
    let failures = fails_with_prefix(verify(&tamper_section8(&bytes, 95), &policy()), "V9");
    assert!(failures.iter().any(|f| f.contains("module_hash")));
}

#[test]
fn arbitrary_garbage_never_panics() {
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for _ in 0..128 {
        let mut bytes = Vec::new();
        for _ in 0..48 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            bytes.push((state >> 33) as u8);
        }
        let _ = verify(&bytes, &policy());
    }
    assert_eq!(encode_value(&ScValue::U64(1), &[]).unwrap().len(), 9);
    let _: ScHash = [0u8; 32];
}

fn local_module(instructions: Vec<ScInstr>) -> ScModule {
    let mut m = module();
    m.functions[0].blocks[0].instructions = instructions;
    rebind(m)
}

#[test]
fn local_slots_require_initialization_on_all_paths() {
    let uninitialized = local_module(vec![
        instr(ScOp::LoadLocal { index: 0 }),
        instr(ScOp::Return),
    ]);
    let failures = fails_with_prefix(verify(&encoded(&uninitialized), &policy()), "V3");
    assert!(
        failures
            .iter()
            .any(|f| f.contains("not initialized on all paths")),
        "failures: {failures:?}"
    );

    let initialized = local_module(vec![
        instr(ScOp::Const { index: 0 }),
        instr(ScOp::StoreLocal { index: 0 }),
        instr(ScOp::LoadLocal { index: 0 }),
        instr(ScOp::Return),
    ]);
    assert!(verify(&encoded(&initialized), &policy()).is_ok());
}

#[test]
fn store_local_enforces_slot_limit() {
    let overflow = local_module(vec![
        instr(ScOp::Const { index: 0 }),
        instr(ScOp::StoreLocal {
            index: MAX_LOCAL_SLOTS as u32,
        }),
        instr(ScOp::Return),
    ]);
    let failures = fails_with_prefix(verify(&encoded(&overflow), &policy()), "V3");
    assert!(
        failures.iter().any(|f| f.contains("MAX_LOCAL_SLOTS")),
        "failures: {failures:?}"
    );
}

#[test]
fn local_slot_fixpoint_propagates_through_branch_and_join() {
    let mut m = module();
    m.functions[0].blocks = vec![
        ScBlock {
            input_types: vec![],
            instructions: vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::StoreLocal { index: 0 }),
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::BranchIf { target: 2 }),
            ],
        },
        ScBlock {
            input_types: vec![],
            instructions: vec![instr(ScOp::Jump { target: 3 })],
        },
        ScBlock {
            input_types: vec![],
            instructions: vec![instr(ScOp::Jump { target: 3 })],
        },
        ScBlock {
            input_types: vec![],
            instructions: vec![instr(ScOp::LoadLocal { index: 0 }), instr(ScOp::Return)],
        },
    ];
    let m = rebind(m);
    assert!(
        verify(&encoded(&m), &policy()).is_ok(),
        "CFG fixpoint must propagate initialized locals to the join block"
    );

    // A conflicting type on one incoming path must still fail closed.
    let mut conflicting = m.clone();
    conflicting.functions[0].blocks[2].instructions = vec![
        instr(ScOp::Const { index: 2 }),
        instr(ScOp::StoreLocal { index: 0 }),
        instr(ScOp::Jump { target: 3 }),
    ];
    let failures = fails_with_prefix(verify(&encoded(&rebind(conflicting)), &policy()), "V3");
    assert!(
        failures
            .iter()
            .any(|f| f.contains("conflicting local types")),
        "failures: {failures:?}"
    );

    // Initializing the slot on only one path must also fail closed.
    let mut partial = m;
    partial.functions[0].blocks[0].instructions = vec![
        instr(ScOp::Const { index: 2 }),
        instr(ScOp::BranchIf { target: 2 }),
    ];
    partial.functions[0].blocks[2].instructions = vec![
        instr(ScOp::Const { index: 0 }),
        instr(ScOp::StoreLocal { index: 0 }),
        instr(ScOp::Jump { target: 3 }),
    ];
    let failures = fails_with_prefix(verify(&encoded(&rebind(partial)), &policy()), "V3");
    assert!(
        failures
            .iter()
            .any(|f| f.contains("not initialized on all paths")),
        "failures: {failures:?}"
    );
}

#[test]
fn byte_and_module_verification_agree_with_single_pass_binding() {
    let valid = encoded(&rebind(module()));
    let (decoded, binding) = decode_module_with_binding(&valid).expect("canonical decode");
    assert_eq!(binding, compute_evidence_binding(&decoded).unwrap());
    let via_bytes = verify(&valid, &policy()).expect("byte-level verify");
    let via_module = verify_module(&decoded, &policy()).expect("module-level verify");
    assert_eq!(via_bytes.report(), via_module.report());
    assert_eq!(via_bytes.module().clone(), decoded);

    // A canonical binary that passes decode but violates a V2..V9 rule must
    // yield the same diagnostics through both entry points.
    let mut bad = module();
    bad.budget.fuel = MAX_FUEL_CEILING + 1;
    let bad_bytes = encoded(&rebind(bad));
    let bad_decoded = decode_module(&bad_bytes).expect("canonical decode");
    assert_eq!(
        verify(&bad_bytes, &policy()).err(),
        verify_module(&bad_decoded, &policy()).err()
    );
}

fn typed_module(returns: Vec<ScType>, instructions: Vec<ScInstr>) -> ScModule {
    let mut m = module();
    m.functions[0].returns = returns;
    m.functions[0].blocks[0].instructions = instructions;
    rebind(m)
}

#[test]
fn v3_accepts_stage_a_bitwise_and_bytes_type_rules() {
    // Constant pool in `module()`: 0 = U64(10), 1 = U64(3), 2 = Bool(true), 3 = Bytes([1,2,3]).
    for op in [
        ScOp::BitAndU64,
        ScOp::BitOrU64,
        ScOp::BitXorU64,
        ScOp::ShlU64,
        ScOp::ShrU64,
    ] {
        let m = typed_module(
            vec![ScType::U64],
            vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                instr(op),
                instr(ScOp::Return),
            ],
        );
        assert!(
            verify(&encoded(&m), &policy()).is_ok(),
            "V3 must accept {op:?}"
        );
    }

    let bytes_len = typed_module(
        vec![ScType::U64],
        vec![
            instr(ScOp::Const { index: 3 }),
            instr(ScOp::BytesLen),
            instr(ScOp::Return),
        ],
    );
    assert!(verify(&encoded(&bytes_len), &policy()).is_ok());

    let bytes_get = typed_module(
        vec![ScType::U64],
        vec![
            instr(ScOp::Const { index: 3 }),
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::BytesGet),
            instr(ScOp::Return),
        ],
    );
    assert!(verify(&encoded(&bytes_get), &policy()).is_ok());

    let bytes_slice = typed_module(
        vec![ScType::Bytes],
        vec![
            instr(ScOp::Const { index: 3 }),
            instr(ScOp::Const { index: 1 }),
            instr(ScOp::Const { index: 0 }),
            instr(ScOp::BytesSlice),
            instr(ScOp::Return),
        ],
    );
    assert!(verify(&encoded(&bytes_slice), &policy()).is_ok());

    let bytes_concat = typed_module(
        vec![ScType::Bytes],
        vec![
            instr(ScOp::Const { index: 3 }),
            instr(ScOp::Const { index: 3 }),
            instr(ScOp::BytesConcat),
            instr(ScOp::Return),
        ],
    );
    assert!(verify(&encoded(&bytes_concat), &policy()).is_ok());
}

#[test]
fn v3_rejects_stage_a_bitwise_and_bytes_type_mismatches() {
    let bad_cases: Vec<(Vec<ScInstr>, &str)> = vec![
        (
            vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::BitAndU64),
                instr(ScOp::Return),
            ],
            "expected U64, got Bool",
        ),
        (
            vec![
                instr(ScOp::Const { index: 3 }),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::ShlU64),
                instr(ScOp::Return),
            ],
            "expected U64, got Bytes",
        ),
        (
            vec![
                instr(ScOp::Const { index: 3 }),
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::ShrU64),
                instr(ScOp::Return),
            ],
            "expected U64, got Bool",
        ),
        (
            vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::BytesLen),
                instr(ScOp::Return),
            ],
            "expected Bytes, got U64",
        ),
        (
            vec![
                instr(ScOp::Const { index: 3 }),
                instr(ScOp::Const { index: 3 }),
                instr(ScOp::BytesGet),
                instr(ScOp::Return),
            ],
            "expected U64, got Bytes",
        ),
        (
            vec![
                instr(ScOp::Const { index: 3 }),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::BytesSlice),
                instr(ScOp::Return),
            ],
            "expected U64, got Bool",
        ),
        (
            vec![
                instr(ScOp::Const { index: 3 }),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::BytesConcat),
                instr(ScOp::Return),
            ],
            "expected Bytes, got U64",
        ),
        (
            vec![instr(ScOp::BytesGet), instr(ScOp::Return)],
            "stack underflow",
        ),
    ];
    for (body, expected) in bad_cases {
        let m = typed_module(vec![ScType::U64], body);
        let failures = fails_with_prefix(verify(&encoded(&m), &policy()), "V3");
        assert!(
            failures.iter().any(|f| f.contains(expected)),
            "expected {expected:?} in {failures:?}"
        );
    }
}
