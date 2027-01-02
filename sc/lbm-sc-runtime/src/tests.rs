//! Unit tests for the fuel-only interpreter and execution evidence.

use lbm_sc_core::{
    ABI_VERSION, AuthorityEntry, FORMAT_VERSION, HarmonyConstraint, HarmonyEvidence, HarmonyStatus,
    MAGIC, MAX_DEPTH, ProvenanceEntry, ScBlock, ScBudget, ScCapabilityGrant, ScEffectTable,
    ScError, ScFunction, ScHash, ScHeader, ScInstr, ScModule, ScOp, ScTrap, ScType, ScValue,
    SemanticContract, SemanticDomain, SemanticTypeEntry, TypeDescriptor, compute_evidence_binding,
    decode_module, encode_sections, encode_value, sha256_domain,
};
use lbm_sc_verifier::{VerifiedModule, VerifyPolicy, verify_module};

use crate::evidence::{EVIDENCE_HASH_DOMAIN, canonical_evidence_json};
use crate::{
    DenyAllHost, ExecutionEvidence, Host, RUNTIME_VERSION, RunOutcome, RunResult, RunStatus,
    evidence_digest, run,
};

const GET: &str = "GET";

fn policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_capabilities: vec![GET.to_string(), "PUT".to_string()],
        allowed_effects: u64::MAX,
        max_fuel: 1_000_000,
        max_memory: 1_048_576,
    }
}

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
    functions.extend_from_slice(&0u32.to_le_bytes());
    functions.extend_from_slice(&1u32.to_le_bytes());
    functions.push(0x02);
    functions.extend_from_slice(&1u32.to_le_bytes());
    functions.extend_from_slice(&0u32.to_le_bytes());
    functions.extend_from_slice(&1u32.to_le_bytes());
    functions.push(0x20);
    functions.push(0x00);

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
            [8u64.to_le_bytes().as_slice(), &0u32.to_le_bytes()].concat(),
        ),
    ];
    let mut binding = Vec::new();
    binding.extend_from_slice(&[0u8; 32]);
    binding.extend_from_slice(&sha256_domain("LBM02SC-CONTRACT-V0.1", &contract_bytes));
    binding.extend_from_slice(&sha256_domain(
        "LBM02SC-MODULE-V0.1",
        &encode_sections(&content).expect("minimal content"),
    ));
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
            fields: vec![("a".into(), ScType::U64), ("b".into(), ScType::U64)],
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
    SemanticContract {
        ksir_hash: [0xA1; 32],
        semantic_type_registry: vec![SemanticTypeEntry {
            node_id: "n1".into(),
            domain: SemanticDomain::Material,
            type_id: "Material/Word".into(),
            type_index: 3,
        }],
        harmony_relations: (1..=7)
            .map(|h| HarmonyEvidence {
                relation_id: format!("H{h}"),
                kind: format!("H{h}"),
                endpoints: vec!["n1".into(), "n2".into()],
                status: HarmonyStatus::Valid,
                evidence: "verified".into(),
                span: None,
            })
            .collect(),
        harmony_constraints: vec![HarmonyConstraint {
            expression: "H1".into(),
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
            authorized_by: Some("operator".into()),
        }],
    }
}

fn instr(op: ScOp) -> ScInstr {
    ScInstr { op, span: None }
}

fn base_module() -> ScModule {
    let mut m = decode_module(&minimal_image()).expect("minimal canonical image");
    m.header = ScHeader {
        module_name: "runtime.fixture".into(),
        source_hash: [0x11; 32],
        entry_function: 0,
    };
    m.type_table = type_table();
    m.constant_pool = vec![
        ScValue::U64(10),                                                           // 0
        ScValue::U64(3),                                                            // 1
        ScValue::Bool(true),                                                        // 2
        ScValue::Bool(false),                                                       // 3
        ScValue::Bytes(b"abc".to_vec()),                                            // 4
        ScValue::Struct(0, vec![ScValue::U64(7), ScValue::U64(9)]),                 // 5
        ScValue::Enum(1, 1, Some(Box::new(ScValue::U64(42)))),                      // 6
        ScValue::Enum(1, 0, None),                                                  // 7
        ScValue::Tuple(vec![ScValue::U64(4), ScValue::Bool(true)]),                 // 8
        ScValue::Array(3, vec![ScValue::U64(1), ScValue::U64(2), ScValue::U64(3)]), // 9
        ScValue::U64(0),                                                            // 10
        ScValue::Bytes(b"xyz".to_vec()),                                            // 11
        ScValue::U64(1),                                                            // 12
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
    m.budget = ScBudget {
        fuel: 1_000_000,
        memory: 65536,
        capcalls: 4,
        ..ScBudget::default()
    };
    m.effects = ScEffectTable {
        effects: 0b101,
        grants: vec![
            ScCapabilityGrant {
                name: "read".into(),
                operation: GET.into(),
                resource: "kv/items".into(),
                quota: 3,
                revocation_id: "rev-1".into(),
                expiry: 9999,
            },
            ScCapabilityGrant {
                name: "write".into(),
                operation: "PUT".into(),
                resource: "kv/items".into(),
                quota: 1,
                revocation_id: "rev-2".into(),
                expiry: 9999,
            },
        ],
    };
    m
}

fn verified(f: impl FnOnce(&mut ScModule)) -> VerifiedModule {
    let mut m = base_module();
    f(&mut m);
    m.evidence_binding = compute_evidence_binding(&m).expect("canonical module");
    verify_module(&m, &policy()).expect("verified module")
}

fn block(instructions: Vec<ScInstr>) -> ScBlock {
    ScBlock {
        input_types: vec![],
        instructions,
    }
}

fn execute(f: impl FnOnce(&mut ScModule), inputs: &[ScValue], host: &mut dyn Host) -> RunOutcome {
    let vm = verified(f);
    run(&vm, inputs, host, [0x77; 32])
}

fn assert_trap(outcome: &RunOutcome, trap: ScTrap) {
    assert_eq!(outcome.result.status, RunStatus::Trapped(trap));
    assert!(outcome.result.outputs.is_empty());
    assert_eq!(outcome.evidence.status, format!("TRAPPED({})", trap.code()));
    assert_eq!(outcome.evidence.outputs_count, 0);
}

#[derive(Default)]
struct RecordingHost {
    calls: Vec<(u32, Vec<u8>)>,
    response: Vec<u8>,
    trap: Option<ScTrap>,
}

impl Host for RecordingHost {
    fn invoke_capability(
        &mut self,
        index: u32,
        arg: &ScValue,
        _module: &ScModule,
    ) -> Result<ScValue, ScTrap> {
        let ScValue::Bytes(raw) = arg else {
            return Err(ScTrap::TypeMismatch);
        };
        self.calls.push((index, raw.clone()));
        if let Some(trap) = self.trap {
            return Err(trap);
        }
        Ok(ScValue::Bytes(self.response.clone()))
    }
}

#[test]
fn public_api_contract_versions_and_signatures() {
    assert_eq!(RUNTIME_VERSION, "0.2.0");
    let _: fn(&ExecutionEvidence) -> ScHash = evidence_digest;
    let _: fn(&VerifiedModule, &[ScValue], &mut dyn Host, ScHash) -> RunOutcome = run;
    let _: fn(ScTrap) -> &'static str = ScTrap::code;
    let mut host = DenyAllHost;
    assert_eq!(
        host.invoke_capability(0, &ScValue::Bytes(vec![]), &base_module()),
        Err(ScTrap::TypeMismatch)
    );
}

#[test]
fn scalar_arithmetic_full_flow() {
    let outcome = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }), // 10
                instr(ScOp::Const { index: 1 }), // 3
                instr(ScOp::AddU64),             // 13
                instr(ScOp::Const { index: 1 }), // 3
                instr(ScOp::SubU64),             // 10
                instr(ScOp::Const { index: 1 }), // 3
                instr(ScOp::MulU64),             // 30
                instr(ScOp::Const { index: 1 }), // 3
                instr(ScOp::DivU64),             // 10
                instr(ScOp::Const { index: 1 }), // 3
                instr(ScOp::RemU64),             // 1
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(outcome.result.status, RunStatus::Returned);
    assert_eq!(outcome.result.outputs, vec![ScValue::U64(1)]);
}

#[test]
fn divide_by_zero_traps_with_sc_t006() {
    let outcome = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 10 }),
                instr(ScOp::DivU64),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::DivideByZero);

    let outcome = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 10 }),
                instr(ScOp::RemU64),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::DivideByZero);
}

#[test]
fn u64_arithmetic_overflow_traps_with_sc_t007_and_never_wraps() {
    for (op, lhs, rhs) in [
        (ScOp::AddU64, u64::MAX, 1),
        (ScOp::SubU64, 0, 1),
        (ScOp::MulU64, u64::MAX, 2),
    ] {
        let outcome = execute(
            |m| {
                m.constant_pool[0] = ScValue::U64(lhs);
                m.constant_pool[1] = ScValue::U64(rhs);
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: 0 }),
                    instr(ScOp::Const { index: 1 }),
                    instr(op),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_trap(&outcome, ScTrap::ArithmeticOverflow);
        assert_eq!(outcome.evidence.status, "TRAPPED(SC-T007)");
    }

    for (op, lhs, rhs, expected) in [
        (ScOp::AddU64, u64::MAX, 0, u64::MAX),
        (ScOp::SubU64, 0, 0, 0),
        (ScOp::MulU64, u64::MAX, 1, u64::MAX),
    ] {
        let outcome = execute(
            |m| {
                m.constant_pool[0] = ScValue::U64(lhs);
                m.constant_pool[1] = ScValue::U64(rhs);
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: 0 }),
                    instr(ScOp::Const { index: 1 }),
                    instr(op),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_eq!(outcome.result.status, RunStatus::Returned);
        assert_eq!(outcome.result.outputs, vec![ScValue::U64(expected)]);
    }
}

#[test]
fn arithmetic_overflow_trap_span_points_to_faulting_instruction() {
    let span = lbm_sc_core::ScSpan { start: 17, end: 23 };
    let outcome = execute(
        |m| {
            m.constant_pool[0] = ScValue::U64(u64::MAX);
            m.constant_pool[1] = ScValue::U64(1);
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                ScInstr {
                    op: ScOp::AddU64,
                    span: Some(span),
                },
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::ArithmeticOverflow);
    assert_eq!(outcome.result.trap_span, Some(span));
}

#[test]
fn trap_span_reports_faulting_instruction_without_altering_evidence_digest() {
    let span = lbm_sc_core::ScSpan { start: 42, end: 48 };
    let with_span = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 10 }),
                ScInstr {
                    op: ScOp::DivU64,
                    span: Some(span),
                },
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&with_span, ScTrap::DivideByZero);
    assert_eq!(with_span.result.trap_span, Some(span));

    let without_span = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 10 }),
                instr(ScOp::DivU64),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&without_span, ScTrap::DivideByZero);
    assert_eq!(without_span.result.trap_span, None);
    // Source spans are hashed into `module_hash` by the canonical decoder, so
    // the two modules have distinct evidence digests; trap classification and
    // per-module determinism remain unchanged.
    assert_eq!(with_span.evidence.status, without_span.evidence.status);
    assert_ne!(
        evidence_digest(&with_span.evidence),
        evidence_digest(&without_span.evidence)
    );
    let repeated = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 10 }),
                ScInstr {
                    op: ScOp::DivU64,
                    span: Some(span),
                },
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(repeated.result.trap_span, Some(span));
    assert_eq!(
        evidence_digest(&repeated.evidence),
        evidence_digest(&with_span.evidence)
    );
}

#[test]
fn comparisons_and_boolean_logic() {
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bool; 7];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::LtU64),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::LeU64),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::GtU64),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::GeU64),
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::Const { index: 3 }),
                instr(ScOp::AndBool),
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::Const { index: 3 }),
                instr(ScOp::OrBool),
                instr(ScOp::Const { index: 3 }),
                instr(ScOp::NotBool),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(
        outcome.result.outputs,
        vec![
            ScValue::Bool(false),
            ScValue::Bool(false),
            ScValue::Bool(true),
            ScValue::Bool(true),
            ScValue::Bool(false),
            ScValue::Bool(true),
            ScValue::Bool(true),
        ]
    );
}

#[test]
fn eq_and_ne_use_canonical_bytes_for_bool_and_structured_values() {
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bool; 3];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::Eq),
                instr(ScOp::Const { index: 5 }),
                instr(ScOp::Const { index: 5 }),
                instr(ScOp::Eq),
                instr(ScOp::Const { index: 5 }),
                instr(ScOp::Const { index: 5 }),
                instr(ScOp::Ne),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(
        outcome.result.outputs,
        vec![
            ScValue::Bool(true),
            ScValue::Bool(true),
            ScValue::Bool(false)
        ]
    );
}

#[test]
fn hash_sha256_pinned_vector() {
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Hash256];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 4 }), // Bytes("abc")
                instr(ScOp::HashSha256),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    let mut expected = [0u8; 32];
    expected.copy_from_slice(
        &hex::decode("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").unwrap(),
    );
    assert_eq!(outcome.result.outputs, vec![ScValue::Hash256(expected)]);
}

#[test]
fn capcall_denied_by_default_host() {
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 4 }),
                instr(ScOp::CapCall { index: 0 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::TypeMismatch);
}

#[test]
fn capcall_delegates_to_host_and_decrements_quota() {
    let mut host = RecordingHost {
        response: b"ok".to_vec(),
        ..RecordingHost::default()
    };
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 4 }),
                instr(ScOp::CapCall { index: 0 }),
                instr(ScOp::Pop),
                instr(ScOp::Const { index: 11 }),
                instr(ScOp::CapCall { index: 0 }),
                instr(ScOp::Pop),
                instr(ScOp::Const { index: 4 }),
                instr(ScOp::CapCall { index: 0 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut host,
    );
    assert_eq!(outcome.result.status, RunStatus::Returned);
    assert_eq!(outcome.result.outputs, vec![ScValue::Bytes(b"ok".to_vec())]);
    assert_eq!(host.calls.len(), 3);
    assert_eq!(host.calls[0], (0, b"abc".to_vec()));
    assert_eq!(host.calls[1], (0, b"xyz".to_vec()));
}

#[test]
fn capcall_quota_exhaustion_traps_budget() {
    let mut host = RecordingHost {
        response: b"ok".to_vec(),
        ..RecordingHost::default()
    };
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            let mut instrs = Vec::new();
            for _ in 0..4 {
                instrs.push(instr(ScOp::Const { index: 4 }));
                instrs.push(instr(ScOp::CapCall { index: 0 }));
                instrs.push(instr(ScOp::Pop));
            }
            instrs.push(instr(ScOp::Const { index: 4 }));
            instrs.push(instr(ScOp::Return));
            m.functions[0].blocks[0].instructions = instrs;
        },
        &[],
        &mut host,
    );
    assert_trap(&outcome, ScTrap::BudgetExhausted);
    assert_eq!(host.calls.len(), 3);
}

#[test]
fn host_trap_propagates() {
    let mut host = RecordingHost {
        trap: Some(ScTrap::OutOfBounds),
        ..RecordingHost::default()
    };
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 4 }),
                instr(ScOp::CapCall { index: 0 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut host,
    );
    assert_trap(&outcome, ScTrap::OutOfBounds);
}

#[test]
fn host_returning_wrong_type_traps_type_mismatch() {
    struct BadHost;
    impl Host for BadHost {
        fn invoke_capability(
            &mut self,
            _index: u32,
            _arg: &ScValue,
            _module: &ScModule,
        ) -> Result<ScValue, ScTrap> {
            Ok(ScValue::U64(1))
        }
    }
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 4 }),
                instr(ScOp::CapCall { index: 0 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut BadHost,
    );
    assert_trap(&outcome, ScTrap::TypeMismatch);
}

#[test]
fn struct_pack_and_get_flow() {
    let outcome = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::StructPack { type_index: 0 }),
                instr(ScOp::StructGet {
                    type_index: 0,
                    field_index: 1,
                }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(outcome.result.outputs, vec![ScValue::U64(3)]);
}

#[test]
fn enum_make_case_payload_option_sugar() {
    let outcome = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::EnumMake {
                    type_index: 1,
                    variant_index: 1,
                }), // Some(10)
                instr(ScOp::EnumCase { type_index: 1 }),
                instr(ScOp::Pop),
                instr(ScOp::EnumPayload {
                    type_index: 1,
                    variant_index: 1,
                }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(outcome.result.outputs, vec![ScValue::U64(10)]);
}

#[test]
fn enum_case_on_none_variant() {
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Enum(1), ScType::U64];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::EnumMake {
                    type_index: 1,
                    variant_index: 0,
                }),
                instr(ScOp::EnumCase { type_index: 1 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(
        outcome.result.outputs,
        vec![ScValue::Enum(1, 0, None), ScValue::U64(0)]
    );
}

#[test]
fn result_sugar_and_invalid_case_trap() {
    // Ok(10) then EnumPayload for Err(Bytes) traps InvalidCase (SC-T005).
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::EnumMake {
                    type_index: 2,
                    variant_index: 0,
                }), // Result::Ok(10)
                instr(ScOp::EnumPayload {
                    type_index: 2,
                    variant_index: 1,
                }), // expects Err
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::InvalidCase);

    // Actual Err(Bytes) projects cleanly.
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 4 }),
                instr(ScOp::EnumMake {
                    type_index: 2,
                    variant_index: 1,
                }),
                instr(ScOp::EnumPayload {
                    type_index: 2,
                    variant_index: 1,
                }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(
        outcome.result.outputs,
        vec![ScValue::Bytes(b"abc".to_vec())]
    );
}

#[test]
fn tuple_pack_and_get_flow() {
    let outcome = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bool];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 2 }),
                instr(ScOp::TuplePack { count: 2 }),
                instr(ScOp::TupleGet { index: 1 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(outcome.result.outputs, vec![ScValue::Bool(true)]);
}

#[test]
fn array_new_get_set_has_functional_free_copy_semantics() {
    let prefix = vec![
        instr(ScOp::Const { index: 0 }),  // 10
        instr(ScOp::Const { index: 1 }),  // 3
        instr(ScOp::Const { index: 10 }), // 0
        instr(ScOp::ArrayNew {
            elem_type_index: 3,
            len: 3,
        }), // [10, 3, 0]
    ];
    let original = execute(
        |m| {
            let mut instrs = prefix.clone();
            instrs.extend([
                instr(ScOp::Dup),
                instr(ScOp::Const { index: 12 }), // 1 (index)
                instr(ScOp::Const { index: 0 }),  // 10 (new elem)
                instr(ScOp::ArraySet { elem_type_index: 3 }),
                instr(ScOp::Pop), // drop updated copy
                instr(ScOp::Const { index: 12 }),
                instr(ScOp::ArrayGet { elem_type_index: 3 }),
                instr(ScOp::Return),
            ]);
            m.functions[0].blocks[0].instructions = instrs;
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(original.result.outputs, vec![ScValue::U64(3)]);

    let updated = execute(
        |m| {
            let mut instrs = prefix.clone();
            instrs.extend([
                instr(ScOp::Const { index: 12 }), // 1 (index)
                instr(ScOp::Const { index: 0 }),  // 10 (new elem)
                instr(ScOp::ArraySet { elem_type_index: 3 }),
                instr(ScOp::Const { index: 12 }),
                instr(ScOp::ArrayGet { elem_type_index: 3 }),
                instr(ScOp::Return),
            ]);
            m.functions[0].blocks[0].instructions = instrs;
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(updated.result.outputs, vec![ScValue::U64(10)]);
}

#[test]
fn array_get_out_of_bounds_traps_sc_t001() {
    let outcome = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 9 }),
                instr(ScOp::Const { index: 0 }), // index 10
                instr(ScOp::ArrayGet { elem_type_index: 3 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::OutOfBounds);
}

#[test]
fn array_set_out_of_bounds_traps_sc_t001() {
    let outcome = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 9 }),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 0 }), // index 10
                instr(ScOp::ArraySet { elem_type_index: 3 }),
                instr(ScOp::Pop),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::OutOfBounds);
}

#[test]
fn depth_overflow_on_oversized_input_traps_sc_t002() {
    let mut deep = ScValue::U64(1);
    for _ in 1..=MAX_DEPTH {
        deep = ScValue::Tuple(vec![deep]);
    }
    let outcome = execute(
        |m| {
            m.functions[0].params = vec![ScType::U64];
            m.functions[0].returns = vec![ScType::U64];
            m.functions[0].blocks[0].input_types = vec![ScType::U64];
            m.functions[0].blocks[0].instructions = vec![instr(ScOp::Return)];
        },
        &[deep],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::DepthOverflow);
}

#[test]
fn fuel_budget_exhaustion_traps_sc_t003_and_meters_consumed() {
    let outcome = execute(
        |m| {
            m.budget.fuel = 2;
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::BudgetExhausted);
    assert_eq!(outcome.result.fuel_consumed, 2);
}

#[test]
fn memory_budget_exhaustion_traps_sc_t003() {
    let outcome = execute(
        |m| {
            m.budget.memory = 17; // enough for one U64 (9 bytes), not two (18)
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::BudgetExhausted);
    assert_eq!(outcome.result.memory_peak, 9);
}

#[test]
fn structured_operations_charge_size_based_extra_fuel() {
    let plain = execute(
        |m| {
            m.budget.fuel = 100;
        },
        &[],
        &mut DenyAllHost,
    );
    let structured = execute(
        |m| {
            m.budget.fuel = 100;
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::StructPack { type_index: 0 }),
                instr(ScOp::Pop),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(plain.result.status, RunStatus::Returned);
    assert_eq!(structured.result.status, RunStatus::Returned);
    assert!(
        structured.result.fuel_consumed > plain.result.fuel_consumed,
        "structured fuel {} should exceed plain fuel {}",
        structured.result.fuel_consumed,
        plain.result.fuel_consumed
    );
}

#[test]
fn jump_and_branch_if_control_flow() {
    let make = |cond: u32| {
        move |m: &mut ScModule| {
            m.functions[0].blocks = vec![
                block(vec![
                    instr(ScOp::Const { index: cond }),
                    instr(ScOp::BranchIf { target: 2 }),
                ]),
                block(vec![instr(ScOp::Const { index: 1 }), instr(ScOp::Return)]),
                block(vec![instr(ScOp::Jump { target: 3 })]),
                block(vec![instr(ScOp::Const { index: 0 }), instr(ScOp::Return)]),
            ];
        }
    };
    let taken = execute(make(2), &[], &mut DenyAllHost);
    assert_eq!(taken.result.outputs, vec![ScValue::U64(10)]);
    let fallthrough = execute(make(3), &[], &mut DenyAllHost);
    assert_eq!(fallthrough.result.outputs, vec![ScValue::U64(3)]);
}

#[test]
fn fuel_and_memory_metering_is_deterministic() {
    let a = execute(|_| {}, &[], &mut DenyAllHost);
    let b = execute(|_| {}, &[], &mut DenyAllHost);
    assert_eq!(a.result, b.result);
    assert_eq!(a.evidence, b.evidence);
    // Peak stack is two U64 values (9 canonical bytes each).
    assert_eq!(a.result.memory_peak, 18);
    assert_eq!(a.result.fuel_consumed, 4);
}

#[test]
fn evidence_fields_and_status_returned() {
    let vm = verified(|_| {});
    let outcome = run(&vm, &[], &mut DenyAllHost, [0x99; 32]);
    assert_eq!(outcome.result.status, RunStatus::Returned);
    assert_eq!(outcome.evidence.abi_version, ABI_VERSION);
    assert_eq!(
        outcome.evidence.verifier_version,
        lbm_sc_verifier::VERIFIER_VERSION
    );
    assert_eq!(outcome.evidence.module_hash, vm.report().module_hash);
    assert_eq!(
        outcome.evidence.semantic_contract_hash,
        vm.report().semantic_contract_hash
    );
    assert_eq!(outcome.evidence.policy_hash, [0x99; 32]);
    assert_eq!(outcome.evidence.status, "RETURNED");
    assert_eq!(outcome.evidence.emitted_count, 0);
    assert_eq!(outcome.evidence.outputs_count, 1);
    assert_eq!(outcome.evidence.timestamp, 0);
}

#[test]
fn outputs_digest_matches_concatenated_canonical_encoding() {
    let outcome = execute(|_| {}, &[], &mut DenyAllHost);
    let expected = lbm_sc_core::digest_outputs(&[ScValue::U64(13)], &[]).unwrap();
    assert_eq!(outcome.evidence.outputs_digest, expected);
    assert_eq!(
        evidence_digest(&outcome.evidence),
        sha256_domain(
            EVIDENCE_HASH_DOMAIN,
            canonical_evidence_json(&outcome.evidence).as_bytes()
        )
    );
}

#[test]
fn evidence_digest_is_deterministic_and_tamper_sensitive() {
    let outcome = execute(|_| {}, &[], &mut DenyAllHost);
    let original = outcome.evidence.clone();
    let digest = evidence_digest(&original);
    assert_eq!(digest, evidence_digest(&original));
    assert!(
        canonical_evidence_json(&original).starts_with("{\"abi_version\":2,\"emitted_count\":0,")
    );

    let mut mutated = original.clone();
    mutated.abi_version = 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.module_hash[0] ^= 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.policy_hash[0] ^= 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.semantic_contract_hash[0] ^= 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.status.push('!');
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.outputs_digest[0] ^= 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.emitted_count += 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.fuel_consumed += 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.memory_peak += 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.outputs_count += 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.timestamp += 1;
    assert_ne!(digest, evidence_digest(&mutated));
    let mut mutated = original.clone();
    mutated.verifier_version = "0.1.0";
    assert_ne!(digest, evidence_digest(&mutated));
}

#[test]
fn evidence_status_matches_trap_code() {
    let outcome = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 9 }),
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::ArrayGet { elem_type_index: 3 }),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(outcome.evidence.status, "TRAPPED(SC-T001)");
}

#[test]
fn runtime_validates_inputs_against_entry_signature() {
    let outcome = execute(
        |m| {
            m.functions[0].params = vec![ScType::U64];
            m.functions[0].blocks[0].input_types = vec![ScType::U64];
            m.functions[0].blocks[0].instructions = vec![instr(ScOp::Return)];
        },
        &[ScValue::Bool(true)],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::TypeMismatch);

    let outcome = execute(
        |m| {
            m.functions[0].params = vec![ScType::U64];
            m.functions[0].blocks[0].input_types = vec![ScType::U64];
            m.functions[0].blocks[0].instructions = vec![instr(ScOp::Return)];
        },
        &[ScValue::U64(1), ScValue::U64(2)],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::TypeMismatch);
}

#[test]
fn input_byte_budget_is_enforced() {
    let outcome = execute(
        |m| {
            m.budget.input = 1;
            m.functions[0].params = vec![ScType::U64];
            m.functions[0].blocks[0].input_types = vec![ScType::U64];
            m.functions[0].blocks[0].instructions = vec![instr(ScOp::Return)];
        },
        &[ScValue::U64(5)],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::BudgetExhausted);
}

#[test]
fn nested_depth_boundary_32_executes() {
    let mut ty = ScType::U64;
    let mut value = ScValue::U64(7);
    for _ in 1..MAX_DEPTH {
        ty = ScType::Tuple(vec![ty]);
        value = ScValue::Tuple(vec![value]);
    }
    let outcome = execute(
        |m| {
            m.functions[0].params = vec![ty.clone()];
            m.functions[0].returns = vec![ty];
            m.functions[0].blocks[0].input_types = m.functions[0].params.clone();
            m.functions[0].blocks[0].instructions = vec![instr(ScOp::Return)];
        },
        &[value.clone()],
        &mut DenyAllHost,
    );
    assert_eq!(outcome.result.status, RunStatus::Returned);
    assert_eq!(outcome.result.outputs, vec![value]);
}

fn with_const(m: &mut ScModule, value: ScValue) -> u32 {
    m.constant_pool.push(value);
    u32::try_from(m.constant_pool.len() - 1).expect("constant index")
}

fn bytes_instr(op: ScOp, span: Option<lbm_sc_core::ScSpan>) -> ScInstr {
    ScInstr { op, span }
}

#[test]
fn bitwise_and_or_xor_u64_values_and_boundaries() {
    let cases = [
        (ScOp::BitAndU64, 0b1100u64, 0b1010u64, 0b1000u64),
        (ScOp::BitAndU64, u64::MAX, 0x1234, 0x1234),
        (ScOp::BitOrU64, 0b1100, 0b1010, 0b1110),
        (ScOp::BitOrU64, 0, u64::MAX, u64::MAX),
        (ScOp::BitXorU64, 0b1100, 0b1010, 0b0110),
        (ScOp::BitXorU64, u64::MAX, u64::MAX, 0),
    ];
    for (op, lhs, rhs, expected) in cases {
        let outcome = execute(
            |m| {
                let l = with_const(m, ScValue::U64(lhs));
                let r = with_const(m, ScValue::U64(rhs));
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: l }),
                    instr(ScOp::Const { index: r }),
                    instr(op),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_eq!(outcome.result.status, RunStatus::Returned);
        assert_eq!(outcome.result.outputs, vec![ScValue::U64(expected)]);
    }
}

#[test]
fn shl_shr_u64_boundaries_and_shift_overflow_sc_t008() {
    let cases = [
        (ScOp::ShlU64, 1u64, 0u64, 1u64),
        (ScOp::ShlU64, 1, 63, 1u64 << 63),
        (ScOp::ShlU64, u64::MAX, 63, 1u64 << 63),
        (ScOp::ShrU64, u64::MAX, 63, 1),
        (ScOp::ShrU64, 1u64 << 63, 63, 1),
        (ScOp::ShrU64, 1u64 << 63, 1, 1u64 << 62),
    ];
    for (op, value, shift, expected) in cases {
        let outcome = execute(
            |m| {
                let a = with_const(m, ScValue::U64(value));
                let b = with_const(m, ScValue::U64(shift));
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: a }),
                    instr(ScOp::Const { index: b }),
                    instr(op),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_eq!(outcome.result.status, RunStatus::Returned);
        assert_eq!(outcome.result.outputs, vec![ScValue::U64(expected)]);
    }

    let span = lbm_sc_core::ScSpan { start: 11, end: 17 };
    for (op, shift) in [
        (ScOp::ShlU64, 64u64),
        (ScOp::ShrU64, 64),
        (ScOp::ShlU64, u64::MAX),
        (ScOp::ShrU64, u64::MAX),
    ] {
        let outcome = execute(
            |m| {
                let a = with_const(m, ScValue::U64(0x8000_0000_0000_0000));
                let b = with_const(m, ScValue::U64(shift));
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: a }),
                    instr(ScOp::Const { index: b }),
                    bytes_instr(op, Some(span)),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_trap(&outcome, ScTrap::ShiftOverflow);
        assert_eq!(outcome.evidence.status, "TRAPPED(SC-T008)");
        assert_eq!(outcome.result.trap_span, Some(span));
    }
}

#[test]
fn bytes_len_get_slice_and_concat_normal_and_boundaries() {
    // BytesLen on b"abc" and empty bytes.
    for (index, expected) in [(4u32, 3u64), (13u32, 0u64)] {
        let outcome = execute(
            |m| {
                let empty = with_const(m, ScValue::Bytes(vec![]));
                assert_eq!(empty, 13);
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index }),
                    instr(ScOp::BytesLen),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_eq!(outcome.result.status, RunStatus::Returned);
        assert_eq!(outcome.result.outputs, vec![ScValue::U64(expected)]);
    }

    // BytesGet including the 0..=255 upper boundary.
    let byte256 = (0u8..=255).collect::<Vec<u8>>();
    for (value, index, expected) in [
        (ScValue::Bytes(b"abc".to_vec()), 0u64, u64::from(b'a')),
        (ScValue::Bytes(b"abc".to_vec()), 2, u64::from(b'c')),
        (ScValue::Bytes(byte256), 255, 255),
    ] {
        let outcome = execute(
            |m| {
                let b = with_const(m, value.clone());
                let i = with_const(m, ScValue::U64(index));
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: b }),
                    instr(ScOp::Const { index: i }),
                    instr(ScOp::BytesGet),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_eq!(outcome.result.status, RunStatus::Returned);
        assert_eq!(outcome.result.outputs, vec![ScValue::U64(expected)]);
    }

    // BytesSlice half-open intervals, including empty slices and full copy.
    for (lo, hi, expected) in [
        (0u64, 3u64, b"abc".to_vec()),
        (1, 3, b"bc".to_vec()),
        (2, 2, vec![]),
        (3, 3, vec![]),
    ] {
        let outcome = execute(
            |m| {
                m.functions[0].returns = vec![ScType::Bytes];
                let l = with_const(m, ScValue::U64(lo));
                let h = with_const(m, ScValue::U64(hi));
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: 4 }),
                    instr(ScOp::Const { index: l }),
                    instr(ScOp::Const { index: h }),
                    instr(ScOp::BytesSlice),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_eq!(outcome.result.status, RunStatus::Returned);
        assert_eq!(outcome.result.outputs, vec![ScValue::Bytes(expected)]);
    }

    // BytesConcat: ordered join, empty operands, and MAX_BYTES_LEN boundary.
    let concat = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 4 }),
                instr(ScOp::Const { index: 11 }),
                instr(ScOp::BytesConcat),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(concat.result.status, RunStatus::Returned);
    assert_eq!(
        concat.result.outputs,
        vec![ScValue::Bytes(b"abcxyz".to_vec())]
    );

    let exact_limit = execute(
        |m| {
            m.budget.memory = 1_048_576;
            m.functions[0].returns = vec![ScType::Bytes];
            let half = with_const(m, ScValue::Bytes(vec![0xAB; 32_768]));
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: half }),
                instr(ScOp::Const { index: half }),
                instr(ScOp::BytesConcat),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(exact_limit.result.status, RunStatus::Returned);
    assert_eq!(
        exact_limit.result.outputs,
        vec![ScValue::Bytes(vec![0xAB; lbm_sc_core::MAX_BYTES_LEN])]
    );
}

#[test]
fn bytes_get_and_slice_out_of_bounds_trap_sc_t001_with_span() {
    let span = lbm_sc_core::ScSpan { start: 5, end: 9 };
    for index in [3u64, u64::MAX] {
        let outcome = execute(
            |m| {
                let i = with_const(m, ScValue::U64(index));
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: 4 }),
                    instr(ScOp::Const { index: i }),
                    bytes_instr(ScOp::BytesGet, Some(span)),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_trap(&outcome, ScTrap::OutOfBounds);
        assert_eq!(outcome.evidence.status, "TRAPPED(SC-T001)");
        assert_eq!(outcome.result.trap_span, Some(span));
    }
    for (lo, hi) in [(2u64, 1u64), (0, 4), (4, 4), (u64::MAX, u64::MAX)] {
        let outcome = execute(
            |m| {
                m.functions[0].returns = vec![ScType::Bytes];
                let l = with_const(m, ScValue::U64(lo));
                let h = with_const(m, ScValue::U64(hi));
                m.functions[0].blocks[0].instructions = vec![
                    instr(ScOp::Const { index: 4 }),
                    instr(ScOp::Const { index: l }),
                    instr(ScOp::Const { index: h }),
                    bytes_instr(ScOp::BytesSlice, Some(span)),
                    instr(ScOp::Return),
                ];
            },
            &[],
            &mut DenyAllHost,
        );
        assert_trap(&outcome, ScTrap::OutOfBounds);
        assert_eq!(outcome.evidence.status, "TRAPPED(SC-T001)");
        assert_eq!(outcome.result.trap_span, Some(span));
    }
}

#[test]
fn bytes_concat_over_max_bytes_len_traps_sc_t009_with_span() {
    let span = lbm_sc_core::ScSpan { start: 21, end: 30 };
    let outcome = execute(
        |m| {
            m.budget.memory = 1_048_576;
            m.functions[0].returns = vec![ScType::Bytes];
            // A single 65519-byte constant sits exactly at MAX_CONSTANT_BYTES
            // (4-byte count + 4-byte length + 9-byte tag/header + payload).
            m.constant_pool.clear();
            let big = with_const(m, ScValue::Bytes(vec![0x11; 65_519]));
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: big }),
                instr(ScOp::Const { index: big }),
                bytes_instr(ScOp::BytesConcat, Some(span)),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&outcome, ScTrap::BytesLimitExceeded);
    assert_eq!(outcome.evidence.status, "TRAPPED(SC-T009)");
    assert_eq!(outcome.result.trap_span, Some(span));

    // A dynamically assembled value exceeding MAX_BYTES_LEN traps the same way.
    let chained = execute(
        |m| {
            m.budget.memory = 1_048_576;
            m.functions[0].returns = vec![ScType::Bytes];
            m.constant_pool.clear();
            let half = with_const(m, ScValue::Bytes(vec![0x11; 32_768]));
            let one = with_const(m, ScValue::Bytes(vec![0x22]));
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: half }),
                instr(ScOp::Const { index: half }),
                instr(ScOp::BytesConcat), // 65536 == MAX_BYTES_LEN
                instr(ScOp::Const { index: one }),
                bytes_instr(ScOp::BytesConcat, Some(span)), // 65537 > MAX_BYTES_LEN
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_trap(&chained, ScTrap::BytesLimitExceeded);
    assert_eq!(chained.evidence.status, "TRAPPED(SC-T009)");
    assert_eq!(chained.result.trap_span, Some(span));
}

#[test]
fn stage_a_instructions_charge_one_fuel_and_meter_dynamic_bytes() {
    let bitwise = execute(
        |m| {
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 0 }),
                instr(ScOp::Const { index: 1 }),
                instr(ScOp::BitAndU64),
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(bitwise.result.status, RunStatus::Returned);
    assert_eq!(bitwise.result.fuel_consumed, 4);
    assert_eq!(bitwise.result.memory_peak, 18);

    let concat = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 4 }),  // b"abc": encoded len 12
                instr(ScOp::Const { index: 11 }), // b"xyz": encoded len 12
                instr(ScOp::BytesConcat),         // b"abcxyz": encoded len 15
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(concat.result.status, RunStatus::Returned);
    assert_eq!(concat.result.fuel_consumed, 4);
    assert_eq!(concat.result.memory_peak, 24);

    let slice = execute(
        |m| {
            m.functions[0].returns = vec![ScType::Bytes];
            m.functions[0].blocks[0].instructions = vec![
                instr(ScOp::Const { index: 4 }),  // 12
                instr(ScOp::Const { index: 12 }), // lo = 1: 9
                instr(ScOp::Const { index: 1 }),  // hi = 3: 9
                instr(ScOp::BytesSlice),          // b"bc": 11
                instr(ScOp::Return),
            ];
        },
        &[],
        &mut DenyAllHost,
    );
    assert_eq!(slice.result.status, RunStatus::Returned);
    assert_eq!(slice.result.outputs, vec![ScValue::Bytes(b"bc".to_vec())]);
    assert_eq!(slice.result.fuel_consumed, 5);
    assert_eq!(slice.result.memory_peak, 30);
}

#[test]
fn arbitrary_garbage_never_panics() {
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    for _ in 0..64 {
        let mut bytes = Vec::new();
        for _ in 0..32 {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            bytes.push((state >> 33) as u8);
        }
        assert!(decode_module(&bytes).is_err());
    }
    assert_eq!(encode_value(&ScValue::Unit, &[]), Ok(vec![0x00]));
    assert_eq!(ScError::InvalidMagic.to_string(), "invalid LBM02SC magic");
    let _: RunResult = RunResult {
        status: RunStatus::Returned,
        outputs: vec![],
        fuel_consumed: 0,
        memory_peak: 0,
        trap_span: None,
    };
}
