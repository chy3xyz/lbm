//! Runtime conformance: metering, traps, capabilities, determinism and policy
//! binding.

mod common;

use common::*;
use lbm_capability::{
    CapabilityError, CapabilityHost, CapabilityRequest, CapabilityValue, DenyAllHost, LocalHost,
};
use lbm_core::{EffectSet, FunctionId, trap};
use lbm_interpreter::{ExecutionConfig, ExecutionStatus, RuntimeError as InterpreterError, Value};
use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityGrant, CapabilityTable, EffectTable, Function,
    FunctionSignature, Immediate, Instruction, Module, ModuleId, ResourceBudget, Terminator,
};
use lbm_opcode::ids;
use lbm_runtime::{Runtime, RuntimeError};
use lbm_types::{TypeDefinition, TypeKind};
use lbm_verifier::VerifyPolicy;

fn default_runtime() -> Runtime {
    Runtime::new(ExecutionConfig::default())
}

fn emit_policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::PURE,
        allowed_capabilities: vec![CapabilityGrant {
            capability_id: "*".into(),
            resource_id: "*".into(),
            operation: "OUTPUT_EMIT".into(),
            scope: "*".into(),
            quota: 0,
            expiry: 0,
            delegation_policy: 1,
            revocation_id: "rev-emit".into(),
        }],
        max_fuel: 1_000_000,
        max_memory: 1 << 20,
    }
}

fn file_read_policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::FS_READ,
        allowed_capabilities: vec![CapabilityGrant {
            capability_id: "*".into(),
            resource_id: "*".into(),
            operation: "FILE_READ".into(),
            scope: "*".into(),
            quota: 0,
            expiry: 0,
            delegation_policy: 1,
            revocation_id: "rev-example".into(),
        }],
        max_fuel: 1_000_000,
        max_memory: 1 << 20,
    }
}

fn module_shell(types: lbm_types::TypeTable, function: Function) -> Module {
    Module {
        header: lbm_ir::ModuleHeader {
            version: lbm_core::ModuleVersion::CURRENT,
            abi_version: lbm_core::ABI_VERSION,
            module_id: ModuleId::new("lbm.test.runtime"),
            schema_hash: lbm_hash::schema_hash(),
        },
        intent: lbm_ir::IntentContract {
            intent_id: "intent.test".into(),
            goal: "runtime test module".into(),
            input_contract: "none".into(),
            output_contract: "varies".into(),
            policy_hash: None,
        },
        types,
        functions: vec![function],
        effects: EffectTable {
            declared: EffectSet::PURE,
        },
        capabilities: CapabilityTable::default(),
        resources: ResourceBudget {
            fuel_limit: 100_000,
            memory_limit: 65_536,
            timeout_ms: 1_000,
            input_limit: 4_096,
            output_limit: 4_096,
            capability_call_limit: 4,
        },
    }
}

// ---------------------------------------------------------------------------
// Straight-line execution
// ---------------------------------------------------------------------------

#[test]
fn arithmetic_executes_to_expected_value() {
    let verified = verify_default(&example_module("arithmetic"));
    let runtime = default_runtime();
    let mut host = DenyAllHost;
    let outcome = runtime.run(&verified, &mut host).expect("executes");
    assert_eq!(outcome.result.status, ExecutionStatus::Returned);
    assert_eq!(outcome.result.outputs, vec![Value::U64(2_097_152)]);
    assert_eq!(outcome.result.fuel_consumed, 4);
    assert_eq!(outcome.result.memory_peak, 0);
    assert!(outcome.result.emitted.is_empty());

    // Evidence mirrors the execution.
    assert_eq!(outcome.evidence.module_hash, verified.module_hash());
    assert_eq!(outcome.evidence.policy_hash, verified.policy_hash());
    assert_eq!(outcome.evidence.fuel_consumed, 4);
    assert_eq!(outcome.evidence.outputs_count, 1);
    assert_eq!(outcome.evidence.status, "RETURNED");
}

#[test]
fn deterministic_module_produces_identical_results() {
    let verified = verify_default(&example_module("arithmetic"));
    let first = default_runtime()
        .run(&verified, &mut DenyAllHost)
        .expect("first run");
    let second = default_runtime()
        .run(&verified, &mut DenyAllHost)
        .expect("second run");
    assert_eq!(first.result, second.result);
    // Evidence differs only in its timestamp; the outputs digest is stable.
    assert_eq!(
        first.evidence.outputs_digest,
        second.evidence.outputs_digest
    );
    assert_eq!(first.result.fuel_consumed, second.result.fuel_consumed);
}

#[test]
fn runtime_rejects_wrong_input_arity() {
    let verified = verify_default(&example_module("arithmetic"));
    let error = default_runtime()
        .run_with_inputs(&verified, &[Value::U64(1)], &mut DenyAllHost)
        .expect_err("arithmetic takes no inputs");
    match error {
        RuntimeError::Interpreter(InterpreterError::InputMismatch { expected, actual }) => {
            assert_eq!(expected, 0);
            assert_eq!(actual, 1);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Branching and traps
// ---------------------------------------------------------------------------

#[test]
fn branch_module_respects_condition() {
    let verified = verify_default(&example_module("branch"));
    let runtime = default_runtime();
    let low = runtime
        .run_with_inputs(&verified, &[Value::U64(4)], &mut DenyAllHost)
        .expect("low input");
    assert_eq!(low.result.outputs, vec![Value::U64(8)]);
    let high = runtime
        .run_with_inputs(&verified, &[Value::U64(12)], &mut DenyAllHost)
        .expect("high input");
    assert_eq!(high.result.outputs, vec![Value::U64(13)]);
    let boundary = runtime
        .run_with_inputs(&verified, &[Value::U64(10)], &mut DenyAllHost)
        .expect("boundary input");
    assert_eq!(boundary.result.outputs, vec![Value::U64(11)]);
}

#[test]
fn division_by_zero_traps_instead_of_aborting() {
    let verified = verify_default(&example_module("division"));
    let runtime = default_runtime();
    let ok = runtime
        .run_with_inputs(
            &verified,
            &[Value::U64(10), Value::U64(2)],
            &mut DenyAllHost,
        )
        .expect("division executes");
    assert_eq!(ok.result.outputs, vec![Value::U64(5)]);

    let trapped = runtime
        .run_with_inputs(
            &verified,
            &[Value::U64(10), Value::U64(0)],
            &mut DenyAllHost,
        )
        .expect("division by zero is a program trap, not a host error");
    assert_eq!(
        trapped.result.status,
        ExecutionStatus::Trapped(trap::DIVISION_BY_ZERO)
    );
    assert!(!trapped.result.succeeded());
    assert_eq!(trapped.evidence.status, "TRAPPED(2)");
}

#[test]
fn integer_overflow_traps() {
    let mut types = lbm_types::TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));
    let function = Function {
        id: FunctionId(0),
        name_id: "overflow".into(),
        signature: FunctionSignature {
            params: vec![],
            returns: vec![u64_ty],
            effects: EffectSet::PURE,
        },
        entry: lbm_core::BlockId(0),
        blocks: vec![BasicBlock {
            id: lbm_core::BlockId(0),
            arguments: vec![],
            instructions: vec![
                Instruction {
                    result: Some(lbm_core::ValueId(1)),
                    opcode: ids::CONST_U64,
                    operands: vec![],
                    immediate: Immediate::U64(u64::MAX),
                },
                Instruction {
                    result: Some(lbm_core::ValueId(2)),
                    opcode: ids::CONST_U64,
                    operands: vec![],
                    immediate: Immediate::U64(1),
                },
                Instruction {
                    result: Some(lbm_core::ValueId(3)),
                    opcode: ids::ADD_U64,
                    operands: vec![lbm_core::ValueId(1), lbm_core::ValueId(2)],
                    immediate: Immediate::None,
                },
            ],
            terminator: Terminator::Return {
                values: vec![lbm_core::ValueId(3)],
            },
        }],
    };
    let module = module_shell(types, function);
    let verified =
        verify_with(&module, &VerifyPolicy::default()).expect("overflow module verifies");
    let outcome = default_runtime()
        .run(&verified, &mut DenyAllHost)
        .expect("executes");
    assert_eq!(
        outcome.result.status,
        ExecutionStatus::Trapped(trap::OVERFLOW)
    );
}

// ---------------------------------------------------------------------------
// Metering limits
// ---------------------------------------------------------------------------

#[test]
fn fuel_exhaustion_terminates_execution() {
    let verified = verify_default(&example_module("arithmetic"));
    let runtime = Runtime::new(ExecutionConfig {
        fuel_limit: 1,
        memory_limit: 1 << 20,
        timeout_ms: 1_000,
    });
    let outcome = runtime
        .run(&verified, &mut DenyAllHost)
        .expect("fuel exhaustion is a status");
    assert_eq!(outcome.result.status, ExecutionStatus::FuelExhausted);
    assert_eq!(outcome.result.fuel_consumed, 1);
    assert!(outcome.result.outputs.is_empty());
}

#[test]
fn memory_exhaustion_terminates_execution() {
    let verified = verify_with(&example_module("emit"), &emit_policy()).expect("emit verifies");
    let runtime = Runtime::new(ExecutionConfig {
        fuel_limit: 1_000_000,
        memory_limit: 16,
        timeout_ms: 1_000,
    });
    let mut host = LocalHost::new(".");
    let outcome = runtime
        .run(&verified, &mut host)
        .expect("memory exhaustion is a status");
    assert_eq!(outcome.result.status, ExecutionStatus::MemoryExhausted);
    assert!(outcome.result.memory_peak <= 16);
}

// ---------------------------------------------------------------------------
// Capabilities at runtime
// ---------------------------------------------------------------------------

#[test]
fn capability_host_denial_is_reported() {
    let verified =
        verify_with(&example_module("file-digest"), &file_read_policy()).expect("digest verifies");
    let error = default_runtime()
        .run(&verified, &mut DenyAllHost)
        .expect_err("deny-all host must refuse FILE_READ");
    match error {
        RuntimeError::Interpreter(InterpreterError::CapabilityDenied(message)) => {
            assert!(message.contains("CAPABILITY_DENIED"), "{message}");
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn file_read_runs_through_local_host() {
    let root = std::env::temp_dir().join(format!("lbm-runtime-test-{}", std::process::id()));
    std::fs::create_dir_all(&root).expect("temp dir");
    let content = b"hello lbm world";
    std::fs::write(root.join("example.txt"), content).expect("write fixture");

    let verified =
        verify_with(&example_module("file-digest"), &file_read_policy()).expect("digest verifies");
    let mut host = LocalHost::new(&root);
    let outcome = default_runtime()
        .run(&verified, &mut host)
        .expect("file read executes");

    let expected = lbm_hash::sha256(content);
    assert_eq!(outcome.result.status, ExecutionStatus::Returned);
    assert_eq!(outcome.result.outputs, vec![Value::Hash256(expected)]);
    // Memory accounting: "seed"(4) + file content(15) + digest(32).
    assert_eq!(outcome.result.memory_peak, 4 + content.len() as u64 + 32);
    // Capabilities are reached only through the host.
    assert!(host.outputs().is_empty());

    let _ = std::fs::remove_dir_all(&root);
}

/// Minimal host used to prove whether an invocation actually reaches the
/// host: it counts `invoke` calls and exposes a clock and revocation oracle.
struct ProbeHost {
    calls: usize,
    clock: Option<u64>,
    revoked: bool,
}

impl CapabilityHost for ProbeHost {
    fn invoke(&mut self, _request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        self.calls += 1;
        Ok(CapabilityValue::Bytes(b"host-value".to_vec()))
    }

    fn now(&self) -> Option<u64> {
        self.clock
    }

    fn is_revoked(&self, revocation_id: &str) -> bool {
        self.revoked && revocation_id == "rev-example"
    }
}

#[test]
fn expiry_and_revocation_are_enforced_before_the_host_is_reached() {
    // Give the file-digest example's grant a deadline.
    let mut module = example_module("file-digest");
    let grant = &mut module.capabilities.entries[0];
    assert_eq!(grant.expiry, 0);
    assert_eq!(grant.revocation_id, "rev-example");
    grant.expiry = 100;
    let verified = verify_with(&module, &file_read_policy()).expect("timed digest verifies");

    // Before the deadline the host is invoked normally.
    let mut active = ProbeHost {
        calls: 0,
        clock: Some(99),
        revoked: false,
    };
    let outcome = default_runtime()
        .run(&verified, &mut active)
        .expect("active grant runs");
    assert_eq!(outcome.result.status, ExecutionStatus::Returned);
    assert_eq!(active.calls, 1);

    // At the deadline (now >= expiry) the call is refused before `invoke`.
    let mut at_deadline = ProbeHost {
        calls: 0,
        clock: Some(100),
        revoked: false,
    };
    let outcome = default_runtime()
        .run(&verified, &mut at_deadline)
        .expect("expiry is a status, not a host error");
    assert_eq!(outcome.result.status, ExecutionStatus::CapabilityExpired);
    assert_eq!(outcome.result.status.label(), "CAPABILITY_EXPIRED");
    assert!(outcome.result.outputs.is_empty());
    assert_eq!(at_deadline.calls, 0);

    // A host without a clock cannot honor a timed grant: fail closed.
    let mut no_clock = ProbeHost {
        calls: 0,
        clock: None,
        revoked: false,
    };
    let outcome = default_runtime()
        .run(&verified, &mut no_clock)
        .expect("missing clock is reported as expiry");
    assert_eq!(outcome.result.status, ExecutionStatus::CapabilityExpired);
    assert_eq!(no_clock.calls, 0);

    // A revoked grant is refused at any time, also before reaching the host.
    let mut revoked = ProbeHost {
        calls: 0,
        clock: Some(1),
        revoked: true,
    };
    let outcome = default_runtime()
        .run(&verified, &mut revoked)
        .expect("revocation is a status");
    assert_eq!(outcome.result.status, ExecutionStatus::CapabilityRevoked);
    assert_eq!(outcome.result.status.label(), "CAPABILITY_REVOKED");
    assert_eq!(revoked.calls, 0);

    // Revocation does not affect a grant that is still within its deadline; the
    // module's untimed examples keep working when the oracle reports nothing.
    let mut cleared = ProbeHost {
        calls: 0,
        clock: Some(1),
        revoked: false,
    };
    let outcome = default_runtime()
        .run(&verified, &mut cleared)
        .expect("non-revoked grant runs");
    assert_eq!(outcome.result.status, ExecutionStatus::Returned);
    assert_eq!(cleared.calls, 1);
}

#[test]
fn output_emit_is_mediated_and_recorded() {
    let verified = verify_with(&example_module("emit"), &emit_policy()).expect("emit verifies");
    let mut host = LocalHost::new(".");
    let outcome = default_runtime()
        .run(&verified, &mut host)
        .expect("emit executes");
    assert_eq!(outcome.result.status, ExecutionStatus::Returned);
    assert_eq!(outcome.result.emitted, vec![b"hello lbm".to_vec()]);
    assert_eq!(outcome.evidence.emitted_count, 1);
    // The emit capability returns no bytes, so the following hash is SHA-256("").
    assert_eq!(
        outcome.result.outputs,
        vec![Value::Hash256(lbm_hash::sha256(b""))]
    );
    assert_eq!(host.outputs(), &[b"hello lbm".to_vec()]);
}

#[test]
fn capability_quota_is_enforced_by_the_interpreter() {
    let mut types = lbm_types::TypeTable::new();
    let bytes_ty = types.push(TypeDefinition::new(TypeKind::Bytes { max_len: None }));
    let hash_ty = types.push(TypeDefinition::new(TypeKind::Hash256));
    let function = Function {
        id: FunctionId(0),
        name_id: "double_emit".into(),
        signature: FunctionSignature {
            params: vec![],
            returns: vec![hash_ty],
            effects: EffectSet::PURE,
        },
        entry: lbm_core::BlockId(0),
        blocks: vec![BasicBlock {
            id: lbm_core::BlockId(0),
            arguments: vec![],
            instructions: vec![
                Instruction {
                    result: Some(lbm_core::ValueId(1)),
                    opcode: ids::CONST_BYTES,
                    operands: vec![],
                    immediate: Immediate::Bytes(b"x".to_vec()),
                },
                Instruction {
                    result: Some(lbm_core::ValueId(2)),
                    opcode: ids::CAP_CALL,
                    operands: vec![lbm_core::ValueId(1)],
                    immediate: Immediate::CapabilityRef(0),
                },
                Instruction {
                    result: Some(lbm_core::ValueId(3)),
                    opcode: ids::CAP_CALL,
                    operands: vec![lbm_core::ValueId(1)],
                    immediate: Immediate::CapabilityRef(0),
                },
                Instruction {
                    result: Some(lbm_core::ValueId(4)),
                    opcode: ids::HASH_SHA256,
                    operands: vec![lbm_core::ValueId(2)],
                    immediate: Immediate::None,
                },
            ],
            terminator: Terminator::Return {
                values: vec![lbm_core::ValueId(4)],
            },
        }],
    };
    let mut module = module_shell(types, function);
    let _ = bytes_ty;
    module.capabilities.entries.push(CapabilityGrant {
        capability_id: "cap-emit".into(),
        resource_id: "console".into(),
        operation: "OUTPUT_EMIT".into(),
        scope: "console".into(),
        quota: 1,
        expiry: 0,
        delegation_policy: 0,
        revocation_id: "rev-emit".into(),
    });
    module.resources.capability_call_limit = 4;

    let verified = verify_with(&module, &emit_policy()).expect("module verifies");
    let mut host = LocalHost::new(".");
    let outcome = default_runtime()
        .run(&verified, &mut host)
        .expect("quota exhaustion is a status");
    assert_eq!(outcome.result.status, ExecutionStatus::CapabilityDenied);
    // The first call went through, the second was refused.
    assert_eq!(outcome.result.emitted.len(), 1);
    assert_eq!(host.outputs().len(), 1);
}

// ---------------------------------------------------------------------------
// Policy binding
// ---------------------------------------------------------------------------

#[test]
fn runtime_refuses_module_verified_under_another_policy() {
    let verified = verify_default(&example_module("arithmetic"));
    let other_policy = VerifyPolicy {
        max_fuel: 500_000,
        ..VerifyPolicy::default()
    };
    let runtime = default_runtime().bind_policy(&other_policy);
    let error = runtime
        .run(&verified, &mut DenyAllHost)
        .expect_err("policy hash mismatch must be refused");
    match error {
        RuntimeError::PolicyMismatch { expected, actual } => {
            assert_eq!(expected, other_policy.hash());
            assert_eq!(actual, VerifyPolicy::default().hash());
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn runtime_accepts_module_bound_to_its_policy() {
    let policy = VerifyPolicy::default();
    let verified = verify_with(&example_module("arithmetic"), &policy).expect("verifies");
    let runtime = default_runtime().bind_policy(&policy);
    let outcome = runtime.run(&verified, &mut DenyAllHost).expect("runs");
    assert!(outcome.result.succeeded());
}

// ---------------------------------------------------------------------------
// Input / output limits
// ---------------------------------------------------------------------------

#[test]
fn output_limit_stops_emission_before_reaching_the_host() {
    let mut module = example_module("emit");
    module.resources.output_limit = 4; // the greeting is 9 bytes
    let verified = verify_with(&module, &emit_policy()).expect("module still verifies");
    let mut host = LocalHost::new(".");
    let outcome = default_runtime()
        .run(&verified, &mut host)
        .expect("output exhaustion is a status, not an error");
    assert_eq!(outcome.result.status, ExecutionStatus::OutputLimitExceeded);
    assert!(outcome.result.emitted.is_empty());
    assert!(
        host.outputs().is_empty(),
        "the over-limit emission must never reach the host"
    );
    assert_eq!(outcome.evidence.emitted_count, 0);
    assert_eq!(outcome.evidence.status, "OUTPUT_LIMIT_EXCEEDED");
}

fn digest_input_module(input_limit: u64) -> Module {
    let mut types = lbm_types::TypeTable::new();
    let bytes_ty = types.push(TypeDefinition::new(TypeKind::Bytes { max_len: None }));
    let hash_ty = types.push(TypeDefinition::new(TypeKind::Hash256));
    let function = Function {
        id: FunctionId(0),
        name_id: "digest_input".into(),
        signature: FunctionSignature {
            params: vec![bytes_ty],
            returns: vec![hash_ty],
            effects: EffectSet::PURE,
        },
        entry: lbm_core::BlockId(0),
        blocks: vec![BasicBlock {
            id: lbm_core::BlockId(0),
            arguments: vec![BlockArgument {
                value: lbm_core::ValueId(1),
                ty: bytes_ty,
            }],
            instructions: vec![Instruction {
                result: Some(lbm_core::ValueId(2)),
                opcode: ids::HASH_SHA256,
                operands: vec![lbm_core::ValueId(1)],
                immediate: Immediate::None,
            }],
            terminator: Terminator::Return {
                values: vec![lbm_core::ValueId(2)],
            },
        }],
    };
    let mut module = module_shell(types, function);
    module.resources.input_limit = input_limit;
    module
}

#[test]
fn input_limit_is_enforced_before_execution() {
    let module = digest_input_module(16);
    let verified = verify_default(&module);
    let runtime = default_runtime();
    let mut host = DenyAllHost;

    let error = runtime
        .run_with_inputs(&verified, &[Value::Bytes(vec![0u8; 17])], &mut host)
        .expect_err("input larger than input_limit must be refused");
    assert!(matches!(
        error,
        RuntimeError::Interpreter(InterpreterError::InputLimitExceeded {
            limit: 16,
            actual: 17
        })
    ));

    let outcome = runtime
        .run_with_inputs(&verified, &[Value::Bytes(vec![0u8; 16])], &mut host)
        .expect("input at the limit is accepted");
    assert_eq!(outcome.result.status, ExecutionStatus::Returned);
    assert_eq!(
        outcome.result.outputs,
        vec![Value::Hash256(lbm_hash::sha256(&[0u8; 16]))]
    );
}

// ---------------------------------------------------------------------------
// Function selection
// ---------------------------------------------------------------------------

fn constant_function(
    id: u32,
    block: u32,
    result: u32,
    value: u64,
    u64_ty: lbm_core::TypeId,
) -> Function {
    Function {
        id: FunctionId(id),
        name_id: format!("constant_{value}"),
        signature: FunctionSignature {
            params: vec![],
            returns: vec![u64_ty],
            effects: EffectSet::PURE,
        },
        entry: lbm_core::BlockId(block),
        blocks: vec![BasicBlock {
            id: lbm_core::BlockId(block),
            arguments: vec![],
            instructions: vec![Instruction {
                result: Some(lbm_core::ValueId(result)),
                opcode: ids::CONST_U64,
                operands: vec![],
                immediate: Immediate::U64(value),
            }],
            terminator: Terminator::Return {
                values: vec![lbm_core::ValueId(result)],
            },
        }],
    }
}

#[test]
fn each_function_of_a_multi_function_module_runs_by_id() {
    let mut types = lbm_types::TypeTable::new();
    let u64_ty = types.push(TypeDefinition::new(TypeKind::U64));
    let first = constant_function(0, 0, 1, 7, u64_ty);
    let second = constant_function(1, 1, 2, 9, u64_ty);
    let mut module = module_shell(types, first);
    module.functions.push(second);

    let verified = verify_default(&module);
    let runtime = default_runtime();
    let mut host = DenyAllHost;

    let default_run = runtime
        .run(&verified, &mut host)
        .expect("first function runs");
    assert_eq!(default_run.result.outputs, vec![Value::U64(7)]);

    let second_run = runtime
        .run_function(&verified, FunctionId(1), &[], &mut host)
        .expect("second function runs by id");
    assert_eq!(second_run.result.outputs, vec![Value::U64(9)]);
    assert_eq!(second_run.evidence.outputs_count, 1);

    let missing = runtime
        .run_function(&verified, FunctionId(7), &[], &mut host)
        .expect_err("unknown function id must be reported");
    assert!(matches!(
        missing,
        RuntimeError::Interpreter(InterpreterError::MissingFunction(FunctionId(7)))
    ));
}
