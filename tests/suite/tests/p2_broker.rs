//! P2-2: the brokered capability extension (ADR-025).

mod common;

use std::fs::create_dir_all;

use common::*;
use lbm_capability_broker::{BrokerHost, BrokerPolicy, BrokerPolicyFile};
use lbm_core::{BlockId, EffectSet, FunctionId, ValueId};
use lbm_interpreter::{ExecutionConfig, ExecutionStatus};
use lbm_ir::{
    BasicBlock, CapabilityGrant, Function, FunctionSignature, Immediate, Instruction, Module,
    ModuleId, Terminator,
};
use lbm_opcode::ids;
use lbm_runtime::Runtime;
use lbm_types::{TypeDefinition, TypeKind};
use lbm_verifier::VerifyPolicy;

fn broker(root: &std::path::Path) -> BrokerHost {
    let config = BrokerPolicyFile {
        root: root.to_string_lossy().into_owned(),
        allow_write: vec!["out/*".into()],
        network_allowlist: vec![],
        signing_seed_hex: Some("22".repeat(32)),
        logical_now: Some(10),
        revoked: vec![],
        ..Default::default()
    };
    BrokerHost::new(BrokerPolicy::from_file(&config).expect("valid broker config"))
}

fn write_module() -> Module {
    let mut types = lbm_types::TypeTable::new();
    let bytes_ty = types.push(TypeDefinition::new(TypeKind::Bytes { max_len: None }));
    Module {
        header: lbm_ir::ModuleHeader {
            version: lbm_core::ModuleVersion::CURRENT,
            abi_version: lbm_core::ABI_VERSION,
            module_id: ModuleId::new("lbm.test.broker"),
            schema_hash: lbm_hash::schema_hash(),
        },
        intent: lbm_ir::IntentContract {
            intent_id: "intent.broker".into(),
            goal: "brokered write".into(),
            input_contract: "none".into(),
            output_contract: "bytes".into(),
            policy_hash: None,
        },
        types,
        functions: vec![Function {
            id: FunctionId(0),
            name_id: "write_file".into(),
            signature: FunctionSignature {
                params: vec![],
                returns: vec![bytes_ty],
                effects: EffectSet::FS_WRITE,
            },
            entry: BlockId(0),
            blocks: vec![BasicBlock {
                id: BlockId(0),
                arguments: vec![],
                instructions: vec![
                    Instruction {
                        result: Some(ValueId(1)),
                        opcode: ids::CONST_BYTES,
                        operands: vec![],
                        immediate: Immediate::Bytes(b"brokered payload".to_vec()),
                    },
                    Instruction {
                        result: Some(ValueId(2)),
                        opcode: ids::CAP_CALL,
                        operands: vec![ValueId(1)],
                        immediate: Immediate::CapabilityRef(0),
                    },
                ],
                terminator: Terminator::Return {
                    values: vec![ValueId(2)],
                },
            }],
        }],
        effects: lbm_ir::EffectTable {
            declared: EffectSet::FS_WRITE,
        },
        capabilities: lbm_ir::CapabilityTable {
            entries: vec![CapabilityGrant {
                capability_id: "cap-write".into(),
                resource_id: "out/write.txt".into(),
                operation: "FILE_WRITE".into(),
                scope: "out".into(),
                quota: 1,
                expiry: 0,
                delegation_policy: 0,
                revocation_id: String::new(),
            }],
        },
        resources: lbm_ir::ResourceBudget {
            fuel_limit: 100_000,
            memory_limit: 65_536,
            timeout_ms: 1_000,
            input_limit: 4_096,
            output_limit: 4_096,
            capability_call_limit: 2,
        },
    }
}

#[test]
fn brokered_file_write_runs_under_verified_module() {
    let dir = std::env::temp_dir().join(format!("lbm-p2-broker-{}", std::process::id()));
    let root = dir.join("root");
    create_dir_all(root.join("out")).unwrap();
    let module = write_module();
    let policy = VerifyPolicy {
        allowed_effects: EffectSet::FS_WRITE,
        allowed_capabilities: vec![CapabilityGrant {
            capability_id: "cap-write".into(),
            resource_id: "out/write.txt".into(),
            operation: "FILE_WRITE".into(),
            scope: "out".into(),
            quota: 1,
            expiry: 0,
            delegation_policy: 0,
            revocation_id: String::new(),
        }],
        ..VerifyPolicy::default()
    };
    let verified = lbm_verifier::verify(&canonical(&module), &policy).expect("module verifies");
    let mut host = broker(&root);
    let outcome = Runtime::new(ExecutionConfig::default())
        .run(&verified, &mut host)
        .expect("run succeeds");
    assert_eq!(outcome.result.status, ExecutionStatus::Returned);
    assert_eq!(host.writes(), 1);
    assert_eq!(
        std::fs::read(root.join("out/write.txt")).unwrap(),
        b"brokered payload"
    );
    assert_eq!(host.audit_events().len(), 1);
    assert_eq!(host.audit_events()[0].outcome, "ok");
    drop(host);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_operation_is_still_rejected_by_the_verifier() {
    let mut module = write_module();
    module.capabilities.entries[0].operation = "PROCESS_SPAWN".into();
    module.effects.declared = EffectSet::PURE;
    module.functions[0].signature.effects = EffectSet::PURE;
    let policy = VerifyPolicy::default();
    assert!(lbm_verifier::verify(&canonical(&module), &policy).is_err());
}
