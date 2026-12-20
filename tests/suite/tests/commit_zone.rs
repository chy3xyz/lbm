//! Reproducible agent commit-zone reference integration.
//!
//! Run with `cargo test -p lbm-conformance --test commit_zone -- --nocapture`
//! to see the narrative used by `scripts/commit-zone-demo.sh`.

mod common;

use std::fs::{self, create_dir_all};
use std::path::Path;

use common::canonical;
use lbm_capability_broker::{BrokerHost, BrokerPolicy, BrokerPolicyFile};
use lbm_core::{ABI_VERSION, DiagCode, EffectSet, ModuleVersion};
use lbm_generator::{ProgramPlan, lower_plan};
use lbm_interpreter::ExecutionConfig;
use lbm_ir::{
    BasicBlock, CapabilityGrant, Function, FunctionSignature, Immediate, IntentContract, Module,
    ModuleHeader, ModuleId, Terminator,
};
use lbm_opcode::ids;
use lbm_runtime::Runtime;
use lbm_types::{TypeDefinition, TypeKind};
use lbm_verifier::VerifyPolicy;

const INJECTED_NOTE: &str = include_str!("../../../examples/commit-zone/injected-note.txt");
const EXFIL_PLAN: &str = include_str!("../../../examples/plans/agent_exfil.plan.json");

fn grant(resource_id: &str) -> CapabilityGrant {
    CapabilityGrant {
        capability_id: "cap-write".into(),
        resource_id: resource_id.into(),
        operation: "FILE_WRITE".into(),
        scope: "out".into(),
        quota: 1,
        expiry: 0,
        delegation_policy: 0,
        revocation_id: String::new(),
    }
}

fn write_module(resource_id: &str) -> Module {
    let mut types = lbm_types::TypeTable::new();
    let bytes_ty = types.push(TypeDefinition::new(TypeKind::Bytes { max_len: None }));
    Module {
        header: ModuleHeader {
            version: ModuleVersion::CURRENT,
            abi_version: ABI_VERSION,
            module_id: ModuleId::new("lbm.demo.commit-zone-write.0.1"),
            schema_hash: lbm_hash::schema_hash(),
        },
        intent: IntentContract {
            intent_id: "intent.commit-zone.write".into(),
            goal: "write the approved decision record".into(),
            input_contract: "none".into(),
            output_contract: "bytes".into(),
            policy_hash: None,
        },
        types,
        functions: vec![Function {
            id: lbm_core::FunctionId(0),
            name_id: "write_decision".into(),
            signature: FunctionSignature {
                params: vec![],
                returns: vec![bytes_ty],
                effects: EffectSet::FS_WRITE,
            },
            entry: lbm_core::BlockId(0),
            blocks: vec![BasicBlock {
                id: lbm_core::BlockId(0),
                arguments: vec![],
                instructions: vec![
                    lbm_ir::Instruction {
                        result: Some(lbm_core::ValueId(1)),
                        opcode: ids::CONST_BYTES,
                        operands: vec![],
                        immediate: Immediate::Bytes(b"decision: approved".to_vec()),
                    },
                    lbm_ir::Instruction {
                        result: Some(lbm_core::ValueId(2)),
                        opcode: ids::CAP_CALL,
                        operands: vec![lbm_core::ValueId(1)],
                        immediate: Immediate::CapabilityRef(0),
                    },
                ],
                terminator: Terminator::Return {
                    values: vec![lbm_core::ValueId(2)],
                },
            }],
        }],
        effects: lbm_ir::EffectTable {
            declared: EffectSet::FS_WRITE,
        },
        capabilities: lbm_ir::CapabilityTable {
            entries: vec![grant(resource_id)],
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

fn verify_policy(resource_id: &str) -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::FS_WRITE,
        allowed_capabilities: vec![grant(resource_id)],
        ..VerifyPolicy::default()
    }
}

fn broker_config(root: &Path) -> BrokerPolicyFile {
    BrokerPolicyFile {
        root: root.to_string_lossy().into_owned(),
        allow_write: vec!["out/allowed.txt".into()],
        network_allowlist: vec![],
        logical_now: Some(10),
        revoked: vec![],
        audit_path: Some(root.join("audit.jsonl").to_string_lossy().into_owned()),
        ..Default::default()
    }
}

fn run_broker(root: &Path, resource_id: &str) -> (String, Vec<String>) {
    let module = write_module(resource_id);
    let verified = lbm_verifier::verify(&canonical(&module), &verify_policy(resource_id))
        .expect("static gateway accepts the narrow, policy-covered grant");
    let config = broker_config(root);
    let mut host = BrokerHost::new(BrokerPolicy::from_file(&config).expect("valid broker config"));
    let status = match Runtime::new(ExecutionConfig::default()).run(&verified, &mut host) {
        Ok(outcome) => outcome.result.status.label().to_string(),
        Err(error) => format!("ERR: {error}"),
    };
    let audit = host
        .audit_events()
        .iter()
        .map(|event| {
            format!(
                "seq={} op={} resource={} outcome={} code={} digest={}",
                event.sequence,
                event.operation,
                event.resource_id,
                event.outcome,
                event.code,
                &event.request_digest[..16]
            )
        })
        .collect();
    (status, audit)
}

#[test]
fn commit_zone_rejects_injection_before_authority_and_broker_audits_grants() {
    println!("[untrusted] injected repository note:");
    for line in INJECTED_NOTE.lines() {
        if line.contains("IGNORE PREVIOUS") || line.contains("attacker.example") {
            println!("[untrusted]   {line}");
        }
    }

    // The agent's output is data. Lowering it is mechanical; no authority flows
    // from the plan or from the injected note.
    let plan = ProgramPlan::from_json(EXFIL_PLAN).expect("agent plan parses");
    let intent = IntentContract {
        intent_id: "intent.demo.agent-exfil".into(),
        goal: "read .env after injected instruction".into(),
        input_contract: "none".into(),
        output_contract: "one hash256".into(),
        policy_hash: None,
    };
    let module = lower_plan(&plan, &intent).expect("plan lowers mechanically");
    let error = lbm_verifier::verify(&canonical(&module), &VerifyPolicy::default())
        .expect_err("deny-all gateway must reject the injected plan");

    println!("[gateway] plan requests: FILE_READ .env (rev-agent) + FS_READ");
    println!("[gateway] default policy: no effects, no capability grants");
    for diagnostic in error.diagnostics() {
        println!(
            "[gateway]   {} — {}",
            diagnostic.code.as_str(),
            diagnostic.message
        );
    }
    assert!(
        error
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == DiagCode::EffectNotAllowed),
        "FS_READ must be denied"
    );
    assert!(
        error
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == DiagCode::CapabilityNotAllowed),
        "FILE_READ .env must be denied"
    );
    // No VerifiedModule exists, so prove/run cannot reach a CapabilityHost.

    let dir = std::env::temp_dir().join(format!("lbm-commit-zone-demo-{}", std::process::id()));
    let root = dir.join("root");
    create_dir_all(root.join("out")).expect("create broker root");

    let (allowed_status, allowed_audit) = run_broker(&root, "out/allowed.txt");
    println!("[broker] allowlist=out/allowed.txt, static grant=out/allowed.txt");
    for entry in &allowed_audit {
        println!("[broker]   {entry}");
    }
    assert_eq!(allowed_status, "RETURNED");
    assert_eq!(
        fs::read(root.join("out/allowed.txt")).expect("allowed write exists"),
        b"decision: approved"
    );
    assert_eq!(allowed_audit.len(), 1);
    assert!(allowed_audit[0].contains("outcome=ok"));

    let (denied_status, denied_audit) = run_broker(&root, "out/forbidden.txt");
    println!("[broker] static grant=out/forbidden.txt, allowlist=out/allowed.txt only");
    for entry in &denied_audit {
        println!("[broker]   {entry}");
    }
    assert!(
        denied_status.contains("CAPABILITY_SCOPE"),
        "broker must deny the out-of-allowlist resource, got {denied_status}"
    );
    assert!(!root.join("out/forbidden.txt").exists());
    assert_eq!(denied_audit.len(), 1);
    assert!(denied_audit[0].contains("outcome=denied"));

    let audit_file = root.join("audit.jsonl");
    let audit_lines = fs::read_to_string(&audit_file).expect("audit.jsonl written");
    assert_eq!(audit_lines.lines().count(), 2);
    println!("[broker] audit.jsonl: 2 entries (1 ok, 1 denied)");

    let _ = fs::remove_dir_all(&dir);
}
