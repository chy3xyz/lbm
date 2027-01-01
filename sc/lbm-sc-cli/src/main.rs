//! Independent TCB CLI for `LBM02SC` (ABI 2) Semantic Contract binaries.
//!
//! Deliberately knows nothing about KnotLang, KSIR or frozen `LBM0`:
//! `verify`, `inspect` and `run` operate solely on canonical `LBM02SC` bytes.

use std::env;
use std::fs;
use std::process::ExitCode;

use lbm_sc_core::{
    ABI_VERSION, MAGIC, ScHash, ScValue, decode_module, entry_signature, input_template,
    sha256_domain,
};
use lbm_sc_runtime::{DenyAllHost, ExecutionEvidence, RunStatus, evidence_digest, run};
use lbm_sc_verifier::{VERIFIER_VERSION, VerifyPolicy, verify};
use serde_json::json;

const POLICY_HASH_DOMAIN: &str = "LBM02SC-POLICY-V0.1";

fn policy_hash(policy: &VerifyPolicy) -> ScHash {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&policy.allowed_effects.to_le_bytes());
    bytes.extend_from_slice(
        &u32::try_from(policy.allowed_capabilities.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for capability in &policy.allowed_capabilities {
        let len = u32::try_from(capability.len()).unwrap_or(u32::MAX);
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(capability.as_bytes());
    }
    bytes.extend_from_slice(&policy.max_fuel.to_le_bytes());
    bytes.extend_from_slice(&policy.max_memory.to_le_bytes());
    sha256_domain(POLICY_HASH_DOMAIN, &bytes)
}

fn parse_inputs(text: &str, module: &lbm_sc_core::ScModule) -> Result<Vec<ScValue>, String> {
    if text.trim().starts_with('[') {
        lbm_sc_core::parse_typed_inputs(text, module)
    } else if text.trim().is_empty() {
        Ok(Vec::new())
    } else {
        let mut inputs = Vec::new();
        for value in text.split(',') {
            let parsed = value.trim().parse::<u64>().map_err(|_| {
                format!("invalid --input value `{value}`: expected u64 or JSON array")
            })?;
            inputs.push(ScValue::U64(parsed));
        }
        Ok(inputs)
    }
}

fn default_policy() -> VerifyPolicy {
    VerifyPolicy::default()
}

fn reject_legacy(bytes: &[u8]) -> Result<(), String> {
    if bytes.starts_with(MAGIC) {
        Ok(())
    } else if bytes.starts_with(b"LBM0") {
        Err(
            "unsupported-format: frozen LBM0 (ABI 1) binaries are rejected by the LBM 0.2 TCB"
                .to_string(),
        )
    } else {
        Err("unsupported-format: input does not begin with `LBM02SC\\0`".to_string())
    }
}

fn verify_command(path: &str) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|err| format!("cannot read {path}: {err}"))?;
    reject_legacy(&bytes)?;
    let policy = default_policy();
    let verified = verify(&bytes, &policy).map_err(|failures| failures.join("; "))?;
    let report = verified.report();
    Ok(format!(
        "{{\"accepted\":{},\"abi_version\":{},\"module_hash\":\"{}\",\"semantic_contract_hash\":\"{}\",\"verifier_version\":\"{}\"}}",
        report.accepted,
        ABI_VERSION,
        hex::encode(report.module_hash),
        hex::encode(report.semantic_contract_hash),
        VERIFIER_VERSION,
    ))
}

fn inspect_command(path: &str) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|err| format!("cannot read {path}: {err}"))?;
    reject_legacy(&bytes)?;
    let module = decode_module(&bytes).map_err(|err| format!("decode failed: {err}"))?;
    let signature = entry_signature(&module).map_err(|err| format!("entry signature: {err}"))?;
    let template = input_template(&module).map_err(|err| format!("input template: {err}"))?;
    let report = json!({
        "abi_version": ABI_VERSION,
        "module_name": module.header.module_name,
        "entry_function": module.header.entry_function,
        "entry_signature": {
            "entry_function": signature.entry_function,
            "name": signature.name,
            "params": signature.params,
            "returns": signature.returns,
        },
        "input_template": template,
        "type_count": module.type_table.len(),
        "constant_count": module.constant_pool.len(),
        "function_count": module.functions.len(),
        "functions": module.functions.iter().map(|f| json!({
            "name": f.name,
            "params": f.params.len(),
            "returns": f.returns.len(),
            "blocks": f.blocks.len(),
        })).collect::<Vec<_>>(),
        "module_hash": hex::encode(module.evidence_binding.module_hash),
        "semantic_contract_hash": hex::encode(module.evidence_binding.semantic_contract_hash),
        "semantic_type_entries": module.contract.semantic_type_registry.len(),
        "harmony_relations": module.contract.harmony_relations.len(),
        "harmony_constraints": module.contract.harmony_constraints.len(),
        "provenance": module.contract.provenance.len(),
        "authority": module.contract.authority.len(),
        "effects": format!("{:x}", module.effects.effects),
        "grants": module.effects.grants.len(),
        "fuel": module.budget.fuel,
        "memory": module.budget.memory,
    });
    serde_json::to_string(&report).map_err(|err| format!("cannot serialize inspect report: {err}"))
}

fn run_command(path: &str, input: Option<&String>) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|err| format!("cannot read {path}: {err}"))?;
    reject_legacy(&bytes)?;
    let policy = default_policy();
    let verified = verify(&bytes, &policy).map_err(|failures| failures.join("; "))?;
    let inputs = parse_inputs(input.map(String::as_str).unwrap_or(""), verified.module())?;
    let p_hash = policy_hash(&policy);
    let mut host = DenyAllHost;
    let outcome = run(&verified, &inputs, &mut host, p_hash);
    let ev = outcome.evidence;
    let digest = evidence_digest(&ev);
    let outputs: Vec<String> = outcome.result.outputs.iter().map(format_sc_value).collect();
    let ok = outcome.result.status == RunStatus::Returned;
    Ok(format!(
        "{{\"ok\":{ok},\"outputs\":[{}],\"evidence\":{},\"evidence_digest\":\"{}\"}}",
        outputs.join(","),
        evidence_json(&ev),
        hex::encode(digest),
    ))
}

/// Canonical evidence JSON with the same fixed field order as the TCB runtime.
fn evidence_json(ev: &ExecutionEvidence) -> String {
    format!(
        "{{\"abi_version\":{},\"emitted_count\":{},\"fuel_consumed\":{},\"memory_peak\":{},\"module_hash\":\"{}\",\"outputs_count\":{},\"outputs_digest\":\"{}\",\"policy_hash\":\"{}\",\"semantic_contract_hash\":\"{}\",\"status\":\"{}\",\"timestamp\":{},\"verifier_version\":\"{}\"}}",
        ev.abi_version,
        ev.emitted_count,
        ev.fuel_consumed,
        ev.memory_peak,
        hex::encode(ev.module_hash),
        ev.outputs_count,
        hex::encode(ev.outputs_digest),
        hex::encode(ev.policy_hash),
        hex::encode(ev.semantic_contract_hash),
        ev.status,
        ev.timestamp,
        ev.verifier_version,
    )
}

fn format_sc_value(value: &ScValue) -> String {
    match value {
        ScValue::Unit => "null".to_string(),
        ScValue::Bool(v) => v.to_string(),
        ScValue::U64(v) => v.to_string(),
        ScValue::Bytes(v) => format!("\"{}\"", hex::encode(v)),
        ScValue::Hash256(v) => format!("\"{}\"", hex::encode(v)),
        ScValue::Tuple(items) => {
            let inner: Vec<String> = items.iter().map(format_sc_value).collect();
            format!("[{}]", inner.join(","))
        }
        ScValue::Array(_, items) => {
            let inner: Vec<String> = items.iter().map(format_sc_value).collect();
            format!("[{}]", inner.join(","))
        }
        ScValue::Struct(_, fields) => {
            let inner: Vec<String> = fields.iter().map(format_sc_value).collect();
            format!("[{}]", inner.join(","))
        }
        ScValue::Enum(type_index, variant_index, payload) => format!(
            "{{\"type_index\":{type_index},\"variant_index\":{variant_index},\"payload\":{}}}",
            payload
                .as_ref()
                .map(|v| format_sc_value(v))
                .unwrap_or_else(|| "null".to_string())
        ),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.as_slice() {
        [command, path, rest @ ..] if rest.is_empty() && command == "verify" => {
            verify_command(path)
        }
        [command, path, rest @ ..] if rest.is_empty() && command == "inspect" => {
            inspect_command(path)
        }
        [command, path, rest @ ..] if command == "run" => {
            let mut input = None;
            let mut index = 0;
            while index < rest.len() {
                if rest[index] == "--input" {
                    index += 1;
                    let Some(value) = rest.get(index) else {
                        return fail("--input requires a comma-separated u64 list or a JSON array");
                    };
                    input = Some(value.clone());
                } else {
                    return fail(&format!("unknown option `{}`", rest[index]));
                }
                index += 1;
            }
            run_command(path, input.as_ref())
        }
        _ => Err(
            "usage: lbm-sc-cli <verify|inspect|run> <file.lbm02sc> [--input <u64,..|[json]>]"
                .to_string(),
        ),
    };
    match result {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(message) => fail(&message),
    }
}

fn fail(message: &str) -> ExitCode {
    eprintln!("lbm-sc-cli: {message}");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use lbm_sc_runtime::evidence_digest;

    #[test]
    fn rejects_frozen_lbm0_and_unknown_magic() {
        let err = reject_legacy(b"LBM0\x02\x00").expect_err("LBM0 must be rejected");
        assert!(err.contains("unsupported-format"));
        assert!(err.contains("LBM0"));
        let err = reject_legacy(b"NOPE").expect_err("unknown magic must be rejected");
        assert!(err.contains("unsupported-format"));
        assert!(reject_legacy(MAGIC).is_ok());
    }

    #[test]
    fn inputs_and_policy_hash_are_deterministic() {
        let module = lbm_sc_core::ScModule {
            header: lbm_sc_core::ScHeader {
                module_name: "test".into(),
                source_hash: [0; 32],
                entry_function: 0,
            },
            type_table: Vec::new(),
            constant_pool: Vec::new(),
            functions: vec![lbm_sc_core::ScFunction {
                name: "main".into(),
                params: vec![lbm_sc_core::ScType::U64, lbm_sc_core::ScType::U64],
                returns: vec![lbm_sc_core::ScType::U64],
                blocks: Vec::new(),
            }],
            contract: lbm_sc_core::SemanticContract {
                ksir_hash: [0; 32],
                semantic_type_registry: Vec::new(),
                harmony_relations: Vec::new(),
                harmony_constraints: Vec::new(),
                provenance: Vec::new(),
                authority: Vec::new(),
            },
            budget: lbm_sc_core::ScBudget::default(),
            effects: lbm_sc_core::ScEffectTable {
                effects: 0,
                grants: Vec::new(),
            },
            evidence_binding: lbm_sc_core::EvidenceBinding {
                ksir_hash: [0; 32],
                semantic_contract_hash: [0; 32],
                module_hash: [0; 32],
            },
        };
        assert_eq!(
            parse_inputs("3,42", &module).unwrap(),
            vec![ScValue::U64(3), ScValue::U64(42)]
        );
        assert_eq!(
            parse_inputs("[3,42]", &module).unwrap(),
            vec![ScValue::U64(3), ScValue::U64(42)]
        );
        assert!(parse_inputs("nope", &module).is_err());
        assert!(parse_inputs("[3,42,7]", &module).is_err());
        let policy = default_policy();
        assert_eq!(policy_hash(&policy), policy_hash(&policy));
    }

    #[test]
    fn typed_inputs_reject_bare_hex_and_uppercase_prefix() {
        let mut module = lbm_sc_core::ScModule {
            header: lbm_sc_core::ScHeader {
                module_name: "test".into(),
                source_hash: [0; 32],
                entry_function: 0,
            },
            type_table: Vec::new(),
            constant_pool: Vec::new(),
            functions: vec![lbm_sc_core::ScFunction {
                name: "main".into(),
                params: vec![lbm_sc_core::ScType::Bytes],
                returns: vec![],
                blocks: Vec::new(),
            }],
            contract: lbm_sc_core::SemanticContract {
                ksir_hash: [0; 32],
                semantic_type_registry: Vec::new(),
                harmony_relations: Vec::new(),
                harmony_constraints: Vec::new(),
                provenance: Vec::new(),
                authority: Vec::new(),
            },
            budget: lbm_sc_core::ScBudget::default(),
            effects: lbm_sc_core::ScEffectTable {
                effects: 0,
                grants: Vec::new(),
            },
            evidence_binding: lbm_sc_core::EvidenceBinding {
                ksir_hash: [0; 32],
                semantic_contract_hash: [0; 32],
                module_hash: [0; 32],
            },
        };
        module.header.entry_function = 1;
        assert!(parse_inputs("[\"0x0102\"]", &module).is_err());
        module.header.entry_function = 0;
        assert_eq!(
            parse_inputs("[\"0x0102\"]", &module).unwrap(),
            vec![ScValue::Bytes(vec![1, 2])]
        );
        assert!(parse_inputs("[\"0102\"]", &module).is_err());
        assert!(parse_inputs("[\"0X0102\"]", &module).is_err());
    }

    #[test]
    fn evidence_json_matches_tcb_digest_definition() {
        let ev = ExecutionEvidence {
            abi_version: 2,
            module_hash: [1u8; 32],
            policy_hash: [2u8; 32],
            verifier_version: "0.2.0",
            semantic_contract_hash: [3u8; 32],
            status: "RETURNED".to_string(),
            outputs_digest: [4u8; 32],
            emitted_count: 0,
            fuel_consumed: 12,
            memory_peak: 34,
            outputs_count: 1,
            timestamp: 0,
        };
        let parsed: serde_json::Value = serde_json::from_str(&evidence_json(&ev)).unwrap();
        assert_eq!(parsed["abi_version"], 2);
        assert_eq!(parsed["status"], "RETURNED");
        assert_eq!(parsed["semantic_contract_hash"], hex::encode([3u8; 32]));
        assert_eq!(evidence_digest(&ev).len(), 32);
    }

    #[test]
    fn inspect_command_reports_entry_signature_and_runnable_template() {
        let mut module = lbm_sc_core::ScModule {
            header: lbm_sc_core::ScHeader {
                module_name: "test.inspect".into(),
                source_hash: [0; 32],
                entry_function: 0,
            },
            type_table: Vec::new(),
            constant_pool: Vec::new(),
            functions: vec![lbm_sc_core::ScFunction {
                name: "main".into(),
                params: vec![lbm_sc_core::ScType::U64, lbm_sc_core::ScType::Bool],
                returns: vec![lbm_sc_core::ScType::U64],
                blocks: Vec::new(),
            }],
            contract: lbm_sc_core::SemanticContract {
                ksir_hash: [0; 32],
                semantic_type_registry: Vec::new(),
                harmony_relations: Vec::new(),
                harmony_constraints: Vec::new(),
                provenance: Vec::new(),
                authority: Vec::new(),
            },
            budget: lbm_sc_core::ScBudget::default(),
            effects: lbm_sc_core::ScEffectTable {
                effects: 0,
                grants: Vec::new(),
            },
            evidence_binding: lbm_sc_core::EvidenceBinding {
                ksir_hash: [0; 32],
                semantic_contract_hash: [0; 32],
                module_hash: [0; 32],
            },
        };
        module.evidence_binding = lbm_sc_core::compute_evidence_binding(&module).unwrap();
        let bytes = lbm_sc_core::encode_module(&module).unwrap();
        let path =
            std::env::temp_dir().join(format!("lbm-sc-cli-inspect-{}.lbm02sc", std::process::id()));
        fs::write(&path, &bytes).unwrap();
        let report = inspect_command(path.to_str().unwrap()).unwrap();
        let _ = fs::remove_file(&path);
        let json: serde_json::Value = serde_json::from_str(&report).unwrap();
        assert_eq!(json["entry_signature"]["name"], "main");
        assert_eq!(
            json["entry_signature"]["params"],
            serde_json::json!(["u64", "bool"])
        );
        assert_eq!(json["entry_signature"]["returns"], "u64");
        assert_eq!(json["input_template"], serde_json::json!([0, false]));
        assert_eq!(
            parse_inputs(&json["input_template"].to_string(), &module).unwrap(),
            vec![ScValue::U64(0), ScValue::Bool(false)]
        );
    }
}
