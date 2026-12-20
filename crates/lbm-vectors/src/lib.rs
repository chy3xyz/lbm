//! Golden conformance vectors for third-party LBM 0.1 implementations.
//!
//! P2-5 asks for a conformance suite and golden vectors that another
//! implementation can replay without reading this repository's Rust code.
//! This crate generates `tests/vectors/vectors.json` (`lbm-vectors/1`) from
//! committed fixtures, committed plans and the reference SDK. The file is the
//! artifact; the crate only produces, checks and replays it.
//!
//! Four vector families cover the observable contract of a module:
//!
//! * `parse` — committed `.lbm` bytes in, canonical bytes/hash/sections out.
//! * `plan` — a committed `ProgramPlan` JSON in, canonical bytes/hash out.
//! * `verify` — module + explicit policy in, `ACCEPTED`/`REJECTED` and the
//!   diagnostic codes out.
//! * `execute` — verified module + entry function + inputs + host behaviour in,
//!   terminal status, typed outputs and emitted payloads out.
//!
//! **Scope boundary:** vectors are a snapshot of the reference implementation's
//! 0.1 behaviour. They are not a specification change, not an external
//! standardisation process, and they do not replace `docs/specification/`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lbm_sdk::{
    ABI_VERSION, CapabilityGrant, DenyAllHost, EffectSet, ExecutionConfig, FunctionId, Hash256,
    IntentContract, LocalHost, ProgramPlan, Runtime, SPEC_VERSION_MAJOR, SPEC_VERSION_MINOR,
    SPEC_VERSION_PATCH, Value, VerifyPolicy, canonicalize, decode_module, example_policy,
    lower_plan, verify,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Schema identifier of the committed vector file.
pub const REPORT_SCHEMA: &str = "lbm-vectors/1";
/// Path of the committed vector file, relative to the repository root.
pub const VECTORS_PATH: &str = "tests/vectors/vectors.json";
/// Committed fixture names inspected by the `parse` family.
pub const FIXTURES: [&str; 5] = ["arithmetic", "branch", "division", "emit", "file-digest"];
/// Committed plans, as `(slug, relative path)` pairs.
pub const PLANS: [(&str, &str); 5] = [
    ("arithmetic", "examples/plans/arithmetic.plan.json"),
    (
        "sum-with-helper",
        "examples/plans/sum_with_helper.plan.json",
    ),
    ("file-digest", "examples/plans/file_digest.plan.json"),
    ("timed-digest", "examples/plans/timed_digest.plan.json"),
    ("agent-exfil", "examples/plans/agent_exfil.plan.json"),
];

/// File name the `execute/file-digest` vector reads through the host.
pub const FILE_DIGEST_PATH: &str = "example.txt";
/// Content the `execute/file-digest` vector host returns.
pub const FILE_DIGEST_CONTENT: &[u8] = b"hello lbm world";
/// Payload emitted by the `execute/emit` vector.
pub const EMIT_PAYLOAD: &[u8] = b"hello lbm";

/// Errors raised while generating, checking or replaying vectors.
#[derive(Debug, Error)]
pub enum VectorError {
    /// A required file could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// Path that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// A file could not be written.
    #[error("cannot write {path}: {source}")]
    Write {
        /// Path that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// JSON parsing or serialization failed.
    #[error("invalid JSON in {path}: {detail}")]
    Json {
        /// Path or identifier of the JSON document.
        path: String,
        /// Parser or serializer detail.
        detail: String,
    },
    /// The reference SDK failed while producing a vector.
    #[error("vector {id}: {detail}")]
    Sdk {
        /// Vector identifier.
        id: String,
        /// Failure detail.
        detail: String,
    },
    /// A regenerated or replayed vector disagreed with its recorded value.
    #[error("vector {id}: {detail}")]
    Mismatch {
        /// Vector identifier.
        id: String,
        /// What disagreed.
        detail: String,
    },
    /// A vector document was structurally invalid.
    #[error("vector schema: {detail}")]
    Schema {
        /// What is missing or malformed.
        detail: String,
    },
}

/// A recorded vector document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorDocument {
    /// Schema identifier; must equal [`REPORT_SCHEMA`].
    pub schema: String,
    /// Module format version the vectors target.
    pub format_version: String,
    /// Module ABI version the vectors target.
    pub abi_version: u16,
    /// Tool that generated the document.
    pub generator: String,
    /// Number of vectors per family.
    pub counts: BTreeMap<String, usize>,
    /// SHA-256 of the compact JSON encoding of `vectors`.
    pub digest: String,
    /// Vectors in generation order.
    pub vectors: Vec<Vector>,
}

/// One golden vector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vector {
    /// Stable identifier, `family/name`.
    pub id: String,
    /// Vector family: `parse`, `plan`, `verify` or `execute`.
    pub family: String,
    /// Human-readable description.
    pub description: String,
    /// Family-specific input.
    pub input: serde_json::Value,
    /// Verification policy, for `verify` and `execute` vectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<serde_json::Value>,
    /// Family-specific expected result.
    pub expect: serde_json::Value,
}

/// Result of comparing the committed vector file with a fresh generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckReport {
    /// Committed file path, relative to the repository root.
    pub path: String,
    /// True when the committed file is byte-identical to a fresh generation.
    pub matches: bool,
    /// Digest recorded in the committed file.
    pub committed_digest: String,
    /// Digest of the freshly generated document.
    pub regenerated_digest: String,
    /// Number of vectors in the fresh generation.
    pub vectors: usize,
}

/// Summary of replaying every vector from the document alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplaySummary {
    /// Vectors replayed.
    pub vectors: usize,
    /// Modules reconstructed from `parse` and `plan` vectors.
    pub modules: usize,
    /// `verify` vectors replayed.
    pub verify_checks: usize,
    /// `execute` vectors replayed.
    pub execute_checks: usize,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn format_version() -> String {
    format!("{SPEC_VERSION_MAJOR}.{SPEC_VERSION_MINOR}.{SPEC_VERSION_PATCH}")
}

fn vector_intent() -> IntentContract {
    IntentContract {
        intent_id: "intent.lbm.golden-vectors".into(),
        goal: "canonical golden vector for third-party conformance".into(),
        input_contract: "per plan".into(),
        output_contract: "per plan".into(),
        policy_hash: None,
    }
}

fn sdk_error(id: &str, detail: impl ToString) -> VectorError {
    VectorError::Sdk {
        id: id.to_string(),
        detail: detail.to_string(),
    }
}

fn mismatch(id: &str, detail: impl Into<String>) -> VectorError {
    VectorError::Mismatch {
        id: id.to_string(),
        detail: detail.into(),
    }
}

// ---------------------------------------------------------------------------
// JSON value and policy helpers (the executable schema)
// ---------------------------------------------------------------------------

/// Render a runtime [`Value`] using the CLI's typed JSON shape.
///
/// `unit` → `null`, `u64` → decimal string, `bytes` → `{length, hex}`,
/// `hash256` → lower-case hex string.
pub fn value_to_json(value: &Value) -> serde_json::Value {
    match value {
        Value::Unit => serde_json::json!({"type": "unit", "value": null}),
        Value::Bool(inner) => serde_json::json!({"type": "bool", "value": inner}),
        Value::U64(inner) => serde_json::json!({"type": "u64", "value": inner.to_string()}),
        Value::Bytes(bytes) => serde_json::json!({
            "type": "bytes",
            "length": bytes.len(),
            "hex": hex::encode(bytes),
        }),
        Value::Hash256(hash) => {
            serde_json::json!({"type": "hash256", "value": hash.to_string()})
        }
    }
}

/// Parse a typed JSON value produced by [`value_to_json`].
pub fn json_to_value(value: &serde_json::Value) -> Result<Value, String> {
    let kind = value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "value object is missing string field `type`".to_string())?;
    match kind {
        "unit" => Ok(Value::Unit),
        "bool" => value
            .get("value")
            .and_then(serde_json::Value::as_bool)
            .map(Value::Bool)
            .ok_or_else(|| "bool value must carry a JSON boolean in `value`".to_string()),
        "u64" => {
            let raw = value
                .get("value")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "u64 value must carry a decimal string in `value`".to_string())?;
            let parsed = raw
                .parse::<u64>()
                .map_err(|error| format!("invalid u64 value {raw:?}: {error}"))?;
            Ok(Value::U64(parsed))
        }
        "bytes" => {
            let raw = value
                .get("hex")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "bytes value must carry hex in `hex`".to_string())?;
            let bytes = hex::decode(raw).map_err(|error| format!("invalid bytes hex: {error}"))?;
            if let Some(length) = value.get("length").and_then(serde_json::Value::as_u64) {
                if length as usize != bytes.len() {
                    return Err(format!(
                        "bytes length field {length} does not match {} decoded bytes",
                        bytes.len()
                    ));
                }
            }
            Ok(Value::Bytes(bytes))
        }
        "hash256" => {
            let raw = value
                .get("value")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| "hash256 value must carry hex in `value`".to_string())?;
            Hash256::from_hex(raw)
                .map(Value::Hash256)
                .ok_or_else(|| format!("invalid hash256 value {raw:?}"))
        }
        other => Err(format!("unknown value type {other:?}")),
    }
}

const EFFECT_NAMES: [(&str, EffectSet); 9] = [
    ("FS_READ", EffectSet::FS_READ),
    ("FS_WRITE", EffectSet::FS_WRITE),
    ("NET_CONNECT", EffectSet::NET_CONNECT),
    ("NET_SEND", EffectSet::NET_SEND),
    ("CLOCK_READ", EffectSet::CLOCK_READ),
    ("RANDOM_READ", EffectSet::RANDOM_READ),
    ("PROCESS_SPAWN", EffectSet::PROCESS_SPAWN),
    ("CRYPTO_SIGN", EffectSet::CRYPTO_SIGN),
    ("STATE_MUTATE", EffectSet::STATE_MUTATE),
];

fn grant_to_json(grant: &CapabilityGrant) -> serde_json::Value {
    serde_json::json!({
        "capability_id": grant.capability_id,
        "resource_id": grant.resource_id,
        "operation": grant.operation,
        "scope": grant.scope,
        "quota": grant.quota,
        "expiry": grant.expiry,
        "delegation_policy": grant.delegation_policy,
        "revocation_id": grant.revocation_id,
    })
}

/// Render a [`VerifyPolicy`] as the JSON object embedded in vectors.
pub fn policy_to_json(policy: &VerifyPolicy) -> serde_json::Value {
    serde_json::json!({
        "allowed_effects": policy.allowed_effects.names(),
        "allowed_capabilities": policy
            .allowed_capabilities
            .iter()
            .map(grant_to_json)
            .collect::<Vec<_>>(),
        "max_fuel": policy.max_fuel,
        "max_memory": policy.max_memory,
    })
}

/// Parse the vector JSON representation of a [`VerifyPolicy`].
pub fn policy_from_json(value: &serde_json::Value) -> Result<VerifyPolicy, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "policy must be a JSON object".to_string())?;
    let effects = object
        .get("allowed_effects")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "policy is missing array `allowed_effects`".to_string())?;
    let mut allowed_effects = EffectSet::PURE;
    for name in effects {
        let name = name
            .as_str()
            .ok_or_else(|| "allowed_effects entries must be strings".to_string())?;
        if name == "PURE" {
            continue;
        }
        let (_, effect) = EFFECT_NAMES
            .iter()
            .find(|(candidate, _)| *candidate == name)
            .ok_or_else(|| format!("unknown effect name {name:?}"))?;
        allowed_effects.insert(*effect);
    }
    let capabilities = match object.get("allowed_capabilities") {
        Some(value) => value
            .as_array()
            .ok_or_else(|| "allowed_capabilities must be an array".to_string())?
            .iter()
            .map(|grant| {
                let text = |key: &str| -> Result<String, String> {
                    grant
                        .get(key)
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string)
                        .ok_or_else(|| format!("capability grant is missing string `{key}`"))
                };
                let number = |key: &str| -> Result<u64, String> {
                    grant
                        .get(key)
                        .and_then(serde_json::Value::as_u64)
                        .ok_or_else(|| format!("capability grant is missing integer `{key}`"))
                };
                let delegation = grant
                    .get("delegation_policy")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| {
                        "capability grant is missing integer `delegation_policy`".to_string()
                    })?;
                let delegation_policy = u8::try_from(delegation)
                    .map_err(|_| "delegation_policy is out of range".to_string())?;
                Ok(CapabilityGrant {
                    capability_id: text("capability_id")?,
                    resource_id: text("resource_id")?,
                    operation: text("operation")?,
                    scope: text("scope")?,
                    quota: number("quota")?,
                    expiry: number("expiry")?,
                    delegation_policy,
                    revocation_id: text("revocation_id")?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?,
        None => Vec::new(),
    };
    let max_fuel = object
        .get("max_fuel")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "policy is missing integer `max_fuel`".to_string())?;
    let max_memory = object
        .get("max_memory")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| "policy is missing integer `max_memory`".to_string())?;
    Ok(VerifyPolicy {
        allowed_effects,
        allowed_capabilities: capabilities,
        max_fuel,
        max_memory,
    })
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

fn section_list(canonical: &lbm_sdk::CanonicalModule) -> Vec<serde_json::Value> {
    canonical
        .present_sections()
        .iter()
        .map(|section| serde_json::json!({"name": section.name(), "code": section.code()}))
        .collect()
}

fn function_names(module: &lbm_sdk::Module) -> Vec<serde_json::Value> {
    module
        .functions
        .iter()
        .map(|function| serde_json::json!(function.name_id))
        .collect()
}

fn build_parse_vector(root: &Path, name: &str) -> Result<Vector, VectorError> {
    let id = format!("parse/{name}");
    let path = root.join("tests/fixtures").join(format!("{name}.lbm"));
    let bytes = fs::read(&path).map_err(|source| VectorError::Read {
        path: path.clone(),
        source,
    })?;
    let canonical = decode_module(&bytes).map_err(|error| sdk_error(&id, error))?;
    if canonical.bytes() != bytes.as_slice() {
        return Err(mismatch(
            &id,
            "committed fixture bytes are not already canonical",
        ));
    }
    Ok(Vector {
        id,
        family: "parse".into(),
        description: format!(
            "canonical fixture {name}: input bytes re-encode identically and hash to module_hash"
        ),
        input: serde_json::json!({"bytes_hex": hex::encode(&bytes)}),
        policy: None,
        expect: serde_json::json!({
            "bytes_hex": hex::encode(canonical.bytes()),
            "module_hash": canonical.module_hash().to_string(),
            "functions": function_names(canonical.module()),
            "sections": section_list(&canonical),
        }),
    })
}

fn build_plan_vector(
    root: &Path,
    slug: &str,
    relative: &str,
) -> Result<(Vector, Vec<u8>), VectorError> {
    let id = format!("plan/{slug}");
    let path = root.join(relative);
    let text = fs::read_to_string(&path).map_err(|source| VectorError::Read {
        path: path.clone(),
        source,
    })?;
    let plan_json: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| VectorError::Json {
            path: relative.to_string(),
            detail: error.to_string(),
        })?;
    let plan = ProgramPlan::from_json(&text).map_err(|error| sdk_error(&id, error))?;
    let module = lower_plan(&plan, &vector_intent()).map_err(|error| sdk_error(&id, error))?;
    let canonical = canonicalize(module).map_err(|error| sdk_error(&id, error))?;
    let bytes = canonical.bytes().to_vec();
    let vector = Vector {
        id: id.clone(),
        family: "plan".into(),
        description: format!(
            "committed plan {relative} lowered with the reference generator policy and canonicalized"
        ),
        input: serde_json::json!({"plan": plan_json}),
        policy: None,
        expect: serde_json::json!({
            "bytes_hex": hex::encode(&bytes),
            "module_hash": canonical.module_hash().to_string(),
            "functions": function_names(canonical.module()),
        }),
    };
    Ok((vector, bytes))
}

struct VerifyCase {
    id: &'static str,
    module_ref: &'static str,
    policy: VerifyPolicy,
    expect_accepted: bool,
    description: &'static str,
}

fn build_verify_vector(
    case: &VerifyCase,
    modules: &BTreeMap<String, Vec<u8>>,
) -> Result<Vector, VectorError> {
    let bytes = modules
        .get(case.module_ref)
        .ok_or_else(|| mismatch(case.id, format!("unknown module_ref {}", case.module_ref)))?;
    let canonical = decode_module(bytes).map_err(|error| sdk_error(case.id, error))?;
    let policy_hash = case.policy.hash().to_string();
    let expect = match verify(&canonical, &case.policy) {
        Ok(verified) => {
            if !case.expect_accepted {
                return Err(mismatch(
                    case.id,
                    format!(
                        "expected rejection but verification accepted ({})",
                        verified.report()
                    ),
                ));
            }
            serde_json::json!({
                "verdict": "ACCEPTED",
                "module_hash": canonical.module_hash().to_string(),
                "policy_hash": policy_hash,
            })
        }
        Err(error) => {
            if case.expect_accepted {
                return Err(mismatch(
                    case.id,
                    format!(
                        "expected acceptance but verification failed: {}",
                        error.report
                    ),
                ));
            }
            let codes: Vec<String> = error
                .report
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code.as_str().to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            if codes.is_empty() {
                return Err(mismatch(
                    case.id,
                    "rejection report carries no diagnostic code",
                ));
            }
            serde_json::json!({
                "verdict": "REJECTED",
                "module_hash": canonical.module_hash().to_string(),
                "policy_hash": policy_hash,
                "diagnostic_codes": codes,
            })
        }
    };
    Ok(Vector {
        id: case.id.to_string(),
        family: "verify".into(),
        description: case.description.to_string(),
        input: serde_json::json!({"module_ref": case.module_ref}),
        policy: Some(policy_to_json(&case.policy)),
        expect,
    })
}

#[derive(Clone, Debug)]
enum HostKind {
    DenyAll,
    Local,
    LocalFile { path: String, content_hex: String },
}

impl HostKind {
    fn to_json(&self) -> serde_json::Value {
        match self {
            Self::DenyAll => serde_json::json!({"kind": "deny_all"}),
            Self::Local => serde_json::json!({"kind": "local"}),
            Self::LocalFile { path, content_hex } => serde_json::json!({
                "kind": "local_file",
                "path": path,
                "content_hex": content_hex,
            }),
        }
    }

    fn from_json(value: &serde_json::Value) -> Result<Self, String> {
        let kind = value
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| "host object is missing string `kind`".to_string())?;
        match kind {
            "deny_all" => Ok(Self::DenyAll),
            "local" => Ok(Self::Local),
            "local_file" => {
                let path = value
                    .get("path")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| "local_file host is missing string `path`".to_string())?;
                let content_hex = value
                    .get("content_hex")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| "local_file host is missing string `content_hex`".to_string())?;
                Ok(Self::LocalFile {
                    path: path.to_string(),
                    content_hex: content_hex.to_string(),
                })
            }
            other => Err(format!("unknown host kind {other:?}")),
        }
    }
}

struct ExecuteCase {
    id: &'static str,
    module_ref: &'static str,
    function: Option<&'static str>,
    inputs: Vec<Value>,
    host: HostKind,
    policy: VerifyPolicy,
    description: &'static str,
    must_status: Option<&'static str>,
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> Result<PathBuf, VectorError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "lbm-vectors-{tag}-{}-{nanos}-{counter}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).map_err(|source| VectorError::Write {
        path: dir.clone(),
        source,
    })?;
    Ok(dir)
}

struct ExecutedRun {
    status: String,
    outputs: Vec<Value>,
    emitted: Vec<Vec<u8>>,
}

fn execute_module(
    id: &str,
    bytes: &[u8],
    policy: &VerifyPolicy,
    function: Option<&str>,
    inputs: &[Value],
    host_kind: &HostKind,
) -> Result<ExecutedRun, VectorError> {
    let canonical = decode_module(bytes).map_err(|error| sdk_error(id, error))?;
    let verified = verify(&canonical, policy).map_err(|error| sdk_error(id, error.report))?;
    let function_id = match function {
        Some(name) => Some(
            canonical
                .module()
                .functions
                .iter()
                .find(|candidate| candidate.name_id == name)
                .map(|candidate| FunctionId(candidate.id.0))
                .ok_or_else(|| mismatch(id, format!("function {name:?} not found")))?,
        ),
        None => None,
    };
    let runtime = Runtime::new(ExecutionConfig::default()).bind_policy(policy);
    let outcome = match host_kind {
        HostKind::DenyAll => {
            let mut host = DenyAllHost;
            match function_id {
                Some(function) => runtime.run_function(&verified, function, inputs, &mut host),
                None => runtime.run_with_inputs(&verified, inputs, &mut host),
            }
            .map_err(|error| sdk_error(id, error))?
        }
        HostKind::Local | HostKind::LocalFile { .. } => {
            let dir = temp_dir("host")?;
            if let HostKind::LocalFile { path, content_hex } = host_kind {
                let content = hex::decode(content_hex)
                    .map_err(|error| mismatch(id, format!("invalid host content hex: {error}")))?;
                let target = dir.join(path);
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent).map_err(|source| VectorError::Write {
                        path: parent.to_path_buf(),
                        source,
                    })?;
                }
                fs::write(&target, content).map_err(|source| VectorError::Write {
                    path: target.clone(),
                    source,
                })?;
            }
            let mut host = LocalHost::new(&dir);
            let outcome = match function_id {
                Some(function) => runtime.run_function(&verified, function, inputs, &mut host),
                None => runtime.run_with_inputs(&verified, inputs, &mut host),
            }
            .map_err(|error| sdk_error(id, error));
            let _ = fs::remove_dir_all(&dir);
            outcome?
        }
    };
    Ok(ExecutedRun {
        status: outcome.result.status.label(),
        outputs: outcome.result.outputs,
        emitted: outcome.result.emitted,
    })
}

fn build_execute_vector(
    case: &ExecuteCase,
    modules: &BTreeMap<String, Vec<u8>>,
) -> Result<Vector, VectorError> {
    let bytes = modules
        .get(case.module_ref)
        .ok_or_else(|| mismatch(case.id, format!("unknown module_ref {}", case.module_ref)))?;
    let run = execute_module(
        case.id,
        bytes,
        &case.policy,
        case.function,
        &case.inputs,
        &case.host,
    )?;
    if let Some(expected) = case.must_status {
        if run.status != expected {
            return Err(mismatch(
                case.id,
                format!("expected status {expected}, got {}", run.status),
            ));
        }
    }
    let mut input = serde_json::json!({
        "module_ref": case.module_ref,
        "inputs": case.inputs.iter().map(value_to_json).collect::<Vec<_>>(),
        "host": case.host.to_json(),
    });
    if let Some(function) = case.function {
        input["entry_function"] = serde_json::json!(function);
    }
    Ok(Vector {
        id: case.id.to_string(),
        family: "execute".into(),
        description: case.description.to_string(),
        input,
        policy: Some(policy_to_json(&case.policy)),
        expect: serde_json::json!({
            "status": run.status,
            "outputs": run.outputs.iter().map(value_to_json).collect::<Vec<_>>(),
            "emitted_hex": run.emitted.iter().map(hex::encode).collect::<Vec<_>>(),
            "policy_hash": case.policy.hash().to_string(),
        }),
    })
}

fn verify_cases() -> Vec<VerifyCase> {
    let default_policy = VerifyPolicy::default();
    let low_fuel = VerifyPolicy {
        max_fuel: 1,
        ..VerifyPolicy::default()
    };
    vec![
        VerifyCase {
            id: "verify/arithmetic-accepted",
            module_ref: "parse/arithmetic",
            policy: example_policy("arithmetic"),
            expect_accepted: true,
            description: "pure arithmetic module is accepted under its example policy",
        },
        VerifyCase {
            id: "verify/branch-accepted",
            module_ref: "parse/branch",
            policy: example_policy("branch"),
            expect_accepted: true,
            description: "pure branch module is accepted under its example policy",
        },
        VerifyCase {
            id: "verify/division-accepted",
            module_ref: "parse/division",
            policy: example_policy("division"),
            expect_accepted: true,
            description: "pure division module is accepted under its example policy",
        },
        VerifyCase {
            id: "verify/emit-accepted",
            module_ref: "parse/emit",
            policy: example_policy("emit"),
            expect_accepted: true,
            description: "emit module is accepted when the policy grants OUTPUT_EMIT",
        },
        VerifyCase {
            id: "verify/file-digest-accepted",
            module_ref: "parse/file-digest",
            policy: example_policy("file-digest"),
            expect_accepted: true,
            description: "file-digest module is accepted when the policy allows FS_READ and FILE_READ",
        },
        VerifyCase {
            id: "verify/emit-default-policy-rejected",
            module_ref: "parse/emit",
            policy: default_policy.clone(),
            expect_accepted: false,
            description: "emit module is rejected under the default pure policy (CAPABILITY_NOT_ALLOWED)",
        },
        VerifyCase {
            id: "verify/file-digest-default-policy-rejected",
            module_ref: "parse/file-digest",
            policy: default_policy,
            expect_accepted: false,
            description: "file-digest module is rejected under the default pure policy (EFFECT_NOT_ALLOWED)",
        },
        VerifyCase {
            id: "verify/arithmetic-low-fuel-rejected",
            module_ref: "parse/arithmetic",
            policy: low_fuel,
            expect_accepted: false,
            description: "arithmetic module is rejected when policy max_fuel is below its declared budget",
        },
    ]
}

fn execute_cases() -> Vec<ExecuteCase> {
    let default_policy = VerifyPolicy::default();
    vec![
        ExecuteCase {
            id: "execute/arithmetic",
            module_ref: "parse/arithmetic",
            function: None,
            inputs: Vec::new(),
            host: HostKind::DenyAll,
            policy: example_policy("arithmetic"),
            description: "arithmetic entry returns 1024 * 2048 as one u64",
            must_status: Some("RETURNED"),
        },
        ExecuteCase {
            id: "execute/branch-low",
            module_ref: "parse/branch",
            function: None,
            inputs: vec![Value::U64(4)],
            host: HostKind::DenyAll,
            policy: example_policy("branch"),
            description: "branch below the threshold doubles the input",
            must_status: Some("RETURNED"),
        },
        ExecuteCase {
            id: "execute/branch-high",
            module_ref: "parse/branch",
            function: None,
            inputs: vec![Value::U64(12)],
            host: HostKind::DenyAll,
            policy: example_policy("branch"),
            description: "branch above the threshold adds one to the input",
            must_status: Some("RETURNED"),
        },
        ExecuteCase {
            id: "execute/division-ok",
            module_ref: "parse/division",
            function: None,
            inputs: vec![Value::U64(10), Value::U64(2)],
            host: HostKind::DenyAll,
            policy: example_policy("division"),
            description: "division of 10 by 2 returns 5",
            must_status: Some("RETURNED"),
        },
        ExecuteCase {
            id: "execute/division-by-zero",
            module_ref: "parse/division",
            function: None,
            inputs: vec![Value::U64(10), Value::U64(0)],
            host: HostKind::DenyAll,
            policy: example_policy("division"),
            description: "division by zero traps with trap code 2 instead of aborting",
            must_status: Some("TRAPPED(2)"),
        },
        ExecuteCase {
            id: "execute/sum-to-5",
            module_ref: "plan/sum-with-helper",
            function: Some("sum_to"),
            inputs: vec![Value::U64(5)],
            host: HostKind::DenyAll,
            policy: default_policy.clone(),
            description: "plan sum_with_helper function sum_to(5) returns 15",
            must_status: Some("RETURNED"),
        },
        ExecuteCase {
            id: "execute/emit",
            module_ref: "parse/emit",
            function: None,
            inputs: Vec::new(),
            host: HostKind::Local,
            policy: example_policy("emit"),
            description: "emit module writes hello lbm and returns the SHA-256 of the empty capability reply",
            must_status: Some("RETURNED"),
        },
        ExecuteCase {
            id: "execute/file-digest",
            module_ref: "parse/file-digest",
            function: None,
            inputs: Vec::new(),
            host: HostKind::LocalFile {
                path: FILE_DIGEST_PATH.to_string(),
                content_hex: hex::encode(FILE_DIGEST_CONTENT),
            },
            policy: example_policy("file-digest"),
            description: "file-digest module hashes the fixed host file content with SHA-256",
            must_status: Some("RETURNED"),
        },
    ]
}

/// Generate the full golden-vector document from the repository at `root`.
pub fn generate(root: &Path) -> Result<VectorDocument, VectorError> {
    let mut vectors = Vec::new();
    let mut modules: BTreeMap<String, Vec<u8>> = BTreeMap::new();

    for name in FIXTURES {
        let vector = build_parse_vector(root, name)?;
        let bytes = hex::decode(
            vector
                .expect
                .get("bytes_hex")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| mismatch(&vector.id, "missing expect.bytes_hex"))?,
        )
        .map_err(|error| mismatch(&vector.id, format!("invalid bytes_hex: {error}")))?;
        modules.insert(vector.id.clone(), bytes);
        vectors.push(vector);
    }

    for (slug, relative) in PLANS {
        let (vector, bytes) = build_plan_vector(root, slug, relative)?;
        modules.insert(vector.id.clone(), bytes);
        vectors.push(vector);
    }

    for case in verify_cases() {
        vectors.push(build_verify_vector(&case, &modules)?);
    }

    for case in execute_cases() {
        vectors.push(build_execute_vector(&case, &modules)?);
    }

    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for vector in &vectors {
        *counts.entry(vector.family.clone()).or_insert(0) += 1;
    }
    let digest = vectors_digest(&vectors)?;
    Ok(VectorDocument {
        schema: REPORT_SCHEMA.to_string(),
        format_version: format_version(),
        abi_version: ABI_VERSION,
        generator: "lbm-vectors".to_string(),
        counts,
        digest,
        vectors,
    })
}

/// SHA-256 of the compact JSON encoding of `vectors`, as recorded in
/// [`VectorDocument::digest`]. Exposed so consumers can verify the digest.
pub fn vectors_digest(vectors: &[Vector]) -> Result<String, VectorError> {
    let compact = serde_json::to_string(vectors).map_err(|error| VectorError::Json {
        path: "vectors".to_string(),
        detail: error.to_string(),
    })?;
    Ok(sha256_hex(compact.as_bytes()))
}

/// Render a vector document as pretty JSON with a trailing newline.
pub fn render(document: &VectorDocument) -> Result<String, VectorError> {
    let mut text = serde_json::to_string_pretty(document).map_err(|error| VectorError::Json {
        path: VECTORS_PATH.to_string(),
        detail: error.to_string(),
    })?;
    text.push('\n');
    Ok(text)
}

/// Generate the vectors and write them to `tests/vectors/vectors.json` under `root`.
pub fn write(root: &Path) -> Result<(VectorDocument, PathBuf), VectorError> {
    let document = generate(root)?;
    let text = render(&document)?;
    let path = root.join(VECTORS_PATH);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| VectorError::Write {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(&path, text).map_err(|source| VectorError::Write {
        path: path.clone(),
        source,
    })?;
    Ok((document, path))
}

/// Compare the committed vector file under `root` with a fresh generation.
pub fn check(root: &Path) -> Result<CheckReport, VectorError> {
    let path = root.join(VECTORS_PATH);
    let text = fs::read_to_string(&path).map_err(|source| VectorError::Read {
        path: path.clone(),
        source,
    })?;
    let committed: VectorDocument =
        serde_json::from_str(&text).map_err(|error| VectorError::Json {
            path: VECTORS_PATH.to_string(),
            detail: error.to_string(),
        })?;
    let regenerated = generate(root)?;
    let matches = render(&committed)? == render(&regenerated)?;
    Ok(CheckReport {
        path: VECTORS_PATH.to_string(),
        matches,
        committed_digest: committed.digest,
        regenerated_digest: regenerated.digest,
        vectors: regenerated.vectors.len(),
    })
}

// ---------------------------------------------------------------------------
// Replay from the document alone
// ---------------------------------------------------------------------------

fn string_field<'a>(
    object: &'a serde_json::Value,
    key: &str,
    id: &str,
) -> Result<&'a str, VectorError> {
    object
        .get(key)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| VectorError::Schema {
            detail: format!("vector {id}: missing string field `{key}`"),
        })
}

/// Replay every vector using only the document (no repository files besides
/// the document itself), reconstructing modules from `parse`/`plan` vectors.
pub fn replay(document: &VectorDocument) -> Result<ReplaySummary, VectorError> {
    if document.schema != REPORT_SCHEMA {
        return Err(VectorError::Schema {
            detail: format!("unexpected schema {:?}", document.schema),
        });
    }
    if document.format_version != format_version() || document.abi_version != ABI_VERSION {
        return Err(VectorError::Schema {
            detail: format!(
                "document targets format {} / ABI {}, reference is {} / {}",
                document.format_version,
                document.abi_version,
                format_version(),
                ABI_VERSION
            ),
        });
    }

    let recomputed = vectors_digest(&document.vectors)?;
    if recomputed != document.digest {
        return Err(mismatch(
            "document",
            format!(
                "digest {} does not match the recomputed {}",
                document.digest, recomputed
            ),
        ));
    }

    let mut modules: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for vector in &document.vectors {
        match vector.family.as_str() {
            "parse" => {
                let input_hex = string_field(&vector.input, "bytes_hex", &vector.id)?;
                let bytes = hex::decode(input_hex).map_err(|error| {
                    mismatch(&vector.id, format!("invalid input bytes_hex: {error}"))
                })?;
                let canonical =
                    decode_module(&bytes).map_err(|error| sdk_error(&vector.id, error))?;
                let expect_hex = string_field(&vector.expect, "bytes_hex", &vector.id)?;
                if hex::encode(canonical.bytes()) != expect_hex {
                    return Err(mismatch(
                        &vector.id,
                        "canonical bytes differ from expect.bytes_hex",
                    ));
                }
                let expect_hash = string_field(&vector.expect, "module_hash", &vector.id)?;
                if canonical.module_hash().to_string() != expect_hash {
                    return Err(mismatch(
                        &vector.id,
                        "module_hash differs from expect.module_hash",
                    ));
                }
                modules.insert(vector.id.clone(), bytes);
            }
            "plan" => {
                let plan_value = vector
                    .input
                    .get("plan")
                    .ok_or_else(|| VectorError::Schema {
                        detail: format!("vector {}: missing input.plan", vector.id),
                    })?;
                let plan_text =
                    serde_json::to_string(plan_value).map_err(|error| VectorError::Json {
                        path: vector.id.clone(),
                        detail: error.to_string(),
                    })?;
                let plan = ProgramPlan::from_json(&plan_text)
                    .map_err(|error| sdk_error(&vector.id, error))?;
                let module = lower_plan(&plan, &vector_intent())
                    .map_err(|error| sdk_error(&vector.id, error))?;
                let canonical =
                    canonicalize(module).map_err(|error| sdk_error(&vector.id, error))?;
                let expect_hex = string_field(&vector.expect, "bytes_hex", &vector.id)?;
                if hex::encode(canonical.bytes()) != expect_hex {
                    return Err(mismatch(
                        &vector.id,
                        "canonical bytes differ from expect.bytes_hex",
                    ));
                }
                let expect_hash = string_field(&vector.expect, "module_hash", &vector.id)?;
                if canonical.module_hash().to_string() != expect_hash {
                    return Err(mismatch(
                        &vector.id,
                        "module_hash differs from expect.module_hash",
                    ));
                }
                modules.insert(vector.id.clone(), canonical.bytes().to_vec());
            }
            _ => {}
        }
    }

    let mut verify_checks = 0usize;
    let mut execute_checks = 0usize;
    for vector in &document.vectors {
        match vector.family.as_str() {
            "verify" => {
                replay_verify(vector, &modules)?;
                verify_checks += 1;
            }
            "execute" => {
                replay_execute(vector, &modules)?;
                execute_checks += 1;
            }
            "parse" | "plan" => {}
            other => {
                return Err(VectorError::Schema {
                    detail: format!("vector {}: unknown family {other:?}", vector.id),
                });
            }
        }
    }

    Ok(ReplaySummary {
        vectors: document.vectors.len(),
        modules: modules.len(),
        verify_checks,
        execute_checks,
    })
}

fn replay_verify(vector: &Vector, modules: &BTreeMap<String, Vec<u8>>) -> Result<(), VectorError> {
    let module_ref = string_field(&vector.input, "module_ref", &vector.id)?;
    let bytes = modules
        .get(module_ref)
        .ok_or_else(|| mismatch(&vector.id, format!("unknown module_ref {module_ref}")))?;
    let policy_value = vector.policy.as_ref().ok_or_else(|| VectorError::Schema {
        detail: format!("vector {}: missing policy", vector.id),
    })?;
    let policy = policy_from_json(policy_value).map_err(|detail| VectorError::Schema {
        detail: format!("vector {}: {detail}", vector.id),
    })?;
    let expect_policy_hash = string_field(&vector.expect, "policy_hash", &vector.id)?;
    if policy.hash().to_string() != expect_policy_hash {
        return Err(mismatch(
            &vector.id,
            "policy_hash differs from expect.policy_hash",
        ));
    }
    let canonical = decode_module(bytes).map_err(|error| sdk_error(&vector.id, error))?;
    let expect_hash = string_field(&vector.expect, "module_hash", &vector.id)?;
    if canonical.module_hash().to_string() != expect_hash {
        return Err(mismatch(
            &vector.id,
            "module_hash differs from expect.module_hash",
        ));
    }
    let verdict = string_field(&vector.expect, "verdict", &vector.id)?;
    match (verdict, verify(&canonical, &policy)) {
        ("ACCEPTED", Ok(_)) => Ok(()),
        ("ACCEPTED", Err(error)) => Err(mismatch(
            &vector.id,
            format!("expected ACCEPTED, got REJECTED: {}", error.report),
        )),
        ("REJECTED", Ok(_)) => Err(mismatch(&vector.id, "expected REJECTED, got ACCEPTED")),
        ("REJECTED", Err(error)) => {
            let actual: Vec<String> = error
                .report
                .diagnostics
                .iter()
                .map(|diagnostic| diagnostic.code.as_str().to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let codes = vector
                .expect
                .get("diagnostic_codes")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| VectorError::Schema {
                    detail: format!(
                        "vector {}: rejected vector is missing diagnostic_codes",
                        vector.id
                    ),
                })?;
            let mut expected = Vec::with_capacity(codes.len());
            for code in codes {
                let text = code.as_str().ok_or_else(|| VectorError::Schema {
                    detail: format!("vector {}: diagnostic code is not a string", vector.id),
                })?;
                expected.push(text.to_string());
            }
            expected.sort();
            expected.dedup();
            if actual != expected {
                return Err(mismatch(
                    &vector.id,
                    format!("diagnostic codes {actual:?} differ from {expected:?}"),
                ));
            }
            Ok(())
        }
        (other, _) => Err(mismatch(&vector.id, format!("unknown verdict {other:?}"))),
    }
}

fn replay_execute(vector: &Vector, modules: &BTreeMap<String, Vec<u8>>) -> Result<(), VectorError> {
    let module_ref = string_field(&vector.input, "module_ref", &vector.id)?;
    let bytes = modules
        .get(module_ref)
        .ok_or_else(|| mismatch(&vector.id, format!("unknown module_ref {module_ref}")))?;
    let policy_value = vector.policy.as_ref().ok_or_else(|| VectorError::Schema {
        detail: format!("vector {}: missing policy", vector.id),
    })?;
    let policy = policy_from_json(policy_value).map_err(|detail| VectorError::Schema {
        detail: format!("vector {}: {detail}", vector.id),
    })?;
    let expect_policy_hash = string_field(&vector.expect, "policy_hash", &vector.id)?;
    if policy.hash().to_string() != expect_policy_hash {
        return Err(mismatch(
            &vector.id,
            "policy_hash differs from expect.policy_hash",
        ));
    }
    let function = vector
        .input
        .get("entry_function")
        .and_then(serde_json::Value::as_str);
    let inputs_value = vector
        .input
        .get("inputs")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| VectorError::Schema {
            detail: format!("vector {}: missing array inputs", vector.id),
        })?;
    let mut inputs = Vec::with_capacity(inputs_value.len());
    for entry in inputs_value {
        inputs.push(json_to_value(entry).map_err(|detail| VectorError::Schema {
            detail: format!("vector {}: {detail}", vector.id),
        })?);
    }
    let host_value = vector
        .input
        .get("host")
        .ok_or_else(|| VectorError::Schema {
            detail: format!("vector {}: missing host", vector.id),
        })?;
    let host = HostKind::from_json(host_value).map_err(|detail| VectorError::Schema {
        detail: format!("vector {}: {detail}", vector.id),
    })?;
    let run = execute_module(&vector.id, bytes, &policy, function, &inputs, &host)?;
    let expect_status = string_field(&vector.expect, "status", &vector.id)?;
    if run.status != expect_status {
        return Err(mismatch(
            &vector.id,
            format!("status {} differs from {expect_status}", run.status),
        ));
    }
    let actual_outputs: Vec<serde_json::Value> = run.outputs.iter().map(value_to_json).collect();
    let expected_outputs = vector
        .expect
        .get("outputs")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| VectorError::Schema {
            detail: format!("vector {}: missing array expect.outputs", vector.id),
        })?;
    if actual_outputs != *expected_outputs {
        return Err(mismatch(&vector.id, "outputs differ from expect.outputs"));
    }
    let actual_emitted: Vec<String> = run.emitted.iter().map(hex::encode).collect();
    let emitted_entries = vector
        .expect
        .get("emitted_hex")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| VectorError::Schema {
            detail: format!("vector {}: missing array expect.emitted_hex", vector.id),
        })?;
    let mut expected_emitted = Vec::with_capacity(emitted_entries.len());
    for entry in emitted_entries {
        let text = entry.as_str().ok_or_else(|| VectorError::Schema {
            detail: format!("vector {}: emitted_hex entry is not a string", vector.id),
        })?;
        expected_emitted.push(text.to_string());
    }
    if actual_emitted != expected_emitted {
        return Err(mismatch(
            &vector.id,
            format!("emitted {actual_emitted:?} differs from {expected_emitted:?}"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_json_round_trips_every_variant() {
        let values = [
            Value::Unit,
            Value::Bool(true),
            Value::U64(0),
            Value::U64(u64::MAX),
            Value::Bytes(vec![0, 1, 255]),
            Value::Hash256(Hash256::from_bytes([7u8; 32])),
        ];
        for value in values {
            let json = value_to_json(&value);
            let parsed = json_to_value(&json).expect("round trip");
            assert_eq!(parsed, value, "json: {json}");
        }
    }

    #[test]
    fn policy_json_round_trips() {
        let policy = VerifyPolicy {
            allowed_effects: EffectSet::FS_READ,
            allowed_capabilities: vec![CapabilityGrant {
                capability_id: "cap-1".into(),
                resource_id: "example.txt".into(),
                operation: "FILE_READ".into(),
                scope: "data".into(),
                quota: 3,
                expiry: 99,
                delegation_policy: 1,
                revocation_id: "rev-1".into(),
            }],
            max_fuel: 1234,
            max_memory: 5678,
        };
        let json = policy_to_json(&policy);
        let parsed = policy_from_json(&json).expect("policy round trip");
        assert_eq!(parsed, policy);
        assert_eq!(parsed.hash(), policy.hash());
    }

    #[test]
    fn schema_constants_are_stable() {
        assert_eq!(REPORT_SCHEMA, "lbm-vectors/1");
        assert_eq!(VECTORS_PATH, "tests/vectors/vectors.json");
        assert_eq!(format_version(), "0.1.0");
        assert_eq!(ABI_VERSION, 1);
        assert_eq!(FIXTURES.len(), 5);
        assert_eq!(PLANS.len(), 5);
    }
}
