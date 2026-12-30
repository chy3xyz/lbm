//! Golden vectors for the KnotLang 0.1 compiler (`knot-vectors/1`).
//!
//! The committed `tests/vectors/knotlang.json` is a snapshot of the reference
//! compiler's 0.1 behaviour. It combines every committed fixture under
//! `tests/fixtures/knot/` with deterministic inline programs covering
//! operators, control flow, multiple functions, `hash`, `cap` authorization,
//! structured-type metadata, runtime traps and the stable diagnostic catalogue.
//!
//! `--check` regenerates the document from the fixtures and inline cases and
//! compares it byte-for-byte with the committed file. `--replay` uses only the
//! document: it reconstructs each source, recompiles, independently verifies
//! the canonical LBM 0.1 binary with [`lbm_verifier::verify`], executes it with
//! [`lbm_runtime::Runtime`], and compares every recorded expectation. Any
//! disagreement fails closed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod cases;
mod sc;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use knot_compiler::{
    COMPILER_VERSION, CompilationArtifact, CompilationError, CompilerConfig, LANGUAGE_VERSION,
    analyze_file_with_paths, analyze_source, compile, compile_file_with_paths,
};
use knot_diagnostics::{CATALOG, Diagnostic, DiagnosticCode};
use knot_harmony::HarmonyResult;
use knot_ksir::{KsirModule, ksir_hash_hex};
use lbm_canonical::CodecLimits;
use lbm_capability::DenyAllHost;
use lbm_core::{EffectSet, Hash256};
use lbm_evidence::evidence_digest;
use lbm_interpreter::{ExecutionConfig, Value};
use lbm_ir::CapabilityGrant;
use lbm_parser::ParserConfig;
use lbm_runtime::Runtime;
use lbm_verifier::{VerifyPolicy, verify};
use serde::{Deserialize, Serialize};
use serde_json::{Value as Json, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Schema identifier of the committed KnotLang vector file.
pub const REPORT_SCHEMA: &str = "knot-vectors/1";
/// Path of the committed vector file, relative to the repository root.
pub const VECTORS_PATH: &str = "tests/vectors/knotlang.json";
/// Target protocol label recorded in the document.
pub const TARGET_ABI: &str = "LBM0/1";
/// Generator name recorded in the document.
pub const GENERATOR: &str = "knot-vectors";

pub use sc::{
    SC_GENERATOR, SC_LANGUAGE_VERSION, SC_REPORT_SCHEMA, SC_TARGET_ABI, SC_VECTORS_PATH,
    check as check_sc, generate as generate_sc, replay as replay_sc, write as write_sc,
};

/// Errors raised while generating, checking or replaying KnotLang vectors.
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
        /// Path or vector identifier.
        path: String,
        /// Parser or serializer detail.
        detail: String,
    },
    /// The compiler, verifier or runtime failed while producing a vector.
    #[error("vector {id}: {detail}")]
    Pipeline {
        /// Vector identifier.
        id: String,
        /// Failure detail.
        detail: String,
    },
    /// A regenerated or replayed value disagreed with the recorded expectation.
    #[error("vector {id}: {detail}")]
    Mismatch {
        /// Vector identifier.
        id: String,
        /// What disagreed.
        detail: String,
    },
    /// The document was structurally invalid.
    #[error("vector schema: {detail}")]
    Schema {
        /// What is missing or malformed.
        detail: String,
    },
}

/// A recorded `knot-vectors/1` document.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorDocument {
    /// Schema identifier; must equal [`REPORT_SCHEMA`].
    pub schema: String,
    /// Reference compiler version that produced the vectors.
    pub compiler_version: String,
    /// KnotLang language version targeted by the vectors.
    pub language_version: String,
    /// Target ABI label.
    pub target_abi: String,
    /// Tool that generated the document.
    pub generator: String,
    /// SHA-256 of the compact JSON encoding of `vectors`.
    pub digest: String,
    /// Vectors in generation order.
    pub vectors: Vec<Vector>,
}

/// One golden vector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vector {
    /// Stable identifier (`fixture/...`, `compile/...`, `diagnostic/...`).
    pub id: String,
    /// Vector family: `compile` or `diagnostic`.
    pub family: String,
    /// Human-readable description.
    pub description: String,
    /// Source specification (encoding, source text or hash, origin).
    pub input: Json,
    /// Host verification policy (omitted means [`VerifyPolicy::default`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<Json>,
    /// Expected compilation, verification and execution outcome.
    pub expect: Json,
}

/// Result of comparing the committed file with a fresh generation.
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
    /// Successfully compiled and executed vectors.
    pub compiled: usize,
    /// Diagnostic-only (failed compilation) vectors.
    pub diagnostics: usize,
    /// Independent `lbm-verifier::verify` checks performed.
    pub verify_checks: usize,
    /// `lbm-runtime::Runtime` executions performed.
    pub execute_checks: usize,
}

const EFFECT_NAMES: [(&str, EffectSet); 10] = [
    ("PURE", EffectSet::PURE),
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

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn pipeline_error(id: &str, detail: impl ToString) -> VectorError {
    VectorError::Pipeline {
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

fn schema_error(detail: impl Into<String>) -> VectorError {
    VectorError::Schema {
        detail: detail.into(),
    }
}

// ---------------------------------------------------------------------------
// Executable JSON schema for values and policies
// ---------------------------------------------------------------------------

/// Render a runtime [`Value`] using the typed JSON shape shared with
/// `lbm-vectors`.
pub fn value_to_json(value: &Value) -> Json {
    match value {
        Value::Unit => json!({"type": "unit", "value": null}),
        Value::Bool(inner) => json!({"type": "bool", "value": inner}),
        Value::U64(inner) => json!({"type": "u64", "value": inner.to_string()}),
        Value::Bytes(bytes) => json!({
            "type": "bytes",
            "length": bytes.len(),
            "hex": hex::encode(bytes),
        }),
        Value::Hash256(hash) => json!({"type": "hash256", "value": hash.to_string()}),
    }
}

/// Parse a typed JSON value produced by [`value_to_json`].
pub fn json_to_value(value: &Json) -> Result<Value, String> {
    let kind = value
        .get("type")
        .and_then(Json::as_str)
        .ok_or_else(|| "value object is missing string field `type`".to_string())?;
    match kind {
        "unit" => Ok(Value::Unit),
        "bool" => value
            .get("value")
            .and_then(Json::as_bool)
            .map(Value::Bool)
            .ok_or_else(|| "bool value must carry a JSON boolean in `value`".to_string()),
        "u64" => {
            let raw = value
                .get("value")
                .and_then(Json::as_str)
                .ok_or_else(|| "u64 value must carry a decimal string in `value`".to_string())?;
            let parsed = raw
                .parse::<u64>()
                .map_err(|error| format!("invalid u64 value {raw:?}: {error}"))?;
            Ok(Value::U64(parsed))
        }
        "bytes" => {
            let raw = value
                .get("hex")
                .and_then(Json::as_str)
                .ok_or_else(|| "bytes value must carry hex in `hex`".to_string())?;
            let bytes = hex::decode(raw).map_err(|error| format!("invalid bytes hex: {error}"))?;
            if let Some(length) = value.get("length").and_then(Json::as_u64) {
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
                .and_then(Json::as_str)
                .ok_or_else(|| "hash256 value must carry hex in `value`".to_string())?;
            Hash256::from_hex(raw)
                .map(Value::Hash256)
                .ok_or_else(|| format!("invalid hash256 value {raw:?}"))
        }
        other => Err(format!("unknown value type {other:?}")),
    }
}

/// Render a [`VerifyPolicy`] as the JSON object embedded in vectors.
pub fn policy_to_json(policy: &VerifyPolicy) -> Json {
    json!({
        "allowed_effects": policy.allowed_effects.names(),
        "allowed_capabilities": policy.allowed_capabilities.iter().map(|grant| json!({
            "capability_id": grant.capability_id,
            "resource_id": grant.resource_id,
            "operation": grant.operation,
            "scope": grant.scope,
            "quota": grant.quota,
            "expiry": grant.expiry,
            "delegation_policy": grant.delegation_policy,
            "revocation_id": grant.revocation_id,
        })).collect::<Vec<_>>(),
        "max_fuel": policy.max_fuel,
        "max_memory": policy.max_memory,
    })
}

/// Parse the vector JSON representation of a [`VerifyPolicy`].
pub fn policy_from_json(value: &Json) -> Result<VerifyPolicy, String> {
    let object = value
        .as_object()
        .ok_or_else(|| "policy must be a JSON object".to_string())?;
    let effects = object
        .get("allowed_effects")
        .and_then(Json::as_array)
        .ok_or_else(|| "policy is missing array `allowed_effects`".to_string())?;
    let mut allowed_effects = EffectSet::PURE;
    for name in effects {
        let name = name
            .as_str()
            .ok_or_else(|| "allowed_effects entries must be strings".to_string())?;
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
                        .and_then(Json::as_str)
                        .map(str::to_string)
                        .ok_or_else(|| format!("capability grant is missing string `{key}`"))
                };
                let number = |key: &str| -> Result<u64, String> {
                    grant
                        .get(key)
                        .and_then(Json::as_u64)
                        .ok_or_else(|| format!("capability grant is missing integer `{key}`"))
                };
                let delegation = number("delegation_policy")?;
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
        .and_then(Json::as_u64)
        .ok_or_else(|| "policy is missing integer `max_fuel`".to_string())?;
    let max_memory = object
        .get("max_memory")
        .and_then(Json::as_u64)
        .ok_or_else(|| "policy is missing integer `max_memory`".to_string())?;
    Ok(VerifyPolicy {
        allowed_effects,
        allowed_capabilities: capabilities,
        max_fuel,
        max_memory,
    })
}

// ---------------------------------------------------------------------------
// Source reconstruction and structured diagnostics
// ---------------------------------------------------------------------------

fn string_field<'a>(object: &'a Json, key: &str, id: &str) -> Result<&'a str, VectorError> {
    object
        .get(key)
        .and_then(Json::as_str)
        .ok_or_else(|| schema_error(format!("vector {id}: missing string field `{key}`")))
}

/// Reconstructed input ready for compilation, from either a vector document
/// or the committed fixture files.
enum PreparedInput {
    Single(String),
    Linked {
        entry: String,
        sources: BTreeMap<String, String>,
    },
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn linked_temp_dir(tag: &str) -> Result<PathBuf, VectorError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "knot-vectors-{tag}-{}-{nanos}-{counter}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).map_err(|source| VectorError::Write {
        path: dir.clone(),
        source,
    })?;
    Ok(dir)
}

fn file_stem_of(input: &Json, id: &str) -> Result<String, VectorError> {
    let name = string_field(input, "entry", id)?;
    let candidate = name.trim_end_matches(".knot");
    if candidate.is_empty() || candidate.contains('/') || candidate.contains("..") {
        return Err(schema_error(format!("vector {id}: invalid entry `{name}`")));
    }
    Ok(candidate.to_string())
}

fn sources_map(input: &Json, id: &str) -> Result<BTreeMap<String, String>, VectorError> {
    let object = input
        .get("sources")
        .and_then(Json::as_object)
        .ok_or_else(|| schema_error(format!("vector {id}: missing object `sources`")))?;
    let hashes = input
        .get("source_sha256s")
        .and_then(Json::as_object)
        .ok_or_else(|| schema_error(format!("vector {id}: missing object `source_sha256s`")))?;
    let mut sources = BTreeMap::new();
    for (name, value) in object {
        if name.contains('/') || name.contains("..") || name.is_empty() {
            return Err(schema_error(format!(
                "vector {id}: invalid source name `{name}`"
            )));
        }
        let text = value
            .as_str()
            .ok_or_else(|| schema_error(format!("vector {id}: source `{name}` is not a string")))?;
        let expected = hashes
            .get(name)
            .and_then(Json::as_str)
            .ok_or_else(|| schema_error(format!("vector {id}: missing hash for `{name}`")))?;
        if sha256_hex(text.as_bytes()) != expected {
            return Err(mismatch(id, format!("source_sha256s[`{name}`] differs")));
        }
        sources.insert(name.clone(), text.to_string());
    }
    Ok(sources)
}

impl PreparedInput {
    fn from_case(root: &Path, case: &cases::VectorCase) -> Result<(Json, Self), VectorError> {
        let id = case.id.as_str();
        let (input, prepared) = match &case.source {
            cases::SourceSpec::Fixture { entry, sources, .. } if sources.len() > 1 => {
                let mut source_sha256s = serde_json::Map::new();
                let mut embedded = serde_json::Map::new();
                for (name, text) in sources {
                    source_sha256s.insert(name.clone(), Json::from(sha256_hex(text.as_bytes())));
                    embedded.insert(name.clone(), Json::from(text.clone()));
                }
                let entry_sha = sha256_hex(sources[entry].as_bytes());
                let input = json!({
                    "encoding": "utf-8",
                    "source_sha256": entry_sha,
                    "source_sha256s": source_sha256s,
                    "origin": case.origin,
                    "entry": entry,
                    "sources": embedded,
                });
                (
                    input,
                    Self::Linked {
                        entry: entry.clone(),
                        sources: sources.clone(),
                    },
                )
            }
            cases::SourceSpec::Fixture { sources, .. } => {
                let (name, text) = sources.iter().next().ok_or_else(|| {
                    schema_error(format!("fixture vector {id}: empty source map"))
                })?;
                let hash = sha256_hex(text.as_bytes());
                let input = json!({
                    "encoding": "utf-8",
                    "source_sha256": hash,
                    "origin": case.origin,
                    "source": text,
                });
                let _ = name;
                (input, Self::Single(text.clone()))
            }
            cases::SourceSpec::Literal(text) => {
                let hash = sha256_hex(text.as_bytes());
                (
                    json!({
                        "encoding": "utf-8",
                        "source_sha256": hash,
                        "origin": case.origin,
                        "source": text,
                    }),
                    Self::Single(text.clone()),
                )
            }
            cases::SourceSpec::SyntheticRepeat { unit, times } => {
                let text = unit.repeat(*times);
                let hash = sha256_hex(text.as_bytes());
                (
                    json!({
                        "encoding": "utf-8",
                        "source_sha256": hash,
                        "origin": case.origin,
                        "synthetic": {"unit": unit, "times": times},
                    }),
                    Self::Single(text),
                )
            }
        };
        // Ensure the fixture directory exists for relative-path hygiene.
        let _ = root.join("tests/fixtures/knot");
        Ok((input, prepared))
    }

    fn from_input(input: &Json, id: &str) -> Result<Self, VectorError> {
        if string_field(input, "encoding", id)? != "utf-8" {
            return Err(schema_error(format!("vector {id}: unsupported encoding")));
        }
        if input.get("sources").is_some() {
            let entry = file_stem_of(input, id)?;
            let sources = sources_map(input, id)?;
            if !sources.contains_key(&entry) {
                return Err(schema_error(format!(
                    "vector {id}: entry `{entry}` missing from sources"
                )));
            }
            let expected_sha = string_field(input, "source_sha256", id)?;
            if sha256_hex(sources[&entry].as_bytes()) != expected_sha {
                return Err(mismatch(id, "source_sha256 differs from entry source"));
            }
            return Ok(Self::Linked { entry, sources });
        }
        let expected_sha = string_field(input, "source_sha256", id)?;
        let text = if let Some(text) = input.get("source") {
            text.as_str()
                .ok_or_else(|| schema_error(format!("vector {id}: `source` must be a string")))?
                .to_string()
        } else if let Some(synthetic) = input.get("synthetic") {
            let unit = string_field(synthetic, "unit", id)?;
            let times = synthetic
                .get("times")
                .and_then(Json::as_u64)
                .ok_or_else(|| {
                    schema_error(format!("vector {id}: synthetic is missing `times`"))
                })?;
            let times = usize::try_from(times).map_err(|_| {
                schema_error(format!("vector {id}: synthetic `times` out of range"))
            })?;
            let size = unit.len().saturating_mul(times);
            if size > 16 * 1024 * 1024 {
                return Err(schema_error(format!(
                    "vector {id}: synthetic source would exceed replay ceiling"
                )));
            }
            unit.repeat(times)
        } else {
            return Err(schema_error(format!(
                "vector {id}: input needs `source`, `synthetic`, or `sources`"
            )));
        };
        if sha256_hex(text.as_bytes()) != expected_sha {
            return Err(mismatch(id, "source_sha256 differs from input source"));
        }
        Ok(Self::Single(text))
    }

    fn source_hash(&self) -> String {
        match self {
            Self::Single(text) => sha256_hex(text.as_bytes()),
            Self::Linked { entry, sources } => sha256_hex(sources[entry].as_bytes()),
        }
    }

    fn analyze(
        &self,
        config: &CompilerConfig,
    ) -> (Option<KsirModule>, Option<HarmonyResult>, Vec<Diagnostic>) {
        match self {
            Self::Single(text) => analyze_source(text, config),
            Self::Linked { entry, sources } => {
                match with_linked_dir("analyze", entry, sources, |entry_path, dir| {
                    let path_string = entry_path.to_string_lossy().into_owned();
                    let module_path = dir.to_string_lossy().into_owned();
                    let (_, ksir, harmony, diagnostics) =
                        analyze_file_with_paths(&path_string, &[module_path], config)
                            .map_err(|error| error_diagnostics(&error))?;
                    Ok::<_, Vec<Diagnostic>>((ksir, harmony, diagnostics))
                }) {
                    Ok(Ok(result)) => result,
                    Ok(Err(diagnostics)) => (None, None, diagnostics),
                    Err(error) => (
                        None,
                        None,
                        vec![Diagnostic::error(
                            DiagnosticCode::K901,
                            error.to_string(),
                            None,
                        )],
                    ),
                }
            }
        }
    }

    fn compile(&self, config: &CompilerConfig) -> Result<CompilationArtifact, CompilationError> {
        match self {
            Self::Single(text) => compile(text, config),
            Self::Linked { entry, sources } => {
                match with_linked_dir("compile", entry, sources, |entry_path, dir| {
                    let path_string = entry_path.to_string_lossy().into_owned();
                    let module_path = dir.to_string_lossy().into_owned();
                    compile_file_with_paths(&path_string, &[module_path], config)
                }) {
                    Ok(result) => result,
                    Err(error) => Err(CompilationError::Diagnostics(vec![Diagnostic::error(
                        DiagnosticCode::K901,
                        error.to_string(),
                        None,
                    )])),
                }
            }
        }
    }
}

fn with_linked_dir<T>(
    tag: &str,
    entry: &str,
    sources: &BTreeMap<String, String>,
    action: impl FnOnce(&Path, &Path) -> T,
) -> Result<T, VectorError> {
    let dir = linked_temp_dir(tag)?;
    let result = (|| {
        for (name, text) in sources {
            let path = dir.join(format!("{name}.knot"));
            fs::write(&path, text).map_err(|source| VectorError::Write {
                path: path.clone(),
                source,
            })?;
        }
        if !sources.contains_key(entry) {
            return Err(schema_error(format!(
                "linked fixture entry `{entry}` missing from sources"
            )));
        }
        let entry_path = dir.join(format!("{entry}.knot"));
        Ok(action(&entry_path, &dir))
    })();
    let _ = fs::remove_dir_all(&dir);
    result
}

fn diagnostic_json(diagnostic: &Diagnostic) -> Json {
    json!({
        "code": diagnostic.code.as_str(),
        "category": diagnostic.category.as_str(),
        "severity": diagnostic.severity.as_str(),
        "message": diagnostic.message,
        "span": diagnostic.span.map(|span| span.to_string()),
        "related": diagnostic.related.iter().map(|related| json!({
            "code": related.code.as_str(),
            "message": related.message,
            "span": related.span.map(|span| span.to_string()),
        })).collect::<Vec<_>>(),
        "help": diagnostic.help,
    })
}

fn error_diagnostics(error: &CompilationError) -> Vec<Diagnostic> {
    match error {
        CompilationError::Diagnostics(diagnostics)
        | CompilationError::Verification(diagnostics) => diagnostics.clone(),
        CompilationError::Encoding(diagnostic) => vec![diagnostic.clone()],
    }
}

fn harmony_json(harmony: Option<&knot_harmony::HarmonyResult>) -> Option<Json> {
    harmony.map(|result| {
        let statuses: BTreeMap<&str, &str> = result
            .statuses
            .iter()
            .map(|(check, status)| (check.as_str(), status.as_str()))
            .collect();
        json!({"passed": result.passed, "statuses": statuses})
    })
}

fn config_with(policy: &VerifyPolicy) -> CompilerConfig {
    CompilerConfig {
        policy: policy.clone(),
        ..CompilerConfig::default()
    }
}

fn run_execution(
    id: &str,
    binary: &[u8],
    policy: &VerifyPolicy,
) -> Result<(Json, Json), VectorError> {
    let parsed = lbm_parser::parse_module(binary, &ParserConfig::default())
        .map_err(|error| pipeline_error(id, format!("LBM binary parse failed: {error}")))?;
    let canonical = lbm_canonical::from_parsed(&parsed, CodecLimits::default())
        .map_err(|error| pipeline_error(id, format!("LBM canonicalization failed: {error}")))?;
    let verified = verify(&canonical, policy).map_err(|error| {
        pipeline_error(
            id,
            format!("independent verification failed: {}", error.report),
        )
    })?;
    let report = verified.report();
    let runtime = Runtime::new(ExecutionConfig::default()).bind_policy(policy);
    let mut host = DenyAllHost;
    // `DenyAllHost` refuses capability invocations before producing execution
    // evidence; record that refusal as a stable status instead of fabricating
    // evidence for a run that never completed.
    let execution = match runtime.run_with_inputs(&verified, &[], &mut host) {
        Ok(outcome) => {
            // `ExecutionEvidence::timestamp` is wall-clock time; normalize it
            // to zero so `evidence_digest` uses the upstream formula without
            // making the committed corpus non-deterministic.
            let mut stable_evidence = outcome.evidence.clone();
            stable_evidence.timestamp = 0;
            let digest = evidence_digest(&stable_evidence);
            let evidence = &outcome.evidence;
            json!({
                "status": outcome.result.status.label(),
                "outputs": outcome.result.outputs.iter().map(value_to_json).collect::<Vec<_>>(),
                "fuel_consumed": outcome.result.fuel_consumed,
                "memory_peak": outcome.result.memory_peak,
                "evidence": {
                    "module_hash": evidence.module_hash.to_string(),
                    "policy_hash": evidence.policy_hash.to_string(),
                    "verifier_version": evidence.verifier_version,
                    "status": evidence.status,
                    "fuel_consumed": evidence.fuel_consumed,
                    "memory_peak": evidence.memory_peak,
                    "outputs_digest": evidence.outputs_digest.to_string(),
                    "outputs_count": evidence.outputs_count,
                    "emitted_count": evidence.emitted_count,
                },
                "evidence_digest": hex::encode(digest.0),
                "refused": false,
            })
        }
        Err(error) => {
            let message = error.to_string();
            let status = if message.contains("CAPABILITY_DENIED") {
                "CAPABILITY_DENIED"
            } else {
                "RUNTIME_REFUSED"
            };
            json!({
                "status": status,
                "outputs": [],
                "fuel_consumed": 0,
                "memory_peak": 0,
                "evidence_digest": Json::Null,
                "refused": true,
            })
        }
    };
    let verification = json!({
        "accepted": report.accepted(),
        "checks_performed": report.checks_performed,
        "module_hash": report.module_hash.to_string(),
        "policy_hash": report.policy_hash.to_string(),
        "syntax_valid": report.syntax_valid,
        "type_valid": report.type_valid,
        "control_flow_valid": report.control_flow_valid,
        "effect_valid": report.effect_valid,
        "capability_valid": report.capability_valid,
        "resource_valid": report.resource_valid,
    });
    Ok((execution, verification))
}

// ---------------------------------------------------------------------------
// Generation
// ---------------------------------------------------------------------------

fn build_vector(root: &Path, case: &cases::VectorCase) -> Result<Vector, VectorError> {
    let id = case.id.as_str();
    let (input, prepared) = PreparedInput::from_case(root, case)?;
    let source_hash = prepared.source_hash();
    let policy = match &case.policy {
        Some(value) => policy_from_json(value)
            .map_err(|detail| schema_error(format!("vector {id}: {detail}")))?,
        None => VerifyPolicy::default(),
    };
    let config = config_with(&policy);
    let (_, analysis_harmony, _) = prepared.analyze(&config);
    let mut expect = serde_json::Map::new();
    match prepared.compile(&config) {
        Ok(artifact) => {
            let (execution, verification) = run_execution(id, &artifact.binary, &policy)?;
            expect.insert("status".into(), Json::from("SUCCESS"));
            expect.insert("source_hash".into(), Json::from(source_hash));
            expect.insert(
                "ksir_hash".into(),
                Json::from(hex::encode(artifact.ksir_hash.0)),
            );
            expect.insert(
                "binary_hash".into(),
                Json::from(hex::encode(artifact.binary_hash.0)),
            );
            expect.insert(
                "binary_hex".into(),
                Json::from(hex::encode(&artifact.binary)),
            );
            expect.insert(
                "harmony".into(),
                harmony_json(artifact.evidence_metadata.harmony.as_ref()).unwrap_or(Json::Null),
            );
            expect.insert(
                "diagnostics".into(),
                Json::from(
                    artifact
                        .diagnostics
                        .iter()
                        .map(diagnostic_json)
                        .collect::<Vec<_>>(),
                ),
            );
            expect.insert("verification".into(), verification);
            expect.insert("outputs".into(), execution_outputs(&execution));
            expect.insert("execution".into(), execution);
        }
        Err(error) => {
            expect.insert("status".into(), Json::from("FAILED"));
            expect.insert("source_hash".into(), Json::from(source_hash));
            let (analysis_ksir, _, _) = prepared.analyze(&config);
            expect.insert(
                "ksir_hash".into(),
                analysis_ksir
                    .map(|module| Json::from(ksir_hash_hex(&module)))
                    .unwrap_or(Json::Null),
            );
            expect.insert("binary_hash".into(), Json::Null);
            expect.insert("binary_hex".into(), Json::Null);
            expect.insert(
                "harmony".into(),
                harmony_json(analysis_harmony.as_ref()).unwrap_or(Json::Null),
            );
            expect.insert(
                "diagnostics".into(),
                Json::from(
                    error_diagnostics(&error)
                        .iter()
                        .map(diagnostic_json)
                        .collect::<Vec<_>>(),
                ),
            );
            expect.insert("outputs".into(), json!([]));
        }
    }

    Ok(Vector {
        id: id.to_string(),
        family: case.family.to_string(),
        description: case.description.clone(),
        input,
        policy: case.policy.clone(),
        expect: Json::Object(expect),
    })
}

fn execution_outputs(execution: &Json) -> Json {
    execution
        .get("outputs")
        .cloned()
        .unwrap_or_else(|| json!([]))
}

/// Generate the full KnotLang golden-vector document from `root`.
pub fn generate(root: &Path) -> Result<VectorDocument, VectorError> {
    let mut vectors = Vec::new();
    for case in cases::cases(root)? {
        vectors.push(build_vector(root, &case)?);
    }
    let digest = vectors_digest(&vectors)?;
    Ok(VectorDocument {
        schema: REPORT_SCHEMA.to_string(),
        compiler_version: COMPILER_VERSION.to_string(),
        language_version: LANGUAGE_VERSION.to_string(),
        target_abi: TARGET_ABI.to_string(),
        generator: GENERATOR.to_string(),
        digest,
        vectors,
    })
}

/// SHA-256 of the compact JSON encoding of `vectors`.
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

/// Generate the vectors and write `tests/vectors/knotlang.json` under `root`.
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

fn require_field<'a>(object: &'a Json, key: &str, id: &str) -> Result<&'a Json, VectorError> {
    object
        .get(key)
        .ok_or_else(|| schema_error(format!("vector {id}: missing field `{key}`")))
}

fn require_match(actual: Json, expected: &Json, id: &str, field: &str) -> Result<(), VectorError> {
    if &actual != expected {
        return Err(mismatch(
            id,
            format!("{field}: got {actual}, expected {expected}"),
        ));
    }
    Ok(())
}

fn replay_vector(vector: &Vector, policy: &VerifyPolicy) -> Result<(), VectorError> {
    let id = vector.id.as_str();
    let prepared = PreparedInput::from_input(&vector.input, id)?;
    let config = config_with(policy);
    let (_, analysis_harmony, _) = prepared.analyze(&config);
    let expect = &vector.expect;
    let status = string_field(expect, "status", id)?;
    require_match(
        Json::from(prepared.source_hash()),
        require_field(expect, "source_hash", id)?,
        id,
        "source_hash",
    )?;
    require_match(
        harmony_json(analysis_harmony.as_ref()).unwrap_or(Json::Null),
        require_field(expect, "harmony", id)?,
        id,
        "harmony",
    )?;

    match status {
        "SUCCESS" => {
            let artifact = prepared
                .compile(&config)
                .map_err(|error| mismatch(id, format!("expected SUCCESS, got: {error}")))?;
            require_match(
                Json::from(hex::encode(artifact.ksir_hash.0)),
                require_field(expect, "ksir_hash", id)?,
                id,
                "ksir_hash",
            )?;
            let binary_hex = hex::encode(&artifact.binary);
            require_match(
                Json::from(binary_hex.clone()),
                require_field(expect, "binary_hex", id)?,
                id,
                "binary_hex",
            )?;
            require_match(
                Json::from(hex::encode(artifact.binary_hash.0)),
                require_field(expect, "binary_hash", id)?,
                id,
                "binary_hash",
            )?;
            require_match(
                Json::from(
                    artifact
                        .diagnostics
                        .iter()
                        .map(diagnostic_json)
                        .collect::<Vec<_>>(),
                ),
                require_field(expect, "diagnostics", id)?,
                id,
                "diagnostics",
            )?;
            let (execution, verification) = run_execution(id, &artifact.binary, policy)?;
            require_match(
                verification,
                require_field(expect, "verification", id)?,
                id,
                "verification",
            )?;
            require_match(
                execution.clone(),
                require_field(expect, "execution", id)?,
                id,
                "execution",
            )?;
            require_match(
                execution_outputs(&execution),
                require_field(expect, "outputs", id)?,
                id,
                "outputs",
            )?;
            Ok(())
        }
        "FAILED" => {
            let error = match prepared.compile(&config) {
                Ok(_) => return Err(mismatch(id, "expected FAILED, compilation succeeded")),
                Err(error) => error,
            };
            let diagnostics: Vec<Json> = error_diagnostics(&error)
                .iter()
                .map(diagnostic_json)
                .collect();
            require_match(
                Json::from(diagnostics),
                require_field(expect, "diagnostics", id)?,
                id,
                "diagnostics",
            )?;
            let (ksir, _, _) = prepared.analyze(&config);
            let ksir_json = ksir
                .as_ref()
                .map(|module| Json::from(ksir_hash_hex(module)))
                .unwrap_or(Json::Null);
            require_match(
                ksir_json,
                require_field(expect, "ksir_hash", id)?,
                id,
                "ksir_hash",
            )?;
            require_match(
                json!([]),
                require_field(expect, "outputs", id)?,
                id,
                "outputs",
            )?;
            Ok(())
        }
        other => Err(schema_error(format!(
            "vector {id}: unsupported status {other:?}"
        ))),
    }
}

/// Replay every vector using only the document (no repository files besides
/// the document itself).
pub fn replay(document: &VectorDocument) -> Result<ReplaySummary, VectorError> {
    if document.schema != REPORT_SCHEMA
        || document.compiler_version != COMPILER_VERSION
        || document.language_version != LANGUAGE_VERSION
        || document.target_abi != TARGET_ABI
        || document.generator != GENERATOR
    {
        return Err(schema_error(format!(
            "document header does not match {REPORT_SCHEMA} / {COMPILER_VERSION} / {LANGUAGE_VERSION} / {TARGET_ABI} / {GENERATOR}"
        )));
    }
    let recomputed = vectors_digest(&document.vectors)?;
    if recomputed != document.digest {
        return Err(mismatch(
            "document",
            format!(
                "digest {} differs from recomputed {recomputed}",
                document.digest
            ),
        ));
    }
    // The stable diagnostic catalog is part of the vector contract.
    if CATALOG.first().map(|c| c.as_str()) != Some("K001")
        || CATALOG.last().map(|c| c.as_str()) != Some("K1001")
    {
        return Err(schema_error("diagnostic catalog boundaries changed"));
    }

    let mut compiled = 0usize;
    let mut diagnostics = 0usize;
    for vector in &document.vectors {
        if vector.family != "compile" && vector.family != "diagnostic" {
            return Err(schema_error(format!(
                "vector {}: unknown family {:?}",
                vector.id, vector.family
            )));
        }
        let policy = match &vector.policy {
            Some(value) => policy_from_json(value)
                .map_err(|detail| schema_error(format!("vector {}: {detail}", vector.id)))?,
            None => VerifyPolicy::default(),
        };
        replay_vector(vector, &policy)?;
        match string_field(&vector.expect, "status", &vector.id)? {
            "SUCCESS" => compiled += 1,
            "FAILED" => diagnostics += 1,
            other => {
                return Err(schema_error(format!(
                    "vector {}: unknown status {other:?}",
                    vector.id
                )));
            }
        }
    }

    Ok(ReplaySummary {
        vectors: document.vectors.len(),
        compiled,
        diagnostics,
        verify_checks: compiled,
        execute_checks: compiled,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use knot_diagnostics::{DiagnosticCode, Severity};

    fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    #[test]
    fn schema_constants_are_stable() {
        assert_eq!(REPORT_SCHEMA, "knot-vectors/1");
        assert_eq!(VECTORS_PATH, "tests/vectors/knotlang.json");
        assert_eq!(TARGET_ABI, "LBM0/1");
        assert_eq!(GENERATOR, "knot-vectors");
        assert_eq!(CATALOG.len(), 14);
        assert_eq!(DiagnosticCode::K1001.as_str(), "K1001");
        assert_eq!(Severity::Error.as_str(), "error");
    }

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
            assert_eq!(json_to_value(&json).expect("round trip"), value);
        }
    }

    #[test]
    fn policy_json_round_trips() {
        let policy = VerifyPolicy {
            allowed_effects: EffectSet::FS_READ,
            allowed_capabilities: vec![CapabilityGrant {
                capability_id: "reader".into(),
                resource_id: "example.txt".into(),
                operation: "FILE_READ".into(),
                scope: "data".into(),
                quota: 2,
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
    fn committed_vectors_match_fresh_generation_and_replay() {
        let root = repo_root();
        let report = check(&root).expect("committed vectors are stale; run knot-vectors --write");
        assert!(report.matches, "committed digest differs from regenerated");
        let text = fs::read_to_string(root.join(VECTORS_PATH)).expect("read committed vectors");
        let document: VectorDocument =
            serde_json::from_str(&text).expect("parse committed vectors");
        let summary = replay(&document).expect("replay failed");
        assert_eq!(summary.vectors, document.vectors.len());
        assert_eq!(summary.verify_checks, summary.compiled);
        assert_eq!(summary.execute_checks, summary.compiled);
        assert!(summary.compiled >= 8);
        assert!(summary.diagnostics >= 12);
    }

    #[test]
    fn tampered_expectation_is_rejected_even_with_recomputed_digest() {
        let root = repo_root();
        let text = fs::read_to_string(root.join(VECTORS_PATH)).expect("read committed vectors");
        let mut document: VectorDocument = serde_json::from_str(&text).expect("parse vectors");
        let index = document
            .vectors
            .iter()
            .position(|vector| vector.expect["status"] == "SUCCESS")
            .expect("at least one successful vector");
        document.vectors[index].expect["status"] = Json::from("FAILED");
        document.digest = vectors_digest(&document.vectors).expect("recompute digest");
        assert!(
            replay(&document).is_err(),
            "tampered expectation with valid digest must fail closed"
        );
    }

    #[test]
    fn tampered_source_hash_is_rejected() {
        let root = repo_root();
        let text = fs::read_to_string(root.join(VECTORS_PATH)).expect("read committed vectors");
        let mut document: VectorDocument = serde_json::from_str(&text).expect("parse vectors");
        document.vectors[0].input["source_sha256"] = Json::from("00".repeat(32));
        document.digest = vectors_digest(&document.vectors).expect("recompute digest");
        assert!(
            replay(&document).is_err(),
            "tampered source hash must fail closed"
        );
    }
}
