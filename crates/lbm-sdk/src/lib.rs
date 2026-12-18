//! `lbm-sdk`: the developer-facing facade over the LBM 0.1 crates.
//!
//! Typical flow:
//!
//! ```no_run
//! use lbm_sdk::*;
//!
//! let module = build_example("arithmetic").unwrap();
//! let policy = example_policy("arithmetic");
//! let verified = verify(&module, &policy).unwrap();
//! let runtime = Runtime::new(ExecutionConfig::default()).bind_policy(&policy);
//! let outcome = runtime.run(&verified, &mut DenyAllHost).unwrap();
//! assert!(outcome.result.succeeded());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub use lbm_canonical::{
    CanonicalError, CanonicalModule, CodecLimits, canonicalize, from_parsed, semantic_eq,
};
pub use lbm_capability::{
    CapabilityError, CapabilityHost, CapabilityRequest, CapabilityValue, DenyAllHost, LocalHost,
};
pub use lbm_core::{
    ABI_VERSION, BlockId, DiagCode, Diagnostic, EffectSet, FunctionId, Hash256, ModuleVersion,
    OpcodeId, SPEC_VERSION_MAJOR, SPEC_VERSION_MINOR, SPEC_VERSION_PATCH, TypeId, ValueId,
};
pub use lbm_encoder::encode_module;
pub use lbm_evidence::{
    EvidenceError, ExecutionEvidence, SignatureEnvelope, SignedEvidence, VerificationCertificate,
    evidence_digest, signing_key_from_seed,
};
pub use lbm_generator::{
    DEFAULT_MAX_ATTEMPTS, EXAMPLE_NAMES, ExampleGenerator, GeneratedProgram, GenerationPolicy,
    GeneratorError, IntentModel, IntentModelAdapter, JsonLinesModel, ModelGenerator,
    ModuleGenerator, PlanArg, PlanBlock, PlanCapability, PlanFunction, PlanModel, PlanOp,
    PlanResources, PlanTerminator, PlanType, ProgramPlan, Rejection, RejectionStage,
    RepairingIntentModel, RuleModel, example_intent, generate_with_repair, lower_plan,
    parse_effects, validate_candidate,
};
pub use lbm_humanview::{HumanView, generate_checked};
pub use lbm_interpreter::{
    EventSink, ExecutionConfig, ExecutionEvent, ExecutionResult, ExecutionStatus, NoopEventSink,
    Value, execute_with_events,
};
pub use lbm_ir::{
    BasicBlock, BlockArgument, CapabilityGrant, CapabilityTable, EffectTable, Function,
    FunctionSignature, Immediate, Instruction, IntentContract, Module, ModuleHeader, ModuleId,
    ResourceBudget, Terminator,
};
pub use lbm_opcode::{Category, OpcodeDefinition, ids as opcodes};
pub use lbm_parser::{ParseError, ParsedModule, ParserConfig, parse_module};
pub use lbm_proof::{
    AbstractValue, BoundedDomain, ConcreteValue, Counterexample, IntervalBlockState,
    IntervalCertificate, ProofError, ProofMethod, ProofRecord, ProofResult, Property, SolverConfig,
    SolverOutcome, Verdict, check_bounded, check_interval_certificate, interval_certificate_digest,
    prove, prove_static, prove_static_certified, smtlib2, solve_with_solver,
};
pub use lbm_registry::{
    LOCK_FILE, OBJECTS_DIR, REGISTRY_FILE, REGISTRY_VERSION, RecordPurpose, Registration, Registry,
    RegistryEntry, RegistryError, RegistryLock, TEMP_SUFFIX, VerificationRecord,
};
pub use lbm_runtime::{Runtime, RuntimeError, RuntimeOutcome};
pub use lbm_scp::CapabilityRequest as ScpCapabilityRequest;
pub use lbm_scp::{
    AcceptedCapsule, Capsule, CapsuleModule, CapsuleSignature, EvidenceKind, EvidenceRef,
    FreshnessPolicy, ReceivePolicy, ReplayWindow, ScpError, SignedPolicy, TrustStore, TrustedKey,
    capsule_id,
};
use lbm_types::TypeKind;
pub use lbm_verifier::{
    DEFAULT_CACHE_CAPACITY, VerificationCache, VerificationError, VerificationReport,
    VerifiedModule, VerifyPolicy, verify,
};
pub use lbm_wasm::{WasmError, emit_wasm};
use thiserror::Error;

/// Unified error type for the facade: wraps each underlying crate's error.
#[derive(Debug, Error)]
pub enum SdkError {
    /// Parsing an untrusted module failed.
    #[error("parse failed: {0}")]
    Parse(#[from] ParseError),
    /// Canonicalization failed.
    #[error("canonicalization failed: {0}")]
    Canonical(#[from] CanonicalError),
    /// Verification rejected the module.
    #[error("verification failed: {0}")]
    Verification(#[from] VerificationError),
    /// Runtime policy binding or execution failed.
    #[error("runtime failed: {0}")]
    Runtime(#[from] RuntimeError),
    /// Plan generation failed.
    #[error("generation failed: {0}")]
    Generator(#[from] GeneratorError),
    /// Filesystem or stream I/O failed.
    #[error("io failed: {0}")]
    Io(#[from] std::io::Error),
    /// Capsule exchange or trust checking failed.
    #[error("capsule exchange failed: {0}")]
    Scp(#[from] ScpError),
    /// Registry operation failed.
    #[error("registry failed: {0}")]
    Registry(#[from] RegistryError),
    /// The diagnostic WASM backend could not translate the module.
    #[error("WASM backend failed: {0}")]
    Wasm(#[from] WasmError),
}

/// Parse untrusted bytes and normalize them. Does not verify.
pub fn parse_and_canonicalize(
    bytes: &[u8],
    config: &ParserConfig,
) -> Result<CanonicalModule, SdkError> {
    let parsed = parse_module(bytes, config)?;
    let limits = CodecLimits {
        max_tlv_depth: config.max_tlv_depth,
        max_tlv_count: config.max_tlv_count,
    };
    Ok(from_parsed(&parsed, limits)?)
}

/// Parse with default limits and canonicalize.
pub fn decode_module(bytes: &[u8]) -> Result<CanonicalModule, SdkError> {
    parse_and_canonicalize(bytes, &ParserConfig::default())
}

/// Build one of the built-in example modules into canonical form.
pub fn build_example(name: &str) -> Result<CanonicalModule, SdkError> {
    let intent = example_intent(name)?;
    let generator = ExampleGenerator;
    let policy = GenerationPolicy {
        allowed_effects: EffectSet::ALL,
        fuel_limit: 1_000_000,
        memory_limit: 1 << 20,
    };
    let module = generator.generate_ir(&intent, &policy)?;
    Ok(canonicalize(module)?)
}

/// A host-side grant with wildcard identity/resource/scope. Use it to build
/// `VerifyPolicy::allowed_capabilities` for the built-in examples.
pub fn host_grant(operation: &str, revocation_id: &str, quota: u64) -> CapabilityGrant {
    CapabilityGrant {
        capability_id: "*".into(),
        resource_id: "*".into(),
        operation: operation.into(),
        scope: "*".into(),
        quota,
        expiry: 0,
        delegation_policy: 1,
        revocation_id: revocation_id.into(),
    }
}

/// Verification policy matching a built-in example.
pub fn example_policy(name: &str) -> VerifyPolicy {
    let base = VerifyPolicy::default();
    match name {
        "file-digest" => VerifyPolicy {
            allowed_effects: EffectSet::FS_READ,
            allowed_capabilities: vec![host_grant("FILE_READ", "rev-example", 0)],
            max_fuel: 1_000_000,
            max_memory: 1 << 20,
        },
        "emit" => VerifyPolicy {
            allowed_effects: EffectSet::PURE,
            allowed_capabilities: vec![host_grant("OUTPUT_EMIT", "rev-emit", 0)],
            max_fuel: 1_000_000,
            max_memory: 1 << 20,
        },
        _ => base,
    }
}

/// Type table helper: a concise debug rendering of a module's type table.
pub fn describe_types(module: &Module) -> Vec<String> {
    module
        .types
        .iter()
        .map(|(id, definition)| {
            format!(
                "type#{id}: {} (tag={:?}, unit={:?}, invariants={})",
                match &definition.kind {
                    TypeKind::Bytes { .. } => "bytes",
                    TypeKind::String { .. } => "string",
                    TypeKind::Array { .. } => "array",
                    TypeKind::Tuple { .. } => "tuple",
                    TypeKind::Option { .. } => "option",
                    TypeKind::Result { .. } => "result",
                    other => other.name(),
                },
                definition.semantic_tag,
                definition.unit,
                definition.invariants.len()
            )
        })
        .collect()
}
