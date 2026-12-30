//! Deterministic execution evidence and its canonical JSON digest.

use lbm_sc_core::{ABI_VERSION, ScHash, ScValue, encode_value, sha256_domain};

/// Domain label for the execution evidence digest.
pub const EVIDENCE_HASH_DOMAIN: &str = "LBM02SC-EVIDENCE-V0.1";
/// Domain label for the canonical output digest.
pub const OUTPUTS_HASH_DOMAIN: &str = "LBM02SC-OUTPUTS-V0.1";

/// Complete execution evidence for one verified module run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionEvidence {
    /// ABI version (`2` for `LBM02SC`).
    pub abi_version: u16,
    /// Canonical module hash.
    pub module_hash: ScHash,
    /// Policy hash bound at execution time.
    pub policy_hash: ScHash,
    /// Version of the verifier that issued the token.
    pub verifier_version: &'static str,
    /// Canonical semantic contract hash.
    pub semantic_contract_hash: ScHash,
    /// `"RETURNED"` or `"TRAPPED(SC-T00N)"`.
    pub status: String,
    /// Domain-separated digest over concatenated canonical output bytes.
    pub outputs_digest: ScHash,
    /// Number of emitted `OUTPUT_EMIT` payloads (0 in Stage A).
    pub emitted_count: u64,
    /// Fuel units consumed.
    pub fuel_consumed: u64,
    /// Peak metered memory in bytes.
    pub memory_peak: u64,
    /// Number of returned values.
    pub outputs_count: u64,
    /// Unix timestamp; `0` in `run()` for determinism (set by caller).
    pub timestamp: u64,
}

/// Canonical JSON bytes for `evidence`, with a fixed field order.
///
/// No `HashMap` iteration or floating-point formatting is involved.
pub fn canonical_evidence_json(evidence: &ExecutionEvidence) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("{\"abi_version\":");
    out.push_str(&evidence.abi_version.to_string());
    out.push_str(",\"emitted_count\":");
    out.push_str(&evidence.emitted_count.to_string());
    out.push_str(",\"fuel_consumed\":");
    out.push_str(&evidence.fuel_consumed.to_string());
    out.push_str(",\"memory_peak\":");
    out.push_str(&evidence.memory_peak.to_string());
    out.push_str(",\"module_hash\":\"");
    out.push_str(&hex::encode(evidence.module_hash));
    out.push_str("\",\"outputs_count\":");
    out.push_str(&evidence.outputs_count.to_string());
    out.push_str(",\"outputs_digest\":\"");
    out.push_str(&hex::encode(evidence.outputs_digest));
    out.push_str("\",\"policy_hash\":\"");
    out.push_str(&hex::encode(evidence.policy_hash));
    out.push_str("\",\"semantic_contract_hash\":\"");
    out.push_str(&hex::encode(evidence.semantic_contract_hash));
    out.push_str("\",\"status\":");
    json_string(&mut out, &evidence.status);
    out.push_str(",\"timestamp\":");
    out.push_str(&evidence.timestamp.to_string());
    out.push_str(",\"verifier_version\":");
    json_string(&mut out, evidence.verifier_version);
    out.push('}');
    out
}

fn json_string(out: &mut String, value: &str) {
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Domain-separated SHA-256 digest over the canonical JSON of `evidence`.
pub fn evidence_digest(evidence: &ExecutionEvidence) -> ScHash {
    sha256_domain(
        EVIDENCE_HASH_DOMAIN,
        canonical_evidence_json(evidence).as_bytes(),
    )
}

/// Domain-separated SHA-256 digest over concatenated canonical output bytes.
pub fn outputs_digest(
    outputs: &[ScValue],
    type_table: &[lbm_sc_core::TypeDescriptor],
) -> Result<ScHash, lbm_sc_core::ScError> {
    let mut payload = Vec::new();
    for output in outputs {
        payload.extend_from_slice(&encode_value(output, type_table)?);
    }
    Ok(sha256_domain(OUTPUTS_HASH_DOMAIN, &payload))
}

/// Construct the fixed evidence metadata for a module execution.
pub(crate) fn build_evidence(
    verified: &lbm_sc_verifier::VerifiedModule,
    policy_hash: ScHash,
    status: String,
    outputs_digest: ScHash,
    outputs_count: u64,
    fuel_consumed: u64,
    memory_peak: u64,
) -> ExecutionEvidence {
    ExecutionEvidence {
        abi_version: ABI_VERSION,
        module_hash: verified.report().module_hash,
        policy_hash,
        verifier_version: lbm_sc_verifier::VERIFIER_VERSION,
        semantic_contract_hash: verified.report().semantic_contract_hash,
        status,
        outputs_digest,
        emitted_count: 0,
        fuel_consumed,
        memory_peak,
        outputs_count,
        timestamp: 0,
    }
}
