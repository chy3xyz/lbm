//! Deterministic execution evidence and its canonical JSON digest.

use std::fmt::Write;

use lbm_sc_core::{ABI_VERSION, ScHash, sha256_domain};

/// Domain label for the execution evidence digest.
pub const EVIDENCE_HASH_DOMAIN: &str = "LBM02SC-EVIDENCE-V0.1";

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
    // Format directly into the single output buffer: no per-field String or
    // hex allocations, while keeping the exact canonical field order and bytes.
    let mut out = String::with_capacity(512);
    let _ = write!(
        out,
        "{{\"abi_version\":{},\"emitted_count\":{},\"fuel_consumed\":{},\"memory_peak\":{},\"module_hash\":\"",
        evidence.abi_version, evidence.emitted_count, evidence.fuel_consumed, evidence.memory_peak
    );
    write_hex(&mut out, &evidence.module_hash);
    let _ = write!(
        out,
        "\",\"outputs_count\":{},\"outputs_digest\":\"",
        evidence.outputs_count
    );
    write_hex(&mut out, &evidence.outputs_digest);
    out.push_str("\",\"policy_hash\":\"");
    write_hex(&mut out, &evidence.policy_hash);
    out.push_str("\",\"semantic_contract_hash\":\"");
    write_hex(&mut out, &evidence.semantic_contract_hash);
    out.push_str("\",\"status\":");
    json_string(&mut out, &evidence.status);
    let _ = write!(
        out,
        ",\"timestamp\":{},\"verifier_version\":",
        evidence.timestamp
    );
    json_string(&mut out, evidence.verifier_version);
    out.push('}');
    out
}

fn write_hex(out: &mut String, hash: &[u8; 32]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in hash {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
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
