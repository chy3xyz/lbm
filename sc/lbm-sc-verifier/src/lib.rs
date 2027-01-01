//! Fail-closed independent verifier for the `LBM02SC` (ABI 2) Semantic Contract format.
//!
//! Implements verification rules V1–V9 from the LBM 0.2 draft specification,
//! including a static stack type checker for all basic blocks and structured
//! operations. Only [`verify`] and [`verify_module`] can mint the
//! [`VerifiedModule`] token required by the interpreter (ADR-013).
//!
//! # Verification conventions
//!
//! * `ScOp::Jump` / `ScOp::BranchIf` `target` is a **function-local block index**
//!   (V3 requires checking the target block's `input_types`). `BranchIf` takes
//!   the branch when the popped `Bool` is `true`; on `false` execution falls
//!   through to `block_index + 1`, whose `input_types` must also match.
//! * `ScOp::CapCall` consumes one `Bytes` request and produces one `Bytes`
//!   response; the grant table carries no type information, so this fixed
//!   signature is enforced statically and checked against the host at runtime.
//! * `SemanticTypeEntry` compatibility: `domain` must match any `Material/`,
//!   `Symbol/` or `Meaning/` prefix in `type_id`; a primitive `type_id` must
//!   resolve to the corresponding `ScType`; `Symbol` excludes bare `Unit`,
//!   `Bool` and `U64`; `Meaning` requires a composed structural type.
//!
//! Never accepts or rewrites frozen `LBM0` (ABI 1) binaries.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod checks;
mod stack;

#[cfg(test)]
mod tests;

use lbm_sc_core::{EvidenceBinding, ScError, ScModule, decode_module_with_binding};

/// Version of this verifier, recorded in execution evidence.
pub const VERIFIER_VERSION: &str = "0.2.0";

/// Explicit deny-by-default verification policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyPolicy {
    /// Allowed capability operation names (exact match against grant operations).
    pub allowed_capabilities: Vec<String>,
    /// Bitmask of allowed effects; declared effects must be a subset.
    pub allowed_effects: u64,
    /// Maximum fuel units a module may declare.
    pub max_fuel: u64,
    /// Maximum memory bytes a module may declare.
    pub max_memory: u64,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self {
            allowed_capabilities: Vec::new(),
            allowed_effects: 0,
            max_fuel: 1_000_000,
            max_memory: 1_048_576,
        }
    }
}

/// Outcome of a successful verification (`accepted == true`).
///
/// On failure, the `Vec<String>` returned by [`verify`] / [`verify_module`]
/// carries one or more `V1`..`V9`-prefixed reasons and never a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    /// Always `true` for a [`VerifiedModule`].
    pub accepted: bool,
    /// Recomputed canonical module hash (section 8 hash input).
    pub module_hash: [u8; 32],
    /// Recomputed canonical semantic contract hash.
    pub semantic_contract_hash: [u8; 32],
    /// Empty on success; otherwise `V1`..`V9`-prefixed diagnostics.
    pub failures: Vec<String>,
}

/// Unforgeable verification token: the sole entry point to the interpreter.
#[derive(Clone, Debug)]
pub struct VerifiedModule {
    module: ScModule,
    report: VerificationReport,
}

impl VerifiedModule {
    /// Borrow the verified canonical module.
    pub fn module(&self) -> &ScModule {
        &self.module
    }

    /// Borrow the verification report.
    pub fn report(&self) -> &VerificationReport {
        &self.report
    }
}

/// Verify a canonical `LBM02SC` byte image against `policy`.
///
/// Returns `Err(Vec<String>)` with `V1`..`V9` prefixes on any rejection.
pub fn verify(bytes: &[u8], policy: &VerifyPolicy) -> Result<VerifiedModule, Vec<String>> {
    let mut failures = Vec::new();
    checks::check_v1_bytes(bytes, &mut failures);
    if !failures.is_empty() {
        return Err(failures);
    }
    match decode_module_with_binding(bytes) {
        Ok((module, binding)) => verify_decoded(&module, policy, Some(binding)),
        Err(err) => {
            failures.push(classify_decode_error(err));
            Err(failures)
        }
    }
}

/// Verify an already decoded [`ScModule`] against `policy`.
///
/// Re-encodes the canonical section framing (V1) and runs V2–V9. The caller
/// must have obtained `module` from a canonical binary; [`verify`] is the
/// byte-level entry point.
pub fn verify_module(
    module: &ScModule,
    policy: &VerifyPolicy,
) -> Result<VerifiedModule, Vec<String>> {
    verify_decoded(module, policy, None)
}

fn verify_decoded(
    module: &ScModule,
    policy: &VerifyPolicy,
    decoded_binding: Option<EvidenceBinding>,
) -> Result<VerifiedModule, Vec<String>> {
    let mut failures = Vec::new();
    // Either the byte-level decoder already proved canonical framing and
    // computed the binding, or one canonical encode pass supplies both.
    let binding = checks::check_v1_canonical(module, decoded_binding, &mut failures);
    checks::check_v2(module, policy, &mut failures);
    stack::check_functions(module, &mut failures);
    checks::check_v4(module, &mut failures);
    checks::check_v5(
        module,
        binding.as_ref().map(|b| &b.semantic_contract_hash),
        &mut failures,
    );
    checks::check_v6(module, &mut failures);
    checks::check_v7(module, policy, &mut failures);
    checks::check_v8(module, policy, &mut failures);
    checks::check_v9(
        module,
        binding.as_ref().map(|b| &b.module_hash),
        &mut failures,
    );

    let report = VerificationReport {
        accepted: failures.is_empty(),
        module_hash: binding
            .as_ref()
            .map(|b| b.module_hash)
            .unwrap_or(module.evidence_binding.module_hash),
        semantic_contract_hash: binding
            .as_ref()
            .map(|b| b.semantic_contract_hash)
            .unwrap_or(module.evidence_binding.semantic_contract_hash),
        failures,
    };
    if report.accepted {
        Ok(VerifiedModule {
            module: module.clone(),
            report,
        })
    } else {
        Err(report.failures)
    }
}

fn classify_decode_error(err: ScError) -> String {
    if err == ScError::HashMismatch {
        return "V9: evidence binding hash mismatch: recomputed module_hash does not match EVIDENCE_BINDING.module_hash (or ksir/semantic_contract hash)".to_string();
    }
    let prefix = match &err {
        ScError::DepthExceeded
        | ScError::InvalidTypeIndex
        | ScError::LimitExceeded
        | ScError::LengthOverflow => "V2",
        ScError::InvalidDomain | ScError::InvalidStatus => "V5",
        ScError::InvalidTag
        | ScError::InvalidBool
        | ScError::TypeMismatch
        | ScError::InvalidContract => "V4",
        _ => "V1",
    };
    format!("{prefix}: canonical decode rejected: {err}")
}
