//! Deterministic fuel-only interpreter and execution evidence for `LBM02SC`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod evidence;
mod interp;

#[cfg(test)]
mod tests;

pub use evidence::{ExecutionEvidence, evidence_digest};

use lbm_sc_core::{ScHash, ScSpan, ScTrap, ScValue};

/// Version of this runtime, recorded in execution evidence.
pub const RUNTIME_VERSION: &str = "0.2.0";

/// Terminal status of an execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunStatus {
    /// Execution returned normally with outputs.
    Returned,
    /// Execution trapped with a stable `ScTrap` identifier.
    Trapped(ScTrap),
}

/// Result of executing a verified module.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunResult {
    /// Terminal status.
    pub status: RunStatus,
    /// Returned values (empty on trap).
    pub outputs: Vec<ScValue>,
    /// Fuel units consumed.
    pub fuel_consumed: u64,
    /// Peak metered memory in bytes.
    pub memory_peak: u64,
    /// Source span of the instruction that trapped, when available.
    ///
    /// Diagnostic-only: never part of `ExecutionEvidence` or `evidence_digest`.
    pub trap_span: Option<ScSpan>,
}

/// Host capability invocation interface.
///
/// Only one `Bytes` argument is passed and one `Bytes` value expected in
/// return, matching the verifier's static `CapCall` signature.
pub trait Host {
    /// Invoke capability grant `index` with `arg` on behalf of `module`.
    fn invoke_capability(
        &mut self,
        index: u32,
        arg: &ScValue,
        module: &lbm_sc_core::ScModule,
    ) -> Result<ScValue, ScTrap>;
}

/// Deny-by-default host that rejects every capability invocation.
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllHost;

impl Host for DenyAllHost {
    fn invoke_capability(
        &mut self,
        _index: u32,
        _arg: &ScValue,
        _module: &lbm_sc_core::ScModule,
    ) -> Result<ScValue, ScTrap> {
        Err(ScTrap::TypeMismatch)
    }
}

/// Execution outcome pairing the interpreter result with its evidence record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    /// Interpreter result.
    pub result: RunResult,
    /// Deterministic evidence record (with `timestamp == 0`).
    pub evidence: ExecutionEvidence,
}

/// Execute a [`lbm_sc_verifier::VerifiedModule`] (ADR-013: no bypass path).
///
/// Execution is deterministic fuel-only: `timestamp` is fixed at `0` and the
/// caller may overwrite it when producing external evidence.
pub fn run(
    verified: &lbm_sc_verifier::VerifiedModule,
    inputs: &[ScValue],
    host: &mut dyn Host,
    policy_hash: ScHash,
) -> RunOutcome {
    interp::execute(verified, inputs, host, policy_hash)
}
