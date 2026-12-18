//! `lbm-runtime`: execution lifecycle and policy binding.
//!
//! `lbm-runtime` is more than a thin wrapper around the interpreter. It owns the
//! lifecycle around an execution:
//!
//! 1. **Policy binding** — a [`VerifiedModule`] accepted under policy A must not
//!    silently run under a looser deployment. The runtime records the expected
//!    policy hash and refuses modules verified under another policy.
//! 2. **Integrity re-check** — the canonical bytes are re-hashed before every
//!    execution. The runtime trusts nothing it did not just recompute.
//! 3. **Capability mediation** — execution only reaches the host through a
//!    [`CapabilityHost`]; the runtime never widens the module's authority.
//! 4. **Evidence recording** — every run yields an [`ExecutionEvidence`].
//!
//! The runtime also refuses any `VerifiedModule` whose report is not accepted.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use lbm_capability::CapabilityHost;
use lbm_core::{FunctionId, Hash256, VERIFIER_VERSION};
use lbm_evidence::{ExecutionEvidence, unix_timestamp};
use lbm_hash::module_hash;
use lbm_interpreter::{
    EventSink, ExecutionConfig, ExecutionResult, NoopEventSink, RuntimeError as InterpreterError,
    Value, execute_with_events, outputs_digest,
};
use lbm_verifier::{VerificationReport, VerifiedModule, VerifyPolicy, verify};
use thiserror::Error;

/// Reasons the runtime refuses to execute a module or an execution failed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RuntimeError {
    /// The module was verified under `actual` but the runtime is bound to `expected`.
    #[error(
        "policy binding mismatch: module was verified under {actual}, runtime expects {expected}"
    )]
    PolicyMismatch {
        /// Policy hash the runtime is bound to.
        expected: Hash256,
        /// Policy hash recorded in the module's verification report.
        actual: Hash256,
    },
    /// The canonical bytes no longer hash to the verified module hash.
    #[error("module integrity check failed at load time: bytes no longer match module hash")]
    IntegrityFailure,
    /// The verification report was not marked accepted.
    #[error("verification report is not accepted; refusing to execute")]
    UnacceptedModule,
    /// Re-verifying the module under the bound policy produced diagnostics.
    #[error("policy re-verification rejected the module: {0}")]
    ReverifyFailed(String),
    /// The interpreter returned an error.
    #[error("interpreter error: {0}")]
    Interpreter(#[from] InterpreterError),
}

/// Outcome of a runtime execution: the result plus the evidence record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeOutcome {
    /// Result of the executed entry function (outputs, events, fuel, memory).
    pub result: ExecutionResult,
    /// Evidence record describing this execution.
    pub evidence: ExecutionEvidence,
}

/// Execution configuration bound to a policy hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Runtime {
    execution: ExecutionConfig,
    bound_policy_hash: Option<Hash256>,
}

impl Runtime {
    /// Create a runtime with the given execution configuration, unbound to any policy.
    pub fn new(execution: ExecutionConfig) -> Self {
        Self {
            execution,
            bound_policy_hash: None,
        }
    }

    /// Bind this runtime to a specific verification policy. When bound, only
    /// modules verified under exactly that policy (same content hash) run.
    pub fn bind_policy(mut self, policy: &VerifyPolicy) -> Self {
        self.bound_policy_hash = Some(policy.hash());
        self
    }

    /// Policy hash this runtime is bound to, if [`Runtime::bind_policy`] was called.
    pub fn bound_policy_hash(&self) -> Option<Hash256> {
        self.bound_policy_hash
    }

    /// Execute the entry function of a verified module with no inputs.
    pub fn run(
        &self,
        verified: &VerifiedModule,
        host: &mut dyn CapabilityHost,
    ) -> Result<RuntimeOutcome, RuntimeError> {
        self.run_with_inputs(verified, &[], host)
    }

    /// Like [`Runtime::run`] and delivers execution events to `sink`.
    pub fn run_with_events(
        &self,
        verified: &VerifiedModule,
        host: &mut dyn CapabilityHost,
        sink: &mut dyn EventSink,
    ) -> Result<RuntimeOutcome, RuntimeError> {
        self.run_inner(verified, None, &[], host, sink)
    }

    /// Execute with explicit inputs for the entry block arguments.
    pub fn run_with_inputs(
        &self,
        verified: &VerifiedModule,
        inputs: &[Value],
        host: &mut dyn CapabilityHost,
    ) -> Result<RuntimeOutcome, RuntimeError> {
        let mut sink = NoopEventSink;
        self.run_inner(verified, None, inputs, host, &mut sink)
    }

    /// Like [`Runtime::run_with_inputs`] and delivers execution events to
    /// `sink` (ADR-017).
    pub fn run_with_inputs_and_events(
        &self,
        verified: &VerifiedModule,
        inputs: &[Value],
        host: &mut dyn CapabilityHost,
        sink: &mut dyn EventSink,
    ) -> Result<RuntimeOutcome, RuntimeError> {
        self.run_inner(verified, None, inputs, host, sink)
    }

    /// Execute a specific function of the module with explicit inputs.
    ///
    /// `run` / `run_with_inputs` always select the first function; hosts that
    /// want to call another exported function by id use this entry point. The
    /// same lifecycle guards (report, policy binding, integrity re-hash) apply.
    pub fn run_function(
        &self,
        verified: &VerifiedModule,
        function: FunctionId,
        inputs: &[Value],
        host: &mut dyn CapabilityHost,
    ) -> Result<RuntimeOutcome, RuntimeError> {
        let mut sink = NoopEventSink;
        self.run_inner(verified, Some(function), inputs, host, &mut sink)
    }

    /// Like [`Runtime::run_function`] and delivers execution events to `sink`.
    pub fn run_function_with_events(
        &self,
        verified: &VerifiedModule,
        function: FunctionId,
        inputs: &[Value],
        host: &mut dyn CapabilityHost,
        sink: &mut dyn EventSink,
    ) -> Result<RuntimeOutcome, RuntimeError> {
        self.run_inner(verified, Some(function), inputs, host, sink)
    }

    fn run_inner(
        &self,
        verified: &VerifiedModule,
        function: Option<FunctionId>,
        inputs: &[Value],
        host: &mut dyn CapabilityHost,
        sink: &mut dyn EventSink,
    ) -> Result<RuntimeOutcome, RuntimeError> {
        // 1. The token must carry an accepted report.
        let report = verified.report();
        if !report.accepted() {
            return Err(RuntimeError::UnacceptedModule);
        }
        // 2. Policy binding.
        if let Some(expected) = self.bound_policy_hash {
            if expected != verified.policy_hash() {
                return Err(RuntimeError::PolicyMismatch {
                    expected,
                    actual: verified.policy_hash(),
                });
            }
        }
        // 3. Integrity: recompute the hash from bytes; runtime trusts nothing else.
        if module_hash(verified.module().bytes()) != verified.module_hash() {
            return Err(RuntimeError::IntegrityFailure);
        }
        // 4. Execute through the interpreter; nothing is trusted beyond the token.
        let function_id = match function {
            Some(id) => id,
            None => verified
                .module()
                .module()
                .functions
                .first()
                .map(|function| function.id)
                .ok_or(RuntimeError::Interpreter(
                    InterpreterError::MissingFunction(FunctionId(0)),
                ))?,
        };
        let result =
            execute_with_events(verified, function_id, inputs, &self.execution, host, sink)?;

        let evidence = ExecutionEvidence::new(
            verified.module_hash(),
            verified.policy_hash(),
            result.status.label(),
            result.fuel_consumed,
            result.memory_peak,
            outputs_digest(&result.outputs),
            result.outputs.len(),
            result.emitted.len(),
        );
        Ok(RuntimeOutcome { result, evidence })
    }
}

/// Convenience helper: re-run the verifier against the policy the runtime is
/// bound to and compare the outcome with the supplied report. Used by hosts that
/// accept untrusted modules plus a certificate and want a second opinion.
pub fn reverify_against_policy(
    verified: &VerifiedModule,
    policy: &VerifyPolicy,
) -> Result<VerificationReport, RuntimeError> {
    match verify(verified.module(), policy) {
        Ok(reverified) => {
            if reverified.module_hash() != verified.module_hash() {
                return Err(RuntimeError::IntegrityFailure);
            }
            Ok(reverified.report().clone())
        }
        Err(error) => Err(RuntimeError::ReverifyFailed(error.to_string())),
    }
}

/// Version of the runtime pipeline (matches the verifier version it pairs with).
pub fn runtime_version() -> &'static str {
    VERIFIER_VERSION
}

/// Timestamp helper re-exported for hosts building their own evidence records.
pub fn now() -> u64 {
    unix_timestamp()
}
