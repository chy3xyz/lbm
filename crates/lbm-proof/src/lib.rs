//! `lbm-proof`: formal properties for LBM 0.1 functions.
//!
//! Proofs are *about a verified module* and never replace verification: the
//! property engine consumes a [`VerifiedModule`] (so syntax, types, SSA,
//! effects, capabilities and resources are already established) and answers
//! behavioural questions the six static check families do not:
//!
//! * does this pure function ever trap?
//! * can an arithmetic instruction overflow?
//! * can a division see a zero divisor?
//! * does every return produce one constant value?
//!
//! Three engines are provided, in increasing order of generality:
//!
//! 1. **Interval abstract interpretation** ([`prove_static`]) — sound for all
//!    `u64` inputs, acyclic functions only, precision limited but fast.
//! 2. **Bounded exhaustive model checking** ([`check_bounded`]) — enumerates
//!    every input in a [`BoundedDomain`] and runs the reference interpreter;
//!    a violation yields a concrete counterexample, a proof is scoped to the
//!    enumerated cases and is independently re-checkable via
//!    [`ProofRecord::verify`].
//! 3. **SMT-LIB2 obligation export** ([`smtlib2`]) — a bit-vector encoding of
//!    the violation condition for an external solver (`(check-sat)` returning
//!    `unsat` means the property holds for all 64-bit inputs).
//!
//! Proof records are descriptive evidence, not authority: nothing in the
//! verifier or runtime trusts a proof record, and a proof never widens a
//! `VerifyPolicy`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod bmc;
mod interval;
mod smt;
mod solver;

use lbm_core::FunctionId;
use lbm_hash::sha256;
use lbm_verifier::VerifiedModule;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use smt::smtlib2;
pub use solver::{SolverConfig, SolverOutcome, solve_with_solver};

/// Behavioural property to establish for one function.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Property {
    /// Every execution terminates with `RETURN` (no overflow, no division by
    /// zero, no explicit `TRAP`, no resource exhaustion).
    NoTrap,
    /// No `ADD`/`SUB`/`MUL` ever traps with `OVERFLOW`.
    NoOverflow,
    /// No `DIV` ever sees a zero divisor.
    NoDivisionByZero,
    /// Every returning execution produces exactly these `u64` values.
    ReturnsConstant(Vec<u64>),
}

impl Property {
    /// Stable textual name of the property (used in certificates and digests).
    pub fn name(&self) -> String {
        match self {
            Self::NoTrap => "NO_TRAP".into(),
            Self::NoOverflow => "NO_OVERFLOW".into(),
            Self::NoDivisionByZero => "NO_DIVISION_BY_ZERO".into(),
            Self::ReturnsConstant(values) => format!(
                "RETURNS_CONSTANT({})",
                values
                    .iter()
                    .map(u64::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
        }
    }
}

/// Finite input domain for bounded model checking: every `u64` parameter
/// ranges over `0..=max_u64` (inclusive); boolean parameters range over both
/// values. Parameters of any other type are unsupported.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundedDomain {
    /// Inclusive upper bound for every `u64` parameter.
    pub max_u64: u64,
}

impl BoundedDomain {
    /// Create a domain `0..=max_u64` for `u64` parameters.
    pub fn new(max_u64: u64) -> Self {
        Self { max_u64 }
    }
}

/// One concrete input value in a counterexample.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConcreteValue {
    /// A concrete 64-bit unsigned value.
    U64(u64),
    /// A concrete boolean value.
    Bool(bool),
    /// A value of another type rendered as text.
    Other(String),
}

/// How a proof was established.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofMethod {
    /// Interval abstract interpretation over all `u64` inputs.
    StaticInterval {
        /// Number of blocks in the analysed function.
        blocks: usize,
    },
    /// Exhaustive execution over a finite domain.
    BoundedEnumeration {
        /// Input domain that was enumerated.
        domain: BoundedDomain,
        /// Number of input cases checked.
        cases: u64,
    },
}

/// Verdict recorded in a proof record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    /// The property holds for every input.
    Proved,
    /// A counterexample was found.
    Refuted,
}

/// Concrete input that violates a property.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counterexample {
    /// Concrete arguments that violate the property.
    pub inputs: Vec<ConcreteValue>,
    /// Execution status label, e.g. `TRAPPED(1)` or `RETURNED`.
    pub status: String,
    /// Outputs produced before the violation (empty when it trapped).
    pub outputs: Vec<ConcreteValue>,
}

/// Self-describing proof record. `digest` binds every field; `verify`
/// re-establishes the claim from the module instead of trusting the record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofRecord {
    /// Hex module hash the proof applies to.
    pub module_hash: String,
    /// Entry function the proof applies to.
    pub function: u32,
    /// Property that was checked.
    pub property: Property,
    /// How the verdict was established.
    pub method: ProofMethod,
    /// Resulting verdict.
    pub verdict: Verdict,
    /// Hex digest binding every field of the record.
    pub digest: String,
}

/// Outcome of a proof attempt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProofResult {
    /// Property established, with its proof record.
    Proved(ProofRecord),
    /// Property violated, with a counterexample and the record.
    Refuted(Counterexample, ProofRecord),
    /// Engine could not decide, with a reason.
    Unknown(String),
}

/// Errors returned by the proof engine.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum ProofError {
    /// The requested function id is not present in the module.
    #[error("function {0} does not exist")]
    MissingFunction(FunctionId),
    /// The module or property is outside what this engine supports.
    #[error("unsupported for this proof engine: {0}")]
    Unsupported(String),
    /// The bounded domain exceeds the enumeration cap.
    #[error("bounded domain has {0} cases, which exceeds the enumeration cap")]
    DomainTooLarge(u64),
    /// The interpreter failed while checking a concrete input.
    #[error("interpreter failed while checking a concrete input: {0}")]
    Interpreter(String),
    /// A proof record failed validation.
    #[error("invalid proof record: {0}")]
    InvalidRecord(String),
    /// An interval certificate failed re-checking.
    #[error("invalid interval certificate: {0}")]
    InvalidCertificate(String),
    /// The external solver process failed or returned an invalid model.
    #[error("external solver failed: {0}")]
    Solver(String),
}

/// Abstract value tracked by the interval domain (ADR-016). Used in
/// re-checkable [`IntervalCertificate`]s and exposed for tooling.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AbstractValue {
    /// Inclusive `u64` interval.
    U64 {
        /// Lower bound.
        lo: u64,
        /// Upper bound.
        hi: u64,
    },
    /// `None` = either boolean.
    Bool(Option<bool>),
    /// Unknown type or value not tracked.
    Top,
}

/// Abstract state recorded for one block of an interval certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntervalBlockState {
    /// `BlockId` raw value.
    pub block: u32,
    /// Abstract environment at block entry (after joining predecessor
    /// transfers): `(ValueId raw, value)` sorted by value id.
    pub entry: Vec<(u32, AbstractValue)>,
    /// Abstract environment after all instructions of the block.
    pub after: Vec<(u32, AbstractValue)>,
}

/// Self-describing interval proof certificate, re-checkable without running
/// the abstract interpreter's fixpoint (ADR-016). Covers functions without
/// internal `CALL`s that pass `prove_static`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntervalCertificate {
    /// Hex module hash the certificate applies to.
    pub module_hash: String,
    /// Entry function the certificate applies to.
    pub function: u32,
    /// Property the certificate establishes.
    pub property: Property,
    /// Recorded abstract state per block.
    pub blocks: Vec<IntervalBlockState>,
    /// Hex digest binding the fields above.
    pub digest: String,
}

/// Compute the digest binding an interval certificate's fields.
pub fn interval_certificate_digest(
    module_hash: &str,
    function: u32,
    property: &Property,
    blocks: &[IntervalBlockState],
) -> Result<String, ProofError> {
    let body = serde_json::to_string(&(module_hash, function, property.name(), blocks)).map_err(
        |error| ProofError::Unsupported(format!("cannot serialize certificate: {error}")),
    )?;
    Ok(lbm_hash::sha256(format!("LBM-INTERVAL-CERT-V0.1|{body}").as_bytes()).to_hex())
}

fn validate_target(module: &VerifiedModule, function: FunctionId) -> Result<(), ProofError> {
    let ir = module.module().module();
    let Some(target) = ir.function(function) else {
        return Err(ProofError::MissingFunction(function));
    };
    if !target.signature.effects.is_pure() || !ir.effects.declared.is_pure() {
        return Err(ProofError::Unsupported(
            "proof engines only cover pure functions (no capability calls or effects)".into(),
        ));
    }
    let calls_capability = target.blocks.iter().any(|block| {
        block.instructions.iter().any(|instruction| {
            lbm_opcode::lookup(instruction.opcode)
                .is_some_and(|definition| definition.dynamic_effect)
        })
    });
    if calls_capability {
        return Err(ProofError::Unsupported(
            "proof engines do not model capability calls; the function must be closed".into(),
        ));
    }
    Ok(())
}

/// Run every engine: interval proof first, bounded enumeration as fallback.
pub fn prove(
    module: &VerifiedModule,
    function: FunctionId,
    property: &Property,
    domain: &BoundedDomain,
) -> Result<ProofResult, ProofError> {
    validate_target(module, function)?;
    match prove_static(module, function, property)? {
        ProofResult::Proved(record) => Ok(ProofResult::Proved(record)),
        ProofResult::Refuted(counterexample, record) => {
            Ok(ProofResult::Refuted(counterexample, record))
        }
        ProofResult::Unknown(_) => check_bounded(module, function, property, domain),
    }
}

/// Interval abstract interpretation over every `u64` input. Acyclic functions
/// only; an inconclusive analysis yields [`ProofResult::Unknown`].
pub fn prove_static(
    module: &VerifiedModule,
    function: FunctionId,
    property: &Property,
) -> Result<ProofResult, ProofError> {
    validate_target(module, function)?;
    let target = module
        .module()
        .module()
        .function(function)
        .ok_or(ProofError::MissingFunction(function))?;
    match interval::prove(module, target, property)? {
        Some(blocks) => {
            let record = make_record(
                module,
                function,
                property,
                ProofMethod::StaticInterval { blocks },
                Verdict::Proved,
            );
            Ok(ProofResult::Proved(record))
        }
        None => Ok(ProofResult::Unknown(
            "interval analysis is inconclusive for this property".into(),
        )),
    }
}

/// Like [`prove_static`], and additionally returns a re-checkable
/// [`IntervalCertificate`] when the property is proved by the intraprocedural
/// interval analysis. Functions with internal `CALL`s or requiring bounded
/// enumeration yield `None` for the certificate.
pub fn prove_static_certified(
    module: &VerifiedModule,
    function: FunctionId,
    property: &Property,
) -> Result<(ProofResult, Option<IntervalCertificate>), ProofError> {
    validate_target(module, function)?;
    let target = module
        .module()
        .module()
        .function(function)
        .ok_or(ProofError::MissingFunction(function))?;
    if let Some(certificate) = interval::certificate(module, target, property)? {
        let record = make_record(
            module,
            function,
            property,
            ProofMethod::StaticInterval {
                blocks: target.blocks.len(),
            },
            Verdict::Proved,
        );
        return Ok((ProofResult::Proved(record), Some(certificate)));
    }
    let outcome = prove_static(module, function, property)?;
    Ok((outcome, None))
}

/// Re-check an [`IntervalCertificate`] locally against the verified module
/// and property. Does not run the fixpoint or any engine; fails with
/// [`ProofError::InvalidCertificate`] when any state, transfer or the final
/// claim does not hold.
pub fn check_interval_certificate(
    module: &VerifiedModule,
    function: FunctionId,
    property: &Property,
    certificate: &IntervalCertificate,
) -> Result<(), ProofError> {
    validate_target(module, function)?;
    let target = module
        .module()
        .module()
        .function(function)
        .ok_or(ProofError::MissingFunction(function))?;
    interval::check_certificate(module, target, certificate, property)
}

/// Exhaustively execute the function over `domain`. Deterministic; used both
/// for proofs and to re-check bounded proof records.
pub fn check_bounded(
    module: &VerifiedModule,
    function: FunctionId,
    property: &Property,
    domain: &BoundedDomain,
) -> Result<ProofResult, ProofError> {
    validate_target(module, function)?;
    let target = module
        .module()
        .module()
        .function(function)
        .ok_or(ProofError::MissingFunction(function))?;
    match bmc::check(module, target, property, domain)? {
        bmc::Outcome::Proved { cases } => {
            let record = make_record(
                module,
                function,
                property,
                ProofMethod::BoundedEnumeration {
                    domain: *domain,
                    cases,
                },
                Verdict::Proved,
            );
            Ok(ProofResult::Proved(record))
        }
        bmc::Outcome::Refuted(counterexample) => {
            let record = make_record(
                module,
                function,
                property,
                ProofMethod::BoundedEnumeration {
                    domain: *domain,
                    cases: 1,
                },
                Verdict::Refuted,
            );
            Ok(ProofResult::Refuted(counterexample, record))
        }
    }
}

fn make_record(
    module: &VerifiedModule,
    function: FunctionId,
    property: &Property,
    method: ProofMethod,
    verdict: Verdict,
) -> ProofRecord {
    let module_hash = module.module_hash().to_hex();
    let digest = record_digest(&module_hash, function.raw(), property, &method, verdict);
    ProofRecord {
        module_hash,
        function: function.raw(),
        property: property.clone(),
        method,
        verdict,
        digest,
    }
}

fn record_digest(
    module_hash: &str,
    function: u32,
    property: &Property,
    method: &ProofMethod,
    verdict: Verdict,
) -> String {
    let method_text = match method {
        ProofMethod::StaticInterval { blocks } => format!("static-interval:{blocks}"),
        ProofMethod::BoundedEnumeration { domain, cases } => {
            format!("bounded-enumeration:{}:{cases}", domain.max_u64)
        }
    };
    let material = format!(
        "LBM-PROOF-V0.1|{module_hash}|f{function}|{}|{method_text}|{}",
        property.name(),
        match verdict {
            Verdict::Proved => "PROVED",
            Verdict::Refuted => "REFUTED",
        }
    );
    sha256(material.as_bytes()).to_hex()
}

impl ProofRecord {
    /// Independently re-establish this record's claim against `module`:
    /// the module hash, function id, method, verdict and digest must all match
    /// a fresh run of the recorded engine. A forged record is rejected here.
    pub fn verify(&self, module: &VerifiedModule, function: FunctionId) -> Result<(), ProofError> {
        if self.module_hash != module.module_hash().to_hex() {
            return Err(ProofError::InvalidRecord(
                "module hash does not match the verified module".into(),
            ));
        }
        if self.function != function.raw() {
            return Err(ProofError::InvalidRecord(
                "function id does not match".into(),
            ));
        }
        if self.verdict != Verdict::Proved {
            return Err(ProofError::InvalidRecord(
                "only PROVED records can be verified as certificates".into(),
            ));
        }
        let recomputed = record_digest(
            &self.module_hash,
            self.function,
            &self.property,
            &self.method,
            self.verdict,
        );
        if recomputed != self.digest {
            return Err(ProofError::InvalidRecord(
                "digest does not bind the record fields".into(),
            ));
        }
        let fresh = match &self.method {
            ProofMethod::StaticInterval { .. } => prove_static(module, function, &self.property)?,
            ProofMethod::BoundedEnumeration { domain, .. } => {
                check_bounded(module, function, &self.property, domain)?
            }
        };
        match fresh {
            ProofResult::Proved(record) if record == *self => Ok(()),
            _ => Err(ProofError::InvalidRecord(
                "re-running the recorded engine did not reproduce the proof".into(),
            )),
        }
    }
}
