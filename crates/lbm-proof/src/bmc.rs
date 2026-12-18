//! Bounded exhaustive model checking: enumerate inputs in a finite domain,
//! run the reference interpreter and look for a violating execution.
//!
//! Enumeration is parallelised across available cores for large domains while
//! remaining deterministic: the counterexample is always the violating case
//! with the smallest case index (ADR-016).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lbm_capability::DenyAllHost;
use lbm_core::{FunctionId, TrapCode, trap};
use lbm_interpreter::{ExecutionConfig, ExecutionResult, ExecutionStatus, Value, execute};
use lbm_ir::{Function, Module};
use lbm_types::TypeKind;
use lbm_verifier::VerifiedModule;

use crate::{BoundedDomain, ConcreteValue, Counterexample, ProofError, Property};

/// Hard cap on the number of enumerated inputs.
pub const MAX_CASES: u64 = 1_000_000;
/// Domains below this size run sequentially (thread setup is not worth it).
const PARALLEL_THRESHOLD: u64 = 256;
/// Upper bound on worker threads regardless of core count.
const MAX_WORKERS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParamKind {
    U64,
    Bool,
}

pub(crate) enum Outcome {
    Proved { cases: u64 },
    Refuted(Counterexample),
}

fn param_kinds(module: &Module, function: &Function) -> Result<Vec<ParamKind>, ProofError> {
    function
        .signature
        .params
        .iter()
        .map(
            |ty| match module.types.get(*ty).map(|definition| &definition.kind) {
                Some(TypeKind::U64) => Ok(ParamKind::U64),
                Some(TypeKind::Bool) => Ok(ParamKind::Bool),
                _ => Err(ProofError::Unsupported(
                    "bounded model checking supports u64 and bool parameters only".into(),
                )),
            },
        )
        .collect()
}

/// Total cases for a domain, or an error when the count exceeds [`MAX_CASES`].
pub(crate) fn case_count(kinds: &[ParamKind], domain: &BoundedDomain) -> Result<u64, ProofError> {
    let mut cases: u64 = 1;
    for kind in kinds {
        let width = match kind {
            ParamKind::U64 => domain
                .max_u64
                .checked_add(1)
                .ok_or(ProofError::DomainTooLarge(u64::MAX))?,
            ParamKind::Bool => 2,
        };
        cases = cases
            .checked_mul(width)
            .ok_or(ProofError::DomainTooLarge(u64::MAX))?;
        if cases > MAX_CASES {
            return Err(ProofError::DomainTooLarge(cases));
        }
    }
    Ok(cases)
}

fn evaluation_config() -> ExecutionConfig {
    // Bounded enumeration needs no wall-clock guard: `timeout_ms: 0` keeps
    // evaluation deterministic (fuel-only) and each case is finite anyway.
    ExecutionConfig {
        fuel_limit: u64::MAX,
        memory_limit: u64::MAX,
        timeout_ms: 0,
    }
}

/// Execute one concrete input and report whether it violates `property`.
pub(crate) fn evaluate(
    module: &VerifiedModule,
    function: FunctionId,
    inputs: &[Value],
    property: &Property,
) -> Result<(ExecutionResult, bool), ProofError> {
    let config = evaluation_config();
    let mut host = DenyAllHost;
    let result = execute(module, function, inputs, &config, &mut host)
        .map_err(|error| ProofError::Interpreter(error.to_string()))?;
    let violates = violates(property, &result.status, &result.outputs);
    Ok((result, violates))
}

/// Concrete inputs that violate `property`, if any. Used to validate an
/// external solver's model against the reference interpreter.
pub(crate) fn counterexample_for_inputs(
    module: &VerifiedModule,
    function: FunctionId,
    property: &Property,
    inputs: &[Value],
) -> Result<Option<Counterexample>, ProofError> {
    let (result, violates) = evaluate(module, function, inputs, property)?;
    Ok(violates.then(|| Counterexample {
        inputs: inputs.iter().map(concrete_value).collect(),
        status: result.status.label(),
        outputs: result.outputs.iter().map(concrete_value).collect(),
    }))
}

fn evaluate_case(
    module: &VerifiedModule,
    function: FunctionId,
    inputs: &[Value],
    property: &Property,
) -> Result<Option<Counterexample>, ProofError> {
    let (result, violates) = evaluate(module, function, inputs, property)?;
    Ok(violates.then(|| Counterexample {
        inputs: inputs.iter().map(concrete_value).collect(),
        status: result.status.label(),
        outputs: result.outputs.iter().map(concrete_value).collect(),
    }))
}

type Found = Option<(u64, Counterexample)>;

struct SearchSpec {
    range: std::ops::Range<u64>,
    chunk: u64,
}

fn search_range(
    module: &VerifiedModule,
    function_id: FunctionId,
    kinds: &[ParamKind],
    domain: &BoundedDomain,
    property: &Property,
    spec: &SearchSpec,
    next_chunk: &AtomicU64,
) -> Result<Found, ProofError> {
    let mut best: Found = None;
    loop {
        let start = next_chunk.fetch_add(spec.chunk, Ordering::Relaxed);
        if start >= spec.range.end {
            break;
        }
        let end = (start + spec.chunk).min(spec.range.end);
        for case in start..end {
            let inputs = decode_case(kinds, domain, case);
            if let Some(counterexample) = evaluate_case(module, function_id, &inputs, property)? {
                // Keep the smallest violating case index for determinism.
                if best.as_ref().is_none_or(|(index, _)| case < *index) {
                    best = Some((case, counterexample));
                }
            }
        }
    }
    Ok(best)
}

pub(crate) fn check(
    module: &VerifiedModule,
    function: &Function,
    property: &Property,
    domain: &BoundedDomain,
) -> Result<Outcome, ProofError> {
    let ir = module.module().module();
    let kinds = param_kinds(ir, function)?;
    let cases = case_count(&kinds, domain)?;

    let available = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(1);
    let workers = if cases >= PARALLEL_THRESHOLD && available > 1 {
        available.min(MAX_WORKERS).min(cases as usize)
    } else {
        1
    };

    if workers <= 1 {
        for case in 0..cases {
            let inputs = decode_case(&kinds, domain, case);
            if let Some(counterexample) = evaluate_case(module, function.id, &inputs, property)? {
                return Ok(Outcome::Refuted(counterexample));
            }
        }
        return Ok(Outcome::Proved { cases });
    }

    // Contiguous ranges per worker with dynamic small chunks: a worker keeps
    // its chunk of the index space, and the smallest violating index wins.
    let chunk = (cases / (workers as u64 * 4)).max(1);
    let next_chunk = Arc::new(AtomicU64::new(0));
    let per_worker = cases.div_ceil(workers as u64);
    let mut found: Vec<(u64, Counterexample)> = Vec::new();
    std::thread::scope(|scope| -> Result<(), ProofError> {
        let mut handles = Vec::with_capacity(workers);
        for worker in 0..workers {
            let range = (worker as u64 * per_worker).min(cases)
                ..(((worker as u64 + 1) * per_worker).min(cases));
            if range.is_empty() {
                continue;
            }
            let next_chunk = Arc::clone(&next_chunk);
            let kinds = kinds.clone();
            let spec = SearchSpec { range, chunk };
            handles.push(scope.spawn(move || -> Result<Found, ProofError> {
                search_range(
                    module,
                    function.id,
                    &kinds,
                    domain,
                    property,
                    &spec,
                    &next_chunk,
                )
            }));
        }
        for handle in handles {
            let result = handle
                .join()
                .map_err(|_| ProofError::Interpreter("worker thread panicked".into()))?;
            if let Some(pair) = result? {
                found.push(pair);
            }
        }
        Ok(())
    })?;
    if let Some((_, counterexample)) = found.into_iter().min_by_key(|(index, _)| *index) {
        return Ok(Outcome::Refuted(counterexample));
    }
    Ok(Outcome::Proved { cases })
}

fn decode_case(kinds: &[ParamKind], domain: &BoundedDomain, mut index: u64) -> Vec<Value> {
    let mut inputs = Vec::with_capacity(kinds.len());
    for kind in kinds {
        match kind {
            ParamKind::U64 => {
                let base = domain.max_u64 + 1;
                inputs.push(Value::U64(index % base));
                index /= base;
            }
            ParamKind::Bool => {
                inputs.push(Value::Bool(index % 2 == 1));
                index /= 2;
            }
        }
    }
    inputs
}

fn violates(property: &Property, status: &ExecutionStatus, outputs: &[Value]) -> bool {
    match property {
        Property::NoTrap => !matches!(status, ExecutionStatus::Returned),
        Property::NoOverflow => {
            matches!(status, ExecutionStatus::Trapped(code) if *code == trap::OVERFLOW)
        }
        Property::NoDivisionByZero => {
            matches!(status, ExecutionStatus::Trapped(code) if *code == trap::DIVISION_BY_ZERO)
        }
        Property::ReturnsConstant(expected) => {
            if !matches!(status, ExecutionStatus::Returned) {
                return true;
            }
            let actual: Vec<Option<u64>> = outputs
                .iter()
                .map(|value| match value {
                    Value::U64(inner) => Some(*inner),
                    _ => None,
                })
                .collect();
            actual.len() != expected.len()
                || actual
                    .iter()
                    .zip(expected.iter())
                    .any(|(actual, want)| actual != &Some(*want))
        }
    }
}

fn concrete_value(value: &Value) -> ConcreteValue {
    match value {
        Value::U64(inner) => ConcreteValue::U64(*inner),
        Value::Bool(inner) => ConcreteValue::Bool(*inner),
        other => ConcreteValue::Other(other.type_name().to_string()),
    }
}

// Keep TrapCode imported for documentation coherence even if unused in a build.
#[allow(dead_code)]
fn _trap_code_type(_: TrapCode) {}
