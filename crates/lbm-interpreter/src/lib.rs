//! `lbm-interpreter`: reference interpreter for *verified* modules.
//!
//! The interpreter only accepts a [`VerifiedModule`], so it never has to guess
//! whether an opcode is legal, an operand is defined or a branch target exists:
//! all of that was established statically. What remains is deterministic
//! execution plus runtime metering (fuel, memory, capability quota and output
//! size), with an optional wall-clock safety guard that is **off by default**.
//!
//! Determinism: in the default mode (`ExecutionConfig::timeout_ms == 0`,
//! fuel-only) the outcome depends only on the module, its inputs, host
//! behaviour (including the host's logical clock and revocation oracle) and
//! the budgets. No wall-clock reading influences the result. Setting
//! `timeout_ms > 0` enables a host-level wall-clock deadline capped by the
//! module's declared `resources.timeout_ms`; that mode is a safety net for
//! hosts that need one, not a deterministic execution mode. Even then the
//! clock is never visible to the program.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::HashMap;
use std::time::Instant;

use lbm_capability::{
    CAPABILITY_TIMEOUT_CODE, CapabilityHost, CapabilityRequest, GrantState, HostCallBudget,
    grant_state,
};
use lbm_core::{BlockId, FunctionId, TrapCode, ValueId, trap};
use lbm_hash::sha256;
use lbm_ir::{BasicBlock, Function, Immediate, Instruction, Module, Terminator};
use lbm_memory::MemoryMeter;
use lbm_opcode::{ids, lookup};
use lbm_verifier::VerifiedModule;
use thiserror::Error;

/// Caller-supplied execution limits.
///
/// * `fuel_limit` and `memory_limit` are deterministic budgets; the effective
///   limit is the tighter of the caller's value and the module's declared
///   budget.
/// * `timeout_ms == 0` (the default) means **no wall-clock deadline**:
///   execution is fuel-only and fully deterministic. A value `> 0` enables a
///   wall-clock safety guard, capped by the module's declared
///   `resources.timeout_ms`, and capability calls receive the remaining
///   budget via [`CapabilityHost::invoke_within`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionConfig {
    /// Caller fuel budget; the effective limit is the tighter of this and the module's.
    pub fuel_limit: u64,
    /// Caller memory budget in bytes; the effective limit is the tighter of this and the module's.
    pub memory_limit: u64,
    /// Wall-clock guard in milliseconds; `0` disables it (deterministic fuel-only mode).
    pub timeout_ms: u64,
}

impl Default for ExecutionConfig {
    fn default() -> Self {
        Self {
            fuel_limit: 1_000_000,
            memory_limit: 1 << 20,
            timeout_ms: 0,
        }
    }
}

/// Runtime value. Only the value classes reachable through the 0.1 opcode
/// registry are represented; the type checker already guaranteed alignment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// Unit value.
    Unit,
    /// Boolean value.
    Bool(bool),
    /// 64-bit unsigned integer.
    U64(u64),
    /// Byte string.
    Bytes(Vec<u8>),
    /// 256-bit hash.
    Hash256(lbm_core::Hash256),
}

impl Value {
    /// Name of the value's runtime type (`unit`, `bool`, `u64`, `bytes`, `hash256`).
    pub fn type_name(&self) -> &'static str {
        match self {
            Self::Unit => "unit",
            Self::Bool(_) => "bool",
            Self::U64(_) => "u64",
            Self::Bytes(_) => "bytes",
            Self::Hash256(_) => "hash256",
        }
    }

    /// Canonical value encoding used for output digests.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Unit => out.push(0),
            Self::Bool(value) => {
                out.push(1);
                out.push(u8::from(*value));
            }
            Self::U64(value) => {
                out.push(2);
                out.extend_from_slice(&value.to_le_bytes());
            }
            Self::Bytes(bytes) => {
                out.push(3);
                out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
                out.extend_from_slice(bytes);
            }
            Self::Hash256(hash) => {
                out.push(4);
                out.extend_from_slice(hash.as_bytes());
            }
        }
        out
    }

    /// Borrow the value as `u64` when it is one.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U64(value) => Some(*value),
            _ => None,
        }
    }

    /// Borrow the value as a hash when it is one.
    pub fn as_hash256(&self) -> Option<lbm_core::Hash256> {
        match self {
            Self::Hash256(hash) => Some(*hash),
            _ => None,
        }
    }
}

/// Terminal status of an execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionStatus {
    /// The entry function returned normally.
    Returned,
    /// Execution trapped with the given trap code.
    Trapped(TrapCode),
    /// Fuel budget was exhausted.
    FuelExhausted,
    /// Memory budget was exhausted.
    MemoryExhausted,
    /// Wall-clock deadline passed.
    Timeout,
    /// A capability call was denied by the host.
    CapabilityDenied,
    /// A capability grant was expired.
    CapabilityExpired,
    /// A capability grant was revoked.
    CapabilityRevoked,
    /// The emitted-output limit was exceeded.
    OutputLimitExceeded,
}

impl ExecutionStatus {
    /// Stable textual label used in evidence and CLI output.
    pub fn label(&self) -> String {
        match self {
            Self::Returned => "RETURNED".to_string(),
            Self::Trapped(code) => format!("TRAPPED({})", code.raw()),
            Self::FuelExhausted => "FUEL_EXHAUSTED".to_string(),
            Self::MemoryExhausted => "MEMORY_EXHAUSTED".to_string(),
            Self::Timeout => "TIMEOUT".to_string(),
            Self::CapabilityDenied => "CAPABILITY_DENIED".to_string(),
            Self::CapabilityExpired => "CAPABILITY_EXPIRED".to_string(),
            Self::CapabilityRevoked => "CAPABILITY_REVOKED".to_string(),
            Self::OutputLimitExceeded => "OUTPUT_LIMIT_EXCEEDED".to_string(),
        }
    }
}

/// Observability event emitted to an [`EventSink`] during execution
/// (ADR-017). Events are descriptive only: they never affect the result,
/// consume fuel, or grant authority. With [`NoopEventSink`] (the default for
/// [`execute`]) no event is constructed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutionEvent {
    /// A function frame started (top-level or through `CALL`).
    FunctionEntered {
        /// Function that was entered.
        function: FunctionId,
        /// Call depth (0 for the entry function).
        depth: u32,
    },
    /// A function frame returned normally.
    FunctionReturned {
        /// Function that returned.
        function: FunctionId,
        /// Call depth (0 for the entry function).
        depth: u32,
        /// Number of values returned by the function.
        outputs: usize,
    },
    /// A `CAP.CALL` passed lifecycle, quota and output-limit checks and is
    /// about to reach the host.
    CapabilityRequested {
        /// Capability table index the module called.
        capability: u32,
        /// Operation string from the module's capability declaration.
        operation: String,
    },
    /// Execution ended in a trap (overflow, division by zero, loop bound or
    /// explicit `TRAP`), reported once at the top level.
    TrapRaised {
        /// Trap code reported.
        code: TrapCode,
    },
    /// Execution finished with any status; always the last event.
    Finished {
        /// Status label (see [`ExecutionStatus::label`]).
        status: String,
        /// Total fuel consumed.
        fuel_consumed: u64,
        /// Peak metered memory in bytes.
        memory_peak: u64,
    },
}

/// Receiver of [`ExecutionEvent`]s. Implementations must not panic and
/// should be cheap; a callback cannot change execution.
pub trait EventSink {
    /// Receive one event; must not panic and should return quickly.
    fn on_event(&mut self, event: &ExecutionEvent);
}

/// Event sink that discards every event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NoopEventSink;

impl EventSink for NoopEventSink {
    fn on_event(&mut self, _event: &ExecutionEvent) {}
}

/// A `Vec<ExecutionEvent>` records every event in order.
impl EventSink for Vec<ExecutionEvent> {
    fn on_event(&mut self, event: &ExecutionEvent) {
        self.push(event.clone());
    }
}

/// Result of executing an entry function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionResult {
    /// Values returned by the entry function.
    pub outputs: Vec<Value>,
    /// Payloads emitted through `OUTPUT_EMIT`.
    pub emitted: Vec<Vec<u8>>,
    /// Total fuel consumed.
    pub fuel_consumed: u64,
    /// Peak metered memory in bytes.
    pub memory_peak: u64,
    /// Terminal execution status.
    pub status: ExecutionStatus,
}

impl ExecutionResult {
    /// True when execution returned normally.
    pub fn succeeded(&self) -> bool {
        matches!(self.status, ExecutionStatus::Returned)
    }
}

/// Request-level errors raised before or outside normal execution status.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RuntimeError {
    /// The requested entry function does not exist.
    #[error("function {0} does not exist")]
    MissingFunction(FunctionId),
    /// The entry block or a branch target does not exist.
    #[error("block {0} does not exist")]
    MissingBlock(lbm_core::BlockId),
    /// The caller passed the wrong number of entry inputs.
    #[error("input count mismatch: expected {expected}, got {actual}")]
    InputMismatch {
        /// Number of inputs the entry function expects.
        expected: usize,
        /// Number of inputs supplied.
        actual: usize,
    },
    /// A capability call failed with a host error.
    #[error("capability call failed: {0}")]
    CapabilityDenied(String),
    /// Total input bytes exceed the module's input limit.
    #[error("input size {actual} exceeds module input limit {limit}")]
    InputLimitExceeded {
        /// Module input limit in bytes.
        limit: u64,
        /// Total input size supplied.
        actual: u64,
    },
    /// An instruction read a value that was never assigned.
    #[error("value v{0} is not initialized")]
    UninitializedValue(u32),
    /// The verified IR reached an impossible interpreter state.
    #[error("invalid execution state: {0}")]
    InvalidState(String),
}

/// Borrow an operand value from the SSA environment without cloning it.
fn operand_value<'a>(
    env: &'a HashMap<ValueId, Value>,
    instruction: &Instruction,
    index: usize,
) -> Result<&'a Value, RuntimeError> {
    let value_id = instruction
        .operands
        .get(index)
        .copied()
        .ok_or_else(|| RuntimeError::InvalidState(format!("operand {index} out of range")))?;
    env.get(&value_id)
        .ok_or(RuntimeError::UninitializedValue(value_id.raw()))
}

fn expect_u64(value: &Value, position: usize) -> Result<u64, RuntimeError> {
    match value {
        Value::U64(inner) => Ok(*inner),
        other => Err(RuntimeError::InvalidState(format!(
            "operand {position} must be u64, got {}",
            other.type_name()
        ))),
    }
}

fn expect_bytes(value: &Value, position: usize) -> Result<&[u8], RuntimeError> {
    match value {
        Value::Bytes(inner) => Ok(inner.as_slice()),
        other => Err(RuntimeError::InvalidState(format!(
            "operand {position} must be bytes, got {}",
            other.type_name()
        ))),
    }
}

/// Iteration bound declared by a block's leading `LOOP.BOUND` instruction.
fn loop_bound_of_block(block: &BasicBlock) -> Option<u64> {
    match block.instructions.first() {
        Some(instruction) if instruction.opcode == ids::LOOP_BOUND => match instruction.immediate {
            Immediate::U64(bound) if bound > 0 => Some(bound),
            _ => None,
        },
        _ => None,
    }
}

/// Size charged against `ResourceBudget.input_limit` for one input value.
fn value_size(value: &Value) -> u64 {
    match value {
        Value::Unit => 0,
        Value::Bool(_) => 1,
        Value::U64(_) => 8,
        Value::Hash256(_) => 32,
        Value::Bytes(bytes) => bytes.len() as u64,
    }
}

/// Maximum nesting depth of internal `CALL` frames. Verified modules have an
/// acyclic call graph, so this only guards against misuse on forged input.
const MAX_CALL_DEPTH: u32 = 1024;

/// Non-local outcome of a frame: `Status` ends the whole execution (trap,
/// budget exhaustion, timeout, ...); `Error` is a protocol violation that
/// cannot happen for a verified module.
enum Abort {
    Status(ExecutionStatus),
    Error(RuntimeError),
}

impl From<RuntimeError> for Abort {
    fn from(error: RuntimeError) -> Self {
        Self::Error(error)
    }
}

/// State shared by every call frame: budgets are consumed by the whole call
/// tree, while SSA environments and loop-visit counters live in each frame.
struct Machine<'a, 'h, 'e> {
    ir: &'a Module,
    host: &'h mut dyn CapabilityHost,
    sink: &'e mut dyn EventSink,
    fuel_limit: u64,
    output_limit: u64,
    /// Wall-clock guard in milliseconds; `None` is deterministic fuel-only
    /// mode.
    timeout_limit: Option<u64>,
    started: Instant,
    fuel_consumed: u64,
    memory: MemoryMeter,
    emitted: Vec<Vec<u8>>,
    emitted_bytes: u64,
    capability_usage: HashMap<u32, u64>,
    depth: u32,
}

impl<'a> Machine<'a, '_, '_> {
    fn result(&self, status: ExecutionStatus, outputs: Vec<Value>) -> ExecutionResult {
        // Fuel exhaustion reports the ceiling, matching the pre-call runtime.
        let fuel_consumed = if matches!(status, ExecutionStatus::FuelExhausted) {
            self.fuel_limit
        } else {
            self.fuel_consumed
        };
        ExecutionResult {
            outputs,
            emitted: self.emitted.clone(),
            fuel_consumed,
            memory_peak: self.memory.peak(),
            status,
        }
    }

    fn timed_out(&self) -> bool {
        self.timeout_limit
            .is_some_and(|limit| self.started.elapsed().as_millis() as u64 > limit)
    }

    /// Milliseconds left before the wall-clock deadline, or `None` when no
    /// deadline is active (deterministic fuel-only mode).
    fn remaining_ms(&self) -> Option<u64> {
        let limit = self.timeout_limit?;
        let elapsed = self.started.elapsed().as_millis() as u64;
        Some(limit.saturating_sub(elapsed))
    }

    /// Run one function from its entry block until it returns or the whole
    /// execution aborts. `CALL` recurses here with a fresh SSA environment and
    /// fresh loop counters while sharing every budget in `self`.
    fn run_function(
        &mut self,
        function: &'a Function,
        inputs: Vec<Value>,
    ) -> Result<Vec<Value>, Abort> {
        let ir: &'a Module = self.ir;
        let entry = function
            .block(function.entry)
            .ok_or(RuntimeError::MissingBlock(function.entry))?;
        if inputs.len() != entry.arguments.len() {
            return Err(Abort::Error(RuntimeError::InputMismatch {
                expected: entry.arguments.len(),
                actual: inputs.len(),
            }));
        }

        self.sink.on_event(&ExecutionEvent::FunctionEntered {
            function: function.id,
            depth: self.depth,
        });
        let mut env: HashMap<ValueId, Value> = HashMap::new();
        // Visits per loop header block; a visit beyond the declared
        // `LOOP.BOUND` traps. Counters are per call frame.
        let mut loop_iterations: HashMap<BlockId, u64> = HashMap::new();
        let mut current = entry;
        let mut incoming: Vec<Value> = inputs;

        'execution: loop {
            if self.timed_out() {
                return Err(Abort::Status(ExecutionStatus::Timeout));
            }
            if let Some(bound) = loop_bound_of_block(current) {
                let count = loop_iterations.entry(current.id).or_insert(0);
                *count = count.saturating_add(1);
                if *count > bound {
                    return Err(Abort::Status(ExecutionStatus::Trapped(trap::LOOP_BOUND)));
                }
            }
            if incoming.len() != current.arguments.len() {
                return Err(Abort::Error(RuntimeError::InvalidState(format!(
                    "block {} expects {} arguments, got {}",
                    current.id,
                    current.arguments.len(),
                    incoming.len()
                ))));
            }
            for (argument, value) in current.arguments.iter().zip(incoming.drain(..)) {
                env.insert(argument.value, value);
            }

            for instruction in &current.instructions {
                if self.timed_out() {
                    return Err(Abort::Status(ExecutionStatus::Timeout));
                }
                let Some(definition) = lookup(instruction.opcode) else {
                    return Err(Abort::Error(RuntimeError::InvalidState(format!(
                        "verified module contains unregistered opcode 0x{:04X}",
                        instruction.opcode.raw()
                    ))));
                };
                if definition.is_terminator {
                    return Err(Abort::Error(RuntimeError::InvalidState(format!(
                        "{} appears as an instruction",
                        definition.name
                    ))));
                }

                // Fuel metering (checked arithmetic; overflow counts as exhaustion).
                let units: u64 = if definition.cost.is_linear() {
                    if instruction.opcode == ids::CONST_BYTES {
                        match &instruction.immediate {
                            Immediate::Bytes(bytes) => bytes.len() as u64,
                            _ => 0,
                        }
                    } else {
                        match instruction
                            .operands
                            .first()
                            .and_then(|operand| env.get(operand))
                        {
                            Some(Value::Bytes(bytes)) => bytes.len() as u64,
                            _ => 0,
                        }
                    }
                } else {
                    0
                };
                let cost = definition
                    .cost
                    .cost(units)
                    .ok_or_else(|| RuntimeError::InvalidState("fuel cost overflow".into()))?;
                match self.fuel_consumed.checked_add(cost) {
                    Some(total) if total <= self.fuel_limit => self.fuel_consumed = total,
                    _ => return Err(Abort::Status(ExecutionStatus::FuelExhausted)),
                }

                let produced: Option<Value> = match instruction.opcode {
                    ids::CONST_U64 => match instruction.immediate {
                        Immediate::U64(value) => Some(Value::U64(value)),
                        _ => {
                            return Err(Abort::Error(RuntimeError::InvalidState(
                                "CONST.U64 requires a u64 immediate".into(),
                            )));
                        }
                    },
                    ids::CONST_BYTES => {
                        let Immediate::Bytes(bytes) = &instruction.immediate else {
                            return Err(Abort::Error(RuntimeError::InvalidState(
                                "CONST.BYTES requires a bytes immediate".into(),
                            )));
                        };
                        if self.memory.alloc(bytes.len() as u64).is_err() {
                            return Err(Abort::Status(ExecutionStatus::MemoryExhausted));
                        }
                        Some(Value::Bytes(bytes.clone()))
                    }
                    ids::ADD_U64 => {
                        let left = expect_u64(operand_value(&env, instruction, 0)?, 0)?;
                        let right = expect_u64(operand_value(&env, instruction, 1)?, 1)?;
                        match left.checked_add(right) {
                            Some(value) => Some(Value::U64(value)),
                            None => {
                                return Err(Abort::Status(ExecutionStatus::Trapped(
                                    trap::OVERFLOW,
                                )));
                            }
                        }
                    }
                    ids::SUB_U64 => {
                        let left = expect_u64(operand_value(&env, instruction, 0)?, 0)?;
                        let right = expect_u64(operand_value(&env, instruction, 1)?, 1)?;
                        match left.checked_sub(right) {
                            Some(value) => Some(Value::U64(value)),
                            None => {
                                return Err(Abort::Status(ExecutionStatus::Trapped(
                                    trap::OVERFLOW,
                                )));
                            }
                        }
                    }
                    ids::MUL_U64 => {
                        let left = expect_u64(operand_value(&env, instruction, 0)?, 0)?;
                        let right = expect_u64(operand_value(&env, instruction, 1)?, 1)?;
                        match left.checked_mul(right) {
                            Some(value) => Some(Value::U64(value)),
                            None => {
                                return Err(Abort::Status(ExecutionStatus::Trapped(
                                    trap::OVERFLOW,
                                )));
                            }
                        }
                    }
                    ids::DIV_U64 => {
                        let left = expect_u64(operand_value(&env, instruction, 0)?, 0)?;
                        let right = expect_u64(operand_value(&env, instruction, 1)?, 1)?;
                        if right == 0 {
                            return Err(Abort::Status(ExecutionStatus::Trapped(
                                trap::DIVISION_BY_ZERO,
                            )));
                        }
                        Some(Value::U64(left / right))
                    }
                    ids::EQ_U64 => {
                        let left = expect_u64(operand_value(&env, instruction, 0)?, 0)?;
                        let right = expect_u64(operand_value(&env, instruction, 1)?, 1)?;
                        Some(Value::Bool(left == right))
                    }
                    ids::LT_U64 => {
                        let left = expect_u64(operand_value(&env, instruction, 0)?, 0)?;
                        let right = expect_u64(operand_value(&env, instruction, 1)?, 1)?;
                        Some(Value::Bool(left < right))
                    }
                    // Loop bound markers are enforced on block entry; as an
                    // instruction the opcode only consumes its metered fuel.
                    ids::LOOP_BOUND => None,
                    ids::CALL => {
                        let Immediate::U64(raw) = instruction.immediate else {
                            return Err(Abort::Error(RuntimeError::InvalidState(
                                "CALL requires a u64 function immediate".into(),
                            )));
                        };
                        let target_id = u32::try_from(raw).map(FunctionId).map_err(|_| {
                            RuntimeError::InvalidState(format!(
                                "CALL target {raw} does not fit a function id"
                            ))
                        })?;
                        let target = ir.function(target_id).ok_or_else(|| {
                            RuntimeError::InvalidState(format!(
                                "CALL targets missing function {}",
                                target_id.raw()
                            ))
                        })?;
                        let mut arguments = Vec::with_capacity(instruction.operands.len());
                        for index in 0..instruction.operands.len() {
                            arguments.push(operand_value(&env, instruction, index)?.clone());
                        }
                        if self.depth >= MAX_CALL_DEPTH {
                            return Err(Abort::Error(RuntimeError::InvalidState(format!(
                                "call depth exceeds {MAX_CALL_DEPTH}"
                            ))));
                        }
                        self.depth += 1;
                        let outcome = self.run_function(target, arguments);
                        self.depth -= 1;
                        let mut outputs = outcome?;
                        if outputs.len() != 1 {
                            return Err(Abort::Error(RuntimeError::InvalidState(format!(
                                "function {} returned {} values; CALL requires exactly one",
                                target_id.raw(),
                                outputs.len()
                            ))));
                        }
                        Some(outputs.remove(0))
                    }
                    ids::HASH_SHA256 => {
                        let bytes = expect_bytes(operand_value(&env, instruction, 0)?, 0)?;
                        if self.memory.alloc(32).is_err() {
                            return Err(Abort::Status(ExecutionStatus::MemoryExhausted));
                        }
                        Some(Value::Hash256(sha256(bytes)))
                    }
                    ids::CAP_CALL => {
                        let Immediate::CapabilityRef(index) = instruction.immediate else {
                            return Err(Abort::Error(RuntimeError::InvalidState(
                                "CAP.CALL requires a capability immediate".into(),
                            )));
                        };
                        let Some(grant) = ir.capabilities.get(index) else {
                            return Err(Abort::Error(RuntimeError::InvalidState(format!(
                                "CAP.CALL references undeclared capability #{index}"
                            ))));
                        };
                        // Lifecycle is enforced by the host before the grant is
                        // charged: expired or revoked grants never reach
                        // `CapabilityHost::invoke`.
                        match grant_state(grant, self.host.now(), &|id| self.host.is_revoked(id)) {
                            GrantState::Active => {}
                            GrantState::Expired => {
                                return Err(Abort::Status(ExecutionStatus::CapabilityExpired));
                            }
                            GrantState::Revoked => {
                                return Err(Abort::Status(ExecutionStatus::CapabilityRevoked));
                            }
                        }
                        let usage = self.capability_usage.entry(index).or_insert(0);
                        if grant.quota != 0 && *usage >= grant.quota {
                            return Err(Abort::Status(ExecutionStatus::CapabilityDenied));
                        }
                        *usage += 1;
                        let argument = expect_bytes(operand_value(&env, instruction, 0)?, 0)?;
                        let argument_len = argument.len() as u64;
                        if grant.operation == "OUTPUT_EMIT"
                            && self.emitted_bytes.saturating_add(argument_len) > self.output_limit
                        {
                            // Refuse before reaching the host: an over-limit
                            // emission is never observable outside the interpreter.
                            return Err(Abort::Status(ExecutionStatus::OutputLimitExceeded));
                        }
                        let request = CapabilityRequest {
                            capability_id: grant.capability_id.clone(),
                            resource_id: grant.resource_id.clone(),
                            operation: grant.operation.clone(),
                            scope: grant.scope.clone(),
                            argument: argument.to_vec(),
                        };
                        self.sink.on_event(&ExecutionEvent::CapabilityRequested {
                            capability: index,
                            operation: grant.operation.clone(),
                        });
                        let budget = self
                            .remaining_ms()
                            .map(|remaining_ms| HostCallBudget { remaining_ms });
                        let outcome = self.host.invoke_within(request, budget);
                        // A wall-clock deadline that elapsed while the host was
                        // running is enforced on return: the late result is
                        // discarded, no emission is recorded, and the run ends
                        // as Timeout. In fuel-only mode `timed_out()` is always
                        // false, so the host outcome is taken as is.
                        if self.timed_out() {
                            return Err(Abort::Status(ExecutionStatus::Timeout));
                        }
                        let returned = match outcome {
                            Ok(value) => value.into_bytes(),
                            // A host that stopped its own blocking work at the
                            // budget reports it with the well-known code and
                            // the run ends as a resource timeout, not a denial.
                            Err(error) if error.code == CAPABILITY_TIMEOUT_CODE => {
                                return Err(Abort::Status(ExecutionStatus::Timeout));
                            }
                            Err(error) => {
                                return Err(Abort::Error(RuntimeError::CapabilityDenied(
                                    error.to_string(),
                                )));
                            }
                        };
                        if self.memory.alloc(returned.len() as u64).is_err() {
                            return Err(Abort::Status(ExecutionStatus::MemoryExhausted));
                        }
                        if grant.operation == "OUTPUT_EMIT" {
                            self.emitted_bytes = self.emitted_bytes.saturating_add(argument_len);
                            self.emitted.push(argument.to_vec());
                        }
                        Some(Value::Bytes(returned))
                    }
                    other => {
                        return Err(Abort::Error(RuntimeError::InvalidState(format!(
                            "opcode 0x{:04X} is not implemented by the reference interpreter",
                            other.raw()
                        ))));
                    }
                };

                if let Some(result) = instruction.result {
                    let value = produced.ok_or_else(|| {
                        RuntimeError::InvalidState(format!(
                            "opcode 0x{:04X} produced no value for result v{}",
                            instruction.opcode.raw(),
                            result
                        ))
                    })?;
                    env.insert(result, value);
                }
            }

            // Terminator.
            let mut next_state: Option<(lbm_core::BlockId, Vec<Value>)> = None;
            let mut returned: Option<Vec<Value>> = None;
            match &current.terminator {
                Terminator::Branch { target, args } => {
                    let mut values = Vec::with_capacity(args.len());
                    for value in args {
                        values.push(
                            env.get(value)
                                .cloned()
                                .ok_or(RuntimeError::UninitializedValue(value.raw()))?,
                        );
                    }
                    next_state = Some((*target, values));
                }
                Terminator::CondBranch {
                    condition,
                    then_block,
                    then_args,
                    else_block,
                    else_args,
                } => {
                    let taken = match env.get(condition) {
                        Some(Value::Bool(value)) => *value,
                        _ => {
                            return Err(Abort::Error(RuntimeError::InvalidState(
                                "COND_BRANCH condition is not a bound bool".into(),
                            )));
                        }
                    };
                    let (target, args) = if taken {
                        (then_block, then_args)
                    } else {
                        (else_block, else_args)
                    };
                    let mut values = Vec::with_capacity(args.len());
                    for value in args {
                        values.push(
                            env.get(value)
                                .cloned()
                                .ok_or(RuntimeError::UninitializedValue(value.raw()))?,
                        );
                    }
                    next_state = Some((*target, values));
                }
                Terminator::Return { values } => {
                    let mut outputs = Vec::with_capacity(values.len());
                    for value in values {
                        outputs.push(
                            env.get(value)
                                .cloned()
                                .ok_or(RuntimeError::UninitializedValue(value.raw()))?,
                        );
                    }
                    returned = Some(outputs);
                }
                Terminator::Trap { code } => {
                    return Err(Abort::Status(ExecutionStatus::Trapped(*code)));
                }
            }
            if let Some(outputs) = returned {
                self.sink.on_event(&ExecutionEvent::FunctionReturned {
                    function: function.id,
                    depth: self.depth,
                    outputs: outputs.len(),
                });
                return Ok(outputs);
            }
            let (target, values) = next_state.ok_or_else(|| {
                RuntimeError::InvalidState("block neither returned nor transferred control".into())
            })?;
            let Some(next_block) = function.block(target) else {
                return Err(Abort::Error(RuntimeError::MissingBlock(target)));
            };
            current = next_block;
            incoming = values;
            continue 'execution;
        }
    }
}

/// Execute one function of a verified module.
///
/// Fuel, memory and wall-clock ceilings are the *tighter* of the module's
/// declared budget and the caller's [`ExecutionConfig`]; a module can never
/// negotiate a larger budget for itself. A `timeout_ms` of zero disables the
/// wall-clock guard (deterministic fuel-only execution). Internal `CALL`s share
/// these budgets and the output/capability counters across the whole call tree.
pub fn execute(
    module: &VerifiedModule,
    function_id: FunctionId,
    inputs: &[Value],
    config: &ExecutionConfig,
    host: &mut dyn CapabilityHost,
) -> Result<ExecutionResult, RuntimeError> {
    let mut sink = NoopEventSink;
    execute_with_events(module, function_id, inputs, config, host, &mut sink)
}

/// Execute one function and deliver [`ExecutionEvent`]s to `sink`. Semantics
/// are identical to [`execute`]; events are descriptive only.
pub fn execute_with_events(
    module: &VerifiedModule,
    function_id: FunctionId,
    inputs: &[Value],
    config: &ExecutionConfig,
    host: &mut dyn CapabilityHost,
    sink: &mut dyn EventSink,
) -> Result<ExecutionResult, RuntimeError> {
    let ir = module.module().module();
    let function = ir
        .function(function_id)
        .ok_or(RuntimeError::MissingFunction(function_id))?;
    let entry = function
        .block(function.entry)
        .ok_or(RuntimeError::MissingBlock(function.entry))?;

    if inputs.len() != entry.arguments.len() {
        return Err(RuntimeError::InputMismatch {
            expected: entry.arguments.len(),
            actual: inputs.len(),
        });
    }

    let input_size = inputs
        .iter()
        .fold(0u64, |total, value| total.saturating_add(value_size(value)));
    if input_size > ir.resources.input_limit {
        return Err(RuntimeError::InputLimitExceeded {
            limit: ir.resources.input_limit,
            actual: input_size,
        });
    }

    let fuel_limit = config.fuel_limit.min(ir.resources.fuel_limit);
    let memory_limit = config.memory_limit.min(ir.resources.memory_limit);
    // The wall-clock guard is opt-in: zero means deterministic fuel-only mode.
    // When enabled, the module budget is an upper ceiling.
    let timeout_limit =
        (config.timeout_ms != 0).then(|| config.timeout_ms.min(ir.resources.timeout_ms));

    let mut machine = Machine {
        ir,
        host,
        sink,
        fuel_limit,
        output_limit: ir.resources.output_limit,
        timeout_limit,
        started: Instant::now(),
        fuel_consumed: 0,
        memory: MemoryMeter::new(memory_limit),
        emitted: Vec::new(),
        emitted_bytes: 0,
        capability_usage: HashMap::new(),
        depth: 0,
    };
    let result = match machine.run_function(function, inputs.to_vec()) {
        Ok(outputs) => machine.result(ExecutionStatus::Returned, outputs),
        Err(Abort::Status(status)) => {
            if let ExecutionStatus::Trapped(code) = &status {
                machine
                    .sink
                    .on_event(&ExecutionEvent::TrapRaised { code: *code });
            }
            machine.result(status, Vec::new())
        }
        Err(Abort::Error(error)) => return Err(error),
    };
    machine.sink.on_event(&ExecutionEvent::Finished {
        status: result.status.label(),
        fuel_consumed: result.fuel_consumed,
        memory_peak: result.memory_peak,
    });
    Ok(result)
}

/// Execute the first function of the module with no inputs.
pub fn execute_entry(
    module: &VerifiedModule,
    config: &ExecutionConfig,
    host: &mut dyn CapabilityHost,
) -> Result<ExecutionResult, RuntimeError> {
    let first = module
        .module()
        .module()
        .functions
        .first()
        .map(|function| function.id)
        .ok_or(RuntimeError::MissingFunction(FunctionId(0)))?;
    execute(module, first, &[], config, host)
}

/// Digest of an ordered list of output values.
pub fn outputs_digest(outputs: &[Value]) -> lbm_core::Hash256 {
    let mut material = Vec::new();
    material.extend_from_slice(b"LBM-OUTPUTS-V0.1");
    for value in outputs {
        material.extend_from_slice(&value.encode());
    }
    sha256(&material)
}

// Keep the Module type referenced for documentation coherence.
#[allow(dead_code)]
fn _module_type_is_part_of_the_contract(_: &Module) {}
