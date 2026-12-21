//! Reference interpreter for the 0.2 capability-values prototype.
//!
//! Runtime rules that matter for the draft:
//!
//! * `cap.call` borrows the capability value; passing it as an argument,
//!   deriving from it, returning it or dropping it moves it.
//! * Quotas are charged against the grant that roots the capability lineage
//!   (every `cap.ref` of the same module grant shares one pool) and against
//!   the leaf grant's own quota; an attenuated capability therefore can never
//!   spend more than its ancestor's remaining budget.
//! * Grant expiry and revocation are re-checked before every host invocation
//!   through `now`/`is_revoked`, failing closed without a clock.
//! * Derivation checks the concrete parent and child grants at run time, which
//!   is what keeps attenuation sound when the verifier only saw an effect bound
//!   through a parameter or call result.
//! * Structured control flow executes blocks recursively and charges a global
//!   step budget (`MAX_STEPS`); `if` selects one branch, `loop` executes its
//!   body the static number of times (at most `MAX_LOOP_ITERATIONS`), and a
//!   `Return` reached inside a loop body is defensively rejected.

use std::collections::BTreeMap;
use std::fmt;

use lbm_capability::{CapabilityRequest, GrantState, grant_covers, grant_state};
use lbm_hash::sha256;
use lbm_ir::CapabilityGrant;

use crate::codes::*;
use crate::ir::{Constant, PrototypeModule, Stmt, ValueId};
use crate::{DELEGATION_ALLOWED, MAX_BLOCK_DEPTH, MAX_LOOP_ITERATIONS, MAX_STEPS, MAX_STMTS};

/// Maximum interpreter call depth (the verifier already forbids recursion).
pub const MAX_CALL_DEPTH: u32 = 8;

/// Runtime failure with a stable prototype code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunError {
    /// Stable code (see [`crate::codes`]).
    pub code: &'static str,
    /// Human-readable explanation.
    pub message: String,
}

impl RunError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for RunError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for RunError {}

/// Host error returned by a [`ProtoHost`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostError {
    /// Stable code.
    pub code: &'static str,
    /// Explanation.
    pub message: String,
}

/// Host boundary for prototype capability invocations.
pub trait ProtoHost {
    /// Perform one capability request.
    fn invoke(&mut self, request: &CapabilityRequest) -> Result<Vec<u8>, HostError>;
    /// Logical clock; `None` makes timed grants fail closed.
    fn now(&self) -> Option<u64> {
        None
    }
    /// Revocation oracle consulted before every invocation.
    fn is_revoked(&self, _revocation_id: &str) -> bool {
        false
    }
}

/// One accepted host invocation, recorded for audit-style assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallRecord {
    /// Operation invoked.
    pub operation: String,
    /// Resource from the leaf grant.
    pub resource_id: String,
    /// Scope from the leaf grant.
    pub scope: String,
    /// Argument bytes.
    pub argument: Vec<u8>,
}

/// Deterministic prototype host: records calls and returns deterministic bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordingHost {
    calls: Vec<CallRecord>,
    now: Option<u64>,
    revoked: Vec<String>,
}

impl RecordingHost {
    /// New host with no clock and nothing revoked.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the logical clock (`None` = host has no clock).
    pub fn with_now(mut self, now: Option<u64>) -> Self {
        self.now = now;
        self
    }

    /// Report `revocation_id` as revoked.
    pub fn revoking(mut self, revocation_id: &str) -> Self {
        self.revoked.push(revocation_id.to_string());
        self
    }

    /// Invocations accepted so far, in order.
    pub fn calls(&self) -> &[CallRecord] {
        &self.calls
    }
}

impl ProtoHost for RecordingHost {
    fn invoke(&mut self, request: &CapabilityRequest) -> Result<Vec<u8>, HostError> {
        self.calls.push(CallRecord {
            operation: request.operation.clone(),
            resource_id: request.resource_id.clone(),
            scope: request.scope.clone(),
            argument: request.argument.clone(),
        });
        Ok(match request.operation.as_str() {
            "OUTPUT_EMIT" => Vec::new(),
            "HASH_COMPUTE" => sha256(&request.argument).to_vec(),
            _ => request.argument.clone(),
        })
    }

    fn now(&self) -> Option<u64> {
        self.now
    }

    fn is_revoked(&self, revocation_id: &str) -> bool {
        self.revoked.iter().any(|id| id == revocation_id)
    }
}

/// Successful prototype execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    /// Bytes returned by the entry function.
    pub returned: Vec<u8>,
    /// Arguments of accepted `OUTPUT_EMIT` invocations, in order.
    pub emitted: Vec<Vec<u8>>,
    /// Calls charged against each grant-lineage root, by grant index.
    pub root_used: BTreeMap<u32, u64>,
}

/// Execute a verified (or unverified, defensively checked) prototype module.
pub fn execute<H: ProtoHost>(
    module: &PrototypeModule,
    host: &mut H,
    input: u64,
) -> Result<RunOutcome, RunError> {
    if module.functions.is_empty() {
        return Err(RunError::new(
            INVALID_RUNTIME_STATE,
            "module has no functions",
        ));
    }
    let mut interpreter = Interpreter {
        module,
        host,
        handles: Vec::new(),
        root_used: BTreeMap::new(),
        emitted: Vec::new(),
        depth: 0,
        steps_left: MAX_STEPS,
    };
    let returned = interpreter.call_function(0, vec![RtValue::U64(input)])?;
    if returned.len() != 1 {
        return Err(RunError::new(
            INVALID_RUNTIME_STATE,
            format!("entry returned {} values, expected 1", returned.len()),
        ));
    }
    let bytes = match returned.into_iter().next() {
        Some(RtValue::Bytes(bytes)) => bytes,
        Some(other) => {
            return Err(RunError::new(
                INVALID_RUNTIME_STATE,
                format!("entry returned {}, expected bytes", other.describe()),
            ));
        }
        None => {
            return Err(RunError::new(
                INVALID_RUNTIME_STATE,
                "entry returned no value",
            ));
        }
    };
    Ok(RunOutcome {
        returned: bytes,
        emitted: interpreter.emitted,
        root_used: interpreter.root_used,
    })
}

#[derive(Clone, Copy, Debug)]
struct Handle {
    /// Leaf grant describing operation, resource, scope, expiry and revocation.
    grant: u32,
    /// Leaf quota still remaining; `None` = unlimited.
    remaining: Option<u64>,
    /// Grant whose quota pool every call in this lineage is charged against.
    root_grant: u32,
}

#[derive(Clone, Debug)]
enum RtValue {
    Unit,
    Bool(bool),
    U64(u64),
    Bytes(Vec<u8>),
    Cap(usize),
}

impl RtValue {
    fn describe(&self) -> String {
        match self {
            Self::Unit => "unit".to_string(),
            Self::Bool(flag) => format!("bool({flag})"),
            Self::U64(number) => format!("u64({number})"),
            Self::Bytes(bytes) => format!("bytes({} bytes)", bytes.len()),
            Self::Cap(handle) => format!("cap(handle #{handle})"),
        }
    }
}

type Env = BTreeMap<ValueId, RtValue>;

struct Interpreter<'a, H: ProtoHost> {
    module: &'a PrototypeModule,
    host: &'a mut H,
    handles: Vec<Handle>,
    root_used: BTreeMap<u32, u64>,
    emitted: Vec<Vec<u8>>,
    depth: u32,
    steps_left: u64,
}

impl<H: ProtoHost> Interpreter<'_, H> {
    fn call_function(
        &mut self,
        index: usize,
        args: Vec<RtValue>,
    ) -> Result<Vec<RtValue>, RunError> {
        let Some(function) = self.module.functions.get(index).cloned() else {
            return Err(RunError::new(
                INVALID_RUNTIME_STATE,
                format!("call targets missing function #{index}"),
            ));
        };
        if args.len() != function.params.len() {
            return Err(RunError::new(
                INVALID_RUNTIME_STATE,
                format!(
                    "function {} expects {} arguments, got {}",
                    function.name,
                    function.params.len(),
                    args.len()
                ),
            ));
        }
        if self.depth >= MAX_CALL_DEPTH {
            return Err(RunError::new(CALL_DEPTH, "call depth limit reached"));
        }
        self.depth += 1;
        let result = self.run_body(&function, args);
        self.depth -= 1;
        result
    }

    fn run_body(
        &mut self,
        function: &crate::ir::Function,
        args: Vec<RtValue>,
    ) -> Result<Vec<RtValue>, RunError> {
        if function.body.len() > MAX_STMTS {
            return Err(RunError::new(
                INVALID_RUNTIME_STATE,
                "function body exceeds the prototype statement limit",
            ));
        }
        let mut env = Env::new();
        for (index, value) in args.into_iter().enumerate() {
            env.insert(index as ValueId, value);
        }
        match self.exec_block(&function.body, &mut env, 0)? {
            Some(returned) => Ok(returned),
            None => Err(RunError::new(
                INVALID_RUNTIME_STATE,
                format!("function {} ended without Return", function.name),
            )),
        }
    }

    fn tick(&mut self) -> Result<(), RunError> {
        if self.steps_left == 0 {
            return Err(RunError::new(
                STEP_LIMIT,
                format!("interpreter exceeded the step budget of {MAX_STEPS} statements"),
            ));
        }
        self.steps_left -= 1;
        Ok(())
    }

    /// Execute a structured block; `Some(values)` means a `Return` ended the
    /// function along this path.
    fn exec_block(
        &mut self,
        stmts: &[Stmt],
        env: &mut Env,
        depth: usize,
    ) -> Result<Option<Vec<RtValue>>, RunError> {
        if depth > MAX_BLOCK_DEPTH {
            return Err(RunError::new(
                INVALID_RUNTIME_STATE,
                format!("block nesting exceeds the prototype limit {MAX_BLOCK_DEPTH}"),
            ));
        }
        for stmt in stmts {
            self.tick()?;
            match stmt {
                Stmt::Return { values } => {
                    let mut returned = Vec::with_capacity(values.len());
                    for value in values {
                        returned.push(take_value(env, *value)?);
                    }
                    return Ok(Some(returned));
                }
                Stmt::If {
                    cond,
                    then_body,
                    else_body,
                } => {
                    let taken = match env.get(cond) {
                        Some(RtValue::Bool(flag)) => *flag,
                        Some(other) => {
                            return Err(RunError::new(
                                INVALID_RUNTIME_STATE,
                                format!(
                                    "if condition v{cond} has runtime type {}",
                                    other.describe()
                                ),
                            ));
                        }
                        None => {
                            return Err(RunError::new(
                                CAP_USE_AFTER_MOVE,
                                format!("if condition v{cond} is undefined or was moved"),
                            ));
                        }
                    };
                    let branch = if taken { then_body } else { else_body };
                    if let Some(values) = self.exec_block(branch, env, depth + 1)? {
                        return Ok(Some(values));
                    }
                }
                Stmt::Loop { count, body } => {
                    if *count > MAX_LOOP_ITERATIONS {
                        return Err(RunError::new(
                            LIMIT_EXCEEDED,
                            format!(
                                "loop count {count} exceeds the prototype limit {MAX_LOOP_ITERATIONS}"
                            ),
                        ));
                    }
                    for _ in 0..*count {
                        if self.exec_block(body, env, depth + 1)?.is_some() {
                            return Err(RunError::new(
                                RETURN_IN_LOOP,
                                "Return executed inside a loop body",
                            ));
                        }
                    }
                }
                other => self.step(other, env)?,
            }
        }
        Ok(None)
    }

    fn step(&mut self, stmt: &Stmt, env: &mut Env) -> Result<(), RunError> {
        match stmt {
            Stmt::Const { dst, value } => {
                env.insert(
                    *dst,
                    match value {
                        Constant::Unit => RtValue::Unit,
                        Constant::Bool(flag) => RtValue::Bool(*flag),
                        Constant::U64(number) => RtValue::U64(*number),
                        Constant::Bytes(bytes) => RtValue::Bytes(bytes.clone()),
                    },
                );
            }
            Stmt::CapRef { dst, grant } => {
                let Some(entry) = self.module.grants.get(*grant as usize) else {
                    return Err(RunError::new(
                        INVALID_RUNTIME_STATE,
                        format!("cap.ref references missing grant #{grant}"),
                    ));
                };
                let handle = Handle {
                    grant: *grant,
                    remaining: quota_remaining(entry.quota),
                    root_grant: *grant,
                };
                let handle_id = self.handles.len();
                self.handles.push(handle);
                env.insert(*dst, RtValue::Cap(handle_id));
            }
            Stmt::CapDerive { dst, parent, grant } => {
                let parent_handle = remove_cap(env, *parent)?;
                let parent = self.handles[parent_handle];
                let parent_grant = self.grant(parent.grant);
                let Some(child) = self.module.grants.get(*grant as usize).cloned() else {
                    return Err(RunError::new(
                        INVALID_RUNTIME_STATE,
                        format!("cap.derive references missing grant #{grant}"),
                    ));
                };
                if parent_grant.delegation_policy & DELEGATION_ALLOWED == 0 {
                    return Err(RunError::new(
                        CAP_DERIVE_REQUIRES_DELEGATION,
                        format!(
                            "grant #{} lacks the DELEGATION_ALLOWED policy bit and cannot derive grant #{grant}",
                            parent.grant
                        ),
                    ));
                }
                if child.delegation_policy & !parent_grant.delegation_policy != 0
                    || !grant_covers(&parent_grant, &child)
                {
                    return Err(RunError::new(
                        CAP_DERIVE_WIDENS,
                        format!(
                            "grant #{grant} is not an attenuation of concrete parent grant #{}",
                            parent.grant
                        ),
                    ));
                }
                let handle = Handle {
                    grant: *grant,
                    remaining: quota_remaining(child.quota),
                    root_grant: parent.root_grant,
                };
                let handle_id = self.handles.len();
                self.handles.push(handle);
                env.insert(*dst, RtValue::Cap(handle_id));
            }
            Stmt::CapCall { dst, cap, arg } => {
                let handle_id = borrow_cap(env, *cap)?;
                let argument = match env.get(arg) {
                    Some(RtValue::Bytes(bytes)) => bytes.clone(),
                    Some(other) => {
                        return Err(RunError::new(
                            INVALID_RUNTIME_STATE,
                            format!("cap.call argument has runtime type {}", other.describe()),
                        ));
                    }
                    None => {
                        return Err(RunError::new(
                            CAP_USE_AFTER_MOVE,
                            format!("cap.call argument v{arg} was already moved"),
                        ));
                    }
                };
                let handle = self.handles[handle_id];
                let grant = self.grant(handle.grant);
                let state = grant_state(&grant, self.host.now(), &|id| self.host.is_revoked(id));
                match state {
                    GrantState::Active => {}
                    GrantState::Expired => {
                        return Err(RunError::new(
                            CAPABILITY_EXPIRED,
                            format!(
                                "grant #{} (expiry {}) has expired or the host has no clock",
                                handle.grant, grant.expiry
                            ),
                        ));
                    }
                    GrantState::Revoked => {
                        return Err(RunError::new(
                            CAPABILITY_REVOKED,
                            format!(
                                "grant #{} (revocation id {:?}) is revoked",
                                handle.grant, grant.revocation_id
                            ),
                        ));
                    }
                }
                self.charge(handle_id)?;
                let request = CapabilityRequest {
                    capability_id: grant.capability_id.clone(),
                    resource_id: grant.resource_id.clone(),
                    operation: grant.operation.clone(),
                    scope: grant.scope.clone(),
                    argument: argument.clone(),
                };
                let returned = self
                    .host
                    .invoke(&request)
                    .map_err(|error| RunError::new(HOST_ERROR, error.message))?;
                if grant.operation == "OUTPUT_EMIT" {
                    self.emitted.push(argument);
                }
                env.insert(*dst, RtValue::Bytes(returned));
            }
            Stmt::Call {
                dsts,
                function,
                args,
            } => {
                let mut runtime_args = Vec::with_capacity(args.len());
                for arg in args {
                    runtime_args.push(take_value(env, *arg)?);
                }
                let results = self.call_function(*function as usize, runtime_args)?;
                if results.len() != dsts.len() {
                    return Err(RunError::new(
                        INVALID_RUNTIME_STATE,
                        format!(
                            "call bound {} results but callee returned {}",
                            dsts.len(),
                            results.len()
                        ),
                    ));
                }
                for (dst, value) in dsts.iter().zip(results) {
                    env.insert(*dst, value);
                }
            }
            Stmt::Drop { value } => {
                let _ = remove_cap(env, *value)?;
            }
            Stmt::Return { .. } => {
                // Handled by `exec_block`; a Return here would be unreachable.
                return Err(RunError::new(
                    INVALID_RUNTIME_STATE,
                    "Return reached statement dispatch",
                ));
            }
            Stmt::If { .. } | Stmt::Loop { .. } => {
                // Handled by `exec_block`; control flow never reaches leaf dispatch.
                return Err(RunError::new(
                    INVALID_RUNTIME_STATE,
                    "control-flow statement reached statement dispatch",
                ));
            }
        }
        Ok(())
    }

    fn grant(&self, index: u32) -> CapabilityGrant {
        self.module.grants[index as usize].clone()
    }

    fn charge(&mut self, handle_id: usize) -> Result<(), RunError> {
        let handle = self.handles[handle_id];
        let root_quota = self.module.grants[handle.root_grant as usize].quota;
        let used = self.root_used.get(&handle.root_grant).copied().unwrap_or(0);
        if root_quota != 0 && used >= root_quota {
            return Err(RunError::new(
                CAPABILITY_DENIED,
                format!(
                    "lineage rooted at grant #{} exhausted its quota of {root_quota}",
                    handle.root_grant
                ),
            ));
        }
        if handle.remaining == Some(0) {
            return Err(RunError::new(
                CAPABILITY_DENIED,
                format!("grant #{} exhausted its own quota", handle.grant),
            ));
        }
        *self.root_used.entry(handle.root_grant).or_insert(0) += 1;
        if let Some(remaining) = self.handles[handle_id].remaining.as_mut() {
            *remaining -= 1;
        }
        Ok(())
    }
}

fn quota_remaining(quota: u64) -> Option<u64> {
    if quota == 0 { None } else { Some(quota) }
}

fn take_value(env: &mut Env, id: ValueId) -> Result<RtValue, RunError> {
    match env.get(&id) {
        Some(RtValue::Cap(_)) => env.remove(&id).ok_or_else(|| {
            RunError::new(
                CAP_USE_AFTER_MOVE,
                format!("capability value v{id} was already moved"),
            )
        }),
        Some(other) => Ok(other.clone()),
        None => Err(RunError::new(
            CAP_USE_AFTER_MOVE,
            format!("value v{id} was already moved or is undefined"),
        )),
    }
}

fn borrow_cap(env: &Env, id: ValueId) -> Result<usize, RunError> {
    match env.get(&id) {
        Some(RtValue::Cap(handle)) => Ok(*handle),
        Some(other) => Err(RunError::new(
            INVALID_RUNTIME_STATE,
            format!("expected a capability value, found {}", other.describe()),
        )),
        None => Err(RunError::new(
            CAP_USE_AFTER_MOVE,
            format!("capability value v{id} was already moved"),
        )),
    }
}

fn remove_cap(env: &mut Env, id: ValueId) -> Result<usize, RunError> {
    match env.remove(&id) {
        Some(RtValue::Cap(handle)) => Ok(handle),
        Some(other) => Err(RunError::new(
            INVALID_RUNTIME_STATE,
            format!("expected a capability value, found {}", other.describe()),
        )),
        None => Err(RunError::new(
            CAP_USE_AFTER_MOVE,
            format!("capability value v{id} was already moved"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{Constant, Function, Stmt, Type};
    use lbm_core::EffectSet;

    fn emit_grant() -> CapabilityGrant {
        CapabilityGrant {
            capability_id: "emit".into(),
            resource_id: "out".into(),
            operation: "OUTPUT_EMIT".into(),
            scope: "stdout".into(),
            quota: 0,
            expiry: 0,
            delegation_policy: 0,
            revocation_id: String::new(),
        }
    }

    #[test]
    fn borrow_emit_and_return_bytes() {
        let module = PrototypeModule {
            grants: vec![emit_grant()],
            declared_effects: EffectSet::PURE,
            functions: vec![Function {
                name: "run".into(),
                params: vec![Type::U64],
                returns: vec![Type::Bytes],
                effects: EffectSet::PURE,
                body: vec![
                    Stmt::Const {
                        dst: 1,
                        value: Constant::Bytes(b"hi".to_vec()),
                    },
                    Stmt::CapRef { dst: 2, grant: 0 },
                    Stmt::CapCall {
                        dst: 3,
                        cap: 2,
                        arg: 1,
                    },
                    Stmt::Return { values: vec![3] },
                ],
            }],
        };
        let mut host = RecordingHost::new();
        let outcome = execute(&module, &mut host, 7).expect("executes");
        assert_eq!(outcome.emitted, vec![b"hi".to_vec()]);
        assert_eq!(outcome.returned, Vec::<u8>::new());
        assert_eq!(host.calls().len(), 1);
        assert_eq!(host.calls()[0].operation, "OUTPUT_EMIT");
    }
}
