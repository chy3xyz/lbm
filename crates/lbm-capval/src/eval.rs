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
//!   step budget (`MAX_STEPS`); `if` selects one branch and, when it declares
//!   result bindings, binds the selected branch's final `yield` values to the
//!   result ids; `loop` executes its body the static number of times (at most
//!   `MAX_LOOP_ITERATIONS`), a `break` exits the innermost loop early (in a
//!   carried loop its values become the loop results), and a `Return` reached
//!   inside a loop body is defensively rejected.
//! * Handles remember the module whose grant table defines their leaf grant
//!   and the module and grant that root their lineage. Across module
//!   boundaries (`call.import`) a capability therefore keeps its original
//!   leaf grant, revocation/expiry data and root quota pool: a provider
//!   borrowing a caller-supplied capability spends the caller's pool, and a
//!   provider-issued capability keeps spending the provider's pool when the
//!   caller invokes it.

use std::collections::BTreeMap;
use std::fmt;

use lbm_capability::{CapabilityRequest, GrantState, grant_covers, grant_state};
use lbm_hash::sha256;
use lbm_ir::CapabilityGrant;

use crate::codes::*;
use crate::ir::{Constant, PrototypeModule, Stmt, ValueId};
use crate::link::LinkedComponent;
use crate::{
    DELEGATION_ALLOWED, MAX_BLOCK_DEPTH, MAX_LOOP_ITERATIONS, MAX_STEPS, MAX_STMTS, MAX_VALUES,
};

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

/// Successful single-module execution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunOutcome {
    /// Bytes returned by the entry function.
    pub returned: Vec<u8>,
    /// Arguments of accepted `OUTPUT_EMIT` invocations, in order.
    pub emitted: Vec<Vec<u8>>,
    /// Calls charged against each grant-lineage root, by grant index.
    pub root_used: BTreeMap<u32, u64>,
}

/// Successful execution of a linked component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentOutcome {
    /// Bytes returned by the root module's entry function.
    pub returned: Vec<u8>,
    /// Arguments of accepted `OUTPUT_EMIT` invocations, in order.
    pub emitted: Vec<Vec<u8>>,
    /// Calls charged against each grant-lineage root, keyed by the owning
    /// module's link-order index and the grant index in that module.
    pub root_used: BTreeMap<(usize, u32), u64>,
}

/// Execute one verified (or unverified, defensively checked) prototype module
/// that declares no imports.
///
/// A module with imports must be linked into a component and executed through
/// [`execute_component`]; this entry fails closed with `IMPORT_NOT_RESOLVED`.
pub fn execute<H: ProtoHost>(
    module: &PrototypeModule,
    host: &mut H,
    input: u64,
) -> Result<RunOutcome, RunError> {
    if !module.imports.is_empty() {
        return Err(RunError::new(
            IMPORT_NOT_RESOLVED,
            "module declares imports; link it into a component and call execute_component",
        ));
    }
    let component = LinkedComponent::single(module.clone());
    let outcome = execute_component(&component, host, input)?;
    let mut root_used = BTreeMap::new();
    for ((module_index, grant), calls) in outcome.root_used {
        if module_index == 0 {
            root_used.insert(grant, calls);
        }
    }
    Ok(RunOutcome {
        returned: outcome.returned,
        emitted: outcome.emitted,
        root_used,
    })
}

/// Execute a linked component, starting at entry function 0 of the root module.
///
/// Capability handles keep the defining module of their leaf grant and the
/// lineage-root `(module, grant)` across `call.import` boundaries; the shared
/// root pool is charged in the root grant's module.
pub fn execute_component<H: ProtoHost>(
    component: &LinkedComponent,
    host: &mut H,
    input: u64,
) -> Result<ComponentOutcome, RunError> {
    if component.modules.is_empty() {
        return Err(RunError::new(
            INVALID_RUNTIME_STATE,
            "component has no modules",
        ));
    }
    let mut interpreter = Interpreter {
        component,
        module: 0,
        host,
        handles: Vec::new(),
        root_used: BTreeMap::new(),
        emitted: Vec::new(),
        depth: 0,
        steps_left: MAX_STEPS,
    };
    let returned = interpreter.call_function(0, 0, vec![RtValue::U64(input)])?;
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
    Ok(ComponentOutcome {
        returned: bytes,
        emitted: interpreter.emitted,
        root_used: interpreter.root_used,
    })
}

#[derive(Clone, Copy, Debug)]
struct Handle {
    /// Module whose grant table defines the leaf grant.
    module: usize,
    /// Leaf grant describing operation, resource, scope, expiry and revocation.
    grant: u32,
    /// Leaf quota still remaining; `None` = unlimited.
    remaining: Option<u64>,
    /// Module and grant whose quota pool every call in this lineage is charged
    /// against.
    root: (usize, u32),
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

/// Non-local control transfer out of `exec_block`.
enum Control {
    /// `Return` left the function with these values.
    Return(Vec<RtValue>),
    /// `break` left the innermost loop with these values.
    Break(Vec<RtValue>),
}

struct Interpreter<'a, H: ProtoHost> {
    component: &'a LinkedComponent,
    /// Module whose function is currently executing.
    module: usize,
    host: &'a mut H,
    handles: Vec<Handle>,
    root_used: BTreeMap<(usize, u32), u64>,
    emitted: Vec<Vec<u8>>,
    depth: u32,
    steps_left: u64,
}

impl<H: ProtoHost> Interpreter<'_, H> {
    fn call_function(
        &mut self,
        module: usize,
        index: usize,
        args: Vec<RtValue>,
    ) -> Result<Vec<RtValue>, RunError> {
        let Some(function) = self
            .component
            .modules
            .get(module)
            .and_then(|linked| linked.module.functions.get(index))
            .cloned()
        else {
            return Err(RunError::new(
                INVALID_RUNTIME_STATE,
                format!("call targets missing function #{index} of module #{module}"),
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
        let previous = self.module;
        self.module = module;
        let result = self.run_body(&function, args);
        self.module = previous;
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
            Some(Control::Return(returned)) => Ok(returned),
            Some(Control::Break(_)) => Err(RunError::new(
                BREAK_MISPLACED,
                format!("break escaped the body of function {}", function.name),
            )),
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

    /// Execute a structured block.
    ///
    /// `Some(Control::Return(values))` means a `Return` ended the function on
    /// this path; `Some(Control::Break(values))` means a `break` left the
    /// innermost loop, which catches it.
    fn exec_block(
        &mut self,
        stmts: &[Stmt],
        env: &mut Env,
        depth: usize,
    ) -> Result<Option<Control>, RunError> {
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
                    return Ok(Some(Control::Return(returned)));
                }
                Stmt::Break { values } => {
                    let mut broken = Vec::with_capacity(values.len());
                    for value in values {
                        broken.push(take_value(env, *value)?);
                    }
                    return Ok(Some(Control::Break(broken)));
                }
                Stmt::If {
                    cond,
                    results,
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
                    if results.is_empty() {
                        if let Some(control) = self.exec_block(branch, env, depth + 1)? {
                            return Ok(Some(control));
                        }
                    } else {
                        let mut yielded = false;
                        let control = match branch.split_last() {
                            Some((Stmt::Yield { values }, rest)) => {
                                match self.exec_block(rest, env, depth + 1)? {
                                    Some(control) => Some(control),
                                    None => {
                                        self.tick()?;
                                        if values.len() != results.len() {
                                            return Err(RunError::new(
                                                YIELD_ARITY,
                                                format!(
                                                    "yield passes {} value(s) but the if declares {} result binding(s)",
                                                    values.len(),
                                                    results.len()
                                                ),
                                            ));
                                        }
                                        let mut values_out = Vec::with_capacity(values.len());
                                        for value in values {
                                            values_out.push(take_value(env, *value)?);
                                        }
                                        for (dst, value) in results.iter().zip(values_out) {
                                            env.insert(*dst, value);
                                        }
                                        yielded = true;
                                        None
                                    }
                                }
                            }
                            _ => self.exec_block(branch, env, depth + 1)?,
                        };
                        if let Some(control) = control {
                            return Ok(Some(control));
                        }
                        if !yielded {
                            return Err(RunError::new(
                                YIELD_REQUIRED,
                                "if declares result bindings but the selected branch did not yield",
                            ));
                        }
                    }
                }
                Stmt::Loop {
                    count,
                    carries,
                    body,
                } => {
                    if *count > MAX_LOOP_ITERATIONS {
                        return Err(RunError::new(
                            LIMIT_EXCEEDED,
                            format!(
                                "loop count {count} exceeds the prototype limit {MAX_LOOP_ITERATIONS}"
                            ),
                        ));
                    }
                    if carries.len() > MAX_VALUES {
                        return Err(RunError::new(
                            LIMIT_EXCEEDED,
                            format!(
                                "loop carries {} values; the prototype limit is {MAX_VALUES}",
                                carries.len()
                            ),
                        ));
                    }
                    // Move the initial carried state into the loop. Data
                    // values copy; capability values leave the outer scope.
                    let mut carried: Vec<RtValue> = Vec::with_capacity(carries.len());
                    for carry in carries {
                        carried.push(take_value(env, carry.init)?);
                    }
                    if carries.is_empty() {
                        'plain: for _ in 0..*count {
                            match self.exec_block(body, env, depth + 1)? {
                                None => {}
                                Some(Control::Return(_)) => {
                                    return Err(RunError::new(
                                        RETURN_IN_LOOP,
                                        "Return executed inside a loop body",
                                    ));
                                }
                                Some(Control::Break(values)) => {
                                    if !values.is_empty() {
                                        return Err(RunError::new(
                                            BREAK_ARITY,
                                            format!(
                                                "break passes {} value(s) but the loop carries none",
                                                values.len()
                                            ),
                                        ));
                                    }
                                    break 'plain;
                                }
                            }
                        }
                    } else {
                        let Some((last, rest)) = body.split_last() else {
                            return Err(RunError::new(
                                CONTINUE_REQUIRED,
                                "loop declares carried values but its body is empty",
                            ));
                        };
                        if !matches!(last, Stmt::Continue { .. } | Stmt::Break { .. }) {
                            return Err(RunError::new(
                                CONTINUE_REQUIRED,
                                "loop body does not end in continue or break",
                            ));
                        }
                        let mut broken: Option<Vec<RtValue>> = None;
                        'carried: for _ in 0..*count {
                            for (carry, value) in carries.iter().zip(carried.drain(..)) {
                                env.insert(carry.binding, value);
                            }
                            if let Some(control) = self.exec_block(rest, env, depth + 1)? {
                                match control {
                                    Control::Return(_) => {
                                        return Err(RunError::new(
                                            RETURN_IN_LOOP,
                                            "Return executed inside a loop body",
                                        ));
                                    }
                                    Control::Break(values) => {
                                        if values.len() != carries.len() {
                                            return Err(RunError::new(
                                                BREAK_ARITY,
                                                format!(
                                                    "break passes {} values but the loop carries {}",
                                                    values.len(),
                                                    carries.len()
                                                ),
                                            ));
                                        }
                                        for carry in carries {
                                            env.remove(&carry.binding);
                                        }
                                        broken = Some(values);
                                        break 'carried;
                                    }
                                }
                            }
                            match last {
                                Stmt::Continue { values } => {
                                    if values.len() != carries.len() {
                                        return Err(RunError::new(
                                            CONTINUE_ARITY,
                                            format!(
                                                "continue passes {} values but the loop carries {}",
                                                values.len(),
                                                carries.len()
                                            ),
                                        ));
                                    }
                                    for value in values {
                                        carried.push(take_value(env, *value)?);
                                    }
                                    // Carried capabilities not handed on are
                                    // dropped with the iteration; the next
                                    // iteration owns only what `continue`
                                    // passed.
                                    for carry in carries {
                                        env.remove(&carry.binding);
                                    }
                                }
                                Stmt::Break { values } => {
                                    if values.len() != carries.len() {
                                        return Err(RunError::new(
                                            BREAK_ARITY,
                                            format!(
                                                "break passes {} values but the loop carries {}",
                                                values.len(),
                                                carries.len()
                                            ),
                                        ));
                                    }
                                    let mut values_out = Vec::with_capacity(values.len());
                                    for value in values {
                                        values_out.push(take_value(env, *value)?);
                                    }
                                    for carry in carries {
                                        env.remove(&carry.binding);
                                    }
                                    broken = Some(values_out);
                                    break 'carried;
                                }
                                _ => unreachable!("loop trailing statement was validated"),
                            }
                        }
                        let final_values = broken.unwrap_or(carried);
                        for (carry, value) in carries.iter().zip(final_values) {
                            env.insert(carry.result, value);
                        }
                    }
                }
                Stmt::Continue { .. } => {
                    return Err(RunError::new(
                        CONTINUE_MISPLACED,
                        "continue is only allowed at the end of a loop body with carried values",
                    ));
                }
                Stmt::Yield { .. } => {
                    return Err(RunError::new(
                        YIELD_MISPLACED,
                        "yield is only allowed at the end of a branch of an if with result bindings",
                    ));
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
                let module = self.module;
                let Some(entry) = self
                    .component
                    .modules
                    .get(module)
                    .and_then(|linked| linked.module.grants.get(*grant as usize))
                else {
                    return Err(RunError::new(
                        INVALID_RUNTIME_STATE,
                        format!("cap.ref references missing grant #{grant} of module #{module}"),
                    ));
                };
                let handle = Handle {
                    module,
                    grant: *grant,
                    remaining: quota_remaining(entry.quota),
                    root: (module, *grant),
                };
                let handle_id = self.handles.len();
                self.handles.push(handle);
                env.insert(*dst, RtValue::Cap(handle_id));
            }
            Stmt::CapDerive { dst, parent, grant } => {
                let parent_handle = remove_cap(env, *parent)?;
                let handle = self.handles[parent_handle];
                let parent_grant = self.grant(handle.module, handle.grant).clone();
                let module = self.module;
                let Some(child) = self
                    .component
                    .modules
                    .get(module)
                    .and_then(|linked| linked.module.grants.get(*grant as usize))
                    .cloned()
                else {
                    return Err(RunError::new(
                        INVALID_RUNTIME_STATE,
                        format!("cap.derive references missing grant #{grant} of module #{module}"),
                    ));
                };
                if parent_grant.delegation_policy & DELEGATION_ALLOWED == 0 {
                    return Err(RunError::new(
                        CAP_DERIVE_REQUIRES_DELEGATION,
                        format!(
                            "grant #{} of module #{} lacks the DELEGATION_ALLOWED policy bit and cannot derive grant #{grant}",
                            handle.grant, handle.module
                        ),
                    ));
                }
                if child.delegation_policy & !parent_grant.delegation_policy != 0
                    || !grant_covers(&parent_grant, &child)
                {
                    return Err(RunError::new(
                        CAP_DERIVE_WIDENS,
                        format!(
                            "grant #{grant} of module #{module} is not an attenuation of concrete parent grant #{} of module #{}",
                            handle.grant, handle.module
                        ),
                    ));
                }
                let new_handle = Handle {
                    module,
                    grant: *grant,
                    remaining: quota_remaining(child.quota),
                    root: handle.root,
                };
                let handle_id = self.handles.len();
                self.handles.push(new_handle);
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
                let grant = self.grant(handle.module, handle.grant).clone();
                let state = grant_state(&grant, self.host.now(), &|id| self.host.is_revoked(id));
                match state {
                    GrantState::Active => {}
                    GrantState::Expired => {
                        return Err(RunError::new(
                            CAPABILITY_EXPIRED,
                            format!(
                                "grant #{} of module #{} (expiry {}) has expired or the host has no clock",
                                handle.grant, handle.module, grant.expiry
                            ),
                        ));
                    }
                    GrantState::Revoked => {
                        return Err(RunError::new(
                            CAPABILITY_REVOKED,
                            format!(
                                "grant #{} of module #{} (revocation id {:?}) is revoked",
                                handle.grant, handle.module, grant.revocation_id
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
            Stmt::ImportCall { dsts, import, args } => {
                let module = self.module;
                let Some((target_module, target_function)) =
                    self.component.import_target(module, *import as usize)
                else {
                    return Err(RunError::new(
                        IMPORT_NOT_RESOLVED,
                        format!("import #{import} of module #{module} has no resolved link target"),
                    ));
                };
                let mut runtime_args = Vec::with_capacity(args.len());
                for arg in args {
                    runtime_args.push(take_value(env, *arg)?);
                }
                let results =
                    self.call_function(target_module, target_function as usize, runtime_args)?;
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
            Stmt::Call {
                dsts,
                function,
                args,
            } => {
                let module = self.module;
                let mut runtime_args = Vec::with_capacity(args.len());
                for arg in args {
                    runtime_args.push(take_value(env, *arg)?);
                }
                let results = self.call_function(module, *function as usize, runtime_args)?;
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
            Stmt::If { .. }
            | Stmt::Loop { .. }
            | Stmt::Continue { .. }
            | Stmt::Yield { .. }
            | Stmt::Break { .. } => {
                // Handled by `exec_block`; control flow never reaches leaf dispatch.
                return Err(RunError::new(
                    INVALID_RUNTIME_STATE,
                    "control-flow statement reached statement dispatch",
                ));
            }
        }
        Ok(())
    }

    fn grant(&self, module: usize, index: u32) -> &CapabilityGrant {
        &self.component.modules[module].module.grants[index as usize]
    }

    fn charge(&mut self, handle_id: usize) -> Result<(), RunError> {
        let handle = self.handles[handle_id];
        let (root_module, root_grant) = handle.root;
        let root_quota = self.grant(root_module, root_grant).quota;
        let used = self.root_used.get(&handle.root).copied().unwrap_or(0);
        if root_quota != 0 && used >= root_quota {
            return Err(RunError::new(
                CAPABILITY_DENIED,
                format!(
                    "lineage rooted at grant #{root_grant} of module #{root_module} exhausted its quota of {root_quota}"
                ),
            ));
        }
        if handle.remaining == Some(0) {
            return Err(RunError::new(
                CAPABILITY_DENIED,
                format!(
                    "grant #{} of module #{} exhausted its own quota",
                    handle.grant, handle.module
                ),
            ));
        }
        *self.root_used.entry(handle.root).or_insert(0) += 1;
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
            imports: Vec::new(),
            exports: Vec::new(),
        };
        let mut host = RecordingHost::new();
        let outcome = execute(&module, &mut host, 7).expect("executes");
        assert_eq!(outcome.emitted, vec![b"hi".to_vec()]);
        assert_eq!(outcome.returned, Vec::<u8>::new());
        assert_eq!(host.calls().len(), 1);
        assert_eq!(host.calls()[0].operation, "OUTPUT_EMIT");
    }
}
