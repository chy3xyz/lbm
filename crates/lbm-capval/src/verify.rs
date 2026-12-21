//! Static checks for prototype modules with capability values.
//!
//! The verifier is intentionally small and explicit: straight-line bodies, no
//! recursion or forward calls, affine capability ownership, effect-bounded
//! `cap<E>` types and statically checked derivation whenever the parent's
//! concrete grant is known from a `CapRef` in the same function. When a parent
//! value arrives through a parameter or a call result, the verifier can only
//! check the type bound; the concrete attenuation check is deferred to the
//! runtime (see [`crate::eval`]).

use std::collections::{BTreeMap, BTreeSet};

use lbm_capability::{grant_covers, is_supported_operation, operation_effect};
use lbm_core::EffectSet;
use lbm_ir::CapabilityGrant;

use crate::codes::*;
use crate::ir::{Function, PrototypeModule, Stmt, Type, ValueId};
use crate::{DELEGATION_ALLOWED, MAX_FUNCTIONS, MAX_GRANTS, MAX_STMTS, MAX_VALUES};

/// Host policy for prototype verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Effect bitset a module and its functions may declare.
    pub allowed_effects: EffectSet,
    /// Host-side grants that must cover every module grant.
    pub allowed_capabilities: Vec<CapabilityGrant>,
}

impl Policy {
    /// Construct a policy from an effect bound and host grants.
    pub fn new(allowed_effects: EffectSet, allowed_capabilities: Vec<CapabilityGrant>) -> Self {
        Self {
            allowed_effects,
            allowed_capabilities,
        }
    }
}

/// One prototype diagnostic.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Stable string code (see [`crate::codes`]).
    pub code: &'static str,
    /// Human-readable explanation.
    pub message: String,
    /// Index of the function the diagnostic belongs to, when known.
    pub function: Option<usize>,
}

impl Diagnostic {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            function: None,
        }
    }

    fn in_function(mut self, function: usize) -> Self {
        self.function = Some(function);
        self
    }
}

/// Verify `module` against `policy`; returns every diagnostic found.
///
/// An empty result means the module is accepted by the prototype verifier.
pub fn verify(module: &PrototypeModule, policy: &Policy) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    if module.functions.is_empty() {
        diags.push(Diagnostic::new(INVALID_MODULE, "module has no functions"));
        return diags;
    }
    if module.functions.len() > MAX_FUNCTIONS {
        diags.push(Diagnostic::new(
            LIMIT_EXCEEDED,
            format!(
                "module has {} functions; the prototype limit is {MAX_FUNCTIONS}",
                module.functions.len()
            ),
        ));
    }
    if module.grants.len() > MAX_GRANTS {
        diags.push(Diagnostic::new(
            LIMIT_EXCEEDED,
            format!(
                "module has {} grants; the prototype limit is {MAX_GRANTS}",
                module.grants.len()
            ),
        ));
    }
    if !policy.allowed_effects.contains(module.declared_effects) {
        diags.push(Diagnostic::new(
            MODULE_EFFECT_NOT_ALLOWED,
            format!(
                "module declares effects {} beyond the policy bound {}",
                module.declared_effects.bits(),
                policy.allowed_effects.bits()
            ),
        ));
    }

    let entry = &module.functions[0];
    let escape = entry
        .params
        .iter()
        .chain(entry.returns.iter())
        .any(|ty| ty.is_cap());
    if escape {
        diags.push(Diagnostic::new(
            CAP_ESCAPES_MODULE,
            "the entry function must not take or return capability values",
        ));
    } else if entry.name != "run" || entry.params != [Type::U64] || entry.returns != [Type::Bytes] {
        diags.push(Diagnostic::new(
            INVALID_ENTRY,
            "the entry function must be `run(u64) -> bytes`",
        ));
    }

    for (index, grant) in module.grants.iter().enumerate() {
        if !is_supported_operation(&grant.operation) {
            diags.push(Diagnostic::new(
                UNSUPPORTED_OPERATION,
                format!(
                    "grant #{index} requests operation {} outside the supported vocabulary",
                    grant.operation
                ),
            ));
            continue;
        }
        if !policy
            .allowed_capabilities
            .iter()
            .any(|parent| grant_covers(parent, grant))
        {
            diags.push(Diagnostic::new(
                CAPABILITY_NOT_ALLOWED,
                format!(
                    "grant #{index} ({}) is not covered by any host policy grant",
                    grant.operation
                ),
            ));
        }
        if grant.delegation_policy & !DELEGATION_ALLOWED != 0 {
            diags.push(Diagnostic::new(
                CAP_UNSUPPORTED_POLICY,
                format!(
                    "grant #{index} sets unknown delegation_policy bits 0x{:02x}",
                    grant.delegation_policy
                ),
            ));
        }
    }

    for (index, function) in module.functions.iter().enumerate() {
        check_function(module, index, function, &mut diags);
    }
    diags
}

fn check_function(
    module: &PrototypeModule,
    fn_index: usize,
    function: &Function,
    diags: &mut Vec<Diagnostic>,
) {
    if function.body.len() > MAX_STMTS {
        diags.push(
            Diagnostic::new(
                LIMIT_EXCEEDED,
                format!(
                    "function {} has {} statements; the prototype limit is {MAX_STMTS}",
                    function.name,
                    function.body.len()
                ),
            )
            .in_function(fn_index),
        );
    }
    if !module.declared_effects.contains(function.effects) {
        diags.push(
            Diagnostic::new(
                FUNCTION_EFFECT_NOT_DECLARED,
                format!(
                    "function {} declares effects {} beyond the module bound {}",
                    function.name,
                    function.effects.bits(),
                    module.declared_effects.bits()
                ),
            )
            .in_function(fn_index),
        );
    }
    let mut state = FunctionCheck::new(module, fn_index, function);
    state.run(diags);
}

struct FunctionCheck<'a> {
    module: &'a PrototypeModule,
    fn_index: usize,
    function: &'a Function,
    types: BTreeMap<ValueId, Type>,
    moved: BTreeSet<ValueId>,
    ref_origin: BTreeMap<ValueId, u32>,
    returned: bool,
}

impl<'a> FunctionCheck<'a> {
    fn new(module: &'a PrototypeModule, fn_index: usize, function: &'a Function) -> Self {
        Self {
            module,
            fn_index,
            function,
            types: BTreeMap::new(),
            moved: BTreeSet::new(),
            ref_origin: BTreeMap::new(),
            returned: false,
        }
    }

    fn push(&self, diags: &mut Vec<Diagnostic>, code: &'static str, message: impl Into<String>) {
        diags.push(Diagnostic::new(code, message).in_function(self.fn_index));
    }

    fn fresh(&self, dst: ValueId, diags: &mut Vec<Diagnostic>) -> bool {
        if self.types.contains_key(&dst) {
            self.push(
                diags,
                DUPLICATE_VALUE,
                format!("value v{dst} is defined more than once"),
            );
            return false;
        }
        if self.types.len() >= MAX_VALUES {
            self.push(
                diags,
                LIMIT_EXCEEDED,
                format!("function defines more than {MAX_VALUES} values"),
            );
            return false;
        }
        true
    }

    fn define(&mut self, dst: ValueId, ty: Type) {
        self.types.insert(dst, ty);
    }

    fn lookup(&self, value: ValueId, diags: &mut Vec<Diagnostic>) -> Option<Type> {
        match self.types.get(&value) {
            Some(ty) => Some(*ty),
            None => {
                self.push(
                    diags,
                    USE_BEFORE_DEF,
                    format!("value v{value} is used before it is defined"),
                );
                None
            }
        }
    }

    fn lookup_live(&self, value: ValueId, diags: &mut Vec<Diagnostic>) -> Option<Type> {
        let ty = self.lookup(value, diags)?;
        if ty.is_cap() && self.moved.contains(&value) {
            self.push(
                diags,
                CAP_USE_AFTER_MOVE,
                format!("capability value v{value} was already moved"),
            );
            return None;
        }
        Some(ty)
    }

    fn run(&mut self, diags: &mut Vec<Diagnostic>) {
        if self.function.params.len() > MAX_VALUES {
            self.push(
                diags,
                LIMIT_EXCEEDED,
                format!("function has more than {MAX_VALUES} parameters"),
            );
            return;
        }
        for (index, ty) in self.function.params.iter().enumerate() {
            self.types.insert(index as ValueId, *ty);
        }
        for stmt in &self.function.body {
            if self.returned {
                self.push(
                    diags,
                    STATEMENT_AFTER_RETURN,
                    "statements follow the function's Return",
                );
                break;
            }
            self.check_stmt(stmt, diags);
        }
        if !self.returned {
            self.push(
                diags,
                MISSING_RETURN,
                format!("function {} has no Return terminator", self.function.name),
            );
        }
    }

    fn check_stmt(&mut self, stmt: &Stmt, diags: &mut Vec<Diagnostic>) {
        match stmt {
            Stmt::Const { dst, value } => {
                if self.fresh(*dst, diags) {
                    self.define(*dst, value.ty());
                }
            }
            Stmt::CapRef { dst, grant } => {
                if !self.fresh(*dst, diags) {
                    return;
                }
                let Some(entry) = self.module.grants.get(*grant as usize) else {
                    self.push(
                        diags,
                        INVALID_CAPABILITY_REFERENCE,
                        format!("cap.ref references undeclared grant #{grant}"),
                    );
                    return;
                };
                // Unsupported operations are reported on the grant table.
                let Some(effect) = operation_effect(&entry.operation) else {
                    return;
                };
                self.define(*dst, Type::Cap(effect));
                self.ref_origin.insert(*dst, *grant);
            }
            Stmt::CapDerive { dst, parent, grant } => {
                self.check_derive(*dst, *parent, *grant, diags);
            }
            Stmt::CapCall { dst, cap, arg } => {
                self.check_cap_call(*dst, *cap, *arg, diags);
            }
            Stmt::Call {
                dsts,
                function,
                args,
            } => {
                self.check_call(dsts, *function, args, diags);
            }
            Stmt::Drop { value } => {
                let Some(ty) = self.lookup_live(*value, diags) else {
                    return;
                };
                if !ty.is_cap() {
                    self.push(
                        diags,
                        NOT_A_CAPABILITY,
                        format!("drop expects a capability value, v{value} is {}", ty.name()),
                    );
                    return;
                }
                self.moved.insert(*value);
            }
            Stmt::Return { values } => {
                self.check_return(values, diags);
            }
        }
    }

    fn check_derive(
        &mut self,
        dst: ValueId,
        parent: ValueId,
        grant: u32,
        diags: &mut Vec<Diagnostic>,
    ) {
        if !self.fresh(dst, diags) {
            return;
        }
        let Some(parent_ty) = self.lookup_live(parent, diags) else {
            return;
        };
        let Some(parent_bound) = parent_ty.cap_bound() else {
            self.push(
                diags,
                NOT_A_CAPABILITY,
                format!(
                    "cap.derive expects a capability value, v{parent} is {}",
                    parent_ty.name()
                ),
            );
            return;
        };
        let Some(child) = self.module.grants.get(grant as usize) else {
            self.push(
                diags,
                INVALID_CAPABILITY_REFERENCE,
                format!("cap.derive references undeclared grant #{grant}"),
            );
            return;
        };
        let Some(child_effect) = operation_effect(&child.operation) else {
            return;
        };
        if !parent_bound.contains(child_effect) {
            self.push(
                diags,
                CAP_EFFECT_BOUND,
                format!(
                    "derived child effect {} exceeds the parent capability bound {}",
                    child_effect.bits(),
                    parent_bound.bits()
                ),
            );
            return;
        }
        let known_parent = self.ref_origin.get(&parent).copied();
        if let Some(parent_index) = known_parent {
            let Some(parent_grant) = self.module.grants.get(parent_index as usize) else {
                return;
            };
            if parent_grant.delegation_policy & DELEGATION_ALLOWED == 0 {
                self.push(
                    diags,
                    CAP_DERIVE_REQUIRES_DELEGATION,
                    format!(
                        "grant #{parent_index} lacks the DELEGATION_ALLOWED policy bit and cannot derive grant #{grant}"
                    ),
                );
                self.define(dst, Type::Cap(child_effect));
                self.moved.insert(parent);
                return;
            }
            if child.delegation_policy & !parent_grant.delegation_policy != 0
                || !grant_covers(parent_grant, child)
            {
                self.push(
                    diags,
                    CAP_DERIVE_WIDENS,
                    format!("grant #{grant} is not an attenuation of parent grant #{parent_index}"),
                );
                self.define(dst, Type::Cap(child_effect));
                self.moved.insert(parent);
                return;
            }
            // The derived value's concrete grant is still statically known, so
            // a further derivation from it remains checked at verification.
            self.ref_origin.insert(dst, grant);
        }
        self.define(dst, Type::Cap(child_effect));
        self.moved.insert(parent);
    }

    fn check_cap_call(
        &mut self,
        dst: ValueId,
        cap: ValueId,
        arg: ValueId,
        diags: &mut Vec<Diagnostic>,
    ) {
        if !self.fresh(dst, diags) {
            return;
        }
        let cap_ty = self.lookup_live(cap, diags);
        let arg_ty = self.lookup(arg, diags);
        if let Some(ty) = cap_ty {
            match ty.cap_bound() {
                Some(bound) => {
                    if !self.function.effects.contains(bound) {
                        self.push(
                            diags,
                            CAP_EFFECT_MISSING,
                            format!(
                                "cap.call through v{cap} can exercise effects {} beyond the function's declared effects {}",
                                bound.bits(),
                                self.function.effects.bits()
                            ),
                        );
                    }
                }
                None => self.push(
                    diags,
                    CAP_CALL_ON_NON_CAPABILITY,
                    format!(
                        "cap.call expects a capability value, v{cap} is {}",
                        ty.name()
                    ),
                ),
            }
        }
        if let Some(ty) = arg_ty {
            if ty != Type::Bytes {
                self.push(
                    diags,
                    CAP_CALL_ARG_TYPE,
                    format!(
                        "cap.call argument v{arg} must be bytes, found {}",
                        ty.name()
                    ),
                );
            }
        }
        // Define the result even after an operand diagnostic so later
        // statements do not report unrelated use-before-definition errors.
        if cap_ty.is_some() || arg_ty.is_some() {
            self.define(dst, Type::Bytes);
        }
    }

    fn check_call(
        &mut self,
        dsts: &[ValueId],
        function: u32,
        args: &[ValueId],
        diags: &mut Vec<Diagnostic>,
    ) {
        let Some(callee) = self.module.functions.get(function as usize) else {
            self.push(
                diags,
                FUNCTION_NOT_FOUND,
                format!("call targets missing function #{function}"),
            );
            return;
        };
        if function as usize <= self.fn_index {
            self.push(
                diags,
                CALL_NOT_FORWARD,
                format!(
                    "call targets function #{function}; callees must follow the caller in index order (no recursion)"
                ),
            );
        }
        if args.len() != callee.params.len() {
            self.push(
                diags,
                CALL_ARITY,
                format!(
                    "call passes {} arguments but function {} takes {}",
                    args.len(),
                    callee.name,
                    callee.params.len()
                ),
            );
        }
        for (index, arg) in args.iter().enumerate() {
            let Some(arg_ty) = self.lookup_live(*arg, diags) else {
                continue;
            };
            if let Some(param_ty) = callee.params.get(index) {
                if !argument_fits(arg_ty, *param_ty) {
                    if arg_ty.is_cap() && param_ty.is_cap() {
                        self.push(
                            diags,
                            CAP_EFFECT_BOUND,
                            format!(
                                "capability argument v{arg} does not fit the parameter's effect bound"
                            ),
                        );
                    } else {
                        self.push(
                            diags,
                            TYPE_MISMATCH,
                            format!(
                                "argument v{arg} has type {} but parameter #{index} expects {}",
                                arg_ty.name(),
                                param_ty.name()
                            ),
                        );
                    }
                }
            }
            if arg_ty.is_cap() {
                self.moved.insert(*arg);
            }
        }
        if !self.function.effects.contains(callee.effects) {
            self.push(
                diags,
                CALL_EFFECT_NOT_DECLARED,
                format!(
                    "callee {} may exercise effects {} beyond the caller's declared effects {}",
                    callee.name,
                    callee.effects.bits(),
                    self.function.effects.bits()
                ),
            );
        }
        if dsts.len() != callee.returns.len() {
            self.push(
                diags,
                CALL_RETURN_ARITY,
                format!(
                    "call binds {} results but function {} returns {}",
                    dsts.len(),
                    callee.name,
                    callee.returns.len()
                ),
            );
        }
        for (index, dst) in dsts.iter().enumerate() {
            if !self.fresh(*dst, diags) {
                continue;
            }
            let ty = callee.returns.get(index).copied().unwrap_or(Type::Unit);
            self.define(*dst, ty);
        }
    }

    fn check_return(&mut self, values: &[ValueId], diags: &mut Vec<Diagnostic>) {
        self.returned = true;
        if values.len() != self.function.returns.len() {
            self.push(
                diags,
                RETURN_ARITY,
                format!(
                    "return passes {} values but function {} declares {}",
                    values.len(),
                    self.function.name,
                    self.function.returns.len()
                ),
            );
        }
        for (index, value) in values.iter().enumerate() {
            let Some(ty) = self.lookup_live(*value, diags) else {
                continue;
            };
            let Some(expected) = self.function.returns.get(index).copied() else {
                continue;
            };
            if argument_fits(ty, expected) {
                continue;
            }
            if ty.is_cap() && expected.is_cap() {
                self.push(
                    diags,
                    CAP_EFFECT_BOUND,
                    format!("returned capability v{value} exceeds the declared return bound"),
                );
            } else {
                self.push(
                    diags,
                    RETURN_TYPE_MISMATCH,
                    format!(
                        "returned value v{value} has type {} but the signature expects {}",
                        ty.name(),
                        expected.name()
                    ),
                );
            }
        }
    }
}

/// True when `actual` can flow into a slot declared with type `declared`.
///
/// Plain types must match exactly. Capability types are covariant in their
/// effect bound: an actual bound must be contained in the declared bound.
fn argument_fits(actual: Type, declared: Type) -> bool {
    match (actual, declared) {
        (Type::Cap(actual_bound), Type::Cap(declared_bound)) => {
            declared_bound.contains(actual_bound)
        }
        (actual, declared) => actual == declared,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::campaign::demo_modules;

    #[test]
    fn minimal_and_entry_checks() {
        let (module, policy) = demo_modules();
        assert_eq!(verify(&module, &policy), Vec::new());
        let mut broken = module.clone();
        broken.functions[0].body.truncate(1);
        let codes: Vec<&str> = verify(&broken, &policy).iter().map(|d| d.code).collect();
        assert!(codes.contains(&MISSING_RETURN), "codes: {codes:?}");
        let empty = PrototypeModule {
            grants: Vec::new(),
            declared_effects: EffectSet::PURE,
            functions: Vec::new(),
        };
        assert_eq!(verify(&empty, &policy)[0].code, INVALID_MODULE);
    }
}
