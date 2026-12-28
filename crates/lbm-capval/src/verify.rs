//! Static checks for prototype modules with capability values.
//!
//! The verifier is intentionally small and explicit: structured bodies
//! (`if`/`else` and bounded loops), no recursion or forward calls, affine
//! capability ownership, effect-bounded `cap<E>` types and statically checked
//! derivation whenever the parent's concrete grant is known from a `CapRef` in
//! the same function. When a parent value arrives through a parameter or a call
//! result, the verifier can only check the type bound; the concrete
//! attenuation check is deferred to the runtime (see [`crate::eval`]).
//!
//! Control-flow ownership rules:
//!
//! * Blocks are lexically scoped: a value defined inside an `if` branch or a
//!   loop body is not visible after the block (`VALUE_OUT_OF_SCOPE`).
//! * At an `if` join a capability is moved afterwards if it was moved on
//!   either continuing branch; a branch that ended in `Return` is excluded
//!   from the join.
//! * Loops without carried values are capability-invariant: capabilities live
//!   on loop entry are frozen inside the body and may only be borrowed by
//!   `cap.call` (`CAP_MOVED_IN_LOOP`). `Return` is allowed inside loop bodies
//!   but cannot move a frozen loop-entry capability out (`CAP_MOVED_IN_LOOP`).
//!   A `Break` exits the innermost loop early: in
//!   an invariant loop it carries no values.
//! * A loop may declare carried bindings `(init, binding, result)`.
//!   Capability initialisers are moved into the loop; each iteration owns the
//!   capability bound to `binding`, and the body must end with a top-level
//!   `Continue` whose values match the carried types (`CONTINUE_REQUIRED`,
//!   `CONTINUE_MISPLACED`, `CONTINUE_ARITY`, `CAP_EFFECT_BOUND`). The final
//!   continued values (or the initial values when the count is zero) become
//!   the `result` bindings. A body may also end in (or branch into) a
//!   top-level `Break` whose values satisfy the same carried slots and become
//!   the `result` bindings (`BREAK_MISPLACED`, `BREAK_ARITY`,
//!   `STATEMENT_AFTER_BREAK`). Entry capabilities that are not carried remain
//!   frozen in the body, and `Continue`/`Break` may not move them out.
//! * An `if` may declare result bindings. Each continuing branch must end in
//!   a top-level `Yield` (`YIELD_REQUIRED`, `YIELD_MISPLACED`, `YIELD_ARITY`);
//!   a `Return`-ending branch diverges and contributes no result. Plain
//!   result types must match across branches, while capability results join
//!   to the union of their effect bounds. Yielding a capability moves it out
//!   of the branch, subject to the frozen-capability rule inside loops.

use std::collections::{BTreeMap, BTreeSet};

use lbm_capability::{grant_covers, is_supported_operation, operation_effect};
use lbm_core::EffectSet;
use lbm_ir::CapabilityGrant;

use crate::codes::*;
use crate::ir::{Carry, Function, ImportSig, PrototypeModule, Stmt, Type, ValueId};
use crate::{
    DELEGATION_ALLOWED, MAX_BLOCK_DEPTH, MAX_FUNCTIONS, MAX_GRANTS, MAX_IMPORTS,
    MAX_LOOP_ITERATIONS, MAX_STMTS, MAX_VALUES,
};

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

/// Verify `module` against `policy` with no resolved imports.
///
/// A module that declares imports cannot be accepted this way: every import
/// needs a signature resolved by the component linker (`IMPORT_NOT_RESOLVED`).
/// An empty result means the module is accepted by the prototype verifier.
pub fn verify(module: &PrototypeModule, policy: &Policy) -> Vec<Diagnostic> {
    verify_with_imports(module, policy, &[])
}

/// Verify `module` against `policy`, resolving its imports from `imports`.
///
/// `imports[i]` is the signature of the exported function pinned by
/// `module.imports[i]`, as resolved by the component linker. An empty result
/// means the module is accepted by the prototype verifier.
pub fn verify_with_imports(
    module: &PrototypeModule,
    policy: &Policy,
    imports: &[ImportSig],
) -> Vec<Diagnostic> {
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
    if module.imports.len() > MAX_IMPORTS {
        diags.push(Diagnostic::new(
            LIMIT_EXCEEDED,
            format!(
                "module has {} imports; the prototype limit is {MAX_IMPORTS}",
                module.imports.len()
            ),
        ));
    }
    if module.exports.len() > MAX_FUNCTIONS {
        diags.push(Diagnostic::new(
            LIMIT_EXCEEDED,
            format!(
                "module has {} exports; the prototype limit is {MAX_FUNCTIONS}",
                module.exports.len()
            ),
        ));
    }
    let mut seen_names = BTreeSet::new();
    for (index, function) in module.functions.iter().enumerate() {
        if !seen_names.insert(function.name.as_str()) {
            diags.push(
                Diagnostic::new(
                    DUPLICATE_FUNCTION,
                    format!(
                        "function name {} is defined more than once in this module",
                        function.name
                    ),
                )
                .in_function(index),
            );
        }
    }
    let mut seen_exports = BTreeSet::new();
    for export in &module.exports {
        if *export as usize >= module.functions.len() {
            diags.push(Diagnostic::new(
                INVALID_EXPORT,
                format!("export references missing function #{export}"),
            ));
        } else if !seen_exports.insert(*export) {
            diags.push(Diagnostic::new(
                INVALID_EXPORT,
                format!("function #{export} is exported more than once"),
            ));
        }
    }
    for (index, import) in module.imports.iter().enumerate() {
        if imports.get(index).is_none() {
            diags.push(Diagnostic::new(
                IMPORT_NOT_RESOLVED,
                format!(
                    "import #{index} ({} of module {}) has no resolved target signature",
                    import.function, import.module
                ),
            ));
        }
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
        check_function(module, index, function, imports, &mut diags);
    }
    diags
}

fn check_function(
    module: &PrototypeModule,
    fn_index: usize,
    function: &Function,
    imports: &[ImportSig],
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
    let mut state = FunctionCheck::new(module, fn_index, function, imports);
    state.run(diags);
}

/// How a path leaves its current block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Terminator {
    /// `Return` leaves the function.
    Return,
    /// `Break` leaves the innermost enclosing loop.
    Break,
}

fn terminator_diagnostic(term: Terminator) -> (&'static str, &'static str) {
    match term {
        Terminator::Return => (
            STATEMENT_AFTER_RETURN,
            "statements follow a Return on this path",
        ),
        Terminator::Break => (
            STATEMENT_AFTER_BREAK,
            "statements follow a break on this path",
        ),
    }
}

/// Per-path flow state of the ownership check.
#[derive(Clone, Debug)]
struct Flow {
    /// Value ids visible at this point (parameters and enclosing blocks).
    visible: BTreeSet<ValueId>,
    /// Capability values already moved on this path.
    moved: BTreeSet<ValueId>,
    /// Set once this path has left the block through `Return` or `Break`.
    term: Option<Terminator>,
}

struct FunctionCheck<'a> {
    module: &'a PrototypeModule,
    fn_index: usize,
    function: &'a Function,
    imports: &'a [ImportSig],
    types: BTreeMap<ValueId, Type>,
    ref_origin: BTreeMap<ValueId, u32>,
    /// Visible id sets captured on entry to each enclosing loop body.
    frozen: Vec<BTreeSet<ValueId>>,
    /// Carried slot types of each enclosing loop, innermost last; used to
    /// check `Break` values against the loop being exited.
    loop_carry_types: Vec<Vec<Type>>,
    block_depth: usize,
    loop_depth: usize,
}

impl<'a> FunctionCheck<'a> {
    fn new(
        module: &'a PrototypeModule,
        fn_index: usize,
        function: &'a Function,
        imports: &'a [ImportSig],
    ) -> Self {
        Self {
            module,
            fn_index,
            function,
            imports,
            types: BTreeMap::new(),
            ref_origin: BTreeMap::new(),
            frozen: Vec::new(),
            loop_carry_types: Vec::new(),
            block_depth: 0,
            loop_depth: 0,
        }
    }

    fn push(&self, diags: &mut Vec<Diagnostic>, code: &'static str, message: impl Into<String>) {
        diags.push(Diagnostic::new(code, message).in_function(self.fn_index));
    }

    fn fresh(&mut self, dst: ValueId, diags: &mut Vec<Diagnostic>) -> bool {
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

    fn define(&mut self, flow: &mut Flow, dst: ValueId, ty: Type) {
        self.types.insert(dst, ty);
        flow.visible.insert(dst);
    }

    fn lookup_visible(
        &self,
        value: ValueId,
        flow: &Flow,
        diags: &mut Vec<Diagnostic>,
    ) -> Option<Type> {
        if !flow.visible.contains(&value) {
            if self.types.contains_key(&value) {
                self.push(
                    diags,
                    VALUE_OUT_OF_SCOPE,
                    format!("value v{value} belongs to a block that has ended"),
                );
            } else {
                self.push(
                    diags,
                    USE_BEFORE_DEF,
                    format!("value v{value} is used before it is defined"),
                );
            }
            return None;
        }
        self.types.get(&value).copied()
    }

    fn lookup_live(
        &self,
        value: ValueId,
        flow: &Flow,
        diags: &mut Vec<Diagnostic>,
    ) -> Option<Type> {
        let ty = self.lookup_visible(value, flow, diags)?;
        if ty.is_cap() && flow.moved.contains(&value) {
            self.push(
                diags,
                CAP_USE_AFTER_MOVE,
                format!("capability value v{value} was already moved"),
            );
            return None;
        }
        Some(ty)
    }

    /// Mark a capability value moved, rejecting moves of loop-invariant
    /// capabilities inside a loop body.
    fn move_cap(&mut self, flow: &mut Flow, value: ValueId, diags: &mut Vec<Diagnostic>) {
        if self.frozen.iter().any(|set| set.contains(&value)) {
            self.push(
                diags,
                CAP_MOVED_IN_LOOP,
                format!(
                    "capability v{value} is live on loop entry and cannot be moved inside a loop body; borrow it with cap.call instead"
                ),
            );
        }
        flow.moved.insert(value);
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
        let mut flow = Flow {
            visible: BTreeSet::new(),
            moved: BTreeSet::new(),
            term: None,
        };
        for (index, ty) in self.function.params.iter().enumerate() {
            self.types.insert(index as ValueId, *ty);
            flow.visible.insert(index as ValueId);
        }
        let function: &'a Function = self.function;
        self.check_block(&function.body, &mut flow, diags);
        if flow.term != Some(Terminator::Return) {
            self.push(
                diags,
                MISSING_RETURN,
                format!("function {} has no Return terminator", function.name),
            );
        }
    }

    fn check_block(&mut self, stmts: &[Stmt], flow: &mut Flow, diags: &mut Vec<Diagnostic>) {
        for stmt in stmts {
            if let Some(term) = flow.term {
                let (code, message) = terminator_diagnostic(term);
                self.push(diags, code, message);
                break;
            }
            self.check_stmt(stmt, flow, diags);
        }
    }

    fn check_branch(&mut self, body: &[Stmt], flow: &mut Flow, diags: &mut Vec<Diagnostic>) {
        if body.len() > MAX_STMTS {
            self.push(
                diags,
                LIMIT_EXCEEDED,
                format!(
                    "block has {} statements; the prototype limit is {MAX_STMTS}",
                    body.len()
                ),
            );
        }
        let outer_visible = flow.visible.clone();
        self.check_block(body, flow, diags);
        // Lexical scope: definitions inside the block do not escape it.
        flow.visible = outer_visible;
    }

    fn check_stmt(&mut self, stmt: &Stmt, flow: &mut Flow, diags: &mut Vec<Diagnostic>) {
        match stmt {
            Stmt::Const { dst, value } => {
                if self.fresh(*dst, diags) {
                    let ty = value.ty();
                    self.define(flow, *dst, ty);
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
                self.define(flow, *dst, Type::Cap(effect));
                self.ref_origin.insert(*dst, *grant);
            }
            Stmt::CapDerive { dst, parent, grant } => {
                self.check_derive(*dst, *parent, *grant, flow, diags);
            }
            Stmt::CapCall { dst, cap, arg } => {
                self.check_cap_call(*dst, *cap, *arg, flow, diags);
            }
            Stmt::ImportCall { dsts, import, args } => {
                self.check_import_call(dsts, *import, args, flow, diags);
            }
            Stmt::Call {
                dsts,
                function,
                args,
            } => {
                self.check_call(dsts, *function, args, flow, diags);
            }
            Stmt::Drop { value } => {
                let Some(ty) = self.lookup_live(*value, flow, diags) else {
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
                self.move_cap(flow, *value, diags);
            }
            Stmt::Return { values } => {
                self.check_return(values, flow, diags);
            }
            Stmt::Break { values } => {
                if let Some(carry_types) = self.loop_carry_types.last().cloned() {
                    self.check_break(values, &carry_types, flow, diags);
                    flow.term = Some(Terminator::Break);
                } else {
                    self.push(
                        diags,
                        BREAK_MISPLACED,
                        "break is only allowed inside a loop body",
                    );
                }
            }
            Stmt::If {
                cond,
                results,
                then_body,
                else_body,
            } => {
                self.check_if(*cond, results, then_body, else_body, flow, diags);
            }
            Stmt::Loop {
                count,
                carries,
                body,
            } => {
                self.check_loop(*count, carries, body, flow, diags);
            }
            Stmt::Continue { .. } => {
                self.push(
                    diags,
                    CONTINUE_MISPLACED,
                    "continue is only allowed as the final top-level statement of a loop body that declares carried values",
                );
            }
            Stmt::Yield { .. } => {
                self.push(
                    diags,
                    YIELD_MISPLACED,
                    "yield is only allowed as the final top-level statement of a branch of an if that declares result bindings",
                );
            }
        }
    }

    fn check_if(
        &mut self,
        cond: ValueId,
        results: &[ValueId],
        then_body: &[Stmt],
        else_body: &[Stmt],
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) {
        if let Some(ty) = self.lookup_visible(cond, flow, diags) {
            if ty != Type::Bool {
                self.push(
                    diags,
                    CONDITION_TYPE,
                    format!("if condition v{cond} must be bool, found {}", ty.name()),
                );
            }
        }
        if self.block_depth >= MAX_BLOCK_DEPTH {
            self.push(
                diags,
                LIMIT_EXCEEDED,
                format!("control-flow nesting exceeds the prototype limit {MAX_BLOCK_DEPTH}"),
            );
            return;
        }
        if results.len() > MAX_VALUES {
            self.push(
                diags,
                LIMIT_EXCEEDED,
                format!(
                    "if declares {} result bindings; the prototype limit is {MAX_VALUES}",
                    results.len()
                ),
            );
        }
        self.block_depth += 1;
        let mut then_flow = flow.clone();
        let then_yield = self.check_if_branch(then_body, results.len(), &mut then_flow, diags);
        let mut else_flow = flow.clone();
        let else_yield = self.check_if_branch(else_body, results.len(), &mut else_flow, diags);
        self.block_depth -= 1;

        match (then_flow.term, else_flow.term) {
            (Some(then_term), Some(else_term)) => {
                flow.term = Some(
                    if then_term == Terminator::Return || else_term == Terminator::Return {
                        Terminator::Return
                    } else {
                        Terminator::Break
                    },
                );
                return;
            }
            (None, Some(_)) => {
                *flow = then_flow;
            }
            (Some(_), None) => {
                *flow = else_flow;
            }
            (None, None) => {
                // Affine join: moved on either continuing branch means the
                // value is consumed after the join; the branch that still
                // held it implicitly discards it.
                let mut moved = then_flow.moved;
                moved.extend(else_flow.moved);
                flow.moved = moved;
                flow.term = None;
            }
        }
        if results.is_empty() {
            return;
        }
        let mut joined: Vec<Type> = Vec::with_capacity(results.len());
        for (slot, _) in results.iter().enumerate() {
            let then_ty = then_yield.get(slot).copied().flatten();
            let else_ty = else_yield.get(slot).copied().flatten();
            let ty = match (then_ty, else_ty) {
                (Some(left), Some(right)) => match (left, right) {
                    (Type::Cap(a), Type::Cap(b)) => Type::Cap(a.union(b)),
                    (left, right) if left == right => left,
                    (left, right) => {
                        self.push(
                            diags,
                            TYPE_MISMATCH,
                            format!(
                                "if result #{slot} joins incompatible branch types {} and {}",
                                left.name(),
                                right.name()
                            ),
                        );
                        left
                    }
                },
                (Some(ty), None) | (None, Some(ty)) => ty,
                (None, None) => Type::Unit,
            };
            joined.push(ty);
        }
        for (slot, dst) in results.iter().enumerate() {
            if !self.fresh(*dst, diags) {
                continue;
            }
            let ty = joined.get(slot).copied().unwrap_or(Type::Unit);
            self.define(flow, *dst, ty);
        }
    }

    fn check_if_branch(
        &mut self,
        body: &[Stmt],
        result_count: usize,
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) -> Vec<Option<Type>> {
        if body.len() > MAX_STMTS {
            self.push(
                diags,
                LIMIT_EXCEEDED,
                format!(
                    "block has {} statements; the prototype limit is {MAX_STMTS}",
                    body.len()
                ),
            );
        }
        let outer_visible = flow.visible.clone();
        let yielded = if result_count == 0 {
            self.check_block(body, flow, diags);
            Vec::new()
        } else if let Some((last, rest)) = body.split_last() {
            if let Stmt::Yield { values } = last {
                // Definitions before the final `yield` share its lexical
                // scope, so they stay visible while yielded values are read.
                self.check_block(rest, flow, diags);
                if let Some(term) = flow.term {
                    let (code, message) = terminator_diagnostic(term);
                    self.push(diags, code, message);
                    vec![None; result_count]
                } else {
                    self.check_yield(values, result_count, flow, diags)
                }
            } else {
                self.check_block(body, flow, diags);
                if flow.term.is_some() {
                    vec![None; result_count]
                } else {
                    self.push(
                        diags,
                        YIELD_REQUIRED,
                        format!(
                            "if declares {result_count} result binding(s) but this branch does not end in yield"
                        ),
                    );
                    vec![None; result_count]
                }
            }
        } else {
            self.push(
                diags,
                YIELD_REQUIRED,
                format!("if declares {result_count} result binding(s) but this branch is empty"),
            );
            vec![None; result_count]
        };
        // Lexical scope: definitions inside the branch do not escape it.
        flow.visible = outer_visible;
        yielded
    }

    fn check_yield(
        &mut self,
        values: &[ValueId],
        result_count: usize,
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) -> Vec<Option<Type>> {
        if values.len() != result_count {
            self.push(
                diags,
                YIELD_ARITY,
                format!(
                    "yield passes {} value(s) but the if declares {} result binding(s)",
                    values.len(),
                    result_count
                ),
            );
        }
        let mut types = Vec::with_capacity(result_count);
        for (index, value) in values.iter().enumerate() {
            let ty = self.lookup_live(*value, flow, diags);
            if let Some(ty) = ty {
                if ty.is_cap() {
                    // Yielding a capability moves it out of the branch; a
                    // frozen enclosing-loop capability cannot be moved.
                    self.move_cap(flow, *value, diags);
                }
            }
            if index < result_count {
                types.push(ty);
            }
        }
        while types.len() < result_count {
            types.push(None);
        }
        types
    }

    fn check_loop(
        &mut self,
        count: u32,
        carries: &[Carry],
        body: &[Stmt],
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) {
        if count > MAX_LOOP_ITERATIONS {
            self.push(
                diags,
                LIMIT_EXCEEDED,
                format!("loop count {count} exceeds the prototype limit {MAX_LOOP_ITERATIONS}"),
            );
        }
        if self.block_depth >= MAX_BLOCK_DEPTH {
            self.push(
                diags,
                LIMIT_EXCEEDED,
                format!("control-flow nesting exceeds the prototype limit {MAX_BLOCK_DEPTH}"),
            );
            return;
        }
        if carries.len() > MAX_VALUES {
            self.push(
                diags,
                LIMIT_EXCEEDED,
                format!(
                    "loop carries {} values; the prototype limit is {MAX_VALUES}",
                    carries.len()
                ),
            );
        }
        // Resolve the carried state from the enclosing scope, claim the fresh
        // binding and result ids, and move capability initialisers into the
        // loop. `move_cap` runs before this loop's own frozen set is pushed,
        // so carrying a capability created inside an enclosing loop body is
        // allowed while moving a frozen enclosing capability is not.
        let mut carry_types: Vec<Type> = Vec::with_capacity(carries.len());
        let mut declared: Vec<(ValueId, ValueId, Type)> = Vec::new();
        let mut claimed: BTreeSet<ValueId> = BTreeSet::new();
        for carry in carries {
            let ty = match self.lookup_live(carry.init, flow, diags) {
                Some(ty) => ty,
                None => Type::Unit,
            };
            let bindings_fresh =
                self.fresh(carry.binding, diags) && self.fresh(carry.result, diags);
            let distinct = carry.binding != carry.result
                && claimed.insert(carry.binding)
                && claimed.insert(carry.result);
            if !distinct {
                self.push(
                    diags,
                    DUPLICATE_VALUE,
                    format!(
                        "loop carry binding v{} and result v{} must be distinct fresh values",
                        carry.binding, carry.result
                    ),
                );
            }
            if ty.is_cap() {
                self.move_cap(flow, carry.init, diags);
            }
            carry_types.push(ty);
            if bindings_fresh && distinct {
                declared.push((carry.binding, carry.result, ty));
            }
        }
        self.block_depth += 1;
        self.loop_depth += 1;
        // Entry capabilities stay frozen; carry bindings are added afterwards
        // and are owned by each iteration, so they are not frozen.
        self.frozen.push(flow.visible.clone());
        self.loop_carry_types.push(carry_types.clone());
        let mut body_flow = flow.clone();
        for (binding, _, ty) in &declared {
            self.define(&mut body_flow, *binding, *ty);
        }
        if carries.is_empty() {
            self.check_branch(body, &mut body_flow, diags);
        } else if let Some((last, rest)) = body.split_last() {
            let trailing = match last {
                Stmt::Continue { values } => Some((true, values)),
                Stmt::Break { values } => Some((false, values)),
                _ => None,
            };
            if let Some((is_continue, values)) = trailing {
                // The statements before the final terminator are the same
                // lexical scope as the terminator itself, so their
                // definitions stay visible while the carried values are
                // checked. A `break` supplies the same carried slots as
                // `continue` and becomes the loop's result state.
                if body.len() > MAX_STMTS {
                    self.push(
                        diags,
                        LIMIT_EXCEEDED,
                        format!(
                            "block has {} statements; the prototype limit is {MAX_STMTS}",
                            body.len()
                        ),
                    );
                }
                let outer_visible = body_flow.visible.clone();
                self.check_block(rest, &mut body_flow, diags);
                if let Some(term) = body_flow.term {
                    let (code, message) = terminator_diagnostic(term);
                    self.push(diags, code, message);
                } else if is_continue {
                    self.check_continue(values, &carry_types, &mut body_flow, diags);
                } else {
                    self.check_break(values, &carry_types, &mut body_flow, diags);
                }
                body_flow.visible = outer_visible;
            } else {
                self.push(
                    diags,
                    CONTINUE_REQUIRED,
                    format!(
                        "loop declares {} carried value(s) but its body does not end in continue or break",
                        carries.len()
                    ),
                );
                self.check_branch(body, &mut body_flow, diags);
            }
        } else {
            self.push(
                diags,
                CONTINUE_REQUIRED,
                format!(
                    "loop declares {} carried value(s) but its body is empty",
                    carries.len()
                ),
            );
        }
        self.frozen.pop();
        self.loop_carry_types.pop();
        self.loop_depth -= 1;
        self.block_depth -= 1;
        // The outer path continues: moved initialisers stay consumed, entry
        // capabilities that were not carried stay live (only borrows were
        // allowed) and body locals are out of scope. An early `Return` in the
        // body exited the function on that path; a frozen loop-entry capability
        // cannot be returned (CAP_MOVED_IN_LOOP). The loop result bindings are defined;
        // a break binds the break values to them instead of the final
        // continued state.
        for (_, result, ty) in &declared {
            self.define(flow, *result, *ty);
        }
    }

    fn check_continue(
        &mut self,
        values: &[ValueId],
        carry_types: &[Type],
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) {
        if values.len() != carry_types.len() {
            self.push(
                diags,
                CONTINUE_ARITY,
                format!(
                    "continue passes {} value(s) but the loop carries {}",
                    values.len(),
                    carry_types.len()
                ),
            );
        }
        for (index, value) in values.iter().enumerate() {
            let Some(ty) = self.lookup_live(*value, flow, diags) else {
                continue;
            };
            if let Some(expected) = carry_types.get(index).copied() {
                if !argument_fits(ty, expected) {
                    if ty.is_cap() && expected.is_cap() {
                        self.push(
                            diags,
                            CAP_EFFECT_BOUND,
                            format!(
                                "carried capability v{value} exceeds the loop's carried effect bound"
                            ),
                        );
                    } else {
                        self.push(
                            diags,
                            TYPE_MISMATCH,
                            format!(
                                "continue value v{value} has type {} but carried slot #{index} expects {}",
                                ty.name(),
                                expected.name()
                            ),
                        );
                    }
                }
            }
            if ty.is_cap() {
                // Passing a capability to `continue` moves it out of this
                // iteration; a frozen entry capability cannot be moved.
                self.move_cap(flow, *value, diags);
            }
        }
    }

    fn check_break(
        &mut self,
        values: &[ValueId],
        carry_types: &[Type],
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) {
        if values.len() != carry_types.len() {
            self.push(
                diags,
                BREAK_ARITY,
                format!(
                    "break passes {} value(s) but the loop carries {}",
                    values.len(),
                    carry_types.len()
                ),
            );
        }
        for (index, value) in values.iter().enumerate() {
            let Some(ty) = self.lookup_live(*value, flow, diags) else {
                continue;
            };
            if let Some(expected) = carry_types.get(index).copied() {
                if !argument_fits(ty, expected) {
                    if ty.is_cap() && expected.is_cap() {
                        self.push(
                            diags,
                            CAP_EFFECT_BOUND,
                            format!(
                                "break capability v{value} exceeds the loop's carried effect bound"
                            ),
                        );
                    } else {
                        self.push(
                            diags,
                            TYPE_MISMATCH,
                            format!(
                                "break value v{value} has type {} but carried slot #{index} expects {}",
                                ty.name(),
                                expected.name()
                            ),
                        );
                    }
                }
            }
            if ty.is_cap() {
                // Breaking with a capability moves it out of the iteration;
                // a frozen entry capability cannot be moved.
                self.move_cap(flow, *value, diags);
            }
        }
    }

    fn check_derive(
        &mut self,
        dst: ValueId,
        parent: ValueId,
        grant: u32,
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) {
        if !self.fresh(dst, diags) {
            return;
        }
        let Some(parent_ty) = self.lookup_live(parent, flow, diags) else {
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
                self.define(flow, dst, Type::Cap(child_effect));
                self.move_cap(flow, parent, diags);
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
                self.define(flow, dst, Type::Cap(child_effect));
                self.move_cap(flow, parent, diags);
                return;
            }
            // The derived value's concrete grant is still statically known, so
            // a further derivation from it remains checked at verification.
            self.ref_origin.insert(dst, grant);
        }
        self.define(flow, dst, Type::Cap(child_effect));
        self.move_cap(flow, parent, diags);
    }

    fn check_cap_call(
        &mut self,
        dst: ValueId,
        cap: ValueId,
        arg: ValueId,
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) {
        if !self.fresh(dst, diags) {
            return;
        }
        let cap_ty = self.lookup_live(cap, flow, diags);
        let arg_ty = self.lookup_visible(arg, flow, diags);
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
            self.define(flow, dst, Type::Bytes);
        }
    }

    fn check_call(
        &mut self,
        dsts: &[ValueId],
        function: u32,
        args: &[ValueId],
        flow: &mut Flow,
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
        let name = callee.name.clone();
        let params = callee.params.clone();
        let returns = callee.returns.clone();
        let effects = callee.effects;
        self.check_invocation(&name, &params, &returns, effects, dsts, args, flow, diags);
    }

    fn check_import_call(
        &mut self,
        dsts: &[ValueId],
        import: u32,
        args: &[ValueId],
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) {
        let Some(declared) = self.module.imports.get(import as usize) else {
            self.push(
                diags,
                INVALID_IMPORT_REFERENCE,
                format!("call.import references undeclared import #{import}"),
            );
            return;
        };
        let Some(sig) = self.imports.get(import as usize) else {
            self.push(
                diags,
                IMPORT_NOT_RESOLVED,
                format!(
                    "import #{import} ({} of module {}) has no resolved target signature",
                    declared.function, declared.module
                ),
            );
            return;
        };
        let name = sig.name.clone();
        let params = sig.params.clone();
        let returns = sig.returns.clone();
        let effects = sig.effects;
        self.check_invocation(&name, &params, &returns, effects, dsts, args, flow, diags);
    }

    /// Shared call checks for internal calls and resolved imported calls:
    /// arity, argument ownership and type/bound compatibility, callee effect
    /// containment, result binding and definition of result values.
    #[allow(clippy::too_many_arguments)]
    fn check_invocation(
        &mut self,
        callee: &str,
        params: &[Type],
        returns: &[Type],
        callee_effects: EffectSet,
        dsts: &[ValueId],
        args: &[ValueId],
        flow: &mut Flow,
        diags: &mut Vec<Diagnostic>,
    ) {
        if args.len() != params.len() {
            self.push(
                diags,
                CALL_ARITY,
                format!(
                    "call passes {} arguments but function {callee} takes {}",
                    args.len(),
                    params.len()
                ),
            );
        }
        for (index, arg) in args.iter().enumerate() {
            let Some(arg_ty) = self.lookup_live(*arg, flow, diags) else {
                continue;
            };
            if let Some(param_ty) = params.get(index) {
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
                self.move_cap(flow, *arg, diags);
            }
        }
        if !self.function.effects.contains(callee_effects) {
            self.push(
                diags,
                CALL_EFFECT_NOT_DECLARED,
                format!(
                    "callee {callee} may exercise effects {} beyond the caller's declared effects {}",
                    callee_effects.bits(),
                    self.function.effects.bits()
                ),
            );
        }
        if dsts.len() != returns.len() {
            self.push(
                diags,
                CALL_RETURN_ARITY,
                format!(
                    "call binds {} results but function {callee} returns {}",
                    dsts.len(),
                    returns.len()
                ),
            );
        }
        for (index, dst) in dsts.iter().enumerate() {
            if !self.fresh(*dst, diags) {
                continue;
            }
            let ty = returns.get(index).copied().unwrap_or(Type::Unit);
            self.define(flow, *dst, ty);
        }
    }

    fn check_return(&mut self, values: &[ValueId], flow: &mut Flow, diags: &mut Vec<Diagnostic>) {
        flow.term = Some(Terminator::Return);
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
            let Some(ty) = self.lookup_live(*value, flow, diags) else {
                continue;
            };
            // Early `Return` leaves every enclosing loop at once; a capability
            // frozen on entry to any of them cannot be moved out.
            if ty.is_cap() && self.frozen.iter().any(|set| set.contains(value)) {
                self.push(
                    diags,
                    CAP_MOVED_IN_LOOP,
                    format!(
                        "returned capability v{value} is live on loop entry and cannot be moved out by Return"
                    ),
                );
                continue;
            }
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
            imports: Vec::new(),
            exports: Vec::new(),
        };
        assert_eq!(verify(&empty, &policy)[0].code, INVALID_MODULE);
    }
}
