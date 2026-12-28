//! Deterministic campaign for the 0.2 capability-values prototype.
//!
//! The campaign builds 100 small prototype modules: 23 that verify and execute,
//! 11 that verify but fail closed at run time (lifecycle, quotas, runtime
//! derivation guards, loop quota exhaustion and an expired branch-result
//! capability), and 66 that the verifier rejects. It also pins the prototype
//! encoding of the accepted modules and exercises 14 corrupted encodings.
//! `tests/capval/report.json` is the committed snapshot checked by the suite
//! and CI.

use lbm_core::EffectSet;
use lbm_hash::sha256;
use lbm_ir::CapabilityGrant;
use serde::{Deserialize, Serialize};

use crate::codec::{decode, encode, encode_header};
use crate::codes::*;
use crate::eval::{RecordingHost, execute};
use crate::ir::{Carry, Constant, Function, PrototypeModule, Stmt, Type, ValueId};
use crate::verify::{Policy, verify};
use crate::{
    DELEGATION_ALLOWED, DRAFT_VERSION, MAX_BLOCK_DEPTH, MAX_IMPORTS, MAX_LOOP_ITERATIONS,
    MAX_STRING, MAX_VALUES,
};

/// Schema identifier of the committed campaign report.
pub const REPORT_SCHEMA: &str = "lbm-capval-report/1";

/// Status marker making the non-normative nature explicit in the report.
pub const REPORT_STATUS: &str = "prototype-non-normative";

/// One module case result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Case {
    /// Case name.
    pub case: String,
    /// `accept`, `reject` (verifier) or `runtime-reject` (verified, run failed).
    pub outcome: String,
    /// `verify` or `run`.
    pub stage: String,
    /// Stable code (`OK` on success).
    pub code: String,
}

/// Encoding fingerprint of one accepted module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fixture {
    /// Case name the module belongs to.
    pub fixture: String,
    /// Encoded length in bytes.
    pub proto_bytes: usize,
    /// SHA-256 of the prototype encoding (prototype-local, not a 0.1 hash).
    pub proto_hash: String,
}

/// One corrupted-encoding check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecCheck {
    /// Check name.
    pub check: String,
    /// Decoder code returned (never `UNEXPECTED_OK` when the suite passes).
    pub code: String,
}

/// Committed campaign report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Always [`REPORT_SCHEMA`].
    pub schema: String,
    /// Always [`REPORT_STATUS`].
    pub status: String,
    /// Draft version string.
    pub draft: String,
    /// Total number of module cases.
    pub total: usize,
    /// Cases that verified and executed successfully.
    pub accepted: usize,
    /// Cases rejected by the verifier.
    pub rejected: usize,
    /// Cases that verified but were rejected at run time.
    pub runtime_rejected: usize,
    /// Accepted fixtures whose encoding round-trips canonically.
    pub codec_roundtrip: usize,
    /// Corrupted encodings that were rejected by the decoder.
    pub codec_rejected: usize,
    /// Module case results, in fixed order.
    pub cases: Vec<Case>,
    /// Encoding fingerprints of accepted modules.
    pub fixtures: Vec<Fixture>,
    /// Corrupted-encoding checks.
    pub codec_checks: Vec<CodecCheck>,
}

const T_BYTES: Type = Type::Bytes;
const T_U64: Type = Type::U64;

fn cap(effects: EffectSet) -> Type {
    Type::Cap(effects)
}

fn grant(
    op: &str,
    resource: &str,
    scope: &str,
    quota: u64,
    expiry: u64,
    policy: u8,
    revocation: &str,
) -> CapabilityGrant {
    CapabilityGrant {
        capability_id: format!("cap-{op}"),
        resource_id: resource.to_string(),
        operation: op.to_string(),
        scope: scope.to_string(),
        quota,
        expiry,
        delegation_policy: policy,
        revocation_id: revocation.to_string(),
    }
}

fn host_grant(op: &str) -> CapabilityGrant {
    CapabilityGrant {
        capability_id: "*".into(),
        resource_id: "*".into(),
        operation: op.into(),
        scope: "*".into(),
        quota: 0,
        expiry: 0,
        delegation_policy: 0,
        revocation_id: String::new(),
    }
}

fn policy_for(ops: &[&str]) -> Policy {
    policy_bounded(ops, EffectSet::ALL)
}

fn policy_bounded(ops: &[&str], allowed_effects: EffectSet) -> Policy {
    Policy::new(
        allowed_effects,
        ops.iter().map(|op| host_grant(op)).collect(),
    )
}

fn emit_grant(quota: u64, expiry: u64, policy: u8, revocation: &str) -> CapabilityGrant {
    grant(
        "OUTPUT_EMIT",
        "out",
        "stdout",
        quota,
        expiry,
        policy,
        revocation,
    )
}

fn read_grant(scope: &str, quota: u64, expiry: u64, policy: u8) -> CapabilityGrant {
    grant(
        "FILE_READ",
        "repo/data",
        scope,
        quota,
        expiry,
        policy,
        "rev-fs",
    )
}

fn cbytes(dst: ValueId, value: &[u8]) -> Stmt {
    Stmt::Const {
        dst,
        value: Constant::Bytes(value.to_vec()),
    }
}

fn cu64(dst: ValueId, value: u64) -> Stmt {
    Stmt::Const {
        dst,
        value: Constant::U64(value),
    }
}

fn cref(dst: ValueId, grant: u32) -> Stmt {
    Stmt::CapRef { dst, grant }
}

fn derive(dst: ValueId, parent: ValueId, grant: u32) -> Stmt {
    Stmt::CapDerive { dst, parent, grant }
}

fn ccall(dst: ValueId, cap: ValueId, arg: ValueId) -> Stmt {
    Stmt::CapCall { dst, cap, arg }
}

fn call(dsts: &[ValueId], function: u32, args: &[ValueId]) -> Stmt {
    Stmt::Call {
        dsts: dsts.to_vec(),
        function,
        args: args.to_vec(),
    }
}

fn dropv(value: ValueId) -> Stmt {
    Stmt::Drop { value }
}

fn ret(values: &[ValueId]) -> Stmt {
    Stmt::Return {
        values: values.to_vec(),
    }
}

fn cbool(dst: ValueId, flag: bool) -> Stmt {
    Stmt::Const {
        dst,
        value: Constant::Bool(flag),
    }
}

fn if_stmt(cond: ValueId, then_body: Vec<Stmt>, else_body: Vec<Stmt>) -> Stmt {
    Stmt::If {
        cond,
        results: Vec::new(),
        then_body,
        else_body,
    }
}

fn if_results(
    cond: ValueId,
    results: Vec<ValueId>,
    then_body: Vec<Stmt>,
    else_body: Vec<Stmt>,
) -> Stmt {
    Stmt::If {
        cond,
        results,
        then_body,
        else_body,
    }
}

fn loop_stmt(count: u32, body: Vec<Stmt>) -> Stmt {
    Stmt::Loop {
        count,
        carries: Vec::new(),
        body,
    }
}

fn carry(init: ValueId, binding: ValueId, result: ValueId) -> Carry {
    Carry {
        init,
        binding,
        result,
    }
}

fn carried_loop(count: u32, carries: Vec<Carry>, body: Vec<Stmt>) -> Stmt {
    Stmt::Loop {
        count,
        carries,
        body,
    }
}

fn cont(values: &[ValueId]) -> Stmt {
    Stmt::Continue {
        values: values.to_vec(),
    }
}

fn yield_vals(values: &[ValueId]) -> Stmt {
    Stmt::Yield {
        values: values.to_vec(),
    }
}

fn brk(values: &[ValueId]) -> Stmt {
    Stmt::Break {
        values: values.to_vec(),
    }
}

fn run(body: Vec<Stmt>) -> Function {
    run_with(EffectSet::PURE, body)
}

fn run_with(effects: EffectSet, body: Vec<Stmt>) -> Function {
    Function {
        name: "run".into(),
        params: vec![T_U64],
        returns: vec![T_BYTES],
        effects,
        body,
    }
}

fn helper(
    name: &str,
    params: Vec<Type>,
    returns: Vec<Type>,
    effects: EffectSet,
    body: Vec<Stmt>,
) -> Function {
    Function {
        name: name.into(),
        params,
        returns,
        effects,
        body,
    }
}

fn module(
    grants: Vec<CapabilityGrant>,
    declared_effects: EffectSet,
    functions: Vec<Function>,
) -> PrototypeModule {
    PrototypeModule {
        grants,
        declared_effects,
        functions,
        imports: Vec::new(),
        exports: Vec::new(),
    }
}

fn read_one() -> Function {
    helper(
        "read_one",
        vec![cap(EffectSet::FS_READ), T_BYTES],
        vec![T_BYTES],
        EffectSet::FS_READ,
        vec![ccall(2, 0, 1), ret(&[2])],
    )
}

fn borrow_and_return() -> Function {
    helper(
        "borrow_and_return",
        vec![cap(EffectSet::PURE), T_BYTES],
        vec![cap(EffectSet::PURE), T_BYTES],
        EffectSet::PURE,
        vec![ccall(2, 0, 1), ret(&[0, 2])],
    )
}

/// Flagship accepted module and policy, also used by verifier unit tests.
///
/// It borrows a quota-3 emitting capability once, returns it from a helper,
/// statically derives a quota-1 narrower grant from the returned value, and
/// invokes the helper again through the derived capability.
pub fn demo_modules() -> (PrototypeModule, Policy) {
    let module = module(
        vec![
            emit_grant(3, 0, DELEGATION_ALLOWED, ""),
            grant("OUTPUT_EMIT", "out", "stdout/a", 1, 0, 0, ""),
        ],
        EffectSet::PURE,
        vec![
            run(vec![
                cref(1, 0),
                cbytes(2, b"ab"),
                call(&[3, 4], 1, &[1, 2]),
                derive(5, 3, 1),
                cbytes(6, b"c"),
                call(&[7, 8], 1, &[5, 6]),
                ret(&[8]),
            ]),
            borrow_and_return(),
        ],
    );
    (module, policy_for(&["OUTPUT_EMIT"]))
}

fn case_passthrough_emit_baseline() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"hello-0.2"),
            cref(2, 0),
            ccall(3, 2, 1),
            ret(&[3]),
        ])],
    )
}

fn case_helper_typed_capability_param() -> PrototypeModule {
    module(
        vec![read_grant("data/", 0, 0, 0)],
        EffectSet::FS_READ,
        vec![
            run_with(
                EffectSet::FS_READ,
                vec![
                    cref(1, 0),
                    cbytes(2, b"query"),
                    call(&[3], 1, &[1, 2]),
                    ret(&[3]),
                ],
            ),
            read_one(),
        ],
    )
}

fn case_static_derive_narrowing() -> PrototypeModule {
    module(
        vec![
            read_grant("data/", 4, 0, DELEGATION_ALLOWED),
            read_grant("data/pub", 2, 0, 0),
        ],
        EffectSet::FS_READ,
        vec![
            run_with(
                EffectSet::FS_READ,
                vec![
                    cref(1, 0),
                    derive(2, 1, 1),
                    cbytes(3, b"narrow"),
                    call(&[4], 1, &[2, 3]),
                    ret(&[4]),
                ],
            ),
            read_one(),
        ],
    )
}

fn case_drop_unused_capability() -> PrototypeModule {
    module(
        vec![emit_grant(1, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            dropv(1),
            cbytes(2, b"done"),
            ret(&[2]),
        ])],
    )
}

fn derive_from_param_module() -> PrototypeModule {
    module(
        vec![
            read_grant("data/", 4, 0, DELEGATION_ALLOWED),
            read_grant("data/pub", 2, 0, 0),
        ],
        EffectSet::FS_READ,
        vec![
            run_with(
                EffectSet::FS_READ,
                vec![
                    cref(1, 0),
                    cbytes(2, b"q"),
                    call(&[3], 1, &[1, 2]),
                    ret(&[3]),
                ],
            ),
            helper(
                "derive_and_read",
                vec![cap(EffectSet::FS_READ), T_BYTES],
                vec![T_BYTES],
                EffectSet::FS_READ,
                vec![derive(2, 0, 1), ccall(3, 2, 1), ret(&[3])],
            ),
        ],
    )
}

fn case_expiring_grant() -> PrototypeModule {
    module(
        vec![emit_grant(0, 100, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"x"),
            cref(2, 0),
            ccall(3, 2, 1),
            ret(&[3]),
        ])],
    )
}

fn case_revoked_grant() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "rev-1")],
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"x"),
            cref(2, 0),
            ccall(3, 2, 1),
            ret(&[3]),
        ])],
    )
}

fn case_root_quota_shared() -> PrototypeModule {
    module(
        vec![emit_grant(2, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"a"),
            cref(2, 0),
            ccall(3, 2, 1),
            cref(4, 0),
            ccall(5, 4, 1),
            cref(6, 0),
            ccall(7, 6, 1),
            ret(&[7]),
        ])],
    )
}

fn case_child_quota_exhausted() -> PrototypeModule {
    module(
        vec![
            emit_grant(5, 0, DELEGATION_ALLOWED, ""),
            grant("OUTPUT_EMIT", "out", "stdout/a", 2, 0, 0, ""),
        ],
        EffectSet::PURE,
        vec![
            run(vec![
                cref(1, 0),
                cbytes(2, b"p"),
                ccall(3, 1, 2),
                derive(5, 1, 1),
                cbytes(4, b"1"),
                call(&[7, 8], 1, &[5, 4]),
                cbytes(9, b"2"),
                call(&[10, 11], 1, &[7, 9]),
                cbytes(12, b"3"),
                call(&[13, 14], 1, &[10, 12]),
                ret(&[14]),
            ]),
            borrow_and_return(),
        ],
    )
}

fn param_derive_module(parent_policy: u8, child_scope: &str) -> PrototypeModule {
    module(
        vec![
            read_grant("data/pub", 4, 0, parent_policy),
            read_grant(child_scope, 2, 0, 0),
        ],
        EffectSet::FS_READ,
        vec![
            run_with(
                EffectSet::FS_READ,
                vec![
                    cref(1, 0),
                    cbytes(2, b"q"),
                    call(&[3], 1, &[1, 2]),
                    ret(&[3]),
                ],
            ),
            helper(
                "derive_from_param",
                vec![cap(EffectSet::FS_READ), T_BYTES],
                vec![T_BYTES],
                EffectSet::FS_READ,
                vec![derive(2, 0, 1), ccall(3, 2, 1), ret(&[3])],
            ),
        ],
    )
}

fn derive_static_reject(parent: CapabilityGrant, child: CapabilityGrant) -> PrototypeModule {
    module(
        vec![parent, child],
        EffectSet::FS_READ,
        vec![run_with(
            EffectSet::FS_READ,
            vec![cref(1, 0), derive(2, 1, 1), cbytes(3, b"x"), ret(&[3])],
        )],
    )
}

fn case_use_after_move() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![
            run(vec![
                cref(1, 0),
                cbytes(2, b"x"),
                call(&[3], 1, &[1, 2]),
                ccall(4, 1, 2),
                ret(&[3]),
            ]),
            helper(
                "borrow",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
        ],
    )
}

fn case_double_move_into_call() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![
            run(vec![
                cref(1, 0),
                cbytes(2, b"x"),
                call(&[3], 1, &[1, 1]),
                ret(&[3]),
            ]),
            helper(
                "pair",
                vec![cap(EffectSet::PURE), cap(EffectSet::PURE)],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![cbytes(2, b"ok"), ret(&[2])],
            ),
        ],
    )
}

fn case_derive_child_effect_exceeds_bound() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, ""), read_grant("data/", 4, 0, 0)],
        EffectSet::FS_READ,
        vec![
            run(vec![
                cref(1, 0),
                cbytes(2, b"x"),
                call(&[3], 1, &[1, 2]),
                ret(&[3]),
            ]),
            helper(
                "derive_read",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![derive(2, 0, 1), cbytes(3, b"y"), ret(&[3])],
            ),
        ],
    )
}

fn case_entry_cap_param_escape() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![Function {
            name: "run".into(),
            params: vec![cap(EffectSet::PURE)],
            returns: vec![T_BYTES],
            effects: EffectSet::PURE,
            body: vec![cbytes(1, b"x"), ret(&[1])],
        }],
    )
}

fn case_entry_cap_return_escape() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![Function {
            name: "run".into(),
            params: vec![T_U64],
            returns: vec![T_BYTES, cap(EffectSet::PURE)],
            effects: EffectSet::PURE,
            body: vec![cref(1, 0), cbytes(2, b"x"), ret(&[2, 1])],
        }],
    )
}

fn case_helper_effect_not_declared() -> PrototypeModule {
    module(
        vec![read_grant("data/", 0, 0, 0)],
        EffectSet::FS_READ,
        vec![
            run_with(
                EffectSet::FS_READ,
                vec![
                    cref(1, 0),
                    cbytes(2, b"q"),
                    call(&[3], 1, &[1, 2]),
                    ret(&[3]),
                ],
            ),
            helper(
                "read_undeclared",
                vec![cap(EffectSet::FS_READ), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
        ],
    )
}

fn case_function_effect_not_declared() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run_with(
            EffectSet::FS_READ,
            vec![cbytes(1, b"x"), ret(&[1])],
        )],
    )
}

fn case_call_cap_bound_too_narrow() -> PrototypeModule {
    let both = EffectSet::FS_READ.union(EffectSet::FS_WRITE);
    module(
        vec![grant("FILE_WRITE", "repo/data", "data/", 0, 0, 0, "")],
        both,
        vec![
            run_with(
                both,
                vec![
                    cref(1, 0),
                    cbytes(2, b"x"),
                    call(&[3], 1, &[1, 2]),
                    ret(&[3]),
                ],
            ),
            helper(
                "wants_read",
                vec![cap(EffectSet::FS_READ), T_BYTES],
                vec![T_BYTES],
                EffectSet::FS_READ,
                vec![cbytes(2, b"y"), ret(&[2])],
            ),
        ],
    )
}

fn case_cap_passed_as_bytes() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![
            run(vec![
                cref(1, 0),
                cbytes(2, b"x"),
                call(&[3], 1, &[2, 1]),
                ret(&[3]),
            ]),
            helper(
                "pair",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![cbytes(2, b"ok"), ret(&[2])],
            ),
        ],
    )
}

fn case_cap_call_arg_type() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            ccall(2, 1, 1),
            cbytes(3, b"x"),
            ret(&[3]),
        ])],
    )
}

fn case_cap_call_on_non_capability() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![cbytes(1, b"x"), ccall(2, 1, 1), ret(&[2])])],
    )
}

fn case_call_unknown_function() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cbytes(1, b"x"), call(&[], 9, &[]), ret(&[1])])],
    )
}

fn case_call_arity_mismatch() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run(vec![cbytes(1, b"x"), call(&[2], 1, &[1]), ret(&[2])]),
            helper(
                "needs_two",
                vec![T_BYTES, T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![cbytes(2, b"ok"), ret(&[2])],
            ),
        ],
    )
}

fn case_call_return_arity_mismatch() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run(vec![cbytes(1, b"x"), call(&[2, 3], 1, &[1]), ret(&[2])]),
            helper(
                "one_bytes",
                vec![T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![cbytes(2, b"ok"), ret(&[2])],
            ),
        ],
    )
}

fn case_return_type_mismatch() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cu64(1, 7), ret(&[1])])],
    )
}

fn case_return_arity_mismatch() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cbytes(1, b"x"), ret(&[1, 1])])],
    )
}

fn case_use_before_definition() -> PrototypeModule {
    module(Vec::new(), EffectSet::PURE, vec![run(vec![ret(&[5])])])
}

fn case_duplicate_value_definition() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cbytes(1, b"x"), cbytes(1, b"y"), ret(&[1])])],
    )
}

fn case_statement_after_return() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cbytes(1, b"x"), ret(&[1]), cbytes(2, b"y")])],
    )
}

fn case_missing_return() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cbytes(1, b"x")])],
    )
}

fn case_drop_non_capability() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"x"),
            dropv(1),
            cbytes(2, b"y"),
            ret(&[2]),
        ])],
    )
}

fn case_invalid_capability_reference() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cref(1, 7), cbytes(2, b"x"), ret(&[2])])],
    )
}

fn case_call_not_forward() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![call(&[1], 0, &[0]), ret(&[1])])],
    )
}

fn case_invalid_entry_signature() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![Function {
            name: "start".into(),
            params: vec![T_U64],
            returns: vec![T_BYTES],
            effects: EffectSet::PURE,
            body: vec![cbytes(1, b"x"), ret(&[1])],
        }],
    )
}

fn case_if_emit_selected() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            cbool(2, true),
            cbytes(3, b"then"),
            cbytes(4, b"else"),
            if_stmt(2, vec![ccall(5, 1, 3)], vec![ccall(6, 1, 4)]),
            cbytes(7, b"done"),
            ret(&[7]),
        ])],
    )
}

fn case_if_join_moved_branch() -> PrototypeModule {
    module(
        vec![emit_grant(1, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            cbool(2, false),
            cbytes(3, b"x"),
            if_stmt(2, vec![dropv(1)], vec![ccall(4, 1, 3)]),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_if_early_return() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            cbytes(2, b"early"),
            cbytes(3, b"late"),
            if_stmt(1, vec![ret(&[2])], vec![ret(&[3])]),
        ])],
    )
}

fn case_loop_emit_borrowed() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            cbytes(2, b"tick"),
            loop_stmt(3, vec![ccall(3, 1, 2)]),
            cbytes(4, b"ok"),
            ret(&[4]),
        ])],
    )
}

fn case_loop_ref_per_iteration() -> PrototypeModule {
    module(
        vec![emit_grant(2, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"r"),
            loop_stmt(2, vec![cref(2, 0), ccall(3, 2, 1)]),
            cbytes(4, b"ok"),
            ret(&[4]),
        ])],
    )
}

fn case_runtime_loop_root_quota() -> PrototypeModule {
    module(
        vec![emit_grant(2, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"q"),
            loop_stmt(3, vec![cref(2, 0), ccall(3, 2, 1)]),
            cbytes(4, b"ok"),
            ret(&[4]),
        ])],
    )
}

fn case_if_expiring_branch() -> PrototypeModule {
    module(
        vec![emit_grant(0, 100, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            cbytes(2, b"x"),
            cbool(3, true),
            if_stmt(3, vec![ccall(4, 1, 2)], vec![]),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_if_condition_not_bool() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cu64(1, 1),
            cbytes(2, b"a"),
            if_stmt(1, vec![], vec![]),
            ret(&[2]),
        ])],
    )
}

fn case_branch_local_escapes() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"a"),
            cbool(2, true),
            if_stmt(2, vec![cbytes(3, b"b")], vec![]),
            ret(&[3]),
        ])],
    )
}

fn case_loop_moves_outer_capability() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            loop_stmt(1, vec![dropv(1)]),
            cbytes(2, b"ok"),
            ret(&[2]),
        ])],
    )
}

fn case_loop_derives_outer_capability() -> PrototypeModule {
    module(
        vec![
            emit_grant(5, 0, DELEGATION_ALLOWED, ""),
            grant("OUTPUT_EMIT", "out", "stdout/a", 1, 0, 0, ""),
        ],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            loop_stmt(1, vec![derive(2, 1, 1)]),
            cbytes(3, b"ok"),
            ret(&[3]),
        ])],
    )
}

fn case_loop_early_return() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            loop_stmt(3, vec![cbytes(1, b"found"), ret(&[1])]),
            cbytes(2, b"ok"),
            ret(&[2]),
        ])],
    )
}

fn case_loop_early_return_in_branch() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            carried_loop(
                3,
                vec![carry(1, 2, 3)],
                vec![
                    if_stmt(2, vec![cbytes(4, b"hit"), ret(&[4])], vec![]),
                    cont(&[2]),
                ],
            ),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_loop_return_moves_frozen_capability() -> PrototypeModule {
    module(
        vec![emit_grant(1, 0, 0, "")],
        EffectSet::PURE,
        vec![
            run(vec![
                cref(1, 0),
                call(&[2], 1, &[1]),
                dropv(2),
                cbytes(3, b"ok"),
                ret(&[3]),
            ]),
            helper(
                "leak",
                vec![cap(EffectSet::PURE)],
                vec![cap(EffectSet::PURE)],
                EffectSet::PURE,
                vec![loop_stmt(1, vec![ret(&[0])]), ret(&[0])],
            ),
        ],
    )
}

fn case_carried_capability_narrows() -> PrototypeModule {
    module(
        vec![
            read_grant("repo/data", 0, 0, DELEGATION_ALLOWED),
            emit_grant(0, 0, 0, ""),
        ],
        EffectSet::FS_READ,
        vec![run(vec![
            cref(1, 0),
            carried_loop(2, vec![carry(1, 2, 3)], vec![cref(4, 1), cont(&[4])]),
            dropv(3),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_carried_capability_widens() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, ""), read_grant("repo/data", 0, 0, 0)],
        EffectSet::FS_READ,
        vec![run(vec![
            cref(1, 0),
            carried_loop(2, vec![carry(1, 2, 3)], vec![cref(4, 1), cont(&[4])]),
            dropv(3),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_use_after_branch_move() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            cbool(2, true),
            cbytes(3, b"x"),
            if_stmt(2, vec![dropv(1)], vec![ccall(4, 1, 3)]),
            ccall(5, 1, 3),
            ret(&[5]),
        ])],
    )
}

fn case_loop_bound_exceeds_limit() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            loop_stmt(MAX_LOOP_ITERATIONS + 1, Vec::new()),
            cbytes(1, b"ok"),
            ret(&[1]),
        ])],
    )
}

fn case_loop_carried_derive_each_iteration() -> PrototypeModule {
    module(
        vec![
            read_grant("data/", 4, 0, DELEGATION_ALLOWED),
            read_grant("data/a", 2, 0, DELEGATION_ALLOWED),
        ],
        EffectSet::FS_READ,
        vec![
            run_with(
                EffectSet::FS_READ,
                vec![
                    cref(1, 0),
                    carried_loop(3, vec![carry(1, 2, 3)], vec![derive(4, 2, 1), cont(&[4])]),
                    cbytes(5, b"narrow"),
                    call(&[6], 1, &[3, 5]),
                    ret(&[6]),
                ],
            ),
            read_one(),
        ],
    )
}

fn case_loop_carried_bytes_borrow_each_iteration() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            cbytes(2, b"tick"),
            carried_loop(3, vec![carry(2, 3, 4)], vec![ccall(5, 1, 3), cont(&[3])]),
            cbytes(6, b"ok"),
            ret(&[6]),
        ])],
    )
}

fn case_loop_carried_zero_iterations() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cu64(1, 7),
            carried_loop(0, vec![carry(1, 2, 3)], vec![cont(&[2])]),
            cbytes(4, b"zero"),
            ret(&[4]),
        ])],
    )
}

fn case_runtime_loop_carried_quota() -> PrototypeModule {
    module(
        vec![emit_grant(1, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            carried_loop(
                2,
                vec![carry(1, 2, 3)],
                vec![cbytes(4, b"x"), ccall(5, 2, 4), cont(&[2])],
            ),
            cbytes(6, b"ok"),
            ret(&[6]),
        ])],
    )
}

fn case_continue_outside_loop() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cbytes(1, b"x"), cont(&[1]), ret(&[1])])],
    )
}

fn case_continue_missing() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cu64(1, 0),
            carried_loop(2, vec![carry(1, 2, 3)], vec![cu64(4, 1)]),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_continue_in_branch() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cu64(1, 0),
            cbool(2, true),
            carried_loop(
                1,
                vec![carry(1, 3, 4)],
                vec![if_stmt(2, vec![cont(&[3])], Vec::new()), cont(&[3])],
            ),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_continue_arity() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cu64(1, 0),
            carried_loop(2, vec![carry(1, 2, 3)], vec![cont(&[2, 2])]),
            cbytes(4, b"ok"),
            ret(&[4]),
        ])],
    )
}

fn case_continue_type_mismatch() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cu64(1, 0),
            carried_loop(2, vec![carry(1, 2, 3)], vec![cbytes(4, b"x"), cont(&[4])]),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_loop_carried_use_after_move() -> PrototypeModule {
    module(
        vec![
            read_grant("data/", 4, 0, DELEGATION_ALLOWED),
            read_grant("data/a", 2, 0, DELEGATION_ALLOWED),
        ],
        EffectSet::FS_READ,
        vec![run_with(
            EffectSet::FS_READ,
            vec![
                cref(1, 0),
                carried_loop(2, vec![carry(1, 2, 3)], vec![derive(4, 2, 1), cont(&[2])]),
                cbytes(5, b"ok"),
                ret(&[5]),
            ],
        )],
    )
}

fn case_loop_carried_init_undefined() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            carried_loop(1, vec![carry(9, 2, 3)], vec![cont(&[2])]),
            cbytes(4, b"ok"),
            ret(&[4]),
        ])],
    )
}

fn case_continue_moves_frozen_capability() -> PrototypeModule {
    module(
        vec![read_grant("data/", 4, 0, 0), read_grant("data/a", 2, 0, 0)],
        EffectSet::FS_READ,
        vec![run_with(
            EffectSet::FS_READ,
            vec![
                cref(1, 0),
                cref(2, 1),
                carried_loop(2, vec![carry(1, 3, 4)], vec![cont(&[2])]),
                cbytes(5, b"ok"),
                ret(&[5]),
            ],
        )],
    )
}

fn case_loop_carried_binding_reuses_init() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"x"),
            carried_loop(1, vec![carry(1, 1, 2)], vec![cont(&[1])]),
            cbytes(3, b"ok"),
            ret(&[3]),
        ])],
    )
}

fn case_loop_carries_exceed_limit() -> PrototypeModule {
    let carries = (0..=MAX_VALUES as u32)
        .map(|index| Carry {
            init: 0,
            binding: index + 1,
            result: index + 1,
        })
        .collect();
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![carried_loop(0, carries, Vec::new())])],
    )
}

fn case_if_result_join_bytes() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, false),
            if_results(
                1,
                vec![4],
                vec![cbytes(2, b"then"), yield_vals(&[2])],
                vec![cbytes(3, b"else"), yield_vals(&[3])],
            ),
            ret(&[4]),
        ])],
    )
}

fn case_if_result_capability_union() -> PrototypeModule {
    module(
        vec![
            read_grant("data/", 4, 0, 0),
            grant("FILE_WRITE", "repo/data", "data/", 2, 0, 0, "rev-fs"),
        ],
        EffectSet::FS_READ.union(EffectSet::FS_WRITE),
        vec![run_with(
            EffectSet::FS_READ.union(EffectSet::FS_WRITE),
            vec![
                cbool(1, true),
                cref(2, 0),
                cref(3, 1),
                if_results(1, vec![4], vec![yield_vals(&[2])], vec![yield_vals(&[3])]),
                cbytes(5, b"data"),
                ccall(6, 4, 5),
                ret(&[6]),
            ],
        )],
    )
}

fn case_if_result_early_return() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, false),
            cbytes(2, b"early"),
            if_results(
                1,
                vec![4],
                vec![ret(&[2])],
                vec![cbytes(3, b"late"), yield_vals(&[3])],
            ),
            ret(&[4]),
        ])],
    )
}

fn case_loop_nested_carried_capabilities() -> PrototypeModule {
    module(
        vec![
            read_grant("data/", 6, 0, DELEGATION_ALLOWED),
            read_grant("data/a", 4, 0, DELEGATION_ALLOWED),
        ],
        EffectSet::FS_READ,
        vec![run_with(
            EffectSet::FS_READ,
            vec![
                cref(1, 0),
                carried_loop(
                    2,
                    vec![carry(1, 2, 3)],
                    vec![
                        derive(4, 2, 1),
                        carried_loop(
                            2,
                            vec![carry(4, 5, 6)],
                            vec![cbytes(8, b"q"), ccall(9, 5, 8), cont(&[5])],
                        ),
                        cont(&[6]),
                    ],
                ),
                cbytes(7, b"q"),
                ccall(10, 3, 7),
                ret(&[10]),
            ],
        )],
    )
}

fn case_runtime_if_result_expired_branch() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, ""), emit_grant(0, 100, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            cref(2, 0),
            cref(3, 1),
            if_results(1, vec![4], vec![yield_vals(&[3])], vec![yield_vals(&[2])]),
            cbytes(5, b"x"),
            ccall(6, 4, 5),
            ret(&[6]),
        ])],
    )
}

fn case_if_yield_arity() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            if_results(
                1,
                vec![5],
                vec![cbytes(2, b"a"), cbytes(3, b"b"), yield_vals(&[2, 3])],
                vec![cbytes(4, b"c"), yield_vals(&[4])],
            ),
            ret(&[5]),
        ])],
    )
}

fn case_if_yield_required() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            if_results(
                1,
                vec![4],
                vec![cbytes(2, b"a"), yield_vals(&[2])],
                vec![cbytes(3, b"b")],
            ),
            ret(&[4]),
        ])],
    )
}

fn case_if_yield_misplaced() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cbytes(1, b"x"), yield_vals(&[1]), ret(&[1])])],
    )
}

fn case_if_yield_type_mismatch() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            if_results(
                1,
                vec![4],
                vec![cbytes(2, b"a"), yield_vals(&[2])],
                vec![cu64(3, 1), yield_vals(&[3])],
            ),
            ret(&[4]),
        ])],
    )
}

fn case_if_yield_moves_frozen_capability() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cref(1, 0),
            cbool(2, true),
            loop_stmt(
                1,
                vec![if_results(
                    2,
                    vec![4],
                    vec![yield_vals(&[1])],
                    vec![yield_vals(&[1])],
                )],
            ),
            cbytes(3, b"ok"),
            ret(&[3]),
        ])],
    )
}

fn case_if_yield_use_after_move() -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            cref(2, 0),
            cref(3, 0),
            cref(4, 0),
            if_results(
                1,
                vec![6, 7],
                vec![yield_vals(&[2, 2])],
                vec![yield_vals(&[3, 4])],
            ),
            cbytes(8, b"ok"),
            ret(&[8]),
        ])],
    )
}

fn case_if_yield_duplicate_result() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            if_results(
                1,
                vec![0],
                vec![cbytes(2, b"a"), yield_vals(&[2])],
                vec![cbytes(3, b"b"), yield_vals(&[3])],
            ),
            cbytes(4, b"ok"),
            ret(&[4]),
        ])],
    )
}

fn case_if_results_exceed_limit() -> PrototypeModule {
    let results = (1..=(MAX_VALUES as u32 + 1)).collect();
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            Stmt::If {
                cond: 1,
                results,
                then_body: vec![yield_vals(&[])],
                else_body: vec![yield_vals(&[])],
            },
            cbytes(2, b"ok"),
            ret(&[2]),
        ])],
    )
}

fn case_break_plain_loop_early() -> PrototypeModule {
    module(
        vec![emit_grant(1, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, true),
            cref(2, 0),
            cbytes(3, b"once"),
            loop_stmt(
                8,
                vec![ccall(4, 2, 3), if_stmt(1, vec![brk(&[])], Vec::new())],
            ),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_break_carried_loop_early() -> PrototypeModule {
    module(
        vec![emit_grant(2, 0, 0, "")],
        EffectSet::PURE,
        vec![run(vec![
            cbool(1, false),
            cref(2, 0),
            cbytes(3, b"tick"),
            carried_loop(
                8,
                vec![carry(1, 4, 5), carry(2, 6, 7)],
                vec![
                    if_stmt(4, vec![brk(&[4, 6])], Vec::new()),
                    ccall(8, 6, 3),
                    cbool(9, true),
                    cont(&[9, 6]),
                ],
            ),
            ccall(10, 7, 3),
            ret(&[10]),
        ])],
    )
}

fn case_break_outside_loop() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cbytes(1, b"x"), brk(&[1]), ret(&[1])])],
    )
}

fn case_break_in_plain_loop_with_values() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"x"),
            loop_stmt(2, vec![brk(&[1])]),
            ret(&[1]),
        ])],
    )
}

fn case_break_arity() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cu64(1, 0),
            carried_loop(2, vec![carry(1, 2, 3)], vec![brk(&[2, 2])]),
            cbytes(4, b"ok"),
            ret(&[4]),
        ])],
    )
}

fn case_break_type_mismatch() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cu64(1, 0),
            carried_loop(2, vec![carry(1, 2, 3)], vec![cbytes(4, b"x"), brk(&[4])]),
            cbytes(5, b"ok"),
            ret(&[5]),
        ])],
    )
}

fn case_break_effect_bound() -> PrototypeModule {
    module(
        vec![
            read_grant("data/", 4, 0, 0),
            grant("FILE_WRITE", "repo/data", "data/", 2, 0, 0, "rev-fs"),
        ],
        EffectSet::FS_READ.union(EffectSet::FS_WRITE),
        vec![run_with(
            EffectSet::FS_READ.union(EffectSet::FS_WRITE),
            vec![
                cref(1, 0),
                carried_loop(2, vec![carry(1, 3, 4)], vec![cref(5, 1), brk(&[5])]),
                cbytes(6, b"ok"),
                ret(&[6]),
            ],
        )],
    )
}

fn case_break_moves_frozen_capability() -> PrototypeModule {
    module(
        vec![read_grant("data/", 4, 0, 0), read_grant("data/a", 2, 0, 0)],
        EffectSet::FS_READ,
        vec![run_with(
            EffectSet::FS_READ,
            vec![
                cref(1, 0),
                cref(2, 1),
                carried_loop(2, vec![carry(1, 3, 4)], vec![brk(&[2])]),
                cbytes(5, b"ok"),
                ret(&[5]),
            ],
        )],
    )
}

fn case_break_use_after_move() -> PrototypeModule {
    module(
        vec![read_grant("data/", 4, 0, 0)],
        EffectSet::FS_READ,
        vec![run_with(
            EffectSet::FS_READ,
            vec![
                cref(1, 0),
                carried_loop(2, vec![carry(1, 2, 3)], vec![dropv(2), brk(&[2])]),
                cbytes(4, b"ok"),
                ret(&[4]),
            ],
        )],
    )
}

fn case_statement_after_break() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            cbytes(1, b"x"),
            loop_stmt(2, vec![brk(&[]), cbytes(2, b"y")]),
            cbytes(3, b"ok"),
            ret(&[3]),
        ])],
    )
}

fn case_break_count_exceeds_limit() -> PrototypeModule {
    let values: Vec<ValueId> = (0..=MAX_VALUES as u32).collect();
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![
            loop_stmt(0, vec![Stmt::Break { values }]),
            cbytes(1, b"ok"),
            ret(&[1]),
        ])],
    )
}

fn nested_if_module(levels: usize) -> PrototypeModule {
    let mut stmt = Stmt::If {
        cond: 1,
        results: Vec::new(),
        then_body: Vec::new(),
        else_body: Vec::new(),
    };
    for _ in 1..levels {
        stmt = Stmt::If {
            cond: 1,
            results: Vec::new(),
            then_body: vec![stmt],
            else_body: Vec::new(),
        };
    }
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run(vec![cbool(1, true), stmt, cbytes(2, b"ok"), ret(&[2])])],
    )
}

fn case_nesting_exceeds_limit() -> PrototypeModule {
    nested_if_module(MAX_BLOCK_DEPTH + 1)
}

fn push_verify_case(cases: &mut Vec<Case>, name: &str, module: PrototypeModule, policy: &Policy) {
    let diagnostics = verify(&module, policy);
    let (outcome, code) = match diagnostics.first() {
        Some(first) => ("reject", first.code),
        None => ("accept", "UNEXPECTED_ACCEPT"),
    };
    cases.push(Case {
        case: name.to_string(),
        outcome: outcome.to_string(),
        stage: "verify".to_string(),
        code: code.to_string(),
    });
}

fn push_run_case(
    cases: &mut Vec<Case>,
    accepted: &mut Vec<(String, PrototypeModule)>,
    name: &str,
    module: PrototypeModule,
    policy: &Policy,
    host: &mut RecordingHost,
    input: u64,
) {
    let diagnostics = verify(&module, policy);
    if let Some(first) = diagnostics.first() {
        cases.push(Case {
            case: name.to_string(),
            outcome: "reject".to_string(),
            stage: "verify".to_string(),
            code: first.code.to_string(),
        });
        return;
    }
    let bytes = encode(&module);
    let decoded = decode(&bytes).expect("prototype encoding decodes");
    assert_eq!(decoded, module, "prototype encoding round-trips for {name}");
    assert_eq!(
        encode(&decoded),
        bytes,
        "prototype encoding is canonical for {name}"
    );
    match execute(&module, host, input) {
        Ok(_) => {
            cases.push(Case {
                case: name.to_string(),
                outcome: "accept".to_string(),
                stage: "run".to_string(),
                code: OK.to_string(),
            });
            accepted.push((name.to_string(), module));
        }
        Err(error) => cases.push(Case {
            case: name.to_string(),
            outcome: "runtime-reject".to_string(),
            stage: "run".to_string(),
            code: error.code.to_string(),
        }),
    }
}

fn push_codec_check(checks: &mut Vec<CodecCheck>, name: &str, bytes: &[u8]) {
    let code = match decode(bytes) {
        Ok(_) => "UNEXPECTED_OK",
        Err(error) => error.code,
    };
    checks.push(CodecCheck {
        check: name.to_string(),
        code: code.to_string(),
    });
}

/// Header + declared effects + empty grant, import and export tables, so
/// crafted checks can append a function table or malformed field directly.
fn raw_prefix(declared_effects: u64) -> Vec<u8> {
    let mut out = encode_header();
    out.extend_from_slice(&declared_effects.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

fn codec_checks(valid: &[u8]) -> Vec<CodecCheck> {
    let mut checks = Vec::new();
    let mut bad_magic = valid.to_vec();
    bad_magic[0] = b'X';
    push_codec_check(&mut checks, "bad_magic", &bad_magic);
    let mut bad_version = valid.to_vec();
    bad_version[8] = 1;
    push_codec_check(&mut checks, "unsupported_version", &bad_version);
    push_codec_check(&mut checks, "truncated", &valid[..valid.len() - 3]);
    let mut trailing = valid.to_vec();
    trailing.push(0);
    push_codec_check(&mut checks, "trailing_bytes", &trailing);

    let mut unknown_type = raw_prefix(0);
    unknown_type.extend_from_slice(&1u32.to_le_bytes());
    unknown_type.extend_from_slice(&3u32.to_le_bytes());
    unknown_type.extend_from_slice(b"run");
    unknown_type.extend_from_slice(&0u64.to_le_bytes());
    unknown_type.extend_from_slice(&1u32.to_le_bytes());
    unknown_type.push(0x7F);
    push_codec_check(&mut checks, "unknown_type_tag", &unknown_type);

    let mut unknown_effects = encode_header();
    unknown_effects.extend_from_slice(&(1u64 << 63).to_le_bytes());
    push_codec_check(&mut checks, "unknown_effect_bits", &unknown_effects);

    let mut too_long_string = raw_prefix(0);
    too_long_string.extend_from_slice(&1u32.to_le_bytes());
    too_long_string.extend_from_slice(&(MAX_STRING as u32 + 1).to_le_bytes());
    push_codec_check(&mut checks, "string_limit_exceeded", &too_long_string);

    let mut bad_utf8 = raw_prefix(0);
    bad_utf8.extend_from_slice(&1u32.to_le_bytes());
    bad_utf8.extend_from_slice(&2u32.to_le_bytes());
    bad_utf8.extend_from_slice(&[0xFF, 0xFE]);
    push_codec_check(&mut checks, "malformed_utf8", &bad_utf8);

    let mut too_many_imports = encode_header();
    too_many_imports.extend_from_slice(&0u64.to_le_bytes());
    too_many_imports.extend_from_slice(&0u32.to_le_bytes());
    too_many_imports.extend_from_slice(&((MAX_IMPORTS as u32) + 1).to_le_bytes());
    push_codec_check(&mut checks, "import_limit_exceeded", &too_many_imports);

    let too_many_iterations = encode(&case_loop_bound_exceeds_limit());
    push_codec_check(
        &mut checks,
        "loop_count_limit_exceeded",
        &too_many_iterations,
    );
    let too_many_carries = encode(&case_loop_carries_exceed_limit());
    push_codec_check(&mut checks, "carry_count_limit_exceeded", &too_many_carries);
    let too_many_results = encode(&case_if_results_exceed_limit());
    push_codec_check(
        &mut checks,
        "if_result_count_limit_exceeded",
        &too_many_results,
    );
    let too_many_breaks = encode(&case_break_count_exceeds_limit());
    push_codec_check(&mut checks, "break_count_limit_exceeded", &too_many_breaks);
    let too_deep = encode(&case_nesting_exceeds_limit());
    push_codec_check(&mut checks, "nesting_limit_exceeded", &too_deep);

    checks
}

/// Build and evaluate the deterministic campaign.
pub fn run_campaign() -> Report {
    let mut cases = Vec::new();
    let mut accepted_modules = Vec::new();

    // Accepted modules: verify and execute.
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "passthrough_emit_baseline",
        case_passthrough_emit_baseline(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "helper_typed_capability_param",
        case_helper_typed_capability_param(),
        &policy_for(&["FILE_READ"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "static_derive_narrowing",
        case_static_derive_narrowing(),
        &policy_for(&["FILE_READ"]),
        &mut RecordingHost::new(),
        7,
    );
    let (demo, demo_policy) = demo_modules();
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "capability_return_and_quota_lineage",
        demo,
        &demo_policy,
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "drop_unused_capability",
        case_drop_unused_capability(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "derive_from_param_runtime_checked",
        derive_from_param_module(),
        &policy_for(&["FILE_READ"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "if_emit_selected",
        case_if_emit_selected(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "if_join_moved_branch",
        case_if_join_moved_branch(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "if_early_return",
        case_if_early_return(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "loop_emit_borrowed",
        case_loop_emit_borrowed(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "loop_ref_per_iteration",
        case_loop_ref_per_iteration(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "loop_carried_derive_each_iteration",
        case_loop_carried_derive_each_iteration(),
        &policy_for(&["FILE_READ"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "loop_carried_bytes_borrow_each_iteration",
        case_loop_carried_bytes_borrow_each_iteration(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "loop_carried_zero_iterations",
        case_loop_carried_zero_iterations(),
        &policy_for(&[]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "if_result_join_bytes",
        case_if_result_join_bytes(),
        &policy_for(&[]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "if_result_capability_union",
        case_if_result_capability_union(),
        &policy_for(&["FILE_READ", "FILE_WRITE"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "if_result_early_return",
        case_if_result_early_return(),
        &policy_for(&[]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "loop_nested_carried_capabilities",
        case_loop_nested_carried_capabilities(),
        &policy_for(&["FILE_READ"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "break_plain_loop_early",
        case_break_plain_loop_early(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "break_carried_loop_early",
        case_break_carried_loop_early(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut RecordingHost::new(),
        7,
    );

    // Verified modules that fail closed at run time.
    let mut expired_host = RecordingHost::new().with_now(Some(100));
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_expired_grant",
        case_expiring_grant(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut expired_host,
        7,
    );
    let mut clockless_host = RecordingHost::new();
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_missing_clock_fail_closed",
        case_expiring_grant(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut clockless_host,
        7,
    );
    let mut revoked_host = RecordingHost::new().revoking("rev-1");
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_revoked_grant",
        case_revoked_grant(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut revoked_host,
        7,
    );
    let mut root_quota_host = RecordingHost::new();
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_root_quota_shared_across_refs",
        case_root_quota_shared(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut root_quota_host,
        7,
    );
    let mut child_quota_host = RecordingHost::new();
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_child_quota_exhausted",
        case_child_quota_exhausted(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut child_quota_host,
        7,
    );
    let mut no_bit_host = RecordingHost::new().with_now(Some(50));
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_derive_requires_delegation_bit",
        param_derive_module(0, "data/pub"),
        &policy_for(&["FILE_READ"]),
        &mut no_bit_host,
        7,
    );
    let mut widening_host = RecordingHost::new().with_now(Some(50));
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_derive_widening_via_param",
        param_derive_module(DELEGATION_ALLOWED, "data/"),
        &policy_for(&["FILE_READ"]),
        &mut widening_host,
        7,
    );
    let mut loop_quota_host = RecordingHost::new();
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_loop_root_quota_exhausted",
        case_runtime_loop_root_quota(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut loop_quota_host,
        7,
    );
    let mut carried_quota_host = RecordingHost::new();
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_loop_carried_quota_exhausted",
        case_runtime_loop_carried_quota(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut carried_quota_host,
        7,
    );
    let mut branch_expired_host = RecordingHost::new().with_now(Some(100));
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_if_branch_expired",
        case_if_expiring_branch(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut branch_expired_host,
        7,
    );
    let mut if_result_expired_host = RecordingHost::new().with_now(Some(150));
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "runtime_if_result_expired_branch",
        case_runtime_if_result_expired_branch(),
        &policy_for(&["OUTPUT_EMIT"]),
        &mut if_result_expired_host,
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "loop_early_return",
        case_loop_early_return(),
        &policy_for(&[]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "loop_early_return_in_branch",
        case_loop_early_return_in_branch(),
        &policy_for(&[]),
        &mut RecordingHost::new(),
        7,
    );
    push_run_case(
        &mut cases,
        &mut accepted_modules,
        "carried_capability_narrows",
        case_carried_capability_narrows(),
        &policy_for(&["OUTPUT_EMIT", "FILE_READ"]),
        &mut RecordingHost::new(),
        7,
    );

    // Verifier rejections.
    let pure = EffectSet::PURE;
    let fs_read = EffectSet::FS_READ;
    let emit = ["OUTPUT_EMIT"];
    let read = ["FILE_READ"];

    push_verify_case(
        &mut cases,
        "use_after_move",
        case_use_after_move(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "double_move_into_call",
        case_double_move_into_call(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "derive_without_delegation_bit",
        derive_static_reject(
            read_grant("data/", 4, 0, 0),
            read_grant("data/pub", 2, 0, 0),
        ),
        &policy_for(&read),
    );
    push_verify_case(
        &mut cases,
        "derive_scope_widening",
        derive_static_reject(
            read_grant("data/pub", 4, 0, DELEGATION_ALLOWED),
            read_grant("data/", 2, 0, 0),
        ),
        &policy_for(&read),
    );
    push_verify_case(
        &mut cases,
        "derive_quota_widening",
        derive_static_reject(
            read_grant("data/", 2, 0, DELEGATION_ALLOWED),
            read_grant("data/pub", 3, 0, 0),
        ),
        &policy_for(&read),
    );
    push_verify_case(
        &mut cases,
        "derive_expiry_widening",
        derive_static_reject(
            read_grant("data/", 4, 100, DELEGATION_ALLOWED),
            read_grant("data/pub", 2, 0, 0),
        ),
        &policy_for(&read),
    );
    push_verify_case(
        &mut cases,
        "derive_child_effect_exceeds_parent_bound",
        case_derive_child_effect_exceeds_bound(),
        &policy_for(&["OUTPUT_EMIT", "FILE_READ"]),
    );
    push_verify_case(
        &mut cases,
        "entry_cap_param_escape",
        case_entry_cap_param_escape(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "entry_cap_return_escape",
        case_entry_cap_return_escape(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "helper_effect_not_declared",
        case_helper_effect_not_declared(),
        &policy_for(&read),
    );
    push_verify_case(
        &mut cases,
        "function_effect_not_declared",
        case_function_effect_not_declared(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "call_cap_bound_too_narrow",
        case_call_cap_bound_too_narrow(),
        &policy_for(&["FILE_WRITE"]),
    );
    push_verify_case(
        &mut cases,
        "cap_passed_as_bytes",
        case_cap_passed_as_bytes(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "cap_call_arg_type",
        case_cap_call_arg_type(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "cap_call_on_non_capability",
        case_cap_call_on_non_capability(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "call_unknown_function",
        case_call_unknown_function(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "call_arity_mismatch",
        case_call_arity_mismatch(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "call_return_arity_mismatch",
        case_call_return_arity_mismatch(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "return_type_mismatch",
        case_return_type_mismatch(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "return_arity_mismatch",
        case_return_arity_mismatch(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "use_before_definition",
        case_use_before_definition(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "duplicate_value_definition",
        case_duplicate_value_definition(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "statement_after_return",
        case_statement_after_return(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "missing_return",
        case_missing_return(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "drop_non_capability",
        case_drop_non_capability(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "capability_not_allowed_by_policy",
        module(
            vec![read_grant("data/", 0, 0, 0)],
            fs_read,
            vec![run_with(fs_read, vec![cbytes(1, b"x"), ret(&[1])])],
        ),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "unsupported_operation",
        module(
            vec![grant("PROCESS_SPAWN", "proc", "*", 0, 0, 0, "")],
            pure,
            vec![run(vec![cbytes(1, b"x"), ret(&[1])])],
        ),
        &policy_for(&["PROCESS_SPAWN"]),
    );
    push_verify_case(
        &mut cases,
        "unsupported_delegation_policy",
        module(
            vec![emit_grant(0, 0, 0x02, "")],
            pure,
            vec![run(vec![cbytes(1, b"x"), ret(&[1])])],
        ),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "module_effect_not_allowed",
        module(
            Vec::new(),
            fs_read,
            vec![run(vec![cbytes(1, b"x"), ret(&[1])])],
        ),
        &policy_bounded(&[], pure),
    );
    push_verify_case(
        &mut cases,
        "invalid_capability_reference",
        case_invalid_capability_reference(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "call_not_forward",
        case_call_not_forward(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "invalid_entry_signature",
        case_invalid_entry_signature(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "if_condition_not_bool",
        case_if_condition_not_bool(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "branch_local_value_escapes",
        case_branch_local_escapes(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "loop_moves_outer_capability",
        case_loop_moves_outer_capability(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "loop_derives_outer_capability",
        case_loop_derives_outer_capability(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "loop_return_moves_frozen_capability",
        case_loop_return_moves_frozen_capability(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "carried_capability_widens",
        case_carried_capability_widens(),
        &policy_for(&["OUTPUT_EMIT", "FILE_READ"]),
    );
    push_verify_case(
        &mut cases,
        "use_after_branch_move",
        case_use_after_branch_move(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "loop_bound_exceeds_limit",
        case_loop_bound_exceeds_limit(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "continue_outside_loop",
        case_continue_outside_loop(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "continue_missing",
        case_continue_missing(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "continue_in_branch",
        case_continue_in_branch(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "continue_arity",
        case_continue_arity(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "continue_type_mismatch",
        case_continue_type_mismatch(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "loop_carried_use_after_move",
        case_loop_carried_use_after_move(),
        &policy_for(&read),
    );
    push_verify_case(
        &mut cases,
        "loop_carried_init_undefined",
        case_loop_carried_init_undefined(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "continue_moves_frozen_capability",
        case_continue_moves_frozen_capability(),
        &policy_for(&read),
    );
    push_verify_case(
        &mut cases,
        "loop_carried_binding_reuses_init",
        case_loop_carried_binding_reuses_init(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "break_outside_loop",
        case_break_outside_loop(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "break_in_plain_loop_with_values",
        case_break_in_plain_loop_with_values(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "break_arity",
        case_break_arity(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "break_type_mismatch",
        case_break_type_mismatch(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "break_effect_bound",
        case_break_effect_bound(),
        &policy_for(&["FILE_READ", "FILE_WRITE"]),
    );
    push_verify_case(
        &mut cases,
        "break_moves_frozen_capability",
        case_break_moves_frozen_capability(),
        &policy_for(&["FILE_READ"]),
    );
    push_verify_case(
        &mut cases,
        "break_use_after_move",
        case_break_use_after_move(),
        &policy_for(&["FILE_READ"]),
    );
    push_verify_case(
        &mut cases,
        "statement_after_break",
        case_statement_after_break(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "if_yield_arity",
        case_if_yield_arity(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "if_yield_required",
        case_if_yield_required(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "if_yield_misplaced",
        case_if_yield_misplaced(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "if_yield_type_mismatch",
        case_if_yield_type_mismatch(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "if_yield_moves_frozen_capability",
        case_if_yield_moves_frozen_capability(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "if_yield_use_after_move",
        case_if_yield_use_after_move(),
        &policy_for(&emit),
    );
    push_verify_case(
        &mut cases,
        "if_yield_duplicate_result",
        case_if_yield_duplicate_result(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "if_results_exceed_limit",
        case_if_results_exceed_limit(),
        &policy_for(&[]),
    );
    push_verify_case(
        &mut cases,
        "nesting_exceeds_limit",
        case_nesting_exceeds_limit(),
        &policy_for(&[]),
    );

    let mut fixtures = Vec::new();
    let mut codec_roundtrip = 0usize;
    for (name, module) in &accepted_modules {
        let bytes = encode(module);
        let decoded = decode(&bytes).expect("accepted fixture decodes");
        assert_eq!(&decoded, module, "fixture {name} round-trips");
        assert_eq!(encode(&decoded), bytes, "fixture {name} is canonical");
        codec_roundtrip += 1;
        fixtures.push(Fixture {
            fixture: name.clone(),
            proto_bytes: bytes.len(),
            proto_hash: sha256(&bytes).to_hex(),
        });
    }
    let base = encode(&accepted_modules[0].1);
    let codec_checks = codec_checks(&base);
    let codec_rejected = codec_checks
        .iter()
        .filter(|check| check.code != "UNEXPECTED_OK")
        .count();

    let accepted = cases.iter().filter(|c| c.outcome == "accept").count();
    let rejected = cases.iter().filter(|c| c.outcome == "reject").count();
    let runtime_rejected = cases
        .iter()
        .filter(|c| c.outcome == "runtime-reject")
        .count();

    Report {
        schema: REPORT_SCHEMA.to_string(),
        status: REPORT_STATUS.to_string(),
        draft: DRAFT_VERSION.to_string(),
        total: cases.len(),
        accepted,
        rejected,
        runtime_rejected,
        codec_roundtrip,
        codec_rejected,
        cases,
        fixtures,
        codec_checks,
    }
}
