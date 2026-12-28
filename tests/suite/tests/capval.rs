//! 0.2 capability-values draft prototype: campaign snapshot, affine ownership,
//! effect bounds, static and runtime derivation rules, lifecycle/quota guards
//! and the prototype encoding.

use std::fs;
use std::path::PathBuf;

use lbm_capval::campaign::{REPORT_SCHEMA, REPORT_STATUS, demo_modules, run_campaign};
use lbm_capval::codec::{decode, encode, encode_header, proto_hash};
use lbm_capval::eval::{RecordingHost, execute};
use lbm_capval::ir::{Carry, Constant, Function, PrototypeModule, Stmt, Type};
use lbm_capval::verify::{Policy, verify};
use lbm_capval::{DELEGATION_ALLOWED, DRAFT_VERSION};
use lbm_core::EffectSet;
use lbm_ir::CapabilityGrant;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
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
        resource_id: resource.into(),
        operation: op.into(),
        scope: scope.into(),
        quota,
        expiry,
        delegation_policy: policy,
        revocation_id: revocation.into(),
    }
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

fn policy(ops: &[&str]) -> Policy {
    Policy::new(
        EffectSet::ALL,
        ops.iter().map(|op| host_grant(op)).collect(),
    )
}

fn codes(module: &PrototypeModule, policy: &Policy) -> Vec<&'static str> {
    verify(module, policy).into_iter().map(|d| d.code).collect()
}

fn cap(effects: EffectSet) -> Type {
    Type::Cap(effects)
}

fn cbytes(dst: u32, bytes: &[u8]) -> Stmt {
    Stmt::Const {
        dst,
        value: Constant::Bytes(bytes.to_vec()),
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

fn borrow_helper() -> Function {
    helper(
        "borrow",
        vec![cap(EffectSet::PURE), Type::Bytes],
        vec![Type::Bytes],
        EffectSet::PURE,
        vec![
            Stmt::CapCall {
                dst: 2,
                cap: 0,
                arg: 1,
            },
            Stmt::Return { values: vec![2] },
        ],
    )
}

fn move_cap_module(extra: Option<Stmt>) -> PrototypeModule {
    let mut body = vec![
        Stmt::CapRef { dst: 1, grant: 0 },
        cbytes(2, b"x"),
        Stmt::Call {
            dsts: vec![3],
            function: 1,
            args: vec![1, 2],
        },
    ];
    if let Some(stmt) = extra {
        body.push(stmt);
    }
    body.push(Stmt::Return { values: vec![3] });
    PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![emit_grant(0, 0, 0, "")],
        declared_effects: EffectSet::PURE,
        functions: vec![
            Function {
                name: "run".into(),
                params: vec![Type::U64],
                returns: vec![Type::Bytes],
                effects: EffectSet::PURE,
                body,
            },
            borrow_helper(),
        ],
    }
}

fn derive_module(parent: CapabilityGrant, child: CapabilityGrant) -> PrototypeModule {
    PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![parent, child],
        declared_effects: EffectSet::FS_READ,
        functions: vec![Function {
            name: "run".into(),
            params: vec![Type::U64],
            returns: vec![Type::Bytes],
            effects: EffectSet::FS_READ,
            body: vec![
                Stmt::CapRef { dst: 1, grant: 0 },
                Stmt::CapDerive {
                    dst: 2,
                    parent: 1,
                    grant: 1,
                },
                cbytes(3, b"x"),
                Stmt::Return { values: vec![3] },
            ],
        }],
    }
}

fn param_derive_module(parent_policy: u8, child_scope: &str) -> PrototypeModule {
    PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![
            read_grant("data/pub", 4, 0, parent_policy),
            read_grant(child_scope, 2, 0, 0),
        ],
        declared_effects: EffectSet::FS_READ,
        functions: vec![
            Function {
                name: "run".into(),
                params: vec![Type::U64],
                returns: vec![Type::Bytes],
                effects: EffectSet::FS_READ,
                body: vec![
                    Stmt::CapRef { dst: 1, grant: 0 },
                    cbytes(2, b"q"),
                    Stmt::Call {
                        dsts: vec![3],
                        function: 1,
                        args: vec![1, 2],
                    },
                    Stmt::Return { values: vec![3] },
                ],
            },
            helper(
                "derive",
                vec![cap(EffectSet::FS_READ), Type::Bytes],
                vec![Type::Bytes],
                EffectSet::FS_READ,
                vec![
                    Stmt::CapDerive {
                        dst: 2,
                        parent: 0,
                        grant: 1,
                    },
                    Stmt::CapCall {
                        dst: 3,
                        cap: 2,
                        arg: 1,
                    },
                    Stmt::Return { values: vec![3] },
                ],
            ),
        ],
    }
}

#[test]
fn campaign_matches_committed_report() {
    let fresh = run_campaign();
    assert_eq!(fresh.schema, REPORT_SCHEMA);
    assert_eq!(fresh.status, REPORT_STATUS);
    assert_eq!(fresh.draft, DRAFT_VERSION);
    assert_eq!(fresh.total, 100);
    assert_eq!(fresh.accepted, 23);
    assert_eq!(fresh.rejected, 66);
    assert_eq!(fresh.runtime_rejected, 11);
    assert_eq!(fresh.codec_roundtrip, 23);
    assert_eq!(fresh.codec_rejected, 14);
    let case = |name: &str| {
        fresh
            .cases
            .iter()
            .find(|case| case.case == name)
            .unwrap_or_else(|| panic!("case {name} present"))
            .clone()
    };
    assert_eq!(case("passthrough_emit_baseline").outcome, "accept");
    assert_eq!(case("helper_typed_capability_param").code, "OK");
    assert_eq!(case("use_after_move").code, "CAP_USE_AFTER_MOVE");
    assert_eq!(case("derive_scope_widening").code, "CAP_DERIVE_WIDENS");
    assert_eq!(
        case("derive_without_delegation_bit").code,
        "CAP_DERIVE_REQUIRES_DELEGATION"
    );
    assert_eq!(case("entry_cap_return_escape").code, "CAP_ESCAPES_MODULE");
    assert_eq!(case("call_cap_bound_too_narrow").code, "CAP_EFFECT_BOUND");
    assert_eq!(
        case("runtime_root_quota_shared_across_refs").outcome,
        "runtime-reject"
    );
    assert_eq!(
        case("runtime_root_quota_shared_across_refs").code,
        "CAPABILITY_DENIED"
    );
    assert_eq!(
        case("runtime_derive_widening_via_param").code,
        "CAP_DERIVE_WIDENS"
    );
    assert_eq!(
        case("runtime_derive_requires_delegation_bit").code,
        "CAP_DERIVE_REQUIRES_DELEGATION"
    );
    assert_eq!(
        case("runtime_missing_clock_fail_closed").code,
        "CAPABILITY_EXPIRED"
    );
    assert_eq!(
        case("unsupported_delegation_policy").code,
        "CAP_UNSUPPORTED_POLICY"
    );
    assert_eq!(case("call_not_forward").code, "CALL_NOT_FORWARD");
    for name in [
        "if_emit_selected",
        "if_join_moved_branch",
        "if_early_return",
        "loop_emit_borrowed",
        "loop_ref_per_iteration",
    ] {
        assert_eq!(case(name).outcome, "accept", "control-flow case {name}");
    }
    assert_eq!(
        case("runtime_loop_root_quota_exhausted").code,
        "CAPABILITY_DENIED"
    );
    assert_eq!(case("runtime_if_branch_expired").code, "CAPABILITY_EXPIRED");
    for name in [
        "loop_carried_derive_each_iteration",
        "loop_carried_bytes_borrow_each_iteration",
        "loop_carried_zero_iterations",
    ] {
        assert_eq!(case(name).outcome, "accept", "carried-loop case {name}");
    }
    assert_eq!(
        case("runtime_loop_carried_quota_exhausted").outcome,
        "runtime-reject"
    );
    assert_eq!(
        case("runtime_loop_carried_quota_exhausted").code,
        "CAPABILITY_DENIED"
    );
    for name in [
        "if_result_join_bytes",
        "if_result_capability_union",
        "if_result_early_return",
        "loop_nested_carried_capabilities",
    ] {
        assert_eq!(case(name).outcome, "accept", "if-result case {name}");
    }
    assert_eq!(
        case("runtime_if_result_expired_branch").code,
        "CAPABILITY_EXPIRED"
    );
    assert_eq!(case("if_yield_arity").code, "YIELD_ARITY");
    assert_eq!(case("if_yield_required").code, "YIELD_REQUIRED");
    assert_eq!(case("if_yield_misplaced").code, "YIELD_MISPLACED");
    assert_eq!(case("if_yield_type_mismatch").code, "TYPE_MISMATCH");
    assert_eq!(
        case("if_yield_moves_frozen_capability").code,
        "CAP_MOVED_IN_LOOP"
    );
    assert_eq!(case("if_yield_use_after_move").code, "CAP_USE_AFTER_MOVE");
    assert_eq!(case("if_yield_duplicate_result").code, "DUPLICATE_VALUE");
    assert_eq!(case("if_results_exceed_limit").code, "LIMIT_EXCEEDED");
    assert_eq!(case("continue_outside_loop").code, "CONTINUE_MISPLACED");
    assert_eq!(case("break_outside_loop").code, "BREAK_MISPLACED");
    assert_eq!(case("break_in_plain_loop_with_values").code, "BREAK_ARITY");
    assert_eq!(case("break_arity").code, "BREAK_ARITY");
    assert_eq!(case("break_type_mismatch").code, "TYPE_MISMATCH");
    assert_eq!(case("break_effect_bound").code, "CAP_EFFECT_BOUND");
    assert_eq!(
        case("break_moves_frozen_capability").code,
        "CAP_MOVED_IN_LOOP"
    );
    assert_eq!(case("break_use_after_move").code, "CAP_USE_AFTER_MOVE");
    assert_eq!(case("statement_after_break").code, "STATEMENT_AFTER_BREAK");
    assert_eq!(case("continue_missing").code, "CONTINUE_REQUIRED");
    assert_eq!(case("continue_in_branch").code, "CONTINUE_MISPLACED");
    assert_eq!(case("continue_arity").code, "CONTINUE_ARITY");
    assert_eq!(case("continue_type_mismatch").code, "TYPE_MISMATCH");
    assert_eq!(
        case("loop_carried_use_after_move").code,
        "CAP_USE_AFTER_MOVE"
    );
    assert_eq!(case("loop_carried_init_undefined").code, "USE_BEFORE_DEF");
    assert_eq!(
        case("continue_moves_frozen_capability").code,
        "CAP_MOVED_IN_LOOP"
    );
    assert_eq!(
        case("loop_carried_binding_reuses_init").code,
        "DUPLICATE_VALUE"
    );
    assert_eq!(case("if_condition_not_bool").code, "CONDITION_TYPE");
    assert_eq!(
        case("branch_local_value_escapes").code,
        "VALUE_OUT_OF_SCOPE"
    );
    assert_eq!(
        case("loop_moves_outer_capability").code,
        "CAP_MOVED_IN_LOOP"
    );
    assert_eq!(
        case("loop_derives_outer_capability").code,
        "CAP_MOVED_IN_LOOP"
    );
    assert_eq!(
        case("loop_return_moves_frozen_capability").code,
        "CAP_MOVED_IN_LOOP"
    );
    assert_eq!(case("carried_capability_widens").code, "CAP_EFFECT_BOUND");
    assert_eq!(case("use_after_branch_move").code, "CAP_USE_AFTER_MOVE");
    assert_eq!(case("loop_bound_exceeds_limit").code, "LIMIT_EXCEEDED");
    assert_eq!(case("nesting_exceeds_limit").code, "LIMIT_EXCEEDED");

    for check in &fresh.codec_checks {
        if check.check == "loop_count_limit_exceeded"
            || check.check == "carry_count_limit_exceeded"
            || check.check == "if_result_count_limit_exceeded"
            || check.check == "break_count_limit_exceeded"
            || check.check == "nesting_limit_exceeded"
        {
            assert_eq!(check.code, "LIMIT_EXCEEDED", "codec check {}", check.check);
        }
    }
    assert_eq!(
        fresh
            .codec_checks
            .iter()
            .filter(|check| check.code == "LIMIT_EXCEEDED")
            .count(),
        7,
        "string, import-count, loop-count, carry-count, if-result-count, break-count and nesting limit checks"
    );

    for check in &fresh.codec_checks {
        assert_ne!(check.code, "UNEXPECTED_OK", "codec check {}", check.check);
    }
    assert_eq!(fresh.fixtures.len(), 23);
    for fixture in &fresh.fixtures {
        assert_eq!(fixture.proto_hash.len(), 64);
    }

    let text = fs::read_to_string(repo_root().join("tests/capval/report.json"))
        .expect("read committed report");
    let committed: lbm_capval::campaign::Report =
        serde_json::from_str(&text).expect("parse committed report");
    assert_eq!(committed, fresh);
}

#[test]
fn affine_ownership_rejects_moves_and_escapes() {
    let baseline = move_cap_module(None);
    assert_eq!(verify(&baseline, &policy(&["OUTPUT_EMIT"])), Vec::new());

    let reused = move_cap_module(Some(Stmt::CapCall {
        dst: 4,
        cap: 1,
        arg: 2,
    }));
    assert_eq!(
        codes(&reused, &policy(&["OUTPUT_EMIT"])),
        vec!["CAP_USE_AFTER_MOVE"]
    );

    let doubled = PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![emit_grant(0, 0, 0, "")],
        declared_effects: EffectSet::PURE,
        functions: vec![
            Function {
                name: "run".into(),
                params: vec![Type::U64],
                returns: vec![Type::Bytes],
                effects: EffectSet::PURE,
                body: vec![
                    Stmt::CapRef { dst: 1, grant: 0 },
                    cbytes(2, b"x"),
                    Stmt::Call {
                        dsts: vec![3],
                        function: 1,
                        args: vec![1, 1],
                    },
                    Stmt::Return { values: vec![3] },
                ],
            },
            helper(
                "pair",
                vec![cap(EffectSet::PURE), cap(EffectSet::PURE)],
                vec![Type::Bytes],
                EffectSet::PURE,
                vec![cbytes(2, b"ok"), Stmt::Return { values: vec![2] }],
            ),
        ],
    };
    assert_eq!(
        codes(&doubled, &policy(&["OUTPUT_EMIT"])),
        vec!["CAP_USE_AFTER_MOVE"]
    );

    let escaped = PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![emit_grant(0, 0, 0, "")],
        declared_effects: EffectSet::PURE,
        functions: vec![Function {
            name: "run".into(),
            params: vec![cap(EffectSet::PURE)],
            returns: vec![Type::Bytes],
            effects: EffectSet::PURE,
            body: vec![cbytes(1, b"x"), Stmt::Return { values: vec![1] }],
        }],
    };
    assert_eq!(
        codes(&escaped, &policy(&["OUTPUT_EMIT"])),
        vec!["CAP_ESCAPES_MODULE"]
    );
}

#[test]
fn effect_bounds_flow_through_signatures() {
    let both = EffectSet::FS_READ.union(EffectSet::FS_WRITE);
    let narrow = PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![grant("FILE_WRITE", "repo/data", "data/", 0, 0, 0, "")],
        declared_effects: both,
        functions: vec![
            Function {
                name: "run".into(),
                params: vec![Type::U64],
                returns: vec![Type::Bytes],
                effects: both,
                body: vec![
                    Stmt::CapRef { dst: 1, grant: 0 },
                    cbytes(2, b"x"),
                    Stmt::Call {
                        dsts: vec![3],
                        function: 1,
                        args: vec![1, 2],
                    },
                    Stmt::Return { values: vec![3] },
                ],
            },
            helper(
                "wants_read",
                vec![cap(EffectSet::FS_READ), Type::Bytes],
                vec![Type::Bytes],
                EffectSet::FS_READ,
                vec![cbytes(2, b"y"), Stmt::Return { values: vec![2] }],
            ),
        ],
    };
    assert_eq!(
        codes(&narrow, &policy(&["FILE_WRITE"])),
        vec!["CAP_EFFECT_BOUND"]
    );

    let undeclared = PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![read_grant("data/", 0, 0, 0)],
        declared_effects: EffectSet::FS_READ,
        functions: vec![
            Function {
                name: "run".into(),
                params: vec![Type::U64],
                returns: vec![Type::Bytes],
                effects: EffectSet::FS_READ,
                body: vec![
                    Stmt::CapRef { dst: 1, grant: 0 },
                    cbytes(2, b"q"),
                    Stmt::Call {
                        dsts: vec![3],
                        function: 1,
                        args: vec![1, 2],
                    },
                    Stmt::Return { values: vec![3] },
                ],
            },
            helper(
                "read_undeclared",
                vec![cap(EffectSet::FS_READ), Type::Bytes],
                vec![Type::Bytes],
                EffectSet::PURE,
                vec![
                    Stmt::CapCall {
                        dst: 2,
                        cap: 0,
                        arg: 1,
                    },
                    Stmt::Return { values: vec![2] },
                ],
            ),
        ],
    };
    assert_eq!(
        codes(&undeclared, &policy(&["FILE_READ"])),
        vec!["CAP_EFFECT_MISSING"]
    );

    let wrong_return = PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: Vec::new(),
        declared_effects: EffectSet::PURE,
        functions: vec![Function {
            name: "run".into(),
            params: vec![Type::U64],
            returns: vec![Type::Bytes],
            effects: EffectSet::PURE,
            body: vec![
                Stmt::Const {
                    dst: 1,
                    value: Constant::U64(7),
                },
                Stmt::Return { values: vec![1] },
            ],
        }],
    };
    assert_eq!(
        codes(&wrong_return, &policy(&[])),
        vec!["RETURN_TYPE_MISMATCH"]
    );
}

#[test]
fn static_derivation_and_delegation_bit() {
    let accepted = derive_module(
        read_grant("data/", 4, 0, DELEGATION_ALLOWED),
        read_grant("data/pub", 2, 0, 0),
    );
    assert_eq!(verify(&accepted, &policy(&["FILE_READ"])), Vec::new());

    let no_bit = derive_module(
        read_grant("data/", 4, 0, 0),
        read_grant("data/pub", 2, 0, 0),
    );
    assert_eq!(
        codes(&no_bit, &policy(&["FILE_READ"])),
        vec!["CAP_DERIVE_REQUIRES_DELEGATION"]
    );

    let quota_widening = derive_module(
        read_grant("data/", 2, 0, DELEGATION_ALLOWED),
        read_grant("data/pub", 3, 0, 0),
    );
    assert_eq!(
        codes(&quota_widening, &policy(&["FILE_READ"])),
        vec!["CAP_DERIVE_WIDENS"]
    );

    let scope_widening = derive_module(
        read_grant("data/pub", 4, 0, DELEGATION_ALLOWED),
        read_grant("data/", 2, 0, 0),
    );
    assert_eq!(
        codes(&scope_widening, &policy(&["FILE_READ"])),
        vec!["CAP_DERIVE_WIDENS"]
    );
}

#[test]
fn runtime_lifecycle_quota_and_derive_guards() {
    let expiring = PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![emit_grant(0, 100, 0, "")],
        declared_effects: EffectSet::PURE,
        functions: vec![Function {
            name: "run".into(),
            params: vec![Type::U64],
            returns: vec![Type::Bytes],
            effects: EffectSet::PURE,
            body: vec![
                Stmt::CapRef { dst: 1, grant: 0 },
                cbytes(2, b"x"),
                Stmt::CapCall {
                    dst: 3,
                    cap: 1,
                    arg: 2,
                },
                Stmt::Return { values: vec![3] },
            ],
        }],
    };
    let emit_policy = policy(&["OUTPUT_EMIT"]);
    let read_policy = policy(&["FILE_READ"]);
    assert!(verify(&expiring, &emit_policy).is_empty());
    for now in [None, Some(100)] {
        let mut host = RecordingHost::new().with_now(now);
        let error = execute(&expiring, &mut host, 7).expect_err("timed grant fails closed");
        assert_eq!(error.code, "CAPABILITY_EXPIRED");
    }
    let mut host = RecordingHost::new().with_now(Some(50));
    assert!(execute(&expiring, &mut host, 7).is_ok());

    let revoked = PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![emit_grant(0, 0, 0, "rev-x")],
        ..expiring.clone()
    };
    assert!(verify(&revoked, &emit_policy).is_empty());
    let mut host = RecordingHost::new().revoking("rev-x");
    let error = execute(&revoked, &mut host, 7).expect_err("revoked grant is refused");
    assert_eq!(error.code, "CAPABILITY_REVOKED");

    let shared_quota = PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![emit_grant(1, 0, 0, "")],
        declared_effects: EffectSet::PURE,
        functions: vec![Function {
            name: "run".into(),
            params: vec![Type::U64],
            returns: vec![Type::Bytes],
            effects: EffectSet::PURE,
            body: vec![
                Stmt::CapRef { dst: 1, grant: 0 },
                cbytes(2, b"a"),
                Stmt::CapCall {
                    dst: 3,
                    cap: 1,
                    arg: 2,
                },
                Stmt::CapRef { dst: 4, grant: 0 },
                Stmt::CapCall {
                    dst: 5,
                    cap: 4,
                    arg: 2,
                },
                Stmt::Return { values: vec![5] },
            ],
        }],
    };
    assert!(verify(&shared_quota, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    let error = execute(&shared_quota, &mut host, 7).expect_err("root quota is pooled");
    assert_eq!(error.code, "CAPABILITY_DENIED");
    assert_eq!(host.calls().len(), 1);

    let widening = param_derive_module(DELEGATION_ALLOWED, "data/");
    assert!(verify(&widening, &read_policy).is_empty());
    let mut host = RecordingHost::new();
    let error = execute(&widening, &mut host, 7).expect_err("runtime widening check");
    assert_eq!(error.code, "CAP_DERIVE_WIDENS");

    let no_bit = param_derive_module(0, "data/pub");
    assert!(verify(&no_bit, &read_policy).is_empty());
    let mut host = RecordingHost::new();
    let error = execute(&no_bit, &mut host, 7).expect_err("runtime delegation bit check");
    assert_eq!(error.code, "CAP_DERIVE_REQUIRES_DELEGATION");
}

#[test]
fn codec_roundtrip_and_corruption() {
    let (module, _) = demo_modules();
    let bytes = encode(&module);
    assert_eq!(bytes.len(), 414);
    assert_eq!(decode(&bytes).expect("decodes"), module);
    assert_eq!(encode(&decode(&bytes).expect("decodes")), bytes);
    assert_eq!(encode(&module), bytes, "encoding is deterministic");
    let hash = proto_hash(&bytes).to_hex();
    assert_eq!(hash.len(), 64);
    assert_eq!(
        hash, "4485be25671d79fa3294200514611cdd9e82b8eb4018d3c8cbd9ea385fdb0bfe",
        "flagship fixture hash is pinned"
    );

    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert_eq!(decode(&bad_magic).unwrap_err().code, "BAD_MAGIC");

    let mut bad_version = bytes.clone();
    bad_version[8] = 1;
    assert_eq!(
        decode(&bad_version).unwrap_err().code,
        "UNSUPPORTED_VERSION"
    );

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(decode(&trailing).unwrap_err().code, "TRAILING_BYTES");
    assert_eq!(
        decode(&bytes[..bytes.len() - 3]).unwrap_err().code,
        "TRUNCATED"
    );

    let mut bad_effects = encode_header();
    bad_effects.extend_from_slice(&(1u64 << 63).to_le_bytes());
    assert_eq!(
        decode(&bad_effects).unwrap_err().code,
        "UNKNOWN_EFFECT_BITS"
    );
}

fn cbool(dst: u32, flag: bool) -> Stmt {
    Stmt::Const {
        dst,
        value: Constant::Bool(flag),
    }
}

fn if_stmt(cond: u32, then_body: Vec<Stmt>, else_body: Vec<Stmt>) -> Stmt {
    Stmt::If {
        cond,
        results: Vec::new(),
        then_body,
        else_body,
    }
}

fn if_results(cond: u32, results: Vec<u32>, then_body: Vec<Stmt>, else_body: Vec<Stmt>) -> Stmt {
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

fn carry(init: u32, binding: u32, result: u32) -> Carry {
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

fn cont(values: &[u32]) -> Stmt {
    Stmt::Continue {
        values: values.to_vec(),
    }
}

fn yield_vals(values: &[u32]) -> Stmt {
    Stmt::Yield {
        values: values.to_vec(),
    }
}

fn brk(values: &[u32]) -> Stmt {
    Stmt::Break {
        values: values.to_vec(),
    }
}

fn run_fn(body: Vec<Stmt>) -> Function {
    Function {
        name: "run".into(),
        params: vec![Type::U64],
        returns: vec![Type::Bytes],
        effects: EffectSet::PURE,
        body,
    }
}

fn proto_read(grants: Vec<CapabilityGrant>, functions: Vec<Function>) -> PrototypeModule {
    PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants,
        declared_effects: EffectSet::FS_READ,
        functions,
    }
}

fn proto(grants: Vec<CapabilityGrant>, functions: Vec<Function>) -> PrototypeModule {
    PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants,
        declared_effects: EffectSet::PURE,
        functions,
    }
}

#[test]
fn structured_control_flow_ownership_and_budget() {
    let emit_policy = policy(&["OUTPUT_EMIT"]);
    let empty_policy = policy(&[]);

    // `if` executes only the selected branch and early `Return` diverges
    // from the join: both branches returning ends the function, and one
    // branch returning leaves the other path to continue.
    let mut dispatch = proto(
        Vec::new(),
        vec![run_fn(vec![
            cbool(1, false),
            cbytes(2, b"then"),
            cbytes(3, b"else"),
            if_stmt(
                1,
                vec![Stmt::Return { values: vec![2] }],
                vec![Stmt::Return { values: vec![3] }],
            ),
        ])],
    );
    assert!(verify(&dispatch, &empty_policy).is_empty());
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&dispatch, &mut host, 0).expect("execute").returned,
        b"else"
    );
    dispatch.functions[0].body[0] = cbool(1, true);
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&dispatch, &mut host, 0).expect("execute").returned,
        b"then"
    );

    let mut early = proto(
        Vec::new(),
        vec![run_fn(vec![
            cbool(1, true),
            cbytes(2, b"early"),
            cbytes(3, b"late"),
            if_stmt(1, vec![Stmt::Return { values: vec![2] }], vec![]),
            Stmt::Return { values: vec![3] },
        ])],
    );
    assert!(verify(&early, &empty_policy).is_empty());
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&early, &mut host, 0).expect("execute").returned,
        b"early"
    );
    early.functions[0].body[0] = cbool(1, false);
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&early, &mut host, 0).expect("execute").returned,
        b"late"
    );

    // Affine join: a capability dropped on one branch is consumed after the
    // join, while borrowing it on the other branch keeps the path usable.
    let joined = proto(
        vec![emit_grant(0, 0, 0, "")],
        vec![run_fn(vec![
            Stmt::CapRef { dst: 1, grant: 0 },
            cbool(2, false),
            cbytes(3, b"x"),
            if_stmt(
                2,
                vec![Stmt::Drop { value: 1 }],
                vec![Stmt::CapCall {
                    dst: 4,
                    cap: 1,
                    arg: 3,
                }],
            ),
            cbytes(5, b"ok"),
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert!(verify(&joined, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    let outcome = execute(&joined, &mut host, 0).expect("execute");
    assert_eq!(outcome.emitted, vec![b"x".to_vec()]);
    assert_eq!(host.calls().len(), 1);

    let mut reused = joined.clone();
    reused.functions[0].body.insert(
        5,
        Stmt::CapCall {
            dst: 6,
            cap: 1,
            arg: 3,
        },
    );
    reused.functions[0].body[6] = Stmt::Return { values: vec![6] };
    assert_eq!(codes(&reused, &emit_policy), vec!["CAP_USE_AFTER_MOVE"]);

    // Loops borrow entry capabilities and are charged to the lineage-root
    // pool: five iterations over a quota-2 grant stop after two calls.
    let borrowed = proto(
        vec![emit_grant(2, 0, 0, "")],
        vec![run_fn(vec![
            Stmt::CapRef { dst: 1, grant: 0 },
            cbytes(2, b"t"),
            loop_stmt(
                5,
                vec![Stmt::CapCall {
                    dst: 3,
                    cap: 1,
                    arg: 2,
                }],
            ),
            cbytes(4, b"ok"),
            Stmt::Return { values: vec![4] },
        ])],
    );
    assert!(verify(&borrowed, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&borrowed, &mut host, 0)
            .expect_err("quota is pooled")
            .code,
        "CAPABILITY_DENIED"
    );
    assert_eq!(host.calls().len(), 2);

    // A fresh `cap.ref` each iteration shares the same root pool, so two
    // iterations consume exactly a quota-2 grant.
    let per_iteration = proto(
        vec![emit_grant(2, 0, 0, "")],
        vec![run_fn(vec![
            cbytes(1, b"r"),
            loop_stmt(
                2,
                vec![
                    Stmt::CapRef { dst: 2, grant: 0 },
                    Stmt::CapCall {
                        dst: 3,
                        cap: 2,
                        arg: 1,
                    },
                ],
            ),
            cbytes(4, b"ok"),
            Stmt::Return { values: vec![4] },
        ])],
    );
    assert!(verify(&per_iteration, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    let outcome = execute(&per_iteration, &mut host, 0).expect("execute");
    assert_eq!(outcome.emitted, vec![b"r".to_vec(), b"r".to_vec()]);
    assert_eq!(host.calls().len(), 2);

    // Loop verifier rejections: moving an entry capability, returning a frozen
    // capability, non-bool condition, escaping branch local, count limit.
    let moved = proto(
        vec![emit_grant(0, 0, 0, "")],
        vec![run_fn(vec![
            Stmt::CapRef { dst: 1, grant: 0 },
            loop_stmt(1, vec![Stmt::Drop { value: 1 }]),
            cbytes(2, b"ok"),
            Stmt::Return { values: vec![2] },
        ])],
    );
    assert_eq!(codes(&moved, &emit_policy), vec!["CAP_MOVED_IN_LOOP"]);

    let returned = proto(
        vec![emit_grant(0, 0, 0, "")],
        vec![
            run_fn(vec![
                Stmt::CapRef { dst: 1, grant: 0 },
                Stmt::Call {
                    dsts: vec![2],
                    function: 1,
                    args: vec![1],
                },
                Stmt::Drop { value: 2 },
                cbytes(3, b"ok"),
                Stmt::Return { values: vec![3] },
            ]),
            Function {
                name: "leak".into(),
                params: vec![Type::Cap(EffectSet::PURE)],
                returns: vec![Type::Cap(EffectSet::PURE)],
                effects: EffectSet::PURE,
                body: vec![
                    loop_stmt(1, vec![Stmt::Return { values: vec![0] }]),
                    Stmt::Return { values: vec![0] },
                ],
            },
        ],
    );
    assert_eq!(codes(&returned, &emit_policy), vec!["CAP_MOVED_IN_LOOP"]);

    let bad_cond = proto(
        Vec::new(),
        vec![run_fn(vec![
            Stmt::Const {
                dst: 1,
                value: Constant::U64(1),
            },
            cbytes(2, b"a"),
            if_stmt(1, vec![], vec![]),
            Stmt::Return { values: vec![2] },
        ])],
    );
    assert_eq!(codes(&bad_cond, &empty_policy), vec!["CONDITION_TYPE"]);

    let escaped = proto(
        Vec::new(),
        vec![run_fn(vec![
            cbytes(1, b"a"),
            cbool(2, true),
            if_stmt(2, vec![cbytes(3, b"b")], vec![]),
            Stmt::Return { values: vec![3] },
        ])],
    );
    assert_eq!(codes(&escaped, &empty_policy), vec!["VALUE_OUT_OF_SCOPE"]);

    let too_many = proto(
        Vec::new(),
        vec![run_fn(vec![
            loop_stmt(1025, vec![]),
            cbytes(1, b"ok"),
            Stmt::Return { values: vec![1] },
        ])],
    );
    assert_eq!(codes(&too_many, &empty_policy), vec!["LIMIT_EXCEEDED"]);

    // Nested bounded loops multiply; the interpreter's step budget stops
    // the run fail-closed even though verification accepted the module.
    let budget = proto(
        Vec::new(),
        vec![run_fn(vec![
            loop_stmt(1024, vec![loop_stmt(1024, vec![cbytes(1, b"x")])]),
            cbytes(2, b"ok"),
            Stmt::Return { values: vec![2] },
        ])],
    );
    assert!(verify(&budget, &empty_policy).is_empty());
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&budget, &mut host, 0).expect_err("budget").code,
        "STEP_LIMIT"
    );
}

#[test]
fn loop_carried_values_thread_ownership_across_iterations() {
    let emit_policy = policy(&["OUTPUT_EMIT"]);
    let read_policy = policy(&["FILE_READ"]);
    let empty_policy = policy(&[]);

    // Carried bytes: the binding is visible at the top of every iteration,
    // the frozen entry capability is only borrowed and the result binding
    // exists after the loop.
    let carried_bytes = proto(
        vec![emit_grant(0, 0, 0, "")],
        vec![run_fn(vec![
            Stmt::CapRef { dst: 1, grant: 0 },
            cbytes(2, b"tick"),
            carried_loop(
                3,
                vec![carry(2, 3, 4)],
                vec![
                    Stmt::CapCall {
                        dst: 5,
                        cap: 1,
                        arg: 3,
                    },
                    cont(&[3]),
                ],
            ),
            cbytes(6, b"ok"),
            Stmt::Return { values: vec![6] },
        ])],
    );
    assert!(verify(&carried_bytes, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    let outcome = execute(&carried_bytes, &mut host, 0).expect("execute");
    assert_eq!(outcome.returned, b"ok");
    assert_eq!(outcome.emitted, vec![b"tick".to_vec(); 3]);

    // Zero iterations: the carried result is the initial value, and the
    // capability moved into the loop leaves with that result.
    let zero_iterations = proto(
        vec![emit_grant(0, 0, 0, "")],
        vec![run_fn(vec![
            Stmt::CapRef { dst: 1, grant: 0 },
            carried_loop(0, vec![carry(1, 2, 3)], vec![cont(&[2])]),
            cbytes(4, b"after"),
            Stmt::CapCall {
                dst: 5,
                cap: 3,
                arg: 4,
            },
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert!(verify(&zero_iterations, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    let outcome = execute(&zero_iterations, &mut host, 0).expect("execute");
    assert_eq!(outcome.emitted, vec![b"after".to_vec()]);
    assert_eq!(host.calls().len(), 1);

    // A carried capability is owned iteration by iteration: derive a child,
    // call through it, then continue with the child. The last child is the
    // loop result and every call charges the original lineage root pool.
    let carried_cap = proto_read(
        vec![
            read_grant("data/", 4, 0, DELEGATION_ALLOWED),
            read_grant("data/a", 2, 0, DELEGATION_ALLOWED),
        ],
        vec![Function {
            name: "run".into(),
            params: vec![Type::U64],
            returns: vec![Type::Bytes],
            effects: EffectSet::FS_READ,
            body: vec![
                Stmt::CapRef { dst: 1, grant: 0 },
                cbytes(6, b"q"),
                carried_loop(
                    2,
                    vec![carry(1, 2, 3)],
                    vec![
                        Stmt::CapDerive {
                            dst: 4,
                            parent: 2,
                            grant: 1,
                        },
                        Stmt::CapCall {
                            dst: 5,
                            cap: 4,
                            arg: 6,
                        },
                        cont(&[4]),
                    ],
                ),
                cbytes(7, b"ok"),
                Stmt::Return { values: vec![7] },
            ],
        }],
    );
    let carried_diags = verify(&carried_cap, &read_policy);
    assert!(carried_diags.is_empty(), "{carried_diags:?}");
    let mut host = RecordingHost::new();
    let outcome = execute(&carried_cap, &mut host, 0).expect("execute");
    assert_eq!(outcome.returned, b"ok");
    assert_eq!(host.calls().len(), 2);
    assert!(
        host.calls()
            .iter()
            .all(|call| call.operation == "FILE_READ")
    );
    assert_eq!(outcome.root_used.get(&0), Some(&2));

    // A carried capability cannot be used after the iteration moved it.
    let reuse = proto_read(
        vec![
            read_grant("data/", 4, 0, DELEGATION_ALLOWED),
            read_grant("data/a", 2, 0, DELEGATION_ALLOWED),
        ],
        vec![Function {
            name: "run".into(),
            params: vec![Type::U64],
            returns: vec![Type::Bytes],
            effects: EffectSet::FS_READ,
            body: vec![
                Stmt::CapRef { dst: 1, grant: 0 },
                carried_loop(
                    2,
                    vec![carry(1, 2, 3)],
                    vec![
                        Stmt::CapDerive {
                            dst: 4,
                            parent: 2,
                            grant: 1,
                        },
                        cont(&[2]),
                    ],
                ),
                cbytes(5, b"ok"),
                Stmt::Return { values: vec![5] },
            ],
        }],
    );
    assert_eq!(codes(&reuse, &read_policy), vec!["CAP_USE_AFTER_MOVE"]);

    // `continue` can only move values owned by the iteration; a frozen entry
    // capability cannot be smuggled out through the loop result.
    let smuggle = proto_read(
        vec![read_grant("data/", 4, 0, 0), read_grant("data/a", 2, 0, 0)],
        vec![Function {
            name: "run".into(),
            params: vec![Type::U64],
            returns: vec![Type::Bytes],
            effects: EffectSet::FS_READ,
            body: vec![
                Stmt::CapRef { dst: 1, grant: 0 },
                Stmt::CapRef { dst: 2, grant: 1 },
                carried_loop(2, vec![carry(1, 3, 4)], vec![cont(&[2])]),
                cbytes(5, b"ok"),
                Stmt::Return { values: vec![5] },
            ],
        }],
    );
    assert_eq!(codes(&smuggle, &read_policy), vec!["CAP_MOVED_IN_LOOP"]);

    // `continue` placement, presence, arity and carried value types.
    let outside = proto(
        Vec::new(),
        vec![run_fn(vec![
            cbytes(1, b"x"),
            cont(&[1]),
            Stmt::Return { values: vec![1] },
        ])],
    );
    assert_eq!(codes(&outside, &empty_policy), vec!["CONTINUE_MISPLACED"]);

    let missing = proto(
        Vec::new(),
        vec![run_fn(vec![
            Stmt::Const {
                dst: 1,
                value: Constant::U64(0),
            },
            carried_loop(
                2,
                vec![carry(1, 2, 3)],
                vec![Stmt::Const {
                    dst: 4,
                    value: Constant::U64(1),
                }],
            ),
            cbytes(5, b"ok"),
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert_eq!(codes(&missing, &empty_policy), vec!["CONTINUE_REQUIRED"]);

    let in_branch = proto(
        Vec::new(),
        vec![run_fn(vec![
            Stmt::Const {
                dst: 1,
                value: Constant::U64(0),
            },
            cbool(2, true),
            carried_loop(
                1,
                vec![carry(1, 3, 4)],
                vec![if_stmt(2, vec![cont(&[3])], Vec::new()), cont(&[3])],
            ),
            cbytes(5, b"ok"),
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert_eq!(codes(&in_branch, &empty_policy), vec!["CONTINUE_MISPLACED"]);

    let arity = proto(
        Vec::new(),
        vec![run_fn(vec![
            Stmt::Const {
                dst: 1,
                value: Constant::U64(0),
            },
            carried_loop(2, vec![carry(1, 2, 3)], vec![cont(&[2, 2])]),
            cbytes(4, b"ok"),
            Stmt::Return { values: vec![4] },
        ])],
    );
    assert_eq!(codes(&arity, &empty_policy), vec!["CONTINUE_ARITY"]);

    let wrong_type = proto(
        Vec::new(),
        vec![run_fn(vec![
            Stmt::Const {
                dst: 1,
                value: Constant::U64(0),
            },
            carried_loop(2, vec![carry(1, 2, 3)], vec![cbytes(4, b"x"), cont(&[4])]),
            cbytes(5, b"ok"),
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert_eq!(codes(&wrong_type, &empty_policy), vec!["TYPE_MISMATCH"]);
}

#[test]
fn if_results_join_values_and_nested_carried_capabilities() {
    let empty_policy = policy(&[]);
    let read_policy = policy(&["FILE_READ"]);
    let both_policy = policy(&["FILE_READ", "FILE_WRITE"]);

    // Plain join: the selected branch's final `yield` becomes the result.
    let mut join = proto(
        Vec::new(),
        vec![run_fn(vec![
            cbool(1, true),
            if_results(
                1,
                vec![4],
                vec![cbytes(2, b"then"), yield_vals(&[2])],
                vec![cbytes(3, b"else"), yield_vals(&[3])],
            ),
            Stmt::Return { values: vec![4] },
        ])],
    );
    assert!(verify(&join, &empty_policy).is_empty());
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&join, &mut host, 0).expect("execute").returned,
        b"then"
    );
    join.functions[0].body[0] = cbool(1, false);
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&join, &mut host, 0).expect("execute").returned,
        b"else"
    );

    // Capability join: the result's static bound is the union of both branch
    // bounds, while each run invokes the selected branch's concrete leaf.
    let both = EffectSet::FS_READ.union(EffectSet::FS_WRITE);
    let union_module = PrototypeModule {
        imports: Vec::new(),
        exports: Vec::new(),
        grants: vec![
            read_grant("data/", 4, 0, 0),
            grant("FILE_WRITE", "repo/data", "data/", 2, 0, 0, "rev-fs"),
        ],
        declared_effects: both,
        functions: vec![Function {
            name: "run".into(),
            params: vec![Type::U64],
            returns: vec![Type::Bytes],
            effects: both,
            body: vec![
                cbool(1, true),
                Stmt::CapRef { dst: 2, grant: 0 },
                Stmt::CapRef { dst: 3, grant: 1 },
                if_results(1, vec![4], vec![yield_vals(&[2])], vec![yield_vals(&[3])]),
                cbytes(5, b"data"),
                Stmt::CapCall {
                    dst: 6,
                    cap: 4,
                    arg: 5,
                },
                Stmt::Return { values: vec![6] },
            ],
        }],
    };
    assert!(verify(&union_module, &both_policy).is_empty());
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&union_module, &mut host, 0)
            .expect("execute")
            .returned,
        b"data"
    );
    assert_eq!(host.calls()[0].operation, "FILE_READ");
    let mut write_selected = union_module.clone();
    write_selected.functions[0].body[0] = cbool(1, false);
    let mut host = RecordingHost::new();
    let outcome = execute(&write_selected, &mut host, 0).expect("execute");
    assert_eq!(outcome.returned, b"data");
    assert_eq!(host.calls()[0].operation, "FILE_WRITE");

    // The joined bound is the upper bound: a function declaring only FS_READ
    // cannot call through a result that may be FS_WRITE.
    let mut narrow = union_module.clone();
    narrow.functions[0].effects = EffectSet::FS_READ;
    assert_eq!(codes(&narrow, &both_policy), vec!["CAP_EFFECT_MISSING"]);

    // A yield inside an `if` without declared results is misplaced.
    let stray = proto(
        Vec::new(),
        vec![run_fn(vec![
            cbool(1, true),
            cbytes(2, b"x"),
            if_stmt(1, vec![yield_vals(&[2])], Vec::new()),
            Stmt::Return { values: vec![2] },
        ])],
    );
    assert_eq!(codes(&stray, &empty_policy), vec!["YIELD_MISPLACED"]);

    // Nested carried loops: the outer loop carries a capability, each outer
    // iteration derives a child, the inner loop carries and borrows the
    // child, and the inner result feeds the outer continue. Every call is
    // charged to the original lineage root pool.
    let nested = proto_read(
        vec![
            read_grant("data/", 6, 0, DELEGATION_ALLOWED),
            read_grant("data/a", 4, 0, DELEGATION_ALLOWED),
        ],
        vec![Function {
            name: "run".into(),
            params: vec![Type::U64],
            returns: vec![Type::Bytes],
            effects: EffectSet::FS_READ,
            body: vec![
                Stmt::CapRef { dst: 1, grant: 0 },
                carried_loop(
                    2,
                    vec![carry(1, 2, 3)],
                    vec![
                        Stmt::CapDerive {
                            dst: 4,
                            parent: 2,
                            grant: 1,
                        },
                        carried_loop(
                            2,
                            vec![carry(4, 5, 6)],
                            vec![
                                cbytes(8, b"q"),
                                Stmt::CapCall {
                                    dst: 9,
                                    cap: 5,
                                    arg: 8,
                                },
                                cont(&[5]),
                            ],
                        ),
                        cont(&[6]),
                    ],
                ),
                cbytes(7, b"q"),
                Stmt::CapCall {
                    dst: 10,
                    cap: 3,
                    arg: 7,
                },
                Stmt::Return { values: vec![10] },
            ],
        }],
    );
    let diagnostics = verify(&nested, &read_policy);
    assert!(diagnostics.is_empty(), "{diagnostics:?}");
    let mut host = RecordingHost::new();
    let outcome = execute(&nested, &mut host, 0).expect("execute");
    assert_eq!(outcome.returned, b"q");
    assert_eq!(host.calls().len(), 5);
    assert!(
        host.calls()
            .iter()
            .all(|call| call.operation == "FILE_READ")
    );
    assert_eq!(outcome.root_used.get(&0).copied(), Some(5));
}

#[test]
fn break_exits_loops_early_with_carried_results() {
    let emit_policy = policy(&["OUTPUT_EMIT"]);

    // Plain loop: the break exits after the first call, so a quota-1 grant
    // suffices even though the static loop bound is eight.
    let plain = proto(
        vec![emit_grant(1, 0, 0, "")],
        vec![run_fn(vec![
            cbool(1, true),
            Stmt::CapRef { dst: 2, grant: 0 },
            cbytes(3, b"once"),
            loop_stmt(
                8,
                vec![
                    Stmt::CapCall {
                        dst: 4,
                        cap: 2,
                        arg: 3,
                    },
                    if_stmt(1, vec![brk(&[])], Vec::new()),
                ],
            ),
            cbytes(5, b"ok"),
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert!(verify(&plain, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    let outcome = execute(&plain, &mut host, 0).expect("execute");
    assert_eq!(outcome.returned, b"ok");
    assert_eq!(host.calls().len(), 1);
    assert_eq!(outcome.root_used.get(&0).copied(), Some(1));

    // Carried loop: the bool state starts false, the first iteration calls
    // and continues true, the second breaks with the carried capability. The
    // break value becomes the loop result and is borrowed again after the
    // loop; both calls share the root pool.
    let carried = proto(
        vec![emit_grant(2, 0, 0, "")],
        vec![run_fn(vec![
            cbool(1, false),
            Stmt::CapRef { dst: 2, grant: 0 },
            cbytes(3, b"tick"),
            carried_loop(
                8,
                vec![carry(1, 4, 5), carry(2, 6, 7)],
                vec![
                    if_stmt(4, vec![brk(&[4, 6])], Vec::new()),
                    Stmt::CapCall {
                        dst: 8,
                        cap: 6,
                        arg: 3,
                    },
                    cbool(9, true),
                    cont(&[9, 6]),
                ],
            ),
            Stmt::CapCall {
                dst: 10,
                cap: 7,
                arg: 3,
            },
            Stmt::Return { values: vec![10] },
        ])],
    );
    assert!(verify(&carried, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    let outcome = execute(&carried, &mut host, 0).expect("execute");
    assert_eq!(host.calls().len(), 2);
    assert!(host.calls().iter().all(|call| call.argument == b"tick"));
    assert_eq!(outcome.root_used.get(&0).copied(), Some(2));

    // Zero iterations: the initial carried value becomes the result even
    // though the body ends in break.
    let zero = proto(
        vec![emit_grant(1, 0, 0, "")],
        vec![run_fn(vec![
            Stmt::CapRef { dst: 1, grant: 0 },
            cbytes(2, b"z"),
            carried_loop(0, vec![carry(1, 3, 4)], vec![brk(&[3])]),
            Stmt::CapCall {
                dst: 5,
                cap: 4,
                arg: 2,
            },
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert!(verify(&zero, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    let outcome = execute(&zero, &mut host, 0).expect("execute");
    assert_eq!(host.calls().len(), 1);
    assert_eq!(outcome.root_used.get(&0).copied(), Some(1));

    // A break branch diverges from an `if` with result bindings: the yielding
    // branch supplies the result, the loop keeps its static count, and the
    // yielded capability is carried to the next iteration.
    let mixed = proto(
        vec![emit_grant(2, 0, 0, "")],
        vec![run_fn(vec![
            cbool(1, false),
            Stmt::CapRef { dst: 2, grant: 0 },
            carried_loop(
                2,
                vec![carry(2, 4, 5)],
                vec![
                    if_results(1, vec![6], vec![brk(&[4])], vec![yield_vals(&[4])]),
                    cont(&[6]),
                ],
            ),
            cbytes(7, b"x"),
            Stmt::CapCall {
                dst: 8,
                cap: 5,
                arg: 7,
            },
            Stmt::Return { values: vec![8] },
        ])],
    );
    assert!(verify(&mixed, &emit_policy).is_empty());
    let mut host = RecordingHost::new();
    let outcome = execute(&mixed, &mut host, 0).expect("execute");
    assert_eq!(host.calls().len(), 1);
    assert_eq!(outcome.root_used.get(&0).copied(), Some(1));

    // Break values obey the same carried-bound, move and placement rules as
    // continue, and must terminate their block.
    let stray = proto(
        Vec::new(),
        vec![run_fn(vec![
            cbytes(1, b"x"),
            brk(&[1]),
            Stmt::Return { values: vec![1] },
        ])],
    );
    assert_eq!(codes(&stray, &policy(&[])), vec!["BREAK_MISPLACED"]);
    let after = proto(
        Vec::new(),
        vec![run_fn(vec![
            cbytes(1, b"x"),
            loop_stmt(2, vec![brk(&[]), cbytes(2, b"y")]),
            cbytes(3, b"ok"),
            Stmt::Return { values: vec![3] },
        ])],
    );
    assert_eq!(codes(&after, &policy(&[])), vec!["STATEMENT_AFTER_BREAK"]);
}

#[test]
fn early_return_from_loops_and_carried_bound_monotonicity() {
    let plain = proto(
        Vec::new(),
        vec![run_fn(vec![
            loop_stmt(
                3,
                vec![cbytes(1, b"found"), Stmt::Return { values: vec![1] }],
            ),
            cbytes(2, b"ok"),
            Stmt::Return { values: vec![2] },
        ])],
    );
    assert!(verify(&plain, &policy(&[])).is_empty());
    let outcome = execute(&plain, &mut RecordingHost::new(), 7).expect("execute plain");
    assert_eq!(outcome.returned, b"found");

    let nested = proto(
        Vec::new(),
        vec![run_fn(vec![
            cbool(1, true),
            carried_loop(
                3,
                vec![carry(1, 2, 3)],
                vec![
                    if_stmt(
                        2,
                        vec![cbytes(4, b"hit"), Stmt::Return { values: vec![4] }],
                        vec![],
                    ),
                    cont(&[2]),
                ],
            ),
            cbytes(5, b"ok"),
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert!(verify(&nested, &policy(&[])).is_empty());
    let outcome = execute(&nested, &mut RecordingHost::new(), 7).expect("execute nested");
    assert_eq!(outcome.returned, b"hit");

    let freeze = proto(
        vec![emit_grant(0, 0, 0, "")],
        vec![
            run_fn(vec![
                Stmt::CapRef { dst: 1, grant: 0 },
                Stmt::Call {
                    dsts: vec![2],
                    function: 1,
                    args: vec![1],
                },
                Stmt::Drop { value: 2 },
                cbytes(3, b"ok"),
                Stmt::Return { values: vec![3] },
            ]),
            Function {
                name: "leak".into(),
                params: vec![Type::Cap(EffectSet::PURE)],
                returns: vec![Type::Cap(EffectSet::PURE)],
                effects: EffectSet::PURE,
                body: vec![
                    loop_stmt(1, vec![Stmt::Return { values: vec![0] }]),
                    Stmt::Return { values: vec![0] },
                ],
            },
        ],
    );
    assert_eq!(
        codes(&freeze, &policy(&["OUTPUT_EMIT"])),
        vec!["CAP_MOVED_IN_LOOP"]
    );

    let narrow = proto(
        vec![
            read_grant("repo/data", 0, 0, DELEGATION_ALLOWED),
            emit_grant(0, 0, 0, ""),
        ],
        vec![run_fn(vec![
            Stmt::CapRef { dst: 1, grant: 0 },
            carried_loop(
                2,
                vec![carry(1, 2, 3)],
                vec![Stmt::CapRef { dst: 4, grant: 1 }, cont(&[4])],
            ),
            Stmt::Drop { value: 3 },
            cbytes(5, b"ok"),
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert!(verify(&narrow, &policy(&["OUTPUT_EMIT", "FILE_READ"])).is_empty());
    let outcome = execute(&narrow, &mut RecordingHost::new(), 7).expect("execute narrow");
    assert_eq!(outcome.returned, b"ok");

    let widen = proto(
        vec![emit_grant(0, 0, 0, ""), read_grant("repo/data", 0, 0, 0)],
        vec![run_fn(vec![
            Stmt::CapRef { dst: 1, grant: 0 },
            carried_loop(
                2,
                vec![carry(1, 2, 3)],
                vec![Stmt::CapRef { dst: 4, grant: 1 }, cont(&[4])],
            ),
            Stmt::Drop { value: 3 },
            cbytes(5, b"ok"),
            Stmt::Return { values: vec![5] },
        ])],
    );
    assert_eq!(
        codes(&widen, &policy(&["OUTPUT_EMIT", "FILE_READ"])),
        vec!["CAP_EFFECT_BOUND"]
    );
}

#[test]
fn diagnostic_catalog_matches_campaigns_and_spec() {
    use lbm_capval::codes::{CATALOG_SCHEMA, Catalog, DIAGNOSTICS, DiagnosticSpec, Stage, catalog};

    let exported = catalog();
    assert_eq!(exported.schema, CATALOG_SCHEMA);
    assert_eq!(exported.status, REPORT_STATUS);
    assert_eq!(exported.draft, DRAFT_VERSION);
    assert_eq!(exported.code_count, DIAGNOSTICS.len());
    assert_eq!(exported.code_count, 66);
    let committed: Catalog = serde_json::from_str(
        &fs::read_to_string(repo_root().join("tests/capval/diagnostics.json"))
            .expect("read committed diagnostic catalog"),
    )
    .expect("parse committed diagnostic catalog");
    assert_eq!(committed, exported);

    let mut seen = std::collections::BTreeSet::new();
    for spec in DIAGNOSTICS {
        assert!(
            seen.insert(spec.code),
            "duplicate diagnostic code {}",
            spec.code
        );
        assert_ne!(spec.code, "OK", "OK is a report marker, not a diagnostic");
        assert!(!spec.stages.is_empty(), "{} has no stage", spec.code);
        assert!(
            spec.stages.windows(2).all(|pair| pair[0] < pair[1]),
            "{} stages are not in pipeline order",
            spec.code
        );
        assert!(!spec.summary.is_empty(), "{} has no summary", spec.code);
        let expected: Vec<String> = spec.stages.iter().map(|s| s.as_str().to_string()).collect();
        let entry = exported
            .codes
            .iter()
            .find(|entry| entry.code == spec.code)
            .unwrap_or_else(|| panic!("{} missing from export", spec.code));
        assert_eq!(entry.stages, expected);
        assert_eq!(entry.summary, spec.summary);
    }
    assert_eq!(exported.codes.len(), DIAGNOSTICS.len());

    let stage = |name: &str| match name {
        "verify" => Stage::Verify,
        "link" => Stage::Link,
        "run" => Stage::Run,
        "codec" => Stage::Codec,
        other => panic!("unknown report stage {other}"),
    };
    let expect = |code: &str, stage: Stage| {
        let spec = DiagnosticSpec::find(code).unwrap_or_else(|| panic!("code {code} is cataloged"));
        assert!(
            spec.reported_by(stage),
            "{code} is not cataloged for stage {}",
            stage.as_str()
        );
    };
    let load = |name: &str| -> serde_json::Value {
        serde_json::from_str(
            &fs::read_to_string(repo_root().join("tests/capval").join(name))
                .unwrap_or_else(|error| panic!("read {name}: {error}")),
        )
        .unwrap_or_else(|error| panic!("parse {name}: {error}"))
    };

    for name in ["report.json", "components.json"] {
        let report = load(name);
        for case in report["cases"].as_array().expect("cases array") {
            let code = case["code"].as_str().expect("case code");
            if code != "OK" {
                expect(code, stage(case["stage"].as_str().expect("case stage")));
            }
        }
        for check in report["codec_checks"].as_array().expect("codec checks") {
            let code = check["code"].as_str().expect("check code");
            assert_ne!(
                code, "OK",
                "{name} codec check {} succeeded",
                check["check"]
            );
            expect(code, Stage::Codec);
        }
    }

    let spec_doc =
        fs::read_to_string(repo_root().join("docs/specification/CAP-VALUES-0.2-DRAFT.md"))
            .expect("read draft specification");
    for spec in DIAGNOSTICS {
        assert!(
            spec_doc.contains(spec.code),
            "{} is missing from the draft specification",
            spec.code
        );
    }
    let section = spec_doc
        .split("## 7. Diagnostics")
        .nth(1)
        .expect("diagnostics section")
        .split("## 8.")
        .next()
        .expect("section end");
    for token in section.split('`').skip(1).step_by(2) {
        let is_code = token.len() >= 3
            && token
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if is_code {
            assert!(
                DiagnosticSpec::find(token).is_some(),
                "specification section 7 cites uncataloged code {token}"
            );
        }
    }
}
