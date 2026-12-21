//! 0.2 capability-values draft prototype: campaign snapshot, affine ownership,
//! effect bounds, static and runtime derivation rules, lifecycle/quota guards
//! and the prototype encoding.

use std::fs;
use std::path::PathBuf;

use lbm_capval::campaign::{REPORT_SCHEMA, REPORT_STATUS, demo_modules, run_campaign};
use lbm_capval::codec::{decode, encode, encode_header, proto_hash};
use lbm_capval::eval::{RecordingHost, execute};
use lbm_capval::ir::{Constant, Function, PrototypeModule, Stmt, Type};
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
    assert_eq!(fresh.total, 60);
    assert_eq!(fresh.accepted, 11);
    assert_eq!(fresh.rejected, 40);
    assert_eq!(fresh.runtime_rejected, 9);
    assert_eq!(fresh.codec_roundtrip, 11);
    assert_eq!(fresh.codec_rejected, 11);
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
    assert_eq!(case("return_inside_loop").code, "RETURN_IN_LOOP");
    assert_eq!(case("use_after_branch_move").code, "CAP_USE_AFTER_MOVE");
    assert_eq!(case("loop_bound_exceeds_limit").code, "LIMIT_EXCEEDED");
    assert_eq!(case("nesting_exceeds_limit").code, "LIMIT_EXCEEDED");

    for check in &fresh.codec_checks {
        if check.check == "loop_count_limit_exceeded" || check.check == "nesting_limit_exceeded" {
            assert_eq!(check.code, "LIMIT_EXCEEDED", "codec check {}", check.check);
        }
    }
    assert_eq!(
        fresh
            .codec_checks
            .iter()
            .filter(|check| check.code == "LIMIT_EXCEEDED")
            .count(),
        4,
        "import-count, string, loop-count and nesting limit checks"
    );

    for check in &fresh.codec_checks {
        assert_ne!(check.code, "UNEXPECTED_OK", "codec check {}", check.check);
    }
    assert_eq!(fresh.fixtures.len(), 11);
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
        hash, "2b3ef6ee94d28a376fe5383a50f83473d07a01e77acb0a01c6bbcc38e22da808",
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
        then_body,
        else_body,
    }
}

fn loop_stmt(count: u32, body: Vec<Stmt>) -> Stmt {
    Stmt::Loop { count, body }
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

    // Loop verifier rejections: moving an entry capability, returning from
    // inside a body, non-bool condition, escaping branch local, count limit.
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
        Vec::new(),
        vec![run_fn(vec![
            loop_stmt(1, vec![cbytes(1, b"x"), Stmt::Return { values: vec![1] }]),
            cbytes(2, b"ok"),
            Stmt::Return { values: vec![2] },
        ])],
    );
    assert_eq!(codes(&returned, &empty_policy), vec!["RETURN_IN_LOOP"]);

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
