//! 0.2 capability-values draft prototype: component linking, cross-module
//! capability passing, shared lineage-root pools and the component codec.

use std::fs;
use std::path::PathBuf;

use lbm_capval::campaign::REPORT_STATUS;
use lbm_capval::codec::{
    decode_component, encode, encode_component, encode_component_header, proto_hash,
};
use lbm_capval::component_campaign::{
    COMPONENT_REPORT_SCHEMA, ComponentReport, component_demo, run_component_campaign,
};
use lbm_capval::eval::{RecordingHost, execute, execute_component};
use lbm_capval::ir::{Constant, Function, Import, ImportSig, PrototypeModule, Stmt, Type};
use lbm_capval::link::{link, proto_hash_of};
use lbm_capval::verify::{Policy, verify, verify_with_imports};
use lbm_capval::{DELEGATION_ALLOWED, DRAFT_VERSION, MAX_COMPONENT_MODULES};
use lbm_core::{EffectSet, Hash256};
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

fn emit_policy() -> Policy {
    policy(&["OUTPUT_EMIT"])
}

fn read_policy() -> Policy {
    policy(&["FILE_READ"])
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

fn cref(dst: u32, grant: u32) -> Stmt {
    Stmt::CapRef { dst, grant }
}

fn ccall(dst: u32, cap: u32, arg: u32) -> Stmt {
    Stmt::CapCall { dst, cap, arg }
}

fn import_call(dsts: &[u32], import: u32, args: &[u32]) -> Stmt {
    Stmt::ImportCall {
        dsts: dsts.to_vec(),
        import,
        args: args.to_vec(),
    }
}

fn ret(values: &[u32]) -> Stmt {
    Stmt::Return {
        values: values.to_vec(),
    }
}

fn run_fn(body: Vec<Stmt>) -> Function {
    run_with(EffectSet::PURE, body)
}

fn run_with(effects: EffectSet, body: Vec<Stmt>) -> Function {
    Function {
        name: "run".into(),
        params: vec![Type::U64],
        returns: vec![Type::Bytes],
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
    imports: Vec<Import>,
    exports: Vec<u32>,
) -> PrototypeModule {
    PrototypeModule {
        grants,
        declared_effects,
        functions,
        imports,
        exports,
    }
}

fn sink_provider(entry: &[u8]) -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, entry), ret(&[1])]),
            helper(
                "sink",
                vec![cap(EffectSet::PURE), Type::Bytes],
                vec![Type::Bytes],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
        ],
        Vec::new(),
        vec![1],
    )
}

fn lease_provider(quota: u64) -> PrototypeModule {
    module(
        vec![emit_grant(quota, 0, 0, "")],
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, b"l"), ret(&[1])]),
            helper(
                "lease",
                vec![Type::Bytes],
                vec![cap(EffectSet::PURE), Type::Bytes],
                EffectSet::PURE,
                vec![cref(1, 0), ccall(2, 1, 0), ret(&[1, 2])],
            ),
        ],
        Vec::new(),
        vec![1],
    )
}

fn lease_consumer(lease_hash: Hash256) -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"L"),
            import_call(&[2, 3], 0, &[1]),
            ccall(4, 2, 1),
            ret(&[4]),
        ])],
        vec![Import {
            module: lease_hash,
            function: "lease".into(),
        }],
        Vec::new(),
    )
}

fn passthrough_consumer(sink_hash: Hash256) -> PrototypeModule {
    module(
        vec![emit_grant(3, 0, 0, "")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"hi"),
            cref(2, 0),
            import_call(&[3], 0, &[2, 1]),
            ret(&[3]),
        ])],
        vec![Import {
            module: sink_hash,
            function: "sink".into(),
        }],
        Vec::new(),
    )
}

fn expired_consumer(sink_hash: Hash256) -> PrototypeModule {
    module(
        vec![emit_grant(0, 100, 0, "")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"z"),
            cref(2, 0),
            import_call(&[3], 0, &[2, 1]),
            ret(&[3]),
        ])],
        vec![Import {
            module: sink_hash,
            function: "sink".into(),
        }],
        Vec::new(),
    )
}

fn narrow_provider(child_scope: &str) -> PrototypeModule {
    module(
        vec![read_grant(child_scope, 2, 0, 0)],
        EffectSet::FS_READ,
        vec![
            run_fn(vec![cbytes(1, b"n"), ret(&[1])]),
            helper(
                "narrow",
                vec![cap(EffectSet::FS_READ)],
                vec![Type::Bytes],
                EffectSet::FS_READ,
                vec![
                    Stmt::CapDerive {
                        dst: 1,
                        parent: 0,
                        grant: 0,
                    },
                    cbytes(2, b"x"),
                    ccall(3, 1, 2),
                    ret(&[3]),
                ],
            ),
        ],
        Vec::new(),
        vec![1],
    )
}

fn narrow_consumer(
    narrow_hash: Hash256,
    parent_policy: u8,
    parent_scope: &str,
    declared: EffectSet,
) -> PrototypeModule {
    module(
        vec![read_grant(parent_scope, 2, 0, parent_policy)],
        declared,
        vec![run_with(
            declared,
            vec![
                cbytes(1, b"req"),
                cref(2, 0),
                import_call(&[3], 0, &[2]),
                ret(&[3]),
            ],
        )],
        vec![Import {
            module: narrow_hash,
            function: "narrow".into(),
        }],
        Vec::new(),
    )
}

fn link_codes(
    root: &PrototypeModule,
    dependencies: &[PrototypeModule],
    policy: &Policy,
) -> Vec<&'static str> {
    match link(root, dependencies, policy) {
        Ok(_) => Vec::new(),
        Err(diagnostics) => diagnostics.into_iter().map(|error| error.code).collect(),
    }
}

#[test]
fn component_campaign_matches_committed_report() {
    let fresh = run_component_campaign();
    assert_eq!(fresh.schema, COMPONENT_REPORT_SCHEMA);
    assert_eq!(fresh.status, REPORT_STATUS);
    assert_eq!(fresh.draft, DRAFT_VERSION);
    assert_eq!(fresh.total, 21);
    assert_eq!(fresh.accepted, 4);
    assert_eq!(fresh.rejected, 12);
    assert_eq!(fresh.runtime_rejected, 5);
    assert_eq!(fresh.fixtures.len(), 4);
    assert_eq!(fresh.codec_checks.len(), 8);

    let case = |name: &str| {
        fresh
            .cases
            .iter()
            .find(|case| case.case == name)
            .unwrap_or_else(|| panic!("component case {name} present"))
            .clone()
    };
    for name in [
        "component_import_passthrough",
        "component_forwarded_cap_derived",
        "component_diamond_shared_pool",
        "component_provider_issued_capability",
    ] {
        assert_eq!(case(name).outcome, "accept", "accepted case {name}");
        assert_eq!(case(name).stage, "run");
    }
    for (name, code) in [
        (
            "component_root_pool_exhausted_across_modules",
            "CAPABILITY_DENIED",
        ),
        (
            "component_provider_issued_pool_exhausted",
            "CAPABILITY_DENIED",
        ),
        ("component_derive_widens_at_runtime", "CAP_DERIVE_WIDENS"),
        (
            "component_derive_requires_delegation",
            "CAP_DERIVE_REQUIRES_DELEGATION",
        ),
        ("component_imported_leaf_expired", "CAPABILITY_EXPIRED"),
    ] {
        assert_eq!(case(name).outcome, "runtime-reject", "case {name}");
        assert_eq!(case(name).code, code, "case {name}");
    }
    for (name, code) in [
        (
            "component_import_effect_not_declared",
            "CALL_EFFECT_NOT_DECLARED",
        ),
        ("component_import_cap_bound_mismatch", "CAP_EFFECT_BOUND"),
        ("component_import_argument_type_mismatch", "TYPE_MISMATCH"),
        (
            "component_import_result_arity_mismatch",
            "CALL_RETURN_ARITY",
        ),
        (
            "component_import_index_out_of_range",
            "INVALID_IMPORT_REFERENCE",
        ),
        ("component_import_moves_capability", "CAP_USE_AFTER_MOVE"),
        ("component_duplicate_function_name", "DUPLICATE_FUNCTION"),
        ("component_export_index_out_of_range", "INVALID_EXPORT"),
        ("component_dependency_fails_verification", "MISSING_RETURN"),
    ] {
        assert_eq!(case(name).outcome, "reject", "case {name}");
        assert_eq!(case(name).stage, "verify", "case {name}");
        assert_eq!(case(name).code, code, "case {name}");
    }
    for (name, code) in [
        (
            "component_import_module_pin_missing",
            "IMPORT_MODULE_MISSING",
        ),
        (
            "component_import_function_missing",
            "IMPORT_FUNCTION_MISSING",
        ),
        ("component_import_not_exported", "IMPORT_NOT_EXPORTED"),
    ] {
        assert_eq!(case(name).outcome, "reject", "case {name}");
        assert_eq!(case(name).stage, "link", "case {name}");
        assert_eq!(case(name).code, code, "case {name}");
    }

    let check = |name: &str| {
        fresh
            .codec_checks
            .iter()
            .find(|check| check.check == name)
            .unwrap_or_else(|| panic!("component codec check {name} present"))
            .code
            .clone()
    };
    assert_eq!(check("bad_magic"), "BAD_MAGIC");
    assert_eq!(check("unsupported_version"), "UNSUPPORTED_VERSION");
    assert_eq!(check("truncated"), "TRUNCATED");
    assert_eq!(check("trailing_bytes"), "TRAILING_BYTES");
    assert_eq!(check("root_hash_unknown"), "MALFORMED");
    assert_eq!(check("empty_component"), "MALFORMED");
    assert_eq!(check("module_count_limit_exceeded"), "LIMIT_EXCEEDED");
    assert_eq!(check("nested_module_bad_magic"), "BAD_MAGIC");
    for check in &fresh.codec_checks {
        assert_ne!(check.code, "UNEXPECTED_OK", "codec check {}", check.check);
    }
    for fixture in &fresh.fixtures {
        assert_eq!(fixture.proto_hash.len(), 64);
    }

    let text = fs::read_to_string(repo_root().join("tests/capval/components.json"))
        .expect("read committed component report");
    let committed: ComponentReport =
        serde_json::from_str(&text).expect("parse committed component report");
    assert_eq!(committed, fresh);
}

#[test]
fn cross_module_capability_flow_and_shared_root_pool() {
    // Flagship diamond: root -> relay -> base plus root -> base; both calls
    // borrow the same root grant and share its quota pool.
    let (root, dependencies, policy) = component_demo();
    let component = link(&root, &dependencies, &policy).expect("diamond links");
    assert_eq!(component.modules.len(), 3);
    assert_eq!(component.modules[0].hash, proto_hash_of(&root));
    assert_eq!(component.modules[1].hash, proto_hash_of(&dependencies[0]));
    assert_eq!(component.modules[2].hash, proto_hash_of(&dependencies[1]));
    assert_eq!(component.modules[0].imports.len(), 2);
    assert_eq!(component.modules[0].imports[0].target_module, 1);
    assert_eq!(component.modules[0].imports[0].target_function, 1);
    assert_eq!(component.modules[0].imports[1].target_module, 2);
    assert_eq!(component.modules[0].imports[1].target_function, 1);
    assert_eq!(component.modules[1].imports[0].target_module, 2);
    assert_eq!(component.import_target(0, 0), Some((1, 1)));
    assert_eq!(component.import_target(1, 0), Some((2, 1)));
    assert_eq!(component.import_target(2, 0), None);

    let bytes = encode_component(&component);
    assert_eq!(
        encode_component(&component),
        bytes,
        "component encoding is deterministic"
    );
    assert_eq!(
        proto_hash(&bytes).to_hex(),
        "72a95d0a42ddafe7199500fe5b82ac36af603f66be82e527a0c822eac81b0399",
        "flagship component hash is pinned"
    );
    assert_eq!(bytes.len(), 731);

    let mut host = RecordingHost::new();
    let outcome = execute_component(&component, &mut host, 7).expect("diamond runs");
    assert_eq!(outcome.returned, Vec::<u8>::new());
    assert_eq!(outcome.emitted, vec![b"d1".to_vec(), b"d2".to_vec()]);
    assert_eq!(outcome.root_used.get(&(0, 0)).copied(), Some(2));
    assert_eq!(outcome.root_used.len(), 1);
    assert_eq!(host.calls().len(), 2);
    assert_eq!(host.calls()[0].argument, b"d1".to_vec());
    assert_eq!(host.calls()[1].argument, b"d2".to_vec());

    // Provider-issued capability: the provider creates the handle from its own
    // grant, uses it once and returns it; the caller then borrows the same
    // handle across the module boundary, so the provider's pool is charged.
    let provider = lease_provider(2);
    let root = lease_consumer(proto_hash_of(&provider));
    let component = link(&root, &[provider], &emit_policy()).expect("lease links");
    assert_eq!(component.modules[0].imports[0].target_module, 1);
    let mut host = RecordingHost::new();
    let outcome = execute_component(&component, &mut host, 7).expect("lease runs");
    assert_eq!(outcome.emitted, vec![b"L".to_vec(), b"L".to_vec()]);
    assert_eq!(outcome.root_used.get(&(1, 0)).copied(), Some(2));
    assert_eq!(outcome.root_used.get(&(0, 0)), None);
    assert_eq!(host.calls().len(), 2);
}

#[test]
fn component_link_and_verify_reject_unsafe_graphs() {
    let sink = sink_provider(b"p");
    let consumer = passthrough_consumer(proto_hash_of(&sink));
    let emit = emit_policy();

    // A module with imports cannot be verified alone; with a resolved
    // signature from the pinned target it verifies.
    let alone: Vec<&str> = verify(&consumer, &emit).iter().map(|d| d.code).collect();
    assert!(alone.contains(&"IMPORT_NOT_RESOLVED"), "codes: {alone:?}");
    let sig = ImportSig {
        name: "sink".into(),
        params: vec![cap(EffectSet::PURE), Type::Bytes],
        returns: vec![Type::Bytes],
        effects: EffectSet::PURE,
    };
    assert_eq!(verify_with_imports(&consumer, &emit, &[sig]), Vec::new());

    // Pinned imports: absent module, pin mismatch, missing name, hidden name.
    assert_eq!(
        link_codes(&consumer, &[], &emit),
        vec!["IMPORT_MODULE_MISSING"]
    );
    let edited = sink_provider(b"q");
    assert_eq!(
        link_codes(&consumer, &[edited], &emit),
        vec!["IMPORT_MODULE_MISSING"]
    );
    let missing = module(
        Vec::new(),
        EffectSet::PURE,
        vec![run_fn(vec![cbytes(1, b"ok"), ret(&[1])])],
        vec![Import {
            module: proto_hash_of(&sink),
            function: "nope".into(),
        }],
        Vec::new(),
    );
    assert_eq!(
        link_codes(&missing, std::slice::from_ref(&sink), &emit),
        vec!["IMPORT_FUNCTION_MISSING"]
    );
    let hidden = module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, b"h"), ret(&[1])]),
            helper(
                "sink",
                vec![cap(EffectSet::PURE), Type::Bytes],
                vec![Type::Bytes],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
        ],
        Vec::new(),
        Vec::new(),
    );
    let hidden_consumer = passthrough_consumer(proto_hash_of(&hidden));
    assert_eq!(
        link_codes(&hidden_consumer, &[hidden], &emit),
        vec!["IMPORT_NOT_EXPORTED"]
    );

    // Duplicate names and out-of-range exports are rejected by the verifier.
    let duplicate = module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, b"d"), ret(&[1])]),
            helper(
                "sink",
                vec![cap(EffectSet::PURE), Type::Bytes],
                vec![Type::Bytes],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
            helper(
                "sink",
                vec![cap(EffectSet::PURE), Type::Bytes],
                vec![Type::Bytes],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
        ],
        Vec::new(),
        vec![1, 2],
    );
    let duplicate_consumer = passthrough_consumer(proto_hash_of(&duplicate));
    assert_eq!(
        link_codes(&duplicate_consumer, &[duplicate], &emit),
        vec!["DUPLICATE_FUNCTION"]
    );
    let bad_export = module(
        Vec::new(),
        EffectSet::PURE,
        vec![run_fn(vec![cbytes(1, b"ok"), ret(&[1])])],
        Vec::new(),
        vec![7],
    );
    assert_eq!(link_codes(&bad_export, &[], &emit), vec!["INVALID_EXPORT"]);

    // Imported-call diagnostics: undeclared effects and capability bound.
    let narrow = narrow_provider("repo/data/sub");
    let undeclared = narrow_consumer(
        proto_hash_of(&narrow),
        DELEGATION_ALLOWED,
        "repo/data",
        EffectSet::PURE,
    );
    assert_eq!(
        link_codes(&undeclared, std::slice::from_ref(&narrow), &read_policy()),
        vec!["CALL_EFFECT_NOT_DECLARED"]
    );
    let read_into_sink = module(
        vec![read_grant("repo/data", 0, 0, 0)],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"r"),
            cref(2, 0),
            import_call(&[3], 0, &[2, 1]),
            ret(&[3]),
        ])],
        vec![Import {
            module: proto_hash_of(&sink),
            function: "sink".into(),
        }],
        Vec::new(),
    );
    assert_eq!(
        link_codes(&read_into_sink, std::slice::from_ref(&sink), &read_policy()),
        vec!["CAP_EFFECT_BOUND"]
    );

    // Import index range and affine move on import arguments.
    let bad_index = module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"hi"),
            cref(2, 0),
            import_call(&[3], 1, &[2, 1]),
            ret(&[1]),
        ])],
        vec![Import {
            module: proto_hash_of(&sink),
            function: "sink".into(),
        }],
        Vec::new(),
    );
    assert_eq!(
        link_codes(&bad_index, std::slice::from_ref(&sink), &emit),
        vec!["INVALID_IMPORT_REFERENCE"]
    );
    let reused = module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"hi"),
            cref(2, 0),
            import_call(&[3], 0, &[2, 1]),
            import_call(&[4], 0, &[2, 1]),
            ret(&[3]),
        ])],
        vec![Import {
            module: proto_hash_of(&sink),
            function: "sink".into(),
        }],
        Vec::new(),
    );
    assert_eq!(
        link_codes(&reused, std::slice::from_ref(&sink), &emit),
        vec!["CAP_USE_AFTER_MOVE"]
    );

    // The single-module interpreter entry refuses modules that declare imports.
    let mut host = RecordingHost::new();
    assert_eq!(
        execute(&consumer, &mut host, 7)
            .expect_err("imports refuse")
            .code,
        "IMPORT_NOT_RESOLVED"
    );
    assert!(host.calls().is_empty());
}

#[test]
fn component_codec_roundtrip_and_corruption() {
    let (root, dependencies, policy) = component_demo();
    let component = link(&root, &dependencies, &policy).expect("diamond links");
    let bytes = encode_component(&component);
    assert_eq!(decode_component(&bytes).expect("decodes"), component);
    assert_eq!(
        encode_component(&decode_component(&bytes).expect("decodes")),
        bytes
    );

    // A module encoding is not a component encoding.
    assert_eq!(
        decode_component(&encode(&root)).unwrap_err().code,
        "BAD_MAGIC"
    );
    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert_eq!(decode_component(&bad_magic).unwrap_err().code, "BAD_MAGIC");
    let mut bad_version = bytes.clone();
    bad_version[8] = 1;
    assert_eq!(
        decode_component(&bad_version).unwrap_err().code,
        "UNSUPPORTED_VERSION"
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        decode_component(&trailing).unwrap_err().code,
        "TRAILING_BYTES"
    );
    assert_eq!(
        decode_component(&bytes[..bytes.len() - 3])
            .unwrap_err()
            .code,
        "TRUNCATED"
    );
    let mut wrong_root = bytes.clone();
    wrong_root[16] ^= 0xFF;
    assert_eq!(decode_component(&wrong_root).unwrap_err().code, "MALFORMED");
    let mut nested_magic = bytes.clone();
    nested_magic[56] = b'X';
    assert_eq!(
        decode_component(&nested_magic).unwrap_err().code,
        "BAD_MAGIC"
    );

    let mut empty = encode_component_header();
    empty.extend_from_slice(&[0u8; 32]);
    empty.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(decode_component(&empty).unwrap_err().code, "MALFORMED");
    let mut too_many = encode_component_header();
    too_many.extend_from_slice(&[0u8; 32]);
    too_many.extend_from_slice(&((MAX_COMPONENT_MODULES as u32) + 1).to_le_bytes());
    assert_eq!(
        decode_component(&too_many).unwrap_err().code,
        "LIMIT_EXCEEDED"
    );

    // Module sections listed out of canonical link order are rejected even
    // though every module decodes and the import graph resolves.
    let mut pos = 16 + 32;
    let count = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("count")) as usize;
    pos += 4;
    let mut sections: Vec<&[u8]> = Vec::with_capacity(count);
    for _ in 0..count {
        let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().expect("len")) as usize;
        pos += 4;
        sections.push(&bytes[pos..pos + len]);
        pos += len;
    }
    assert_eq!(pos, bytes.len());
    assert_eq!(sections.len(), 3);
    let mut swapped = encode_component_header();
    swapped.extend_from_slice(&bytes[16..48]);
    swapped.extend_from_slice(&(count as u32).to_le_bytes());
    for section in [sections[0], sections[2], sections[1]] {
        swapped.extend_from_slice(&(section.len() as u32).to_le_bytes());
        swapped.extend_from_slice(section);
    }
    assert_eq!(decode_component(&swapped).unwrap_err().code, "MALFORMED");

    // Hash256 pins survive the round trip through the encoding.
    let decoded = decode_component(&bytes).expect("decodes");
    assert_eq!(
        decoded.modules[0].module.imports[0].module,
        decoded.modules[1].hash
    );
}

#[test]
fn component_runtime_fail_closed_across_modules() {
    // Provider pool exhaustion seen from the caller's second borrow.
    let provider = lease_provider(1);
    let root = lease_consumer(proto_hash_of(&provider));
    let component = link(&root, &[provider], &emit_policy()).expect("lease links");
    let mut host = RecordingHost::new();
    assert_eq!(
        execute_component(&component, &mut host, 7)
            .expect_err("provider pool is shared")
            .code,
        "CAPABILITY_DENIED"
    );
    assert_eq!(host.calls().len(), 1);

    // The imported call re-checks the caller's leaf grant: expiry fails
    // closed when the clock is past expiry or when the host has no clock.
    let sink = sink_provider(b"p");
    let root = expired_consumer(proto_hash_of(&sink));
    let component = link(&root, &[sink], &emit_policy()).expect("expiry component links");
    for now in [None, Some(100), Some(200)] {
        let mut host = RecordingHost::new().with_now(now);
        assert_eq!(
            execute_component(&component, &mut host, 7)
                .expect_err("expired leaf grant")
                .code,
            "CAPABILITY_EXPIRED",
            "clock {now:?}"
        );
        assert!(host.calls().is_empty());
    }
    let mut host = RecordingHost::new().with_now(Some(50));
    assert!(execute_component(&component, &mut host, 7).is_ok());
    assert_eq!(host.calls().len(), 1);

    // Runtime derivation guards apply to the concrete parent grant, which for
    // a forwarded capability lives in the caller's module.
    let narrow = narrow_provider("repo/data/sub");
    let no_bit = narrow_consumer(proto_hash_of(&narrow), 0, "repo/data", EffectSet::FS_READ);
    let component = link(&no_bit, std::slice::from_ref(&narrow), &read_policy())
        .expect("no-bit component links");
    let mut host = RecordingHost::new();
    assert_eq!(
        execute_component(&component, &mut host, 7)
            .expect_err("delegation bit gate")
            .code,
        "CAP_DERIVE_REQUIRES_DELEGATION"
    );
    assert!(host.calls().is_empty());

    let widening = narrow_provider("repo/secret");
    let widens = narrow_consumer(
        proto_hash_of(&widening),
        DELEGATION_ALLOWED,
        "repo/data",
        EffectSet::FS_READ,
    );
    let component = link(&widens, std::slice::from_ref(&widening), &read_policy())
        .expect("widening component links");
    let mut host = RecordingHost::new();
    assert_eq!(
        execute_component(&component, &mut host, 7)
            .expect_err("runtime widening guard")
            .code,
        "CAP_DERIVE_WIDENS"
    );
    assert!(host.calls().is_empty());
}
