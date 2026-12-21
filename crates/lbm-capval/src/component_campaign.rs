//! Deterministic component campaign for the 0.2 capability-values draft.
//!
//! The campaign links 21 small components built from two-to-three-module
//! graphs: 4 that link, verify and execute (including capability values passed
//! into imported functions, attenuated in the provider and issued by a
//! provider back to the caller), 5 that link and verify but fail closed at run
//! time (pool exhaustion across modules, runtime derivation guards, expired
//! imported leaf grant), 9 that fail module verification with import
//! diagnostics and 3 that fail at link time (missing pinned module, missing
//! function, non-exported function).
//!
//! Accepted components are encoded canonically (`LBM02LNK` container around
//! canonical module encodings) and pinned in the report; 8 corrupted component
//! encodings are exercised against the decoder. `tests/capval/components.json`
//! is the committed snapshot checked by the suite and CI.

use lbm_core::{EffectSet, Hash256};
use lbm_hash::sha256;
use lbm_ir::CapabilityGrant;
use serde::{Deserialize, Serialize};

use crate::campaign::{Case, CodecCheck, Fixture, REPORT_STATUS};
use crate::codec::{decode_component, encode_component, encode_component_header};
use crate::codes::*;
use crate::eval::{RecordingHost, execute_component};
use crate::ir::{Constant, Function, Import, PrototypeModule, Stmt, Type, ValueId};
use crate::link::{link, proto_hash_of};
use crate::verify::Policy;
use crate::{DELEGATION_ALLOWED, DRAFT_VERSION, MAX_COMPONENT_MODULES};

/// Schema identifier of the committed component campaign report.
pub const COMPONENT_REPORT_SCHEMA: &str = "lbm-capval-components/1";

/// Committed component campaign report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentReport {
    /// Always [`COMPONENT_REPORT_SCHEMA`].
    pub schema: String,
    /// Always [`REPORT_STATUS`].
    pub status: String,
    /// Draft version string.
    pub draft: String,
    /// Total number of component cases.
    pub total: usize,
    /// Components that linked, verified and executed successfully.
    pub accepted: usize,
    /// Components rejected at link or module-verification time.
    pub rejected: usize,
    /// Components that linked and verified but were rejected at run time.
    pub runtime_rejected: usize,
    /// Component case results, in fixed order.
    pub cases: Vec<Case>,
    /// Encoding fingerprints of accepted components.
    pub fixtures: Vec<Fixture>,
    /// Corrupted component encodings rejected by the decoder.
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

fn read_grant(
    scope: &str,
    quota: u64,
    expiry: u64,
    policy: u8,
    revocation: &str,
) -> CapabilityGrant {
    grant(
        "FILE_READ",
        "repo/data",
        scope,
        quota,
        expiry,
        policy,
        revocation,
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

fn import_call(dsts: &[ValueId], import: u32, args: &[ValueId]) -> Stmt {
    Stmt::ImportCall {
        dsts: dsts.to_vec(),
        import,
        args: args.to_vec(),
    }
}

fn ret(values: &[ValueId]) -> Stmt {
    Stmt::Return {
        values: values.to_vec(),
    }
}

fn run_fn(body: Vec<Stmt>) -> Function {
    Function {
        name: "run".into(),
        params: vec![T_U64],
        returns: vec![T_BYTES],
        effects: EffectSet::PURE,
        body,
    }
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

fn hash_of(module: &PrototypeModule) -> Hash256 {
    proto_hash_of(module)
}

// ---------------------------------------------------------------------------
// Providers
// ---------------------------------------------------------------------------

/// Provider `sink`: borrows a caller-supplied `cap<PURE>` and returns the
/// host's opaque bytes. No grants of its own.
fn provider_sink(entry: &[u8]) -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, entry), ret(&[1])]),
            helper(
                "sink",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
        ],
        Vec::new(),
        vec![1],
    )
}

/// Provider `narrow`: derives its own narrower grant from a forwarded
/// capability (runtime-checked against the caller's concrete grant) and calls
/// through the derived handle.
fn provider_narrow(child_scope: &str) -> PrototypeModule {
    module(
        vec![read_grant(child_scope, 2, 0, 0, "rev-fs")],
        EffectSet::FS_READ,
        vec![
            run_fn(vec![cbytes(1, b"n"), ret(&[1])]),
            helper(
                "narrow",
                vec![cap(EffectSet::FS_READ)],
                vec![T_BYTES],
                EffectSet::FS_READ,
                vec![derive(1, 0, 0), cbytes(2, b"x"), ccall(3, 1, 2), ret(&[3])],
            ),
        ],
        Vec::new(),
        vec![1],
    )
}

/// Provider `lease`: creates an emit handle from its own grant, uses it once
/// and returns it to the caller together with the call result.
fn provider_lease(quota: u64) -> PrototypeModule {
    module(
        vec![emit_grant(quota, 0, 0, "")],
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, b"l"), ret(&[1])]),
            helper(
                "lease",
                vec![T_BYTES],
                vec![cap(EffectSet::PURE), T_BYTES],
                EffectSet::PURE,
                vec![cref(1, 0), ccall(2, 1, 0), ret(&[1, 2])],
            ),
        ],
        Vec::new(),
        vec![1],
    )
}

/// Base module of the diamond graph: `g` simply borrows its capability.
fn provider_base() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, b"b"), ret(&[1])]),
            helper(
                "g",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
        ],
        Vec::new(),
        vec![1],
    )
}

/// Middle module of the diamond: `f` forwards its capability value to the
/// base module's imported `g`.
fn provider_relay(base_hash: Hash256) -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, b"r"), ret(&[1])]),
            helper(
                "f",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![import_call(&[2], 0, &[0, 1]), ret(&[2])],
            ),
        ],
        vec![Import {
            module: base_hash,
            function: "g".into(),
        }],
        vec![1],
    )
}

// ---------------------------------------------------------------------------
// Consumers (root modules)
// ---------------------------------------------------------------------------

fn consumer_passthrough(sink_hash: Hash256) -> PrototypeModule {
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

fn consumer_narrow(
    narrow_hash: Hash256,
    parent_policy: u8,
    parent_scope: &str,
    parent_quota: u64,
    parent_expiry: u64,
) -> PrototypeModule {
    module(
        vec![read_grant(
            parent_scope,
            parent_quota,
            parent_expiry,
            parent_policy,
            "rev-fs",
        )],
        EffectSet::FS_READ,
        vec![run_with(
            EffectSet::FS_READ,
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

/// Consumer that forwards a capability to a module declaring `FS_READ`
/// effects but keeps `PURE` effects itself.
fn consumer_narrow_undeclared(narrow_hash: Hash256) -> PrototypeModule {
    module(
        vec![read_grant("repo/data", 2, 0, DELEGATION_ALLOWED, "rev-fs")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"req"),
            cref(2, 0),
            import_call(&[3], 0, &[2]),
            ret(&[3]),
        ])],
        vec![Import {
            module: narrow_hash,
            function: "narrow".into(),
        }],
        Vec::new(),
    )
}

/// Consumer passing a `FILE_READ` capability where `sink` expects `cap<PURE>`.
fn consumer_read_into_sink(sink_hash: Hash256) -> PrototypeModule {
    module(
        vec![read_grant("repo/data", 0, 0, 0, "rev-fs")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"r"),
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

fn consumer_bad_arg_type(sink_hash: Hash256) -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"hi"),
            cref(2, 0),
            cu64(3, 5),
            import_call(&[4], 0, &[2, 3]),
            ret(&[4]),
        ])],
        vec![Import {
            module: sink_hash,
            function: "sink".into(),
        }],
        Vec::new(),
    )
}

fn consumer_result_arity(sink_hash: Hash256) -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"hi"),
            cref(2, 0),
            import_call(&[3, 4], 0, &[2, 1]),
            ret(&[3]),
        ])],
        vec![Import {
            module: sink_hash,
            function: "sink".into(),
        }],
        Vec::new(),
    )
}

fn consumer_bad_import_index(sink_hash: Hash256) -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"hi"),
            cref(2, 0),
            import_call(&[3], 1, &[2, 1]),
            ret(&[1]),
        ])],
        vec![Import {
            module: sink_hash,
            function: "sink".into(),
        }],
        Vec::new(),
    )
}

fn consumer_reuses_moved_cap(sink_hash: Hash256) -> PrototypeModule {
    module(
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
            module: sink_hash,
            function: "sink".into(),
        }],
        Vec::new(),
    )
}

fn consumer_missing_function(sink_hash: Hash256) -> PrototypeModule {
    module(
        vec![emit_grant(0, 0, 0, "")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"hi"),
            cref(2, 0),
            import_call(&[3], 0, &[2, 1]),
            ret(&[3]),
        ])],
        vec![Import {
            module: sink_hash,
            function: "missing".into(),
        }],
        Vec::new(),
    )
}

fn consumer_bad_export() -> PrototypeModule {
    module(
        Vec::new(),
        EffectSet::PURE,
        vec![run_fn(vec![cbytes(1, b"ok"), ret(&[1])])],
        Vec::new(),
        vec![7],
    )
}

fn consumer_expired_emit(sink_hash: Hash256) -> PrototypeModule {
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

/// Diamond root: imports the relay's `f` and the base's `g` directly, calling
/// each with its own handle to the same emit grant.
fn consumer_diamond(emit_quota: u64, relay_hash: Hash256, base_hash: Hash256) -> PrototypeModule {
    module(
        vec![emit_grant(emit_quota, 0, 0, "")],
        EffectSet::PURE,
        vec![run_fn(vec![
            cbytes(1, b"d1"),
            cref(2, 0),
            import_call(&[3], 0, &[2, 1]),
            cbytes(4, b"d2"),
            cref(5, 0),
            import_call(&[6], 1, &[5, 4]),
            ret(&[6]),
        ])],
        vec![
            Import {
                module: relay_hash,
                function: "f".into(),
            },
            Import {
                module: base_hash,
                function: "g".into(),
            },
        ],
        Vec::new(),
    )
}

/// Consumer of `lease`: receives a provider-issued capability, then borrows it
/// across the module boundary, spending the provider's lineage-root pool.
fn consumer_lease(lease_hash: Hash256) -> PrototypeModule {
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

/// Flagship component also printed by the CLI demo: root, relay, base.
pub fn component_demo() -> (PrototypeModule, Vec<PrototypeModule>, Policy) {
    let base = provider_base();
    let relay = provider_relay(hash_of(&base));
    let root = consumer_diamond(2, hash_of(&relay), hash_of(&base));
    (root, vec![relay, base], emit_policy())
}

fn is_link_stage_code(code: &str) -> bool {
    matches!(
        code,
        IMPORT_MODULE_MISSING
            | IMPORT_FUNCTION_MISSING
            | IMPORT_NOT_EXPORTED
            | IMPORT_CYCLE
            | HASH_COLLISION
    )
}

#[allow(clippy::too_many_arguments)]
fn push_component_case(
    cases: &mut Vec<Case>,
    accepted: &mut Vec<(String, crate::link::LinkedComponent)>,
    name: &str,
    root: PrototypeModule,
    dependencies: Vec<PrototypeModule>,
    policy: &Policy,
    host: RecordingHost,
    input: u64,
) {
    match link(&root, &dependencies, policy) {
        Err(diagnostics) => {
            let code = diagnostics
                .first()
                .map(|diagnostic| diagnostic.code)
                .unwrap_or(INVALID_RUNTIME_STATE);
            let stage = if is_link_stage_code(code) {
                "link"
            } else {
                "verify"
            };
            cases.push(Case {
                case: name.to_string(),
                outcome: "reject".to_string(),
                stage: stage.to_string(),
                code: code.to_string(),
            });
        }
        Ok(component) => {
            let mut host = host;
            match execute_component(&component, &mut host, input) {
                Ok(_) => {
                    accepted.push((name.to_string(), component));
                    cases.push(Case {
                        case: name.to_string(),
                        outcome: "accept".to_string(),
                        stage: "run".to_string(),
                        code: OK.to_string(),
                    });
                }
                Err(error) => cases.push(Case {
                    case: name.to_string(),
                    outcome: "runtime-reject".to_string(),
                    stage: "run".to_string(),
                    code: error.code.to_string(),
                }),
            }
        }
    }
}

/// Run the deterministic component campaign and return the report.
pub fn run_component_campaign() -> ComponentReport {
    let mut cases = Vec::new();
    let mut accepted = Vec::new();

    // Accepted components.
    let sink = provider_sink(b"p");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_passthrough",
        consumer_passthrough(hash_of(&sink)),
        vec![sink],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let narrow_ok = provider_narrow("repo/data/sub");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_forwarded_cap_derived",
        consumer_narrow(hash_of(&narrow_ok), DELEGATION_ALLOWED, "repo/data", 2, 0),
        vec![narrow_ok],
        &read_policy(),
        RecordingHost::new(),
        7,
    );
    let diamond_base = provider_base();
    let diamond_relay = provider_relay(hash_of(&diamond_base));
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_diamond_shared_pool",
        consumer_diamond(2, hash_of(&diamond_relay), hash_of(&diamond_base)),
        vec![diamond_relay, diamond_base],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let lease_ok = provider_lease(2);
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_provider_issued_capability",
        consumer_lease(hash_of(&lease_ok)),
        vec![lease_ok],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );

    // Runtime-rejected components.
    let diamond_base = provider_base();
    let diamond_relay = provider_relay(hash_of(&diamond_base));
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_root_pool_exhausted_across_modules",
        consumer_diamond(1, hash_of(&diamond_relay), hash_of(&diamond_base)),
        vec![diamond_relay, diamond_base],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let lease_short = provider_lease(1);
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_provider_issued_pool_exhausted",
        consumer_lease(hash_of(&lease_short)),
        vec![lease_short],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let narrow_wide = provider_narrow("repo/secret");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_derive_widens_at_runtime",
        consumer_narrow(hash_of(&narrow_wide), DELEGATION_ALLOWED, "repo/data", 2, 0),
        vec![narrow_wide],
        &read_policy(),
        RecordingHost::new(),
        7,
    );
    let narrow_no_bit = provider_narrow("repo/data/sub");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_derive_requires_delegation",
        consumer_narrow(hash_of(&narrow_no_bit), 0, "repo/data", 2, 0),
        vec![narrow_no_bit],
        &read_policy(),
        RecordingHost::new(),
        7,
    );
    let sink_expired = provider_sink(b"p");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_imported_leaf_expired",
        consumer_expired_emit(hash_of(&sink_expired)),
        vec![sink_expired],
        &emit_policy(),
        RecordingHost::new().with_now(Some(200)),
        7,
    );

    // Verification-rejected components.
    let narrow_fx = provider_narrow("repo/data/sub");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_effect_not_declared",
        consumer_narrow_undeclared(hash_of(&narrow_fx)),
        vec![narrow_fx],
        &read_policy(),
        RecordingHost::new(),
        7,
    );
    let sink_bound = provider_sink(b"p");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_cap_bound_mismatch",
        consumer_read_into_sink(hash_of(&sink_bound)),
        vec![sink_bound],
        &read_policy(),
        RecordingHost::new(),
        7,
    );
    let sink_type = provider_sink(b"p");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_argument_type_mismatch",
        consumer_bad_arg_type(hash_of(&sink_type)),
        vec![sink_type],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let sink_arity = provider_sink(b"p");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_result_arity_mismatch",
        consumer_result_arity(hash_of(&sink_arity)),
        vec![sink_arity],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let sink_index = provider_sink(b"p");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_index_out_of_range",
        consumer_bad_import_index(hash_of(&sink_index)),
        vec![sink_index],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let sink_moved = provider_sink(b"p");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_moves_capability",
        consumer_reuses_moved_cap(hash_of(&sink_moved)),
        vec![sink_moved],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let duplicate = module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, b"d"), ret(&[1])]),
            helper(
                "sink",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
            helper(
                "sink",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
        ],
        Vec::new(),
        vec![1, 2],
    );
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_duplicate_function_name",
        consumer_passthrough(hash_of(&duplicate)),
        vec![duplicate],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_export_index_out_of_range",
        consumer_bad_export(),
        Vec::new(),
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let broken = module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, b"x"), ret(&[1])]),
            helper(
                "sink",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                Vec::new(),
            ),
        ],
        Vec::new(),
        vec![1],
    );
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_dependency_fails_verification",
        consumer_passthrough(hash_of(&broken)),
        vec![broken],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );

    // Link-rejected components.
    let pinned = provider_sink(b"p");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_module_pin_missing",
        consumer_passthrough(hash_of(&pinned)),
        vec![provider_sink(b"q")],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let sink_missing = provider_sink(b"p");
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_function_missing",
        consumer_missing_function(hash_of(&sink_missing)),
        vec![sink_missing],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );
    let sink_hidden = module(
        Vec::new(),
        EffectSet::PURE,
        vec![
            run_fn(vec![cbytes(1, b"h"), ret(&[1])]),
            helper(
                "sink",
                vec![cap(EffectSet::PURE), T_BYTES],
                vec![T_BYTES],
                EffectSet::PURE,
                vec![ccall(2, 0, 1), ret(&[2])],
            ),
        ],
        Vec::new(),
        Vec::new(),
    );
    push_component_case(
        &mut cases,
        &mut accepted,
        "component_import_not_exported",
        consumer_passthrough(hash_of(&sink_hidden)),
        vec![sink_hidden],
        &emit_policy(),
        RecordingHost::new(),
        7,
    );

    // Accepted component fixtures: canonical round-trip and pinned hash.
    let mut fixtures = Vec::new();
    for (name, component) in &accepted {
        let bytes = encode_component(component);
        let decoded = decode_component(&bytes).expect("accepted component decodes");
        assert_eq!(&decoded, component, "component fixture {name} round-trips");
        assert_eq!(
            encode_component(&decoded),
            bytes,
            "component fixture {name} is canonical"
        );
        fixtures.push(Fixture {
            fixture: name.clone(),
            proto_bytes: bytes.len(),
            proto_hash: sha256(&bytes).to_hex(),
        });
    }
    let base = encode_component(&accepted[0].1);
    let codec_checks = component_codec_checks(&base);

    let accepted_count = cases.iter().filter(|c| c.outcome == "accept").count();
    let rejected = cases.iter().filter(|c| c.outcome == "reject").count();
    let runtime_rejected = cases
        .iter()
        .filter(|c| c.outcome == "runtime-reject")
        .count();

    ComponentReport {
        schema: COMPONENT_REPORT_SCHEMA.to_string(),
        status: REPORT_STATUS.to_string(),
        draft: DRAFT_VERSION.to_string(),
        total: cases.len(),
        accepted: accepted_count,
        rejected,
        runtime_rejected,
        cases,
        fixtures,
        codec_checks,
    }
}

fn component_codec_checks(valid: &[u8]) -> Vec<CodecCheck> {
    let mut checks = Vec::new();
    let mut push = |name: &str, bytes: &[u8]| {
        let code = match decode_component(bytes) {
            Ok(_) => "UNEXPECTED_OK",
            Err(error) => error.code,
        };
        checks.push(CodecCheck {
            check: name.to_string(),
            code: code.to_string(),
        });
    };

    let mut bad_magic = valid.to_vec();
    bad_magic[0] = b'X';
    push("bad_magic", &bad_magic);

    let mut bad_version = valid.to_vec();
    bad_version[8] = 1;
    push("unsupported_version", &bad_version);

    push("truncated", &valid[..valid.len() - 3]);

    let mut trailing = valid.to_vec();
    trailing.push(0);
    push("trailing_bytes", &trailing);

    let mut unknown_root = valid.to_vec();
    unknown_root[16] ^= 0xFF;
    push("root_hash_unknown", &unknown_root);

    let mut empty = encode_component_header();
    empty.extend_from_slice(Hash256::ZERO.as_bytes());
    empty.extend_from_slice(&0u32.to_le_bytes());
    push("empty_component", &empty);

    let mut too_many = encode_component_header();
    too_many.extend_from_slice(Hash256::ZERO.as_bytes());
    too_many.extend_from_slice(&((MAX_COMPONENT_MODULES as u32) + 1).to_le_bytes());
    push("module_count_limit_exceeded", &too_many);

    let mut nested_bad_magic = valid.to_vec();
    nested_bad_magic[56] = b'X';
    push("nested_module_bad_magic", &nested_bad_magic);

    checks
}
