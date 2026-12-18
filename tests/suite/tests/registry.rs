//! Semantic Module Registry 0.1 conformance: content addressing, audit
//! records, revocation, fresh verification on instantiation and persistence.

mod common;

use std::path::PathBuf;

use common::*;
use lbm_core::{EffectSet, Hash256, ModuleVersion};
use lbm_generator::encode_direct_container;
use lbm_ir::CapabilityGrant;
use lbm_parser::{ParserConfig, parse_module};
use lbm_registry::{
    MAX_ENTRIES, OBJECTS_DIR, RECORD_DOMAIN, REGISTRY_FILE, RecordPurpose, Registry, RegistryError,
};
use lbm_verifier::VerifyPolicy;

fn default_policy() -> VerifyPolicy {
    VerifyPolicy::default()
}

fn emit_policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::PURE,
        allowed_capabilities: vec![CapabilityGrant {
            capability_id: "*".into(),
            resource_id: "*".into(),
            operation: "OUTPUT_EMIT".into(),
            scope: "*".into(),
            quota: 0,
            expiry: 0,
            delegation_policy: 1,
            revocation_id: "rev-emit".into(),
        }],
        max_fuel: 1_000_000,
        max_memory: 1 << 20,
    }
}

fn fs_read_policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::FS_READ,
        allowed_capabilities: vec![CapabilityGrant {
            capability_id: "*".into(),
            resource_id: "*".into(),
            operation: "FILE_READ".into(),
            scope: "*".into(),
            quota: 0,
            expiry: 0,
            delegation_policy: 1,
            revocation_id: "rev-example".into(),
        }],
        max_fuel: 1_000_000,
        max_memory: 1 << 20,
    }
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("lbm-registry-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[test]
fn registration_is_content_addressed_and_idempotent() {
    let arith = canonical(&example_module("arithmetic"));
    let bytes = arith.bytes().to_vec();
    let mut registry = Registry::new();
    assert!(registry.is_empty());

    let first = registry
        .register("arith", &arith, &default_policy())
        .expect("pure module registers under default policy");
    assert!(first.newly_registered);
    assert_eq!(first.module_hash, arith.module_hash());
    assert!(first.record.accepted);
    assert_eq!(first.record.purpose, RecordPurpose::Registration);
    assert_eq!(first.record.policy_hash, default_policy().hash());
    assert_eq!(first.record.sequence, 0);
    assert_eq!(first.record.verifier_version, lbm_core::VERIFIER_VERSION);
    assert_eq!(first.record.diagnostic_count, 0);
    assert!(first.record.digest_valid());

    assert_eq!(registry.len(), 1);
    let entry = registry.get(&first.module_hash).expect("entry is stored");
    assert_eq!(entry.bytes(), bytes.as_slice());
    assert_eq!(entry.name, "arith");
    assert_eq!(entry.module_id, "lbm.example.arithmetic.0.1");
    assert_eq!(entry.version, ModuleVersion::CURRENT);
    assert_eq!(entry.intent_id, "intent.arithmetic");
    assert_eq!(entry.declared_effects, EffectSet::PURE);
    assert!(!entry.is_revoked());
    assert_eq!(entry.registered_sequence, first.record.sequence);
    assert_eq!(
        registry.find_by_name("arith").unwrap().module_hash,
        first.module_hash
    );
    assert!(registry.find_by_name("missing").is_none());
    assert_eq!(registry.find_by_intent("intent.arithmetic").len(), 1);
    assert_eq!(registry.entries_with_effects(EffectSet::PURE).len(), 1);
    assert_eq!(registry.records().len(), 1);

    // Re-registering the exact bytes is idempotent: same entry, fresh audit
    // record, nothing duplicated.
    let second = registry
        .register_bytes("arith", &bytes, &default_policy())
        .expect("re-registration succeeds");
    assert!(!second.newly_registered);
    assert_eq!(second.module_hash, first.module_hash);
    assert_eq!(second.record.sequence, 1);
    assert!(second.record.accepted);
    assert!(second.record.digest_valid());
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.records().len(), 2);
    assert_eq!(registry.records_for(&first.module_hash).len(), 2);

    // The same bytes under a different name are not an alias.
    match registry.register("other", &arith, &default_policy()) {
        Err(RegistryError::NameConflict { name, existing }) => {
            assert_eq!(name, "other");
            assert_eq!(existing, first.module_hash);
        }
        other => panic!("expected NameConflict, got {other:?}"),
    }
    assert_eq!(registry.len(), 1);
    assert_eq!(
        registry.records().len(),
        2,
        "conflicts are not verification runs"
    );

    // A structurally valid but non-canonical binary is rejected before any
    // verification: the registry only stores canonical bytes.
    let branch_module = example_module("branch");
    let raw = encode_direct_container(&branch_module).expect("direct container encodes");
    let parsed =
        parse_module(&raw, &ParserConfig::default()).expect("reversed sections still parse");
    assert!(!parsed.is_sorted(), "test fixture must be non-canonical");
    assert!(matches!(
        registry.register_bytes("branch", &raw, &default_policy()),
        Err(RegistryError::InvalidModule(_))
    ));
    assert_eq!(registry.len(), 1);
    assert!(matches!(
        registry.register_bytes("junk", b"not a module", &default_policy()),
        Err(RegistryError::InvalidModule(_))
    ));

    // Names are validated before anything else.
    assert!(matches!(
        registry.register("", &arith, &default_policy()),
        Err(RegistryError::InvalidName(_))
    ));
    assert!(matches!(
        registry.register("bad\nname", &arith, &default_policy()),
        Err(RegistryError::InvalidName(_))
    ));
    assert!(matches!(
        registry.register(&"x".repeat(257), &arith, &default_policy()),
        Err(RegistryError::InvalidName(_))
    ));
    assert_eq!(registry.records().len(), 2);
}

#[test]
fn rejected_modules_are_logged_but_never_stored_and_instantiation_reverifies() {
    let emit = canonical(&example_module("emit"));
    let hash = emit.module_hash();
    let mut registry = Registry::new();

    // Default policy grants no capabilities: registration fails and records
    // the rejection.
    match registry.register("emit", &emit, &default_policy()) {
        Err(RegistryError::VerificationFailed {
            module_hash,
            diagnostics,
        }) => {
            assert_eq!(module_hash, hash);
            assert!(!diagnostics.is_empty());
            let record = &registry.records()[0];
            assert!(!record.accepted);
            assert_eq!(record.purpose, RecordPurpose::Registration);
            assert_eq!(record.diagnostic_count as usize, diagnostics.len());
            assert_eq!(record.policy_hash, default_policy().hash());
            assert!(record.digest_valid());
        }
        other => panic!("expected VerificationFailed, got {other:?}"),
    }
    assert!(registry.is_empty(), "rejected modules are never stored");
    assert!(registry.get(&hash).is_none());
    assert_eq!(registry.records().len(), 1);
    assert!(matches!(
        registry.instantiate(&hash, &emit_policy()),
        Err(RegistryError::UnknownModule(_))
    ));

    // Under the grant policy the same module registers.
    let registered = registry
        .register("emit", &emit, &emit_policy())
        .expect("receiver grants OUTPUT_EMIT");
    assert!(registered.newly_registered);
    assert!(registered.record.accepted);
    assert_eq!(registered.record.sequence, 1);
    assert_eq!(registry.len(), 1);

    // The stored acceptance record exists...
    assert!(
        registry
            .records()
            .iter()
            .any(|record| record.accepted && record.policy_hash == emit_policy().hash())
    );

    // ...but instantiating under the caller's default policy still fails:
    // stored records never substitute for fresh verification.
    let before = registry.records().len();
    match registry.instantiate(&hash, &default_policy()) {
        Err(RegistryError::VerificationFailed {
            module_hash,
            diagnostics,
        }) => {
            assert_eq!(module_hash, hash);
            assert!(!diagnostics.is_empty());
        }
        other => panic!("stored acceptance must not bypass verification: {other:?}"),
    }
    assert_eq!(registry.records().len(), before + 1);
    let last = registry.records().last().unwrap();
    assert_eq!(last.purpose, RecordPurpose::Instantiation);
    assert!(!last.accepted);
    assert_eq!(last.policy_hash, default_policy().hash());
    assert_eq!(last.sequence, before as u64);
    assert!(last.digest_valid());

    // With the caller's own grant policy, instantiation yields a token bound
    // to that policy.
    let verified = registry
        .instantiate(&hash, &emit_policy())
        .expect("grant policy instantiates");
    assert_eq!(verified.module_hash(), hash);
    assert_eq!(verified.policy_hash(), emit_policy().hash());
    assert!(verified.report().accepted());
    let last = registry.records().last().unwrap();
    assert_eq!(last.purpose, RecordPurpose::Instantiation);
    assert!(last.accepted);
    assert_eq!(last.diagnostic_count, 0);

    // Tightening the policy later fails afresh (policy-bound acceptance).
    let mut tight = emit_policy();
    tight.max_fuel = 1;
    assert!(matches!(
        registry.instantiate(&hash, &tight),
        Err(RegistryError::VerificationFailed { .. })
    ));

    // Modules with real effects are likewise rejected under a PURE policy.
    let digest = canonical(&example_module("file-digest"));
    assert!(matches!(
        registry.register("digest", &digest, &default_policy()),
        Err(RegistryError::VerificationFailed { .. })
    ));
    assert_eq!(registry.len(), 1);
    assert!(registry.get(&digest.module_hash()).is_none());
}

#[test]
fn logical_identities_names_and_revocation() {
    let arith = canonical(&example_module("arithmetic"));
    let arith_hash = arith.module_hash();
    let branch = canonical(&example_module("branch"));
    let mut registry = Registry::new();
    registry
        .register("calc", &arith, &default_policy())
        .unwrap();

    assert_eq!(
        registry
            .find_version("lbm.example.arithmetic.0.1", ModuleVersion::CURRENT)
            .expect("identity resolves")
            .module_hash,
        arith_hash
    );
    assert!(
        registry
            .find_version("lbm.example.arithmetic.0.1", ModuleVersion::new(9, 9, 9))
            .is_none()
    );

    // Names are unique among different artifacts; no record is burned.
    match registry.register("calc", &branch, &default_policy()) {
        Err(RegistryError::NameConflict { name, existing }) => {
            assert_eq!(name, "calc");
            assert_eq!(existing, arith_hash);
        }
        other => panic!("expected NameConflict, got {other:?}"),
    }
    assert_eq!(registry.len(), 1);
    assert_eq!(registry.records().len(), 1);

    // A different artifact claiming the same (module_id, version) is a
    // version conflict: logical identity is pinned to one hash.
    let mut variant_module = example_module("arithmetic");
    variant_module.intent.goal = "same identity, different goal".into();
    let variant = canonical(&variant_module);
    assert_ne!(variant.module_hash(), arith_hash);
    assert_eq!(
        variant.module().header.module_id,
        arith.module().header.module_id
    );
    assert_eq!(variant.module().header.version, ModuleVersion::CURRENT);
    match registry.register("calc-v2", &variant, &default_policy()) {
        Err(RegistryError::VersionConflict {
            module_id,
            version,
            existing,
        }) => {
            assert_eq!(module_id, "lbm.example.arithmetic.0.1");
            assert_eq!(version, ModuleVersion::CURRENT);
            assert_eq!(existing, arith_hash);
        }
        other => panic!("expected VersionConflict, got {other:?}"),
    }
    assert_eq!(registry.len(), 1);

    // Revocation input validation.
    assert_eq!(
        registry.revoke(&Hash256::ZERO, "no such module"),
        Err(RegistryError::UnknownModule(Hash256::ZERO))
    );
    assert_eq!(
        registry.revoke(&arith_hash, "   "),
        Err(RegistryError::EmptyRevocationReason)
    );
    assert!(matches!(
        registry.revoke(&arith_hash, &"x".repeat(2_000)),
        Err(RegistryError::LimitExceeded(_))
    ));

    // Revoke: entry remains for audit but vanishes from queries and runtime.
    registry
        .revoke(&arith_hash, "superseded by security advisory")
        .unwrap();
    assert_eq!(
        registry.revoke(&arith_hash, "again"),
        Err(RegistryError::AlreadyRevoked(arith_hash))
    );
    let entry = registry
        .get(&arith_hash)
        .expect("revoked entry is retained");
    assert!(entry.is_revoked());
    assert_eq!(
        entry.revoke_reason(),
        Some("superseded by security advisory")
    );
    assert!(registry.find_by_name("calc").is_none());
    assert!(registry.find_by_intent("intent.arithmetic").is_empty());
    assert!(registry.entries_with_effects(EffectSet::PURE).is_empty());
    assert!(
        registry
            .find_version("lbm.example.arithmetic.0.1", ModuleVersion::CURRENT)
            .is_none()
    );
    assert_eq!(registry.entries().count(), 1);
    assert!(matches!(
        registry.instantiate(&arith_hash, &default_policy()),
        Err(RegistryError::Revoked { module_hash, reason })
            if module_hash == arith_hash && reason.contains("superseded")
    ));

    // Revoked bytes stay refused, names stay taken, identities stay pinned.
    assert!(matches!(
        registry.register("calc", &arith, &default_policy()),
        Err(RegistryError::Revoked { module_hash, .. }) if module_hash == arith_hash
    ));
    assert!(matches!(
        registry.register("calc-v2", &variant, &default_policy()),
        Err(RegistryError::VersionConflict { .. })
    ));
    assert!(matches!(
        registry.register("calc", &branch, &default_policy()),
        Err(RegistryError::NameConflict { .. })
    ));
    assert_eq!(
        registry.records().len(),
        1,
        "revocation is not a verification"
    );

    // Other modules are unaffected; intent and effect queries work.
    registry
        .register("branch", &branch, &default_policy())
        .unwrap();
    let digest = canonical(&example_module("file-digest"));
    registry
        .register("digest", &digest, &fs_read_policy())
        .unwrap();
    assert_eq!(
        registry.find_by_name("digest").unwrap().module_hash,
        digest.module_hash()
    );
    assert!(registry.find_by_intent("intent.arithmetic").is_empty());
    assert_eq!(registry.find_by_intent("intent.branch").len(), 1);
    let by_effect = registry.entries_with_effects(EffectSet::FS_READ);
    assert_eq!(by_effect.len(), 1);
    assert_eq!(by_effect[0].name, "digest");
    assert_eq!(by_effect[0].declared_effects, EffectSet::FS_READ);
    // PURE is the empty requirement: every active module covers it (revoked
    // "calc" stays excluded), while FS_READ only matches the digest module.
    assert_eq!(registry.entries_with_effects(EffectSet::PURE).len(), 2);
    assert!(
        registry
            .instantiate(&digest.module_hash(), &fs_read_policy())
            .is_ok()
    );
}

#[test]
fn persistence_roundtrips_and_decode_rejects_corruption() {
    let empty_image = Registry::new().encode().unwrap();
    assert_eq!(empty_image.len(), 32);
    assert_eq!(Registry::decode(&empty_image).unwrap(), Registry::new());

    let mut registry = Registry::new();
    let arith = canonical(&example_module("arithmetic"));
    let arith_hash = arith.module_hash();
    let branch = canonical(&example_module("branch"));
    let branch_hash = branch.module_hash();
    let emit = canonical(&example_module("emit"));
    registry
        .register("arith", &arith, &default_policy())
        .unwrap();
    registry
        .register("branch", &branch, &default_policy())
        .unwrap();
    // A rejected registration still appends an audit record.
    assert!(matches!(
        registry.register("emit", &emit, &default_policy()),
        Err(RegistryError::VerificationFailed { .. })
    ));
    registry
        .revoke(&branch_hash, "test revocation reason")
        .unwrap();

    // Encoding is deterministic and round-trips everything, including the
    // audit log and the sequence counter.
    let image = registry.encode().unwrap();
    assert_eq!(image, registry.encode().unwrap());
    assert!(
        find_subslice(&image, RECORD_DOMAIN.as_bytes()).is_none(),
        "domain tags are not serialized"
    );
    let decoded = Registry::decode(&image).unwrap();
    assert_eq!(decoded, registry);
    assert_eq!(decoded.encode().unwrap(), image);
    assert_eq!(decoded.records().len(), 3);
    assert!(decoded.records().iter().all(|record| record.digest_valid()));
    assert_eq!(
        decoded.get(&branch_hash).unwrap().revoke_reason(),
        Some("test revocation reason")
    );
    let mut reloaded = Registry::decode(&image).unwrap();
    assert!(reloaded.instantiate(&arith_hash, &default_policy()).is_ok());
    assert_eq!(reloaded.records().len(), 4);

    // Directory persistence: registry.lbmreg plus objects/<hash>.lbm copies.
    let dir = temp_dir("persist");
    registry.save_to_dir(&dir).unwrap();
    assert_eq!(std::fs::read(dir.join(REGISTRY_FILE)).unwrap(), image);
    assert_eq!(
        std::fs::read(
            dir.join(OBJECTS_DIR)
                .join(format!("{}.lbm", arith_hash.to_hex()))
        )
        .unwrap(),
        arith.bytes()
    );
    assert_eq!(
        std::fs::read(
            dir.join(OBJECTS_DIR)
                .join(format!("{}.lbm", branch_hash.to_hex()))
        )
        .unwrap(),
        branch.bytes()
    );
    let loaded = Registry::load_from_dir(&dir).unwrap();
    assert_eq!(loaded, registry);
    assert!(matches!(
        Registry::load_from_dir(temp_dir("missing-dir")),
        Err(RegistryError::Io(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);

    // Header corruption.
    let mut bad_magic = image.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        Registry::decode(&bad_magic),
        Err(RegistryError::MalformedRegistry(_))
    ));
    let mut bad_version = image.clone();
    bad_version[8..10].copy_from_slice(&9u16.to_le_bytes());
    assert!(matches!(
        Registry::decode(&bad_version),
        Err(RegistryError::MalformedRegistry(_))
    ));
    let mut bad_flags = image.clone();
    bad_flags[10] = 1;
    assert!(matches!(
        Registry::decode(&bad_flags),
        Err(RegistryError::MalformedRegistry(_))
    ));
    let mut huge_entries = image.clone();
    huge_entries[12..16].copy_from_slice(&((MAX_ENTRIES as u32) + 1).to_le_bytes());
    assert!(matches!(
        Registry::decode(&huge_entries),
        Err(RegistryError::LimitExceeded(_))
    ));
    let mut trailing = image.clone();
    trailing.push(0);
    assert!(matches!(
        Registry::decode(&trailing),
        Err(RegistryError::MalformedRegistry(_))
    ));
    assert!(Registry::decode(&image[..image.len() - 1]).is_err());

    // Flipping a byte inside a stored module breaks its content address.
    let arith_pos = find_subslice(&image, arith.bytes()).expect("module bytes are embedded");
    let mut tampered_module = image.clone();
    let module_end = arith_pos + arith.bytes().len() - 1;
    tampered_module[module_end] ^= 0x01;
    assert!(matches!(
        Registry::decode(&tampered_module),
        Err(RegistryError::MalformedRegistry(_))
    ));

    // Tampering with declared metadata (same length) is caught even though
    // the module bytes hash still matches.
    let module_id = b"lbm.example.arithmetic.0.1";
    let id_pos = find_subslice(&image, module_id).expect("declared module id is present");
    assert!(
        id_pos < arith_pos,
        "declared metadata precedes module bytes"
    );
    let mut tampered_meta = image.clone();
    tampered_meta[id_pos + module_id.len() - 1] = b'2';
    assert!(matches!(
        Registry::decode(&tampered_meta),
        Err(RegistryError::MalformedRegistry(_))
    ));

    // Flipping the last byte of the last record's digest is detected by the
    // record digest check (the verifier version string is the tail).
    let version_len = lbm_core::VERIFIER_VERSION.len();
    let mut tampered_record = image.clone();
    let digest_byte = tampered_record.len() - version_len - 1;
    tampered_record[digest_byte] ^= 0xFF;
    assert!(matches!(
        Registry::decode(&tampered_record),
        Err(RegistryError::MalformedRegistry(_))
    ));
}
