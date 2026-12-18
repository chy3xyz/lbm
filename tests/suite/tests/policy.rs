//! Signed policy bundles: deterministic encoding, signature binding, trust
//! store rotation/revocation and CLI-facing verification invariants (P1-6,
//! ADR-021).

mod common;

use common::*;
use lbm_core::{EffectSet, Hash256};
use lbm_evidence::signing_key_from_seed;
use lbm_ir::CapabilityGrant;
use lbm_scp::{
    POLICY_BUNDLE_MAGIC, POLICY_BUNDLE_VERSION, ScpError, SignedPolicy, TrustStore, TrustedKey,
};
use lbm_verifier::VerifyPolicy;

fn grant(capability_id: &str, operation: &str, quota: u64, revocation_id: &str) -> CapabilityGrant {
    CapabilityGrant {
        capability_id: capability_id.into(),
        resource_id: "res".into(),
        operation: operation.into(),
        scope: "s".into(),
        quota,
        expiry: 0,
        delegation_policy: 1,
        revocation_id: revocation_id.into(),
    }
}

fn sample_policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::FS_READ.union(EffectSet::CLOCK_READ),
        allowed_capabilities: vec![
            grant("cap-a", "FILE_READ", 0, "rev-2"),
            grant("cap-b", "FILE_READ", 10, "rev-1"),
        ],
        max_fuel: 12_345,
        max_memory: 65_536,
    }
}

#[test]
fn signed_policy_round_trips_and_verification_binds_every_field() {
    let key = signing_key_from_seed([21u8; 32]);
    let stranger = signing_key_from_seed([22u8; 32]);
    let policy = sample_policy();
    let mut signed = SignedPolicy::sign(&key, "policy@lbm.example", policy.clone()).unwrap();

    assert_eq!(signed.algorithm, 1);
    assert_eq!(signed.policy_hash, policy.hash());
    assert!(signed.verify(&key.verifying_key()));
    assert!(signed.verify_key_bytes(&key.verifying_key().to_bytes()));
    assert!(!signed.verify(&stranger.verifying_key()));
    assert!(!signed.verify_key_bytes(&[0u8; 32]));

    let wire = signed.encode().unwrap();
    assert_eq!(&wire[0..8], &POLICY_BUNDLE_MAGIC);
    assert_eq!(
        u16::from_le_bytes([wire[8], wire[9]]),
        POLICY_BUNDLE_VERSION
    );
    let decoded = SignedPolicy::decode(&wire).unwrap();
    assert_eq!(decoded, signed);
    assert!(decoded.verify(&key.verifying_key()));
    assert_eq!(decoded.policy, policy);

    // A modified policy field can no longer ride under the old signature.
    signed.policy.max_fuel += 1;
    assert!(!signed.verify(&key.verifying_key()));
    assert_eq!(signed.encode(), Err(ScpError::PolicyHashMismatch));

    // A modified embedded hash or signature byte is rejected as well.
    let mut bad_hash = SignedPolicy::decode(&wire).unwrap();
    bad_hash.policy_hash = Hash256::from_bytes([9u8; 32]);
    assert!(!bad_hash.verify(&key.verifying_key()));
    assert_eq!(bad_hash.encode(), Err(ScpError::PolicyHashMismatch));

    let mut bad_signature = SignedPolicy::decode(&wire).unwrap();
    bad_signature.signature[0] ^= 0xFF;
    assert!(!bad_signature.verify(&key.verifying_key()));
    assert!(
        !SignedPolicy::decode(&bad_signature.encode().unwrap())
            .unwrap()
            .verify(&key.verifying_key())
    );

    // Policy validation runs before signing/encoding.
    let mut long = sample_policy();
    long.allowed_capabilities[0].capability_id = "x".repeat(257);
    assert!(matches!(
        SignedPolicy::sign(&key, "policy@lbm.example", long.clone()),
        Err(ScpError::LimitExceeded(_))
    ));
    assert!(matches!(
        SignedPolicy::sign(&key, "x".repeat(257), sample_policy()),
        Err(ScpError::LimitExceeded(_))
    ));
    let too_many = VerifyPolicy {
        allowed_capabilities: (0..1025)
            .map(|index| grant(&format!("cap-{index}"), "FILE_READ", 0, ""))
            .collect(),
        ..VerifyPolicy::default()
    };
    assert!(matches!(
        SignedPolicy::sign(&key, "policy@lbm.example", too_many),
        Err(ScpError::LimitExceeded(_))
    ));
}

#[test]
fn policy_hash_and_bundle_bytes_are_order_insensitive_and_canonical() {
    let key = signing_key_from_seed([23u8; 32]);
    let forward = sample_policy();
    let mut reversed = sample_policy();
    reversed.allowed_capabilities.reverse();
    assert_ne!(forward, reversed);
    assert_eq!(forward.hash(), reversed.hash());

    let a = SignedPolicy::sign(&key, "policy@lbm.example", forward).unwrap();
    let b = SignedPolicy::sign(&key, "policy@lbm.example", reversed).unwrap();
    assert_eq!(a.policy_hash, b.policy_hash);
    assert_eq!(a.encode().unwrap(), b.encode().unwrap());

    let decoded = SignedPolicy::decode(&a.encode().unwrap()).unwrap();
    let ids: Vec<&str> = decoded
        .policy
        .allowed_capabilities
        .iter()
        .map(|grant| grant.capability_id.as_str())
        .collect();
    assert_eq!(ids, vec!["cap-a", "cap-b"]);

    // Equal-length grant blocks swapped out of canonical order are rejected.
    let wire = a.encode().unwrap();
    let block = 27 + (5 + 3 + "FILE_READ".len() + 1 + 5);
    let header = 76;
    assert_eq!(
        wire.len(),
        header + 2 * block + 2 + "policy@lbm.example".len() + 64
    );
    let mut swapped = wire.clone();
    let first: Vec<u8> = wire[header..header + block].to_vec();
    let second: Vec<u8> = wire[header + block..header + 2 * block].to_vec();
    swapped[header..header + block].copy_from_slice(&second);
    swapped[header + block..header + 2 * block].copy_from_slice(&first);
    assert!(matches!(
        SignedPolicy::decode(&swapped),
        Err(ScpError::NonCanonical(_))
    ));
}

#[test]
fn malformed_policy_bundles_are_rejected_without_panicking() {
    let key = signing_key_from_seed([24u8; 32]);
    let wire = SignedPolicy::sign(&key, "policy@lbm.example", sample_policy())
        .unwrap()
        .encode()
        .unwrap();

    for length in 0..wire.len() {
        assert!(
            SignedPolicy::decode(&wire[..length]).is_err(),
            "truncated bundle of {length} bytes decoded"
        );
    }
    assert!(SignedPolicy::decode(&wire).is_ok());

    let mut bad_magic = wire.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        SignedPolicy::decode(&bad_magic),
        Err(ScpError::Malformed(message)) if message.contains("magic")
    ));

    let mut bad_version = wire.clone();
    bad_version[8..10].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        SignedPolicy::decode(&bad_version),
        Err(ScpError::Malformed(message)) if message.contains("version")
    ));

    let mut bad_algorithm = wire.clone();
    bad_algorithm[10..12].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        SignedPolicy::decode(&bad_algorithm),
        Err(ScpError::InvalidSignature(_))
    ));

    let mut reserved = wire.clone();
    reserved[12..16].copy_from_slice(&1u32.to_le_bytes());
    assert!(matches!(
        SignedPolicy::decode(&reserved),
        Err(ScpError::Malformed(message)) if message.contains("reserved")
    ));

    let mut unknown_effect = wire.clone();
    unknown_effect[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        SignedPolicy::decode(&unknown_effect),
        Err(ScpError::Malformed(message)) if message.contains("effect bits")
    ));

    // Flipping a policy field leaves the embedded hash stale -> mismatch.
    let mut tampered_policy = wire.clone();
    tampered_policy[24] ^= 0x01;
    assert_eq!(
        SignedPolicy::decode(&tampered_policy),
        Err(ScpError::PolicyHashMismatch)
    );

    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(matches!(
        SignedPolicy::decode(&trailing),
        Err(ScpError::Malformed(message)) if message.contains("trailing")
    ));

    // A declared capability count far larger than the payload is rejected by
    // the count guard rather than looping or allocating.
    let mut huge_count = wire.clone();
    huge_count[72..76].copy_from_slice(&1_000_000u32.to_le_bytes());
    assert!(SignedPolicy::decode(&huge_count).is_err());
}

#[test]
fn trust_store_rotates_and_revokes_policy_signers() {
    let old_key = signing_key_from_seed([31u8; 32]);
    let new_key = signing_key_from_seed([32u8; 32]);
    let stranger = signing_key_from_seed([33u8; 32]);
    let signer = "policy@lbm.example";
    let old_signed = SignedPolicy::sign(&old_key, signer, sample_policy()).unwrap();
    let new_signed = SignedPolicy::sign(&new_key, signer, sample_policy()).unwrap();
    let stranger_signed = SignedPolicy::sign(&stranger, signer, sample_policy()).unwrap();

    // Rotation overlap: both keys trusted under the same signer id.
    let mut store = TrustStore::new();
    store
        .add_key(TrustedKey::new(signer, old_key.verifying_key()))
        .unwrap();
    store
        .add_key(TrustedKey::new(signer, new_key.verifying_key()))
        .unwrap();
    assert_eq!(old_signed.verify_in_store(&store, None), Ok(()));
    assert_eq!(new_signed.verify_in_store(&store, None), Ok(()));
    assert_eq!(
        stranger_signed.verify_in_store(&store, None),
        Err(ScpError::InvalidSignature(
            "signature did not verify under any active trusted key for signer 'policy@lbm.example'"
                .into()
        ))
    );
    let other_signer = SignedPolicy::sign(&old_key, "other@lbm.example", sample_policy()).unwrap();
    assert_eq!(
        other_signer.verify_in_store(&store, None),
        Err(ScpError::UnknownSigner("other@lbm.example".into()))
    );

    // Time-bounded keys fail closed without a receiver clock.
    let mut bounded = TrustStore::new();
    bounded
        .add_key(TrustedKey::new(signer, old_key.verifying_key()).with_window(100, 200))
        .unwrap();
    assert_eq!(old_signed.verify_in_store(&bounded, Some(150)), Ok(()));
    assert_eq!(
        old_signed.verify_in_store(&bounded, Some(250)),
        Err(ScpError::SignatureOutsideValidity(
            "no key for signer 'policy@lbm.example' is valid at the supplied time".into()
        ))
    );
    assert!(matches!(
        old_signed.verify_in_store(&bounded, None),
        Err(ScpError::SignatureOutsideValidity(_))
    ));

    // Revocation rejects every key of the signer.
    let mut revoked = store.clone();
    assert_eq!(revoked.revoke(signer), 2);
    assert_eq!(
        old_signed.verify_in_store(&revoked, None),
        Err(ScpError::SignerRevoked(signer.into()))
    );
    assert_eq!(
        new_signed.verify_in_store(&revoked, None),
        Err(ScpError::SignerRevoked(signer.into()))
    );

    // A tampered policy is rejected before any key is consulted.
    let mut tampered = SignedPolicy::decode(&old_signed.encode().unwrap()).unwrap();
    tampered.policy.max_memory += 1;
    assert_eq!(
        tampered.verify_in_store(&store, None),
        Err(ScpError::PolicyHashMismatch)
    );
}

#[test]
fn a_valid_policy_signature_never_bypasses_the_receivers_verifier() {
    let key = signing_key_from_seed([41u8; 32]);
    // A signed policy with no grants/effects cannot make a capability-using
    // example module acceptable: the signature only proves who distributed it.
    let strict = VerifyPolicy::default();
    let signed = SignedPolicy::sign(&key, "policy@lbm.example", strict).unwrap();
    assert!(signed.verify(&key.verifying_key()));
    let module = canonical(&example_module("file-digest"));
    let verified = lbm_verifier::verify(&module, &signed.policy);
    assert!(
        verified.is_err(),
        "receiver verifier must still reject the module under the signed policy"
    );
}
