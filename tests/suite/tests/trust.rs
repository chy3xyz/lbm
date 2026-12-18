//! Trust store, capsule freshness/replay and host-signed execution evidence
//! (P0-5, ADR-012).

mod common;

use common::*;
use lbm_evidence::{ExecutionEvidence, SignedEvidence, evidence_digest, signing_key_from_seed};
use lbm_hash::sha256_parts;
use lbm_scp::{
    CAPSULE_MAGIC, CAPSULE_VERSION, Capsule, FreshnessPolicy, ReceivePolicy, ReplayWindow,
    ScpError, TrustStore, TrustedKey,
};

fn sample_capsule() -> Capsule {
    let mut capsule = Capsule::new();
    capsule
        .add_module("arith", &canonical(&example_module("arithmetic")))
        .expect("add arithmetic");
    capsule
}

fn nonce(byte: u8) -> [u8; 16] {
    [byte; 16]
}

#[test]
fn trust_store_supports_rotation_windows_and_revocation() {
    let old_key = signing_key_from_seed([11u8; 32]);
    let new_key = signing_key_from_seed([12u8; 32]);
    let stranger = signing_key_from_seed([13u8; 32]);
    let signer = "sender@lbm.example";
    let capsule = sample_capsule();
    let old_sig = capsule.sign(&old_key, signer).unwrap();
    let new_sig = capsule.sign(&new_key, signer).unwrap();
    let stranger_sig = capsule.sign(&stranger, signer).unwrap();

    // Rotation overlap: both keys trusted under the same signer id.
    let mut store = TrustStore::new();
    store
        .add_key(TrustedKey::new(signer, old_key.verifying_key()))
        .unwrap();
    store
        .add_key(TrustedKey::new(signer, new_key.verifying_key()))
        .unwrap();
    assert_eq!(store.len(), 2);
    let policy = ReceivePolicy {
        trust_store: store.clone(),
        ..ReceivePolicy::default()
    };
    assert!(
        capsule
            .accept(&policy, Some(&old_sig))
            .unwrap()
            .signature_checked()
    );
    assert!(
        capsule
            .accept(&policy, Some(&new_sig))
            .unwrap()
            .signature_checked()
    );
    // A signature from an untrusted key under a known signer id is not accepted.
    assert!(matches!(
        capsule.accept(&policy, Some(&stranger_sig)),
        Err(ScpError::InvalidSignature(_))
    ));
    // Missing signature is rejected whenever the store is the trust mechanism.
    assert!(matches!(
        capsule.accept(&policy, None),
        Err(ScpError::SignatureRequired)
    ));
    // Unknown signer id.
    let other_signer = capsule.sign(&old_key, "other@lbm.example").unwrap();
    assert_eq!(
        capsule.accept(&policy, Some(&other_signer)),
        Err(ScpError::UnknownSigner("other@lbm.example".into()))
    );

    // Time-bounded keys fail closed when the receiver supplies no clock.
    let mut bounded = TrustStore::new();
    bounded
        .add_key(TrustedKey::new(signer, old_key.verifying_key()).with_window(100, 200))
        .unwrap();
    bounded
        .add_key(TrustedKey::new(signer, new_key.verifying_key()).with_window(150, 300))
        .unwrap();
    let no_clock = ReceivePolicy {
        trust_store: bounded.clone(),
        ..ReceivePolicy::default()
    };
    assert!(matches!(
        capsule.accept(&no_clock, Some(&old_sig)),
        Err(ScpError::SignatureOutsideValidity(_))
    ));

    // At t=120 only the old key is inside its window.
    let at_120 = ReceivePolicy {
        trust_store: bounded.clone(),
        now: Some(120),
        ..ReceivePolicy::default()
    };
    assert!(capsule.accept(&at_120, Some(&old_sig)).is_ok());
    // The new key is not yet valid; the old key is eligible but did not sign
    // these bytes, so the signature is simply invalid.
    assert!(matches!(
        capsule.accept(&at_120, Some(&new_sig)),
        Err(ScpError::InvalidSignature(_))
    ));

    // At t=160 both keys are inside their windows (rotation overlap).
    let at_160 = ReceivePolicy {
        trust_store: bounded.clone(),
        now: Some(160),
        ..ReceivePolicy::default()
    };
    assert!(capsule.accept(&at_160, Some(&old_sig)).is_ok());
    assert!(capsule.accept(&at_160, Some(&new_sig)).is_ok());

    // At t=250 the old key has expired; only the new key works.
    let at_250 = ReceivePolicy {
        trust_store: bounded.clone(),
        now: Some(250),
        ..ReceivePolicy::default()
    };
    assert!(matches!(
        capsule.accept(&at_250, Some(&old_sig)),
        Err(ScpError::InvalidSignature(_))
    ));
    assert!(capsule.accept(&at_250, Some(&new_sig)).is_ok());

    // At t=301 neither key is valid.
    let at_301 = ReceivePolicy {
        trust_store: bounded,
        now: Some(301),
        ..ReceivePolicy::default()
    };
    assert!(matches!(
        capsule.accept(&at_301, Some(&new_sig)),
        Err(ScpError::SignatureOutsideValidity(_))
    ));

    // Revocation: a revoked key never authenticates, even inside its window.
    let mut revocable = TrustStore::new();
    revocable
        .add_key(TrustedKey::new(signer, old_key.verifying_key()))
        .unwrap();
    revocable
        .add_key(TrustedKey::new(signer, new_key.verifying_key()))
        .unwrap();
    assert_eq!(revocable.revoke(signer), 2);
    let revoked_policy = ReceivePolicy {
        trust_store: revocable,
        ..ReceivePolicy::default()
    };
    assert_eq!(
        capsule.accept(&revoked_policy, Some(&old_sig)),
        Err(ScpError::SignerRevoked(signer.into()))
    );

    // Invalid window is rejected when adding the key.
    let mut invalid = TrustStore::new();
    assert!(matches!(
        invalid.add_key(TrustedKey::new(signer, old_key.verifying_key()).with_window(10, 5)),
        Err(ScpError::Malformed(_))
    ));
    assert!(invalid.is_empty());
}

#[test]
fn freshness_policy_checks_issue_time_and_nonce() {
    let key = signing_key_from_seed([21u8; 32]);
    let signer = "sender@lbm.example";
    let unsigned = sample_capsule();
    let policy = |now, max_age, max_future, require_nonce| ReceivePolicy {
        freshness: Some(FreshnessPolicy {
            now,
            max_age,
            max_future,
            require_nonce,
        }),
        ..ReceivePolicy::default()
    };

    // A capsule without a timestamp is stale under any freshness policy.
    assert!(matches!(
        unsigned.accept(&policy(1_000, 300, 10, false), None),
        Err(ScpError::StaleCapsule(_))
    ));

    let fresh = sample_capsule().with_issued_at(1_000);
    assert_eq!(fresh.issued_at(), Some(1_000));
    // Inside [now - max_age, now + max_future].
    assert!(fresh.accept(&policy(1_000, 300, 10, false), None).is_ok());
    assert!(fresh.accept(&policy(1_300, 300, 10, false), None).is_ok());
    assert!(fresh.accept(&policy(990, 300, 10, false), None).is_ok());
    // Too old.
    assert!(matches!(
        fresh.accept(&policy(1_301, 300, 10, false), None),
        Err(ScpError::StaleCapsule(_))
    ));
    // Too far in the future (clock skew allowance exceeded).
    assert!(matches!(
        fresh.accept(&policy(989, 300, 10, false), None),
        Err(ScpError::StaleCapsule(_))
    ));
    // Nonce required but absent.
    assert!(matches!(
        fresh.accept(&policy(1_000, 300, 10, true), None),
        Err(ScpError::StaleCapsule(_))
    ));
    let with_nonce = sample_capsule()
        .with_issued_at(1_000)
        .with_nonce(nonce(0xAB));
    assert_eq!(with_nonce.nonce(), Some(nonce(0xAB)));
    let signed = with_nonce.sign(&key, signer).unwrap();
    // Freshness is independent of signature verification: both must hold.
    let strict = ReceivePolicy {
        trusted_signer: Some((signer.into(), key.verifying_key())),
        freshness: Some(FreshnessPolicy {
            now: 1_000,
            max_age: 300,
            max_future: 10,
            require_nonce: true,
        }),
        ..ReceivePolicy::default()
    };
    let accepted = with_nonce.accept(&strict, Some(&signed)).unwrap();
    assert!(accepted.signature_checked());
    assert!(matches!(
        with_nonce.accept(&strict, None),
        Err(ScpError::SignatureRequired)
    ));
}

#[test]
fn replay_window_rejects_reused_nonces_and_forgets_when_stale() {
    let key = signing_key_from_seed([31u8; 32]);
    let signer = "sender@lbm.example";
    let capsule = sample_capsule()
        .with_issued_at(1_000)
        .with_nonce(nonce(0x5A));
    let signature = capsule.sign(&key, signer).unwrap();
    let policy = |now| ReceivePolicy {
        trust_store: TrustStore::new()
            .with_key(TrustedKey::new(signer, key.verifying_key()))
            .unwrap(),
        now: Some(now),
        freshness: Some(FreshnessPolicy {
            now,
            max_age: 300,
            max_future: 10,
            require_nonce: true,
        }),
        ..ReceivePolicy::default()
    };

    let mut window = ReplayWindow::new();
    assert!(window.is_empty());
    let first = policy(1_000);
    assert!(
        capsule
            .accept_with_replay(&first, Some(&signature), &mut window)
            .unwrap()
            .signature_checked()
    );
    assert_eq!(window.len(), 1);
    assert_eq!(
        capsule.accept_with_replay(&first, Some(&signature), &mut window),
        Err(ScpError::ReplayDetected(
            "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a".into()
        ))
    );
    // A different nonce with the same timestamp is accepted.
    let other = sample_capsule()
        .with_issued_at(1_000)
        .with_nonce(nonce(0x5B));
    let other_sig = other.sign(&key, signer).unwrap();
    assert!(
        other
            .accept_with_replay(&first, Some(&other_sig), &mut window)
            .is_ok()
    );
    assert_eq!(window.len(), 2);

    // Replay-checked acceptance without a freshness policy is a usage error.
    let mut window2 = ReplayWindow::new();
    assert!(matches!(
        capsule.accept_with_replay(&ReceivePolicy::default(), Some(&signature), &mut window2),
        Err(ScpError::Malformed(_))
    ));

    // After the freshness window the same capsule is stale before replay is
    // even considered; the recorded nonce can then be pruned.
    let stale = policy(1_400);
    assert!(matches!(
        capsule.accept_with_replay(&stale, Some(&signature), &mut window),
        Err(ScpError::StaleCapsule(_))
    ));
    window.prune(2_000, 310);
    assert!(window.is_empty());
    assert!(window.check_and_insert(nonce(0x5A), 2_000, 310).is_ok());
}

#[test]
fn version_1_capsules_decode_without_freshness_metadata() {
    let plain = sample_capsule();
    let capsule = sample_capsule()
        .with_issued_at(1_234)
        .with_nonce(nonce(0x77));
    let wire = capsule.encode().unwrap();
    assert_eq!(&wire[..8], &CAPSULE_MAGIC);
    assert_eq!(u16::from_le_bytes([wire[8], wire[9]]), CAPSULE_VERSION);
    assert_eq!(CAPSULE_VERSION, 2);

    // Rebuild the identical capsule in the legacy v1 layout: 36-byte header
    // without issued_at/nonce, body unchanged, body_len recomputed.
    let body = &wire[lbm_scp::HEADER_SIZE..];
    let mut legacy = Vec::with_capacity(36 + body.len());
    legacy.extend_from_slice(&wire[..8]);
    legacy.extend_from_slice(&1u16.to_le_bytes());
    legacy.extend_from_slice(&wire[10..28]);
    legacy.extend_from_slice(&(body.len() as u64).to_le_bytes());
    legacy.extend_from_slice(body);

    let decoded = Capsule::decode(&legacy).unwrap();
    assert_eq!(decoded.issued_at(), None);
    assert_eq!(decoded.nonce(), None);
    assert_eq!(decoded.modules().len(), 1);
    // Re-encoding upgrades to the current wire version (freshness absent).
    assert_eq!(decoded.encode().unwrap(), plain.encode().unwrap());

    // Unknown versions are still rejected.
    let mut version_3 = legacy.clone();
    version_3[8..10].copy_from_slice(&3u16.to_le_bytes());
    assert!(matches!(
        Capsule::decode(&version_3),
        Err(ScpError::UnsupportedVersion(3))
    ));

    // Under a freshness policy a legacy capsule has no timestamp and is stale.
    let stale = ReceivePolicy {
        freshness: Some(FreshnessPolicy {
            now: 1_234,
            max_age: 300,
            max_future: 10,
            require_nonce: false,
        }),
        ..ReceivePolicy::default()
    };
    assert!(matches!(
        decoded.accept(&stale, None),
        Err(ScpError::StaleCapsule(_))
    ));
    // Without freshness policy it accepts as before.
    assert!(decoded.accept(&ReceivePolicy::default(), None).is_ok());
}

fn sample_evidence(status: &str) -> ExecutionEvidence {
    let module_hash = sha256_parts(&[b"module"]);
    let policy_hash = sha256_parts(&[b"policy"]);
    let outputs_digest = sha256_parts(&[b"outputs"]);
    ExecutionEvidence::new(
        module_hash,
        policy_hash,
        status,
        42,
        64,
        outputs_digest,
        1,
        0,
    )
}

#[test]
fn host_signed_execution_evidence_roundtrips_and_detects_tampering() {
    let key = signing_key_from_seed([41u8; 32]);
    let other_key = signing_key_from_seed([42u8; 32]);
    let evidence = sample_evidence("RETURNED");
    let signed = SignedEvidence::sign(&key, "host-01.example", &evidence);

    assert_eq!(signed.evidence_digest, evidence_digest(&evidence).to_hex());
    assert_eq!(signed.signer_id, "host-01.example");
    assert!(signed.verify(&key.verifying_key(), &evidence));

    // Any change to the evidence breaks the binding.
    let tampered = sample_evidence("TRAPPED(1)");
    assert!(!signed.verify(&key.verifying_key(), &tampered));
    // A different key does not verify.
    assert!(!signed.verify(&other_key.verifying_key(), &evidence));

    // Binary round-trip.
    let wire = signed.encode().unwrap();
    assert_eq!(&wire[..4], b"LBME");
    let decoded = SignedEvidence::decode(&wire).unwrap();
    assert_eq!(decoded, signed);
    assert!(decoded.verify(&key.verifying_key(), &evidence));

    // Malformed encodings are rejected, not panicked on.
    let mut bad_magic = wire.clone();
    bad_magic[0] ^= 0xFF;
    assert!(SignedEvidence::decode(&bad_magic).is_err());
    let mut bad_algorithm = wire.clone();
    bad_algorithm[4..6].copy_from_slice(&9u16.to_le_bytes());
    assert!(matches!(
        SignedEvidence::decode(&bad_algorithm),
        Err(lbm_evidence::EvidenceError::UnsupportedAlgorithm(9))
    ));
    let mut truncated = wire.clone();
    truncated.pop();
    assert!(SignedEvidence::decode(&truncated).is_err());
    let mut trailing = wire.clone();
    trailing.push(0);
    assert!(SignedEvidence::decode(&trailing).is_err());

    // A forged digest string fails verification instead of panicking.
    let mut forged = signed.clone();
    forged.evidence_digest = "zz".into();
    assert!(!forged.verify(&key.verifying_key(), &evidence));
}
