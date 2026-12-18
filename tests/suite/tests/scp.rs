//! SCP (Semantic Capsule Protocol) 0.1 conformance: deterministic capsule
//! bytes, receiver-side independent acceptance, detached signatures and
//! fresh re-verification of compositions.

mod common;

use common::*;
use lbm_capability::MVP_OPERATIONS;
use lbm_core::Hash256;
use lbm_evidence::signing_key_from_seed;
use lbm_hash::sha256_parts;
use lbm_ir::CapabilityGrant;
use lbm_scp::{
    CAPSULE_DOMAIN, CAPSULE_MAGIC, CAPSULE_VERSION, CapabilityRequest, Capsule, CapsuleSignature,
    EvidenceKind, EvidenceRef, HEADER_SIZE, MAX_EVIDENCE, MAX_FIELD_LEN, MAX_NAME_LEN,
    ReceivePolicy, SIGNATURE_ALGORITHM_ED25519, SIGNATURE_MAGIC, ScpError, capsule_id,
};
use lbm_verifier::VerifyPolicy;

fn hash(byte: u8) -> Hash256 {
    let mut bytes = [0u8; 32];
    bytes[0] = byte;
    Hash256::from_bytes(bytes)
}

fn request(capability_id: &str, operation: &str) -> CapabilityRequest {
    CapabilityRequest {
        capability_id: capability_id.into(),
        resource_id: "res.report".into(),
        operation: operation.into(),
        scope: "/reports/2026".into(),
        justification: "produce the monthly report".into(),
    }
}

fn evidence(kind: EvidenceKind, seed_byte: u8, signer: &str) -> EvidenceRef {
    EvidenceRef {
        kind,
        digest: hash(seed_byte),
        signer: signer.into(),
        payload: vec![seed_byte; 8],
    }
}

fn two_module_capsule() -> Capsule {
    let mut capsule = Capsule::new();
    capsule
        .add_module("arith", &canonical(&example_module("arithmetic")))
        .expect("add arithmetic");
    capsule
        .add_module("branch", &canonical(&example_module("branch")))
        .expect("add branch");
    capsule
}

fn emit_policy() -> ReceivePolicy {
    // The emit example calls capability `cap-emit-stdout` on
    // `operator-console` under revocation class `rev-emit`; a wildcard grant
    // covers it as long as the revocation class is copied.
    ReceivePolicy {
        verify: VerifyPolicy {
            allowed_effects: lbm_core::EffectSet::PURE,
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
        },
        trusted_signer: None,
        ..ReceivePolicy::default()
    }
}

/// Byte ranges of the module entries inside an encoded capsule body.
/// Returns `(start, end)` for each entry in wire order.
fn module_entry_ranges(bytes: &[u8]) -> Vec<(usize, usize)> {
    assert_eq!(&bytes[..8], &CAPSULE_MAGIC);
    let count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
    let mut ranges = Vec::new();
    let mut cursor = HEADER_SIZE;
    for _ in 0..count {
        let start = cursor;
        let name_len = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
        let id_len = u16::from_le_bytes([bytes[cursor + 2], bytes[cursor + 3]]) as usize;
        let bytes_len = u32::from_le_bytes([
            bytes[cursor + 44],
            bytes[cursor + 45],
            bytes[cursor + 46],
            bytes[cursor + 47],
        ]) as usize;
        cursor += 48;
        cursor += name_len + id_len + bytes_len;
        ranges.push((start, cursor));
    }
    ranges
}

#[test]
fn canonical_bytes_are_insertion_order_independent_and_roundtrip() {
    // Insert in a deliberately "wrong" order.
    let mut capsule = Capsule::new();
    capsule
        .add_evidence_ref(evidence(
            EvidenceKind::TestAttestation,
            9,
            "tester@lbm.example",
        ))
        .unwrap();
    capsule
        .add_capability_request(request("cap-b", "OUTPUT_EMIT"))
        .unwrap();
    capsule
        .add_module("branch", &canonical(&example_module("branch")))
        .unwrap();
    capsule
        .add_capability_request(request("cap-a", "FILE_READ"))
        .unwrap();
    capsule
        .add_evidence_ref(evidence(EvidenceKind::FormalProof, 1, "prover@lbm.example"))
        .unwrap();
    capsule
        .add_module("arith", &canonical(&example_module("arithmetic")))
        .unwrap();

    let bytes = capsule.encode().expect("capsule encodes");
    assert_eq!(&bytes[..8], &CAPSULE_MAGIC);
    assert_eq!(u16::from_le_bytes([bytes[8], bytes[9]]), CAPSULE_VERSION);
    // The encoder sorts first, so the wire image is canonical.
    assert_eq!(
        capsule.capability_requests()[0].capability_id,
        "cap-b",
        "encode must not mutate the caller's capsule"
    );

    let decoded = Capsule::decode(&bytes).expect("canonical capsule decodes");
    assert_eq!(decoded.capability_requests()[0].operation, "FILE_READ");
    assert_eq!(decoded.capability_requests()[1].operation, "OUTPUT_EMIT");
    assert_eq!(decoded.modules()[0].name, "arith");
    assert_eq!(decoded.modules()[1].name, "branch");
    assert_eq!(decoded.evidence_refs()[0].kind, EvidenceKind::FormalProof);
    assert_eq!(decoded.encode().unwrap(), bytes);

    // A clone inserted in canonical order yields identical bytes.
    let mut sorted = Capsule::new();
    sorted
        .add_module("arith", &canonical(&example_module("arithmetic")))
        .unwrap();
    sorted
        .add_module("branch", &canonical(&example_module("branch")))
        .unwrap();
    sorted
        .add_capability_request(request("cap-a", "FILE_READ"))
        .unwrap();
    sorted
        .add_capability_request(request("cap-b", "OUTPUT_EMIT"))
        .unwrap();
    sorted
        .add_evidence_ref(evidence(EvidenceKind::FormalProof, 1, "prover@lbm.example"))
        .unwrap();
    sorted
        .add_evidence_ref(evidence(
            EvidenceKind::TestAttestation,
            9,
            "tester@lbm.example",
        ))
        .unwrap();
    assert_eq!(sorted.encode().unwrap(), bytes);

    // The capsule id is domain-separated and never stored in the bytes.
    let id = capsule.capsule_id().unwrap();
    assert_eq!(id, capsule_id(&bytes));
    assert_eq!(id, sha256_parts(&[CAPSULE_DOMAIN, &bytes]));
    assert_eq!(decoded.capsule_id().unwrap(), id);
    assert!(!bytes.windows(32).any(|window| window == id.as_bytes()));
}

#[test]
fn decode_rejects_tampering_noncanonical_order_and_bad_headers() {
    let base = two_module_capsule();
    let bytes = base.encode().unwrap();
    assert!(Capsule::decode(&bytes).is_ok());

    // Tamper with the last byte of the module bytes (hash no longer matches).
    let mut tampered = bytes.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(matches!(
        Capsule::decode(&tampered),
        Err(ScpError::ModuleHashMismatch { .. })
    ));

    // Trailing bytes after the declared body are rejected.
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Capsule::decode(&trailing).is_err());

    // Truncation is rejected.
    assert!(Capsule::decode(&bytes[..bytes.len() - 1]).is_err());

    // Bad magic.
    let mut bad_magic = bytes.clone();
    bad_magic[0] ^= 0xFF;
    assert!(matches!(
        Capsule::decode(&bad_magic),
        Err(ScpError::Malformed(_))
    ));

    // Unsupported version.
    let mut bad_version = bytes.clone();
    bad_version[8] = 3;
    bad_version[9] = 0;
    assert_eq!(
        Capsule::decode(&bad_version),
        Err(ScpError::UnsupportedVersion(3))
    );

    // Non-zero flags / reserved.
    let mut flagged = bytes.clone();
    flagged[10] = 1;
    assert!(Capsule::decode(&flagged).is_err());
    let mut reserved = bytes.clone();
    reserved[24] = 1;
    assert!(Capsule::decode(&reserved).is_err());

    // Header count over the limit is rejected before touching the body.
    let mut too_many = bytes.clone();
    too_many[12..16].copy_from_slice(&65u32.to_le_bytes());
    assert!(matches!(
        Capsule::decode(&too_many),
        Err(ScpError::LimitExceeded(_))
    ));

    // Swapping two module entries keeps every hash intact but breaks the
    // strict canonical ordering.
    let ranges = module_entry_ranges(&bytes);
    assert_eq!(ranges.len(), 2);
    let mut swapped = Vec::new();
    swapped.extend_from_slice(&bytes[..HEADER_SIZE]);
    swapped.extend_from_slice(&bytes[ranges[1].0..ranges[1].1]);
    swapped.extend_from_slice(&bytes[ranges[0].0..ranges[0].1]);
    swapped.extend_from_slice(&bytes[ranges[1].1..]);
    assert_eq!(swapped.len(), bytes.len());
    assert!(matches!(
        Capsule::decode(&swapped),
        Err(ScpError::NonCanonical(_))
    ));

    // Unknown evidence kind is malformed. An evidence-only capsule starts its
    // first entry right after the header.
    let mut with_evidence = Capsule::new();
    with_evidence
        .add_evidence_ref(evidence(
            EvidenceKind::ExecutionAttestation,
            3,
            "ci@lbm.example",
        ))
        .unwrap();
    let mut wire = with_evidence.encode().unwrap();
    wire[HEADER_SIZE..HEADER_SIZE + 2].copy_from_slice(&99u16.to_le_bytes());
    assert!(matches!(
        Capsule::decode(&wire),
        Err(ScpError::Malformed(_))
    ));

    // Non-UTF-8 module name.
    let mut bad_name = bytes.clone();
    bad_name[HEADER_SIZE + 48] = 0xFF;
    assert!(Capsule::decode(&bad_name).is_err());
}

#[test]
fn accept_runs_the_receivers_verifier_and_ignores_sender_claims() {
    let capsule = two_module_capsule();
    let accepted = capsule
        .accept(&ReceivePolicy::default(), None)
        .expect("pure modules accepted under the default policy");
    assert_eq!(accepted.modules().len(), 2);
    assert!(!accepted.signature_checked());
    assert_eq!(accepted.aggregate_effects(), lbm_core::EffectSet::PURE);
    assert_eq!(accepted.capsule_id(), capsule.capsule_id().unwrap());
    assert!(
        accepted
            .module("arith")
            .expect("arith accepted")
            .report()
            .accepted()
    );

    // The emit module needs a capability the default policy does not grant,
    // no matter what the capsule claims about itself.
    let mut emit = Capsule::new();
    emit.add_module("emit", &canonical(&example_module("emit")))
        .unwrap();
    emit.add_capability_request(request("cap-emit", "OUTPUT_EMIT"))
        .unwrap();
    emit.add_evidence_ref(evidence(
        EvidenceKind::VerificationCertificate,
        7,
        "sender@lbm.example",
    ))
    .unwrap();

    match emit.accept(&ReceivePolicy::default(), None) {
        Err(ScpError::VerificationFailed { name, diagnostics }) => {
            assert_eq!(name, "emit");
            assert!(!diagnostics.is_empty());
        }
        other => panic!("self-supplied evidence must not buy acceptance: {other:?}"),
    }

    // Under the receiver's own grant policy the same capsule is accepted, but
    // the capability remains a *request* on the accepted object.
    let accepted = emit
        .accept(&emit_policy(), None)
        .expect("receiver policy grants OUTPUT_EMIT");
    assert_eq!(accepted.capability_requests().len(), 1);
    assert_eq!(accepted.capability_requests()[0].operation, "OUTPUT_EMIT");
    assert_eq!(accepted.evidence_refs().len(), 1);
    assert_eq!(
        accepted.evidence_refs()[0].kind,
        EvidenceKind::VerificationCertificate
    );
    assert!(!accepted.signature_checked());
    assert!(accepted.module("emit").is_some());

    // Tightening fuel after the fact rejects: acceptance is policy-bound.
    let mut tight = emit_policy();
    tight.verify.max_fuel = 1;
    match emit.accept(&tight, None) {
        Err(ScpError::VerificationFailed { name, .. }) => assert_eq!(name, "emit"),
        other => panic!("fuel-starved capsule must fail verification: {other:?}"),
    }

    // A file-digest module needs FS_READ + FILE_READ, which a PURE policy
    // rejects; a forged evidence digest cannot change that.
    let mut digest = Capsule::new();
    digest
        .add_module("digest", &canonical(&example_module("file-digest")))
        .unwrap();
    digest
        .add_evidence_ref(evidence(EvidenceKind::FormalProof, 5, "prover@lbm.example"))
        .unwrap();
    assert!(matches!(
        digest.accept(&ReceivePolicy::default(), None),
        Err(ScpError::VerificationFailed { .. })
    ));
}

#[test]
fn capability_requests_are_validated_but_never_granted() {
    // Every MVP operation is a structurally valid request...
    let mut valid = two_module_capsule();
    for (index, operation) in MVP_OPERATIONS.iter().enumerate() {
        valid
            .add_capability_request(request(&format!("cap-{index}"), operation))
            .unwrap();
    }
    let accepted = valid.accept(&ReceivePolicy::default(), None).unwrap();
    assert_eq!(accepted.capability_requests().len(), MVP_OPERATIONS.len());
    assert_eq!(accepted.modules().len(), 2, "a request never adds a module");

    // ...but an operation outside the MVP table is rejected outright, even
    // though the capsule itself lists only valid modules.
    let mut invalid = two_module_capsule();
    invalid
        .add_capability_request(request("cap-write", "FS_WRITE"))
        .unwrap();
    assert_eq!(
        invalid.accept(&ReceivePolicy::default(), None).unwrap_err(),
        ScpError::InvalidRequest {
            capability_id: "cap-write".into(),
            operation: "FS_WRITE".into(),
        }
    );

    // Empty request list and missing requests are fine: requesting nothing
    // grants nothing.
    let accepted = two_module_capsule()
        .accept(&ReceivePolicy::default(), None)
        .unwrap();
    assert!(accepted.capability_requests().is_empty());
}

#[test]
fn signatures_prove_origin_and_integrity_but_are_optional_unless_required() {
    let key = signing_key_from_seed([7u8; 32]);
    let stranger_key = signing_key_from_seed([9u8; 32]);
    let signer_id = "sender@lbm.example";
    let capsule = two_module_capsule();
    let wire = capsule.encode().unwrap();

    let signature = capsule.sign(&key, signer_id).unwrap();
    assert_eq!(signature.algorithm, SIGNATURE_ALGORITHM_ED25519);
    assert_eq!(signature.capsule_id, capsule.capsule_id().unwrap());

    // Detached envelope round-trips and is domain-separated from the capsule.
    let envelope = signature.encode().unwrap();
    assert_eq!(&envelope[..4], &SIGNATURE_MAGIC);
    assert_eq!(CapsuleSignature::decode(&envelope).unwrap(), signature);
    assert!(wire.starts_with(&CAPSULE_MAGIC));
    assert!(!wire.starts_with(&SIGNATURE_MAGIC));

    // Signature decode rejects bad magic, unknown algorithm and trailing bytes.
    let mut bad = envelope.clone();
    bad[0] ^= 0xFF;
    assert!(CapsuleSignature::decode(&bad).is_err());
    let mut bad_alg = envelope.clone();
    bad_alg[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert!(CapsuleSignature::decode(&bad_alg).is_err());
    let mut trailing = envelope.clone();
    trailing.push(0);
    assert!(CapsuleSignature::decode(&trailing).is_err());

    // No trusted signer configured: signature is checked for consistency only.
    let accepted = capsule
        .accept(&ReceivePolicy::default(), Some(&signature))
        .unwrap();
    assert!(!accepted.signature_checked());
    let accepted = capsule.accept(&ReceivePolicy::default(), None).unwrap();
    assert!(!accepted.signature_checked());

    // A signature from another capsule does not match these bytes.
    let other = {
        let mut other = Capsule::new();
        other
            .add_module("arith", &canonical(&example_module("arithmetic")))
            .unwrap();
        other
    };
    assert_eq!(
        other.accept(&ReceivePolicy::default(), Some(&signature)),
        Err(ScpError::InvalidSignature(
            "signature capsule id does not match capsule bytes".into()
        ))
    );

    // Receiver requires a trusted signer.
    let strict = ReceivePolicy {
        trusted_signer: Some((signer_id.into(), key.verifying_key())),
        ..ReceivePolicy::default()
    };

    match capsule.accept(&strict, None) {
        Err(ScpError::SignatureRequired) => {}
        other => panic!("missing signature must be rejected when a signer is trusted: {other:?}"),
    }

    let accepted = capsule.accept(&strict, Some(&signature)).unwrap();
    assert!(accepted.signature_checked());
    assert_eq!(accepted.modules().len(), 2);

    // Wrong trusted signer id.
    let mut wrong_id = strict.clone();
    wrong_id.trusted_signer = Some(("someone-else@lbm.example".into(), key.verifying_key()));
    assert!(matches!(
        capsule.accept(&wrong_id, Some(&signature)),
        Err(ScpError::InvalidSignature(_))
    ));

    // Right id but wrong key.
    let mut wrong_key = strict.clone();
    wrong_key.trusted_signer = Some((signer_id.into(), stranger_key.verifying_key()));
    assert!(matches!(
        capsule.accept(&wrong_key, Some(&signature)),
        Err(ScpError::InvalidSignature(_))
    ));

    // A signature by a stranger key under the expected id also fails.
    let foraged = capsule.sign(&stranger_key, signer_id).unwrap();
    assert!(matches!(
        capsule.accept(&strict, Some(&foraged)),
        Err(ScpError::InvalidSignature(_))
    ));

    // Tampered signature bytes fail.
    let mut flipped = signature.clone();
    flipped.signature[0] ^= 0xFF;
    assert!(matches!(
        capsule.accept(&strict, Some(&flipped)),
        Err(ScpError::InvalidSignature(_))
    ));

    // Tampered algorithm fails.
    let mut wrong_algorithm = signature.clone();
    wrong_algorithm.algorithm = 2;
    assert!(matches!(
        capsule.accept(&strict, Some(&wrong_algorithm)),
        Err(ScpError::InvalidSignature(_))
    ));

    // Any change to the capsule bytes invalidates the old signature, even an
    // appended evidence reference.
    let mut extended = capsule.clone();
    extended
        .add_evidence_ref(evidence(EvidenceKind::TestAttestation, 4, "ci@lbm.example"))
        .unwrap();
    assert!(matches!(
        extended.accept(&strict, Some(&signature)),
        Err(ScpError::InvalidSignature(_))
    ));
    // The re-signed extended capsule is accepted.
    let resigned = extended.sign(&key, signer_id).unwrap();
    assert!(
        extended
            .accept(&strict, Some(&resigned))
            .unwrap()
            .signature_checked()
    );
}

#[test]
fn composition_creates_a_new_capsule_that_is_verified_from_scratch() {
    let policy = ReceivePolicy::default();
    let original = two_module_capsule();
    let accepted = original.accept(&policy, None).unwrap();
    let original_id = accepted.capsule_id();

    // Compose a strict subset by exchange name.
    let composed = accepted.compose(&["branch"], &policy, None).unwrap();
    assert_ne!(composed.capsule_id(), original_id);
    assert_eq!(composed.modules().len(), 1);
    assert_eq!(composed.modules()[0].name, "branch");
    assert_eq!(composed.aggregate_effects(), lbm_core::EffectSet::PURE);
    // The composed capsule corresponds to a genuine standalone capsule.
    let standalone = {
        let mut capsule = Capsule::new();
        capsule
            .add_module("branch", &canonical(&example_module("branch")))
            .unwrap();
        capsule
    };
    assert_eq!(composed.capsule_id(), standalone.capsule_id().unwrap());

    // Errors: empty composition and unknown module names.
    assert_eq!(
        accepted.compose(&[], &policy, None).unwrap_err(),
        ScpError::EmptyComposition
    );
    assert_eq!(
        accepted.compose(&["nope"], &policy, None).unwrap_err(),
        ScpError::UnknownModule("nope".into())
    );
    assert_eq!(
        extracted(&original, &[]).unwrap_err(),
        ScpError::EmptyComposition
    );
    assert_eq!(
        extracted(&original, &["nope"]).unwrap_err(),
        ScpError::UnknownModule("nope".into())
    );

    // Composition verifies the whole under the *new* policy: accepted under
    // the emit policy, rejected when recomposed under the default policy.
    let mut emit = Capsule::new();
    emit.add_module("emit", &canonical(&example_module("emit")))
        .unwrap();
    emit.add_module("arith", &canonical(&example_module("arithmetic")))
        .unwrap();
    let accepted_emit = emit.accept(&emit_policy(), None).unwrap();
    let ok = accepted_emit
        .compose(&["emit"], &emit_policy(), None)
        .unwrap();
    assert_ne!(ok.capsule_id(), accepted_emit.capsule_id());
    assert!(matches!(
        accepted_emit.compose(&["emit"], &policy, None),
        Err(ScpError::VerificationFailed { .. })
    ));
    // Composing only the pure part still works under the strict policy.
    let pure_part = accepted_emit.compose(&["arith"], &policy, None).unwrap();
    assert_eq!(pure_part.modules().len(), 1);

    // A signature over the original capsule does not transfer to a composition.
    let key = signing_key_from_seed([7u8; 32]);
    let signature = original.sign(&key, "sender@lbm.example").unwrap();
    let mut strict = policy.clone();
    strict.trusted_signer = Some(("sender@lbm.example".into(), key.verifying_key()));
    let accepted_signed = original.accept(&strict, Some(&signature)).unwrap();
    assert!(matches!(
        accepted_signed.compose(&["branch"], &strict, Some(&signature)),
        Err(ScpError::InvalidSignature(_))
    ));
    // A fresh signature over the composed capsule is accepted.
    let mut composed_capsule = Capsule::new();
    composed_capsule
        .add_module("branch", &canonical(&example_module("branch")))
        .unwrap();
    let new_signature = composed_capsule.sign(&key, "sender@lbm.example").unwrap();
    let composed = accepted_signed
        .compose(&["branch"], &strict, Some(&new_signature))
        .unwrap();
    assert!(composed.signature_checked());
}

fn extracted(capsule: &Capsule, names: &[&str]) -> Result<Capsule, ScpError> {
    capsule.subset(names)
}

#[test]
fn capsule_metadata_and_limits_are_enforced_at_the_right_layer() {
    // Duplicate exchange names are rejected at insertion.
    let mut named = Capsule::new();
    named
        .add_module("same", &canonical(&example_module("arithmetic")))
        .unwrap();
    assert_eq!(
        named
            .add_module("same", &canonical(&example_module("branch")))
            .unwrap_err(),
        ScpError::DuplicateName("same".into())
    );

    // Two aliases for the same (module_id, version) make the capsule invalid.
    let mut alias = Capsule::new();
    alias
        .add_module("a", &canonical(&example_module("arithmetic")))
        .unwrap();
    alias
        .add_module("b", &canonical(&example_module("arithmetic")))
        .unwrap();
    assert!(matches!(
        alias.encode(),
        Err(ScpError::InvalidMetadata { .. })
    ));

    // Name and field limits.
    let canonical_arith = canonical(&example_module("arithmetic"));
    let mut long_name = Capsule::new();
    let too_long = "x".repeat(MAX_NAME_LEN + 1);
    assert!(matches!(
        long_name.add_module(too_long, &canonical_arith),
        Err(ScpError::LimitExceeded(_))
    ));
    assert!(matches!(
        long_name.add_module("", &canonical_arith),
        Err(ScpError::LimitExceeded(_))
    ));

    let mut bad_field = Capsule::new();
    let mut big_request = request("cap-big", "FILE_READ");
    big_request.justification = "j".repeat(MAX_FIELD_LEN + 1);
    assert!(matches!(
        bad_field.add_capability_request(big_request),
        Err(ScpError::LimitExceeded(_))
    ));

    let mut bad_evidence = Capsule::new();
    let mut big_payload = evidence(EvidenceKind::FormalProof, 1, "prover@lbm.example");
    big_payload.payload = vec![0u8; MAX_FIELD_LEN + 1];
    assert!(matches!(
        bad_evidence.add_evidence_ref(big_payload),
        Err(ScpError::LimitExceeded(_))
    ));
    let mut nul_signer = evidence(EvidenceKind::FormalProof, 1, "prover@lbm.example");
    nul_signer.signer = "bad\0signer".into();
    assert!(matches!(
        bad_evidence.add_evidence_ref(nul_signer),
        Err(ScpError::Malformed(_))
    ));

    // Entry-count limit for evidence.
    let mut many = Capsule::new();
    for index in 0..MAX_EVIDENCE {
        let mut item = evidence(EvidenceKind::TestAttestation, 1, "ci@lbm.example");
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&(index as u64).to_le_bytes());
        item.digest = Hash256::from_bytes(digest);
        many.add_evidence_ref(item).unwrap();
    }
    let overflow = evidence(EvidenceKind::TestAttestation, 1, "ci@lbm.example");
    assert!(matches!(
        many.add_evidence_ref(overflow),
        Err(ScpError::LimitExceeded(_))
    ));

    // Declared metadata is not covered by the ModuleHash: altering the
    // version in the capsule header decodes fine (the module bytes hash still
    // matches) but the receiver rejects the mismatch during acceptance.
    let mut wire = {
        let mut capsule = Capsule::new();
        capsule.add_module("arith", &canonical_arith).unwrap();
        capsule.encode().unwrap()
    };
    let version_minor = HEADER_SIZE + 2 + 2 + 2; // name_len, id_len, major
    wire[version_minor..version_minor + 2].copy_from_slice(&99u16.to_le_bytes());
    let spoofed = Capsule::decode(&wire).expect("metadata is outside the content hash");
    assert_eq!(spoofed.modules()[0].version.minor, 99);
    assert!(matches!(
        spoofed.accept(&ReceivePolicy::default(), None),
        Err(ScpError::InvalidMetadata { .. })
    ));
}

#[test]
fn truncated_v2_header_is_rejected() {
    // Regression: a v2 capsule shorter than its 60-byte header (e.g. 46 bytes)
    // used to underflow `bytes.len() - header_size` while decoding.
    let mut wire = {
        let mut capsule = Capsule::new();
        capsule
            .add_module("arith", &canonical(&example_module("arithmetic")))
            .unwrap();
        capsule.encode().unwrap()
    };
    assert_eq!(&wire[8..10], &CAPSULE_VERSION.to_le_bytes());
    wire.truncate(46);
    assert!(matches!(
        Capsule::decode(&wire),
        Err(ScpError::Malformed(_))
    ));
    wire.truncate(10);
    assert!(matches!(
        Capsule::decode(&wire),
        Err(ScpError::Malformed(_))
    ));
}
