//! P2-4 capability delegation chains: issuance, attenuation, signing, trust
//! anchoring, revocation, time windows and host-side module binding.

use std::fs;
use std::path::PathBuf;

use ed25519_dalek::SigningKey;
use lbm_core::Hash256;
use lbm_delegation::campaign::{REPORT_SCHEMA, run_campaign};
use lbm_delegation::{
    DELEGATION_ALLOWED, DelegationError, DelegationToken, MAX_CHAIN_DEPTH, RevocationList,
    TokenSpec, verify_chain, verify_encoded_chain,
};
use lbm_ir::CapabilityGrant;
use lbm_scp::{TrustStore, TrustedKey};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn grant(scope: &str, quota: u64, delegation_policy: u8) -> CapabilityGrant {
    CapabilityGrant {
        capability_id: "*".into(),
        resource_id: "*".into(),
        operation: "OUTPUT_EMIT".into(),
        scope: scope.into(),
        quota,
        expiry: 0,
        delegation_policy,
        revocation_id: "rev-emit".into(),
    }
}

fn trust_for(signer: &str, signing: &SigningKey) -> TrustStore {
    TrustStore::new()
        .with_key(TrustedKey::new(signer, signing.verifying_key()))
        .expect("trust store")
}

fn spec(delegatee: &str, delegatee_key: &SigningKey, grant: CapabilityGrant) -> TokenSpec {
    TokenSpec::new(delegatee, delegatee_key.verifying_key().to_bytes(), grant)
}

fn three_hop_chain() -> (DelegationToken, DelegationToken, DelegationToken) {
    let root = DelegationToken::issue_root(
        &key(1),
        "host-root",
        spec("agent-a", &key(2), grant("*", 100, DELEGATION_ALLOWED)),
    )
    .expect("root");
    let child = root
        .delegate(
            &key(2),
            spec("agent-b", &key(3), grant("reports", 50, DELEGATION_ALLOWED)),
        )
        .expect("child");
    let leaf = child
        .delegate(&key(3), spec("worker", &key(4), grant("reports/q1", 10, 0)))
        .expect("leaf");
    (root, child, leaf)
}

#[test]
fn campaign_matches_committed_report() {
    let fresh = run_campaign();
    assert_eq!(fresh.schema, REPORT_SCHEMA);
    assert_eq!(fresh.accepted, 4);
    assert_eq!(fresh.rejected, 18);
    assert_eq!(fresh.cases.len(), 22);
    let code_of = |name: &str| {
        fresh
            .cases
            .iter()
            .find(|case| case.case == name)
            .unwrap_or_else(|| panic!("case {name} present"))
            .code
            .clone()
    };
    assert_eq!(code_of("root_single_hop"), "OK");
    assert_eq!(code_of("chain_too_deep"), "CHAIN_TOO_DEEP");
    assert_eq!(code_of("scope_expansion_rejected"), "ATTENUATION_VIOLATION");
    assert_eq!(code_of("quota_expansion_rejected"), "ATTENUATION_VIOLATION");
    assert_eq!(
        code_of("child_without_delegation_bit_rejected"),
        "DELEGATION_NOT_ALLOWED"
    );
    assert_eq!(code_of("parent_link_mismatch"), "PARENT_LINK_MISMATCH");
    assert_eq!(code_of("hop_signature_invalid"), "INVALID_SIGNATURE");
    assert_eq!(code_of("revoked_intermediate_token"), "TOKEN_REVOKED");
    assert_eq!(code_of("revoked_grant_id"), "GRANT_REVOKED");
    assert_eq!(code_of("bounded_window_without_clock"), "CLOCK_REQUIRED");
    assert_eq!(code_of("unknown_root_signer"), "UNKNOWN_ROOT_SIGNER");
    assert_eq!(code_of("revoked_root_key"), "ROOT_SIGNER_REVOKED");
    assert_eq!(code_of("module_binding_emit"), "OK");
    assert_eq!(
        code_of("module_binding_scope_escape"),
        "ATTENUATION_VIOLATION"
    );
    assert_eq!(
        code_of("module_binding_delegation_claim"),
        "ATTENUATION_VIOLATION"
    );

    let text = fs::read_to_string(repo_root().join("tests/delegation/report.json"))
        .expect("read committed report");
    let committed: lbm_delegation::campaign::Report =
        serde_json::from_str(&text).expect("parse committed report");
    assert_eq!(committed, fresh);
}

#[test]
fn chain_verification_links_tokens_and_rejects_gaps() {
    let (root, child, leaf) = three_hop_chain();
    let trust = trust_for("host-root", &key(1));
    let none = RevocationList::new();
    let verified = verify_chain(
        &[root.clone(), child.clone(), leaf.clone()],
        &trust,
        None,
        &none,
    )
    .expect("valid chain verifies");
    assert_eq!(verified.depth(), 2);
    assert_eq!(verified.root(), "host-root");
    assert_eq!(verified.subject(), "worker");
    assert_eq!(verified.effective_grant().scope, "reports/q1");
    assert_eq!(verified.effective_grant().quota, 10);
    assert_eq!(verified.chain_id(), leaf.token_id());
    assert_eq!(verified.root_token_id(), root.token_id());

    // Skipping the middle token breaks depth and parent linkage.
    let error = verify_chain(&[root.clone(), leaf.clone()], &trust, None, &none)
        .expect_err("gap must fail");
    assert!(matches!(
        error,
        DelegationError::DepthMismatch { index: 1, .. }
    ));

    // Reordering fails the root parent-link check.
    let error = verify_chain(&[child, root.clone()], &trust, None, &none).expect_err("reorder");
    assert!(matches!(
        error,
        DelegationError::DepthMismatch { index: 0, .. }
    ));

    // Encoded-chain helper decodes and verifies the same way.
    let encoded: Vec<Vec<u8>> = [&root, &leaf]
        .iter()
        .map(|token| token.encode().expect("encode"))
        .collect();
    assert!(verify_encoded_chain(&encoded, &trust, None, &none).is_err());
}

#[test]
fn issuance_enforces_attenuation_policy_bits_and_windows() {
    let root = DelegationToken::issue_root(
        &key(1),
        "host-root",
        spec(
            "agent-a",
            &key(2),
            grant("reports", 100, DELEGATION_ALLOWED),
        ),
    )
    .expect("root");

    let error = root
        .delegate(
            &key(2),
            spec("worker", &key(4), grant("company/secret", 10, 0)),
        )
        .expect_err("scope widening");
    assert_eq!(error.code(), "ATTENUATION_VIOLATION");

    let error = root
        .delegate(&key(2), spec("worker", &key(4), grant("reports/q1", 0, 0)))
        .expect_err("quota widening");
    assert_eq!(error.code(), "ATTENUATION_VIOLATION");

    let error = root
        .delegate(&key(3), spec("worker", &key(4), grant("reports/q1", 10, 0)))
        .expect_err("wrong signer");
    assert!(matches!(error, DelegationError::SignerKeyMismatch));

    let child = root
        .delegate(&key(2), spec("worker", &key(4), grant("reports/q1", 10, 0)))
        .expect("attenuated child");
    let error = child
        .delegate(
            &key(4),
            spec("worker-2", &key(5), grant("reports/q1", 10, 0)),
        )
        .expect_err("no delegation right");
    assert_eq!(error.code(), "DELEGATION_NOT_ALLOWED");

    let bounded_parent = DelegationToken::issue_root(
        &key(1),
        "host-root",
        spec(
            "agent-a",
            &key(2),
            grant("reports", 100, DELEGATION_ALLOWED),
        )
        .with_window(100, 1000),
    )
    .expect("bounded root");
    let error = bounded_parent
        .delegate(
            &key(2),
            spec("worker", &key(4), grant("reports/q1", 10, 0)).with_window(50, 1000),
        )
        .expect_err("window widening");
    assert_eq!(error.code(), "ATTENUATION_VIOLATION");
    let error = bounded_parent
        .delegate(
            &key(2),
            spec("worker", &key(4), grant("reports/q1", 10, 0)).with_window(200, 0),
        )
        .expect_err("unbounded child window");
    assert_eq!(error.code(), "ATTENUATION_VIOLATION");
    let child = bounded_parent
        .delegate(
            &key(2),
            spec("worker", &key(4), grant("reports/q1", 10, 0)).with_window(200, 900),
        )
        .expect("narrowed window");
    assert_eq!(child.depth(), 1);

    let error = DelegationToken::issue_root(
        &key(1),
        "host-root",
        spec("agent-a", &key(2), grant("reports", 100, 0x02)),
    )
    .expect_err("unknown policy bits");
    assert_eq!(error.code(), "UNSUPPORTED_DELEGATION_POLICY");

    let error = root
        .delegate(&key(2), spec("worker", &key(4), grant("reports/q1", 10, 0)))
        .and_then(|token| {
            token
                .delegate(&key(4), spec("x", &key(5), grant("reports/q1", 10, 0)))
                .map(|_| ())
        })
        .expect_err("leaf cannot delegate");
    assert!(matches!(
        error,
        DelegationError::DelegationNotAllowed { .. }
    ));
}

#[test]
fn revocation_and_time_windows_fail_closed() {
    let root = DelegationToken::issue_root(
        &key(1),
        "host-root",
        spec(
            "agent-a",
            &key(2),
            grant("reports", 100, DELEGATION_ALLOWED),
        )
        .with_window(100, 2000),
    )
    .expect("root");
    let child = root
        .delegate(
            &key(2),
            spec("worker", &key(4), grant("reports/q1", 10, 0)).with_window(200, 1000),
        )
        .expect("child");
    let trust = trust_for("host-root", &key(1));
    let none = RevocationList::new();

    let error = verify_chain(&[root.clone(), child.clone()], &trust, None, &none)
        .expect_err("bounded tokens need a clock");
    assert_eq!(error.code(), "CLOCK_REQUIRED");

    let error = verify_chain(&[root.clone(), child.clone()], &trust, Some(150), &none)
        .expect_err("child not yet valid");
    assert!(matches!(
        error,
        DelegationError::NotYetValid { index: 1, .. }
    ));

    let error = verify_chain(&[root.clone(), child.clone()], &trust, Some(1500), &none)
        .expect_err("child expired");
    assert!(matches!(error, DelegationError::Expired { index: 1, .. }));

    assert!(verify_chain(&[root.clone(), child.clone()], &trust, Some(500), &none).is_ok());

    let mut revoked = RevocationList::new();
    revoked.revoke_token(child.token_id());
    let error = verify_chain(&[root.clone(), child.clone()], &trust, Some(500), &revoked)
        .expect_err("token revoked");
    assert!(matches!(
        error,
        DelegationError::TokenRevoked { index: 1, .. }
    ));

    let mut revoked_grant = RevocationList::new();
    revoked_grant.revoke_grant("rev-emit");
    let error = verify_chain(
        &[root.clone(), child.clone()],
        &trust,
        Some(500),
        &revoked_grant,
    )
    .expect_err("grant revoked");
    assert_eq!(error.code(), "GRANT_REVOKED");

    let expiring = DelegationToken::issue_root(
        &key(1),
        "host-root",
        TokenSpec::new(
            "agent-a",
            key(2).verifying_key().to_bytes(),
            CapabilityGrant {
                expiry: 300,
                ..grant("reports", 100, DELEGATION_ALLOWED)
            },
        ),
    )
    .expect("expiring root");
    let error = verify_chain(&[expiring], &trust, Some(400), &none).expect_err("grant expiry");
    assert_eq!(error.code(), "GRANT_EXPIRED");
}

#[test]
fn root_trust_and_depth_limits_are_enforced() {
    let root = DelegationToken::issue_root(
        &key(1),
        "host-root",
        spec(
            "agent-a",
            &key(2),
            grant("reports", 100, DELEGATION_ALLOWED),
        ),
    )
    .expect("root");
    let encoded = root.encode().expect("encode");
    let decoded = DelegationToken::decode(&encoded).expect("decode");
    assert_eq!(decoded, root);

    let none = RevocationList::new();
    let error = verify_chain(std::slice::from_ref(&root), &TrustStore::new(), None, &none)
        .expect_err("empty trust store");
    assert_eq!(error.code(), "UNKNOWN_ROOT_SIGNER");

    let mut revoked_key = TrustedKey::new("host-root", key(1).verifying_key());
    revoked_key.revoked = true;
    let store = TrustStore::new().with_key(revoked_key).expect("store");
    let error = verify_chain(std::slice::from_ref(&root), &store, None, &none)
        .expect_err("revoked root key");
    assert_eq!(error.code(), "ROOT_SIGNER_REVOKED");

    let error =
        verify_chain(&[], &trust_for("host-root", &key(1)), None, &none).expect_err("empty chain");
    assert_eq!(error.code(), "EMPTY_CHAIN");

    // Deepest allowed chain has depth MAX_CHAIN_DEPTH; one more hop is refused.
    let mut current = root;
    for _ in 0..MAX_CHAIN_DEPTH {
        current = current
            .delegate(
                &key(2),
                spec(
                    "agent-a",
                    &key(2),
                    grant("reports", 100, DELEGATION_ALLOWED),
                ),
            )
            .expect("within depth");
    }
    assert_eq!(usize::from(current.depth()), MAX_CHAIN_DEPTH);
    let error = current
        .delegate(
            &key(2),
            spec(
                "agent-a",
                &key(2),
                grant("reports", 100, DELEGATION_ALLOWED),
            ),
        )
        .expect_err("too deep");
    assert_eq!(error.code(), "CHAIN_TOO_DEEP");
}

#[test]
fn codec_and_module_binding_reject_corruption_and_claims() {
    let root = DelegationToken::issue_root(
        &key(1),
        "host-root",
        spec("agent-a", &key(2), grant("*", 100, DELEGATION_ALLOWED)),
    )
    .expect("root");
    let bytes = root.encode().expect("encode");

    let mut bad_magic = bytes.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        DelegationToken::decode(&bad_magic).unwrap_err().code(),
        "BAD_MAGIC"
    );

    let mut bad_version = bytes.clone();
    bad_version[8] = 2;
    assert_eq!(
        DelegationToken::decode(&bad_version).unwrap_err().code(),
        "UNSUPPORTED_VERSION"
    );

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        DelegationToken::decode(&trailing).unwrap_err().code(),
        "MALFORMED"
    );

    let truncated = &bytes[..bytes.len() - 5];
    assert_eq!(
        DelegationToken::decode(truncated).unwrap_err().code(),
        "TRUNCATED"
    );

    let mut flipped = bytes.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 0xFF;
    let tampered = DelegationToken::decode(&flipped).expect("structure still decodes");
    let trust = trust_for("host-root", &key(1));
    let error = verify_chain(&[tampered], &trust, None, &RevocationList::new())
        .expect_err("signature must fail");
    assert_eq!(error.code(), "INVALID_SIGNATURE");

    // Host-side module binding uses the strict delegation lattice.
    let leaf_grant = grant("reports/q1", 10, 0);
    let leaf = root
        .delegate(&key(2), spec("worker", &key(4), leaf_grant.clone()))
        .expect("leaf");
    let verified =
        verify_chain(&[root, leaf], &trust, None, &RevocationList::new()).expect("verifies");
    assert!(verified.check_module_grant(&leaf_grant).is_ok());
    let mut wider = leaf_grant.clone();
    wider.scope = "reports".into();
    assert!(verified.check_module_grant(&wider).is_err());
    let mut claiming = leaf_grant.clone();
    claiming.delegation_policy = DELEGATION_ALLOWED;
    assert_eq!(
        verified.check_module_grant(&claiming).unwrap_err().code(),
        "ATTENUATION_VIOLATION"
    );
    let _ = Hash256::ZERO;
}
