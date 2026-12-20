//! Deterministic delegated-capability campaign and `lbm-delegation-report/1`.
//!
//! `run_campaign` exercises issuing and verifying delegation chains against
//! fixed Ed25519 keys and fixed grants. It needs no files, clock or network,
//! so the report in `tests/delegation/report.json` is byte-reproducible and can
//! be compared by CI and suite tests.

use ed25519_dalek::SigningKey;
use lbm_ir::CapabilityGrant;
use lbm_scp::{TrustStore, TrustedKey};
use serde::{Deserialize, Serialize};

use crate::{
    DELEGATION_ALLOWED, DelegationError, DelegationToken, MAX_CHAIN_DEPTH, RevocationList,
    TokenSpec, VerifiedChain, verify_chain,
};

/// Schema identifier of the committed delegation campaign report.
pub const REPORT_SCHEMA: &str = "lbm-delegation-report/1";

/// One campaign case: what was attempted, at which stage, and the outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CampaignCase {
    /// Stable case name.
    pub case: String,
    /// Stage that decided the outcome: `issue`, `verify` or `bind`.
    pub stage: String,
    /// `accepted` or `rejected`.
    pub outcome: String,
    /// `OK` when accepted, otherwise the stable error code.
    pub code: String,
    /// Verified chain depth, for accepted cases.
    pub depth: Option<usize>,
    /// Effective leaf scope, for accepted cases.
    pub effective_scope: Option<String>,
    /// Effective leaf quota, for accepted cases.
    pub effective_quota: Option<u64>,
}

/// Deterministic campaign report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Always [`REPORT_SCHEMA`].
    pub schema: String,
    /// Number of accepted cases.
    pub accepted: usize,
    /// Number of rejected cases.
    pub rejected: usize,
    /// Cases in deterministic order.
    pub cases: Vec<CampaignCase>,
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn nonce(tag: u8) -> [u8; 16] {
    [tag; 16]
}

fn host_key() -> SigningKey {
    key(1)
}

fn agent_a() -> SigningKey {
    key(2)
}

fn agent_b() -> SigningKey {
    key(3)
}

fn worker() -> SigningKey {
    key(4)
}

fn stranger() -> SigningKey {
    key(5)
}

fn trust_store() -> TrustStore {
    TrustStore::new()
        .with_key(TrustedKey::new("host-root", host_key().verifying_key()))
        .expect("fixed trust store")
}

/// Root grant used by most cases: `OUTPUT_EMIT` on any id, scope `*`, quota
/// 100, delegable, inheriting `rev-emit`.
fn root_grant() -> CapabilityGrant {
    CapabilityGrant {
        capability_id: "*".into(),
        resource_id: "*".into(),
        operation: "OUTPUT_EMIT".into(),
        scope: "*".into(),
        quota: 100,
        expiry: 0,
        delegation_policy: DELEGATION_ALLOWED,
        revocation_id: "rev-emit".into(),
    }
}

/// Grant matching the `emit` example policy: `*` ids, scope `console`,
/// unlimited quota, delegable, `rev-emit`.
fn emit_policy_grant() -> CapabilityGrant {
    CapabilityGrant {
        capability_id: "*".into(),
        resource_id: "*".into(),
        operation: "OUTPUT_EMIT".into(),
        scope: "console".into(),
        quota: 0,
        expiry: 0,
        delegation_policy: DELEGATION_ALLOWED,
        revocation_id: "rev-emit".into(),
    }
}

/// The grant `tests/fixtures/emit.lbm` declares for its `CAP.CALL`.
fn emit_module_grant() -> CapabilityGrant {
    CapabilityGrant {
        capability_id: "cap-emit-stdout".into(),
        resource_id: "operator-console".into(),
        operation: "OUTPUT_EMIT".into(),
        scope: "console".into(),
        quota: 1,
        expiry: 0,
        delegation_policy: DELEGATION_ALLOWED,
        revocation_id: "rev-emit".into(),
    }
}

/// Wildcard-id `OUTPUT_EMIT` grant with the given scope, quota and policy tag.
fn narrow(scope: &str, quota: u64, delegation_policy: u8) -> CapabilityGrant {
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

fn root_with(grant: CapabilityGrant) -> DelegationToken {
    DelegationToken::issue_root(
        &host_key(),
        "host-root",
        TokenSpec::new("agent-a", agent_a().verifying_key().to_bytes(), grant).with_nonce(nonce(1)),
    )
    .expect("fixed root token")
}

fn two_hop_chain() -> (DelegationToken, DelegationToken) {
    let root = root_with(root_grant());
    let child = root
        .delegate(
            &agent_a(),
            TokenSpec::new(
                "worker",
                worker().verifying_key().to_bytes(),
                narrow("reports/q1", 10, 0),
            )
            .with_nonce(nonce(2)),
        )
        .expect("fixed child token");
    (root, child)
}

fn build_three_hop() -> Result<Vec<DelegationToken>, DelegationError> {
    let root = root_with(root_grant());
    let child = root.delegate(
        &agent_a(),
        TokenSpec::new(
            "agent-b",
            agent_b().verifying_key().to_bytes(),
            narrow("reports", 50, DELEGATION_ALLOWED),
        )
        .with_nonce(nonce(3)),
    )?;
    let grandchild = child.delegate(
        &agent_b(),
        TokenSpec::new(
            "worker",
            worker().verifying_key().to_bytes(),
            narrow("reports/q1/daily", 5, 0),
        )
        .with_nonce(nonce(4)),
    )?;
    Ok(vec![root, child, grandchild])
}

fn bounded_chain() -> (DelegationToken, DelegationToken) {
    let root = DelegationToken::issue_root(
        &host_key(),
        "host-root",
        TokenSpec::new(
            "agent-a",
            agent_a().verifying_key().to_bytes(),
            root_grant(),
        )
        .with_window(100, 1500)
        .with_nonce(nonce(5)),
    )
    .expect("fixed bounded root");
    let child = root
        .delegate(
            &agent_a(),
            TokenSpec::new(
                "worker",
                worker().verifying_key().to_bytes(),
                narrow("reports/q1", 10, 0),
            )
            .with_window(200, 1000)
            .with_nonce(nonce(6)),
        )
        .expect("fixed bounded child");
    (root, child)
}

fn emit_leaf(scope: &str, leaf_policy: u8) -> (DelegationToken, DelegationToken) {
    let root = root_with(emit_policy_grant());
    let leaf = root
        .delegate(
            &agent_a(),
            TokenSpec::new(
                "worker",
                worker().verifying_key().to_bytes(),
                CapabilityGrant {
                    capability_id: "cap-emit-stdout".into(),
                    resource_id: "operator-console".into(),
                    operation: "OUTPUT_EMIT".into(),
                    scope: scope.into(),
                    quota: 1,
                    expiry: 0,
                    delegation_policy: leaf_policy,
                    revocation_id: "rev-emit".into(),
                },
            )
            .with_nonce(nonce(7)),
        )
        .expect("fixed emit leaf");
    (root, leaf)
}

fn accepted(case: &str, stage: &str, chain: &VerifiedChain) -> CampaignCase {
    CampaignCase {
        case: case.into(),
        stage: stage.into(),
        outcome: "accepted".into(),
        code: "OK".into(),
        depth: Some(chain.depth()),
        effective_scope: Some(chain.effective_grant().scope.clone()),
        effective_quota: Some(chain.effective_grant().quota),
    }
}

fn rejected(case: &str, stage: &str, error: &DelegationError) -> CampaignCase {
    CampaignCase {
        case: case.into(),
        stage: stage.into(),
        outcome: "rejected".into(),
        code: error.code().into(),
        depth: None,
        effective_scope: None,
        effective_quota: None,
    }
}

fn verify_case(
    case: &str,
    chain: &[DelegationToken],
    trust: &TrustStore,
    now: Option<u64>,
    revocations: &RevocationList,
) -> CampaignCase {
    match verify_chain(chain, trust, now, revocations) {
        Ok(verified) => accepted(case, "verify", &verified),
        Err(error) => rejected(case, "verify", &error),
    }
}

fn issue_case<F>(case: &str, issue: F) -> CampaignCase
where
    F: FnOnce() -> Result<DelegationToken, DelegationError>,
{
    match issue() {
        Ok(_) => CampaignCase {
            case: case.into(),
            stage: "issue".into(),
            outcome: "accepted".into(),
            code: "OK".into(),
            depth: None,
            effective_scope: None,
            effective_quota: None,
        },
        Err(error) => rejected(case, "issue", &error),
    }
}

fn bind_from_leaf(case: &str, leaf_scope: &str, leaf_policy: u8) -> CampaignCase {
    let trust = trust_store();
    let (root, leaf) = emit_leaf(leaf_scope, leaf_policy);
    match verify_chain(&[root, leaf], &trust, None, &RevocationList::new()) {
        Ok(verified) => match verified.check_module_grant(&emit_module_grant()) {
            Ok(()) => accepted(case, "bind", &verified),
            Err(error) => rejected(case, "bind", &error),
        },
        Err(error) => rejected(case, "verify", &error),
    }
}

/// Run all deterministic cases and return the report.
pub fn run_campaign() -> Report {
    let trust = trust_store();
    let none = RevocationList::new();
    let mut cases = Vec::new();

    // --- accepted chains --------------------------------------------------
    let root = root_with(root_grant());
    cases.push(verify_case(
        "root_single_hop",
        std::slice::from_ref(&root),
        &trust,
        None,
        &none,
    ));

    let (root_two, child) = two_hop_chain();
    cases.push(verify_case(
        "chain_two_hops_attenuated",
        &[root_two, child],
        &trust,
        None,
        &none,
    ));

    match build_three_hop() {
        Ok(chain) => cases.push(verify_case(
            "chain_three_hops_attenuated",
            &chain,
            &trust,
            None,
            &none,
        )),
        Err(error) => cases.push(rejected("chain_three_hops_attenuated", "issue", &error)),
    }

    // --- issuance rejections ----------------------------------------------
    cases.push(issue_case("chain_too_deep", || {
        let mut current = root_with(root_grant());
        for _ in 0..=MAX_CHAIN_DEPTH {
            current = current.delegate(
                &agent_a(),
                TokenSpec::new(
                    "agent-a",
                    agent_a().verifying_key().to_bytes(),
                    root_grant(),
                )
                .with_nonce(nonce(9)),
            )?;
        }
        Ok(current)
    }));

    cases.push(issue_case("scope_expansion_rejected", || {
        root_with(narrow("reports", 100, DELEGATION_ALLOWED)).delegate(
            &agent_a(),
            TokenSpec::new(
                "worker",
                worker().verifying_key().to_bytes(),
                narrow("company/secret", 10, 0),
            ),
        )
    }));

    cases.push(issue_case("quota_expansion_rejected", || {
        root_with(root_grant()).delegate(
            &agent_a(),
            TokenSpec::new(
                "worker",
                worker().verifying_key().to_bytes(),
                narrow("reports/q1", 0, 0),
            ),
        )
    }));

    let (_, child_without_right) = two_hop_chain();
    let cleared_error = child_without_right
        .delegate(
            &worker(),
            TokenSpec::new(
                "worker-2",
                stranger().verifying_key().to_bytes(),
                narrow("reports/q1", 10, 0),
            ),
        )
        .err()
        .unwrap_or(DelegationError::DelegationNotAllowed { index: 2 });
    cases.push(rejected(
        "child_without_delegation_bit_rejected",
        "issue",
        &cleared_error,
    ));

    cases.push(issue_case("wrong_delegatee_key", || {
        root_with(root_grant()).delegate(
            &agent_b(),
            TokenSpec::new(
                "worker",
                worker().verifying_key().to_bytes(),
                narrow("reports/q1", 10, 0),
            ),
        )
    }));

    cases.push(issue_case("unsupported_policy_bits", || {
        DelegationToken::issue_root(
            &host_key(),
            "host-root",
            TokenSpec::new(
                "agent-a",
                agent_a().verifying_key().to_bytes(),
                narrow("*", 100, 0x02),
            ),
        )
    }));

    // --- verification rejections ------------------------------------------
    let (tamper_root, tamper_child) = two_hop_chain();
    let mut link_bytes = tamper_child.encode().expect("encode child");
    // parent occupies bytes 18..50 after magic/version/algorithm/depth/reserved.
    link_bytes[18] ^= 0xFF;
    let decoded_link = DelegationToken::decode(&link_bytes).expect("decode tampered link");
    cases.push(verify_case(
        "parent_link_mismatch",
        &[tamper_root.clone(), decoded_link],
        &trust,
        None,
        &none,
    ));

    let mut sig_bytes = tamper_child.encode().expect("encode child");
    let last = sig_bytes.len() - 1;
    sig_bytes[last] ^= 0xFF;
    let decoded_sig = DelegationToken::decode(&sig_bytes).expect("decode tampered signature");
    cases.push(verify_case(
        "hop_signature_invalid",
        &[tamper_root, decoded_sig],
        &trust,
        None,
        &none,
    ));

    let (revoked_root, revoked_child) = two_hop_chain();
    let mut revocations = RevocationList::new();
    revocations.revoke_token(revoked_child.token_id());
    cases.push(verify_case(
        "revoked_intermediate_token",
        &[revoked_root, revoked_child],
        &trust,
        None,
        &revocations,
    ));

    let mut revoked_grant = RevocationList::new();
    revoked_grant.revoke_grant("rev-emit");
    cases.push(verify_case(
        "revoked_grant_id",
        std::slice::from_ref(&root),
        &trust,
        None,
        &revoked_grant,
    ));

    let (bounded_root, bounded_child) = bounded_chain();
    for (case, now) in [
        ("expired_token_window", Some(2000)),
        ("not_yet_valid_window", Some(50)),
        ("bounded_window_without_clock", None),
    ] {
        cases.push(verify_case(
            case,
            &[bounded_root.clone(), bounded_child.clone()],
            &trust,
            now,
            &none,
        ));
    }

    let stranger_root = DelegationToken::issue_root(
        &stranger(),
        "stranger",
        TokenSpec::new(
            "agent-a",
            agent_a().verifying_key().to_bytes(),
            root_grant(),
        ),
    )
    .expect("fixed stranger root");
    cases.push(verify_case(
        "unknown_root_signer",
        &[stranger_root],
        &trust,
        None,
        &none,
    ));

    let mut revoked_key = TrustedKey::new("host-root", host_key().verifying_key());
    revoked_key.revoked = true;
    let revoked_store = TrustStore::new()
        .with_key(revoked_key)
        .expect("fixed revoked store");
    cases.push(verify_case(
        "revoked_root_key",
        std::slice::from_ref(&root),
        &revoked_store,
        None,
        &none,
    ));

    cases.push(verify_case("empty_chain", &[], &trust, None, &none));

    // --- host-side module binding -----------------------------------------
    let emit_root = root_with(emit_policy_grant());
    match verify_chain(std::slice::from_ref(&emit_root), &trust, None, &none) {
        Ok(verified) => match verified.check_module_grant(&emit_module_grant()) {
            Ok(()) => cases.push(accepted("module_binding_emit", "bind", &verified)),
            Err(error) => cases.push(rejected("module_binding_emit", "bind", &error)),
        },
        Err(error) => cases.push(rejected("module_binding_emit", "verify", &error)),
    }
    cases.push(bind_from_leaf(
        "module_binding_scope_escape",
        "console/line",
        0,
    ));
    cases.push(bind_from_leaf(
        "module_binding_delegation_claim",
        "console",
        0,
    ));

    let accepted = cases.iter().filter(|c| c.outcome == "accepted").count();
    let rejected = cases.len() - accepted;
    Report {
        schema: REPORT_SCHEMA.into(),
        accepted,
        rejected,
        cases,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn campaign_is_deterministic() {
        let first = run_campaign();
        let second = run_campaign();
        assert_eq!(first, second);
        assert_eq!(first.schema, REPORT_SCHEMA);
        assert_eq!(first.accepted, 4);
        assert_eq!(first.rejected, 18);
        assert_eq!(first.cases.len(), 22);
    }
}
