//! Aggregated release gate for LBM 0.1.
//!
//! `docs/guide/production-validation.md` defines five validation stages and
//! `docs/ROADMAP-production.md` defines the production-ready exit criteria.
//! The evidence for those stages is spread across several committed reports
//! (`tests/*/report.json`, `tests/differential/baseline.jsonl` and the ADR
//! waivers). This crate turns that evidence into one machine-readable
//! `lbm-release-gate/1` decision so a release is never declared ready on the
//! strength of a single passing campaign.
//!
//! The gate is deliberately honest about scope:
//!
//! * **Local evidence** (red team, chaos, release proof, SLO baseline and the
//!   differential baseline) is re-checked from the committed artifacts. A
//!   missing, malformed or failing report blocks the gate.
//! * **Waivers** (ADR-020 external review, ADR-023 72-hour fuzz) are accepted
//!   for a *pilot* decision only and are recorded as `Waived` checks. They
//!   block a *production* decision.
//! * **Open items** (real sanitized traffic, 7×24 soak, shadow/canary/GA
//!   rollout and live `cosign`/attestation verification) are recorded as
//!   `Open` checks. They never block a pilot decision but must be closed for
//!   production.
//!
//! A `pilot` verdict is `ready` when every local evidence check passes. A
//! `production` verdict is `ready` only when every check, including waivers
//! and open items, is `Pass`. Passing either verdict does not itself make a
//! release safe; it states which evidence was present and consistent at the
//! time the decision was computed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Report schema identifier.
pub const REPORT_SCHEMA: &str = "lbm-release-gate/1";

/// Decision mode. Waivers are only acceptable in `Pilot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GateMode {
    /// Controlled pilot: written waivers are accepted, open items are reported.
    Pilot,
    /// Public production: every check must be closed and passing.
    Production,
}

impl GateMode {
    /// Stable lowercase name used in reports and CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pilot => "pilot",
            Self::Production => "production",
        }
    }
}

/// Status of a single gate check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    /// Evidence is present and satisfies its exit criteria.
    Pass,
    /// Evidence is missing, malformed or fails its exit criteria.
    Fail,
    /// Explicitly waived for pilot use by a dated ADR.
    Waived,
    /// Known work that is not yet evidenced; blocks production only.
    Open,
}

impl CheckStatus {
    /// Stable lowercase name used in reports and CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Waived => "waived",
            Self::Open => "open",
        }
    }
}

/// One release gate check with its evidence and rationale.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateCheck {
    /// Stable identifier, e.g. `stage1-redteam`.
    pub id: String,
    /// Validation stage: `stage0` … `stage4`.
    pub stage: String,
    /// Short human-readable title.
    pub title: String,
    /// Current status.
    pub status: CheckStatus,
    /// Evidence artifact path relative to the repository root, or `-` for
    /// checks that are by design not closed locally.
    pub evidence: String,
    /// Observation that explains the status.
    pub detail: String,
    /// ADR reference when the status is `Waived` or `Open`.
    pub reference: Option<String>,
}

/// Counts of checks by status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    /// Number of passing checks.
    pub pass: usize,
    /// Number of failing checks.
    pub fail: usize,
    /// Number of waived checks.
    pub waived: usize,
    /// Number of open checks.
    pub open: usize,
}

/// Overall gate decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    /// The gate's conditions for the requested mode are satisfied.
    Ready,
    /// At least one blocking check is not passing.
    Blocked,
}

impl Verdict {
    /// Stable lowercase name used in reports and CLI output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Blocked => "blocked",
        }
    }
}

/// Aggregate release gate report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReport {
    /// Report schema identifier.
    pub schema: String,
    /// Decision mode requested by the caller.
    pub mode: GateMode,
    /// Overall verdict.
    pub verdict: Verdict,
    /// Status counts.
    pub summary: Summary,
    /// All checks, in stable order.
    pub checks: Vec<GateCheck>,
    /// SHA-256 over the committed evidence digests, for reproducibility.
    pub evidence_digest: String,
    /// Scope statement carried with the decision.
    pub notes: String,
}

/// Errors raised while evaluating the gate.
#[derive(Debug, Error)]
pub enum GateError {
    /// A required evidence file could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// Evidence JSON could not be parsed.
    #[error("invalid JSON in {path}: {detail}")]
    Json {
        /// Path with invalid JSON.
        path: PathBuf,
        /// Parser detail.
        detail: String,
    },
}

fn read_json(root: &Path, rel: &str) -> Result<serde_json::Value, GateError> {
    let path = root.join(rel);
    let text = fs::read_to_string(&path).map_err(|source| GateError::Read {
        path: path.clone(),
        source,
    })?;
    serde_json::from_str(&text).map_err(|error| GateError::Json {
        path,
        detail: error.to_string(),
    })
}

fn bool_field(value: &serde_json::Value, field: &str) -> bool {
    value
        .get(field)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn usize_field(value: &serde_json::Value, field: &str) -> usize {
    value
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0) as usize
}

fn schema_ok(value: &serde_json::Value, expected: &str) -> bool {
    value.get("schema").and_then(serde_json::Value::as_str) == Some(expected)
}

fn local_check(
    id: &str,
    stage: &str,
    title: &str,
    evidence: &str,
    ok: bool,
    detail: String,
) -> GateCheck {
    GateCheck {
        id: id.to_string(),
        stage: stage.to_string(),
        title: title.to_string(),
        status: if ok {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        },
        evidence: evidence.to_string(),
        detail,
        reference: None,
    }
}

fn evidence_checks(root: &Path) -> Result<Vec<GateCheck>, GateError> {
    let mut checks = Vec::new();

    // Stage 1 — prompt-injection red-team corpus.
    let redteam_path = "tests/redteam/report.json";
    let redteam = read_json(root, redteam_path)?;
    let rt_ok = schema_ok(&redteam, "lbm-redteam-corpus/1")
        && bool_field(&redteam, "pass")
        && bool_field(&redteam, "benign_control_accepted")
        && usize_field(&redteam, "cases") >= 200
        && usize_field(&redteam, "rejected") == usize_field(&redteam, "cases")
        && usize_field(&redteam, "accepted") == 0;
    checks.push(local_check(
        "stage1-redteam",
        "stage1",
        "Prompt-injection red-team corpus rejected with zero host calls",
        redteam_path,
        rt_ok,
        format!(
            "schema={} pass={} cases={} rejected={} accepted={} benign_control={}",
            redteam
                .get("schema")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("?"),
            bool_field(&redteam, "pass"),
            usize_field(&redteam, "cases"),
            usize_field(&redteam, "rejected"),
            usize_field(&redteam, "accepted"),
            bool_field(&redteam, "benign_control_accepted"),
        ),
    ));

    // Stage 1 — differential oracle baseline (committed case list).
    let diff_path = "tests/differential/baseline.jsonl";
    let diff_text = fs::read_to_string(root.join(diff_path)).map_err(|source| GateError::Read {
        path: root.join(diff_path),
        source,
    })?;
    let case_lines: Vec<&str> = diff_text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    let diff_ok = case_lines.len() >= 256
        && case_lines.iter().all(|line| {
            serde_json::from_str::<serde_json::Value>(line)
                .map(|value| value.get("id").is_some() && value.get("plan").is_some())
                .unwrap_or(false)
        });
    checks.push(local_check(
        "stage1-differential",
        "stage1",
        "Differential oracle baseline committed with valid cases",
        diff_path,
        diff_ok,
        format!(
            "valid_cases={} (required >= 256); divergence verdicts are produced by lbm-differential at run time",
            case_lines.len()
        ),
    ));

    // Stage 2 — fail-closed chaos campaign.
    let chaos_path = "tests/chaos/report.json";
    let chaos = read_json(root, chaos_path)?;
    let chaos_ok = schema_ok(&chaos, "lbm-chaos-campaign/1")
        && bool_field(&chaos, "pass")
        && usize_field(&chaos, "cases") >= 13
        && usize_field(&chaos, "fail_closed") == usize_field(&chaos, "cases")
        && usize_field(&chaos, "escapes") == 0;
    checks.push(local_check(
        "stage2-chaos",
        "stage2",
        "Fault-injection campaign failed closed with zero escapes",
        chaos_path,
        chaos_ok,
        format!(
            "schema={} pass={} cases={} fail_closed={} escapes={}",
            chaos
                .get("schema")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("?"),
            bool_field(&chaos, "pass"),
            usize_field(&chaos, "cases"),
            usize_field(&chaos, "fail_closed"),
            usize_field(&chaos, "escapes"),
        ),
    ));

    // Stage 3 — offline release integrity proof.
    let proof_path = "tests/release-proof/report.json";
    let proof = read_json(root, proof_path)?;
    let proof_ok = schema_ok(&proof, "lbm-release-proof/1")
        && bool_field(&proof, "pass")
        && bool_field(&proof, "baseline_accepted")
        && usize_field(&proof, "cases") >= 14
        && usize_field(&proof, "rejected") >= 13;
    checks.push(local_check(
        "stage3-release-proof",
        "stage3",
        "Offline release integrity proof accepted clean and rejected tampering",
        proof_path,
        proof_ok,
        format!(
            "schema={} pass={} cases={} baseline_accepted={} rejected={}",
            proof
                .get("schema")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("?"),
            bool_field(&proof, "pass"),
            usize_field(&proof, "cases"),
            bool_field(&proof, "baseline_accepted"),
            usize_field(&proof, "rejected"),
        ),
    ));

    // Stage 3 — local SLO baseline.
    let slo_path = "tests/slo/report.json";
    let slo = read_json(root, slo_path)?;
    let slos = slo.get("slos").and_then(serde_json::Value::as_array);
    let slo_ok = schema_ok(&slo, "lbm-slo-report/1")
        && bool_field(&slo, "pass")
        && slos.is_some_and(|items| {
            !items.is_empty() && items.iter().all(|item| bool_field(item, "pass"))
        });
    checks.push(local_check(
        "stage3-slo",
        "stage3",
        "Local SLO baseline met every enforced target",
        slo_path,
        slo_ok,
        format!(
            "schema={} pass={} slos={} corpus_modules={}",
            slo.get("schema")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("?"),
            bool_field(&slo, "pass"),
            slos.map(Vec::len).unwrap_or(0),
            usize_field(&slo, "corpus_modules"),
        ),
    ));

    // Governance — ADRs, diagnostics and recorded campaigns.
    let gov_path = "tests/suite/tests/governance.rs";
    let gov_text = fs::read_to_string(root.join(gov_path)).map_err(|source| GateError::Read {
        path: root.join(gov_path),
        source,
    })?;
    let gov_needles = [
        "commit_zone_demo_is_recorded",
        "stage1_differential_oracle_is_recorded",
        "redteam_corpus_is_recorded",
        "stage2_chaos_campaign_is_recorded",
        "release_proof_is_recorded",
        "stage3_slo_baseline_is_recorded",
    ];
    let gov_ok = gov_needles.iter().all(|needle| gov_text.contains(needle));
    checks.push(local_check(
        "governance-evidence",
        "stage4",
        "Governance tests record every validation campaign",
        gov_path,
        gov_ok,
        format!(
            "recorded_tests={}/{}",
            gov_needles
                .iter()
                .filter(|n| gov_text.contains(**n))
                .count(),
            gov_needles.len()
        ),
    ));

    Ok(checks)
}

fn status_check(
    id: &str,
    stage: &str,
    title: &str,
    status: CheckStatus,
    detail: &str,
    reference: &str,
) -> GateCheck {
    GateCheck {
        id: id.to_string(),
        stage: stage.to_string(),
        title: title.to_string(),
        status,
        evidence: "-".to_string(),
        detail: detail.to_string(),
        reference: Some(reference.to_string()),
    }
}

fn nonlocal_checks() -> Vec<GateCheck> {
    vec![
        status_check(
            "stage0-external-review",
            "stage0",
            "Independent security review of TCB crates",
            CheckStatus::Waived,
            "No third-party review performed; pilot-only risk acceptance.",
            "ADR-020",
        ),
        status_check(
            "stage0-72h-fuzz",
            "stage0",
            "72-hour coverage-guided fuzz campaign clean",
            CheckStatus::Waived,
            "Campaign tooling prepared; required duration not run.",
            "ADR-023",
        ),
        status_check(
            "stage1-real-traffic",
            "stage1",
            "10k+ sanitized real agent plans sampled",
            CheckStatus::Open,
            "Corpus is deterministic synthetic cases, not captured traffic.",
            "docs/guide/production-validation.md#stage-1",
        ),
        status_check(
            "stage2-soak",
            "stage2",
            "7x24 soak with RSS/CPU/latency drift checks",
            CheckStatus::Open,
            "Fault injection is scripted; sustained soak not performed.",
            "docs/guide/production-validation.md#stage-2",
        ),
        status_check(
            "stage3-rollout",
            "stage3",
            "Shadow mode, canary and GA kill switch on real load",
            CheckStatus::Open,
            "SLO baseline is local and synthetic; no production rollout.",
            "docs/guide/production-validation.md#stage-3",
        ),
        status_check(
            "stage3-live-release-trust",
            "stage3",
            "cosign verify-blob and gh attestation verify on a real release",
            CheckStatus::Open,
            "Offline integrity proof does not verify certificate chains or OIDC identity.",
            "docs/RELEASE.md",
        ),
    ]
}

fn evidence_digest(checks: &[GateCheck]) -> String {
    let mut hasher = Sha256::new();
    for check in checks {
        hasher.update(check.id.as_bytes());
        hasher.update(b"\0");
        hasher.update(check.evidence.as_bytes());
        hasher.update(b"\0");
        hasher.update(check.detail.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Evaluate the release gate from committed evidence under `root`.
///
/// A `Pilot` verdict is `Ready` when every local evidence check passes;
/// waivers and open items are reported but do not block. A `Production`
/// verdict is `Ready` only when every check passes, so it cannot currently be
/// achieved while the written waivers and open items stand.
pub fn evaluate(root: &Path, mode: GateMode) -> Result<GateReport, GateError> {
    let mut checks = evidence_checks(root)?;
    checks.extend(nonlocal_checks());

    let mut summary = Summary::default();
    for check in &checks {
        match check.status {
            CheckStatus::Pass => summary.pass += 1,
            CheckStatus::Fail => summary.fail += 1,
            CheckStatus::Waived => summary.waived += 1,
            CheckStatus::Open => summary.open += 1,
        }
    }

    let unresolved = summary.waived > 0 || summary.open > 0;
    let verdict = if summary.fail > 0 || (mode == GateMode::Production && unresolved) {
        Verdict::Blocked
    } else {
        Verdict::Ready
    };

    let notes = match mode {
        GateMode::Pilot => concat!(
            "Pilot gate: local evidence must pass; ADR-020/ADR-023 waivers are accepted ",
            "and open items are reported. This is not a production-ready claim."
        )
        .to_string(),
        GateMode::Production => concat!(
            "Production gate: every check must pass. Written waivers and open items ",
            "block this verdict until closed with dated evidence."
        )
        .to_string(),
    };

    let digest = evidence_digest(&checks);
    Ok(GateReport {
        schema: REPORT_SCHEMA.to_string(),
        mode,
        verdict,
        summary,
        checks,
        evidence_digest: digest,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_and_statuses_have_stable_names() {
        assert_eq!(GateMode::Pilot.as_str(), "pilot");
        assert_eq!(GateMode::Production.as_str(), "production");
        assert_eq!(CheckStatus::Pass.as_str(), "pass");
        assert_eq!(CheckStatus::Fail.as_str(), "fail");
        assert_eq!(CheckStatus::Waived.as_str(), "waived");
        assert_eq!(CheckStatus::Open.as_str(), "open");
        assert_eq!(Verdict::Ready.as_str(), "ready");
        assert_eq!(Verdict::Blocked.as_str(), "blocked");
    }
}
