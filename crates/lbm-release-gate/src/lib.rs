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
//! * **Required local evidence** (red team, chaos, release proof, SLO
//!   baseline, differential baseline and governance records) is re-checked
//!   from the committed artifacts. A missing or unparseable report is a hard
//!   evaluation error, and a well-formed report that fails its criteria is a
//!   `Fail` that blocks the gate.
//! * **Optional evidence-backed checks** close three formerly open items only
//!   when a well-formed report with the expected schema is present under the
//!   repository and meets every threshold. Flags such as `gate_eligible` are
//!   recorded but never trusted on their own: the raw fields are re-checked.
//!   * `tests/shadow/report.json` (schema `lbm-shadow-report/1`) drives
//!     `stage1-real-traffic`: `sanitized` and `gate_eligible` true, at least
//!     10,000 captured unique plans, and zero malformed records, malformed
//!     plans, executions and host calls.
//!   * `tests/soak/report.json` (schema `lbm-soak-report/1`) drives
//!     `stage2-soak`: `gate_eligible` true, at least 604,800 measured seconds
//!     (7×24) with a declared requirement of at least 604,800 seconds, no
//!     failures, RSS telemetry available with a positive limit and growth
//!     within it, all three drift booleans true, and positive verifications
//!     and executions.
//!   * `tests/live-release-trust/report.json` (schema
//!     `lbm-live-release-trust/1`) drives `stage3-live-release-trust`: a
//!     `v`-prefixed tag longer than one character, a 40-character lowercase
//!     ASCII hex commit, a positive `verified_at_unix`, at least three
//!     archive artifacts plus at least one SBOM and one checksums artifact
//!     (all with `cosign_ok` and `attestation_ok`), `archive_count` equal to
//!     the number of archive artifacts, `checksums_verified`, `sbom_present`,
//!     `all_verified` and `gate_eligible` true, and no failures.
//!
//!   For every optional check: an absent report leaves the check in the
//!   state declared by its spec — `Open` with evidence `-` for the optional
//!   evidence checks below, or `Waived` when an ADR waives the item — and a
//!   present report that cannot be read, is not valid JSON,
//!   has the wrong schema or mode, or misses a required field or has a field
//!   of the wrong type is a `Fail` (fail closed on tampered evidence, even in
//!   pilot mode); a well-formed report that is below threshold or records
//!   failed verification is `Open` with the report path as evidence; only a
//!   report satisfying every condition is promoted to `Pass`.
//! * **Waivers** (ADR-020 external review, ADR-023 72-hour fuzz) are accepted
//!   for a *pilot* decision only and are recorded as `Waived` checks they
//!   describe. They block a *production* decision. Each waived check is still
//!   evidence-backed: a well-formed `tests/security-review/report.json`
//!   (schema `lbm-security-review/1`) or `tests/fuzz-campaign/report.json`
//!   (schema `lbm-fuzz-campaign/1`) promotes it to `Pass` without a code
//!   change, and a malformed report there is a `Fail`. Per ADR-034 D9, both
//!   reports must also cover the accepted LBM 0.2 Semantic Contract Stage A
//!   TCB (`lbm-sc-core`, `lbm-sc-verifier`, `lbm-sc-runtime`, `knot-sc-lower`,
//!   `knot-compiler`) and the six additional cargo-fuzz targets
//!   (`knot_parse`, `knot_ksir_decode`, `knot_compile_pipeline`,
//!   `lbm_sc_decode`, `lbm_sc_verify`, `lbm_sc_run`); the frozen 0.1 gate
//!   requirements are unchanged.
//! * **Open items** (any optional evidence check not yet promoted, plus
//!   shadow/canary/GA rollout which has no local evidence producer) are
//!   recorded as `Open` checks. They never block a pilot decision but must be
//!   closed for production.
//!
//! A `pilot` verdict is `ready` when every required local evidence check
//! passes and no check fails. A `production` verdict is `ready` only when
//! every check, including waivers and open items, is `Pass`. Passing either
//! verdict does not itself make a release safe; it states which evidence was
//! present and consistent at the time the decision was computed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Report schema identifier.
pub const REPORT_SCHEMA: &str = "lbm-release-gate/1";

/// Schema identifier of the optional shadow traffic report that can promote
/// `stage1-real-traffic` to `Pass`.
pub const SHADOW_REPORT_SCHEMA: &str = "lbm-shadow-report/1";

/// Minimum number of captured unique plans required by `stage1-real-traffic`.
pub const SHADOW_MIN_CAPTURED_PLANS: u64 = 10_000;

/// Schema identifier of the optional soak report that can promote
/// `stage2-soak` to `Pass`.
pub const SOAK_REPORT_SCHEMA: &str = "lbm-soak-report/1";

/// Minimum sustained soak duration in seconds (7×24 hours).
pub const SOAK_MIN_SECONDS: u64 = 604_800;

/// Schema identifier of the optional live release-trust report that can
/// promote `stage3-live-release-trust` to `Pass`.
pub const LIVE_TRUST_REPORT_SCHEMA: &str = "lbm-live-release-trust/1";

/// Minimum number of verified archive artifacts required by
/// `stage3-live-release-trust`.
pub const LIVE_TRUST_MIN_ARCHIVES: u64 = 3;

/// Schema identifier of the optional fuzz-campaign report that can promote
/// the waived `stage0-72h-fuzz` check to `Pass`.
pub const FUZZ_CAMPAIGN_REPORT_SCHEMA: &str = "lbm-fuzz-campaign/1";

/// Minimum duration per required fuzz target (72 hours).
pub const FUZZ_CAMPAIGN_MIN_SECONDS: u64 = 259_200;

/// Tolerance in seconds accepted between `requested_seconds` and
/// `actual_seconds` of a fuzz target.
pub const FUZZ_CAMPAIGN_DURATION_TOLERANCE_SECONDS: u64 = 60;

/// cargo-fuzz targets that a complete campaign report must cover: the five
/// frozen 0.1 TCB targets plus the six KnotLang / LBM 0.2 Stage A targets
/// required by ADR-034 D9.
pub const FUZZ_CAMPAIGN_REQUIRED_TARGETS: [&str; 11] = [
    "parser",
    "verifier",
    "runtime",
    "capsule",
    "registry",
    "knot_parse",
    "knot_ksir_decode",
    "knot_compile_pipeline",
    "lbm_sc_decode",
    "lbm_sc_verify",
    "lbm_sc_run",
];

/// Schema identifier of the optional independent security-review report that
/// can promote the waived `stage0-external-review` check to `Pass`.
pub const SECURITY_REVIEW_REPORT_SCHEMA: &str = "lbm-security-review/1";

/// TCB crates that a security-review report must declare in scope
/// (`docs/decisions/ADR-020-external-review-waiver.md` and ADR-034 D9).
pub const SECURITY_REVIEW_REQUIRED_SCOPE: [&str; 17] = [
    "lbm-parser",
    "lbm-binary",
    "lbm-canonical",
    "lbm-verifier",
    "lbm-ir",
    "lbm-types",
    "lbm-interpreter",
    "lbm-runtime",
    "lbm-capability",
    "lbm-scp",
    "lbm-evidence",
    "lbm-registry",
    "lbm-sc-core",
    "lbm-sc-verifier",
    "lbm-sc-runtime",
    "knot-sc-lower",
    "knot-compiler",
];

const SHADOW_REPORT_PATH: &str = "tests/shadow/report.json";
const SOAK_REPORT_PATH: &str = "tests/soak/report.json";
const LIVE_TRUST_REPORT_PATH: &str = "tests/live-release-trust/report.json";
const FUZZ_CAMPAIGN_REPORT_PATH: &str = "tests/fuzz-campaign/report.json";
const SECURITY_REVIEW_REPORT_PATH: &str = "tests/security-review/report.json";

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
    /// Evidence is present but malformed, or fails its exit criteria.
    Fail,
    /// Explicitly waived for pilot use by a dated ADR.
    Waived,
    /// Known work that is not yet evidenced or is still below its threshold;
    /// blocks production only.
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
    /// Evidence artifact path relative to the repository root, or `-` when no
    /// evidence artifact exists for the check.
    pub evidence: String,
    /// Observation that explains the status.
    pub detail: String,
    /// Documentation or ADR reference for checks that are not `Pass` (and for
    /// waived checks); `None` for passing checks.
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

/// Result of checking optional evidence against its contract.
enum EvidenceEvaluation {
    /// The artifact is present but violates the schema contract.
    Malformed(String),
    /// The artifact is well formed but does not meet every threshold.
    BelowThreshold(String),
    /// The artifact is well formed and meets every threshold.
    Satisfied(String),
}

/// Static metadata describing an optional evidence-backed check.
struct OptionalCheckSpec {
    id: &'static str,
    stage: &'static str,
    title: &'static str,
    path: &'static str,
    reference: &'static str,
    absent_detail: &'static str,
    absent_status: CheckStatus,
    absent_reference: &'static str,
}

/// State of an optional evidence file on disk.
enum OptionalEvidence {
    /// No file exists at the path.
    Absent,
    /// The file exists but cannot be read or is not valid JSON.
    Malformed(String),
    /// The file exists and parsed as JSON.
    Present(serde_json::Value),
}

fn read_optional_json(root: &Path, rel: &str) -> OptionalEvidence {
    let text = match fs::read_to_string(root.join(rel)) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return OptionalEvidence::Absent;
        }
        Err(error) => {
            return OptionalEvidence::Malformed(format!("cannot read {rel}: {error}"));
        }
    };
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(value) => OptionalEvidence::Present(value),
        Err(error) => OptionalEvidence::Malformed(format!("invalid JSON: {error}")),
    }
}

fn require_object<'a>(
    value: &'a serde_json::Value,
    what: &str,
) -> Result<&'a serde_json::Map<String, serde_json::Value>, String> {
    value
        .as_object()
        .ok_or_else(|| format!("{what} is not a JSON object"))
}

fn require_str<'a>(value: &'a serde_json::Value, field: &str) -> Result<&'a str, String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("field `{field}` is missing or not a string"))
}

fn require_bool(value: &serde_json::Value, field: &str) -> Result<bool, String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| format!("field `{field}` is missing or not a boolean"))
}

fn require_u64(value: &serde_json::Value, field: &str) -> Result<u64, String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| format!("field `{field}` is missing or not an unsigned integer"))
}

fn require_i64(value: &serde_json::Value, field: &str) -> Result<i64, String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_i64)
        .ok_or_else(|| format!("field `{field}` is missing or not a signed integer"))
}

fn require_array<'a>(
    value: &'a serde_json::Value,
    field: &str,
) -> Result<&'a [serde_json::Value], String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_array)
        .map(|items| items.as_slice())
        .ok_or_else(|| format!("field `{field}` is missing or not an array"))
}

fn require_strings<'a>(value: &'a serde_json::Value, field: &str) -> Result<Vec<&'a str>, String> {
    require_array(value, field)?
        .iter()
        .map(|item| {
            item.as_str()
                .ok_or_else(|| format!("field `{field}` contains a non-string entry"))
        })
        .collect()
}

fn release_tag_is_valid(tag: &str) -> bool {
    tag.starts_with('v') && tag.len() > 1
}

struct ShadowFields<'a> {
    schema: &'a str,
    mode: &'a str,
    captured_unique_plans: u64,
    synthetic_unique_plans: u64,
    malformed_records: u64,
    malformed_plans: u64,
    executions: u64,
    host_calls: u64,
    sanitized: bool,
    gate_eligible: bool,
}

fn parse_shadow(value: &serde_json::Value) -> Result<ShadowFields<'_>, String> {
    require_object(value, "shadow report root")?;
    Ok(ShadowFields {
        schema: require_str(value, "schema")?,
        mode: require_str(value, "mode")?,
        captured_unique_plans: require_u64(value, "captured_unique_plans")?,
        synthetic_unique_plans: require_u64(value, "synthetic_unique_plans")?,
        malformed_records: require_u64(value, "malformed_records")?,
        malformed_plans: require_u64(value, "malformed_plans")?,
        executions: require_u64(value, "executions")?,
        host_calls: require_u64(value, "host_calls")?,
        sanitized: require_bool(value, "sanitized")?,
        gate_eligible: require_bool(value, "gate_eligible")?,
    })
}

fn evaluate_shadow(value: &serde_json::Value) -> EvidenceEvaluation {
    let shadow = match parse_shadow(value) {
        Ok(shadow) => shadow,
        Err(reason) => return EvidenceEvaluation::Malformed(reason),
    };
    if shadow.schema != SHADOW_REPORT_SCHEMA {
        return EvidenceEvaluation::Malformed(format!(
            "unexpected schema `{}` (expected `{SHADOW_REPORT_SCHEMA}`)",
            shadow.schema
        ));
    }
    if shadow.mode != "shadow-verification" {
        return EvidenceEvaluation::Malformed(format!(
            "unexpected mode `{}` (expected `shadow-verification`)",
            shadow.mode
        ));
    }
    let meets_threshold = shadow.sanitized
        && shadow.captured_unique_plans >= SHADOW_MIN_CAPTURED_PLANS
        && shadow.malformed_records == 0
        && shadow.malformed_plans == 0
        && shadow.executions == 0
        && shadow.host_calls == 0
        && shadow.gate_eligible;
    if meets_threshold {
        EvidenceEvaluation::Satisfied(format!(
            "evidence present: captured_unique_plans={} (required >= {}); \
             synthetic_unique_plans={}; malformed_records=0; malformed_plans=0; \
             executions=0; host_calls=0; sanitized=true; gate_eligible=true",
            shadow.captured_unique_plans, SHADOW_MIN_CAPTURED_PLANS, shadow.synthetic_unique_plans
        ))
    } else {
        EvidenceEvaluation::BelowThreshold(format!(
            "evidence present: captured_unique_plans={} of required {}; \
             synthetic_unique_plans={}; sanitized={}; malformed_records={}; \
             malformed_plans={}; executions={}; host_calls={}; gate_eligible={}",
            shadow.captured_unique_plans,
            SHADOW_MIN_CAPTURED_PLANS,
            shadow.synthetic_unique_plans,
            shadow.sanitized,
            shadow.malformed_records,
            shadow.malformed_plans,
            shadow.executions,
            shadow.host_calls,
            shadow.gate_eligible
        ))
    }
}

struct SoakFields<'a> {
    schema: &'a str,
    measured_seconds: u64,
    required_seconds: u64,
    failures: usize,
    rss_available: bool,
    rss_growth_bytes: i64,
    rss_growth_limit_bytes: u64,
    module_hash_stable: bool,
    verdicts_stable: bool,
    evidence_digest_stable: bool,
    verifications: u64,
    executions: u64,
    gate_eligible: bool,
}

fn parse_soak(value: &serde_json::Value) -> Result<SoakFields<'_>, String> {
    require_object(value, "soak report root")?;
    let drift = value
        .get("drift")
        .ok_or_else(|| "field `drift` is missing".to_string())?;
    if !drift.is_object() {
        return Err("field `drift` is not a JSON object".to_string());
    }
    Ok(SoakFields {
        schema: require_str(value, "schema")?,
        measured_seconds: require_u64(value, "measured_seconds")?,
        required_seconds: require_u64(value, "required_seconds")?,
        failures: require_strings(value, "failures")?.len(),
        rss_available: require_bool(value, "rss_available")?,
        rss_growth_bytes: require_i64(value, "rss_growth_bytes")?,
        rss_growth_limit_bytes: require_u64(value, "rss_growth_limit_bytes")?,
        module_hash_stable: require_bool(drift, "module_hash_stable")?,
        verdicts_stable: require_bool(drift, "verdicts_stable")?,
        evidence_digest_stable: require_bool(drift, "evidence_digest_stable")?,
        verifications: require_u64(value, "verifications")?,
        executions: require_u64(value, "executions")?,
        gate_eligible: require_bool(value, "gate_eligible")?,
    })
}

fn evaluate_soak(value: &serde_json::Value) -> EvidenceEvaluation {
    let soak = match parse_soak(value) {
        Ok(soak) => soak,
        Err(reason) => return EvidenceEvaluation::Malformed(reason),
    };
    if soak.schema != SOAK_REPORT_SCHEMA {
        return EvidenceEvaluation::Malformed(format!(
            "unexpected schema `{}` (expected `{SOAK_REPORT_SCHEMA}`)",
            soak.schema
        ));
    }
    let rss_within_limit =
        i128::from(soak.rss_growth_bytes) <= i128::from(soak.rss_growth_limit_bytes);
    let meets_threshold = soak.gate_eligible
        && soak.measured_seconds >= SOAK_MIN_SECONDS
        && soak.required_seconds >= SOAK_MIN_SECONDS
        && soak.failures == 0
        && soak.rss_available
        && soak.rss_growth_limit_bytes > 0
        && rss_within_limit
        && soak.module_hash_stable
        && soak.verdicts_stable
        && soak.evidence_digest_stable
        && soak.verifications > 0
        && soak.executions > 0;
    if meets_threshold {
        EvidenceEvaluation::Satisfied(format!(
            "evidence present: measured_seconds={} (required >= {}); \
             declared required_seconds={}; failures=0; rss_available=true; \
             rss_growth_bytes={} within limit {}; drift=[module_hash_stable=true, \
             verdicts_stable=true, evidence_digest_stable=true]; verifications={}; \
             executions={}; gate_eligible=true",
            soak.measured_seconds,
            SOAK_MIN_SECONDS,
            soak.required_seconds,
            soak.rss_growth_bytes,
            soak.rss_growth_limit_bytes,
            soak.verifications,
            soak.executions
        ))
    } else {
        EvidenceEvaluation::BelowThreshold(format!(
            "evidence present: measured_seconds={} of required {} (declared \
             required_seconds={}); failures={}; rss_available={}; \
             rss_growth_bytes={} vs limit {}; drift=[module_hash_stable={}, \
             verdicts_stable={}, evidence_digest_stable={}]; verifications={}; \
             executions={}; gate_eligible={}",
            soak.measured_seconds,
            SOAK_MIN_SECONDS,
            soak.required_seconds,
            soak.failures,
            soak.rss_available,
            soak.rss_growth_bytes,
            soak.rss_growth_limit_bytes,
            soak.module_hash_stable,
            soak.verdicts_stable,
            soak.evidence_digest_stable,
            soak.verifications,
            soak.executions,
            soak.gate_eligible
        ))
    }
}

struct LiveArtifact<'a> {
    _name: &'a str,
    kind: &'a str,
    cosign_ok: bool,
    attestation_ok: bool,
}

struct LiveTrustFields<'a> {
    schema: &'a str,
    tag: &'a str,
    commit: &'a str,
    verified_at_unix: u64,
    artifacts: Vec<LiveArtifact<'a>>,
    archive_count: u64,
    checksums_verified: bool,
    sbom_present: bool,
    all_verified: bool,
    failures: usize,
    gate_eligible: bool,
}

fn parse_live_trust(value: &serde_json::Value) -> Result<LiveTrustFields<'_>, String> {
    require_object(value, "live release-trust report root")?;
    let items = require_array(value, "artifacts")?;
    let mut artifacts = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        if !item.is_object() {
            return Err(format!("artifacts[{index}] is not a JSON object"));
        }
        let name =
            require_str(item, "name").map_err(|reason| format!("artifacts[{index}]: {reason}"))?;
        let kind =
            require_str(item, "kind").map_err(|reason| format!("artifacts[{index}]: {reason}"))?;
        if !matches!(kind, "archive" | "sbom" | "checksums") {
            return Err(format!(
                "artifacts[{index}].kind `{kind}` is not one of archive, sbom or checksums"
            ));
        }
        let cosign_ok = require_bool(item, "cosign_ok")
            .map_err(|reason| format!("artifacts[{index}]: {reason}"))?;
        let attestation_ok = require_bool(item, "attestation_ok")
            .map_err(|reason| format!("artifacts[{index}]: {reason}"))?;
        artifacts.push(LiveArtifact {
            _name: name,
            kind,
            cosign_ok,
            attestation_ok,
        });
    }
    Ok(LiveTrustFields {
        schema: require_str(value, "schema")?,
        tag: require_str(value, "tag")?,
        commit: require_str(value, "commit")?,
        verified_at_unix: require_u64(value, "verified_at_unix")?,
        artifacts,
        archive_count: require_u64(value, "archive_count")?,
        checksums_verified: require_bool(value, "checksums_verified")?,
        sbom_present: require_bool(value, "sbom_present")?,
        all_verified: require_bool(value, "all_verified")?,
        failures: require_strings(value, "failures")?.len(),
        gate_eligible: require_bool(value, "gate_eligible")?,
    })
}

fn evaluate_live_trust(value: &serde_json::Value) -> EvidenceEvaluation {
    let trust = match parse_live_trust(value) {
        Ok(trust) => trust,
        Err(reason) => return EvidenceEvaluation::Malformed(reason),
    };
    if trust.schema != LIVE_TRUST_REPORT_SCHEMA {
        return EvidenceEvaluation::Malformed(format!(
            "unexpected schema `{}` (expected `{LIVE_TRUST_REPORT_SCHEMA}`)",
            trust.schema
        ));
    }
    let archives = trust
        .artifacts
        .iter()
        .filter(|artifact| artifact.kind == "archive")
        .count() as u64;
    let sboms = trust
        .artifacts
        .iter()
        .filter(|artifact| artifact.kind == "sbom")
        .count() as u64;
    let checksums = trust
        .artifacts
        .iter()
        .filter(|artifact| artifact.kind == "checksums")
        .count() as u64;
    let verified = trust
        .artifacts
        .iter()
        .filter(|artifact| artifact.cosign_ok && artifact.attestation_ok)
        .count() as u64;
    let total_artifacts = trust.artifacts.len() as u64;
    let meets_threshold = trust.gate_eligible
        && trust.all_verified
        && trust.checksums_verified
        && trust.sbom_present
        && trust.failures == 0
        && trust.archive_count >= LIVE_TRUST_MIN_ARCHIVES
        && release_tag_is_valid(trust.tag)
        && commit_is_full_lower_hex(trust.commit)
        && trust.verified_at_unix > 0
        && total_artifacts >= LIVE_TRUST_MIN_ARCHIVES
        && verified == total_artifacts
        && archives >= LIVE_TRUST_MIN_ARCHIVES
        && sboms >= 1
        && checksums >= 1
        && archives == trust.archive_count;
    if meets_threshold {
        EvidenceEvaluation::Satisfied(format!(
            "evidence present: archive_count={archive_count}; resolved archive_artifacts={archives}; \
             sbom_artifacts={sboms}; checksums_artifacts={checksums}; \
             artifacts={total_artifacts}; artifacts_verified={verified}; all_verified=true; \
             checksums_verified=true; sbom_present=true; failures=0; tag={tag}; \
             commit={commit}; verified_at_unix={verified_at_unix}; gate_eligible=true",
            archive_count = trust.archive_count,
            tag = trust.tag,
            commit = trust.commit,
            verified_at_unix = trust.verified_at_unix,
        ))
    } else {
        EvidenceEvaluation::BelowThreshold(format!(
            "evidence present: archive_count={archive_count} of required >= {minimum}; \
             resolved archive_artifacts={archives}; sbom_artifacts={sboms}; \
             checksums_artifacts={checksums}; artifacts={total_artifacts}; \
             artifacts_verified={verified}; all_verified={all_verified}; \
             checksums_verified={checksums_verified}; sbom_present={sbom_present}; \
             failures={failures}; tag={tag}; commit={commit}; \
             verified_at_unix={verified_at_unix}; gate_eligible={gate_eligible}",
            minimum = LIVE_TRUST_MIN_ARCHIVES,
            archive_count = trust.archive_count,
            all_verified = trust.all_verified,
            checksums_verified = trust.checksums_verified,
            sbom_present = trust.sbom_present,
            failures = trust.failures,
            tag = trust.tag,
            commit = trust.commit,
            verified_at_unix = trust.verified_at_unix,
            gate_eligible = trust.gate_eligible,
        ))
    }
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn commit_is_full_lower_hex(commit: &str) -> bool {
    is_lower_hex(commit, 40)
}

fn is_iso_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 10
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(u8::is_ascii_digit)
}

struct FuzzTarget<'a> {
    name: &'a str,
    requested_seconds: u64,
    actual_seconds: u64,
    status: &'a str,
    exit_code: i64,
    artifact_count: u64,
    clean: bool,
    crashes: u64,
}

struct FuzzCampaignFields<'a> {
    schema: &'a str,
    git_commit: &'a str,
    rustc: &'a str,
    targets: Vec<FuzzTarget<'a>>,
}

fn parse_fuzz_campaign(value: &serde_json::Value) -> Result<FuzzCampaignFields<'_>, String> {
    require_object(value, "fuzz campaign report root")?;
    let toolchain = value
        .get("toolchain")
        .ok_or_else(|| "field `toolchain` is missing".to_string())?;
    if !toolchain.is_object() {
        return Err("field `toolchain` is not a JSON object".to_string());
    }
    let items = require_array(value, "targets")?;
    let mut targets = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        if !item.is_object() {
            return Err(format!("targets[{index}] is not a JSON object"));
        }
        let context = |reason: String| format!("targets[{index}]: {reason}");
        let stats = item
            .get("stats")
            .ok_or_else(|| context("field `stats` is missing".to_string()))?;
        if !stats.is_object() {
            return Err(context("field `stats` is not a JSON object".to_string()));
        }
        targets.push(FuzzTarget {
            name: require_str(item, "target").map_err(context)?,
            requested_seconds: require_u64(item, "requested_seconds").map_err(context)?,
            actual_seconds: require_u64(item, "actual_seconds").map_err(context)?,
            status: require_str(item, "status").map_err(context)?,
            exit_code: require_i64(item, "exit_code").map_err(context)?,
            artifact_count: require_u64(item, "artifact_count").map_err(context)?,
            clean: require_bool(item, "clean").map_err(context)?,
            crashes: require_u64(stats, "number_of_crashes").map_err(context)?,
        });
    }
    Ok(FuzzCampaignFields {
        schema: require_str(value, "schema")?,
        git_commit: require_str(value, "git_commit")?,
        rustc: require_str(toolchain, "rustc")?,
        targets,
    })
}

fn fuzz_target_is_clean(target: &FuzzTarget<'_>) -> bool {
    target.status == "pass"
        && target.exit_code == 0
        && target.clean
        && target.artifact_count == 0
        && target.crashes == 0
        && target.requested_seconds >= FUZZ_CAMPAIGN_MIN_SECONDS
        && target
            .actual_seconds
            .saturating_add(FUZZ_CAMPAIGN_DURATION_TOLERANCE_SECONDS)
            >= FUZZ_CAMPAIGN_MIN_SECONDS
}

fn evaluate_fuzz_campaign(value: &serde_json::Value) -> EvidenceEvaluation {
    let report = match parse_fuzz_campaign(value) {
        Ok(report) => report,
        Err(reason) => return EvidenceEvaluation::Malformed(reason),
    };
    if report.schema != FUZZ_CAMPAIGN_REPORT_SCHEMA {
        return EvidenceEvaluation::Malformed(format!(
            "unexpected schema `{}` (expected `{FUZZ_CAMPAIGN_REPORT_SCHEMA}`)",
            report.schema
        ));
    }
    let missing: Vec<&str> = FUZZ_CAMPAIGN_REQUIRED_TARGETS
        .iter()
        .copied()
        .filter(|required| !report.targets.iter().any(|target| target.name == *required))
        .collect();
    let present = FUZZ_CAMPAIGN_REQUIRED_TARGETS.len() - missing.len();
    let total = report.targets.len();
    let clean = report
        .targets
        .iter()
        .filter(|target| fuzz_target_is_clean(target))
        .count();
    let min_requested = report
        .targets
        .iter()
        .map(|target| target.requested_seconds)
        .min()
        .unwrap_or(0);
    let min_actual = report
        .targets
        .iter()
        .map(|target| target.actual_seconds)
        .min()
        .unwrap_or(0);
    let crashes: u64 = report.targets.iter().map(|target| target.crashes).sum();
    let artifacts: u64 = report
        .targets
        .iter()
        .map(|target| target.artifact_count)
        .sum();
    let commit_ok = commit_is_full_lower_hex(report.git_commit);
    let rustc_ok = !report.rustc.trim().is_empty();
    let meets =
        !report.targets.is_empty() && missing.is_empty() && clean == total && commit_ok && rustc_ok;
    if meets {
        EvidenceEvaluation::Satisfied(format!(
            "evidence present: targets_clean={clean}/{total}; required_targets_present={present}/{}; \
             min requested_seconds={min_requested} (required >= {FUZZ_CAMPAIGN_MIN_SECONDS}); \
             min actual_seconds={min_actual} (tolerance {FUZZ_CAMPAIGN_DURATION_TOLERANCE_SECONDS}s); \
             crashes=0; artifacts=0; commit={commit}; rustc={rustc}",
            FUZZ_CAMPAIGN_REQUIRED_TARGETS.len(),
            commit = report.git_commit,
            rustc = report.rustc,
        ))
    } else {
        EvidenceEvaluation::BelowThreshold(format!(
            "evidence present: targets_clean={clean}/{total} of required targets {present}/{}; \
             missing_targets=[{missing}]; min requested_seconds={min_requested} of required \
             {FUZZ_CAMPAIGN_MIN_SECONDS}; min actual_seconds={min_actual} (tolerance \
             {FUZZ_CAMPAIGN_DURATION_TOLERANCE_SECONDS}s); crashes={crashes}; artifacts={artifacts}; \
             commit={commit}; commit_ok={commit_ok}; rustc={rustc}; rustc_present={rustc_ok}",
            FUZZ_CAMPAIGN_REQUIRED_TARGETS.len(),
            missing = missing.join(","),
            commit = report.git_commit,
            rustc = report.rustc,
        ))
    }
}

struct SecurityReviewFields<'a> {
    schema: &'a str,
    reviewer: &'a str,
    independent: bool,
    commit: &'a str,
    completed_at: &'a str,
    scope: Vec<&'a str>,
    report_sha256: &'a str,
    findings_total: u64,
    findings_fixed: u64,
    findings_open: u64,
    all_findings_resolved: bool,
}

fn parse_security_review(value: &serde_json::Value) -> Result<SecurityReviewFields<'_>, String> {
    require_object(value, "security review report root")?;
    Ok(SecurityReviewFields {
        schema: require_str(value, "schema")?,
        reviewer: require_str(value, "reviewer")?,
        independent: require_bool(value, "independent")?,
        commit: require_str(value, "commit")?,
        completed_at: require_str(value, "completed_at")?,
        scope: require_strings(value, "scope")?,
        report_sha256: require_str(value, "report_sha256")?,
        findings_total: require_u64(value, "findings_total")?,
        findings_fixed: require_u64(value, "findings_fixed")?,
        findings_open: require_u64(value, "findings_open")?,
        all_findings_resolved: require_bool(value, "all_findings_resolved")?,
    })
}

fn evaluate_security_review(value: &serde_json::Value) -> EvidenceEvaluation {
    let review = match parse_security_review(value) {
        Ok(review) => review,
        Err(reason) => return EvidenceEvaluation::Malformed(reason),
    };
    if review.schema != SECURITY_REVIEW_REPORT_SCHEMA {
        return EvidenceEvaluation::Malformed(format!(
            "unexpected schema `{}` (expected `{SECURITY_REVIEW_REPORT_SCHEMA}`)",
            review.schema
        ));
    }
    let missing: Vec<&str> = SECURITY_REVIEW_REQUIRED_SCOPE
        .iter()
        .copied()
        .filter(|required| !review.scope.iter().any(|item| item == required))
        .collect();
    let present = SECURITY_REVIEW_REQUIRED_SCOPE.len() - missing.len();
    let reviewer_ok = !review.reviewer.trim().is_empty();
    let commit_ok = commit_is_full_lower_hex(review.commit);
    let completed_at_ok = is_iso_date(review.completed_at);
    let report_sha256_ok = is_lower_hex(review.report_sha256, 64);
    let findings_consistent = review
        .findings_fixed
        .checked_add(review.findings_open)
        .is_some_and(|sum| sum == review.findings_total);
    let findings_resolved =
        review.findings_open == 0 && review.all_findings_resolved && findings_consistent;
    let meets = reviewer_ok
        && review.independent
        && commit_ok
        && completed_at_ok
        && report_sha256_ok
        && missing.is_empty()
        && findings_resolved;
    if meets {
        EvidenceEvaluation::Satisfied(format!(
            "evidence present: reviewer={reviewer}; independent=true; completed_at={completed_at}; \
             commit={commit}; scope={present}/{}; findings_total={total}; findings_fixed={fixed}; \
             findings_open=0; all_findings_resolved=true; report_sha256={sha}",
            SECURITY_REVIEW_REQUIRED_SCOPE.len(),
            reviewer = review.reviewer,
            completed_at = review.completed_at,
            commit = review.commit,
            total = review.findings_total,
            fixed = review.findings_fixed,
            sha = review.report_sha256,
        ))
    } else {
        EvidenceEvaluation::BelowThreshold(format!(
            "evidence present: reviewer={reviewer}; reviewer_present={reviewer_ok}; \
             independent={independent}; completed_at={completed_at}; \
             completed_at_ok={completed_at_ok}; commit={commit}; commit_ok={commit_ok}; \
             scope={present}/{}; missing_scope=[{missing}]; findings_total={total}; \
             findings_fixed={fixed}; findings_open={open}; \
             all_findings_resolved={all_resolved}; findings_consistent={findings_consistent}; \
             report_sha256_ok={report_sha256_ok}",
            SECURITY_REVIEW_REQUIRED_SCOPE.len(),
            reviewer = review.reviewer,
            independent = review.independent,
            completed_at = review.completed_at,
            commit = review.commit,
            missing = missing.join(","),
            total = review.findings_total,
            fixed = review.findings_fixed,
            open = review.findings_open,
            all_resolved = review.all_findings_resolved,
        ))
    }
}

fn optional_result_check(
    spec: &OptionalCheckSpec,
    status: CheckStatus,
    detail: String,
) -> GateCheck {
    GateCheck {
        id: spec.id.to_string(),
        stage: spec.stage.to_string(),
        title: spec.title.to_string(),
        status,
        evidence: spec.path.to_string(),
        detail,
        reference: if status == CheckStatus::Pass {
            None
        } else {
            Some(spec.reference.to_string())
        },
    }
}

fn optional_evidence_check(
    root: &Path,
    spec: &OptionalCheckSpec,
    evaluate: fn(&serde_json::Value) -> EvidenceEvaluation,
) -> GateCheck {
    let value = match read_optional_json(root, spec.path) {
        OptionalEvidence::Absent => {
            return GateCheck {
                id: spec.id.to_string(),
                stage: spec.stage.to_string(),
                title: spec.title.to_string(),
                status: spec.absent_status,
                evidence: "-".to_string(),
                detail: spec.absent_detail.to_string(),
                reference: Some(spec.absent_reference.to_string()),
            };
        }
        OptionalEvidence::Malformed(reason) => {
            return optional_result_check(
                spec,
                CheckStatus::Fail,
                format!("malformed evidence at {}: {reason}", spec.path),
            );
        }
        OptionalEvidence::Present(value) => value,
    };
    match evaluate(&value) {
        EvidenceEvaluation::Malformed(reason) => optional_result_check(
            spec,
            CheckStatus::Fail,
            format!("malformed evidence at {}: {reason}", spec.path),
        ),
        EvidenceEvaluation::BelowThreshold(detail) => {
            optional_result_check(spec, CheckStatus::Open, detail)
        }
        EvidenceEvaluation::Satisfied(detail) => {
            optional_result_check(spec, CheckStatus::Pass, detail)
        }
    }
}

const SHADOW_CHECK: OptionalCheckSpec = OptionalCheckSpec {
    id: "stage1-real-traffic",
    stage: "stage1",
    title: "10k+ sanitized real agent plans sampled",
    path: SHADOW_REPORT_PATH,
    reference: "docs/guide/production-validation.md#stage-1",
    absent_detail: "Corpus is deterministic synthetic cases, not captured traffic.",
    absent_status: CheckStatus::Open,
    absent_reference: "docs/guide/production-validation.md#stage-1",
};

const SOAK_CHECK: OptionalCheckSpec = OptionalCheckSpec {
    id: "stage2-soak",
    stage: "stage2",
    title: "7x24 soak with RSS/CPU/latency drift checks",
    path: SOAK_REPORT_PATH,
    reference: "docs/guide/production-validation.md#stage-2",
    absent_detail: "Fault injection is scripted; sustained soak not performed.",
    absent_status: CheckStatus::Open,
    absent_reference: "docs/guide/production-validation.md#stage-2",
};

const LIVE_TRUST_CHECK: OptionalCheckSpec = OptionalCheckSpec {
    id: "stage3-live-release-trust",
    stage: "stage3",
    title: "cosign verify-blob and gh attestation verify on a real release",
    path: LIVE_TRUST_REPORT_PATH,
    reference: "docs/RELEASE.md",
    absent_detail: "Offline integrity proof does not verify certificate chains or OIDC identity.",
    absent_status: CheckStatus::Open,
    absent_reference: "docs/RELEASE.md",
};

const EXTERNAL_REVIEW_CHECK: OptionalCheckSpec = OptionalCheckSpec {
    id: "stage0-external-review",
    stage: "stage0",
    title: "Independent security review of TCB crates",
    path: SECURITY_REVIEW_REPORT_PATH,
    reference: "docs/security/RELEASE-GATE.md#security-review-report",
    absent_detail: "No third-party review performed; pilot-only risk acceptance.",
    absent_status: CheckStatus::Waived,
    absent_reference: "ADR-020",
};

const FUZZ_CAMPAIGN_CHECK: OptionalCheckSpec = OptionalCheckSpec {
    id: "stage0-72h-fuzz",
    stage: "stage0",
    title: "72-hour coverage-guided fuzz campaign clean",
    path: FUZZ_CAMPAIGN_REPORT_PATH,
    reference: "docs/security/RELEASE-GATE.md#fuzz-campaign-report",
    absent_detail: "Campaign tooling prepared; required duration not run.",
    absent_status: CheckStatus::Waived,
    absent_reference: "ADR-023",
};

fn nonlocal_checks(root: &Path) -> Vec<GateCheck> {
    vec![
        optional_evidence_check(root, &EXTERNAL_REVIEW_CHECK, evaluate_security_review),
        optional_evidence_check(root, &FUZZ_CAMPAIGN_CHECK, evaluate_fuzz_campaign),
        optional_evidence_check(root, &SHADOW_CHECK, evaluate_shadow),
        optional_evidence_check(root, &SOAK_CHECK, evaluate_soak),
        status_check(
            "stage3-rollout",
            "stage3",
            "Shadow mode, canary and GA kill switch on real load",
            CheckStatus::Open,
            "SLO baseline is local and synthetic; no production rollout.",
            "docs/guide/production-validation.md#stage-3",
        ),
        optional_evidence_check(root, &LIVE_TRUST_CHECK, evaluate_live_trust),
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
/// Required local evidence must exist and parse; a missing or unparseable
/// required report returns `Err(GateError)`. A `Pilot` verdict is `Ready` when
/// every required local evidence check passes and no check is `Fail`;
/// waivers, open items and optional evidence below threshold are reported but
/// do not block. Optional reports that are present but malformed (bad JSON,
/// wrong schema/mode, missing or wrongly typed fields) are `Fail` in every
/// mode. A `Production` verdict is `Ready` only when every check, including
/// optional evidence-backed checks, is `Pass`.
pub fn evaluate(root: &Path, mode: GateMode) -> Result<GateReport, GateError> {
    let mut checks = evidence_checks(root)?;
    checks.extend(nonlocal_checks(root));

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

    #[test]
    fn live_trust_tag_and_commit_rules_are_strict() {
        assert!(commit_is_full_lower_hex(
            "0123456789abcdef0123456789abcdef01234567"
        ));
        assert!(!commit_is_full_lower_hex(
            "0123456789ABCDEF0123456789ABCDEF01234567"
        ));
        assert!(!commit_is_full_lower_hex(
            "0123456789abcdef0123456789abcdef0123456"
        ));
        assert!(!commit_is_full_lower_hex(
            "0123456789abcdef0123456789abcdef0123456g"
        ));
        assert!(release_tag_is_valid("v0.1.1"));
        assert!(!release_tag_is_valid("0.1.1"));
        assert!(!release_tag_is_valid("v"));
    }
}
