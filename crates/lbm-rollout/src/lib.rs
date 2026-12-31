//! Sanitized graded rollout evidence for the `stage3-rollout` release gate.
//!
//! `docs/operations/PILOT-ROLLOUT.md` §6.2 defines the records an operator must
//! keep for the `shadow` -> `canary` -> `ga-10` -> `ga-50` -> `ga-100` ramp.
//! This crate turns those sanitized per-phase summaries into one
//! `lbm-rollout-report/1` artifact and re-checks every invariant and threshold
//! from the raw fields.
//!
//! The crate captures **operator-recorded summaries only**: it never reads raw
//! traffic, prompts, audit logs or secrets, never signs or fabricates a
//! release, and never promotes a check on the strength of a `gate_eligible`
//! flag. Every threshold is recomputed by both [`check_report_file`] and
//! `lbm-release-gate`; an inconsistent flag is a hard failure. No eligible
//! report is committed by this repository because no real rollout has been
//! performed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Report schema identifier written by [`record_from_phases`].
pub const REPORT_SCHEMA: &str = "lbm-rollout-report/1";
/// Schema identifier of the JSON printed by `check --json`.
pub const CHECK_RESULT_SCHEMA: &str = "lbm-rollout-check/1";
/// Stable report mode expected by the release gate.
pub const MODE: &str = "rollout-evidence";
/// Ordered rollout phases required for gate eligibility.
pub const REQUIRED_PHASES: [&str; 5] = ["shadow", "canary", "ga-10", "ga-50", "ga-100"];
/// Companion artifact paths whose SHA-256 digests must be referenced.
pub const REQUIRED_EVIDENCE_PATHS: [&str; 3] = [
    "tests/shadow/report.json",
    "tests/soak/report.json",
    "tests/live-release-trust/report.json",
];
/// Minimum candidate plans captured in the `shadow` phase (aligned with
/// `SHADOW_MIN_CAPTURED_PLANS`).
pub const MIN_SHADOW_CANDIDATES: u64 = 10_000;
/// Minimum verification sample size per phase.
pub const MIN_VERIFICATION_SAMPLE_SIZE: u64 = 1_000;
/// Maximum accepted verification P99 in microseconds (999 µs, strictly below 1 ms).
pub const MAX_VERIFICATION_P99_MICROS: u64 = 999;
/// Maximum residual shadow false-positive rate in permille (<= 1%).
pub const MAX_SHADOW_FALSE_POSITIVE_RATE_PERMILLE: u64 = 10;
/// Maximum accepted time to stop in a kill-switch drill (5 minutes).
pub const MAX_KILL_SWITCH_STOP_SECONDS: u64 = 300;
/// Maximum length of a free-text field stored in a sanitized report.
pub const MAX_TEXT_CHARS: usize = 256;

/// Errors raised while recording or checking a rollout report.
#[derive(Debug, Error)]
pub enum RolloutError {
    /// The operator input or CLI option is invalid.
    #[error("invalid rollout input: {0}")]
    InvalidInput(String),
    /// A report failed structural validation or tamper detection.
    #[error("rollout report validation failed: {0}")]
    Validation(String),
    /// A filesystem operation failed.
    #[error("filesystem error at {path}: {source}")]
    File {
        /// Affected path.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// JSON serialization failed.
    #[error("serialization failed: {0}")]
    Serialization(String),
}

/// Stable phase identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RolloutPhaseId {
    /// Shadow verification only, no execution.
    Shadow,
    /// Small real-execution canary.
    Canary,
    /// 10% GA ramp.
    #[serde(rename = "ga-10")]
    Ga10,
    /// 50% GA ramp.
    #[serde(rename = "ga-50")]
    Ga50,
    /// 100% GA ramp.
    #[serde(rename = "ga-100")]
    Ga100,
}

impl RolloutPhaseId {
    /// Stable lowercase name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shadow => "shadow",
            Self::Canary => "canary",
            Self::Ga10 => "ga-10",
            Self::Ga50 => "ga-50",
            Self::Ga100 => "ga-100",
        }
    }
}

/// Candidate plan and execution volumes for one phase (counts only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficCounts {
    /// Candidate plans captured.
    pub candidates_captured: u64,
    /// Candidate plans verified.
    pub candidates_verified: u64,
    /// Candidate plans accepted by verification.
    pub candidates_accepted: u64,
    /// Candidate plans rejected by verification.
    pub candidates_rejected: u64,
    /// Programs executed on real traffic.
    pub executions: u64,
    /// Distinct agents or tasks observed (count only, no identifiers).
    pub distinct_agents_or_tasks: u64,
}

/// Verification outcome totals and rejection breakdown for one phase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationCounts {
    /// Rejection counts keyed by stable diagnostic code.
    pub rejections_by_code: BTreeMap<String, u64>,
    /// Number of shadow false-positive labels.
    pub shadow_false_positive_labels: u64,
    /// Residual shadow false-positive rate in permille (0..=1000).
    pub shadow_false_positive_rate_permille: u64,
}

/// Measured SLO values for one phase (`docs/guide/production-validation.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SloMeasurements {
    /// Verification P50 latency in microseconds.
    pub verification_p50_micros: u64,
    /// Verification P95 latency in microseconds.
    pub verification_p95_micros: u64,
    /// Verification P99 latency in microseconds (must be < 1000).
    pub verification_p99_micros: u64,
    /// Verification max latency in microseconds.
    pub verification_max_micros: u64,
    /// Number of verification measurements.
    pub verification_sample_size: u64,
    /// Percentage of executions leaving a verifiable evidence digest (0..=100).
    pub evidence_completeness_percent: u64,
    /// Proof-check turnaround P99 in microseconds.
    pub proof_turnaround_p99_micros: u64,
    /// Property mix checked in this phase (names only).
    pub proof_property_mix: Vec<String>,
    /// Capability-escape incidents (must be 0).
    pub capability_escapes: u64,
}

/// Kill-switch drill record required before canary and before each GA step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillSwitchDrill {
    /// UTC date of the drill (`YYYY-MM-DD`).
    pub date_utc: String,
    /// Actions taken per `PILOT-ROLLOUT.md` §4.4.
    pub action: String,
    /// Seconds needed to stop accepting new work.
    pub time_to_stop_seconds: u64,
    /// Seconds needed to restore normal traffic.
    pub time_to_restore_seconds: u64,
    /// Named authoriser.
    pub authoriser: String,
    /// Whether the drill met its stop and restore targets.
    pub passed: bool,
}

/// Rollback event recorded during a phase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RollbackEvent {
    /// UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub timestamp_utc: String,
    /// Trigger for the rollback.
    pub trigger: String,
    /// Action taken.
    pub action: String,
    /// Whether the event is fully resolved.
    pub resolved: bool,
}

/// Incident or finding reference recorded during a phase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Incident {
    /// Stable incident identifier.
    pub id: String,
    /// Severity label.
    pub severity: String,
    /// Current status.
    pub status: String,
    /// Link or register reference (sanitized).
    pub link: String,
}

/// Accepted deviation or open item recorded during a phase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenItem {
    /// Short description.
    pub description: String,
    /// Who accepted the deviation.
    pub accepted_by: String,
    /// Expiry date in UTC (`YYYY-MM-DD`).
    pub until_utc: String,
}

/// Sanitized operator record for one rollout phase or ramp step (§6.2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutPhase {
    /// Phase identifier.
    pub phase: RolloutPhaseId,
    /// First UTC date of the phase (`YYYY-MM-DD`).
    pub date_start_utc: String,
    /// Last UTC date of the phase (`YYYY-MM-DD`).
    pub date_end_utc: String,
    /// Accountable owner name or role.
    pub owner: String,
    /// Pilot lead sign-off (name and date).
    pub pilot_lead_signoff: String,
    /// Security owner sign-off (name and date).
    pub security_owner_signoff: String,
    /// Approved policy hash for this phase (64 lowercase hex).
    pub policy_hash: String,
    /// Policy signer id used in this phase.
    pub policy_signer_id: String,
    /// Evidence signer id used in this phase.
    pub evidence_signer_id: String,
    /// Broker/host config digest or version in this phase.
    pub broker_config_digest: String,
    /// Candidate and execution volumes.
    pub traffic: TrafficCounts,
    /// Verification counts and rejection breakdown.
    pub verification: VerificationCounts,
    /// Measured SLOs.
    pub slo: SloMeasurements,
    /// Kill-switch drill (required for canary and GA steps).
    pub kill_switch_drill: Option<KillSwitchDrill>,
    /// Rollback events during the phase.
    pub rollback_events: Vec<RollbackEvent>,
    /// Incidents or findings opened during the phase.
    pub incidents: Vec<Incident>,
    /// Open items or accepted deviations.
    pub open_items: Vec<OpenItem>,
}

/// Digest reference to a companion sanitized evidence report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceReference {
    /// Repository-relative report path.
    pub path: String,
    /// SHA-256 of the report file (64 lowercase hex).
    pub sha256: String,
}

/// Aggregated `lbm-rollout-report/1` artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RolloutReport {
    /// Schema identifier ([`REPORT_SCHEMA`]).
    pub schema: String,
    /// Stable mode ([`MODE`]).
    pub mode: String,
    /// Whether the report contains only sanitized summaries.
    pub sanitized: bool,
    /// Published release tag (`v`-prefixed).
    pub tag: String,
    /// Tagged commit (40 lowercase hex characters).
    pub commit: String,
    /// Unix timestamp of report recording.
    pub recorded_at_unix: u64,
    /// Approved `policy_hash` (64 lowercase hex).
    pub policy_hash: String,
    /// Approved policy signer id.
    pub policy_signer_id: String,
    /// Approved evidence signer id.
    pub evidence_signer_id: String,
    /// Approved broker/host config digest (64 lowercase hex) or `"none"`.
    pub broker_config_digest: String,
    /// Agreed proof-check turnaround budget in microseconds.
    pub proof_turnaround_budget_micros: u64,
    /// Sanitized phase records in chronological order.
    pub phases: Vec<RolloutPhase>,
    /// Companion evidence references with computed SHA-256 digests.
    pub evidence_references: Vec<EvidenceReference>,
    /// Observed verification or evidence failures (any entry blocks eligibility).
    pub failures: Vec<String>,
    /// Recomputed eligibility; `lbm-release-gate` ignores this flag and
    /// recomputes every threshold from the raw fields.
    pub gate_eligible: bool,
}

/// Result printed by `lbm-rollout check --json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResult {
    /// Schema identifier ([`CHECK_RESULT_SCHEMA`]).
    pub schema: String,
    /// Report path that was checked.
    pub report: String,
    /// Whether the report is structurally valid and free of tampering.
    pub valid: bool,
    /// Whether every rollout threshold is satisfied.
    pub gate_eligible: bool,
    /// Unmet thresholds or validation errors.
    pub failures: Vec<String>,
}

/// Operator-supplied options for [`record_from_phases`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordOptions {
    /// Published release tag.
    pub tag: String,
    /// Tagged commit.
    pub commit: String,
    /// Approved policy hash.
    pub policy_hash: String,
    /// Approved policy signer id.
    pub policy_signer_id: String,
    /// Approved evidence signer id.
    pub evidence_signer_id: String,
    /// Approved broker/host config digest (64 lowercase hex) or `"none"`.
    pub broker_config_digest: String,
    /// Agreed proof-check turnaround budget in microseconds.
    pub proof_turnaround_budget_micros: u64,
    /// Optional explicit recording timestamp for deterministic fixtures.
    pub recorded_at_unix: Option<u64>,
    /// Companion evidence references (path and computed SHA-256).
    pub evidence_refs: Vec<EvidenceReference>,
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn is_safe_text(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_TEXT_CHARS
        && value
            .chars()
            .all(|c| !c.is_control() && c != '\u{2028}' && c != '\u{2029}')
}

fn is_utc_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let year = value[0..4].parse::<u32>().unwrap_or(0);
    let month = value[5..7].parse::<u32>().unwrap_or(0);
    let day = value[8..10].parse::<u32>().unwrap_or(0);
    if !(1..=12).contains(&month) || !(2020..=2999).contains(&year) {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

fn is_utc_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 20
        || bytes[10] != b'T'
        || bytes[19] != b'Z'
        || !is_utc_date(&value[0..10])
        || !bytes[11..13].iter().all(u8::is_ascii_digit)
        || !bytes[14..16].iter().all(u8::is_ascii_digit)
        || !bytes[17..19].iter().all(u8::is_ascii_digit)
    {
        return false;
    }
    let hour = value[11..13].parse::<u32>().unwrap_or(99);
    let minute = value[14..16].parse::<u32>().unwrap_or(99);
    let second = value[17..19].parse::<u32>().unwrap_or(99);
    hour < 24 && minute < 60 && second < 60
}

fn is_safe_path(value: &str) -> bool {
    !value.is_empty()
        && is_safe_text(value)
        && !value.starts_with('/')
        && !value.contains('\\')
        && !value.split('/').any(|part| part == ".." || part.is_empty())
}

fn require_safe_text(value: &str, field: &str, errors: &mut Vec<String>) {
    if !is_safe_text(value) {
        errors.push(format!(
            "{field} is empty, too long or contains control characters"
        ));
    }
}

fn validate_traffic(traffic: &TrafficCounts, errors: &mut Vec<String>) {
    if traffic.candidates_verified > traffic.candidates_captured {
        errors.push("traffic.candidates_verified exceeds candidates_captured".to_string());
    }
    if traffic.candidates_accepted + traffic.candidates_rejected != traffic.candidates_verified {
        errors.push("traffic.candidates_verified must equal accepted + rejected".to_string());
    }
    if traffic.executions > traffic.candidates_accepted {
        errors.push("traffic.executions exceeds candidates_accepted".to_string());
    }
    if traffic.distinct_agents_or_tasks == 0 {
        errors.push("traffic.distinct_agents_or_tasks must be positive".to_string());
    }
}

fn validate_slo(slo: &SloMeasurements, errors: &mut Vec<String>) {
    if slo.verification_p50_micros > slo.verification_p95_micros
        || slo.verification_p95_micros > slo.verification_p99_micros
        || slo.verification_p99_micros > slo.verification_max_micros
    {
        errors.push(
            "slo verification percentiles are not ordered (p50 <= p95 <= p99 <= max)".to_string(),
        );
    }
    if slo.evidence_completeness_percent > 100 {
        errors.push("slo.evidence_completeness_percent exceeds 100".to_string());
    }
    if slo.proof_property_mix.is_empty()
        || slo
            .proof_property_mix
            .iter()
            .any(|property| !is_safe_text(property))
    {
        errors.push(
            "slo.proof_property_mix must be a non-empty list of safe property names".to_string(),
        );
    }
}

fn validate_drill(drill: &KillSwitchDrill, errors: &mut Vec<String>) {
    if !is_utc_date(&drill.date_utc) {
        errors.push("kill_switch_drill.date_utc is not a valid UTC date".to_string());
    }
    require_safe_text(&drill.action, "kill_switch_drill.action", errors);
    require_safe_text(&drill.authoriser, "kill_switch_drill.authoriser", errors);
    if drill.time_to_restore_seconds == 0 {
        errors.push("kill_switch_drill.time_to_restore_seconds must be positive".to_string());
    }
}

fn validate_phase(phase: &RolloutPhase, errors: &mut Vec<String>) {
    let prefix = format!("phase {}", phase.phase.as_str());
    if !is_utc_date(&phase.date_start_utc) || !is_utc_date(&phase.date_end_utc) {
        errors.push(format!("{prefix}: invalid UTC date range"));
    } else if phase.date_start_utc > phase.date_end_utc {
        errors.push(format!("{prefix}: date_start_utc is after date_end_utc"));
    }
    require_safe_text(&phase.owner, &format!("{prefix}.owner"), errors);
    require_safe_text(
        &phase.pilot_lead_signoff,
        &format!("{prefix}.pilot_lead_signoff"),
        errors,
    );
    require_safe_text(
        &phase.security_owner_signoff,
        &format!("{prefix}.security_owner_signoff"),
        errors,
    );
    if !is_lower_hex(&phase.policy_hash, 64) {
        errors.push(format!(
            "{prefix}.policy_hash is not 64 lowercase hex characters"
        ));
    }
    require_safe_text(
        &phase.policy_signer_id,
        &format!("{prefix}.policy_signer_id"),
        errors,
    );
    require_safe_text(
        &phase.evidence_signer_id,
        &format!("{prefix}.evidence_signer_id"),
        errors,
    );
    if !is_lower_hex(&phase.broker_config_digest, 64) {
        errors.push(format!(
            "{prefix}.broker_config_digest is not 64 lowercase hex characters"
        ));
    }
    if phase.verification.shadow_false_positive_rate_permille > 1000 {
        errors.push(format!(
            "{prefix}.verification.shadow_false_positive_rate_permille exceeds 1000"
        ));
    }
    let code_sum: u64 = phase
        .verification
        .rejections_by_code
        .values()
        .copied()
        .sum();
    if code_sum != phase.traffic.candidates_rejected {
        errors.push(format!(
            "{prefix}: sum of rejections_by_code ({code_sum}) must equal candidates_rejected ({})",
            phase.traffic.candidates_rejected
        ));
    }
    for code in phase.verification.rejections_by_code.keys() {
        if !is_safe_text(code) {
            errors.push(format!("{prefix}: invalid rejection code"));
        }
    }
    validate_traffic(&phase.traffic, errors);
    validate_slo(&phase.slo, errors);
    if let Some(drill) = &phase.kill_switch_drill {
        validate_drill(drill, errors);
    }
    for event in &phase.rollback_events {
        if !is_utc_timestamp(&event.timestamp_utc) {
            errors.push(format!("{prefix}: invalid rollback timestamp_utc"));
        }
        require_safe_text(
            &event.trigger,
            &format!("{prefix}.rollback.trigger"),
            errors,
        );
        require_safe_text(&event.action, &format!("{prefix}.rollback.action"), errors);
    }
    for incident in &phase.incidents {
        require_safe_text(&incident.id, &format!("{prefix}.incident.id"), errors);
        require_safe_text(
            &incident.severity,
            &format!("{prefix}.incident.severity"),
            errors,
        );
        require_safe_text(
            &incident.status,
            &format!("{prefix}.incident.status"),
            errors,
        );
        require_safe_text(&incident.link, &format!("{prefix}.incident.link"), errors);
    }
    for item in &phase.open_items {
        require_safe_text(
            &item.description,
            &format!("{prefix}.open_item.description"),
            errors,
        );
        require_safe_text(
            &item.accepted_by,
            &format!("{prefix}.open_item.accepted_by"),
            errors,
        );
        if !is_utc_date(&item.until_utc) {
            errors.push(format!("{prefix}: invalid open_item.until_utc"));
        }
    }
}

/// Recompute every rollout threshold from the raw fields of a structurally
/// valid report. An empty list means the report is gate eligible.
pub fn evaluate_report(report: &RolloutReport) -> Vec<String> {
    let mut failures = Vec::new();
    if !report.sanitized {
        failures.push("report is not marked sanitized".to_string());
    }
    if !report.failures.is_empty() {
        failures.push(format!(
            "report records {} failure(s)",
            report.failures.len()
        ));
    }
    if report.phases.len() != REQUIRED_PHASES.len() {
        failures.push(format!(
            "phases={} of required {} ({})",
            report.phases.len(),
            REQUIRED_PHASES.len(),
            REQUIRED_PHASES.join(",")
        ));
    }
    for path in REQUIRED_EVIDENCE_PATHS {
        if !report.evidence_references.iter().any(|r| r.path == path) {
            failures.push(format!("missing companion evidence reference `{path}`"));
        }
    }
    for (index, phase) in report.phases.iter().enumerate() {
        let prefix = format!("phase {}", phase.phase.as_str());
        if phase.phase.as_str() != REQUIRED_PHASES[index] {
            failures.push(format!(
                "{prefix}: expected phase {}",
                REQUIRED_PHASES[index]
            ));
        }
        if phase.phase == RolloutPhaseId::Shadow
            && phase.traffic.candidates_captured < MIN_SHADOW_CANDIDATES
        {
            failures.push(format!(
                "{prefix}: candidates_captured={} of required >= {}",
                phase.traffic.candidates_captured, MIN_SHADOW_CANDIDATES
            ));
        }
        if phase.traffic.candidates_captured == 0 {
            failures.push(format!("{prefix}: no captured traffic"));
        }
        if phase.slo.verification_sample_size < MIN_VERIFICATION_SAMPLE_SIZE {
            failures.push(format!(
                "{prefix}: verification_sample_size={} of required >= {}",
                phase.slo.verification_sample_size, MIN_VERIFICATION_SAMPLE_SIZE
            ));
        }
        if phase.slo.verification_p99_micros > MAX_VERIFICATION_P99_MICROS {
            failures.push(format!(
                "{prefix}: verification_p99_micros={} (required < {})",
                phase.slo.verification_p99_micros,
                MAX_VERIFICATION_P99_MICROS + 1
            ));
        }
        if phase.slo.evidence_completeness_percent != 100 {
            failures.push(format!(
                "{prefix}: evidence_completeness_percent={} (required 100)",
                phase.slo.evidence_completeness_percent
            ));
        }
        if phase.slo.proof_turnaround_p99_micros > report.proof_turnaround_budget_micros {
            failures.push(format!(
                "{prefix}: proof_turnaround_p99_micros={} exceeds budget {}",
                phase.slo.proof_turnaround_p99_micros, report.proof_turnaround_budget_micros
            ));
        }
        if phase.slo.capability_escapes != 0 {
            failures.push(format!(
                "{prefix}: capability_escapes={} (required 0)",
                phase.slo.capability_escapes
            ));
        }
        if phase.verification.shadow_false_positive_rate_permille
            > MAX_SHADOW_FALSE_POSITIVE_RATE_PERMILLE
        {
            failures.push(format!(
                "{prefix}: shadow_false_positive_rate_permille={} (required <= {})",
                phase.verification.shadow_false_positive_rate_permille,
                MAX_SHADOW_FALSE_POSITIVE_RATE_PERMILLE
            ));
        }
        if phase.phase != RolloutPhaseId::Shadow {
            match &phase.kill_switch_drill {
                Some(drill)
                    if drill.passed
                        && drill.time_to_stop_seconds <= MAX_KILL_SWITCH_STOP_SECONDS => {}
                Some(drill) => failures.push(format!(
                    "{prefix}: kill-switch drill failed (passed={}, time_to_stop_seconds={})",
                    drill.passed, drill.time_to_stop_seconds
                )),
                None => failures.push(format!("{prefix}: kill-switch drill is missing")),
            }
        }
        if phase.rollback_events.iter().any(|event| !event.resolved) {
            failures.push(format!("{prefix}: unresolved rollback event"));
        }
        if !phase.incidents.is_empty() {
            failures.push(format!(
                "{prefix}: {} incident(s) or finding(s) recorded",
                phase.incidents.len()
            ));
        }
        if !phase.open_items.is_empty() {
            failures.push(format!(
                "{prefix}: {} open item(s) or deviation(s) recorded",
                phase.open_items.len()
            ));
        }
    }
    failures
}

fn validate_evidence_refs(report: &RolloutReport, errors: &mut Vec<String>) {
    let mut seen = BTreeMap::new();
    for reference in &report.evidence_references {
        if !is_safe_path(&reference.path) {
            errors.push("evidence reference path is unsafe or malformed".to_string());
        }
        if !is_lower_hex(&reference.sha256, 64) {
            errors.push("evidence reference sha256 is not 64 lowercase hex characters".to_string());
        }
        if seen.insert(reference.path.as_str(), ()).is_some() {
            errors.push(format!("duplicate evidence reference `{}`", reference.path));
        }
    }
}

fn validate_report_structure(report: &RolloutReport) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    if report.schema != REPORT_SCHEMA {
        errors.push(format!(
            "unexpected schema `{}` (expected `{REPORT_SCHEMA}`)",
            report.schema
        ));
    }
    if report.mode != MODE {
        errors.push(format!(
            "unexpected mode `{}` (expected `{MODE}`)",
            report.mode
        ));
    }
    if report.tag.len() <= 1 || !report.tag.starts_with('v') || !is_safe_text(&report.tag) {
        errors.push("tag must start with 'v' and contain a safe name".to_string());
    }
    if !is_lower_hex(&report.commit, 40) {
        errors.push("commit is not 40 lowercase hex characters".to_string());
    }
    if report.recorded_at_unix == 0 {
        errors.push("recorded_at_unix must be positive".to_string());
    }
    if !is_lower_hex(&report.policy_hash, 64) {
        errors.push("policy_hash is not 64 lowercase hex characters".to_string());
    }
    require_safe_text(&report.policy_signer_id, "policy_signer_id", &mut errors);
    require_safe_text(
        &report.evidence_signer_id,
        "evidence_signer_id",
        &mut errors,
    );
    if report.broker_config_digest != "none" && !is_lower_hex(&report.broker_config_digest, 64) {
        errors
            .push("broker_config_digest is not 'none' or 64 lowercase hex characters".to_string());
    }
    if report.proof_turnaround_budget_micros == 0 {
        errors.push("proof_turnaround_budget_micros must be positive".to_string());
    }
    if report.phases.is_empty() {
        errors.push("phases must not be empty".to_string());
    }
    for (index, phase) in report.phases.iter().enumerate() {
        if index < REQUIRED_PHASES.len() && phase.phase.as_str() != REQUIRED_PHASES[index] {
            errors.push(format!(
                "phase {index} is `{}`, expected `{}`",
                phase.phase.as_str(),
                REQUIRED_PHASES[index]
            ));
        }
        if phase.phase.as_str() == "shadow" && index != 0 {
            errors.push("phase shadow must be first".to_string());
        }
        if phase.policy_hash != report.policy_hash {
            errors.push(format!("phase {} policy_hash drift", phase.phase.as_str()));
        }
        if phase.policy_signer_id != report.policy_signer_id {
            errors.push(format!(
                "phase {} policy_signer_id drift",
                phase.phase.as_str()
            ));
        }
        if phase.evidence_signer_id != report.evidence_signer_id {
            errors.push(format!(
                "phase {} evidence_signer_id drift",
                phase.phase.as_str()
            ));
        }
        if phase.broker_config_digest != report.broker_config_digest {
            errors.push(format!(
                "phase {} broker_config_digest drift",
                phase.phase.as_str()
            ));
        }
        if index > 0 {
            let previous = &report.phases[index - 1];
            if phase.date_start_utc < previous.date_end_utc {
                errors.push(format!(
                    "phase {} starts before phase {} ends",
                    phase.phase.as_str(),
                    previous.phase.as_str()
                ));
            }
        }
        validate_phase(phase, &mut errors);
    }
    validate_evidence_refs(report, &mut errors);
    let expected_eligible = evaluate_report(report).is_empty();
    if report.gate_eligible != expected_eligible {
        errors.push(format!(
            "gate_eligible={} does not match recomputed eligibility {}",
            report.gate_eligible, expected_eligible
        ));
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

/// Validate a parsed report's structure, invariants and `gate_eligible` flag.
pub fn validate_report(report: &RolloutReport) -> Result<(), Vec<String>> {
    validate_report_structure(report)
}

/// Record a `lbm-rollout-report/1` from sanitized phase records.
pub fn record_from_phases(
    phases: Vec<RolloutPhase>,
    options: &RecordOptions,
) -> Result<RolloutReport, RolloutError> {
    if phases.is_empty() {
        return Err(RolloutError::InvalidInput(
            "at least one rollout phase record is required".to_string(),
        ));
    }
    if options.tag.len() <= 1 || !options.tag.starts_with('v') || !is_safe_text(&options.tag) {
        return Err(RolloutError::InvalidInput("invalid --tag".to_string()));
    }
    if !is_lower_hex(&options.commit, 40) {
        return Err(RolloutError::InvalidInput("invalid --commit".to_string()));
    }
    if !is_lower_hex(&options.policy_hash, 64)
        || !is_safe_text(&options.policy_signer_id)
        || !is_safe_text(&options.evidence_signer_id)
        || (options.broker_config_digest != "none"
            && !is_lower_hex(&options.broker_config_digest, 64))
        || options.proof_turnaround_budget_micros == 0
    {
        return Err(RolloutError::InvalidInput(
            "invalid policy/signer/broker/budget options".to_string(),
        ));
    }
    let mut report = RolloutReport {
        schema: REPORT_SCHEMA.to_string(),
        mode: MODE.to_string(),
        sanitized: true,
        tag: options.tag.clone(),
        commit: options.commit.clone(),
        recorded_at_unix: match options.recorded_at_unix {
            Some(value) if value > 0 => value,
            Some(_) => {
                return Err(RolloutError::InvalidInput(
                    "recorded_at_unix must be positive".to_string(),
                ));
            }
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|error| RolloutError::InvalidInput(error.to_string()))?
                .as_secs(),
        },
        policy_hash: options.policy_hash.clone(),
        policy_signer_id: options.policy_signer_id.clone(),
        evidence_signer_id: options.evidence_signer_id.clone(),
        broker_config_digest: options.broker_config_digest.clone(),
        proof_turnaround_budget_micros: options.proof_turnaround_budget_micros,
        phases,
        evidence_references: options.evidence_refs.clone(),
        failures: Vec::new(),
        gate_eligible: false,
    };
    report.gate_eligible = evaluate_report(&report).is_empty();
    if let Err(errors) = validate_report_structure(&report) {
        return Err(RolloutError::Validation(errors.join("; ")));
    }
    Ok(report)
}

/// Compute the SHA-256 of a companion evidence file (lowercase hex).
pub fn sha256_file(path: &Path) -> Result<String, RolloutError> {
    let bytes = fs::read(path).map_err(|source| RolloutError::File {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

/// Pretty-print a rollout report as JSON.
pub fn report_json(report: &RolloutReport) -> Result<String, RolloutError> {
    serde_json::to_string_pretty(report)
        .map_err(|error| RolloutError::Serialization(error.to_string()))
}

/// Pretty-print a check result as JSON.
pub fn check_result_json(result: &CheckResult) -> Result<String, RolloutError> {
    serde_json::to_string_pretty(result)
        .map_err(|error| RolloutError::Serialization(error.to_string()))
}

/// Write a rollout report to `path`, creating parent directories as needed.
pub fn write_report(path: &Path, report: &RolloutReport) -> Result<(), RolloutError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| RolloutError::File {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let text = report_json(report)?;
    fs::write(path, text).map_err(|source| RolloutError::File {
        path: path.to_path_buf(),
        source,
    })
}

/// Parse and validate a rollout report file, recomputing its eligibility.
pub fn check_report_file(path: &Path) -> Result<CheckResult, RolloutError> {
    let text = fs::read_to_string(path).map_err(|source| RolloutError::File {
        path: path.to_path_buf(),
        source,
    })?;
    let report: RolloutReport = serde_json::from_str(&text)
        .map_err(|error| RolloutError::InvalidInput(format!("invalid report JSON: {error}")))?;
    let structure = validate_report(&report);
    let gate_eligible = structure.is_ok() && evaluate_report(&report).is_empty();
    let failures = match &structure {
        Ok(()) => evaluate_report(&report),
        Err(errors) => errors.clone(),
    };
    Ok(CheckResult {
        schema: CHECK_RESULT_SCHEMA.to_string(),
        report: path.to_string_lossy().to_string(),
        valid: structure.is_ok(),
        gate_eligible,
        failures,
    })
}
