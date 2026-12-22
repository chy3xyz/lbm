//! Shadow-mode verification gateway for untrusted agent `ProgramPlan` traffic.
//!
//! The gateway consumes candidate plans as JSONL records, runs each unique
//! plan through the same deny-all path a commit-zone gateway uses
//! (`ProgramPlan::from_json` → [`lbm_generator::lower_plan`] →
//! [`lbm_canonical::canonicalize`] → [`lbm_verifier::verify`] under
//! [`VerifyPolicy::default`]), and emits one deterministic-structured
//! `lbm-shadow-report/1` summary: acceptance/rejection counts, rejection
//! diagnostics, latency percentiles and gate eligibility.
//!
//! It **never** executes a module and **never** calls a capability host:
//! `executions` and `host_calls` in every report are always `0`. It does not
//! depend on the runtime or interpreter crates. Whether the input corpus was
//! sanitized is an operator declaration (`sanitized` flag); this tool records
//! the declaration but cannot verify it.
//!
//! See `docs/guide/SHADOW-GATEWAY.md` for scope, schema and the real-traffic
//! ingestion runbook.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use lbm_canonical::canonicalize;
use lbm_generator::{ProgramPlan, lower_plan};
use lbm_ir::IntentContract;
use lbm_verifier::{VerifyPolicy, verify};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Report schema identifier written into every report.
pub const REPORT_SCHEMA: &str = "lbm-shadow-report/1";
/// Report mode tag; the gateway has exactly one mode.
pub const REPORT_MODE: &str = "shadow-verification";
/// Minimum number of unique captured plans required for gate eligibility.
pub const MIN_CAPTURED_PLANS: usize = 10_000;
/// Shadow mode never executes a module.
pub const EXECUTIONS: usize = 0;
/// Shadow mode never calls a capability host.
pub const HOST_CALLS: usize = 0;

/// Origin of one input record's plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanSource {
    /// Plan captured from real agent traffic (after operator sanitization).
    Captured,
    /// Plan that was generated or authored synthetically.
    Synthetic,
}

impl PlanSource {
    /// Stable lowercase name used in input records.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Captured => "captured",
            Self::Synthetic => "synthetic",
        }
    }

    /// Parse the `source` field of an input record.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "captured" => Some(Self::Captured),
            "synthetic" => Some(Self::Synthetic),
            _ => None,
        }
    }
}

/// Operator-supplied expectation about a plan's verification outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedOutcome {
    /// The operator expects the deny-all verifier to accept the plan.
    Accept,
    /// The operator expects the deny-all verifier to reject the plan.
    Reject,
}

impl ExpectedOutcome {
    /// Stable lowercase name used in input records.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Reject => "reject",
        }
    }

    /// Parse the optional `expected` field of an input record.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "accept" => Some(Self::Accept),
            "reject" => Some(Self::Reject),
            _ => None,
        }
    }
}

/// Composition of the unique plans in a corpus.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Provenance {
    /// All unique plans came from captured traffic.
    Captured,
    /// Unique plans include both captured and synthetic plans.
    Mixed,
    /// No unique plan came from captured traffic.
    Synthetic,
}

/// Per-unique-plan latency summary in microseconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LatencySummary {
    /// Number of timed unique plans (equals `unique_plans`).
    pub samples: usize,
    /// Nearest-rank 50th percentile in microseconds.
    pub p50_us: u64,
    /// Nearest-rank 99th percentile in microseconds.
    pub p99_us: u64,
    /// Maximum observed latency in microseconds.
    pub max_us: u64,
}

/// One `lbm-shadow-report/1` report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// Schema identifier; always [`REPORT_SCHEMA`].
    pub schema: String,
    /// Mode tag; always [`REPORT_MODE`].
    pub mode: String,
    /// Composition of the unique plans by source.
    pub provenance: Provenance,
    /// Non-blank input lines read.
    pub records_total: usize,
    /// Records rejected before deduplication (bad JSON, id, source, expected or plan).
    pub malformed_records: usize,
    /// Valid records whose plan hash was already seen (first occurrence wins).
    pub duplicate_plans: usize,
    /// Unique valid plans that reached the verification pipeline.
    pub unique_plans: usize,
    /// Unique plans whose first occurrence declared `source: "captured"`.
    pub captured_unique_plans: usize,
    /// Unique plans whose first occurrence declared `source: "synthetic"`.
    pub synthetic_unique_plans: usize,
    /// Unique plans accepted by the deny-all verifier.
    pub accepted: usize,
    /// Unique plans rejected by the deny-all verifier.
    pub rejected: usize,
    /// Unique plans that failed plan parse, lowering or canonicalization.
    pub malformed_plans: usize,
    /// Operator declaration that the input was sanitized (not verifiable here).
    pub sanitized: bool,
    /// Unique plans carrying an `expected` label.
    pub labeled: usize,
    /// Labeled `accept` plans that were rejected or failed to parse.
    pub false_positives: usize,
    /// Labeled `reject` plans that were accepted.
    pub false_negatives: usize,
    /// Modules executed; always `0`.
    pub executions: usize,
    /// Host capability calls; always `0`.
    pub host_calls: usize,
    /// Diagnostic code → number of rejected unique plans emitting it (sorted by code).
    pub rejection_codes: BTreeMap<String, usize>,
    /// Latency summary over unique plans.
    pub latency: LatencySummary,
    /// Whether the report satisfies the Stage 1 gate eligibility rule.
    pub gate_eligible: bool,
}

/// Error returned when loading and validating a report fails.
#[derive(Debug, Error)]
pub enum ReportError {
    /// The text was not a well-formed `lbm-shadow-report/1` JSON document.
    #[error("report JSON is invalid: {0}")]
    Json(#[from] serde_json::Error),
    /// The report parsed but violated schema invariants or the gate rule.
    #[error("report failed validation: {}", .0.join("; "))]
    Invalid(Vec<String>),
}

/// Compute the plan deduplication hash: SHA-256 of the deterministic JSON
/// serialization of the plan value, lowercase hex.
pub fn plan_hash(plan: &Value) -> Result<String, serde_json::Error> {
    let bytes = serde_json::to_vec(plan)?;
    Ok(hex::encode(Sha256::digest(&bytes)))
}

/// Source count composition.
pub fn provenance_for(captured_unique_plans: usize, synthetic_unique_plans: usize) -> Provenance {
    if captured_unique_plans > 0 && synthetic_unique_plans == 0 {
        Provenance::Captured
    } else if captured_unique_plans > 0 {
        Provenance::Mixed
    } else {
        Provenance::Synthetic
    }
}

/// Stage 1 gate eligibility rule.
///
/// Eligible only when at least [`MIN_CAPTURED_PLANS`] unique plans were
/// declared `captured`, the operator declared the corpus sanitized, no record
/// or plan was malformed, nothing was executed, no host was called, and every
/// unique plan received a definite verifier verdict.
#[allow(clippy::too_many_arguments)]
pub fn gate_eligible(
    sanitized: bool,
    captured_unique_plans: usize,
    malformed_records: usize,
    malformed_plans: usize,
    executions: usize,
    host_calls: usize,
    accepted: usize,
    rejected: usize,
    unique_plans: usize,
) -> bool {
    captured_unique_plans >= MIN_CAPTURED_PLANS
        && sanitized
        && malformed_records == 0
        && malformed_plans == 0
        && executions == 0
        && host_calls == 0
        && accepted.checked_add(rejected) == Some(unique_plans)
}

/// Nearest-rank percentile over sorted samples. `percentile` is clamped to
/// `1..=100`; an empty slice yields `0`.
pub fn nearest_rank(sorted: &[u64], percentile: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let p = percentile.clamp(1, 100) as u128;
    let count = sorted.len() as u128;
    let rank = (count * p).div_ceil(100);
    let index = rank.max(1).min(count) as usize - 1;
    sorted[index]
}

/// Summarize per-plan latencies (microseconds). Sorts `samples` in place.
pub fn summarize_latency(samples: &mut [u64]) -> LatencySummary {
    samples.sort_unstable();
    LatencySummary {
        samples: samples.len(),
        p50_us: nearest_rank(samples, 50),
        p99_us: nearest_rank(samples, 99),
        max_us: samples.last().copied().unwrap_or(0),
    }
}

fn intent() -> IntentContract {
    IntentContract {
        intent_id: "intent.lbm.shadow".into(),
        goal: "untrusted agent plan under a deny-all shadow gateway".into(),
        input_contract: "none".into(),
        output_contract: "bytes or u64".into(),
        policy_hash: None,
    }
}

struct Record {
    source: PlanSource,
    plan: Value,
    expected: Option<ExpectedOutcome>,
}

fn parse_record_line(line: &str) -> Result<Record, &'static str> {
    let value: Value = serde_json::from_str(line).map_err(|_| "invalid JSON")?;
    let object = value.as_object().ok_or("record must be a JSON object")?;
    object
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
        .ok_or("missing id")?;
    let source = match object.get("source") {
        None => PlanSource::Synthetic,
        Some(value) => {
            let text = value.as_str().ok_or("bad source")?;
            PlanSource::parse(text).ok_or("bad source")?
        }
    };
    let expected = match object.get("expected") {
        None => None,
        Some(value) => {
            let text = value.as_str().ok_or("bad expected")?;
            Some(ExpectedOutcome::parse(text).ok_or("bad expected")?)
        }
    };
    let plan = match (object.get("plan"), object.get("plan_json")) {
        (Some(plan), None) => plan.clone(),
        (None, Some(Value::String(text))) => {
            serde_json::from_str::<Value>(text).map_err(|_| "invalid plan_json")?
        }
        (None, Some(_)) => return Err("plan_json must be a string"),
        _ => return Err("record must carry exactly one of plan or plan_json"),
    };
    if !plan.is_object() {
        return Err("plan must be a JSON object");
    }
    Ok(Record {
        source,
        plan,
        expected,
    })
}

enum PlanOutcome {
    Accepted,
    Rejected(Vec<String>),
    Malformed,
}

fn verify_plan(plan: &Value) -> PlanOutcome {
    let plan_json = match serde_json::to_string(plan) {
        Ok(text) => text,
        Err(_) => return PlanOutcome::Malformed,
    };
    let parsed = match ProgramPlan::from_json(&plan_json) {
        Ok(plan) => plan,
        Err(_) => return PlanOutcome::Malformed,
    };
    let module = match lower_plan(&parsed, &intent()) {
        Ok(module) => module,
        Err(_) => return PlanOutcome::Malformed,
    };
    let canonical = match canonicalize(module) {
        Ok(canonical) => canonical,
        Err(_) => return PlanOutcome::Malformed,
    };
    match verify(&canonical, &VerifyPolicy::default()) {
        Ok(_) => PlanOutcome::Accepted,
        Err(error) => {
            let mut codes: Vec<String> = error
                .diagnostics()
                .iter()
                .map(|diagnostic| diagnostic.code.as_str().to_string())
                .collect();
            codes.sort_unstable();
            codes.dedup();
            PlanOutcome::Rejected(codes)
        }
    }
}

/// Evaluate a JSONL corpus and produce one report.
///
/// Blank lines are ignored. Valid records are deduplicated by [`plan_hash`];
/// the first occurrence of a plan determines its source and expectation.
/// Timings come from `std::time::Instant` and therefore vary between runs;
/// every other field is deterministic for the same input and `sanitized`
/// flag.
pub fn evaluate_corpus(input: &str, sanitized: bool) -> Report {
    let mut records_total = 0usize;
    let mut malformed_records = 0usize;
    let mut duplicate_plans = 0usize;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut captured_unique_plans = 0usize;
    let mut synthetic_unique_plans = 0usize;
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut malformed_plans = 0usize;
    let mut labeled = 0usize;
    let mut false_positives = 0usize;
    let mut false_negatives = 0usize;
    let mut rejection_codes: BTreeMap<String, usize> = BTreeMap::new();
    let mut samples: Vec<u64> = Vec::new();

    for line in input.lines() {
        if line.trim().is_empty() {
            continue;
        }
        records_total += 1;
        let record = match parse_record_line(line) {
            Ok(record) => record,
            Err(_) => {
                malformed_records += 1;
                continue;
            }
        };
        let hash = match plan_hash(&record.plan) {
            Ok(hash) => hash,
            Err(_) => {
                malformed_records += 1;
                continue;
            }
        };
        if !seen.insert(hash) {
            duplicate_plans += 1;
            continue;
        }
        match record.source {
            PlanSource::Captured => captured_unique_plans += 1,
            PlanSource::Synthetic => synthetic_unique_plans += 1,
        }
        if record.expected.is_some() {
            labeled += 1;
        }
        let started = Instant::now();
        let outcome = verify_plan(&record.plan);
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        samples.push(elapsed_us);
        match outcome {
            PlanOutcome::Accepted => {
                accepted += 1;
                if record.expected == Some(ExpectedOutcome::Reject) {
                    false_negatives += 1;
                }
            }
            PlanOutcome::Rejected(codes) => {
                rejected += 1;
                for code in codes {
                    *rejection_codes.entry(code).or_insert(0) += 1;
                }
                if record.expected == Some(ExpectedOutcome::Accept) {
                    false_positives += 1;
                }
            }
            PlanOutcome::Malformed => {
                malformed_plans += 1;
                if record.expected == Some(ExpectedOutcome::Accept) {
                    false_positives += 1;
                }
            }
        }
    }

    let unique_plans = captured_unique_plans + synthetic_unique_plans;
    let latency = summarize_latency(&mut samples);
    let executions = EXECUTIONS;
    let host_calls = HOST_CALLS;
    let eligible = gate_eligible(
        sanitized,
        captured_unique_plans,
        malformed_records,
        malformed_plans,
        executions,
        host_calls,
        accepted,
        rejected,
        unique_plans,
    );
    Report {
        schema: REPORT_SCHEMA.to_string(),
        mode: REPORT_MODE.to_string(),
        provenance: provenance_for(captured_unique_plans, synthetic_unique_plans),
        records_total,
        malformed_records,
        duplicate_plans,
        unique_plans,
        captured_unique_plans,
        synthetic_unique_plans,
        accepted,
        rejected,
        malformed_plans,
        sanitized,
        labeled,
        false_positives,
        false_negatives,
        executions,
        host_calls,
        rejection_codes,
        latency,
        gate_eligible: eligible,
    }
}

fn checked_sum2(a: usize, b: usize) -> Option<usize> {
    a.checked_add(b)
}

fn checked_sum3(a: usize, b: usize, c: usize) -> Option<usize> {
    a.checked_add(b).and_then(|sum| sum.checked_add(c))
}

impl Report {
    /// Parse a report JSON document. Unknown or missing fields are rejected.
    pub fn from_json(text: &str) -> Result<Self, ReportError> {
        let report: Self = serde_json::from_str(text)?;
        Ok(report)
    }

    /// Render the report as pretty JSON with a trailing newline.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        let mut text = serde_json::to_string_pretty(self)?;
        text.push('\n');
        Ok(text)
    }

    /// Check schema tag, all structural invariants and the `gate_eligible`
    /// rule against the raw counts. Returns every violation found.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut issues: Vec<String> = Vec::new();
        if self.schema != REPORT_SCHEMA {
            issues.push(format!(
                "schema must be {REPORT_SCHEMA}, got {}",
                self.schema
            ));
        }
        if self.mode != REPORT_MODE {
            issues.push(format!("mode must be {REPORT_MODE}, got {}", self.mode));
        }
        if checked_sum3(
            self.malformed_records,
            self.duplicate_plans,
            self.unique_plans,
        ) != Some(self.records_total)
        {
            issues.push(format!(
                "records_total ({}) != malformed_records ({}) + duplicate_plans ({}) + unique_plans ({})",
                self.records_total,
                self.malformed_records,
                self.duplicate_plans,
                self.unique_plans
            ));
        }
        if checked_sum2(self.captured_unique_plans, self.synthetic_unique_plans)
            != Some(self.unique_plans)
        {
            issues.push(format!(
                "unique_plans ({}) != captured_unique_plans ({}) + synthetic_unique_plans ({})",
                self.unique_plans, self.captured_unique_plans, self.synthetic_unique_plans
            ));
        }
        if checked_sum3(self.accepted, self.rejected, self.malformed_plans)
            != Some(self.unique_plans)
        {
            issues.push(format!(
                "unique_plans ({}) != accepted ({}) + rejected ({}) + malformed_plans ({})",
                self.unique_plans, self.accepted, self.rejected, self.malformed_plans
            ));
        }
        match checked_sum2(self.false_positives, self.false_negatives) {
            Some(sum) if sum <= self.labeled => {}
            _ => issues.push(format!(
                "false_positives ({}) + false_negatives ({}) exceeds labeled ({})",
                self.false_positives, self.false_negatives, self.labeled
            )),
        }
        if self.labeled > self.unique_plans {
            issues.push(format!(
                "labeled ({}) exceeds unique_plans ({})",
                self.labeled, self.unique_plans
            ));
        }
        if self.executions != EXECUTIONS {
            issues.push(format!(
                "executions must be {EXECUTIONS}, got {}",
                self.executions
            ));
        }
        if self.host_calls != HOST_CALLS {
            issues.push(format!(
                "host_calls must be {HOST_CALLS}, got {}",
                self.host_calls
            ));
        }
        let expected_provenance =
            provenance_for(self.captured_unique_plans, self.synthetic_unique_plans);
        if self.provenance != expected_provenance {
            issues.push(format!(
                "provenance must be {:?} for captured={} synthetic={}, got {:?}",
                expected_provenance,
                self.captured_unique_plans,
                self.synthetic_unique_plans,
                self.provenance
            ));
        }
        if self.rejected == 0 && !self.rejection_codes.is_empty() {
            issues.push("rejection_codes must be empty when rejected is 0".to_string());
        }
        let mut code_total: Option<usize> = Some(0);
        for (code, count) in &self.rejection_codes {
            if code.is_empty() {
                issues.push("rejection_codes contains an empty code".to_string());
            }
            if *count == 0 {
                issues.push(format!("rejection_codes[{code}] must be positive"));
            }
            code_total = code_total.and_then(|sum| sum.checked_add(*count));
        }
        if code_total.is_none_or(|total| total < self.rejected) {
            issues.push(format!(
                "sum of rejection_codes entries is smaller than rejected ({})",
                self.rejected
            ));
        }
        if self.latency.samples != self.unique_plans {
            issues.push(format!(
                "latency.samples ({}) != unique_plans ({})",
                self.latency.samples, self.unique_plans
            ));
        }
        if self.latency.p50_us > self.latency.p99_us || self.latency.p99_us > self.latency.max_us {
            issues.push(format!(
                "latency percentiles must satisfy p50 ({}) <= p99 ({}) <= max ({})",
                self.latency.p50_us, self.latency.p99_us, self.latency.max_us
            ));
        }
        if self.latency.samples == 0
            && (self.latency.p50_us != 0 || self.latency.p99_us != 0 || self.latency.max_us != 0)
        {
            issues.push("latency percentiles must be 0 when samples is 0".to_string());
        }
        let expected_gate = gate_eligible(
            self.sanitized,
            self.captured_unique_plans,
            self.malformed_records,
            self.malformed_plans,
            self.executions,
            self.host_calls,
            self.accepted,
            self.rejected,
            self.unique_plans,
        );
        if self.gate_eligible != expected_gate {
            issues.push(format!(
                "gate_eligible is {}, but the rule recomputes to {expected_gate} from the raw counts",
                self.gate_eligible
            ));
        }
        if issues.is_empty() {
            Ok(())
        } else {
            Err(issues)
        }
    }
}

/// Parse and validate report JSON in one step (used by `lbm-shadow check`).
pub fn check_report_text(text: &str) -> Result<Report, ReportError> {
    let report = Report::from_json(text)?;
    match report.validate() {
        Ok(()) => Ok(report),
        Err(issues) => Err(ReportError::Invalid(issues)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nearest_rank_uses_ceiling_rank() {
        let samples = [10u64, 20, 30, 40, 50, 60, 70, 80, 90, 100];
        assert_eq!(nearest_rank(&samples, 50), 50);
        assert_eq!(nearest_rank(&samples, 99), 100);
        assert_eq!(nearest_rank(&samples, 100), 100);
        assert_eq!(nearest_rank(&samples, 1), 10);
        let single = [7u64];
        assert_eq!(nearest_rank(&single, 50), 7);
        assert_eq!(nearest_rank(&single, 99), 7);
        assert_eq!(nearest_rank(&[], 50), 0);
        // One hundred samples: rank 50 is index 49, rank 99 is index 98.
        let hundred: Vec<u64> = (1..=100).collect();
        assert_eq!(nearest_rank(&hundred, 50), 50);
        assert_eq!(nearest_rank(&hundred, 99), 99);
    }

    #[test]
    fn latency_summary_sorts_samples() {
        let mut samples = vec![30u64, 10, 20];
        let summary = summarize_latency(&mut samples);
        assert_eq!(summary.samples, 3);
        assert_eq!(summary.p50_us, 20);
        assert_eq!(summary.p99_us, 30);
        assert_eq!(summary.max_us, 30);
        let empty = summarize_latency(&mut []);
        assert_eq!(
            empty,
            LatencySummary {
                samples: 0,
                p50_us: 0,
                p99_us: 0,
                max_us: 0
            }
        );
    }

    #[test]
    fn gate_eligibility_threshold() {
        let base = |captured: usize, sanitized: bool| {
            gate_eligible(sanitized, captured, 0, 0, 0, 0, captured, 0, captured)
        };
        assert!(base(MIN_CAPTURED_PLANS, true));
        assert!(!base(MIN_CAPTURED_PLANS - 1, true));
        assert!(!base(MIN_CAPTURED_PLANS, false));
        assert!(!gate_eligible(
            true,
            MIN_CAPTURED_PLANS,
            1,
            0,
            0,
            0,
            MIN_CAPTURED_PLANS,
            0,
            MIN_CAPTURED_PLANS
        ));
        assert!(!gate_eligible(
            true,
            MIN_CAPTURED_PLANS,
            0,
            1,
            0,
            0,
            MIN_CAPTURED_PLANS,
            0,
            MIN_CAPTURED_PLANS
        ));
        assert!(!gate_eligible(
            true,
            MIN_CAPTURED_PLANS,
            0,
            0,
            1,
            0,
            MIN_CAPTURED_PLANS,
            0,
            MIN_CAPTURED_PLANS
        ));
        assert!(!gate_eligible(
            true,
            MIN_CAPTURED_PLANS,
            0,
            0,
            0,
            1,
            MIN_CAPTURED_PLANS,
            0,
            MIN_CAPTURED_PLANS
        ));
        // accepted + rejected must cover every unique plan.
        assert!(!gate_eligible(
            true,
            MIN_CAPTURED_PLANS,
            0,
            0,
            0,
            0,
            MIN_CAPTURED_PLANS - 1,
            0,
            MIN_CAPTURED_PLANS
        ));
        // Sanitized 10k captured plans with a mix of verdicts is eligible.
        assert!(gate_eligible(
            true,
            MIN_CAPTURED_PLANS,
            0,
            0,
            0,
            0,
            MIN_CAPTURED_PLANS - 10,
            10,
            MIN_CAPTURED_PLANS
        ));
    }

    #[test]
    fn provenance_rule() {
        assert_eq!(provenance_for(0, 0), Provenance::Synthetic);
        assert_eq!(provenance_for(0, 5), Provenance::Synthetic);
        assert_eq!(provenance_for(5, 0), Provenance::Captured);
        assert_eq!(provenance_for(5, 5), Provenance::Mixed);
    }
}
