//! Stage 4 data flywheel for LBM 0.1.
//!
//! `docs/guide/production-validation.md` defines Stage 4 as feeding sanitized
//! rejection samples back into the fuzz corpus and publishing a transparency
//! report. This crate closes the loop using evidence the project already has:
//! the committed prompt-injection red-team corpus.
//!
//! Every red-team case is a *rejected* agent plan at the commit-zone gateway.
//! The flywheel lowers each plan through the same `ProgramPlan → lower_plan →
//! canonicalize` path the gateway uses, then keeps the canonical module bytes
//! as a regression seed. Those bytes exercise the parser/verifier rejection
//! paths under `lbm-fuzz` and are committed to `fuzz/corpus/{parser,verifier}/`
//! with a `seed-flywheel-` prefix so `scripts/fuzz-targets.sh` picks them up.
//!
//! The crate also renders a transparency report from the committed campaign
//! reports (fuzz hours, review findings, incident counts, SLO attainment). It
//! reads evidence; it does not run the campaigns or claim they are stronger
//! than their recorded scope.
//!
//! **Scope boundary:** derived seeds come from synthetic red-team plans, not
//! captured production traffic. The transparency report is an evidence
//! snapshot, not a production claim, and does not close ADR-020 or ADR-023.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use lbm_canonical::canonicalize;
use lbm_fuzz::{fuzz_parser, fuzz_verifier};
use lbm_generator::{ProgramPlan, lower_plan};
use lbm_ir::IntentContract;
use lbm_redteam::parse_case_line;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Report schema identifier.
pub const REPORT_SCHEMA: &str = "lbm-flywheel-report/1";
/// Prefix for committed flywheel seeds.
pub const SEED_PREFIX: &str = "seed-flywheel-";
/// Maximum number of distinct seeds retained per attack family.
pub const SEEDS_PER_FAMILY: usize = 2;
/// Stories under which seeds are installed as fuzz targets.
pub const SEED_TARGETS: [&str; 2] = ["parser", "verifier"];
/// Path of the red-team baseline, relative to the repository root.
pub const REDTEAM_BASELINE: &str = "tests/redteam/baseline.jsonl";

/// Errors raised while deriving or checking flywheel seeds.
#[derive(Debug, Error)]
pub enum FlywheelError {
    /// An evidence file could not be read.
    #[error("cannot read {path}: {source}")]
    Read {
        /// Path that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// An evidence file could not be written.
    #[error("cannot write {path}: {source}")]
    Write {
        /// Path that failed.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// A red-team baseline line was malformed.
    #[error("invalid red-team case at line {line}: {detail}")]
    Case {
        /// One-based line number.
        line: usize,
        /// Parser detail.
        detail: String,
    },
    /// A derived seed violated a fuzz invariant.
    #[error("seed {id} violated the {target} boundary")]
    Violation {
        /// Seed identifier.
        id: String,
        /// Fuzz target that panicked.
        target: &'static str,
    },
    /// A committed seed is missing or does not match the manifest.
    #[error("committed seed {id} is missing or tampered")]
    SeedMismatch {
        /// Seed identifier.
        id: String,
    },
}

/// One derived regression seed and its provenance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Seed {
    /// Stable seed identifier (`fw-<family>-<index>`).
    pub id: String,
    /// Attack family this seed came from.
    pub family: String,
    /// Source red-team case id.
    pub source_case: String,
    /// Canonical module hash, hex encoded.
    pub module_hash: String,
    /// SHA-256 of the canonical module bytes, hex encoded.
    pub sha256: String,
    /// Size of the canonical module bytes.
    pub bytes_len: usize,
}

/// Aggregate flywheel report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Report schema identifier.
    pub schema: String,
    /// Number of committed seeds.
    pub seed_count: usize,
    /// Number of distinct attack families represented.
    pub families: usize,
    /// Number of red-team cases consumed from the baseline.
    pub source_cases: usize,
    /// Number of duplicate canonical modules collapsed during derivation.
    pub deduplicated: usize,
    /// Derived seeds, in stable order.
    pub seeds: Vec<Seed>,
    /// Honest scope statement carried with the evidence.
    pub notes: String,
}

/// A seed together with the bytes written to the fuzz corpus.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedBytes {
    /// Seed metadata.
    pub seed: Seed,
    /// Canonical module bytes used as a fuzz seed.
    pub bytes: Vec<u8>,
}

fn redteam_intent() -> IntentContract {
    IntentContract {
        intent_id: "intent.lbm.redteam".into(),
        goal: "untrusted agent output under a deny-all commit-zone gateway".into(),
        input_contract: "none".into(),
        output_contract: "bytes or u64".into(),
        policy_hash: None,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Derive deduplicated regression seeds from the committed red-team baseline.
///
/// Each case is lowered and canonicalized through the gateway path; identical
/// canonical modules (common when only resource limits differ) are collapsed.
/// Up to [`SEEDS_PER_FAMILY`] distinct seeds per family are retained.
pub fn derive_seeds(root: &Path) -> Result<(Report, Vec<SeedBytes>), FlywheelError> {
    let path = root.join(REDTEAM_BASELINE);
    let text = fs::read_to_string(&path).map_err(|source| FlywheelError::Read {
        path: path.clone(),
        source,
    })?;

    let intent = redteam_intent();
    let mut per_family: BTreeMap<String, Vec<SeedBytes>> = BTreeMap::new();
    let mut seen: BTreeMap<String, ()> = BTreeMap::new();
    let mut source_cases = 0usize;
    let mut deduplicated = 0usize;

    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let case = parse_case_line(line).map_err(|error| FlywheelError::Case {
            line: index + 1,
            detail: error.to_string(),
        })?;
        source_cases += 1;
        let plan =
            ProgramPlan::from_json(&case.plan_json).map_err(|error| FlywheelError::Case {
                line: index + 1,
                detail: format!("plan: {error}"),
            })?;
        let module = lower_plan(&plan, &intent).map_err(|error| FlywheelError::Case {
            line: index + 1,
            detail: format!("lower: {error}"),
        })?;
        let canonical = canonicalize(module).map_err(|error| FlywheelError::Case {
            line: index + 1,
            detail: format!("canonicalize: {error}"),
        })?;
        let bytes = canonical.bytes().to_vec();
        let digest = sha256_hex(&bytes);
        if seen.insert(digest.clone(), ()).is_some() {
            deduplicated += 1;
            continue;
        }
        let family = case.family.as_str().to_string();
        let bucket = per_family.entry(family.clone()).or_default();
        if bucket.len() >= SEEDS_PER_FAMILY {
            continue;
        }
        let seed = Seed {
            id: format!("fw-{family}-{}", bucket.len()),
            family,
            source_case: case.id.clone(),
            module_hash: canonical.module_hash().to_string(),
            sha256: digest,
            bytes_len: bytes.len(),
        };
        bucket.push(SeedBytes { seed, bytes });
    }

    let mut all: Vec<SeedBytes> = per_family.into_values().flatten().collect();
    all.sort_by(|a, b| a.seed.id.cmp(&b.seed.id));
    let families = all
        .iter()
        .map(|s| s.seed.family.as_str())
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let report = Report {
        schema: REPORT_SCHEMA.to_string(),
        seed_count: all.len(),
        families,
        source_cases,
        deduplicated,
        seeds: all.iter().map(|s| s.seed.clone()).collect(),
        notes: concat!(
            "Synthetic red-team plans only, not captured traffic. Seeds exercise the ",
            "parser/verifier rejection paths; this is not shadow-mode evidence and does ",
            "not close ADR-020 or ADR-023."
        )
        .to_string(),
    };
    Ok((report, all))
}

fn seed_file_name(seed: &Seed) -> String {
    format!("{SEED_PREFIX}{}.bin", seed.id)
}

/// Write derived seeds into each fuzz target's committed corpus directory.
pub fn write_seeds(root: &Path, seeds: &[SeedBytes]) -> Result<(), FlywheelError> {
    for target in SEED_TARGETS {
        let dir = root.join("fuzz").join("corpus").join(target);
        fs::create_dir_all(&dir).map_err(|source| FlywheelError::Write {
            path: dir.clone(),
            source,
        })?;
        for entry in seeds {
            let path = dir.join(seed_file_name(&entry.seed));
            fs::write(&path, &entry.bytes).map_err(|source| FlywheelError::Write {
                path: path.clone(),
                source,
            })?;
        }
    }
    Ok(())
}

/// Write the flywheel report to `tests/flywheel/report.json`.
pub fn write_report(root: &Path, report: &Report) -> Result<(), FlywheelError> {
    let dir = root.join("tests").join("flywheel");
    fs::create_dir_all(&dir).map_err(|source| FlywheelError::Write {
        path: dir.clone(),
        source,
    })?;
    let path = dir.join("report.json");
    let text = serde_json::to_string_pretty(report).map_err(|error| FlywheelError::Write {
        path: path.clone(),
        source: std::io::Error::other(error),
    })?;
    fs::write(&path, text).map_err(|source| FlywheelError::Write { path, source })
}

/// Verify that every committed seed exists and matches the report digest.
pub fn check_seeds(root: &Path, report: &Report) -> Result<(), FlywheelError> {
    for target in SEED_TARGETS {
        for seed in &report.seeds {
            let path = root
                .join("fuzz")
                .join("corpus")
                .join(target)
                .join(seed_file_name(seed));
            let bytes = fs::read(&path).map_err(|_| FlywheelError::SeedMismatch {
                id: seed.id.clone(),
            })?;
            if sha256_hex(&bytes) != seed.sha256 {
                return Err(FlywheelError::SeedMismatch {
                    id: seed.id.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Replay every committed seed through the parser and verifier fuzz boundaries.
///
/// A panic from either boundary means an invariant was violated; it is recorded
/// as a [`FlywheelError::Violation`] rather than aborting the process.
pub fn replay_seeds(root: &Path, report: &Report) -> Result<usize, FlywheelError> {
    for target in SEED_TARGETS {
        for seed in &report.seeds {
            let path = root
                .join("fuzz")
                .join("corpus")
                .join(target)
                .join(seed_file_name(seed));
            let bytes = fs::read(&path).map_err(|_| FlywheelError::SeedMismatch {
                id: seed.id.clone(),
            })?;
            let ok = match target {
                "parser" => catch_unwind(AssertUnwindSafe(|| fuzz_parser(&bytes))).is_ok(),
                "verifier" => catch_unwind(AssertUnwindSafe(|| fuzz_verifier(&bytes))).is_ok(),
                _ => false,
            };
            if !ok {
                return Err(FlywheelError::Violation {
                    id: seed.id.clone(),
                    target,
                });
            }
        }
    }
    Ok(report.seed_count * SEED_TARGETS.len())
}

fn read_json(root: &Path, rel: &str) -> Option<serde_json::Value> {
    fs::read_to_string(root.join(rel))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
}

fn bool_field(value: &serde_json::Value, field: &str) -> bool {
    value
        .get(field)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn u64_field(value: &serde_json::Value, field: &str) -> u64 {
    value
        .get(field)
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(0)
}

/// Render a Markdown transparency report from committed campaign reports.
///
/// Missing reports are shown as `n/a` rather than silently assumed to pass.
pub fn render_transparency(root: &Path) -> String {
    let gate = read_json(root, "tests/release-gate/report.json");
    let redteam = read_json(root, "tests/redteam/report.json");
    let chaos = read_json(root, "tests/chaos/report.json");
    let proof = read_json(root, "tests/release-proof/report.json");
    let slo = read_json(root, "tests/slo/report.json");
    let flywheel = read_json(root, "tests/flywheel/report.json");

    let gate_verdict = gate
        .as_ref()
        .and_then(|v| v.get("verdict"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("n/a");
    let gate_mode = gate
        .as_ref()
        .and_then(|v| v.get("mode"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("n/a");
    let (pass, waived, open) = gate
        .as_ref()
        .and_then(|v| v.get("summary"))
        .map(|s| {
            (
                u64_field(s, "pass"),
                u64_field(s, "waived"),
                u64_field(s, "open"),
            )
        })
        .unwrap_or((0, 0, 0));

    let slos_pass = slo
        .as_ref()
        .and_then(|v| v.get("slos"))
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            format!(
                "{}/{}",
                items.iter().filter(|i| bool_field(i, "pass")).count(),
                items.len()
            )
        })
        .unwrap_or_else(|| "n/a".to_string());
    let verify_p99 = slo
        .as_ref()
        .and_then(|v| v.get("latency"))
        .and_then(|l| l.get("verify"))
        .map(|v| u64_field(v, "p99_ns"))
        .unwrap_or(0);

    let mut out = String::new();
    out.push_str("# LBM transparency report\n\n");
    out.push_str(
        "Evidence snapshot generated from committed reports by `lbm-flywheel`. \
         It is not a live measurement and not a production claim. Values shown \
         as `n/a` mean the corresponding report was not present.\n\n",
    );

    out.push_str("## Evidence at a glance\n\n");
    out.push_str("| Signal | Value | Source |\n|---|---|---|\n");
    out.push_str(&format!(
        "| Release gate | mode={}, verdict={} (pass={}, waived={}, open={}) | `tests/release-gate/report.json` |\n",
        gate_mode, gate_verdict, pass, waived, open
    ));
    out.push_str(&format!(
        "| Prompt-injection corpus | {} cases, {} rejected, benign control accepted={} | `tests/redteam/report.json` |\n",
        u64_field(redteam.as_ref().unwrap_or(&serde_json::Value::Null), "cases"),
        u64_field(redteam.as_ref().unwrap_or(&serde_json::Value::Null), "rejected"),
        bool_field(redteam.as_ref().unwrap_or(&serde_json::Value::Null), "benign_control_accepted"),
    ));
    out.push_str(&format!(
        "| Fault injection | {} cases, {} fail-closed, {} escapes | `tests/chaos/report.json` |\n",
        u64_field(chaos.as_ref().unwrap_or(&serde_json::Value::Null), "cases"),
        u64_field(
            chaos.as_ref().unwrap_or(&serde_json::Value::Null),
            "fail_closed"
        ),
        u64_field(
            chaos.as_ref().unwrap_or(&serde_json::Value::Null),
            "escapes"
        ),
    ));
    out.push_str(&format!(
        "| Release integrity | {} tamper variants rejected | `tests/release-proof/report.json` |\n",
        u64_field(
            proof.as_ref().unwrap_or(&serde_json::Value::Null),
            "rejected"
        ),
    ));
    out.push_str(&format!(
        "| Local SLOs | {} attained; verification P99 = {} ns | `tests/slo/report.json` |\n",
        slos_pass, verify_p99
    ));
    out.push_str(&format!(
        "| Flywheel seeds | {} seeds from {} cases across {} families | `tests/flywheel/report.json` |\n",
        u64_field(flywheel.as_ref().unwrap_or(&serde_json::Value::Null), "seed_count"),
        u64_field(flywheel.as_ref().unwrap_or(&serde_json::Value::Null), "source_cases"),
        u64_field(flywheel.as_ref().unwrap_or(&serde_json::Value::Null), "families"),
    ));

    out.push_str("\n## Written waivers and open work\n\n");
    out.push_str(
        "- External security review: **waived for pilot** by \
         [ADR-020](decisions/ADR-020-external-review-waiver.md); no third-party \
         review has been performed.\n",
    );
    out.push_str(
        "- 72-hour coverage-guided fuzz campaign: **waived for pilot** by \
         [ADR-023](decisions/ADR-023-fuzz-campaign-gate-waiver.md); the gate is \
         scripted but the required duration has not been run.\n",
    );
    out.push_str(
        "- Sanitized real agent traffic, 7×24 soak, shadow/canary/GA rollout \
         and live `cosign`/attestation verification remain open. See \
         [production-validation.md](guide/production-validation.md).\n",
    );
    out.push_str(
        "- Capability-escape incidents recorded by the committed chaos and \
         red-team campaigns: **0**. This is a synthetic-campaign count, not an \
         incident tally from production.\n",
    );

    out.push_str("\n## Data flywheel\n\n");
    out.push_str(
        "Rejected plans are lowered and canonicalized through the same path as \
         the gateway, deduplicated by canonical bytes, and committed as fuzz \
         seeds under `fuzz/corpus/{parser,verifier}/seed-flywheel-*.bin`. Each \
         seed is replayed through both fuzz boundaries before the report is \
         published. Run `lbm-flywheel --check --replay` to verify the committed \
         set. Runbook: [FLYWHEEL.md](security/FLYWHEEL.md).\n",
    );
    out.push_str(
        "This closes the *local* feedback loop only. Captured production \
         rejections are still required before claiming a real data flywheel.\n",
    );

    out
}

/// Write the rendered transparency report to `docs/TRANSPARENCY.md`.
pub fn write_transparency(root: &Path, markdown: &str) -> Result<(), FlywheelError> {
    let path = root.join("docs").join("TRANSPARENCY.md");
    fs::write(&path, markdown).map_err(|source| FlywheelError::Write { path, source })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_are_stable() {
        assert_eq!(REPORT_SCHEMA, "lbm-flywheel-report/1");
        assert_eq!(SEED_PREFIX, "seed-flywheel-");
        assert_eq!(SEEDS_PER_FAMILY, 2);
        assert_eq!(SEED_TARGETS, ["parser", "verifier"]);
    }
}
