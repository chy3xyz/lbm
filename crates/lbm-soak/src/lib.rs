//! Sustained soak harness for LBM 0.1 (`lbm-soak-report/1`).
//!
//! The harness drives the real LBM 0.1 pipeline in one process on one host:
//! it verifies a small deterministic workload of pure example modules,
//! executes the verified modules through [`lbm_runtime::Runtime`] under a
//! deny-all capability host, digests the resulting execution evidence,
//! periodically persists a [`lbm_registry::Registry`], samples RSS and
//! per-iteration latency, and checks for drift of the module hash, the
//! verification verdict and the evidence digest.
//!
//! **Gate eligibility is honest by construction.** A run is gate eligible
//! only when [`REQUIRED_SOAK_SECONDS`] (7 × 24 × 3600 = 604,800 measured
//! seconds) elapsed with zero failures, zero drift, RSS sampling available
//! and RSS growth inside the configured limit. A short smoke run produces a
//! valid report with `gate_eligible: false`; it is never gate evidence.
//!
//! **Scope boundary.** This is a synthetic single-process workload. It does
//! not inject OS-level faults (process kill, disk full, network partition),
//! does not run real sanitized traffic, and does not by itself close Stage 2
//! of `docs/guide/production-validation.md`. See `docs/guide/SOAK.md`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lbm_canonical::{CanonicalModule, canonicalize};
use lbm_capability::DenyAllHost;
use lbm_core::{EffectSet, Hash256};
use lbm_evidence::{ExecutionEvidence, evidence_digest};
use lbm_generator::{ExampleGenerator, GenerationPolicy, ModuleGenerator, example_intent};
use lbm_interpreter::{ExecutionConfig, Value};
use lbm_registry::Registry;
use lbm_runtime::Runtime;
use lbm_verifier::{VerificationCache, VerificationReport, VerifyPolicy, verify};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Report schema identifier emitted by the harness.
pub const REPORT_SCHEMA: &str = "lbm-soak-report/1";

/// Measured duration required for gate eligibility: 7 days of 24 hours.
pub const REQUIRED_SOAK_SECONDS: u64 = 7 * 24 * 60 * 60;

/// Default RSS sampling interval in milliseconds.
pub const DEFAULT_SAMPLE_MS: u64 = 1_000;

/// Default RSS growth ceiling for gate eligibility: 32 MiB.
pub const DEFAULT_MAX_RSS_GROWTH_BYTES: u64 = 32 * 1024 * 1024;

/// Upper bound on retained latency samples (2 MiB of `u64` microseconds).
///
/// The buffer is allocated before the start RSS reading so that latency
/// bookkeeping cannot masquerade as memory growth during a long soak. When
/// the buffer is full it is deterministically halved (every second retained
/// sample is kept, the acceptance stride doubles), so each retained sample
/// keeps representing a comparable number of iterations. The maximum is
/// tracked separately and stays exact for all iterations.
pub const MAX_LATENCY_SAMPLES: usize = 262_144;

/// Example modules rotated through the soak loop, in order.
///
/// All three are pure (`EffectSet::PURE`): they verify under the default
/// deny-by-default [`VerifyPolicy`] and execute successfully under
/// [`DenyAllHost`] without any capability grant.
pub const WORKLOAD_EXAMPLES: [&str; 3] = ["arithmetic", "branch", "division"];

/// Iterations between registry register/save cycles.
pub const REGISTRY_FLUSH_INTERVAL: u64 = 4_096;

/// Verification records retained in the soak registry; older records are
/// pruned so a multi-day run never reaches the registry record limit.
pub const REGISTRY_RECORD_RETENTION: usize = 64;

/// Upper bound on failure strings stored in the report. Failures past the
/// cap are counted and summarized in one final entry.
pub const MAX_RECORDED_FAILURES: usize = 64;

/// Per-path drift flags.
///
/// Each flag starts `true` and only flips to `false` when an observation for
/// an example module disagrees with the first observation of that module.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftReport {
    /// Canonical module hash of every example stayed equal to its first
    /// observation.
    pub module_hash_stable: bool,
    /// Verification verdicts (acceptance, checks performed, check flags and
    /// diagnostics) stayed identical for each example module.
    pub verdicts_stable: bool,
    /// Execution evidence digests stayed identical for each `(module, input)`
    /// pair. The live evidence timestamp is zeroed before digesting, so the
    /// digest binds execution semantics, not wall-clock time.
    pub evidence_digest_stable: bool,
}

/// Result of one completed soak run (`lbm-soak-report/1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoakReport {
    /// Schema identifier; always [`REPORT_SCHEMA`].
    pub schema: String,
    /// Requested duration in seconds (`--seconds`).
    pub target_seconds: u64,
    /// Measured wall-clock duration of the soak loop in whole seconds.
    pub measured_seconds: u64,
    /// Constant [`REQUIRED_SOAK_SECONDS`] (604,800) the gate compares against.
    pub required_seconds: u64,
    /// Loop iterations completed (or attempted up to the first failing step).
    pub iterations: u64,
    /// Full `verify()` calls performed. One independent verification is run
    /// every iteration and failures are counted too, so this equals
    /// `iterations`.
    pub verifications: u64,
    /// Runtime execution attempts. Every iteration attempts one execution
    /// once a verified token is available.
    pub executions: u64,
    /// Verification requests served from the [`VerificationCache`].
    pub cache_hits: u64,
    /// Verification requests that missed the cache and ran the verifier.
    pub cache_misses: u64,
    /// Module entries in the registry reloaded from disk at the end of the run.
    pub registry_objects: u64,
    /// Total size in bytes of all files in the temporary registry directory
    /// (registry index, content-addressed objects, lock file) before cleanup.
    pub registry_bytes: u64,
    /// True when the registry reopened from disk validated and compared equal
    /// to the in-memory registry, including per-entry module hash checks.
    pub registry_reload_ok: bool,
    /// True when RSS sampling worked at the start, during the run and at the end.
    pub rss_available: bool,
    /// RSS at the start of the soak loop, in bytes (0 when unavailable).
    pub rss_start_bytes: u64,
    /// RSS at the end of the soak loop, in bytes (0 when unavailable).
    pub rss_end_bytes: u64,
    /// Peak sampled RSS during the run, in bytes (0 when unavailable).
    pub rss_peak_bytes: u64,
    /// `rss_end_bytes - rss_start_bytes` as a signed byte count (0 when RSS
    /// is unavailable).
    pub rss_growth_bytes: i64,
    /// RSS growth ceiling the gate compares against
    /// (`--max-rss-growth-bytes`). A limit of 0 makes the run ineligible
    /// because a positive limit is required.
    pub rss_growth_limit_bytes: u64,
    /// 50th percentile iteration latency in microseconds (verify + cache
    /// lookup + execute), nearest-rank over retained samples.
    pub latency_p50_us: u64,
    /// 99th percentile iteration latency in microseconds, nearest-rank over
    /// retained samples.
    pub latency_p99_us: u64,
    /// Slowest iteration latency in microseconds, exact over all iterations.
    pub latency_max_us: u64,
    /// Module-hash, verdict and evidence-digest drift flags.
    pub drift: DriftReport,
    /// Unexpected verification, execution, registry, sampling or drift
    /// failures. Empty is required for gate eligibility.
    pub failures: Vec<String>,
    /// Recomputed decision field: true only when all gate conditions hold.
    pub gate_eligible: bool,
}

/// Parameters for one soak run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoakOptions {
    /// Requested duration in seconds; must be greater than zero.
    pub target_seconds: u64,
    /// RSS sampling interval in milliseconds; must be greater than zero.
    pub sample_interval_ms: u64,
    /// RSS growth ceiling in bytes used by the gate expression.
    pub max_rss_growth_bytes: u64,
}

impl SoakOptions {
    /// Options for a `target_seconds` run with the default sampling interval
    /// and RSS growth ceiling.
    pub fn new(target_seconds: u64) -> Self {
        Self {
            target_seconds,
            sample_interval_ms: DEFAULT_SAMPLE_MS,
            max_rss_growth_bytes: DEFAULT_MAX_RSS_GROWTH_BYTES,
        }
    }
}

/// Live counters handed to the progress callback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoakStatus {
    /// Whole seconds elapsed since the soak loop started.
    pub elapsed_seconds: u64,
    /// Requested run duration in seconds.
    pub target_seconds: u64,
    /// Iterations completed so far.
    pub iterations: u64,
    /// Total failures recorded so far (including ones suppressed by the cap).
    pub failures: u64,
    /// Most recent RSS reading in bytes, when RSS sampling is available.
    pub rss_bytes: Option<u64>,
    /// Peak RSS reading in bytes so far (0 when RSS is unavailable).
    pub rss_peak_bytes: u64,
    /// True for the single final callback delivered after the loop ends.
    pub finished: bool,
}

/// Errors that prevent a soak from starting or producing a report.
///
/// Everything that goes wrong inside a running soak (verification,
/// execution, registry, RSS sampling, drift) is recorded in the report's
/// `failures` list instead of aborting the run.
#[derive(Debug, Error)]
pub enum SoakError {
    /// Options are invalid (for example a zero duration or sample interval).
    #[error("invalid soak options: {0}")]
    InvalidOptions(String),
    /// The deterministic example workload could not be prepared.
    #[error("workload preparation failed: {0}")]
    Workload(String),
    /// The temporary registry directory could not be created.
    #[error("soak registry directory could not be created: {0}")]
    RegistryDir(String),
}

/// One prepared example module with its policy, inputs and bound runtime.
struct WorkloadEntry {
    name: &'static str,
    module: CanonicalModule,
    policy: VerifyPolicy,
    inputs: Vec<Value>,
    runtime: Runtime,
}

/// First-seen deterministic observations for one example module.
#[derive(Clone)]
struct DriftBaseline {
    module_hash: Hash256,
    verdict: String,
    evidence_digest: Hash256,
}

/// Deterministic observations of one successful iteration.
struct IterationObservation {
    module_hash: Hash256,
    verdict: String,
    evidence_digest: Hash256,
}

/// Attempted-operation counters for the report.
#[derive(Default)]
struct IterationCounters {
    verifications: u64,
    executions: u64,
}

/// Bounded failure log that keeps the total count.
#[derive(Default)]
struct FailureLog {
    entries: Vec<String>,
    total: u64,
}

impl FailureLog {
    fn push(&mut self, message: String) {
        self.total = self.total.saturating_add(1);
        if self.entries.len() < MAX_RECORDED_FAILURES {
            self.entries.push(message);
        }
    }

    fn total(&self) -> u64 {
        self.total
    }

    fn into_entries(mut self) -> Vec<String> {
        let suppressed = self.total.saturating_sub(self.entries.len() as u64);
        if suppressed > 0 {
            self.entries.push(format!(
                "... {suppressed} additional failure(s) suppressed (total {} failures)",
                self.total
            ));
        }
        self.entries
    }
}

/// Latency samples in microseconds with deterministic bounded retention.
struct LatencyTracker {
    samples: Vec<u64>,
    seen: u64,
    stride: u64,
    max_us: u64,
}

impl LatencyTracker {
    fn new() -> Self {
        Self {
            samples: Vec::with_capacity(MAX_LATENCY_SAMPLES),
            seen: 0,
            stride: 1,
            max_us: 0,
        }
    }

    fn record(&mut self, sample_us: u64) {
        self.max_us = self.max_us.max(sample_us);
        let seen = self.seen;
        self.seen = self.seen.saturating_add(1);
        if seen % self.stride != 0 {
            return;
        }
        self.samples.push(sample_us);
        if self.samples.len() >= MAX_LATENCY_SAMPLES && self.samples.len() % 2 == 0 {
            // Keep every second retained sample and double the stride. The
            // buffer starts at `MAX_LATENCY_SAMPLES` (even) and is only
            // halved once it reaches that length, so the retained set shrinks
            // by half and the vector never reallocates past its capacity.
            let mut index = 0usize;
            self.samples.retain(|_| {
                let keep = index % 2 == 0;
                index += 1;
                keep
            });
            self.stride = self.stride.saturating_mul(2);
        }
    }

    fn finish(mut self) -> LatencySummary {
        self.samples.sort_unstable();
        LatencySummary {
            p50_us: nearest_rank_percentile(&self.samples, 50),
            p99_us: nearest_rank_percentile(&self.samples, 99),
            max_us: self.max_us,
        }
    }
}

/// Latency percentiles computed from the retained samples.
struct LatencySummary {
    p50_us: u64,
    p99_us: u64,
    max_us: u64,
}

/// RSS observations for the run.
struct RssTracker {
    available: bool,
    start: u64,
    end: u64,
    peak: u64,
}

impl RssTracker {
    fn start() -> Self {
        match sample_rss_bytes() {
            Some(bytes) => Self {
                available: true,
                start: bytes,
                end: bytes,
                peak: bytes,
            },
            None => Self {
                available: false,
                start: 0,
                end: 0,
                peak: 0,
            },
        }
    }

    fn sample(&mut self, failures: &mut FailureLog, iteration: u64) {
        if !self.available {
            return;
        }
        match sample_rss_bytes() {
            Some(bytes) => {
                self.end = bytes;
                if bytes > self.peak {
                    self.peak = bytes;
                }
            }
            None => {
                // Losing RSS visibility makes the run ineligible; never abort.
                self.available = false;
                self.start = 0;
                self.end = 0;
                self.peak = 0;
                failures.push(format!(
                    "rss sampling failed at iteration {iteration}; rss_available is now false"
                ));
            }
        }
    }
}

/// Temporary registry directory removed on drop.
struct TempRegistryDir {
    path: PathBuf,
}

impl TempRegistryDir {
    fn create() -> Result<Self, SoakError> {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "lbm-soak-registry-{}-{seq}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)
            .map_err(|error| SoakError::RegistryDir(format!("{}: {error}", path.display())))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempRegistryDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Sample the current process's resident set size in bytes.
///
/// * Linux: resident pages from `/proc/self/statm` times the MMU page size
///   read from `/proc/self/auxv` (`AT_PAGESZ`, falling back to 4096).
/// * macOS: `ps -o rss= -p <pid>` (reported in KiB) times 1024. If `ps`
///   cannot be executed (some restricted sandboxes deny it), the harness
///   falls back to `footprint <pid>` and then `vmmap --summary <pid>`, both
///   of which report the process's physical footprint (`phys_footprint`), a
///   closely related resident-memory metric that Apple also uses for memory
///   limits.
/// * Windows: `powershell -NoProfile -NonInteractive -Command
///   "(Get-Process -Id <pid>).WorkingSet64"` (reported in bytes). If
///   PowerShell cannot be spawned or prints something other than a positive
///   integer, sampling fails and the run is not gate eligible.
/// * Other platforms: returns `None`. The soak still runs; the report then
///   carries `rss_available: false`, zeroed RSS fields and is never gate
///   eligible.
pub fn sample_rss_bytes() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        linux_rss_bytes()
    }
    #[cfg(target_os = "macos")]
    {
        macos_rss_bytes()
    }
    #[cfg(target_os = "windows")]
    {
        windows_rss_bytes()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

#[cfg(target_os = "windows")]
fn windows_rss_bytes() -> Option<u64> {
    use std::process::Command;

    let pid = std::process::id().to_string();
    let script = format!("(Get-Process -Id {pid}).WorkingSet64");
    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    parse_working_set_bytes(&text)
}

/// Parse the byte count printed by PowerShell's `WorkingSet64` property.
#[cfg(target_os = "windows")]
fn parse_working_set_bytes(text: &str) -> Option<u64> {
    text.trim().parse::<u64>().ok().filter(|value| *value > 0)
}

#[cfg(target_os = "linux")]
fn linux_rss_bytes() -> Option<u64> {
    let statm = fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    let page_size = linux_page_size().unwrap_or(4_096);
    resident_pages.checked_mul(page_size)
}

#[cfg(target_os = "linux")]
fn linux_page_size() -> Option<u64> {
    // `/proc/self/auxv` is a sequence of native-endian (type, value) word
    // pairs terminated by AT_NULL (0). AT_PAGESZ is 6.
    const AT_NULL: u64 = 0;
    const AT_PAGESZ: u64 = 6;
    let bytes = fs::read("/proc/self/auxv").ok()?;
    let word = std::mem::size_of::<usize>();
    if word != 4 && word != 8 {
        return None;
    }
    for chunk in bytes.chunks_exact(word * 2) {
        let (key_bytes, value_bytes) = chunk.split_at(word);
        let key = native_word(key_bytes)?;
        let value = native_word(value_bytes)?;
        if key == AT_PAGESZ && value > 0 {
            return Some(value);
        }
        if key == AT_NULL {
            break;
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn native_word(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        4 => Some(u64::from(u32::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        8 => Some(u64::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ])),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn macos_rss_bytes() -> Option<u64> {
    use std::process::Command;

    let pid = std::process::id().to_string();
    if let Ok(output) = Command::new("/bin/ps")
        .args(["-o", "rss=", "-p", &pid])
        .output()
    {
        if output.status.success() {
            if let Ok(text) = String::from_utf8(output.stdout) {
                if let Ok(kib) = text.trim().parse::<u64>() {
                    if let Some(bytes) = kib.checked_mul(1_024) {
                        return Some(bytes);
                    }
                }
            }
        }
    }
    // Fallback when `ps` cannot be spawned (for example a restricted
    // sandbox): `footprint <pid>` reports the physical footprint in KB/MB.
    if let Ok(output) = Command::new("/usr/bin/footprint").arg(&pid).output() {
        if output.status.success() {
            if let Ok(text) = String::from_utf8(output.stdout) {
                if let Some(bytes) = parse_footprint(&text) {
                    return Some(bytes);
                }
            }
        }
    }
    // Last resort: `vmmap --summary <pid>` prints the same physical footprint.
    let output = Command::new("/usr/bin/vmmap")
        .args(["--summary", &pid])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    parse_vmmap_footprint(&text)
}

/// Parse the `Footprint:` value from `footprint <pid>` output, for example
/// `zsh [63372]: 64-bit    Footprint: 3089 KB (16384 bytes per page)`.
#[cfg(target_os = "macos")]
fn parse_footprint(text: &str) -> Option<u64> {
    const MARKER: &str = "Footprint:";
    for line in text.lines() {
        let Some(index) = line.find(MARKER) else {
            continue;
        };
        let rest = &line[index + MARKER.len()..];
        let mut parts = rest.split_whitespace();
        let number = parts.next()?;
        let unit = parts.next().unwrap_or("B");
        return parse_scaled_bytes(&format!("{number}{unit}"));
    }
    None
}

/// Parse the `Physical footprint:` value from `vmmap --summary` output.
#[cfg(target_os = "macos")]
fn parse_vmmap_footprint(text: &str) -> Option<u64> {
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Physical footprint:") {
            return parse_scaled_bytes(rest);
        }
    }
    None
}

/// Parse a human-scaled byte count such as `3105K` or `269.0M` (base 1024).
#[cfg(target_os = "macos")]
fn parse_scaled_bytes(raw: &str) -> Option<u64> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let split = raw.find(|c: char| c.is_ascii_alphabetic());
    let (number, suffix) = match split {
        Some(index) => (&raw[..index], &raw[index..]),
        None => (raw, ""),
    };
    let value: f64 = number.trim().parse().ok()?;
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let multiplier: f64 = match suffix.trim().to_ascii_uppercase().as_str() {
        "" | "B" => 1.0,
        "K" | "KB" | "KIB" => 1024.0,
        "M" | "MB" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        _ => return None,
    };
    let bytes = value * multiplier;
    if !bytes.is_finite() || bytes >= u64::MAX as f64 {
        return None;
    }
    Some(bytes as u64)
}

/// Nearest-rank percentile over a slice sorted in ascending order.
///
/// Returns the value at 1-based rank `ceil(percentile / 100 * len)`, clamped
/// to the available samples. `percentile` is clamped to `1..=100`. Returns 0
/// for an empty slice.
pub fn nearest_rank_percentile(sorted: &[u64], percentile: u32) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let len = sorted.len();
    let percentile = u128::from(percentile.clamp(1, 100));
    let rank = percentile
        .saturating_mul(len as u128)
        .div_ceil(100)
        .clamp(1, len as u128);
    sorted[(rank - 1) as usize]
}

/// Signed RSS growth between two byte counts, saturating at the `i64` range.
fn rss_growth(start: u64, end: u64) -> i64 {
    let delta = i128::from(end) - i128::from(start);
    delta.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

/// Deterministic fingerprint of a verification verdict.
fn verdict_fingerprint(report: &VerificationReport) -> String {
    format!(
        "accepted={};checks={:?};syntax={};types={};control_flow={};effects={};capabilities={};resources={};diagnostics={:?}",
        report.accepted(),
        report.checks_performed,
        report.syntax_valid,
        report.type_valid,
        report.control_flow_valid,
        report.effect_valid,
        report.capability_valid,
        report.resource_valid,
        report.diagnostics,
    )
}

/// Evidence digest with the wall-clock timestamp zeroed so the digest is
/// deterministic in `(module, policy, inputs)`.
fn deterministic_evidence_digest(evidence: &ExecutionEvidence) -> Hash256 {
    let mut normalized = evidence.clone();
    normalized.timestamp = 0;
    evidence_digest(&normalized)
}

/// Build the deterministic pure workload: three example modules under the
/// default deny-by-default policy with fixed inputs that do not trap.
fn build_workload() -> Result<Vec<WorkloadEntry>, SoakError> {
    let policy = VerifyPolicy::default();
    let generation = GenerationPolicy {
        allowed_effects: EffectSet::PURE,
        fuel_limit: policy.max_fuel,
        memory_limit: policy.max_memory,
    };
    let mut entries = Vec::with_capacity(WORKLOAD_EXAMPLES.len());
    for name in WORKLOAD_EXAMPLES {
        let inputs = match name {
            "branch" => vec![Value::U64(7)],
            "division" => vec![Value::U64(100), Value::U64(7)],
            _ => Vec::new(),
        };
        let intent = example_intent(name)
            .map_err(|error| SoakError::Workload(format!("{name}: {error}")))?;
        let module = ExampleGenerator
            .generate_ir(&intent, &generation)
            .map_err(|error| SoakError::Workload(format!("{name}: {error}")))?;
        let canonical = canonicalize(module)
            .map_err(|error| SoakError::Workload(format!("{name}: {error}")))?;
        let runtime = Runtime::new(ExecutionConfig::default()).bind_policy(&policy);
        entries.push(WorkloadEntry {
            name,
            module: canonical,
            policy: policy.clone(),
            inputs,
            runtime,
        });
    }
    Ok(entries)
}

/// Run one iteration: independent verification, cache-served verification,
/// execution under [`DenyAllHost`] and evidence digesting.
fn run_iteration(
    entry: &WorkloadEntry,
    cache: &mut VerificationCache,
    counters: &mut IterationCounters,
    failures: &mut FailureLog,
) -> Option<IterationObservation> {
    counters.verifications = counters.verifications.saturating_add(1);
    let fresh = verify(&entry.module, &entry.policy);
    let cached = cache.verify(&entry.module, &entry.policy);

    let fresh_report = match &fresh {
        Ok(verified) => verified.report().clone(),
        Err(error) => {
            failures.push(format!("verify() rejected '{}': {error}", entry.name));
            error.report.clone()
        }
    };
    let verdict = verdict_fingerprint(&fresh_report);
    let module_hash = fresh_report.module_hash;

    let (verified, _cache_hit) = match cached {
        Ok(pair) => pair,
        Err(error) => {
            failures.push(format!(
                "cache verification rejected '{}': {error}",
                entry.name
            ));
            return None;
        }
    };
    if verified.module_hash() != module_hash {
        failures.push(format!(
            "verification disagreement for '{}': fresh token hash {} differs from cache token hash {}",
            entry.name,
            module_hash,
            verified.module_hash()
        ));
        return None;
    }

    counters.executions = counters.executions.saturating_add(1);
    let outcome = match entry
        .runtime
        .run_with_inputs(&verified, &entry.inputs, &mut DenyAllHost)
    {
        Ok(outcome) => outcome,
        Err(error) => {
            failures.push(format!("runtime failed for '{}': {error}", entry.name));
            return None;
        }
    };
    if !outcome.result.succeeded() {
        failures.push(format!(
            "runtime execution of '{}' did not return normally: {}",
            entry.name,
            outcome.result.status.label()
        ));
        return None;
    }
    if outcome.evidence.module_hash != verified.module_hash()
        || outcome.evidence.policy_hash != verified.policy_hash()
    {
        failures.push(format!(
            "execution evidence for '{}' is not bound to the verified module and policy",
            entry.name
        ));
        return None;
    }

    Some(IterationObservation {
        module_hash,
        verdict,
        evidence_digest: deterministic_evidence_digest(&outcome.evidence),
    })
}

/// Compare one observation with the first observation of the same example.
fn check_drift(
    name: &str,
    iteration: u64,
    observation: &IterationObservation,
    baseline: &mut Option<DriftBaseline>,
    drift: &mut DriftReport,
    failures: &mut FailureLog,
) {
    match baseline {
        None => {
            *baseline = Some(DriftBaseline {
                module_hash: observation.module_hash,
                verdict: observation.verdict.clone(),
                evidence_digest: observation.evidence_digest,
            });
        }
        Some(expected) => {
            if observation.module_hash != expected.module_hash {
                drift.module_hash_stable = false;
                failures.push(format!(
                    "drift: '{name}' module hash changed at iteration {iteration}: {} -> {}",
                    expected.module_hash, observation.module_hash
                ));
            }
            if observation.verdict != expected.verdict {
                drift.verdicts_stable = false;
                failures.push(format!(
                    "drift: '{name}' verification verdict changed at iteration {iteration}: {} -> {}",
                    expected.verdict, observation.verdict
                ));
            }
            if observation.evidence_digest != expected.evidence_digest {
                drift.evidence_digest_stable = false;
                failures.push(format!(
                    "drift: '{name}' evidence digest changed at iteration {iteration}: {} -> {}",
                    expected.evidence_digest, observation.evidence_digest
                ));
            }
        }
    }
}

/// Register one rotating example in `registry`, prune old records and save
/// the registry to `dir`. Failures are recorded, never fatal.
fn registry_flush(
    registry: &mut Registry,
    entries: &[WorkloadEntry],
    flush_seq: u64,
    dir: &Path,
    failures: &mut FailureLog,
) {
    let entry = &entries[(flush_seq as usize) % entries.len()];
    let name = format!("soak-{}", entry.name);
    match registry.register(&name, &entry.module, &entry.policy) {
        Ok(registration) => {
            if registration.module_hash != entry.module.module_hash() {
                failures.push(format!(
                    "registry: registering '{}' reported hash {}, expected {}",
                    name,
                    registration.module_hash,
                    entry.module.module_hash()
                ));
            }
        }
        Err(error) => failures.push(format!("registry: registering '{name}' failed: {error}")),
    }
    registry.prune_records(REGISTRY_RECORD_RETENTION);
    if let Err(error) = registry.save_to_dir(dir) {
        failures.push(format!("registry: save failed: {error}"));
    }
}

/// Reopen the registry from disk and validate it against the in-memory copy.
/// Returns `(module objects reloaded, reload ok)`.
fn reload_registry(registry: &Registry, dir: &Path, failures: &mut FailureLog) -> (u64, bool) {
    match Registry::load_from_dir(dir) {
        Ok(loaded) => {
            let objects = loaded.len() as u64;
            let hashes_ok = loaded
                .entries()
                .all(|entry| entry.canonical().module_hash() == entry.module_hash);
            if !hashes_ok {
                failures.push(
                    "registry: reloaded entries disagree with their stored module hashes"
                        .to_string(),
                );
            }
            let matches = loaded == *registry;
            if !matches {
                failures.push(format!(
                    "registry: reloaded registry ({} modules) differs from the in-memory registry ({} modules)",
                    loaded.len(),
                    registry.len()
                ));
            }
            (objects, matches && hashes_ok)
        }
        Err(error) => {
            failures.push(format!("registry: reload failed: {error}"));
            (0, false)
        }
    }
}

/// Total size in bytes of every regular file below `dir`.
fn dir_size_bytes(dir: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                if let Ok(metadata) = entry.metadata() {
                    total = total.saturating_add(metadata.len());
                }
            }
        }
    }
    total
}

/// Run a sustained soak and return its `lbm-soak-report/1` report.
///
/// The loop runs until `target_seconds` have elapsed. `on_progress` is called
/// at most every 10 seconds and once more with `finished: true` before the
/// report is returned. Per-iteration problems never abort the run; they are
/// recorded in `failures` and reflected in `gate_eligible`.
pub fn run_soak(
    options: &SoakOptions,
    on_progress: &mut dyn FnMut(&SoakStatus),
) -> Result<SoakReport, SoakError> {
    if options.target_seconds == 0 {
        return Err(SoakError::InvalidOptions(
            "target_seconds must be > 0".to_string(),
        ));
    }
    if options.sample_interval_ms == 0 {
        return Err(SoakError::InvalidOptions(
            "sample_interval_ms must be > 0".to_string(),
        ));
    }

    const PROGRESS_INTERVAL: Duration = Duration::from_secs(10);

    let entries = build_workload()?;
    let mut cache = VerificationCache::new(entries.len() + 1);
    let mut latency = LatencyTracker::new();
    let registry_dir = TempRegistryDir::create()?;

    let target = Duration::from_secs(options.target_seconds);
    let sample_interval = Duration::from_millis(options.sample_interval_ms);

    let mut drift = DriftReport {
        module_hash_stable: true,
        verdicts_stable: true,
        evidence_digest_stable: true,
    };
    let mut baselines: Vec<Option<DriftBaseline>> = vec![None; entries.len()];
    let mut failures = FailureLog::default();
    let mut counters = IterationCounters::default();
    let mut registry = Registry::new();
    let mut flushes: u64 = 0;
    let mut last_registry_iteration: u64 = 0;

    // Take the start RSS reading (which may spawn a helper process) before
    // starting the loop clock, so measured_seconds covers the soak loop only.
    let mut rss = RssTracker::start();
    let start = Instant::now();
    let mut last_sample = start;
    let mut last_progress = start;
    let mut iteration: u64 = 0;

    loop {
        if start.elapsed() >= target {
            break;
        }
        let index = (iteration as usize) % entries.len();
        let timed = Instant::now();
        let observation = run_iteration(&entries[index], &mut cache, &mut counters, &mut failures);
        let elapsed_us = timed.elapsed().as_micros().min(u128::from(u64::MAX)) as u64;
        latency.record(elapsed_us);
        if let Some(observation) = observation {
            check_drift(
                entries[index].name,
                iteration,
                &observation,
                &mut baselines[index],
                &mut drift,
                &mut failures,
            );
        }
        iteration = iteration.saturating_add(1);

        if iteration % REGISTRY_FLUSH_INTERVAL == 0 {
            registry_flush(
                &mut registry,
                &entries,
                flushes,
                registry_dir.path(),
                &mut failures,
            );
            flushes = flushes.saturating_add(1);
            last_registry_iteration = iteration;
        }

        if last_sample.elapsed() >= sample_interval {
            rss.sample(&mut failures, iteration);
            last_sample = Instant::now();
        }

        if last_progress.elapsed() >= PROGRESS_INTERVAL {
            last_progress = Instant::now();
            on_progress(&SoakStatus {
                elapsed_seconds: start.elapsed().as_secs(),
                target_seconds: options.target_seconds,
                iterations: iteration,
                failures: failures.total(),
                rss_bytes: rss.available.then_some(rss.end),
                rss_peak_bytes: rss.peak,
                finished: false,
            });
        }
    }

    let elapsed = start.elapsed();
    rss.sample(&mut failures, iteration);

    // Make sure even a very short run persists and reloads registry evidence.
    if last_registry_iteration != iteration || registry.is_empty() {
        registry_flush(
            &mut registry,
            &entries,
            flushes,
            registry_dir.path(),
            &mut failures,
        );
    }
    let (registry_objects, registry_reload_ok) =
        reload_registry(&registry, registry_dir.path(), &mut failures);
    let registry_bytes = dir_size_bytes(registry_dir.path());
    drop(registry_dir);

    let measured_seconds = elapsed.as_secs();
    let latency = latency.finish();
    let (rss_start_bytes, rss_end_bytes, rss_peak_bytes, rss_growth_bytes) = if rss.available {
        (rss.start, rss.end, rss.peak, rss_growth(rss.start, rss.end))
    } else {
        (0, 0, 0, 0)
    };
    let failure_total = failures.total();

    let mut report = SoakReport {
        schema: REPORT_SCHEMA.to_string(),
        target_seconds: options.target_seconds,
        measured_seconds,
        required_seconds: REQUIRED_SOAK_SECONDS,
        iterations: iteration,
        verifications: counters.verifications,
        executions: counters.executions,
        cache_hits: cache.hits(),
        cache_misses: cache.misses(),
        registry_objects,
        registry_bytes,
        registry_reload_ok,
        rss_available: rss.available,
        rss_start_bytes,
        rss_end_bytes,
        rss_peak_bytes,
        rss_growth_bytes,
        rss_growth_limit_bytes: options.max_rss_growth_bytes,
        latency_p50_us: latency.p50_us,
        latency_p99_us: latency.p99_us,
        latency_max_us: latency.max_us,
        drift,
        failures: failures.into_entries(),
        gate_eligible: false,
    };
    report.gate_eligible = compute_gate_eligible(&report);

    on_progress(&SoakStatus {
        elapsed_seconds: measured_seconds,
        target_seconds: options.target_seconds,
        iterations: report.iterations,
        failures: failure_total,
        rss_bytes: rss.available.then_some(rss_end_bytes),
        rss_peak_bytes,
        finished: true,
    });

    Ok(report)
}

/// List every condition that keeps `report` from being gate eligible.
///
/// An empty list means the report is gate eligible. This is the single
/// source of truth behind [`compute_gate_eligible`], the CLI summary and
/// [`validate_report`].
pub fn gate_ineligibility_reasons(report: &SoakReport) -> Vec<String> {
    let mut reasons = Vec::new();
    if report.measured_seconds < REQUIRED_SOAK_SECONDS {
        reasons.push(format!(
            "measured_seconds {} is below the required {} s (7x24)",
            report.measured_seconds, REQUIRED_SOAK_SECONDS
        ));
    }
    if !report.failures.is_empty() {
        reasons.push(format!(
            "{} failure entr{} recorded",
            report.failures.len(),
            if report.failures.len() == 1 {
                "y"
            } else {
                "ies"
            }
        ));
    }
    if !report.drift.module_hash_stable {
        reasons.push("module hashes drifted".to_string());
    }
    if !report.drift.verdicts_stable {
        reasons.push("verification verdicts drifted".to_string());
    }
    if !report.drift.evidence_digest_stable {
        reasons.push("evidence digests drifted".to_string());
    }
    if !report.rss_available {
        reasons.push("RSS sampling unavailable".to_string());
    } else {
        if report.rss_growth_limit_bytes == 0 {
            reasons.push("rss_growth_limit_bytes is 0".to_string());
        }
        if i128::from(report.rss_growth_bytes) > i128::from(report.rss_growth_limit_bytes) {
            reasons.push(format!(
                "RSS growth {} bytes exceeds the limit of {} bytes",
                report.rss_growth_bytes, report.rss_growth_limit_bytes
            ));
        }
    }
    if report.verifications == 0 {
        reasons.push("no verifications were performed".to_string());
    }
    if report.executions == 0 {
        reasons.push("no executions were performed".to_string());
    }
    reasons
}

/// Recompute gate eligibility from the raw report fields.
///
/// A report is gate eligible only when `measured_seconds >= 604800`, no
/// failures were recorded, all drift flags are true, RSS sampling was
/// available, the growth limit is positive and not exceeded, and at least
/// one verification and one execution happened.
pub fn compute_gate_eligible(report: &SoakReport) -> bool {
    gate_ineligibility_reasons(report).is_empty()
}

/// Validate a report's schema and internal invariants.
///
/// Returns one message per violated invariant; an empty vector means the
/// report is valid. `gate_eligible` is recomputed from the raw fields and
/// compared with the stored value. This checks internal consistency, not the
/// authenticity of the measurements (the report is not signed).
pub fn validate_report(report: &SoakReport) -> Vec<String> {
    let mut problems = Vec::new();
    if report.schema != REPORT_SCHEMA {
        problems.push(format!(
            "schema must be '{REPORT_SCHEMA}', found '{}'",
            report.schema
        ));
    }
    if report.required_seconds != REQUIRED_SOAK_SECONDS {
        problems.push(format!(
            "required_seconds must be {REQUIRED_SOAK_SECONDS}, found {}",
            report.required_seconds
        ));
    }
    if report.target_seconds == 0 {
        problems.push("target_seconds must be > 0".to_string());
    }
    if report.measured_seconds < report.target_seconds {
        problems.push(format!(
            "measured_seconds {} is below target_seconds {}",
            report.measured_seconds, report.target_seconds
        ));
    }
    if report.verifications != report.iterations {
        problems.push(format!(
            "verifications {} must equal iterations {}",
            report.verifications, report.iterations
        ));
    }
    if report.cache_hits.checked_add(report.cache_misses) != Some(report.iterations) {
        problems.push(format!(
            "cache_hits {} + cache_misses {} must equal iterations {}",
            report.cache_hits, report.cache_misses, report.iterations
        ));
    }
    if report.executions > report.iterations {
        problems.push(format!(
            "executions {} exceeds iterations {}",
            report.executions, report.iterations
        ));
    }
    if report.latency_p50_us > report.latency_p99_us
        || report.latency_p99_us > report.latency_max_us
    {
        problems.push(format!(
            "latency percentiles must satisfy p50 <= p99 <= max, found {} / {} / {} us",
            report.latency_p50_us, report.latency_p99_us, report.latency_max_us
        ));
    }
    if report.rss_available {
        if report.rss_peak_bytes < report.rss_start_bytes
            || report.rss_peak_bytes < report.rss_end_bytes
        {
            problems.push(format!(
                "rss_peak_bytes {} must be >= rss_start_bytes {} and rss_end_bytes {}",
                report.rss_peak_bytes, report.rss_start_bytes, report.rss_end_bytes
            ));
        }
        let expected = rss_growth(report.rss_start_bytes, report.rss_end_bytes);
        if report.rss_growth_bytes != expected {
            problems.push(format!(
                "rss_growth_bytes {} must equal rss_end_bytes - rss_start_bytes = {expected}",
                report.rss_growth_bytes
            ));
        }
    } else if report.rss_start_bytes != 0
        || report.rss_end_bytes != 0
        || report.rss_peak_bytes != 0
        || report.rss_growth_bytes != 0
    {
        problems.push("rss_available is false but one or more rss fields are non-zero".to_string());
    }
    if report.failures.is_empty() {
        if report.executions != report.iterations {
            problems.push(format!(
                "failures is empty but executions {} != iterations {}",
                report.executions, report.iterations
            ));
        }
        if !report.drift.module_hash_stable
            || !report.drift.verdicts_stable
            || !report.drift.evidence_digest_stable
        {
            problems.push("failures is empty but a drift flag is false".to_string());
        }
        if !report.registry_reload_ok {
            problems.push("failures is empty but registry_reload_ok is false".to_string());
        }
    }
    let recomputed = compute_gate_eligible(report);
    if report.gate_eligible != recomputed {
        problems.push(format!(
            "gate_eligible is {} but the raw fields recompute to {recomputed}",
            report.gate_eligible
        ));
    }
    if report.gate_eligible {
        for reason in gate_ineligibility_reasons(report) {
            problems.push(format!("gate_eligible is true but {reason}"));
        }
    }
    problems
}

/// Parse a `lbm-soak-report/1` JSON document. Unknown or missing fields are
/// rejected.
pub fn parse_report(json: &str) -> Result<SoakReport, serde_json::Error> {
    serde_json::from_str(json)
}

/// Serialize a report as pretty-printed JSON without a trailing newline.
pub fn report_to_json(report: &SoakReport) -> Result<String, serde_json::Error> {
    serde_json::to_string_pretty(report)
}

/// Parse a JSON document and validate it with [`validate_report`].
///
/// Returns the report when both parsing and validation succeed, otherwise
/// every problem found.
pub fn check_report_json(json: &str) -> Result<SoakReport, Vec<String>> {
    let report = parse_report(json)
        .map_err(|error| vec![format!("not a valid lbm-soak-report/1 document: {error}")])?;
    let problems = validate_report(&report);
    if problems.is_empty() {
        Ok(report)
    } else {
        Err(problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_report() -> SoakReport {
        let iterations = 1_000u64;
        let mut report = SoakReport {
            schema: REPORT_SCHEMA.to_string(),
            target_seconds: 8,
            measured_seconds: 8,
            required_seconds: REQUIRED_SOAK_SECONDS,
            iterations,
            verifications: iterations,
            executions: iterations,
            cache_hits: iterations - 3,
            cache_misses: 3,
            registry_objects: 3,
            registry_bytes: 4_096,
            registry_reload_ok: true,
            rss_available: true,
            rss_start_bytes: 10_000_000,
            rss_end_bytes: 10_485_760,
            rss_peak_bytes: 11_000_000,
            rss_growth_bytes: 485_760,
            rss_growth_limit_bytes: DEFAULT_MAX_RSS_GROWTH_BYTES,
            latency_p50_us: 12,
            latency_p99_us: 80,
            latency_max_us: 900,
            drift: DriftReport {
                module_hash_stable: true,
                verdicts_stable: true,
                evidence_digest_stable: true,
            },
            failures: Vec::new(),
            gate_eligible: false,
        };
        report.gate_eligible = compute_gate_eligible(&report);
        report
    }

    fn eligible_report() -> SoakReport {
        let mut report = sample_report();
        report.target_seconds = REQUIRED_SOAK_SECONDS;
        report.measured_seconds = REQUIRED_SOAK_SECONDS;
        report.gate_eligible = compute_gate_eligible(&report);
        report
    }

    #[test]
    fn required_seconds_is_seven_days() {
        assert_eq!(REQUIRED_SOAK_SECONDS, 604_800);
        assert_eq!(REQUIRED_SOAK_SECONDS, 168 * 3_600);
        assert_eq!(DEFAULT_MAX_RSS_GROWTH_BYTES, 33_554_432);
    }

    #[test]
    fn nearest_rank_percentile_matches_definition() {
        assert_eq!(nearest_rank_percentile(&[], 50), 0);
        assert_eq!(nearest_rank_percentile(&[7], 50), 7);
        assert_eq!(nearest_rank_percentile(&[7], 99), 7);
        assert_eq!(nearest_rank_percentile(&[7], 100), 7);
        assert_eq!(nearest_rank_percentile(&[1, 2, 3, 4, 5], 50), 3);
        assert_eq!(nearest_rank_percentile(&[1, 2, 3, 4, 5], 99), 5);
        assert_eq!(nearest_rank_percentile(&[10, 20, 30, 40], 50), 20);
        assert_eq!(nearest_rank_percentile(&[10, 20, 30, 40], 99), 40);
        assert_eq!(nearest_rank_percentile(&[10, 20, 30, 40], 100), 40);
        let hundred: Vec<u64> = (1..=100).collect();
        assert_eq!(nearest_rank_percentile(&hundred, 50), 50);
        assert_eq!(nearest_rank_percentile(&hundred, 99), 99);
        assert_eq!(nearest_rank_percentile(&hundred, 100), 100);
        // Out-of-range percentiles are clamped, never panic.
        assert_eq!(nearest_rank_percentile(&hundred, 0), 1);
        assert_eq!(nearest_rank_percentile(&hundred, 250), 100);
    }

    #[test]
    fn latency_tracker_keeps_exact_max_and_bounds_memory() {
        let mut tracker = LatencyTracker::new();
        assert_eq!(tracker.samples.capacity(), MAX_LATENCY_SAMPLES);
        for value in 0..(MAX_LATENCY_SAMPLES as u64 + 100) {
            tracker.record(value);
        }
        assert!(
            tracker.samples.len() <= MAX_LATENCY_SAMPLES,
            "retained {} samples",
            tracker.samples.len()
        );
        assert!(!tracker.samples.is_empty());
        assert_eq!(tracker.samples.capacity(), MAX_LATENCY_SAMPLES);
        let max = MAX_LATENCY_SAMPLES as u64 + 99;
        let summary = tracker.finish();
        assert_eq!(summary.max_us, max, "max must stay exact after halving");
        assert!(summary.p50_us <= summary.p99_us);
        assert!(summary.p99_us <= summary.max_us);
        assert!(
            summary.p50_us >= max / 4,
            "p50={} looks too small",
            summary.p50_us
        );
        assert!(
            summary.p99_us >= max / 2,
            "p99={} looks too small",
            summary.p99_us
        );
    }

    #[test]
    fn latency_tracker_is_deterministic_and_handles_small_inputs() {
        let run = |count: u64| {
            let mut tracker = LatencyTracker::new();
            for value in 0..count {
                tracker.record(if value % 2 == 0 { 10 } else { 30 });
            }
            let summary = tracker.finish();
            (summary.p50_us, summary.p99_us, summary.max_us)
        };
        assert_eq!(run(0), (0, 0, 0));
        assert_eq!(run(1), (10, 10, 10));
        assert_eq!(run(100), (10, 30, 30));
        let long_run = MAX_LATENCY_SAMPLES as u64 * 3 + 7;
        assert_eq!(run(long_run), run(long_run));
    }

    #[test]
    fn gate_eligibility_requires_every_condition() {
        let eligible = eligible_report();
        assert!(compute_gate_eligible(&eligible));
        assert!(gate_ineligibility_reasons(&eligible).is_empty());
        assert!(validate_report(&eligible).is_empty());

        let smoke = sample_report();
        assert!(!compute_gate_eligible(&smoke));
        assert!(!smoke.gate_eligible);
        assert!(validate_report(&smoke).is_empty());
        assert!(
            gate_ineligibility_reasons(&smoke)
                .iter()
                .any(|reason| reason.contains("604800"))
        );

        let mut short = eligible_report();
        short.target_seconds = REQUIRED_SOAK_SECONDS - 1;
        short.measured_seconds = REQUIRED_SOAK_SECONDS - 1;
        assert!(!compute_gate_eligible(&short));

        let mut failed = eligible_report();
        failed.failures.push("boom".to_string());
        assert!(!compute_gate_eligible(&failed));

        let mut rss_over = eligible_report();
        rss_over.rss_end_bytes = rss_over.rss_start_bytes + DEFAULT_MAX_RSS_GROWTH_BYTES + 1;
        rss_over.rss_peak_bytes = rss_over.rss_end_bytes;
        rss_over.rss_growth_bytes = rss_growth(rss_over.rss_start_bytes, rss_over.rss_end_bytes);
        assert!(rss_over.rss_growth_bytes > 0);
        assert!(!compute_gate_eligible(&rss_over));

        let mut rss_at_limit = eligible_report();
        rss_at_limit.rss_end_bytes = rss_at_limit.rss_start_bytes + DEFAULT_MAX_RSS_GROWTH_BYTES;
        rss_at_limit.rss_peak_bytes = rss_at_limit.rss_end_bytes;
        rss_at_limit.rss_growth_bytes =
            rss_growth(rss_at_limit.rss_start_bytes, rss_at_limit.rss_end_bytes);
        assert!(compute_gate_eligible(&rss_at_limit));

        let mut zero_limit = eligible_report();
        zero_limit.rss_end_bytes = zero_limit.rss_start_bytes;
        zero_limit.rss_growth_bytes = 0;
        zero_limit.rss_growth_limit_bytes = 0;
        assert!(!compute_gate_eligible(&zero_limit));

        let mut negative_growth = eligible_report();
        negative_growth.rss_end_bytes = negative_growth.rss_start_bytes - 1_000;
        negative_growth.rss_growth_bytes = -1_000;
        negative_growth.rss_peak_bytes = negative_growth.rss_start_bytes;
        assert!(compute_gate_eligible(&negative_growth));
        assert!(validate_report(&negative_growth).is_empty());

        let mut no_rss = eligible_report();
        no_rss.rss_available = false;
        no_rss.rss_start_bytes = 0;
        no_rss.rss_end_bytes = 0;
        no_rss.rss_peak_bytes = 0;
        no_rss.rss_growth_bytes = 0;
        no_rss.gate_eligible = compute_gate_eligible(&no_rss);
        assert!(!no_rss.gate_eligible);
        assert!(!compute_gate_eligible(&no_rss));
        assert!(validate_report(&no_rss).is_empty());

        let mut hash_drift = eligible_report();
        hash_drift.drift.module_hash_stable = false;
        assert!(!compute_gate_eligible(&hash_drift));

        let mut verdict_drift = eligible_report();
        verdict_drift.drift.verdicts_stable = false;
        assert!(!compute_gate_eligible(&verdict_drift));

        let mut evidence_drift = eligible_report();
        evidence_drift.drift.evidence_digest_stable = false;
        assert!(!compute_gate_eligible(&evidence_drift));

        let mut no_verifications = eligible_report();
        no_verifications.verifications = 0;
        assert!(!compute_gate_eligible(&no_verifications));

        let mut no_executions = eligible_report();
        no_executions.executions = 0;
        assert!(!compute_gate_eligible(&no_executions));
    }

    #[test]
    fn validate_report_rejects_tampered_fields() {
        let eligible = eligible_report();
        let smoke = sample_report();

        let mut flipped = smoke.clone();
        flipped.gate_eligible = true;
        let problems = validate_report(&flipped);
        assert!(
            problems.iter().any(|problem| problem.contains("recompute")),
            "problems: {problems:?}"
        );

        // Pretending a short run lasted 7x24 without updating gate_eligible.
        let mut inflated = smoke.clone();
        inflated.target_seconds = REQUIRED_SOAK_SECONDS;
        inflated.measured_seconds = REQUIRED_SOAK_SECONDS;
        let problems = validate_report(&inflated);
        assert!(
            problems.iter().any(|problem| problem.contains("recompute")),
            "problems: {problems:?}"
        );

        let mut wrong_schema = eligible.clone();
        wrong_schema.schema = "lbm-soak-report/2".to_string();
        assert!(!validate_report(&wrong_schema).is_empty());

        let mut wrong_required = eligible.clone();
        wrong_required.required_seconds = 1;
        assert!(!validate_report(&wrong_required).is_empty());

        let mut zero_target = eligible.clone();
        zero_target.target_seconds = 0;
        assert!(!validate_report(&zero_target).is_empty());

        let mut measured_below_target = eligible.clone();
        measured_below_target.measured_seconds = measured_below_target.target_seconds - 1;
        measured_below_target.gate_eligible = false;
        assert!(!validate_report(&measured_below_target).is_empty());

        let mut bad_cache = eligible.clone();
        bad_cache.cache_hits += 1;
        assert!(!validate_report(&bad_cache).is_empty());

        let mut bad_verifications = eligible.clone();
        bad_verifications.verifications -= 1;
        assert!(!validate_report(&bad_verifications).is_empty());

        let mut too_many_executions = eligible.clone();
        too_many_executions.executions += 1;
        assert!(!validate_report(&too_many_executions).is_empty());

        let mut bad_latency = eligible.clone();
        bad_latency.latency_p50_us = bad_latency.latency_p99_us + 1;
        assert!(!validate_report(&bad_latency).is_empty());

        let mut bad_rss_flag = eligible.clone();
        bad_rss_flag.rss_available = false;
        assert!(!validate_report(&bad_rss_flag).is_empty());

        let mut bad_peak = eligible.clone();
        bad_peak.rss_peak_bytes = bad_peak.rss_start_bytes - 1;
        assert!(!validate_report(&bad_peak).is_empty());

        let mut bad_growth = eligible.clone();
        bad_growth.rss_growth_bytes += 1;
        assert!(!validate_report(&bad_growth).is_empty());

        // Clearing failures while leaving evidence of the failure behind:
        // executions no longer match iterations, so gate_eligible recomputes
        // to true yet the report is inconsistent.
        let mut hidden_failure = eligible.clone();
        hidden_failure.executions -= 1;
        hidden_failure.gate_eligible = compute_gate_eligible(&hidden_failure);
        assert!(hidden_failure.gate_eligible);
        assert!(!validate_report(&hidden_failure).is_empty());

        // Forcing gate_eligible true despite a drift flag and an emptied
        // failure list is caught by both the recomputation and the drift
        // consistency check.
        let mut hidden_drift = eligible.clone();
        hidden_drift.drift.verdicts_stable = false;
        hidden_drift.gate_eligible = true;
        let problems = validate_report(&hidden_drift);
        assert!(problems.iter().any(|problem| problem.contains("drift")));
        assert!(problems.iter().any(|problem| problem.contains("recompute")));

        let mut hidden_registry = eligible.clone();
        hidden_registry.registry_reload_ok = false;
        hidden_registry.gate_eligible = true;
        assert!(!validate_report(&hidden_registry).is_empty());

        // A failed run with an honest failure list stays valid even though
        // its gate_eligible is false.
        let mut honest_failure = eligible.clone();
        honest_failure.executions -= 1;
        honest_failure.failures.push("boom".to_string());
        honest_failure.gate_eligible = compute_gate_eligible(&honest_failure);
        assert!(!honest_failure.gate_eligible);
        assert!(validate_report(&honest_failure).is_empty());
    }

    #[test]
    fn json_roundtrip_and_check_report_json() {
        let report = sample_report();
        let text = report_to_json(&report).expect("serialize report");
        assert!(text.contains("\"schema\": \"lbm-soak-report/1\""));
        assert!(text.contains("\"gate_eligible\": false"));
        let parsed = parse_report(&text).expect("parse report");
        assert_eq!(parsed, report);
        assert_eq!(check_report_json(&text).expect("valid report"), report);

        let tampered = text.replacen("\"gate_eligible\": false", "\"gate_eligible\": true", 1);
        assert_ne!(tampered, text);
        let problems = check_report_json(&tampered).expect_err("tampered gate flag must fail");
        assert!(problems.iter().any(|problem| problem.contains("recompute")));

        let with_extra = text.replacen("{\n", "{\n  \"extra\": 1,\n", 1);
        assert!(check_report_json(&with_extra).is_err());
        assert!(check_report_json("not json").is_err());
        assert!(check_report_json("{}").is_err());
    }

    #[test]
    fn failures_are_capped_and_summarized() {
        let mut log = FailureLog::default();
        assert_eq!(log.total(), 0);
        for index in 0..(MAX_RECORDED_FAILURES + 5) {
            log.push(format!("failure {index}"));
        }
        assert_eq!(log.total(), (MAX_RECORDED_FAILURES + 5) as u64);
        let entries = log.into_entries();
        assert_eq!(entries.len(), MAX_RECORDED_FAILURES + 1);
        assert!(
            entries
                .last()
                .expect("summary entry")
                .contains("5 additional")
        );
    }

    #[test]
    fn workload_is_pure_and_distinct() {
        let entries = build_workload().expect("workload builds");
        assert_eq!(entries.len(), WORKLOAD_EXAMPLES.len());
        let policy = VerifyPolicy::default();
        let mut hashes = Vec::new();
        for (entry, name) in entries.iter().zip(WORKLOAD_EXAMPLES) {
            assert_eq!(entry.name, name);
            assert_eq!(entry.module.module().effects.declared, EffectSet::PURE);
            assert_eq!(entry.policy, policy);
            hashes.push(entry.module.module_hash());
        }
        hashes.sort();
        hashes.dedup();
        assert_eq!(hashes.len(), WORKLOAD_EXAMPLES.len());
    }

    #[test]
    fn registry_flush_persists_and_reloads() {
        let entries = build_workload().expect("workload builds");
        let dir = TempRegistryDir::create().expect("temp registry dir");
        let mut registry = Registry::new();
        let mut failures = FailureLog::default();
        for seq in 0..(entries.len() as u64) {
            registry_flush(&mut registry, &entries, seq, dir.path(), &mut failures);
        }
        assert_eq!(failures.total(), 0, "failures: {:?}", failures.entries);
        assert_eq!(registry.len(), entries.len());
        assert!(registry.records().len() <= REGISTRY_RECORD_RETENTION);
        let (objects, reload_ok) = reload_registry(&registry, dir.path(), &mut failures);
        assert!(reload_ok);
        assert_eq!(objects, entries.len() as u64);
        assert!(dir_size_bytes(dir.path()) > 0);
        let path = dir.path().to_path_buf();
        assert!(path.is_dir());
        drop(dir);
        assert!(
            !path.exists(),
            "temporary registry directory must be removed"
        );
    }

    #[test]
    fn registry_reload_detects_missing_registry() {
        let dir = TempRegistryDir::create().expect("temp registry dir");
        let mut failures = FailureLog::default();
        let (objects, reload_ok) = reload_registry(&Registry::new(), dir.path(), &mut failures);
        assert_eq!(objects, 0);
        assert!(!reload_ok);
        assert!(failures.total() > 0);
    }

    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    #[test]
    fn rss_sampling_reports_a_plausible_value() {
        let rss = sample_rss_bytes().expect("RSS sampling works on this platform");
        assert!(rss > 0, "rss={rss}");
        assert!(rss < 1 << 42, "rss={rss} looks implausible");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn vmmap_footprint_parsing_handles_units() {
        let sample = "Process:         zsh [63372]\n\
                      Physical footprint:         3105K\n\
                      Physical footprint (peak):  1.3G\n";
        assert_eq!(parse_vmmap_footprint(sample), Some(3105 * 1024));
        let large = "Physical footprint:         269.0M\n";
        assert_eq!(
            parse_vmmap_footprint(large),
            Some((269.0 * 1024.0 * 1024.0) as u64)
        );
        assert_eq!(parse_vmmap_footprint("no footprint here"), None);
        let footprint = "====\n\
                         zsh [63372]: 64-bit    Footprint: 3089 KB (16384 bytes per page)\n\
                         ====\n";
        assert_eq!(parse_footprint(footprint), Some(3089 * 1024));
        let footprint_mb =
            "WorkBuddy Helper [2409]: 64-bit    Footprint: 269 MB (16384 bytes per page)\n";
        assert_eq!(parse_footprint(footprint_mb), Some(269 * 1024 * 1024));
        assert_eq!(parse_footprint("nothing here"), None);
        assert_eq!(parse_scaled_bytes("512"), Some(512));
        assert_eq!(parse_scaled_bytes("2.5M"), Some(2_621_440));
        assert_eq!(parse_scaled_bytes("1G"), Some(1024 * 1024 * 1024));
        assert_eq!(parse_scaled_bytes("12X"), None);
        assert_eq!(parse_scaled_bytes(""), None);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn working_set_parsing_accepts_only_positive_integers() {
        assert_eq!(parse_working_set_bytes("123456789\r\n"), Some(123_456_789));
        assert_eq!(parse_working_set_bytes("  4096  "), Some(4096));
        assert_eq!(parse_working_set_bytes("0\r\n"), None);
        assert_eq!(parse_working_set_bytes(""), None);
        assert_eq!(parse_working_set_bytes("Get-Process : No process"), None);
        assert_eq!(parse_working_set_bytes("-5"), None);
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    #[test]
    fn rss_sampling_is_unavailable_elsewhere() {
        assert_eq!(sample_rss_bytes(), None);
    }

    #[test]
    fn run_soak_rejects_zero_options() {
        let mut calls = 0usize;
        let mut progress = |_status: &SoakStatus| calls += 1;
        let error = run_soak(&SoakOptions::new(0), &mut progress).expect_err("zero seconds");
        assert!(matches!(error, SoakError::InvalidOptions(_)));
        let mut zero_sample = SoakOptions::new(1);
        zero_sample.sample_interval_ms = 0;
        let error = run_soak(&zero_sample, &mut progress).expect_err("zero sample interval");
        assert!(matches!(error, SoakError::InvalidOptions(_)));
        assert_eq!(calls, 0);
    }
}
