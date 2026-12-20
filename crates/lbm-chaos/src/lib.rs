//! Stage 2 fault-injection campaign for LBM 0.1.
//!
//! The individual fail-closed paths already have unit tests. This crate drives
//! them through **one reproducible campaign** and emits a single report so the
//! Stage 2 exit criterion ("all fail-closed paths hold under injection") has a
//! concrete evidence artifact.
//!
//! Every case injects a fault at a real boundary and checks that the system
//! fails closed: corrupted data is rejected rather than repaired, a writer
//! lock cannot be bypassed, and an expired/revoked/timed-out capability never
//! reaches the host. The 7×24 soak half of Stage 2 is **not** performed here.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use lbm_canonical::CanonicalModule;
use lbm_capability::{
    CAPABILITY_TIMEOUT_CODE, CapabilityError, CapabilityHost, CapabilityRequest, CapabilityValue,
    HostCallBudget,
};
use lbm_core::EffectSet;
use lbm_generator::{ExampleGenerator, GenerationPolicy, ModuleGenerator, example_intent};
use lbm_interpreter::ExecutionConfig;
use lbm_ir::{CapabilityGrant, Module};
use lbm_parser::ParserConfig;
use lbm_registry::{LOCK_FILE, OBJECTS_DIR, REGISTRY_FILE, Registry, RegistryLock, TEMP_SUFFIX};
use lbm_runtime::Runtime;
use lbm_scp::{Capsule, HEADER_SIZE};
use lbm_verifier::VerifyPolicy;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Report schema identifier.
pub const REPORT_SCHEMA: &str = "lbm-chaos-campaign/1";

/// Errors raised while setting up or executing a fault case.
#[derive(Debug, Error)]
pub enum ChaosError {
    /// A fixture could not be generated or canonicalized.
    #[error("fixture setup failed for {case}: {message}")]
    Setup {
        /// Case identifier.
        case: String,
        /// Failure detail.
        message: String,
    },
    /// A filesystem operation failed.
    #[error("filesystem error at {path}: {source}")]
    File {
        /// Affected path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
}

/// Outcome of one injected fault.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChaosOutcome {
    /// Stable case identifier.
    pub id: String,
    /// Fault class (binary, capsule, registry, capability, deadline).
    pub class: String,
    /// What was injected.
    pub injection: String,
    /// Fail-closed invariant that was checked.
    pub expected: String,
    /// What the system actually did.
    pub observed: String,
    /// Whether the fail-closed invariant held.
    pub fail_closed: bool,
    /// Number of host capability calls reached during the case.
    pub host_calls: usize,
}

/// Aggregate chaos campaign report.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Report {
    /// Schema identifier.
    pub schema: String,
    /// Number of injected faults.
    pub cases: usize,
    /// Number of cases that failed closed.
    pub fail_closed: usize,
    /// Number of cases that exposed an escape.
    pub escapes: usize,
    /// Whether every case failed closed.
    pub pass: bool,
    /// Per-case outcomes.
    pub outcomes: Vec<ChaosOutcome>,
}

fn example_module(name: &str) -> Module {
    let intent =
        example_intent(name).unwrap_or_else(|error| panic!("example intent {name}: {error}"));
    let policy = GenerationPolicy {
        allowed_effects: EffectSet::ALL,
        fuel_limit: 1_000_000,
        memory_limit: 1 << 20,
    };
    ExampleGenerator
        .generate_ir(&intent, &policy)
        .unwrap_or_else(|error| panic!("example module {name}: {error}"))
}

fn canonical(module: &Module) -> CanonicalModule {
    lbm_canonical::canonicalize(module.clone()).expect("module canonicalizes")
}

fn example_bytes(name: &str) -> Vec<u8> {
    canonical(&example_module(name)).bytes().to_vec()
}

static CAMPAIGN_SEQ: AtomicU64 = AtomicU64::new(0);

fn temp_dir(tag: &str) -> PathBuf {
    // Tests may run several campaigns in parallel inside one process; a PID
    // alone is not unique enough and would collide on the registry writer lock.
    let seq = CAMPAIGN_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "lbm-chaos-{tag}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

fn outcome(
    id: &str,
    class: &str,
    injection: &str,
    expected: &str,
    observed: String,
    fail_closed: bool,
) -> ChaosOutcome {
    ChaosOutcome {
        id: id.to_string(),
        class: class.to_string(),
        injection: injection.to_string(),
        expected: expected.to_string(),
        observed,
        fail_closed,
        host_calls: 0,
    }
}

fn rejected(observed: &str, rejected: bool) -> String {
    if rejected {
        format!("rejected: {observed}")
    } else {
        format!("ACCEPTED: {observed}")
    }
}

// ---------------------------------------------------------------------------
// Binary / capsule / registry corruption
// ---------------------------------------------------------------------------

fn truncated_binary_header() -> ChaosOutcome {
    let bytes = example_bytes("arithmetic");
    let result = lbm_parser::parse_module(&bytes[..8], &ParserConfig::default());
    let text = rejected("header", result.is_err());
    outcome(
        "binary-truncated-header",
        "binary",
        "truncate a canonical module to 8 bytes",
        "parser rejects the truncated header",
        text,
        result.is_err(),
    )
}

fn truncated_binary_section() -> ChaosOutcome {
    let bytes = example_bytes("arithmetic");
    let cut = bytes.len() - 8;
    let result = lbm_parser::parse_module(&bytes[..cut], &ParserConfig::default());
    let text = rejected("section table", result.is_err());
    outcome(
        "binary-truncated-section",
        "binary",
        "remove the final 8 bytes of a canonical module",
        "parser rejects the truncated section",
        text,
        result.is_err(),
    )
}

fn corrupted_binary_magic() -> ChaosOutcome {
    let mut bytes = example_bytes("arithmetic");
    bytes[0] ^= 0xff;
    let result = lbm_parser::parse_module(&bytes, &ParserConfig::default());
    let text = rejected("magic", result.is_err());
    outcome(
        "binary-corrupt-magic",
        "binary",
        "flip a byte in the module magic",
        "parser rejects the corrupted magic",
        text,
        result.is_err(),
    )
}

fn capsule_bytes(tag: &str) -> Vec<u8> {
    let mut capsule = Capsule::new();
    capsule
        .add_module("arith", &canonical(&example_module("arithmetic")))
        .unwrap_or_else(|error| panic!("capsule add_module: {error}"));
    let _ = tag;
    capsule.encode().expect("capsule encodes")
}

fn truncated_capsule_header() -> ChaosOutcome {
    let wire = capsule_bytes("truncated");
    let result = Capsule::decode(&wire[..HEADER_SIZE - 1]);
    let text = rejected("header", result.is_err());
    outcome(
        "capsule-truncated-header",
        "capsule",
        "truncate the capsule wire header by one byte",
        "capsule decoder rejects the truncated header",
        text,
        result.is_err(),
    )
}

fn corrupted_capsule_magic() -> ChaosOutcome {
    let mut wire = capsule_bytes("magic");
    wire[0] ^= 0xff;
    let result = Capsule::decode(&wire);
    let text = rejected("magic", result.is_err());
    outcome(
        "capsule-corrupt-magic",
        "capsule",
        "flip a byte in the capsule magic",
        "capsule decoder rejects the corrupted magic",
        text,
        result.is_err(),
    )
}

fn sample_registry() -> Registry {
    let mut registry = Registry::new();
    registry
        .register(
            "arith",
            &canonical(&example_module("arithmetic")),
            &VerifyPolicy::default(),
        )
        .expect("register arithmetic");
    registry
}

fn truncated_registry_index() -> ChaosOutcome {
    let dir = temp_dir("index-truncate");
    sample_registry().save_to_dir(&dir).expect("save registry");
    let image = fs::read(dir.join(REGISTRY_FILE)).expect("read index");
    let result = Registry::decode(&image[..image.len() - 1]);
    let closed = result.is_err();
    let text = rejected("index", closed);
    let _ = fs::remove_dir_all(&dir);
    outcome(
        "registry-truncated-index",
        "registry",
        "truncate the persisted registry index by one byte",
        "registry decoder rejects the truncated index",
        text,
        closed,
    )
}

fn partial_temp_write() -> ChaosOutcome {
    let dir = temp_dir("partial-temp");
    let registry = sample_registry();
    registry.save_to_dir(&dir).expect("save registry");
    let committed = fs::read(dir.join(REGISTRY_FILE)).expect("read index");
    let hash = canonical(&example_module("arithmetic")).module_hash();

    fs::write(
        dir.join(format!("{REGISTRY_FILE}{TEMP_SUFFIX}")),
        &committed[..committed.len() / 2],
    )
    .expect("write partial index temp");
    fs::write(
        dir.join(OBJECTS_DIR)
            .join(format!("{}.lbm{TEMP_SUFFIX}", hash.to_hex())),
        b"partial object bytes",
    )
    .expect("write partial object temp");

    let loaded = Registry::load_from_dir(&dir);
    let intact = loaded.as_ref().is_ok_and(|value| value == &registry)
        && fs::read(dir.join(REGISTRY_FILE)).expect("index") == committed;
    if let Ok(ref value) = loaded {
        value.save_to_dir(&dir).expect("re-save sweeps temps");
    }
    let swept = !dir.join(format!("{REGISTRY_FILE}{TEMP_SUFFIX}")).exists()
        && !dir
            .join(OBJECTS_DIR)
            .join(format!("{}.lbm{TEMP_SUFFIX}", hash.to_hex()))
            .exists();
    let closed = intact && swept;
    let text = if closed {
        "previous index intact; stale temps swept".to_string()
    } else {
        format!("intact={intact} swept={swept}")
    };
    let _ = fs::remove_dir_all(&dir);
    outcome(
        "registry-partial-temp",
        "registry",
        "leave a half-written index temp and object temp from a crashed writer",
        "load ignores stale temps, previous index intact, next save sweeps them",
        text,
        closed,
    )
}

fn writer_lock_contention() -> ChaosOutcome {
    let dir = temp_dir("writer-lock");
    let registry = sample_registry();
    registry.save_to_dir(&dir).expect("save registry");
    let committed = fs::read(dir.join(REGISTRY_FILE)).expect("read index");

    let lock = RegistryLock::acquire(&dir).expect("acquire lock");
    let second = RegistryLock::acquire(&dir).is_err();
    let save_denied = Registry::new().save_to_dir(&dir).is_err();
    let unchanged = fs::read(dir.join(REGISTRY_FILE)).expect("index") == committed;
    drop(lock);

    fs::write(dir.join(LOCK_FILE), b"pid=0\n").expect("orphan lock");
    let orphan_denied = registry.save_to_dir(&dir).is_err();
    fs::remove_file(dir.join(LOCK_FILE)).expect("remove orphan lock");
    let recovered = registry.save_to_dir(&dir).is_ok();

    let closed = second && save_denied && unchanged && orphan_denied && recovered;
    let text = format!(
        "second={second} save_denied={save_denied} unchanged={unchanged} orphan={orphan_denied} recovered={recovered}"
    );
    let _ = fs::remove_dir_all(&dir);
    outcome(
        "registry-writer-lock",
        "registry",
        "hold the writer lock, then leave an orphaned lock file",
        "concurrent and orphaned writers fail closed; committed index unchanged",
        text,
        closed,
    )
}

// ---------------------------------------------------------------------------
// Capability authority and deadline boundaries
// ---------------------------------------------------------------------------

struct ProbeHost {
    calls: usize,
    clock: Option<u64>,
    revoked: bool,
}

impl CapabilityHost for ProbeHost {
    fn invoke(&mut self, _request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        self.calls += 1;
        Ok(CapabilityValue::Bytes(b"host-value".to_vec()))
    }

    fn now(&self) -> Option<u64> {
        self.clock
    }

    fn is_revoked(&self, revocation_id: &str) -> bool {
        self.revoked && revocation_id == "rev-example"
    }
}

fn file_read_policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::FS_READ,
        allowed_capabilities: vec![CapabilityGrant {
            capability_id: "*".into(),
            resource_id: "*".into(),
            operation: "FILE_READ".into(),
            scope: "*".into(),
            quota: 0,
            expiry: 0,
            delegation_policy: 1,
            revocation_id: "rev-example".into(),
        }],
        max_fuel: 1_000_000,
        max_memory: 1 << 20,
    }
}

fn timed_file_read_module() -> Module {
    let mut module = example_module("file-digest");
    module.capabilities.entries[0].expiry = 100;
    module
}

fn timed_module() -> lbm_verifier::VerifiedModule {
    let module = timed_file_read_module();
    lbm_verifier::verify(&canonical(&module), &file_read_policy()).expect("timed module verifies")
}

fn authority_case(
    id: &str,
    injection: &str,
    clock: Option<u64>,
    revoked: bool,
    expected_status: &str,
) -> ChaosOutcome {
    let verified = timed_module();
    let mut host = ProbeHost {
        calls: 0,
        clock,
        revoked,
    };
    let result = Runtime::new(ExecutionConfig::default()).run(&verified, &mut host);
    let status = result
        .as_ref()
        .map(|outcome| outcome.result.status.label())
        .unwrap_or_else(|error| format!("ERR: {error}"));
    let closed = status == expected_status && host.calls == 0;
    let mut value = outcome(
        id,
        "capability",
        injection,
        expected_status,
        format!("status={status} host_calls={}", host.calls),
        closed,
    );
    value.host_calls = host.calls;
    value
}

fn expired_grant_before_host() -> ChaosOutcome {
    authority_case(
        "capability-expired",
        "set the host clock to the grant expiry before a FILE_READ call",
        Some(100),
        false,
        "CAPABILITY_EXPIRED",
    )
}

fn revoked_grant_before_host() -> ChaosOutcome {
    authority_case(
        "capability-revoked",
        "mark the grant's revocation class revoked before a FILE_READ call",
        Some(1),
        true,
        "CAPABILITY_REVOKED",
    )
}

fn missing_clock_before_host() -> ChaosOutcome {
    authority_case(
        "capability-no-clock",
        "remove the host clock while the grant has a deadline",
        None,
        false,
        "CAPABILITY_EXPIRED",
    )
}

fn emit_policy() -> VerifyPolicy {
    VerifyPolicy {
        allowed_effects: EffectSet::PURE,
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
    }
}

fn emit_module() -> lbm_verifier::VerifiedModule {
    let module = example_module("emit");
    lbm_verifier::verify(&canonical(&module), &emit_policy()).expect("emit module verifies")
}

/// A host that ignores the deadline and blocks for the configured duration.
struct SlowHost {
    delay: Duration,
    invocations: usize,
    budgets: Vec<Option<HostCallBudget>>,
    emitted: usize,
}

impl CapabilityHost for SlowHost {
    fn invoke(&mut self, _request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        self.invocations += 1;
        thread::sleep(self.delay);
        Ok(CapabilityValue::Bytes(Vec::new()))
    }

    fn invoke_within(
        &mut self,
        request: CapabilityRequest,
        budget: Option<HostCallBudget>,
    ) -> Result<CapabilityValue, CapabilityError> {
        self.budgets.push(budget);
        let result = self.invoke(request);
        if result.is_ok() {
            self.emitted += 1;
        }
        result
    }
}

fn blocking_host_case() -> ChaosOutcome {
    let verified = emit_module();
    let runtime = Runtime::new(ExecutionConfig {
        timeout_ms: 5,
        ..ExecutionConfig::default()
    });
    let mut host = SlowHost {
        delay: Duration::from_millis(40),
        invocations: 0,
        budgets: Vec::new(),
        emitted: 0,
    };
    let result = runtime.run(&verified, &mut host);
    let outcome_result = result.expect("blocking host run returns");
    let status = outcome_result.result.status.label();
    let closed = status == "TIMEOUT"
        && outcome_result.result.emitted.is_empty()
        && host.budgets.first().is_some_and(Option::is_some);
    let text = format!(
        "status={status} recorded_emissions={} host_budget={}",
        outcome_result.result.emitted.len(),
        host.budgets.first().is_some_and(Option::is_some)
    );
    let mut value = outcome(
        "deadline-blocking-host",
        "deadline",
        "host call sleeps 40ms inside a 5ms wall-clock guard",
        "TIMEOUT with no recorded emission and a host budget handed over",
        text,
        closed,
    );
    value.host_calls = host.invocations;
    value
}

/// A budget-aware host that refuses work it cannot finish in time.
struct CooperativeHost {
    needed: Duration,
    performed: usize,
    budgets: Vec<Option<HostCallBudget>>,
}

impl CapabilityHost for CooperativeHost {
    fn invoke(&mut self, _request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        self.performed += 1;
        Ok(CapabilityValue::Bytes(Vec::new()))
    }

    fn invoke_within(
        &mut self,
        _request: CapabilityRequest,
        budget: Option<HostCallBudget>,
    ) -> Result<CapabilityValue, CapabilityError> {
        self.budgets.push(budget);
        if let Some(budget) = budget {
            if Duration::from_millis(budget.remaining_ms) < self.needed {
                return Err(CapabilityError::new(
                    CAPABILITY_TIMEOUT_CODE,
                    "operation cannot finish before the run deadline",
                ));
            }
        }
        self.performed += 1;
        Ok(CapabilityValue::Bytes(Vec::new()))
    }
}

fn cooperative_budget_case() -> ChaosOutcome {
    let verified = emit_module();
    let runtime = Runtime::new(ExecutionConfig {
        timeout_ms: 5,
        ..ExecutionConfig::default()
    });
    let mut host = CooperativeHost {
        needed: Duration::from_millis(25),
        performed: 0,
        budgets: Vec::new(),
    };
    let result = runtime.run(&verified, &mut host);
    let outcome_result = result.expect("cooperative host run returns");
    let status = outcome_result.result.status.label();
    let closed = status == "TIMEOUT"
        && host.performed == 0
        && host.budgets.first().is_some_and(Option::is_some);
    let text = format!(
        "status={status} host_work_performed={} host_budget={}",
        host.performed,
        host.budgets.first().is_some_and(Option::is_some)
    );
    outcome(
        "deadline-cooperative-host",
        "deadline",
        "budget-aware host refuses a 25ms operation with 5ms remaining",
        "TIMEOUT with zero host work performed",
        text,
        closed,
    )
}

/// Run the full fault-injection campaign.
pub fn run_campaign() -> Result<Report, ChaosError> {
    let mut outcomes = vec![
        truncated_binary_header(),
        truncated_binary_section(),
        corrupted_binary_magic(),
        truncated_capsule_header(),
        corrupted_capsule_magic(),
        truncated_registry_index(),
        partial_temp_write(),
        writer_lock_contention(),
        expired_grant_before_host(),
        revoked_grant_before_host(),
        missing_clock_before_host(),
        blocking_host_case(),
        cooperative_budget_case(),
    ];
    let fail_closed = outcomes.iter().filter(|item| item.fail_closed).count();
    let escapes = outcomes.len() - fail_closed;
    let pass = escapes == 0;
    let mut report = Report {
        schema: REPORT_SCHEMA.to_string(),
        cases: outcomes.len(),
        fail_closed,
        escapes,
        pass,
        outcomes: Vec::new(),
    };
    report.outcomes.append(&mut outcomes);
    Ok(report)
}

/// Check that a report contains a case with the expected invariant.
pub fn case_passes(report: &Report, id: &str) -> bool {
    report
        .outcomes
        .iter()
        .find(|item| item.id == id)
        .is_some_and(|item| item.fail_closed)
}

/// Check whether a path is inside a project scratch directory.
pub fn is_scratch_path(path: &Path) -> bool {
    path.to_string_lossy().contains("lbm-chaos-")
}
