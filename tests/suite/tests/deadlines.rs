//! Deadline behaviour: fuel-only deterministic execution by default, opt-in
//! wall-clock guard with host-call budgets, and module-budget capping.

mod common;

use std::time::Duration;

use common::*;
use lbm_capability::{
    CAPABILITY_TIMEOUT_CODE, CapabilityError, CapabilityHost, CapabilityRequest, CapabilityValue,
    HostCallBudget,
};
use lbm_core::EffectSet;
use lbm_interpreter::{ExecutionConfig, ExecutionStatus};
use lbm_ir::CapabilityGrant;
use lbm_runtime::Runtime;
use lbm_verifier::VerifyPolicy;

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

/// A host whose single capability call blocks for `delay` regardless of any
/// budget — models a non-cooperative blocking host.
struct SlowHost {
    delay: Duration,
    invocations: usize,
    budgets: Vec<Option<HostCallBudget>>,
    emitted_on_host: usize,
}

impl SlowHost {
    fn new(delay: Duration) -> Self {
        Self {
            delay,
            invocations: 0,
            budgets: Vec::new(),
            emitted_on_host: 0,
        }
    }

    fn answer(&mut self, request: &CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        self.invocations += 1;
        std::thread::sleep(self.delay);
        if request.operation == "OUTPUT_EMIT" {
            self.emitted_on_host += 1;
        }
        Ok(CapabilityValue::Bytes(Vec::new()))
    }
}

impl CapabilityHost for SlowHost {
    fn invoke(&mut self, request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        self.answer(&request)
    }

    fn invoke_within(
        &mut self,
        request: CapabilityRequest,
        budget: Option<HostCallBudget>,
    ) -> Result<CapabilityValue, CapabilityError> {
        self.budgets.push(budget);
        self.answer(&request)
    }
}

/// A host that honours the budget: it refuses immediately when the operation's
/// latency would exceed the remaining wall-clock budget.
struct CooperativeHost {
    needed: Duration,
    performed: usize,
    budgets: Vec<Option<HostCallBudget>>,
}

impl CapabilityHost for CooperativeHost {
    fn invoke(&mut self, _request: CapabilityRequest) -> Result<CapabilityValue, CapabilityError> {
        // All interpreter calls go through `invoke_within`; a direct `invoke`
        // is still answered as if no budget existed.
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

#[test]
fn default_config_is_fuel_only_and_ignores_wall_clock() {
    // Deterministic mode is the default: no wall-clock deadline at all.
    assert_eq!(ExecutionConfig::default().timeout_ms, 0);

    let verified = verify_with(&example_module("emit"), &emit_policy()).expect("emit verifies");
    let runtime = Runtime::new(ExecutionConfig::default());

    // A host that blocks far longer than the module's declared timeout_ms
    // (1000) still completes normally: no wall clock takes part in the outcome.
    let mut first_host = SlowHost::new(Duration::from_millis(40));
    let first = runtime
        .run(&verified, &mut first_host)
        .expect("fuel-only run executes");
    assert_eq!(first.result.status, ExecutionStatus::Returned);
    assert_eq!(first.result.emitted.len(), 1);
    assert_eq!(first_host.invocations, 1);
    assert_eq!(
        first_host.budgets,
        vec![None],
        "fuel-only mode hands the host no deadline budget"
    );
    assert_eq!(first_host.emitted_on_host, 1);

    // Repeated runs are identical (outputs, fuel, status).
    for _ in 0..2 {
        let mut host = SlowHost::new(Duration::from_millis(40));
        let again = runtime.run(&verified, &mut host).expect("executes");
        assert_eq!(again.result, first.result);
    }

    // Even a module declaring a 1 ms timeout has no wall-clock deadline in
    // fuel-only mode.
    let mut fast_module = example_module("emit");
    fast_module.resources.timeout_ms = 1;
    let fast_verified = verify_with(&fast_module, &emit_policy()).expect("module verifies");
    let mut slow_host = SlowHost::new(Duration::from_millis(40));
    let outcome = runtime
        .run(&fast_verified, &mut slow_host)
        .expect("executes");
    assert_eq!(outcome.result.status, ExecutionStatus::Returned);
    assert_eq!(slow_host.budgets, vec![None]);
}

#[test]
fn fuel_is_the_deterministic_deadline() {
    let verified = verify_with(&example_module("emit"), &emit_policy()).expect("emit verifies");
    let runtime = Runtime::new(ExecutionConfig {
        fuel_limit: 1,
        memory_limit: 1 << 20,
        timeout_ms: 0,
    });

    let mut first = None;
    for _ in 0..2 {
        let mut host = SlowHost::new(Duration::from_millis(40));
        let outcome = runtime.run(&verified, &mut host).expect("executes");
        assert_eq!(outcome.result.status, ExecutionStatus::FuelExhausted);
        assert_eq!(outcome.result.fuel_consumed, 1);
        assert!(outcome.result.outputs.is_empty());
        assert!(outcome.result.emitted.is_empty());
        assert!(
            host.budgets.is_empty(),
            "fuel ran out before any capability call"
        );
        if let Some(previous) = &first {
            assert_eq!(&outcome.result, previous);
        } else {
            first = Some(outcome.result);
        }
    }
}

#[test]
fn enabled_wall_clock_guard_times_out_a_slow_host_call() {
    let verified = verify_with(&example_module("emit"), &emit_policy()).expect("emit verifies");
    // 5 ms caller guard against the module's 1000 ms ceiling: the tighter wins.
    let runtime = Runtime::new(ExecutionConfig {
        timeout_ms: 5,
        ..ExecutionConfig::default()
    });

    let mut host = SlowHost::new(Duration::from_millis(40));
    let outcome = runtime.run(&verified, &mut host).expect("executes");

    assert_eq!(outcome.result.status, ExecutionStatus::Timeout);
    assert!(outcome.result.outputs.is_empty());
    assert!(
        outcome.result.emitted.is_empty(),
        "an emission produced by a call that overran the deadline is not recorded"
    );
    assert_eq!(host.invocations, 1);
    assert_eq!(host.budgets.len(), 1);
    let budget = host.budgets[0].expect("enabled guard hands the host a budget");
    assert!(
        budget.remaining_ms <= 5,
        "remaining budget {} exceeds the 5 ms guard",
        budget.remaining_ms
    );
    assert_eq!(outcome.evidence.status, "TIMEOUT");
    assert_eq!(outcome.evidence.emitted_count, 0);
}

#[test]
fn module_timeout_caps_the_wall_clock_guard_and_host_budget() {
    let mut module = example_module("emit");
    module.resources.timeout_ms = 1;
    let verified = verify_with(&module, &emit_policy()).expect("module verifies");
    // The caller allows 10 s, the module only 1 ms: the module ceiling wins.
    let runtime = Runtime::new(ExecutionConfig {
        timeout_ms: 10_000,
        ..ExecutionConfig::default()
    });

    let mut host = SlowHost::new(Duration::from_millis(30));
    let outcome = runtime.run(&verified, &mut host).expect("executes");
    assert_eq!(outcome.result.status, ExecutionStatus::Timeout);
    assert!(outcome.result.emitted.is_empty());
    let budget = host.budgets[0].expect("guard is active");
    assert!(
        budget.remaining_ms <= 1,
        "host budget {} exceeds the module's 1 ms ceiling",
        budget.remaining_ms
    );
}

#[test]
fn cooperative_host_stops_at_the_budget_with_capability_timeout() {
    let verified = verify_with(&example_module("emit"), &emit_policy()).expect("emit verifies");

    // Budget-aware host refuses work that cannot finish in the remaining
    // 5 ms instead of blocking for 25 ms.
    let runtime = Runtime::new(ExecutionConfig {
        timeout_ms: 5,
        ..ExecutionConfig::default()
    });
    let mut host = CooperativeHost {
        needed: Duration::from_millis(25),
        performed: 0,
        budgets: Vec::new(),
    };
    let outcome = runtime.run(&verified, &mut host).expect("executes");
    assert_eq!(outcome.result.status, ExecutionStatus::Timeout);
    assert_eq!(host.performed, 0, "host refused before doing the work");
    assert_eq!(host.budgets.len(), 1);
    let budget = host.budgets[0].expect("budget passed");
    assert!(budget.remaining_ms <= 5);

    // In fuel-only mode the host receives no budget and performs the call.
    let runtime = Runtime::new(ExecutionConfig::default());
    let mut host = CooperativeHost {
        needed: Duration::from_millis(25),
        performed: 0,
        budgets: Vec::new(),
    };
    let outcome = runtime.run(&verified, &mut host).expect("executes");
    assert_eq!(outcome.result.status, ExecutionStatus::Returned);
    assert_eq!(outcome.result.emitted.len(), 1);
    assert_eq!(host.performed, 1);
    assert_eq!(host.budgets, vec![None]);
}
