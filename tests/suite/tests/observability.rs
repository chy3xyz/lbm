//! P1-3: library-level execution events and the diagnostic-code reference.

mod common;

use std::path::PathBuf;

use common::*;
use lbm_capability::{DenyAllHost, LocalHost};
use lbm_core::{DiagCode, EffectSet, FunctionId, trap};
use lbm_interpreter::{EventSink, ExecutionConfig, ExecutionEvent, ExecutionStatus, Value};
use lbm_ir::CapabilityGrant;
use lbm_runtime::Runtime;
use lbm_verifier::VerifyPolicy;

fn observability_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/suite has a parent")
        .join("..")
        .join("docs")
        .join("specification")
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

/// A sink that counts events without storing them, proving the trait is
/// usable by embedders with their own metrics backend.
struct CounterSink {
    entered: usize,
    finished: usize,
}

impl EventSink for CounterSink {
    fn on_event(&mut self, event: &ExecutionEvent) {
        match event {
            ExecutionEvent::FunctionEntered { .. } => self.entered += 1,
            ExecutionEvent::Finished { .. } => self.finished += 1,
            _ => {}
        }
    }
}

#[test]
fn diagnostic_reference_covers_every_code_exactly_once() {
    let path = observability_dir().join("DIAGNOSTICS-0.1.md");
    let document = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let mut seen = std::collections::BTreeSet::new();
    for code in DiagCode::ALL {
        let name = code.as_str();
        assert!(seen.insert(name), "duplicate diagnostic code {name}");
        let row = format!("| {name} |");
        assert_eq!(
            document.matches(&row).count(),
            1,
            "diagnostic reference must document {name} exactly once"
        );
    }
    assert_eq!(seen.len(), DiagCode::ALL.len());
    // Codes are stable upper-case identifiers without whitespace.
    for name in &seen {
        assert!(
            name.chars().all(|ch| ch.is_ascii_uppercase() || ch == '_'),
            "diagnostic code {name} must be upper snake case"
        );
    }
}

#[test]
fn runtime_events_describe_return_capability_trap_and_finish() {
    let runtime = Runtime::new(ExecutionConfig::default());

    // Plain arithmetic: entered -> returned -> finished.
    let arithmetic = verify_default(&example_module("arithmetic"));
    let mut events: Vec<ExecutionEvent> = Vec::new();
    let outcome = runtime
        .run_with_events(&arithmetic, &mut DenyAllHost, &mut events)
        .expect("arithmetic runs");
    assert!(outcome.result.succeeded());
    assert_eq!(
        events.first(),
        Some(&ExecutionEvent::FunctionEntered {
            function: FunctionId(0),
            depth: 0
        })
    );
    assert_eq!(
        events.last(),
        Some(&ExecutionEvent::Finished {
            status: "RETURNED".into(),
            fuel_consumed: outcome.result.fuel_consumed,
            memory_peak: outcome.result.memory_peak,
        })
    );
    assert!(events.iter().any(|event| matches!(
        event,
        ExecutionEvent::FunctionReturned {
            function: FunctionId(0),
            depth: 0,
            outputs: 1
        }
    )));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, ExecutionEvent::TrapRaised { .. }))
    );

    // Capability call: the event fires after lifecycle/quota checks, right
    // before the host is invoked.
    let emit = verify_with(&example_module("emit"), &emit_policy()).expect("emit verifies");
    let mut host = LocalHost::new(".");
    let mut events: Vec<ExecutionEvent> = Vec::new();
    let outcome = runtime
        .run_with_events(&emit, &mut host, &mut events)
        .expect("emit runs");
    assert!(outcome.result.succeeded());
    let position = events
        .iter()
        .position(|event| {
            matches!(
                event,
                ExecutionEvent::CapabilityRequested { capability: 0, operation }
                    if operation == "OUTPUT_EMIT"
            )
        })
        .expect("capability event emitted");
    let finished = events
        .iter()
        .position(|event| matches!(event, ExecutionEvent::Finished { .. }))
        .expect("finished emitted");
    assert!(position < finished, "capability event precedes Finished");
    assert_eq!(
        outcome.result.emitted.len(),
        1,
        "host call succeeded after the request event"
    );

    // Trap: division by zero reports a single TrapRaised plus Finished.
    let division = verify_default(&example_module("division"));
    let mut events: Vec<ExecutionEvent> = Vec::new();
    let outcome = runtime
        .run_with_inputs_and_events(
            &division,
            &[Value::U64(7), Value::U64(0)],
            &mut DenyAllHost,
            &mut events,
        )
        .expect("division runs");
    assert_eq!(
        outcome.result.status,
        ExecutionStatus::Trapped(trap::DIVISION_BY_ZERO)
    );
    let traps: Vec<_> = events
        .iter()
        .filter(|event| matches!(event, ExecutionEvent::TrapRaised { .. }))
        .collect();
    assert_eq!(
        traps,
        vec![&ExecutionEvent::TrapRaised {
            code: trap::DIVISION_BY_ZERO
        }]
    );
    assert_eq!(
        events.last(),
        Some(&ExecutionEvent::Finished {
            status: "TRAPPED(2)".into(),
            fuel_consumed: outcome.result.fuel_consumed,
            memory_peak: outcome.result.memory_peak,
        })
    );

    // Custom sinks receive the same events without allocating a trace.
    let mut counter = CounterSink {
        entered: 0,
        finished: 0,
    };
    runtime
        .run_with_events(&arithmetic, &mut DenyAllHost, &mut counter)
        .expect("arithmetic runs");
    assert_eq!(counter.entered, 1);
    assert_eq!(counter.finished, 1);

    // Without an explicit sink no events are retained by the runtime.
    let plain = runtime
        .run_with_inputs(&division, &[Value::U64(7), Value::U64(2)], &mut DenyAllHost)
        .expect("division runs");
    assert_eq!(plain.result.outputs, vec![Value::U64(3)]);
}

#[test]
fn event_sink_trait_is_object_safe_and_composable() {
    // A Vec<ExecutionEvent> is itself an EventSink; a boxed sink works too.
    let arithmetic = verify_default(&example_module("arithmetic"));
    let mut boxed: Box<dyn EventSink> = Box::new(Vec::new());
    let runtime = Runtime::new(ExecutionConfig::default());
    runtime
        .run_with_events(&arithmetic, &mut DenyAllHost, boxed.as_mut())
        .expect("arithmetic runs");
    // `run_function_with_events` is also available for explicit functions.
    let mut events: Vec<ExecutionEvent> = Vec::new();
    let outcome = runtime
        .run_function_with_events(
            &arithmetic,
            FunctionId(0),
            &[],
            &mut DenyAllHost,
            &mut events,
        )
        .expect("arithmetic runs");
    assert!(outcome.result.succeeded());
    assert!(!events.is_empty());
}
