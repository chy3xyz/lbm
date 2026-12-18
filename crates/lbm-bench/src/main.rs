//! `lbm-bench`: dependency-free micro-benchmarks and regression gate for the
//! main LBM 0.1 paths (ADR-018).
//!
//! Criterion-style statistical benchmarking would add a third-party
//! dependency; this harness measures median-free wall-clock nanoseconds per
//! operation with an adaptive batch size and compares them against a
//! committed baseline file.
//!
//! ```text
//! cargo run --release -p lbm-bench -- --update-baseline bench/baseline.json
//! cargo run --release -p lbm-bench -- --baseline bench/baseline.json [--max-regression 1.5] [--json]
//! ```
//!
//! Every path is warmed up, then run in doubling batches until `--min-ms`
//! (default 40 ms) has elapsed; results are `elapsed_ns / iterations`. Timing
//! is advisory evidence for regressions, not a correctness or security check.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use lbm_canonical::{CodecLimits, canonicalize, from_parsed};
use lbm_capability::DenyAllHost;
use lbm_core::FunctionId;
use lbm_generator::{ExampleGenerator, GenerationPolicy, ModuleGenerator, example_intent};
use lbm_interpreter::{ExecutionConfig, Value, execute};
use lbm_parser::{ParserConfig, parse_module};
use lbm_proof::{BoundedDomain, Property, check_bounded, prove_static};
use lbm_registry::Registry;
use lbm_runtime::Runtime;
use lbm_scp::{Capsule, ReceivePolicy};
use lbm_verifier::{VerifyPolicy, verify};

const SCHEMA: &str = "lbm-bench/1";

struct Options {
    json: bool,
    baseline: Option<String>,
    update_baseline: Option<String>,
    max_regression: f64,
    min_time: Duration,
}

fn usage() -> ! {
    eprintln!(
        "usage: lbm-bench [--json] [--min-ms N] [--baseline <file> [--max-regression <factor>]] [--update-baseline <file>]"
    );
    std::process::exit(2);
}

fn parse_options() -> Options {
    let mut options = Options {
        json: false,
        baseline: None,
        update_baseline: None,
        max_regression: 1.5,
        min_time: Duration::from_millis(40),
    };
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => options.json = true,
            "--baseline" => {
                options.baseline = Some(args.next().unwrap_or_else(|| usage()));
            }
            "--update-baseline" => {
                options.update_baseline = Some(args.next().unwrap_or_else(|| usage()));
            }
            "--max-regression" => {
                let raw = args.next().unwrap_or_else(|| usage());
                options.max_regression = raw.parse().unwrap_or_else(|_| usage());
                if !(options.max_regression.is_finite() && options.max_regression > 0.0) {
                    usage();
                }
            }
            "--min-ms" => {
                let raw = args.next().unwrap_or_else(|| usage());
                let ms: u64 = raw.parse().unwrap_or_else(|_| usage());
                options.min_time = Duration::from_millis(ms.max(1));
            }
            "--help" | "-h" => usage(),
            other => {
                eprintln!("unknown argument: {other}");
                usage();
            }
        }
    }
    options
}

/// Run `op` in doubling batches until `min_time` elapsed; return ns/op.
fn measure(min_time: Duration, mut op: impl FnMut()) -> u64 {
    // Warm-up: touch every code path once before timing.
    op();
    let mut iterations: u64 = 0;
    let mut batch: u64 = 1;
    let start = Instant::now();
    loop {
        for _ in 0..batch {
            op();
        }
        iterations += batch;
        let elapsed = start.elapsed();
        if elapsed >= min_time {
            let ns = elapsed.as_nanos() / u128::from(iterations);
            return u64::try_from(ns.max(1)).unwrap_or(u64::MAX);
        }
        batch = batch.saturating_mul(2).min(1 << 22);
    }
}

fn canonical(name: &str) -> lbm_canonical::CanonicalModule {
    let intent = example_intent(name).expect("known example");
    let policy = GenerationPolicy {
        allowed_effects: lbm_core::EffectSet::ALL,
        fuel_limit: 1_000_000,
        memory_limit: 1 << 20,
    };
    let module = ExampleGenerator
        .generate_ir(&intent, &policy)
        .expect("example generates");
    canonicalize(module).expect("example canonicalizes")
}

fn run_benchmarks(options: &Options) -> BTreeMap<String, u64> {
    let arithmetic = canonical("arithmetic");
    let arithmetic_bytes = arithmetic.bytes().to_vec();
    let branch = canonical("branch");
    let verify_policy = VerifyPolicy::default();
    let branch_verified = verify(&branch, &verify_policy).expect("branch verifies");
    let arithmetic_verified = verify(&arithmetic, &verify_policy).expect("arithmetic verifies");

    let parsed = parse_module(&arithmetic_bytes, &ParserConfig::default()).expect("parses");
    let capsule = {
        let mut capsule = Capsule::new();
        capsule
            .add_module("arith", &arithmetic)
            .expect("capsule accepts module");
        capsule
    };
    let capsule_wire = capsule.encode().expect("capsule encodes");
    let registry_template = {
        let mut registry = Registry::new();
        registry
            .register("arith", &arithmetic, &verify_policy)
            .expect("registers");
        registry
    };
    let registry_hash = arithmetic.module_hash();

    let mut results = BTreeMap::new();
    let min = options.min_time;

    results.insert(
        "parse_arithmetic".into(),
        measure(min, || {
            black_box(
                parse_module(black_box(&arithmetic_bytes), &ParserConfig::default())
                    .expect("parses"),
            );
        }),
    );
    results.insert(
        "canonicalize_arithmetic".into(),
        measure(min, || {
            black_box(from_parsed(black_box(&parsed), CodecLimits::default()).expect("decodes"));
        }),
    );
    results.insert(
        "verify_arithmetic".into(),
        measure(min, || {
            black_box(verify(black_box(&arithmetic), &verify_policy).expect("verifies"));
        }),
    );
    results.insert(
        "verify_branch".into(),
        measure(min, || {
            black_box(verify(black_box(&branch), &verify_policy).expect("verifies"));
        }),
    );
    results.insert(
        "execute_branch".into(),
        measure(min, || {
            let mut host = DenyAllHost;
            black_box(
                execute(
                    &branch_verified,
                    FunctionId(0),
                    &[Value::U64(3)],
                    &ExecutionConfig::default(),
                    &mut host,
                )
                .expect("executes"),
            );
        }),
    );
    results.insert(
        "runtime_run_branch".into(),
        measure(min, || {
            let mut host = DenyAllHost;
            let runtime = Runtime::new(ExecutionConfig::default()).bind_policy(&verify_policy);
            black_box(
                runtime
                    .run_with_inputs(&branch_verified, &[Value::U64(3)], &mut host)
                    .expect("runs"),
            );
        }),
    );
    results.insert(
        "prove_interval_arithmetic".into(),
        measure(min, || {
            black_box(
                prove_static(
                    &arithmetic_verified,
                    FunctionId(0),
                    &Property::ReturnsConstant(vec![2_097_152]),
                )
                .expect("proves"),
            );
        }),
    );
    results.insert(
        "prove_bounded_branch".into(),
        measure(min, || {
            black_box(
                check_bounded(
                    &branch_verified,
                    FunctionId(0),
                    &Property::NoOverflow,
                    &BoundedDomain::new(100),
                )
                .expect("proves"),
            );
        }),
    );
    results.insert(
        "capsule_accept_arithmetic".into(),
        measure(min, || {
            black_box(
                Capsule::decode(black_box(&capsule_wire))
                    .expect("decodes")
                    .accept(&ReceivePolicy::default(), None)
                    .expect("accepts"),
            );
        }),
    );
    results.insert(
        "capsule_encode".into(),
        measure(min, || {
            black_box(capsule.encode().expect("encodes"));
        }),
    );
    results.insert(
        "registry_register".into(),
        measure(min, || {
            let mut registry = Registry::new();
            black_box(
                registry
                    .register("arith", &arithmetic, &verify_policy)
                    .expect("registers"),
            );
        }),
    );
    results.insert(
        "registry_instantiate".into(),
        measure(min, || {
            let mut registry = registry_template.clone();
            black_box(
                registry
                    .instantiate(&registry_hash, &verify_policy)
                    .expect("instantiates"),
            );
        }),
    );
    results
}

fn load_baseline(path: &str) -> Result<BTreeMap<String, u64>, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("cannot read {path}: {error}"))?;
    let document: serde_json::Value =
        serde_json::from_str(&text).map_err(|error| format!("invalid baseline JSON: {error}"))?;
    let schema = document.get("schema").and_then(serde_json::Value::as_str);
    if schema != Some(SCHEMA) {
        return Err(format!(
            "baseline schema is {schema:?}, expected {SCHEMA:?}"
        ));
    }
    let results = document
        .get("results")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "baseline has no results object".to_string())?;
    let mut map = BTreeMap::new();
    for (name, value) in results {
        let ns = value
            .as_u64()
            .ok_or_else(|| format!("baseline entry {name} is not a u64"))?;
        map.insert(name.clone(), ns);
    }
    Ok(map)
}

fn main() -> ExitCode {
    let options = parse_options();
    let results = run_benchmarks(&options);

    if let Some(path) = &options.update_baseline {
        let document = serde_json::json!({
            "schema": SCHEMA,
            "results": results,
        });
        let text = serde_json::to_string_pretty(&document).unwrap_or_default();
        if let Err(error) = fs::write(path, format!("{text}\n")) {
            eprintln!("cannot write baseline {path}: {error}");
            return ExitCode::from(2);
        }
    }

    let mut regressions: Vec<serde_json::Value> = Vec::new();
    let mut baseline_error: Option<String> = None;
    if let Some(path) = &options.baseline {
        match load_baseline(path) {
            Ok(baseline) => {
                for (name, current) in &results {
                    let Some(expected) = baseline.get(name) else {
                        baseline_error = Some(format!("baseline has no entry for {name}"));
                        break;
                    };
                    let ratio = *current as f64 / (*expected).max(1) as f64;
                    if ratio > options.max_regression {
                        regressions.push(serde_json::json!({
                            "metric": name,
                            "baseline_ns": expected,
                            "current_ns": current,
                            "ratio": ratio,
                        }));
                    }
                }
            }
            Err(error) => baseline_error = Some(error),
        }
    }

    if options.json {
        let document = serde_json::json!({
            "schema": SCHEMA,
            "results": results,
            "max_regression": options.max_regression,
            "regressions": regressions,
            "error": baseline_error,
        });
        println!("{}", serde_json::to_string(&document).unwrap_or_default());
    } else {
        for (name, ns) in &results {
            println!("{name:28} {ns:>12} ns/op");
        }
        if let Some(error) = &baseline_error {
            eprintln!("baseline check failed: {error}");
        }
        for regression in &regressions {
            eprintln!(
                "REGRESSION {}: baseline {} ns/op, current {} ns/op (ratio {:.2} > {:.2})",
                regression["metric"].as_str().unwrap_or("?"),
                regression["baseline_ns"],
                regression["current_ns"],
                regression["ratio"].as_f64().unwrap_or(0.0),
                options.max_regression
            );
        }
    }

    if baseline_error.is_some() || !regressions.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}
