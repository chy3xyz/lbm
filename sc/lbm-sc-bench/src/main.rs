//! `lbm-sc-bench`: dependency-free micro-benchmarks and regression gate for the
//! LBM 0.2 Semantic Contract Stage A paths (compile, decode, V1–V9 verify,
//! interpreter execution, canonical re-encode and evidence output digest).
//!
//! The harness mirrors `lbm-bench` so 0.1 and 0.2 results are comparable:
//!
//! ```text
//! cargo run --release -p lbm-sc-bench -- --update-baseline bench/sc-baseline.json
//! cargo run --release -p lbm-sc-bench -- --baseline bench/sc-baseline.json [--max-regression 1.5] [--json]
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

use knot_compiler::{CompilerConfig, compile};
use knot_lowering::TargetVersion;
use lbm_sc_core::{ScValue, decode_module, digest_outputs, encode_module};
use lbm_sc_runtime::{DenyAllHost, run};
use lbm_sc_verifier::{VerifyPolicy, verify};
use serde_json::{Value, json};

const SCHEMA: &str = "lbm-sc-bench/1";

/// Representative Stage A program: multiple parameters, struct/enum, fixed
/// array functional update, tuple projection and enum payload access.
const BENCH_SOURCE: &str = r#"
module "knot.example.bench.sc";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;

material Counter {
    property value: u64;
    state Ready;
    effect PURE;
}
symbol CountView {
    representation Scalar;
    source Counter;
}
meaning Compute {
    intent "compute deterministic result";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "pure state";
}
harmony material_symbol Counter -> CountView {
    mapping "scalar projection";
}
harmony symbol_meaning CountView -> Compute {
    condition "declared intent";
}
harmony material_meaning Counter -> Compute {
    condition "pure state";
}

type Point { property x: u64; property y: u64; }
type Shape { Circle(u64); Rect; }

fn bump(a: u64, b: u64) -> u64 {
    let p: Point = Point { x: a, y: b };
    let arr: [u64; 2] = [a, b];
    let updated: [u64; 2] = array_set(arr, 1, p.y);
    let s: Shape = Shape::Circle(7);
    return p.x + updated[1] + payload_of(s, Shape::Circle);
}

fn main(a: u64) -> u64 {
    return bump(a, 3);
}
"#;

struct Options {
    json: bool,
    baseline: Option<String>,
    update_baseline: Option<String>,
    max_regression: f64,
    min_time: Duration,
}

fn usage() -> ! {
    eprintln!(
        "usage: lbm-sc-bench [--json] [--min-ms N] [--baseline <file> [--max-regression <factor>]] [--update-baseline <file>]"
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
            "--baseline" => options.baseline = Some(args.next().unwrap_or_else(|| usage())),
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

fn compiler_config() -> CompilerConfig {
    CompilerConfig {
        target: TargetVersion::Lbm02Sc,
        ..CompilerConfig::default()
    }
}

fn run_benchmarks(options: &Options) -> BTreeMap<String, u64> {
    let config = compiler_config();
    let artifact = compile(BENCH_SOURCE, &config).expect("Stage A benchmark program compiles");
    let binary = artifact
        .sc_binary
        .clone()
        .expect("Stage A compilation emits LBM02SC binary");
    let module = decode_module(&binary).expect("Stage A binary decodes");
    let policy = VerifyPolicy::default();
    let verified = verify(&binary, &policy).expect("Stage A binary verifies");
    let inputs = [ScValue::U64(7)];
    let outputs = [ScValue::U64(17)];
    let type_table = &module.type_table;
    let mut host = DenyAllHost;

    let mut results = BTreeMap::new();
    let min = options.min_time;

    results.insert(
        "sc_knotlang_compile".into(),
        measure(min, || {
            black_box(compile(BENCH_SOURCE, &config).expect("compiles"));
        }),
    );
    results.insert(
        "sc_decode_module".into(),
        measure(min, || {
            black_box(decode_module(&binary).expect("decodes"));
        }),
    );
    results.insert(
        "sc_verify_binary".into(),
        measure(min, || {
            black_box(verify(&binary, &policy).expect("verifies"));
        }),
    );
    results.insert(
        "sc_run_verified".into(),
        measure(min, || {
            let outcome = run(&verified, &inputs, &mut host, [0u8; 32]);
            assert_eq!(outcome.result.outputs, outputs);
            black_box(outcome.evidence);
        }),
    );
    results.insert(
        "sc_encode_module".into(),
        measure(min, || {
            black_box(encode_module(&module).expect("encodes"));
        }),
    );
    results.insert(
        "sc_digest_outputs".into(),
        measure(min, || {
            black_box(digest_outputs(&outputs, type_table).expect("digests"));
        }),
    );
    results
}

fn load_baseline(path: &str) -> Result<BTreeMap<String, u64>, String> {
    let text = fs::read_to_string(path).map_err(|err| format!("{path}: {err}"))?;
    let value: Value = serde_json::from_str(&text).map_err(|err| format!("{path}: {err}"))?;
    if value.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(format!("{path}: unexpected schema (expected {SCHEMA})"));
    }
    let results = value
        .get("results")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{path}: missing results object"))?;
    let mut parsed = BTreeMap::new();
    for (name, raw) in results {
        let ns = raw
            .as_u64()
            .ok_or_else(|| format!("{path}: metric `{name}` is not an unsigned integer"))?;
        parsed.insert(name.clone(), ns);
    }
    Ok(parsed)
}

fn write_baseline(path: &str, results: &BTreeMap<String, u64>) -> Result<(), String> {
    let body = json!({ "schema": SCHEMA, "results": results });
    let text = serde_json::to_string_pretty(&body).map_err(|err| err.to_string())?;
    fs::write(path, format!("{text}\n")).map_err(|err| format!("{path}: {err}"))
}

fn main() -> ExitCode {
    let options = parse_options();
    let results = run_benchmarks(&options);

    if let Some(path) = options.update_baseline.as_deref() {
        return match write_baseline(path, &results) {
            Ok(()) => {
                println!("updated {path} ({SCHEMA}, {} metrics)", results.len());
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("lbm-sc-bench: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let mut failures: Vec<String> = Vec::new();
    if let Some(path) = options.baseline.as_deref() {
        match load_baseline(path) {
            Ok(baseline) => {
                for (name, actual) in &results {
                    match baseline.get(name) {
                        Some(expected) => {
                            let allowed = (*expected as f64) * options.max_regression;
                            if (*actual as f64) > allowed {
                                failures.push(format!(
                                    "{name}: {actual} ns/op exceeds baseline {expected} ns/op x {:.2}",
                                    options.max_regression
                                ));
                            }
                        }
                        None => failures.push(format!("{name}: missing from baseline {path}")),
                    }
                }
                for name in baseline.keys() {
                    if !results.contains_key(name) {
                        failures.push(format!("{name}: baseline metric is not measured"));
                    }
                }
            }
            Err(err) => failures.push(err),
        }
    }

    if options.json {
        let body = json!({
            "schema": SCHEMA,
            "ok": failures.is_empty(),
            "max_regression": options.max_regression,
            "results": results,
            "failures": failures,
        });
        println!("{}", serde_json::to_string_pretty(&body).expect("json"));
    } else {
        println!("lbm-sc-bench ({SCHEMA}):");
        for (name, ns) in &results {
            println!("  {name:<24} {ns:>10} ns/op");
        }
        for failure in &failures {
            println!("  FAIL {failure}");
        }
        if failures.is_empty() {
            if options.baseline.is_some() {
                println!("  regression gate: OK");
            } else {
                println!("  regression gate: not enabled (no --baseline)");
            }
        }
    }

    if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
