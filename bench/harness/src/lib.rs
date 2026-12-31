//! Dependency-free cross-language performance comparison for the shared
//! deterministic `step` workload (`bench/compare/`).
//!
//! Every implementation computes the same pure integer transition and its
//! output is checked against a Rust oracle before any timing is accepted:
//!
//! ```text
//! step(x) = y + 1 if y % 7 == 0 else y, where y = (x * 48271 + 1) % 1000003
//! ```
//!
//! Two tiers are reported:
//!
//! * `single_ns`: median wall-clock time of one cold command invocation, from
//!   process launch to parsed output. All languages are treated identically,
//!   including KnotLang compilation, independent verification and evidence.
//! * `kernel_ns`: incremental nanoseconds per `step` call derived from a
//!   two-point slope `(t_big - t_small) / (n_big - n_small)` for competitor
//!   languages (removing process start-up), and a hot loop over independently
//!   verified modules for KnotLang 0.1 / 0.2 (including execution evidence).
//!
//! The tiers intentionally do **not** claim instruction-level equivalence:
//! KnotLang executes a verified, metered module and emits a deterministic
//! evidence record on every call, while native / JIT implementations execute
//! an unverified in-process function. The ratio quantifies the cost of that
//! trust boundary, not a compiler-quality ranking.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use knot_compiler::{CompilerConfig, compile};
use knot_lowering::TargetVersion;
use lbm_capability::DenyAllHost as Lbm01DenyAllHost;
use lbm_core::FunctionId;
use lbm_interpreter::{ExecutionConfig, Value, execute};
use lbm_sc_core::ScValue;
use lbm_sc_runtime::{DenyAllHost as ScDenyAllHost, RunStatus, run as sc_run};
use lbm_sc_verifier::VerifyPolicy as ScVerifyPolicy;
use lbm_verifier::VerifyPolicy as Lbm01VerifyPolicy;
use serde::{Deserialize, Serialize};

/// Report schema identifier.
pub const SCHEMA: &str = "lbm-compare/1";

/// Initial workload seed shared by every language.
pub const SEED: u64 = 12345;

/// Expected output of `step(SEED)` across all implementations.
pub const SINGLE_EXPECTED: u64 = 903711;

/// Hot-loop iteration count used to measure KnotLang verified execution.
pub const HOT_ITERS: u64 = 2000;

/// Reference oracle: one deterministic step.
pub fn step(x: u64) -> u64 {
    let y = (x * 48271 + 1) % 1000003;
    if y % 7 == 0 { y + 1 } else { y }
}

/// Reference oracle: `iterations` chained steps from `x`.
pub fn chain(x: u64, iterations: u64) -> u64 {
    let mut current = x;
    for _ in 0..iterations {
        current = step(current);
    }
    current
}

/// Comparison options.
#[derive(Clone, Debug)]
pub struct Options {
    /// Repository root containing `bench/compare/`.
    pub repo_root: PathBuf,
    /// Number of cold single-step invocations per language (median reported).
    pub cold_runs: usize,
    /// Minimum wall-clock time for hot KnotLang loops (milliseconds).
    pub min_ms: u64,
    /// Skip external competitor languages and measure only KnotLang 0.1 / 0.2.
    pub skip_competitors: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            repo_root: PathBuf::from("."),
            cold_runs: 15,
            min_ms: 30,
            skip_competitors: false,
        }
    }
}

/// One measured language implementation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Entry {
    /// Stable identifier, e.g. `knot-lbm01` or `rust-native`.
    pub id: String,
    /// Human-readable label.
    pub label: String,
    /// Runtime / compiler version string.
    pub runtime: String,
    /// Whether the implementation was available and output-verified.
    pub available: bool,
    /// Median cold single-step latency in ns (`None` if unavailable).
    pub single_ns: Option<u64>,
    /// Incremental ns per `step` call (`None` if unavailable).
    pub kernel_ns: Option<u64>,
    /// Multiple of the fastest measured `kernel_ns` (`None` if unavailable).
    pub kernel_ratio: Option<f64>,
    /// Verified output of `step(SEED)`.
    pub single_output: Option<u64>,
    /// Verified output of the chain workload.
    pub chain_output: Option<u64>,
    /// Measurement note.
    pub note: String,
}

/// Full comparison report.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Report {
    /// Schema identifier.
    pub schema: String,
    /// Host OS / architecture.
    pub host: String,
    /// Workload description.
    pub workload: String,
    /// Shared seed.
    pub seed: u64,
    /// Oracle output for `step(SEED)`.
    pub expected_single: u64,
    /// Cold invocation repetitions.
    pub cold_runs: usize,
    /// Measured entries.
    pub entries: Vec<Entry>,
    /// Fairness and interpretation notes.
    pub notes: Vec<String>,
}

struct Competitor {
    id: &'static str,
    label: &'static str,
    program: &'static str,
    args: &'static [&'static str],
    small_iters: u64,
    big_iters: u64,
}

fn knot_binary(root: &Path) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|err| format!("current_exe: {err}"))?;
    let name = if cfg!(windows) { "knot.exe" } else { "knot" };
    let sibling = exe.parent().map(|dir| dir.join(name));
    if let Some(path) = sibling {
        if path.is_file() {
            return Ok(path);
        }
    }
    let fallback = root.join("target").join("release").join(name);
    if fallback.is_file() {
        return Ok(fallback);
    }
    Err(format!(
        "knot CLI not found (checked sibling of {exe:?} and {fallback:?})"
    ))
}

fn ensure_native_bins(root: &Path) -> BTreeMap<&'static str, PathBuf> {
    let mut built = BTreeMap::new();
    let out = root.join("target").join("compare");
    if fs::create_dir_all(&out).is_err() {
        return built;
    }
    let jobs: [(&str, &str, &str, &[&str]); 2] = [
        ("rust-native", "rustc", "step_rust", &["-O", "-o"]),
        ("c-native", "clang", "step_c", &["-O2", "-o"]),
    ];
    for (id, compiler, binary, flags) in jobs {
        let target = out.join(binary);
        let mut cmd = Command::new(compiler);
        for flag in flags {
            cmd.arg(flag);
        }
        cmd.arg(&target)
            .arg(root.join("bench").join("compare").join(match id {
                "rust-native" => "step.rs",
                _ => "step.c",
            }));
        if cmd.output().is_ok_and(|o| o.status.success()) {
            built.insert(id, target);
        }
    }
    built
}

fn run_command(program: &Path, args: &[String]) -> Result<(String, Duration), String> {
    let start = Instant::now();
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|err| format!("spawn {}: {err}", program.display()))?;
    let elapsed = start.elapsed();
    if !output.status.success() {
        return Err(format!(
            "{} exited {} ({})",
            program.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|err| format!("{}: non-UTF8 stdout: {err}", program.display()))?;
    Ok((stdout.trim().to_string(), elapsed))
}

fn parse_u64_output(text: &str) -> Result<u64, String> {
    text.parse::<u64>()
        .map_err(|_| format!("expected u64 output, got `{text}`"))
}

fn median(mut values: Vec<u64>) -> u64 {
    assert!(!values.is_empty());
    values.sort_unstable();
    values[values.len() / 2]
}

fn measure_cold(
    program: &Path,
    args: &[String],
    runs: usize,
    expected: u64,
) -> Result<u64, String> {
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let (text, elapsed) = run_command(program, args)?;
        if parse_u64_output(&text)? != expected {
            return Err(format!(
                "cold output mismatch: expected {expected}, got {text}"
            ));
        }
        samples.push(elapsed.as_nanos().max(1) as u64);
    }
    Ok(median(samples))
}

fn measure_slope(
    program: &Path,
    prefix: &[String],
    small: u64,
    big: u64,
    repetitions: usize,
) -> Result<(u64, u64), String> {
    let mut small_samples = Vec::with_capacity(repetitions);
    let mut big_samples = Vec::with_capacity(repetitions);
    let expected_small = chain(SEED, small);
    let expected_big = chain(SEED, big);
    for _ in 0..repetitions {
        let mut args = prefix.to_vec();
        args.push(small.to_string());
        let (text, elapsed) = run_command(program, &args)?;
        if parse_u64_output(&text)? != expected_small {
            return Err(format!(
                "chain({small}) mismatch: expected {expected_small}, got {text}"
            ));
        }
        small_samples.push(elapsed.as_nanos() as u64);
        let mut args = prefix.to_vec();
        args.push(big.to_string());
        let (text, elapsed) = run_command(program, &args)?;
        if parse_u64_output(&text)? != expected_big {
            return Err(format!(
                "chain({big}) mismatch: expected {expected_big}, got {text}"
            ));
        }
        big_samples.push(elapsed.as_nanos() as u64);
    }
    let delta = median(big_samples).saturating_sub(median(small_samples));
    let ns = (delta / (big - small)).max(1);
    Ok((ns, expected_big))
}

fn knot_run_json(
    program: &Path,
    target: &str,
    source: &Path,
    input: u64,
) -> Result<(u64, Duration), String> {
    let args = vec![
        "run".to_string(),
        "--target".to_string(),
        target.to_string(),
        "--input".to_string(),
        input.to_string(),
        source.to_string_lossy().into_owned(),
        "--json".to_string(),
    ];
    let (text, elapsed) = run_command(program, &args)?;
    let value: serde_json::Value =
        serde_json::from_str(&text).map_err(|err| format!("invalid knot JSON: {err}"))?;
    if value.get("ok").and_then(serde_json::Value::as_bool) != Some(true) {
        return Err(format!("knot run failed: {text}"));
    }
    let outputs = value
        .get("outputs")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("knot run missing outputs: {text}"))?;
    let first = outputs
        .first()
        .ok_or_else(|| format!("knot run empty outputs: {text}"))?;
    let value = match first {
        serde_json::Value::Number(number) => number
            .as_u64()
            .ok_or_else(|| format!("unexpected numeric output: {first}")),
        serde_json::Value::String(text) => {
            let inner = text
                .strip_prefix("U64(")
                .and_then(|s| s.strip_suffix(')'))
                .ok_or_else(|| format!("unexpected output string: {text}"))?;
            parse_u64_output(inner)
        }
        other => return Err(format!("unexpected output value: {other}")),
    };
    Ok((value?, elapsed))
}

fn measure_cold_knot(
    program: &Path,
    target: &str,
    source: &Path,
    runs: usize,
    expected: u64,
) -> Result<u64, String> {
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let (value, elapsed) = knot_run_json(program, target, source, SEED)?;
        if value != expected {
            return Err(format!(
                "cold output mismatch: expected {expected}, got {value}"
            ));
        }
        samples.push(elapsed.as_nanos().max(1) as u64);
    }
    Ok(median(samples))
}

fn measure_knot_hot(verified_step: impl FnMut(u64) -> u64, min_time: Duration) -> u64 {
    let mut step_fn = verified_step;
    step_fn(SEED);
    let mut best = u64::MAX;
    for _ in 0..3 {
        let start = Instant::now();
        let mut x = SEED;
        let mut iterations = 0u64;
        loop {
            for _ in 0..HOT_ITERS {
                x = step_fn(x);
            }
            iterations += HOT_ITERS;
            let elapsed = start.elapsed();
            if elapsed >= min_time {
                assert_eq!(x, chain(SEED, iterations), "verified chain drift");
                let ns = (elapsed.as_nanos() / u128::from(iterations)).max(1) as u64;
                best = best.min(ns);
                break;
            }
        }
    }
    best
}

fn knot_lbm01_hot(source: &str, min_ms: u64) -> Result<u64, String> {
    let artifact = compile(source, &CompilerConfig::default())
        .map_err(|err| format!("0.1 compilation failed: {err}"))?;
    let module = artifact
        .canonical()
        .ok_or_else(|| "0.1 compilation did not emit canonical module".to_string())?;
    let verified = lbm_verifier::verify(&module, &Lbm01VerifyPolicy::default())
        .map_err(|err| format!("0.1 verification failed: {err:?}"))?;
    let config = ExecutionConfig::default();
    let mut host = Lbm01DenyAllHost;
    Ok(measure_knot_hot(
        |x| {
            let outcome = execute(
                &verified,
                FunctionId(0),
                &[Value::U64(x)],
                &config,
                &mut host,
            )
            .expect("0.1 execution succeeds");
            assert!(outcome.succeeded(), "0.1 execution returned");
            match outcome.outputs.first() {
                Some(Value::U64(value)) => *value,
                other => panic!("unexpected 0.1 output: {other:?}"),
            }
        },
        Duration::from_millis(min_ms),
    ))
}

fn knot_lbm02sc_hot(source: &str, min_ms: u64) -> Result<u64, String> {
    let config = CompilerConfig {
        target: TargetVersion::Lbm02Sc,
        ..CompilerConfig::default()
    };
    let artifact =
        compile(source, &config).map_err(|err| format!("0.2 compilation failed: {err}"))?;
    let binary = artifact
        .sc_binary
        .as_ref()
        .ok_or_else(|| "0.2 compilation did not emit LBM02SC binary".to_string())?;
    let verified = lbm_sc_verifier::verify(binary, &ScVerifyPolicy::default())
        .map_err(|err| format!("0.2 verification failed: {err:?}"))?;
    let mut host = ScDenyAllHost;
    Ok(measure_knot_hot(
        |x| {
            let outcome = sc_run(&verified, &[ScValue::U64(x)], &mut host, [0u8; 32]);
            assert!(
                matches!(outcome.result.status, RunStatus::Returned),
                "0.2 execution returned"
            );
            match outcome.result.outputs.first() {
                Some(ScValue::U64(value)) => *value,
                other => panic!("unexpected 0.2 output: {other:?}"),
            }
        },
        Duration::from_millis(min_ms),
    ))
}

fn runtime_version(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            let text = String::from_utf8_lossy(&o.stdout);
            text.lines()
                .next()
                .unwrap_or("unknown")
                .trim()
                .chars()
                .take(80)
                .collect::<String>()
        })
        .unwrap_or_else(|| "unknown".to_string())
}

fn unavailable(id: &str, label: &str, note: impl Into<String>) -> Entry {
    Entry {
        id: id.to_string(),
        label: label.to_string(),
        runtime: "unavailable".to_string(),
        available: false,
        single_ns: None,
        kernel_ns: None,
        kernel_ratio: None,
        single_output: None,
        chain_output: None,
        note: note.into(),
    }
}

/// Execute the full comparison with output verification and return a report.
pub fn run_comparison(options: &Options) -> Result<Report, String> {
    assert_eq!(step(SEED), SINGLE_EXPECTED);
    let root = &options.repo_root;
    let compare_dir = root.join("bench").join("compare");
    let src01 = compare_dir.join("step_lbm01.knot");
    let src02 = compare_dir.join("step_lbm02sc.knot");
    let source01 =
        fs::read_to_string(&src01).map_err(|err| format!("{}: {err}", src01.display()))?;
    let source02 =
        fs::read_to_string(&src02).map_err(|err| format!("{}: {err}", src02.display()))?;
    let knot = knot_binary(root)?;
    let knot_version = runtime_version(knot.to_str().unwrap_or("knot"), &["--version"]);

    let mut entries = Vec::new();

    // KnotLang 0.1: cold CLI + hot verified interpreter.
    let single01 = measure_cold_knot(&knot, "lbm01", &src01, options.cold_runs, SINGLE_EXPECTED)?;
    let hot01 = knot_lbm01_hot(&source01, options.min_ms)?;
    entries.push(Entry {
        id: "knot-lbm01".into(),
        label: "KnotLang 0.1 (LBM ABI 1)".into(),
        runtime: knot_version.clone(),
        available: true,
        single_ns: Some(single01),
        kernel_ns: Some(hot01),
        kernel_ratio: None,
        single_output: Some(SINGLE_EXPECTED),
        chain_output: Some(chain(SEED, HOT_ITERS)),
        note: "verified module + deterministic evidence on every call".into(),
    });

    // KnotLang 0.2 Stage A: cold CLI + hot verified interpreter.
    let single02 = measure_cold_knot(
        &knot,
        "lbm02-sc",
        &src02,
        options.cold_runs,
        SINGLE_EXPECTED,
    )?;
    let hot02 = knot_lbm02sc_hot(&source02, options.min_ms)?;
    entries.push(Entry {
        id: "knot-lbm02sc".into(),
        label: "KnotLang 0.2 Stage A (LBM02SC ABI 2)".into(),
        runtime: knot_version,
        available: true,
        single_ns: Some(single02),
        kernel_ns: Some(hot02),
        kernel_ratio: None,
        single_output: Some(SINGLE_EXPECTED),
        chain_output: Some(chain(SEED, HOT_ITERS)),
        note: "verified module + semantic contract hash + deterministic evidence".into(),
    });

    if !options.skip_competitors {
        let native = ensure_native_bins(root);
        let competitors = [
            Competitor {
                id: "rust-native",
                label: "Rust (rustc -O)",
                program: "rustc",
                args: &[],
                small_iters: 200_000,
                big_iters: 2_000_000,
            },
            Competitor {
                id: "c-native",
                label: "C (clang -O2)",
                program: "clang",
                args: &[],
                small_iters: 200_000,
                big_iters: 2_000_000,
            },
            Competitor {
                id: "luajit",
                label: "LuaJIT",
                program: "luajit",
                args: &["bench/compare/step.lua"],
                small_iters: 20_000,
                big_iters: 200_000,
            },
            Competitor {
                id: "node-v8",
                label: "Node.js (V8)",
                program: "node",
                args: &["bench/compare/step.js"],
                small_iters: 20_000,
                big_iters: 200_000,
            },
            Competitor {
                id: "bun-v8",
                label: "Bun (JavaScriptCore/V8)",
                program: "bun",
                args: &["bench/compare/step.js"],
                small_iters: 20_000,
                big_iters: 200_000,
            },
            Competitor {
                id: "python3",
                label: "Python 3",
                program: "python3",
                args: &["bench/compare/step.py"],
                small_iters: 5_000,
                big_iters: 50_000,
            },
        ];
        for item in competitors {
            let (program, prefix): (PathBuf, Vec<String>) = match item.id {
                "rust-native" | "c-native" => match native.get(item.id) {
                    Some(path) => (path.clone(), Vec::new()),
                    None => {
                        entries.push(unavailable(
                            item.id,
                            item.label,
                            format!("native compiler {} did not produce binary", item.program),
                        ));
                        continue;
                    }
                },
                _ => (
                    PathBuf::from(item.program),
                    item.args.iter().map(|s| (*s).to_string()).collect(),
                ),
            };
            let single_args = {
                let mut args = prefix.clone();
                args.push("single".to_string());
                args
            };
            let single =
                match measure_cold(&program, &single_args, options.cold_runs, SINGLE_EXPECTED) {
                    Ok(ns) => ns,
                    Err(err) => {
                        entries.push(unavailable(item.id, item.label, err));
                        continue;
                    }
                };
            let slope = match measure_slope(&program, &prefix, item.small_iters, item.big_iters, 5)
            {
                Ok(result) => result,
                Err(err) => {
                    entries.push(unavailable(item.id, item.label, err));
                    continue;
                }
            };
            let runtime = match item.id {
                "rust-native" => runtime_version("rustc", &["--version"]),
                "c-native" => runtime_version("clang", &["--version"]),
                _ => runtime_version(item.program, &["--version"]),
            };
            entries.push(Entry {
                id: item.id.to_string(),
                label: item.label.to_string(),
                runtime: if runtime == "unknown" {
                    item.label.to_string()
                } else {
                    runtime
                },
                available: true,
                single_ns: Some(single),
                kernel_ns: Some(slope.0),
                kernel_ratio: None,
                single_output: Some(SINGLE_EXPECTED),
                chain_output: Some(slope.1),
                note: "unverified in-process loop; slope removes process start-up".into(),
            });
        }
    }

    let fastest = entries
        .iter()
        .filter_map(|entry| entry.kernel_ns)
        .min()
        .unwrap_or(1)
        .max(1);
    for entry in &mut entries {
        entry.kernel_ratio = entry.kernel_ns.map(|ns| ns as f64 / fastest as f64);
    }

    Ok(Report {
        schema: SCHEMA.into(),
        host: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
        workload: "step(x) = ((x * 48271 + 1) % 1000003) + branch on (y % 7 == 0)".into(),
        seed: SEED,
        expected_single: SINGLE_EXPECTED,
        cold_runs: options.cold_runs,
        entries,
        notes: vec![
            "single_ns is median cold process latency; kernel_ns is incremental ns/step.".into(),
            "KnotLang calls execute a verified, metered module and emit deterministic evidence every step.".into(),
            "Competitor kernel_ns measures an unverified in-process function via two-point slope.".into(),
            "kernel_ratio is relative to the fastest kernel_ns within this report.".into(),
            "Ratios quantify the verification/evidence and runtime cost, not instruction-level equivalence.".into(),
        ],
    })
}

/// Render a Markdown summary table from a report.
pub fn render_markdown(report: &Report) -> String {
    let mut out = String::new();
    out.push_str("# Cross-language workload comparison\n\n");
    out.push_str(&format!(
        "- schema: `{}` · host: `{}` · seed: `{}` · expected `step(seed)`: `{}`\n",
        report.schema, report.host, report.seed, report.expected_single
    ));
    out.push_str(&format!("- workload: `{}`\n", report.workload));
    out.push_str(&format!(
        "- cold runs per implementation: {}\n\n",
        report.cold_runs
    ));
    out.push_str(
        "| Implementation | Runtime | Cold single (µs) | Kernel (ns/step) | × fastest (report) | Output | Note |\n",
    );
    out.push_str("|---|---|---:|---:|---:|---:|---|\n");
    for entry in &report.entries {
        if !entry.available {
            out.push_str(&format!(
                "| {} | — | — | — | — | — | unavailable: {} |\n",
                entry.label, entry.note
            ));
            continue;
        }
        let single_us = entry.single_ns.unwrap_or(0) as f64 / 1000.0;
        let kernel = entry.kernel_ns.unwrap_or(0);
        let ratio = entry.kernel_ratio.unwrap_or(0.0);
        let output = entry.single_output.unwrap_or(0);
        out.push_str(&format!(
            "| {} | {} | {:.1} | {} | {:.1} | {} | {} |\n",
            entry.label, entry.runtime, single_us, kernel, ratio, output, entry.note
        ));
    }
    out.push_str("\n## Interpretation\n\n");
    for note in &report.notes {
        out.push_str(&format!("- {note}\n"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oracle_matches_shared_fixtures() {
        assert_eq!(step(SEED), SINGLE_EXPECTED);
        assert_eq!(chain(SEED, 1000), 450066);
        for iterations in [1, 7, 100, 1000] {
            assert_eq!(chain(SEED, iterations), {
                let mut x = SEED;
                for _ in 0..iterations {
                    x = step(x);
                }
                x
            });
        }
    }

    #[test]
    fn markdown_render_covers_unavailable_entries() {
        let report = Report {
            schema: SCHEMA.into(),
            host: "test/arch".into(),
            workload: "step".into(),
            seed: SEED,
            expected_single: SINGLE_EXPECTED,
            cold_runs: 3,
            entries: vec![
                Entry {
                    id: "knot-lbm01".into(),
                    label: "KnotLang 0.1".into(),
                    runtime: "0.3.0".into(),
                    available: true,
                    single_ns: Some(1500),
                    kernel_ns: Some(2800),
                    kernel_ratio: None,
                    single_output: Some(SINGLE_EXPECTED),
                    chain_output: Some(chain(SEED, HOT_ITERS)),
                    note: "verified".into(),
                },
                unavailable("python3", "Python 3", "not found"),
            ],
            notes: vec!["note".into()],
        };
        let md = render_markdown(&report);
        assert!(md.contains("1.5"));
        assert!(md.contains("2800"));
        assert!(md.contains("unavailable: not found"));
        assert!(md.contains("- note"));
    }
}
