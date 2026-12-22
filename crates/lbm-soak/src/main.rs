//! Command-line front end for the LBM 0.1 sustained soak harness.
//!
//! `lbm-soak run` executes a soak and emits one `lbm-soak-report/1`
//! document; `lbm-soak check` re-validates a saved report's schema and
//! invariants and recomputes `gate_eligible` from the raw fields.

#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use lbm_soak::{
    DEFAULT_MAX_RSS_GROWTH_BYTES, DEFAULT_SAMPLE_MS, REQUIRED_SOAK_SECONDS, SoakOptions,
    SoakReport, SoakStatus, check_report_json, compute_gate_eligible, gate_ineligibility_reasons,
    report_to_json, run_soak,
};

const USAGE: &str = "\
lbm-soak — sustained soak harness for LBM 0.1 (emits lbm-soak-report/1)

Usage:
  lbm-soak run --seconds N [options]
  lbm-soak [--seconds N ...]            same as `run` when the first argument is an option
  lbm-soak check --report FILE
  lbm-soak --help

Run options:
  --seconds N                 Requested soak duration in seconds (N > 0; required)
  --sample-ms M               RSS sampling interval in milliseconds (default 1000; M > 0)
  --max-rss-growth-bytes B    RSS growth ceiling for gate eligibility
                              (default 33554432 = 32 MiB)
  --out DIR                   Write the report as DIR/report.json
  --json                      Print the report as JSON on stdout instead of the summary
  --quiet                     Suppress progress lines on stderr
  -h, --help                  Show this help

Check options:
  --report FILE               Validate a saved report: schema, internal invariants, and
                              recompute gate_eligible from the raw fields

Exit status:
  run:   0 when the soak completed and the report was produced (gate_eligible is the
         decision field; short or failed runs still exit 0), 1 on internal errors
  check: 0 when the report is valid, 1 otherwise

Gate eligibility requires measured_seconds >= 604800 (7x24 h), an empty failures
list, no module-hash/verdict/evidence-digest drift, RSS sampling available, RSS
growth within the limit, and non-zero verifications and executions.
";

fn print_usage() {
    print!("{USAGE}");
}

fn usage_error(message: &str) -> ExitCode {
    eprintln!("lbm-soak: {message} (try 'lbm-soak --help')");
    ExitCode::FAILURE
}

/// Split `--flag=value` into `("--flag", Some("value"))`.
fn split_inline(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once('=') {
        Some((flag, value)) => (flag, Some(value)),
        None => (raw, None),
    }
}

fn take_value(
    flag: &str,
    inline: Option<&str>,
    args: &mut impl Iterator<Item = String>,
) -> Result<String, String> {
    match inline {
        Some(value) => Ok(value.to_string()),
        None => args.next().ok_or_else(|| format!("{flag} needs a value")),
    }
}

fn reject_inline(flag: &str, inline: Option<&str>) -> Result<(), String> {
    match inline {
        Some(_) => Err(format!("{flag} does not take a value")),
        None => Ok(()),
    }
}

fn parse_u64(flag: &str, raw: &str) -> Result<u64, String> {
    raw.parse::<u64>()
        .map_err(|_| format!("{flag} expects a non-negative integer, got '{raw}'"))
}

fn format_mib(bytes: u64) -> String {
    format!("{:.1}MiB", bytes as f64 / (1024.0 * 1024.0))
}

fn cmd_run(args: &mut impl Iterator<Item = String>) -> ExitCode {
    let mut seconds: Option<u64> = None;
    let mut sample_ms: u64 = DEFAULT_SAMPLE_MS;
    let mut max_rss_growth: u64 = DEFAULT_MAX_RSS_GROWTH_BYTES;
    let mut out_dir: Option<PathBuf> = None;
    let mut json = false;
    let mut quiet = false;

    while let Some(raw) = args.next() {
        let (flag, inline) = split_inline(&raw);
        match flag {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--json" | "--quiet" => {
                if let Err(message) = reject_inline(flag, inline) {
                    return usage_error(&message);
                }
                if flag == "--json" {
                    json = true;
                } else {
                    quiet = true;
                }
            }
            "--seconds" => {
                let value = match take_value(flag, inline, args) {
                    Ok(value) => value,
                    Err(message) => return usage_error(&message),
                };
                match parse_u64(flag, &value) {
                    Ok(parsed) => seconds = Some(parsed),
                    Err(message) => return usage_error(&message),
                }
            }
            "--sample-ms" => {
                let value = match take_value(flag, inline, args) {
                    Ok(value) => value,
                    Err(message) => return usage_error(&message),
                };
                match parse_u64(flag, &value) {
                    Ok(parsed) => sample_ms = parsed,
                    Err(message) => return usage_error(&message),
                }
            }
            "--max-rss-growth-bytes" => {
                let value = match take_value(flag, inline, args) {
                    Ok(value) => value,
                    Err(message) => return usage_error(&message),
                };
                match parse_u64(flag, &value) {
                    Ok(parsed) => max_rss_growth = parsed,
                    Err(message) => return usage_error(&message),
                }
            }
            "--out" => {
                let value = match take_value(flag, inline, args) {
                    Ok(value) => value,
                    Err(message) => return usage_error(&message),
                };
                if value.is_empty() {
                    return usage_error("--out needs a non-empty directory");
                }
                out_dir = Some(PathBuf::from(value));
            }
            other => return usage_error(&format!("unknown option: {other}")),
        }
    }

    let Some(target_seconds) = seconds else {
        return usage_error("--seconds N is required");
    };
    if target_seconds == 0 {
        return usage_error("--seconds must be > 0");
    }
    if sample_ms == 0 {
        return usage_error("--sample-ms must be > 0");
    }

    if let Some(dir) = &out_dir {
        if let Err(error) = fs::create_dir_all(dir) {
            eprintln!("lbm-soak: cannot create {}: {error}", dir.display());
            return ExitCode::FAILURE;
        }
    }

    let options = SoakOptions {
        target_seconds,
        sample_interval_ms: sample_ms,
        max_rss_growth_bytes: max_rss_growth,
    };

    let mut on_progress = |status: &SoakStatus| {
        if quiet {
            return;
        }
        let rss = match status.rss_bytes {
            Some(bytes) => format_mib(bytes),
            None => "n/a".to_string(),
        };
        let peak = format_mib(status.rss_peak_bytes);
        if status.finished {
            eprintln!(
                "soak: finished elapsed={}s/{}s iterations={} failures={}",
                status.elapsed_seconds, status.target_seconds, status.iterations, status.failures
            );
        } else {
            eprintln!(
                "soak: elapsed={}s/{}s iterations={} rss={} peak={} failures={}",
                status.elapsed_seconds,
                status.target_seconds,
                status.iterations,
                rss,
                peak,
                status.failures
            );
        }
    };

    let report = match run_soak(&options, &mut on_progress) {
        Ok(report) => report,
        Err(error) => {
            eprintln!("lbm-soak: {error}");
            return ExitCode::FAILURE;
        }
    };

    let json_text = match report_to_json(&report) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("lbm-soak: cannot serialize report: {error}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(dir) = &out_dir {
        let path = dir.join("report.json");
        let mut file_text = json_text.clone();
        file_text.push('\n');
        if let Err(error) = fs::write(&path, file_text) {
            eprintln!("lbm-soak: cannot write {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    }

    if json {
        println!("{json_text}");
    } else {
        print_summary(&report, out_dir.as_deref());
    }
    ExitCode::SUCCESS
}

fn print_summary(report: &SoakReport, out_dir: Option<&Path>) {
    println!(
        "soak report: schema={} target_seconds={} measured_seconds={} required_seconds={}",
        report.schema, report.target_seconds, report.measured_seconds, report.required_seconds
    );
    println!(
        "  iterations={} verifications={} executions={} cache_hits={} cache_misses={}",
        report.iterations,
        report.verifications,
        report.executions,
        report.cache_hits,
        report.cache_misses
    );
    println!(
        "  registry: objects={} bytes={} reload_ok={}",
        report.registry_objects, report.registry_bytes, report.registry_reload_ok
    );
    if report.rss_available {
        println!(
            "  rss: available=true start={} end={} peak={} growth={} bytes limit={} bytes",
            format_mib(report.rss_start_bytes),
            format_mib(report.rss_end_bytes),
            format_mib(report.rss_peak_bytes),
            report.rss_growth_bytes,
            report.rss_growth_limit_bytes
        );
    } else {
        println!("  rss: available=false (RSS sampling unsupported or failed on this host)");
    }
    println!(
        "  latency_us: p50={} p99={} max={}",
        report.latency_p50_us, report.latency_p99_us, report.latency_max_us
    );
    println!(
        "  drift: module_hash_stable={} verdicts_stable={} evidence_digest_stable={}",
        report.drift.module_hash_stable,
        report.drift.verdicts_stable,
        report.drift.evidence_digest_stable
    );
    if report.failures.is_empty() {
        println!("  failures: none");
    } else {
        println!("  failures: {} recorded", report.failures.len());
    }
    println!("  gate_eligible: {}", report.gate_eligible);
    if !report.gate_eligible {
        for reason in gate_ineligibility_reasons(report) {
            println!("    not eligible: {reason}");
        }
    }
    if let Some(dir) = out_dir {
        println!("  report: {}", dir.join("report.json").display());
    }
}

fn cmd_check(args: &mut impl Iterator<Item = String>) -> ExitCode {
    let mut report_path: Option<PathBuf> = None;
    while let Some(raw) = args.next() {
        let (flag, inline) = split_inline(&raw);
        match flag {
            "-h" | "--help" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--report" => {
                let value = match take_value(flag, inline, args) {
                    Ok(value) => value,
                    Err(message) => return usage_error(&message),
                };
                if value.is_empty() {
                    return usage_error("--report needs a non-empty file path");
                }
                report_path = Some(PathBuf::from(value));
            }
            other => return usage_error(&format!("unknown option for check: {other}")),
        }
    }
    let Some(path) = report_path else {
        return usage_error("check needs --report FILE");
    };
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("check: cannot read {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
    };
    match check_report_json(&text) {
        Ok(report) => {
            println!(
                "report valid: schema={} measured_seconds={} required_seconds={} gate_eligible={} failures={}",
                report.schema,
                report.measured_seconds,
                report.required_seconds,
                compute_gate_eligible(&report),
                report.failures.len()
            );
            ExitCode::SUCCESS
        }
        Err(problems) => {
            for problem in &problems {
                eprintln!("check: invalid: {problem}");
            }
            eprintln!(
                "report invalid: {} violation(s) in {} (required gate duration: {} s)",
                problems.len(),
                path.display(),
                REQUIRED_SOAK_SECONDS
            );
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(first) = args.next() else {
        eprint!("{USAGE}");
        return ExitCode::FAILURE;
    };
    match first.as_str() {
        "-h" | "--help" | "help" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "run" => cmd_run(&mut args),
        "check" => cmd_check(&mut args),
        other if other.starts_with('-') => {
            let mut run_args = std::iter::once(first).chain(args);
            cmd_run(&mut run_args)
        }
        other => usage_error(&format!("unknown subcommand: {other}")),
    }
}
