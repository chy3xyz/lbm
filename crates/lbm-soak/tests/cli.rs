//! Integration tests for the `lbm-soak` binary: `run`, `check`, `--help`,
//! exit codes and report tampering.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lbm_soak::{REPORT_SCHEMA, SoakReport, check_report_json};

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_lbm-soak"))
}

fn run_cli(args: &[&str]) -> Output {
    binary().args(args).output().expect("lbm-soak binary runs")
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "lbm-soak-cli-{tag}-{}-{seq}-{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn help_prints_usage_and_succeeds() {
    for args in [
        &["--help"][..],
        &["run", "--help"][..],
        &["check", "--help"][..],
    ] {
        let output = run_cli(args);
        assert!(output.status.success(), "args {args:?} should succeed");
        let text = stdout_text(&output);
        assert!(text.contains("Usage:"), "usage missing for {args:?}");
        assert!(text.contains("lbm-soak-report/1"));
    }
}

#[test]
fn usage_errors_exit_nonzero_without_running() {
    let cases: [&[&str]; 7] = [
        &[],
        &["bogus"],
        &["run"],
        &["run", "--seconds", "0"],
        &["run", "--seconds", "abc"],
        &["run", "--seconds", "1", "--sample-ms", "0"],
        &["check"],
    ];
    for args in cases {
        let output = run_cli(args);
        assert!(
            !output.status.success(),
            "args {args:?} should fail; stdout={}",
            stdout_text(&output)
        );
        let stderr = stderr_text(&output);
        assert!(
            stderr.contains("lbm-soak:") || stderr.contains("Usage:"),
            "args {args:?} should explain the error on stderr, got: {stderr}"
        );
    }
}

#[test]
fn short_run_writes_report_and_check_detects_tampering() {
    let dir = temp_dir("run");
    let dir_text = dir.to_string_lossy().into_owned();
    let output = run_cli(&[
        "run",
        "--seconds=1",
        "--sample-ms",
        "250",
        "--out",
        &dir_text,
        "--json",
        "--quiet",
    ]);
    assert!(
        output.status.success(),
        "run failed: stdout={} stderr={}",
        stdout_text(&output),
        stderr_text(&output)
    );
    assert!(
        stderr_text(&output).is_empty(),
        "--quiet should keep stderr empty for a short run, got: {}",
        stderr_text(&output)
    );

    // --json prints only the report document on stdout.
    let stdout = stdout_text(&output);
    let printed: SoakReport = serde_json::from_str(&stdout).expect("stdout is one JSON report");
    let report_path = dir.join("report.json");
    let file_text = fs::read_to_string(&report_path).expect("report.json exists");
    let from_file: SoakReport = serde_json::from_str(&file_text).expect("file is a JSON report");
    assert_eq!(printed, from_file);
    assert_eq!(from_file.schema, REPORT_SCHEMA);
    assert_eq!(from_file.target_seconds, 1);
    assert_eq!(from_file.required_seconds, 604_800);
    assert!(from_file.measured_seconds >= 1);
    assert!(from_file.iterations > 0);
    assert!(from_file.verifications > 0);
    assert!(from_file.executions > 0);
    assert!(from_file.failures.is_empty(), "{:?}", from_file.failures);
    assert!(from_file.registry_reload_ok);
    assert!(!from_file.gate_eligible, "a 1 s run is never gate evidence");
    assert!(check_report_json(&file_text).is_ok());

    // `check` accepts the genuine report.
    let report_arg = report_path.to_string_lossy().into_owned();
    let checked = run_cli(&["check", "--report", &report_arg]);
    assert!(checked.status.success(), "stderr={}", stderr_text(&checked));
    let checked_text = stdout_text(&checked);
    assert!(checked_text.contains("report valid"));
    assert!(checked_text.contains("gate_eligible=false"));

    // Tampering 1: flip gate_eligible to true.
    let tampered = file_text.replacen("\"gate_eligible\": false", "\"gate_eligible\": true", 1);
    assert_ne!(tampered, file_text);
    let tampered_path = dir.join("tampered-gate.json");
    fs::write(&tampered_path, &tampered).expect("write tampered report");
    let checked = run_cli(&["check", "--report", &tampered_path.to_string_lossy()]);
    assert!(!checked.status.success(), "tampered gate flag must fail");
    assert!(
        stderr_text(&checked).contains("recompute"),
        "stderr={}",
        stderr_text(&checked)
    );

    // Tampering 2: inflate measured_seconds without flipping gate_eligible.
    let tampered_measured = file_text.replacen(
        &format!("\"measured_seconds\": {}", from_file.measured_seconds),
        "\"measured_seconds\": 604800",
        1,
    );
    assert_ne!(tampered_measured, file_text);
    let tampered_measured_path = dir.join("tampered-measured.json");
    fs::write(&tampered_measured_path, &tampered_measured).expect("write second tampered report");
    let checked = run_cli(&[
        "check",
        "--report",
        &tampered_measured_path.to_string_lossy(),
    ]);
    assert!(!checked.status.success());

    // Tampering 3: wrong schema identifier.
    let wrong_schema = file_text.replacen("lbm-soak-report/1", "lbm-soak-report/2", 1);
    assert_ne!(wrong_schema, file_text);
    let wrong_schema_path = dir.join("wrong-schema.json");
    fs::write(&wrong_schema_path, &wrong_schema).expect("write wrong-schema report");
    let checked = run_cli(&["check", "--report", &wrong_schema_path.to_string_lossy()]);
    assert!(!checked.status.success());

    // Tampering 4: unknown extra field.
    let extra_field = file_text.replacen("{\n", "{\n  \"extra\": 1,\n", 1);
    let extra_path = dir.join("extra-field.json");
    fs::write(&extra_path, &extra_field).expect("write extra-field report");
    assert!(
        !run_cli(&["check", "--report", &extra_path.to_string_lossy()])
            .status
            .success()
    );

    // Garbage and missing files fail cleanly.
    let garbage_path = dir.join("garbage.json");
    fs::write(&garbage_path, "not a report").expect("write garbage");
    assert!(
        !run_cli(&["check", "--report", &garbage_path.to_string_lossy()])
            .status
            .success()
    );
    assert!(
        !run_cli(&[
            "check",
            "--report",
            &dir.join("missing.json").to_string_lossy()
        ])
        .status
        .success()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn short_run_without_json_prints_summary_and_exits_zero() {
    let output = run_cli(&["--seconds", "1", "--sample-ms=500", "--quiet"]);
    assert!(
        output.status.success(),
        "a short non-eligible run still exits 0: stderr={}",
        stderr_text(&output)
    );
    assert!(
        stderr_text(&output).is_empty(),
        "--quiet should suppress progress, got: {}",
        stderr_text(&output)
    );
    let text = stdout_text(&output);
    assert!(
        text.contains("soak report: schema=lbm-soak-report/1"),
        "{text}"
    );
    assert!(text.contains("gate_eligible: false"), "{text}");
    assert!(text.contains("not eligible: measured_seconds"), "{text}");
    assert!(text.contains("failures: none"), "{text}");
    assert!(
        !text.contains("gate_eligible: true"),
        "a 1 s run must not claim eligibility: {text}"
    );
}
