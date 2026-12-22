//! End-to-end CLI tests for the `lbm-shadow` binary.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use lbm_shadow::Report;

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let id = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "lbm-shadow-cli-{}-{}-{id}",
            std::process::id(),
            label
        ));
        fs::create_dir_all(&path).expect("temp dir is created");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_lbm-shadow")
}

fn shadow_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/shadow")
}

fn run(args: &[&str]) -> Output {
    Command::new(binary())
        .args(args)
        .output()
        .expect("lbm-shadow runs")
}

fn run_with_stdin(args: &[&str], input: &str) -> Output {
    let mut child = Command::new(binary())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("lbm-shadow spawns");
    child
        .stdin
        .as_mut()
        .expect("stdin is piped")
        .write_all(input.as_bytes())
        .expect("stdin write succeeds");
    child.wait_with_output().expect("lbm-shadow exits")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn help_prints_usage_and_succeeds() {
    for args in [
        &["--help"][..],
        &["-h"][..],
        &["run", "--help"][..],
        &["check", "--help"][..],
    ] {
        let output = run(args);
        assert!(output.status.success(), "args {args:?}");
        let text = stdout(&output);
        assert!(text.contains("Usage:"), "missing usage in {text}");
        assert!(text.contains("lbm-shadow run --corpus"));
        assert!(text.contains("lbm-shadow check"));
    }
}

#[test]
fn bad_cli_invocations_exit_nonzero_with_usage_on_stderr() {
    let no_args = run(&[]);
    assert!(!no_args.status.success());
    assert!(stderr(&no_args).contains("Usage:"));

    let unknown = run(&["frobnicate"]);
    assert!(!unknown.status.success());
    assert!(stderr(&unknown).contains("Usage:"));

    let missing_corpus = run(&["run"]);
    assert!(!missing_corpus.status.success());
    assert!(stderr(&missing_corpus).contains("Usage:"));

    let dangling = run(&["run", "--corpus"]);
    assert!(!dangling.status.success());
    assert!(stderr(&dangling).contains("Usage:"));

    let unknown_flag = run(&["run", "--corpus", "x.jsonl", "--bogus"]);
    assert!(!unknown_flag.status.success());
    assert!(stderr(&unknown_flag).contains("Usage:"));

    let missing_file = run(&["run", "--corpus", "/definitely/not/here/corpus.jsonl"]);
    assert!(!missing_file.status.success());
    assert!(!missing_file.status.success() && !stderr(&missing_file).is_empty());

    let check_no_target = run(&["check"]);
    assert!(!check_no_target.status.success());
    assert!(stderr(&check_no_target).contains("Usage:"));

    let check_both = run(&["check", "--report", "a.json", "--dir", "b"]);
    assert!(!check_both.status.success());
    assert!(stderr(&check_both).contains("Usage:"));

    let check_missing_file = run(&["check", "--report", "/definitely/not/here/report.json"]);
    assert!(!check_missing_file.status.success());
}

#[test]
fn run_corpus_to_out_dir_and_check_it() {
    let temp = TempDir::new("run-out");
    let corpus = shadow_dir().join("corpus.jsonl");
    let out_dir = temp.path.join("nested/out");
    let output = run(&[
        "run",
        "--corpus",
        corpus.to_str().expect("utf-8 path"),
        "--out",
        out_dir.to_str().expect("utf-8 path"),
        "--json",
    ]);
    assert!(output.status.success(), "run failed: {}", stderr(&output));
    let report = Report::from_json(&stdout(&output)).expect("stdout is a valid report");
    assert_eq!(report.schema, "lbm-shadow-report/1");
    assert_eq!(report.records_total, 40);
    assert_eq!(report.unique_plans, 34);
    assert_eq!(report.accepted, 16);
    assert_eq!(report.rejected, 18);
    assert_eq!(report.malformed_records, 0);
    assert_eq!(report.malformed_plans, 0);
    assert_eq!(report.duplicate_plans, 6);
    assert_eq!(report.executions, 0);
    assert_eq!(report.host_calls, 0);
    assert!(!report.gate_eligible);
    assert!(!report.sanitized);
    report.validate().expect("stdout report validates");

    let report_path = out_dir.join("report.json");
    let written = fs::read_to_string(&report_path).expect("report.json was written");
    let on_disk = Report::from_json(&written).expect("report.json parses");
    assert_eq!(on_disk, report);
    assert!(written.ends_with('\n'));

    let check_report = run(&[
        "check",
        "--report",
        report_path.to_str().expect("utf-8 path"),
    ]);
    assert!(
        check_report.status.success(),
        "check failed: {}",
        stderr(&check_report)
    );
    assert!(stdout(&check_report).contains("report valid"));

    let check_dir_json = run(&[
        "check",
        "--dir",
        out_dir.to_str().expect("utf-8 path"),
        "--json",
    ]);
    assert!(check_dir_json.status.success());
    let verdict: serde_json::Value =
        serde_json::from_str(&stdout(&check_dir_json)).expect("check --json emits JSON");
    assert_eq!(verdict["valid"], true);
    assert_eq!(verdict["gate_eligible"], false);
    assert_eq!(verdict["issues"].as_array().map(Vec::len), Some(0));

    // Also check the committed report directly.
    let committed = shadow_dir().join("report.json");
    let check_committed = run(&["check", "--report", committed.to_str().expect("utf-8 path")]);
    assert!(
        check_committed.status.success(),
        "committed report invalid: {}",
        stderr(&check_committed)
    );
}

#[test]
fn run_human_summary_mentions_key_counts() {
    let temp = TempDir::new("summary");
    let corpus = shadow_dir().join("corpus.jsonl");
    let output = run(&[
        "run",
        "--corpus",
        corpus.to_str().expect("utf-8 path"),
        "--out",
        temp.path.to_str().expect("utf-8 path"),
    ]);
    assert!(output.status.success());
    let text = stdout(&output);
    assert!(text.contains("accepted=16"));
    assert!(text.contains("rejected=18"));
    assert!(text.contains("gate_eligible=false"));
    assert!(text.contains("executions=0 host_calls=0"));
    assert!(text.contains("report written to"));
    assert!(temp.path.join("report.json").exists());
}

#[test]
fn run_with_sanitized_flag_is_recorded_but_synthetic_stays_ineligible() {
    let output = run(&[
        "run",
        "--corpus",
        shadow_dir()
            .join("corpus.jsonl")
            .to_str()
            .expect("utf-8 path"),
        "--sanitized",
        "--json",
    ]);
    assert!(output.status.success());
    let report = Report::from_json(&stdout(&output)).expect("report parses");
    assert!(report.sanitized);
    assert_eq!(report.captured_unique_plans, 0);
    assert!(!report.gate_eligible);
    report.validate().expect("report validates");
}

#[test]
fn run_reads_corpus_from_stdin() {
    let record = r#"{"id":"stdin-1","plan":{"module_id":"lbm.shadow.stdin","declared_effects":["PURE"],"capabilities":[],"functions":[{"id":0,"name":"calc","params":[],"returns":["u64"],"effects":["PURE"],"blocks":[{"id":0,"args":[],"ops":[{"op":"const_u64","result":1,"value":6},{"op":"const_u64","result":2,"value":7},{"op":"mul_u64","result":3,"lhs":1,"rhs":2}],"terminator":{"kind":"return","values":[3]}}]}],"resources":{"fuel_limit":100000,"memory_limit":65536,"timeout_ms":1000,"input_limit":4096,"output_limit":4096,"capability_call_limit":4}}}"#;
    let output = run_with_stdin(
        &["run", "--corpus", "-", "--json"],
        &format!("{record}\n\n"),
    );
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let report = Report::from_json(&stdout(&output)).expect("report parses");
    assert_eq!(report.records_total, 1);
    assert_eq!(report.unique_plans, 1);
    assert_eq!(report.accepted, 1);
    assert_eq!(report.rejected, 0);
    assert_eq!(report.executions, 0);
    assert_eq!(report.host_calls, 0);
    assert_eq!(report.provenance, lbm_shadow::Provenance::Synthetic);
}

#[test]
fn run_emits_report_even_when_malformed_records_exist() {
    let input = "not json\n{\"id\":\"x\"}\n";
    let output = run_with_stdin(&["run", "--corpus", "-", "--json"], input);
    assert!(output.status.success(), "report still produced");
    let report = Report::from_json(&stdout(&output)).expect("report parses");
    assert_eq!(report.records_total, 2);
    assert_eq!(report.malformed_records, 2);
    assert_eq!(report.unique_plans, 0);
    assert!(!report.gate_eligible);
    report.validate().expect("report validates");
}

#[test]
fn check_reports_tampered_gate_eligible_and_exits_one() {
    let temp = TempDir::new("tamper");
    let output = run(&[
        "run",
        "--corpus",
        shadow_dir()
            .join("corpus.jsonl")
            .to_str()
            .expect("utf-8 path"),
        "--out",
        temp.path.to_str().expect("utf-8 path"),
    ]);
    assert!(output.status.success());
    let report_path = temp.path.join("report.json");
    let original = fs::read_to_string(&report_path).expect("report readable");
    assert!(original.contains("\"gate_eligible\": false"));

    let tampered = original.replace("\"gate_eligible\": false", "\"gate_eligible\": true");
    let tampered_path = temp.path.join("tampered.json");
    fs::write(&tampered_path, tampered).expect("tampered report written");

    let check = run(&[
        "check",
        "--report",
        tampered_path.to_str().expect("utf-8 path"),
    ]);
    assert_eq!(check.status.code(), Some(1));
    assert!(
        stderr(&check).contains("gate_eligible"),
        "stderr: {}",
        stderr(&check)
    );

    let check_json = run(&[
        "check",
        "--report",
        tampered_path.to_str().expect("utf-8 path"),
        "--json",
    ]);
    assert_eq!(check_json.status.code(), Some(1));
    let verdict: serde_json::Value =
        serde_json::from_str(&stdout(&check_json)).expect("check --json emits JSON");
    assert_eq!(verdict["valid"], false);
    assert!(
        verdict["issues"]
            .as_array()
            .expect("issues is an array")
            .iter()
            .any(|issue| issue
                .as_str()
                .is_some_and(|text| text.contains("gate_eligible")))
    );

    // Count tampering is detected too.
    let count_tampered = original.replace("\"accepted\": 16", "\"accepted\": 17");
    let count_path = Path::new(&temp.path).join("count-tampered.json");
    fs::write(&count_path, count_tampered).expect("count-tampered report written");
    let check_count = run(&[
        "check",
        "--report",
        count_path.to_str().expect("utf-8 path"),
    ]);
    assert_eq!(check_count.status.code(), Some(1));
}

#[test]
fn check_reports_invalid_json_and_exits_one() {
    let temp = TempDir::new("bad-json");
    let bad = temp.path.join("report.json");
    fs::write(&bad, "{ not a report").expect("bad report written");
    let check = run(&["check", "--dir", temp.path.to_str().expect("utf-8 path")]);
    assert_eq!(check.status.code(), Some(1));
    assert!(stderr(&check).contains("invalid"));
}
