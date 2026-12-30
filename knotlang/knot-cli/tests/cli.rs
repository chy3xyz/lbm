//! End-to-end CLI conformance for the six ARCH-003 §10.3 commands.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn fixture() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/knot/hello.knot")
        .canonicalize()
        .expect("fixture exists")
        .to_string_lossy()
        .into_owned()
}

fn run_with_code(args: &[&str]) -> (i32, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_knot"))
        .args(args)
        .output()
        .expect("invoke knot CLI");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn run(args: &[&str]) -> (bool, String, String) {
    let (code, stdout, stderr) = run_with_code(args);
    (code == 0, stdout, stderr)
}

fn temp_file(tag: &str, contents: &[u8]) -> PathBuf {
    let path = std::env::temp_dir().join(format!("knot-cli-{tag}-{}", std::process::id()));
    fs::write(&path, contents).expect("write temp fixture");
    path
}

fn missing_file() -> String {
    std::env::temp_dir()
        .join(format!("knot-cli-does-not-exist-{}", std::process::id()))
        .to_string_lossy()
        .into_owned()
}

fn invalid_source() -> PathBuf {
    let source = fs::read_to_string(fixture())
        .expect("fixture source")
        .replace("    mapping \"scalar projection\";\n", "");
    temp_file("invalid-source.knot", source.as_bytes())
}

fn malformed_binary() -> PathBuf {
    temp_file("malformed-binary.lbm", b"LBM0\xff\xff\xff\xff")
}

/// Every `ok:false` JSON response must be a single envelope with exit code 1.
fn assert_failure_envelope(args: &[&str], command: &str) -> serde_json::Value {
    let (code, stdout, stderr) = run_with_code(args);
    assert_eq!(
        code, 1,
        "expected exit code 1 for `{:?}`, stderr: {stderr}",
        args
    );
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON envelope");
    assert_eq!(json["ok"], false, "args: {:?}", args);
    assert_eq!(json["command"], command, "args: {:?}", args);
    assert!(json["error"].is_string(), "args: {:?}", args);
    assert!(json["diagnostics"].is_array(), "args: {:?}", args);
    json
}

#[test]
fn all_six_commands_work() {
    let src = fixture();
    let unique = std::process::id();
    let out = std::env::temp_dir().join(format!("knot-cli-conformance-{unique}.lbm"));
    let bin = out.to_string_lossy().into_owned();

    for args in [
        vec!["check", &src, "--json"],
        vec!["build", &src, "--out", &bin, "--json"],
        vec!["explain", &src, "--json"],
        vec!["inspect", &src, "--json"],
        vec!["verify", &bin, "--json"],
        vec!["run", &bin, "--json"],
    ] {
        let (ok, stdout, stderr) = run(&args);
        assert!(ok, "knot {} failed: {stderr}", args.join(" "));
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        assert_eq!(
            json["ok"],
            true,
            "knot {} returned ok=false",
            args.join(" ")
        );
    }

    let (_, stdout, _) = run(&["run", &bin, "--json"]);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(json["outputs"][0], "U64(2097152)");
    assert_eq!(json["status"], "Returned");

    let _ = fs::remove_file(&out);
}

#[test]
fn explain_without_file_prints_stable_catalog() {
    let (ok, stdout, _) = run(&["explain", "--json"]);
    assert!(ok);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(json["catalog"].as_array().expect("catalog array").len(), 14);
}

#[test]
fn build_is_deterministic() {
    let src = fixture();
    let unique = std::process::id();
    let first = std::env::temp_dir().join(format!("knot-det-first-{unique}.lbm"));
    let second = std::env::temp_dir().join(format!("knot-det-second-{unique}.lbm"));
    let (ok, stdout, _) = run(&["build", &src, "--out", &first.to_string_lossy(), "--json"]);
    assert!(ok);
    let first_json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    let (ok, stdout, _) = run(&["build", &src, "--out", &second.to_string_lossy(), "--json"]);
    assert!(ok);
    let second_json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(first_json["binary_hash"], second_json["binary_hash"]);
    assert_eq!(
        fs::read(&first).expect("first binary"),
        fs::read(&second).expect("second binary")
    );
    let _ = fs::remove_file(&first);
    let _ = fs::remove_file(&second);
}

#[test]
fn check_failure_returns_json_envelope_and_exit_one() {
    let missing = missing_file();
    assert_failure_envelope(&["check", &missing, "--json"], "check");

    let invalid = invalid_source();
    let path = invalid.to_string_lossy().into_owned();
    let json = assert_failure_envelope(&["check", &path, "--json"], "check");
    assert!(
        json["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .any(|d| d["code"] == "K701" || d["code"] == "K704"),
        "expected harmony diagnostic: {json}"
    );
}

#[test]
fn build_failure_returns_json_envelope_and_exit_one() {
    let invalid = invalid_source();
    let path = invalid.to_string_lossy().into_owned();
    assert_failure_envelope(&["build", &path, "--json"], "build");
    assert_failure_envelope(&["build", &missing_file(), "--json"], "build");
}

#[test]
fn explain_failure_returns_json_envelope_and_exit_one() {
    assert_failure_envelope(&["explain", &missing_file(), "--json"], "explain");
    let invalid = invalid_source();
    let path = invalid.to_string_lossy().into_owned();
    assert_failure_envelope(&["explain", &path, "--json"], "explain");
}

#[test]
fn inspect_failure_returns_json_envelope_and_exit_one() {
    assert_failure_envelope(&["inspect", &missing_file(), "--json"], "inspect");
    let malformed = malformed_binary();
    assert_failure_envelope(
        &["inspect", &malformed.to_string_lossy(), "--json"],
        "inspect",
    );
    let invalid = invalid_source();
    assert_failure_envelope(
        &["inspect", &invalid.to_string_lossy(), "--json"],
        "inspect",
    );
}

#[test]
fn verify_failure_returns_structured_json_envelope_and_exit_one() {
    let malformed = malformed_binary();
    let json = assert_failure_envelope(
        &["verify", &malformed.to_string_lossy(), "--json"],
        "verify",
    );
    let diagnostics = json["diagnostics"].as_array().expect("diagnostics");
    assert!(!diagnostics.is_empty(), "expected verifier diagnostics");
    assert!(
        diagnostics
            .iter()
            .all(|d| d.is_object() && d["message"].is_string()),
        "verifier diagnostics must be structured objects, not bare strings: {json}"
    );

    let invalid = invalid_source();
    assert_failure_envelope(&["verify", &invalid.to_string_lossy(), "--json"], "verify");
}

#[test]
fn run_failure_returns_json_envelope_and_exit_one() {
    let malformed = malformed_binary();
    assert_failure_envelope(&["run", &malformed.to_string_lossy(), "--json"], "run");
    assert_failure_envelope(
        &["run", &fixture(), "--input", "not-a-number", "--json"],
        "run",
    );
}

#[test]
fn unknown_flag_and_extra_positional_are_rejected() {
    let src = fixture();
    let missing = missing_file();
    for (command, args) in [
        ("check", vec!["check", &src, "--unknown-flag", "--json"]),
        (
            "build",
            vec!["build", &src, "--out", &missing, "--bogus", "--json"],
        ),
        ("explain", vec!["explain", &src, "--unknown-flag", "--json"]),
        ("inspect", vec!["inspect", &src, "--unknown-flag", "--json"]),
        ("verify", vec!["verify", &src, "--unknown-flag", "--json"]),
        ("run", vec!["run", &src, "--unknown-flag", "--json"]),
        ("check", vec!["check", &src, &src, "--json"]),
        ("explain", vec!["explain", &src, &src, "--json"]),
    ] {
        assert_failure_envelope(&args, command);
    }
}

#[test]
fn input_count_limit_is_enforced() {
    let src = fixture();
    let unique = std::process::id();
    let out = std::env::temp_dir().join(format!("knot-cli-input-limit-{unique}.lbm"));
    let bin = out.to_string_lossy().into_owned();
    assert!(run(&["build", &src, "--out", &bin, "--json"]).0);

    let too_many = (0..65)
        .map(|value| value.to_string())
        .collect::<Vec<_>>()
        .join(",");
    assert_failure_envelope(&["run", &bin, "--input", &too_many, "--json"], "run");
    let _ = fs::remove_file(&out);
}

#[test]
fn inspect_reports_real_material_count() {
    let (ok, stdout, _) = run(&["inspect", &fixture(), "--json"]);
    assert!(ok);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(json["materials"], 1);
}

#[test]
fn diagnostic_json_includes_related_locations() {
    let source = fs::read_to_string(fixture())
        .expect("fixture source")
        .replace(
            "symbol CountView {",
            "material Counter {\n    property value: u64;\n    state Ready;\n    effect PURE;\n}\n\nsymbol CountView {",
        );
    let path = temp_file("duplicate-material.knot", source.as_bytes());
    let json = assert_failure_envelope(&["check", &path.to_string_lossy(), "--json"], "check");
    assert!(
        json["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .any(|d| d["code"] == "K201" && !d["related"].as_array().expect("related").is_empty()),
        "expected a K201 diagnostic with related locations: {json}"
    );
}
