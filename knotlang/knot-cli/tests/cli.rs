//! End-to-end CLI conformance for the six ARCH-003 §10.3 commands.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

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
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let path =
        std::env::temp_dir().join(format!("knot-cli-{tag}-{}-{sequence}", std::process::id()));
    fs::write(&path, contents).expect("write temp fixture");
    path
}

fn fixture_source() -> String {
    // Git may check out fixtures with CRLF on Windows; normalize to LF so
    // exact-source negative tests are platform independent.
    fs::read_to_string(fixture())
        .expect("fixture source")
        .replace("\r\n", "\n")
}

fn missing_file() -> String {
    std::env::temp_dir()
        .join(format!("knot-cli-does-not-exist-{}", std::process::id()))
        .to_string_lossy()
        .into_owned()
}

fn invalid_source() -> PathBuf {
    let source = fixture_source().replace("    mapping \"scalar projection\";\n", "");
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

/// In `compile`, K901 is defense-in-depth only (tests/suite/tests/knotlang.rs:420-423),
/// but on the CLI path it is reachable whenever an LBM0 binary fails parsing or
/// canonicalization before independent verification (`knot-cli/src/main.rs:295-328`).
#[test]
fn verify_malformed_lbm0_reports_reachable_k901() {
    let malformed = malformed_binary();
    let json = assert_failure_envelope(
        &["verify", &malformed.to_string_lossy(), "--json"],
        "verify",
    );
    let diagnostics = json["diagnostics"].as_array().expect("diagnostics");
    assert!(
        diagnostics.iter().any(|d| d["code"] == "K901"),
        "expected structured K901 for malformed LBM0 binary: {json}"
    );
    assert!(
        diagnostics.iter().all(|d| {
            d.is_object()
                && d["severity"] == "error"
                && d["category"] == "encoding"
                && d["message"].as_str().is_some_and(|m| !m.is_empty())
        }),
        "K901 must be a structured diagnostic: {json}"
    );

    // Truncating a real binary's sections must also fail closed with either
    // K901 (parse/canonicalization) or explicit independent verification failure.
    let out = std::env::temp_dir().join(format!("knot-cli-truncated-{}.lbm", std::process::id()));
    let bin = out.to_string_lossy().into_owned();
    assert!(run(&["build", &fixture(), "--out", &bin, "--json"]).0);
    let bytes = fs::read(&out).expect("built binary");
    let truncated = temp_file("truncated-section.lbm", &bytes[..bytes.len() / 2]);
    let json = assert_failure_envelope(
        &["verify", &truncated.to_string_lossy(), "--json"],
        "verify",
    );
    let diagnostics = json["diagnostics"].as_array().expect("diagnostics");
    assert!(
        diagnostics
            .iter()
            .any(|d| d["code"] == "K901" || d["code"] == "K1001"),
        "expected K901 or structured verification failure for truncated section: {json}"
    );
    let _ = fs::remove_file(&out);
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
fn host_grant_option_is_accepted_and_bounded() {
    let src = fixture();
    let out = std::env::temp_dir().join(format!("knot-cli-grant-{}.lbm", std::process::id()));
    let bin = out.to_string_lossy().into_owned();
    let (ok, stdout, stderr) = run(&[
        "build",
        &src,
        "--grant",
        "FILE_READ:rev-1:8,OUTPUT_EMIT",
        "--grant",
        "NET_CONNECT::0",
        "--out",
        &bin,
        "--json",
    ]);
    assert!(ok, "build with host grants failed: {stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(json["ok"], true);
    assert_eq!(json["verified"], true);
    assert!(run(&["check", &src, "--grant", "FILE_READ", "--json"]).0);
    assert!(run(&["verify", &bin, "--grant", "FILE_READ", "--json"]).0);

    for bad in [
        ":bad",
        "FILE_READ:rev:not-a-number",
        "FILE_READ:rev:1:extra",
    ] {
        assert_failure_envelope(&["check", &src, "--grant", bad, "--json"], "check");
    }
    let too_many = (0..65)
        .map(|i| format!("OP{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_failure_envelope(&["check", &src, "--grant", &too_many, "--json"], "check");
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
    let source = fixture_source().replace(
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

#[test]
fn version_flags_print_stable_version_and_json() {
    let expected = "knot 0.3.0 (KnotLang 0.1, KSIR 0.1, LBM 0.1)";
    for flag in ["--version", "-V"] {
        let (ok, stdout, stderr) = run(&[flag]);
        assert!(ok, "knot {flag} failed: {stderr}");
        assert_eq!(stdout.trim(), expected);
    }

    let (ok, stdout, _) = run(&["--version", "--json"]);
    assert!(ok);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(json["ok"], true);
    assert_eq!(json["compiler_version"], "0.3.0");
    assert_eq!(json["language_version"], "0.1");
    assert_eq!(json["ksir_version"], "0.1");
    assert_eq!(json["lbm_version"], "0.1");
    assert_eq!(json["version"], expected);
}

#[test]
fn explain_catalog_includes_descriptions() {
    let (ok, stdout, _) = run(&["explain", "--json"]);
    assert!(ok);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(json["compiler_version"], "0.3.0");
    let catalog = json["catalog"].as_array().expect("catalog array");
    assert_eq!(catalog.len(), 14);
    for entry in catalog {
        assert!(entry["code"].is_string(), "missing code: {entry}");
        assert!(
            entry["description"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "missing description: {entry}"
        );
    }
    assert_eq!(catalog[0]["code"], "K001");
    assert_eq!(catalog[13]["code"], "K1001");

    let (ok, stdout, _) = run(&["explain"]);
    assert!(ok);
    assert!(stdout.contains("K001"));
    assert!(stdout.contains("K1001"));
    assert!(stdout.contains("lexer"));
}

#[test]
fn explain_with_file_reports_code_explanations() {
    let (ok, stdout, _) = run(&["explain", &fixture(), "--json"]);
    assert!(ok);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(json["compiler_version"], "0.3.0");
    assert!(
        json["explanations"].is_array(),
        "missing explanations: {json}"
    );

    let invalid = invalid_source();
    let json = assert_failure_envelope(
        &["explain", &invalid.to_string_lossy(), "--json"],
        "explain",
    );
    let explanations = json["explanations"].as_array().expect("explanations");
    assert!(!explanations.is_empty(), "missing explanations: {json}");
    assert!(
        explanations.iter().all(|e| e["description"]
            .as_str()
            .is_some_and(|s| !s.trim().is_empty())),
        "empty explanation: {json}"
    );
    assert!(
        json["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .all(|d| d["description"].is_string()),
        "diagnostics must carry code descriptions: {json}"
    );
}

#[test]
fn verify_rejects_source_input() {
    let source = fixture();
    let json = assert_failure_envelope(&["verify", &source, "--json"], "verify");
    assert!(
        json["error"]
            .as_str()
            .is_some_and(|s| s.contains("not") && s.contains("LBM0")),
        "expected explicit LBM Binary requirement: {json}"
    );
    let (code, _, stderr) = run_with_code(&["verify", &source]);
    assert_eq!(code, 1, "expected exit code 1, stderr: {stderr}");

    let non_binary = temp_file("not-lbm.bin", b"KNOT source text\n");
    let json = assert_failure_envelope(
        &["verify", &non_binary.to_string_lossy(), "--json"],
        "verify",
    );
    assert!(
        json["error"].as_str().is_some_and(|s| s.contains("LBM0")),
        "expected explicit LBM0 requirement: {json}"
    );
}

#[test]
fn successful_json_responses_include_compiler_version() {
    let src = fixture();
    let out = std::env::temp_dir().join(format!("knot-cli-version-{}.lbm", std::process::id()));
    let bin = out.to_string_lossy().into_owned();
    for args in [
        vec!["check", &src, "--json"],
        vec!["build", &src, "--out", &bin, "--json"],
        vec!["explain", &src, "--json"],
        vec!["inspect", &src, "--json"],
        vec!["inspect", &bin, "--json"],
        vec!["verify", &bin, "--json"],
        vec!["run", &bin, "--json"],
    ] {
        let (ok, stdout, stderr) = run(&args);
        assert!(ok, "knot {} failed: {stderr}", args.join(" "));
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
        assert_eq!(
            json["compiler_version"],
            "0.3.0",
            "missing compiler_version in `{}`: {json}",
            args.join(" ")
        );
    }
    let _ = fs::remove_file(&out);
}

#[test]
fn run_reports_structured_execution_evidence() {
    let src = fixture();
    let out = temp_file("run-evidence", b"");
    let bin = out.to_string_lossy().into_owned();
    let (ok, build_out, stderr) = run(&["build", &src, "--out", &bin, "--json"]);
    assert!(ok, "build failed: {stderr}");
    let build: serde_json::Value = serde_json::from_str(&build_out).expect("valid build JSON");

    let (ok, stdout, stderr) = run(&["run", &bin, "--json"]);
    assert!(ok, "run failed: {stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid run JSON");
    let evidence = &json["evidence"];
    assert_eq!(evidence["module_hash"], build["binary_hash"]);
    assert_eq!(evidence["status"], "RETURNED");
    assert_eq!(evidence["outputs_count"], 1);
    assert_eq!(evidence["fuel_consumed"], json["fuel_consumed"]);
    assert_eq!(evidence["memory_peak"], json["memory_peak"]);
    assert!(
        evidence["verifier_version"]
            .as_str()
            .is_some_and(|version| !version.is_empty())
    );
    for field in ["module_hash", "policy_hash", "outputs_digest"] {
        assert_eq!(
            evidence[field].as_str().expect("hex digest").len(),
            64,
            "invalid {field}: {evidence}"
        );
    }
    assert_eq!(json["evidence_digest"].as_str().expect("digest").len(), 64);

    let (ok, text, stderr) = run(&["run", &bin]);
    assert!(ok, "plain run failed: {stderr}");
    for label in [
        "evidence_digest:",
        "module_hash:",
        "policy_hash:",
        "outputs_digest:",
    ] {
        assert!(text.contains(label), "missing {label} in: {text}");
    }
    let _ = fs::remove_file(&out);
}
