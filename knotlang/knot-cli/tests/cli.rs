//! End-to-end CLI conformance for the ARCH-003 §10.3 commands and `fmt`.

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

fn fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/knot")
        .join(name)
        .canonicalize()
        .expect("fixture directory exists")
}

/// Stage A fixtures live outside `tests/fixtures/knot/` so the frozen 0.1
/// golden-vector catalogue never picks them up.
fn stage_a_fixture_dir(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/knot-sc")
        .join(name)
        .canonicalize()
        .expect("stage A fixture directory exists")
}

fn multi_fixture(name: &str) -> String {
    fixture_dir("multi")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn error_fixture(name: &str) -> String {
    fixture_dir("errors")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

fn diagnostic_codes(json: &serde_json::Value) -> Vec<&str> {
    json["diagnostics"]
        .as_array()
        .expect("diagnostics array")
        .iter()
        .map(|d| d["code"].as_str().expect("diagnostic code"))
        .collect()
}

#[test]
fn multi_module_check_build_inspect_and_run_link_all_files() {
    let main = multi_fixture("main.knot");
    let out = temp_file("multi-module.lbm", b"");
    let bin = out.to_string_lossy().into_owned();

    let (ok, stdout, stderr) = run(&["check", &main, "--json"]);
    assert!(ok, "check failed: {stderr}");
    let check: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(check["ok"], true);
    assert_eq!(
        check["modules"],
        serde_json::json!(["base", "helper", "knot.example.multi.main"])
    );

    let (ok, stdout, stderr) = run(&["build", &main, "--out", &bin, "--json"]);
    assert!(ok, "build failed: {stderr}");
    let build: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(build["ok"], true);
    assert_eq!(build["verified"], true);
    assert_eq!(build["harmony_passed"], true);

    let (ok, stdout, stderr) = run(&["inspect", &main, "--json"]);
    assert!(ok, "inspect source failed: {stderr}");
    let inspect_src: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(inspect_src["materials"], 1);
    assert_eq!(inspect_src["ksir_hash"], build["ksir_hash"]);
    assert_eq!(inspect_src["binary_hash"], build["binary_hash"]);

    let (ok, stdout, stderr) = run(&["inspect", &bin, "--json"]);
    assert!(ok, "inspect binary failed: {stderr}");
    let inspect_bin: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(inspect_bin["module_hash"], build["binary_hash"]);

    // Cross-module function calls: base_number() = 1024, double() = 2048,
    // main() returns 2048 + 1024 = 3072.
    let (ok, stdout, stderr) = run(&["run", &main, "--json"]);
    assert!(ok, "run source failed: {stderr}");
    let run_src: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(run_src["outputs"][0], "U64(3072)");
    assert_eq!(run_src["evidence"]["module_hash"], build["binary_hash"]);

    let (ok, stdout, stderr) = run(&["run", &bin, "--json"]);
    assert!(ok, "run binary failed: {stderr}");
    let run_bin: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(run_bin["outputs"][0], "U64(3072)");

    let _ = fs::remove_file(&out);
}

#[test]
fn module_path_is_repeatable_and_rejects_missing_value() {
    let dir = fixture_dir("multi");
    let dir_str = dir.to_string_lossy().into_owned();
    let entry = temp_file(
        "external-entry.knot",
        b"module \"external.entry\";\nimport \"helper\";\neffect PURE;\nfn main() -> u64 { return double(base_number()); }\n",
    );
    let entry_str = entry.to_string_lossy().into_owned();
    let out = temp_file("external-module-path.lbm", b"");
    let bin = out.to_string_lossy().into_owned();

    let (ok, stdout, stderr) = run(&[
        "build",
        &entry_str,
        "--module-path",
        &dir_str,
        "--module-path",
        &dir_str,
        "--out",
        &bin,
        "--json",
    ]);
    assert!(ok, "build with --module-path failed: {stderr}");
    let build: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(build["ok"], true);

    let (ok, stdout, stderr) = run(&["run", &bin, "--json"]);
    assert!(ok, "run failed: {stderr}");
    let executed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(executed["outputs"][0], "U64(2048)");

    assert_failure_envelope(&["check", &entry_str, "--module-path", "--json"], "check");
    let (ok, stdout, stderr) = run(&["run", &entry_str, "--module-path", &dir_str, "--json"]);
    assert!(ok, "run source with --module-path failed: {stderr}");
    let executed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(executed["outputs"][0], "U64(2048)");
    let _ = fs::remove_file(&entry);
    let _ = fs::remove_file(&out);
}

#[test]
fn missing_import_reports_k201_with_exact_location() {
    let path = error_fixture("missing_import.knot");
    let json = assert_failure_envelope(&["check", &path, "--json"], "check");
    assert!(diagnostic_codes(&json).contains(&"K201"), "{json}");
    let diagnostic = &json["diagnostics"][0];
    assert_eq!(diagnostic["location"], "missing_import.knot:2:8");
    assert!(
        diagnostic["message"]
            .as_str()
            .is_some_and(|m| m.contains("unknown module `no_such_module`")),
        "{json}"
    );
    assert_failure_envelope(&["build", &path, "--json"], "build");
}

#[test]
fn circular_import_reports_k201() {
    let path = error_fixture("cycle_a.knot");
    let json = assert_failure_envelope(&["check", &path, "--json"], "check");
    assert!(diagnostic_codes(&json).contains(&"K201"), "{json}");
    assert!(
        json["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .any(|d| d["message"]
                .as_str()
                .is_some_and(|m| m.contains("circular import"))),
        "{json}"
    );
    assert_failure_envelope(&["build", &path, "--json"], "build");
}

#[test]
fn path_traversal_imports_fail_closed() {
    let path = error_fixture("traversal.knot");
    let json = assert_failure_envelope(&["check", &path, "--json"], "check");
    let codes = diagnostic_codes(&json);
    assert_eq!(
        codes.len(),
        5,
        "every invalid import must be rejected: {json}"
    );
    assert!(codes.iter().all(|code| *code == "K201"), "{json}");
    assert!(
        json["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .all(|d| d["message"].as_str().is_some_and(|m| {
                m.contains("invalid import") || m.contains("unknown module `helper.txt`")
            })),
        "{json}"
    );
    assert_eq!(json["diagnostics"][0]["location"], "traversal.knot:2:8");
}

#[test]
fn module_name_mismatch_reports_k201_with_related_location() {
    let path = error_fixture("name_mismatch.knot");
    let json = assert_failure_envelope(&["check", &path, "--json"], "check");
    assert!(diagnostic_codes(&json).contains(&"K201"), "{json}");
    let diagnostic = &json["diagnostics"][0];
    assert_eq!(diagnostic["location"], "name_mismatch.knot:2:8");
    assert!(
        diagnostic["message"]
            .as_str()
            .is_some_and(|m| m.contains("module name mismatch")),
        "{json}"
    );
    assert_eq!(diagnostic["related"][0]["location"], "wrong_name.knot:1:8");
}

#[test]
fn duplicate_declaration_across_modules_reports_k201() {
    for fixture in ["duplicate_main.knot", "duplicate_module_name.knot"] {
        let path = error_fixture(fixture);
        let json = assert_failure_envelope(&["check", &path, "--json"], "check");
        assert!(diagnostic_codes(&json).contains(&"K201"), "{json}");
        assert!(
            json["diagnostics"]
                .as_array()
                .expect("diagnostics")
                .iter()
                .any(|d| d["location"]
                    .as_str()
                    .is_some_and(|loc| loc.contains(".knot:"))),
            "diagnostic must name a real file: {json}"
        );
    }
}

#[test]
fn multi_module_rebuild_is_deterministic_and_dependency_change_changes_hashes() {
    let dir = temp_file("multi-det-dir", b"")
        .parent()
        .expect("parent")
        .to_path_buf();
    let work = dir.join(format!("knot-multi-det-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).expect("create work dir");
    for name in ["base.knot", "helper.knot", "main.knot"] {
        let content = fs::read_to_string(fixture_dir("multi").join(name)).expect("fixture");
        fs::write(work.join(name), content).expect("copy fixture");
    }
    let main = work.join("main.knot").to_string_lossy().into_owned();
    let out = work.join("out.lbm");
    let bin = out.to_string_lossy().into_owned();

    let (ok, first, stderr) = run(&["build", &main, "--out", &bin, "--json"]);
    assert!(ok, "first build failed: {stderr}");
    let first: serde_json::Value = serde_json::from_str(&first).expect("valid JSON");
    let first_bytes = fs::read(&out).expect("first binary");
    let (ok, second, stderr) = run(&["build", &main, "--out", &bin, "--json"]);
    assert!(ok, "second build failed: {stderr}");
    let second: serde_json::Value = serde_json::from_str(&second).expect("valid JSON");
    assert_eq!(first["binary_hash"], second["binary_hash"]);
    assert_eq!(first["source_hash"], second["source_hash"]);
    assert_eq!(first["ksir_hash"], second["ksir_hash"]);
    assert_eq!(first_bytes, fs::read(&out).expect("second binary"));

    let helper = work.join("helper.knot");
    let updated = fs::read_to_string(&helper)
        .expect("helper")
        .replace("return x * 2;", "return x * 3;");
    assert_ne!(
        updated,
        fs::read_to_string(&helper).expect("helper original")
    );
    fs::write(&helper, updated).expect("update dependency");
    let (ok, third, stderr) = run(&["build", &main, "--out", &bin, "--json"]);
    assert!(ok, "third build failed: {stderr}");
    let third: serde_json::Value = serde_json::from_str(&third).expect("valid JSON");
    assert_ne!(first["source_hash"], third["source_hash"]);
    assert_ne!(first["ksir_hash"], third["ksir_hash"]);
    assert_ne!(first["binary_hash"], third["binary_hash"]);

    let (ok, stdout, stderr) = run(&["run", &bin, "--json"]);
    assert!(ok, "run failed: {stderr}");
    let executed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(executed["outputs"][0], "U64(4096)");

    let _ = fs::remove_dir_all(&work);
}

/// Stage A end-to-end program exercising struct, enum, tuple, array, Option
/// and Result through the full KSIR → ScModule → LBM02SC → verifier → runtime
/// pipeline. Evaluates to `3 + 4 + 20 + 7 + 0 + 0 = 34`.
fn stage_a_source() -> &'static str {
    r#"module "knot.stage_a.demo";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;

material Counter { property value: u64; state Ready; effect PURE; }
symbol CountView { representation Scalar; source Counter; }
meaning Compute { intent "compute deterministic result"; scope Counter; priority 1; authority Declared; evidence PURE; condition "pure state"; }
harmony material_symbol Counter -> CountView { mapping "scalar projection"; }
harmony symbol_meaning CountView -> Compute { condition "declared intent"; }
harmony material_meaning Counter -> Compute { condition "pure state"; }

type Point { property x: u64; property y: u64; }
type Shape { Circle(u64); Rect; }

fn main() -> u64 {
    let p: Point = Point { x: 3, y: 4 };
    let s: Shape = Shape::Circle(7);
    let a: [u64; 2] = [10, 20];
    let t: (u64, bool) = (1, true);
    let o: Option<u64> = Option::Some(0);
    let r: Result<u64, unit> = Result::Ok(0);
    let v: u64 = p.x + p.y + a[1] + payload_of(s, Shape::Circle) + payload_of(o, Option::Some) + payload_of(r, Result::Ok);
    return v;
}
"#
}

#[test]
fn stage_a_check_build_inspect_verify_run_end_to_end() {
    let source = temp_file("stage-a.knot", stage_a_source().as_bytes());
    let binary = temp_file("stage-a.lbm02sc", b"");
    let src = source.to_string_lossy().into_owned();
    let bin = binary.to_string_lossy().into_owned();

    let (ok, stdout, stderr) = run(&["check", "--target", "lbm02-sc", "--json", &src]);
    assert!(ok, "stage A check failed: {stdout} {stderr}");
    let checked: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(checked["ok"], true);
    assert_eq!(checked["abi_version"], 2);
    assert_eq!(checked["ksir_summary"]["target_abi"], 2);
    assert_eq!(checked["harmony_summary"]["passed"], true);
    assert!(checked["module_hash"].is_string());
    assert!(checked["semantic_contract_hash"].is_string());

    let (ok, stdout, stderr) = run(&[
        "build", "--target", "lbm02-sc", "--json", "--out", &bin, &src,
    ]);
    assert!(ok, "stage A build failed: {stdout} {stderr}");
    let built: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(built["abi_version"], 2);
    assert_eq!(built["verified"], true);
    assert_eq!(built["module_hash"], checked["module_hash"]);
    assert_eq!(
        built["semantic_contract_hash"],
        checked["semantic_contract_hash"]
    );
    assert_eq!(built["binary_hash"], checked["module_hash"]);
    let bytes = fs::read(&binary).expect("LBM02SC binary");
    assert!(bytes.starts_with(b"LBM02SC\0"));

    let (ok, stdout, stderr) = run(&["inspect", "--target", "lbm02-sc", "--json", &bin]);
    assert!(ok, "stage A inspect (binary) failed: {stdout} {stderr}");
    let inspected: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(inspected["abi_version"], 2);
    assert_eq!(inspected["module_hash"], built["module_hash"]);
    assert_eq!(
        inspected["semantic_contract_hash"],
        built["semantic_contract_hash"]
    );
    assert_eq!(inspected["functions"][0]["name"], "main");

    let (ok, stdout, stderr) = run(&["inspect", "--target", "lbm02-sc", "--json", &src]);
    assert!(ok, "stage A inspect (source) failed: {stdout} {stderr}");
    let source_inspected: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(source_inspected["abi_version"], 2);
    assert_eq!(source_inspected["module_hash"], built["module_hash"]);

    let (ok, stdout, stderr) = run(&["verify", "--target", "lbm02-sc", "--json", &bin]);
    assert!(ok, "stage A verify failed: {stdout} {stderr}");
    let verified: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(verified["ok"], true);
    assert_eq!(verified["abi_version"], 2);
    assert_eq!(verified["module_hash"], built["module_hash"]);
    assert_eq!(
        verified["semantic_contract_hash"],
        built["semantic_contract_hash"]
    );
    assert_eq!(verified["verifier_version"], "0.2.0");

    let (ok, stdout, stderr) = run(&["run", "--target", "lbm02-sc", "--json", &bin]);
    assert!(ok, "stage A run (binary) failed: {stdout} {stderr}");
    let executed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(executed["ok"], true);
    assert_eq!(executed["abi_version"], 2);
    assert_eq!(executed["outputs"], serde_json::json!([34]));
    assert_eq!(executed["evidence"]["abi_version"], 2);
    assert_eq!(executed["evidence"]["status"], "RETURNED");
    assert_eq!(executed["evidence"]["module_hash"], built["module_hash"]);
    assert_eq!(
        executed["evidence"]["semantic_contract_hash"],
        built["semantic_contract_hash"]
    );
    assert!(executed["evidence"]["policy_hash"].is_string());
    assert!(executed["evidence"]["outputs_digest"].is_string());
    assert!(executed["evidence_digest"].is_string());
    assert_eq!(executed["evidence"]["outputs_count"], 1);

    let (ok, stdout, stderr) = run(&["run", "--target", "lbm02-sc", "--json", &src]);
    assert!(ok, "stage A run (source) failed: {stdout} {stderr}");
    let from_source: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(from_source["outputs"], serde_json::json!([34]));
    assert_eq!(from_source["evidence_digest"], executed["evidence_digest"]);

    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&binary);
}

#[test]
fn stage_a_source_rejected_by_lbm01_target_with_adr034() {
    let source = temp_file("stage-a-reject.knot", stage_a_source().as_bytes());
    let src = source.to_string_lossy().into_owned();
    let failure = assert_failure_envelope(&["build", "--json", &src], "build");
    let messages: Vec<&str> = failure["diagnostics"]
        .as_array()
        .expect("diagnostics array")
        .iter()
        .map(|d| d["message"].as_str().unwrap_or(""))
        .collect();
    assert!(
        messages
            .iter()
            .any(|m| m.contains("K301") || m.contains("ADR-034"))
            && failure["error"].as_str().unwrap_or("").contains("ADR-034"),
        "expected ADR-034 K301 rejection, got {failure}"
    );
    assert!(
        failure.to_string().contains("--target lbm02-sc"),
        "expected --target lbm02-sc hint, got {failure}"
    );
    let _ = fs::remove_file(&source);
}

#[test]
fn cross_abi_binaries_are_rejected_by_magic_dispatch() {
    let source = temp_file("stage-a-magic.knot", stage_a_source().as_bytes());
    let sc_bin = temp_file("stage-a-magic.lbm02sc", b"");
    let src = source.to_string_lossy().into_owned();
    let sc = sc_bin.to_string_lossy().into_owned();
    let (ok, _, stderr) = run(&["build", "--target", "lbm02-sc", &src, "--out", &sc]);
    assert!(ok, "build SC failed: {stderr}");

    let legacy_src = fixture();
    let legacy_bin = temp_file("stage-a-magic.lbm", b"");
    let legacy = legacy_bin.to_string_lossy().into_owned();
    let (ok, _, stderr) = run(&["build", &legacy_src, "--out", &legacy]);
    assert!(ok, "build LBM0 failed: {stderr}");

    let failure =
        assert_failure_envelope(&["verify", "--target", "lbm01", "--json", &sc], "verify");
    assert!(
        failure["error"]
            .as_str()
            .unwrap_or("")
            .contains("unsupported-format"),
        "expected unsupported-format for LBM02SC under ABI 1 verifier: {failure}"
    );

    let failure = assert_failure_envelope(
        &["verify", "--target", "lbm02-sc", "--json", &legacy],
        "verify",
    );
    assert!(
        failure["error"]
            .as_str()
            .unwrap_or("")
            .contains("unsupported-format"),
        "expected unsupported-format for LBM0 under ABI 2 verifier: {failure}"
    );

    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&sc_bin);
    let _ = fs::remove_file(&legacy_bin);
}

#[test]
fn stage_a_multi_module_links_cross_module_struct_types_deterministically() {
    let dir = temp_file("multi-sc-dir", b"")
        .parent()
        .expect("parent")
        .to_path_buf();
    let work = dir.join(format!("knot-multi-sc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).expect("create work dir");
    for name in ["base.knot", "helper.knot", "main.knot"] {
        let content =
            fs::read_to_string(stage_a_fixture_dir("multi-sc").join(name)).expect("fixture");
        fs::write(work.join(name), content).expect("copy fixture");
    }
    let main = work.join("main.knot").to_string_lossy().into_owned();
    let out = work.join("out.lbm02sc");
    let bin = out.to_string_lossy().into_owned();

    let (ok, first, stderr) = run(&[
        "build", "--target", "lbm02-sc", "--json", "--out", &bin, &main,
    ]);
    assert!(ok, "stage A multi-module build failed: {stderr}");
    let first: serde_json::Value = serde_json::from_str(&first).expect("valid JSON");
    assert_eq!(first["abi_version"], 2);
    assert_eq!(first["verified"], true);
    let first_bytes = fs::read(&out).expect("first binary");

    let (ok, second, stderr) = run(&[
        "build", "--target", "lbm02-sc", "--json", "--out", &bin, &main,
    ]);
    assert!(ok, "second stage A multi-module build failed: {stderr}");
    let second: serde_json::Value = serde_json::from_str(&second).expect("valid JSON");
    assert_eq!(first["binary_hash"], second["binary_hash"]);
    assert_eq!(first["source_hash"], second["source_hash"]);
    assert_eq!(first["ksir_hash"], second["ksir_hash"]);
    assert_eq!(
        first["semantic_contract_hash"],
        second["semantic_contract_hash"]
    );
    assert_eq!(first_bytes, fs::read(&out).expect("second binary"));

    let (ok, stdout, stderr) = run(&[
        "run", "--target", "lbm02-sc", "--json", "--input", "7", &bin,
    ]);
    assert!(ok, "stage A multi-module run failed: {stderr}");
    let executed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(executed["outputs"], serde_json::json!([2063]));
    assert_eq!(executed["evidence"]["abi_version"], 2);
    assert_eq!(executed["evidence"]["module_hash"], first["binary_hash"]);
    assert_eq!(
        executed["evidence"]["semantic_contract_hash"],
        first["semantic_contract_hash"]
    );

    // Changing a transitive dependency must change the source, KSIR and
    // semantic contract hashes of the linked Stage A module.
    let base = work.join("base.knot");
    let updated = fs::read_to_string(&base)
        .expect("base")
        .replace("y: x + 1", "y: x + 2");
    assert_ne!(updated, fs::read_to_string(&base).expect("base original"));
    fs::write(&base, updated).expect("update dependency");
    let (ok, third, stderr) = run(&[
        "build", "--target", "lbm02-sc", "--json", "--out", &bin, &main,
    ]);
    assert!(ok, "stage A multi-module rebuild failed: {stderr}");
    let third: serde_json::Value = serde_json::from_str(&third).expect("valid JSON");
    assert_ne!(first["source_hash"], third["source_hash"]);
    assert_ne!(first["ksir_hash"], third["ksir_hash"]);
    assert_ne!(first["binary_hash"], third["binary_hash"]);
    assert_ne!(
        first["semantic_contract_hash"],
        third["semantic_contract_hash"]
    );

    let (ok, stdout, stderr) = run(&[
        "run", "--target", "lbm02-sc", "--json", "--input", "7", &bin,
    ]);
    assert!(
        ok,
        "stage A multi-module run after dependency change failed: {stderr}"
    );
    let executed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(executed["outputs"], serde_json::json!([2064]));

    let _ = fs::remove_dir_all(&work);
}

fn stage_a_typed_input_source() -> &'static str {
    r#"module "knot.stage_a.inputs";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;

material Counter { property value: u64; state Ready; effect PURE; }
symbol CountView { representation Scalar; source Counter; }
meaning Compute { intent "compute deterministic result"; scope Counter; priority 1; authority Declared; evidence PURE; condition "pure state"; }
harmony material_symbol Counter -> CountView { mapping "scalar projection"; }
harmony symbol_meaning CountView -> Compute { condition "declared intent"; }
harmony material_meaning Counter -> Compute { condition "pure state"; }

type Point { property x: u64; property y: u64; }
type Shape { Circle(u64); Rect; }

fn main(p: Point, s: Shape, a: [u64; 2], t: (u64, bool), b: bytes, h: hash256) -> u64 {
    let base: u64 = p.x + p.y + a[0] + a[1] + t.0 + case_of(s) + payload_of(s, Shape::Circle);
    let hash_ok: bool = h == hash(b);
    if hash_ok {
        return base + 1;
    }
    return base;
}
"#
}

#[test]
fn stage_a_run_accepts_typed_json_inputs_and_rejects_malformed() {
    let source = temp_file(
        "stage-a-inputs.knot",
        stage_a_typed_input_source().as_bytes(),
    );
    let binary = temp_file("stage-a-inputs.lbm02sc", b"");
    let src = source.to_string_lossy().into_owned();
    let bin = binary.to_string_lossy().into_owned();

    let (ok, stdout, stderr) = run(&[
        "build", "--target", "lbm02-sc", "--json", "--out", &bin, &src,
    ]);
    assert!(ok, "stage A typed input build failed: {stdout} {stderr}");

    let input = r#"[{"x":3,"y":4},{"case":"Circle","payload":7},[10,20],[5,true],"0x0102","0xa12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222"]"#;
    let (ok, stdout, stderr) = run(&[
        "run", "--target", "lbm02-sc", "--json", "--input", input, &bin,
    ]);
    assert!(ok, "typed JSON input run failed: {stdout} {stderr}");
    let executed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(executed["ok"], true);
    // 3 + 4 + 10 + 20 + 5 + case(Circle=0) + payload(7) + hash_match(1) = 50
    assert_eq!(executed["outputs"], serde_json::json!([50]));

    let (ok, stdout, stderr) = run(&[
        "run", "--target", "lbm02-sc", "--json", "--input", input, &src,
    ]);
    assert!(
        ok,
        "typed JSON input run from source failed: {stdout} {stderr}"
    );
    let from_source: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(from_source["outputs"], executed["outputs"]);
    assert_eq!(from_source["evidence_digest"], executed["evidence_digest"]);

    let bad_inputs = [
        "{}",
        "[]",
        r#"[{"x":3},{"case":"Circle","payload":7},[10,20],[5,true],"0x0102","0x00"]"#,
        r#"[{"x":3,"y":4},{"case":"Rect","payload":7},[10,20],[5,true],"0x0102","0x00"]"#,
        r#"[{"x":3,"y":4},{"case":"Circle","payload":7},[10],[5,true],"0x0102","0x00"]"#,
        r#"[{"x":3,"y":4},{"case":"Circle","payload":7},[10,20],[5,true],"0x0","0x00"]"#,
        r#"[{"x":3,"y":4},{"case":"Circle","payload":7},[10,20],[5,true],"0102","0x00"]"#,
        r#"[{"x":3,"y":4},{"case":"Circle","payload":7},[10,20],[5,true],"0X0102","0x00"]"#,
    ];
    for bad in bad_inputs {
        let (code, stdout, _) = run_with_code(&[
            "run", "--target", "lbm02-sc", "--json", "--input", bad, &bin,
        ]);
        assert_eq!(code, 1, "expected rejection for `{bad}`");
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid envelope");
        assert_eq!(json["ok"], false, "expected ok:false for `{bad}`");
    }

    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&binary);
}

#[test]
fn stage_a_inspect_exposes_entry_signature_and_runnable_input_template() {
    let source = temp_file(
        "stage-a-signature.knot",
        stage_a_typed_input_source().as_bytes(),
    );
    let binary = temp_file("stage-a-signature.lbm02sc", b"");
    let src = source.to_string_lossy().into_owned();
    let bin = binary.to_string_lossy().into_owned();
    let (ok, stdout, stderr) = run(&[
        "build", "--target", "lbm02-sc", "--json", "--out", &bin, &src,
    ]);
    assert!(ok, "build failed: {stdout} {stderr}");

    let (ok, src_json, stderr) = run(&["inspect", "--target", "lbm02-sc", "--json", &src]);
    assert!(ok, "source inspect failed: {src_json} {stderr}");
    let src_value: serde_json::Value = serde_json::from_str(&src_json).expect("valid JSON");
    let (ok, bin_json, stderr) = run(&["inspect", "--json", &bin]);
    assert!(ok, "binary inspect failed: {bin_json} {stderr}");
    let bin_value: serde_json::Value = serde_json::from_str(&bin_json).expect("valid JSON");

    assert_eq!(src_value["entry_signature"], bin_value["entry_signature"]);
    assert_eq!(src_value["input_template"], bin_value["input_template"]);
    assert_eq!(src_value["entry_signature"]["name"], "main");
    assert_eq!(
        src_value["entry_signature"]["params"],
        serde_json::json!([
            "Point",
            "Shape",
            "[u64; 2]",
            "(u64, bool)",
            "bytes",
            "hash256"
        ])
    );
    assert_eq!(src_value["entry_signature"]["returns"], "u64");
    assert_eq!(
        src_value["input_template"],
        serde_json::json!([
            {"x": 0, "y": 0},
            {"case": "Circle", "payload": 0},
            [0, 0],
            [0, false],
            "0x",
            format!("0x{}", "00".repeat(32)),
        ])
    );

    let template = src_value["input_template"].to_string();
    let (ok, run_json, stderr) = run(&[
        "run", "--target", "lbm02-sc", "--json", "--input", &template, &bin,
    ]);
    assert!(ok, "template inputs must run: {run_json} {stderr}");
    let run_value: serde_json::Value = serde_json::from_str(&run_json).expect("valid JSON");
    assert_eq!(run_value["ok"], true);
    assert_eq!(run_value["evidence"]["abi_version"], 2);
    assert_eq!(run_value["outputs"], serde_json::json!([0]));

    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&binary);
}

#[test]
fn stage_a_trap_envelope_exits_nonzero_with_evidence() {
    let source = temp_file(
        "stage-a-trap.knot",
        br#"module "knot.cli.stage_a.trap";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;
material Counter { property value: u64; state Ready; effect PURE; }
symbol CountView { representation Scalar; source Counter; }
meaning Compute { intent "trap"; scope Counter; priority 1; authority Declared; evidence PURE; condition "pure"; }
harmony material_symbol Counter -> CountView { mapping "scalar"; }
harmony symbol_meaning CountView -> Compute { condition "declared"; }
harmony material_meaning Counter -> Compute { condition "pure"; }
type Status { Ok(u64); Rejected; }
fn main() -> u64 {
    let rejected: Status = Status::Rejected;
    return payload_of(rejected, Status::Ok);
}
"#,
    );
    let binary = temp_file("stage-a-trap.lbm02sc", b"");
    let src = source.to_string_lossy().into_owned();
    let bin = binary.to_string_lossy().into_owned();
    let (ok, stdout, stderr) = run(&[
        "build", "--target", "lbm02-sc", "--json", "--out", &bin, &src,
    ]);
    assert!(ok, "trap program build failed: {stdout} {stderr}");

    let (code, stdout, _) = run_with_code(&[
        "run", "--target", "lbm02-sc", "--json", "--input", "[]", &bin,
    ]);
    assert_eq!(code, 1, "ok:false must imply exit code 1");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid envelope");
    assert_eq!(json["ok"], false);
    assert_eq!(json["evidence"]["status"], "TRAPPED(SC-T005)");
    assert_eq!(json["evidence"]["abi_version"], 2);
    assert!(json["evidence_digest"].as_str().is_some());

    // Source execution exposes a diagnostic-only trap location without
    // altering the deterministic evidence digest.
    let (code, stdout, _) = run_with_code(&[
        "run", "--target", "lbm02-sc", "--json", "--input", "[]", &src,
    ]);
    assert_eq!(code, 1, "source trap must imply exit code 1");
    let source_json: serde_json::Value = serde_json::from_str(&stdout).expect("valid envelope");
    assert_eq!(source_json["evidence_digest"], json["evidence_digest"]);
    let location = &source_json["trap_location"];
    assert!(location["file"].as_str().is_some(), "expected source file");
    assert!(location["line"].as_u64().unwrap_or(0) >= 1);
    assert!(location["column"].as_u64().unwrap_or(0) >= 1);
    assert!(location["byte_range"].is_array());

    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&binary);
}

#[test]
fn check_json_exposes_harmony_capability_coverage() {
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/knotlang/02-capability-authority/main.knot");
    let source = fixture.to_string_lossy().into_owned();
    let (ok, stdout, stderr) = run(&["check", "--json", &source]);
    assert!(ok, "check failed: {stdout} {stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid envelope");
    let cov = &json["harmony_coverage"];
    assert_eq!(cov["passed"], true);
    assert_eq!(cov["total_cap_calls"], 1);
    assert_eq!(cov["covered_cap_calls"], 1);
    assert_eq!(cov["uncovered_capabilities"], serde_json::json!([]));
    let first = &cov["capabilities"][0];
    assert_eq!(first["capability_index"], 0);
    assert_eq!(first["capability_id"], "reader");
    assert_eq!(first["operation"], "FILE_READ");
    assert_eq!(first["call_count"], 1);
    assert_eq!(first["covered"], true);
    assert!(first["covering_evidence"].is_array());
}

// --- ADR-036: multi-file module visibility and export table -----------------

const VISIBILITY_MAIN_HEADER: &str = r#"module "main";
import "lib";
effect PURE;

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
    intent "visibility check";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "pure state";
}

harmony material_symbol Counter -> CountView { mapping "scalar"; }
harmony symbol_meaning CountView -> Compute { condition "declared"; }
harmony material_meaning Counter -> Compute { condition "pure"; }

"#;

fn lib_source(lib_body: &str) -> String {
    format!("module \"lib\";\neffect PURE;\n{lib_body}")
}

fn main_source(main_body: &str) -> String {
    format!("{VISIBILITY_MAIN_HEADER}fn main() -> u64 {{\n{main_body}\n}}\n")
}

fn visibility_workspace(tag: &str, lib_body: &str, main_body: &str) -> (PathBuf, String) {
    let dir = std::env::temp_dir().join(format!(
        "knot-visibility-{tag}-{}-{}",
        std::process::id(),
        TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create visibility workspace");
    fs::write(dir.join("lib.knot"), lib_source(lib_body)).expect("write lib.knot");
    let main_path = dir.join("main.knot");
    fs::write(&main_path, main_source(main_body)).expect("write main.knot");
    (dir, main_path.to_string_lossy().into_owned())
}

fn line_col_main(main_body: &str, needle: &str) -> String {
    line_col_of(&main_source(main_body), needle, 0)
}

fn line_col_lib(lib_body: &str, needle: &str) -> String {
    line_col_of(&lib_source(lib_body), needle, 0)
}

fn line_col_of(source: &str, needle: &str, occurrence: usize) -> String {
    let mut offset = 0;
    for _ in 0..=occurrence {
        offset = source[offset..]
            .find(needle)
            .map(|found| offset + found)
            .expect("needle in source");
        if occurrence == 0 {
            break;
        }
        offset += needle.len();
    }
    let line = source[..offset].matches('\n').count() + 1;
    let column = source[..offset]
        .rsplit('\n')
        .next()
        .expect("line")
        .chars()
        .count()
        + 1;
    format!("{line}:{column}")
}

fn visibility_k201(json: &serde_json::Value) -> &serde_json::Value {
    assert_eq!(json["ok"], false, "{json}");
    json["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .find(|d| d["code"] == "K201")
        .unwrap_or_else(|| panic!("expected K201 diagnostic: {json}"))
}

#[test]
fn visibility_private_fn_cross_module_reports_k201_with_exact_location() {
    let lib = "private fn helper(a: u64) -> u64 { return a + 1; }\n";
    let main = "    return helper(1);";
    let (_dir, path) = visibility_workspace("private-fn", lib, main);
    let json = assert_failure_envelope(&["check", &path, "--json"], "check");
    let diagnostic = visibility_k201(&json);
    let expected = format!("main.knot:{}", line_col_main(main, "helper(1)"));
    assert_eq!(diagnostic["location"], expected);
    assert_eq!(
        diagnostic["related"][0]["location"],
        format!("lib.knot:{}", line_col_lib(lib, "fn helper"))
    );
    assert!(
        diagnostic["help"]
            .as_str()
            .is_some_and(|help| help.contains("pub"))
    );
    let (_, stdout, _) = run(&["check", &path]);
    assert!(stdout.contains(&expected), "{stdout}");
    assert_failure_envelope(&["build", &path, "--json"], "build");
}

#[test]
fn visibility_private_type_cross_module_reports_k201_with_exact_location() {
    let lib = "private type Hidden { property value: u64; }\n";
    let main = "    let h: Hidden = Hidden { value: 1 };\n    return h.value;";
    let (_dir, path) = visibility_workspace("private-type", lib, main);
    let json =
        assert_failure_envelope(&["check", &path, "--target", "lbm02-sc", "--json"], "check");
    let diagnostic = visibility_k201(&json);
    assert_eq!(
        diagnostic["location"],
        format!("main.knot:{}", line_col_main(main, "Hidden"))
    );
    assert_eq!(
        diagnostic["related"][0]["location"],
        format!("lib.knot:{}", line_col_lib(lib, "type Hidden"))
    );
    assert!(
        diagnostic["message"]
            .as_str()
            .is_some_and(|message| message.contains("`Hidden` is `private`"))
    );
}

#[test]
fn visibility_private_struct_cross_module_reports_k201_with_exact_location() {
    let lib = "private struct InternalTag { property tag: u64; }\n";
    let main = "    let t: InternalTag = InternalTag { tag: 7 };\n    return t.tag;";
    let (_dir, path) = visibility_workspace("private-struct", lib, main);
    let json =
        assert_failure_envelope(&["check", &path, "--target", "lbm02-sc", "--json"], "check");
    let diagnostic = visibility_k201(&json);
    assert_eq!(
        diagnostic["location"],
        format!("main.knot:{}", line_col_main(main, "InternalTag"))
    );
    assert_eq!(
        diagnostic["related"][0]["location"],
        format!("lib.knot:{}", line_col_lib(lib, "struct InternalTag"))
    );
}

#[test]
fn visibility_private_enum_cross_module_reports_k201_with_exact_location() {
    let lib = "private enum InternalMode = A | B;\n";
    let main = "    let m: InternalMode = InternalMode::A;\n    return case_of(m);";
    let (_dir, path) = visibility_workspace("private-enum", lib, main);
    let json =
        assert_failure_envelope(&["check", &path, "--target", "lbm02-sc", "--json"], "check");
    let diagnostic = visibility_k201(&json);
    assert_eq!(
        diagnostic["location"],
        format!("main.knot:{}", line_col_main(main, "InternalMode"))
    );
    assert_eq!(
        diagnostic["related"][0]["location"],
        format!("lib.knot:{}", line_col_lib(lib, "enum InternalMode"))
    );
}

#[test]
fn visibility_pub_fn_and_pub_type_cross_module_succeed() {
    let lib = "pub type PublicAmount { property value: u64; }\npub fn public_inc(a: u64) -> u64 { return a + 1; }\n";
    let main =
        "    let v: PublicAmount = PublicAmount { value: 3 };\n    return public_inc(v.value);";
    let (_dir, path) = visibility_workspace("pub-ok", lib, main);
    for extra in [vec![], vec!["--require-pub"]] {
        let mut args = vec!["check", &path, "--target", "lbm02-sc"];
        args.extend(extra);
        let (ok, stdout, stderr) = run(&args);
        assert!(ok, "pub cross-module check failed: {stdout} {stderr}");
    }
    let (ok, stdout, stderr) = run(&[
        "check",
        &path,
        "--target",
        "lbm02-sc",
        "--require-pub",
        "--json",
    ]);
    assert!(ok, "pub cross-module JSON check failed: {stdout} {stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(json["ok"], true);
}

#[test]
fn visibility_default_compatible_mode_keeps_unannotated_cross_module_references() {
    let example = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/knotlang/03-multi-module/main.knot")
        .canonicalize()
        .expect("E3 fixture exists");
    let src = example.to_string_lossy().into_owned();
    let (ok, stdout, stderr) = run(&["check", &src, "--json"]);
    assert!(
        ok,
        "E3 multi-module must stay compatible: {stdout} {stderr}"
    );
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(json["ok"], true);

    let lib = "type Plain { property value: u64; }\nfn plain(a: u64) -> u64 { return a + 1; }\n";
    let main = "    let v: Plain = Plain { value: 3 };\n    return plain(v.value);";
    let (_dir, path) = visibility_workspace("compatible", lib, main);
    let (ok, stdout, stderr) = run(&["check", &path, "--target", "lbm02-sc", "--json"]);
    assert!(
        ok,
        "unannotated cross-module must remain visible by default: {stdout} {stderr}"
    );
}

#[test]
fn visibility_require_pub_rejects_unannotated_cross_module_and_allows_same_module() {
    let lib = "fn plain(a: u64) -> u64 { return a + 1; }\nfn internal(a: u64) -> u64 { return plain(a); }\npub fn pub_entry(a: u64) -> u64 { return internal(a); }\n";
    let main = "    return pub_entry(plain(1));";
    let (_dir, path) = visibility_workspace("require-pub", lib, main);
    let (ok, stdout, _) = run(&["check", &path]);
    assert!(
        ok,
        "default mode must accept unannotated references: {stdout}"
    );

    let json = assert_failure_envelope(&["check", &path, "--require-pub", "--json"], "check");
    let diagnostic = visibility_k201(&json);
    assert_eq!(
        diagnostic["location"],
        format!("main.knot:{}", line_col_main(main, "plain(1)"))
    );
    assert!(
        diagnostic["help"]
            .as_str()
            .is_some_and(|help| help.contains("pub"))
    );

    let (_dir2, path2) =
        visibility_workspace("require-pub-same-module", lib, "    return pub_entry(1);");
    let (ok, stdout, stderr) = run(&["check", &path2, "--require-pub"]);
    assert!(
        ok,
        "same-module unannotated call inside lib must remain allowed: {stdout} {stderr}"
    );

    let (ok, help, _) = run(&["--help"]);
    assert!(ok);
    assert!(help.contains("--require-pub"));
    assert!(help.contains("LBM 0.1 / LBM 0.2 Semantic Contract Stage A"));
}

#[test]
fn visibility_stage_a_pub_struct_private_fn_fixture() {
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/knot-sc/visibility/main.knot")
        .canonicalize()
        .expect("visibility fixture exists");
    let src = fixture.to_string_lossy().into_owned();
    let out = temp_file("visibility-stage-a.lbm02sc", b"");
    let bin = out.to_string_lossy().into_owned();
    for extra in [vec![], vec!["--require-pub"]] {
        let mut args = vec!["check", &src, "--target", "lbm02-sc"];
        args.extend(extra);
        let (ok, stdout, stderr) = run(&args);
        assert!(
            ok,
            "Stage A visibility fixture check failed: {stdout} {stderr}"
        );
    }
    let (ok, stdout, stderr) = run(&[
        "build",
        "--target",
        "lbm02-sc",
        "--require-pub",
        &src,
        "--out",
        &bin,
    ]);
    assert!(
        ok,
        "Stage A visibility fixture build failed: {stdout} {stderr}"
    );

    // The same fixture becomes a K201 violation when main calls the private fn.
    let main_src = fs::read_to_string(&fixture).expect("fixture main");
    let lib_src =
        fs::read_to_string(fixture.parent().expect("dir").join("lib.knot")).expect("fixture lib");
    let dir = std::env::temp_dir().join(format!(
        "knot-visibility-stage-a-neg-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create dir");
    fs::write(dir.join("lib.knot"), &lib_src).expect("write lib");
    let broken_main = main_src.replace("public_add(p.x + p.y, amount.value)", "private_helper(1)");
    assert_ne!(broken_main, main_src);
    fs::write(dir.join("main.knot"), &broken_main).expect("write main");
    let broken = dir.join("main.knot").to_string_lossy().into_owned();
    let json = assert_failure_envelope(
        &["check", &broken, "--target", "lbm02-sc", "--json"],
        "check",
    );
    let diagnostic = visibility_k201(&json);
    assert_eq!(
        diagnostic["location"],
        format!(
            "main.knot:{}",
            line_col_of(&broken_main, "private_helper(1)", 0)
        )
    );
    assert_eq!(
        diagnostic["related"][0]["location"],
        format!("lib.knot:{}", line_col_of(&lib_src, "fn private_helper", 0))
    );
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_file(&out);
}

#[test]
fn fmt_check_write_and_json_preserve_semantics() {
    let messy = fixture_source()
        .replace(
            "module \"knot.example.hello\";",
            "module  \"knot.example.hello\";\r\n\r\n  /// doc comment with }\n",
        )
        .replace("    let a: u64 = 1024;", "  let a:u64=1024;\r\n\r\n")
        .replace("    } else {", "  } else {");
    let src = temp_file("fmt-messy.knot", messy.as_bytes());
    let path = src.to_string_lossy().into_owned();

    assert_failure_envelope(&["fmt", &path, "--check", "--json"], "fmt");
    assert_failure_envelope(&["fmt", &path, "--check", "--write", "--json"], "fmt");

    let (ok, stdout, _) = run(&["fmt", &path, "--json"]);
    assert!(ok);
    let preview: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(preview["command"], "fmt");
    assert_eq!(preview["ok"], true);
    assert_eq!(preview["changed"], true);
    let formatted = preview["formatted"].as_str().expect("formatted source");
    assert!(formatted.contains("\n    let a:u64=1024;\n\n"));
    assert!(formatted.contains("/// doc comment with }"));
    assert_eq!(fs::read_to_string(&src).unwrap(), messy);

    // Semantic equivalence: formatting changes whitespace and source spans
    // (therefore hashes), never the program's observable outputs.
    let before_bin = temp_file("fmt-before.lbm", b"");
    let before_bin_path = before_bin.to_string_lossy().into_owned();
    let (ok, stdout, stderr) = run(&["build", &path, "--out", &before_bin_path, "--json"]);
    assert!(ok, "build before fmt failed: {stdout} {stderr}");
    let (ok, stdout, _) = run(&["run", &before_bin_path, "--json"]);
    assert!(ok);
    let before_run: serde_json::Value = serde_json::from_str(&stdout).unwrap();

    let (ok, stdout, _) = run(&["fmt", &path, "--write", "--json"]);
    assert!(ok);
    let written: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(written["changed"], true);
    assert_eq!(fs::read_to_string(&src).unwrap(), formatted);

    let (ok, stdout, _) = run(&["fmt", &path, "--check", "--json"]);
    assert!(ok);
    let checked: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(checked["changed"], false);
    assert_eq!(checked["check"], true);

    let after_bin = temp_file("fmt-after.lbm", b"");
    let after_bin_path = after_bin.to_string_lossy().into_owned();
    let (ok, stdout, stderr) = run(&["build", &path, "--out", &after_bin_path, "--json"]);
    assert!(ok, "build after fmt failed: {stdout} {stderr}");
    let (ok, stdout, _) = run(&["run", &after_bin_path, "--json"]);
    assert!(ok);
    let after_run: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(before_run["outputs"], after_run["outputs"]);
    assert_eq!(before_run["outputs_digest"], after_run["outputs_digest"]);
    assert_eq!(before_run["status"], after_run["status"]);

    let (ok, stdout, _) = run(&["fmt", &path, "--write", "--json"]);
    assert!(ok);
    let unchanged: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(unchanged["changed"], false);
    let _ = fs::remove_file(&src);
    let _ = fs::remove_file(&before_bin);
    let _ = fs::remove_file(&after_bin);
}

#[test]
fn fmt_lexical_errors_fail_closed() {
    let src = temp_file("fmt-broken.knot", b"module\"fmt\";\n/* unterminated");
    let path = src.to_string_lossy().into_owned();
    let json = assert_failure_envelope(&["fmt", &path, "--json"], "fmt");
    assert!(json["error"].as_str().unwrap().contains("K001"));
    let _ = fs::remove_file(&src);
}

#[test]
fn help_lists_fmt_command() {
    let (ok, stdout, _) = run(&["--help"]);
    assert!(ok);
    assert!(stdout.contains("fmt <file>"));
    assert!(stdout.contains("--check, --write"));
}

#[test]
fn stage_a_arithmetic_overflow_traps_with_sc_t007_and_exact_location() {
    let source = temp_file(
        "stage-a-overflow.knot",
        br#"module "knot.cli.stage_a.overflow";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;
material Counter { property value: u64; state Ready; effect PURE; }
symbol CountView { representation Scalar; source Counter; }
meaning Compute { intent "overflow"; scope Counter; priority 1; authority Declared; evidence PURE; condition "pure"; }
harmony material_symbol Counter -> CountView { mapping "scalar"; }
harmony symbol_meaning CountView -> Compute { condition "declared"; }
harmony material_meaning Counter -> Compute { condition "pure"; }
fn main(a: u64) -> u64 {
    return a + 1;
}
"#,
    );
    let src = source.to_string_lossy().into_owned();
    let (code, stdout, _) = run_with_code(&[
        "run",
        "--target",
        "lbm02-sc",
        "--json",
        "--input",
        "[18446744073709551615]",
        &src,
    ]);
    assert_eq!(code, 1, "ok:false must imply exit code 1");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid envelope");
    assert_eq!(json["ok"], false);
    assert_eq!(json["evidence"]["status"], "TRAPPED(SC-T007)");
    assert_eq!(json["evidence"]["abi_version"], 2);
    let location = &json["trap_location"];
    assert_eq!(location["line"], 11);
    assert!(location["file"].as_str().is_some());
    assert_eq!(location["byte_range"].as_array().map(Vec::len), Some(2));

    // Non-overflow boundary returns normally with deterministic evidence.
    let (code, stdout, _) = run_with_code(&[
        "run",
        "--target",
        "lbm02-sc",
        "--json",
        "--input",
        "[18446744073709551614]",
        &src,
    ]);
    assert_eq!(code, 0);
    let ok_json: serde_json::Value = serde_json::from_str(&stdout).expect("valid envelope");
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["evidence"]["status"], "RETURNED");
    let _ = fs::remove_file(&source);
}

#[test]
fn stage_a_adr038_shift_overflow_traps_with_sc_t008_and_exact_location() {
    let source = temp_file(
        "stage-a-shift-overflow.knot",
        br#"module "knot.cli.stage_a.shift_overflow";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;
material Counter { property value: u64; state Ready; effect PURE; }
symbol CountView { representation Scalar; source Counter; }
meaning Compute { intent "shift overflow"; scope Counter; priority 1; authority Declared; evidence PURE; condition "pure"; }
harmony material_symbol Counter -> CountView { mapping "scalar"; }
harmony symbol_meaning CountView -> Compute { condition "declared"; }
harmony material_meaning Counter -> Compute { condition "pure"; }
fn main(a: u64, b: u64) -> u64 {
    return a << b;
}
"#,
    );
    let src = source.to_string_lossy().into_owned();
    let (code, stdout, _) = run_with_code(&[
        "run", "--target", "lbm02-sc", "--json", "--input", "[1,64]", &src,
    ]);
    assert_eq!(code, 1, "ok:false must imply exit code 1");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid envelope");
    assert_eq!(json["ok"], false);
    assert_eq!(json["evidence"]["status"], "TRAPPED(SC-T008)");
    assert_eq!(json["evidence"]["abi_version"], 2);
    let location = &json["trap_location"];
    assert_eq!(location["line"], 11);
    assert!(location["file"].as_str().is_some());
    assert_eq!(location["byte_range"].as_array().map(Vec::len), Some(2));

    let (code, stdout, _) = run_with_code(&[
        "run", "--target", "lbm02-sc", "--json", "--input", "[1,6]", &src,
    ]);
    assert_eq!(code, 0);
    let ok_json: serde_json::Value = serde_json::from_str(&stdout).expect("valid envelope");
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["outputs"], serde_json::json!([64]));
    let _ = fs::remove_file(&source);
}

#[test]
fn stage_a_adr038_bytes_builtins_deferred_under_frozen_01_with_hint() {
    let source = temp_file(
        "stage-a-adr038-deferred.knot",
        br#"module "knot.cli.stage_a.adr038_deferred";
effect PURE;
fn main(a: u64, x: bytes) -> u64 {
    return (a & 3) + bytes_len(x);
}
"#,
    );
    let src = source.to_string_lossy().into_owned();
    let (code, stdout, _) = run_with_code(&["check", "--json", &src]);
    assert_eq!(code, 1);
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("valid envelope");
    assert_eq!(json["ok"], false);
    let diagnostics = json["diagnostics"].as_array().expect("diagnostics array");
    let deferred: Vec<&serde_json::Value> = diagnostics
        .iter()
        .filter(|d| {
            d["code"] == "K301"
                && d["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("deferred under the frozen LBM 0.1 ABI")
        })
        .collect();
    assert_eq!(
        deferred.len(),
        2,
        "both bitwise and bytes builtin must be deferred: {json}"
    );
    for diag in deferred {
        let message = diag["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("ADR-038"),
            "missing ADR-038 hint: {message}"
        );
        assert!(
            message.contains("--target lbm02-sc"),
            "missing target hint: {message}"
        );
    }
    let _ = fs::remove_file(&source);
}
