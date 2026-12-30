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

fn run(args: &[&str]) -> (bool, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_knot"))
        .args(args)
        .output()
        .expect("invoke knot CLI");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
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
