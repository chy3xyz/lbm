//! Offline install verification for LBM 0.1.
//!
//! Production exit criterion 6 in `docs/ROADMAP-production.md` requires that
//! installation from a published artifact — not `cargo run` — works and that
//! the CLI reports its version and module format. This crate exercises that
//! path **offline** using a release binary already built by `cargo build
//! --release`:
//!
//! 1. stage the binary with `LICENSE`, `README.md` and `SECURITY.md` into a
//!    release-layout directory (the same contents as the CI `.tar.gz`/`.zip`);
//! 2. unpack/copy that staging directory into a fresh target directory;
//! 3. run the **unpacked** binary (never the source tree binary) through
//!    `version --json`, `build`, `verify` and `run --json`;
//! 4. assert the reported `cli_version`, `format_version` and `abi_version`
//!    match the crate constants and that every command returns a valid
//!    `lbm-cli/1` envelope;
//! 5. record the staged binary's SHA-256 and emit one `lbm-install-check/1`
//!    report.
//!
//! **Scope boundary:** this verifies one local platform against a release
//! binary present on disk. It does not download a real published artifact,
//! does not cover all three CI targets and does not verify Sigstore
//! signatures. The tag-driven release workflow and `cosign verify-blob` remain
//! required for a published release.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lbm_sdk::{ABI_VERSION, SPEC_VERSION_MAJOR, SPEC_VERSION_MINOR, SPEC_VERSION_PATCH};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Report schema identifier.
pub const REPORT_SCHEMA: &str = "lbm-install-check/1";
/// Expected CLI envelope schema.
pub const CLI_SCHEMA: &str = "lbm-cli/1";
/// Files staged alongside the binary, matching the release archive layout.
pub const STAGED_DOCS: [&str; 3] = ["LICENSE", "README.md", "SECURITY.md"];

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Errors raised while staging or smoke-testing the release binary.
#[derive(Debug, Error)]
pub enum InstallCheckError {
    /// A filesystem operation failed.
    #[error("filesystem error at {path}: {source}")]
    File {
        /// Affected path.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The release binary is missing or not executable.
    #[error(
        "release binary not found at {0}; build it with `cargo build --release -p lbm-cli --bin lbm`"
    )]
    MissingBinary(PathBuf),
    /// A subprocess could not be spawned.
    #[error("cannot run {command}: {source}")]
    Spawn {
        /// Command that failed to spawn.
        command: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// A smoke-test command exited unsuccessfully.
    #[error("{command} failed (exit {code}): {stderr}")]
    CommandFailed {
        /// Command that failed.
        command: String,
        /// Exit code.
        code: i32,
        /// Captured stderr.
        stderr: String,
    },
    /// Command output was not valid JSON.
    #[error("{command} produced invalid JSON: {detail}")]
    Json {
        /// Command that produced bad JSON.
        command: String,
        /// Parser detail.
        detail: String,
    },
    /// An asserted value did not match expectations.
    #[error("assertion failed: {0}")]
    Assertion(String),
}

/// One smoke-test command and its observed result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmokeStep {
    /// Stable step name.
    pub name: String,
    /// Command arguments, without the binary path.
    pub argv: Vec<String>,
    /// Exit code observed.
    pub exit_code: i32,
    /// CLI envelope schema, when the output was JSON.
    pub envelope_schema: Option<String>,
    /// CLI command field from the envelope.
    pub command: Option<String>,
    /// Whether the step met its assertions.
    pub pass: bool,
    /// Short observation.
    pub detail: String,
}

/// Aggregate install check report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// Report schema identifier.
    pub schema: String,
    /// Whether every smoke step passed.
    pub pass: bool,
    /// Platform target triple the binary was built for (`std::env::consts`).
    pub platform: String,
    /// Path to the source release binary, relative to the repository root.
    pub binary: String,
    /// SHA-256 of the staged binary bytes.
    pub binary_sha256: String,
    /// Reported CLI version.
    pub cli_version: String,
    /// Reported specification / module format version.
    pub format_version: String,
    /// Reported ABI version.
    pub abi_version: String,
    /// Smoke-test steps in execution order.
    pub steps: Vec<SmokeStep>,
    /// Honest scope statement carried with the evidence.
    pub notes: String,
}

fn expected_format_version() -> String {
    format!(
        "{}.{}.{}",
        SPEC_VERSION_MAJOR, SPEC_VERSION_MINOR, SPEC_VERSION_PATCH
    )
}

fn expected_abi() -> String {
    ABI_VERSION.to_string()
}

fn unique_suffix() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{}-{nanos}-{seq}", std::process::id())
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn json_field(value: &serde_json::Value, field: &str) -> Option<String> {
    value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
}

fn parse_envelope(stdout: &[u8], command: &str) -> Result<serde_json::Value, InstallCheckError> {
    let text = String::from_utf8_lossy(stdout);
    serde_json::from_str(&text).map_err(|error| InstallCheckError::Json {
        command: command.to_string(),
        detail: error.to_string(),
    })
}

fn run(binary: &Path, argv: &[&str]) -> Result<Output, InstallCheckError> {
    Command::new(binary)
        .args(argv)
        .output()
        .map_err(|source| InstallCheckError::Spawn {
            command: format!("{} {}", binary.display(), argv.join(" ")),
            source,
        })
}

/// Stage the release binary into a release-layout directory, then "unpack" it
/// into a fresh install directory. Returns the path to the unpacked binary.
pub fn stage_and_unpack(
    root: &Path,
    binary_rel: &str,
    out_base: &Path,
) -> Result<PathBuf, InstallCheckError> {
    let source = root.join(binary_rel);
    if !source.is_file() {
        return Err(InstallCheckError::MissingBinary(source));
    }
    let tag = format!("lbm-{}-{}", expected_format_version(), unique_suffix());
    let staged = out_base.join("staging").join(&tag);
    let installed = out_base.join("installed").join(&tag);
    fs::create_dir_all(&staged).map_err(|source| InstallCheckError::File {
        path: staged.clone(),
        source,
    })?;
    fs::create_dir_all(&installed).map_err(|source| InstallCheckError::File {
        path: installed.clone(),
        source,
    })?;

    let bin_name = if cfg!(windows) { "lbm.exe" } else { "lbm" };
    fs::copy(&source, staged.join(bin_name)).map_err(|source| InstallCheckError::File {
        path: staged.join(bin_name),
        source,
    })?;
    for doc in STAGED_DOCS {
        let src = root.join(doc);
        fs::copy(&src, staged.join(doc)).map_err(|source| InstallCheckError::File {
            path: src.clone(),
            source,
        })?;
    }
    // Unpack: copy staged contents into the fresh install directory.
    let unpacked_bin = installed.join(bin_name);
    fs::copy(staged.join(bin_name), &unpacked_bin).map_err(|source| InstallCheckError::File {
        path: unpacked_bin.clone(),
        source,
    })?;
    for doc in STAGED_DOCS {
        fs::copy(staged.join(doc), installed.join(doc)).map_err(|source| {
            InstallCheckError::File {
                path: installed.join(doc),
                source,
            }
        })?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&unpacked_bin)
            .map_err(|source| InstallCheckError::File {
                path: unpacked_bin.clone(),
                source,
            })?
            .permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&unpacked_bin, perms).map_err(|source| InstallCheckError::File {
            path: unpacked_bin.clone(),
            source,
        })?;
    }
    Ok(unpacked_bin)
}

fn normalize_argv(s: &str) -> String {
    // Scratch paths are host-specific; record a stable token so the snapshot
    // is reproducible across machines. Evidence files (examples/plans/*) stay
    // verbatim because they are committed paths.
    if s.contains("install-check") && (s.ends_with(".lbm") || s.ends_with("sum.lbm")) {
        return "<installed-module>".to_string();
    }
    s.to_string()
}

fn step_result(
    name: &str,
    argv: &[&str],
    output: &Output,
    envelope: Option<&serde_json::Value>,
    pass: bool,
    detail: String,
) -> SmokeStep {
    SmokeStep {
        name: name.to_string(),
        argv: argv.iter().map(|s| normalize_argv(s)).collect(),
        exit_code: output.status.code().unwrap_or(-1),
        envelope_schema: envelope.and_then(|e| json_field(e, "schema")),
        command: envelope.and_then(|e| json_field(e, "command")),
        pass,
        detail,
    }
}

/// Run the full offline install verification against a release binary.
///
/// `binary_rel` is relative to `root`, e.g. `target/release/lbm`. Scratch
/// staging/install directories are created under `out_base`.
pub fn run_install_check(
    root: &Path,
    binary_rel: &str,
    out_base: &Path,
) -> Result<Report, InstallCheckError> {
    fs::create_dir_all(out_base).map_err(|source| InstallCheckError::File {
        path: out_base.to_path_buf(),
        source,
    })?;
    let binary = stage_and_unpack(root, binary_rel, out_base)?;
    let binary_bytes = fs::read(&binary).map_err(|source| InstallCheckError::File {
        path: binary.clone(),
        source,
    })?;
    let binary_sha256 = sha256_hex(&binary_bytes);
    let mut steps = Vec::new();

    // 1. version --json: check envelope and three version fields.
    let argv = ["version", "--json"];
    let out = run(&binary, &argv)?;
    let env = parse_envelope(&out.stdout, "version")?;
    let data = env.get("data").cloned().unwrap_or(serde_json::Value::Null);
    let cli_version = json_field(&data, "cli_version").unwrap_or_default();
    let format_version = json_field(&data, "format_version").unwrap_or_default();
    let abi_version = json_field(&data, "abi_version").unwrap_or_else(|| {
        data.get("abi_version")
            .and_then(serde_json::Value::as_u64)
            .map(|v| v.to_string())
            .unwrap_or_default()
    });
    let version_ok = out.status.success()
        && json_field(&env, "schema").as_deref() == Some(CLI_SCHEMA)
        && json_field(&env, "command").as_deref() == Some("version")
        && env.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
        && !cli_version.is_empty()
        && format_version == expected_format_version()
        && abi_version == expected_abi();
    steps.push(step_result(
        "version",
        &argv,
        &out,
        Some(&env),
        version_ok,
        format!(
            "cli={} format={} abi={} (expected format={} abi={})",
            cli_version,
            format_version,
            abi_version,
            expected_format_version(),
            expected_abi()
        ),
    ));

    // 2. build -> verify -> run from the unpacked binary using an example plan.
    let work = out_base.join("work");
    fs::create_dir_all(&work).map_err(|source| InstallCheckError::File {
        path: work.clone(),
        source,
    })?;
    let module = work.join("sum.lbm");
    let plan = root.join("examples/plans/sum_with_helper.plan.json");
    let plan_str = plan.to_string_lossy().into_owned();
    let module_str = module.to_string_lossy().into_owned();
    let build_argv = [
        "plan",
        "build",
        plan_str.as_str(),
        "-o",
        module_str.as_str(),
        "--json",
    ];
    let out = run(&binary, &build_argv)?;
    let env = parse_envelope(&out.stdout, "build")?;
    let build_ok = out.status.success()
        && json_field(&env, "schema").as_deref() == Some(CLI_SCHEMA)
        && json_field(&env, "command").as_deref() == Some("plan build")
        && env.get("ok").and_then(serde_json::Value::as_bool) == Some(true)
        && module.is_file();
    steps.push(step_result(
        "build",
        &build_argv,
        &out,
        Some(&env),
        build_ok,
        format!("module_written={}", module.is_file()),
    ));

    let verify_argv = ["verify", module_str.as_str(), "--json"];
    let out = run(&binary, &verify_argv)?;
    let env = parse_envelope(&out.stdout, "verify")?;
    let verify_ok = out.status.success()
        && json_field(&env, "schema").as_deref() == Some(CLI_SCHEMA)
        && json_field(&env, "command").as_deref() == Some("verify")
        && env.get("ok").and_then(serde_json::Value::as_bool) == Some(true);
    steps.push(step_result(
        "verify",
        &verify_argv,
        &out,
        Some(&env),
        verify_ok,
        "unpacked binary verified the built module".to_string(),
    ));

    let run_argv = ["run", module_str.as_str(), "--input", "u64:7", "--json"];
    let out = run(&binary, &run_argv)?;
    let env = parse_envelope(&out.stdout, "run")?;
    let run_ok = out.status.success()
        && json_field(&env, "schema").as_deref() == Some(CLI_SCHEMA)
        && json_field(&env, "command").as_deref() == Some("run")
        && env.get("ok").and_then(serde_json::Value::as_bool) == Some(true);
    steps.push(step_result(
        "run",
        &run_argv,
        &out,
        Some(&env),
        run_ok,
        "unpacked binary executed the verified module".to_string(),
    ));

    let pass = steps.iter().all(|s| s.pass);
    let mut observed = BTreeMap::new();
    for step in &steps {
        observed.insert(step.name.as_str(), step.pass);
    }
    if !pass {
        let failed: Vec<_> = observed
            .iter()
            .filter(|(_, ok)| !**ok)
            .map(|(name, _)| *name)
            .collect();
        return Err(InstallCheckError::Assertion(format!(
            "install smoke steps failed: {}",
            failed.join(", ")
        )));
    }

    Ok(Report {
        schema: REPORT_SCHEMA.to_string(),
        pass,
        platform: format!("{}-{}", std::env::consts::ARCH, std::env::consts::OS),
        binary: binary_rel.to_string(),
        binary_sha256,
        cli_version,
        format_version,
        abi_version,
        steps,
        notes: concat!(
            "Offline verification of a locally built release binary on one platform. ",
            "Not a published artifact, not multi-platform, and not a Sigstore verification. ",
            "The tag-driven release workflow and cosign verify-blob remain required."
        )
        .to_string(),
    })
}

/// Write a report as pretty JSON to `path`.
pub fn write_report(path: &Path, report: &Report) -> Result<(), InstallCheckError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| InstallCheckError::File {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let text = serde_json::to_string_pretty(report)
        .map_err(|error| InstallCheckError::Assertion(format!("serialize report: {error}")))?;
    fs::write(path, text).map_err(|source| InstallCheckError::File {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_and_version_expectations_are_stable() {
        assert_eq!(REPORT_SCHEMA, "lbm-install-check/1");
        assert_eq!(CLI_SCHEMA, "lbm-cli/1");
        assert_eq!(STAGED_DOCS, ["LICENSE", "README.md", "SECURITY.md"]);
        assert_eq!(expected_format_version(), "0.1.0");
        assert_eq!(expected_abi(), "1");
    }

    #[test]
    fn json_field_reads_strings() {
        let value: serde_json::Value =
            serde_json::from_str(r#"{"schema":"lbm-cli/1","n":3}"#).unwrap();
        assert_eq!(json_field(&value, "schema").as_deref(), Some("lbm-cli/1"));
        assert_eq!(json_field(&value, "missing"), None);
        assert_eq!(json_field(&value, "n"), None);
    }
}
