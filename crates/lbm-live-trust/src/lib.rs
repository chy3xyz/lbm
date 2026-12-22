//! Live release trust evidence capture for LBM releases.
//!
//! `docs/RELEASE.md` documents a keyless Sigstore release: archives, a
//! CycloneDX SBOM, `SHA256SUMS` and one `.bundle` per signed file, plus
//! GitHub build-provenance attestations. `lbm-release-proof` verifies the
//! offline structural part of that chain (checksum syntax, SBOM shape,
//! bundle-to-artifact digest binding). It deliberately does **not** verify the
//! Sigstore certificate chain, the transparency-log entry, the OIDC identity
//! or the provenance attestation.
//!
//! This crate captures that remaining evidence around the official tools:
//!
//! 1. given a directory holding the assets downloaded from a real tagged
//!    GitHub Release, it computes the SHA-256 of every signed file and every
//!    `.bundle`, parses `SHA256SUMS` and evaluates checksum coverage;
//! 2. for every signed file (archives matching `lbm-*.tar.gz` / `lbm-*.zip`,
//!    `sbom.cdx.json` and `SHA256SUMS`) it runs the real
//!    `cosign verify-blob --bundle ...` with the release-workflow identity
//!    regexp and the GitHub OIDC issuer, and the real
//!    `gh attestation verify ... --repo ...`;
//! 3. it records the tool versions, exit codes and a short failure message per
//!    failing check in one `lbm-live-release-trust/1` report.
//!
//! The crate does **not** implement Sigstore or attestation cryptography; it
//! is evidence capture around the official `cosign` and `gh` binaries. The
//! evidence is only as trustworthy as the host and toolchain that produced it.
//!
//! # Scope boundary
//!
//! No real report can be produced without a real tagged GitHub Release, a
//! working `cosign` installation and an authenticated `gh`. The report is
//! therefore not committed; the release gate item
//! `stage3-live-release-trust` stays open until an operator runs the capture
//! against a published tag (see `docs/guide/LIVE-RELEASE-TRUST.md`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Report schema identifier written by [`record_release`].
pub const REPORT_SCHEMA: &str = "lbm-live-release-trust/1";
/// Schema identifier of the JSON printed by `check --json`.
pub const CHECK_RESULT_SCHEMA: &str = "lbm-live-release-trust-check/1";
/// File name of the CycloneDX SBOM inside a release directory.
pub const SBOM_FILE: &str = "sbom.cdx.json";
/// File name of the checksum manifest inside a release directory.
pub const CHECKSUMS_FILE: &str = "SHA256SUMS";
/// Suffix appended to a signed file name to form its Sigstore bundle name.
pub const BUNDLE_SUFFIX: &str = ".bundle";
/// Default `cosign` executable looked up on `PATH`.
pub const DEFAULT_COSIGN: &str = "cosign";
/// Default `gh` executable looked up on `PATH`.
pub const DEFAULT_GH: &str = "gh";
/// Minimum number of archives required for gate eligibility (the three CI
/// release targets).
pub const MIN_GATE_ARCHIVES: usize = 3;
/// Maximum length, in characters, of one failure message stored in a report.
pub const MAX_FAILURE_CHARS: usize = 200;
/// Maximum length, in characters, of a captured tool version line.
pub const MAX_VERSION_CHARS: usize = 200;
/// Version string stored when the version probe fails.
pub const VERSION_UNAVAILABLE: &str = "unavailable";
/// OIDC issuer accepted for keyless GitHub Actions signatures.
pub const GITHUB_OIDC_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Errors raised while validating inputs or recording a live trust report.
#[derive(Debug, Error)]
pub enum LiveTrustError {
    /// The release tag is not acceptable.
    #[error(
        "invalid --tag {0:?}: tag must start with 'v' and contain at least one more non-whitespace character"
    )]
    InvalidTag(String),
    /// The commit is not a 40-character lowercase hex object name.
    #[error("invalid --commit {0:?}: commit must be exactly 40 lowercase hex characters")]
    InvalidCommit(String),
    /// The repository is not `OWNER/NAME`.
    #[error(
        "invalid --repo {0:?}: repo must be OWNER/NAME with exactly one '/' and non-empty halves"
    )]
    InvalidRepo(String),
    /// The release directory does not exist or is not a directory.
    #[error("invalid --dir {path}: {reason}")]
    InvalidDirectory {
        /// The rejected path.
        path: PathBuf,
        /// Why the path was rejected.
        reason: String,
    },
    /// A filesystem operation failed.
    #[error("filesystem error at {path}: {source}")]
    File {
        /// Affected path.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// A report could not be serialized to JSON.
    #[error("serialization failed: {0}")]
    Serialization(String),
}

/// Kind of signed file tracked in a report artifact record.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    /// A packaged release archive (`lbm-*.tar.gz` or `lbm-*.zip`).
    Archive,
    /// The CycloneDX SBOM (`sbom.cdx.json`).
    Sbom,
    /// The checksum manifest (`SHA256SUMS`).
    Checksums,
}

/// Captured versions of the two verification tools.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolVersions {
    /// First line of `cosign version` output, or [`VERSION_UNAVAILABLE`].
    pub cosign: String,
    /// First line of `gh --version` output, or [`VERSION_UNAVAILABLE`].
    pub gh: String,
}

/// Verification outcome for one signed file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRecord {
    /// File name inside the release directory.
    pub name: String,
    /// Kind of signed file.
    pub kind: ArtifactKind,
    /// Lowercase hex SHA-256 of the file, or `""` when it is missing or
    /// unreadable.
    pub sha256: String,
    /// Expected bundle file name (`<name>.bundle`).
    pub bundle: String,
    /// Lowercase hex SHA-256 of the bundle, or `""` when it is missing or
    /// unreadable.
    pub bundle_sha256: String,
    /// `true` when `cosign verify-blob` exited 0.
    pub cosign_ok: bool,
    /// Exit code of `cosign verify-blob`; `-1` when it was not run or could
    /// not be spawned.
    pub cosign_exit: i32,
    /// `true` when `gh attestation verify` exited 0.
    pub attestation_ok: bool,
    /// Exit code of `gh attestation verify`; `-1` when it was not run or
    /// could not be spawned.
    pub attestation_exit: i32,
}

/// One `lbm-live-release-trust/1` evidence report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// Schema identifier; always [`REPORT_SCHEMA`].
    pub schema: String,
    /// Release tag (`vX.Y.Z`).
    pub tag: String,
    /// Tagged commit (40 lowercase hex characters).
    pub commit: String,
    /// GitHub repository (`OWNER/NAME`) that owns the release.
    pub repo: String,
    /// Unix timestamp (seconds) when verification was captured.
    pub verified_at_unix: u64,
    /// Captured verification tool versions.
    pub tool_versions: ToolVersions,
    /// Per-file results: archives sorted by name, then SBOM, then checksums.
    pub artifacts: Vec<ArtifactRecord>,
    /// Number of archive files found in the release directory.
    pub archive_count: usize,
    /// `true` when `SHA256SUMS` parses cleanly and covers every archive and
    /// the SBOM with a matching digest.
    pub checksums_verified: bool,
    /// `true` when `sbom.cdx.json` exists as a readable file in the release
    /// directory.
    pub sbom_present: bool,
    /// `true` when every check passed and no failure was recorded.
    pub all_verified: bool,
    /// Short failure messages (tool name, file name, exit code and an
    /// optional stderr excerpt), at most [`MAX_FAILURE_CHARS`] characters each.
    pub failures: Vec<String>,
    /// `true` when the report satisfies every rule required by the release
    /// gate's `stage3-live-release-trust` item.
    pub gate_eligible: bool,
}

/// Inputs for [`record_release`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordOptions {
    /// Release tag; must be valid according to [`is_valid_tag`].
    pub tag: String,
    /// Tagged commit; must be valid according to [`is_valid_commit`].
    pub commit: String,
    /// Repository in `OWNER/NAME` form; see [`is_valid_repo`].
    pub repo: String,
    /// Directory holding the downloaded release assets.
    pub dir: PathBuf,
    /// `cosign` executable to run.
    pub cosign: String,
    /// `gh` executable to run.
    pub gh: String,
}

impl RecordOptions {
    /// Build options with the default `cosign` and `gh` executables.
    pub fn new(
        tag: impl Into<String>,
        commit: impl Into<String>,
        repo: impl Into<String>,
        dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            tag: tag.into(),
            commit: commit.into(),
            repo: repo.into(),
            dir: dir.into(),
            cosign: DEFAULT_COSIGN.to_string(),
            gh: DEFAULT_GH.to_string(),
        }
    }
}

/// Result of [`check_report_str`] / [`check_report_file`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// Schema identifier; always [`CHECK_RESULT_SCHEMA`].
    pub schema: String,
    /// `true` when the report parsed and every invariant held.
    pub valid: bool,
    /// Human-readable problems; empty when `valid` is `true`.
    pub problems: Vec<String>,
}

/// A parsed `SHA256SUMS` manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedChecksums {
    /// `(file name, lowercase hex SHA-256)` entries in manifest order.
    pub entries: Vec<(String, String)>,
    /// Problems found while parsing: malformed lines, duplicate names and
    /// unsafe names.
    pub problems: Vec<String>,
}

/// Outcome of evaluating a `SHA256SUMS` manifest against the signed files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChecksumEvaluation {
    /// `true` when the manifest covers every archive and the SBOM with a
    /// matching digest and no manifest problem was found.
    pub verified: bool,
    /// Failure messages; empty when `verified` is `true`.
    pub failures: Vec<String>,
}

/// Returns `true` when `tag` starts with `v`, has at least one character
/// after it, and contains no whitespace or control characters.
pub fn is_valid_tag(tag: &str) -> bool {
    tag.starts_with('v')
        && tag.chars().count() > 1
        && !tag.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Validate a release tag, returning [`LiveTrustError::InvalidTag`] otherwise.
pub fn validate_tag(tag: &str) -> Result<(), LiveTrustError> {
    if is_valid_tag(tag) {
        Ok(())
    } else {
        Err(LiveTrustError::InvalidTag(tag.to_string()))
    }
}

/// Returns `true` when every byte of `value` is a lowercase hex digit
/// (`0-9`, `a-f`).
fn is_lower_hex(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Returns `true` when `commit` is exactly 40 lowercase hex characters.
pub fn is_valid_commit(commit: &str) -> bool {
    commit.len() == 40 && is_lower_hex(commit)
}

/// Validate a tagged commit, returning [`LiveTrustError::InvalidCommit`]
/// otherwise.
pub fn validate_commit(commit: &str) -> Result<(), LiveTrustError> {
    if is_valid_commit(commit) {
        Ok(())
    } else {
        Err(LiveTrustError::InvalidCommit(commit.to_string()))
    }
}

/// Returns `true` when `repo` has exactly one `/`, both halves are non-empty
/// and it contains no whitespace or control characters.
pub fn is_valid_repo(repo: &str) -> bool {
    match repo.split_once('/') {
        Some((owner, name)) => {
            !owner.is_empty()
                && !name.is_empty()
                && !name.contains('/')
                && !repo.chars().any(|c| c.is_whitespace() || c.is_control())
        }
        None => false,
    }
}

/// Validate a repository, returning [`LiveTrustError::InvalidRepo`] otherwise.
pub fn validate_repo(repo: &str) -> Result<(), LiveTrustError> {
    if is_valid_repo(repo) {
        Ok(())
    } else {
        Err(LiveTrustError::InvalidRepo(repo.to_string()))
    }
}

/// Returns `true` when `name` is a release archive file name: it starts with
/// `lbm-` and ends with `.tar.gz` or `.zip`.
pub fn is_archive_name(name: &str) -> bool {
    name.starts_with("lbm-") && (name.ends_with(".tar.gz") || name.ends_with(".zip"))
}

/// Returns `true` when `value` is exactly 64 lowercase hex characters.
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && is_lower_hex(value)
}

/// Truncate `text` to at most `max_chars` characters without splitting a
/// multi-byte character. When truncation happens, the last three characters
/// of the result are `...`.
fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Append `message` to `failures` after truncating it to
/// [`MAX_FAILURE_CHARS`] characters; identical consecutive messages are only
/// stored once.
fn push_failure(failures: &mut Vec<String>, message: &str) {
    let message = truncate_chars(message.trim(), MAX_FAILURE_CHARS);
    if message.is_empty() {
        return;
    }
    if !failures.iter().any(|existing| existing == &message) {
        failures.push(message);
    }
}

fn file_error(path: &Path, source: std::io::Error) -> LiveTrustError {
    LiveTrustError::File {
        path: path.to_path_buf(),
        source,
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

fn sha256_file(path: &Path) -> Result<String, LiveTrustError> {
    let mut file = File::open(path).map_err(|source| file_error(path, source))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|source| file_error(path, source))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Parse one `SHA256SUMS` line: `<64 hex>  <name>` (text mode) or
/// `<64 hex> *<name>` (binary mode). Empty lines are skipped.
fn parse_manifest_line(line: &str) -> Result<Option<(String, String)>, String> {
    let line = line.strip_suffix('\r').unwrap_or(line);
    if line.trim().is_empty() {
        return Ok(None);
    }
    let snippet = truncate_chars(line.trim(), 80);
    let Some(digest_raw) = line.get(0..64) else {
        return Err(format!("malformed SHA256SUMS line: {snippet}"));
    };
    if !digest_raw.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("malformed SHA256SUMS line: {snippet}"));
    }
    let rest = &line[64..];
    let name = if let Some(name) = rest.strip_prefix("  ") {
        name
    } else if let Some(name) = rest.strip_prefix(" *") {
        name
    } else {
        return Err(format!("malformed SHA256SUMS line: {snippet}"));
    };
    let unsafe_name = name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
        || name.chars().any(|c| c.is_control());
    if unsafe_name {
        return Err(format!(
            "invalid SHA256SUMS file name: {}",
            truncate_chars(name, 80)
        ));
    }
    Ok(Some((name.to_string(), digest_raw.to_ascii_lowercase())))
}

/// Parse `SHA256SUMS` text into `(file name, lowercase hex digest)` entries.
///
/// Blank lines are skipped and a trailing `\r` is tolerated. Malformed lines,
/// duplicate file names and names containing path separators are reported in
/// [`ParsedChecksums::problems`] and left out of `entries`.
pub fn parse_sha256sums(text: &str) -> ParsedChecksums {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut problems: Vec<String> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        match parse_manifest_line(line) {
            Ok(None) => {}
            Ok(Some((name, digest))) => {
                if entries.iter().any(|(existing, _)| existing == &name) {
                    problems.push(format!(
                        "duplicate SHA256SUMS entry on line {}: {}",
                        index + 1,
                        truncate_chars(&name, 80)
                    ));
                } else {
                    entries.push((name, digest));
                }
            }
            Err(problem) => problems.push(problem),
        }
    }
    ParsedChecksums { entries, problems }
}

/// Evaluate a `SHA256SUMS` manifest against the signed files of a release.
///
/// `signed` lists `(file name, lowercase hex SHA-256)` for every archive found
/// in the directory and for `sbom.cdx.json` when it is readable; an empty
/// digest marks a file that could not be hashed. `sbom_present` records
/// whether the SBOM exists as a readable file.
///
/// The manifest is verified only when it is non-empty, has no malformed,
/// duplicate or unsafe lines, at least one archive is present, the SBOM is
/// present, and every archive plus the SBOM is listed with a matching digest.
/// Extra entries beyond the signed files are tolerated.
pub fn evaluate_checksums(
    manifest: &str,
    signed: &[(String, String)],
    sbom_present: bool,
) -> ChecksumEvaluation {
    let mut failures: Vec<String> = Vec::new();
    let parsed = parse_sha256sums(manifest);
    for problem in &parsed.problems {
        push_failure(&mut failures, problem);
    }
    if manifest.trim().is_empty() {
        push_failure(&mut failures, "SHA256SUMS is empty");
    } else if parsed.entries.is_empty() && failures.is_empty() {
        push_failure(&mut failures, "SHA256SUMS has no valid entries");
    }

    let archive_count = signed
        .iter()
        .filter(|(name, _)| is_archive_name(name))
        .count();
    if archive_count == 0 {
        push_failure(
            &mut failures,
            "no release archives found (expected lbm-*.tar.gz or lbm-*.zip)",
        );
    }
    if !sbom_present {
        push_failure(&mut failures, &format!("missing artifact: {SBOM_FILE}"));
    }

    for (name, digest) in signed {
        let required = is_archive_name(name) || name == SBOM_FILE;
        if !required {
            continue;
        }
        if digest.is_empty() {
            push_failure(
                &mut failures,
                &format!("checksum unverifiable: {name} (digest unavailable)"),
            );
            continue;
        }
        match parsed
            .entries
            .iter()
            .find(|(entry_name, _)| entry_name == name)
        {
            Some((_, listed)) if listed == digest => {}
            Some(_) => push_failure(&mut failures, &format!("checksum mismatch: {name}")),
            None => push_failure(&mut failures, &format!("checksum entry missing: {name}")),
        }
    }

    ChecksumEvaluation {
        verified: failures.is_empty(),
        failures,
    }
}

/// Recompute `all_verified` from the other report fields:
/// `archive_count >= 1`, `checksums_verified`, `sbom_present`, no recorded
/// failure, and every artifact record has both `cosign_ok` and
/// `attestation_ok`.
pub fn compute_all_verified(report: &Report) -> bool {
    report.archive_count >= 1
        && report.checksums_verified
        && report.sbom_present
        && report.failures.is_empty()
        && report
            .artifacts
            .iter()
            .all(|artifact| artifact.cosign_ok && artifact.attestation_ok)
}

/// Recompute `gate_eligible` from the other report fields: valid tag, 40-hex
/// commit and `OWNER/NAME` repo, `verified_at_unix > 0`, at least
/// [`MIN_GATE_ARCHIVES`] archives, [`compute_all_verified`], every artifact
/// verified by both tools, and artifact records covering archives, the SBOM
/// and the checksums.
pub fn compute_gate_eligible(report: &Report) -> bool {
    let archive_artifacts = report
        .artifacts
        .iter()
        .filter(|artifact| artifact.kind == ArtifactKind::Archive)
        .count();
    let has_sbom = report
        .artifacts
        .iter()
        .any(|artifact| artifact.kind == ArtifactKind::Sbom);
    let has_checksums = report
        .artifacts
        .iter()
        .any(|artifact| artifact.kind == ArtifactKind::Checksums);
    let all_artifacts_ok = report
        .artifacts
        .iter()
        .all(|artifact| artifact.cosign_ok && artifact.attestation_ok);
    is_valid_tag(&report.tag)
        && is_valid_commit(&report.commit)
        && is_valid_repo(&report.repo)
        && report.verified_at_unix > 0
        && report.archive_count >= MIN_GATE_ARCHIVES
        && compute_all_verified(report)
        && all_artifacts_ok
        && archive_artifacts >= MIN_GATE_ARCHIVES
        && has_sbom
        && has_checksums
}

/// Validate the structure and internal consistency of a report.
///
/// Returns a list of problems; an empty list means the report is valid. This
/// checks the schema identifier, tag/commit/repo syntax, artifact ordering,
/// naming and field invariants, and that `all_verified` and `gate_eligible`
/// match the values recomputed from the report fields. It does not re-run any
/// verification tool.
pub fn validate_report(report: &Report) -> Vec<String> {
    let mut problems: Vec<String> = Vec::new();
    if report.schema != REPORT_SCHEMA {
        problems.push(format!(
            "schema mismatch: expected {REPORT_SCHEMA:?}, found {:?}",
            report.schema
        ));
    }
    if !is_valid_tag(&report.tag) {
        problems.push(format!("invalid tag: {:?}", report.tag));
    }
    if !is_valid_commit(&report.commit) {
        problems.push(format!("invalid commit: {:?}", report.commit));
    }
    if !is_valid_repo(&report.repo) {
        problems.push(format!("invalid repo: {:?}", report.repo));
    }
    if report.tool_versions.cosign.trim().is_empty() {
        problems.push("tool_versions.cosign is empty".to_string());
    }
    if report.tool_versions.gh.trim().is_empty() {
        problems.push("tool_versions.gh is empty".to_string());
    }

    let mut last_archive: Option<&str> = None;
    let mut archive_artifacts = 0usize;
    let mut seen_sbom = false;
    let mut seen_checksums = false;
    let mut sbom_digest: Option<&str> = None;
    let mut checksums_digest: Option<&str> = None;

    for (index, artifact) in report.artifacts.iter().enumerate() {
        let label = format!("artifacts[{index}] ({})", artifact.name);
        match artifact.kind {
            ArtifactKind::Archive => {
                if seen_sbom || seen_checksums {
                    problems.push(format!(
                        "{label}: archive artifact appears after the sbom or checksums record"
                    ));
                }
                archive_artifacts += 1;
                if !is_archive_name(&artifact.name) {
                    problems.push(format!(
                        "{label}: archive name does not match lbm-*.tar.gz or lbm-*.zip"
                    ));
                }
                if let Some(previous) = last_archive {
                    if previous >= artifact.name.as_str() {
                        problems.push(format!(
                            "{label}: archive artifacts are not sorted by name (after {previous:?})"
                        ));
                    }
                }
                last_archive = Some(&artifact.name);
            }
            ArtifactKind::Sbom => {
                if seen_sbom {
                    problems.push(format!("{label}: duplicate sbom artifact record"));
                }
                if seen_checksums {
                    problems.push(format!(
                        "{label}: sbom artifact appears after the checksums record"
                    ));
                }
                seen_sbom = true;
                if artifact.name != SBOM_FILE {
                    problems.push(format!("{label}: sbom artifact name must be {SBOM_FILE:?}"));
                }
                sbom_digest = Some(&artifact.sha256);
            }
            ArtifactKind::Checksums => {
                if seen_checksums {
                    problems.push(format!("{label}: duplicate checksums artifact record"));
                }
                seen_checksums = true;
                if artifact.name != CHECKSUMS_FILE {
                    problems.push(format!(
                        "{label}: checksums artifact name must be {CHECKSUMS_FILE:?}"
                    ));
                }
                checksums_digest = Some(&artifact.sha256);
            }
        }
        if report.artifacts[..index]
            .iter()
            .any(|previous| previous.name == artifact.name)
        {
            problems.push(format!("{label}: duplicate artifact name"));
        }
        let expected_bundle = format!("{}{BUNDLE_SUFFIX}", artifact.name);
        if artifact.bundle != expected_bundle {
            problems.push(format!(
                "{label}: bundle must be {expected_bundle:?}, found {:?}",
                artifact.bundle
            ));
        }
        if !artifact.sha256.is_empty() && !is_sha256_hex(&artifact.sha256) {
            problems.push(format!(
                "{label}: sha256 must be empty or 64 lowercase hex characters"
            ));
        }
        if !artifact.bundle_sha256.is_empty() && !is_sha256_hex(&artifact.bundle_sha256) {
            problems.push(format!(
                "{label}: bundle_sha256 must be empty or 64 lowercase hex characters"
            ));
        }
        if artifact.cosign_exit < -1 {
            problems.push(format!(
                "{label}: cosign_exit {} is below -1",
                artifact.cosign_exit
            ));
        }
        if artifact.attestation_exit < -1 {
            problems.push(format!(
                "{label}: attestation_exit {} is below -1",
                artifact.attestation_exit
            ));
        }
        if artifact.cosign_ok != (artifact.cosign_exit == 0) {
            problems.push(format!(
                "{label}: cosign_ok={} disagrees with cosign_exit={}",
                artifact.cosign_ok, artifact.cosign_exit
            ));
        }
        if artifact.attestation_ok != (artifact.attestation_exit == 0) {
            problems.push(format!(
                "{label}: attestation_ok={} disagrees with attestation_exit={}",
                artifact.attestation_ok, artifact.attestation_exit
            ));
        }
        if artifact.sha256.is_empty()
            && (artifact.cosign_exit != -1 || artifact.attestation_exit != -1)
        {
            problems.push(format!(
                "{label}: a tool was run for an artifact without a digest"
            ));
        }
        if artifact.cosign_ok && artifact.bundle_sha256.is_empty() {
            problems.push(format!(
                "{label}: cosign_ok is true but bundle_sha256 is empty"
            ));
        }
    }

    if !seen_sbom {
        problems.push(format!("missing {SBOM_FILE} artifact record"));
    }
    if !seen_checksums {
        problems.push(format!("missing {CHECKSUMS_FILE} artifact record"));
    }
    if report.archive_count != archive_artifacts {
        problems.push(format!(
            "archive_count {} does not match {} archive artifact record(s)",
            report.archive_count, archive_artifacts
        ));
    }
    match sbom_digest {
        Some(digest) => {
            if report.sbom_present != !digest.is_empty() {
                problems.push(format!(
                    "sbom_present={} disagrees with the sbom artifact digest",
                    report.sbom_present
                ));
            }
        }
        None => {
            if report.sbom_present {
                problems
                    .push("sbom_present is true but there is no sbom artifact record".to_string());
            }
        }
    }
    if report.checksums_verified {
        let checksums_has_digest = checksums_digest.is_some_and(|digest| !digest.is_empty());
        if !checksums_has_digest {
            problems.push(
                "checksums_verified is true but the checksums artifact has no digest".to_string(),
            );
        }
        if !report.sbom_present {
            problems.push("checksums_verified is true but sbom_present is false".to_string());
        }
        if report.archive_count == 0 {
            problems.push("checksums_verified is true but archive_count is 0".to_string());
        }
    }
    for (index, failure) in report.failures.iter().enumerate() {
        if failure.trim().is_empty() {
            problems.push(format!("failures[{index}] is empty"));
        }
    }

    let expected_all = compute_all_verified(report);
    if report.all_verified != expected_all {
        problems.push(format!(
            "all_verified={} is inconsistent with the report fields (expected {expected_all})",
            report.all_verified
        ));
    }
    let expected_gate = compute_gate_eligible(report);
    if report.gate_eligible != expected_gate {
        problems.push(format!(
            "gate_eligible={} is inconsistent with the report fields (expected {expected_gate})",
            report.gate_eligible
        ));
    }
    problems
}

/// Parse report JSON text and validate it, returning a [`CheckResult`].
pub fn check_report_str(text: &str) -> CheckResult {
    match serde_json::from_str::<Report>(text) {
        Ok(report) => {
            let problems = validate_report(&report);
            CheckResult {
                schema: CHECK_RESULT_SCHEMA.to_string(),
                valid: problems.is_empty(),
                problems,
            }
        }
        Err(error) => CheckResult {
            schema: CHECK_RESULT_SCHEMA.to_string(),
            valid: false,
            problems: vec![format!("cannot parse report JSON: {error}")],
        },
    }
}

/// Read a report file from disk, parse it and validate it.
pub fn check_report_file(path: &Path) -> Result<CheckResult, LiveTrustError> {
    let text = fs::read_to_string(path).map_err(|source| file_error(path, source))?;
    Ok(check_report_str(&text))
}

/// Serialize a report as pretty JSON with a trailing newline.
pub fn report_json(report: &Report) -> Result<String, LiveTrustError> {
    let mut text = serde_json::to_string_pretty(report)
        .map_err(|error| LiveTrustError::Serialization(error.to_string()))?;
    text.push('\n');
    Ok(text)
}

/// Write a report as pretty JSON, creating parent directories as needed.
pub fn write_report(path: &Path, report: &Report) -> Result<(), LiveTrustError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| file_error(parent, source))?;
        }
    }
    let text = report_json(report)?;
    fs::write(path, text).map_err(|source| file_error(path, source))
}

struct ToolOutcome {
    ok: bool,
    exit: i32,
    detail: Option<String>,
}

fn first_line_excerpt(text: &str, max_chars: usize) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(|line| truncate_chars(line, max_chars))
}

fn execute_tool(tool: &str, args: &[OsString]) -> ToolOutcome {
    match Command::new(tool).args(args).output() {
        Ok(output) => {
            let exit = output.status.code().unwrap_or(-1);
            let ok = output.status.success();
            let detail = if ok {
                None
            } else {
                first_line_excerpt(&String::from_utf8_lossy(&output.stderr), 120)
                    .or_else(|| first_line_excerpt(&String::from_utf8_lossy(&output.stdout), 120))
            };
            ToolOutcome { ok, exit, detail }
        }
        Err(error) => ToolOutcome {
            ok: false,
            exit: -1,
            detail: Some(format!("could not run tool: {error}")),
        },
    }
}

fn tool_failure_message(tool_label: &str, name: &str, outcome: &ToolOutcome) -> String {
    let mut message = format!("{tool_label} failed: {name} (exit {})", outcome.exit);
    if let Some(detail) = &outcome.detail {
        if !detail.is_empty() {
            message.push_str(": ");
            message.push_str(detail);
        }
    }
    truncate_chars(&message, MAX_FAILURE_CHARS)
}

fn capture_version(tool: &str, args: &[&str]) -> String {
    match Command::new(tool).args(args).output() {
        Ok(output) if output.status.success() => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let line = stdout.lines().next().unwrap_or("").trim();
            if line.is_empty() {
                VERSION_UNAVAILABLE.to_string()
            } else {
                truncate_chars(line, MAX_VERSION_CHARS)
            }
        }
        _ => VERSION_UNAVAILABLE.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn capture_artifact(
    abs_dir: &Path,
    name: &str,
    kind: ArtifactKind,
    repo: &str,
    cosign: &str,
    gh: &str,
    failures: &mut Vec<String>,
) -> ArtifactRecord {
    let path = abs_dir.join(name);
    let bundle_name = format!("{name}{BUNDLE_SUFFIX}");
    let bundle_path = abs_dir.join(&bundle_name);

    let sha256 = if path.is_file() {
        match sha256_file(&path) {
            Ok(digest) => digest,
            Err(_) => {
                push_failure(failures, &format!("cannot read artifact: {name}"));
                String::new()
            }
        }
    } else {
        push_failure(failures, &format!("missing artifact: {name}"));
        String::new()
    };

    let bundle_sha256 = if bundle_path.is_file() {
        match sha256_file(&bundle_path) {
            Ok(digest) => digest,
            Err(_) => {
                push_failure(failures, &format!("cannot read bundle: {bundle_name}"));
                String::new()
            }
        }
    } else {
        String::new()
    };

    let mut cosign_ok = false;
    let mut cosign_exit = -1;
    let mut attestation_ok = false;
    let mut attestation_exit = -1;

    if !sha256.is_empty() {
        if bundle_sha256.is_empty() {
            push_failure(failures, &format!("missing bundle: {bundle_name}"));
        } else {
            let identity = format!("https://github.com/{repo}/.github/workflows/release.yml@.*");
            let args = vec![
                OsString::from("verify-blob"),
                OsString::from("--bundle"),
                bundle_path.clone().into_os_string(),
                OsString::from("--certificate-identity-regexp"),
                OsString::from(identity),
                OsString::from("--certificate-oidc-issuer"),
                OsString::from(GITHUB_OIDC_ISSUER),
                path.clone().into_os_string(),
            ];
            let outcome = execute_tool(cosign, &args);
            cosign_ok = outcome.ok;
            cosign_exit = outcome.exit;
            if !cosign_ok {
                push_failure(
                    failures,
                    &tool_failure_message("cosign verify-blob", name, &outcome),
                );
            }
        }

        let args = vec![
            OsString::from("attestation"),
            OsString::from("verify"),
            path.clone().into_os_string(),
            OsString::from("--repo"),
            OsString::from(repo),
        ];
        let outcome = execute_tool(gh, &args);
        attestation_ok = outcome.ok;
        attestation_exit = outcome.exit;
        if !attestation_ok {
            push_failure(
                failures,
                &tool_failure_message("gh attestation verify", name, &outcome),
            );
        }
    }

    ArtifactRecord {
        name: name.to_string(),
        kind,
        sha256,
        bundle: bundle_name,
        bundle_sha256,
        cosign_ok,
        cosign_exit,
        attestation_ok,
        attestation_exit,
    }
}

/// Capture live release trust evidence from a downloaded release directory.
///
/// The directory is expected to contain the assets downloaded from a tagged
/// GitHub Release: archives named `lbm-*.tar.gz` / `lbm-*.zip`, `sbom.cdx.json`,
/// `SHA256SUMS` and one `<file>.bundle` per signed file.
///
/// For every signed file the function records its SHA-256 and bundle SHA-256,
/// and runs `<cosign> verify-blob` (with the release workflow identity regexp
/// and GitHub OIDC issuer) and `<gh> attestation verify --repo <repo>`.
/// Missing files or bundles, malformed checksums and tool failures are
/// collected in [`Report::failures`]; the returned report is always complete
/// and structurally valid, even when verification failed component-wise.
///
/// # Errors
///
/// Returns an error only for invalid inputs (tag, commit, repo, directory) or
/// filesystem failures that prevent reading the directory. Tool failures are
/// recorded in the report instead.
pub fn record_release(options: &RecordOptions) -> Result<Report, LiveTrustError> {
    validate_tag(&options.tag)?;
    validate_commit(&options.commit)?;
    validate_repo(&options.repo)?;
    if !options.dir.is_dir() {
        return Err(LiveTrustError::InvalidDirectory {
            path: options.dir.clone(),
            reason: "not an existing directory".to_string(),
        });
    }
    let abs_dir =
        fs::canonicalize(&options.dir).map_err(|source| file_error(&options.dir, source))?;

    let mut archives: Vec<String> = Vec::new();
    let entries = fs::read_dir(&abs_dir).map_err(|source| file_error(&abs_dir, source))?;
    for entry in entries {
        let entry = entry.map_err(|source| file_error(&abs_dir, source))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            if is_archive_name(name) {
                archives.push(name.to_string());
            }
        }
    }
    archives.sort();

    let tool_versions = ToolVersions {
        cosign: capture_version(&options.cosign, &["version"]),
        gh: capture_version(&options.gh, &["--version"]),
    };

    let mut failures: Vec<String> = Vec::new();
    let mut signed_for_checksums: Vec<(String, String)> = Vec::new();
    let mut artifacts: Vec<ArtifactRecord> = Vec::new();

    for name in &archives {
        let record = capture_artifact(
            &abs_dir,
            name,
            ArtifactKind::Archive,
            &options.repo,
            &options.cosign,
            &options.gh,
            &mut failures,
        );
        signed_for_checksums.push((name.clone(), record.sha256.clone()));
        artifacts.push(record);
    }
    let archive_count = archives.len();

    let sbom_record = capture_artifact(
        &abs_dir,
        SBOM_FILE,
        ArtifactKind::Sbom,
        &options.repo,
        &options.cosign,
        &options.gh,
        &mut failures,
    );
    let sbom_present = !sbom_record.sha256.is_empty();
    if sbom_present {
        signed_for_checksums.push((SBOM_FILE.to_string(), sbom_record.sha256.clone()));
    }
    artifacts.push(sbom_record);

    let (checksums_verified, checksum_failures) = match fs::read(abs_dir.join(CHECKSUMS_FILE)) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => {
                let evaluation = evaluate_checksums(&text, &signed_for_checksums, sbom_present);
                (evaluation.verified, evaluation.failures)
            }
            Err(_) => (false, vec!["SHA256SUMS is not valid UTF-8".to_string()]),
        },
        // Missing or unreadable manifests are reported as artifact failures
        // by `capture_artifact` below; there is no text to evaluate here.
        Err(_) => (false, Vec::new()),
    };
    for failure in &checksum_failures {
        push_failure(&mut failures, failure);
    }

    let checksums_record = capture_artifact(
        &abs_dir,
        CHECKSUMS_FILE,
        ArtifactKind::Checksums,
        &options.repo,
        &options.cosign,
        &options.gh,
        &mut failures,
    );
    artifacts.push(checksums_record);

    let mut report = Report {
        schema: REPORT_SCHEMA.to_string(),
        tag: options.tag.clone(),
        commit: options.commit.clone(),
        repo: options.repo.clone(),
        verified_at_unix: unix_now(),
        tool_versions,
        artifacts,
        archive_count,
        checksums_verified,
        sbom_present,
        all_verified: false,
        failures,
        gate_eligible: false,
    };
    report.all_verified = compute_all_verified(&report);
    report.gate_eligible = compute_gate_eligible(&report);
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_chars_respects_char_boundaries() {
        assert_eq!(truncate_chars("hello", 10), "hello");
        assert_eq!(truncate_chars("hello", 5), "hello");
        assert_eq!(truncate_chars("hello world", 8), "hello...");
        assert_eq!(truncate_chars("abc", 3), "abc");
        assert_eq!(truncate_chars("abcdef", 3), "abc");
        assert_eq!(truncate_chars("", 5), "");

        let multibyte = "é".repeat(300);
        let cut = truncate_chars(&multibyte, MAX_FAILURE_CHARS);
        assert_eq!(cut.chars().count(), MAX_FAILURE_CHARS);
        assert!(cut.ends_with("..."));
        assert!(cut.chars().all(|c| c == 'é' || c == '.'));

        let mixed = "aé".repeat(150);
        for limit in [1usize, 2, 3, 4, 10, 199, 200] {
            let cut = truncate_chars(&mixed, limit);
            assert!(cut.chars().count() <= limit);
            assert!(std::str::from_utf8(cut.as_bytes()).is_ok());
        }
    }

    #[test]
    fn push_failure_truncates_and_deduplicates() {
        let mut failures = Vec::new();
        push_failure(&mut failures, "  ");
        assert!(failures.is_empty());
        push_failure(&mut failures, "same message");
        push_failure(&mut failures, "same message");
        assert_eq!(failures.len(), 1);
        let long = format!("cosign verify-blob failed: {} (exit 1)", "é".repeat(300));
        push_failure(&mut failures, &long);
        assert_eq!(failures.len(), 2);
        assert_eq!(failures[1].chars().count(), MAX_FAILURE_CHARS);
        assert!(failures[1].ends_with("..."));
    }

    #[test]
    fn manifest_line_parser_handles_separators_and_crlf() {
        let digest = "ab".repeat(32);
        let text = format!("\n{digest}  text-mode.tar.gz\r\n{digest} *binary-mode.zip\n   \n");
        let parsed = parse_sha256sums(&text);
        assert!(
            parsed.problems.is_empty(),
            "problems: {:?}",
            parsed.problems
        );
        assert_eq!(
            parsed.entries,
            vec![
                ("text-mode.tar.gz".to_string(), digest.clone()),
                ("binary-mode.zip".to_string(), digest.clone()),
            ]
        );

        let upper = format!("{}  sbom.cdx.json\n", digest.to_uppercase());
        let parsed = parse_sha256sums(&upper);
        assert_eq!(parsed.entries[0].1, digest);

        // A single space, a missing separator, a short digest and a bad hex
        // character are all malformed.
        let malformed = format!(
            "{digest} one-space.txt\n{digest}missing-sep.txt\nabc  short.txt\n{}  bad-hex.txt\n",
            "zz".repeat(32)
        );
        let parsed = parse_sha256sums(&malformed);
        assert!(parsed.entries.is_empty());
        assert_eq!(parsed.problems.len(), 4);
        assert!(
            parsed
                .problems
                .iter()
                .all(|problem| problem.contains("malformed SHA256SUMS line"))
        );

        // Duplicate entries and unsafe names are rejected.
        let duplicate = format!("{digest}  same.txt\n{digest}  same.txt\n");
        let parsed = parse_sha256sums(&duplicate);
        assert_eq!(parsed.entries.len(), 1);
        assert!(parsed.problems[0].contains("duplicate SHA256SUMS entry"));

        for unsafe_name in ["../escape.txt", "dir/file.txt", "dir\\file.txt", ".", ".."] {
            let text = format!("{digest}  {unsafe_name}\n");
            let parsed = parse_sha256sums(&text);
            assert!(
                parsed.entries.is_empty(),
                "accepted unsafe name {unsafe_name}"
            );
            assert!(parsed.problems[0].contains("invalid SHA256SUMS file name"));
        }
    }
}
