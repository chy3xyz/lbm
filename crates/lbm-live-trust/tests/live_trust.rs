//! Integration tests for `lbm-live-trust`.
//!
//! Pure validation, checksum and report-consistency tests run on every
//! platform. Tests that execute fake `cosign` / `gh` shell scripts and inspect
//! their argv are `#[cfg(unix)]` only.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lbm_live_trust::{
    ArtifactKind, ArtifactRecord, CHECK_RESULT_SCHEMA, CHECKSUMS_FILE, CheckResult, REPORT_SCHEMA,
    Report, SBOM_FILE, ToolVersions, VERSION_UNAVAILABLE, check_report_str, compute_all_verified,
    compute_gate_eligible, evaluate_checksums, is_archive_name, is_valid_commit, is_valid_repo,
    is_valid_tag, parse_sha256sums, report_json, validate_commit, validate_repo, validate_report,
    validate_tag,
};

const GOOD_COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Self-cleaning unique temporary directory.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "lbm-live-trust-test-{label}-{}-{nanos}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn join(&self, relative: impl AsRef<Path>) -> PathBuf {
        self.path.join(relative)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(bytes))
}

fn write_file(path: &Path, bytes: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent directory");
    }
    fs::write(path, bytes).expect("write fixture file");
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lbm-live-trust"))
        .args(args)
        .output()
        .expect("run lbm-live-trust binary")
}

/// A synthetic release directory laid out like a downloaded GitHub Release:
/// archives, `sbom.cdx.json`, a correct `SHA256SUMS` and one `.bundle` per
/// signed file.
struct Fixture {
    dir: TempDir,
    signed: Vec<(String, String)>,
}

fn build_fixture(label: &str, archive_names: &[&str]) -> Fixture {
    let dir = TempDir::new(label);
    let mut signed: Vec<(String, String)> = Vec::new();
    for name in archive_names {
        let content = format!("archive bytes for {name}\n");
        write_file(&dir.join(name), content.as_bytes());
        signed.push((name.to_string(), sha256_hex(content.as_bytes())));
    }
    let sbom = br#"{"bomFormat":"CycloneDX","specVersion":"1.5","version":1}"#;
    write_file(&dir.join(SBOM_FILE), sbom);
    signed.push((SBOM_FILE.to_string(), sha256_hex(sbom)));

    let mut sorted = signed.clone();
    sorted.sort_by(|left, right| left.0.cmp(&right.0));
    let mut manifest = String::new();
    for (name, digest) in &sorted {
        manifest.push_str(&format!("{digest}  {name}\n"));
    }
    write_file(&dir.join(CHECKSUMS_FILE), manifest.as_bytes());
    signed.push((CHECKSUMS_FILE.to_string(), sha256_hex(manifest.as_bytes())));

    for (name, _) in &signed {
        let bundle = format!(
            "{{\"mediaType\":\"application/vnd.dev.sigstore.bundle+json;version=0.3\",\"fake\":true,\"file\":\"{name}\"}}"
        );
        write_file(&dir.join(format!("{name}.bundle")), bundle.as_bytes());
    }

    Fixture { dir, signed }
}

fn digest(seed: u8) -> String {
    format!("{seed:02x}").repeat(32)
}

fn artifact(name: &str, kind: ArtifactKind, ok: bool) -> ArtifactRecord {
    ArtifactRecord {
        name: name.to_string(),
        kind,
        sha256: digest(1),
        bundle: format!("{name}.bundle"),
        bundle_sha256: digest(2),
        cosign_ok: ok,
        cosign_exit: if ok { 0 } else { 1 },
        attestation_ok: ok,
        attestation_exit: if ok { 0 } else { 1 },
    }
}

const REPORT_ARCHIVES: [&str; 3] = [
    "lbm-v0.1.1-aarch64-apple-darwin.tar.gz",
    "lbm-v0.1.1-x86_64-pc-windows-msvc.zip",
    "lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz",
];

fn base_report(archive_count: usize) -> Report {
    let mut artifacts: Vec<ArtifactRecord> = REPORT_ARCHIVES
        .iter()
        .take(archive_count)
        .map(|name| artifact(name, ArtifactKind::Archive, true))
        .collect();
    artifacts.push(artifact(SBOM_FILE, ArtifactKind::Sbom, true));
    artifacts.push(artifact(CHECKSUMS_FILE, ArtifactKind::Checksums, true));
    let report = Report {
        schema: REPORT_SCHEMA.to_string(),
        tag: "v0.1.1".to_string(),
        commit: GOOD_COMMIT.to_string(),
        repo: "chy3xyz/lbm".to_string(),
        verified_at_unix: 1_785_000_000,
        tool_versions: ToolVersions {
            cosign: "cosign version 2.4.1".to_string(),
            gh: "gh version 2.60.0".to_string(),
        },
        artifacts,
        archive_count,
        checksums_verified: true,
        sbom_present: true,
        all_verified: false,
        failures: Vec::new(),
        gate_eligible: false,
    };
    with_flags(report)
}

fn with_flags(mut report: Report) -> Report {
    report.all_verified = compute_all_verified(&report);
    report.gate_eligible = compute_gate_eligible(&report);
    report
}

/// One field mutation applied to a baseline report in a tampering test.
type Mutation = fn(&mut Report);

fn assert_invalid(report: &Report, needle: &str) {
    let problems = validate_report(report);
    assert!(
        problems.iter().any(|problem| problem.contains(needle)),
        "expected a problem containing {needle:?}, got {problems:?}"
    );
}

// ---------------------------------------------------------------------------
// Cross-platform tests: pure validation, checksums, report consistency, CLI
// argument handling, and graceful handling of missing tool binaries.
// ---------------------------------------------------------------------------

#[test]
fn tag_commit_repo_validation() {
    for tag in ["v0.1.1", "v1.0.0-rc.1", "v2026.12.22"] {
        assert!(is_valid_tag(tag), "tag {tag:?} should be valid");
        assert!(validate_tag(tag).is_ok());
    }
    for tag in ["", "v", "0.1.1", "1.0.0", "V0.1.1", "v 0.1.1", "v0.1.1\n"] {
        assert!(!is_valid_tag(tag), "tag {tag:?} should be rejected");
        assert!(matches!(
            validate_tag(tag),
            Err(lbm_live_trust::LiveTrustError::InvalidTag(_))
        ));
    }

    for commit in [GOOD_COMMIT.to_string(), "0".repeat(40), "a".repeat(40)] {
        assert!(is_valid_commit(&commit));
        assert!(validate_commit(&commit).is_ok());
    }
    for commit in [
        String::new(),
        "a".repeat(39),
        "a".repeat(41),
        "A".repeat(40),
        "0123456789abcdef0123456789abcdef0123456g".to_string(),
        "0".repeat(64),
    ] {
        assert!(
            !is_valid_commit(&commit),
            "commit {commit:?} should be rejected"
        );
        assert!(matches!(
            validate_commit(&commit),
            Err(lbm_live_trust::LiveTrustError::InvalidCommit(_))
        ));
    }

    for repo in ["chy3xyz/lbm", "a/b", "owner/repo.name"] {
        assert!(is_valid_repo(repo), "repo {repo:?} should be valid");
        assert!(validate_repo(repo).is_ok());
    }
    for repo in [
        "",
        "lbm",
        "/lbm",
        "chy3xyz/",
        "a/b/c",
        "owner /name",
        "owner/na me",
    ] {
        assert!(!is_valid_repo(repo), "repo {repo:?} should be rejected");
        assert!(matches!(
            validate_repo(repo),
            Err(lbm_live_trust::LiveTrustError::InvalidRepo(_))
        ));
    }
}

#[test]
fn archive_name_detection() {
    assert!(is_archive_name(
        "lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz"
    ));
    assert!(is_archive_name("lbm-v0.1.1-x86_64-pc-windows-msvc.zip"));
    assert!(!is_archive_name("sbom.cdx.json"));
    assert!(!is_archive_name("SHA256SUMS"));
    assert!(!is_archive_name(
        "other-v0.1.1-x86_64-unknown-linux-gnu.tar.gz"
    ));
    assert!(!is_archive_name(
        "lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz.bundle"
    ));
    assert!(!is_archive_name("lbm-notes.txt"));
}

#[test]
fn sha256sums_parsing_handles_formats_and_errors() {
    let good = digest(0xab);
    let text = format!(
        "\n{good}  lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz\r\n{good} *sbom.cdx.json\n\n"
    );
    let parsed = parse_sha256sums(&text);
    assert!(
        parsed.problems.is_empty(),
        "problems: {:?}",
        parsed.problems
    );
    assert_eq!(
        parsed.entries,
        vec![
            (
                "lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz".to_string(),
                good.clone()
            ),
            ("sbom.cdx.json".to_string(), good.clone()),
        ]
    );

    let upper = format!("{}  sbom.cdx.json\n", good.to_uppercase());
    let parsed = parse_sha256sums(&upper);
    assert!(parsed.problems.is_empty());
    assert_eq!(parsed.entries[0].1, good);

    let malformed = format!(
        "{good} single-space.txt\n{good}missing-separator.txt\nabc  short.txt\n{}  bad-hex.txt\n",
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

    let duplicate = format!("{good}  same.txt\n{good}  same.txt\n");
    let parsed = parse_sha256sums(&duplicate);
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!(parsed.problems.len(), 1);
    assert!(parsed.problems[0].contains("duplicate SHA256SUMS entry"));

    for unsafe_name in ["../escape.txt", "dir/file.txt", "dir\\file.txt", ".", ".."] {
        let text = format!("{good}  {unsafe_name}\n");
        let parsed = parse_sha256sums(&text);
        assert!(
            parsed.entries.is_empty(),
            "accepted unsafe name {unsafe_name:?}"
        );
        assert!(parsed.problems[0].contains("invalid SHA256SUMS file name"));
    }
}

#[test]
fn checksum_evaluation_requires_coverage_and_match() {
    let archive_a = "lbm-v0.1.1-aarch64-apple-darwin.tar.gz";
    let archive_b = "lbm-v0.1.1-x86_64-pc-windows-msvc.zip";
    let d_a = digest(0x11);
    let d_b = digest(0x22);
    let d_s = digest(0x33);
    let signed = vec![
        (archive_a.to_string(), d_a.clone()),
        (archive_b.to_string(), d_b.clone()),
        (SBOM_FILE.to_string(), d_s.clone()),
    ];
    let manifest = format!("{d_a}  {archive_a}\n{d_b}  {archive_b}\n{d_s}  {SBOM_FILE}\n");

    let clean = evaluate_checksums(&manifest, &signed, true);
    assert!(clean.verified, "failures: {:?}", clean.failures);
    assert!(clean.failures.is_empty());

    let corrupted = manifest.replace(&d_a, &digest(0xff));
    let result = evaluate_checksums(&corrupted, &signed, true);
    assert!(!result.verified);
    assert_eq!(
        result.failures,
        vec![format!("checksum mismatch: {archive_a}")]
    );

    let missing_entry = format!("{d_b}  {archive_b}\n{d_s}  {SBOM_FILE}\n");
    let result = evaluate_checksums(&missing_entry, &signed, true);
    assert!(!result.verified);
    assert_eq!(
        result.failures,
        vec![format!("checksum entry missing: {archive_a}")]
    );

    let empty = evaluate_checksums("\n\r\n", &signed, true);
    assert!(!empty.verified);
    assert!(
        empty
            .failures
            .iter()
            .any(|failure| failure == "SHA256SUMS is empty")
    );
    assert!(
        empty
            .failures
            .iter()
            .any(|failure| failure == &format!("checksum entry missing: {archive_a}"))
    );

    let no_archives = evaluate_checksums(
        &format!("{d_s}  {SBOM_FILE}\n"),
        &[(SBOM_FILE.to_string(), d_s.clone())],
        true,
    );
    assert!(!no_archives.verified);
    assert!(
        no_archives
            .failures
            .iter()
            .any(|failure| failure.contains("no release archives found"))
    );

    let no_sbom = evaluate_checksums(
        &format!("{d_a}  {archive_a}\n{d_b}  {archive_b}\n"),
        &signed[..2],
        false,
    );
    assert!(!no_sbom.verified);
    assert!(
        no_sbom
            .failures
            .iter()
            .any(|failure| failure == "missing artifact: sbom.cdx.json")
    );

    let malformed = evaluate_checksums(&format!("not a checksum line\n{manifest}"), &signed, true);
    assert!(!malformed.verified);
    assert!(
        malformed
            .failures
            .iter()
            .any(|failure| failure.contains("malformed SHA256SUMS line"))
    );

    let unreadable = vec![
        (archive_a.to_string(), String::new()),
        (archive_b.to_string(), d_b.clone()),
        (SBOM_FILE.to_string(), d_s.clone()),
    ];
    let result = evaluate_checksums(&manifest, &unreadable, true);
    assert!(!result.verified);
    assert!(result
        .failures
        .iter()
        .any(|failure| failure.contains("checksum unverifiable") && failure.contains(archive_a)));

    // Extra entries beyond the signed files are tolerated.
    let extra = format!("{manifest}{}  extra.txt\n", digest(0x44));
    let result = evaluate_checksums(&extra, &signed, true);
    assert!(result.verified, "failures: {:?}", result.failures);
}

#[test]
fn all_verified_and_gate_eligible_rules() {
    let three = base_report(3);
    assert!(three.all_verified);
    assert!(three.gate_eligible);
    assert!(validate_report(&three).is_empty());

    // Two verified archives are all_verified but not gate eligible.
    let two = base_report(2);
    assert!(two.all_verified);
    assert!(!two.gate_eligible);
    assert!(validate_report(&two).is_empty());

    // No archives: the real record also marks checksums unverified.
    let mut empty = base_report(0);
    assert!(!empty.all_verified);
    assert!(!empty.gate_eligible);
    empty.checksums_verified = false;
    empty.failures =
        vec!["no release archives found (expected lbm-*.tar.gz or lbm-*.zip)".to_string()];
    let empty = with_flags(empty);
    assert!(!empty.all_verified);
    assert!(!empty.gate_eligible);
    assert!(validate_report(&empty).is_empty());

    // checked-invalid states (flags recomputed so only the data decides).
    let mut a = base_report(3);
    a.failures
        .push("cosign verify-blob failed: x (exit 1)".to_string());
    let a = with_flags(a);
    assert!(!a.all_verified && !a.gate_eligible);

    let mut b = base_report(3);
    b.checksums_verified = false;
    let b = with_flags(b);
    assert!(!b.all_verified && !b.gate_eligible);

    let mut c = base_report(3);
    c.sbom_present = false;
    let c = with_flags(c);
    assert!(!c.all_verified && !c.gate_eligible);

    let mut d = base_report(3);
    d.artifacts[0].cosign_ok = false;
    d.artifacts[0].cosign_exit = 1;
    let d = with_flags(d);
    assert!(!d.all_verified && !d.gate_eligible);
    assert!(validate_report(&d).is_empty());

    let mut e = base_report(3);
    e.artifacts[4].attestation_ok = false;
    e.artifacts[4].attestation_exit = 1;
    let e = with_flags(e);
    assert!(!e.all_verified && !e.gate_eligible);

    // Identity problems only block gate eligibility.
    for (tag, commit, repo) in [
        ("0.1.1", GOOD_COMMIT, "chy3xyz/lbm"),
        (
            "v0.1.1",
            "ABCDEF0123456789abcdef0123456789abcdef01",
            "chy3xyz/lbm",
        ),
        ("v0.1.1", GOOD_COMMIT, "lbm"),
    ] {
        let mut report = base_report(3);
        report.tag = tag.to_string();
        report.commit = commit.to_string();
        report.repo = repo.to_string();
        let report = with_flags(report);
        assert!(report.all_verified);
        assert!(!report.gate_eligible);
        assert!(!validate_report(&report).is_empty());
    }

    // A zero timestamp blocks gate eligibility.
    let mut undated = base_report(3);
    undated.verified_at_unix = 0;
    let undated = with_flags(undated);
    assert!(undated.all_verified);
    assert!(!undated.gate_eligible);
    assert!(validate_report(&undated).is_empty());
}

#[test]
fn validate_report_rejects_tampering() {
    let cases: Vec<(Mutation, &str)> = vec![
        (
            |r| r.schema = "lbm-live-release-trust/2".to_string(),
            "schema mismatch: expected \"lbm-live-release-trust/1\"",
        ),
        (|r| r.tag = "0.1.1".to_string(), "invalid tag"),
        (
            |r| r.commit = "ABCDEF0123456789abcdef0123456789abcdef01".to_string(),
            "invalid commit",
        ),
        (|r| r.repo = "chy3xyz".to_string(), "invalid repo"),
        (
            |r| r.tool_versions.cosign = String::new(),
            "tool_versions.cosign is empty",
        ),
        (
            |r| r.tool_versions.gh = "   ".to_string(),
            "tool_versions.gh is empty",
        ),
        (
            |r| r.artifacts[0].bundle = "other.bundle".to_string(),
            "bundle must be",
        ),
        (
            |r| r.artifacts[0].sha256 = "not-hex".to_string(),
            "sha256 must be empty or 64 lowercase hex",
        ),
        (
            |r| r.artifacts[0].bundle_sha256 = "XYZ".to_string(),
            "bundle_sha256 must be empty or 64 lowercase hex",
        ),
        (
            |r| r.artifacts[0].cosign_ok = false,
            "cosign_ok=false disagrees with cosign_exit=0",
        ),
        (
            |r| r.artifacts[0].cosign_exit = 2,
            "cosign_ok=true disagrees with cosign_exit=2",
        ),
        (
            |r| r.artifacts[0].attestation_ok = false,
            "attestation_ok=false disagrees with attestation_exit=0",
        ),
        (
            |r| r.artifacts[0].attestation_exit = 7,
            "attestation_ok=true disagrees with attestation_exit=7",
        ),
        (
            |r| r.artifacts[0].cosign_exit = -2,
            "cosign_exit -2 is below -1",
        ),
        (
            |r| r.artifacts[0].attestation_exit = -5,
            "attestation_exit -5 is below -1",
        ),
        (
            |r| r.artifacts[0].sha256 = String::new(),
            "a tool was run for an artifact without a digest",
        ),
        (
            |r| r.artifacts[0].bundle_sha256 = String::new(),
            "cosign_ok is true but bundle_sha256 is empty",
        ),
        (
            |r| r.archive_count = 2,
            "archive_count 2 does not match 3 archive artifact record(s)",
        ),
        (
            |r| r.artifacts.swap(0, 1),
            "archive artifacts are not sorted by name",
        ),
        (
            |r| {
                let last = r.artifacts.remove(4);
                r.artifacts.insert(0, last);
            },
            "archive artifact appears after",
        ),
        (
            |r| {
                let duplicate = r.artifacts[0].clone();
                r.artifacts.insert(1, duplicate);
            },
            "duplicate artifact name",
        ),
        (
            |r| {
                r.artifacts
                    .retain(|artifact| artifact.kind != ArtifactKind::Sbom)
            },
            "missing sbom.cdx.json artifact record",
        ),
        (
            |r| {
                r.artifacts
                    .retain(|artifact| artifact.kind != ArtifactKind::Checksums)
            },
            "missing SHA256SUMS artifact record",
        ),
        (
            |r| r.artifacts[3].name = "other.json".to_string(),
            "sbom artifact name must be",
        ),
        (
            |r| r.artifacts[4].name = "OTHERSUMS".to_string(),
            "checksums artifact name must be",
        ),
        (
            |r| r.artifacts[0].kind = ArtifactKind::Sbom,
            "duplicate sbom artifact record",
        ),
        (
            |r| r.failures.push("  ".to_string()),
            "failures[0] is empty",
        ),
        (
            |r| r.sbom_present = false,
            "sbom_present=false disagrees with the sbom artifact digest",
        ),
        (
            |r| r.all_verified = false,
            "all_verified=false is inconsistent with the report fields (expected true)",
        ),
        (
            |r| r.gate_eligible = false,
            "gate_eligible=false is inconsistent with the report fields (expected true)",
        ),
    ];

    for (mutate, needle) in cases {
        let mut report = base_report(3);
        mutate(&mut report);
        assert_invalid(&report, needle);
    }

    // checksums_verified=true requires a checksums digest.
    let mut no_digest = base_report(3);
    no_digest.artifacts[4].sha256 = String::new();
    assert_invalid(
        &no_digest,
        "checksums_verified is true but the checksums artifact has no digest",
    );

    // checksums_verified=true requires sbom_present and at least one archive.
    let mut no_sbom_flag = base_report(3);
    no_sbom_flag.sbom_present = false;
    let no_sbom_flag = with_flags(no_sbom_flag);
    assert_invalid(&no_sbom_flag, "sbom_present=false disagrees");

    let mut no_archives = base_report(0);
    no_archives.checksums_verified = true;
    let no_archives = with_flags(no_archives);
    assert_invalid(
        &no_archives,
        "checksums_verified is true but archive_count is 0",
    );

    // A stale all_verified flag is caught when a new failure appears.
    let mut stale = base_report(3);
    stale
        .failures
        .push("cosign verify-blob failed: x (exit 1)".to_string());
    stale.all_verified = true;
    assert_invalid(&stale, "all_verified=true is inconsistent");

    // A two-archive report claiming gate eligibility is caught.
    let mut two = base_report(2);
    two.gate_eligible = true;
    assert_invalid(&two, "gate_eligible=true is inconsistent");

    // verify_release-consistent baseline sanity: valid reports have no problems.
    assert!(validate_report(&base_report(3)).is_empty());
    assert!(validate_report(&base_report(2)).is_empty());
}

#[test]
fn report_json_schema_field_names_match_spec() {
    let report = base_report(3);
    let text = report_json(&report).expect("serialize report");
    assert!(text.ends_with('\n'));
    let value: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
    let object = value.as_object().expect("top-level object");

    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        vec![
            "all_verified",
            "archive_count",
            "artifacts",
            "checksums_verified",
            "commit",
            "failures",
            "gate_eligible",
            "repo",
            "sbom_present",
            "schema",
            "tag",
            "tool_versions",
            "verified_at_unix",
        ]
    );
    assert_eq!(
        object["schema"],
        serde_json::json!("lbm-live-release-trust/1")
    );
    assert_eq!(object["tag"], serde_json::json!("v0.1.1"));
    assert_eq!(object["commit"], serde_json::json!(GOOD_COMMIT));
    assert_eq!(object["repo"], serde_json::json!("chy3xyz/lbm"));
    assert!(object["verified_at_unix"].is_u64());
    assert_eq!(object["archive_count"], serde_json::json!(3));
    assert_eq!(object["checksums_verified"], serde_json::json!(true));
    assert_eq!(object["sbom_present"], serde_json::json!(true));
    assert_eq!(object["all_verified"], serde_json::json!(true));
    assert_eq!(object["gate_eligible"], serde_json::json!(true));
    assert_eq!(object["failures"], serde_json::json!([]));

    let versions = object["tool_versions"]
        .as_object()
        .expect("tool_versions object");
    let mut version_keys: Vec<&str> = versions.keys().map(String::as_str).collect();
    version_keys.sort_unstable();
    assert_eq!(version_keys, vec!["cosign", "gh"]);

    let artifacts = object["artifacts"].as_array().expect("artifacts array");
    assert_eq!(artifacts.len(), 5);
    let kinds: Vec<&str> = artifacts
        .iter()
        .map(|entry| entry["kind"].as_str().expect("kind"))
        .collect();
    assert_eq!(
        kinds,
        vec!["archive", "archive", "archive", "sbom", "checksums"]
    );
    let names: Vec<&str> = artifacts
        .iter()
        .map(|entry| entry["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        names,
        vec![
            "lbm-v0.1.1-aarch64-apple-darwin.tar.gz",
            "lbm-v0.1.1-x86_64-pc-windows-msvc.zip",
            "lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz",
            SBOM_FILE,
            CHECKSUMS_FILE,
        ]
    );
    for entry in artifacts {
        let fields = entry.as_object().expect("artifact object");
        let mut field_names: Vec<&str> = fields.keys().map(String::as_str).collect();
        field_names.sort_unstable();
        assert_eq!(
            field_names,
            vec![
                "attestation_exit",
                "attestation_ok",
                "bundle",
                "bundle_sha256",
                "cosign_exit",
                "cosign_ok",
                "kind",
                "name",
                "sha256",
            ]
        );
        let name = fields["name"].as_str().expect("name");
        assert_eq!(fields["sha256"].as_str().expect("sha256").len(), 64);
        assert_eq!(
            fields["bundle"],
            serde_json::json!(format!("{name}.bundle"))
        );
        assert!(fields["cosign_exit"].is_i64());
        assert!(fields["attestation_exit"].is_i64());
    }

    // JSON round-trip and deterministic re-serialization.
    let parsed: Report = serde_json::from_str(&text).expect("round-trip");
    assert_eq!(parsed, report);
    assert_eq!(report_json(&parsed).expect("re-serialize"), text);
    let result = check_report_str(&text);
    assert!(result.valid, "problems: {:?}", result.problems);
    assert_eq!(result.schema, CHECK_RESULT_SCHEMA);

    // Unknown fields are rejected at the top level and inside artifacts.
    let mut with_extra: serde_json::Value = serde_json::from_str(&text).expect("value");
    with_extra["unexpected"] = serde_json::json!(true);
    let result = check_report_str(&serde_json::to_string(&with_extra).expect("serialize"));
    assert!(!result.valid);
    assert!(result.problems[0].contains("cannot parse report JSON"));

    let mut artifact_extra: serde_json::Value = serde_json::from_str(&text).expect("value");
    artifact_extra["artifacts"][0]["unexpected"] = serde_json::json!(1);
    let result = check_report_str(&serde_json::to_string(&artifact_extra).expect("serialize"));
    assert!(!result.valid);
    assert!(result.problems[0].contains("cannot parse report JSON"));

    // Missing required fields are rejected.
    let mut missing: serde_json::Value = serde_json::from_str(&text).expect("value");
    missing
        .as_object_mut()
        .expect("object")
        .remove("gate_eligible");
    let result = check_report_str(&serde_json::to_string(&missing).expect("serialize"));
    assert!(!result.valid);
    assert!(result.problems[0].contains("cannot parse report JSON"));

    // A wrong schema identifier is caught by validation.
    let wrong_schema = text.replace(REPORT_SCHEMA, "lbm-live-release-trust/9");
    let result = check_report_str(&wrong_schema);
    assert!(!result.valid);
    assert!(
        result
            .problems
            .iter()
            .any(|problem| problem.contains("schema mismatch"))
    );

    // Tampered flags in otherwise valid JSON are caught.
    let tampered = text.replace("\"gate_eligible\": true", "\"gate_eligible\": false");
    assert_ne!(text, tampered);
    let result = check_report_str(&tampered);
    assert!(!result.valid);
    assert!(
        result
            .problems
            .iter()
            .any(|problem| problem.contains("gate_eligible=false is inconsistent"))
    );

    let tampered = text.replace("\"all_verified\": true", "\"all_verified\": false");
    let result = check_report_str(&tampered);
    assert!(!result.valid);
    assert!(
        result
            .problems
            .iter()
            .any(|problem| problem.contains("all_verified=false is inconsistent"))
    );
}

#[test]
fn cli_help_and_argument_errors() {
    let help = run_cli(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    let text = String::from_utf8_lossy(&help.stdout);
    for needle in [
        "Usage:", "record", "check", "--tag", "--commit", "--repo", "--dir", "--out", "--cosign",
        "--gh", "--report", "--json",
    ] {
        assert!(text.contains(needle), "help text missing {needle:?}");
    }

    let no_args = run_cli(&[]);
    assert_eq!(no_args.status.code(), Some(1));

    let unknown = run_cli(&["frobnicate"]);
    assert_eq!(unknown.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("unknown command"));

    let missing = run_cli(&["record"]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("record requires"));

    let work = TempDir::new("args");
    let dir = work.path().to_str().expect("utf8 temp path");
    let out = work.join("report.json");
    let out_str = out.to_str().expect("utf8 out path");
    let bad_dir = work.join("no-such-dir");
    let bad_dir_str = bad_dir.to_str().expect("utf8 bad dir path");
    let uppercase_commit = "0123456789ABCDEF0123456789abcdef01234567";

    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec![
                "record",
                "--tag",
                "0.1.1",
                "--commit",
                GOOD_COMMIT,
                "--repo",
                "chy3xyz/lbm",
                "--dir",
                dir,
                "--out",
                out_str,
            ],
            "invalid --tag",
        ),
        (
            vec![
                "record",
                "--tag",
                "v",
                "--commit",
                GOOD_COMMIT,
                "--repo",
                "chy3xyz/lbm",
                "--dir",
                dir,
                "--out",
                out_str,
            ],
            "invalid --tag",
        ),
        (
            vec![
                "record",
                "--tag",
                "v0.1.1",
                "--commit",
                "abc123",
                "--repo",
                "chy3xyz/lbm",
                "--dir",
                dir,
                "--out",
                out_str,
            ],
            "invalid --commit",
        ),
        (
            vec![
                "record",
                "--tag",
                "v0.1.1",
                "--commit",
                uppercase_commit,
                "--repo",
                "chy3xyz/lbm",
                "--dir",
                dir,
                "--out",
                out_str,
            ],
            "invalid --commit",
        ),
        (
            vec![
                "record",
                "--tag",
                "v0.1.1",
                "--commit",
                GOOD_COMMIT,
                "--repo",
                "lbm",
                "--dir",
                dir,
                "--out",
                out_str,
            ],
            "invalid --repo",
        ),
        (
            vec![
                "record",
                "--tag",
                "v0.1.1",
                "--commit",
                GOOD_COMMIT,
                "--repo",
                "a/b/c",
                "--dir",
                dir,
                "--out",
                out_str,
            ],
            "invalid --repo",
        ),
        (
            vec![
                "record",
                "--tag",
                "v0.1.1",
                "--commit",
                GOOD_COMMIT,
                "--repo",
                "chy3xyz/lbm",
                "--dir",
                bad_dir_str,
                "--out",
                out_str,
            ],
            "invalid --dir",
        ),
        (
            vec![
                "record",
                "--tag",
                "v0.1.1",
                "--commit",
                GOOD_COMMIT,
                "--repo",
                "chy3xyz/lbm",
                "--dir",
                dir,
                "--out",
                out_str,
                "--bogus",
            ],
            "unknown record option",
        ),
        (vec!["record", "--tag"], "--tag needs a value"),
        (vec!["check"], "check requires --report"),
        (vec!["check", "--report"], "--report needs a value"),
        (vec!["check", "--bogus"], "unknown check option"),
    ];
    for (args, needle) in cases {
        let output = run_cli(&args);
        assert_eq!(output.status.code(), Some(1), "args {args:?} should fail");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(needle),
            "args {args:?}: stderr {stderr:?} does not contain {needle:?}"
        );
        assert!(
            !out.exists(),
            "no report should be written for invalid input: {args:?}"
        );
    }

    let missing_report = run_cli(&["check", "--report", "/definitely/not/a/report.json"]);
    assert_eq!(missing_report.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&missing_report.stderr).contains("cannot read report"));

    let missing_report_json = run_cli(&[
        "check",
        "--report",
        "/definitely/not/a/report.json",
        "--json",
    ]);
    assert_eq!(missing_report_json.status.code(), Some(1));
    let result: CheckResult =
        serde_json::from_slice(&missing_report_json.stdout).expect("check result JSON");
    assert_eq!(result.schema, CHECK_RESULT_SCHEMA);
    assert!(!result.valid);
    assert!(result.problems[0].contains("cannot read report"));
}

#[test]
fn check_command_validates_handwritten_report() {
    let report = base_report(3);
    let work = TempDir::new("check");
    let path = work.join("report.json");
    let text = report_json(&report).expect("serialize report");
    fs::write(&path, &text).expect("write report");
    let path_str = path.to_str().expect("utf8 path");

    let valid = run_cli(&["check", "--report", path_str]);
    assert_eq!(
        valid.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&valid.stderr)
    );
    assert!(String::from_utf8_lossy(&valid.stdout).contains("report valid"));

    let valid_json = run_cli(&["check", "--report", path_str, "--json"]);
    assert_eq!(valid_json.status.code(), Some(0));
    let result: CheckResult = serde_json::from_slice(&valid_json.stdout).expect("check JSON");
    assert!(result.valid);
    assert!(result.problems.is_empty());
    assert_eq!(result.schema, CHECK_RESULT_SCHEMA);

    let cases: Vec<(&str, String, &str)> = vec![
        (
            "tampered-gate.json",
            text.replace("\"gate_eligible\": true", "\"gate_eligible\": false"),
            "gate_eligible",
        ),
        (
            "tampered-all.json",
            text.replace("\"all_verified\": true", "\"all_verified\": false"),
            "all_verified",
        ),
        (
            "bad-schema.json",
            text.replace(REPORT_SCHEMA, "lbm-live-release-trust/2"),
            "schema mismatch",
        ),
        (
            "artifact-mismatch.json",
            text.replace("\"cosign_ok\": true", "\"cosign_ok\": false"),
            "cosign_ok=false disagrees with cosign_exit=0",
        ),
    ];
    for (file_name, tampered, needle) in cases {
        assert_ne!(tampered, text, "{file_name} was not modified");
        let tampered_path = work.join(file_name);
        fs::write(&tampered_path, &tampered).expect("write tampered report");
        let tampered_str = tampered_path.to_str().expect("utf8 path");
        let human = run_cli(&["check", "--report", tampered_str]);
        assert_eq!(
            human.status.code(),
            Some(1),
            "{file_name} should be rejected"
        );
        let human_stderr = String::from_utf8_lossy(&human.stderr);
        assert!(
            human_stderr.contains(needle),
            "{file_name}: stderr {human_stderr:?} missing {needle:?}"
        );
        let json = run_cli(&["check", "--report", tampered_str, "--json"]);
        assert_eq!(
            json.status.code(),
            Some(1),
            "{file_name} should be rejected"
        );
        let result: CheckResult = serde_json::from_slice(&json.stdout).expect("check JSON");
        assert!(!result.valid);
        assert!(
            result
                .problems
                .iter()
                .any(|problem| problem.contains(needle))
        );
    }

    let garbage_path = work.join("garbage.json");
    fs::write(&garbage_path, "{ not json").expect("write garbage");
    let invalid = run_cli(&[
        "check",
        "--report",
        garbage_path.to_str().expect("utf8"),
        "--json",
    ]);
    assert_eq!(invalid.status.code(), Some(1));
    let result: CheckResult = serde_json::from_slice(&invalid.stdout).expect("check JSON");
    assert!(!result.valid);
    assert!(result.problems[0].contains("cannot parse report JSON"));
}

#[test]
fn record_with_unavailable_tools_still_writes_report_and_exits_one() {
    let fixture = build_fixture("no-tools", &["lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz"]);
    assert_eq!(fixture.signed.len(), 3);
    let work = TempDir::new("no-tools-out");
    let out_path = work.join("out/nested/report.json");
    let missing_cosign = work.join("missing-cosign");
    let missing_gh = work.join("missing-gh");
    let out_str = out_path.to_str().expect("utf8 out path");

    let output = run_cli(&[
        "record",
        "--tag",
        "v0.1.1",
        "--commit",
        GOOD_COMMIT,
        "--repo",
        "chy3xyz/lbm",
        "--dir",
        fixture.dir.path().to_str().expect("utf8 fixture path"),
        "--out",
        out_str,
        "--cosign",
        missing_cosign.to_str().expect("utf8 cosign path"),
        "--gh",
        missing_gh.to_str().expect("utf8 gh path"),
        "--json",
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // The report is written (creating parent directories) and printed as JSON.
    let file_text = fs::read_to_string(&out_path).expect("report written");
    let report: Report = serde_json::from_str(&file_text).expect("report JSON");
    let stdout_report: Report =
        serde_json::from_slice(&output.stdout).expect("stdout is report JSON");
    assert_eq!(report, stdout_report);
    assert_eq!(report.schema, REPORT_SCHEMA);
    assert_eq!(report.archive_count, 1);
    assert!(report.checksums_verified);
    assert!(report.sbom_present);
    assert!(!report.all_verified);
    assert!(!report.gate_eligible);
    assert_eq!(report.tool_versions.cosign, VERSION_UNAVAILABLE);
    assert_eq!(report.tool_versions.gh, VERSION_UNAVAILABLE);
    assert_eq!(report.artifacts.len(), 3);
    for artifact in &report.artifacts {
        assert!(!artifact.cosign_ok);
        assert_eq!(artifact.cosign_exit, -1);
        assert!(!artifact.attestation_ok);
        assert_eq!(artifact.attestation_exit, -1);
        assert_eq!(artifact.sha256.len(), 64);
        assert_eq!(artifact.bundle_sha256.len(), 64);
    }
    assert_eq!(report.failures.len(), 6, "failures: {:?}", report.failures);
    assert!(report.failures.iter().any(|failure| {
        failure.contains("cosign verify-blob")
            && failure.contains("lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz")
            && failure.contains("exit -1")
    }));
    assert!(report.failures.iter().any(|failure| {
        failure.contains("gh attestation verify")
            && failure.contains(SBOM_FILE)
            && failure.contains("exit -1")
    }));
    assert!(
        validate_report(&report).is_empty(),
        "problems: {:?}",
        validate_report(&report)
    );

    // `check` accepts the structurally valid report even though nothing verified.
    let check = run_cli(&["check", "--report", out_str]);
    assert_eq!(
        check.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&check.stderr)
    );

    // Human summary mode still returns 1 and prints the report path.
    let out_summary = work.join("summary/report.json");
    let summary_out_str = out_summary.to_str().expect("utf8 out path");
    let summary = run_cli(&[
        "record",
        "--tag",
        "v0.1.1",
        "--commit",
        GOOD_COMMIT,
        "--repo",
        "chy3xyz/lbm",
        "--dir",
        fixture.dir.path().to_str().expect("utf8 fixture path"),
        "--out",
        summary_out_str,
        "--cosign",
        missing_cosign.to_str().expect("utf8 cosign path"),
        "--gh",
        missing_gh.to_str().expect("utf8 gh path"),
    ]);
    assert_eq!(summary.status.code(), Some(1));
    let summary_stdout = String::from_utf8_lossy(&summary.stdout);
    assert!(summary_stdout.contains("all_verified=false"));
    assert!(summary_stdout.contains("gate_eligible=false"));
    assert!(summary_stdout.contains(out_summary.to_str().expect("utf8")));
    let summary_stderr = String::from_utf8_lossy(&summary.stderr);
    assert!(summary_stderr.contains("failure: cosign verify-blob failed"));
    assert!(out_summary.is_file());

    // Tampering with gate_eligible is rejected by `check --json`.
    let tampered = file_text.replace("\"gate_eligible\": false", "\"gate_eligible\": true");
    assert_ne!(tampered, file_text);
    let tampered_path = work.join("tampered.json");
    fs::write(&tampered_path, tampered).expect("write tampered report");
    let check = run_cli(&[
        "check",
        "--report",
        tampered_path.to_str().expect("utf8 path"),
        "--json",
    ]);
    assert_eq!(check.status.code(), Some(1));
    let result: CheckResult = serde_json::from_slice(&check.stdout).expect("check result JSON");
    assert_eq!(result.schema, CHECK_RESULT_SCHEMA);
    assert!(!result.valid);
    assert!(
        result
            .problems
            .iter()
            .any(|problem| problem.contains("gate_eligible"))
    );
}

// ---------------------------------------------------------------------------
// Unix-only tests: fake cosign / gh shell scripts that log argv and can be
// told to fail for specific files.
// ---------------------------------------------------------------------------

#[cfg(unix)]
mod unix {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use lbm_live_trust::{
        ArtifactKind, LiveTrustError, RecordOptions, Report, VERSION_UNAVAILABLE, record_release,
        validate_report,
    };

    use super::*;

    const TAG: &str = "v0.1.1";
    const COMMIT: &str = GOOD_COMMIT;
    const REPO: &str = "chy3xyz/lbm";
    const ARCHIVES: [&str; 3] = [
        "lbm-v0.1.1-aarch64-apple-darwin.tar.gz",
        "lbm-v0.1.1-x86_64-pc-windows-msvc.zip",
        "lbm-v0.1.1-x86_64-unknown-linux-gnu.tar.gz",
    ];

    #[derive(Clone, Copy)]
    enum FakeTool {
        Cosign,
        Gh,
    }

    /// Write a fake `cosign` / `gh` shell script that logs every invocation
    /// to `log`, answers version probes, and can fail when any argument
    /// contains `fail_on`.
    fn write_fake_tool(
        path: &Path,
        tool: FakeTool,
        log: &Path,
        fail_on: &str,
        version_fails: bool,
    ) {
        let (name, version_test, version_line) = match tool {
            FakeTool::Cosign => (
                "cosign",
                "[ \"$1\" = 'version' ]",
                "cosign version 2.4.1-fake",
            ),
            FakeTool::Gh => (
                "gh",
                "[ \"$1\" = '--version' ]",
                "gh version 2.99.0-fake (2026-01-01)",
            ),
        };
        let version_branch = if version_fails {
            format!(
                "if {version_test}; then\n  printf '%s\\n' 'simulated version failure' >&2\n  exit 3\nfi\n"
            )
        } else {
            format!("if {version_test}; then\n  printf '%s\\n' '{version_line}'\n  exit 0\nfi\n")
        };
        let script = format!(
            "#!/bin/sh\n\
             {{\n\
             \x20 printf 'TOOL=%s\\n' '{name}'\n\
             \x20 for a in \"$@\"; do printf 'ARG=%s\\n' \"$a\"; done\n\
             \x20 printf 'END\\n'\n\
             }} >> '{log}'\n\
             {version_branch}\
             fail_on='{fail_on}'\n\
             if [ -n \"$fail_on\" ]; then\n\
             \x20 for a in \"$@\"; do\n\
             \x20   case \"$a\" in\n\
             \x20     *\"$fail_on\"*) printf '%s\\n' 'simulated {name} verification failure' >&2; exit 1 ;;\n\
             \x20   esac\n\
             \x20 done\n\
             fi\n\
             exit 0\n",
            name = name,
            log = log.display(),
            version_branch = version_branch,
            fail_on = fail_on,
        );
        fs::write(path, script).expect("write fake tool script");
        let mut permissions = fs::metadata(path)
            .expect("fake tool metadata")
            .permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).expect("chmod fake tool script");
    }

    struct FakeTools {
        _bin: TempDir,
        log: PathBuf,
        cosign: PathBuf,
        gh: PathBuf,
    }

    impl FakeTools {
        fn new(cosign_fail_on: &str, gh_fail_on: &str, version_fails: bool) -> Self {
            let bin = TempDir::new("tools");
            let log = bin.join("tool.log");
            let cosign = bin.join("cosign");
            let gh = bin.join("gh");
            write_fake_tool(
                &cosign,
                FakeTool::Cosign,
                &log,
                cosign_fail_on,
                version_fails,
            );
            write_fake_tool(&gh, FakeTool::Gh, &log, gh_fail_on, version_fails);
            Self {
                _bin: bin,
                log,
                cosign,
                gh,
            }
        }
    }

    /// Parse the fake tool log into `(tool, args)` invocations.
    fn read_invocations(log: &Path) -> Vec<(String, Vec<String>)> {
        let text = fs::read_to_string(log).expect("read fake tool log");
        let mut invocations = Vec::new();
        let mut tool = String::new();
        let mut args: Vec<String> = Vec::new();
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("TOOL=") {
                tool = value.to_string();
            } else if let Some(value) = line.strip_prefix("ARG=") {
                args.push(value.to_string());
            } else if line == "END" {
                invocations.push((std::mem::take(&mut tool), std::mem::take(&mut args)));
            }
        }
        invocations
    }

    fn options(fixture: &Fixture, tools: &FakeTools) -> RecordOptions {
        let mut options = RecordOptions::new(TAG, COMMIT, REPO, fixture.dir.path());
        options.cosign = tools.cosign.to_string_lossy().into_owned();
        options.gh = tools.gh.to_string_lossy().into_owned();
        options
    }

    fn record_args(
        fixture: &Fixture,
        tools: &FakeTools,
        out_path: &Path,
        extra: &[&str],
    ) -> Vec<String> {
        let mut args = vec![
            "record".to_string(),
            "--tag".to_string(),
            TAG.to_string(),
            "--commit".to_string(),
            COMMIT.to_string(),
            "--repo".to_string(),
            REPO.to_string(),
            "--dir".to_string(),
            fixture.dir.path().to_string_lossy().into_owned(),
            "--out".to_string(),
            out_path.to_string_lossy().into_owned(),
            "--cosign".to_string(),
            tools.cosign.to_string_lossy().into_owned(),
            "--gh".to_string(),
            tools.gh.to_string_lossy().into_owned(),
        ];
        args.extend(extra.iter().map(|value| value.to_string()));
        args
    }

    fn run_cli_owned(args: &[String]) -> Output {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_cli(&refs)
    }

    fn read_report(path: &Path) -> Report {
        let text = fs::read_to_string(path).expect("report written");
        serde_json::from_str(&text).expect("report JSON")
    }

    #[test]
    fn happy_path_records_verified_release_and_tool_arguments() {
        let fixture = build_fixture("happy", &ARCHIVES);
        let tools = FakeTools::new("", "", false);
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let report = record_release(&options(&fixture, &tools)).expect("record release");
        let after = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        assert_eq!(report.schema, REPORT_SCHEMA);
        assert_eq!(report.tag, TAG);
        assert_eq!(report.commit, COMMIT);
        assert_eq!(report.repo, REPO);
        assert!(
            report.verified_at_unix >= before && report.verified_at_unix <= after,
            "verified_at_unix {} outside [{before}, {after}]",
            report.verified_at_unix
        );
        assert_eq!(report.tool_versions.cosign, "cosign version 2.4.1-fake");
        assert_eq!(
            report.tool_versions.gh,
            "gh version 2.99.0-fake (2026-01-01)"
        );
        assert_eq!(report.archive_count, 3);
        assert!(report.checksums_verified);
        assert!(report.sbom_present);
        assert!(report.all_verified);
        assert!(report.gate_eligible);
        assert!(
            report.failures.is_empty(),
            "failures: {:?}",
            report.failures
        );
        let problems = validate_report(&report);
        assert!(problems.is_empty(), "problems: {problems:?}");

        let kinds: Vec<ArtifactKind> = report.artifacts.iter().map(|a| a.kind).collect();
        assert_eq!(
            kinds,
            vec![
                ArtifactKind::Archive,
                ArtifactKind::Archive,
                ArtifactKind::Archive,
                ArtifactKind::Sbom,
                ArtifactKind::Checksums,
            ]
        );
        let names: Vec<&str> = report.artifacts.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                ARCHIVES[0],
                ARCHIVES[1],
                ARCHIVES[2],
                SBOM_FILE,
                CHECKSUMS_FILE
            ]
        );
        for artifact in &report.artifacts {
            let bytes = fs::read(fixture.dir.join(&artifact.name)).expect("read signed file");
            assert_eq!(artifact.sha256, sha256_hex(&bytes));
            assert_eq!(artifact.bundle, format!("{}.bundle", artifact.name));
            let bundle_bytes = fs::read(fixture.dir.join(&artifact.bundle)).expect("read bundle");
            assert_eq!(artifact.bundle_sha256, sha256_hex(&bundle_bytes));
            assert!(artifact.cosign_ok);
            assert_eq!(artifact.cosign_exit, 0);
            assert!(artifact.attestation_ok);
            assert_eq!(artifact.attestation_exit, 0);
        }

        // Inspect the exact argv the fake tools received.
        let invocations = read_invocations(&tools.log);
        let version_calls: Vec<&(String, Vec<String>)> = invocations
            .iter()
            .filter(|(_, args)| {
                args == &vec!["version".to_string()] || args == &vec!["--version".to_string()]
            })
            .collect();
        assert_eq!(version_calls.len(), 2, "invocations: {invocations:?}");
        assert!(
            invocations
                .iter()
                .any(|(tool, args)| tool == "cosign" && args == &vec!["version".to_string()])
        );
        assert!(
            invocations
                .iter()
                .any(|(tool, args)| tool == "gh" && args == &vec!["--version".to_string()])
        );

        let abs_dir = fs::canonicalize(fixture.dir.path()).expect("canonicalize fixture");
        let identity = format!("https://github.com/{REPO}/.github/workflows/release.yml@.*");
        for artifact in &report.artifacts {
            let file = abs_dir.join(&artifact.name).to_string_lossy().into_owned();
            let bundle = abs_dir
                .join(&artifact.bundle)
                .to_string_lossy()
                .into_owned();
            let expected_cosign = vec![
                "verify-blob".to_string(),
                "--bundle".to_string(),
                bundle,
                "--certificate-identity-regexp".to_string(),
                identity.clone(),
                "--certificate-oidc-issuer".to_string(),
                "https://token.actions.githubusercontent.com".to_string(),
                file.clone(),
            ];
            assert!(
                invocations
                    .iter()
                    .any(|(tool, args)| tool == "cosign" && args == &expected_cosign),
                "missing cosign invocation for {file}: {invocations:?}"
            );
            let expected_gh = vec![
                "attestation".to_string(),
                "verify".to_string(),
                file.clone(),
                "--repo".to_string(),
                REPO.to_string(),
            ];
            assert!(
                invocations
                    .iter()
                    .any(|(tool, args)| tool == "gh" && args == &expected_gh),
                "missing gh invocation for {file}: {invocations:?}"
            );
        }
        assert_eq!(invocations.len(), 2 + 2 * report.artifacts.len());
    }

    #[test]
    fn cli_record_happy_path_writes_report_and_exits_zero() {
        let fixture = build_fixture("cli-happy", &ARCHIVES);
        let tools = FakeTools::new("", "", false);
        let out_dir = TempDir::new("cli-happy-out");
        let out_path = out_dir.join("nested/dirs/report.json");
        let out_str = out_path.to_str().expect("utf8 out path");

        let output = run_cli_owned(&record_args(&fixture, &tools, &out_path, &["--json"]));
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout_text = String::from_utf8(output.stdout).expect("utf8 stdout");
        let stdout_report: Report =
            serde_json::from_str(&stdout_text).expect("stdout is report JSON");
        let file_report = read_report(&out_path);
        assert_eq!(stdout_report, file_report);
        assert_eq!(stdout_report.schema, "lbm-live-release-trust/1");
        assert!(stdout_report.all_verified);
        assert!(stdout_report.gate_eligible);
        assert!(stdout_text.contains("lbm-live-release-trust/1"));

        // `check` accepts the generated report.
        let check = run_cli(&["check", "--report", out_str, "--json"]);
        assert_eq!(check.status.code(), Some(0));
        let result: CheckResult = serde_json::from_slice(&check.stdout).expect("check JSON");
        assert!(result.valid, "problems: {:?}", result.problems);

        // Human summary mode.
        let human_out = out_dir.join("human/report.json");
        let human = run_cli_owned(&record_args(&fixture, &tools, &human_out, &[]));
        assert_eq!(human.status.code(), Some(0));
        let human_stdout = String::from_utf8_lossy(&human.stdout);
        for needle in [
            "live release trust:",
            "all_verified=true",
            "gate_eligible=true",
            "failures=0",
            human_out.to_str().expect("utf8 path"),
        ] {
            assert!(
                human_stdout.contains(needle),
                "stdout missing {needle:?}: {human_stdout}"
            );
        }
        // Each `record` invocation stamps its own wall-clock time, so only
        // that field may differ between the two reports.
        let mut human_report = read_report(&human_out);
        human_report.verified_at_unix = stdout_report.verified_at_unix;
        assert_eq!(human_report, stdout_report);

        // A report edited to overstate verification is rejected by `check`.
        let file_text = fs::read_to_string(&out_path).expect("read report");
        let tampered = file_text.replace("\"all_verified\": true", "\"all_verified\": false");
        assert_ne!(file_text, tampered);
        let tampered_path = out_dir.join("tampered.json");
        fs::write(&tampered_path, tampered).expect("write tampered report");
        let check = run_cli(&[
            "check",
            "--report",
            tampered_path.to_str().expect("utf8 path"),
            "--json",
        ]);
        assert_eq!(check.status.code(), Some(1));
        let result: CheckResult = serde_json::from_slice(&check.stdout).expect("check JSON");
        assert!(!result.valid);
        assert!(
            result
                .problems
                .iter()
                .any(|problem| problem.contains("all_verified=false is inconsistent"))
        );
    }

    #[test]
    fn corrupt_checksums_marks_report_unverified_and_exits_one() {
        let fixture = build_fixture("corrupt-sums", &ARCHIVES);
        let tools = FakeTools::new("", "", false);
        let first = ARCHIVES[0];

        // Flip the last hex digit of the first archive's checksum line.
        let sums_path = fixture.dir.join(CHECKSUMS_FILE);
        let original = fs::read_to_string(&sums_path).expect("read SHA256SUMS");
        let name_index = original.find(first).expect("first archive listed");
        let mut bytes = original.clone().into_bytes();
        let digit_index = name_index - 3;
        bytes[digit_index] = if bytes[digit_index] == b'0' {
            b'1'
        } else {
            b'0'
        };
        let corrupted = String::from_utf8(bytes).expect("utf8 manifest");
        assert_ne!(original, corrupted);
        fs::write(&sums_path, &corrupted).expect("write corrupted SHA256SUMS");

        let out_dir = TempDir::new("corrupt-sums-out");
        let out_path = out_dir.join("report.json");
        let output = run_cli_owned(&record_args(&fixture, &tools, &out_path, &["--json"]));
        assert_eq!(
            output.status.code(),
            Some(1),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = read_report(&out_path);
        assert!(!report.checksums_verified);
        assert!(!report.all_verified);
        assert!(!report.gate_eligible);
        assert!(report.sbom_present);
        assert_eq!(report.archive_count, 3);
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure.contains("checksum mismatch") && failure.contains(first)),
            "failures: {:?}",
            report.failures
        );
        // The tools themselves still reported success for every file.
        assert!(
            report
                .artifacts
                .iter()
                .all(|artifact| artifact.cosign_ok && artifact.attestation_ok)
        );
        assert!(
            validate_report(&report).is_empty(),
            "problems: {:?}",
            validate_report(&report)
        );

        // `--json` stdout matches the written report.
        let stdout_report: Report =
            serde_json::from_slice(&output.stdout).expect("stdout is report JSON");
        assert_eq!(stdout_report, report);

        // The report is structurally valid, so `check` accepts it.
        let check = run_cli(&["check", "--report", out_path.to_str().expect("utf8 path")]);
        assert_eq!(check.status.code(), Some(0));
    }

    #[test]
    fn cosign_failure_on_one_archive_fails_verification_and_exits_one() {
        let fixture = build_fixture("cosign-fail", &ARCHIVES);
        let target = ARCHIVES[1];
        let tools = FakeTools::new(target, "", false);
        let out_dir = TempDir::new("cosign-fail-out");
        let out_path = out_dir.join("report.json");

        let output = run_cli_owned(&record_args(&fixture, &tools, &out_path, &["--json"]));
        assert_eq!(
            output.status.code(),
            Some(1),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = read_report(&out_path);
        for artifact in &report.artifacts {
            if artifact.name == target {
                assert!(!artifact.cosign_ok);
                assert_eq!(artifact.cosign_exit, 1);
                assert!(artifact.attestation_ok);
                assert_eq!(artifact.attestation_exit, 0);
            } else {
                assert!(
                    artifact.cosign_ok,
                    "unexpected cosign failure on {}",
                    artifact.name
                );
                assert_eq!(artifact.cosign_exit, 0);
                assert!(artifact.attestation_ok);
                assert_eq!(artifact.attestation_exit, 0);
            }
        }
        assert!(!report.all_verified);
        assert!(!report.gate_eligible);
        assert_eq!(report.failures.len(), 1, "failures: {:?}", report.failures);
        let failure = &report.failures[0];
        assert!(failure.contains("cosign verify-blob"), "failure: {failure}");
        assert!(failure.contains(target), "failure: {failure}");
        assert!(failure.contains("exit 1"), "failure: {failure}");
        assert!(
            failure.chars().count() <= 200,
            "failure too long: {failure}"
        );
        assert!(
            validate_report(&report).is_empty(),
            "problems: {:?}",
            validate_report(&report)
        );

        let stdout_report: Report =
            serde_json::from_slice(&output.stdout).expect("stdout is report JSON");
        assert_eq!(stdout_report, report);
    }

    #[test]
    fn attestation_failure_on_sbom_fails_verification_and_exits_one() {
        let fixture = build_fixture("attest-fail", &ARCHIVES);
        let tools = FakeTools::new("", SBOM_FILE, false);
        let out_dir = TempDir::new("attest-fail-out");
        let out_path = out_dir.join("report.json");

        let output = run_cli_owned(&record_args(&fixture, &tools, &out_path, &["--json"]));
        assert_eq!(
            output.status.code(),
            Some(1),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = read_report(&out_path);
        for artifact in &report.artifacts {
            assert!(
                artifact.cosign_ok,
                "cosign should pass for {}",
                artifact.name
            );
            assert_eq!(artifact.cosign_exit, 0);
            if artifact.name == SBOM_FILE {
                assert!(!artifact.attestation_ok);
                assert_eq!(artifact.attestation_exit, 1);
            } else {
                assert!(
                    artifact.attestation_ok,
                    "unexpected attestation failure on {}",
                    artifact.name
                );
                assert_eq!(artifact.attestation_exit, 0);
            }
        }
        assert!(!report.all_verified);
        assert!(!report.gate_eligible);
        assert_eq!(report.failures.len(), 1, "failures: {:?}", report.failures);
        let failure = &report.failures[0];
        assert!(
            failure.contains("gh attestation verify"),
            "failure: {failure}"
        );
        assert!(failure.contains(SBOM_FILE), "failure: {failure}");
        assert!(failure.contains("exit 1"), "failure: {failure}");
        assert!(
            failure.chars().count() <= 200,
            "failure too long: {failure}"
        );
        assert!(
            validate_report(&report).is_empty(),
            "problems: {:?}",
            validate_report(&report)
        );
    }

    #[test]
    fn missing_bundle_fails_cosign_for_that_artifact_only() {
        let fixture = build_fixture("missing-bundle", &ARCHIVES);
        let tools = FakeTools::new("", "", false);
        let target = SBOM_FILE;
        fs::remove_file(fixture.dir.join(format!("{target}.bundle"))).expect("remove bundle");
        let out_path = TempDir::new("missing-bundle-out").join("report.json");

        let output = run_cli_owned(&record_args(&fixture, &tools, &out_path, &[]));
        assert_eq!(
            output.status.code(),
            Some(1),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = read_report(&out_path);
        let artifact = report
            .artifacts
            .iter()
            .find(|artifact| artifact.name == target)
            .expect("sbom record");
        assert_eq!(artifact.bundle, format!("{target}.bundle"));
        assert_eq!(artifact.bundle_sha256, "");
        assert!(!artifact.cosign_ok);
        assert_eq!(artifact.cosign_exit, -1);
        // Attestation does not need the bundle, so it is still attempted.
        assert!(artifact.attestation_ok);
        assert_eq!(artifact.attestation_exit, 0);
        assert_eq!(artifact.sha256.len(), 64);
        for other in report
            .artifacts
            .iter()
            .filter(|artifact| artifact.name != target)
        {
            assert!(
                other.cosign_ok,
                "unexpected cosign failure on {}",
                other.name
            );
            assert!(
                other.attestation_ok,
                "unexpected attestation failure on {}",
                other.name
            );
        }
        assert_eq!(
            report.failures,
            vec![format!("missing bundle: {target}.bundle")]
        );
        assert!(!report.all_verified);
        assert!(!report.gate_eligible);
        assert!(
            validate_report(&report).is_empty(),
            "problems: {:?}",
            validate_report(&report)
        );

        // cosign ran 4 times (all but the sbom), gh ran for all 5 signed files.
        let invocations = read_invocations(&tools.log);
        let cosign_verify = invocations
            .iter()
            .filter(|(tool, args)| {
                tool == "cosign" && args.first().map(String::as_str) == Some("verify-blob")
            })
            .count();
        let gh_attest = invocations
            .iter()
            .filter(|(tool, args)| {
                tool == "gh" && args.first().map(String::as_str) == Some("attestation")
            })
            .count();
        assert_eq!(cosign_verify, 4);
        assert_eq!(gh_attest, 5);
    }

    #[test]
    fn two_archives_verify_all_but_are_not_gate_eligible() {
        let fixture = build_fixture("two-archives", &ARCHIVES[..2]);
        let tools = FakeTools::new("", "", false);
        let out_path = TempDir::new("two-archives-out").join("report.json");

        let output = run_cli_owned(&record_args(&fixture, &tools, &out_path, &["--json"]));
        assert_eq!(
            output.status.code(),
            Some(0),
            "stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report = read_report(&out_path);
        assert_eq!(report.archive_count, 2);
        assert!(report.checksums_verified);
        assert!(report.sbom_present);
        assert!(report.all_verified);
        assert!(!report.gate_eligible);
        assert!(
            report.failures.is_empty(),
            "failures: {:?}",
            report.failures
        );
        assert_eq!(
            report
                .artifacts
                .iter()
                .filter(|artifact| artifact.kind == ArtifactKind::Archive)
                .count(),
            2
        );
        assert_eq!(report.artifacts.len(), 4);
        assert!(
            validate_report(&report).is_empty(),
            "problems: {:?}",
            validate_report(&report)
        );
    }

    #[test]
    fn unavailable_tool_versions_do_not_block_verification() {
        let fixture = build_fixture("versions", &ARCHIVES);
        let tools = FakeTools::new("", "", true);
        let report = record_release(&options(&fixture, &tools)).expect("record release");
        assert_eq!(report.tool_versions.cosign, VERSION_UNAVAILABLE);
        assert_eq!(report.tool_versions.gh, VERSION_UNAVAILABLE);
        assert!(report.all_verified);
        assert!(report.gate_eligible);
        assert!(
            report.failures.is_empty(),
            "failures: {:?}",
            report.failures
        );
        assert!(
            validate_report(&report).is_empty(),
            "problems: {:?}",
            validate_report(&report)
        );
    }

    #[test]
    fn missing_sbom_and_checksums_are_recorded_as_failures() {
        let tools = FakeTools::new("", "", false);

        // Release without an SBOM: its record is present but not run.
        let fixture = build_fixture("no-sbom", &ARCHIVES);
        fs::remove_file(fixture.dir.join(SBOM_FILE)).expect("remove sbom");
        fs::remove_file(fixture.dir.join(format!("{SBOM_FILE}.bundle")))
            .expect("remove sbom bundle");
        let report = record_release(&options(&fixture, &tools)).expect("record release");
        assert!(!report.sbom_present);
        assert!(!report.checksums_verified);
        assert!(!report.all_verified);
        assert!(!report.gate_eligible);
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure == "missing artifact: sbom.cdx.json"),
            "failures: {:?}",
            report.failures
        );
        let sbom = report
            .artifacts
            .iter()
            .find(|artifact| artifact.name == SBOM_FILE)
            .expect("sbom record");
        assert_eq!(sbom.kind, ArtifactKind::Sbom);
        assert_eq!(sbom.sha256, "");
        assert_eq!(sbom.bundle_sha256, "");
        assert!(!sbom.cosign_ok);
        assert_eq!(sbom.cosign_exit, -1);
        assert!(!sbom.attestation_ok);
        assert_eq!(sbom.attestation_exit, -1);
        assert!(
            validate_report(&report).is_empty(),
            "problems: {:?}",
            validate_report(&report)
        );

        // Release without SHA256SUMS: its record is present but not run.
        let fixture = build_fixture("no-sums", &ARCHIVES);
        fs::remove_file(fixture.dir.join(CHECKSUMS_FILE)).expect("remove SHA256SUMS");
        fs::remove_file(fixture.dir.join(format!("{CHECKSUMS_FILE}.bundle")))
            .expect("remove SHA256SUMS bundle");
        let report = record_release(&options(&fixture, &tools)).expect("record release");
        assert!(!report.checksums_verified);
        assert!(report.sbom_present);
        assert!(!report.all_verified);
        assert!(!report.gate_eligible);
        assert!(
            report
                .failures
                .iter()
                .any(|failure| failure == "missing artifact: SHA256SUMS"),
            "failures: {:?}",
            report.failures
        );
        let sums = report
            .artifacts
            .iter()
            .find(|artifact| artifact.name == CHECKSUMS_FILE)
            .expect("checksums record");
        assert_eq!(sums.kind, ArtifactKind::Checksums);
        assert_eq!(sums.sha256, "");
        assert_eq!(sums.cosign_exit, -1);
        assert_eq!(sums.attestation_exit, -1);
        assert!(
            report
                .artifacts
                .iter()
                .filter(|a| a.kind == ArtifactKind::Archive)
                .all(|a| a.cosign_ok && a.attestation_ok)
        );
        assert!(
            validate_report(&report).is_empty(),
            "problems: {:?}",
            validate_report(&report)
        );
    }

    #[test]
    fn record_release_rejects_invalid_inputs_before_running_tools() {
        let fixture = build_fixture("invalid-inputs", &ARCHIVES);
        let tools = FakeTools::new("", "", false);

        let mut opts = options(&fixture, &tools);
        opts.tag = "0.1.1".to_string();
        assert!(matches!(
            record_release(&opts),
            Err(LiveTrustError::InvalidTag(_))
        ));

        let mut opts = options(&fixture, &tools);
        opts.commit = "not-a-commit".to_string();
        assert!(matches!(
            record_release(&opts),
            Err(LiveTrustError::InvalidCommit(_))
        ));

        let mut opts = options(&fixture, &tools);
        opts.repo = "lbm".to_string();
        assert!(matches!(
            record_release(&opts),
            Err(LiveTrustError::InvalidRepo(_))
        ));

        let mut opts = options(&fixture, &tools);
        opts.dir = fixture.dir.join("no-such-directory");
        assert!(matches!(
            record_release(&opts),
            Err(LiveTrustError::InvalidDirectory { .. })
        ));

        // A file is not a directory.
        let not_a_dir = fixture.dir.join("plain-file.txt");
        write_file(&not_a_dir, b"not a directory");
        let mut opts = options(&fixture, &tools);
        opts.dir = not_a_dir;
        assert!(matches!(
            record_release(&opts),
            Err(LiveTrustError::InvalidDirectory { .. })
        ));

        assert!(!tools.log.exists(), "no tool should have been invoked");
    }
}
