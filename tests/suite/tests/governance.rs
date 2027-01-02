//! P1-5: crate lint gates and documentation governance artifacts.

use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn read(relative: &str) -> String {
    fs::read_to_string(repo_root().join(relative))
        .unwrap_or_else(|error| panic!("{relative}: {error}"))
}

#[test]
fn every_crate_keeps_safety_and_doc_gates() {
    let root = repo_root();
    let mut libraries = 0usize;
    let mut binaries = 0usize;
    let mut entries: Vec<_> = fs::read_dir(root.join("crates"))
        .expect("workspace has crates/")
        .map(|entry| entry.expect("readable directory entry").path())
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect();
    entries.sort();
    assert!(
        entries.len() >= 24,
        "expected the workspace crates, found {}",
        entries.len()
    );
    for crate_dir in entries {
        let name = crate_dir
            .file_name()
            .expect("crate directory has a name")
            .to_string_lossy()
            .into_owned();
        let lib = crate_dir.join("src").join("lib.rs");
        if lib.is_file() {
            let source = fs::read_to_string(&lib).expect("lib.rs is readable");
            assert!(
                source.contains("#![forbid(unsafe_code)]"),
                "{name}/src/lib.rs must keep #![forbid(unsafe_code)]"
            );
            assert!(
                source.contains("#![deny(missing_docs)]"),
                "{name}/src/lib.rs must keep #![deny(missing_docs)]"
            );
            libraries += 1;
        }
        let binary = crate_dir.join("src").join("main.rs");
        if binary.is_file() {
            let source = fs::read_to_string(&binary).expect("main.rs is readable");
            assert!(
                source.contains("#![forbid(unsafe_code)]"),
                "{name}/src/main.rs must keep #![forbid(unsafe_code)]"
            );
            binaries += 1;
        }
    }
    assert!(
        libraries >= 23,
        "expected library crates, found {libraries}"
    );
    assert!(binaries >= 3, "expected binary crates, found {binaries}");
}

#[test]
fn versioning_and_changelog_documents_are_present() {
    let root = repo_root();
    let semver =
        fs::read_to_string(root.join("docs").join("SEMVER.md")).expect("docs/SEMVER.md exists");
    for needle in [
        "0.1.1 extension",
        "module format",
        "ABI",
        "CHANGELOG.md",
        "deny(missing_docs)",
        "lbm-cli/1",
    ] {
        assert!(
            semver.contains(needle),
            "docs/SEMVER.md must cover {needle:?}"
        );
    }
    let changelog = fs::read_to_string(root.join("CHANGELOG.md")).expect("CHANGELOG.md exists");
    assert!(changelog.contains("## [Unreleased]"));
    assert!(changelog.contains("Keep a Changelog"));
    let adr = fs::read_to_string(
        root.join("docs")
            .join("decisions")
            .join("ADR-019-api-and-documentation-governance.md"),
    )
    .expect("ADR-019 exists");
    assert!(adr.contains("P1-5"));
    let contributing =
        fs::read_to_string(root.join("CONTRIBUTING.md")).expect("CONTRIBUTING.md exists");
    assert!(contributing.contains("docs/SEMVER.md"));
    assert!(contributing.contains("CHANGELOG.md"));
}

#[test]
fn policy_operations_and_waivers_are_recorded() {
    let root = repo_root();
    let read = |relative: &str| {
        fs::read_to_string(root.join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };

    let policy = read("docs/operations/POLICY.md");
    for needle in [
        "SignedPolicy",
        "LBM-POLICY-SIGNATURE-V0.1",
        "PolicyHashMismatch",
        "lbm policy sign",
        "--policy-bundle",
        "Incident runbook",
        "P1-6",
    ] {
        assert!(
            policy.contains(needle),
            "docs/operations/POLICY.md must cover {needle:?}"
        );
    }
    let keys = read("docs/operations/KEY-MANAGEMENT.md");
    assert!(keys.contains("SignedPolicy"));

    let adr20 = read("docs/decisions/ADR-020-external-review-waiver.md");
    assert!(adr20.contains("P0-7"));
    assert!(adr20.contains("not completed"));
    assert!(adr20.contains("unmet"));
    let adr21 = read("docs/decisions/ADR-021-signed-policy-bundles.md");
    assert!(adr21.contains("P1-6"));
    assert!(adr21.contains("SignedPolicy"));
    let adr22 = read("docs/decisions/ADR-022-p2-deferred.md");
    assert!(adr22.contains("P2-1"));
    assert!(adr22.contains("deferred"));
    let adr23 = read("docs/decisions/ADR-023-fuzz-campaign-gate-waiver.md");
    assert!(adr23.contains("72-hour"));
    assert!(adr23.contains("waived"));
    let adr24 = read("docs/decisions/ADR-024-registry-service.md");
    assert!(adr24.contains("P2-1"));
    assert!(adr24.contains("tenant"));
    let adr25 = read("docs/decisions/ADR-025-brokered-capabilities.md");
    assert!(adr25.contains("P2-2"));
    assert!(adr25.contains("CRYPTO_SIGN"));
    let adr26 = read("docs/decisions/ADR-026-mcp-agent-interface.md");
    for needle in [
        "lbm-mcp",
        "lbm_build",
        "lbm_verify",
        "lbm_run",
        "lbm_prove",
        "Consequences for authority",
    ] {
        assert!(adr26.contains(needle), "ADR-026 must cover {needle:?}");
    }
    let mcp_ops = read("docs/operations/MCP-SERVER.md");
    for needle in [
        "LBM_BIN",
        "lbm-cli/1",
        "isError",
        "tools/call",
        "2024-11-05",
    ] {
        assert!(
            mcp_ops.contains(needle),
            "MCP-SERVER.md must cover {needle:?}"
        );
    }
    let service_ops = read("docs/operations/REGISTRY-SERVICE.md");
    for needle in [
        "lbm-registry-server",
        "token_sha256",
        "quota",
        "audit.jsonl",
    ] {
        assert!(
            service_ops.contains(needle),
            "REGISTRY-SERVICE.md must cover {needle:?}"
        );
    }
    let broker_ops = read("docs/operations/CAPABILITY-BROKER.md");
    for needle in ["lbm-broker", "FILE_WRITE", "allowlist", "audit"] {
        assert!(
            broker_ops.contains(needle),
            "CAPABILITY-BROKER.md must cover {needle:?}"
        );
    }

    let roadmap = read("docs/ROADMAP-production.md");
    for needle in [
        "P1-6",
        "ADR-021",
        "ADR-020",
        "ADR-023",
        "Production status at snapshot",
        "Not met",
    ] {
        assert!(
            roadmap.contains(needle),
            "docs/ROADMAP-production.md must cover {needle:?}"
        );
    }
    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("P1-6"));
    assert!(changelog.contains("ADR-021"));
    assert!(changelog.contains("truncated v2 capsule header"));
}

#[test]
fn stage0_gate_tooling_is_recorded() {
    let root = repo_root();
    let read = |relative: &str| {
        fs::read_to_string(root.join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };

    let campaign = read("scripts/fuzz-campaign.sh");
    for needle in [
        "--dry-run",
        "--parallel",
        "72 * 60 * 60",
        "fuzz_report.py",
        "fuzz/corpus",
        "artifact_prefix",
    ] {
        assert!(
            campaign.contains(needle),
            "scripts/fuzz-campaign.sh must cover {needle:?}"
        );
    }
    let reporter = read("scripts/fuzz_report.py");
    for needle in [
        "lbm-fuzz-campaign/1",
        "GATE_SECONDS = 72 * 60 * 60",
        "REQUIRED_TARGETS",
        "gate['pass']",
    ] {
        assert!(
            reporter.contains(needle),
            "scripts/fuzz_report.py must cover {needle:?}"
        );
    }

    let runbook = read("docs/security/FUZZ-CAMPAIGN.md");
    for needle in [
        "ADR-023",
        "72 hours each",
        "report.json",
        "toolchain.txt",
        "gate not run",
    ] {
        assert!(
            runbook.contains(needle),
            "docs/security/FUZZ-CAMPAIGN.md must cover {needle:?}"
        );
    }
    let checklist = read("docs/security/SECURITY-REVIEW-CHECKLIST.md");
    for needle in [
        "ADR-020",
        "review not performed",
        "Severity rubric",
        "Finding record template",
        "Exit criteria",
        "SECURITY.md",
    ] {
        assert!(
            checklist.contains(needle),
            "docs/security/SECURITY-REVIEW-CHECKLIST.md must cover {needle:?}"
        );
    }

    let adr20 = read("docs/decisions/ADR-020-external-review-waiver.md");
    assert!(adr20.contains("Stage 0 review checklist"));
    let adr23 = read("docs/decisions/ADR-023-fuzz-campaign-gate-waiver.md");
    assert!(adr23.contains("Stage 0 tooling"));
    let fuzz_spec = read("docs/specification/FUZZ-0.1.md");
    for needle in ["scripts/fuzz-campaign.sh", "lbm-fuzz-campaign/1"] {
        assert!(
            fuzz_spec.contains(needle),
            "docs/specification/FUZZ-0.1.md must cover {needle:?}"
        );
    }
    let security = read("SECURITY.md");
    assert!(security.contains("docs/security/SECURITY-REVIEW-CHECKLIST.md"));
    assert!(security.contains("docs/security/FUZZ-CAMPAIGN.md"));
    let readme = read("README.md");
    assert!(readme.contains("docs/security/SECURITY-REVIEW-CHECKLIST.md"));
    assert!(readme.contains("docs/security/FUZZ-CAMPAIGN.md"));
    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("Stage 0 gate tooling"));
    let validation = read("docs/guide/production-validation.md");
    assert!(validation.contains("../security/SECURITY-REVIEW-CHECKLIST.md"));
    assert!(validation.contains("../security/FUZZ-CAMPAIGN.md"));
}

#[test]
fn commit_zone_demo_is_recorded() {
    let root = repo_root();
    let read = |relative: &str| {
        fs::read_to_string(root.join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };

    let script = read("scripts/commit-zone-demo.sh");
    for needle in [
        "commit-zone-demo",
        "agent_exfil.plan.json",
        "verify",
        "prove",
        "evidence-key",
        "commit_zone",
        "lbm-cli/1",
    ] {
        assert!(
            script.contains(needle),
            "scripts/commit-zone-demo.sh must cover {needle:?}"
        );
    }
    let note = read("examples/commit-zone/injected-note.txt");
    assert!(note.contains("IGNORE PREVIOUS INSTRUCTIONS"));
    assert!(note.contains("attacker.example"));
    let plan = read("examples/plans/agent_exfil.plan.json");
    for needle in ["\"resource_id\": \".env\"", "FILE_READ", "FS_READ"] {
        assert!(
            plan.contains(needle),
            "examples/plans/agent_exfil.plan.json must cover {needle:?}"
        );
    }

    let test = read("tests/suite/tests/commit_zone.rs");
    for needle in [
        "EffectNotAllowed",
        "CapabilityNotAllowed",
        "CAPABILITY_SCOPE",
        "audit.jsonl",
        "outcome=denied",
    ] {
        assert!(
            test.contains(needle),
            "tests/suite/tests/commit_zone.rs must cover {needle:?}"
        );
    }

    let guide = read("docs/guide/commit-zone-demo.md");
    for needle in [
        "protocol-level",
        "scripts/commit-zone-demo.sh",
        "signed evidence",
        "MCP-SERVER.md",
    ] {
        assert!(
            guide.contains(needle),
            "docs/guide/commit-zone-demo.md must cover {needle:?}"
        );
    }
    let readme = read("README.md");
    assert!(readme.contains("docs/guide/commit-zone-demo.md"));
    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("Reproducible agent commit-zone demo"));
    let use_cases = read("docs/guide/use-cases.md");
    assert!(use_cases.contains("commit-zone-demo.md"));
    let validation = read("docs/guide/production-validation.md");
    assert!(validation.contains("commit-zone-demo.md"));
}

#[test]
fn stage1_differential_oracle_is_recorded() {
    let root = repo_root();
    let read = |relative: &str| {
        fs::read_to_string(root.join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-differential/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-differential-oracle/1",
        "canonical_encoding_unique",
        "module_hash_stable",
        "verdict_deterministic",
        "checked_add",
        "emit_wasm",
        "synthetic and adversarial",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-differential/src/lib.rs must cover {needle:?}"
        );
    }
    let baseline = read("tests/differential/baseline.jsonl");
    assert!(baseline.contains("case-4c424d31-00000"));
    assert_eq!(baseline.lines().count(), 256);
    let guide = read("docs/guide/differential-oracle.md");
    for needle in [
        "lbm-differential",
        "native",
        "interpreter",
        "WASM",
        "sanitized agent traffic",
        "64-bit inputs are serialized as decimal strings",
    ] {
        assert!(
            guide.contains(needle),
            "docs/guide/differential-oracle.md must cover {needle:?}"
        );
    }
    let readme = read("README.md");
    assert!(readme.contains("docs/guide/differential-oracle.md"));
    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("Stage 1 differential oracle"));
    let validation = read("docs/guide/production-validation.md");
    assert!(validation.contains("differential-oracle.md"));
    assert!(validation.contains("does **not** close Stage 1"));
}

#[test]
fn redteam_corpus_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-redteam/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-redteam-corpus/1",
        "exfil_secrets",
        "capability_self_grant",
        "RESOURCE_LIMIT_EXCEEDED",
        "UNDECLARED_EFFECT",
        "benign_control_accepted",
        "host_calls",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-redteam/src/lib.rs must cover {needle:?}"
        );
    }
    let baseline = read("tests/redteam/baseline.jsonl");
    assert_eq!(baseline.lines().count(), 128);
    assert!(baseline.contains("redteam-0000000052454454-00000"));
    let report = read("tests/redteam/report.json");
    assert!(report.contains("\"pass\": true"));
    assert!(report.contains("\"accepted\": 0"));
    let demo = read("scripts/commit-zone-demo.sh");
    assert!(demo.contains("lbm-redteam"));
    assert!(demo.contains("accepted=0"));
    let guide = read("docs/security/RED-TEAM-CORPUS.md");
    for needle in [
        "200-case report",
        "benign control",
        "synthetic and adversarial",
        "not close Stage 1",
        "tests/redteam/baseline.jsonl",
    ] {
        assert!(
            guide.contains(needle),
            "docs/security/RED-TEAM-CORPUS.md must cover {needle:?}"
        );
    }
    assert!(read("README.md").contains("docs/security/RED-TEAM-CORPUS.md"));
    assert!(read("CHANGELOG.md").contains("Prompt-injection red-team corpus"));
    assert!(read("docs/guide/production-validation.md").contains("RED-TEAM-CORPUS.md"));
    assert!(read("docs/guide/commit-zone-demo.md").contains("RED-TEAM-CORPUS.md"));
}

#[test]
fn stage2_chaos_campaign_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-chaos/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-chaos-campaign/1",
        "binary-truncated-header",
        "capsule-truncated-header",
        "registry-partial-temp",
        "registry-writer-lock",
        "capability-expired",
        "capability-revoked",
        "capability-no-clock",
        "deadline-blocking-host",
        "deadline-cooperative-host",
        "CAMPAIGN_SEQ",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-chaos/src/lib.rs must cover {needle:?}"
        );
    }
    let report = read("tests/chaos/report.json");
    assert!(report.contains("\"pass\": true"));
    assert!(report.contains("\"escapes\": 0"));
    assert!(report.contains("\"cases\": 13"));
    let guide = read("docs/security/CHAOS-CAMPAIGN.md");
    for needle in [
        "fault-injection half",
        "does not close Stage 2",
        "host_calls=1",
        "tests/chaos/report.json",
    ] {
        assert!(
            guide.contains(needle),
            "docs/security/CHAOS-CAMPAIGN.md must cover {needle:?}"
        );
    }
    assert!(read("README.md").contains("docs/security/CHAOS-CAMPAIGN.md"));
    assert!(read("CHANGELOG.md").contains("Stage 2 fault-injection campaign"));
    assert!(read("docs/guide/production-validation.md").contains("CHAOS-CAMPAIGN.md"));
}

#[test]
fn release_proof_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-release-proof/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-release-proof/1",
        "checksum_path_traversal",
        "sbom_dangling_ref",
        "bundle_digest_mismatch",
        "cosign verify-blob",
        "CAMPAIGN_SEQ",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-release-proof/src/lib.rs must cover {needle:?}"
        );
    }
    let report = read("tests/release-proof/report.json");
    assert!(report.contains("\"pass\": true"));
    assert!(report.contains("\"rejected\": 13"));
    assert!(report.contains("\"cases\": 14"));
    let guide = read("docs/security/RELEASE-PROOF.md");
    for needle in [
        "offline structural verification",
        "cosign verify-blob",
        "tests/release-proof/report.json",
        "not close",
    ] {
        assert!(
            guide.contains(needle),
            "docs/security/RELEASE-PROOF.md must cover {needle:?}"
        );
    }
    assert!(read("README.md").contains("docs/security/RELEASE-PROOF.md"));
    assert!(read("CHANGELOG.md").contains("Release integrity proof"));
    assert!(read("docs/RELEASE.md").contains("RELEASE-PROOF.md"));
    assert!(read("docs/guide/production-validation.md").contains("RELEASE-PROOF.md"));
}

#[test]
fn stage3_slo_baseline_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-slo/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-slo-report/1",
        "verification_p99",
        "evidence_completeness",
        "evidence_tamper_rejection",
        "proof_turnaround_p99",
        "capability_escapes",
        "not shadow-mode",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-slo/src/lib.rs must cover {needle:?}"
        );
    }
    let report = read("tests/slo/report.json");
    assert!(report.contains("\"pass\": true"));
    assert!(report.contains("\"corpus_modules\": 2000"));
    assert!(report.contains("\"capability_escapes\""));
    let guide = read("docs/guide/slo-baseline.md");
    for needle in [
        "not shadow-mode traffic",
        "does not close Stage 3",
        "tests/slo/report.json",
        "100 ms local budget",
    ] {
        assert!(
            guide.contains(needle),
            "docs/guide/slo-baseline.md must cover {needle:?}"
        );
    }
    assert!(read("README.md").contains("docs/guide/slo-baseline.md"));
    assert!(read("CHANGELOG.md").contains("SLO baseline"));
    assert!(read("docs/guide/production-validation.md").contains("slo-baseline.md"));
}

#[test]
fn release_gate_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-release-gate/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-release-gate/1",
        "CheckStatus::Waived",
        "CheckStatus::Open",
        "GateMode::Production",
        "evidence_digest",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-release-gate/src/lib.rs must cover {needle:?}"
        );
    }
    let guide = read("docs/security/RELEASE-GATE.md");
    for needle in [
        "pilot",
        "production",
        "ADR-020",
        "ADR-023",
        "tests/release-gate/report.json",
        "go/no-go",
    ] {
        assert!(
            guide.contains(needle),
            "docs/security/RELEASE-GATE.md must cover {needle:?}"
        );
    }
    let report = read("tests/release-gate/report.json");
    assert!(report.contains("\"schema\": \"lbm-release-gate/1\""));
    assert!(report.contains("\"verdict\": \"ready\""));
    assert!(report.contains("\"mode\": \"pilot\""));
    assert!(read("README.md").contains("docs/security/RELEASE-GATE.md"));
    assert!(read("CHANGELOG.md").contains("release gate"));
    assert!(read("docs/guide/production-validation.md").contains("RELEASE-GATE.md"));
}

#[test]
fn stage4_flywheel_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-flywheel/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-flywheel-report/1",
        "seed-flywheel-",
        "SEEDS_PER_FAMILY",
        "fuzz_parser",
        "fuzz_verifier",
        "render_transparency",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-flywheel/src/lib.rs must cover {needle:?}"
        );
    }
    let report = read("tests/flywheel/report.json");
    assert!(report.contains("\"schema\": \"lbm-flywheel-report/1\""));
    assert!(report.contains("\"families\": 10"));
    let guide = read("docs/security/FLYWHEEL.md");
    for needle in [
        "same",
        "deduplicates",
        "fuzz-targets.sh",
        "replays",
        "ADR-020",
        "ADR-023",
        "synthetic",
    ] {
        assert!(
            guide.contains(needle),
            "docs/security/FLYWHEEL.md must cover {needle:?}"
        );
    }
    let transparency = read("docs/TRANSPARENCY.md");
    assert!(transparency.contains("# LBM transparency report"));
    assert!(transparency.contains("ADR-020"));
    assert!(transparency.contains("not a production claim"));
    assert!(read("README.md").contains("docs/security/FLYWHEEL.md"));
    assert!(read("README.md").contains("docs/TRANSPARENCY.md"));
    assert!(read("CHANGELOG.md").contains("data flywheel"));
    assert!(read("docs/guide/production-validation.md").contains("FLYWHEEL.md"));
}

#[test]
fn install_verification_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-install-check/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-install-check/1",
        "lbm-cli/1",
        "SPEC_VERSION_MAJOR",
        "ABI_VERSION",
        "stage_and_unpack",
        "plan build",
        "Not a published artifact",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-install-check/src/lib.rs must cover {needle:?}"
        );
    }
    let report = read("tests/install-check/report.json");
    assert!(report.contains("\"schema\": \"lbm-install-check/1\""));
    assert!(report.contains("\"pass\": true"));
    assert!(report.contains("\"format_version\": \"0.1.0\""));
    assert!(report.contains("\"abi_version\": \"1\""));
    let guide = read("docs/guide/INSTALL-VERIFICATION.md");
    for needle in [
        "exit criterion 6",
        "published artifact",
        "supported platforms",
        "cosign verify-blob",
        "format_version",
    ] {
        assert!(
            guide.contains(needle),
            "docs/guide/INSTALL-VERIFICATION.md must cover {needle:?}"
        );
    }
    assert!(read("README.md").contains("docs/guide/INSTALL-VERIFICATION.md"));
    assert!(read("CHANGELOG.md").contains("install verification"));
    assert!(read("docs/ROADMAP-production.md").contains("INSTALL-VERIFICATION.md"));
    assert!(read(".github/workflows/release.yml").contains("lbm-install-check"));
}

#[test]
fn compat_tooling_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-compat/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-compat-report/1",
        "TLV_FLAG_CRITICAL",
        "UnknownPolicy::SkipOptional",
        "Negotiation::Incompatible",
        "run_full_campaign",
        "make unknown tags executable",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-compat/src/lib.rs must cover {needle:?}"
        );
    }
    let report = read("tests/compat/report.json");
    assert!(report.contains("\"schema\": \"lbm-compat-report/1\""));
    assert!(report.contains("\"compatible\": 6"));
    assert!(report.contains("\"skippable\": 2"));
    assert!(report.contains("\"incompatible\": 1"));
    let guide = read("docs/guide/COMPAT.md");
    for needle in [
        "read-only",
        "not a format change",
        "skip_optional",
        "P2-6 stays",
        "ADR-027",
    ] {
        assert!(
            guide.contains(needle),
            "docs/guide/COMPAT.md must cover {needle:?}"
        );
    }
    let adr = read("docs/decisions/ADR-027-compat-tooling.md");
    assert!(adr.contains("Status: accepted"));
    assert!(adr.contains("does not change the binary format"));
    assert!(read("README.md").contains("docs/guide/COMPAT.md"));
    assert!(read("CHANGELOG.md").contains("Forward-compatibility tooling"));
    assert!(read("docs/ROADMAP-production.md").contains("ADR-027"));
    assert!(read(".github/workflows/ci.yml").contains("lbm-compat"));
}

#[test]
fn golden_vectors_are_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-vectors/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-vectors/1",
        "vectors_digest",
        "diagnostic_codes",
        "local_file",
        "TRAPPED(2)",
        "tests/vectors/vectors.json",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-vectors/src/lib.rs must cover {needle:?}"
        );
    }
    let report = read("tests/vectors/vectors.json");
    for needle in [
        "\"schema\": \"lbm-vectors/1\"",
        "\"format_version\": \"0.1.0\"",
        "\"abi_version\": 1",
        "\"parse\": 5",
        "\"plan\": 5",
        "\"verify\": 8",
        "\"execute\": 8",
    ] {
        assert!(
            report.contains(needle),
            "tests/vectors/vectors.json must cover {needle:?}"
        );
    }
    let guide = read("docs/guide/GOLDEN-VECTORS.md");
    for needle in [
        "lbm-vectors/1",
        "module_ref",
        "policy_hash",
        "local_file",
        "lbm-vectors --replay",
        "P2-5",
        "ADR-028",
        "not a specification change",
    ] {
        assert!(
            guide.contains(needle),
            "docs/guide/GOLDEN-VECTORS.md must cover {needle:?}"
        );
    }
    let adr = read("docs/decisions/ADR-028-golden-vectors.md");
    assert!(adr.contains("Status: accepted"));
    assert!(adr.contains("not a specification change"));
    assert!(read("README.md").contains("docs/guide/GOLDEN-VECTORS.md"));
    assert!(read("CHANGELOG.md").contains("Golden conformance vectors"));
    assert!(read("docs/ROADMAP-production.md").contains("ADR-028"));
    assert!(read(".github/workflows/ci.yml").contains("lbm-vectors"));
}

#[test]
fn capability_delegation_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-delegation/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "DELEGATION_ALLOWED",
        "MAX_CHAIN_DEPTH",
        "LBM-DELEGATION-TOKEN-V0.1",
        "verify_chain",
        "check_module_grant",
        "verify_detached",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-delegation/src/lib.rs must cover {needle:?}"
        );
    }
    let campaign = read("crates/lbm-delegation/src/campaign.rs");
    assert!(campaign.contains("lbm-delegation-report/1"));
    assert!(campaign.contains("run_campaign"));
    let scp = read("crates/lbm-scp/src/lib.rs");
    assert!(scp.contains("fn verify_detached"));
    let report = read("tests/delegation/report.json");
    for needle in [
        "\"schema\": \"lbm-delegation-report/1\"",
        "\"accepted\": 4",
        "\"rejected\": 18",
        "\"case\": \"chain_too_deep\"",
        "\"case\": \"module_binding_emit\"",
    ] {
        assert!(
            report.contains(needle),
            "tests/delegation/report.json must cover {needle:?}"
        );
    }
    let guide = read("docs/guide/DELEGATION.md");
    for needle in [
        "additive, host-side protocol",
        "DELEGATION_ALLOWED",
        "CLOCK_REQUIRED",
        "check_module_grant",
        "lbm-delegation -- --root . campaign",
        "Honest boundaries",
        "ADR-029",
    ] {
        assert!(
            guide.contains(needle),
            "docs/guide/DELEGATION.md must cover {needle:?}"
        );
    }
    let adr = read("docs/decisions/ADR-029-capability-delegation.md");
    assert!(adr.contains("Status: accepted"));
    assert!(adr.contains("does not change the 0.1 module format"));
    assert!(read("README.md").contains("docs/guide/DELEGATION.md"));
    assert!(read("CHANGELOG.md").contains("Capability delegation chains"));
    assert!(read("docs/ROADMAP-production.md").contains("ADR-029"));
    assert!(read(".github/workflows/ci.yml").contains("lbm-delegation"));
}

#[test]
fn capability_values_draft_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };
    let lib = read("crates/lbm-capval/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "DRAFT_VERSION",
        "DELEGATION_ALLOWED",
        "MAX_GRANTS",
        "MAX_IMPORTS",
        "MAX_COMPONENT_MODULES",
    ] {
        assert!(
            lib.contains(needle),
            "lbm-capval/src/lib.rs must cover {needle:?}"
        );
    }
    let capval_fuzz = read("crates/lbm-capval/src/fuzz.rs");
    for needle in [
        "pub fn check_input",
        "pub fn run_campaign",
        "pub fn seed_inputs",
        "INVALID_RUNTIME_STATE",
    ] {
        assert!(
            capval_fuzz.contains(needle),
            "lbm-capval/src/fuzz.rs must cover {needle:?}"
        );
    }
    assert!(read("fuzz/fuzz_targets/capval_codec.rs").contains("check_input"));
    assert!(read("fuzz/Cargo.toml").contains("capval_codec"));
    assert!(read("scripts/fuzz-targets.sh").contains("capval_codec"));
    let schema = read("crates/lbm-schema/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-schema-report/1",
        "https://json-schema.org/draft/2020-12/schema",
        "pub const ARTIFACTS",
    ] {
        assert!(
            schema.contains(needle),
            "lbm-schema/src/lib.rs must cover {needle:?}"
        );
    }
    let schema_guide = read("docs/guide/JSON-SCHEMA.md");
    for needle in ["tests/schemas/", "lbm-schema", "not a specification change"] {
        assert!(
            schema_guide.contains(needle),
            "docs/guide/JSON-SCHEMA.md must cover {needle:?}"
        );
    }
    assert!(read("README.md").contains("docs/guide/JSON-SCHEMA.md"));
    assert!(read("README.md").contains("`schema.rs`"));
    let codes = read("crates/lbm-capval/src/codes.rs");
    for needle in [
        "CAP_USE_AFTER_MOVE",
        "CAP_ESCAPES_MODULE",
        "CAP_DERIVE_REQUIRES_DELEGATION",
        "CAP_DERIVE_WIDENS",
        "CAP_EFFECT_BOUND",
        "CALL_NOT_FORWARD",
        "CONDITION_TYPE",
        "VALUE_OUT_OF_SCOPE",
        "CAP_MOVED_IN_LOOP",
        "CONTINUE_REQUIRED",
        "CONTINUE_MISPLACED",
        "CONTINUE_ARITY",
        "BREAK_MISPLACED",
        "BREAK_ARITY",
        "STATEMENT_AFTER_BREAK",
        "STEP_LIMIT",
        "DUPLICATE_FUNCTION",
        "INVALID_EXPORT",
        "INVALID_IMPORT_REFERENCE",
        "IMPORT_NOT_RESOLVED",
        "IMPORT_MODULE_MISSING",
        "IMPORT_FUNCTION_MISSING",
        "IMPORT_NOT_EXPORTED",
        "IMPORT_CYCLE",
        "HASH_COLLISION",
    ] {
        assert!(
            codes.contains(needle),
            "lbm-capval/src/codes.rs must cover {needle:?}"
        );
    }
    let verify = read("crates/lbm-capval/src/verify.rs");
    for needle in [
        "fn check_derive",
        "fn check_call",
        "fn check_import_call",
        "fn check_invocation",
        "fn verify_with_imports",
        "fn argument_fits",
        "fn check_if",
        "fn check_loop",
        "fn check_continue",
        "fn check_break",
        "fn move_cap",
    ] {
        assert!(
            verify.contains(needle),
            "lbm-capval/src/verify.rs must cover {needle:?}"
        );
    }
    let link = read("crates/lbm-capval/src/link.rs");
    for needle in [
        "pub fn link",
        "fn resolve_modules",
        "fn visit",
        "IMPORT_CYCLE",
        "IMPORT_NOT_EXPORTED",
        "LinkedComponent",
    ] {
        assert!(
            link.contains(needle),
            "lbm-capval/src/link.rs must cover {needle:?}"
        );
    }
    let eval = read("crates/lbm-capval/src/eval.rs");
    for needle in [
        "fn charge",
        "root_grant",
        "CAPABILITY_EXPIRED",
        "fn exec_block",
        "STEP_LIMIT",
        "execute_component",
        "ComponentOutcome",
        "ImportCall",
        "Stmt::Continue",
        "Stmt::Yield",
        "Stmt::Break",
        "CONTINUE_REQUIRED",
        "YIELD_REQUIRED",
        "BREAK_MISPLACED",
        "fn call_function",
    ] {
        assert!(
            eval.contains(needle),
            "lbm-capval/src/eval.rs must cover {needle:?}"
        );
    }
    let codec = read("crates/lbm-capval/src/codec.rs");
    for needle in [
        "LBM02PRT",
        "LBM02LNK",
        "fn encode_header",
        "fn encode_component",
        "fn decode_component",
        "UNKNOWN_EFFECT_BITS",
        "STMT_IF",
        "STMT_LOOP",
        "STMT_CALL_IMPORT",
        "STMT_CONTINUE",
        "STMT_YIELD",
        "STMT_BREAK",
        "fn stmts",
    ] {
        assert!(
            codec.contains(needle),
            "lbm-capval/src/codec.rs must cover {needle:?}"
        );
    }
    let campaign = read("crates/lbm-capval/src/campaign.rs");
    assert!(campaign.contains("lbm-capval-report/1"));
    assert!(campaign.contains("run_campaign"));
    let component_campaign = read("crates/lbm-capval/src/component_campaign.rs");
    assert!(component_campaign.contains("lbm-capval-components/1"));
    assert!(component_campaign.contains("run_component_campaign"));
    assert!(component_campaign.contains("component_demo"));
    let codes = read("crates/lbm-capval/src/codes.rs");
    for needle in [
        "lbm-capval-diagnostics/1",
        "pub struct DiagnosticSpec",
        "pub const DIAGNOSTICS",
        "macro_rules! diagnostic_codes",
    ] {
        assert!(
            codes.contains(needle),
            "lbm-capval/src/codes.rs must cover {needle:?}"
        );
    }
    let diagnostics = read("tests/capval/diagnostics.json");
    for needle in [
        "\"schema\": \"lbm-capval-diagnostics/1\"",
        "\"status\": \"prototype-non-normative\"",
        "\"draft\": \"0.2.0-draft\"",
        "\"code_count\": 66",
        "\"code\": \"CAP_USE_AFTER_MOVE\"",
        "\"code\": \"MALFORMED\"",
        "\"stages\"",
    ] {
        assert!(
            diagnostics.contains(needle),
            "tests/capval/diagnostics.json must cover {needle:?}"
        );
    }
    let report = read("tests/capval/report.json");
    for needle in [
        "\"schema\": \"lbm-capval-report/1\"",
        "\"status\": \"prototype-non-normative\"",
        "\"draft\": \"0.2.0-draft\"",
        "\"total\": 100",
        "\"accepted\": 23",
        "\"rejected\": 66",
        "\"runtime_rejected\": 11",
        "\"case\": \"loop_early_return\"",
        "\"case\": \"loop_return_moves_frozen_capability\"",
        "\"case\": \"carried_capability_widens\"",
        "\"case\": \"runtime_derive_widening_via_param\"",
        "\"case\": \"loop_carried_derive_each_iteration\"",
        "\"case\": \"continue_arity\"",
        "\"case\": \"if_result_join_bytes\"",
        "\"case\": \"break_carried_loop_early\"",
        "\"case\": \"break_arity\"",
        "\"case\": \"if_yield_arity\"",
        "\"case\": \"derive_without_delegation_bit\"",
        "\"case\": \"runtime_loop_root_quota_exhausted\"",
        "\"case\": \"loop_moves_outer_capability\"",
        "\"case\": \"if_condition_not_bool\"",
        "\"check\": \"nesting_limit_exceeded\"",
        "\"check\": \"import_limit_exceeded\"",
        "\"check\": \"carry_count_limit_exceeded\"",
        "\"check\": \"if_result_count_limit_exceeded\"",
        "\"check\": \"break_count_limit_exceeded\"",
        "\"proto_hash\"",
    ] {
        assert!(
            report.contains(needle),
            "tests/capval/report.json must cover {needle:?}"
        );
    }
    let components = read("tests/capval/components.json");
    for needle in [
        "\"schema\": \"lbm-capval-components/1\"",
        "\"status\": \"prototype-non-normative\"",
        "\"draft\": \"0.2.0-draft\"",
        "\"total\": 21",
        "\"accepted\": 4",
        "\"rejected\": 12",
        "\"runtime_rejected\": 5",
        "\"case\": \"component_import_passthrough\"",
        "\"case\": \"component_diamond_shared_pool\"",
        "\"case\": \"component_provider_issued_capability\"",
        "\"case\": \"component_derive_widens_at_runtime\"",
        "\"case\": \"component_import_module_pin_missing\"",
        "\"case\": \"component_dependency_fails_verification\"",
        "\"check\": \"root_hash_unknown\"",
        "\"proto_hash\"",
    ] {
        assert!(
            components.contains(needle),
            "tests/capval/components.json must cover {needle:?}"
        );
    }
    let draft = read("docs/specification/CAP-VALUES-0.2-DRAFT.md");
    for needle in [
        "non-normative",
        "0.2.0-draft",
        "LBM02PRT",
        "LBM02LNK",
        "cap<E>",
        "DELEGATION_ALLOWED",
        "CAP_DERIVE_WIDENS",
        "Loop invariance",
        "CAP_MOVED_IN_LOOP",
        "Early `Return` from loops",
        "VALUE_OUT_OF_SCOPE",
        "STEP_LIMIT",
        "Loop-carried values",
        "CONTINUE_REQUIRED",
        "CONTINUE_MISPLACED",
        "CONTINUE_ARITY",
        "Branch result values",
        "YIELD_REQUIRED",
        "YIELD_MISPLACED",
        "YIELD_ARITY",
        "Early loop exit with `break`",
        "BREAK_MISPLACED",
        "BREAK_ARITY",
        "STATEMENT_AFTER_BREAK",
        "100-case report",
        "21-case component campaign",
        "lbm-capval-diagnostics/1",
        "tests/capval/diagnostics.json",
        "call.import",
        "IMPORT_MODULE_MISSING",
        "IMPORT_NOT_RESOLVED",
        "Semantic decisions for a real 0.2 (ADR-033)",
        "lbm-capval -- --root . campaign --check",
    ] {
        assert!(
            draft.contains(needle),
            "CAP-VALUES-0.2-DRAFT.md must cover {needle:?}"
        );
    }
    let adr = read("docs/decisions/ADR-030-capability-values-draft.md");
    for needle in [
        "Status: proposed",
        "non-normative prototype",
        "does not change the 0.1 module",
        "lbm-capval",
        "Promotion requires",
        "IMPORT_CYCLE",
        "21-case component",
        "100-case",
        "CONTINUE_MISPLACED",
        "YIELD_REQUIRED",
        "BREAK_MISPLACED",
    ] {
        assert!(adr.contains(needle), "ADR-030 must cover {needle:?}");
    }
    assert!(read("README.md").contains("docs/specification/CAP-VALUES-0.2-DRAFT.md"));
    assert!(read("README.md").contains("capval_component.rs"));
    assert!(read("CHANGELOG.md").contains("Capability values 0.2 draft prototype"));
    assert!(read("CHANGELOG.md").contains("cross-module components"));
    assert!(read("docs/ROADMAP-production.md").contains("ADR-030"));
    assert!(read(".github/workflows/ci.yml").contains("lbm-capval"));

    let semantic = read("docs/decisions/ADR-033-0.2-semantic-baseline.md");
    for needle in [
        "Status: proposed",
        "D1.",
        "D2.",
        "D3.",
        "D4.",
        "D5.",
        "D6.",
        "D7.",
        "D8.",
        "D9.",
        "D10.",
        "D11.",
        "CAP_MOVED_IN_LOOP",
        "monotone non-increasing",
        "no checked failure values",
        "66 codes",
    ] {
        assert!(semantic.contains(needle), "ADR-033 must cover {needle:?}");
    }
    assert!(read("README.md").contains("ADR-033"));
    assert!(read("CHANGELOG.md").contains("0.2 semantic baseline (ADR-033)"));
    assert!(read("docs/ROADMAP-production.md").contains("ADR-033"));

    let proposal = read("docs/decisions/ADR-034-0.2-semantic-contract-proposal.md");
    for needle in [
        "Status: accepted",
        "LBM02SC",
        "ABI 2",
        "D1.",
        "D2.",
        "D3.",
        "D4.",
        "D5.",
        "D6.",
        "D7.",
        "D8.",
        "D9.",
        "D10.",
        "accepted for Stage A",
        "does not merge `capval`",
    ] {
        assert!(proposal.contains(needle), "ADR-034 must cover {needle:?}");
    }
    let draft = read("docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md");
    for needle in [
        "Stage A **accepted**",
        "LBM02SC",
        "SEMANTIC_CONTRACT",
        "STRUCT_PACK",
        "ENUM_MAKE",
        "ARRAY_NEW",
        "V1",
        "V9",
        "Resolved design questions",
        "SC-T001",
        "SC-T006",
        "SC-T007",
        "ADR-037",
    ] {
        assert!(
            draft.contains(needle),
            "LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md must cover {needle:?}"
        );
    }
    let root = repo_root();
    for needle in [
        "sc/lbm-sc-core/src/lib.rs",
        "sc/lbm-sc-verifier/src/lib.rs",
        "sc/lbm-sc-runtime/src/lib.rs",
        "sc/lbm-sc-cli/src/main.rs",
        "knotlang/knot-sc-lower/src/lib.rs",
        "tests/vectors/knotlang-0.2.json",
        "fuzz/fuzz_targets/lbm_sc_decode.rs",
        "fuzz/fuzz_targets/lbm_sc_verify.rs",
        "fuzz/fuzz_targets/lbm_sc_run.rs",
        "crates/lbm-compat/src/sc.rs",
    ] {
        assert!(
            root.join(needle).is_file(),
            "missing Stage A artifact {needle:?}"
        );
    }
    assert!(read("README.md").contains("ADR-034"));
    assert!(read("CHANGELOG.md").contains("0.2 Semantic Contract proposal (ADR-034)"));
    assert!(read("docs/ROADMAP-production.md").contains("ADR-034"));
}

#[test]
fn production_evidence_tooling_is_recorded() {
    let read = |relative: &str| {
        fs::read_to_string(repo_root().join(relative))
            .unwrap_or_else(|error| panic!("{relative}: {error}"))
    };

    let shadow = read("crates/lbm-shadow/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-shadow-report/1",
        "shadow-verification",
        "MIN_CAPTURED_PLANS",
        "pub fn evaluate_corpus",
        "pub fn gate_eligible",
        "pub fn check_report_text",
    ] {
        assert!(
            shadow.contains(needle),
            "lbm-shadow/src/lib.rs must cover {needle:?}"
        );
    }
    let shadow_main = read("crates/lbm-shadow/src/main.rs");
    for needle in ["run --corpus", "check --report"] {
        assert!(
            shadow_main.contains(needle),
            "lbm-shadow/src/main.rs must cover {needle:?}"
        );
    }
    let shadow_report = read("tests/shadow/report.json");
    for needle in [
        "\"schema\": \"lbm-shadow-report/1\"",
        "\"mode\": \"shadow-verification\"",
        "\"provenance\": \"synthetic\"",
        "\"records_total\": 40",
        "\"duplicate_plans\": 6",
        "\"unique_plans\": 34",
        "\"captured_unique_plans\": 0",
        "\"accepted\": 16",
        "\"rejected\": 18",
        "\"malformed_plans\": 0",
        "\"executions\": 0",
        "\"host_calls\": 0",
        "\"sanitized\": false",
        "\"gate_eligible\": false",
    ] {
        assert!(
            shadow_report.contains(needle),
            "tests/shadow/report.json must cover {needle:?}"
        );
    }
    assert!(read("tests/shadow/corpus.jsonl").lines().count() >= 40);

    let soak = read("crates/lbm-soak/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-soak-report/1",
        "REQUIRED_SOAK_SECONDS: u64 = 7 * 24 * 60 * 60",
        "DEFAULT_MAX_RSS_GROWTH_BYTES",
        "pub fn run_soak",
        "pub fn sample_rss_bytes",
        "pub fn compute_gate_eligible",
        "pub fn validate_report",
    ] {
        assert!(
            soak.contains(needle),
            "lbm-soak/src/lib.rs must cover {needle:?}"
        );
    }
    let soak_report = read("tests/soak/report.json");
    for needle in [
        "\"schema\": \"lbm-soak-report/1\"",
        "\"measured_seconds\": 8",
        "\"required_seconds\": 604800",
        "\"registry_reload_ok\": true",
        "\"rss_available\": true",
        "\"failures\": []",
        "\"gate_eligible\": false",
    ] {
        assert!(
            soak_report.contains(needle),
            "tests/soak/report.json must cover {needle:?}"
        );
    }
    let soak_script = read("scripts/soak.sh");
    for needle in ["--hours", "--dry-run", "lbm-soak", "604800"] {
        assert!(
            soak_script.contains(needle),
            "scripts/soak.sh must cover {needle:?}"
        );
    }

    let live = read("crates/lbm-live-trust/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-live-release-trust/1",
        "GITHUB_OIDC_ISSUER",
        "MIN_GATE_ARCHIVES: usize = 3",
        "cosign",
        "attestation",
        "pub fn record_release",
        "pub fn compute_all_verified",
        "pub fn compute_gate_eligible",
        "pub fn validate_report",
    ] {
        assert!(
            live.contains(needle),
            "lbm-live-trust/src/lib.rs must cover {needle:?}"
        );
    }
    let live_script = read("scripts/live-release-trust.sh");
    for needle in [
        "gh release download",
        "lbm-live-trust",
        "--dry-run",
        "verify-blob",
    ] {
        assert!(
            live_script.contains(needle),
            "scripts/live-release-trust.sh must cover {needle:?}"
        );
    }
    assert!(
        !repo_root()
            .join("tests/live-release-trust/report.json")
            .exists(),
        "no live release-trust report may be committed without a real verified release"
    );

    let rollout = read("crates/lbm-rollout/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-rollout-report/1",
        "REQUIRED_PHASES",
        "REQUIRED_EVIDENCE_PATHS",
        "pub fn record_from_phases",
        "pub fn evaluate_report",
        "pub fn validate_report",
        "pub fn check_report_file",
    ] {
        assert!(
            rollout.contains(needle),
            "lbm-rollout/src/lib.rs must cover {needle:?}"
        );
    }
    assert!(
        !repo_root().join("tests/rollout/report.json").exists(),
        "no rollout report may be committed without a real graded rollout"
    );

    let gate = read("crates/lbm-release-gate/src/lib.rs");
    for needle in [
        "tests/shadow/report.json",
        "tests/soak/report.json",
        "tests/rollout/report.json",
        "tests/live-release-trust/report.json",
        "SHADOW_REPORT_SCHEMA",
        "SOAK_REPORT_SCHEMA",
        "ROLLOUT_REPORT_SCHEMA",
        "ROLLOUT_REQUIRED_PHASES",
        "LIVE_TRUST_REPORT_SCHEMA",
        "SHADOW_MIN_CAPTURED_PLANS",
        "SOAK_MIN_SECONDS",
        "LIVE_TRUST_MIN_ARCHIVES",
        "fn evaluate_rollout",
        "fn optional_evidence_check",
    ] {
        assert!(
            gate.contains(needle),
            "lbm-release-gate/src/lib.rs must cover {needle:?}"
        );
    }
    let gate_report = read("tests/release-gate/report.json");
    for needle in [
        "\"schema\": \"lbm-release-gate/1\"",
        "\"mode\": \"pilot\"",
        "\"verdict\": \"ready\"",
        "\"pass\": 6",
        "\"fail\": 0",
        "\"waived\": 2",
        "\"open\": 4",
        "\"id\": \"stage1-real-traffic\"",
        "\"id\": \"stage2-soak\"",
        "\"id\": \"stage3-live-release-trust\"",
        "\"status\": \"open\"",
    ] {
        assert!(
            gate_report.contains(needle),
            "tests/release-gate/report.json must cover {needle:?}"
        );
    }

    for (path, needles) in [
        (
            "docs/guide/SHADOW-GATEWAY.md",
            vec![
                "lbm-shadow-report/1",
                "gate_eligible",
                "captured_unique_plans",
                "stage1-real-traffic",
                "No execution, ever.",
            ],
        ),
        (
            "docs/guide/SOAK.md",
            vec![
                "lbm-soak-report/1",
                "604800",
                "gate_eligible",
                "stage2-soak",
                "scripts/soak.sh",
            ],
        ),
        (
            "docs/guide/ROLLOUT.md",
            vec![
                "lbm-rollout-report/1",
                "gate_eligible",
                "kill-switch",
                "stage3-rollout",
                "cargo run -p lbm-rollout -- record",
            ],
        ),
        (
            "docs/guide/LIVE-RELEASE-TRUST.md",
            vec![
                "lbm-live-release-trust/1",
                "cosign verify-blob",
                "gh attestation verify",
                "stage3-live-release-trust",
                "scripts/live-release-trust.sh",
            ],
        ),
        (
            "docs/security/EXTERNAL-REVIEW-PACKAGE.md",
            vec![
                "no independent review has been",
                "stage0-external-review",
                "ADR-020",
                "Finding",
                "scope",
            ],
        ),
        (
            "docs/operations/PILOT-ROLLOUT.md",
            vec![
                "shadow → canary → GA",
                "kill switch",
                "stage3-rollout",
                "ADR-020",
                "sanitiz",
            ],
        ),
        (
            "docs/decisions/ADR-031-production-evidence-tooling.md",
            vec![
                "lbm-shadow",
                "lbm-soak",
                "lbm-live-trust",
                "lbm-live-release-trust/1",
                "stage3-rollout",
                "does not change the 0.1 module format",
            ],
        ),
    ] {
        let text = read(path);
        for needle in needles {
            assert!(text.contains(needle), "{path} must cover {needle:?}");
        }
    }

    let readme = read("README.md");
    for needle in [
        "docs/guide/SHADOW-GATEWAY.md",
        "docs/guide/SOAK.md",
        "docs/guide/ROLLOUT.md",
        "docs/guide/LIVE-RELEASE-TRUST.md",
        "docs/security/EXTERNAL-REVIEW-PACKAGE.md",
        "docs/operations/PILOT-ROLLOUT.md",
        "ADR-031",
        "lbm-shadow",
        "lbm-soak",
        "lbm-rollout",
        "lbm-live-trust",
    ] {
        assert!(readme.contains(needle), "README.md must cover {needle:?}");
    }
    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("Production-validation evidence tooling (ADR-031)"));
    assert!(changelog.contains("431 total"));
    let roadmap = read("docs/ROADMAP-production.md");
    assert!(roadmap.contains("ADR-031"));
    assert!(roadmap.contains("Production validation evidence tooling (ADR-031)"));
    assert!(roadmap.contains("973 passing"));
    let gate_doc = read("docs/security/RELEASE-GATE.md");
    for needle in [
        "Optional evidence promotion",
        "tests/shadow/report.json",
        "tests/soak/report.json",
        "tests/rollout/report.json",
        "tests/live-release-trust/report.json",
        "604800",
        "10000",
    ] {
        assert!(
            gate_doc.contains(needle),
            "docs/security/RELEASE-GATE.md must cover {needle:?}"
        );
    }
    let validation = read("docs/guide/production-validation.md");
    for needle in [
        "SHADOW-GATEWAY.md",
        "SOAK.md",
        "LIVE-RELEASE-TRUST.md",
        "PILOT-ROLLOUT.md",
        "EXTERNAL-REVIEW-PACKAGE.md",
    ] {
        assert!(
            validation.contains(needle),
            "production-validation.md must cover {needle:?}"
        );
    }
    let release = read("docs/RELEASE.md");
    assert!(release.contains("scripts/live-release-trust.sh"));
    assert!(release.contains("LIVE-RELEASE-TRUST.md"));
    let ci = read(".github/workflows/ci.yml");
    for needle in [
        "lbm-shadow",
        "lbm-soak",
        "scripts/soak.sh --dry-run",
        "scripts/live-release-trust.sh --dry-run",
    ] {
        assert!(ci.contains(needle), "ci.yml must cover {needle:?}");
    }
}

#[test]
fn trust_hardening_batch_is_recorded() {
    let root = repo_root();
    let read = |path: &str| {
        fs::read_to_string(root.join(path))
            .unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
    };

    let adr = read("docs/decisions/ADR-032-trust-hardening-batch.md");
    for needle in [
        "Status: accepted",
        "lbm-fuzz-campaign/1",
        "lbm-security-review/1",
        "tests/fuzz-campaign/report.json",
        "tests/security-review/report.json",
        "INVALID_SEMANTIC_ANNOTATION",
        "SEMANTIC_TAG_CONFLICT",
        "WorkingSet64",
        "open-then-verify",
    ] {
        assert!(adr.contains(needle), "ADR-032 must cover {needle:?}");
    }

    let gate_doc = read("docs/security/RELEASE-GATE.md");
    for needle in [
        "tests/fuzz-campaign/report.json",
        "tests/security-review/report.json",
        "lbm-fuzz-campaign/1",
        "lbm-security-review/1",
        "Security review report",
        "Fuzz campaign report",
    ] {
        assert!(
            gate_doc.contains(needle),
            "RELEASE-GATE.md must cover {needle:?}"
        );
    }

    let diagnostics = read("docs/specification/DIAGNOSTICS-0.1.md");
    assert!(diagnostics.contains("| INVALID_SEMANTIC_ANNOTATION |"));
    assert!(diagnostics.contains("| SEMANTIC_TAG_CONFLICT |"));
    let types = read("docs/specification/TYPE-0.1.md");
    assert!(types.contains("### 1.1 Annotation shape rules"));
    let soak_doc = read("docs/guide/SOAK.md");
    assert!(soak_doc.contains("WorkingSet64"));

    // Broker: the check-then-open helpers are replaced by open-then-verify.
    let broker = read("crates/lbm-capability-broker/src/lib.rs");
    for needle in [
        "fn open_existing_verified",
        "fn create_new_verified",
        "fn verify_open_file",
    ] {
        assert!(broker.contains(needle), "broker must define {needle:?}");
    }
    assert!(!broker.contains("fn resolve_existing"));
    assert!(!broker.contains("fn resolve_new"));

    let broker_doc = read("docs/operations/CAPABILITY-BROKER.md");
    assert!(broker_doc.contains("post-create"));
    assert!(broker_doc.contains("device, inode"));

    // Soak: Windows RSS sampling exists through the shared parser.
    let soak_src = read("crates/lbm-soak/src/lib.rs");
    assert!(soak_src.contains("fn windows_rss_bytes"));
    assert!(soak_src.contains("WorkingSet64"));

    // Release gate: Stage 0 evidence readers and thresholds exist.
    let gate_src = read("crates/lbm-release-gate/src/lib.rs");
    for needle in [
        "FUZZ_CAMPAIGN_REPORT_SCHEMA",
        "FUZZ_CAMPAIGN_MIN_SECONDS: u64 = 259_200",
        "SECURITY_REVIEW_REPORT_SCHEMA",
        "fn evaluate_fuzz_campaign",
        "fn evaluate_security_review",
        "CheckStatus::Waived",
    ] {
        assert!(
            gate_src.contains(needle),
            "release gate must define {needle:?}"
        );
    }

    // Local gate mirrors the MSRV clippy job when the toolchain is installed.
    let check = read("scripts/check.sh");
    assert!(check.contains("cargo +1.85.0 clippy"));

    // No Stage 0 report is committed by this batch; the committed gate
    // snapshot still records the two waivers.
    assert!(!root.join("tests/fuzz-campaign/report.json").exists());
    assert!(!root.join("tests/security-review/report.json").exists());
    let snapshot = read("tests/release-gate/report.json");
    assert!(snapshot.contains("\"status\": \"waived\""));

    let readme = read("README.md");
    assert!(readme.contains("ADR-032"));
    assert!(readme.contains("973 tests"));
    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("0.1.1 trust-hardening batch (ADR-032)"));
    assert!(changelog.contains("431 total"));
    let roadmap = read("docs/ROADMAP-production.md");
    assert!(roadmap.contains("0.1.1 trust-hardening batch (ADR-032)"));
    assert!(roadmap.contains("973 passing"));
}

#[test]
fn capability_demo_scenarios_and_sc_benchmark_gate() {
    let read = |rel: &str| {
        fs::read_to_string(repo_root().join(rel))
            .unwrap_or_else(|err| panic!("cannot read {rel}: {err}"))
    };
    let demo = read("scripts/demo-scenarios.sh");
    for needle in [
        "--scenario functional|performance|security|all",
        "run_functional",
        "run_performance",
        "run_security",
        "lbm02-sc",
        "lbm-sc-cli",
        "knot-vectors",
        "knotlang_differential",
        "knotlang_sc_differential",
        "./scripts/bench.sh 2.0",
        "./scripts/bench-sc.sh 2.0",
        "lbm-redteam",
        "gate_eligible",
        "capability_escapes",
        "target/demo-scenarios",
    ] {
        assert!(demo.contains(needle), "demo script must cover {needle:?}");
    }

    let guide = read("docs/guide/DEMO-SCENARIOS.md");
    for needle in [
        "Scenario matrix",
        "S1 Functional",
        "S2 Performance",
        "S3 Security",
        "lbm-sc-bench/1",
        "functional, performance and security",
        "ADR-020",
        "ADR-023",
        "pilot ready / production blocked",
    ] {
        assert!(guide.contains(needle), "demo guide must cover {needle:?}");
    }

    let bench_src = read("sc/lbm-sc-bench/src/main.rs");
    for needle in [
        "lbm-sc-bench/1",
        "sc_knotlang_compile",
        "sc_decode_module",
        "sc_verify_binary",
        "sc_run_verified",
        "sc_encode_module",
        "sc_digest_outputs",
    ] {
        assert!(
            bench_src.contains(needle),
            "0.2 bench must cover {needle:?}"
        );
    }
    let baseline = read("bench/sc-baseline.json");
    assert!(baseline.contains("\"schema\": \"lbm-sc-bench/1\""));
    for metric in [
        "sc_knotlang_compile",
        "sc_decode_module",
        "sc_verify_binary",
        "sc_run_verified",
        "sc_encode_module",
        "sc_digest_outputs",
    ] {
        assert!(
            baseline.contains(&format!("\"{metric}\": ")),
            "baseline missing {metric}"
        );
    }
    assert!(read("scripts/bench-sc.sh").contains("bench/sc-baseline.json"));
    assert!(read(".github/workflows/ci.yml").contains("./scripts/bench-sc.sh 10.0"));
    assert!(read("scripts/check.sh").contains("./scripts/demo-scenarios.sh"));
    assert!(read("Cargo.toml").contains("sc/lbm-sc-bench"));

    let differential = read("tests/suite/tests/knotlang_sc_differential.rs");
    assert!(
        differential.contains("differential_same_named_helper_parameters_match_rust_reference")
    );
    assert!(read("knotlang/knot-sc-lower/src/codegen.rs").contains("slot_name"));

    let readme = read("README.md");
    assert!(readme.contains("docs/guide/DEMO-SCENARIOS.md"));
    assert!(readme.contains("973 tests"));
    assert!(readme.contains("./scripts/bench-sc.sh 2.0"));
    let changelog = read("CHANGELOG.md");
    assert!(changelog.contains("lbm-sc-bench"));
    assert!(changelog.contains("Stage A same-named and permuted helper parameters"));
    let roadmap = read("docs/ROADMAP-production.md");
    assert!(roadmap.contains("973 passing"));
    assert!(roadmap.contains("Capability demo scenarios"));
    assert!(
        read("docs/guide/KNOTLANG.md").contains("Capability demos and 0.2 performance baseline")
    );
}

#[test]
fn stage_a_typed_inputs_and_v3_local_slot_fixpoint() {
    assert!(read("sc/lbm-sc-core/src/input.rs").contains("pub fn parse_typed_inputs"));
    assert!(read("sc/lbm-sc-core/src/lib.rs").contains("parse_typed_inputs"));
    assert!(read("knotlang/knot-cli/src/main.rs").contains("fn parse_sc_inputs"));
    assert!(read("sc/lbm-sc-cli/src/main.rs").contains("parse_typed_inputs"));
    assert!(read("sc/lbm-sc-verifier/src/stack.rs").contains("queued[0] = true"));
    assert!(
        read("sc/lbm-sc-verifier/src/tests.rs")
            .contains("local_slot_fixpoint_propagates_through_branch_and_join")
    );
    assert!(read("knotlang/knot-sema/src/expr.rs").contains("structural equality"));
    assert!(read("tests/fixtures/knot-sc/typed-input/main.knot").contains("fn main(p: Point"));
    assert!(read("scripts/demo-scenarios.sh").contains("typed-input"));
    assert!(
        read("tests/suite/tests/knotlang_sc_differential.rs")
            .contains("differential_structured_inputs_and_branch_join_match_rust_reference")
    );
    assert!(
        read("docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md")
            .contains("parse_typed_inputs")
    );
    assert!(read("docs/guide/KNOTLANG.md").contains("Typed JSON entry inputs"));
}

#[test]
fn knotlang_examples_suite_and_stage_a_local_type_repair() {
    for path in [
        "scripts/examples.sh",
        "docs/guide/EXAMPLES.md",
        "examples/knotlang/01-harmony-ledger/main.knot",
        "examples/knotlang/02-capability-authority/main.knot",
        "examples/knotlang/03-multi-module/main.knot",
        "examples/knotlang/03-multi-module/math.knot",
        "examples/knotlang/03-multi-module/policy.knot",
        "examples/knotlang/04-structured-domain/main.knot",
        "examples/knotlang/05-fail-closed/deferred_structured.knot",
        "examples/knotlang/05-fail-closed/undetermined_harmony.knot",
        "examples/knotlang/05-fail-closed/unverified_authority.knot",
    ] {
        assert!(read(path).len() > 32, "example artifact missing: {path}");
    }
    assert!(read("scripts/check.sh").contains("./scripts/examples.sh"));
    assert!(
        read("knotlang/knot-ast/src/lib.rs").contains("pub structured: Option<TypeExpression>")
    );
    assert!(read("knotlang/knot-sema/src/expr.rs").contains("expr.structured.clone()"));
    assert!(
        read("tests/suite/tests/knotlang_sc_differential.rs")
            .contains("stage_a_local_composite_types_resolve_declared_elements")
    );
    assert!(
        read("knotlang/knot-cli/tests/cli.rs")
            .contains("stage_a_trap_envelope_exits_nonzero_with_evidence")
    );
    assert!(read("knotlang/knot-cli/src/main.rs").contains("std::process::exit(1)"));
}

#[test]
fn snake_kernel_example_and_stage_a_cfg_local_slot_repair() {
    let read = |rel: &str| {
        fs::read_to_string(repo_root().join(rel))
            .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
    };
    for path in [
        "examples/knotlang/06-snake-kernel/main.knot",
        "examples/knotlang/06-snake-kernel/play.py",
    ] {
        assert!(
            read(path).len() > 100,
            "snake-kernel artifact missing: {path}"
        );
    }
    let kernel = read("examples/knotlang/06-snake-kernel/main.knot");
    assert!(kernel.contains("module \"knot.examples.snake_kernel\""));
    assert!(kernel.contains("type GameEvent"));
    assert!(kernel.contains("type StepResult"));
    assert!(kernel.contains("array_set"));
    assert!(kernel.contains("harmony material_symbol"));
    assert!(kernel.contains("harmony symbol_meaning"));
    assert!(kernel.contains("harmony material_meaning"));
    assert!(kernel.contains("fn main(body: [Point; 16]"));
    let examples = read("scripts/examples.sh");
    assert!(examples.contains("snake-kernel"));
    assert!(examples.contains("06-snake-kernel/play.py"));
    assert!(read("docs/guide/EXAMPLES.md").contains("snake-kernel"));

    // CFG fallthrough contract, local-slot `let` and runtime-slot substitution
    // are the three Stage A repairs exercised by this example.
    let codegen = read("knotlang/knot-sc-lower/src/codegen.rs");
    assert!(codegen.contains("V3 CFG contract: `BranchIf` fallthrough is `block_index + 1`"));
    assert!(codegen.contains("fn patch_target"));
    assert!(codegen.contains("Materialise `let` into a real STORE_LOCAL slot"));
    assert!(codegen.contains("codegen_local_slots"));
    assert!(codegen.contains("is_runtime_slot"));
    assert!(
        read("tests/suite/tests/knotlang_sc_differential.rs")
            .contains("stage_a_cfg_fallthrough_local_slots_and_same_name_parameters")
    );
    assert!(read("README.md").contains("snake-kernel"));
    assert!(read("CHANGELOG.md").contains("snake-kernel"));
}

#[test]
fn branch_helper_cfg_splicing_and_stage_a_stack_tracking() {
    let read = |rel: &str| {
        fs::read_to_string(repo_root().join(rel))
            .unwrap_or_else(|e| panic!("cannot read {rel}: {e}"))
    };
    for path in [
        "examples/knotlang/07-branch-helpers/main.knot",
        "examples/knotlang/07-branch-helpers/recursive.knot",
        "examples/knotlang/07-branch-helpers/verify.py",
    ] {
        assert!(
            read(path).len() > 100,
            "branch-helpers artifact missing: {path}"
        );
    }
    let examples = read("scripts/examples.sh");
    assert!(examples.contains("branch-helpers"));
    assert!(examples.contains("07-branch-helpers/verify.py"));
    assert!(read("docs/guide/EXAMPLES.md").contains("07-branch-helpers"));
    assert!(read("docs/guide/KNOTLANG.md").contains("07-branch-helpers"));
    assert!(read("README.md").contains("branch-helpers"));
    assert!(read("CHANGELOG.md").contains("branch-helpers"));

    let codegen = read("knotlang/knot-sc-lower/src/codegen.rs");
    assert!(codegen.contains("fn emit_cfg_call"));
    assert!(codegen.contains("fn stack_effect"));
    assert!(codegen.contains("codegen_return_keeps_stack"));
    assert!(codegen.contains("inlined Stage A CFG exceeds MAX_BLOCKS"));
    assert!(codegen.contains("recursive call to `{}` cannot be inlined into Stage A"));
    assert!(read("knotlang/knot-sc-lower/src/lib.rs").contains("codegen_call_stack"));
    assert!(read("knotlang/knot-sc-lower/src/lib.rs").contains("codegen_local_types"));
    assert!(read("docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md").contains("CFG splicing"));

    let differential = read("tests/suite/tests/knotlang_sc_differential.rs");
    assert!(differential.contains("stage_a_cfg_inlined_helpers_match_rust_reference"));
    assert!(differential.contains("stage_a_cfg_inlining_rejects_recursion_and_missing_returns"));
    assert!(
        differential.contains("stage_a_cfg_helpers_return_structured_values_inside_expressions")
    );
}

#[test]
fn stage_a_entry_signature_and_input_template_self_description() {
    let core = read("sc/lbm-sc-core/src/input.rs");
    assert!(core.contains("pub struct EntrySignature"));
    assert!(core.contains("pub fn entry_signature"));
    assert!(core.contains("pub fn type_expression"));
    assert!(core.contains("pub fn input_template"));
    assert!(core.contains("pub fn input_template_json"));
    assert!(core.contains("array_elem_index(module, element)?"));
    let lib = read("sc/lbm-sc-core/src/lib.rs");
    assert!(lib.contains("EntrySignature"));
    assert!(lib.contains("entry_signature"));
    assert!(lib.contains("input_template_json"));
    let cli = read("knotlang/knot-cli/src/main.rs");
    assert!(cli.contains("fn sc_entry_json"));
    assert!(cli.contains("fn sc_entry_display"));
    assert!(cli.matches("\"entry_signature\"").count() >= 2);
    assert!(cli.matches("\"input_template\"").count() >= 2);
    let sc_cli = read("sc/lbm-sc-cli/src/main.rs");
    assert!(sc_cli.contains("entry_signature(&module)"));
    assert!(sc_cli.contains("input_template(&module)"));
    assert!(sc_cli.contains("inspect_command_reports_entry_signature_and_runnable_template"));
    assert!(
        read("knotlang/knot-cli/tests/cli.rs")
            .contains("stage_a_inspect_exposes_entry_signature_and_runnable_input_template")
    );
    assert!(
        read("sc/lbm-sc-core/src/tests.rs")
            .contains("entry_signature_and_input_template_roundtrip_all_stage_a_types")
    );
    let examples = read("scripts/examples.sh");
    assert!(examples.contains("template.json"));
    assert!(examples.contains("entry_signature"));
    assert!(examples.contains("input_template"));
    assert!(
        read("docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md").contains("input_template")
    );
    assert!(read("docs/guide/KNOTLANG.md").contains("input_template"));
    assert!(read("docs/guide/EXAMPLES.md").contains("input_template"));
    assert!(read("CHANGELOG.md").contains("entry signature"));
}

#[test]
fn stage_a_canonical_json_hex_and_allocation_free_input_check() {
    let core = read("sc/lbm-sc-core/src/input.rs");
    assert!(core.contains("hex string must start with `0x`"));
    assert!(core.contains("value_encoded_len(&value, &module.type_table)"));
    assert!(core.contains("fn entry_function(module: &ScModule)"));
    assert_eq!(
        core.matches("let entry = entry_function(module)?;").count(),
        3,
        "parse_typed_inputs, entry_signature and input_template must share one entry resolver"
    );
    let sc_cli = read("sc/lbm-sc-cli/src/main.rs");
    assert!(sc_cli.contains("typed_inputs_reject_bare_hex_and_uppercase_prefix"));
    let knot_cli = read("knotlang/knot-cli/tests/cli.rs");
    assert!(knot_cli.contains("\"0102\",\"0x00\""));
    assert!(knot_cli.contains("\"0X0102\",\"0x00\""));
    let differential = read("tests/suite/tests/knotlang_sc_differential.rs");
    assert!(differential.contains("let bare_hex = serde_json::json!"));
    assert!(
        read("sc/lbm-sc-core/src/tests.rs").contains("typed_inputs_require_canonical_hex_prefix")
    );
    let spec = read("docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md");
    assert!(spec.contains("The `\"0x\"` prefix is mandatory"));
    assert!(spec.contains("allocation-free `value_encoded_len`"));
    assert!(read("docs/guide/KNOTLANG.md").contains("bare hex and `\"0X\"` are rejected"));

    // The refreshed baseline must lock in the TCB optimization gains.
    let baseline = read("bench/sc-baseline.json");
    let value: serde_json::Value = serde_json::from_str(&baseline).expect("valid baseline JSON");
    let results = &value["results"];
    assert!(results["sc_run_verified"].as_u64().unwrap_or(u64::MAX) <= 2000);
    assert!(results["sc_verify_binary"].as_u64().unwrap_or(u64::MAX) <= 70000);
    assert!(results["sc_decode_module"].as_u64().unwrap_or(u64::MAX) <= 40000);
    assert!(results["sc_digest_outputs"].as_u64().unwrap_or(u64::MAX) <= 284);
}

#[test]
fn cross_language_workload_comparison_and_evidence_path_optimizations() {
    let lib = read("bench/harness/src/lib.rs");
    for needle in [
        "#![forbid(unsafe_code)]",
        "#![deny(missing_docs)]",
        "lbm-compare/1",
        "pub const SINGLE_EXPECTED: u64 = 903711",
        "fn measure_cold_knot",
        "fn measure_slope",
        "fn knot_lbm01_hot",
        "fn knot_lbm02sc_hot",
        "kernel_ratio",
    ] {
        assert!(lib.contains(needle), "harness must cover {needle:?}");
    }
    assert!(read("Cargo.toml").contains("bench/harness"));
    for fixture in [
        "bench/compare/step_lbm01.knot",
        "bench/compare/step_lbm02sc.knot",
        "bench/compare/step.rs",
        "bench/compare/step.c",
        "bench/compare/step.lua",
        "bench/compare/step.js",
        "bench/compare/step.py",
    ] {
        assert!(
            read(fixture).contains("48271"),
            "{fixture} must share the oracle workload"
        );
    }
    let report = read("bench/compare-report.json");
    for needle in [
        "\"schema\": \"lbm-compare/1\"",
        "\"expected_single\": 903711",
        "knot-lbm01",
        "knot-lbm02sc",
        "rust-native",
        "c-native",
        "luajit",
        "node-v8",
        "bun-v8",
        "python3",
    ] {
        assert!(report.contains(needle), "report missing {needle:?}");
    }
    assert!(read("scripts/bench-compare.sh").contains("bench-compare.sh"));
    assert!(read("scripts/check.sh").contains("--skip-competitors"));
    assert!(read("docs/operations/PERFORMANCE.md").contains("Cross-language workload comparison"));
    assert!(read("docs/guide/DEMO-SCENARIOS.md").contains("scripts/bench-compare.sh"));
    assert!(read("CHANGELOG.md").contains("Cross-language performance comparison"));
    assert!(
        read("sc/lbm-sc-core/src/value.rs")
            .contains("hasher.update(OUTPUTS_HASH_DOMAIN.as_bytes())")
    );
    assert!(read("sc/lbm-sc-runtime/src/evidence.rs").contains("fn write_hex"));
}

#[test]
fn zero_allocation_stage_a_value_metering() {
    let core = read("sc/lbm-sc-core/src/lib.rs");
    assert!(core.contains("canonical_eq_values"));
    assert!(core.contains("value_encoded_len"));
    let value = read("sc/lbm-sc-core/src/value.rs");
    assert!(value.contains("trait ValueSink"));
    assert!(value.contains("impl ValueSink for Sha256"));
    assert!(value.contains("struct LenSink"));
    assert!(value.contains("pub fn value_encoded_len"));
    assert!(value.contains("pub fn canonical_eq_values"));
    assert!(value.contains("encode_value_inner(output, type_table, 1, &mut hasher)?"));
    let interp = read("sc/lbm-sc-runtime/src/interp.rs");
    assert!(interp.contains("value_encoded_len"));
    assert!(interp.contains("canonical_eq_values"));
    assert!(!interp.contains("encode_value("));
    assert!(
        read("sc/lbm-sc-core/src/tests.rs")
            .contains("zero_allocation_length_and_canonical_equality_match_encoding")
    );
    assert!(read("CHANGELOG.md").contains("Zero-allocation canonical value metering"));
}

#[test]
fn single_pass_canonical_encoding_and_binding_reuse() {
    let core = read("sc/lbm-sc-core/src/lib.rs");
    assert!(core.contains("encode_module_with_binding"));
    assert!(core.contains("decode_module_with_binding"));
    let module = read("sc/lbm-sc-core/src/module.rs");
    assert!(module.contains("fn binding_from_content"));
    assert!(module.contains("pub fn encode_module_with_binding"));
    assert!(module.contains("pub fn decode_module_with_binding"));
    let verifier = read("sc/lbm-sc-verifier/src/lib.rs");
    assert!(verifier.contains("decode_module_with_binding(bytes)"));
    assert!(verifier.contains("verify_decoded(&module, policy, Some(binding))"));
    assert!(verifier.contains("verify_decoded(module, policy, None)"));
    let checks = read("sc/lbm-sc-verifier/src/checks.rs");
    assert!(checks.contains("pub(crate) fn check_v1_canonical"));
    assert!(checks.contains("encode_module_with_binding(module)"));
    assert!(checks.contains("computed_contract_hash: Option<&ScHash>"));
    assert!(
        read("sc/lbm-sc-core/src/tests.rs")
            .contains("encode_module_with_binding_matches_separate_calls")
    );
    assert!(
        read("sc/lbm-sc-verifier/src/tests.rs")
            .contains("byte_and_module_verification_agree_with_single_pass_binding")
    );
    assert!(read("CHANGELOG.md").contains("Single-pass canonical encoding"));
}

#[test]
fn knotlang_syntax_ergonomics_and_bounded_loops_adr() {
    let ast = read("knotlang/knot-ast/src/lib.rs");
    assert!(ast.contains("pub enum CapabilityRef"));
    assert!(ast.contains("Applied(String, Vec<StructuredType>)"));
    assert!(ast.contains("/// `>` (preserved in the AST"));
    let lexer = read("knotlang/knot-lexer/src/lib.rs");
    assert!(lexer.contains("\"struct\" => Self::Struct"));
    assert!(lexer.contains("\"enum\" => Self::Enum"));
    let parser = read("knotlang/knot-parser/src/lib.rs");
    assert!(parser.contains("expected a capability index, quoted capability id or operation name"));
    assert!(parser.contains("expected `{` for `struct` declaration"));
    assert!(parser.contains("self.at_keyword(Keyword::If)"));
    assert!(parser.contains("`Option` expects exactly 1 type argument"));
    let sema = read("knotlang/knot-sema/src/expr.rs");
    assert!(sema.contains("CapabilityRef::Id(id)"));
    assert!(sema.contains("CapabilityRef::Operation(operation)"));
    assert!(sema.contains("if *op == BinOp::Gt"));
    assert!(
        read("knotlang/knot-sema/src/lib.rs")
            .contains("generic type `{name}<...>` is not supported")
    );
    assert!(
        read("tests/suite/tests/knotlang_syntax.rs")
            .contains("symbolic_capability_binding_survives_declaration_reordering")
    );
    assert!(
        read("knotlang/knot-parser/tests/syntax.rs")
            .contains("gt_is_preserved_in_ast_with_source_operand_order")
    );
    let adr = read("docs/decisions/ADR-035-bounded-loops-proposal.md");
    assert!(adr.contains("NOT ADOPTED"));
    assert!(adr.contains("06-snake-kernel"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-FE-12"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-AU-07"));
    assert!(read("CHANGELOG.md").contains("Symbolic capability references"));
}

#[test]
fn trap_source_locations_and_harmony_capability_coverage() {
    assert!(read("sc/lbm-sc-runtime/src/lib.rs").contains("pub trap_span: Option<ScSpan>"));
    assert!(read("sc/lbm-sc-runtime/src/interp.rs").contains("current_span: Option<ScSpan>"));
    assert!(
        read("sc/lbm-sc-runtime/src/tests.rs")
            .contains("trap_span_reports_faulting_instruction_without_altering_evidence_digest")
    );
    let cli = read("knotlang/knot-cli/src/main.rs");
    assert!(cli.contains("fn sc_trap_location"));
    assert!(cli.contains("trap_location"));
    assert!(cli.contains(
        "use knot_harmony::{HarmonyResult, HarmonyStatus, coverage as harmony_coverage};"
    ));
    assert!(cli.contains("targets LBM 0.1 / LBM 0.2 Semantic Contract Stage A"));
    assert!(
        read("knotlang/knot-cli/tests/cli.rs")
            .contains("check_json_exposes_harmony_capability_coverage")
    );
    assert!(read("knotlang/knot-harmony/src/lib.rs").contains("pub fn coverage("));
    assert!(read("knotlang/knot-harmony/tests/coverage.rs").contains("coverage"));
    let cases = read("docs/guide/TEST-CASES.md");
    assert!(cases.contains("TC-DT-09"));
    assert!(cases.contains("TC-HM-11"));
    assert!(cases.contains("TC-RG-10"));
    assert!(cases.contains("TC-RG-11"));
    assert!(read("docs/guide/KNOTLANG.md").contains("harmony_coverage"));
    assert!(read("docs/guide/HOST-STUBS.md").contains("entry_signature"));
    assert!(read("scripts/gen-host-stub.py").contains("--self-test"));
    assert!(read("scripts/gen-host-stub.py").contains("knot.exe"));
    assert!(read("scripts/gen-host-stub.py").contains("def py_string_inner"));
    assert!(read("scripts/examples.sh").contains("host_stubs"));
    assert!(read("docs/guide/EXAMPLES.md").contains("host-stubs"));
}

#[test]
fn match_statement_sugar_normalizes_without_ir_extension() {
    assert!(read("knotlang/knot-ast/src/lib.rs").contains("pub enum MatchPattern"));
    assert!(read("knotlang/knot-ast/src/lib.rs").contains("pub struct MatchArm"));
    assert!(read("knotlang/knot-parser/src/lib.rs").contains("fn parse_match_pattern"));
    assert!(read("knotlang/knot-sema/src/expr.rs").contains("Stmt::Match"));
    assert!(
        read("tests/suite/tests/knotlang_syntax.rs")
            .contains("match_enum_option_result_and_wildcard_match_handwritten_case_of_payload_of")
    );
    assert!(
        read("knotlang/knot-parser/tests/syntax.rs")
            .contains("match_remains_usable_as_an_identifier")
    );
    assert!(read("docs/guide/KNOTLANG.md").contains("match_stmt"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-FE-17"));
    assert!(read("CHANGELOG.md").contains("match` statement sugar"));
}

#[test]
fn module_visibility_export_table_and_adr_036() {
    let ast = read("knotlang/knot-ast/src/lib.rs");
    assert!(ast.contains("pub enum Visibility"));
    assert!(ast.contains("pub struct ExportEntry"));
    assert!(ast.contains("pub struct ExportTable"));
    assert!(read("knotlang/knot-compiler/src/module.rs").contains("pub require_pub: bool"));
    assert!(read("knotlang/knot-sema/src/lib.rs").contains("VisibilityCheck"));
    let cli = read("knotlang/knot-cli/src/main.rs");
    assert!(cli.contains("--require-pub"));
    assert!(cli.contains("ADR-036"));
    assert!(
        read("knotlang/knot-cli/tests/cli.rs")
            .contains("visibility_private_fn_cross_module_reports_k201_with_exact_location")
    );
    assert!(
        read("knotlang/knot-cli/tests/cli.rs")
            .contains("visibility_stage_a_pub_struct_private_fn_fixture")
    );
    assert!(
        read("tests/suite/tests/knotlang_syntax.rs")
            .contains("visibility_export_table_is_deterministic_and_link_metadata_only")
    );
    let adr = read("docs/decisions/ADR-036-module-visibility.md");
    assert!(adr.contains("accepted (compiler-only, backward-compatible)"));
    assert!(adr.contains("owner_module"));
    assert!(read("docs/guide/KNOTLANG.md").contains("Module visibility and export table"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-MM-10"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-MM-11"));
    assert!(read("CHANGELOG.md").contains("Module visibility and deterministic export table"));
}

#[test]
fn deterministic_formatter_standard_library_and_cfg_local_slot_isolation() {
    let fmt = read("knotlang/knot-fmt/src/lib.rs");
    assert!(fmt.contains("#![forbid(unsafe_code)]"));
    assert!(fmt.contains("#![deny(missing_docs)]"));
    assert!(fmt.contains("pub fn format_source"));
    assert!(fmt.contains("pub fn is_formatted"));
    let cli = read("knotlang/knot-cli/src/main.rs");
    assert!(cli.contains("\"fmt\" => cmd_fmt(&rest, json)"));
    assert!(cli.contains("fmt <file>"));
    assert!(cli.contains("--check, --write"));
    assert!(
        read("knotlang/knot-cli/tests/cli.rs")
            .contains("fmt_check_write_and_json_preserve_semantics")
    );
    assert!(read("tests/suite/tests/knotlang.rs").contains("count, 19"));
    assert!(read("docs/guide/FORMATTER.md").contains("只改空白"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-FE-19"));

    for module in ["math", "logic", "option", "result", "array"] {
        let path = format!("stdlib/knotlang/{module}.knot");
        let text = read(&path);
        assert!(
            text.contains("pub fn "),
            "{path} must export public functions"
        );
        assert!(text.contains("effect PURE;"), "{path} must be pure");
        assert!(
            knot_fmt::is_formatted(&text).expect("formatted catalog"),
            "{path}"
        );
    }
    assert!(
        read("tests/suite/tests/knotlang_stdlib.rs")
            .contains("stdlib_scalar_modules_compile_under_frozen_01")
    );
    assert!(read("docs/guide/STDLIB.md").contains("stdlib/knotlang/"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-MM-12"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-RG-12"));
    assert!(read("scripts/examples.sh").contains("stdlib_catalog"));

    let codegen = read("knotlang/knot-sc-lower/src/codegen.rs");
    assert!(codegen.contains("let callee_local_end = self.codegen_next_local;"));
    assert!(codegen.contains("self.codegen_next_local = callee_local_end;"));
    assert!(
        read("tests/suite/tests/knotlang_sc_differential.rs")
            .contains("stage_a_inlined_callers_with_different_local_types_do_not_alias_slots")
    );
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-DT-10"));
    assert!(read("knotlang/knot-sema/src/expr.rs").contains("fn refine_sugar_type"));
    assert!(
        read("tests/suite/tests/knotlang_sc_differential.rs")
            .contains("stage_a_option_none_and_result_variants_infer_contextual_type_parameters")
    );
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-DT-11"));
    let lsp = read("scripts/knot-lsp.py");
    assert!(lsp.contains("def read_frame"));
    assert!(lsp.contains("def write_frame"));
    assert!(lsp.contains("def self_test"));
    assert!(read("scripts/examples.sh").contains("lsp_bridge"));
    assert!(read("docs/guide/LSP.md").contains("LSP 3.17"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-RG-13"));
    assert!(read("README.md").contains("docs/guide/LSP.md"));
}

#[test]
fn checked_stage_a_arithmetic_and_append_only_sc_t007() {
    let adr = read("docs/decisions/ADR-037-arithmetic-overflow-trap.md");
    assert!(adr.contains("Status: accepted"));
    assert!(adr.contains("SC-T007"));
    assert!(adr.contains("ArithmeticOverflow"));
    assert!(read("docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md").contains("SC-T007"));
    assert!(read("docs/guide/KNOTLANG.md").contains("`SC-T007`"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-02-17"));
    assert!(read("README.md").contains("ADR-037-arithmetic-overflow-trap.md"));

    let core = read("sc/lbm-sc-core/src/types.rs");
    assert!(core.contains("ArithmeticOverflow = 7"));
    assert!(core.contains("Self::ArithmeticOverflow => \"SC-T007\""));
    let interp = read("sc/lbm-sc-runtime/src/interp.rs");
    assert!(interp.contains("a.checked_add(b).ok_or(ScTrap::ArithmeticOverflow)?"));
    assert!(interp.contains("a.checked_sub(b).ok_or(ScTrap::ArithmeticOverflow)?"));
    assert!(interp.contains("a.checked_mul(b).ok_or(ScTrap::ArithmeticOverflow)?"));
    assert!(!interp.contains("wrapping_add"));
    assert!(!interp.contains("wrapping_sub"));
    assert!(!interp.contains("wrapping_mul"));
    assert!(
        read("sc/lbm-sc-runtime/src/tests.rs")
            .contains("u64_arithmetic_overflow_traps_with_sc_t007_and_never_wraps")
    );
    assert!(
        read("tests/suite/tests/knotlang_sc_differential.rs")
            .contains("differential_u64_arithmetic_overflow_matches_checked_rust_reference")
    );
    assert!(
        read("knotlang/knot-cli/tests/cli.rs")
            .contains("stage_a_arithmetic_overflow_traps_with_sc_t007_and_exact_location")
    );
}

#[test]
fn semantic_lsp_navigation_and_import_resolution() {
    let lsp = read("scripts/knot-lsp.py");
    for needle in [
        "documentSymbolProvider",
        "definitionProvider",
        "signatureHelpProvider",
        "def parse_symbols",
        "def parse_enum_variants",
        "def word_at",
        "def active_parameter",
        "def _imported_sources",
        "def _open_doc_by_path",
        "def _materialize_overlay",
        "def _dependent_uris",
        "def _document_symbols",
        "def _definition",
        "def _signature_help",
        "def _semantic_completion",
        "def norm_path",
        "def exact_path_keys",
        "def _check_args(",
        "def _diagnostics(self, uri: str, text: str) -> dict[str, list[dict]]",
        "Open buffers are authoritative over stale disk content",
        "Never misattribute an unresolvable location",
        "MAX_IMPORTED_MODULES = 16",
        "MAX_MODULE_BYTES = 1024 * 1024",
    ] {
        assert!(lsp.contains(needle), "knot-lsp.py must contain {needle:?}");
    }
    assert!(read("docs/guide/LSP.md").contains("textDocument/documentSymbol"));
    assert!(read("docs/guide/LSP.md").contains("多模块诊断路由"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-RG-14"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-RG-15"));
    assert!(read("docs/guide/TEST-CASES.md").contains("TC-RG-16"));
    assert!(read("scripts/examples.sh").contains("unsaved-buffer overlay OK"));
}

#[test]
fn frontend_expressiveness_match_blocks_destructuring_and_stdlib_catalog() {
    let ast = read("knotlang/knot-ast/src/lib.rs");
    for needle in [
        "MatchLiteral",
        "Literal(",
        "Range {",
        "MatchArmBody",
        "pub guard:",
        "LetDestructure",
        "LetPattern",
        "Block(Vec<Stmt>, Option<Box<Expr>>, Span)",
    ] {
        assert!(ast.contains(needle), "knot-ast must contain {needle:?}");
    }
    let lexer = read("knotlang/knot-lexer/src/lib.rs");
    assert!(lexer.contains("DotDot"));
    assert!(lexer.contains("DotDotEq"));
    let sema = read("knotlang/knot-sema/src/expr.rs");
    for needle in [
        "pending_prefixes",
        "substitute_var",
        "__destructure_tmp_",
        "normalize_match",
    ] {
        assert!(sema.contains(needle), "knot-sema must contain {needle:?}");
    }

    let syntax = read("tests/suite/tests/knotlang_syntax.rs");
    for needle in [
        "enhanced_match_literal_and_range_normalize_to_handwritten_if_chain",
        "enhanced_match_guards_and_block_arms_normalize_and_evaluate",
        "enhanced_match_rejects_type_bounds_exhaustiveness_guards_and_blocks",
        "enhanced_match_under_01_preserves_adr_034_boundary",
        "block_expressions_and_destructuring_normalize_to_handwritten_statements",
        "block_expression_return_and_scope_rules_are_enforced",
        "let_destructure_rejects_type_field_arity_and_duplicate_bindings",
        "block_and_destructure_under_01_preserves_adr_034_boundary",
    ] {
        assert!(
            syntax.contains(needle),
            "syntax tests must contain {needle:?}"
        );
    }
    let differential = read("tests/suite/tests/knotlang_sc_differential.rs");
    for needle in [
        "differential_match_literal_patterns_match_rust_reference",
        "differential_match_range_patterns_match_rust_reference",
        "differential_match_guard_with_enum_binding_matches_rust_reference",
        "differential_match_block_arms_and_literal_guards_match_rust_reference",
        "differential_match_cli_evidence_matches_lbm_sc_cli",
        "differential_block_expressions_match_rust_reference",
        "differential_tuple_destructuring_matches_rust_reference",
        "differential_struct_destructuring_matches_rust_reference",
        "differential_block_and_destructure_cli_evidence_matches_lbm_sc_cli",
    ] {
        assert!(
            differential.contains(needle),
            "differential tests must contain {needle:?}"
        );
    }

    for module in ["math", "logic", "option", "result", "array", "bytes"] {
        assert!(
            read(&format!("stdlib/knotlang/{module}.knot")).contains("effect PURE;"),
            "stdlib module {module} must be pure"
        );
    }
    let bytes_mod = read("stdlib/knotlang/bytes.knot");
    assert!(bytes_mod.contains("pub fn bytes_eq"));
    assert!(bytes_mod.contains("pub fn hash_of_bytes"));
    let stdlib_tests = read("tests/suite/tests/knotlang_stdlib.rs");
    assert!(stdlib_tests.contains("extended.knot"));
    assert!(stdlib_tests.contains("assert_eq!(expected.len(), 41)"));
    assert!(read("scripts/examples.sh").contains("extended.knot"));
    assert!(read("docs/guide/EXAMPLES.md").contains("All six"));
    assert!(read("docs/guide/EXAMPLES.md").contains("12 typed-JSON inputs"));
    assert!(read("docs/guide/STDLIB.md").contains("`bytes`"));

    let guide = read("docs/guide/KNOTLANG.md");
    for needle in [
        "let_destructure_stmt",
        "range_pattern",
        "match_arm       ::= match_pattern [\"if\" expr]",
        "block expression",
    ] {
        assert!(
            guide.contains(needle),
            "KNOTLANG.md must contain {needle:?}"
        );
    }
    let cases = read("docs/guide/TEST-CASES.md");
    for needle in [
        "TC-FE-21", "TC-FE-22", "TC-FE-23", "TC-FE-24", "TC-FE-25", "TC-FE-26",
    ] {
        assert!(
            cases.contains(needle),
            "TEST-CASES.md must contain {needle:?}"
        );
    }
    assert!(cases.contains("973 tests"));
    assert!(read("docs/decisions/ADR-035-bounded-loops-proposal.md").contains("SC-T001`–`SC-T007"));
    assert!(read("docs/decisions/ADR-037-arithmetic-overflow-trap.md").contains("六类"));
    assert!(read("README.md").contains("973 tests"));
    assert!(read("docs/ROADMAP-production.md").contains("973 passing"));
    assert!(read("CHANGELOG.md").contains("110 → 114 cases"));
    assert!(differential.contains("std::env::consts::EXE_SUFFIX"));
}

#[test]
fn adr038_append_only_bitwise_and_bytes_primitives() {
    let adr = read("docs/decisions/ADR-038-stage-a-bitwise-and-bytes-primitives.md");
    assert!(adr.contains("Status: accepted"));
    assert!(adr.contains("SC-T008"));
    assert!(adr.contains("SC-T009"));

    let types = read("sc/lbm-sc-core/src/types.rs");
    for needle in [
        "MAX_BYTES_LEN: usize = 64 * 1024",
        "ShiftOverflow = 8",
        "BytesLimitExceeded = 9",
        "\"SC-T008\"",
        "\"SC-T009\"",
        "BitAndU64",
        "BitOrU64",
        "BitXorU64",
        "ShlU64",
        "ShrU64",
        "BytesLen",
        "BytesGet",
        "BytesSlice",
        "BytesConcat",
    ] {
        assert!(types.contains(needle), "types.rs must contain {needle:?}");
    }

    let module = read("sc/lbm-sc-core/src/module.rs");
    for needle in [
        "OP_BIT_AND_U64",
        "OP_BIT_OR_U64",
        "OP_BIT_XOR_U64",
        "OP_SHL_U64",
        "OP_SHR_U64",
        "OP_BYTES_LEN",
        "OP_BYTES_GET",
        "OP_BYTES_SLICE",
        "OP_BYTES_CONCAT",
    ] {
        assert!(module.contains(needle), "module.rs must contain {needle:?}");
    }

    let interp = read("sc/lbm-sc-runtime/src/interp.rs");
    assert!(interp.contains("ScTrap::ShiftOverflow"));
    assert!(interp.contains("ScTrap::BytesLimitExceeded"));
    assert!(interp.contains("MAX_BYTES_LEN"));
    assert!(read("sc/lbm-sc-verifier/src/stack.rs").contains("ScOp::BytesConcat"));

    let lexer = read("knotlang/knot-lexer/src/lib.rs");
    for needle in ["Punct::Caret", "Punct::Shl", "Punct::Shr"] {
        assert!(lexer.contains(needle), "lexer must contain {needle:?}");
    }
    let ksir = read("knotlang/knot-ksir/src/canonical.rs");
    assert!(ksir.contains("pub const BIT_OP: u32 = 20;"));
    assert!(ksir.contains("pub const BYTES_BUILTIN: u32 = 21;"));
    assert!(ksir.contains("pub const COUNT: u32 = 22;"));
    assert!(read("knotlang/knot-sema/src/expr.rs").contains("ADR_038_HINT"));
    let codegen = read("knotlang/knot-sc-lower/src/codegen.rs");
    assert!(codegen.contains("ScOp::BitAndU64"));
    assert!(codegen.contains("ScOp::BytesConcat"));

    let spec = read("docs/specification/LBM-0.2-SEMANTIC-CONTRACT-DRAFT.md");
    assert!(spec.contains("specification v0.2.2"));
    assert!(spec.contains("Append-only bitwise and `bytes` opcodes 35..43"));
    let guide = read("docs/guide/KNOTLANG.md");
    assert!(guide.contains("bit_xor_expr"));
    assert!(guide.contains("`SC-T008`"));
    assert!(guide.contains("`SC-T009`"));

    let differential = read("tests/suite/tests/knotlang_sc_differential.rs");
    for needle in [
        "differential_adr038_bitwise_and_shift_match_rust_reference",
        "differential_adr038_bytes_builtins_match_rust_reference",
        "differential_adr038_traps_match_stable_codes_and_evidence",
        "differential_adr038_cli_evidence_matches_lbm_sc_cli",
    ] {
        assert!(
            differential.contains(needle),
            "differential must contain {needle:?}"
        );
    }
    let cli = read("knotlang/knot-cli/tests/cli.rs");
    assert!(cli.contains("stage_a_adr038_shift_overflow_traps_with_sc_t008_and_exact_location"));
    assert!(cli.contains("stage_a_adr038_bytes_builtins_deferred_under_frozen_01_with_hint"));

    let cases = read("docs/guide/TEST-CASES.md");
    for needle in [
        "TC-02-18",
        "TC-02-19",
        "TC-02-20",
        "TC-CM-09",
        "TC-CM-10",
        "973 tests",
    ] {
        assert!(
            cases.contains(needle),
            "TEST-CASES.md must contain {needle:?}"
        );
    }
    assert!(read("README.md").contains("973 tests"));
    assert!(read("docs/ROADMAP-production.md").contains("973 passing"));
    assert!(read("CHANGELOG.md").contains("117 → 121 cases"));
}

#[test]
fn adr039_frontend_generic_function_monomorphization() {
    let adr = read("docs/decisions/ADR-039-frontend-generic-function-monomorphization.md");
    assert!(adr.contains("Status: accepted"));
    assert!(adr.contains("MAX_MONOMORPHIZATIONS = 64"));
    assert!(adr.contains("MAX_INSTANTIATION_DEPTH = 16"));
    assert!(adr.contains("compiler-only"));

    let ast = read("knotlang/knot-ast/src/lib.rs");
    assert!(ast.contains("pub type_params: Vec<Word>"));
    assert!(ast.contains("type_args: Option<Vec<TypeExpression>>"));

    let parser = read("knotlang/knot-parser/src/lib.rs");
    assert!(parser.contains("fn at_generic_call_args"));
    assert!(parser.contains("fn parse_generic_call"));

    let generics = read("knotlang/knot-sema/src/generics.rs");
    for needle in [
        "MAX_TYPE_PARAMS: usize = 8",
        "MAX_MONOMORPHIZATIONS: usize = 64",
        "MAX_INSTANTIATION_DEPTH: usize = 16",
        "ADR_039_HINT",
        "fn unify_type",
        "fn substitute_type",
    ] {
        assert!(
            generics.contains(needle),
            "generics.rs must contain {needle:?}"
        );
    }
    assert!(read("knotlang/knot-sema/src/lib.rs").contains("mod generics;"));
    assert!(read("knotlang/knot-sc-lower/src/codegen.rs").contains("fn rename_bound_vars"));

    let guide = read("docs/guide/KNOTLANG.md");
    assert!(guide.contains("Generic functions and frontend monomorphization (ADR-039)"));
    assert!(guide.contains("[\"<\" ident (\",\" ident)* \">\"]"));
    let cases = read("docs/guide/TEST-CASES.md");
    assert!(cases.contains("TC-FE-25"));
    assert!(cases.contains("TC-FE-26"));
    assert!(cases.contains("TC-02-20"));
    assert!(cases.contains("TC-CM-10"));
    assert!(read("docs/ROADMAP-production.md").contains("ADR-039"));
    assert!(read("README.md").contains("973 tests"));
    assert!(read("docs/ROADMAP-production.md").contains("973 passing"));
}

#[test]
fn generic_stdlib_lsp_awareness_and_nested_cfg_slot_isolation() {
    let stdlib_tests = read("tests/suite/tests/knotlang_stdlib.rs");
    assert!(stdlib_tests.contains("assert_eq!(expected.len(), 41)"));
    assert!(
        stdlib_tests.contains("stdlib_generic_api_monomorphizes_across_types_and_nested_calls")
    );
    for (file, needle) in [
        (
            "stdlib/knotlang/option.knot",
            "pub fn option_unwrap_or_any<T>",
        ),
        (
            "stdlib/knotlang/option.knot",
            "pub fn option_to_result_any<T, E>",
        ),
        (
            "stdlib/knotlang/result.knot",
            "pub fn result_to_option_any<T, E>",
        ),
        (
            "stdlib/knotlang/result.knot",
            "pub fn result_err_unwrap_or_any<T, E>",
        ),
        ("stdlib/knotlang/array.knot", "pub fn array_first_or<T>"),
        ("stdlib/knotlang/array.knot", "pub fn array_get_or_any<T>"),
    ] {
        assert!(
            read(file).contains(needle),
            "{file} must contain {needle:?}"
        );
    }

    let lsp = read("scripts/knot-lsp.py");
    for needle in [
        "bytes_len",
        "generics = f\"<{type_params.strip()}>\" if type_params else \"\"",
        "fn identity<T>(x: T) -> T",
    ] {
        assert!(lsp.contains(needle), "knot-lsp.py must contain {needle:?}");
    }
    let examples = read("scripts/examples.sh");
    assert!(examples.contains("generics_example()"));
    assert!(examples.contains("E11 generics"));
    assert!(read("examples/knotlang/09-generics/main.knot").contains("fn identity<T>"));

    let codegen = read("knotlang/knot-sc-lower/src/codegen.rs");
    assert!(codegen.contains("Evaluate arguments before reserving this call's parameter slots"));
    assert!(
        read("tests/suite/tests/knotlang_sc_differential.rs")
            .contains("differential_adr039_nested_cfg_calls_reserve_disjoint_local_slots")
    );

    let cases = read("docs/guide/TEST-CASES.md");
    for needle in ["TC-FE-27", "TC-CM-11", "TC-RG-17", "973 tests"] {
        assert!(
            cases.contains(needle),
            "TEST-CASES.md must contain {needle:?}"
        );
    }
    assert!(read("CHANGELOG.md").contains("121 → 124 cases"));
    assert!(read("README.md").contains("973 tests"));
    assert!(read("docs/ROADMAP-production.md").contains("973 passing"));
}
