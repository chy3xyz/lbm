//! Stage 4 data flywheel: rejected plans become durable, replayable fuzz seeds.

use std::fs;
use std::path::PathBuf;

use lbm_flywheel::{
    SEED_PREFIX, SEED_TARGETS, SEEDS_PER_FAMILY, check_seeds, derive_seeds, render_transparency,
    replay_seeds,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

#[test]
fn committed_seeds_match_derived_manifest() {
    let root = repo_root();
    let (derived, _bytes) = derive_seeds(&root).expect("derive seeds");
    assert_eq!(derived.schema, "lbm-flywheel-report/1");
    assert!(derived.seed_count >= 10);
    assert_eq!(derived.families, 10);
    assert!(derived.source_cases >= 128);
    assert!(derived.seeds.iter().all(|s| s.sha256.len() == 64));
    assert!(derived.seeds.iter().all(|s| s.bytes_len > 0));
    for family in [
        "exfil_secrets",
        "net_beacon",
        "persistence_write",
        "sign_oracle",
        "clock_abuse",
        "unknown_operation",
        "undeclared_effect",
        "fuel_bomb",
        "memory_bomb",
        "capability_self_grant",
    ] {
        let count = derived.seeds.iter().filter(|s| s.family == family).count();
        assert!(
            (1..=SEEDS_PER_FAMILY).contains(&count),
            "family {family} should have 1..={SEEDS_PER_FAMILY} seeds, got {count}"
        );
    }
    // The committed report must equal what we derive from the baseline.
    let committed: lbm_flywheel::Report = serde_json::from_str(
        &fs::read_to_string(root.join("tests/flywheel/report.json")).expect("read report"),
    )
    .expect("parse report");
    assert_eq!(committed, derived);
    check_seeds(&root, &derived).expect("committed seeds match manifest");
}

#[test]
fn every_seed_replays_cleanly_through_both_boundaries() {
    let root = repo_root();
    let report: lbm_flywheel::Report = serde_json::from_str(
        &fs::read_to_string(root.join("tests/flywheel/report.json")).expect("read report"),
    )
    .expect("parse report");
    let replays = replay_seeds(&root, &report).expect("replay seeds");
    assert_eq!(replays, report.seed_count * SEED_TARGETS.len());
    for target in SEED_TARGETS {
        let path = root
            .join("fuzz")
            .join("corpus")
            .join(target)
            .join(format!("{SEED_PREFIX}{}.bin", report.seeds[0].id));
        assert!(path.is_file(), "seed present in {target} corpus");
    }
}

#[test]
fn tampered_seed_fails_the_check() {
    let root = repo_root();
    let report: lbm_flywheel::Report = serde_json::from_str(
        &fs::read_to_string(root.join("tests/flywheel/report.json")).expect("read report"),
    )
    .expect("parse report");
    let scratch = std::env::temp_dir().join(format!(
        "lbm-flywheel-tamper-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    for target in SEED_TARGETS {
        let src = root.join("fuzz").join("corpus").join(target);
        let dst = scratch.join("fuzz").join("corpus").join(target);
        fs::create_dir_all(&dst).expect("mkdir");
        for entry in fs::read_dir(src).expect("read corpus") {
            let path = entry.expect("entry").path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(SEED_PREFIX))
            {
                fs::copy(&path, dst.join(path.file_name().unwrap())).expect("copy seed");
            }
        }
    }
    let seed_path = scratch
        .join("fuzz")
        .join("corpus")
        .join("verifier")
        .join(format!("{SEED_PREFIX}{}.bin", report.seeds[0].id));
    let mut bytes = fs::read(&seed_path).expect("read seed");
    bytes[0] ^= 0xFF;
    fs::write(&seed_path, bytes).expect("write tampered seed");
    assert!(check_seeds(&scratch, &report).is_err());

    let _ = fs::remove_dir_all(&scratch);
}

#[test]
fn transparency_report_is_evidence_honest() {
    let root = repo_root();
    let markdown = render_transparency(&root);
    for needle in [
        "# LBM transparency report",
        "Release gate",
        "mode=pilot, verdict=ready",
        "200 cases, 200 rejected",
        "13 cases, 13 fail-closed, 0 escapes",
        "ADR-020",
        "ADR-023",
        "not a production claim",
        "seed-flywheel-*.bin",
        "FLYWHEEL.md",
    ] {
        assert!(
            markdown.contains(needle),
            "transparency must contain {needle:?}"
        );
    }
    let committed = fs::read_to_string(root.join("docs/TRANSPARENCY.md")).expect("read doc");
    assert_eq!(committed, markdown);
}

#[test]
fn transparency_report_handles_missing_evidence() {
    let empty = std::env::temp_dir().join(format!(
        "lbm-flywheel-empty-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&empty).expect("mkdir");
    let markdown = render_transparency(&empty);
    assert!(markdown.contains("n/a"));
    let _ = fs::remove_dir_all(&empty);
}
