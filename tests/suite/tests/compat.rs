//! P2-6 forward-compatibility tooling: framing analysis, negotiation and
//! migration checks over committed fixtures and synthetic future modules.

use std::fs;
use std::path::PathBuf;

use lbm_compat::{
    REPORT_SCHEMA, UnknownPolicy, inspect_framing, inspect_module, run_full_campaign,
    synthetic_clean_module, synthetic_unknown_critical, synthetic_unknown_optional,
    synthetic_unknown_section,
};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

#[test]
fn full_campaign_matches_committed_report_and_expectations() {
    let root = repo_root();
    let (fresh, expectations) = run_full_campaign(&root).expect("campaign runs");
    assert_eq!(fresh.schema, REPORT_SCHEMA);
    assert_eq!(fresh.compatible, 6);
    assert_eq!(fresh.skippable, 2);
    assert_eq!(fresh.incompatible, 1);
    assert_eq!(fresh.inspections.len(), expectations.len());
    for (expectation, inspection) in expectations.iter().zip(fresh.inspections.iter()) {
        assert_eq!(inspection.source, expectation.source);
        assert_eq!(inspection.negotiation.as_str(), expectation.expected);
        assert_eq!(inspection.migratable, expectation.migratable);
    }
    let committed: lbm_compat::Report = serde_json::from_str(
        &fs::read_to_string(root.join("tests/compat/report.json")).expect("read report"),
    )
    .expect("parse report");
    assert_eq!(committed, fresh);
}

#[test]
fn critical_unknown_is_fail_closed_even_under_skip_optional() {
    let critical = inspect_module(
        "critical",
        &synthetic_unknown_critical(),
        UnknownPolicy::SkipOptional,
    )
    .expect("inspects");
    assert!(!critical.migratable);
    assert!(
        critical
            .migration
            .iter()
            .any(|note| note.code == "unknown_tlv" && note.blocking)
    );
}

#[test]
fn strict_policy_rejects_optional_unknown_but_accepts_clean() {
    let clean = inspect_module("clean", &synthetic_clean_module(), UnknownPolicy::Reject)
        .expect("inspects");
    assert!(clean.migratable);
    assert!(clean.migration.is_empty());
    let optional = inspect_module(
        "optional",
        &synthetic_unknown_optional(),
        UnknownPolicy::Reject,
    )
    .expect("inspects");
    assert_eq!(optional.negotiation.as_str(), "incompatible");
    assert!(!optional.migratable);
}

#[test]
fn skippable_unknown_section_is_migratable() {
    let section = inspect_module(
        "section",
        &synthetic_unknown_section(),
        UnknownPolicy::SkipOptional,
    )
    .expect("inspects");
    assert_eq!(section.negotiation.as_str(), "skippable");
    assert!(section.migratable);
    assert!(
        section
            .migration
            .iter()
            .any(|n| n.code == "unknown_section")
    );
}

#[test]
fn framing_validation_rejects_corruption() {
    let mut bytes = synthetic_clean_module();
    bytes[0..4].copy_from_slice(b"NOPE");
    assert!(inspect_framing(&bytes).is_err());
    let mut bytes = synthetic_clean_module();
    // Corrupt a section hash byte in the table (offset 64 + 24).
    bytes[64 + 24] ^= 0xFF;
    assert!(inspect_framing(&bytes).is_err());
}
