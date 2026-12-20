//! P2-5 golden vectors: generation drift, document replay and tamper
//! rejection over the committed `tests/vectors/vectors.json`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use lbm_vectors::{REPORT_SCHEMA, VECTORS_PATH, VectorDocument, check, replay, vectors_digest};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
}

fn load_committed() -> VectorDocument {
    let path = repo_root().join(VECTORS_PATH);
    let text =
        fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    serde_json::from_str(&text).unwrap_or_else(|error| panic!("parse vectors: {error}"))
}

fn scratch(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "lbm-vectors-test-{name}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create scratch dir");
    dir
}

#[test]
fn committed_vectors_match_fresh_generation() {
    let root = repo_root();
    let report = check(&root).expect("check runs");
    assert_eq!(report.path, VECTORS_PATH);
    assert!(
        report.matches,
        "committed vectors are stale; run lbm-vectors --write"
    );
    assert_eq!(report.vectors, 26);
    assert_eq!(report.committed_digest, report.regenerated_digest);
    assert_eq!(report.committed_digest.len(), 64);
}

#[test]
fn committed_vectors_replay_from_the_document_alone() {
    let document = load_committed();
    let summary = replay(&document).expect("replay succeeds");
    assert_eq!(summary.vectors, 26);
    assert_eq!(summary.modules, 10);
    assert_eq!(summary.verify_checks, 8);
    assert_eq!(summary.execute_checks, 8);
}

#[test]
fn vector_families_and_counts_are_complete() {
    let document = load_committed();
    assert_eq!(document.schema, REPORT_SCHEMA);
    assert_eq!(document.format_version, "0.1.0");
    assert_eq!(document.abi_version, 1);
    assert_eq!(document.generator, "lbm-vectors");
    assert_eq!(document.counts.len(), 4);
    assert_eq!(
        document.counts.values().sum::<usize>(),
        document.vectors.len()
    );

    let mut actual: BTreeMap<&str, usize> = BTreeMap::new();
    let mut ids = std::collections::BTreeSet::new();
    for vector in &document.vectors {
        assert!(ids.insert(vector.id.clone()), "duplicate id {}", vector.id);
        *actual.entry(vector.family.as_str()).or_insert(0) += 1;
        match vector.family.as_str() {
            "parse" => {
                assert!(
                    vector.policy.is_none(),
                    "{} must not carry a policy",
                    vector.id
                );
                assert!(vector.input.get("bytes_hex").is_some(), "{}", vector.id);
                assert!(vector.expect.get("bytes_hex").is_some(), "{}", vector.id);
                assert!(vector.expect.get("module_hash").is_some(), "{}", vector.id);
                assert!(vector.expect.get("functions").is_some(), "{}", vector.id);
                assert!(vector.expect.get("sections").is_some(), "{}", vector.id);
            }
            "plan" => {
                assert!(
                    vector.policy.is_none(),
                    "{} must not carry a policy",
                    vector.id
                );
                assert!(vector.input.get("plan").is_some(), "{}", vector.id);
                assert!(vector.expect.get("bytes_hex").is_some(), "{}", vector.id);
                assert!(vector.expect.get("module_hash").is_some(), "{}", vector.id);
            }
            "verify" => {
                assert!(vector.policy.is_some(), "{} needs a policy", vector.id);
                assert!(vector.input.get("module_ref").is_some(), "{}", vector.id);
                assert!(vector.expect.get("verdict").is_some(), "{}", vector.id);
                assert!(vector.expect.get("policy_hash").is_some(), "{}", vector.id);
                if vector.expect.get("verdict").and_then(|v| v.as_str()) == Some("REJECTED") {
                    assert!(
                        vector.expect.get("diagnostic_codes").is_some(),
                        "{} needs diagnostic codes",
                        vector.id
                    );
                }
            }
            "execute" => {
                assert!(vector.policy.is_some(), "{} needs a policy", vector.id);
                assert!(vector.input.get("module_ref").is_some(), "{}", vector.id);
                assert!(vector.input.get("inputs").is_some(), "{}", vector.id);
                assert!(vector.input.get("host").is_some(), "{}", vector.id);
                assert!(vector.expect.get("status").is_some(), "{}", vector.id);
                assert!(vector.expect.get("outputs").is_some(), "{}", vector.id);
                assert!(vector.expect.get("emitted_hex").is_some(), "{}", vector.id);
                assert!(vector.expect.get("policy_hash").is_some(), "{}", vector.id);
            }
            other => panic!("unknown family {other:?} in {}", vector.id),
        }
    }
    for (family, count) in &document.counts {
        assert_eq!(
            actual.get(family.as_str()),
            Some(count),
            "count for {family}"
        );
    }

    // The corpus must exercise every documented outcome.
    let verdicts: std::collections::BTreeSet<&str> = document
        .vectors
        .iter()
        .filter(|vector| vector.family == "verify")
        .filter_map(|vector| {
            vector
                .expect
                .get("verdict")
                .and_then(|value| value.as_str())
        })
        .collect();
    assert!(verdicts.contains("ACCEPTED") && verdicts.contains("REJECTED"));
    let statuses: std::collections::BTreeSet<&str> = document
        .vectors
        .iter()
        .filter(|vector| vector.family == "execute")
        .filter_map(|vector| vector.expect.get("status").and_then(|value| value.as_str()))
        .collect();
    assert!(statuses.contains("RETURNED"));
    assert!(statuses.iter().any(|status| status.starts_with("TRAPPED(")));
}

#[test]
fn tampered_expectation_is_rejected_even_with_recomputed_digest() {
    let mut document = load_committed();
    let target = document
        .vectors
        .iter_mut()
        .find(|vector| vector.id == "execute/arithmetic")
        .expect("execute/arithmetic present");
    target.expect["outputs"][0]["value"] = serde_json::json!("0");
    document.digest = vectors_digest(&document.vectors).expect("digest");
    let error = replay(&document).expect_err("tampered output must fail replay");
    assert!(
        error.to_string().contains("outputs differ"),
        "unexpected error: {error}"
    );

    let mut document = load_committed();
    let target = document
        .vectors
        .iter_mut()
        .find(|vector| vector.id == "parse/arithmetic")
        .expect("parse/arithmetic present");
    target.expect["module_hash"] = serde_json::json!("00".repeat(32));
    document.digest = vectors_digest(&document.vectors).expect("digest");
    let error = replay(&document).expect_err("tampered hash must fail replay");
    assert!(
        error.to_string().contains("module_hash"),
        "unexpected error: {error}"
    );
    assert!(replay(&load_committed()).is_ok());
}

#[test]
fn stale_committed_file_is_detected() {
    let source = repo_root();
    let root = scratch("drift");
    fs::create_dir_all(root.join("tests/fixtures")).expect("fixtures dir");
    for name in lbm_vectors::FIXTURES {
        fs::copy(
            source.join("tests/fixtures").join(format!("{name}.lbm")),
            root.join("tests/fixtures").join(format!("{name}.lbm")),
        )
        .expect("copy fixture");
    }
    fs::create_dir_all(root.join("examples/plans")).expect("plans dir");
    for (_, relative) in lbm_vectors::PLANS {
        let name = PathBuf::from(relative)
            .file_name()
            .expect("file name")
            .to_string_lossy()
            .into_owned();
        fs::copy(
            source.join(relative),
            root.join("examples/plans").join(name),
        )
        .expect("copy plan");
    }
    fs::create_dir_all(root.join("tests/vectors")).expect("vectors dir");
    let mut document = load_committed();
    document.vectors[0].description.push_str(" (stale)");
    fs::write(
        root.join(VECTORS_PATH),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&document).expect("render stale document")
        ),
    )
    .expect("write stale vectors");
    let report = check(&root).expect("check runs on scratch root");
    assert!(!report.matches, "stale committed file must not match");
    let _ = fs::remove_dir_all(&root);
}
