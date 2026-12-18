//! P1-4: verified-module cache and benchmark baseline governance.

mod common;

use std::path::PathBuf;

use common::*;
use lbm_core::EffectSet;
use lbm_verifier::{DEFAULT_CACHE_CAPACITY, VerificationCache, VerifyPolicy, verify};

fn bench_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests/suite has a parent")
        .join("..")
        .join("bench")
}

#[test]
fn verification_cache_hits_by_module_and_policy_and_never_caches_rejections() {
    let arithmetic = canonical(&example_module("arithmetic"));
    let branch = canonical(&example_module("branch"));
    let policy = VerifyPolicy::default();

    let mut cache = VerificationCache::new(2);
    assert_eq!(cache.capacity(), 2);
    assert!(cache.is_empty());

    let (first, hit) = cache.verify(&arithmetic, &policy).expect("verifies");
    assert!(!hit);
    assert_eq!(cache.misses(), 1);
    assert_eq!(cache.hits(), 0);

    let (second, hit) = cache.verify(&arithmetic, &policy).expect("verifies");
    assert!(hit);
    assert_eq!(cache.hits(), 1);
    // A cached token is equivalent to a fresh one: same binding, same bytes,
    // same accepted report.
    assert_eq!(first, second);
    assert_eq!(second.module_hash(), arithmetic.module_hash());
    assert_eq!(second.policy_hash(), policy.hash());
    assert!(second.report().accepted());
    let fresh = verify(&arithmetic, &policy).expect("fresh verify");
    assert_eq!(second, fresh);

    // A different policy is a different cache key (and a fresh decision).
    let tighter = VerifyPolicy {
        allowed_effects: EffectSet::PURE,
        allowed_capabilities: Vec::new(),
        max_fuel: 10,
        max_memory: 1 << 20,
    };
    let (_result, hit) = match cache.verify(&arithmetic, &tighter) {
        Ok(pair) => pair,
        Err(_) => (first.clone(), false),
    };
    assert!(!hit, "rejected or differently-keyed module must miss");

    // Rejections are never cached: the emit module fails under deny-all.
    let emit = canonical(&example_module("emit"));
    let before_entries = cache.len();
    assert!(cache.verify(&emit, &policy).is_err());
    assert!(cache.verify(&emit, &policy).is_err());
    assert_eq!(cache.len(), before_entries);
    assert!(!cache.is_empty());

    // Capacity eviction: inserting a second module fills the cache; a third
    // distinct key evicts the oldest entry (FIFO).
    let mut small = VerificationCache::new(2);
    small.verify(&arithmetic, &policy).unwrap();
    small.verify(&branch, &policy).unwrap();
    assert_eq!(small.len(), 2);
    let other_policy = VerifyPolicy {
        allowed_effects: EffectSet::ALL,
        allowed_capabilities: Vec::new(),
        max_fuel: 1_000_000,
        max_memory: 1 << 20,
    };
    small.verify(&arithmetic, &other_policy).unwrap();
    assert_eq!(small.len(), 2);
    // arithmetic/default was evicted, so it misses again.
    let (_verified, hit) = small.verify(&arithmetic, &policy).unwrap();
    assert!(!hit);

    small.clear();
    assert!(small.is_empty());
    assert_eq!(small.capacity(), 2);
    assert_eq!(
        VerificationCache::default().capacity(),
        DEFAULT_CACHE_CAPACITY
    );
    // A zero capacity is clamped to one entry rather than failing.
    assert_eq!(VerificationCache::new(0).capacity(), 1);
}

#[test]
fn committed_benchmark_baseline_matches_the_benchmarked_paths() {
    let path = bench_dir().join("baseline.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    let document: serde_json::Value = serde_json::from_str(&text).expect("baseline is JSON");
    assert_eq!(document["schema"], "lbm-bench/1");
    let results = document["results"].as_object().expect("results object");
    let expected = [
        "parse_arithmetic",
        "canonicalize_arithmetic",
        "verify_arithmetic",
        "verify_branch",
        "execute_branch",
        "runtime_run_branch",
        "prove_interval_arithmetic",
        "prove_bounded_branch",
        "capsule_accept_arithmetic",
        "capsule_encode",
        "registry_register",
        "registry_instantiate",
    ];
    for metric in expected {
        let value = results
            .get(metric)
            .unwrap_or_else(|| panic!("baseline misses {metric}"));
        assert!(
            value.as_u64().is_some_and(|ns| ns > 0),
            "baseline {metric} must be a positive integer"
        );
    }
    assert_eq!(results.len(), expected.len(), "unexpected baseline entries");
}
