//! Campaign-level tests: deterministic reruns, input reproduction and
//! minimum coverage of the parser/verifier/runtime boundary.

use lbm_fuzz::{FuzzConfig, input_for, run_fuzz, seed_corpus};

#[test]
fn seed_corpus_contains_examples_and_container_images() {
    let corpus = seed_corpus();
    // Five built-in examples + two capsules + two registry images (empty and
    // populated) + empty capsule.
    assert!(corpus.len() >= 8, "corpus has {} seeds", corpus.len());
    assert!(corpus.iter().all(|seed| !seed.is_empty()));
    // The corpus builder is deterministic.
    assert_eq!(corpus, seed_corpus());
}

#[test]
fn reproduction_input_is_deterministic_and_seed_sensitive() {
    let first = input_for(0xABCD_EF01, 42);
    assert_eq!(first, input_for(0xABCD_EF01, 42));
    // Different iterations and different base seeds derive different streams.
    let different_iteration = input_for(0xABCD_EF01, 43);
    let different_seed = input_for(0xABCD_EF02, 42);
    assert!(
        first != different_iteration || first != different_seed,
        "generator must depend on seed and iteration"
    );
    // Somewhere in the first iterations an unmutated valid seed is emitted,
    // which keeps the campaign exercising the deep path.
    let corpus = seed_corpus();
    let hits = (0..512u64)
        .filter(|iteration| corpus.contains(&input_for(0xABCD_EF01, *iteration)))
        .count();
    assert!(
        hits > 0,
        "no valid seed reached the corpus during 512 inputs"
    );
}

#[test]
fn fixed_campaign_is_deterministic_and_clean() {
    let config = FuzzConfig {
        base_seed: 0x1234_5678_9ABC_DEF0,
        iterations: 3_000,
    };
    let first = run_fuzz(&config).expect("campaign must not find a failure");
    let second = run_fuzz(&config).expect("campaign must be reproducible");
    assert_eq!(first, second);
    assert_eq!(first.iterations, 3_000);
    // The generator must reach every stage of the module boundary.
    assert!(first.parsed > 0, "no input parsed: {first:?}");
    assert!(first.canonicalized > 0, "no input canonicalized: {first:?}");
    assert!(first.verified > 0, "no input verified: {first:?}");
    assert!(first.executed > 0, "no input executed: {first:?}");
}

#[test]
fn other_seeds_and_small_budgets_are_clean() {
    for base_seed in [0u64, 1, 0xDEAD_BEEF_CAFE_F00D, u64::MAX] {
        let stats = run_fuzz(&FuzzConfig {
            base_seed,
            iterations: 400,
        })
        .unwrap_or_else(|failure| panic!("seed {base_seed:#x}: {failure}"));
        assert_eq!(stats.iterations, 400);
    }
    let zero = run_fuzz(&FuzzConfig {
        base_seed: 7,
        iterations: 0,
    })
    .expect("zero iterations are allowed");
    assert_eq!(zero.iterations, 0);
}

fn corpus_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus")
}

#[test]
fn committed_cargo_fuzz_corpora_exist_and_replay_cleanly() {
    for target in lbm_fuzz::FUZZ_TARGETS {
        let dir = corpus_root().join(target);
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("missing corpus dir {}: {error}", dir.display()))
            .map(|entry| entry.expect("read dir entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "bin"))
            .collect();
        files.sort();
        assert!(
            !files.is_empty(),
            "target {target} has no committed seed files"
        );
        for file in files {
            let bytes = std::fs::read(&file).expect("read seed file");
            lbm_fuzz::fuzz_for_target(target, &bytes);
        }
    }
}

#[test]
fn committed_corpora_match_the_generated_seed_set() {
    use std::collections::BTreeMap;
    let mut expected: BTreeMap<&str, Vec<Vec<u8>>> = BTreeMap::new();
    for target in lbm_fuzz::FUZZ_TARGETS {
        expected.insert(target, Vec::new());
    }
    for (target, bytes) in lbm_fuzz::corpus_seeds() {
        expected.entry(target).or_default().push(bytes);
    }
    for (target, seeds) in expected {
        let dir = corpus_root().join(target);
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap_or_else(|error| panic!("missing corpus dir {}: {error}", dir.display()))
            .map(|entry| entry.expect("read dir entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "bin"))
            // Stage 4 flywheel seeds are owned and digest-checked by
            // `lbm-flywheel`; they are not produced by `--write-corpus`.
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_none_or(|name| !name.starts_with("seed-flywheel-"))
            })
            .collect();
        files.sort();
        assert_eq!(
            files.len(),
            seeds.len(),
            "target {target} has a different number of committed base seeds than `--write-corpus` produces"
        );
        for (index, (file, seed)) in files.iter().zip(seeds.iter()).enumerate() {
            assert_eq!(
                &std::fs::read(file).expect("read seed"),
                seed,
                "target {target} seed-{index:02} is stale; rerun `lbm-fuzz --write-corpus fuzz/corpus`"
            );
        }
    }
}
