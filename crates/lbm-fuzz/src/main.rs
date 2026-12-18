//! `lbm-fuzz` command-line campaign runner.
//!
//! ```text
//! cargo run -p lbm-fuzz -- [--seed N|0xHEX] [--iterations N] [--write-corpus <dir>]
//! ```
//!
//! On failure the offending input is written to `fuzz-artifacts/` together
//! with the exact seed and iteration needed to reproduce it.
//! `--write-corpus <dir>` (re)generates the committed cargo-fuzz seed corpora
//! (`fuzz/corpus/<target>/seed-NN.bin`) from the built-in seed corpus.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use lbm_fuzz::{DEFAULT_ITERATIONS, DEFAULT_SEED, FuzzConfig, run_fuzz};

fn parse_u64(text: &str) -> Option<u64> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|value| parse_u64(&value))
}

fn usage() {
    println!(
        "usage: lbm-fuzz [--seed N|0xHEX] [--iterations N] [--write-corpus <dir>]\n\
         environment fallbacks: LBM_FUZZ_SEED, LBM_FUZZ_ITERATIONS"
    );
}

fn main() -> ExitCode {
    let mut config = FuzzConfig {
        base_seed: env_u64("LBM_FUZZ_SEED").unwrap_or(DEFAULT_SEED),
        iterations: env_u64("LBM_FUZZ_ITERATIONS").unwrap_or(DEFAULT_ITERATIONS),
    };

    let mut write_corpus: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--seed" => {
                let Some(value) = args.next().and_then(|text| parse_u64(&text)) else {
                    eprintln!("--seed needs an unsigned integer (decimal or 0x-prefixed hex)");
                    return ExitCode::from(2);
                };
                config.base_seed = value;
            }
            "--iterations" => {
                let Some(value) = args.next().and_then(|text| parse_u64(&text)) else {
                    eprintln!("--iterations needs an unsigned integer");
                    return ExitCode::from(2);
                };
                config.iterations = value;
            }
            "--write-corpus" => {
                let Some(value) = args.next() else {
                    eprintln!("--write-corpus needs a directory");
                    return ExitCode::from(2);
                };
                write_corpus = Some(value);
            }
            "--help" | "-h" => {
                usage();
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("unknown argument: {other}");
                usage();
                return ExitCode::from(2);
            }
        }
    }

    if let Some(dir) = write_corpus {
        return write_corpus_files(std::path::Path::new(&dir));
    }

    println!(
        "lbm-fuzz: seed=0x{:016x} iterations={}",
        config.base_seed, config.iterations
    );
    match run_fuzz(&config) {
        Ok(stats) => {
            println!(
                "PASS parsed={} canonicalized={} verified={} executed={} capsule_decoded={} registry_decoded={}",
                stats.parsed,
                stats.canonicalized,
                stats.verified,
                stats.executed,
                stats.capsule_decoded,
                stats.registry_decoded
            );
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("FUZZ FAILURE: {failure}");
            let file_name = format!(
                "crash-seed-{:016x}-iter-{}.bin",
                failure.base_seed, failure.iteration
            );
            let path = std::path::Path::new("fuzz-artifacts").join(&file_name);
            match std::fs::create_dir_all("fuzz-artifacts")
                .and_then(|_| std::fs::write(&path, &failure.input))
            {
                Ok(()) => eprintln!("input saved to {}", path.display()),
                Err(error) => eprintln!("could not save input artifact: {error}"),
            }
            eprintln!(
                "reproduce: cargo run -p lbm-fuzz -- --seed 0x{:016x} --iterations {}",
                failure.base_seed,
                failure.iteration + 1
            );
            ExitCode::FAILURE
        }
    }
}

/// Write the deterministic seed corpus as one file per input into
/// `<dir>/<target>/seed-NN.bin` for every cargo-fuzz target.
fn write_corpus_files(root: &std::path::Path) -> ExitCode {
    use std::collections::BTreeMap;
    let mut counts: BTreeMap<&str, usize> = lbm_fuzz::FUZZ_TARGETS
        .iter()
        .map(|target| (*target, 0usize))
        .collect();
    for (target, bytes) in lbm_fuzz::corpus_seeds() {
        let dir = root.join(target);
        if let Err(error) = std::fs::create_dir_all(&dir) {
            eprintln!("cannot create {}: {error}", dir.display());
            return ExitCode::FAILURE;
        }
        let index = counts.entry(target).or_insert(0);
        let path = dir.join(format!("seed-{index:02}.bin"));
        if let Err(error) = std::fs::write(&path, &bytes) {
            eprintln!("cannot write {}: {error}", path.display());
            return ExitCode::FAILURE;
        }
        *index += 1;
    }
    let summary: Vec<String> = counts
        .iter()
        .map(|(target, count)| format!("{target}={count}"))
        .collect();
    println!(
        "corpus written to {}: {}",
        root.display(),
        summary.join(" ")
    );
    ExitCode::SUCCESS
}
