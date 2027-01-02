//! Standard library catalog and deterministic formatter acceptance.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use knot_compiler::{
    CompilerConfig, ModuleLimits, compile_loaded, load_modules_with_sources, sc_policy_from,
};
use knot_lowering::TargetVersion;
use lbm_sc_verifier::verify as sc_verify;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("tests")
        .parent()
        .expect("repo")
        .to_path_buf()
}

fn temp_entry(source: &str) -> PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("knot-stdlib-test-{}-{id}", std::process::id()));
    fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("main.knot");
    fs::write(&path, source).expect("write entry");
    path
}

#[test]
fn stdlib_catalog_and_example_are_canonically_formatted() {
    let repo = root();
    let mut files: Vec<PathBuf> = fs::read_dir(repo.join("stdlib/knotlang"))
        .expect("stdlib dir")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "knot"))
        .collect();
    files.push(repo.join("examples/knotlang/08-stdlib/main.knot"));
    assert_eq!(
        files.len(),
        6,
        "expected five catalog modules plus the example"
    );
    for path in files {
        let source = fs::read_to_string(&path).expect("read knot source");
        assert!(
            knot_fmt::is_formatted(&source).expect("lexically valid"),
            "not canonically formatted: {}",
            path.display()
        );
        let once = knot_fmt::format_source(&source).expect("format");
        assert_eq!(once, source);
        assert_eq!(knot_fmt::format_source(&once).expect("idempotent"), once);
    }
}

#[test]
fn stdlib_stage_a_links_all_five_modules_deterministically() {
    let repo = root();
    let example = repo.join("examples/knotlang/08-stdlib/main.knot");
    let stdlib = repo.join("stdlib/knotlang");
    let config = CompilerConfig {
        target: TargetVersion::Lbm02Sc,
        ..CompilerConfig::default()
    };

    let compile_once = || {
        let mut loaded = load_modules_with_sources(
            example.to_str().expect("path"),
            &[stdlib.to_str().expect("stdlib path").to_string()],
            &ModuleLimits::default(),
        )
        .expect("stdlib modules load");
        loaded.require_pub = true;
        compile_loaded(&loaded, &config).expect("stdlib Stage A compiles")
    };

    let first = compile_once();
    let second = compile_once();
    assert_eq!(first.source_hash, second.source_hash);
    assert_eq!(first.ksir_hash, second.ksir_hash);
    assert_eq!(first.binary_hash, second.binary_hash);
    assert!(first.binary.starts_with(b"LBM02SC\0"));
    assert!(first.sc_module.is_some());
    let accepted = sc_verify(&first.binary, &sc_policy_from(&config.policy))
        .expect("independent 0.2 verifier");
    assert!(accepted.report().accepted);
    assert!(accepted.report().failures.is_empty());
}

#[test]
fn stdlib_scalar_modules_compile_under_frozen_01() {
    let repo = root();
    let stdlib = repo.join("stdlib/knotlang");
    let entry = temp_entry(
        r#"module "stdlib.01.probe";
import "math";
import "logic";
effect PURE;
material Counter { property value: u64; state Ready; effect PURE; }
symbol CountView { representation Scalar; source Counter; }
meaning Compute { intent "stdlib probe"; scope Counter; priority 1; authority Declared; evidence PURE; condition "state = Ready"; }
harmony material_symbol Counter -> CountView { mapping "scalar projection"; }
harmony symbol_meaning CountView -> Compute { condition "declared intent"; }
harmony material_meaning Counter -> Compute { condition "state = Ready"; }
fn main(x: u64) -> u64 {
    return clamp(min(x, 10), 0, 5) + abs_diff(x, 3)
        + select(both(true, negate(false)), 1, 2)
        + select(either(false, true), 1, 0);
}
"#,
    );
    let config = CompilerConfig::default();
    let mut loaded = load_modules_with_sources(
        entry.to_str().expect("path"),
        &[stdlib.to_str().expect("stdlib path").to_string()],
        &ModuleLimits::default(),
    )
    .expect("loads");
    loaded.require_pub = true;
    let artifact = compile_loaded(&loaded, &config).expect("0.1 compiles");
    assert!(artifact.binary.starts_with(b"LBM0"));
    let parsed = lbm_parser::parse_module(&artifact.binary, &lbm_parser::ParserConfig::default())
        .expect("parse");
    let canonical = lbm_canonical::from_parsed(&parsed, lbm_canonical::CodecLimits::default())
        .expect("canonical");
    lbm_verifier::verify(&canonical, &config.policy).expect("frozen 0.1 verifier");
    let _ = fs::remove_dir_all(entry.parent().expect("dir"));
}
