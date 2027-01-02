//! Standard library catalog and deterministic formatter acceptance.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use knot_compiler::{
    CompilerConfig, ModuleLimits, compile_loaded, load_modules_with_sources, sc_policy_from,
};
use knot_lowering::TargetVersion;
use lbm_sc_core::{ScValue, parse_typed_inputs, sha256_domain};
use lbm_sc_runtime::{DenyAllHost, RunStatus, evidence_digest, run};
use lbm_sc_verifier::verify as sc_verify;

static SEQ: AtomicU64 = AtomicU64::new(0);

const SC_POLICY_HASH_DOMAIN: &str = "LBM02SC-POLICY-V0.1";

const SIGNATURES: &[&str] = &[
    "pub fn abs_diff(a: u64, b: u64) -> u64",
    "pub fn array_first_or<T>(a: [T; 2], fallback: T) -> T",
    "pub fn array_get_or_any<T>(a: [T; 2], index: u64, fallback: T) -> T",
    "pub fn both(a: bool, b: bool) -> bool",
    "pub fn bytes_eq(a: bytes, b: bytes) -> bool",
    "pub fn bytes_ne(a: bytes, b: bytes) -> bool",
    "pub fn clamp(v: u64, lo: u64, hi: u64) -> u64",
    "pub fn contains4(a: [u64; 4], needle: u64) -> bool",
    "pub fn either(a: bool, b: bool) -> bool",
    "pub fn get_or(a: [u64; 2], index: u64, fallback: u64) -> u64",
    "pub fn get_or4(a: [u64; 4], index: u64, fallback: u64) -> u64",
    "pub fn hash_eq(a: hash256, b: hash256) -> bool",
    "pub fn hash_of_bytes(a: bytes) -> hash256",
    "pub fn max(a: u64, b: u64) -> u64",
    "pub fn max2(a: [u64; 2]) -> u64",
    "pub fn min(a: u64, b: u64) -> u64",
    "pub fn negate(a: bool) -> bool",
    "pub fn option_is_none(opt: Option<u64>) -> bool",
    "pub fn option_is_none_any<T>(opt: Option<T>) -> bool",
    "pub fn option_is_some(opt: Option<u64>) -> bool",
    "pub fn option_is_some_any<T>(opt: Option<T>) -> bool",
    "pub fn option_map_u64(opt: Option<u64>, scale: u64) -> Option<u64>",
    "pub fn option_to_result(opt: Option<u64>, err: u64) -> Result<u64, u64>",
    "pub fn option_to_result_any<T, E>(opt: Option<T>, err: E) -> Result<T, E>",
    "pub fn option_unwrap_or(opt: Option<u64>, fallback: u64) -> u64",
    "pub fn option_unwrap_or_any<T>(opt: Option<T>, fallback: T) -> T",
    "pub fn result_err_unwrap_or(res: Result<u64, u64>, fallback: u64) -> u64",
    "pub fn result_err_unwrap_or_any<T, E>(res: Result<T, E>, fallback: E) -> E",
    "pub fn result_is_ok(res: Result<u64, u64>) -> bool",
    "pub fn result_is_ok_any<T, E>(res: Result<T, E>) -> bool",
    "pub fn result_map_u64(res: Result<u64, u64>, scale: u64) -> Result<u64, u64>",
    "pub fn result_to_option(res: Result<u64, u64>) -> Option<u64>",
    "pub fn result_to_option_any<T, E>(res: Result<T, E>) -> Option<T>",
    "pub fn result_unwrap_or(res: Result<u64, u64>, fallback: u64) -> u64",
    "pub fn result_unwrap_or_any<T, E>(res: Result<T, E>, fallback: T) -> T",
    "pub fn select(flag: bool, when_true: u64, when_false: u64) -> u64",
    "pub fn set2(a: [u64; 2], index: u64, value: u64) -> [u64; 2]",
    "pub fn set4(a: [u64; 4], index: u64, value: u64) -> [u64; 4]",
    "pub fn sum2(a: [u64; 2]) -> u64",
    "pub fn sum3(a: [u64; 3]) -> u64",
    "pub fn sum4(a: [u64; 4]) -> u64",
];

const MAIN_CASES: &[(&str, u64)] = &[
    (
        r#"[{"case":"Some","payload":10},{"case":"Ok","payload":50},4]"#,
        384,
    ),
    (r#"[{"case":"None"},{"case":"Ok","payload":30},7]"#, 437),
    (
        r#"[{"case":"Some","payload":0},{"case":"Err","payload":9},12]"#,
        0,
    ),
    (
        r#"[{"case":"Some","payload":200},{"case":"Ok","payload":0},0]"#,
        212,
    ),
    (r#"[{"case":"None"},{"case":"Err","payload":1},250]"#, 0),
    (
        r#"[{"case":"Some","payload":25},{"case":"Ok","payload":100},101]"#,
        15316,
    ),
];

const EXTENDED_CASES: &[(&str, u64)] = &[
    (
        r#"[{"case":"Some","payload":10},{"case":"Ok","payload":50},1,[3,9],[1,2,3],[5,6,7,8],"0x0102","0x0102","0xa12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222"]"#,
        1497,
    ),
    (
        r#"[{"case":"None"},{"case":"Err","payload":9},9,[4,4],[2,4,6],[5,6,7,8],"0x0102","0xdeadbeef","0x5f78c33274e43fa9de5659265c1d917e25c03722dcb0b8d27db8d5feaa813953"]"#,
        170,
    ),
    (
        r#"[{"case":"Some","payload":0},{"case":"Err","payload":7},2,[1,2],[3,0,1],[1,2,3,4],"0x0102","0xdeadbeef","0x5f78c33274e43fa9de5659265c1d917e25c03722dcb0b8d27db8d5feaa813953"]"#,
        113,
    ),
    (
        r#"[{"case":"None"},{"case":"Ok","payload":30},3,[7,1],[9,8,7],[2,3,4,5],"0xdeadbeef","0xdeadbeef","0x5f78c33274e43fa9de5659265c1d917e25c03722dcb0b8d27db8d5feaa813953"]"#,
        1402,
    ),
    (
        r#"[{"case":"Some","payload":17},{"case":"Err","payload":13},0,[0,0],[1,1,1],[9,8,7,6],"0x","0xdeadbeef","0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]"#,
        257,
    ),
    (
        r#"[{"case":"Some","payload":100},{"case":"Ok","payload":0},99,[10,20],[5,5,5],[4,4,4,4],"0x","0x","0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"]"#,
        1770,
    ),
];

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

fn stage_a_config() -> CompilerConfig {
    CompilerConfig {
        target: TargetVersion::Lbm02Sc,
        ..CompilerConfig::default()
    }
}

fn policy_hash(config: &CompilerConfig) -> [u8; 32] {
    let policy = sc_policy_from(&config.policy);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&policy.allowed_effects.to_le_bytes());
    bytes.extend_from_slice(
        &u32::try_from(policy.allowed_capabilities.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for capability in &policy.allowed_capabilities {
        bytes.extend_from_slice(
            &u32::try_from(capability.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        bytes.extend_from_slice(capability.as_bytes());
    }
    bytes.extend_from_slice(&policy.max_fuel.to_le_bytes());
    bytes.extend_from_slice(&policy.max_memory.to_le_bytes());
    sha256_domain(SC_POLICY_HASH_DOMAIN, &bytes)
}

fn compile_catalog_example(example: &Path) -> (knot_compiler::CompilationArtifact, [u8; 32]) {
    let stdlib = root().join("stdlib/knotlang");
    let config = stage_a_config();
    let mut loaded = load_modules_with_sources(
        example.to_str().expect("example path"),
        &[stdlib.to_str().expect("stdlib path").to_string()],
        &ModuleLimits::default(),
    )
    .expect("stdlib modules load");
    loaded.require_pub = true;
    let artifact = compile_loaded(&loaded, &config).expect("stdlib Stage A compiles");
    let ph = policy_hash(&config);
    (artifact, ph)
}

#[test]
fn stdlib_catalog_and_example_are_canonically_formatted() {
    let repo = root();
    let mut files: Vec<PathBuf> = fs::read_dir(repo.join("stdlib/knotlang"))
        .expect("stdlib dir")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "knot"))
        .collect();
    let example_dir = repo.join("examples/knotlang/08-stdlib");
    files.push(example_dir.join("main.knot"));
    files.push(example_dir.join("extended.knot"));
    assert_eq!(
        files.len(),
        8,
        "expected six catalog modules plus two examples"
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
    let mut actual = BTreeSet::new();
    for entry in fs::read_dir(repo.join("stdlib/knotlang")).expect("stdlib dir") {
        let path = entry.expect("entry").path();
        if path.extension().is_some_and(|ext| ext == "knot") {
            let source = fs::read_to_string(&path).expect("read module");
            for line in source.lines().filter(|line| line.starts_with("pub fn ")) {
                actual.insert(line.strip_suffix(" {").expect("fn header").to_string());
            }
        }
    }
    let expected: BTreeSet<String> = SIGNATURES.iter().map(|s| (*s).to_string()).collect();
    assert_eq!(actual, expected, "stdlib public signature catalog drifted");
    assert_eq!(expected.len(), 41);
}

#[test]
fn stdlib_stage_a_links_all_six_modules_deterministically() {
    let repo = root();
    for name in ["main.knot", "extended.knot"] {
        let example = repo.join("examples/knotlang/08-stdlib").join(name);
        let (first, _) = compile_catalog_example(&example);
        let (second, _) = compile_catalog_example(&example);
        assert_eq!(first.source_hash, second.source_hash, "{name}");
        assert_eq!(first.ksir_hash, second.ksir_hash, "{name}");
        assert_eq!(first.binary_hash, second.binary_hash, "{name}");
        assert_eq!(first.binary, second.binary, "{name}");
        assert!(first.binary.starts_with(b"LBM02SC\0"), "{name}");
        assert!(first.sc_module.is_some(), "{name}");
        let accepted = sc_verify(&first.binary, &sc_policy_from(&stage_a_config().policy))
            .expect("independent 0.2 verifier");
        assert!(accepted.report().accepted, "{name}");
        assert!(accepted.report().failures.is_empty(), "{name}");
    }
}

#[test]
fn stdlib_oracle_cases_match_independent_evidence() {
    let repo = root();
    let pairs = [("main.knot", MAIN_CASES), ("extended.knot", EXTENDED_CASES)];
    for (name, cases) in pairs {
        let example = repo.join("examples/knotlang/08-stdlib").join(name);
        let (artifact, ph) = compile_catalog_example(&example);
        let accepted = sc_verify(&artifact.binary, &sc_policy_from(&stage_a_config().policy))
            .expect("independent 0.2 verifier");
        let module = accepted.module();
        for (input, expected) in cases {
            let inputs = parse_typed_inputs(input, module).expect("typed JSON input");
            let mut host = DenyAllHost;
            let outcome = run(&accepted, &inputs, &mut host, ph);
            assert_eq!(outcome.result.status, RunStatus::Returned, "{name} {input}");
            assert_eq!(
                outcome.result.outputs,
                vec![ScValue::U64(*expected)],
                "{name} {input}"
            );
            assert_eq!(outcome.evidence.abi_version, 2);
            assert_eq!(
                lbm_sc_core::hex_hash(&outcome.evidence.module_hash),
                artifact.binary_hash.to_hex(),
                "{name} {input}"
            );
            let repeat = run(&accepted, &inputs, &mut DenyAllHost, ph);
            assert_eq!(
                evidence_digest(&repeat.evidence),
                evidence_digest(&outcome.evidence),
                "{name} {input}"
            );
        }
        let template = lbm_sc_core::input_template_json(module).expect("input template derives");
        let template_inputs =
            parse_typed_inputs(&template, module).expect("input_template must decode");
        let sample: Vec<serde_json::Value> = serde_json::from_str(cases[0].0).expect("sample JSON");
        assert_eq!(template_inputs.len(), sample.len(), "{name} template arity");
    }
}

#[test]
fn stdlib_malformed_typed_inputs_fail_closed() {
    let repo = root();
    let example = repo.join("examples/knotlang/08-stdlib/extended.knot");
    let (artifact, _) = compile_catalog_example(&example);
    let accepted = sc_verify(&artifact.binary, &sc_policy_from(&stage_a_config().policy))
        .expect("independent 0.2 verifier");
    let module = accepted.module();
    let bad = [
        r#"[{"case":"Some","payload":10},{"case":"Ok","payload":50},1,[3,9],[1,2,3],[5,6,7,8],"0x0102","0x0102"]"#,
        r#"[{"case":"Some","payload":10},{"case":"Ok","payload":50},1,[3,9],[1,2,3],[5,6,7,8],"0X0102","0x0102","0xa12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222"]"#,
        r#"[{"case":"Some","payload":10},{"case":"Ok","payload":50},1,[3,9],[1,2,3],[5,6,7,8],"0x0102","0x0102","0x0102"]"#,
        r#"[{"case":"Some","payload":10},{"case":"Ok","payload":50},1,[3,9],[1,2],[5,6,7,8],"0x0102","0x0102","0xa12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222"]"#,
    ];
    for input in bad {
        assert!(parse_typed_inputs(input, module).is_err(), "{input}");
    }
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

#[test]
fn stdlib_generic_api_monomorphizes_across_types_and_nested_calls() {
    let repo = root();
    let example = repo.join("examples/knotlang/09-generics/main.knot");
    let source = fs::read_to_string(&example).expect("read generic example");
    assert!(
        knot_fmt::is_formatted(&source).expect("lexically valid"),
        "generic example is not canonically formatted"
    );
    let (artifact, ph) = compile_catalog_example(&example);
    let accepted = sc_verify(&artifact.binary, &sc_policy_from(&stage_a_config().policy))
        .expect("independent 0.2 verifier");
    assert!(accepted.report().accepted);
    let module = accepted.module();
    for (a, b) in [
        (0u64, 0u64),
        (17, 25),
        (25, 17),
        (100, 1),
        (u64::MAX / 8, 3),
    ] {
        let input = format!("[{a},{b}]");
        let inputs = parse_typed_inputs(&input, module).expect("typed JSON input");
        let outcome = run(&accepted, &inputs, &mut DenyAllHost, ph);
        assert_eq!(outcome.result.status, RunStatus::Returned, "{input}");
        assert_eq!(
            outcome.result.outputs,
            vec![ScValue::U64(4 * a + 4 * b + 82 + u64::from(a > b) * 23)],
            "{input}"
        );
        let repeat = run(&accepted, &inputs, &mut DenyAllHost, ph);
        assert_eq!(
            evidence_digest(&repeat.evidence),
            evidence_digest(&outcome.evidence)
        );
    }
}
