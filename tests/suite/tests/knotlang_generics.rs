//! ADR-039 end-to-end coverage for frontend generic function monomorphization.
//!
//! Verifies deterministic acceptance, fail-closed diagnostics, formatter
//! stability, both ABI targets and evidence agreement between `knot run` and
//! `lbm-sc-cli`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use knot_compiler::{CompilationError, CompilerConfig, compile};
use knot_diagnostics::DiagnosticCode;
use knot_fmt::{format_source, is_formatted};
use knot_lowering::TargetVersion;

const HEADER: &str = r#"module "knot.example.adr039";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 2;

material Counter {
    property value: u64;
    state Ready;
    effect PURE;
}
symbol CountView {
    representation Scalar;
    source Counter;
}
meaning Compute {
    intent "generic monomorphization evaluation";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "pure state";
}
harmony material_symbol Counter -> CountView {
    mapping "scalar projection";
}
harmony symbol_meaning CountView -> Compute {
    condition "declared intent";
}
harmony material_meaning Counter -> Compute {
    condition "pure state";
}
"#;

fn program(body: &str) -> String {
    format!("{HEADER}\n{body}\n")
}

fn config(target: TargetVersion) -> CompilerConfig {
    CompilerConfig {
        target,
        ..CompilerConfig::default()
    }
}

fn compile_diagnostics(source: &str, config: &CompilerConfig) -> Vec<knot_diagnostics::Diagnostic> {
    match compile(source, config) {
        Ok(_) => Vec::new(),
        Err(CompilationError::Diagnostics(diagnostics))
        | Err(CompilationError::Verification(diagnostics)) => diagnostics,
        Err(CompilationError::Encoding(diagnostic)) => vec![diagnostic],
    }
}

fn find_cli(name: &str, package: &str) -> PathBuf {
    let suffix = std::env::consts::EXE_SUFFIX;
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug")
        .join(format!("{name}{suffix}"));
    if !path.exists() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        let status = Command::new("cargo")
            .args(["build", "-q", "-p", package])
            .current_dir(&root)
            .status()
            .expect("cargo build for CLI binary");
        assert!(status.success(), "failed to build `{package}`");
    }
    assert!(path.is_file(), "missing CLI binary {}", path.display());
    path
}

#[test]
fn adr039_generic_functions_compile_for_both_abi_targets() {
    let source = program(
        "fn identity<T>(x: T) -> T { return x; }\n\
         fn choose<T, U>(a: T, b: U) -> T { return a; }\n\
         fn main() -> u64 { return identity<u64>(11) + choose(31, true); }",
    );
    let abi1 = compile(&source, &config(TargetVersion::Lbm01)).expect("ABI 1 compiles");
    let abi2 = compile(&source, &config(TargetVersion::Lbm02Sc)).expect("ABI 2 compiles");
    assert_eq!(abi1.status, knot_compiler::CompilationStatus::Success);
    assert_eq!(abi2.status, knot_compiler::CompilationStatus::Success);
    assert!(abi1.binary.starts_with(b"LBM0"));
    assert!(abi2.binary.starts_with(b"LBM02SC\0"));
    assert_eq!(
        abi1.binary,
        compile(&source, &config(TargetVersion::Lbm01))
            .unwrap()
            .binary
    );
    assert_eq!(
        abi2.binary,
        compile(&source, &config(TargetVersion::Lbm02Sc))
            .unwrap()
            .binary
    );
}

#[test]
fn adr039_malformed_generic_declarations_and_calls_fail_closed() {
    let cases = [
        "fn id<T>(x: T) -> T { return x; }\nfn main() -> u64 { return id<u64, u64>(3); }",
        "fn ignored<T>(x: u64) -> u64 { return x; }\nfn main() -> u64 { return ignored(3); }",
        "fn rec<T>(x: T) -> T { return rec<T>(x); }\nfn main() -> u64 { return rec(3); }",
        "fn rec<T>(x: T) -> T { return rec(x); }\nfn main() -> u64 { return rec(3); }",
        "fn dup<T, T>(x: T) -> T { return x; }\nfn main() -> u64 { return dup(3); }",
        "fn plain(x: u64) -> u64 { return x; }\nfn main() -> u64 { return plain<u64>(3); }",
        "fn id<T>(x: T) -> T { return x; }\nfn main() -> u64 { return id<Unknown>(3); }",
    ];
    for body in cases {
        let diagnostics = compile_diagnostics(&program(body), &config(TargetVersion::Lbm02Sc));
        assert!(
            diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::K301 && d.message.contains("ADR-039")),
            "expected ADR-039 K301 for {body:?}, got {diagnostics:?}"
        );
    }
}

#[test]
fn adr039_monomorphization_instance_limit_fails_closed() {
    let mut body = String::from("fn id<T>(x: T) -> T { return x; }\nfn main() -> u64 {\n");
    for i in 0..65 {
        body.push_str(&format!(
            "    let v{i}: T{i} = T{i} {{ v: {i} }};\n    let r{i} = id<T{i}>(v{i});\n"
        ));
    }
    body.push_str("    return 0;\n}");
    let mut types = String::new();
    for i in 0..65 {
        types.push_str(&format!("type T{i} {{ property v: u64; }}\n"));
    }
    let diagnostics = compile_diagnostics(
        &program(&format!("{types}{body}")),
        &config(TargetVersion::Lbm02Sc),
    );
    assert!(
        diagnostics.iter().any(|d| {
            d.code == DiagnosticCode::K301 && d.message.contains("monomorphization limit")
        }),
        "expected monomorphization limit diagnostic, got {diagnostics:?}"
    );
}

#[test]
fn adr039_type_level_generics_remain_deferred() {
    let body = "type Box { property v: u64; }\n\
                fn main() -> u64 { let x: Box<u64> = Box { v: 1 }; return x.v; }";
    let diagnostics = compile_diagnostics(&program(body), &config(TargetVersion::Lbm02Sc));
    assert!(
        diagnostics
            .iter()
            .any(|d| d.code == DiagnosticCode::K301 && d.message.contains("generic type")),
        "expected deferred type-level generic, got {diagnostics:?}"
    );
}

#[test]
fn adr039_formatter_preserves_generic_syntax_idempotently() {
    let source = program(
        "fn choose<T,U>(a:T,b:U)->T{return a;}\n\
         fn main()->u64{return choose<u64,bool>(1,true);}",
    );
    let formatted = format_source(&source).expect("formats generic syntax");
    assert!(is_formatted(&formatted).expect("formatted output is valid"));
    assert_eq!(format_source(&formatted).expect("idempotent"), formatted);
    assert_eq!(
        compile(&formatted, &config(TargetVersion::Lbm02Sc))
            .expect("formatted compiles")
            .status,
        knot_compiler::CompilationStatus::Success
    );
}

#[test]
fn adr039_two_clis_produce_identical_evidence_for_generic_program() {
    let dir = std::env::temp_dir().join(format!("knot-adr039-cli-{}", std::process::id()));
    fs::create_dir_all(&dir).expect("temp dir");
    let source = program(
        "fn identity<T>(x: T) -> T { return x; }\n\
         fn choose<T, U>(a: T, b: U) -> T { return a; }\n\
         fn main(a: u64, b: u64) -> u64 { return identity(a) + choose<u64, bool>(b, true); }",
    );
    let src = dir.join("generic.knot");
    let bin = dir.join("generic.sc.bin");
    fs::write(&src, &source).expect("write source");
    let knot = find_cli("knot", "knot-cli");
    let sc_cli = find_cli("lbm-sc-cli", "lbm-sc-cli");

    let build = Command::new(&knot)
        .args(["build", "--target", "lbm02-sc", "--json", "--out"])
        .arg(&bin)
        .arg(&src)
        .output()
        .expect("knot build");
    assert!(
        build.status.success(),
        "knot build failed: {}",
        String::from_utf8_lossy(&build.stderr)
    );
    let built: serde_json::Value = serde_json::from_slice(&build.stdout).expect("build JSON");
    assert_eq!(built["ok"], true);

    let input_json = "[17,25]";
    let knot_run = Command::new(&knot)
        .args([
            "run", "--target", "lbm02-sc", "--json", "--input", input_json,
        ])
        .arg(&bin)
        .output()
        .expect("knot run");
    assert!(
        knot_run.status.success(),
        "knot run failed: {}",
        String::from_utf8_lossy(&knot_run.stderr)
    );
    let kv: serde_json::Value = serde_json::from_slice(&knot_run.stdout).expect("knot JSON");
    assert_eq!(kv["ok"], true);
    assert_eq!(kv["outputs"], serde_json::json!([42]));

    let sc_run = Command::new(&sc_cli)
        .arg("run")
        .arg(&bin)
        .args(["--input", input_json])
        .output()
        .expect("lbm-sc-cli run");
    assert!(sc_run.status.success());
    let sv: serde_json::Value = serde_json::from_slice(&sc_run.stdout).expect("sc CLI JSON");
    assert_eq!(sv["outputs"], kv["outputs"]);
    assert_eq!(kv["evidence_digest"], sv["evidence_digest"]);
    assert_eq!(kv["evidence"]["module_hash"], sv["evidence"]["module_hash"]);
    assert_eq!(
        kv["evidence"]["semantic_contract_hash"],
        sv["evidence"]["semantic_contract_hash"]
    );
    let _ = fs::remove_dir_all(&dir);
}
