//! CLI integration tests: the `lbm` binary exposes proof, WASM translation,
//! capsule exchange and registry operations with stable, script-friendly
//! output and exit codes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("lbm-cli-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn lbm(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_lbm"))
        .args(args)
        .output()
        .expect("run lbm")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn path_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn build(dir: &Path, example: &str) -> PathBuf {
    let output = dir.join(format!("{example}.lbm"));
    let result = lbm(&["build", example, "-o", path_str(&output)]);
    assert!(
        result.status.success(),
        "build {example} failed: {}",
        stderr(&result)
    );
    output
}

#[test]
fn prove_command_checks_properties_exports_smt_and_writes_records() {
    let dir = temp_dir("prove");
    let arith = build(&dir, "arithmetic");
    let arith_str = path_str(&arith);
    let record_path = dir.join("record.json");

    let out = lbm(&[
        "prove",
        arith_str,
        "--function",
        "0",
        "--property",
        "no-overflow",
        "--record",
        path_str(&record_path),
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("verdict       : PROVED"), "{text}");
    assert!(text.contains("static-interval"), "{text}");
    let record = fs::read_to_string(&record_path).expect("record written");
    assert!(record.contains("\"module_hash\""), "{record}");
    assert!(record.contains("\"Proved\""), "{record}");

    let exact = lbm(&[
        "prove",
        arith_str,
        "--function",
        "0",
        "--property",
        "returns:2097152",
    ]);
    assert!(exact.status.success(), "{}", stderr(&exact));
    assert!(stdout(&exact).contains("verdict       : PROVED"));

    // A wrong constant cannot be proved statically (inputs are absent, so the
    // interval engine is inconclusive for a differing constant); the bounded
    // engine runs the interpreter and refutes it with a concrete result.
    let wrong = lbm(&[
        "prove",
        arith_str,
        "--function",
        "0",
        "--property",
        "returns:2097153",
    ]);
    assert_eq!(wrong.status.code(), Some(1));
    let wrong_text = stdout(&wrong);
    assert!(
        wrong_text.contains("verdict       : REFUTED"),
        "{wrong_text}"
    );
    assert!(wrong_text.contains("bounded-enumeration"), "{wrong_text}");
    assert!(wrong_text.contains("RETURNED"), "{wrong_text}");
    assert!(wrong_text.contains("u64(2097152)"), "{wrong_text}");

    let smt = lbm(&[
        "prove",
        arith_str,
        "--function",
        "0",
        "--property",
        "no-overflow",
        "--smt",
    ]);
    assert!(smt.status.success(), "{}", stderr(&smt));
    let script = stdout(&smt);
    assert!(script.contains("(set-logic QF_BV)"), "{script}");
    assert!(script.contains("(check-sat)"), "{script}");

    let missing = lbm(&["prove", arith_str, "--function", "0", "--property", "bogus"]);
    assert_eq!(missing.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wasm_command_writes_a_standalone_module_and_reports_bad_functions() {
    let dir = temp_dir("wasm");
    let arith = build(&dir, "arithmetic");
    let arith_str = path_str(&arith);
    let wasm_path = dir.join("arith.wasm");

    let out = lbm(&[
        "wasm",
        arith_str,
        "--function",
        "0",
        "-o",
        path_str(&wasm_path),
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(stdout(&out).contains("size"));
    let bytes = fs::read(&wasm_path).expect("wasm written");
    assert!(bytes.starts_with(b"\0asm"));
    assert_eq!(&bytes[4..8], &[1, 0, 0, 0], "WASM version 1 header");

    let missing_fn = lbm(&[
        "wasm",
        arith_str,
        "--function",
        "9",
        "-o",
        path_str(&wasm_path),
    ]);
    assert_eq!(missing_fn.status.code(), Some(1));
    assert!(
        stderr(&missing_fn).contains("not present"),
        "{}",
        stderr(&missing_fn)
    );

    let missing_output = lbm(&["wasm", arith_str, "--function", "0"]);
    assert_eq!(missing_output.status.code(), Some(2));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn capsule_build_and_inspect_roundtrip_and_reject_tampering() {
    let dir = temp_dir("capsule");
    let arith = build(&dir, "arithmetic");
    let branch = build(&dir, "branch");
    let capsule_path = dir.join("bundle.scp");
    let arith_spec = format!("arith={}", arith.display());
    let branch_spec = format!("branch={}", branch.display());

    let built = lbm(&[
        "capsule",
        "build",
        path_str(&capsule_path),
        &arith_spec,
        &branch_spec,
    ]);
    assert!(built.status.success(), "{}", stderr(&built));
    let built_text = stdout(&built);
    assert!(built_text.contains("modules       : 2"), "{built_text}");
    let id_line = built_text
        .lines()
        .find(|line| line.starts_with("capsule_id"))
        .expect("capsule id line")
        .to_string();

    let inspected = lbm(&["capsule", "inspect", path_str(&capsule_path)]);
    assert!(inspected.status.success(), "{}", stderr(&inspected));
    let inspect_text = stdout(&inspected);
    assert!(inspect_text.contains(&id_line), "{inspect_text}");
    assert!(inspect_text.contains("name=arith"), "{inspect_text}");
    assert!(inspect_text.contains("name=branch"), "{inspect_text}");
    assert!(inspect_text.contains("requests      : 0"), "{inspect_text}");

    // Tamper with the last byte: decoding must fail rather than accept it.
    let mut bytes = fs::read(&capsule_path).expect("read capsule");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&capsule_path, &bytes).expect("write tampered capsule");
    let tampered = lbm(&["capsule", "inspect", path_str(&capsule_path)]);
    assert_eq!(tampered.status.code(), Some(1));
    assert!(!stderr(&tampered).is_empty());

    let bad_spec = lbm(&["capsule", "build", path_str(&capsule_path), "missing"]);
    assert_eq!(bad_spec.status.code(), Some(2));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn registry_command_persists_audits_instantiates_and_revokes() {
    let dir = temp_dir("registry");
    let arith = build(&dir, "arithmetic");
    let emit = build(&dir, "emit");
    let registry_dir = dir.join("reg");

    let added = lbm(&[
        "registry",
        "add",
        path_str(&registry_dir),
        path_str(&arith),
        "--name",
        "arith",
    ]);
    assert!(added.status.success(), "{}", stderr(&added));
    let add_text = stdout(&added);
    let hash = add_text
        .lines()
        .find_map(|line| line.strip_prefix("module_hash   : "))
        .expect("module hash line")
        .to_string();
    assert_eq!(hash.len(), 64);
    assert!(add_text.contains("accepted      : true"), "{add_text}");
    assert!(registry_dir.join("registry.lbmreg").exists());
    assert!(
        registry_dir
            .join("objects")
            .join(format!("{hash}.lbm"))
            .exists()
    );

    let listed = lbm(&["registry", "list", path_str(&registry_dir)]);
    assert!(listed.status.success(), "{}", stderr(&listed));
    let list_text = stdout(&listed);
    assert!(list_text.contains("modules       : 1"), "{list_text}");
    assert!(list_text.contains("name=arith"), "{list_text}");
    assert!(list_text.contains("revoked=false"), "{list_text}");
    assert!(
        list_text.contains("purpose=Registration accepted=true"),
        "{list_text}"
    );
    assert!(list_text.contains("digest_ok=true"), "{list_text}");

    let instantiated = lbm(&["registry", "instantiate", path_str(&registry_dir), &hash]);
    assert!(instantiated.status.success(), "{}", stderr(&instantiated));
    assert!(stdout(&instantiated).contains("verdict       : ACCEPTED"));

    let revoked = lbm(&[
        "registry",
        "revoke",
        path_str(&registry_dir),
        &hash,
        "compromised build",
    ]);
    assert!(revoked.status.success(), "{}", stderr(&revoked));
    let after_revoke = lbm(&["registry", "instantiate", path_str(&registry_dir), &hash]);
    assert_eq!(after_revoke.status.code(), Some(1));
    assert!(
        stderr(&after_revoke).contains("revoked"),
        "{}",
        stderr(&after_revoke)
    );

    let list_after = stdout(&lbm(&["registry", "list", path_str(&registry_dir)]));
    assert!(
        list_after.contains("revoked=true (compromised build)"),
        "{list_after}"
    );
    assert!(
        list_after.contains("purpose=Instantiation accepted=true"),
        "{list_after}"
    );

    // Rejected registration leaves an audit record but no stored module.
    let rejected_dir = dir.join("rejected");
    let rejected = lbm(&[
        "registry",
        "add",
        path_str(&rejected_dir),
        path_str(&emit),
        "--name",
        "emit",
    ]);
    assert_eq!(rejected.status.code(), Some(1));
    assert!(
        stderr(&rejected).contains("registration rejected"),
        "{}",
        stderr(&rejected)
    );
    let rejected_list = stdout(&lbm(&["registry", "list", path_str(&rejected_dir)]));
    assert!(
        rejected_list.contains("modules       : 0"),
        "{rejected_list}"
    );
    assert!(
        rejected_list.contains("records       : 1"),
        "{rejected_list}"
    );
    assert!(rejected_list.contains("accepted=false"), "{rejected_list}");

    let bad_hash = lbm(&[
        "registry",
        "instantiate",
        path_str(&registry_dir),
        "not-a-hash",
    ]);
    assert_eq!(bad_hash.status.code(), Some(2));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn run_command_accepts_typed_inputs_and_function_selection() {
    let dir = temp_dir("run-inputs");
    let branch = build(&dir, "branch");
    let branch_str = path_str(&branch);
    for (input, expected) in [(3u64, 6u64), (10, 11), (99, 100)] {
        let out = lbm(&["run", branch_str, "--input", &format!("u64:{input}")]);
        assert!(out.status.success(), "{}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains("status      : RETURNED"), "{text}");
        assert!(
            text.contains(&format!("output[0]   : u64({expected})")),
            "{text}"
        );
    }
    // Arity is checked by the interpreter and reported as a runtime failure.
    let missing = lbm(&["run", branch_str]);
    assert_eq!(missing.status.code(), Some(1));
    assert!(
        stderr(&missing).contains("input count mismatch"),
        "{}",
        stderr(&missing)
    );

    let division = build(&dir, "division");
    let div_str = path_str(&division);
    let ok = lbm(&["run", div_str, "--input", "u64:7", "--input", "u64:2"]);
    assert!(ok.status.success(), "{}", stderr(&ok));
    assert!(stdout(&ok).contains("u64(3)"));
    let zero = lbm(&["run", div_str, "--input", "u64:7", "--input", "u64:0"]);
    assert_eq!(zero.status.code(), Some(1));
    assert!(stdout(&zero).contains("TRAPPED(2)"), "{}", stdout(&zero));

    // Malformed --input values are usage errors (exit 2).
    for bad in ["u64:abc", "bool:yes", "bytes:hex:xyz", "u32:1", "nonsense"] {
        let out = lbm(&["run", div_str, "--input", bad, "--input", "u64:1"]);
        assert_eq!(out.status.code(), Some(2), "input {bad}");
        assert!(!stderr(&out).is_empty(), "input {bad} reports an error");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn plan_build_lowers_plans_in_both_modes_and_runs_with_inputs() {
    let dir = temp_dir("plan");
    let plan_path = dir.join("sum_with_helper.plan.json");
    fs::write(
        &plan_path,
        include_str!("../../../examples/plans/sum_with_helper.plan.json"),
    )
    .expect("write plan");

    let out_ir = dir.join("sum.lbm");
    let built = lbm(&[
        "plan",
        "build",
        path_str(&plan_path),
        "-o",
        path_str(&out_ir),
    ]);
    assert!(built.status.success(), "{}", stderr(&built));
    let text = stdout(&built);
    assert!(text.contains("mode          : ir"), "{text}");
    let hash = text
        .lines()
        .find_map(|line| line.strip_prefix("module_hash   : "))
        .expect("module hash line")
        .to_string();
    assert_eq!(hash.len(), 64);

    // Direct-binary generation parses back to the identical canonical module.
    let out_bin = dir.join("sum-bin.lbm");
    let built_bin = lbm(&[
        "plan",
        "build",
        path_str(&plan_path),
        "-o",
        path_str(&out_bin),
        "--mode",
        "binary",
    ]);
    assert!(built_bin.status.success(), "{}", stderr(&built_bin));
    let bin_text = stdout(&built_bin);
    assert!(
        bin_text.contains("direct-binary (parsed + canonicalized)"),
        "{bin_text}"
    );
    assert!(bin_text.contains(&hash), "{bin_text}");
    assert_eq!(
        fs::read(&out_ir).expect("ir output"),
        fs::read(&out_bin).expect("binary output")
    );

    // Verify and run the built module, including its helper function.
    let verified = lbm(&["verify", path_str(&out_ir)]);
    assert!(verified.status.success(), "{}", stderr(&verified));
    assert!(stdout(&verified).contains("verdict     : ACCEPTED"));
    let run = lbm(&["run", path_str(&out_ir), "--input", "u64:4"]);
    assert!(run.status.success(), "{}", stderr(&run));
    assert!(stdout(&run).contains("u64(10)"), "{}", stdout(&run));
    let helper = lbm(&[
        "run",
        path_str(&out_ir),
        "--function",
        "1",
        "--input",
        "u64:40",
        "--input",
        "u64:2",
    ]);
    assert!(helper.status.success(), "{}", stderr(&helper));
    assert!(stdout(&helper).contains("u64(42)"), "{}", stdout(&helper));
    // sum_to(8) exceeds the declared loop bound (8 header entries).
    let trapped = lbm(&["run", path_str(&out_ir), "--input", "u64:8"]);
    assert_eq!(trapped.status.code(), Some(1));
    assert!(
        stdout(&trapped).contains("TRAPPED(4)"),
        "{}",
        stdout(&trapped)
    );

    // The arithmetic plan defaults its output next to the plan file.
    let arithmetic_path = dir.join("arithmetic.plan.json");
    fs::write(
        &arithmetic_path,
        include_str!("../../../examples/plans/arithmetic.plan.json"),
    )
    .expect("write arithmetic plan");
    let default_out = dir.join("arithmetic.plan.lbm");
    let built_default = lbm(&["plan", "build", path_str(&arithmetic_path)]);
    assert!(built_default.status.success(), "{}", stderr(&built_default));
    assert!(default_out.exists(), "default output is <plan>.lbm");
    let run_default = lbm(&["run", path_str(&default_out)]);
    assert!(run_default.status.success(), "{}", stderr(&run_default));
    assert!(
        stdout(&run_default).contains("u64(2097152)"),
        "{}",
        stdout(&run_default)
    );

    // A plan whose declared resource budget exceeds the generation ceiling is
    // refused unless the ceiling is raised.
    let policy = lbm(&[
        "plan",
        "build",
        path_str(&plan_path),
        "-o",
        path_str(&out_ir),
        "--max-fuel",
        "10",
    ]);
    assert_eq!(policy.status.code(), Some(1));
    assert!(
        stderr(&policy).contains("plan build failed"),
        "{}",
        stderr(&policy)
    );

    // Usage / data errors keep distinct exit codes.
    let missing = lbm(&["plan", "build"]);
    assert_eq!(missing.status.code(), Some(2));
    let bad_mode = lbm(&["plan", "build", path_str(&plan_path), "--mode", "fast"]);
    assert_eq!(bad_mode.status.code(), Some(2));
    let bad_json = dir.join("bad.plan.json");
    fs::write(&bad_json, "{ not json").expect("write bad plan");
    let invalid = lbm(&["plan", "build", path_str(&bad_json)]);
    assert_eq!(invalid.status.code(), Some(1));
    assert!(
        stderr(&invalid).contains("invalid plan"),
        "{}",
        stderr(&invalid)
    );
    let absent = lbm(&["plan", "build", path_str(&dir.join("nope.json"))]);
    assert_eq!(absent.status.code(), Some(1));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn policy_flags_authorize_capability_plans_for_verify_and_run() {
    let dir = temp_dir("policy-plan");
    fs::write(dir.join("example.txt"), b"hello lbm").expect("write example.txt");
    let plan_path = dir.join("digest.plan.json");
    fs::write(
        &plan_path,
        include_str!("../../../examples/plans/file_digest.plan.json"),
    )
    .expect("write plan");
    let module_path = dir.join("digest.lbm");
    let built = lbm(&[
        "plan",
        "build",
        path_str(&plan_path),
        "-o",
        path_str(&module_path),
    ]);
    assert!(built.status.success(), "{}", stderr(&built));

    // Default deny-all policy rejects the module.
    let denied = lbm(&["verify", path_str(&module_path)]);
    assert_eq!(denied.status.code(), Some(1));
    assert!(
        stdout(&denied).contains("verdict     : REJECTED"),
        "{}",
        stdout(&denied)
    );

    let granted = lbm(&[
        "verify",
        path_str(&module_path),
        "--allow-effects",
        "FS_READ",
        "--allow-capability",
        "FILE_READ:rev-example",
    ]);
    assert!(granted.status.success(), "{}", stderr(&granted));
    assert!(
        stdout(&granted).contains("verdict     : ACCEPTED"),
        "{}",
        stdout(&granted)
    );

    // Run the module with the host cwd pointing at the example file.
    let run = Command::new(env!("CARGO_BIN_EXE_lbm"))
        .current_dir(&dir)
        .args([
            "run",
            path_str(&module_path),
            "--allow-effects",
            "FS_READ",
            "--allow-capability",
            "FILE_READ:rev-example",
        ])
        .output()
        .expect("run lbm");
    assert!(run.status.success(), "{}", stderr(&run));
    let run_text = stdout(&run);
    assert!(run_text.contains("status      : RETURNED"), "{run_text}");
    let digest_line = run_text
        .lines()
        .find(|line| line.starts_with("output[0]"))
        .expect("output line")
        .to_string();
    assert!(digest_line.contains("hash256("), "{run_text}");

    // The same digest as the built-in file-digest example over the same file.
    let example_path = dir.join("file-digest.lbm");
    let built_example = lbm(&["build", "file-digest", "-o", path_str(&example_path)]);
    assert!(built_example.status.success(), "{}", stderr(&built_example));
    let example_run = Command::new(env!("CARGO_BIN_EXE_lbm"))
        .current_dir(&dir)
        .args([
            "run",
            path_str(&example_path),
            "--example-policy",
            "file-digest",
        ])
        .output()
        .expect("run example");
    assert!(example_run.status.success(), "{}", stderr(&example_run));
    let example_line = stdout(&example_run)
        .lines()
        .find(|line| line.starts_with("output[0]"))
        .expect("example output")
        .to_string();
    assert_eq!(digest_line, example_line);

    // Fuel-only mode is available explicitly (timeout 0 = no wall clock) and
    // yields the same result.
    let fuel_only = Command::new(env!("CARGO_BIN_EXE_lbm"))
        .current_dir(&dir)
        .args([
            "run",
            path_str(&example_path),
            "--example-policy",
            "file-digest",
            "--timeout-ms",
            "0",
        ])
        .output()
        .expect("run example fuel-only");
    assert!(fuel_only.status.success(), "{}", stderr(&fuel_only));
    let fuel_only_line = stdout(&fuel_only)
        .lines()
        .find(|line| line.starts_with("output[0]"))
        .expect("fuel-only output")
        .to_string();
    assert_eq!(fuel_only_line, example_line);

    // Malformed policy flags are usage errors (exit 2).
    for extra in [
        vec!["--allow-effects", "TELEPORT"],
        vec!["--allow-capability", "FILE_READ:rev:NaN"],
        vec!["--allow-capability", ":x"],
        vec!["--max-fuel", "lots"],
    ] {
        let mut args = vec!["verify", path_str(&module_path)];
        args.extend(extra.iter().copied());
        let out = lbm(&args);
        assert_eq!(out.status.code(), Some(2), "{extra:?}");
        assert!(!stderr(&out).is_empty(), "{extra:?} reports an error");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn version_and_help_report_cli_spec_and_abi() {
    let expected = "lbm 0.1.0 (module format 0.1.0, ABI 1)";
    for flag in ["--version", "-V", "version"] {
        let out = lbm(&[flag]);
        assert!(out.status.success(), "{flag}: {}", stderr(&out));
        assert_eq!(stdout(&out).trim(), expected, "{flag}");
    }
    for flag in ["--help", "-h", "help"] {
        let out = lbm(&[flag]);
        assert!(out.status.success(), "{flag}: {}", stderr(&out));
        let text = stdout(&out);
        assert!(text.contains("lbm --version"), "{text}");
        assert!(text.contains("POLICY OPTIONS (inspect / verify"), "{text}");
        assert!(
            text.contains("deterministic fuel-only"),
            "help documents deterministic fuel-only mode: {text}"
        );
    }
    // No arguments shows help but is a usage error so scripts notice.
    let bare = lbm(&[]);
    assert_eq!(bare.status.code(), Some(2));
    assert!(stdout(&bare).contains("USAGE:"), "{}", stdout(&bare));
}

#[test]
fn run_enforces_capability_expiry_and_revocation() {
    let dir = temp_dir("lifecycle");
    fs::write(dir.join("example.txt"), b"hello lbm").expect("write example.txt");
    let plan_path = dir.join("timed.plan.json");
    fs::write(
        &plan_path,
        include_str!("../../../examples/plans/timed_digest.plan.json"),
    )
    .expect("write timed plan");
    let module_path = dir.join("timed.lbm");
    let built = lbm(&[
        "plan",
        "build",
        path_str(&plan_path),
        "-o",
        path_str(&module_path),
    ]);
    assert!(built.status.success(), "{}", stderr(&built));

    let run_with = |extra: &[&str]| -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_lbm"));
        command.current_dir(&dir).args([
            "run",
            path_str(&module_path),
            "--allow-effects",
            "FS_READ",
            "--allow-capability",
            "FILE_READ:rev-example",
        ]);
        command.args(extra).output().expect("run lbm")
    };

    // Before the deadline the call reaches the host and produces the digest.
    let active = run_with(&["--now", "99"]);
    assert!(active.status.success(), "{}", stderr(&active));
    let active_text = stdout(&active);
    assert!(
        active_text.contains("status      : RETURNED"),
        "{active_text}"
    );
    assert!(
        active_text
            .lines()
            .any(|line| line.starts_with("output[0]") && line.contains("hash256(")),
        "{active_text}"
    );

    // At the deadline the grant has expired; the host is never invoked.
    let expired = run_with(&["--now", "100"]);
    assert_eq!(expired.status.code(), Some(1));
    let expired_text = stdout(&expired);
    assert!(
        expired_text.contains("status      : CAPABILITY_EXPIRED"),
        "{expired_text}"
    );
    assert!(!expired_text.contains("output[0]"), "{expired_text}");

    // Without a host clock a timed grant fails closed as expired.
    let no_clock = run_with(&[]);
    assert_eq!(no_clock.status.code(), Some(1));
    assert!(
        stdout(&no_clock).contains("status      : CAPABILITY_EXPIRED"),
        "{}",
        stdout(&no_clock)
    );

    // A revoked id is refused even before the deadline.
    let revoked = run_with(&["--now", "99", "--revoke", "rev-example"]);
    assert_eq!(revoked.status.code(), Some(1));
    assert!(
        stdout(&revoked).contains("status      : CAPABILITY_REVOKED"),
        "{}",
        stdout(&revoked)
    );

    // Revoking an unrelated id leaves the grant active.
    let unrelated = run_with(&["--now", "99", "--revoke", "rev-other"]);
    assert!(unrelated.status.success(), "{}", stderr(&unrelated));

    // Malformed lifecycle flags are usage errors (exit 2).
    for extra in [
        vec!["--now", "abc"],
        vec!["--now"],
        vec!["--revoke"],
        vec!["--revoke", ""],
    ] {
        let out = run_with(&extra);
        assert_eq!(out.status.code(), Some(2), "{extra:?}");
        assert!(!stderr(&out).is_empty(), "{extra:?} reports an error");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn registry_commands_fail_closed_on_lock_and_corrupt_objects() {
    let dir = temp_dir("registry-safety");
    let arith = build(&dir, "arithmetic");
    let branch = build(&dir, "branch");
    let registry_dir = dir.join("reg");

    let added = lbm(&[
        "registry",
        "add",
        path_str(&registry_dir),
        path_str(&arith),
        "--name",
        "arith",
    ]);
    assert!(added.status.success(), "{}", stderr(&added));
    let hash = stdout(&added)
        .lines()
        .find_map(|line| line.strip_prefix("module_hash   : "))
        .expect("module hash line")
        .to_string();

    // An orphaned writer lock (e.g. after a crashed process) makes writers
    // fail closed with exit code 1 and leaves the committed registry intact.
    let lock_path = registry_dir.join("registry.lock");
    fs::write(&lock_path, b"pid=0\n").unwrap();
    let blocked = lbm(&[
        "registry",
        "add",
        path_str(&registry_dir),
        path_str(&branch),
        "--name",
        "branch",
    ]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(stderr(&blocked).contains("locked"), "{}", stderr(&blocked));
    assert!(!registry_dir.join("objects").join("branch.lbm").exists());
    let listed = lbm(&["registry", "list", path_str(&registry_dir)]);
    assert!(listed.status.success(), "{}", stderr(&listed));
    assert!(
        stdout(&listed).contains("modules       : 1"),
        "{}",
        stdout(&listed)
    );

    // Read-only listing does not need the writer lock.
    let blocked_again = lbm(&["registry", "instantiate", path_str(&registry_dir), &hash]);
    assert_eq!(blocked_again.status.code(), Some(1));
    assert!(stderr(&blocked_again).contains("locked"));
    fs::remove_file(&lock_path).unwrap();

    // After the lock is cleared the lock is really released and writes work.
    let retried = lbm(&[
        "registry",
        "add",
        path_str(&registry_dir),
        path_str(&branch),
        "--name",
        "branch",
    ]);
    assert!(retried.status.success(), "{}", stderr(&retried));
    assert!(
        stdout(&lbm(&["registry", "list", path_str(&registry_dir)])).contains("modules       : 2")
    );

    // A damaged object file is reported on load instead of being served.
    let object = registry_dir.join("objects").join(format!("{hash}.lbm"));
    let original = fs::read(&object).unwrap();
    fs::write(&object, &original[..original.len() / 2]).unwrap();
    let corrupt = lbm(&["registry", "list", path_str(&registry_dir)]);
    assert_eq!(corrupt.status.code(), Some(1));
    assert!(
        stderr(&corrupt).contains("missing or corrupt"),
        "{}",
        stderr(&corrupt)
    );
    fs::write(&object, original).unwrap();
    let recovered = lbm(&["registry", "list", path_str(&registry_dir)]);
    assert!(recovered.status.success(), "{}", stderr(&recovered));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn run_signs_execution_evidence_with_a_host_key() {
    let dir = temp_dir("evidence");
    let arith = build(&dir, "arithmetic");
    let seed = "07".repeat(32);
    let run = |extra: &[&str]| {
        let mut args = vec![
            "run",
            path_str(&arith),
            "--example-policy",
            "arithmetic",
            "--evidence-key",
            seed.as_str(),
        ];
        args.extend_from_slice(extra);
        lbm(&args)
    };

    let first = run(&[]);
    assert!(first.status.success(), "{}", stderr(&first));
    let text = stdout(&first);
    let digest = text
        .lines()
        .find_map(|line| line.strip_prefix("evidence_digest : "))
        .expect("evidence digest line");
    assert_eq!(digest.len(), 64, "{digest}");
    assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
    let signature = text
        .lines()
        .find_map(|line| line.strip_prefix("evidence_signature : "))
        .expect("evidence signature line");
    assert_eq!(signature.len(), 128, "{signature}");
    assert!(text.contains("evidence_signer : local.example"), "{}", text);

    // The signer id is operator-selectable; each invocation signs its own
    // evidence record (the record timestamp is part of the digest).
    let second = run(&["--evidence-signer", "host-01.example"]);
    assert!(second.status.success(), "{}", stderr(&second));
    let text2 = stdout(&second);
    assert!(text2.contains("evidence_signer : host-01.example"));
    let digest2 = text2
        .lines()
        .find_map(|line| line.strip_prefix("evidence_digest : "))
        .expect("evidence digest line");
    assert_eq!(digest2.len(), 64, "{digest2}");
    let signature2 = text2
        .lines()
        .find_map(|line| line.strip_prefix("evidence_signature : "))
        .expect("evidence signature line");
    assert_eq!(signature2.len(), 128, "{signature2}");

    // Without --evidence-key no signature is printed.
    let unsigned = lbm(&["run", path_str(&arith), "--example-policy", "arithmetic"]);
    assert!(unsigned.status.success(), "{}", stderr(&unsigned));
    assert!(!stdout(&unsigned).contains("evidence_signature"));

    // A malformed seed is a usage error.
    let bad = lbm(&[
        "run",
        path_str(&arith),
        "--example-policy",
        "arithmetic",
        "--evidence-key",
        "abc",
    ]);
    assert_eq!(bad.status.code(), Some(2));
    assert!(stderr(&bad).contains("--evidence-key"), "{}", stderr(&bad));
    let _ = fs::remove_dir_all(&dir);
}

fn parse_json(output: &Output) -> serde_json::Value {
    serde_json::from_str(&stdout(output)).unwrap_or_else(|error| {
        panic!(
            "expected a single JSON document ({error}); stdout: {}; stderr: {}",
            stdout(output),
            stderr(output)
        )
    })
}

#[test]
fn json_envelopes_are_stable_across_commands() {
    use serde_json::json;

    const ARITHMETIC_HASH: &str =
        "5fbdceb9734dd2d4131295f0b46efccd1d17555efd356da9ee813f1de9ae8e5e";
    let dir = temp_dir("json");

    // build
    let arith = dir.join("arithmetic.lbm");
    let out = lbm(&["build", "arithmetic", "-o", path_str(&arith), "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["schema"], "lbm-cli/1");
    assert_eq!(doc["command"], "build");
    assert_eq!(doc["ok"], true);
    assert!(doc["error"].is_null());
    assert_eq!(doc["data"]["module_hash"], ARITHMETIC_HASH);
    assert_eq!(
        doc["data"]["size"].as_u64().unwrap(),
        fs::metadata(&arith).unwrap().len()
    );
    assert!(doc["data"]["sections"].as_array().unwrap().len() >= 3);

    // hash
    let out = lbm(&["hash", path_str(&arith), "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "hash");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["module_hash"], ARITHMETIC_HASH);
    assert_eq!(doc["data"]["module_id"], "lbm.example.arithmetic.0.1");

    // inspect: HumanView JSON is the `data` payload.
    let out = lbm(&["inspect", path_str(&arith), "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "inspect");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["module_hash"], ARITHMETIC_HASH);

    // verify accepted and malformed input (error envelope keeps exit code 1).
    let out = lbm(&["verify", path_str(&arith), "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "verify");
    assert_eq!(doc["data"]["verdict"], "ACCEPTED");
    assert_eq!(doc["data"]["report"]["accepted"], true);
    assert_eq!(doc["data"]["module_hash"], ARITHMETIC_HASH);

    let bad = dir.join("bad.lbm");
    fs::write(&bad, b"not a module").unwrap();
    let out = lbm(&["verify", path_str(&bad), "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let doc = parse_json(&out);
    assert_eq!(doc["schema"], "lbm-cli/1");
    assert_eq!(doc["command"], "verify");
    assert_eq!(doc["ok"], false);
    assert!(doc["data"].is_null());
    assert!(doc["error"].as_str().unwrap().contains("cannot decode"));

    // run: typed outputs, evidence digest and structured events.
    let branch = build(&dir, "branch");
    let out = lbm(&["run", path_str(&branch), "--input", "u64:3", "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "run");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["status"], "RETURNED");
    assert_eq!(doc["data"]["succeeded"], true);
    assert_eq!(
        doc["data"]["outputs"][0],
        json!({"type": "u64", "value": "6"})
    );
    assert_eq!(doc["data"]["evidence_digest"].as_str().unwrap().len(), 64);
    let events = doc["data"]["events"].as_array().unwrap();
    assert_eq!(events.first().unwrap()["event"], "function_entered");
    assert_eq!(events.last().unwrap()["event"], "finished");
    assert_eq!(events.last().unwrap()["status"], "RETURNED");
    assert_eq!(
        events.last().unwrap()["fuel_consumed"],
        doc["data"]["fuel_used"]
    );

    // run that traps: ok=false, data still describes the outcome.
    let division = build(&dir, "division");
    let out = lbm(&[
        "run",
        path_str(&division),
        "--input",
        "u64:7",
        "--input",
        "u64:0",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let doc = parse_json(&out);
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["error"], "TRAPPED(2)");
    assert_eq!(doc["data"]["status"], "TRAPPED(2)");
    let events = doc["data"]["events"].as_array().unwrap();
    assert!(
        events
            .iter()
            .any(|event| event["event"] == "trap_raised" && event["code"] == 2)
    );

    // prove: PROVED, REFUTED, UNKNOWN/SMT.
    let out = lbm(&[
        "prove",
        path_str(&arith),
        "--function",
        "0",
        "--property",
        "returns:2097152",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "prove");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["verdict"], "PROVED");
    assert_eq!(doc["data"]["record"]["module_hash"], ARITHMETIC_HASH);
    assert_eq!(doc["data"]["record"]["verdict"], "Proved");

    let out = lbm(&[
        "prove",
        path_str(&division),
        "--function",
        "0",
        "--property",
        "no-div",
        "--max-u64",
        "4",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let doc = parse_json(&out);
    assert_eq!(doc["ok"], false);
    assert_eq!(doc["data"]["verdict"], "REFUTED");
    assert_eq!(
        doc["data"]["counterexample"]["inputs"][1],
        json!({"type": "u64", "value": "0"})
    );
    assert_eq!(doc["data"]["counterexample"]["status"], "TRAPPED(2)");

    let out = lbm(&[
        "prove",
        path_str(&arith),
        "--function",
        "0",
        "--property",
        "no-overflow",
        "--smt",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["ok"], true);
    assert!(doc["data"]["smt"].as_str().unwrap().contains("(check-sat)"));

    // wasm (diagnostic-only flag in the payload).
    let wasm = dir.join("arithmetic.wasm");
    let out = lbm(&[
        "wasm",
        path_str(&arith),
        "--function",
        "0",
        "-o",
        path_str(&wasm),
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "wasm");
    assert_eq!(doc["data"]["diagnostic_only"], true);
    assert!(doc["data"]["size"].as_u64().unwrap() > 0);

    // plan build
    let plan_path = dir.join("arithmetic.plan.json");
    fs::write(
        &plan_path,
        include_str!("../../../examples/plans/arithmetic.plan.json"),
    )
    .unwrap();
    let planned = dir.join("planned.lbm");
    let out = lbm(&[
        "plan",
        "build",
        path_str(&plan_path),
        "-o",
        path_str(&planned),
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "plan build");
    assert_eq!(doc["data"]["mode"], "ir");
    assert_eq!(doc["data"]["module_hash"].as_str().unwrap().len(), 64);

    // capsule build / inspect
    let capsule = dir.join("bundle.scp");
    let spec = format!("arith={}", path_str(&arith));
    let out = lbm(&["capsule", "build", path_str(&capsule), &spec, "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "capsule build");
    assert_eq!(doc["data"]["modules"], 1);
    assert_eq!(doc["data"]["capsule_id"].as_str().unwrap().len(), 64);

    let out = lbm(&["capsule", "inspect", path_str(&capsule), "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "capsule inspect");
    assert_eq!(doc["data"]["modules"][0]["name"], "arith");
    assert_eq!(doc["data"]["modules"][0]["module_hash"], ARITHMETIC_HASH);
    assert_eq!(doc["data"]["requests"], json!([]));
    assert_eq!(doc["data"]["evidence"], json!([]));

    // registry add / list / instantiate / revoke
    let registry = dir.join("registry");
    let out = lbm(&[
        "registry",
        "add",
        path_str(&registry),
        path_str(&arith),
        "--name",
        "arith",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "registry add");
    assert_eq!(doc["data"]["new"], true);
    assert_eq!(doc["data"]["sequence"], 0);
    assert_eq!(doc["data"]["module_hash"], ARITHMETIC_HASH);

    let out = lbm(&["registry", "list", path_str(&registry), "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "registry list");
    assert_eq!(doc["data"]["modules"][0]["name"], "arith");
    assert_eq!(doc["data"]["modules"][0]["revoked"], false);
    assert_eq!(doc["data"]["records"].as_array().unwrap().len(), 1);

    let out = lbm(&[
        "registry",
        "instantiate",
        path_str(&registry),
        ARITHMETIC_HASH,
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "registry instantiate");
    assert_eq!(doc["data"]["verdict"], "ACCEPTED");
    assert!(doc["data"]["checks"].as_array().unwrap().len() >= 6);

    let out = lbm(&[
        "registry",
        "revoke",
        path_str(&registry),
        ARITHMETIC_HASH,
        "retired",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "registry revoke");
    assert_eq!(doc["data"]["revoked"], ARITHMETIC_HASH);
    assert_eq!(doc["data"]["reason"], "retired");

    let out = lbm(&["registry", "list", path_str(&registry), "--json"]);
    let doc = parse_json(&out);
    assert_eq!(doc["data"]["modules"][0]["revoked"], true);
    assert_eq!(doc["data"]["modules"][0]["revoke_reason"], "retired");

    // A rejected registration still persists its audit record and reports
    // the error in the envelope.
    let emit = build(&dir, "emit");
    let rejected_registry = dir.join("rejected-registry");
    let out = lbm(&[
        "registry",
        "add",
        path_str(&rejected_registry),
        path_str(&emit),
        "--name",
        "emit",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "registry add");
    assert_eq!(doc["ok"], false);
    assert!(doc["data"].is_null());
    assert!(
        doc["error"]
            .as_str()
            .unwrap()
            .contains("registration rejected")
    );
    let out = lbm(&["registry", "list", path_str(&rejected_registry), "--json"]);
    let doc = parse_json(&out);
    assert_eq!(doc["data"]["records"].as_array().unwrap().len(), 1);
    assert_eq!(doc["data"]["records"][0]["accepted"], false);

    // version envelope
    let out = lbm(&["version", "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "version");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["cli_version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(doc["data"]["format_version"], "0.1.0");
    assert!(doc["data"]["abi_version"].is_number());
}

#[test]
fn policy_commands_hash_sign_inspect_verify_pin_and_load_bundles() {
    let dir = temp_dir("policy");
    let bundle = dir.join("example.policy");
    let seed = "07".repeat(32);

    // Canonical policy hash and fields.
    let out = lbm(&[
        "policy",
        "hash",
        "--example-policy",
        "file-digest",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["schema"], "lbm-cli/1");
    assert_eq!(doc["command"], "policy hash");
    assert_eq!(doc["ok"], true);
    let policy_hash = doc["data"]["policy_hash"].as_str().unwrap().to_string();
    assert_eq!(policy_hash.len(), 64);
    assert!(doc["data"]["effect_names"].is_array());
    assert!(doc["data"]["capabilities"].is_array());

    let text = lbm(&["policy", "hash", "--example-policy", "file-digest"]);
    assert!(text.status.success(), "{}", stderr(&text));
    let text_out = stdout(&text);
    assert!(text_out.contains("policy_hash"), "{text_out}");
    assert!(text_out.contains(&policy_hash), "{text_out}");

    // Sign a bundle; the envelope reports the verifying key for receivers.
    let out = lbm(&[
        "policy",
        "sign",
        path_str(&bundle),
        "--example-policy",
        "file-digest",
        "--key",
        &seed,
        "--signer",
        "policy@lbm.example",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "policy sign");
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["data"]["policy_hash"], policy_hash.as_str());
    assert_eq!(doc["data"]["signer_id"], "policy@lbm.example");
    assert_eq!(doc["data"]["algorithm"], 1);
    assert_eq!(doc["data"]["signature"].as_str().unwrap().len(), 128);
    assert_eq!(doc["data"]["verifying_key"].as_str().unwrap().len(), 64);
    assert!(bundle.exists());
    let verifying_key = doc["data"]["verifying_key"].as_str().unwrap().to_string();

    // Inspect decodes and reports the same policy and signer.
    let out = lbm(&["policy", "inspect", path_str(&bundle), "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "policy inspect");
    assert_eq!(doc["data"]["policy_hash"], policy_hash.as_str());
    assert_eq!(doc["data"]["signer_id"], "policy@lbm.example");
    assert_eq!(doc["data"]["algorithm"], 1);
    assert_eq!(doc["data"]["policy"]["policy_hash"], policy_hash.as_str());

    let text = lbm(&["policy", "inspect", path_str(&bundle)]);
    assert!(text.status.success(), "{}", stderr(&text));
    assert!(stdout(&text).contains("policy@lbm.example"));

    // Verify with the signer key, a pinned hash and the expected signer id.
    let out = lbm(&[
        "policy",
        "verify",
        path_str(&bundle),
        "--key",
        &verifying_key,
        "--hash",
        &policy_hash,
        "--signer",
        "policy@lbm.example",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["command"], "policy verify");
    assert_eq!(doc["data"]["valid"], true);
    assert_eq!(doc["data"]["key_checked"], true);
    assert_eq!(doc["data"]["hash_checked"], true);

    // Hash pin alone is enough for a receiver that only pins the policy.
    let out = lbm(&[
        "policy",
        "verify",
        path_str(&bundle),
        "--hash",
        &policy_hash,
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["data"]["valid"], true);
    assert_eq!(doc["data"]["key_checked"], false);
    assert_eq!(doc["data"]["hash_checked"], true);

    // A different key must fail closed.
    let stranger_bundle = dir.join("stranger.policy");
    let out = lbm(&[
        "policy",
        "sign",
        path_str(&stranger_bundle),
        "--example-policy",
        "file-digest",
        "--key",
        &"08".repeat(32),
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = lbm(&[
        "policy",
        "verify",
        path_str(&stranger_bundle),
        "--key",
        &verifying_key,
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let doc = parse_json(&out);
    assert_eq!(doc["ok"], false);
    assert!(
        doc["error"]
            .as_str()
            .unwrap()
            .contains("policy bundle verification failed")
    );

    // Wrong pinned hash or wrong expected signer also fail with exit 1.
    let wrong_hash = "00".repeat(32);
    let out = lbm(&[
        "policy",
        "verify",
        path_str(&bundle),
        "--hash",
        &wrong_hash,
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));
    let out = lbm(&[
        "policy",
        "verify",
        path_str(&bundle),
        "--hash",
        &policy_hash,
        "--signer",
        "other@lbm.example",
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(1));

    // Usage errors: no authentication material, missing seed.
    let out = lbm(&["policy", "verify", path_str(&bundle), "--json"]);
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(parse_json(&out)["ok"], false);
    let out = lbm(&[
        "policy",
        "sign",
        path_str(&dir.join("nokey.policy")),
        "--json",
    ]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!dir.join("nokey.policy").exists());

    // A tampered bundle is rejected at decode time.
    let mut bytes = fs::read(&bundle).expect("bundle readable");
    bytes[24] ^= 0x01; // max_fuel field
    let tampered = dir.join("tampered.policy");
    fs::write(&tampered, &bytes).expect("write tampered");
    let out = lbm(&["policy", "inspect", path_str(&tampered), "--json"]);
    assert_eq!(out.status.code(), Some(1));
    let doc = parse_json(&out);
    assert_eq!(doc["ok"], false);
    assert!(
        doc["error"]
            .as_str()
            .unwrap()
            .contains("policy bundle hash does not match")
    );

    // Policy-taking commands can load the signed bundle instead of flags.
    let module = build(&dir, "file-digest");
    let out = lbm(&[
        "verify",
        path_str(&module),
        "--policy-bundle",
        path_str(&bundle),
        "--policy-key",
        &verifying_key,
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["data"]["verdict"], "ACCEPTED");
    assert_eq!(doc["data"]["report"]["policy_hash"], policy_hash.as_str());

    let out = lbm(&[
        "inspect",
        path_str(&module),
        "--policy-bundle",
        path_str(&bundle),
        "--policy-hash",
        &policy_hash,
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let doc = parse_json(&out);
    assert_eq!(doc["data"]["verification"]["accepted"], true);

    // Bundle authentication is mandatory and cannot be mixed with policy flags.
    let out = lbm(&[
        "verify",
        path_str(&module),
        "--policy-bundle",
        path_str(&bundle),
    ]);
    assert_eq!(out.status.code(), Some(2));
    let out = lbm(&[
        "verify",
        path_str(&module),
        "--policy-bundle",
        path_str(&bundle),
        "--policy-key",
        &verifying_key,
        "--max-fuel",
        "10",
    ]);
    assert_eq!(out.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}
