//! Invocation of an external SMT solver on an exported obligation (ADR-016).
//!
//! [`solve_with_solver`] renders the SMT-LIB2 script from [`crate::smtlib2`],
//! appends a `(get-value ...)` query for the function's parameters, spawns the
//! configured solver and interprets its answer:
//!
//! * `unsat` — the violation condition is unsatisfiable, so the property holds
//!   for every 64-bit input: [`SolverOutcome::Proved`].
//! * `sat` — the solver's model is parsed into concrete inputs and then
//!   **validated against the reference interpreter**; only a model that
//!   actually reproduces a violation is reported as
//!   [`SolverOutcome::Refuted`]. A solver answer is never trusted blindly.
//! * `unknown` — reported as [`SolverOutcome::Unknown`] with the solver's
//!   reason text.
//!
//! The solver is an external process and is not part of the trusted computing
//! base: its answer is evidence, and a `sat` answer is re-established by
//! execution before it is accepted.

use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use lbm_core::FunctionId;
use lbm_interpreter::Value;
use lbm_types::TypeKind;
use lbm_verifier::VerifiedModule;

use crate::{Counterexample, ProofError, Property, bmc, smtlib2, validate_target};

/// How to invoke the external solver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolverConfig {
    /// Executable name or path (for example `z3` or `cvc5`).
    pub command: String,
    /// Arguments passed before the script is written to stdin.
    pub args: Vec<String>,
    /// Wall-clock limit for the solver process. When exceeded the process is
    /// killed and the call fails with [`ProofError::Solver`].
    pub timeout: Option<Duration>,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            command: "z3".to_string(),
            args: vec!["-in".to_string()],
            timeout: Some(Duration::from_secs(30)),
        }
    }
}

/// Answer of an external solver after validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SolverOutcome {
    /// Solver answered `unsat`: the property holds for every 64-bit input.
    Proved,
    /// Solver answered `sat` with a model that reproduces a violation on the
    /// reference interpreter.
    Refuted(Counterexample),
    /// Solver answered `unknown` (or could not decide within its own limits).
    Unknown(String),
}

/// Run the SMT obligation for `(module, function, property)` through the
/// external solver described by `config`.
pub fn solve_with_solver(
    module: &VerifiedModule,
    function: FunctionId,
    property: &Property,
    config: &SolverConfig,
) -> Result<SolverOutcome, ProofError> {
    validate_target(module, function)?;
    let ir = module.module().module();
    let target = ir
        .function(function)
        .ok_or(ProofError::MissingFunction(function))?;
    // smtlib2 already rejects non-u64 parameters; collect their names here.
    let mut param_names = Vec::new();
    for (index, ty) in target.signature.params.iter().enumerate() {
        match ir.types.get(*ty).map(|definition| &definition.kind) {
            Some(TypeKind::U64) => param_names.push(format!("p{index}")),
            _ => {
                return Err(ProofError::Unsupported(
                    "SMT solver invocation supports u64 parameters only".into(),
                ));
            }
        }
    }
    let mut script = smtlib2(module, function, property)?;
    if !param_names.is_empty() {
        script.push_str(&format!("(get-value ({}))\n", param_names.join(" ")));
    }

    let mut command = Command::new(&config.command);
    command
        .args(&config.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| {
        ProofError::Solver(format!("cannot start solver `{}`: {error}", config.command))
    })?;

    // Feed the script from a helper thread so a large obligation cannot block
    // the parent while it watches the wall clock.
    let stdin = child.stdin.take();
    let writer_script = script;
    let writer = thread::spawn(move || -> std::io::Result<()> {
        if let Some(mut stdin) = stdin {
            stdin.write_all(writer_script.as_bytes())?;
            stdin.flush()?;
        }
        Ok(())
    });
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let stdout_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = stdout.as_mut() {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });
    let stderr_reader = thread::spawn(move || {
        let mut buffer = Vec::new();
        if let Some(pipe) = stderr.as_mut() {
            let _ = pipe.read_to_end(&mut buffer);
        }
        buffer
    });

    let deadline = config.timeout.map(|limit| Instant::now() + limit);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if deadline.is_some_and(|limit| Instant::now() >= limit) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(ProofError::Solver(format!(
                        "solver `{}` exceeded the configured timeout",
                        config.command
                    )));
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ProofError::Solver(format!(
                    "cannot wait for solver `{}`: {error}",
                    config.command
                )));
            }
        }
    };
    // The process exited; the writer only observes a broken pipe at worst.
    let _ = writer.join();
    let stdout = stdout_reader.join().unwrap_or_default();
    let stderr = stderr_reader.join().unwrap_or_default();
    let stdout_text = String::from_utf8_lossy(&stdout);
    let stderr_text = String::from_utf8_lossy(&stderr);

    let mut lines = stdout_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let answer = match lines.next() {
        Some(answer) => answer,
        None => {
            return Err(ProofError::Solver(format!(
                "solver `{}` produced no answer (status {status}): {}",
                config.command,
                excerpt(&stderr_text)
            )));
        }
    };
    if answer == "unsat" {
        return Ok(SolverOutcome::Proved);
    }
    if answer == "unknown" {
        let reason = lines.collect::<Vec<_>>().join(" ");
        return Ok(SolverOutcome::Unknown(if reason.is_empty() {
            "solver answered unknown".into()
        } else {
            reason
        }));
    }
    if answer != "sat" {
        return Err(ProofError::Solver(format!(
            "unexpected solver answer `{}` (status {status}): {}",
            excerpt(answer),
            excerpt(&stderr_text)
        )));
    }
    if param_names.is_empty() {
        // No parameters: the only input is the empty tuple.
        return match bmc::counterexample_for_inputs(module, function, property, &[])? {
            Some(counterexample) => Ok(SolverOutcome::Refuted(counterexample)),
            None => Err(ProofError::Solver(
                "solver reported sat but the violation did not reproduce".into(),
            )),
        };
    }
    let model_text = stdout_text
        .split_once('\n')
        .map(|(_, rest)| rest)
        .unwrap_or("");
    let mut inputs = Vec::with_capacity(param_names.len());
    for name in &param_names {
        let raw = model_value(model_text, name).ok_or_else(|| {
            ProofError::Solver(format!(
                "solver reported sat but no value for `{name}` was found in the model"
            ))
        })?;
        let value = parse_bitvec(&raw).ok_or_else(|| {
            ProofError::Solver(format!("unrecognised model value `{raw}` for `{name}`"))
        })?;
        inputs.push(Value::U64(value));
    }
    match bmc::counterexample_for_inputs(module, function, property, &inputs)? {
        Some(counterexample) => Ok(SolverOutcome::Refuted(counterexample)),
        None => Err(ProofError::Solver(
            "solver reported sat but its model does not reproduce the violation".into(),
        )),
    }
}

fn excerpt(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() > 200 {
        let short: String = trimmed.chars().take(200).collect();
        format!("{short}...")
    } else {
        trimmed.to_string()
    }
}

/// Find the value token of `name` in an SMT model such as
/// `((p0 #x0000000000000002) (p1 #x0000000000000005))` or a cvc5 model
/// `( (define-fun p0 () (_ BitVec 64) #x...) ... )`.
fn model_value(model: &str, name: &str) -> Option<String> {
    // Scan for the parameter name as a whole token, then look for the value
    // token that follows. This handles both get-value pairs and define-fun
    // forms without depending on a specific solver's layout.
    let bytes = model.as_bytes();
    let needle = name.as_bytes();
    let mut cursor = 0usize;
    while let Some(relative) = model[cursor..].find(name) {
        let start = cursor + relative;
        let end = start + needle.len();
        let before_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        let after_ok = end >= bytes.len() || !is_ident_byte(bytes[end]);
        cursor = end;
        if !before_ok || !after_ok {
            continue;
        }
        let tail = &model[end..];
        let tokens: Vec<&str> = tail
            .split(|ch: char| ch.is_whitespace() || ch == '(' || ch == ')')
            .map(str::trim)
            .filter(|token| !token.is_empty())
            .collect();
        // Prefer an explicit bit-vector literal; a decimal numeral only as a
        // fallback (solver models may mention widths such as `BitVec 64`).
        if let Some(bitvec) = tokens
            .iter()
            .find(|token| token.starts_with("#x") || token.starts_with("#b"))
        {
            return Some((*bitvec).to_string());
        }
        if let Some(decimal) = tokens
            .iter()
            .find(|token| token.chars().all(|ch| ch.is_ascii_digit()))
        {
            return Some((*decimal).to_string());
        }
    }
    None
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-'
}

/// Decode an SMT bit-vector literal (`#x...`, `#b...`) or decimal numeral.
fn parse_bitvec(token: &str) -> Option<u64> {
    if let Some(hex) = token.strip_prefix("#x") {
        u64::from_str_radix(hex, 16).ok()
    } else if let Some(binary) = token.strip_prefix("#b") {
        u64::from_str_radix(binary, 2).ok()
    } else {
        token.parse::<u64>().ok()
    }
}
