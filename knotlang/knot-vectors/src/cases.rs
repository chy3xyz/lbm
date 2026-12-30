//! Deterministic case catalogue for `knot-vectors/1`.
//!
//! Fixtures are read from `tests/fixtures/knot/`; inline programs are embedded
//! verbatim so every vector is reproducible without a compiler checkout.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde_json::json;

use crate::VectorError;

/// Where a vector's source text comes from.
#[derive(Clone, Debug)]
pub(crate) enum SourceSpec {
    /// Committed `.knot` fixture(s) under `tests/fixtures/knot/`, keyed by
    /// import name (file stem); `entry` names the entry fixture.
    Fixture {
        /// File stem of the entry fixture.
        entry: String,
        /// Linked sources keyed by import name / file stem.
        sources: BTreeMap<String, String>,
    },
    /// Embedded UTF-8 KnotLang source.
    Literal(String),
    /// A large deterministic source generated from `unit.repeat(times)` to
    /// exercise the untrusted-input ceiling without bloating the vector file.
    SyntheticRepeat {
        /// Repeated fragment.
        unit: &'static str,
        /// Repetition count.
        times: usize,
    },
}

/// One vector generator case.
#[derive(Clone, Debug)]
pub(crate) struct VectorCase {
    /// Stable vector id.
    pub(crate) id: String,
    /// Human-readable description.
    pub(crate) description: String,
    /// Vector family (`compile` or `diagnostic`).
    pub(crate) family: String,
    /// Origin label used in `input.origin`.
    pub(crate) origin: String,
    /// Source text specification.
    pub(crate) source: SourceSpec,
    /// Optional host verification policy (default: deny-all pure policy).
    pub(crate) policy: Option<serde_json::Value>,
}

/// Standard three-source preamble used by inline cases.
const PREAMBLE: &str = r#"module "knot.vector.program";
effect PURE;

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
    intent "compute deterministic result";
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

fn with_preamble(body: &str) -> String {
    format!("{PREAMBLE}{body}")
}

const DEFAULT_MAIN: &str = "fn main() -> u64 {\n    return 1;\n}\n";

/// Wildcard host grant equivalent to `knot-cli --grant OPERATION[:REV[:QUOTA]]`.
fn wildcard_grant(operation: &str, revocation_id: &str, quota: u64) -> serde_json::Value {
    json!({
        "capability_id": "*",
        "resource_id": "*",
        "operation": operation,
        "scope": "*",
        "quota": quota,
        "expiry": 0,
        "delegation_policy": 1,
        "revocation_id": revocation_id,
    })
}

fn cap_policy() -> serde_json::Value {
    json!({
        "allowed_effects": ["PURE", "FS_READ"],
        "allowed_capabilities": [wildcard_grant("FILE_READ", "rev-vector", 1)],
        "max_fuel": 1000000,
        "max_memory": 1048576,
    })
}

const OPERATORS: &str = r#"fn main() -> u64 {
    let a: u64 = 30;
    let b: u64 = 7;
    let sum: u64 = a + b * 2;
    let diff: u64 = sum - 5;
    let rem: u64 = diff % 4;
    let eq: bool = rem != 3;
    let le: bool = rem <= 9 && !eq || b >= a;
    if le {
        return diff / b + rem;
    } else {
        return 0;
    }
}
"#;

const CONTROL_FLOW: &str = r#"fn pick(flag: bool, x: u64, y: u64) -> u64 {
    if flag {
        return x + 1;
    } else {
        return y * 2;
    }
}
fn main() -> u64 {
    let chosen: bool = true || (1 / 0 == 0);
    let guarded: bool = false && (1 / 0 == 0);
    if chosen || guarded {
        return pick(true, 10, 9);
    } else {
        return pick(false, 10, 9);
    }
}
"#;

const MULTI_FUNCTION: &str = r#"fn main() -> u64 {
    return double(add(3, 4)) + 1;
}
fn add(x: u64, y: u64) -> u64 {
    return x + y;
}
fn double(x: u64) -> u64 {
    return x * 2;
}
"#;

const HASH_BUILTIN: &str = r#"fn main() -> hash256 {
    return hash(b"knot golden vector");
}
"#;

const CAP_SOURCE: &str = r#"module "knot.vector.capability";
effect PURE;
effect FS_READ;
capability "reader" FILE_READ "example.txt" quota 1 revocation_id "rev-vector";
budget fuel 50000 memory 32768 timeout 100 input 1024 output 1024 capcalls 2;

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
    intent "read deterministic bytes";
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
fn main() -> bytes {
    return cap(0, b"example.txt");
}
"#;

const STRUCTURED_METADATA: &str = r#"module "knot.vector.metadata";
effect PURE;
budget fuel 50000 memory 32768 timeout 100 input 1024 output 1024 capcalls 1;

type Point {
    x: u64;
    y: [u8; 2];
}
type Status = Ok | Err(u64);

material Counter {
    property value: u64;
    state Ready;
    effect PURE;
    type (u64, hash256);
}
symbol CountView {
    representation Scalar;
    source Counter;
    property view: u64;
}
meaning Compute {
    intent "compute deterministic result";
    scope Counter;
    priority 1;
    authority Declared;
    evidence PURE;
    condition "state = Ready";
}
harmony material_symbol Counter -> CountView {
    mapping "scalar projection";
}
harmony symbol_meaning CountView -> Compute {
    condition "declared intent";
}
harmony material_meaning Counter -> Compute {
    condition "state = Ready";
}
fn main() -> u64 {
    let a: u64 = 5;
    let b: u64 = 6;
    return a * b;
}
"#;

const DIVISION_TRAP: &str = r#"fn main() -> u64 {
    let divisor: u64 = 0;
    return 100 / divisor;
}
"#;

const LEXICAL_ERROR: &str = r#"fn main() -> u64 {
    return 1 @ 2;
}
"#;

const SYNTAX_ERROR: &str = r#"fn main() -> u64 {
    let x: u64 = 1
    return x;
}
"#;

const RESOLUTION_ERROR: &str = r#"fn main() -> u64 {
    return missing_var;
}
"#;

const TYPE_ERROR: &str = r#"fn main() -> u64 {
    return 1 + true;
}
"#;

const DEFERRED_BASE_TYPE: &str = r#"fn main() -> string {
    return "deferred";
}
"#;

const DEFERRED_STRUCT_VALUE: &str = r#"type Point {
    x: u64;
    y: u64;
}
fn main() -> Point {
    return 1;
}
"#;

fn material_without_state() -> String {
    with_preamble(DEFAULT_MAIN).replace("    state Ready;\n", "")
}

fn symbol_invalid_property() -> String {
    with_preamble(DEFAULT_MAIN).replace(
        "    source Counter;\n",
        "    source Counter;\n    property bad: f64;\n",
    )
}

fn meaning_verified_authority() -> String {
    with_preamble(DEFAULT_MAIN).replace("authority Declared;", "authority Verified;")
}

fn harmony_missing_mapping() -> String {
    with_preamble(DEFAULT_MAIN).replace("    mapping \"scalar projection\";\n", "")
}

fn harmony_missing_condition() -> String {
    with_preamble(DEFAULT_MAIN).replace("    condition \"declared intent\";\n", "")
}

fn harmony_state_conflict() -> String {
    with_preamble(DEFAULT_MAIN).replace(
        "    condition \"pure state\";\n}\n\nharmony material_symbol",
        "    condition \"state = Blocked\";\n}\n\nharmony material_symbol",
    )
}

fn harmony_missing_relation() -> String {
    with_preamble(DEFAULT_MAIN).replace(
        "harmony material_meaning Counter -> Compute {\n    condition \"pure state\";\n}\n\n",
        "",
    )
}

fn cap_without_grant() -> String {
    CAP_SOURCE.to_string()
}

/// The complete deterministic vector case catalogue.
pub(crate) fn cases(root: &Path) -> Result<Vec<VectorCase>, VectorError> {
    let mut vectors = fixture_cases(root)?;
    vectors.extend(vec![
        VectorCase {
            id: "compile/operators".to_string(),
            description: "Arithmetic, comparison, equality and short-circuit boolean operators".to_string(),
            family: "compile".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(OPERATORS)),
            policy: None,
        },
        VectorCase {
            id: "compile/control-flow".to_string(),
            description: "Nested if/else join blocks with short-circuit guards and helper call".to_string(),
            family: "compile".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(CONTROL_FLOW)),
            policy: None,
        },
        VectorCase {
            id: "compile/multi-function".to_string(),
            description: "Multiple functions with main declared before helpers (deterministic entry mapping)".to_string(),
            family: "compile".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(MULTI_FUNCTION)),
            policy: None,
        },
        VectorCase {
            id: "compile/hash-builtin".to_string(),
            description: "Built-in hash(bytes) returning hash256".to_string(),
            family: "compile".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(HASH_BUILTIN)),
            policy: None,
        },
        VectorCase {
            id: "compile/cap-authorization".to_string(),
            description: "Declared FILE_READ capability and budget accepted under an explicit host grant".to_string(),
            family: "compile".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(CAP_SOURCE.to_string()),
            policy: Some(cap_policy()),
        },
        VectorCase {
            id: "compile/structured-type-metadata".to_string(),
            description: "Structured type declarations and provenance retained as metadata while only executable types lower".to_string(),
            family: "compile".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(STRUCTURED_METADATA.to_string()),
            policy: None,
        },
        VectorCase {
            id: "compile/division-trap".to_string(),
            description: "Valid module that traps at runtime on division by zero".to_string(),
            family: "compile".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(DIVISION_TRAP)),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/lexical-k001".to_string(),
            description: "Unrecognized character in expression reports K001".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(LEXICAL_ERROR)),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/syntax-k101".to_string(),
            description: "Missing semicolon reports K101 at the offending token".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(SYNTAX_ERROR)),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/unresolved-name-k201".to_string(),
            description: "Unresolved identifier reports K201".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(RESOLUTION_ERROR)),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/type-mismatch-k301".to_string(),
            description: "Adding u64 and bool violates strict typing and reports K301".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(TYPE_ERROR)),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/deferred-base-type-k301".to_string(),
            description: "DEFERRED non-executable string return type and string literal report K301".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(DEFERRED_BASE_TYPE)),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/deferred-struct-value-k301".to_string(),
            description: "DEFERRED value-level struct type in executable signature reports K301".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(with_preamble(DEFERRED_STRUCT_VALUE)),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/material-k401".to_string(),
            description: "Material without a declared state violates H1 and reports K401".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(material_without_state()),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/symbol-k501".to_string(),
            description: "Symbol with a non-executable property type violates H2 and reports K501".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(symbol_invalid_property()),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/meaning-k601".to_string(),
            description: "Meaning claiming Verified authority is rejected by the compiler with K601".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(meaning_verified_authority()),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/harmony-h4-k701".to_string(),
            description: "Material-symbol relation lacking a mapping violates H4 and reports K701".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(harmony_missing_mapping()),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/harmony-h5-k702".to_string(),
            description: "Symbol-meaning relation lacking a condition violates H5 and reports K702".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(harmony_missing_condition()),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/harmony-h6-k703".to_string(),
            description: "Meaning condition contradicting material state violates H6 and reports K703".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(harmony_state_conflict()),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/harmony-h7-k704".to_string(),
            description: "Missing mandatory material-meaning relation violates H7 and reports K704".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(harmony_missing_relation()),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/capability-ungranted-k1001".to_string(),
            description: "Capability call under the default deny-all pure policy is rejected by the independent verifier (K1001)".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::Literal(cap_without_grant()),
            policy: None,
        },
        VectorCase {
            id: "diagnostic/source-size-k001".to_string(),
            description: "Source above the 4 MiB untrusted-input ceiling is rejected before lexing (K001)".to_string(),
            family: "diagnostic".to_string(),
            origin: "inline".to_string(),
            source: SourceSpec::SyntheticRepeat {
                unit: "// padding line for untrusted-input boundary check\n",
                times: 100_000,
            },
            policy: None,
        },
    ]);
    Ok(vectors)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            collect_files(&path, out)?;
        } else if path.extension().and_then(|value| value.to_str()) == Some("knot") {
            out.push(path);
        }
    }
    Ok(())
}

fn quoted_after(keyword: &str, text: &str) -> Option<String> {
    let position = text.find(keyword)?;
    let rest = &text[position + keyword.len()..];
    let opening = rest.find('"')?;
    let after = &rest[opening + 1..];
    let closing = after.find('"')?;
    Some(after[..closing].to_string())
}

fn imports_of(text: &str) -> Vec<String> {
    text.split("import ")
        .skip(1)
        .filter_map(|fragment| quoted_after("", fragment))
        .collect()
}

/// Discover every committed `.knot` fixture and its transitive imports.
fn fixture_cases(root: &Path) -> Result<Vec<VectorCase>, VectorError> {
    let dir = root.join("tests/fixtures/knot");
    let mut paths = Vec::new();
    collect_files(&dir, &mut paths).map_err(|source| VectorError::Read {
        path: dir.clone(),
        source,
    })?;
    paths.sort();
    let mut by_stem: BTreeMap<String, (PathBuf, String)> = BTreeMap::new();
    for path in paths {
        let stem = path
            .file_stem()
            .and_then(|value| value.to_str())
            .ok_or_else(|| VectorError::Schema {
                detail: format!("non-UTF-8 fixture name: {}", path.display()),
            })?
            .to_string();
        let text = fs::read_to_string(&path).map_err(|source| VectorError::Read {
            path: path.clone(),
            source,
        })?;
        // Normalize CRLF to LF so golden vectors are byte-identical across
        // platforms even when a checkout converts `.knot` line endings.
        by_stem.insert(stem, (path, text.replace("\r\n", "\n")));
    }
    let mut result = Vec::new();
    for (entry, (path, _)) in &by_stem {
        let mut sources = BTreeMap::new();
        let mut queue = vec![entry.clone()];
        while let Some(name) = queue.pop() {
            if sources.contains_key(&name) {
                continue;
            }
            let Some((_, text)) = by_stem.get(&name) else {
                // Unresolved imports are kept as diagnostics by the compiler.
                continue;
            };
            for dependency in imports_of(text) {
                queue.push(dependency);
            }
            sources.insert(name, text.clone());
        }
        let rel = path
            .strip_prefix(&dir)
            .unwrap_or(path)
            .to_string_lossy()
            .replace('\\', "/");
        let stem = path
            .file_stem()
            .and_then(|value| value.to_str())
            .unwrap_or(entry)
            .to_string();
        result.push(VectorCase {
            id: if rel == "hello.knot" {
                "fixture/hello".to_string()
            } else {
                format!("fixture/{}", rel.trim_end_matches(".knot"))
            },
            description: format!(
                "Committed fixture {rel} ({} linked module(s))",
                sources.len()
            ),
            family: "compile".to_string(),
            origin: format!("tests/fixtures/knot/{rel}"),
            source: SourceSpec::Fixture {
                entry: stem,
                sources,
            },
            policy: None,
        });
    }
    Ok(result)
}
