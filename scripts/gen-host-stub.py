#!/usr/bin/env python3
"""Generate fail-closed Python and Rust host stubs from LBM02SC inspect JSON.

Usage:
  python3 scripts/gen-host-stub.py --inspect <inspect.json> [--out <dir>] [--lang python|rust|all]
  python3 scripts/gen-host-stub.py --source <file.knot> [--out <dir>] [--lang python|rust|all]
  python3 scripts/gen-host-stub.py --self-test

The generator reads `entry_signature`, `input_template`, `module_hash`,
`semantic_contract_hash` and `abi_version` from `knot inspect --target
lbm02-sc --json` (or `lbm-sc-cli inspect`), fails closed on any malformed
envelope, and emits host skeletons that verify the full `knot run` evidence
envelope without fabricating evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAX_DEPTH = 32
MAX_ARRAY_LEN = 4096
MAX_VALUE_BYTES = 1024 * 1024
MAX_INPUT_NODES = 65536
SCALARS = frozenset(("unit", "bool", "u64", "bytes", "hash256"))
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX_BYTES_RE = re.compile(r"^0x([0-9a-f]{2})*$")
HASH256_RE = re.compile(r"^0x[0-9a-f]{64}$")
def locate_default_knot() -> Path:
    """Resolve the built `knot` binary across Unix and Windows toolchains."""
    for profile in ("debug", "release"):
        for name in ("knot", "knot.exe"):
            candidate = ROOT / "target" / profile / name
            if candidate.is_file():
                return candidate
    return ROOT / "target" / "debug" / ("knot.exe" if os.name == "nt" else "knot")


KNOT_DEFAULT = locate_default_knot()
FIXTURE_PRIMARY = ROOT / "tests" / "fixtures" / "knot-sc" / "typed-input" / "main.knot"
FIXTURE_FALLBACK = ROOT / "examples" / "knotlang" / "04-structured-domain" / "main.knot"
TRAP_SOURCE = ROOT / "examples" / "knotlang" / "04-structured-domain" / "main.knot"


class GenError(RuntimeError):
    pass


def fail(message: str) -> None:
    raise GenError(message)


def no_duplicate_keys(pairs: list[tuple[str, object]]) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            fail("duplicate JSON key: " + key)
        out[key] = value
    return out


def load_json_file(path: Path, label: str) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        fail("cannot read " + label + " " + str(path) + ": " + str(exc))
    try:
        doc = json.loads(text, object_pairs_hook=no_duplicate_keys)
    except (ValueError, GenError) as exc:
        fail("invalid " + label + " JSON: " + str(exc))
    if not isinstance(doc, dict):
        fail(label + " JSON root must be an object")
    return doc


def is_exact_int(value: object, low: int = 0, high: int | None = None) -> bool:
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    if value < low:
        return False
    return high is None or value <= high


def split_top_level(text: str, sep: str) -> list[str]:
    """Split canonical tuple/array type expressions at depth 0 only."""
    parts: list[str] = []
    depth = 0
    i = 0
    start = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
            if depth < 0:
                fail("unbalanced brackets in type expression: " + text)
        elif depth == 0 and ch == sep[0]:
            if not text.startswith(sep, i):
                fail("non-canonical separator in type expression: " + text)
            parts.append(text[start:i])
            i += len(sep)
            start = i
            continue
        i += 1
    if depth != 0:
        fail("unbalanced brackets in type expression: " + text)
    parts.append(text[start:])
    if any(part != part.strip() or not part for part in parts):
        fail("non-canonical spacing in type expression: " + text)
    return parts


def parse_type_expr(text: str) -> tuple:
    if not isinstance(text, str) or not text or text != text.strip():
        fail("illegal type expression: " + repr(text))
    return _parse_type_expr(text, 0)


def _parse_type_expr(text: str, depth: int) -> tuple:
    if depth > MAX_DEPTH:
        fail("type expression depth exceeds MAX_DEPTH (" + str(MAX_DEPTH) + "): " + text)
    if text in SCALARS:
        return ("scalar", text)
    if text.startswith("(") and text.endswith(")"):
        inner = text[1:-1]
        parts = split_top_level(inner, ", ")
        if len(parts) < 2:
            fail("tuple type expression requires at least 2 elements: " + text)
        return ("tuple", tuple(_parse_type_expr(part, depth + 1) for part in parts))
    if text.startswith("[") and text.endswith("]"):
        parts = split_top_level(text[1:-1], "; ")
        if len(parts) != 2 or not parts[1].isdigit():
            fail("array type expression must be `[T; N]`: " + text)
        length = int(parts[1])
        if length < 1 or length > MAX_ARRAY_LEN:
            fail("array length out of range in type expression: " + text)
        return ("array", _parse_type_expr(parts[0], depth + 1), length)
    if IDENT_RE.fullmatch(text):
        return ("named", text)
    fail("illegal type expression: " + text)
    raise AssertionError("unreachable")


class TemplateBudget:
    def __init__(self) -> None:
        self.nodes = 0

    def consume(self, path: str, depth: int) -> None:
        self.nodes += 1
        if self.nodes > MAX_INPUT_NODES:
            fail("input template exceeds MAX_INPUT_NODES (" + str(MAX_INPUT_NODES) + ") at " + path)
        if depth > MAX_DEPTH:
            fail("input template depth exceeds MAX_DEPTH (" + str(MAX_DEPTH) + ") at " + path)


def validate_hex_string(value: object, label: str) -> None:
    if not isinstance(value, str) or not HEX_BYTES_RE.fullmatch(value):
        fail("non-canonical hex at " + label + " (need lowercase `0x` + even hex digits)")
    if len(value) - 2 > MAX_VALUE_BYTES * 2:
        fail("hex string exceeds MAX_VALUE_BYTES at " + label)


def validate_template_value(value: object, node: tuple, path: str, depth: int, budget: TemplateBudget) -> None:
    budget.consume(path, depth)
    kind = node[0]
    if kind == "scalar":
        scalar = node[1]
        if scalar == "unit":
            if value is not None:
                fail("expected null for unit at " + path)
        elif scalar == "bool":
            if not isinstance(value, bool):
                fail("expected boolean at " + path)
        elif scalar == "u64":
            if not is_exact_int(value, 0, (1 << 64) - 1):
                fail("expected u64 integer at " + path)
        elif scalar == "bytes":
            validate_hex_string(value, path)
        elif scalar == "hash256":
            if not isinstance(value, str) or not HASH256_RE.fullmatch(value):
                fail("expected lowercase `0x` + 64 hex digits for hash256 at " + path)
    elif kind == "tuple":
        if not isinstance(value, list) or len(value) != len(node[1]):
            fail("expected tuple of " + str(len(node[1])) + " values at " + path)
        for idx, (item, sub) in enumerate(zip(value, node[1])):
            validate_template_value(item, sub, path + "[" + str(idx) + "]", depth + 1, budget)
    elif kind == "array":
        if not isinstance(value, list) or len(value) != node[2]:
            fail("expected array of " + str(node[2]) + " values at " + path)
        for idx, item in enumerate(value):
            validate_template_value(item, node[1], path + "[" + str(idx) + "]", depth + 1, budget)
    elif kind == "named":
        validate_named_value(value, path, depth, budget)
    else:
        fail("unknown type node at " + path)


def validate_named_value(value: object, path: str, depth: int, budget: TemplateBudget) -> None:
    budget.consume(path, depth)
    if isinstance(value, dict):
        if "case" in value:
            if set(value) - {"case", "payload"}:
                fail("enum object has unknown key at " + path)
            case = value["case"]
            if not isinstance(case, str) or not IDENT_RE.fullmatch(case):
                fail("enum `case` must be an identifier at " + path)
            if "payload" in value:
                validate_named_value(value["payload"], path + ".payload", depth + 1, budget)
        else:
            for key, item in value.items():
                if not isinstance(key, str) or not IDENT_RE.fullmatch(key):
                    fail("invalid struct field name at " + path)
                validate_named_value(item, path + "." + key, depth + 1, budget)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            validate_named_value(item, path + "[" + str(idx) + "]", depth + 1, budget)
    elif isinstance(value, str):
        validate_hex_string(value, path)
    elif value is None or isinstance(value, bool) or is_exact_int(value, 0, (1 << 64) - 1):
        return
    else:
        fail("non-canonical value at " + path)


def validate_inspect(doc: dict) -> dict:
    for field in ("abi_version", "entry_signature", "input_template", "module_hash", "semantic_contract_hash"):
        if field not in doc:
            fail("inspect JSON missing required field: " + field)
    if "ok" in doc and doc["ok"] is not True:
        fail("inspect envelope reports ok != true")
    abi = doc["abi_version"]
    if abi != 2 or isinstance(abi, bool):
        fail("inspect abi_version != 2 (Stage A requires 2)")
    if "magic" in doc and doc["magic"] != "LBM02SC0":
        fail("inspect magic is not LBM02SC0")
    for field in ("module_hash", "semantic_contract_hash"):
        if not isinstance(doc[field], str) or not HEX64_RE.fullmatch(doc[field]):
            fail("inspect " + field + " is not canonical lowercase 64-hex")

    sig = doc["entry_signature"]
    if not isinstance(sig, dict):
        fail("entry_signature must be an object")
    for field in ("entry_function", "name", "params", "returns"):
        if field not in sig:
            fail("entry_signature missing field: " + field)
    entry_idx = sig["entry_function"]
    if entry_idx != 0 or isinstance(entry_idx, bool):
        fail("entry_signature.entry_function must be 0")
    if not isinstance(sig["name"], str) or not IDENT_RE.fullmatch(sig["name"]):
        fail("entry_signature.name must be an identifier")
    if not isinstance(sig["params"], list):
        fail("entry_signature.params must be an array")
    nodes = tuple(parse_type_expr(expr) for expr in sig["params"])
    parse_type_expr(sig["returns"])

    template = doc["input_template"]
    if not isinstance(template, list) or len(template) != len(nodes):
        fail("input_template length does not match entry_signature.params arity")
    budget = TemplateBudget()
    for idx, (value, node) in enumerate(zip(template, nodes)):
        validate_template_value(value, node, "input_template[" + str(idx) + "]", 0, budget)

    inspected_file = doc.get("file", "")
    binary_default = inspected_file if isinstance(inspected_file, str) and inspected_file.endswith(".lbm02sc") else ""
    return {
        "module_hash": doc["module_hash"],
        "semantic_contract_hash": doc["semantic_contract_hash"],
        "entry_signature": sig,
        "input_template": template,
        "inspected_file": inspected_file if isinstance(inspected_file, str) else "",
        "binary_default": binary_default,
    }


def rust_string_inner(text: str) -> str:
    """Escape text for inclusion inside a Rust double-quoted string literal."""
    return json.dumps(text, ensure_ascii=True)[1:-1]


def py_string_inner(text: str) -> str:
    """Escape text for inclusion inside a Python double-quoted string literal."""
    return json.dumps(text, ensure_ascii=True)[1:-1]


def py_literal(value: object) -> str:
    if value is None:
        return "None"
    if isinstance(value, bool):
        return "True" if value else "False"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=True)
    if isinstance(value, list):
        return "[" + ", ".join(py_literal(item) for item in value) + "]"
    if isinstance(value, dict):
        return "{" + ", ".join(json.dumps(k, ensure_ascii=True) + ": " + py_literal(v)
                               for k, v in value.items()) + "}"
    fail("unsupported Python literal: " + repr(value))
    raise AssertionError("unreachable")


PYTHON_TEMPLATE = '''#!/usr/bin/env python3
"""Generated host stub for LBM02SC module (do not edit by hand).

Generated by scripts/gen-host-stub.py from `knot inspect --target lbm02-sc --json`.
It binds the inspected module identity, verifies every `knot run` evidence
envelope (including recomputing evidence_digest) and never fabricates evidence.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

KNOT_DEFAULT = "@@KNOT_DEFAULT@@"
BINARY_DEFAULT = "@@BINARY_DEFAULT@@"
INSPECTED_FILE = "@@INSPECTED_FILE@@"
ABI_VERSION = 2
MODULE_HASH = "@@MODULE_HASH@@"
SEMANTIC_CONTRACT_HASH = "@@SEMANTIC_CONTRACT_HASH@@"
ENTRY_SIGNATURE = @@ENTRY_SIGNATURE_JSON@@
DEFAULT_INPUT = @@INPUT_TEMPLATE_JSON@@
EVIDENCE_HASH_DOMAIN = "LBM02SC-EVIDENCE-V0.1"
EVIDENCE_FIELDS = (
    "abi_version", "emitted_count", "fuel_consumed", "memory_peak",
    "module_hash", "outputs_count", "outputs_digest", "policy_hash",
    "semantic_contract_hash", "status", "timestamp", "verifier_version",
)
HEX64 = frozenset("0123456789abcdef")
TRAP_PREFIX = "TRAPPED("
TRAP_SUFFIX = ")"


class StubError(RuntimeError):
    pass


def no_duplicate_keys(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise StubError("duplicate JSON key: " + key)
        obj[key] = value
    return obj


def parse_json(text, label):
    try:
        return json.loads(text, object_pairs_hook=no_duplicate_keys)
    except (ValueError, StubError) as exc:
        raise StubError("invalid " + label + ": " + str(exc)) from exc


def is_hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(ch in HEX64 for ch in value)


def require_u64(value, label):
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > (1 << 64) - 1:
        raise StubError(label + " must be a u64 integer")
    return value


def json_string(value):
    out = ['"']
    for ch in value:
        if ch == '"':
            out.append('\\\\"')
        elif ch == "\\\\":
            out.append("\\\\\\\\")
        elif ch == "\\n":
            out.append("\\\\n")
        elif ch == "\\r":
            out.append("\\\\r")
        elif ch == "\\t":
            out.append("\\\\t")
        elif ord(ch) < 0x20:
            out.append("\\\\u%04x" % ord(ch))
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def canonical_evidence_json(evidence):
    if set(evidence) != set(EVIDENCE_FIELDS):
        raise StubError("evidence field set mismatch")
    parts = []
    for field in EVIDENCE_FIELDS:
        value = evidence[field]
        if isinstance(value, str):
            parts.append(json_string(field) + ":" + json_string(value))
        else:
            parts.append(json_string(field) + ":" + str(require_u64(value, "evidence." + field)))
    return "{" + ",".join(parts) + "}"


def compute_evidence_digest(evidence):
    canonical = canonical_evidence_json(evidence)
    preimage = EVIDENCE_HASH_DOMAIN.encode("utf-8") + canonical.encode("utf-8")
    return hashlib.sha256(preimage).hexdigest()


def validate_run_envelope(envelope, exit_code):
    if not isinstance(envelope, dict):
        raise StubError("run envelope must be a JSON object")
    ok = envelope.get("ok")
    if ok is not True and ok is not False:
        raise StubError("run envelope missing boolean `ok`")
    abi = envelope.get("abi_version")
    if abi != ABI_VERSION or isinstance(abi, bool):
        raise StubError("run envelope abi_version != 2")
    digest = envelope.get("evidence_digest")
    if not is_hex64(digest):
        raise StubError("run envelope evidence_digest is not canonical lowercase 64-hex")
    evidence = envelope.get("evidence")
    if not isinstance(evidence, dict):
        raise StubError("run envelope missing evidence object (nothing to verify)")
    ev_abi = evidence.get("abi_version")
    if ev_abi != ABI_VERSION or isinstance(ev_abi, bool):
        raise StubError("evidence abi_version != 2")
    if evidence.get("module_hash") != MODULE_HASH:
        raise StubError("evidence module_hash differs from inspected module")
    if evidence.get("semantic_contract_hash") != SEMANTIC_CONTRACT_HASH:
        raise StubError("evidence semantic_contract_hash differs from inspected module")
    for field in ("policy_hash", "outputs_digest"):
        if not is_hex64(evidence.get(field)):
            raise StubError("evidence." + field + " is not canonical lowercase 64-hex")
    for field in ("emitted_count", "fuel_consumed", "memory_peak", "outputs_count", "timestamp"):
        require_u64(evidence.get(field), "evidence." + field)
    status = evidence.get("status")
    verifier_version = evidence.get("verifier_version")
    if not isinstance(status, str) or not isinstance(verifier_version, str):
        raise StubError("evidence status / verifier_version must be strings")
    outputs = envelope.get("outputs")
    if not isinstance(outputs, list) or len(outputs) != evidence["outputs_count"]:
        raise StubError("run outputs missing or count differs from evidence.outputs_count")
    trap_code = None
    if status.startswith(TRAP_PREFIX) and status.endswith(TRAP_SUFFIX):
        trap_code = status[len(TRAP_PREFIX):-len(TRAP_SUFFIX)]
        if not trap_code.startswith("SC-T"):
            raise StubError("invalid trap classification: " + status)
    elif status != "RETURNED":
        raise StubError("unexpected evidence status: " + status)
    recomputed = compute_evidence_digest(evidence)
    if recomputed != digest:
        raise StubError("evidence_digest mismatch: recomputed " + recomputed + ", got " + digest)
    if ok:
        if exit_code != 0:
            raise StubError("ok=true but knot exited with " + str(exit_code))
        if trap_code is not None:
            raise StubError("ok=true but evidence reports trap " + trap_code)
    else:
        if exit_code == 0:
            raise StubError("ok=false (trap) but knot exited with 0")
        if trap_code is None:
            raise StubError("ok=false without a TRAPPED(SC-Tnnn) evidence envelope")
        if outputs or evidence["outputs_count"] != 0:
            raise StubError("trapped run must have empty outputs")
    return evidence


def load_input(raw):
    if raw is None:
        return DEFAULT_INPUT
    text = raw.strip()
    if text.startswith("["):
        return parse_json(text, "input JSON")
    path = Path(text)
    if not path.is_file():
        raise StubError("--input must be a JSON array or an existing file: " + text)
    return parse_json(path.read_text(encoding="utf-8"), "input file")


def run_kernel(knot, binary, input_value=None, expect_trap=False):
    cmd = [
        knot, "run", "--target", "lbm02-sc", "--json",
        "--input", json.dumps(input_value if input_value is not None else DEFAULT_INPUT,
                              separators=(",", ":")),
        binary,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    envelope = parse_json(proc.stdout, "run JSON stdout (stderr=" + proc.stderr.strip() + ")")
    evidence = validate_run_envelope(envelope, proc.returncode)
    trapped = evidence["status"].startswith(TRAP_PREFIX)
    if expect_trap and not trapped:
        raise StubError("--expect-trap requested but kernel returned normally")
    if not expect_trap and trapped:
        raise StubError("kernel trapped (" + evidence["status"] + "); pass --expect-trap to accept")
    return {
        "ok": envelope["ok"],
        "status": evidence["status"],
        "outputs": envelope["outputs"],
        "evidence_digest": envelope["evidence_digest"],
        "module_hash": evidence["module_hash"],
        "semantic_contract_hash": evidence["semantic_contract_hash"],
        "policy_hash": evidence["policy_hash"],
        "outputs_digest": evidence["outputs_digest"],
        "fuel_consumed": evidence["fuel_consumed"],
        "memory_peak": evidence["memory_peak"],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Generated LBM02SC host stub")
    parser.add_argument("--knot", default=KNOT_DEFAULT)
    parser.add_argument("--binary", default=BINARY_DEFAULT)
    parser.add_argument("--input", default=None, help="typed JSON array literal or path to JSON file")
    parser.add_argument("--expect-trap", action="store_true",
                        help="accept a verified TRAPPED(SC-Tnnn) envelope (ok=false, knot rc=1)")
    args = parser.parse_args(argv)
    binary = args.binary or BINARY_DEFAULT
    if not binary or not Path(binary).is_file():
        parser.error("--binary must point to a compiled LBM02SC binary")
    try:
        summary = run_kernel(args.knot, binary, load_input(args.input), args.expect_trap)
    except (StubError, OSError) as exc:
        print("HOST-STUB FAIL: " + str(exc), file=sys.stderr)
        return 2
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
'''

RUST_TEMPLATE = r'''//! Generated host stub for LBM02SC module (do not edit by hand).
//!
//! Generated by scripts/gen-host-stub.py from `knot inspect --target lbm02-sc --json`.
//! Requires only `std` and `serde_json` (already used by the LBM02SC crates).
//! Verifies the full `knot run` evidence envelope, including recomputing
//! `evidence_digest` with a std-only SHA-256; it never fabricates evidence.

use std::fmt;
use std::process::Command;

use serde_json::Value;

pub const ABI_VERSION: u16 = 2;
pub const MODULE_HASH: &str = "@@MODULE_HASH@@";
pub const SEMANTIC_CONTRACT_HASH: &str = "@@SEMANTIC_CONTRACT_HASH@@";
pub const INSPECTED_FILE: &str = "@@INSPECTED_FILE@@";
pub const INSPECT_JSON: &str = "@@INSPECT_STR@@";
pub const ENTRY_SIGNATURE_JSON: &str = "@@ENTRY_SIGNATURE_STR@@";
pub const DEFAULT_INPUT_JSON: &str = "@@DEFAULT_INPUT_STR@@";
pub const EVIDENCE_HASH_DOMAIN: &[u8] = b"LBM02SC-EVIDENCE-V0.1";

#[derive(Debug)]
pub struct HostError(pub String);

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostError {}

#[derive(Debug, Clone)]
pub struct RunEvidence {
    pub ok: bool,
    pub status: String,
    pub trap_code: Option<String>,
    pub outputs: Vec<Value>,
    pub evidence_digest: String,
    pub module_hash: String,
    pub semantic_contract_hash: String,
    pub policy_hash: String,
    pub outputs_digest: String,
    pub fuel_consumed: u64,
    pub memory_peak: u64,
    pub canonical_evidence: String,
}

#[derive(Debug, Clone)]
pub struct InspectIdentity {
    pub module_hash: String,
    pub semantic_contract_hash: String,
    pub entry_name: String,
    pub param_count: usize,
    pub return_type: String,
}

fn is_ident(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn validate_type_expression(text: &str, depth: usize) -> Result<(), HostError> {
    if depth > 32 {
        return Err(HostError("type expression depth exceeds MAX_DEPTH".to_string()));
    }
    match text {
        "unit" | "bool" | "u64" | "bytes" | "hash256" => Ok(()),
        _ if is_ident(text) => Ok(()),
        _ if text.starts_with('(') && text.ends_with(')') => {
            let inner = &text[1..text.len() - 1];
            let parts: Vec<&str> = inner.split(", ").collect();
            if parts.len() < 2 || parts.iter().any(|p| p.is_empty() || *p != p.trim()) {
                return Err(HostError(format!("illegal tuple type expression: {text}")));
            }
            for part in parts {
                validate_type_expression(part, depth + 1)?;
            }
            Ok(())
        }
        _ if text.starts_with('[') && text.ends_with(']') => {
            let inner = &text[1..text.len() - 1];
            let parts: Vec<&str> = inner.split("; ").collect();
            if parts.len() != 2 {
                return Err(HostError(format!("illegal array type expression: {text}")));
            }
            let len: u64 = parts[1]
                .parse()
                .map_err(|_| HostError(format!("illegal array length: {text}")))?;
            if len == 0 || len > 4096 {
                return Err(HostError(format!("array length out of range: {text}")));
            }
            validate_type_expression(parts[0], depth + 1)
        }
        _ => Err(HostError(format!("illegal type expression: {text}"))),
    }
}

fn validate_canonical_hex_value(value: &Value, label: &str) -> Result<(), HostError> {
    let text = value
        .as_str()
        .ok_or_else(|| HostError(format!("{label} must be a hex string")))?;
    let rest = text
        .strip_prefix("0x")
        .ok_or_else(|| HostError(format!("{label} must start with lowercase `0x`")))?;
    if rest.len() % 2 != 0
        || !rest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(HostError(format!("{label} is not canonical lowercase hex")));
    }
    Ok(())
}

/// Validate an `inspect` envelope and check that it binds the generated constants.
pub fn validate_inspect_envelope(envelope: &Value) -> Result<InspectIdentity, HostError> {
    let obj = require_object(envelope, "inspect envelope")?;
    match obj.get("ok") {
        Some(Value::Bool(true)) | None => {}
        _ => return Err(HostError("inspect envelope reports ok != true".to_string())),
    }
    match obj.get("abi_version").and_then(Value::as_u64) {
        Some(2) => {}
        _ => return Err(HostError("inspect abi_version != 2".to_string())),
    }
    let module_hash = require_hex64(
        obj.get("module_hash")
            .ok_or_else(|| HostError("inspect missing module_hash".to_string()))?,
        "inspect.module_hash",
    )?;
    let semantic_contract_hash = require_hex64(
        obj.get("semantic_contract_hash")
            .ok_or_else(|| HostError("inspect missing semantic_contract_hash".to_string()))?,
        "inspect.semantic_contract_hash",
    )?;
    if module_hash != MODULE_HASH || semantic_contract_hash != SEMANTIC_CONTRACT_HASH {
        return Err(HostError("inspect hashes differ from generated stub constants".to_string()));
    }
    let sig = require_object(
        obj.get("entry_signature")
            .ok_or_else(|| HostError("inspect missing entry_signature".to_string()))?,
        "entry_signature",
    )?;
    match sig.get("entry_function").and_then(Value::as_u64) {
        Some(0) => {}
        _ => return Err(HostError("entry_signature.entry_function must be 0".to_string())),
    }
    let entry_name = sig
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| HostError("entry_signature.name must be a string".to_string()))?
        .to_string();
    if !is_ident(&entry_name) {
        return Err(HostError("entry_signature.name is not an identifier".to_string()));
    }
    let params = sig
        .get("params")
        .and_then(Value::as_array)
        .ok_or_else(|| HostError("entry_signature.params must be an array".to_string()))?;
    let return_type = sig
        .get("returns")
        .and_then(Value::as_str)
        .ok_or_else(|| HostError("entry_signature.returns must be a string".to_string()))?
        .to_string();
    for param in params {
        let expr = param
            .as_str()
            .ok_or_else(|| HostError("entry_signature.params must contain strings".to_string()))?;
        validate_type_expression(expr, 0)?;
    }
    validate_type_expression(&return_type, 0)?;
    let template = obj
        .get("input_template")
        .and_then(Value::as_array)
        .ok_or_else(|| HostError("input_template must be an array".to_string()))?;
    if template.len() != params.len() {
        return Err(HostError("input_template length != entry_signature.params arity".to_string()));
    }
    for (index, (item, expr)) in template.iter().zip(params.iter()).enumerate() {
        let name = expr.as_str().unwrap_or("");
        if name == "hash256" {
            let text = item
                .as_str()
                .ok_or_else(|| HostError(format!("input_template[{index}] must be a string")))?;
            if text.len() != 66 || !text.starts_with("0x") {
                return Err(HostError(format!("input_template[{index}] invalid hash256")));
            }
            validate_canonical_hex_value(item, &format!("input_template[{index}]"))?;
        } else if name == "bytes" {
            validate_canonical_hex_value(item, &format!("input_template[{index}]"))?;
        }
    }
    Ok(InspectIdentity {
        module_hash,
        semantic_contract_hash,
        entry_name,
        param_count: params.len(),
        return_type,
    })
}

/// Parse the inspect envelope captured when this stub was generated.
pub fn parse_embedded_inspect() -> Result<InspectIdentity, HostError> {
    let envelope: Value = serde_json::from_str(INSPECT_JSON)
        .map_err(|e| HostError(format!("invalid embedded inspect JSON: {e}")))?;
    validate_inspect_envelope(&envelope)
}

fn require_object<'a>(
    value: &'a Value,
    label: &str,
) -> Result<&'a serde_json::Map<String, Value>, HostError> {
    value
        .as_object()
        .ok_or_else(|| HostError(format!("{label} must be a JSON object")))
}

fn require_u64(value: &Value, label: &str) -> Result<u64, HostError> {
    value
        .as_u64()
        .ok_or_else(|| HostError(format!("{label} must be a u64 integer")))
}

fn require_hex64(value: &Value, label: &str) -> Result<String, HostError> {
    let text = value
        .as_str()
        .ok_or_else(|| HostError(format!("{label} must be a hex string")))?;
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(HostError(format!("{label} is not canonical lowercase 64-hex")));
    }
    Ok(text.to_string())
}

/// Canonical evidence JSON in the exact field order of lbm_sc_runtime.
pub fn canonical_evidence_json(evidence: &Value) -> Result<String, HostError> {
    let obj = require_object(evidence, "evidence")?;
    let fields = [
        "abi_version",
        "emitted_count",
        "fuel_consumed",
        "memory_peak",
        "module_hash",
        "outputs_count",
        "outputs_digest",
        "policy_hash",
        "semantic_contract_hash",
        "status",
        "timestamp",
        "verifier_version",
    ];
    if obj.len() != fields.len() {
        return Err(HostError("evidence field set mismatch".to_string()));
    }
    let mut parts = Vec::with_capacity(fields.len());
    for field in fields {
        let value = obj
            .get(field)
            .ok_or_else(|| HostError(format!("evidence missing field: {field}")))?;
        let encoded = match value {
            Value::String(_) => serde_json::to_string(value).unwrap(),
            Value::Number(_) => serde_json::to_string(&require_u64(value, field)?).unwrap(),
            _ => return Err(HostError(format!("evidence.{field} has wrong type"))),
        };
        parts.push(format!("\"{field}\":{encoded}"));
    }
    Ok(format!("{{{}}}", parts.join(",")))
}

/// Minimal std-only SHA-256 (FIPS 180-4) to verify evidence_digest with no extra crate.
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn evidence_digest(canonical_evidence: &str) -> String {
    let mut preimage = EVIDENCE_HASH_DOMAIN.to_vec();
    preimage.extend_from_slice(canonical_evidence.as_bytes());
    sha256_hex(&preimage)
}

/// Validate a `knot run --target lbm02-sc --json` envelope against inspected identity.
///
/// `exit_code` is the raw process status: on a 0.2 trap `ok == false` and the
/// exit code must be non-zero while the full evidence envelope is preserved.
pub fn validate_run_envelope(envelope: &Value, exit_code: i32) -> Result<RunEvidence, HostError> {
    let obj = require_object(envelope, "run envelope")?;
    let ok = match obj.get("ok") {
        Some(Value::Bool(flag)) => *flag,
        _ => return Err(HostError("run envelope missing boolean `ok`".to_string())),
    };
    match obj.get("abi_version").and_then(Value::as_u64) {
        Some(2) => {}
        _ => return Err(HostError("run envelope abi_version != 2".to_string())),
    }
    let digest = require_hex64(
        obj.get("evidence_digest")
            .ok_or_else(|| HostError("run envelope missing evidence_digest".to_string()))?,
        "run envelope evidence_digest",
    )?;
    let ev_value = obj
        .get("evidence")
        .ok_or_else(|| HostError("run envelope missing evidence object".to_string()))?;
    let ev = require_object(ev_value, "evidence")?;
    match ev.get("abi_version").and_then(Value::as_u64) {
        Some(2) => {}
        _ => return Err(HostError("evidence abi_version != 2".to_string())),
    }
    let module_hash = require_hex64(
        ev.get("module_hash")
            .ok_or_else(|| HostError("evidence missing module_hash".to_string()))?,
        "evidence.module_hash",
    )?;
    if module_hash != MODULE_HASH {
        return Err(HostError("evidence module_hash differs from inspected module".to_string()));
    }
    let semantic_contract_hash = require_hex64(
        ev.get("semantic_contract_hash").ok_or_else(|| {
            HostError("evidence missing semantic_contract_hash".to_string())
        })?,
        "evidence.semantic_contract_hash",
    )?;
    if semantic_contract_hash != SEMANTIC_CONTRACT_HASH {
        return Err(HostError(
            "evidence semantic_contract_hash differs from inspected module".to_string(),
        ));
    }
    let policy_hash = require_hex64(
        ev.get("policy_hash")
            .ok_or_else(|| HostError("evidence missing policy_hash".to_string()))?,
        "evidence.policy_hash",
    )?;
    let outputs_digest = require_hex64(
        ev.get("outputs_digest")
            .ok_or_else(|| HostError("evidence missing outputs_digest".to_string()))?,
        "evidence.outputs_digest",
    )?;
    let fuel_consumed = require_u64(
        ev.get("fuel_consumed")
            .ok_or_else(|| HostError("evidence missing fuel_consumed".to_string()))?,
        "evidence.fuel_consumed",
    )?;
    let memory_peak = require_u64(
        ev.get("memory_peak")
            .ok_or_else(|| HostError("evidence missing memory_peak".to_string()))?,
        "evidence.memory_peak",
    )?;
    let outputs_count = require_u64(
        ev.get("outputs_count")
            .ok_or_else(|| HostError("evidence missing outputs_count".to_string()))?,
        "evidence.outputs_count",
    )?;
    for field in ["emitted_count", "timestamp"] {
        require_u64(
            ev.get(field)
                .ok_or_else(|| HostError(format!("evidence missing {field}")))?,
            field,
        )?;
    }
    let status = ev
        .get("status")
        .and_then(Value::as_str)
        .ok_or_else(|| HostError("evidence.status must be a string".to_string()))?
        .to_string();
    if ev.get("verifier_version").and_then(Value::as_str).is_none() {
        return Err(HostError("evidence.verifier_version must be a string".to_string()));
    }
    let outputs = obj
        .get("outputs")
        .and_then(Value::as_array)
        .ok_or_else(|| HostError("run envelope missing outputs array".to_string()))?
        .clone();
    if outputs.len() as u64 != outputs_count {
        return Err(HostError("run outputs count differs from evidence.outputs_count".to_string()));
    }
    let trap_code = if let Some(code) = status.strip_prefix("TRAPPED(").and_then(|s| s.strip_suffix(')')) {
        if !code.starts_with("SC-T") {
            return Err(HostError(format!("invalid trap classification: {status}")));
        }
        Some(code.to_string())
    } else if status == "RETURNED" {
        None
    } else {
        return Err(HostError(format!("unexpected evidence status: {status}")));
    };
    let canonical_evidence = canonical_evidence_json(ev_value)?;
    let recomputed = evidence_digest(&canonical_evidence);
    if recomputed != digest {
        return Err(HostError(format!(
            "evidence_digest mismatch: recomputed {recomputed}, got {digest}"
        )));
    }
    if ok {
        if exit_code != 0 {
            return Err(HostError(format!("ok=true but knot exited with {exit_code}")));
        }
        if trap_code.is_some() {
            return Err(HostError("ok=true but evidence reports a trap".to_string()));
        }
    } else {
        if exit_code == 0 {
            return Err(HostError("ok=false (trap) but knot exited with 0".to_string()));
        }
        if trap_code.is_none() {
            return Err(HostError("ok=false without a TRAPPED(SC-Tnnn) evidence envelope".to_string()));
        }
        if !outputs.is_empty() || outputs_count != 0 {
            return Err(HostError("trapped run must have empty outputs".to_string()));
        }
    }
    Ok(RunEvidence {
        ok,
        status,
        trap_code,
        outputs,
        evidence_digest: digest,
        module_hash,
        semantic_contract_hash,
        policy_hash,
        outputs_digest,
        fuel_consumed,
        memory_peak,
        canonical_evidence,
    })
}

/// Invoke knot and verify one kernel transition. Pass `DEFAULT_INPUT_JSON` for
/// the inspected template, or any canonical typed JSON array from the host loop.
pub fn invoke_and_verify(
    knot: &str,
    binary: &str,
    input_json: &str,
) -> Result<RunEvidence, HostError> {
    let output = Command::new(knot)
        .arg("run")
        .arg("--target")
        .arg("lbm02-sc")
        .arg("--json")
        .arg("--input")
        .arg(input_json)
        .arg(binary)
        .output()
        .map_err(|e| HostError(format!("spawn knot: {e}")))?;
    let stdout = String::from_utf8(output.stdout)
        .map_err(|e| HostError(format!("non-UTF-8 knot stdout: {e}")))?;
    let envelope: Value = serde_json::from_str(&stdout)
        .map_err(|e| HostError(format!("invalid knot run JSON: {e}")))?;
    validate_run_envelope(&envelope, output.status.code().unwrap_or(-1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_constants_are_canonical() {
        assert_eq!(ABI_VERSION, 2);
        assert_eq!(MODULE_HASH.len(), 64);
        assert_eq!(SEMANTIC_CONTRACT_HASH.len(), 64);
        let sig: Value = serde_json::from_str(ENTRY_SIGNATURE_JSON).unwrap();
        assert!(sig.get("params").unwrap().is_array());
        let template: Value = serde_json::from_str(DEFAULT_INPUT_JSON).unwrap();
        assert_eq!(template.as_array().unwrap().len(), sig["params"].as_array().unwrap().len());
        let identity = parse_embedded_inspect().unwrap();
        assert_eq!(identity.module_hash, MODULE_HASH);
        assert_eq!(identity.semantic_contract_hash, SEMANTIC_CONTRACT_HASH);
        assert_eq!(identity.param_count, template.as_array().unwrap().len());
    }

    #[test]
    fn std_sha256_matches_fips_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
'''


def render_python(info: dict, knot_path: str) -> str:
    text = PYTHON_TEMPLATE
    replacements = {
        "@@KNOT_DEFAULT@@": py_string_inner(str(knot_path)),
        "@@BINARY_DEFAULT@@": py_string_inner(info["binary_default"]),
        "@@INSPECTED_FILE@@": py_string_inner(info["inspected_file"]),
        "@@MODULE_HASH@@": info["module_hash"],
        "@@SEMANTIC_CONTRACT_HASH@@": info["semantic_contract_hash"],
        "@@ENTRY_SIGNATURE_JSON@@": py_literal(info["entry_signature"]),
        "@@INPUT_TEMPLATE_JSON@@": py_literal(info["input_template"]),
    }
    for token, value in replacements.items():
        text = text.replace(token, value)
    return text


def render_rust(info: dict) -> str:
    text = RUST_TEMPLATE
    replacements = {
        "@@MODULE_HASH@@": info["module_hash"],
        "@@SEMANTIC_CONTRACT_HASH@@": info["semantic_contract_hash"],
        "@@INSPECTED_FILE@@": rust_string_inner(info["inspected_file"]),
        "@@INSPECT_STR@@": rust_string_inner(json.dumps(info["inspect_doc"], ensure_ascii=True, sort_keys=True, separators=(",", ":"))),
        "@@ENTRY_SIGNATURE_STR@@": rust_string_inner(json.dumps(info["entry_signature"], ensure_ascii=True, sort_keys=True)),
        "@@DEFAULT_INPUT_STR@@": rust_string_inner(json.dumps(info["input_template"], ensure_ascii=True, separators=(",", ":"))),
    }
    for token, value in replacements.items():
        text = text.replace(token, value)
    return text


def generate(inspect_doc: dict, out_dir: Path, lang: str, knot_path: str) -> list[Path]:
    info = validate_inspect(inspect_doc)
    info["inspect_doc"] = inspect_doc
    out_dir.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    if lang in ("python", "all"):
        path = out_dir / "host_stub.py"
        path.write_text(render_python(info, knot_path), encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        written.append(path)
    if lang in ("rust", "all"):
        path = out_dir / "host_stub.rs"
        path.write_text(render_rust(info), encoding="utf-8")
        written.append(path)
    return written


def run_cli(cmd: list[str], allow_failure: bool = False) -> subprocess.CompletedProcess:
    proc = subprocess.run(cmd, capture_output=True, text=True)
    if not allow_failure and proc.returncode != 0:
        raise GenError(
            "command failed rc=" + str(proc.returncode) + ": " + " ".join(cmd)
            + "\nstdout=" + proc.stdout.strip() + "\nstderr=" + proc.stderr.strip()
        )
    return proc


SHIM_RUST = r'''//! Minimal std-only serde_json API shim for syntax/type checking generated stubs.
use std::collections::BTreeMap;

pub type Map<K, V> = BTreeMap<K, V>;

#[derive(Debug, Clone)]
pub enum Value {
    Null,
    Bool(bool),
    Number(u64),
    String(String),
    Array(Vec<Value>),
    Object(Map<String, Value>),
}

impl Value {
    pub fn as_object(&self) -> Option<&Map<String, Value>> {
        match self { Value::Object(m) => Some(m), _ => None }
    }
    pub fn as_u64(&self) -> Option<u64> {
        match self { Value::Number(n) => Some(*n), _ => None }
    }
    pub fn as_str(&self) -> Option<&str> {
        match self { Value::String(s) => Some(s.as_str()), _ => None }
    }
    pub fn as_array(&self) -> Option<&Vec<Value>> {
        match self { Value::Array(v) => Some(v), _ => None }
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.as_object().and_then(|m| m.get(key))
    }
}

pub trait JsonValue {
    fn to_json_string(&self) -> String;
}

impl JsonValue for Value {
    fn to_json_string(&self) -> String {
        match self {
            Value::String(s) => format!("\"{s}\""),
            Value::Number(n) => format!("{n}"),
            Value::Bool(b) => format!("{b}"),
            Value::Null => "null".to_string(),
            Value::Array(_) | Value::Object(_) => "{}".to_string(),
        }
    }
}

impl JsonValue for u64 {
    fn to_json_string(&self) -> String { format!("{self}") }
}

pub fn from_str(_text: &str) -> Result<Value, String> {
    Ok(Value::Null)
}

pub fn to_string<T: JsonValue>(value: &T) -> Result<String, String> {
    Ok(value.to_json_string())
}
'''


def rustc_check(rust_path: Path) -> tuple[str, str]:
    rustc = shutil.which("rustc")
    if not rustc:
        return ("SKIP", "rustc not available in PATH")
    shim_dir = rust_path.parent / "rust-shim"
    shim_dir.mkdir(parents=True, exist_ok=True)
    shim_src = shim_dir / "serde_json.rs"
    shim_rlib = shim_dir / "libserde_json.rlib"
    shim_src.write_text(SHIM_RUST, encoding="utf-8")
    proc = run_cli([
        rustc, "--edition", "2024", "--crate-type", "lib", "--crate-name", "serde_json",
        str(shim_src), "-o", str(shim_rlib),
    ], allow_failure=True)
    if proc.returncode != 0:
        return ("FAIL", "cannot build temporary serde_json API shim:\n" + proc.stderr.strip())
    cmd = [
        rustc, "--edition", "2024", "--crate-type", "lib", "--emit=metadata",
        "--extern", "serde_json=" + str(shim_rlib),
        "-o", str(rust_path.with_suffix(".rmeta")), str(rust_path),
    ]
    proc = run_cli(cmd, allow_failure=True)
    if proc.returncode != 0:
        return ("FAIL", "rustc --emit=metadata failed:\n" + proc.stderr.strip())
    return ("PASS", "rustc --edition 2024 --emit=metadata (std + temp serde_json API shim)")


def self_test() -> int:
    checks: list[tuple[str, str, str]] = []

    def record(label: str, status: str, detail: str) -> None:
        checks.append((label, status, detail))
        print("[" + status + "] " + label + ": " + detail)

    knot = KNOT_DEFAULT
    if not knot.is_file():
        record("locate knot", "FAIL", "missing " + str(knot))
        print("SELF-TEST: FAIL (1 check)")
        return 1
    record("locate knot", "PASS", str(knot))

    fixture = FIXTURE_PRIMARY if FIXTURE_PRIMARY.is_file() else FIXTURE_FALLBACK
    if not fixture.is_file():
        record("locate fixture", "FAIL", "no Stage A fixture found")
        print("SELF-TEST: FAIL (2 checks)")
        return 1
    record("locate fixture", "PASS", str(fixture.relative_to(ROOT)))

    with tempfile.TemporaryDirectory(prefix="lbm-host-stub-") as tmp:
        work = Path(tmp)

        def checked(label: str, fn) -> bool:
            try:
                detail = fn()
                record(label, "PASS", detail)
                return True
            except (GenError, OSError, KeyError, ValueError, AssertionError) as exc:
                record(label, "FAIL", str(exc))
                return False

        def do_inspect() -> str:
            proc = run_cli([str(knot), "inspect", "--target", "lbm02-sc", "--json", str(fixture)])
            (work / "inspect.json").write_text(proc.stdout, encoding="utf-8")
            doc = load_json_file(work / "inspect.json", "inspect")
            info = validate_inspect(doc)
            return "abi_version=2, entry=" + info["entry_signature"]["name"] + ", params=" + str(len(info["input_template"]))

        if not checked("knot inspect + fail-closed validation", do_inspect):
            print("SELF-TEST: FAIL (" + str(len(checks)) + " checks)")
            return 1

        def do_generate() -> str:
            doc = load_json_file(work / "inspect.json", "inspect")
            paths = generate(doc, work / "gen", "all", knot)
            names = [p.name for p in paths]
            assert names == ["host_stub.py", "host_stub.rs"], names
            return "generated " + ", ".join(names)

        if not checked("generate python + rust stubs", do_generate):
            print("SELF-TEST: FAIL (" + str(len(checks)) + " checks)")
            return 1

        def do_build() -> str:
            proc = run_cli([
                str(knot), "build", "--target", "lbm02-sc", "--json",
                str(fixture), "--out", str(work / "kernel.lbm02sc"),
            ])
            build = json.loads(proc.stdout)
            inspect_doc = load_json_file(work / "inspect.json", "inspect")
            assert build["ok"] is True
            assert build["binary_hash"] == inspect_doc["module_hash"], "binary_hash != inspect.module_hash"
            assert build["semantic_contract_hash"] == inspect_doc["semantic_contract_hash"]
            return "binary_hash == module_hash == " + build["binary_hash"][:16] + "..."

        if not checked("build binary matches inspected hashes", do_build):
            print("SELF-TEST: FAIL (" + str(len(checks)) + " checks)")
            return 1

        def do_python_stub() -> str:
            proc = run_cli([
                sys.executable, str(work / "gen" / "host_stub.py"),
                "--knot", str(knot), "--binary", str(work / "kernel.lbm02sc"),
            ])
            summary = json.loads(proc.stdout)
            assert proc.returncode == 0 and summary["ok"] is True, summary
            assert summary["status"] == "RETURNED", summary
            assert len(summary["evidence_digest"]) == 64
            assert summary["module_hash"] == load_json_file(work / "inspect.json", "inspect")["module_hash"]
            return "ok=true, status=RETURNED, evidence_digest=" + summary["evidence_digest"][:16] + "..."

        if not checked("generated python stub default run", do_python_stub):
            print("SELF-TEST: FAIL (" + str(len(checks)) + " checks)")
            return 1

        def do_python_fail_closed() -> str:
            proc = run_cli([
                sys.executable, str(work / "gen" / "host_stub.py"),
                "--knot", str(knot), "--binary", str(work / "kernel.lbm02sc"),
                "--input", '{"bad":1}',
            ], allow_failure=True)
            assert proc.returncode != 0 and "HOST-STUB FAIL" in proc.stderr, (proc.returncode, proc.stderr)
            return "malformed input rejected with rc=" + str(proc.returncode)

        if not checked("generated python stub fail-closed input", do_python_fail_closed):
            print("SELF-TEST: FAIL (" + str(len(checks)) + " checks)")
            return 1

        if TRAP_SOURCE.is_file() and fixture != TRAP_SOURCE:
            def do_trap_stub() -> str:
                head = TRAP_SOURCE.read_text(encoding="utf-8").split("type Point")[0]
                trap_source = work / "trap.knot"
                trap_source.write_text(head + """
type Point { property x: u64; property y: u64; }
type Receipt { property id: u64; property amount: u64; }
type Status { Ok(u64); Rejected; }
fn main(p: Point, receipts: [Receipt; 2], flag: bool) -> u64 {
    let rejected: Status = Status::Rejected;
    return payload_of(rejected, Status::Ok);
}
""", encoding="utf-8")
                ins = run_cli([str(knot), "inspect", "--target", "lbm02-sc", "--json", str(trap_source)])
                (work / "trap-inspect.json").write_text(ins.stdout, encoding="utf-8")
                bld = run_cli([
                    str(knot), "build", "--target", "lbm02-sc", "--json",
                    str(trap_source), "--out", str(work / "trap.lbm02sc"),
                ])
                assert json.loads(bld.stdout)["ok"] is True
                trap_doc = load_json_file(work / "trap-inspect.json", "inspect")
                generate(trap_doc, work / "trap-gen", "python", knot)
                proc = run_cli([
                    sys.executable, str(work / "trap-gen" / "host_stub.py"),
                    "--knot", str(knot), "--binary", str(work / "trap.lbm02sc"),
                    "--expect-trap",
                ])
                summary = json.loads(proc.stdout)
                assert summary["ok"] is False and summary["status"] == "TRAPPED(SC-T005)", summary
                return "ok=false, status=TRAPPED(SC-T005), knot rc=1 accepted"

            checked("generated python stub trap envelope", do_trap_stub)
        else:
            record("generated python stub trap envelope", "SKIP", "trap fixture unavailable")

        status, detail = rustc_check(work / "gen" / "host_stub.rs")
        record("generated rust stub syntax/type check", status, detail)

        def do_generator_fail_closed() -> str:
            base = load_json_file(work / "inspect.json", "inspect")
            negatives = []
            missing = dict(base)
            del missing["entry_signature"]
            negatives.append(("missing entry_signature", missing))
            bad_abi = dict(base)
            bad_abi["abi_version"] = 1
            negatives.append(("abi_version != 2", bad_abi))
            bad_type = dict(base)
            bad_type["entry_signature"] = dict(base["entry_signature"], params=["u32"])
            negatives.append(("illegal type expression", bad_type))
            bad_hex = dict(base)
            bad_hex["input_template"] = list(base["input_template"])
            for idx, item in enumerate(bad_hex["input_template"]):
                if isinstance(item, str) and item.startswith("0x"):
                    bad_hex["input_template"][idx] = "0X" + item[2:]
                    break
            negatives.append(("non-canonical hex template", bad_hex))
            for label, bad in negatives:
                try:
                    validate_inspect(bad)
                except GenError:
                    continue
                raise AssertionError("fail-closed missed: " + label)
            return str(len(negatives)) + " malformed inspect envelopes rejected"

        checked("generator fail-closed checks", do_generator_fail_closed)

    failures = sum(1 for _, status, _ in checks if status == "FAIL")
    if failures:
        print("SELF-TEST: FAIL (" + str(failures) + " failed / " + str(len(checks)) + " checks)")
        return 1
    print("SELF-TEST: PASS (" + str(len(checks)) + " checks; generated artifacts in temp dir)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate LBM02SC Python/Rust host stubs")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--inspect", metavar="JSON", help="output of knot inspect --target lbm02-sc --json")
    source.add_argument("--source", metavar="FILE.KNOT", help="KnotLang source; calls knot inspect automatically")
    source.add_argument("--self-test", action="store_true", help="end-to-end fixture self-test")
    parser.add_argument("--out", metavar="DIR", default=str(ROOT / "target" / "host-stub"),
                        help="output directory (default: target/host-stub)")
    parser.add_argument("--lang", choices=("python", "rust", "all"), default="all")
    parser.add_argument("--knot", default=str(KNOT_DEFAULT), help="path to knot binary")
    args = parser.parse_args(argv)

    if args.self_test:
        return self_test()

    knot_path = Path(args.knot).resolve()
    try:
        if args.inspect:
            doc = load_json_file(Path(args.inspect), "inspect")
        else:
            if not knot_path.is_file():
                fail("knot binary not found: " + str(knot_path))
            src = Path(args.source).resolve()
            proc = run_cli([str(knot_path), "inspect", "--target", "lbm02-sc", "--json", str(src)])
            try:
                doc = json.loads(proc.stdout, object_pairs_hook=no_duplicate_keys)
            except (ValueError, GenError) as exc:
                fail("invalid inspect JSON from knot: " + str(exc))
            if not isinstance(doc, dict):
                fail("inspect JSON root must be an object")
        paths = generate(doc, Path(args.out).resolve(), args.lang, knot_path)
    except GenError as exc:
        print("GEN-HOST-STUB FAIL: " + str(exc), file=sys.stderr)
        return 1
    for path in paths:
        print("wrote " + str(path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
