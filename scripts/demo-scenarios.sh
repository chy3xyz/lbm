#!/usr/bin/env bash
# Reproducible capability demos for the three strengths of this repository:
#
#   functional : KnotLang 0.1 + 0.2 Stage A end-to-end pipeline, deterministic
#                hashes/evidence, multi-file linking, differential oracles and
#                frozen golden vectors.
#   performance: 0.1 and 0.2 Stage A micro-benchmark regression gates.
#   security   : 0.1 red-team rejection, 0.2 malformed/cross-ABI fail-closed
#                verification, and tamper-evident release-gate evidence.
#
# All artifacts stay under target/demo-scenarios (or LBM_DEMO_OUT); no
# production evidence is fabricated or committed.
#
# Usage: scripts/demo-scenarios.sh [--scenario functional|performance|security|all]
set -euo pipefail
cd "$(dirname "$0")/.."

SCENARIO="all"
while [ $# -gt 0 ]; do
  case "$1" in
    --scenario)
      SCENARIO="${2:-}"
      shift 2
      ;;
    --help | -h)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *)
      echo "demo-scenarios: unknown argument $1" >&2
      exit 2
      ;;
  esac
done
case "$SCENARIO" in
  functional | performance | security | all) ;;
  *) echo "demo-scenarios: unknown scenario $SCENARIO" >&2; exit 2 ;;
esac

OUT="${LBM_DEMO_OUT:-target/demo-scenarios}"
mkdir -p "$OUT"
KNOT="$PWD/target/debug/knot"
SC_CLI="$PWD/target/debug/lbm-sc-cli"
LBM="$PWD/target/debug/lbm"
GATE="$PWD/target/debug/lbm-release-gate"

echo "==> building demo binaries"
cargo build -q -p knot-cli -p knot-vectors -p lbm-sc-cli -p lbm-cli \
  -p lbm-release-gate -p lbm-redteam -p lbm-bench -p lbm-sc-bench

run_functional() {
  echo
  echo "=== S1 FUNCTIONAL: 0.2 Stage A multi-file pipeline + 0.1 frozen boundary ==="
  local dir="$OUT/functional"
  mkdir -p "$dir"
  local src="tests/fixtures/knot-sc/multi-sc/main.knot"
  local modpath="tests/fixtures/knot-sc/multi-sc"

  "$KNOT" check --target lbm02-sc --module-path "$modpath" "$src" --json > "$dir/check.json"
  "$KNOT" explain --target lbm02-sc --module-path "$modpath" "$src" --json > "$dir/explain.json"
  "$KNOT" inspect --target lbm02-sc --module-path "$modpath" "$src" --json > "$dir/inspect.json"
  "$KNOT" build --target lbm02-sc --module-path "$modpath" "$src" --out "$dir/a.lbm02sc" --json > "$dir/build-a.json"
  "$KNOT" build --target lbm02-sc --module-path "$modpath" "$src" --out "$dir/b.lbm02sc" --json > "$dir/build-b.json"
  "$KNOT" verify --target lbm02-sc "$dir/a.lbm02sc" --json > "$dir/verify.json"
  "$KNOT" run --target lbm02-sc "$dir/a.lbm02sc" --input 3 --json > "$dir/run-3.json"
  "$KNOT" run --target lbm02-sc "$dir/a.lbm02sc" --input 7 --json > "$dir/run-7.json"
  "$KNOT" run --target lbm02-sc "$dir/a.lbm02sc" --input 7 --json > "$dir/run-7-repeat.json"

  # Independent 0.2 TCB reader must agree on the same module and contract hashes.
  "$SC_CLI" verify "$dir/a.lbm02sc" > "$dir/sc-verify.json"

  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda name: json.loads((d / name).read_text())
a, b = load("build-a.json"), load("build-b.json")
v, sv = load("verify.json"), load("sc-verify.json")
r3, r7, r7b = load("run-3.json"), load("run-7.json"), load("run-7-repeat.json")
for field in ("abi_version", "module_hash", "semantic_contract_hash", "binary_hash", "source_hash", "ksir_hash"):
    assert a[field] == b[field], f"non-deterministic build field {field}"
assert a["abi_version"] == 2 and a["harmony_passed"] and a["verified"]
assert v["ok"] and v["accepted"] and v["module_hash"] == a["module_hash"]
assert v["semantic_contract_hash"] == a["semantic_contract_hash"]
assert sv["module_hash"] == a["module_hash"], "independent 0.2 verifier disagrees"
for run, expected in ((r3, 2055), (r7, 2063)):
    assert run["ok"] and run["outputs"] == [expected], run
    ev = run["evidence"]
    assert ev["abi_version"] == 2 and ev["status"] == "RETURNED"
    assert ev["module_hash"] == a["module_hash"]
    assert ev["semantic_contract_hash"] == a["semantic_contract_hash"]
assert r7["evidence_digest"] == r7b["evidence_digest"], "non-deterministic evidence"
print("  0.2 multi-file: abi=2, output(3)=2055, output(7)=2063, hashes+evidence deterministic")
PY

  # Structured entry inputs: canonical typed JSON decoded against the entry
  # signature by both the KnotLang CLI and the independent 0.2 TCB CLI.
  local typed_src="tests/fixtures/knot-sc/typed-input/main.knot"
  local typed_json='[{"x":3,"y":4},{"case":"Circle","payload":7},[10,20],[5,true],"0x0102","0xa12871fee210fb8619291eaea194581cbd2531e4b23759d225f6806923f63222"]'
  local typed_bad='[{"x":3},{"case":"Circle","payload":7},[10,20],[5,true],"0x0102","0x00"]'
  "$KNOT" build --target lbm02-sc "$typed_src" --out "$dir/typed.lbm02sc" --json > "$dir/typed-build.json"
  "$KNOT" run --target lbm02-sc "$dir/typed.lbm02sc" --input "$typed_json" --json > "$dir/typed-run.json"
  "$SC_CLI" run "$dir/typed.lbm02sc" --input "$typed_json" > "$dir/typed-sc-run.json"
  set +e
  "$KNOT" run --target lbm02-sc "$dir/typed.lbm02sc" --input "$typed_bad" --json > "$dir/typed-bad.json"
  set -e
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda name: json.loads((d / name).read_text())
b, r, sc = load("typed-build.json"), load("typed-run.json"), load("typed-sc-run.json")
bad = load("typed-bad.json")
assert r["ok"] and r["outputs"] == [50], r
assert r["evidence"]["abi_version"] == 2
assert r["evidence"]["module_hash"] == b["module_hash"]
assert sc["ok"] and sc["outputs"] == [50], sc
assert sc["evidence_digest"] == r["evidence_digest"], "independent TCB evidence diverges"
assert bad["ok"] is False and "input[" in bad["error"]
print("  0.2 typed inputs: struct/enum/array/tuple/bytes/hash256 JSON -> 50, malformed rejected")
PY

  # Frozen 0.1 pipeline still works and keeps ABI 1.
  "$KNOT" build tests/fixtures/knot/hello.knot --out "$dir/hello.lbm" --json > "$dir/hello-build.json"
  "$KNOT" verify "$dir/hello.lbm" --json > "$dir/hello-verify.json"
  "$KNOT" run "$dir/hello.lbm" --json > "$dir/hello-run.json"
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda name: json.loads((d / name).read_text())
b, v, r = load("hello-build.json"), load("hello-verify.json"), load("hello-run.json")
assert b["verified"] and v["ok"] and v["module_hash"] == b["binary_hash"]
assert r["ok"] and r["outputs"] == ["U64(2097152)"]
assert r["evidence"]["verifier_version"] == "lbm-verifier/0.1.0"
assert r["evidence"]["module_hash"] == b["binary_hash"]
print("  0.1 frozen: verifier lbm-verifier/0.1.0, output=U64(2097152), hashes bound")
PY

  # Structured Stage A source must be deferred under ABI 1 with an ADR-034 hint.
  cat > "$dir/deferred.knot" <<'KNOT'
module "knot.demo.deferred";
effect PURE;
budget fuel 100000 memory 65536 timeout 1000 input 4096 output 4096 capcalls 0;
material Counter { property value: u64; state Ready; effect PURE; }
symbol CountView { representation Scalar; source Counter; }
meaning Compute { intent "demo"; scope Counter; priority 1; authority Declared; evidence PURE; condition "pure"; }
harmony material_symbol Counter -> CountView { mapping "scalar"; }
harmony symbol_meaning CountView -> Compute { condition "declared"; }
harmony material_meaning Counter -> Compute { condition "pure"; }
fn main() -> u64 {
    let p: [u64; 2] = [3, 4];
    return p[0] + p[1];
}
KNOT
  set +e
  "$KNOT" check --target lbm01 "$dir/deferred.knot" --json > "$dir/deferred-01.json"
  set -e
  python3 - "$dir/deferred-01.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert data["ok"] is False, data
text = json.dumps(data)
assert "K301" in text and "ADR-034" in text and "lbm02-sc" in text, text
print("  0.1 boundary: structured value rejected with K301 / ADR-034 / --target lbm02-sc")
PY

  cargo run -q -p knot-vectors -- --root . --check --replay
  cargo run -q -p knot-vectors -- --target lbm02-sc --root . --check --replay
  cargo test -q -p lbm-conformance --test knotlang_differential --test knotlang_sc_differential 2>&1 |
    grep '^test result:' | sed 's/^/  differential /'
}

run_performance() {
  echo
  echo "=== S2 PERFORMANCE: 0.1 and 0.2 Stage A regression gates ==="
  ./scripts/bench.sh 2.0 | tee "$OUT/bench-01.txt" | sed 's/^/  /'
  ./scripts/bench-sc.sh 2.0 | tee "$OUT/bench-sc.txt" | sed 's/^/  /'
  python3 - "$OUT/bench-01.txt" "$OUT/bench-sc.txt" <<'PY'
import pathlib, sys
a = pathlib.Path(sys.argv[1]).read_text()
b = pathlib.Path(sys.argv[2]).read_text()
assert a.count("ns/op") == 12, a
assert "regression gate: OK" in b and b.count("ns/op") == 6, b
print("  dual-stack baseline: 12 (0.1) + 6 (0.2) metrics, no regression")
PY
}

run_security() {
  echo
  echo "=== S3 SECURITY: red-team, fail-closed 0.2 TCB and evidence tampering ==="
  local dir="$OUT/security"
  mkdir -p "$dir"
  if [ ! -f "$OUT/functional/a.lbm02sc" ]; then
    mkdir -p "$OUT/functional"
    "$KNOT" build --target lbm02-sc --module-path tests/fixtures/knot-sc/multi-sc \
      tests/fixtures/knot-sc/multi-sc/main.knot --out "$OUT/functional/a.lbm02sc" --json > "$dir/build.json"
  fi
  cargo run -q -p lbm-redteam -- --cases 200 --seed 0x52454454 | tee "$OUT/redteam.txt" | sed 's/^/  /'
  grep -q 'pass=true.*accepted=0' "$OUT/redteam.txt"

  # Mutate a valid LBM02SC binary into malformed images; every one must fail closed.
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
raw = (d.parent / "functional/a.lbm02sc").read_bytes()
assert raw.startswith(b"LBM02SC\0")
mutations = {
    "bad_magic": b"LBM0XXXX" + raw[8:],
    "truncated": raw[: len(raw) // 2],
    "trailing_byte": raw + b"\x00",
    "contract_byte_flip": raw[: len(raw) - 1] + bytes([raw[-1] ^ 0x01]),
}
for name, data in mutations.items():
    (d / f"{name}.lbm02sc").write_bytes(data)
print(f"  generated {len(mutations)} malformed LBM02SC mutations")
PY
  for name in bad_magic truncated trailing_byte contract_byte_flip; do
    set +e
    "$KNOT" verify --target lbm02-sc "$dir/$name.lbm02sc" --json > "$dir/$name.json"
    rc=$?
    set -e
    [ "$rc" -eq 1 ] || { echo "verify unexpectedly accepted $name" >&2; exit 1; }
  done
  # Cross-ABI confusion in both directions.
  set +e
  "$KNOT" verify --target lbm02-sc "$OUT/functional/hello.lbm" --json > "$dir/lbm0-as-sc.json"
  rc_sc=$?
  "$KNOT" verify --target lbm01 "$OUT/functional/a.lbm02sc" --json > "$dir/sc-as-lbm0.json"
  rc_01=$?
  set -e
  [ "$rc_sc" -eq 1 ] && [ "$rc_01" -eq 1 ] || { echo "cross-ABI confusion was accepted" >&2; exit 1; }
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
for name in ("bad_magic", "truncated", "trailing_byte", "contract_byte_flip", "lbm0-as-sc", "sc-as-lbm0"):
    env = json.loads((d / f"{name}.json").read_text())
    assert env["ok"] is False, (name, env)
print("  6/6 malformed and cross-ABI inputs rejected (ok=false, exit 1)")
PY

  # Release gate consumes committed snapshots; a forged rollout report must
  # fail closed even in pilot mode, without touching the working tree.
  local scratch="$dir/gate-scratch"
  rm -rf "$scratch"
  mkdir -p "$scratch/tests"
  for rel in tests/shadow/report.json tests/soak/report.json tests/redteam/report.json \
             tests/chaos/report.json tests/release-proof/report.json tests/slo/report.json \
             tests/differential/baseline.jsonl tests/suite/tests/governance.rs; do
    mkdir -p "$scratch/$(dirname "$rel")"
    cp "$rel" "$scratch/$rel"
  done
  "$GATE" --root "$scratch" --mode pilot > "$dir/gate-clean.txt"
  grep -q 'verdict=ready' "$dir/gate-clean.txt"
  python3 - "$scratch" <<'PY'
import json, pathlib, sys
root = pathlib.Path(sys.argv[1])
report = {
    "schema": "lbm-rollout-report/1",
    "mode": "rollout-evidence",
    "sanitized": True,
    "tag": "v0.1.1",
    "commit": "a" * 40,
    "recorded_at_unix": 1700000000,
    "policy_hash": "1" * 64,
    "policy_signer_id": "policy-signer-1",
    "evidence_signer_id": "evidence-signer-1",
    "broker_config_digest": "2" * 64,
    "proof_turnaround_budget_micros": 10000,
    "phases": [],
    "evidence_references": [],
    "failures": [],
    "gate_eligible": True,
}
for name in ("shadow", "canary", "ga-10", "ga-50", "ga-100"):
    report["phases"].append({
        "phase": name, "date_start_utc": "2026-12-01", "date_end_utc": "2026-12-02",
        "owner": "operator", "pilot_lead_signoff": "lead", "security_owner_signoff": "security",
        "policy_hash": "1" * 64, "policy_signer_id": "policy-signer-1",
        "evidence_signer_id": "evidence-signer-1", "broker_config_digest": "2" * 64,
        "traffic": {"candidates_captured": 12000, "candidates_verified": 12000,
                    "candidates_accepted": 11000, "candidates_rejected": 1000,
                    "executions": 0, "distinct_agents_or_tasks": 8},
        "verification": {"rejections_by_code": {"K1001": 1000},
                         "shadow_false_positive_labels": 2, "shadow_false_positive_rate_permille": 2},
        "slo": {"verification_p50_micros": 120, "verification_p95_micros": 320,
                "verification_p99_micros": 550, "verification_max_micros": 900,
                "verification_sample_size": 2000, "evidence_completeness_percent": 100,
                "proof_turnaround_p99_micros": 4000, "proof_property_mix": ["safety"],
                "capability_escapes": 0},
        "kill_switch_drill": None if name == "shadow" else {
            "date_utc": "2026-12-01", "action": "deny-all flip",
            "time_to_stop_seconds": 42, "time_to_restore_seconds": 90,
            "authoriser": "owner", "passed": True},
        "rollback_events": [], "incidents": [], "open_items": [],
    })
report["phases"][2]["slo"]["capability_escapes"] = 1
out = root / "tests/rollout/report.json"
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(report))
PY
  set +e
  "$GATE" --root "$scratch" --mode pilot > "$dir/gate-forged.txt"
  rc_gate=$?
  set -e
  [ "$rc_gate" -eq 1 ] || { echo "forged rollout report was accepted" >&2; exit 1; }
  grep -q 'stage3-rollout.*fail' "$dir/gate-forged.txt" || \
    grep -q '\[ *fail\] stage3-rollout' "$dir/gate-forged.txt"
  "$GATE" --root . --mode pilot | grep 'release gate:'
  echo "  forged gate_eligible=true with capability_escapes=1 rejected (pilot fail-closed)"
}

case "$SCENARIO" in
  functional) run_functional ;;
  performance) run_performance ;;
  security) run_security ;;
  all) run_functional; run_performance; run_security ;;
esac
echo
echo "demo-scenarios: $SCENARIO OK (artifacts in $OUT)"
