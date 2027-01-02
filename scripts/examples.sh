#!/usr/bin/env bash
# Reproducible KnotLang example suite: compiles, independently verifies,
# executes against independent oracles, checks determinism and fail-closed
# boundaries for each example under `examples/knotlang/`.
#
# Usage: scripts/examples.sh [--example <name>|all] [--out <dir>]
# Examples: harmony-ledger, capability-authority, multi-module,
#           structured-domain, fail-closed, snake-kernel, branch-helpers,
#           host-stubs, stdlib, lsp, generics
#
# All generated artifacts stay under target/examples (or EXAMPLES_OUT).
set -euo pipefail
cd "$(dirname "$0")/.."

EXAMPLE="all"
OUT="${EXAMPLES_OUT:-target/examples}"
while [ $# -gt 0 ]; do
  case "$1" in
    --example)
      EXAMPLE="${2:-}"
      shift 2
      ;;
    --out)
      OUT="${2:-}"
      shift 2
      ;;
    --help | -h)
      sed -n '2,14p' "$0"
      exit 0
      ;;
    *)
      echo "examples: unknown argument $1" >&2
      exit 2
      ;;
  esac
done
case "$EXAMPLE" in
  all | harmony-ledger | capability-authority | multi-module | structured-domain | fail-closed | snake-kernel | branch-helpers | host-stubs | stdlib | lsp | generics) ;;
  *) echo "examples: unknown example $EXAMPLE" >&2; exit 2 ;;
esac

mkdir -p "$OUT"
KNOT="$PWD/target/debug/knot"
SC_CLI="$PWD/target/debug/lbm-sc-cli"
ROOT="$PWD/examples/knotlang"

echo "==> building example binaries"
cargo build -q -p knot-cli -p lbm-sc-cli

# uniform JSON envelope + deterministic exit code check
expect_ok() {
  local out="$1"
  shift
  "$KNOT" "$@" --json > "$out"
  python3 - "$out" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("ok") is True, d
PY
}

expect_fail() {
  local out="$1"
  shift
  set +e
  "$KNOT" "$@" --json > "$out"
  local rc=$?
  set -e
  [ "$rc" -eq 1 ] || { echo "expected failure but got rc=$rc: $*" >&2; exit 1; }
  python3 - "$out" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d.get("ok") is False, d
PY
}

harmony_ledger() {
  echo
  echo "=== E1 harmony-ledger: three-source Harmony + pure deterministic computation ==="
  local dir="$OUT/harmony-ledger"
  local src="$ROOT/01-harmony-ledger/main.knot"
  mkdir -p "$dir"
  expect_ok "$dir/check.json" check "$src"
  expect_ok "$dir/explain.json" explain "$src"
  expect_ok "$dir/inspect.json" inspect "$src"
  expect_ok "$dir/build-a.json" build "$src" --out "$dir/a.lbm"
  expect_ok "$dir/build-b.json" build "$src" --out "$dir/b.lbm"
  expect_ok "$dir/verify.json" verify "$dir/a.lbm"
  local matrix=("13,20" "13,0" "7,7" "100,9" "0,0" "0,5" "18446744073709551615,18446744073709551615")
  for pair in "${matrix[@]}"; do
    expect_ok "$dir/run-${pair//,/-}.json" run "$dir/a.lbm" --input "$pair"
  done
  expect_fail "$dir/bad-input.json" run "$dir/a.lbm" --input "not-a-number"
  python3 - "$dir" "${matrix[@]}" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda n: json.loads((d / n).read_text())
c, e, a, b, v = (load(n) for n in ("check.json", "explain.json", "build-a.json", "build-b.json", "verify.json"))
assert len(c["harmony"]) == 7 and all(h["status"] == "Valid" for h in c["harmony"]), c["harmony"]
assert a["binary_hash"] == b["binary_hash"] and a["ksir_hash"] == b["ksir_hash"]
assert a["harmony_passed"] and a["verified"] and v["ok"] and v["module_hash"] == a["binary_hash"]
assert "H1_material_validity" in json.dumps(e), "explain must expose H1-H7"
for pair in sys.argv[2:]:
    x, lim = (int(p) for p in pair.split(","))
    bounded = min(x, lim)
    safe = lim != 0 and bounded // lim <= 1
    expected = (bounded + lim if safe else bounded)
    overflow = expected > 2**64 - 1
    r = load(f"run-{pair.replace(',', '-')}.json")
    assert r["ok"], (pair, r)
    if overflow:
        assert r["evidence"]["status"] == "TRAPPED(1)" and r["outputs"] == [], (pair, r)
    else:
        assert r["outputs"] == [f"U64({expected})"], (pair, r)
    assert r["evidence"]["module_hash"] == a["binary_hash"]
    assert r["evidence"]["verifier_version"] == "lbm-verifier/0.1.0"
assert "input" in load("bad-input.json")["error"]
print("  E1: H1-H7 Valid; 7 oracle inputs; 0.1 module_hash + evidence bound")
PY
}

capability_authority() {
  echo
  echo "=== E2 capability-authority: deny-by-default, capability grant, DenyAllHost ==="
  local dir="$OUT/capability-authority"
  local src="$ROOT/02-capability-authority/main.knot"
  mkdir -p "$dir"
  expect_ok "$dir/default-check.json" check "$src"
  expect_fail "$dir/default-build.json" build "$src" --out "$dir/default.lbm"
  expect_ok "$dir/authorized-build.json" build "$src" \
    --effect FS_READ --grant FILE_READ:rev-1:1 --out "$dir/authorized.lbm"
  expect_ok "$dir/authorized-verify.json" verify "$dir/authorized.lbm" \
    --effect FS_READ --grant FILE_READ:rev-1:1
  expect_fail "$dir/verify-without-grant.json" verify "$dir/authorized.lbm"
  set +e
  "$KNOT" run "$dir/authorized.lbm" --effect FS_READ --grant FILE_READ:rev-1:1 --json > "$dir/run.json"
  local rc=$?
  set -e
  [ "$rc" -eq 1 ] || { echo "DenyAllHost did not refuse cap call" >&2; exit 1; }
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda n: json.loads((d / n).read_text())
dc, db = load("default-check.json"), load("default-build.json")
ab, av, vg, run = (load(n) for n in ("authorized-build.json", "authorized-verify.json", "verify-without-grant.json", "run.json"))
default_text = json.dumps(db)
assert dc["ok"] and all(h["status"] == "Valid" for h in dc["harmony"])
assert "K1001" in default_text and "EffectNotAllowed" in default_text and "CapabilityNotAllowed" in default_text
assert ab["ok"] and ab["verified"] and av["ok"] and av["module_hash"] == ab["binary_hash"]
assert vg["ok"] is False and "K1001" in json.dumps(vg)
assert run["ok"] is False and "CAPABILITY_DENIED" in run["error"], run
print("  E2: policy grants verify K1001 -> authorized build; DenyAllHost refuses FILE_READ")
PY
}

multi_module() {
  echo
  echo "=== E3 multi-module: topological linking + transitive dependency hash binding ==="
  local dir="$OUT/multi-module"
  local src="$ROOT/03-multi-module/main.knot"
  local modpath="$ROOT/03-multi-module"
  mkdir -p "$dir"
  expect_ok "$dir/check.json" check "$src" --module-path "$modpath"
  expect_ok "$dir/build-a.json" build "$src" --module-path "$modpath" --out "$dir/a.lbm"
  expect_ok "$dir/build-b.json" build "$src" --module-path "$modpath" --out "$dir/b.lbm"
  expect_ok "$dir/verify.json" verify "$dir/a.lbm"
  local matrix=("0" "4000000" "9999" "12345678" "100000000" "18446744073709551615")
  for amount in "${matrix[@]}"; do
    expect_ok "$dir/run-$amount.json" run "$dir/a.lbm" --input "$amount"
  done
  # Copy the module graph and mutate a transitive dependency (`policy.knot`).
  local copy="$dir/copy"
  mkdir -p "$copy"
  cp "$ROOT/03-multi-module/"*.knot "$copy/"
  python3 - "$copy/policy.knot" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace("return 25;", "return 30;"))
PY
  expect_ok "$dir/changed.json" build "$copy/main.knot" --module-path "$copy" --out "$dir/changed.lbm"
  expect_fail "$dir/cycle.json" check "$ROOT/../tests/fixtures/knot/errors/cycle_a.knot"
  python3 - "$dir" "${matrix[@]}" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda n: json.loads((d / n).read_text())
c, a, b, v, changed = (load(n) for n in ("check.json", "build-a.json", "build-b.json", "verify.json", "changed.json"))
assert len(c["modules"]) == 3, c["modules"]
assert c["modules"] == ["policy", "math", "knot.examples.multi_module"], c["modules"]
assert a["binary_hash"] == b["binary_hash"] and a["source_hash"] == b["source_hash"]
assert a["harmony_passed"] and a["verified"] and v["ok"] and v["module_hash"] == a["binary_hash"]
for field in ("source_hash", "ksir_hash", "binary_hash"):
    assert changed[field] != a[field], f"transitive dependency change did not affect {field}"
for amount in sys.argv[2:]:
    x = int(amount)
    expected = (x * 25 // 10000) + 25
    overflow = x * 25 > 2**64 - 1
    r = load(f"run-{amount}.json")
    assert r["ok"], (amount, r)
    if overflow:
        assert r["evidence"]["status"] == "TRAPPED(1)" and r["outputs"] == [], (amount, r)
    else:
        assert r["outputs"] == [f"U64({expected})"], (amount, r)
assert load("cycle.json")["ok"] is False
print("  E3: 3-module DFS order; 6 oracle inputs; transitive edit changes all hashes")
PY
}

structured_domain() {
  echo
  echo "=== E4 structured-domain: 0.2 Stage A, typed JSON inputs, independent TCB ==="
  local dir="$OUT/structured-domain"
  local src="$ROOT/04-structured-domain/main.knot"
  mkdir -p "$dir"
  expect_ok "$dir/check.json" check --target lbm02-sc "$src"
  expect_ok "$dir/explain.json" explain --target lbm02-sc "$src"
  expect_ok "$dir/inspect.json" inspect --target lbm02-sc "$src"
  expect_ok "$dir/build-a.json" build --target lbm02-sc "$src" --out "$dir/a.lbm02sc"
  expect_ok "$dir/build-b.json" build --target lbm02-sc "$src" --out "$dir/b.lbm02sc"
  expect_ok "$dir/verify.json" verify --target lbm02-sc "$dir/a.lbm02sc"
  expect_ok "$dir/inspect-bin.json" inspect "$dir/a.lbm02sc"
  "$SC_CLI" verify "$dir/a.lbm02sc" > "$dir/sc-verify.json"
  "$SC_CLI" inspect "$dir/a.lbm02sc" > "$dir/sc-inspect.json"
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
src = json.loads((d / "inspect.json").read_text())
bin_ = json.loads((d / "inspect-bin.json").read_text())
sc = json.loads((d / "sc-inspect.json").read_text())
for name, doc in (("knot binary", bin_), ("independent TCB", sc)):
    assert src["entry_signature"] == doc["entry_signature"], name
    assert src["input_template"] == doc["input_template"], name
assert src["entry_signature"]["params"] == ["Point", "[Receipt; 2]", "bool"]
assert src["entry_signature"]["returns"] == "u64"
(d / "template.json").write_text(json.dumps(src["input_template"], separators=(",", ":")))
PY
  local template
  template="$(cat "$dir/template.json")"
  expect_ok "$dir/run-template.json" run --target lbm02-sc "$dir/a.lbm02sc" --input "$template"
  "$SC_CLI" run "$dir/a.lbm02sc" --input "$template" > "$dir/sc-run-template.json"
  local inputs=(
    '[{"x":3,"y":4},[{"id":9,"amount":10},{"id":8,"amount":20}],true]'
    '[{"x":3,"y":4},[{"id":9,"amount":10},{"id":8,"amount":20}],false]'
    '[{"x":0,"y":0},[{"id":0,"amount":0},{"id":0,"amount":0}],true]'
    '[{"x":100,"y":250},[{"id":2,"amount":7},{"id":3,"amount":11}],false]'
    '[{"x":7,"y":11},[{"id":5,"amount":13},{"id":6,"amount":17}],true]'
    '[{"x":64,"y":64},[{"id":1,"amount":1},{"id":2,"amount":2}],false]'
    '[{"x":9000,"y":1000},[{"id":1,"amount":2},{"id":3,"amount":4}],true]'
  )
  local i=0
  for input in "${inputs[@]}"; do
    expect_ok "$dir/run-$i.json" run --target lbm02-sc "$dir/a.lbm02sc" --input "$input"
    "$SC_CLI" run "$dir/a.lbm02sc" --input "$input" > "$dir/sc-run-$i.json"
    i=$((i + 1))
  done
  expect_fail "$dir/bad-input.json" run --target lbm02-sc "$dir/a.lbm02sc" \
    --input '[{"x":3},[{"id":9,"amount":10},{"id":8,"amount":20}],true]'
  # Build a dedicated trap demo: `payload_of` on a non-matching enum variant
  # must fail closed with the stable SC-T005 trap classification.
  python3 - "$src" "$dir/trap.knot" <<'PY2'
import pathlib, sys
head = pathlib.Path(sys.argv[1]).read_text().split("type Point")[0]
pathlib.Path(sys.argv[2]).write_text(head + """
type Point { property x: u64; property y: u64; }
type Receipt { property id: u64; property amount: u64; }
type Status { Ok(u64); Rejected; }
fn main(p: Point, receipts: [Receipt; 2], flag: bool) -> u64 {
    let rejected: Status = Status::Rejected;
    return payload_of(rejected, Status::Ok);
}
""")
PY2
  expect_ok "$dir/trap-build.json" build --target lbm02-sc "$dir/trap.knot" --out "$dir/trap.lbm02sc"
  expect_fail "$dir/trap.json" run --target lbm02-sc "$dir/trap.lbm02sc" \
    --input '[{"x":3,"y":4},[{"id":9,"amount":10},{"id":8,"amount":20}],true]'
  expect_ok "$dir/legacy-build.json" build "$ROOT/01-harmony-ledger/main.knot" --out "$dir/legacy.lbm"
  expect_fail "$dir/cross-abi-01.json" verify --target lbm01 "$dir/a.lbm02sc"
  expect_fail "$dir/cross-abi-02.json" verify --target lbm02-sc "$dir/legacy.lbm"
  # Mutated binary must fail closed in both the KnotLang CLI and the 0.2 TCB CLI.
  python3 - "$dir/a.lbm02sc" "$dir/mutated.lbm02sc" <<'PY'
import pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
assert raw.startswith(b"LBM02SC\0")
pathlib.Path(sys.argv[2]).write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
PY
  expect_fail "$dir/mutated-verify.json" verify --target lbm02-sc "$dir/mutated.lbm02sc"
  python3 - "$dir" "${inputs[@]}" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda n: json.loads((d / n).read_text())
a, b, v, sv, si = (load(n) for n in ("build-a.json", "build-b.json", "verify.json", "sc-verify.json", "sc-inspect.json"))
for field in ("abi_version", "module_hash", "semantic_contract_hash", "binary_hash", "source_hash", "ksir_hash"):
    assert a[field] == b[field], field
assert a["abi_version"] == 2 and a["verified"]
assert v["ok"] and v["module_hash"] == a["module_hash"] == sv["module_hash"]
assert a["semantic_contract_hash"] == v["semantic_contract_hash"] == sv["semantic_contract_hash"]
assert si["module_hash"] == a["module_hash"]
rt, srt = load("run-template.json"), load("sc-run-template.json")
assert rt["ok"] and srt["ok"] and rt["outputs"] == srt["outputs"]
assert rt["evidence_digest"] == srt["evidence_digest"], "template run evidence diverges"
assert rt["outputs"] == [2], rt["outputs"]
for i, raw in enumerate(sys.argv[2:]):
    p, receipts, flag = json.loads(raw)
    orig = receipts[0]["amount"] + receipts[1]["amount"]
    first = {"id": 1, "amount": p["x"] + p["y"]}  # array_set is functional
    expected = orig + first["id"] + (0 if flag else 1) + (first["amount"] if flag else 0)
    r, sc = load(f"run-{i}.json"), load(f"sc-run-{i}.json")
    assert r["ok"] and r["outputs"] == [expected], (raw, r)
    assert sc["ok"] and sc["outputs"] == [expected], (raw, sc)
    assert r["evidence_digest"] == sc["evidence_digest"], "independent TCB evidence diverges"
    ev = r["evidence"]
    assert ev["abi_version"] == 2 and ev["status"] == "RETURNED" and ev["timestamp"] == 0
    assert ev["module_hash"] == a["module_hash"] and ev["semantic_contract_hash"] == a["semantic_contract_hash"]
for name in ("bad-input.json", "trap.json", "cross-abi-01.json", "cross-abi-02.json", "mutated-verify.json"):
    assert load(name)["ok"] is False, name
assert load("trap.json")["evidence"]["status"] == "TRAPPED(SC-T005)"
print("  E4: 7 typed-JSON oracle inputs + self-described entry template; 0.2 TCB cross-check; cross-ABI + mutation rejected")
PY
}

fail_closed() {
  echo
  echo "=== E5 fail-closed: K301/ADR-034, Undetermined Harmony, K601 Verified authority ==="
  local dir="$OUT/fail-closed"
  local root="$ROOT/05-fail-closed"
  mkdir -p "$dir"
  expect_fail "$dir/deferred.json" check "$root/deferred_structured.knot"
  expect_fail "$dir/undetermined.json" check "$root/undetermined_harmony.knot"
  expect_fail "$dir/authority.json" check "$root/unverified_authority.knot"
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda n: json.loads((d / n).read_text())
def codes(n):
    return {x["code"] for x in load(n).get("diagnostics", [])}
deferred = json.dumps(load("deferred.json"))
assert "K301" in codes("deferred.json") and "ADR-034" in deferred and "lbm02-sc" in deferred
und = json.dumps(load("undetermined.json"))
assert {"K401", "K701", "K702", "K703", "K704"}.issubset(codes("undetermined.json"))
assert "Undetermined" in und, "external facts must remain Undetermined"
assert "K601" in codes("authority.json"), "Verified authority must be rejected"
print("  E5: K301+ADR-034, H1-H7 Undetermined (no promotion), K601 Verified authority")
PY
}

snake_kernel() {
  echo
  echo "=== E6 snake-kernel: deterministic 0.2 step kernel + host frame loop + oracle ==="
  local dir="$OUT/snake-kernel"
  mkdir -p "$dir"
  python3 "$ROOT/06-snake-kernel/play.py" --knot "$KNOT" --binary "$dir/snake.lbm02sc" \
    --replay --out "$dir"
  # Independent 0.2 TCB verification and execution of the same binary.
  "$SC_CLI" verify "$dir/snake.lbm02sc" > "$dir/sc-verify.json"
  local body_json
  body_json="$(python3 -c 'import json;print(json.dumps([{"x":3,"y":3},{"x":2,"y":3},{"x":1,"y":3}]+[{"x":0,"y":0}]*13))')"
  local input="[$body_json,3,{\"x\":4,\"y\":3},1,0,8,8,1]"
  expect_ok "$dir/knot-run.json" run --target lbm02-sc "$dir/snake.lbm02sc" --input "$input"
  "$SC_CLI" run "$dir/snake.lbm02sc" --input "$input" > "$dir/sc-run.json"
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda n: json.loads((d / n).read_text())
replay = load("replay.json")
s = replay["summary"]
assert s["score"] == 20 and s["steps"] == 7 and s["final_len"] == 5 and s["negative_cases"] == 6, s
assert len(replay["frames"]) == 6, len(replay["frames"])
assert s["evidence_digest_tick_3"] == replay["frames"][2]["evidence"]["evidence_digest"]
sv, kr, sr = load("sc-verify.json"), load("knot-run.json"), load("sc-run.json")
assert sv["accepted"] and sv["module_hash"] == s["binary_hash"]
assert sv["semantic_contract_hash"] == s["semantic_contract_hash"]
assert kr["evidence_digest"] == sr["evidence_digest"], "independent TCB evidence diverges"
assert kr["evidence"]["abi_version"] == 2 and kr["evidence"]["status"] == "RETURNED"
assert kr["outputs"][0][1] == 1 and kr["outputs"][0][3] == 4 and kr["outputs"][0][6] == 10
print("  E6: 7 oracle steps, 6 fail-closed cases, deterministic evidence, independent TCB match")
PY
}

branch_helpers() {
  echo
  echo "=== E7 branch-helpers: 0.2 CFG-inlined helpers + structured values ==="
  python3 "$ROOT/07-branch-helpers/verify.py" \
    --knot "$KNOT" --sc-cli "$SC_CLI" --dir "$OUT/branch-helpers" \
    --source "$ROOT/07-branch-helpers/main.knot" \
    --recursive "$ROOT/07-branch-helpers/recursive.knot"
}

stdlib_catalog() {
  echo
  echo "=== E9 stdlib: curated six-module catalog + formatter + independent oracle ==="
  local dir="$OUT/stdlib"
  local src="$ROOT/08-stdlib/main.knot"
  local ext="$ROOT/08-stdlib/extended.knot"
  local stdlib="$PWD/stdlib/knotlang"
  mkdir -p "$dir"
  # Every catalog module and example must satisfy canonical formatting.
  for file in "$stdlib"/*.knot "$ROOT"/08-stdlib/*.knot; do
    "$KNOT" fmt "$file" --check > /dev/null
  done
  expect_ok "$dir/check.json" check --target lbm02-sc --require-pub --module-path "$stdlib" "$src"
  expect_ok "$dir/check-extended.json" check --target lbm02-sc --require-pub --module-path "$stdlib" "$ext"
  expect_ok "$dir/build.json" build --target lbm02-sc --require-pub --module-path "$stdlib" "$src" --out "$dir/a.lbm02sc"
  expect_ok "$dir/build-extended.json" build --target lbm02-sc --require-pub --module-path "$stdlib" "$ext" --out "$dir/b.lbm02sc"
  expect_ok "$dir/verify.json" verify --target lbm02-sc "$dir/a.lbm02sc"
  expect_ok "$dir/verify-extended.json" verify --target lbm02-sc "$dir/b.lbm02sc"
  expect_ok "$dir/inspect.json" inspect --target lbm02-sc --require-pub --module-path "$stdlib" "$src"
  expect_ok "$dir/inspect-extended.json" inspect --target lbm02-sc --require-pub --module-path "$stdlib" "$ext"
  "$SC_CLI" verify "$dir/a.lbm02sc" > "$dir/sc-verify.json"
  "$SC_CLI" inspect "$dir/a.lbm02sc" > "$dir/sc-inspect.json"
  "$SC_CLI" verify "$dir/b.lbm02sc" > "$dir/sc-verify-extended.json"
  "$SC_CLI" inspect "$dir/b.lbm02sc" > "$dir/sc-inspect-extended.json"
  python3 - "$dir" <<'PY'
import hashlib, json, pathlib, sys

d = pathlib.Path(sys.argv[1])
sha = lambda text: "0x" + hashlib.sha256(bytes.fromhex(text[2:])).hexdigest()
inp = json.loads((d / "inspect.json").read_text())
assert inp["entry_signature"]["params"] == ["Option_u64", "Result_u64_u64", "u64"]
assert inp["entry_signature"]["returns"] == "u64"
cases = [
    [{"case": "Some", "payload": 10}, {"case": "Ok", "payload": 50}, 4],
    [{"case": "None"}, {"case": "Ok", "payload": 30}, 7],
    [{"case": "Some", "payload": 0}, {"case": "Err", "payload": 9}, 12],
    [{"case": "Some", "payload": 200}, {"case": "Ok", "payload": 0}, 0],
    [{"case": "None"}, {"case": "Err", "payload": 1}, 250],
    [{"case": "Some", "payload": 25}, {"case": "Ok", "payload": 100}, 101],
]

def oracle(o, r, x):
    clamp = lambda v, lo, hi: max(lo, min(v, hi))
    units = clamp(x, 1, 100)
    base = r["payload"] if r["case"] == "Ok" else 0
    discount = o["payload"] if o["case"] == "Some" else 0
    gross = base * units
    net = gross - gross * min(discount, 100) // 100
    fees = [net, units, discount, abs(x - 10)]
    pair = [max(units, 1), min(units, 10)]
    adjusted = [pair[0], fees[0]]
    approved = (r["case"] == "Ok") and (o["case"] == "Some" or x != 0)
    return sum(fees) + sum(adjusted) if approved else 0

(d / "cases.json").write_text(json.dumps([
    {"input": c, "expected": oracle(*c)} for c in cases
], separators=(",", ":")))

ext = json.loads((d / "inspect-extended.json").read_text())
assert ext["entry_signature"]["params"] == [
    "Option_u64", "Result_u64_u64", "u64", "[u64; 2]", "[u64; 3]",
    "[u64; 4]", "bytes", "bytes", "hash256",
]
assert ext["entry_signature"]["returns"] == "u64"
b1, b2, b3 = "0x0102", "0x0102", "0xdeadbeef"
ext_cases = [
    [{"case": "Some", "payload": 10}, {"case": "Ok", "payload": 50}, 1,
     [3, 9], [1, 2, 3], [5, 6, 7, 8], b1, b2, sha(b1)],
    [{"case": "None"}, {"case": "Err", "payload": 9}, 9,
     [4, 4], [2, 4, 6], [5, 6, 7, 8], b1, b3, sha(b3)],
    [{"case": "Some", "payload": 0}, {"case": "Err", "payload": 7}, 2,
     [1, 2], [3, 0, 1], [1, 2, 3, 4], b1, b3, sha(b3)],
    [{"case": "None"}, {"case": "Ok", "payload": 30}, 3,
     [7, 1], [9, 8, 7], [2, 3, 4, 5], b3, b3, sha(b3)],
    [{"case": "Some", "payload": 17}, {"case": "Err", "payload": 13}, 0,
     [0, 0], [1, 1, 1], [9, 8, 7, 6], "0x", b3, sha("0x")],
    [{"case": "Some", "payload": 100}, {"case": "Ok", "payload": 0}, 99,
     [10, 20], [5, 5, 5], [4, 4, 4, 4], "0x", "0x", sha("0x")],
]

def ext_oracle(o, r, x, a2, a3, a4, b, b2, h):
    mapped = {"case": "None"} if o["case"] == "None" else {"case": "Some", "payload": o["payload"] * 3}
    from_opt = {"case": "Ok", "payload": o["payload"]} if o["case"] == "Some" else {"case": "Err", "payload": 7}
    mapped_res = {"case": "Ok", "payload": r["payload"] * 2} if r["case"] == "Ok" else r
    err = 999 if r["case"] == "Ok" else r["payload"]
    from_res = {"case": "Some", "payload": r["payload"]} if r["case"] == "Ok" else {"case": "None"}
    updated = a4.copy()
    if 0 <= x < 4:
        updated[x] = 42
    digest = sha(b)
    p1 = (0 if mapped["case"] == "None" else mapped["payload"]) + (1 if mapped["case"] == "Some" else 0)
    p2 = (2 if o["case"] == "None" else 0) + (from_opt["payload"] if from_opt["case"] == "Ok" else 0)
    p3 = (mapped_res["payload"] if mapped_res["case"] == "Ok" else 0) + err
    p4 = (4 if from_opt["case"] == "Ok" else 0) + (0 if from_res["case"] == "None" else from_res["payload"])
    p5 = sum(updated) + sum(a3) + (a4[x] if 0 <= x < 4 else 77) + (8 if x in a4 else 0)
    p6 = max(a2) + sum(a2)
    p7 = (16 if b == b2 else 0) + (32 if b != b2 else 0)
    p8 = (64 if digest == h else 0) + (128 if digest == sha(b2) else 0)
    return p1 + p2 + p3 + p4 + p5 + p6 + p7 + p8

(d / "extended-cases.json").write_text(json.dumps([
    {"input": c, "expected": ext_oracle(*c)} for c in ext_cases
], separators=(",", ":")))
PY
  # Malformed typed JSON inputs must fail closed on both entry points.
  expect_fail "$dir/bad-input.json" run --target lbm02-sc "$dir/a.lbm02sc" \
    --input '[{"case":"Some","payload":10},{"case":"Ok","payload":50}]'
  expect_fail "$dir/bad-extended-arity.json" run --target lbm02-sc "$dir/b.lbm02sc" \
    --input '[{"case":"Some","payload":10},{"case":"Ok","payload":50},1,[3,9],[1,2,3],[5,6,7,8],"0x0102","0x0102"]'
  expect_fail "$dir/bad-extended-hex.json" run --target lbm02-sc "$dir/b.lbm02sc" \
    --input '[{"case":"Some","payload":10},{"case":"Ok","payload":50},1,[3,9],[1,2,3],[5,6,7,8],"0X0102","0x0102","0x0000000000000000000000000000000000000000000000000000000000000000"]'
  expect_fail "$dir/bad-extended-hash.json" run --target lbm02-sc "$dir/b.lbm02sc" \
    --input '[{"case":"Some","payload":10},{"case":"Ok","payload":50},1,[3,9],[1,2,3],[5,6,7,8],"0x0102","0x0102","0x0102"]'
  expect_fail "$dir/bad-extended-array.json" run --target lbm02-sc "$dir/b.lbm02sc" \
    --input '[{"case":"Some","payload":10},{"case":"Ok","payload":50},1,[3,9],[1,2],[5,6,7,8],"0x0102","0x0102","0x0000000000000000000000000000000000000000000000000000000000000000"]'
  run_stdlib_cases() {
    local bin="$1" cases="$2" prefix="$3" i=0
    local input expected
    while IFS= read -r record; do
      input="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["input"], separators=(",",":")))' "$record")"
      expected="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["expected"])' "$record")"
      expect_ok "$dir/$prefix-run-$i.json" run --target lbm02-sc "$bin" --input "$input"
      "$SC_CLI" run "$bin" --input "$input" > "$dir/$prefix-sc-run-$i.json"
      python3 - "$dir/$prefix-run-$i.json" "$dir/$prefix-sc-run-$i.json" "$expected" <<'PY'
import json, sys
expected = int(sys.argv[3])
for path in sys.argv[1:3]:
    doc = json.load(open(path))
    assert doc["ok"] is True and doc["outputs"] == [expected], (path, doc)
PY
      i=$((i + 1))
    done < <(python3 -c 'import json,sys; [print(json.dumps(c, separators=(",",":"))) for c in json.load(open(sys.argv[1]))]' "$cases")
  }
  run_stdlib_cases "$dir/a.lbm02sc" "$dir/cases.json" "main"
  run_stdlib_cases "$dir/b.lbm02sc" "$dir/extended-cases.json" "extended"
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda n: json.loads((d / n).read_text())
for prefix in ("", "-extended"):
    build = load(f"build{prefix}.json")
    verify = load(f"verify{prefix}.json")
    sc_verify = load(f"sc-verify{prefix}.json")
    si = load(f"sc-inspect{prefix}.json")
    ci = load(f"inspect{prefix}.json")
    assert si["abi_version"] == 2
    assert si["entry_signature"] == ci["entry_signature"]
    assert verify["module_hash"] == build["module_hash"] == sc_verify["module_hash"]
    assert verify["semantic_contract_hash"] == sc_verify["semantic_contract_hash"]
    assert si["module_hash"] == build["module_hash"]
for prefix, count in (("main", 6), ("extended", 6)):
    for i in range(count):
        a, b = load(f"{prefix}-run-{i}.json"), load(f"{prefix}-sc-run-{i}.json")
        assert a["evidence"]["outputs_digest"] == b["evidence"]["outputs_digest"], (prefix, i)
        assert a["evidence_digest"] == b["evidence_digest"], (prefix, i)
print("  stdlib: 6 modules, 12 oracle cases, formatter + evidence consistency OK")
PY
}

lsp_bridge() {
  echo
  echo "=== E10 lsp: LSP 3.17 diagnostics, multi-module routing, unsaved-buffer overlay, dependent refresh, formatting, semantic symbols/definition/signature/completion/hover ==="
  python3 "$PWD/scripts/knot-lsp.py" --self-test
  python3 - "$PWD/scripts/knot-lsp.py" <<'PY'
import json, subprocess, sys
msgs = [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "method": "initialized", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "shutdown", "params": None},
    {"jsonrpc": "2.0", "method": "exit", "params": None},
]
body = b"".join(
    f"Content-Length: {len(json.dumps(m).encode())}\r\n\r\n".encode() + json.dumps(m).encode()
    for m in msgs
)
p = subprocess.run([sys.executable, sys.argv[1], "--stdio"], input=body, capture_output=True)
assert p.returncode == 0, (p.returncode, p.stderr)
text = p.stdout.decode()
assert "Content-Length:" in text and '"serverInfo"' in text and '"id":2' in text, text
header, body = text.split("\r\n\r\n", 1)
length = int(header.split("Content-Length:")[1].strip())
init = json.loads(body[:length])["result"]["capabilities"]
for key in ("documentSymbolProvider", "definitionProvider", "signatureHelpProvider"):
    assert init[key], (key, init)
print("  lsp: stdio initialize/shutdown/exit handshake + semantic capabilities + multi-module diagnostics routing + unsaved-buffer overlay OK")
PY
}

host_stubs() {
  echo
  echo "=== E8 host-stubs: generated Python/Rust host skeleton + evidence verifier ==="
  python3 "$PWD/scripts/gen-host-stub.py" --self-test
}

generics_example() {
  echo
  echo "=== E11 generics: ADR-039 frontend monomorphization + generic stdlib + nested CFG calls ==="
  local dir="$OUT/generics"
  local src="$ROOT/09-generics/main.knot"
  local stdlib="$PWD/stdlib/knotlang"
  mkdir -p "$dir"
  for file in "$stdlib"/*.knot "$src"; do
    "$KNOT" fmt "$file" --check > /dev/null
  done
  expect_ok "$dir/check.json" check --target lbm02-sc --require-pub --module-path "$stdlib" "$src"
  expect_ok "$dir/build.json" build --target lbm02-sc --require-pub --module-path "$stdlib" "$src" --out "$dir/g.lbm02sc"
  expect_ok "$dir/verify.json" verify --target lbm02-sc "$dir/g.lbm02sc"
  expect_ok "$dir/inspect.json" inspect --target lbm02-sc --require-pub --module-path "$stdlib" "$src"
  "$SC_CLI" verify "$dir/g.lbm02sc" > "$dir/sc-verify.json"
  "$SC_CLI" inspect "$dir/g.lbm02sc" > "$dir/sc-inspect.json"
  python3 - "$dir" <<'PY'
import json, pathlib, sys

d = pathlib.Path(sys.argv[1])
load = lambda n: json.loads((d / n).read_text())
cases = [(0, 0), (17, 25), (25, 17), (100, 1), (7, 7), (1000, 3)]
oracle = lambda a, b: 4 * a + 4 * b + 82 + (23 if a > b else 0)
(d / "cases.json").write_text(json.dumps([
    {"input": [a, b], "expected": oracle(a, b)} for a, b in cases
], separators=(",", ":")))
ci, si = load("inspect.json"), load("sc-inspect.json")
assert ci["entry_signature"] == si["entry_signature"]
assert ci["entry_signature"]["params"] == ["u64", "u64"]
assert ci["entry_signature"]["returns"] == "u64"
assert load("build.json")["module_hash"] == load("verify.json")["module_hash"] == load("sc-verify.json")["module_hash"]
assert load("verify.json")["semantic_contract_hash"] == load("sc-verify.json")["semantic_contract_hash"]
PY
  i=0
  while IFS= read -r record; do
    input="$(python3 -c 'import json,sys; print(json.dumps(json.loads(sys.argv[1])["input"], separators=(",",":")))' "$record")"
    expected="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["expected"])' "$record")"
    expect_ok "$dir/run-$i.json" run --target lbm02-sc "$dir/g.lbm02sc" --input "$input"
    "$SC_CLI" run "$dir/g.lbm02sc" --input "$input" > "$dir/sc-run-$i.json"
    python3 - "$dir/run-$i.json" "$dir/sc-run-$i.json" "$expected" <<'PY'
import json, sys
expected = int(sys.argv[3])
for path in sys.argv[1:3]:
    doc = json.load(open(path))
    assert doc["ok"] is True and doc["outputs"] == [expected], (path, doc)
PY
    i=$((i + 1))
  done < <(python3 -c 'import json,sys; [print(json.dumps(c, separators=(",",":"))) for c in json.load(open(sys.argv[1]))]' "$dir/cases.json")
  python3 - "$dir" <<'PY'
import json, pathlib, sys
d = pathlib.Path(sys.argv[1])
load = lambda n: json.loads((d / n).read_text())
for i in range(6):
    assert load(f"run-{i}.json")["evidence_digest"] == load(f"sc-run-{i}.json")["evidence_digest"], i
    assert load(f"run-{i}.json")["evidence"]["outputs_digest"] == load(f"sc-run-{i}.json")["evidence"]["outputs_digest"], i
print("  generics: 6 oracle cases, ADR-039 monomorphization, nested CFG calls, formatter + evidence consistency OK")
PY
}

case "$EXAMPLE" in
  all)
    harmony_ledger
    capability_authority
    multi_module
    structured_domain
    fail_closed
    snake_kernel
    branch_helpers
    host_stubs
    stdlib_catalog
    lsp_bridge
    generics_example
    ;;
  harmony-ledger) harmony_ledger ;;
  capability-authority) capability_authority ;;
  multi-module) multi_module ;;
  structured-domain) structured_domain ;;
  fail-closed) fail_closed ;;
  snake-kernel) snake_kernel ;;
  branch-helpers) branch_helpers ;;
  host-stubs) host_stubs ;;
  stdlib) stdlib_catalog ;;
  lsp) lsp_bridge ;;
  generics) generics_example ;;
esac

echo
echo "examples: $EXAMPLE OK"
