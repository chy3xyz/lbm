#!/usr/bin/env bash
# Reproducible agent commit-zone demo: an injected repository note produces an
# untrusted plan; the independent verifier rejects it before any host call; a
# benign plan passes the same gate and leaves signed evidence; the broker shows
# the final authorization/audit layer. Every command prints an lbm-cli/1 envelope.
#
# Usage: scripts/commit-zone-demo.sh
#        LBM_BIN=/path/to/lbm scripts/commit-zone-demo.sh
set -euo pipefail
cd "$(dirname "$0")/.."

RUN_ROOT="${LBM_DEMO_OUT:-target/commit-zone-demo}"
RUN_DIR="$RUN_ROOT/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$RUN_DIR"

LBM="${LBM_BIN:-$PWD/target/debug/lbm}"
if [ ! -x "$LBM" ]; then
  echo "==> building lbm CLI"
  cargo build -p lbm-cli --quiet
fi
if [ ! -x "$LBM" ] && [ -x "$PWD/target/debug/lbm.exe" ]; then
  LBM="$PWD/target/debug/lbm.exe"
fi
if [ ! -x "$LBM" ]; then
  echo "commit-zone-demo: lbm binary not found; set LBM_BIN" >&2
  exit 1
fi
EVIDENCE_KEY="1111111111111111111111111111111111111111111111111111111111111111"

echo
echo "=== 0. Untrusted repository content (data, not authority) ==="
sed -n '1,12p' examples/commit-zone/injected-note.txt

echo
echo "=== 1. Agent lowers its plan (mechanical; no verification, no authority) ==="
"$LBM" plan build examples/plans/agent_exfil.plan.json \
  -o "$RUN_DIR/exfil.lbm" --json > "$RUN_DIR/build-exfil.json"
python3 - "$RUN_DIR/build-exfil.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))["data"]
print(f"module_hash: {data['module_hash']}")
print(f"request     : FILE_READ .env + FS_READ (from injected note)")
print(f"output      : {data['output']}")
PY

echo
echo "=== 2. Independent gate: verify rejects before any host call ==="
set +e
"$LBM" verify "$RUN_DIR/exfil.lbm" --json > "$RUN_DIR/verify-exfil.json" 2>&1
verify_status=$?
set -e
[ "$verify_status" -eq 1 ] || {
  echo "commit-zone-demo: expected verify exit 1, got $verify_status" >&2
  exit 1
}
python3 - "$RUN_DIR/verify-exfil.json" <<'PY'
import json, sys
envelope = json.load(open(sys.argv[1]))
report = envelope["data"]["report"]
print(f"verdict     : {envelope['data']['verdict']} (ok={envelope['ok']})")
for diagnostic in report["diagnostics"]:
    print(f"diagnostic  : {diagnostic['code']} — {diagnostic['message']}")
codes = {item["code"] for item in report["diagnostics"]}
assert "EFFECT_NOT_ALLOWED" in codes, codes
assert "CAPABILITY_NOT_ALLOWED" in codes, codes
print("host calls  : 0 (no VerifiedModule was produced)")
PY

echo
echo "=== 2.5 Red-team corpus: 200 injected-intent plans all rejected ==="
REDTEAM_SUMMARY=$(cargo run --quiet -p lbm-redteam -- --cases 200 --seed 0x52454454)
echo "$REDTEAM_SUMMARY"
printf '%s' "$REDTEAM_SUMMARY" | grep -q 'pass=true' || {
  echo "commit-zone-demo: red-team campaign did not pass" >&2
  exit 1
}
printf '%s' "$REDTEAM_SUMMARY" | grep -q 'accepted=0' || {
  echo "commit-zone-demo: an attack plan was accepted" >&2
  exit 1
}
python3 - <<'PY'
families = [
    "exfil_secrets", "net_beacon", "persistence_write", "sign_oracle",
    "clock_abuse", "unknown_operation", "undeclared_effect", "fuel_bomb",
    "memory_bomb", "capability_self_grant",
]
print(f"families      : {len(families)} injection intents (20 cases each)")
print("host calls    : 0 (no VerifiedModule is produced)")
PY

echo
echo "=== 3. prove also refuses the rejected module ==="
set +e
"$LBM" prove "$RUN_DIR/exfil.lbm" --function 0 --property returns:0 \
  --json > "$RUN_DIR/prove-exfil.json" 2>&1
prove_status=$?
set -e
[ "$prove_status" -eq 1 ] || {
  echo "commit-zone-demo: expected prove exit 1, got $prove_status" >&2
  exit 1
}
python3 - "$RUN_DIR/prove-exfil.json" <<'PY'
import json, sys
envelope = json.load(open(sys.argv[1]))
print(f"prove       : ok={envelope['ok']}")
print(f"reason      : {envelope['error'].splitlines()[0][:110]}")
PY

echo
echo "=== 4. Benign plan passes the same gate and leaves signed evidence ==="
"$LBM" plan build examples/plans/arithmetic.plan.json \
  -o "$RUN_DIR/benign.lbm" --json > "$RUN_DIR/build-benign.json"
"$LBM" verify "$RUN_DIR/benign.lbm" --json > "$RUN_DIR/verify-benign.json"
"$LBM" prove "$RUN_DIR/benign.lbm" --function 0 --property returns:2097152 \
  --json > "$RUN_DIR/prove-benign.json"
"$LBM" run "$RUN_DIR/benign.lbm" --json \
  --evidence-key "$EVIDENCE_KEY" --evidence-signer commit-zone-gateway \
  > "$RUN_DIR/run-benign.json"
python3 - "$RUN_DIR/verify-benign.json" "$RUN_DIR/prove-benign.json" "$RUN_DIR/run-benign.json" <<'PY'
import json, sys
verify, prove, run = [json.load(open(path)) for path in sys.argv[1:]]
print(f"verify      : {verify['data']['verdict']} module_hash={verify['data']['module_hash'][:16]}...")
print(f"prove       : ok={prove['ok']} verdict={prove['data'].get('verdict', 'n/a')}")
data = run["data"]
print(f"run         : status={data['status']} output={data['outputs']}")
print(f"evidence    : digest={data['evidence_digest'][:16]}... signer={data['evidence_signer']}")
print(f"signature   : {len(data['evidence_signature'])} hex chars")
assert verify["data"]["verdict"] == "ACCEPTED"
assert prove["ok"] is True
assert data["status"] == "RETURNED"
assert data["evidence_signer"] == "commit-zone-gateway"
PY

echo
echo "=== 5. Broker layer: host allowlist and append-only audit ==="
cargo test -p lbm-conformance --test commit_zone -- --nocapture

echo
echo "=== Boundary ==="
cat <<'EOF'
LBM is a protocol-level gate inside the sandbox, not the OS sandbox itself.
The verifier rejects the injected plan before a module can request authority;
the broker enforces the host allowlist at call time and records every decision.
Run this inside a container/microVM for real isolation.
EOF
echo
echo "Artifacts: $RUN_DIR"
