#!/usr/bin/env bash
# Cross-language deterministic workload comparison (lbm-compare/1).
#   ./scripts/bench-compare.sh                    compare all available languages
#   ./scripts/bench-compare.sh --skip-competitors compare KnotLang 0.1 / 0.2 only
#   COMPARE_OUT=target ./scripts/bench-compare.sh --skip-competitors
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build -q --release -p knot-cli -p lbm-compare

out="${COMPARE_OUT:-bench}"
mkdir -p "$out"
./target/release/lbm-compare --repo-root . \
  --report "$out/compare-report.json" \
  --md "$out/compare-report.md" \
  "$@"
