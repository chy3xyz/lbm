#!/usr/bin/env bash
# LBM 0.2 Semantic Contract Stage A micro-benchmark regression gate.
#   ./scripts/bench-sc.sh [max-regression-factor]   compare against bench/sc-baseline.json
#   ./scripts/bench-sc.sh --update                  regenerate bench/sc-baseline.json
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--update" ]; then
  cargo run -q --release -p lbm-sc-bench -- --update-baseline bench/sc-baseline.json
  exit 0
fi

factor="${1:-2.0}"
cargo run -q --release -p lbm-sc-bench -- \
  --baseline bench/sc-baseline.json \
  --max-regression "$factor" \
  "${@:2}"
