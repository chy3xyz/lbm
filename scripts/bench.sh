#!/usr/bin/env bash
# Micro-benchmark regression gate (ADR-018).
#   ./scripts/bench.sh [max-regression-factor]   compare against bench/baseline.json
#   ./scripts/bench.sh --update                  regenerate bench/baseline.json
set -euo pipefail
cd "$(dirname "$0")/.."

if [ "${1:-}" = "--update" ]; then
  cargo run -q --release -p lbm-bench -- --update-baseline bench/baseline.json
  exit 0
fi

factor="${1:-2.0}"
cargo run -q --release -p lbm-bench -- \
  --baseline bench/baseline.json \
  --max-regression "$factor" \
  "${@:2}"
