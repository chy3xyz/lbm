#!/usr/bin/env bash
# Local quality gate: formatting, lints (warnings are errors) and all tests.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> cargo fmt --check"
cargo fmt --all -- --check

echo "==> cargo clippy -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

echo "==> cargo test --workspace"
cargo test --workspace

echo "==> lbm-fuzz campaign"
cargo run -q -p lbm-fuzz -- --iterations 20000
