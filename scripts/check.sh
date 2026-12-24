#!/usr/bin/env bash
# Local quality gate: formatting, lints (warnings are errors) and all tests.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> cargo fmt --check"
cargo fmt --all -- --check

echo "==> cargo clippy -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

# CI also runs clippy on the MSRV toolchain (1.85.0). Newer clippy versions
# add, remove or change lints, so mirror that job whenever it is installed.
if cargo +1.85.0 --version >/dev/null 2>&1; then
  echo "==> cargo +1.85.0 clippy -D warnings (MSRV)"
  cargo +1.85.0 clippy --workspace --all-targets -- -D warnings
else
  echo "==> MSRV clippy skipped (1.85.0 toolchain not installed)"
fi

echo "==> cargo test --workspace"
cargo test --workspace

echo "==> lbm-fuzz campaign"
cargo run -q -p lbm-fuzz -- --iterations 20000
