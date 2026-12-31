#!/usr/bin/env bash
# Local quality gate: formatting, lints (warnings are errors) and all tests.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> cargo fmt --check"
cargo fmt --all -- --check

echo "==> cargo clippy -D warnings"
cargo clippy --workspace --all-targets -- -D warnings

# CI also runs clippy on the MSRV toolchain (1.85.0). Newer clippy versions
# add, remove or change lints, so mirror that job whenever clippy is actually
# installed for 1.85.0. GitHub images may ship the 1.85.0 toolchain without
# the clippy component on a `stable` matrix entry, so probe the component
# itself rather than the toolchain.
if cargo +1.85.0 clippy --version >/dev/null 2>&1; then
  echo "==> cargo +1.85.0 clippy -D warnings (MSRV)"
  cargo +1.85.0 clippy --workspace --all-targets -- -D warnings
else
  echo "==> MSRV clippy skipped (1.85.0 toolchain not installed)"
fi

echo "==> cargo test --workspace"
cargo test --workspace

echo "==> lbm-fuzz campaign"
cargo run -q -p lbm-fuzz -- --iterations 20000

echo "==> lbm-capval prototype fuzz campaign"
cargo run -q -p lbm-capval -- fuzz --iterations 20000

echo "==> lbm-schema JSON Schema validation"
cargo run -q -p lbm-schema -- --root .

echo "==> knotlang end-to-end pipeline smoke"
knot_out="$(mktemp)"
cargo run -q -p knot-cli -- check tests/fixtures/knot/hello.knot --json > /dev/null
cargo run -q -p knot-cli -- explain tests/fixtures/knot/hello.knot --json > /dev/null
cargo run -q -p knot-cli -- inspect tests/fixtures/knot/hello.knot --json > /dev/null
cargo run -q -p knot-cli -- build tests/fixtures/knot/hello.knot --out "$knot_out" --json > /dev/null
cargo run -q -p knot-cli -- verify "$knot_out" --json > /dev/null
cargo run -q -p knot-cli -- run "$knot_out" --json > /dev/null
rm -f "$knot_out"
cargo run -q -p knot-vectors -- --root . --check --replay
cargo run -q -p knot-vectors -- --target lbm02-sc --root . --check --replay

echo "==> capability demo scenarios (functional + security)"
./scripts/demo-scenarios.sh --scenario functional
./scripts/demo-scenarios.sh --scenario security

echo "==> knotlang examples (functional + fail-closed)"
./scripts/examples.sh

echo "==> cross-language workload comparison (KnotLang 0.1 / 0.2)"
COMPARE_OUT=target ./scripts/bench-compare.sh --skip-competitors
