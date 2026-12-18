#!/usr/bin/env bash
# Rebuild tests/fixtures/*.lbm from the built-in deterministic examples.
# If a layout or generator change alters a module hash, update the pins in
# tests/suite/tests/common/mod.rs and the README table afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."

out="tests/fixtures"
mkdir -p "$out"

for name in arithmetic file-digest branch division emit; do
  cargo run --quiet -p lbm-cli -- build "$name" -o "$out/$name.lbm"
done

echo
echo "Fixture hashes (compare with tests/suite/tests/common/mod.rs and README.md):"
for name in arithmetic file-digest branch division emit; do
  cargo run --quiet -p lbm-cli -- hash "$out/$name.lbm" | head -n 1 | sed "s/^/$name: /"
done
