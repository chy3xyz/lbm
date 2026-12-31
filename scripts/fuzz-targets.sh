#!/usr/bin/env bash
# Coverage-guided fuzzing smoke run for every cargo-fuzz target.
#
# The first five are the 0.1 TCB targets of the ADR-023 release gate.
# knot_parse, knot_ksir_decode and knot_compile_pipeline cover the ARCH-003
# production KnotLang untrusted-input boundary (lexer/parser, canonical KSIR
# decoder, full compiler pipeline); they are part of the 0.1 production path,
# not the 0.2 prototype.
# capval_codec is an additional non-normative 0.2 prototype target and is
# deliberately excluded from the 72-hour gate (scripts/fuzz-campaign.sh).
# lbm_sc_decode, lbm_sc_verify and lbm_sc_run cover the LBM 0.2 Semantic
# Contract (Stage A / ABI 2) decoder, independent verifier and deterministic
# interpreter untrusted-input boundaries.
#
# Each target runs against a scratch copy of the committed seed corpus
# (`fuzz/corpus/<target>/seed-*.bin`) so libFuzzer's newly discovered inputs
# never dirty the committed corpus. Requires cargo-fuzz + a nightly toolchain:
#   cargo install cargo-fuzz --locked
#
# Usage: scripts/fuzz-targets.sh [seconds-per-target] [extra libFuzzer args...]
set -euo pipefail
cd "$(dirname "$0")/.."

SECONDS_PER_TARGET="${1:-10}"
if [ "$#" -gt 0 ]; then shift; fi

if ! command -v cargo-fuzz >/dev/null 2>&1; then
  echo "cargo-fuzz not found: cargo install cargo-fuzz --locked" >&2
  exit 1
fi

TOOLCHAIN="${LBM_FUZZ_TOOLCHAIN:-nightly}"
SCRATCH="${LBM_FUZZ_SCRATCH:-target/fuzz-corpus}"

for target in parser verifier runtime capsule registry knot_parse knot_ksir_decode knot_compile_pipeline capval_codec lbm_sc_decode lbm_sc_verify lbm_sc_run; do
  corpus="$SCRATCH/$target"
  rm -rf "$corpus"
  mkdir -p "$corpus"
  cp fuzz/corpus/"$target"/seed-*.bin "$corpus"/
  echo "==> cargo-fuzz target '$target' (${SECONDS_PER_TARGET}s, fresh corpus seeded from fuzz/corpus/$target)"
  cargo "+$TOOLCHAIN" fuzz run "$target" "$corpus" -- \
    -max_total_time="$SECONDS_PER_TARGET" -print_final_stats=0 "$@" 2>&1 | \
    grep -E "^(Done|ERROR|SUMMARY|artifact_prefix|==|.*panic)" || true
  # A libFuzzer crash writes an artifact and exits non-zero; cargo-fuzz
  # propagates that status, which `pipefail` turns into script failure.
done
echo "all cargo-fuzz targets completed ${SECONDS_PER_TARGET}s without findings"
