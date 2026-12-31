#!/usr/bin/env bash
# Reproducible coverage-guided fuzz campaign for the ADR-023 release gate.
#
# Each selected cargo-fuzz target runs from a fresh scratch corpus seeded with
# the committed fuzz/corpus/<target>/seed-*.bin files. Newly discovered inputs
# stay in the run directory; committed corpora are never modified. Crash
# artifacts, libFuzzer logs, the pinned toolchain and a machine-readable report
# are written under --out for release evidence.
#
# The default is 72 hours PER TARGET (sequential by default). Use --parallel
# on a runner with one core per target to finish in 72h wall-clock time.
set -euo pipefail
cd "$(dirname "$0")/.."

# Five frozen 0.1 TCB targets plus the six KnotLang / LBM 0.2 Stage A targets
# required by ADR-034 D9.
readonly ALL_TARGETS="parser verifier runtime capsule registry knot_parse knot_ksir_decode knot_compile_pipeline lbm_sc_decode lbm_sc_verify lbm_sc_run"
readonly GATE_SECONDS=$((72 * 60 * 60))

usage() {
  cat <<'EOF'
Usage: scripts/fuzz-campaign.sh [options]

Options:
  --dry-run              Validate configuration and print the plan; run nothing
  --parallel             Run targets concurrently (one core per target)
  --hours HOURS          Hours per target (default: 72, or LBM_FUZZ_CAMPAIGN_HOURS)
  --seconds SECONDS      Seconds per target; overrides --hours (smoke tests)
  --targets CSV          Comma-separated subset of: parser,verifier,runtime,capsule,registry,knot_parse,knot_ksir_decode,knot_compile_pipeline,lbm_sc_decode,lbm_sc_verify,lbm_sc_run
  --out DIR              Run directory (default: target/fuzz-campaign/<UTC timestamp>)
  --corpus DIR           Extra seed corpus root; DIR/<target>/ or DIR/*.bin is copied
  -h, --help             Show this help

Environment:
  LBM_FUZZ_TOOLCHAIN           Rust toolchain for cargo fuzz (default: nightly)
  LBM_FUZZ_CAMPAIGN_DIR        Same as --out
  LBM_FUZZ_CAMPAIGN_HOURS      Same as --hours
  LBM_FUZZ_CAMPAIGN_SECONDS    Same as --seconds
  LBM_FUZZ_TARGETS             Same as --targets
  LBM_FUZZ_EXTRA_CORPUS        Same as --corpus
  LBM_FUZZ_LIBFUZZER_ARGS      Extra libFuzzer flags (space-separated)

A gate-eligible run needs all eleven targets (five 0.1 TCB plus six KnotLang /
LBM 0.2 Stage A), >= 72h per target, zero crashes and zero artifacts. This
script does NOT run the campaign during a normal build.
EOF
}

die() {
  echo "fuzz-campaign: $*" >&2
  exit 2
}

DRY_RUN=0
PARALLEL=0
HOURS="${LBM_FUZZ_CAMPAIGN_HOURS:-72}"
DURATION_SECONDS="${LBM_FUZZ_CAMPAIGN_SECONDS:-}"
TARGETS_CSV="${LBM_FUZZ_TARGETS:-$ALL_TARGETS}"
RUN_DIR="${LBM_FUZZ_CAMPAIGN_DIR:-}"
EXTRA_CORPUS="${LBM_FUZZ_EXTRA_CORPUS:-}"
TOOLCHAIN="${LBM_FUZZ_TOOLCHAIN:-nightly}"
EXTRA_LIBFUZZER_ARGS="${LBM_FUZZ_LIBFUZZER_ARGS:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1; shift ;;
    --parallel) PARALLEL=1; shift ;;
    --hours) [ "$#" -ge 2 ] || die "--hours needs a value"; HOURS="$2"; shift 2 ;;
    --hours=*) HOURS="${1#*=}"; shift ;;
    --seconds) [ "$#" -ge 2 ] || die "--seconds needs a value"; DURATION_SECONDS="$2"; shift 2 ;;
    --seconds=*) DURATION_SECONDS="${1#*=}"; shift ;;
    --targets) [ "$#" -ge 2 ] || die "--targets needs a value"; TARGETS_CSV="$2"; shift 2 ;;
    --targets=*) TARGETS_CSV="${1#*=}"; shift ;;
    --out) [ "$#" -ge 2 ] || die "--out needs a value"; RUN_DIR="$2"; shift 2 ;;
    --out=*) RUN_DIR="${1#*=}"; shift ;;
    --corpus) [ "$#" -ge 2 ] || die "--corpus needs a value"; EXTRA_CORPUS="$2"; shift 2 ;;
    --corpus=*) EXTRA_CORPUS="${1#*=}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

if [ -z "$DURATION_SECONDS" ]; then
  DURATION_SECONDS="$(awk -v h="$HOURS" 'BEGIN { printf "%.0f", h * 3600 }')"
fi
case "$DURATION_SECONDS" in
  ''|*[!0-9]*) die "duration must be a positive integer number of seconds" ;;
esac
[ "$DURATION_SECONDS" -gt 0 ] || die "duration must be a positive integer number of seconds"

# Split on commas and/or spaces, then deduplicate without bash-4 associative arrays.
TARGETS_CSV="${TARGETS_CSV//,/ }"
TARGET_ARRAY=()
for candidate in $TARGETS_CSV; do
  case " $ALL_TARGETS " in
    *" $candidate "*) ;;
    *) die "unknown fuzz target: $candidate (expected: $ALL_TARGETS)" ;;
  esac
  duplicate=0
  for existing in ${TARGET_ARRAY[@]+"${TARGET_ARRAY[@]}"}; do
    if [ "$existing" = "$candidate" ]; then duplicate=1; break; fi
  done
  [ "$duplicate" -eq 0 ] && TARGET_ARRAY+=("$candidate")
done
[ "${#TARGET_ARRAY[@]}" -gt 0 ] || die "no fuzz targets selected"

if [ -z "$RUN_DIR" ]; then
  RUN_DIR="target/fuzz-campaign/$(date -u +%Y%m%dT%H%M%SZ)"
fi
case "$RUN_DIR" in
  /*) ;;
  *) RUN_DIR="$PWD/$RUN_DIR" ;;
esac
case "$RUN_DIR/" in
  "$PWD/fuzz/corpus/"*) die "--out must not be inside the committed fuzz/corpus" ;;
esac

if [ -n "$EXTRA_CORPUS" ] && [ ! -d "$EXTRA_CORPUS" ]; then
  die "extra corpus directory not found: $EXTRA_CORPUS"
fi

if [ "$DRY_RUN" -eq 1 ]; then
  echo "DRY RUN — no fuzz targets started"
  echo "run_dir:            $RUN_DIR"
  echo "toolchain:          $TOOLCHAIN"
  echo "seconds_per_target: $DURATION_SECONDS ($(awk -v s="$DURATION_SECONDS" 'BEGIN { printf "%.3f", s / 3600 }') hours)"
  echo "gate_eligible:      $([ "$DURATION_SECONDS" -ge "$GATE_SECONDS" ] && echo yes || echo no)"
  echo "parallel:           $PARALLEL"
  echo "targets:            ${TARGET_ARRAY[*]}"
  echo "extra_corpus:       ${EXTRA_CORPUS:-<none>}"
  for target in "${TARGET_ARRAY[@]}"; do
    echo "would run: cargo +$TOOLCHAIN fuzz run $target $RUN_DIR/$target/corpus -- -max_total_time=$DURATION_SECONDS -artifact_prefix=$RUN_DIR/$target/artifacts/ -print_final_stats=1 -use_value_profile=1 -timeout=25"
  done
  exit 0
fi

command -v cargo-fuzz >/dev/null 2>&1 || die "cargo-fuzz not found: cargo install cargo-fuzz --locked"
rustc "+$TOOLCHAIN" -Vv >/dev/null 2>&1 || die "rustc toolchain '$TOOLCHAIN' is unavailable"
git rev-parse HEAD >/dev/null 2>&1 || die "run inside a git worktree"

for target in "${TARGET_ARRAY[@]}"; do
  if ! compgen -G "fuzz/corpus/$target/seed-*.bin" >/dev/null; then
    die "missing committed seed corpus for target '$target'"
  fi
done

mkdir -p "$RUN_DIR"
{
  echo "generated_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "git_commit=$(git rev-parse HEAD)"
  echo "requested_toolchain=$TOOLCHAIN"
  echo "rustc=$(rustc "+$TOOLCHAIN" -Vv 2>&1 | tr '\n' ';')"
  echo "cargo=$(cargo "+$TOOLCHAIN" -V 2>&1)"
  echo "cargo_fuzz=$(cargo "+$TOOLCHAIN" fuzz --version 2>&1 || true)"
} > "$RUN_DIR/toolchain.txt"

run_target() {
  local target="$1"
  local tdir="$RUN_DIR/$target"
  local corpus="$tdir/corpus"
  local artifacts="$tdir/artifacts"
  local meta="$tdir/meta.tsv"
  mkdir -p "$corpus" "$artifacts" "$tdir/logs"

  cp fuzz/corpus/"$target"/seed-*.bin "$corpus"/

  if [ -n "$EXTRA_CORPUS" ]; then
    local extra="$EXTRA_CORPUS/$target"
    [ -d "$extra" ] || extra="$EXTRA_CORPUS"
    local added=0
    local file
    for file in "$extra"/*.bin; do
      [ -e "$file" ] || continue
      added=$((added + 1))
      cp "$file" "$corpus/extra-$added.bin"
    done
  fi

  local corpus_before
  corpus_before="$(find "$corpus" -maxdepth 1 -type f -name '*.bin' | wc -l | tr -d ' ')"

  local started_at started_epoch exit_code ended_at ended_epoch artifacts_count corpus_after status
  started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  started_epoch="$(date -u +%s)"
  local log="$tdir/logs/libfuzzer.log"
  local -a fuzz_args=(
    "-max_total_time=$DURATION_SECONDS"
    "-artifact_prefix=$artifacts/"
    "-print_final_stats=1"
    "-use_value_profile=1"
    "-timeout=25"
  )
  if [ -n "$EXTRA_LIBFUZZER_ARGS" ]; then
    local -a extra_args=()
    read -r -a extra_args <<< "$EXTRA_LIBFUZZER_ARGS"
    fuzz_args+=("${extra_args[@]}")
  fi

  echo "==> $target: $DURATION_SECONDS s, log: $log"
  set +e
  cargo "+$TOOLCHAIN" fuzz run "$target" "$corpus" -- "${fuzz_args[@]}" > "$log" 2>&1
  exit_code=$?
  set -e

  ended_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  ended_epoch="$(date -u +%s)"
  artifacts_count="$(find "$artifacts" -maxdepth 1 -type f | wc -l | tr -d ' ')"
  corpus_after="$(find "$corpus" -maxdepth 1 -type f -name '*.bin' | wc -l | tr -d ' ')"
  if [ "$exit_code" -eq 0 ] && [ "$artifacts_count" -eq 0 ]; then
    status="pass"
  else
    status="fail"
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$target" "$DURATION_SECONDS" "$((ended_epoch - started_epoch))" "$status" "$exit_code" \
    "$started_at" "$ended_at" "$log" "$artifacts" "$artifacts_count" "$corpus_before" "$corpus_after" \
    > "$meta"
  printf '%s\t%s\n' "$target" "$status" > "$tdir/status.txt"
}

if [ "$PARALLEL" -eq 1 ]; then
  pids=()
  for target in "${TARGET_ARRAY[@]}"; do
    run_target "$target" &
    pids+=("$!")
  done
  for pid in "${pids[@]}"; do
    wait "$pid" || true
  done
else
  for target in "${TARGET_ARRAY[@]}"; do
    run_target "$target"
  done
fi

manifest="$RUN_DIR/manifest.tsv"
printf 'target\trequested_seconds\tactual_seconds\tstatus\texit_code\tstarted_at\tended_at\tlog\tartifacts_dir\tartifact_count\tcorpus_before\tcorpus_after\n' > "$manifest"
for target in "${TARGET_ARRAY[@]}"; do
  cat "$RUN_DIR/$target/meta.tsv" >> "$manifest"
done

python3 scripts/fuzz_report.py \
  --manifest "$manifest" \
  --toolchain "$RUN_DIR/toolchain.txt" \
  --out "$RUN_DIR" \
  --seconds "$DURATION_SECONDS" \
  --parallel "$PARALLEL" \
  --extra-corpus "$EXTRA_CORPUS"

echo "campaign report: $RUN_DIR/report.md"
if awk -F '\t' 'NR > 1 && $4 == "fail" { found = 1 } END { exit found ? 0 : 1 }' "$manifest"; then
  echo "campaign FAILED — inspect artifacts under $RUN_DIR" >&2
  exit 1
fi
echo "campaign clean for ${#TARGET_ARRAY[@]} target(s); gate evidence written to $RUN_DIR"
