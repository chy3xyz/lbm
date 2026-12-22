#!/usr/bin/env bash
# Sustained soak launcher for LBM 0.1 (emits lbm-soak-report/1).
#
# Runs the real LBM 0.1 pipeline in one process through `lbm-soak run`:
# verification + cached verification + execution of a pure example workload,
# periodic registry persistence and reload, RSS sampling, latency sampling and
# module-hash / verdict / evidence-digest drift checks. See docs/guide/SOAK.md.
#
# A report is gate eligible only when measured_seconds >= 604800 (7x24 h) with
# zero failures and no drift/RSS violation. Gate evidence therefore requires
# actually running this script for a week on the reference host. A short run
# (for example --seconds 8) produces an honest `gate_eligible: false` report.
set -euo pipefail
cd "$(dirname "$0")/.."

readonly REQUIRED_SECONDS=604800
readonly REQUIRED_HOURS=168
readonly DEFAULT_HOURS=168
readonly DEFAULT_SAMPLE_MS=1000
readonly MAX_HOURS=1000000

usage() {
  cat <<'EOF'
Usage: scripts/soak.sh [options]

Runs `lbm-soak run` (crate lbm-soak) and writes <out>/report.json.

Options:
  --hours H          Requested duration in hours (default: 168 = 7x24)
  --seconds N        Requested duration in seconds; overrides --hours
                     (smoke runs, e.g. --seconds 8)
  --sample-ms M      RSS sampling interval in milliseconds (default: 1000)
  --out DIR          Run directory (default: target/soak/<UTC timestamp>)
  --release          Run the harness built with --release (recommended for
                     a real 7x24 soak; the default is the debug profile)
  --dry-run          Validate options and print the plan; run nothing
  -h, --help         Show this help

A run is gate eligible only when the report shows measured_seconds >= 604800
(7x24 h), an empty failures list, stable module hash / verdict / evidence
digest, rss_available true, RSS growth within the limit (default 32 MiB, see
`lbm-soak run --max-rss-growth-bytes`), and non-zero verifications/executions.
This script does NOT run the soak during a normal build.

Examples:
  scripts/soak.sh --dry-run --hours 168
  scripts/soak.sh --seconds 8 --sample-ms 500 --out tests/soak
  scripts/soak.sh --release --hours 168 --out tests/soak-7x24
EOF
}

die() {
  echo "soak: $*" >&2
  exit 2
}

is_positive() {
  local value="$1" label="$2"
  [[ "$value" =~ ^[1-9][0-9]{0,17}$ ]] || die "$label must be a positive integer, got '$value'"
}

DRY_RUN=0
RELEASE=0
HOURS="$DEFAULT_HOURS"
SECONDS_ARG=""
SAMPLE_MS="$DEFAULT_SAMPLE_MS"
OUT_DIR=""
OUT_GIVEN=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --hours)
      [[ $# -ge 2 ]] || die "--hours needs a value"
      HOURS="$2"
      shift 2
      ;;
    --hours=*)
      HOURS="${1#*=}"
      shift
      ;;
    --seconds)
      [[ $# -ge 2 ]] || die "--seconds needs a value"
      SECONDS_ARG="$2"
      shift 2
      ;;
    --seconds=*)
      SECONDS_ARG="${1#*=}"
      shift
      ;;
    --sample-ms)
      [[ $# -ge 2 ]] || die "--sample-ms needs a value"
      SAMPLE_MS="$2"
      shift 2
      ;;
    --sample-ms=*)
      SAMPLE_MS="${1#*=}"
      shift
      ;;
    --out)
      [[ $# -ge 2 ]] || die "--out needs a value"
      OUT_DIR="$2"
      OUT_GIVEN=1
      shift 2
      ;;
    --out=*)
      OUT_DIR="${1#*=}"
      OUT_GIVEN=1
      shift
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --release)
      RELEASE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (try --help)"
      ;;
  esac
done

is_positive "$HOURS" "--hours"
(( HOURS <= MAX_HOURS )) || die "--hours must be <= $MAX_HOURS, got '$HOURS'"
if [[ -n "$SECONDS_ARG" ]]; then
  is_positive "$SECONDS_ARG" "--seconds"
fi
is_positive "$SAMPLE_MS" "--sample-ms"
if (( OUT_GIVEN )) && [[ -z "$OUT_DIR" ]]; then
  die "--out needs a non-empty directory"
fi

if [[ -n "$SECONDS_ARG" ]]; then
  DURATION_SECONDS="$SECONDS_ARG"
else
  DURATION_SECONDS=$(( HOURS * 3600 ))
fi
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="target/soak/$(date -u +%Y%m%dT%H%M%SZ)"
fi

if (( DURATION_SECONDS >= REQUIRED_SECONDS )); then
  GATE_ANSWER="yes"
  GATE_HINT="duration threshold met; eligibility also requires zero failures, stable drift, RSS sampling and RSS growth within the limit"
else
  GATE_ANSWER="no"
  GATE_HINT="needs >= ${REQUIRED_SECONDS} s (${REQUIRED_HOURS} h = 7x24); requested ${DURATION_SECONDS} s, so gate_eligible will be false"
fi

CARGO_ARGS=(run -q)
PROFILE="debug"
if (( RELEASE )); then
  CARGO_ARGS+=(--release)
  PROFILE="release"
fi

if (( DRY_RUN )); then
  echo "soak plan (dry run; nothing executed):"
  echo "  duration        : ${DURATION_SECONDS} s"
  echo "  gate threshold  : ${REQUIRED_SECONDS} s (${REQUIRED_HOURS} h = 7x24)"
  echo "  gate_eligible?  : ${GATE_ANSWER} — ${GATE_HINT}"
  echo "  sample interval : ${SAMPLE_MS} ms"
  echo "  profile         : ${PROFILE}"
  echo "  report          : ${OUT_DIR}/report.json"
  echo "  command         : cargo ${CARGO_ARGS[*]} -p lbm-soak -- run --seconds ${DURATION_SECONDS} --sample-ms ${SAMPLE_MS} --out ${OUT_DIR}"
  echo "  hint            : pass --release for a real 7x24 soak; the debug profile is slower and only useful for smoke runs"
  exit 0
fi

mkdir -p "$OUT_DIR"
echo "soak: starting ${DURATION_SECONDS} s run (${PROFILE} profile, RSS sample every ${SAMPLE_MS} ms)"
cargo "${CARGO_ARGS[@]}" -p lbm-soak -- run --seconds "$DURATION_SECONDS" --sample-ms "$SAMPLE_MS" --out "$OUT_DIR"

REPORT="${OUT_DIR}/report.json"
[[ -f "$REPORT" ]] || die "soak finished without writing ${REPORT}"
echo "soak: report written to ${REPORT}"
if grep -q '"gate_eligible": true' "$REPORT"; then
  echo "soak: gate_eligible=true — validate with: cargo run -q -p lbm-soak -- check --report ${REPORT}"
else
  echo "soak: gate_eligible=false — this report is NOT gate evidence; inspect failures, drift, RSS and measured_seconds in ${REPORT}"
fi
