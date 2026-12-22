#!/usr/bin/env bash
# Capture live release trust evidence for a tagged LBM GitHub Release.
#
# Downloads the assets of a published tag with `gh release download`, then
# runs `lbm-live-trust record`, which verifies every signed file with
# `cosign verify-blob` and `gh attestation verify` and writes one
# `lbm-live-release-trust/1` report. This script never implements Sigstore or
# attestation cryptography itself; it only drives the official tools.
#
# This requires a real tagged release, an authenticated `gh` and an installed
# `cosign`. It is never run by CI or by scripts/check.sh. See
# docs/guide/LIVE-RELEASE-TRUST.md for the runbook.
set -euo pipefail

cd "$(dirname "$0")/.."

TAG=""
REPO="chy3xyz/lbm"
OUT="target/live-release-trust"
WORKDIR=""
COSIGN_BIN="cosign"
GH_BIN="gh"
COMMIT=""
DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: scripts/live-release-trust.sh --tag vX.Y.Z [options]

Download a tagged GitHub Release and capture cosign verify-blob /
gh attestation verify evidence into one lbm-live-release-trust/1 report.

Options:
  --tag vX.Y.Z       Release tag to verify (required; must start with 'v')
  --commit SHA       Tagged commit (40 lowercase hex). Default in a real run:
                     `git rev-parse HEAD`. Pass the tagged commit explicitly,
                     e.g. --commit "$(git rev-parse vX.Y.Z^{commit})".
  --repo OWNER/NAME  Repository that owns the release (default: chy3xyz/lbm)
  --out DIR          Directory for report.json
                     (default: target/live-release-trust)
  --workdir DIR      Directory for the downloaded assets
                     (default: target/live-release-trust-work/<tag>)
                     Its contents are cleared before download and kept after
                     the run for audit; never point it at a precious directory.
  --cosign PATH      cosign executable (default: cosign on PATH)
  --gh PATH          GitHub CLI executable (default: gh on PATH)
  --dry-run          Print the commands and report path only; run no network
                     request and no tool
  -h, --help         Show this help

Real run prerequisites: `gh auth login` (or GH_TOKEN) with access to the
repository, `cosign` on PATH, and the tagged release published by
.github/workflows/release.yml with archives, sbom.cdx.json, SHA256SUMS and one
.bundle per signed file.

Exit status: 0 when every signed file verified (all_verified); otherwise the
non-zero exit status of `lbm-live-trust record` is propagated. The report is
still written when verification fails.
EOF
}

die() {
  echo "live-release-trust: $*" >&2
  exit 1
}

validate_commit() {
  case "$1" in
    *[!0-9a-f]*) die "--commit must be 40 lowercase hex characters (got '$1')" ;;
  esac
  if [ "${#1}" -ne 40 ]; then
    die "--commit must be 40 lowercase hex characters (got '$1')"
  fi
}

# Print a command with shell-safe quoting so dry-run output can be copied.
print_cmd() {
  local first=1 arg
  for arg in "$@"; do
    if [ "$first" -eq 1 ]; then
      printf '%q' "$arg"
      first=0
    else
      printf ' %q' "$arg"
    fi
  done
  printf '\n'
}

print_record_cmd() {
  printf 'cargo run -q -p lbm-live-trust -- record --tag %q --commit ' "$TAG"
  if [ -n "$COMMIT" ]; then
    printf '%q' "$COMMIT"
  else
    printf '"$(git rev-parse HEAD)"'
  fi
  printf ' --repo %q --dir %q --out %q --cosign %q --gh %q\n' \
    "$REPO" "$WORKDIR" "$REPORT_PATH" "$COSIGN_BIN" "$GH_BIN"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --tag)
      [ "$#" -ge 2 ] || die "--tag needs a value"
      TAG="$2"
      shift 2
      ;;
    --commit)
      [ "$#" -ge 2 ] || die "--commit needs a value"
      COMMIT="$2"
      shift 2
      ;;
    --repo)
      [ "$#" -ge 2 ] || die "--repo needs a value"
      REPO="$2"
      shift 2
      ;;
    --out)
      [ "$#" -ge 2 ] || die "--out needs a directory"
      OUT="$2"
      shift 2
      ;;
    --workdir)
      [ "$#" -ge 2 ] || die "--workdir needs a directory"
      WORKDIR="$2"
      shift 2
      ;;
    --cosign)
      [ "$#" -ge 2 ] || die "--cosign needs a path"
      COSIGN_BIN="$2"
      shift 2
      ;;
    --gh)
      [ "$#" -ge 2 ] || die "--gh needs a path"
      GH_BIN="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    *)
      die "unknown option: $1 (try --help)"
      ;;
  esac
done

# --- Argument validation (applies to dry-run too) -------------------------

[ -n "$TAG" ] || die "--tag is required (for example --tag v0.1.1)"
case "$TAG" in
  v?*) ;;
  *) die "--tag must start with 'v' and have a version after it (got '$TAG')" ;;
esac
case "$TAG" in
  *[[:space:]]*) die "--tag must not contain whitespace (got '$TAG')" ;;
esac

case "$REPO" in
  ""|/*|*/|*/*/*) die "--repo must be OWNER/NAME with exactly one '/' (got '$REPO')" ;;
  */*) ;;
  *) die "--repo must be OWNER/NAME with exactly one '/' (got '$REPO')" ;;
esac
case "$REPO" in
  *[[:space:]]*) die "--repo must not contain whitespace (got '$REPO')" ;;
esac

if [ -n "$COMMIT" ]; then
  validate_commit "$COMMIT"
fi

if [ -z "$WORKDIR" ]; then
  WORKDIR="target/live-release-trust-work/$TAG"
fi
case "$WORKDIR" in
  ""|"/"|"."|"./"|".."|"../")
    die "--workdir must name a dedicated directory, not '$WORKDIR' (its contents are cleared)"
    ;;
esac

REPORT_PATH="$OUT/report.json"
DOWNLOAD_CMD=("$GH_BIN" release download "$TAG" --repo "$REPO" --dir "$WORKDIR" --clobber)

# --- Dry run: print the plan, touch nothing ---------------------------------

if [ "$DRY_RUN" -eq 1 ]; then
  echo "live-release-trust: dry run (no network, no tools executed)"
  echo "  repository : $REPO"
  echo "  tag        : $TAG"
  if [ -n "$COMMIT" ]; then
    echo "  commit     : $COMMIT"
  else
    echo "  commit     : <resolved with git rev-parse HEAD at run time>"
  fi
  echo "  workdir    : $WORKDIR"
  echo "  report     : $REPORT_PATH"
  echo "  cosign     : $COSIGN_BIN"
  echo "  gh         : $GH_BIN"
  echo
  echo "commands:"
  printf '  '
  print_cmd "${DOWNLOAD_CMD[@]}"
  printf '  '
  print_record_cmd
  echo
  echo "target report: $REPORT_PATH"
  exit 0
fi

# --- Real run ---------------------------------------------------------------

command -v "$COSIGN_BIN" >/dev/null 2>&1 || die "cosign executable not found: $COSIGN_BIN (install cosign or pass --cosign PATH)"
command -v "$GH_BIN" >/dev/null 2>&1 || die "gh executable not found: $GH_BIN (install GitHub CLI or pass --gh PATH)"

if [ -z "$COMMIT" ]; then
  COMMIT="$(git rev-parse HEAD)" || die "cannot resolve HEAD with git; pass --commit SHA"
fi
validate_commit "$COMMIT"

echo "live-release-trust: preparing a fresh work directory at $WORKDIR"
mkdir -p "$WORKDIR"
find "$WORKDIR" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +

echo "live-release-trust: downloading release $TAG from $REPO"
"${DOWNLOAD_CMD[@]}"
asset_count="$(find "$WORKDIR" -maxdepth 1 -type f | wc -l | tr -d ' ')"
echo "live-release-trust: downloaded $asset_count asset(s) into $WORKDIR"

mkdir -p "$OUT"
RECORD_CMD=(
  cargo run -q -p lbm-live-trust -- record
  --tag "$TAG"
  --commit "$COMMIT"
  --repo "$REPO"
  --dir "$WORKDIR"
  --out "$REPORT_PATH"
  --cosign "$COSIGN_BIN"
  --gh "$GH_BIN"
)
echo "live-release-trust: running cosign verify-blob and gh attestation verify capture"
set +e
"${RECORD_CMD[@]}"
status=$?
set -e
echo "live-release-trust: report: $REPORT_PATH"
echo "live-release-trust: downloaded assets kept in $WORKDIR for audit"
if [ "$status" -ne 0 ]; then
  echo "live-release-trust: verification did not pass (record exit $status); inspect the report before using it as evidence" >&2
  exit "$status"
fi
echo "live-release-trust: all signed files verified; validate with 'lbm-live-trust check --report $REPORT_PATH' before committing the report"
exit 0
