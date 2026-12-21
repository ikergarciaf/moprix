#!/usr/bin/env bash
# Run a recurring authorised assessment and compare it with the previous run.
set -euo pipefail

if [[ $# -lt 1 || $# -gt 3 ]]; then
  echo "Usage: moprix-monitor.sh <target> [output-directory] [ports]" >&2
  exit 2
fi

TARGET="$1"
OUTPUT_DIR="${2:-./moprix-monitor}"
mkdir -p "$OUTPUT_DIR"

if ! command -v moprix >/dev/null 2>&1; then
  echo "moprix is not installed or is not on PATH." >&2
  exit 127
fi

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
CURRENT="$OUTPUT_DIR/$TIMESTAMP.json"
LATEST="$OUTPUT_DIR/latest.json"
CHANGES="$OUTPUT_DIR/$TIMESTAMP-changes.pdf"

# Subdomain discovery is explicit here so recurring runs can track DNS assets.
# Use this wrapper only when the target and discovered subdomains are in scope.
if [[ -n "${3:-}" ]]; then
  moprix all "$TARGET" --profile standard --include-subdomains -p "$3" -o "$CURRENT"
else
  moprix all "$TARGET" --profile standard --include-subdomains -o "$CURRENT"
fi

if [[ -f "$LATEST" ]]; then
  moprix compare "$LATEST" "$CURRENT" -o "$CHANGES"
  echo "Comparison report: $CHANGES"
else
  echo "No previous baseline found; this run establishes the baseline."
fi

cp "$CURRENT" "$LATEST.tmp"
mv -f "$LATEST.tmp" "$LATEST"
echo "Assessment saved: $CURRENT"
