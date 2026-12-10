#!/usr/bin/env bash
# Generate a CycloneDX SBOM from the locked dependency graph.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

OUT="${1:-sbom.cdx.json}"
TMP="$(mktemp -t archerysec-requirements.XXXXXX)"
trap 'rm -f "$TMP"' EXIT

uv export --frozen --no-hashes --format requirements-txt -o "$TMP" >/dev/null
uv run cyclonedx-py requirements "$TMP" --output-file "$OUT" --output-format json
echo "Wrote $OUT"
