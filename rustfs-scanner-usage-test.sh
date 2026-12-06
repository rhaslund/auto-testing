#!/usr/bin/env bash
set -Eeuo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${1-}" == "--verify-otlp-projection" ]]; then
  shift
  exec bash "${ROOT}/scripts/validation_scanner_usage/verify_otlp_projection.sh" "$@"
fi
cd "${ROOT}"
exec python3 -B -m scripts.validation_scanner_usage.runner "$@"
