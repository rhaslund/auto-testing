#!/usr/bin/env bash
# Live-cluster admission gate: 4x4-all-volumes-full-and-restart-while-full.
# Exit 0 is an admission pass only when the Python report verdict is pass.
# --check-config and --dry-run do not satisfy the gate.
# DST, Jepsen disk-full, fuzz, and bounded-volume-enospc are not substitutes.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 -B "${SCRIPT_DIR}/scripts/live_cluster_diskfull.py" "$@"
