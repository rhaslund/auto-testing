#!/usr/bin/env bash
# Pre-release high-concurrency zero-retry S3 stress & HTTP 503 root-cause gate for RustFS.
# Supports both self-spawned local 4x4/1x4 clusters (`spawn-local` / `orbstack-4x4`) and
# external staging/production-like clusters (`external`).

set -euo pipefail

# Ensure sufficient open file descriptors on macOS/Linux for 4x4 nodes + high-concurrency client sockets.
ulimit -n 65536 2>/dev/null || ulimit -n 10240 2>/dev/null || true

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STRESS_MANIFEST="${SCRIPT_DIR}/tools/rustfs-stress/Cargo.toml"
STRESS_BIN="${SCRIPT_DIR}/tools/rustfs-stress/target/release/rustfs-stress"
DEFAULT_CONFIG="${SCRIPT_DIR}/configs/stress_503_gate.toml"

MODE="gate"
PROFILE="release-gate"
CLUSTER_MODE="spawn-local"
RUSTFS_BIN="${RUSTFS_BINARY:-}"
ENDPOINTS=""
OUT_DIR="${SCRIPT_DIR}/artifacts/stress-503-$(date +%Y%m%d-%H%M%S)"
EXTRA_ARGS=()

usage() {
  cat <<'EOF'
Usage: ./rustfs-stress-503-gate.sh [options] [-- extra rustfs-stress args]

Options:
  --mode <gate|run>                   Subcommand: `gate` fails on SLA violation (exit 2), `run` always exits 0 (default: gate)
  --profile <pr-smoke|release-gate>   Built-in or config profile tier (default: release-gate)
  --cluster-mode <mode>               `spawn-local` (default), `orbstack-4x4`, or `external`
  --rustfs-bin <path>                 Path to `rustfs` server binary (for spawn-local / orbstack-4x4)
  --endpoints <url1,url2,...>         Comma-separated S3 endpoints (for --cluster-mode external)
  --out-dir <dir>                     Output artifact directory
  -h, --help                          Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode)
      MODE="$2"
      shift 2
      ;;
    --profile)
      PROFILE="$2"
      shift 2
      ;;
    --cluster-mode)
      CLUSTER_MODE="$2"
      shift 2
      ;;
    --rustfs-bin)
      RUSTFS_BIN="$2"
      shift 2
      ;;
    --endpoints)
      ENDPOINTS="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      EXTRA_ARGS+=("$@")
      break
      ;;
    *)
      EXTRA_ARGS+=("$1")
      shift
      ;;
  esac
done

if [[ ! -x "${STRESS_BIN}" ]]; then
  echo "[stress-503-gate] Building rustfs-stress release binary..."
  cargo build --release --manifest-path "${STRESS_MANIFEST}"
fi

CMD=("${STRESS_BIN}" "${MODE}" "--cluster-mode" "${CLUSTER_MODE}" "--out-dir" "${OUT_DIR}")

if [[ "${PROFILE}" == "release-gate" && -f "${DEFAULT_CONFIG}" ]]; then
  CMD+=("--config" "${DEFAULT_CONFIG}")
else
  CMD+=("--profile" "${PROFILE}")
fi

if [[ -n "${RUSTFS_BIN}" ]]; then
  CMD+=("--rustfs-bin" "${RUSTFS_BIN}")
fi

if [[ -n "${ENDPOINTS}" ]]; then
  CMD+=("--endpoints" "${ENDPOINTS}")
fi

if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
  CMD+=("${EXTRA_ARGS[@]}")
fi

echo "[stress-503-gate] Executing: ${CMD[*]}"
"${CMD[@]}"
