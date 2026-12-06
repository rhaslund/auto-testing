#!/usr/bin/env bash
#
# run-pre-release-soak.sh
# Turnkey GitHub-Actions-independent Pre-Release 72h Soak & Warp Baseline Gate Launcher
#
# Supports:
#   --mode {foreground,nohup,systemd}
#   --status <output-dir>
#   --stop <output-dir>
#   --duration-hours 72  |  --smoke-minutes 5
#   --endpoints http://n1:9000,http://n2:9000,...
#   --nodes "n1,n2,n3,n4"
#   --data-glob '/data/rustfs*'
#   --perf-baseline <dir> --perf-candidate <dir>

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SOAK_RUNNER="${SCRIPT_DIR}/soak_runner.py"
PERF_GATE="${SCRIPT_DIR}/perf_baseline_gate.py"
PYTHON_BIN="${PYTHON_BIN:-python3}"

MODE="foreground"
INTERNAL_WORKER=0
STATUS_DIR=""
STOP_DIR=""
OUTPUT_DIR=""
ENDPOINTS=""
NODES="local"
DATA_GLOB="/data/rustfs*"
DURATION_HOURS="72"
SMOKE_MINUTES=""
CONCURRENCY="16"
RESUME=0
ENABLE_CHAOS=0
ENABLE_WORM=0
S3_BACKEND="stdlib"
WARMUP_MINUTES=""
SAMPLE_INTERVAL_SECS=""
RECLAIM_WAVE_HOURS=""
RECLAIM_GRACE_SECS=""
MIN_RECLAIM_RATIO="0.85"
PERF_BASELINE=""
PERF_CANDIDATE=""
MAX_TP_DROP_PCT="10"
MAX_P99_INC_PCT="20"
RUN_SOAK_ON_PERF_FAIL=0
SSH_USER=""
SSH_PORT="22"
SSH_KEY=""
INSECURE_TLS=0
CA_BUNDLE=""
EXTRA_SOAK_ARGS=()

usage() {
  cat <<'EOF'
Usage:
  run-pre-release-soak.sh [options] [-- extra_soak_runner_args...]

Modes & Lifecycle:
  --mode {foreground|nohup|systemd}  Execution mode (default: foreground)
  --status <dir>                     Show live progress, telemetry & gate status for <dir>
  --stop <dir>                       Send graceful SIGTERM to flush checkpoint and stop <dir>
  --resume                           Resume interrupted soak from <output-dir>/soak-checkpoint.json
  --output-dir <dir>                 Unified Release Gate artifact directory

Duration & Cluster Target:
  --duration-hours <hours>           Endurance soak duration in hours (default: 72)
  --smoke-minutes <minutes>          Quick pre-flight smoke run (overrides --duration-hours)
  --endpoints <csv>                  Comma-separated S3 endpoints (required for run)
  --nodes <list>                     Space/comma-separated storage nodes for SSH telemetry
  --data-glob <glob>                 Storage drive path glob on nodes (default: '/data/rustfs*')
  --concurrency <n>                  S3 mixed-workload worker threads (default: 16)
  --s3-backend {stdlib|boto3|auto}   S3 client backend (default: stdlib)
  --enable-chaos                     Enable controlled SSH node restart / drive fault hooks
  --enable-worm                      Include WORM Object-Lock bucket in workload
  --warmup-minutes <min>             Post-warmup stabilization window before OLS slope check
  --sample-interval-secs <sec>       Node telemetry collection interval in seconds
  --reclaim-wave-hours <hours>       Disk space-reclamation wave period in hours
  --reclaim-grace-secs <sec>         Grace window after wave deletion before disk check
  --min-reclaim-ratio <0..1>         Minimum physical space reclaim ratio (default: 0.85)
  --ssh-user <user>                  SSH username for node telemetry/chaos
  --ssh-port <port>                  SSH port (default: 22)
  --ssh-key <path>                   SSH private key path
  --insecure-tls                     Skip TLS certificate verification on HTTPS endpoints
  --ca-bundle <path>                 Custom CA bundle path for HTTPS endpoints

Optional Warp Performance Regression Gate:
  --perf-baseline <dir>              Baseline rustfs_performance_testing.sh output directory
  --perf-candidate <dir>             Candidate rustfs_performance_testing.sh output directory
  --max-throughput-drop-pct <pct>    Max allowed throughput drop % (default: 10)
  --max-p99-increase-pct <pct>       Max allowed P99 latency increase % (default: 20)
  --run-soak-on-perf-fail            Continue into soak even if perf baseline gate fails

Environment Credentials (never passed on CLI process args):
  RUSTFS_ACCESS_KEY / AWS_ACCESS_KEY_ID / WARP_ACCESS_KEY
  RUSTFS_SECRET_KEY / AWS_SECRET_ACCESS_KEY / WARP_SECRET_KEY
EOF
}

show_status() {
  local dir="$1"
  if [[ ! -d "${dir}" ]]; then
    echo "error: release gate directory not found: ${dir}" >&2
    return 1
  fi
  "${PYTHON_BIN}" -B - "${dir}" <<'PYEOF'
import json
import os
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1]).resolve()
print(f"=== RustFS Pre-Release Gate Status: {root} ===")

meta_path = root / "launcher-meta.json"
if meta_path.is_file():
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    print(f"Mode           : {meta.get('mode', 'unknown')}")
    print(f"Started At     : {meta.get('started_at_iso', 'unknown')}")
    print(f"Target Hours   : {meta.get('duration_hours', 'unknown')}")
    print(f"Endpoints      : {meta.get('endpoints', 'unknown')}")
    print(f"Nodes          : {meta.get('nodes', 'unknown')}")

pid_file = root / "soak.pid"
unit_file = root / "systemd.unit"
proc_state = "NOT_RUNNING"
if pid_file.is_file():
    raw_pid = pid_file.read_text(encoding="utf-8").strip()
    if raw_pid.isdigit():
        pid = int(raw_pid)
        try:
            os.kill(pid, 0)
            proc_state = f"RUNNING (pid={pid})"
        except OSError:
            proc_state = f"EXITED (last_pid={pid})"
elif unit_file.is_file():
    unit = unit_file.read_text(encoding="utf-8").strip()
    res = subprocess.run(
        ["systemctl", "--user", "is-active", unit],
        capture_output=True,
        text=True,
        check=False,
    )
    proc_state = f"SYSTEMD ({unit}: {res.stdout.strip() or 'unknown'})"
print(f"Process State  : {proc_state}")

perf_path = root / "perf-gate-verdict.json"
if perf_path.is_file():
    perf = json.loads(perf_path.read_text(encoding="utf-8"))
    print(
        f"Perf Gate      : {perf.get('verdict')} "
        f"(regressions={perf.get('regression_count', 0)})"
    )

ckpt_path = root / "soak-checkpoint.json"
if ckpt_path.is_file():
    ckpt = json.loads(ckpt_path.read_text(encoding="utf-8"))
    ops = ckpt.get("op_counts", {})
    ok_ops = sum(int(v.get("ok", 0)) for v in ops.values())
    err_ops = sum(int(v.get("err", 0)) for v in ops.values())
    elapsed_h = float(ckpt.get("elapsed_prior_secs", 0.0)) / 3600.0
    print(
        f"Checkpoint     : elapsed={elapsed_h:.3f}h, ok_ops={ok_ops}, err_ops={err_ops}, "
        f"live_keys={len(ckpt.get('live_objects', {}))}, "
        f"corruptions={len(ckpt.get('integrity_violations', []))}, "
        f"reclaim_waves={len(ckpt.get('reclamation_waves', []))}"
    )

tel_path = root / "telemetry.jsonl"
if tel_path.is_file():
    latest_by_node = {}
    with tel_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                row = json.loads(line)
                latest_by_node[row.get("node", "unknown")] = row
    for node, row in sorted(latest_by_node.items()):
        print(
            f"Telemetry[{node}]: pid={row.get('pid')} rss={row.get('rss_mib')}MiB "
            f"fds={row.get('open_fds')}/{row.get('fd_limit')} "
            f"tmp_orphans={row.get('tmp_orphan_files')} "
            f"bkp_residue={row.get('bkp_residue_count')}"
        )

verdict_path = root / "soak-verdict.json"
if verdict_path.is_file():
    verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
    print(f"Soak Verdict   : {verdict.get('verdict')}")
    for gname, ginfo in verdict.get("gates", {}).items():
        status_str = "PASS" if ginfo.get("passed") else "FAIL"
        print(f"  - {gname}: {status_str} ({ginfo.get('detail')})")
PYEOF
}

stop_run() {
  local dir="$1"
  if [[ ! -d "${dir}" ]]; then
    echo "error: release gate directory not found: ${dir}" >&2
    return 1
  fi
  if [[ -f "${dir}/systemd.unit" ]]; then
    local unit
    unit="$(tr -d '[:space:]' < "${dir}/systemd.unit")"
    if [[ -n "${unit}" ]]; then
      echo "Stopping systemd user unit ${unit}..."
      systemctl --user stop "${unit}"
      return 0
    fi
  fi
  if [[ -f "${dir}/soak.pid" ]]; then
    local pid
    pid="$(tr -d '[:space:]' < "${dir}/soak.pid")"
    if [[ "${pid}" =~ ^[0-9]+$ ]] && kill -0 "${pid}" 2>/dev/null; then
      echo "Sending graceful SIGTERM to PID ${pid}..."
      kill -TERM "${pid}"
      return 0
    fi
  fi
  echo "No active soak process found in ${dir}"
  return 0
}

write_combined_summary() {
  local out_dir="$1" perf_rc="$2" soak_rc="$3"
  "${PYTHON_BIN}" -B - "${out_dir}" "${perf_rc}" "${soak_rc}" <<'PYEOF'
import datetime
import json
from pathlib import Path
import sys

out_dir = Path(sys.argv[1])
perf_rc = int(sys.argv[2])
soak_rc = int(sys.argv[3])

perf_file = out_dir / "perf-gate-verdict.json"
soak_file = out_dir / "soak-verdict.json"
perf_doc = json.loads(perf_file.read_text(encoding="utf-8")) if perf_file.is_file() else None
soak_doc = json.loads(soak_file.read_text(encoding="utf-8")) if soak_file.is_file() else None

overall_pass = (perf_rc == 0) and (soak_rc == 0)
summary = {
    "verdict": "PASS" if overall_pass else "FAIL",
    "overall_passed": overall_pass,
    "generated_at_iso": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "perf_gate_executed": perf_doc is not None,
    "perf_gate_verdict": perf_doc.get("verdict") if perf_doc else "NOT_CONFIGURED",
    "soak_executed": soak_doc is not None,
    "soak_verdict": soak_doc.get("verdict") if soak_doc else "NOT_RUN",
}
(out_dir / "release-gate-summary.json").write_text(
    json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
)
md = [
    f"# RustFS Unified Pre-Release Gate Summary — **{summary['verdict']}**",
    "",
    f"- **Generated At**: `{summary['generated_at_iso']}`",
    f"- **Warp Performance Baseline Gate**: **{summary['perf_gate_verdict']}**",
    f"- **Endurance Soak & Leak Gate**: **{summary['soak_verdict']}**",
    "",
]
(out_dir / "release-gate-summary.md").write_text("\n".join(md), encoding="utf-8")
PYEOF
}

ORIGINAL_ARGS=("$@")

while [[ $# -gt 0 ]]; do
  case "$1" in
    --help|-h)
      usage
      exit 0
      ;;
    --internal-worker)
      INTERNAL_WORKER=1
      shift
      ;;
    --mode)
      MODE="$2"
      shift 2
      ;;
    --status)
      STATUS_DIR="$2"
      shift 2
      ;;
    --stop)
      STOP_DIR="$2"
      shift 2
      ;;
    --output-dir)
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --endpoints)
      ENDPOINTS="$2"
      shift 2
      ;;
    --nodes)
      NODES="$2"
      shift 2
      ;;
    --data-glob)
      DATA_GLOB="$2"
      shift 2
      ;;
    --duration-hours)
      DURATION_HOURS="$2"
      shift 2
      ;;
    --smoke-minutes)
      SMOKE_MINUTES="$2"
      shift 2
      ;;
    --concurrency)
      CONCURRENCY="$2"
      shift 2
      ;;
    --resume)
      RESUME=1
      shift
      ;;
    --enable-chaos)
      ENABLE_CHAOS=1
      shift
      ;;
    --enable-worm)
      ENABLE_WORM=1
      shift
      ;;
    --s3-backend)
      S3_BACKEND="$2"
      shift 2
      ;;
    --warmup-minutes)
      WARMUP_MINUTES="$2"
      shift 2
      ;;
    --sample-interval-secs)
      SAMPLE_INTERVAL_SECS="$2"
      shift 2
      ;;
    --reclaim-wave-hours)
      RECLAIM_WAVE_HOURS="$2"
      shift 2
      ;;
    --reclaim-grace-secs)
      RECLAIM_GRACE_SECS="$2"
      shift 2
      ;;
    --min-reclaim-ratio)
      MIN_RECLAIM_RATIO="$2"
      shift 2
      ;;
    --perf-baseline)
      PERF_BASELINE="$2"
      shift 2
      ;;
    --perf-candidate)
      PERF_CANDIDATE="$2"
      shift 2
      ;;
    --max-throughput-drop-pct)
      MAX_TP_DROP_PCT="$2"
      shift 2
      ;;
    --max-p99-increase-pct)
      MAX_P99_INC_PCT="$2"
      shift 2
      ;;
    --run-soak-on-perf-fail)
      RUN_SOAK_ON_PERF_FAIL=1
      shift
      ;;
    --ssh-user)
      SSH_USER="$2"
      shift 2
      ;;
    --ssh-port)
      SSH_PORT="$2"
      shift 2
      ;;
    --ssh-key)
      SSH_KEY="$2"
      shift 2
      ;;
    --insecure-tls)
      INSECURE_TLS=1
      shift
      ;;
    --ca-bundle)
      CA_BUNDLE="$2"
      shift 2
      ;;
    --)
      shift
      EXTRA_SOAK_ARGS+=("$@")
      break
      ;;
    *)
      echo "error: unknown option: $1 (use --help for usage)" >&2
      exit 2
      ;;
  esac
done

if [[ -n "${STATUS_DIR}" ]]; then
  show_status "${STATUS_DIR}"
  exit $?
fi

if [[ -n "${STOP_DIR}" ]]; then
  stop_run "${STOP_DIR}"
  exit $?
fi

if [[ "${MODE}" != "foreground" && "${MODE}" != "nohup" && "${MODE}" != "systemd" ]]; then
  echo "error: --mode must be one of: foreground, nohup, systemd" >&2
  exit 2
fi

if [[ -n "${PERF_BASELINE}" && -z "${PERF_CANDIDATE}" ]] || [[ -z "${PERF_BASELINE}" && -n "${PERF_CANDIDATE}" ]]; then
  echo "error: --perf-baseline and --perf-candidate must be specified together" >&2
  exit 2
fi

if [[ -z "${ENDPOINTS}" ]]; then
  echo "error: --endpoints is required to launch pre-release soak" >&2
  exit 2
fi

if [[ -n "${SMOKE_MINUTES}" ]]; then
  DURATION_HOURS="$("${PYTHON_BIN}" -B -c "import sys; print(f'{float(sys.argv[1]) / 60.0:.8f}')" "${SMOKE_MINUTES}")"
  [[ -n "${WARMUP_MINUTES}" ]] || WARMUP_MINUTES="$("${PYTHON_BIN}" -B -c "import sys; print(f'{min(1.0, float(sys.argv[1]) * 0.2):.4f}')" "${SMOKE_MINUTES}")"
  [[ -n "${SAMPLE_INTERVAL_SECS}" ]] || SAMPLE_INTERVAL_SECS="5"
  [[ -n "${RECLAIM_GRACE_SECS}" ]] || RECLAIM_GRACE_SECS="2"
fi

[[ -n "${WARMUP_MINUTES}" ]] || WARMUP_MINUTES="30"
[[ -n "${SAMPLE_INTERVAL_SECS}" ]] || SAMPLE_INTERVAL_SECS="60"
[[ -n "${RECLAIM_WAVE_HOURS}" ]] || RECLAIM_WAVE_HOURS="6"
[[ -n "${RECLAIM_GRACE_SECS}" ]] || RECLAIM_GRACE_SECS="60"

if [[ -z "${OUTPUT_DIR}" ]]; then
  TS_UTC="$(date -u '+%Y%m%dT%H%M%SZ')"
  OUTPUT_DIR="$(pwd)/release-gate-soak-${TS_UTC}"
fi
mkdir -p "${OUTPUT_DIR}"
OUTPUT_DIR="$(cd -- "${OUTPUT_DIR}" && pwd)"

if [[ "${INTERNAL_WORKER}" -eq 0 ]]; then
  "${PYTHON_BIN}" -B - "${OUTPUT_DIR}/launcher-meta.json" "${MODE}" "${DURATION_HOURS}" "${ENDPOINTS}" "${NODES}" "${DATA_GLOB}" <<'PYEOF'
import datetime
import json
from pathlib import Path
import sys

meta = {
    "started_at_iso": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "mode": sys.argv[2],
    "duration_hours": float(sys.argv[3]),
    "endpoints": sys.argv[4],
    "nodes": sys.argv[5],
    "data_glob": sys.argv[6],
}
Path(sys.argv[1]).write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
PYEOF

  if [[ "${MODE}" == "nohup" ]]; then
    WORKER_CMD=("${BASH_SOURCE[0]}" "--internal-worker" "--output-dir" "${OUTPUT_DIR}")
    skip_next=0
    for idx in "${!ORIGINAL_ARGS[@]}"; do
      if [[ "${skip_next}" -eq 1 ]]; then
        skip_next=0
        continue
      fi
      arg="${ORIGINAL_ARGS[$idx]}"
      if [[ "${arg}" == "--mode" || "${arg}" == "--output-dir" ]]; then
        skip_next=1
        continue
      fi
      WORKER_CMD+=("${arg}")
    done
    nohup "${WORKER_CMD[@]}" </dev/null >>"${OUTPUT_DIR}/soak-console.log" 2>&1 &
    BG_PID=$!
    printf '%s\n' "${BG_PID}" > "${OUTPUT_DIR}/soak.pid"
    echo "Launched detached nohup pre-release soak (PID=${BG_PID})"
    echo "  Output Dir : ${OUTPUT_DIR}"
    echo "  Live Status: ${BASH_SOURCE[0]} --status ${OUTPUT_DIR}"
    echo "  Console Log: tail -f ${OUTPUT_DIR}/soak-console.log"
    exit 0
  fi

  if [[ "${MODE}" == "systemd" ]]; then
    if ! command -v systemd-run >/dev/null 2>&1; then
      echo "error: systemd-run command not found on this host (use --mode nohup instead)" >&2
      exit 1
    fi
    UNIT_NAME="rustfs-soak-$(date -u '+%Y%m%d%H%M%S')-$$"
    WORKER_CMD=("${BASH_SOURCE[0]}" "--internal-worker" "--output-dir" "${OUTPUT_DIR}")
    skip_next=0
    for idx in "${!ORIGINAL_ARGS[@]}"; do
      if [[ "${skip_next}" -eq 1 ]]; then
        skip_next=0
        continue
      fi
      arg="${ORIGINAL_ARGS[$idx]}"
      if [[ "${arg}" == "--mode" || "${arg}" == "--output-dir" ]]; then
        skip_next=1
        continue
      fi
      WORKER_CMD+=("${arg}")
    done
    ENV_ARGS=()
    for var_name in RUSTFS_ACCESS_KEY RUSTFS_SECRET_KEY AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY WARP_ACCESS_KEY WARP_SECRET_KEY PYTHON_BIN; do
      if [[ -n "${!var_name:-}" ]]; then
        ENV_ARGS+=("--setenv=${var_name}=${!var_name}")
      fi
    done
    systemd-run --user \
      --unit="${UNIT_NAME}" \
      --working-directory="$(pwd)" \
      --property="StandardOutput=append:${OUTPUT_DIR}/soak-console.log" \
      --property="StandardError=append:${OUTPUT_DIR}/soak-console.log" \
      ${ENV_ARGS[@]+"${ENV_ARGS[@]}"} \
      "${WORKER_CMD[@]}"
    printf '%s\n' "${UNIT_NAME}" > "${OUTPUT_DIR}/systemd.unit"
    echo "Launched systemd --user pre-release soak (unit=${UNIT_NAME})"
    echo "  Output Dir : ${OUTPUT_DIR}"
    echo "  Live Status: ${BASH_SOURCE[0]} --status ${OUTPUT_DIR}"
    exit 0
  fi
fi

# Foreground or --internal-worker execution path
printf '%s\n' "$$" > "${OUTPUT_DIR}/soak.pid"

PERF_RC=0
if [[ -n "${PERF_BASELINE}" && -n "${PERF_CANDIDATE}" ]]; then
  echo "[release-gate] Running warp performance baseline regression gate..."
  if "${PYTHON_BIN}" -B "${PERF_GATE}" \
    --baseline-dir "${PERF_BASELINE}" \
    --candidate-dir "${PERF_CANDIDATE}" \
    --output-dir "${OUTPUT_DIR}" \
    --max-throughput-drop-pct "${MAX_TP_DROP_PCT}" \
    --max-p99-increase-pct "${MAX_P99_INC_PCT}"; then
    echo "[release-gate] Performance baseline gate PASSED."
  else
    PERF_RC=$?
    echo "[release-gate] Performance baseline gate FAILED (rc=${PERF_RC})." >&2
    if [[ "${RUN_SOAK_ON_PERF_FAIL}" -eq 0 ]]; then
      write_combined_summary "${OUTPUT_DIR}" "${PERF_RC}" 1
      exit 1
    fi
  fi
fi

SOAK_CMD=(
  "${PYTHON_BIN}" -B "${SOAK_RUNNER}"
  --endpoints "${ENDPOINTS}"
  --nodes "${NODES}"
  --output-dir "${OUTPUT_DIR}"
  --duration-hours "${DURATION_HOURS}"
  --concurrency "${CONCURRENCY}"
  --s3-backend "${S3_BACKEND}"
  --data-glob "${DATA_GLOB}"
  --warmup-minutes "${WARMUP_MINUTES}"
  --sample-interval-secs "${SAMPLE_INTERVAL_SECS}"
  --reclaim-wave-hours "${RECLAIM_WAVE_HOURS}"
  --reclaim-grace-secs "${RECLAIM_GRACE_SECS}"
  --min-reclaim-ratio "${MIN_RECLAIM_RATIO}"
  --ssh-port "${SSH_PORT}"
)

[[ "${RESUME}" -eq 1 ]] && SOAK_CMD+=(--resume)
[[ "${ENABLE_CHAOS}" -eq 1 ]] && SOAK_CMD+=(--enable-chaos)
[[ "${ENABLE_WORM}" -eq 1 ]] && SOAK_CMD+=(--enable-worm)
[[ -n "${SSH_USER}" ]] && SOAK_CMD+=(--ssh-user "${SSH_USER}")
[[ -n "${SSH_KEY}" ]] && SOAK_CMD+=(--ssh-key "${SSH_KEY}")
[[ "${INSECURE_TLS}" -eq 1 ]] && SOAK_CMD+=(--insecure-tls)
[[ -n "${CA_BUNDLE}" ]] && SOAK_CMD+=(--ca-bundle "${CA_BUNDLE}")
if [[ "${#EXTRA_SOAK_ARGS[@]}" -gt 0 ]]; then
  SOAK_CMD+=("${EXTRA_SOAK_ARGS[@]}")
fi

SOAK_RC=0
echo "[release-gate] Starting endurance soak engine (duration_hours=${DURATION_HOURS})..."
if "${SOAK_CMD[@]}"; then
  echo "[release-gate] Endurance soak PASSED."
else
  SOAK_RC=$?
  echo "[release-gate] Endurance soak FAILED (rc=${SOAK_RC})." >&2
fi

write_combined_summary "${OUTPUT_DIR}" "${PERF_RC}" "${SOAK_RC}"

if [[ "${PERF_RC}" -eq 0 && "${SOAK_RC}" -eq 0 ]]; then
  exit 0
fi
exit 1
