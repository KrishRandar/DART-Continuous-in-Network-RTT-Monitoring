#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${ROOT_DIR}/.." && pwd)"
WORKTREE_P4="${REPO_DIR}/src/p4/p4rtt_bmv2_psa.p4"
JSON_OUT="${REPO_DIR}/results/p4rtt_bmv2_psa.json"
RUNTIME_CMDS="${REPO_DIR}/config/runtime_commands_multicast_report.txt"
RUNNER="${REPO_DIR}/src/mininet/run_experiment_a_phases.py"
ANALYZER="${REPO_DIR}/src/tools/rtt_report_analyzer.py"
ART_DIR="${REPO_DIR}/results"
mkdir -p "${ART_DIR}"

TARGET="${1:-all}" # pattern name|all|legacy
RUN_ID="${RUN_ID:-run_01}"
DURATION="${DURATION:-12}"
H2_DELAY="${H2_DELAY:-20ms}"
H2_LOSS="${H2_LOSS:-0}"
RTT_SCALE="${RTT_SCALE:-0.001}"
# replay (default): tcpreplay pcap toward switch; set TRAFFIC_MODE=iperf for synthetic loaders
TRAFFIC_MODE="${TRAFFIC_MODE:-replay}"
REPLAY_NODE="${REPLAY_NODE:-h1}"
WINDOW_SIZE="${WINDOW_SIZE:-8}"
SPIKE_THRESHOLD_MS="${SPIKE_THRESHOLD_MS:-40}"
RISE_ABS_MS="${RISE_ABS_MS:-50}"
RISE_FACTOR="${RISE_FACTOR:-1.5}"
CONFIRM_RATIO="${CONFIRM_RATIO:-0.9}"
DYNAMIC_DELAY_ENABLE="${DYNAMIC_DELAY_ENABLE:-0}"
DYNAMIC_DELAY_TARGET="${DYNAMIC_DELAY_TARGET:-h3}"
DYNAMIC_DELAY_START_S="${DYNAMIC_DELAY_START_S:-15}"
DYNAMIC_DELAY_MS="${DYNAMIC_DELAY_MS:-100}"
IPERF_FQ_RATE="${IPERF_FQ_RATE:-}"
# steady_low + iperf only: tc netem reorder on h1-eth0 for the full run
NETEM_REORDER_ENABLE="${NETEM_REORDER_ENABLE:-0}"
NETEM_DELAY_MS="${NETEM_DELAY_MS:-10}"
NETEM_REORDER_PCT="${NETEM_REORDER_PCT:-10}"
NETEM_GAP="${NETEM_GAP:-5}"
NETEM_LIMIT="${NETEM_LIMIT:-0}"
NETEM_LOSS_PCT="${NETEM_LOSS_PCT:-0}"
# Set to 1 to skip detect_rtt_interception.py (windowed plot/json); use for DART vs tcptrace only
SKIP_INTERCEPTION_DETECTOR="${SKIP_INTERCEPTION_DETECTOR:-0}"

echo "[setup] Cleaning stale mininet state"
if [[ "${EUID}" -ne 0 ]]; then
  echo "Run this script as root (e.g., sudo ./scripts/run_validation_experiment_a.sh all)"
  exit 1
fi
mn -c >/dev/null 2>&1 || true
pkill -f "^psa_switch" >/dev/null 2>&1 || true
rm -f /tmp/bmv2-0-notifications.ipc /tmp/bmv2-s1-notifications.ipc >/dev/null 2>&1 || true

echo "[run] Executing target=${TARGET} traffic_mode=${TRAFFIC_MODE} duration=${DURATION}s run_id=${RUN_ID}"
CMD=(python3 "${RUNNER}" \
  --traffic-mode "${TRAFFIC_MODE}" \
  --replay-node "${REPLAY_NODE}" \
  --replay-loops "1" \
  --window-size "${WINDOW_SIZE}" \
  --spike-threshold-ms "${SPIKE_THRESHOLD_MS}" \
  --rise-abs-ms "${RISE_ABS_MS}" \
  --rise-factor "${RISE_FACTOR}" \
  --confirm-ratio "${CONFIRM_RATIO}" \
  --p4 "${WORKTREE_P4}" \
  --json-out "${JSON_OUT}" \
  --runtime-commands "${RUNTIME_CMDS}" \
  --duration "${DURATION}" \
  --h2-delay "${H2_DELAY}" \
  --h2-loss "${H2_LOSS}" \
  --artifacts-dir "${ART_DIR}" \
  --analyzer "${ANALYZER}" \
  --scale "${RTT_SCALE}" \
  --iperf-fq-rate "${IPERF_FQ_RATE}")

if [[ "${DYNAMIC_DELAY_ENABLE}" == "1" ]]; then
  CMD+=(--dynamic-delay-enable \
    --dynamic-delay-target "${DYNAMIC_DELAY_TARGET}" \
    --dynamic-delay-start-s "${DYNAMIC_DELAY_START_S}" \
    --dynamic-delay-ms "${DYNAMIC_DELAY_MS}")
fi

if [[ "${NETEM_REORDER_ENABLE}" == "1" ]]; then
  CMD+=(--netem-reorder-enable \
    --netem-delay-ms "${NETEM_DELAY_MS}" \
    --netem-reorder-pct "${NETEM_REORDER_PCT}" \
    --netem-gap "${NETEM_GAP}" \
    --netem-limit "${NETEM_LIMIT}")
fi

if [[ "${NETEM_LOSS_PCT}" != "0" ]]; then
  CMD+=(--netem-loss-pct "${NETEM_LOSS_PCT}")
fi

if [[ "${SKIP_INTERCEPTION_DETECTOR}" == "1" ]]; then
  CMD+=(--skip-interception-detector)
fi

if [[ -n "${REPLAY_PCAP:-}" ]]; then
  CMD+=(--replay-pcap "${REPLAY_PCAP}")
fi

if [[ "${TARGET}" == "legacy" ]]; then
  CMD+=(--pattern legacy --phase all)
else
  CMD+=(--pattern "${TARGET}" --run-id "${RUN_ID}")
fi

timeout "${RUN_TIMEOUT:-180}"s "${CMD[@]}"

echo "[done] Artifacts:"
ls -lah "${ART_DIR}"
echo "[done] Parsed summaries:"
for f in phase_a_summary.json phase_b_summary.json phase_c_summary.json run_summary.json summary/experiment_matrix.json summary/all_patterns_overview.json; do
  if [[ -f "${ART_DIR}/${f}" ]]; then
    echo "--- ${f} ---"
    python3 - <<PY
import json
with open("${ART_DIR}/${f}", "r", encoding="utf-8") as fp:
    print(json.dumps(json.load(fp), indent=2, sort_keys=True))
PY
  fi
done
