#!/usr/bin/env bash
# Single-pattern run helper for fixed-rate iperf with timed delay injection.
set -euo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export TRAFFIC_MODE="${TRAFFIC_MODE:-iperf}"
export DURATION="${DURATION:-30}"
export RUN_TIMEOUT="${RUN_TIMEOUT:-600}"
export REPLAY_NODE="${REPLAY_NODE:-h1}"
export SPIKE_THRESHOLD_MS="${SPIKE_THRESHOLD_MS:-40}"
# Dynamic delay injection defaults (used when TRAFFIC_MODE=iperf).
export DYNAMIC_DELAY_ENABLE="${DYNAMIC_DELAY_ENABLE:-1}"
export DYNAMIC_DELAY_TARGET="${DYNAMIC_DELAY_TARGET:-h3}"
export DYNAMIC_DELAY_START_S="${DYNAMIC_DELAY_START_S:-15}"
export DYNAMIC_DELAY_MS="${DYNAMIC_DELAY_MS:-100}"
# Low-rate TCP pacing for clean baseline (used when TRAFFIC_MODE=iperf).
export IPERF_FQ_RATE="${IPERF_FQ_RATE:-2M}"
# Override to your pcap if needed:
export REPLAY_PCAP="${REPLAY_PCAP:-}"

exec "${ROOT_DIR}/run_validation_experiment_a.sh" "${1:-steady_low}"
