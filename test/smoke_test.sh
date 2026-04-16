#!/usr/bin/env bash
set -euo pipefail

PCAP_PATH="${TEST_PCAP:-}"

if [[ -z "$PCAP_PATH" ]]; then
  echo "ERROR: TEST_PCAP not set"
  exit 2
fi

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${APP_DIR}/build/ndpi-anomaly-detector"

MAX_PKTS="${MAX_PKTS:-50}"
PRINT_EVERY="${PRINT_EVERY:-10}"
ALERT_THRESHOLD="${ALERT_THRESHOLD:-20}"

if [[ ! -x "$BIN" ]]; then
  echo "ERROR: binary not found or not executable: $BIN"
  exit 2
fi

echo "Running smoke test on: $PCAP_PATH"

OUT="$(
  "$BIN" -p "$PCAP_PATH" --max-pkts "$MAX_PKTS" --print-every "$PRINT_EVERY" --alert-threshold "$ALERT_THRESHOLD"
)"

echo "$OUT"

if [[ "$OUT" != *"Done: processed="* ]]; then
  echo "ERROR: smoke test failed: missing Done line"
  exit 1
fi

echo "Smoke test OK"

