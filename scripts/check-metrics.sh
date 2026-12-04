#!/usr/bin/env bash
set -euo pipefail

METRICS_URL="${1:-http://127.0.0.1:9090/metrics}"

if ! command -v promtool >/dev/null 2>&1; then
  echo "error: promtool is not installed (install Prometheus CLI tools to run check metrics)" >&2
  exit 1
fi

curl -fsS "$METRICS_URL" | promtool check metrics
echo "promtool check metrics passed for $METRICS_URL"
