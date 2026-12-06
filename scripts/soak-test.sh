#!/usr/bin/env bash
# Chaos soak test for Ferrogate: continuous load + periodic backend kill/restart
# and config reloads while sampling RSS, open FD count, and active connections.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

DURATION_SECS=1800
CHAOS_INTERVAL=60
SAMPLE_INTERVAL=10
QPS=2000
CONCURRENCY=32
SKIP_BUILD=0
OUT_DIR=""

usage() {
  cat <<'EOF'
Usage: scripts/soak-test.sh [options]

Options:
  --duration <secs>        Total soak duration in seconds (default: 1800 = 30m)
  --chaos-interval <secs>  Seconds between chaos/reload events (default: 60)
  --sample-interval <secs> Seconds between RSS/FD samples (default: 10)
  --qps <n>                Target load QPS (default: 2000)
  --concurrency <n>        Concurrent connections (default: 32)
  --out-dir <dir>          Output directory (default: target/soak-results/<utc-ts>)
  --skip-build             Skip cargo build --release
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --duration) DURATION_SECS="$2"; shift 2 ;;
    --chaos-interval) CHAOS_INTERVAL="$2"; shift 2 ;;
    --sample-interval) SAMPLE_INTERVAL="$2"; shift 2 ;;
    --qps) QPS="$2"; shift 2 ;;
    --concurrency) CONCURRENCY="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

for cmd in oha python3 curl cargo; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command '$cmd' not found" >&2
    exit 1
  fi
done

TS="$(date -u +%Y%m%dT%H%M%SZ)"
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$ROOT_DIR/target/soak-results/$TS"
fi
mkdir -p "$OUT_DIR"

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  echo "[soak] Building release binaries..."
  cargo build --release --bin ferrogate --example bench_backend
fi

FERROGATE_BIN="$ROOT_DIR/target/release/ferrogate"
BACKEND_BIN="$ROOT_DIR/target/release/examples/bench_backend"

pick_port() {
  python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
'
}

wait_tcp() {
  local port="$1"
  python3 - "$port" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
deadline = time.monotonic() + 10.0
while time.monotonic() < deadline:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
            sys.exit(0)
    except OSError:
        time.sleep(0.05)
sys.stderr.write(f"timeout waiting for port {port}\n")
sys.exit(1)
PY
}

B1_PORT="$(pick_port)"
B2_PORT="$(pick_port)"
HTTP_PORT="$(pick_port)"
ADMIN_PORT="$(pick_port)"
export FERROGATE_ADMIN_TOKEN="ferrogate-soak-token-placeholder"

CFG_FILE="$OUT_DIR/soak.toml"
cat > "$CFG_FILE" <<EOF
[server]
listen = "127.0.0.1:$HTTP_PORT"
max_connections = 4096
header_read_timeout = "10s"
keep_alive_timeout = "60s"
drain_timeout = "5s"

[admin]
listen = "127.0.0.1:$ADMIN_PORT"
auth_token_env = "FERROGATE_ADMIN_TOKEN"

[logging]
format = "json"
level = "warn"
access_log = false

[[upstreams]]
name = "soak"
algorithm = "round_robin"
backends = [
  { url = "http://127.0.0.1:$B1_PORT" },
  { url = "http://127.0.0.1:$B2_PORT" },
]

[upstreams.pool]
idle_per_host = 128
idle_timeout = "30s"

[upstreams.health_check]
path = "/health"
interval = "2s"
timeout = "1s"
rise = 1
fall = 2
expected_status = "200-299"
start_healthy = true

[[routes]]
name = "all"
path_prefix = "/"
upstream = "soak"
EOF

B1_PID=""
B2_PID=""
PROXY_PID=""
LOAD_PID=""

cleanup() {
  for pid in "$LOAD_PID" "$PROXY_PID" "$B1_PID" "$B2_PID"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
}
trap cleanup EXIT INT TERM

"$BACKEND_BIN" --listen "127.0.0.1:$B1_PORT" &
B1_PID=$!
"$BACKEND_BIN" --listen "127.0.0.1:$B2_PORT" &
B2_PID=$!
wait_tcp "$B1_PORT"
wait_tcp "$B2_PORT"

"$FERROGATE_BIN" run --config "$CFG_FILE" >"$OUT_DIR/proxy.log" 2>&1 &
PROXY_PID=$!
wait_tcp "$HTTP_PORT"
wait_tcp "$ADMIN_PORT"

echo "[soak] Started proxy pid=$PROXY_PID http=$HTTP_PORT admin=$ADMIN_PORT backends=($B1_PORT,$B2_PORT)"
echo "[soak] Running for ${DURATION_SECS}s (chaos every ${CHAOS_INTERVAL}s, sample every ${SAMPLE_INTERVAL}s)..."

# Continuous background load generator
(
  while true; do
    oha --no-tui -w --output-format quiet -q "$QPS" -c "$CONCURRENCY" -z "60s" "http://127.0.0.1:$HTTP_PORT/" >/dev/null 2>&1 || true
  done
) &
LOAD_PID=$!

CSV_FILE="$OUT_DIR/soak.csv"
echo "elapsed_s,rss_kib,hwm_kib,fd_count,threads,chaos_event" > "$CSV_FILE"

START_TS="$(date +%s)"
NEXT_CHAOS="$CHAOS_INTERVAL"
CHAOS_STEP=0

sample_proc() {
  local elapsed="$1"
  local event="$2"
  local rss=0 hwm=0 threads=0 fds=0
  if ! kill -0 "$PROXY_PID" >/dev/null 2>&1; then
    echo "error: proxy pid $PROXY_PID exited unexpectedly" >&2
    exit 1
  fi
  while read -r key val _; do
    case "$key" in
      VmRSS:) rss="$val" ;;
      VmHWM:) hwm="$val" ;;
      Threads:) threads="$val" ;;
    esac
  done < "/proc/$PROXY_PID/status"
  fds="$(ls -1 "/proc/$PROXY_PID/fd" 2>/dev/null | wc -l || echo 0)"
  echo "$elapsed,$rss,$hwm,$fds,$threads,$event" >> "$CSV_FILE"
  echo "[soak t=${elapsed}s] rss=${rss}KiB hwm=${hwm}KiB fds=${fds} threads=${threads} event=${event}"
}

sample_proc 0 "start"

while true; do
  sleep "$SAMPLE_INTERVAL"
  NOW="$(date +%s)"
  ELAPSED=$((NOW - START_TS))
  EVENT="none"

  if [[ "$ELAPSED" -ge "$NEXT_CHAOS" ]]; then
    case $((CHAOS_STEP % 4)) in
      0)
        EVENT="kill_restart_b1"
        kill "$B1_PID" >/dev/null 2>&1 || true
        wait "$B1_PID" >/dev/null 2>&1 || true
        sleep 3
        "$BACKEND_BIN" --listen "127.0.0.1:$B1_PORT" &
        B1_PID=$!
        wait_tcp "$B1_PORT"
        ;;
      1)
        EVENT="admin_reload"
        curl -fsS -X POST -H "Authorization: Bearer $FERROGATE_ADMIN_TOKEN" \
          "http://127.0.0.1:$ADMIN_PORT/admin/v1/config/reload" >/dev/null
        ;;
      2)
        EVENT="kill_restart_b2"
        kill "$B2_PID" >/dev/null 2>&1 || true
        wait "$B2_PID" >/dev/null 2>&1 || true
        sleep 3
        "$BACKEND_BIN" --listen "127.0.0.1:$B2_PORT" &
        B2_PID=$!
        wait_tcp "$B2_PORT"
        ;;
      3)
        EVENT="sighup_reload"
        kill -HUP "$PROXY_PID"
        ;;
    esac
    CHAOS_STEP=$((CHAOS_STEP + 1))
    NEXT_CHAOS=$((NEXT_CHAOS + CHAOS_INTERVAL))
  fi

  sample_proc "$ELAPSED" "$EVENT"

  if [[ "$ELAPSED" -ge "$DURATION_SECS" ]]; then
    break
  fi
done

curl -fsS "http://127.0.0.1:$ADMIN_PORT/healthz" >/dev/null

python3 - "$CSV_FILE" "$OUT_DIR/soak-summary.md" "$DURATION_SECS" <<'PY'
import csv, sys

csv_path, md_path, dur = sys.argv[1:]
rows = []
with open(csv_path, "r", encoding="utf-8") as f:
    for r in csv.DictReader(f):
        rows.append({
            "elapsed_s": int(r["elapsed_s"]),
            "rss_kib": int(r["rss_kib"]),
            "hwm_kib": int(r["hwm_kib"]),
            "fd_count": int(r["fd_count"]),
            "threads": int(r["threads"]),
            "chaos_event": r["chaos_event"],
        })

# Steady-state window: after first 60s (or first 2 samples for short smoke runs)
steady = [r for r in rows if r["elapsed_s"] >= 60] or rows[1:] or rows
rss_vals = [r["rss_kib"] for r in steady]
fd_vals = [r["fd_count"] for r in steady]
thr_vals = [r["threads"] for r in steady]
events = [r["chaos_event"] for r in rows if r["chaos_event"] not in ("none", "start")]

summary = [
    "# Ferrogate Chaos Soak Summary",
    "",
    f"- Duration: `{dur}s` (`{len(rows)}` samples)",
    f"- Chaos events executed: `{len(events)}` (`{', '.join(sorted(set(events)))}`)",
    f"- RSS (steady state): start=`{rss_vals[0]} KiB`, end=`{rss_vals[-1]} KiB`, min=`{min(rss_vals)} KiB`, max=`{max(rss_vals)} KiB`, delta=`{rss_vals[-1] - rss_vals[0]:+d} KiB`",
    f"- Open FDs (steady state): start=`{fd_vals[0]}`, end=`{fd_vals[-1]}`, min=`{min(fd_vals)}`, max=`{max(fd_vals)}`",
    f"- OS threads: min=`{min(thr_vals)}`, max=`{max(thr_vals)}`",
    "",
]
with open(md_path, "w", encoding="utf-8") as f:
    f.write("\n".join(summary))
print("\n".join(summary))
PY
