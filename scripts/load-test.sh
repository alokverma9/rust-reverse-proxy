#!/usr/bin/env bash
# Reproducible load-test harness for Ferrogate using oha and examples/bench_backend.
# Captures hardware/kernel/ulimit/version metadata and runs direct vs proxied sweeps.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MODES="all"
PROTOS="all"
CONCURRENCIES="32,128,512"
DURATION="30s"
WARMUP="5s"
RUNS=3
BODY_BYTES=3
SKIP_BUILD=0
OUT_DIR=""

usage() {
  cat <<'EOF'
Usage: scripts/load-test.sh [options]

Options:
  --mode <list>         Comma-separated: direct,proxy-rr,proxy-lc,proxy-tls,all (default: all)
  --proto <list>        Comma-separated: h1,h2,all (default: all)
  --concurrency <list>  Comma-separated concurrencies (default: 32,128,512)
  --duration <dur>      Measurement duration per run (default: 30s)
  --warmup <dur>        Warmup duration before each scenario (default: 5s)
  --runs <n>            Number of measured runs per scenario (default: 3)
  --body-bytes <n>      Deterministic backend response size in bytes (default: 3)
  --out-dir <dir>       Output directory (default: target/bench-results/<utc-ts>)
  --skip-build          Skip cargo build --release
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODES="$2"; shift 2 ;;
    --proto) PROTOS="$2"; shift 2 ;;
    --concurrency) CONCURRENCIES="$2"; shift 2 ;;
    --duration) DURATION="$2"; shift 2 ;;
    --warmup) WARMUP="$2"; shift 2 ;;
    --runs) RUNS="$2"; shift 2 ;;
    --body-bytes) BODY_BYTES="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
  esac
done

for cmd in oha python3 openssl cargo; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "error: required command '$cmd' not found" >&2
    exit 1
  fi
done

TS="$(date -u +%Y%m%dT%H%M%SZ)"
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$ROOT_DIR/target/bench-results/$TS"
fi
mkdir -p "$OUT_DIR/raw" "$OUT_DIR/configs"

if [[ "$MODES" == "all" ]]; then
  MODES="direct,proxy-rr,proxy-lc,proxy-tls"
fi
if [[ "$PROTOS" == "all" ]]; then
  PROTOS="h1,h2"
fi

if [[ "$SKIP_BUILD" -eq 0 ]]; then
  echo "[load-test] Building release binaries..."
  cargo build --release --bin ferrogate --example bench_backend
fi

FERROGATE_BIN="$ROOT_DIR/target/release/ferrogate"
BACKEND_BIN="$ROOT_DIR/target/release/examples/bench_backend"
if [[ ! -x "$FERROGATE_BIN" || ! -x "$BACKEND_BIN" ]]; then
  echo "error: release binaries not found at $FERROGATE_BIN / $BACKEND_BIN" >&2
  exit 1
fi

# Capture environment metadata
python3 - "$OUT_DIR/environment.json" <<'PY'
import json, os, platform, resource, shutil, subprocess, sys
from datetime import datetime, timezone

def cmd_out(args):
    try:
        return subprocess.check_output(args, stderr=subprocess.STDOUT, text=True).strip()
    except Exception:
        return "unknown"

cpu_model = "unknown"
try:
    with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
except Exception:
    pass

mem_total_kib = None
try:
    with open("/proc/meminfo", "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                mem_total_kib = int(line.split()[1])
                break
except Exception:
    pass

governor = "unknown"
gov_path = "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor"
if os.path.exists(gov_path):
    try:
        with open(gov_path, "r", encoding="utf-8") as f:
            governor = f.read().strip()
    except Exception:
        pass

nofile_soft, nofile_hard = resource.getrlimit(resource.RLIMIT_NOFILE)
git_sha = cmd_out(["git", "rev-parse", "--short", "HEAD"])
git_dirty = bool(cmd_out(["git", "status", "--porcelain"]))

env = {
    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    "git_sha": git_sha,
    "git_dirty": git_dirty,
    "kernel": platform.release(),
    "uname": " ".join(platform.uname()),
    "arch": platform.machine(),
    "cpu_model": cpu_model,
    "cpu_cores_online": os.cpu_count(),
    "cpu_governor": governor,
    "mem_total_kib": mem_total_kib,
    "ulimit_n_soft": nofile_soft,
    "ulimit_n_hard": nofile_hard,
    "rustc_version": cmd_out(["rustc", "--version"]),
    "oha_version": cmd_out(["oha", "--version"]),
}

with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(env, f, indent=2)
    f.write("\n")
PY

PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    if kill -0 "$pid" >/dev/null 2>&1; then
      kill "$pid" >/dev/null 2>&1 || true
      wait "$pid" >/dev/null 2>&1 || true
    fi
  done
}
trap cleanup EXIT INT TERM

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

# Start two deterministic sample backends
BACKEND1_PORT="$(pick_port)"
BACKEND2_PORT="$(pick_port)"

"$BACKEND_BIN" --listen "127.0.0.1:$BACKEND1_PORT" --body-bytes "$BODY_BYTES" &
PIDS+=($!)
"$BACKEND_BIN" --listen "127.0.0.1:$BACKEND2_PORT" --body-bytes "$BODY_BYTES" &
PIDS+=($!)

wait_tcp "$BACKEND1_PORT"
wait_tcp "$BACKEND2_PORT"
echo "[load-test] Backends ready on 127.0.0.1:$BACKEND1_PORT and 127.0.0.1:$BACKEND2_PORT"

# Generate ephemeral TLS cert/key for TLS mode
CERT_FILE="$OUT_DIR/configs/bench.crt"
KEY_FILE="$OUT_DIR/configs/bench.key"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -keyout "$KEY_FILE" -out "$CERT_FILE" \
  -subj "/CN=localhost" \
  -addext "basicConstraints=CA:FALSE" \
  -addext "keyUsage=digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
chmod 600 "$KEY_FILE"

export FERROGATE_ADMIN_TOKEN="ferrogate-bench-token-placeholder"

write_proxy_config() {
  local mode="$1"
  local cfg_path="$2"
  local http_port="$3"
  local admin_port="$4"
  local tls_port="${5:-}"
  local algo="round_robin"
  if [[ "$mode" == "proxy-lc" ]]; then
    algo="least_connections"
  fi

  cat > "$cfg_path" <<EOF
[server]
listen = "127.0.0.1:$http_port"
max_connections = 4096
header_read_timeout = "10s"
keep_alive_timeout = "60s"
drain_timeout = "5s"

[server.http2]
max_concurrent_streams = 256
max_header_list_size = 16384

[admin]
listen = "127.0.0.1:$admin_port"
auth_token_env = "FERROGATE_ADMIN_TOKEN"

[logging]
format = "json"
level = "warn"
access_log = false

[[upstreams]]
name = "bench"
algorithm = "$algo"
backends = [
  { url = "http://127.0.0.1:$BACKEND1_PORT" },
  { url = "http://127.0.0.1:$BACKEND2_PORT" },
]

[upstreams.pool]
idle_per_host = 512
idle_timeout = "90s"

[[routes]]
name = "all"
path_prefix = "/"
upstream = "bench"
EOF

  if [[ "$mode" == "proxy-tls" ]]; then
    cat >> "$cfg_path" <<EOF

[tls]
listen = "127.0.0.1:$tls_port"
cert_file = "$CERT_FILE"
key_file = "$KEY_FILE"
min_version = "1.2"
handshake_timeout = "10s"
EOF
  fi
}

read_proc_cpu_ticks() {
  local pid="$1"
  python3 - "$pid" <<'PY'
import sys
with open(f"/proc/{sys.argv[1]}/stat", "r", encoding="utf-8") as f:
    parts = f.read().rsplit(")", 1)[1].split()
# utime is index 11 after ')', stime is index 12
print(int(parts[11]) + int(parts[12]))
PY
}

read_proc_rss_kib() {
  local pid="$1"
  python3 - "$pid" <<'PY'
import sys
rss = 0
hwm = 0
with open(f"/proc/{sys.argv[1]}/status", "r", encoding="utf-8") as f:
    for line in f:
        if line.startswith("VmRSS:"):
            rss = int(line.split()[1])
        elif line.startswith("VmHWM:"):
            hwm = int(line.split()[1])
print(f"{rss} {hwm}")
PY
}

CLK_TCK="$(getconf CLK_TCK)"
RESULTS_JSONL="$OUT_DIR/results.jsonl"
: > "$RESULTS_JSONL"

IFS=',' read -r -a MODE_ARR <<< "$MODES"
IFS=',' read -r -a PROTO_ARR <<< "$PROTOS"
IFS=',' read -r -a CONC_ARR <<< "$CONCURRENCIES"

for mode in "${MODE_ARR[@]}"; do
  TARGET_PID=""
  PROXY_PID=""
  TARGET_SCHEME="http"
  TARGET_PORT=""

  if [[ "$mode" == "direct" ]]; then
    TARGET_PID="${PIDS[0]}"
    TARGET_PORT="$BACKEND1_PORT"
  else
    HTTP_PORT="$(pick_port)"
    ADMIN_PORT="$(pick_port)"
    TLS_PORT=""
    if [[ "$mode" == "proxy-tls" ]]; then
      TLS_PORT="$(pick_port)"
      TARGET_SCHEME="https"
      TARGET_PORT="$TLS_PORT"
    else
      TARGET_PORT="$HTTP_PORT"
    fi
    CFG_FILE="$OUT_DIR/configs/${mode}.toml"
    write_proxy_config "$mode" "$CFG_FILE" "$HTTP_PORT" "$ADMIN_PORT" "$TLS_PORT"
    "$FERROGATE_BIN" run --config "$CFG_FILE" &
    PROXY_PID=$!
    PIDS+=("$PROXY_PID")
    wait_tcp "$TARGET_PORT"
    TARGET_PID="$PROXY_PID"
  fi

  TARGET_URL="${TARGET_SCHEME}://127.0.0.1:${TARGET_PORT}/"

  for proto in "${PROTO_ARR[@]}"; do
    OHA_PROTO_ARGS=()
    if [[ "$proto" == "h2" ]]; then
      if [[ "$mode" == "proxy-rr" || "$mode" == "proxy-lc" ]]; then
        # Cleartext HTTP/2 (h2c) prior-knowledge is not enabled on plaintext listener;
        # hyper auto-builder supports h2c prior-knowledge, so test --http2.
        OHA_PROTO_ARGS+=(--http2)
      else
        OHA_PROTO_ARGS+=(--http2)
      fi
    fi
    if [[ "$mode" == "proxy-tls" ]]; then
      OHA_PROTO_ARGS+=(--cacert "$CERT_FILE")
    fi

    for conc in "${CONC_ARR[@]}"; do
      echo "[load-test] mode=$mode proto=$proto conc=$conc warmup=$WARMUP"
      oha --no-tui -w --output-format quiet -z "$WARMUP" -c "$conc" "${OHA_PROTO_ARGS[@]}" "$TARGET_URL" >/dev/null

      for run_idx in $(seq 1 "$RUNS"); do
        RAW_JSON="$OUT_DIR/raw/${mode}_${proto}_c${conc}_r${run_idx}.json"
        T0_NS="$(date +%s%N)"
        CPU0="$(read_proc_cpu_ticks "$TARGET_PID")"

        oha --no-tui -w --output-format json -z "$DURATION" -c "$conc" "${OHA_PROTO_ARGS[@]}" "$TARGET_URL" > "$RAW_JSON"

        CPU1="$(read_proc_cpu_ticks "$TARGET_PID")"
        T1_NS="$(date +%s%N)"
        read -r RSS_KIB HWM_KIB <<< "$(read_proc_rss_kib "$TARGET_PID")"

        python3 - "$RAW_JSON" "$RESULTS_JSONL" "$mode" "$proto" "$conc" "$run_idx" "$CPU0" "$CPU1" "$T0_NS" "$T1_NS" "$CLK_TCK" "$RSS_KIB" "$HWM_KIB" <<'PY'
import json, sys

raw_path, out_jsonl, mode, proto, conc, run_idx, cpu0, cpu1, t0_ns, t1_ns, clk_tck, rss_kib, hwm_kib = sys.argv[1:]
with open(raw_path, "r", encoding="utf-8") as f:
    data = json.load(f)

summary = data.get("summary", {})
pct = data.get("latencyPercentiles", {})
status_dist = data.get("statusCodeDistribution", {})
error_dist = data.get("errorDistribution", {})

total_2xx = sum(int(v) for k, v in status_dist.items() if k.isdigit() and 200 <= int(k) < 300)
non_2xx = sum(int(v) for k, v in status_dist.items() if not (k.isdigit() and 200 <= int(k) < 300))
errors = sum(int(v) for v in error_dist.values())

elapsed_s = max((int(t1_ns) - int(t0_ns)) / 1e9, 1e-6)
cpu_ticks = int(cpu1) - int(cpu0)
cpu_pct = (cpu_ticks / float(clk_tck)) / elapsed_s * 100.0

record = {
    "mode": mode,
    "proto": proto,
    "concurrency": int(conc),
    "run": int(run_idx),
    "rps": summary.get("requestsPerSec"),
    "total_2xx": total_2xx,
    "non_2xx": non_2xx,
    "errors": errors,
    "p50_ms": (pct.get("p50") or 0.0) * 1000.0,
    "p90_ms": (pct.get("p90") or 0.0) * 1000.0,
    "p99_ms": (pct.get("p99") or 0.0) * 1000.0,
    "p99_9_ms": (pct.get("p99.9") or 0.0) * 1000.0,
    "cpu_pct": round(cpu_pct, 2),
    "rss_kib": int(rss_kib),
    "hwm_kib": int(hwm_kib),
}

with open(out_jsonl, "a", encoding="utf-8") as f:
    f.write(json.dumps(record) + "\n")

print(f"  run {run_idx}: rps={record['rps']:.1f} p50={record['p50_ms']:.3f}ms p99={record['p99_ms']:.3f}ms p99.9={record['p99_9_ms']:.3f}ms err={non_2xx+errors} cpu={record['cpu_pct']:.1f}% rss={record['rss_kib']}KiB")
PY
      done
    done
  done

  if [[ -n "$PROXY_PID" ]]; then
    kill "$PROXY_PID" >/dev/null 2>&1 || true
    wait "$PROXY_PID" >/dev/null 2>&1 || true
  fi
done

# Generate markdown summary with median and min..max spread
python3 - "$OUT_DIR/environment.json" "$RESULTS_JSONL" "$OUT_DIR/summary.md" <<'PY'
import json, statistics, sys
from collections import defaultdict

env_path, jsonl_path, out_md = sys.argv[1:]
with open(env_path, "r", encoding="utf-8") as f:
    env = json.load(f)

rows = []
with open(jsonl_path, "r", encoding="utf-8") as f:
    for line in f:
        if line.strip():
            rows.append(json.loads(line))

grouped = defaultdict(list)
for r in rows:
    grouped[(r["mode"], r["proto"], r["concurrency"])].append(r)

lines = [
    "# Ferrogate Load Test Summary",
    "",
    "## Environment",
    f"- Timestamp (UTC): `{env['timestamp_utc']}`",
    f"- Git SHA: `{env['git_sha']}` (dirty={env['git_dirty']})",
    f"- CPU: `{env['cpu_model']}` ({env['cpu_cores_online']} cores, governor=`{env['cpu_governor']}`)",
    f"- Kernel: `{env['kernel']}` (`{env['arch']}`)",
    f"- Memory: `{env['mem_total_kib']} KiB`",
    f"- `ulimit -n`: `{env['ulimit_n_soft']}` (hard `{env['ulimit_n_hard']}`)",
    f"- Rust: `{env['rustc_version']}`",
    f"- oha: `{env['oha_version']}`",
    "",
    "## Results (median across runs, with min..max spread)",
    "",
    "| Mode | Proto | Concurrency | Runs | RPS (median [min..max]) | p50 ms | p90 ms | p99 ms | p99.9 ms | Non-2xx+Err | CPU % | RSS KiB |",
    "|---|---|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|",
]

for (mode, proto, conc), grp in sorted(grouped.items(), key=lambda x: (x[0][0], x[0][1], x[0][2])):
    rps_vals = [g["rps"] for g in grp]
    p50 = statistics.median(g["p50_ms"] for g in grp)
    p90 = statistics.median(g["p90_ms"] for g in grp)
    p99 = statistics.median(g["p99_ms"] for g in grp)
    p999 = statistics.median(g["p99_9_ms"] for g in grp)
    errs = sum(g["non_2xx"] + g["errors"] for g in grp)
    cpu = statistics.median(g["cpu_pct"] for g in grp)
    rss = statistics.median(g["rss_kib"] for g in grp)
    rps_med = statistics.median(rps_vals)
    rps_str = f"{rps_med:.1f} [{min(rps_vals):.1f}..{max(rps_vals):.1f}]"
    lines.append(
        f"| {mode} | {proto} | {conc} | {len(grp)} | {rps_str} | {p50:.3f} | {p90:.3f} | {p99:.3f} | {p999:.3f} | {errs} | {cpu:.1f}% | {int(rss)} |"
    )

with open(out_md, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
PY

echo "[load-test] Done. Summary written to $OUT_DIR/summary.md"
