#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

PRAECO_BIN="${PRAECO_BIN:-$REPO_ROOT/target/release/praeco-rs}"
CLIENT_BIN="${CLIENT_BIN:-$REPO_ROOT/target/release/client}"
DURATION="${DURATION:-10s}"
CONNECTIONS="${CONNECTIONS:-64}"
THREADS="${THREADS:-4}"
H2_MAX_STREAMS="${H2_MAX_STREAMS:-32}"
H2_REQUESTS="${H2_REQUESTS:-100000}"
BUILD_BIN=0
RUN_H1=1
RUN_H2=0

for arg in "$@"; do
    case "$arg" in
        --build)
            BUILD_BIN=1
            ;;
        --h2|--http2)
            RUN_H1=0
            RUN_H2=1
            ;;
        --all)
            RUN_H1=1
            RUN_H2=1
            ;;
        -h|--help)
            echo "Usage: $0 [--build] [--h2|--http2] [--all]"
            echo "  (default)     Run HTTP/1.1 Echo benchmark via wrk"
            echo "  --h2, --http2 Run HTTP/2 (h2c) Echo benchmark via h2load, oha, or praeco-client"
            echo "  --all         Run both HTTP/1.1 and HTTP/2 (h2c) benchmarks"
            echo "  --build       Rebuild release binary (praeco-rs, plus praeco-client if needed)"
            echo "Env: DURATION=10s CONNECTIONS=64 THREADS=4 H2_MAX_STREAMS=32 H2_REQUESTS=100000"
            exit 0
            ;;
        *)
            echo "Unknown argument: $arg" >&2
            exit 1
            ;;
    esac
done

ECHO_PORT=18180
ECHO_URL="http://127.0.0.1:$ECHO_PORT"

TMP_DIR="$(mktemp -d)"
PRAECO_PID=""

cleanup() {
    local code=$?
    if [[ -n "$PRAECO_PID" ]] && kill -0 "$PRAECO_PID" 2>/dev/null; then
        kill -TERM "$PRAECO_PID" 2>/dev/null || true
        wait "$PRAECO_PID" 2>/dev/null || true
    fi
    rm -rf "$TMP_DIR"
    exit "$code"
}
trap cleanup EXIT INT TERM

for bin in python3 curl; do
    if ! command -v "$bin" >/dev/null 2>&1; then
        echo "Missing required tool: $bin" >&2
        exit 1
    fi
done

if [[ "$RUN_H1" -eq 1 ]] && ! command -v wrk >/dev/null 2>&1; then
    echo "Missing required tool for HTTP/1.1 benchmark: wrk" >&2
    exit 1
fi

H2_TOOL=""
if [[ "$RUN_H2" -eq 1 ]]; then
    if command -v h2load >/dev/null 2>&1; then
        H2_TOOL="h2load"
    elif command -v oha >/dev/null 2>&1; then
        H2_TOOL="oha"
    else
        H2_TOOL="praeco-client"
    fi
fi

if python3 -c "import socket,sys; s=socket.socket(); sys.exit(0 if s.connect_ex(('127.0.0.1',$ECHO_PORT))==0 else 1)" 2>/dev/null; then
    echo "Error: 127.0.0.1:$ECHO_PORT is already in use (another benchmark or service running?)." >&2
    exit 1
fi

if [[ "$BUILD_BIN" -eq 1 || ! -x "$PRAECO_BIN" ]]; then
    echo "Building praeco-rs release binary..."
    cargo build --release -p praeco-rs --manifest-path "$REPO_ROOT/Cargo.toml"
fi

if [[ "$RUN_H2" -eq 1 && "$H2_TOOL" == "praeco-client" && ( "$BUILD_BIN" -eq 1 || ! -x "$CLIENT_BIN" ) ]]; then
    echo "Building praeco-client release binary (HTTP/2 h2c generator)..."
    cargo build --release -p praeco-client --manifest-path "$REPO_ROOT/Cargo.toml"
fi

wait_for_http() {
    local url="$1"
    local name="$2"
    for _ in $(seq 1 50); do
        if curl -sf "$url" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.1
    done
    echo "Timed out waiting for $name at $url" >&2
    exit 1
}

duration_to_secs() {
    local d="$1"
    if [[ "$d" =~ ^([0-9]+)s$ ]]; then
        echo "${BASH_REMATCH[1]}"
    elif [[ "$d" =~ ^([0-9]+)m$ ]]; then
        echo $(( BASH_REMATCH[1] * 60 ))
    elif [[ "$d" =~ ^([0-9]+)$ ]]; then
        echo "$d"
    else
        echo "10"
    fi
}

run_wrk_scenario() {
    local out_json="$1"
    local label="$2"
    local url="$3"
    shift 3
    local raw_out="$TMP_DIR/wrk_raw.txt"
    wrk -t "$THREADS" -c "$CONNECTIONS" -d "$DURATION" --latency "$@" "$url" | tee "$raw_out"
    python3 - "$raw_out" "$out_json" "$label" <<'PY'
import json, re, sys
raw = open(sys.argv[1]).read()
rps_m = re.search(r"Requests/sec:\s+([0-9.]+)", raw)
xfer_m = re.search(r"Transfer/sec:\s+([0-9.]+[a-zA-Z]+)", raw)
lat_m = re.search(r"^\s*Latency\s+([0-9.]+[a-zA-Z]+)", raw, re.M)
p50_m = re.search(r"^\s*50%\s+([0-9.]+[a-zA-Z]+)", raw, re.M)
p99_m = re.search(r"^\s*99%\s+([0-9.]+[a-zA-Z]+)", raw, re.M)
err_m = re.search(r"Non-2xx or 3xx responses:\s+([0-9]+)", raw)
data = {
    "label": sys.argv[3],
    "proto": "HTTP/1.1 (`wrk`)",
    "rps": float(rps_m.group(1)) if rps_m else 0.0,
    "transfer": xfer_m.group(1) if xfer_m else "?",
    "avg_lat": lat_m.group(1) if lat_m else "?",
    "p50_lat": p50_m.group(1) if p50_m else "?",
    "p99_lat": p99_m.group(1) if p99_m else "?",
    "non_2xx": int(err_m.group(1)) if err_m else 0,
}
open(sys.argv[2], "w").write(json.dumps(data))
PY
}

run_h2_scenario() {
    local out_json="$1"
    local label="$2"
    local method="$3"
    local raw_out="$TMP_DIR/h2_raw.txt"
    local secs
    secs="$(duration_to_secs "$DURATION")"

    if [[ "$H2_TOOL" == "h2load" ]]; then
        local extra_args=()
        if [[ "$method" == "POST" ]]; then
            local payload_file="$TMP_DIR/post_body.json"
            printf '{"ping":"praeco","mode":"echo"}' > "$payload_file"
            extra_args=(-d "$payload_file" -H "content-type: application/json")
        fi
        h2load --h2c -t "$THREADS" -c "$CONNECTIONS" -m "$H2_MAX_STREAMS" -D "$secs" ${extra_args[@]+"${extra_args[@]}"} "$ECHO_URL/" | tee "$raw_out"
        python3 - "$raw_out" "$out_json" "$label" <<'PY'
import json, re, sys
raw = open(sys.argv[1]).read()
rps_m = re.search(r"finished in [^,]+,\s+([0-9.]+)\s+req/s,\s+([0-9.]+[A-Za-z/]+)", raw)
lat_m = re.search(r"time for request:\s+\S+\s+\S+\s+(\S+)", raw)
err_m = re.search(r"status codes:\s+\d+\s+2xx,\s+(\d+)\s+3xx,\s+(\d+)\s+4xx,\s+(\d+)\s+5xx", raw)
non_2xx = (int(err_m.group(1)) + int(err_m.group(2)) + int(err_m.group(3))) if err_m else 0
data = {
    "label": sys.argv[3],
    "proto": "HTTP/2 h2c (`h2load`)",
    "rps": float(rps_m.group(1)) if rps_m else 0.0,
    "transfer": rps_m.group(2) if rps_m else "?",
    "avg_lat": lat_m.group(1) if lat_m else "?",
    "p50_lat": "—",
    "p99_lat": "—",
    "non_2xx": non_2xx,
}
open(sys.argv[2], "w").write(json.dumps(data))
PY
    elif [[ "$H2_TOOL" == "oha" ]]; then
        local extra_args=()
        if [[ "$method" == "POST" ]]; then
            extra_args=(-m POST -H "Content-Type: application/json" -d '{"ping":"praeco","mode":"echo"}')
        fi
        oha --http2 --no-tui -z "${secs}s" -c "$CONNECTIONS" -p "$H2_MAX_STREAMS" ${extra_args[@]+"${extra_args[@]}"} "$ECHO_URL/" | tee "$raw_out"
        python3 - "$raw_out" "$out_json" "$label" <<'PY'
import json, re, sys
raw = open(sys.argv[1]).read()
rps_m = re.search(r"Requests/sec:\s+([0-9.]+)", raw)
xfer_m = re.search(r"Size/sec:\s+([0-9.]+\s*[A-Za-z]+)", raw)
avg_m = re.search(r"Average:\s+([0-9.]+)\s*(secs|ms|us|µs)", raw)
p50_m = re.search(r"50\.00% in\s+([0-9.]+)\s*(secs|ms|us|µs)", raw)
p99_m = re.search(r"99\.00% in\s+([0-9.]+)\s*(secs|ms|us|µs)", raw)
def fmt_lat(m):
    if not m:
        return "?"
    val, unit = float(m.group(1)), m.group(2)
    if unit == "secs":
        return f"{val*1e6:.1f}us" if val < 1e-3 else f"{val*1e3:.2f}ms"
    if unit == "ms":
        return f"{val*1e3:.1f}us" if val < 1.0 else f"{val:.2f}ms"
    return f"{val:.1f}us"
non_2xx = 0
for code_s, cnt_s in re.findall(r"^\s*\[(\d{3})\]\s+(\d+)\s+responses", raw, re.M):
    code = int(code_s)
    if code < 200 or code >= 300:
        non_2xx += int(cnt_s)
data = {
    "label": sys.argv[3],
    "proto": "HTTP/2 h2c (`oha`)",
    "rps": float(rps_m.group(1)) if rps_m else 0.0,
    "transfer": xfer_m.group(1).replace(" ", "") if xfer_m else "—",
    "avg_lat": fmt_lat(avg_m),
    "p50_lat": fmt_lat(p50_m),
    "p99_lat": fmt_lat(p99_m),
    "non_2xx": non_2xx,
}
open(sys.argv[2], "w").write(json.dumps(data))
PY
    else
        "$CLIENT_BIN" -s http -v h2 -u "127.0.0.1:$ECHO_PORT" -p / -m "$method" \
            -i "$H2_REQUESTS" --num-parallel "$CONNECTIONS" 2>&1 | tee "$raw_out"
        python3 - "$raw_out" "$out_json" "$label" <<'PY'
import json, re, sys
raw = re.sub(r"\x1b\[[0-9;]*m", "", open(sys.argv[1]).read())
rps_m = re.search(r"Mean requests per second:\s+([0-9.]+)\s+-->\s+per request:\s+([0-9.]+us)", raw)
fail_m = re.search(r"\((\d+)\s+failed\)", raw)
data = {
    "label": sys.argv[3],
    "proto": "HTTP/2 h2c (`praeco-client`)",
    "rps": float(rps_m.group(1)) if rps_m else 0.0,
    "transfer": "—",
    "avg_lat": rps_m.group(2) if rps_m else "?",
    "p50_lat": "—",
    "p99_lat": "—",
    "non_2xx": int(fail_m.group(1)) if fail_m else 0,
}
open(sys.argv[2], "w").write(json.dumps(data))
PY
    fi
}

echo "=== Praeco Pure-Performance Echo Benchmark (No Logging, No Layers) ==="
echo "Parameters: duration=$DURATION, connections=$CONNECTIONS, threads=$THREADS, h1=$RUN_H1, h2=$RUN_H2${H2_TOOL:+ ($H2_TOOL)}"
echo "Config:     $SCRIPT_DIR/config_echo.toml (log_stdout=false, OTLP=false, layers=[])"
echo

PRAECO_LOG="$TMP_DIR/praeco_echo.log"
"$PRAECO_BIN" "$SCRIPT_DIR/config_echo.toml" >"$PRAECO_LOG" 2>&1 &
PRAECO_PID=$!
wait_for_http "$ECHO_URL/health" "praeco-rs (echo)"

# Sanity check both endpoints (and verify h2c prior-knowledge when --h2 is enabled)
GET_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' "$ECHO_URL/")"
POST_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"ping":"praeco"}' "$ECHO_URL/")"
if [[ "$GET_STATUS" != "200" || "$POST_STATUS" != "200" ]]; then
    echo "Sanity check failed: GET / -> $GET_STATUS, POST / -> $POST_STATUS" >&2
    exit 1
fi
if [[ "$RUN_H2" -eq 1 ]]; then
    H2_VER="$(curl -sS --http2-prior-knowledge -o /dev/null -w '%{http_version}:%{http_code}' "$ECHO_URL/")"
    echo "HTTP/2 (h2c) sanity check: $H2_VER"
    if [[ "$H2_VER" != "2:200" ]]; then
        echo "HTTP/2 prior-knowledge sanity check failed: expected 2:200, got $H2_VER" >&2
        exit 1
    fi
fi

RESULT_FILES=()

if [[ "$RUN_H1" -eq 1 ]]; then
    echo "[HTTP/1.1 1/2] GET / (zero-copy pre-allocated Echo response)"
    run_wrk_scenario "$TMP_DIR/h1_get.json" '`GET /` (zero-copy)' "$ECHO_URL/"
    RESULT_FILES+=("$TMP_DIR/h1_get.json")

    echo
    echo "[HTTP/1.1 2/2] POST / (small JSON body echo)"
    run_wrk_scenario "$TMP_DIR/h1_post.json" '`POST /` (JSON echo)' "$ECHO_URL/" -s "$SCRIPT_DIR/wrk_post.lua"
    RESULT_FILES+=("$TMP_DIR/h1_post.json")
fi

if [[ "$RUN_H2" -eq 1 ]]; then
    [[ "$RUN_H1" -eq 1 ]] && echo
    echo "[HTTP/2 1/2] GET / (h2c via $H2_TOOL)"
    run_h2_scenario "$TMP_DIR/h2_get.json" '`GET /` (zero-copy)' GET
    RESULT_FILES+=("$TMP_DIR/h2_get.json")

    echo
    echo "[HTTP/2 2/2] POST / (h2c via $H2_TOOL)"
    run_h2_scenario "$TMP_DIR/h2_post.json" '`POST /` (body echo)' POST
    RESULT_FILES+=("$TMP_DIR/h2_post.json")
fi

STDOUT_BYTES="$(wc -c < "$PRAECO_LOG" | tr -d ' ')"

echo
echo "=== Summary (Pure Echo: No Logging, No Layers) ==="
python3 - "$STDOUT_BYTES" "$H2_TOOL" "${RESULT_FILES[@]}" <<'PY'
import json, sys

stdout_bytes = int(sys.argv[1])
h2_tool = sys.argv[2]
files = sys.argv[3:]

print("| Protocol | Scenario | Throughput | Avg Latency | p50 Latency | p99 Latency | Non-2xx |")
print("| :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
for f in files:
    d = json.load(open(f))
    print(
        f"| {d['proto']} | **{d['label']}** | **{d['rps']:,.1f} req/s** | {d['avg_lat']} | {d['p50_lat']} | {d['p99_lat']} | {d['non_2xx']} |"
    )
print(f"\nPraeco stdout/stderr output: {stdout_bytes} bytes (expected: 0 bytes in NoSubscriber silent mode)")
if h2_tool == "praeco-client":
    print("Tip: install `h2load` (`brew install nghttp2`) or `oha` (`brew install oha`) for time-boxed HTTP/2 benchmarks with latency percentiles.")
PY
