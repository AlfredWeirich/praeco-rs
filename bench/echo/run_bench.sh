#!/usr/bin/env bash
set -euo pipefail
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

PRAECO_BIN="${PRAECO_BIN:-$REPO_ROOT/target/release/praeco-rs}"
CLIENT_BIN="${CLIENT_BIN:-$REPO_ROOT/target/release/client}"
DURATION="${DURATION:-10s}"
CONNECTIONS="${CONNECTIONS:-64}"
THREADS="${THREADS:-4}"
H2_MAX_STREAMS="${H2_MAX_STREAMS:-32}"
H3_CONNECTIONS="${H3_CONNECTIONS:-16}"
H3_MAX_STREAMS="${H3_MAX_STREAMS:-64}"
BUILD_BIN=0
RUN_H1=1
RUN_H2=0
RUN_H3=0

for arg in "$@"; do
    case "$arg" in
        --build)
            BUILD_BIN=1
            ;;
        --h2|--http2)
            RUN_H1=0
            RUN_H2=1
            RUN_H3=0
            ;;
        --h3|--http3)
            RUN_H1=0
            RUN_H2=0
            RUN_H3=1
            ;;
        --all|-all)
            RUN_H1=1
            RUN_H2=1
            RUN_H3=1
            ;;
        -h|--help)
            echo "Usage: $0 [--build] [--h2|--http2] [--h3|--http3] [--all]"
            echo "  (default)     Run HTTP/1.1 Echo benchmark via wrk"
            echo "  --h2, --http2 Run HTTP/2 Echo benchmark twice: plaintext (h2c) and mTLS (TLS 1.3 + ClientCert)"
            echo "  --h3, --http3 Run HTTP/3 (QUIC mTLS) Echo benchmark via praeco-client (ephemeral PKI)"
            echo "  --all         Run HTTP/1.1, HTTP/2 (h2c + mTLS), and HTTP/3 (QUIC mTLS) benchmarks"
            echo "  --build       Rebuild release binary (praeco-rs, plus praeco-client if needed)"
            echo "Env: DURATION=10s CONNECTIONS=64 THREADS=4 H2_TOOL=praeco-client|oha|h2load H2_MAX_STREAMS=32 H3_CONNECTIONS=16 H3_MAX_STREAMS=64"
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
ECHO_MTLS_PORT=18443
ECHO_MTLS_URL="https://127.0.0.1:$ECHO_MTLS_PORT"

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

H2_TOOL="${H2_TOOL:-}"
H2_MTLS_TOOL="${H2_MTLS_TOOL:-}"
if [[ "$RUN_H2" -eq 1 ]]; then
    if [[ -z "$H2_TOOL" ]]; then
        # Default to praeco-client so h2c, h2 mTLS, and h3 mTLS use the exact same rustls/hyper
        # load generator (apples-to-apples). Override via H2_TOOL=oha or H2_TOOL=h2load for h2c.
        H2_TOOL="praeco-client"
    fi
    if [[ -z "$H2_MTLS_TOOL" ]]; then
        # h2load lacks client-cert support and macOS oha (native-tls) rejects PKCS#8 ECDSA client keys,
        # so default mTLS HTTP/2 to praeco-client (native rustls mTLS).
        H2_MTLS_TOOL="praeco-client"
    fi
fi

NEED_MTLS=0
if [[ "$RUN_H2" -eq 1 || "$RUN_H3" -eq 1 ]]; then
    NEED_MTLS=1
fi

if [[ "$NEED_MTLS" -eq 1 ]] && ! command -v openssl >/dev/null 2>&1; then
    echo "Missing required tool for ephemeral mTLS PKI generation: openssl" >&2
    exit 1
fi

for port in "$ECHO_PORT" $([[ "$NEED_MTLS" -eq 1 ]] && echo "$ECHO_MTLS_PORT"); do
    if python3 -c "import socket,sys; s=socket.socket(); sys.exit(0 if s.connect_ex(('127.0.0.1',$port))==0 else 1)" 2>/dev/null; then
        echo "Error: 127.0.0.1:$port is already in use (another benchmark or service running?)." >&2
        exit 1
    fi
done

if [[ "$BUILD_BIN" -eq 1 || ! -x "$PRAECO_BIN" ]]; then
    echo "Building praeco-rs release binary..."
    cargo build --release -p praeco-rs --manifest-path "$REPO_ROOT/Cargo.toml"
fi

NEED_CLIENT=0
if [[ ( "$RUN_H2" -eq 1 && ( "$H2_TOOL" == "praeco-client" || "$H2_MTLS_TOOL" == "praeco-client" ) ) || "$RUN_H3" -eq 1 ]]; then
    NEED_CLIENT=1
fi
if [[ "$NEED_CLIENT" -eq 1 && ( "$BUILD_BIN" -eq 1 || ! -x "$CLIENT_BIN" ) ]]; then
    echo "Building praeco-client release binary (HTTP/2 & HTTP/3 generator)..."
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
    local mode="$4" # "h2c" or "mtls"
    local raw_out="$TMP_DIR/h2_${mode}_raw.txt"
    local secs
    secs="$(duration_to_secs "$DURATION")"

    local tool="$H2_TOOL"
    local proto_tag="HTTP/2 h2c"
    if [[ "$mode" == "mtls" ]]; then
        tool="$H2_MTLS_TOOL"
        proto_tag="HTTP/2 mTLS"
    fi

    if [[ "$tool" == "h2load" ]]; then
        local extra_args=()
        if [[ "$method" == "POST" ]]; then
            local payload_file="$TMP_DIR/post_body.json"
            printf '{"ping":"praeco","mode":"echo"}' > "$payload_file"
            extra_args=(-d "$payload_file" -H "content-type: application/json")
        fi
        h2load --no-tls-proto=h2c -t "$THREADS" -c "$CONNECTIONS" -m "$H2_MAX_STREAMS" -D "$secs" ${extra_args[@]+"${extra_args[@]}"} "$ECHO_URL/" | tee "$raw_out"
        python3 - "$raw_out" "$out_json" "$label" "$proto_tag" <<'PY'
import json, re, sys
raw = open(sys.argv[1]).read()
rps_m = re.search(r"finished in [^,]+,\s+([0-9.]+)\s+req/s,\s+([0-9.]+[A-Za-z/]+)", raw)
lat_m = re.search(r"time for request:\s+\S+\s+\S+\s+(\S+)", raw)
err_m = re.search(r"status codes:\s+\d+\s+2xx,\s+(\d+)\s+3xx,\s+(\d+)\s+4xx,\s+(\d+)\s+5xx", raw)
non_2xx = (int(err_m.group(1)) + int(err_m.group(2)) + int(err_m.group(3))) if err_m else 0
data = {
    "label": sys.argv[3],
    "proto": f"{sys.argv[4]} (`h2load`)",
    "rps": float(rps_m.group(1)) if rps_m else 0.0,
    "transfer": rps_m.group(2) if rps_m else "?",
    "avg_lat": lat_m.group(1) if lat_m else "?",
    "p50_lat": "—",
    "p99_lat": "—",
    "non_2xx": non_2xx,
}
open(sys.argv[2], "w").write(json.dumps(data))
PY
    elif [[ "$tool" == "oha" ]]; then
        local extra_args=()
        local target_url="$ECHO_URL/"
        if [[ "$mode" == "mtls" ]]; then
            target_url="$ECHO_MTLS_URL/"
            extra_args+=(--cacert "$TMP_DIR/ca_cert.pem" --cert "$TMP_DIR/client_cert.pem" --key "$TMP_DIR/client_key.pem")
        fi
        if [[ "$method" == "POST" ]]; then
            extra_args+=(-m POST -H "Content-Type: application/json" -d '{"ping":"praeco","mode":"echo"}')
        fi
        oha --http2 --no-tui -z "${secs}s" -c "$CONNECTIONS" -p "$H2_MAX_STREAMS" ${extra_args[@]+"${extra_args[@]}"} "$target_url" | tee "$raw_out"
        python3 - "$raw_out" "$out_json" "$label" "$proto_tag" <<'PY'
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
    "proto": f"{sys.argv[4]} (`oha`)",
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
        local extra_args=()
        local sec_args=(-s http -u "127.0.0.1:$ECHO_PORT")
        if [[ "$mode" == "mtls" ]]; then
            sec_args=(-s mtls --ca "$TMP_DIR/ca_cert.pem" --cert "$TMP_DIR/client_cert.pem" --key "$TMP_DIR/client_key.pem" -u "127.0.0.1:$ECHO_MTLS_PORT")
        fi
        if [[ "$method" == "POST" ]]; then
            extra_args+=(--body '{"ping":"praeco","mode":"echo"}' --content-type "application/json")
        fi
        RUST_LOG="info,praeco::tls=warn" "$CLIENT_BIN" "${sec_args[@]}" -v h2 -p / -m "$method" \
            --connections "$CONNECTIONS" --streams "$H2_MAX_STREAMS" -d "${secs}s" \
            ${extra_args[@]+"${extra_args[@]}"} 2>&1 | tee "$raw_out"
        python3 - "$raw_out" "$out_json" "$label" "$proto_tag" <<'PY'
import json, re, sys
raw = re.sub(r"\x1b\[[0-9;]*m", "", open(sys.argv[1]).read())
rps_m = re.search(r"Mean requests per second:\s+([0-9.]+)\s+-->\s+per request:\s+([0-9.]+us)", raw)
lat_m = re.search(r"Latency:\s+avg=([^,]+),\s+p50=([^,]+),\s+p95=([^,]+),\s+p99=([^\s|]+)", raw)
fail_m = re.search(r"\((\d+)\s+failed\)", raw)
data = {
    "label": sys.argv[3],
    "proto": f"{sys.argv[4]} (`praeco-client`)",
    "rps": float(rps_m.group(1)) if rps_m else 0.0,
    "transfer": "—",
    "avg_lat": lat_m.group(1) if lat_m else (rps_m.group(2) if rps_m else "?"),
    "p50_lat": lat_m.group(2) if lat_m else "—",
    "p99_lat": lat_m.group(4) if lat_m else "—",
    "non_2xx": int(fail_m.group(1)) if fail_m else 0,
}
open(sys.argv[2], "w").write(json.dumps(data))
PY
    fi
}

run_h3_scenario() {
    local out_json="$1"
    local label="$2"
    local method="$3"
    local raw_out="$TMP_DIR/h3_raw.txt"
    local secs
    secs="$(duration_to_secs "$DURATION")"

    local extra_args=()
    if [[ "$method" == "POST" ]]; then
        extra_args=(--body '{"ping":"praeco","mode":"echo"}' --content-type "application/json")
    fi
    RUST_LOG="info,praeco::tls=warn" "$CLIENT_BIN" -s mtls -v h3 \
        --ca "$TMP_DIR/ca_cert.pem" \
        --cert "$TMP_DIR/client_cert.pem" \
        --key "$TMP_DIR/client_key.pem" \
        -u "127.0.0.1:$ECHO_MTLS_PORT" -p / -m "$method" \
        --connections "$H3_CONNECTIONS" --streams "$H3_MAX_STREAMS" -d "${secs}s" \
        ${extra_args[@]+"${extra_args[@]}"} 2>&1 | tee "$raw_out"
    python3 - "$raw_out" "$out_json" "$label" <<'PY'
import json, re, sys
raw = re.sub(r"\x1b\[[0-9;]*m", "", open(sys.argv[1]).read())
rps_m = re.search(r"Mean requests per second:\s+([0-9.]+)\s+-->\s+per request:\s+([0-9.]+us)", raw)
lat_m = re.search(r"Latency:\s+avg=([^,]+),\s+p50=([^,]+),\s+p95=([^,]+),\s+p99=([^\s|]+)", raw)
fail_m = re.search(r"\((\d+)\s+failed\)", raw)
data = {
    "label": sys.argv[3],
    "proto": "HTTP/3 QUIC mTLS (`praeco-client`)",
    "rps": float(rps_m.group(1)) if rps_m else 0.0,
    "transfer": "—",
    "avg_lat": lat_m.group(1) if lat_m else (rps_m.group(2) if rps_m else "?"),
    "p50_lat": lat_m.group(2) if lat_m else "—",
    "p99_lat": lat_m.group(4) if lat_m else "—",
    "non_2xx": int(fail_m.group(1)) if fail_m else 0,
}
open(sys.argv[2], "w").write(json.dumps(data))
PY
}

PRAECO_CONFIG="$SCRIPT_DIR/config_echo.toml"
if [[ "$NEED_MTLS" -eq 1 ]]; then
    # Generate ephemeral PKI (Root CA + server leaf + client leaf) for mTLS H2 & H3 benchmarks.
    # rustls/webpki strictly rejects CA:TRUE end-entity certs (CaUsedAsEndEntity).
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$TMP_DIR/ca_key.pem" -out "$TMP_DIR/ca_cert.pem" -days 1 \
        -subj "/CN=Praeco Bench Ephemeral CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1

    cat > "$TMP_DIR/server_ext.cnf" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXT
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$TMP_DIR/server_key.pem" -out "$TMP_DIR/server_csr.pem" \
        -subj "/CN=localhost" >/dev/null 2>&1
    openssl x509 -req -in "$TMP_DIR/server_csr.pem" \
        -CA "$TMP_DIR/ca_cert.pem" -CAkey "$TMP_DIR/ca_key.pem" -CAcreateserial \
        -out "$TMP_DIR/server_cert.pem" -days 1 -extfile "$TMP_DIR/server_ext.cnf" >/dev/null 2>&1

    cat > "$TMP_DIR/client_ext.cnf" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
EXT
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$TMP_DIR/client_key.pem" -out "$TMP_DIR/client_csr.pem" \
        -subj "/CN=praeco-bench-client" >/dev/null 2>&1
    openssl x509 -req -in "$TMP_DIR/client_csr.pem" \
        -CA "$TMP_DIR/ca_cert.pem" -CAkey "$TMP_DIR/ca_key.pem" -CAcreateserial \
        -out "$TMP_DIR/client_cert.pem" -days 1 -extfile "$TMP_DIR/client_ext.cnf" >/dev/null 2>&1

    PRAECO_CONFIG="$TMP_DIR/config_echo_mtls.toml"
    cat "$SCRIPT_DIR/config_echo.toml" > "$PRAECO_CONFIG"
    cat >> "$PRAECO_CONFIG" <<EOF

[[Server]]
name = "bench_echo_mtls"
ip = "127.0.0.1"
port = $ECHO_MTLS_PORT
protocol = "https"
authentication = "ClientCert"
service = "Echo"
enabled = true
graceful_shutdown_timeout_seconds = 1

[Server.server_certs]
ssl_certificate = "$TMP_DIR/server_cert.pem"
ssl_certificate_key = "$TMP_DIR/server_key.pem"

[[Server.client_certs]]
ssl_client_ca = "$TMP_DIR/ca_cert.pem"

[Server.connection_limits]
max_connections = 10000
max_connections_per_ip = 2048

[Server.Layers]
enabled = []
EOF
fi

echo "=== Praeco Pure-Performance Echo Benchmark (No Logging, No Layers) ==="
echo "Parameters: duration=$DURATION, connections=$CONNECTIONS, threads=$THREADS, h1=$RUN_H1, h2=$RUN_H2${H2_TOOL:+ (h2c=$H2_TOOL, mTLS=$H2_MTLS_TOOL, ${CONNECTIONS}x${H2_MAX_STREAMS})}, h3=$RUN_H3$([[ "$RUN_H3" -eq 1 ]] && echo " (mTLS ${H3_CONNECTIONS}x${H3_MAX_STREAMS} via praeco-client)")"
echo "Config:     $SCRIPT_DIR/config_echo.toml (log_stdout=false, OTLP=false, layers=[])"
echo

PRAECO_LOG="$TMP_DIR/praeco_echo.log"
"$PRAECO_BIN" "$PRAECO_CONFIG" >"$PRAECO_LOG" 2>&1 &
PRAECO_PID=$!
wait_for_http "$ECHO_URL/health" "praeco-rs (echo)"

# Sanity check endpoints
GET_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' "$ECHO_URL/")"
POST_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"ping":"praeco"}' "$ECHO_URL/")"
if [[ "$GET_STATUS" != "200" || "$POST_STATUS" != "200" ]]; then
    echo "Sanity check failed: GET / -> $GET_STATUS, POST / -> $POST_STATUS" >&2
    exit 1
fi
if [[ "$NEED_MTLS" -eq 1 ]]; then
    MTLS_READY=0
    for _ in $(seq 1 50); do
        if curl -sf --cacert "$TMP_DIR/ca_cert.pem" --cert "$TMP_DIR/client_cert.pem" --key "$TMP_DIR/client_key.pem" "$ECHO_MTLS_URL/health" >/dev/null 2>&1; then
            MTLS_READY=1
            break
        fi
        sleep 0.1
    done
    if [[ "$MTLS_READY" -ne 1 ]]; then
        echo "Timed out waiting for praeco-rs (echo mTLS) at $ECHO_MTLS_URL/health" >&2
        exit 1
    fi
fi
if [[ "$RUN_H2" -eq 1 ]]; then
    H2_VER="$(curl -sS --http2-prior-knowledge -o /dev/null -w '%{http_version}:%{http_code}' "$ECHO_URL/")"
    echo "HTTP/2 (h2c) sanity check: $H2_VER"
    if [[ "$H2_VER" != "2:200" ]]; then
        echo "HTTP/2 prior-knowledge sanity check failed: expected 2:200, got $H2_VER" >&2
        exit 1
    fi
    H2_MTLS_VER="$(curl -sS --http2 --cacert "$TMP_DIR/ca_cert.pem" --cert "$TMP_DIR/client_cert.pem" --key "$TMP_DIR/client_key.pem" -o /dev/null -w '%{http_version}:%{http_code}' "$ECHO_MTLS_URL/")"
    echo "HTTP/2 (mTLS) sanity check: $H2_MTLS_VER"
    if [[ "$H2_MTLS_VER" != "2:200" ]]; then
        echo "HTTP/2 mTLS sanity check failed: expected 2:200, got $H2_MTLS_VER" >&2
        exit 1
    fi
fi
if [[ "$RUN_H3" -eq 1 ]]; then
    RUST_LOG="warn,praeco::tls=warn" "$CLIENT_BIN" -s mtls -v h3 \
        --ca "$TMP_DIR/ca_cert.pem" --cert "$TMP_DIR/client_cert.pem" --key "$TMP_DIR/client_key.pem" \
        -u "127.0.0.1:$ECHO_MTLS_PORT" -p / -i 1 >/dev/null
    echo "HTTP/3 (QUIC mTLS) sanity check: ok (127.0.0.1:$ECHO_MTLS_PORT)"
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
    echo "[HTTP/2 h2c 1/2] GET / (plaintext h2c via $H2_TOOL)"
    run_h2_scenario "$TMP_DIR/h2_h2c_get.json" '`GET /` (zero-copy)' GET h2c
    RESULT_FILES+=("$TMP_DIR/h2_h2c_get.json")

    echo
    echo "[HTTP/2 h2c 2/2] POST / (plaintext h2c via $H2_TOOL)"
    run_h2_scenario "$TMP_DIR/h2_h2c_post.json" '`POST /` (body echo)' POST h2c
    RESULT_FILES+=("$TMP_DIR/h2_h2c_post.json")

    echo
    echo "[HTTP/2 mTLS 1/2] GET / (TLS 1.3 + ClientCert via $H2_MTLS_TOOL)"
    run_h2_scenario "$TMP_DIR/h2_mtls_get.json" '`GET /` (zero-copy)' GET mtls
    RESULT_FILES+=("$TMP_DIR/h2_mtls_get.json")

    echo
    echo "[HTTP/2 mTLS 2/2] POST / (TLS 1.3 + ClientCert via $H2_MTLS_TOOL)"
    run_h2_scenario "$TMP_DIR/h2_mtls_post.json" '`POST /` (body echo)' POST mtls
    RESULT_FILES+=("$TMP_DIR/h2_mtls_post.json")
fi

if [[ "$RUN_H3" -eq 1 ]]; then
    [[ "$RUN_H1" -eq 1 || "$RUN_H2" -eq 1 ]] && echo
    echo "[HTTP/3 mTLS 1/2] GET / (QUIC + ClientCert via praeco-client, ${H3_CONNECTIONS} conns x ${H3_MAX_STREAMS} streams)"
    run_h3_scenario "$TMP_DIR/h3_get.json" '`GET /` (zero-copy)' GET
    RESULT_FILES+=("$TMP_DIR/h3_get.json")

    echo
    echo "[HTTP/3 mTLS 2/2] POST / (QUIC + ClientCert via praeco-client, ${H3_CONNECTIONS} conns x ${H3_MAX_STREAMS} streams)"
    run_h3_scenario "$TMP_DIR/h3_post.json" '`POST /` (body echo)' POST
    RESULT_FILES+=("$TMP_DIR/h3_post.json")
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
PY
