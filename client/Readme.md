# praeco-client

**praeco-client** is a high-performance, multi-connection HTTP/2 (`h2` / `h2c`) and HTTP/3 (QUIC) load-testing and diagnostic CLI client designed to interact with and benchmark the `praeco-rs` API Gateway.

*(The name **praeco** comes from Latin, meaning "herald" or "crier" — just as a historical herald controlled the flow of information and announced messages to the public, this gateway acts as the sovereign announcer and gatekeeper for your network traffic).*

> **Note:** This crate is part of the [praeco-rs](https://github.com/AlfredWeirich/praeco-rs) project — an ultra-fast, highly configurable, and secure API Gateway and Reverse Proxy written in Rust.

## Features

- **Zero-Trust Auth Modes (`-s`)**: Supports plaintext `http` (`h2c` prior knowledge), `https`, `jwt` (`Authorization: Bearer`), and `mtls` (client certificate + custom OIDs).
- **Multi-Connection HTTP/2 & HTTP/3 Sharding (`--connections`, `--streams`)**: Spawns independent Tokio worker tasks, each owning its own dedicated `hyper::client::conn::http2::SendRequest` or QUIC/HTTP/3 connection without shared connection-pool mutex contention or per-request `FuturesUnordered` allocations.
- **Zero-Allocation Hot Path & `mimalloc`**: Pre-parses HTTP method, URI, headers, and `Bytes` payload once at startup and drains response frames zero-copy.
- **Time-Boxed (`-d`) & Count-Based (`-i`) Benchmarks with Percentiles**: Reports throughput (`req/s`) alongside lock-free `avg`, `p50`, `p95`, and `p99` request latencies.
- **TLS / PQC Handshake Observability (`praeco::tls`)**: Logs negotiated TLS 1.3 / PQC (`X25519MLKEM768`) and QUIC parameters under the dedicated `praeco::tls` tracing target.

## Usage

```bash
cargo run -p praeco-client --release -- --help
```

### TLS / PQC Handshake Log Filtering (`praeco::tls`)

```bash
# Mute TLS/QUIC handshake logs during high-concurrency load tests:
RUST_LOG="info,praeco::tls=warn" cargo run -p praeco-client --release -- ...

# Show only TLS/QUIC handshake negotiation logs:
RUST_LOG="warn,praeco::tls=info" cargo run -p praeco-client --release -- ...
```

## Examples

### 1. High-Throughput HTTP/2 (`h2c`) Benchmark (64 Connections × 128 Streams for 5s)
```bash
cargo run -p praeco-client --release -- \
  -s http -v h2 \
  -u 127.0.0.1:18180 -p / \
  --connections 64 --streams 128 -d 5s
```

### 2. Mutual TLS (mTLS) HTTP/3 (QUIC) `POST` Request with JSON Body
```bash
cargo run -p praeco-client --release -- \
  -s mtls -v h3 \
  --ca ../certs/relay/public_ca.pem \
  -c ../certs/relay/praeco_client.pem \
  -k ../certs/relay/praeco_client.key \
  -m POST \
  --content-type "application/json" \
  --body '{"status":"testing"}' \
  -u 127.0.0.1:8443 -p /api/update -i 100
```

## Rust Integration Example

```rust,no_run
use std::process::Command;

fn main() {
    let output = Command::new("cargo")
        .args([
            "run", "-p", "praeco-client", "--release", "--",
            "-s", "https",
            "-v", "h3",
            "--ca", "../certs/relay/public_ca.pem",
            "-u", "127.0.0.1:8443",
            "-p", "/healthz",
            "-i", "1",
        ])
        .output()
        .expect("Failed to execute praeco-client");

    println!("Client Exit Status: {}", output.status);
    println!("Output:\n{}", String::from_utf8_lossy(&output.stdout));
}
```
