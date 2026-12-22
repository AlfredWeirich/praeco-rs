# Changelog

All notable changes to the `praeco-client` crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

---

## [0.6.2] - 2026-12-22

### Added
* **Multi-Connection HTTP/2 & HTTP/3 Benchmark Engine (`src/mtls_client.rs`, `Cargo.toml`):**
  * Added `--connections <C>` (`--conns`), `--streams <S>` (`--streams-per-conn`), `-d / --duration <DURATION>` (`5s`, `500ms`, `1m`), `--no-warmup`, `--body <BODY>`, and `--content-type <MIME>` CLI options while preserving full backward compatibility with existing flags (`-i`, `--num-parallel`, `-s`, `-v`, `-u`, `-p`, `-m`).
  * Enabled `mimalloc` as the global allocator, synchronized worker startup via a handshake `Barrier` (excluding TCP/TLS/QUIC handshake setup from steady-state throughput timing), and added lock-free per-stream latency percentile reporting (`avg`, `p50`, `p95`, `p99`) and payload read throughput (`MiB/s`).
  * Added request body transmission (`stream.send_data`) for `POST`/`PUT`/`PATCH` over HTTP/3 (`-v h3`).

### Changed
* **Upgraded to `praeco-common 0.8.0` (`src/mtls_client.rs`):**
  * Migrated `build_root_store`, `build_tls_client_config`, and `ClientPoolConfig` call sites across HTTP/1.1 fallback, HTTP/2, and HTTP/3 (QUIC) transports to `praeco-common 0.8.0`'s typed `Option<&Path>` and builder APIs.
* **Direct Per-Worker `http2::SendRequest` & Zero-Allocation Hot Path (`src/mtls_client.rs`):**
  * Replaced the single shared `hyper_util::Client` pool and `FuturesUnordered` queue with `C` independent Tokio worker tasks, each driving `S` persistent stream loops directly over its own `hyper::client::conn::http2::SendRequest` (with 1 MiB stream / 4 MiB connection windows, `TCP_NODELAY`, `h2c` prior knowledge on `-s http`, and automatic `http/1.1` ALPN fallback on TLS).
  * Pre-built `Method`, `Uri`, `HeaderMap` (`Authorization`, `Content-Type`), and `Bytes` payloads once at startup (`PreparedRequest`), replaced synchronous DNS resolution with async `tokio::net::lookup_host`, and drained response bodies zero-copy without heap-cloning or UTF-8 decoding unless `TRACE` logging is active or a non-2xx status occurs.

---

## [0.6.0] - 2026-12-07

TLS / Post-Quantum Cryptography (PQC) handshake observability under the dedicated `praeco::tls` tracing target and default `info` log filtering.

### Added
* **Dedicated `praeco::tls` Handshake Logging (`src/mtls_client.rs`, via `praeco-common 0.7.0`):**
  * Emits negotiated HTTP/1.1 & HTTP/2 TLS parameters (`tls_version`, `cipher_suite`, `kx_group`, `pqc`, `alpn`, `handshake`) via `praeco-common`'s instrumented `HttpsConnector` under `target: "praeco::tls"`.
  * Emits negotiated HTTP/3 (QUIC) handshake parameters (`tls_version = "TLSv1_3"`, sanitized `alpn`, `sni`, `remote`) under `target: "praeco::tls"`.
  * Documented independent `RUST_LOG` filtering (`RUST_LOG="info,praeco::tls=warn"` to mute handshake logs during high-concurrency load tests, or `RUST_LOG="warn,praeco::tls=info"` to inspect handshakes only) in `client/Readme.md`.

### Changed
* **Default `EnvFilter` Level (`src/mtls_client.rs`):**
  * Initialized `tracing_subscriber` with `EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"))` so `INFO` logs (including `praeco::tls` and benchmark summaries) are visible by default when `RUST_LOG` is unset.
* Updated internal dependency to `praeco-common 0.7.0`.

---

## [0.5.1] - 2026-11-19

Reliability fixes, IPv6 SNI support, narrower crate dependencies, and `aws-lc-rs` crypto standardization.

### Fixed
* **IPv6 SNI, Non-Zero Exit Codes & Panic Removal (`src/mtls_client.rs`):**
  * Handled bracketed IPv6, IPv4, and DNS targets cleanly in `extract_server_name`.
  * Returned non-zero exit codes when requests fail and replaced remaining `.unwrap()` calls with error propagation.
* **Concurrency & Pool Guardrails (`src/mtls_client.rs`):**
  * Rejected `--num-parallel 0` fail-fast via `clap` validation and guarded sliding-window execution against zero-concurrency busy-loops.

### Changed
* Narrowed `praeco-common` dependency to `default-features = false, features = ["client"]`, standardized on `aws-lc-rs`, set `rust-version = "1.88"`, and enabled workspace lints.

---

## [0.5.0] - 2026-10-22

* Prepared workspace release for crates.io (`0.5.0`), aligned HTTP/3 crates (`h3`, `h3-quinn`) on crates.io releases, and refined package metadata.

---

## [0.4.0] - 2026-08-11

* Initial public release of `praeco-client` with concurrent HTTP/1.1, HTTP/2, and HTTP/3 (QUIC) mTLS load-testing and custom CA verification.
