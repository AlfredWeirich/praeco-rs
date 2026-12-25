
# praeco-rs — Enterprise Zero-Trust API Gateway: the European sovereign proxy

> **Deep-Dive Article Series (Parts 1–14):** [Tokio, Tower, Hyper, and Rustls — Building High-Performance and Secure Servers in Rust](https://medium.com/@alfred.weirich/tokio-tower-hyper-and-rustls-building-high-performance-and-secure-servers-in-rust-part-11-7782d195ce2a?source=friends_link&sk=00042bfce222ddd16d8cd5f0380f161a)

---
`praeco-rs` is an ultra-fast, highly configurable, and secure API Gateway, Reverse Proxy, and Hybrid Web Runtime written in Rust. It is built on top of the Tokio async runtime, Hyper v1, Tower, and Rustls (`aws-lc-rs`).

*(The name **praeco** comes from Latin, meaning "herald" or "crier" — just as a historical herald controlled the flow of information and announced messages to the public, this gateway acts as the sovereign announcer and gatekeeper for your network traffic).*

Designed for zero-trust enterprise environments, it combines deep mTLS/JWT/OID RBAC integration, hybrid Post-Quantum Cryptography (`X25519MLKEM768`), declarative middleware pipelines, process-wide L1/L2 response caching, dynamic JSON-to-gRPC transcoding & fan-out aggregation, hybrid in-process Rust app hosting (`ServiceRegistry`), outbound SNI Relay tunneling, and crash-safe zero-downtime hot-reloading.

---
## 1. Features of `praeco-rs`

| Feature | `praeco-rs` | Pingora (Cloudflare) | Sōzu |
| :--- | :--- | :--- | :--- |
| **Primary Architecture** | Tokio, Hyper v1, Tower, Rustls | Custom Async Runtime & State Machine | Custom Event Loop (Mio) |
| **Built-in Services & Backends** | **Multi-role server (`Router`, `Web`, `StaticFiles`/SPA, `Idp`, `Admin`, `Echo` for testing) & route backends (`rest`, `grpc_passthrough`, `grpc_transcoding`, `aggregate` fan-out, `web`, `static_files`, `admin`, `redirect`, `mock`)** | Reverse proxy (custom services via Rust traits) | Reverse proxy (HTTP/TCP upstreams) |
| **HTTP Protocols** | HTTP/1.1, HTTP/2, HTTP/3 (QUIC) + `Alt-Svc`, RFC 9113/9114 `421` SNI protection | HTTP/1.1, HTTP/2 (H3 in progress) | HTTP/1.1, HTTP/2 |
| **Security & Auth** | Hybrid PQC TLS (`X25519MLKEM768` default), mTLS (`ClientCert` / `OptionalClientCert`, fail-closed CRL, E2E upstream mTLS) & JWT (`Jwt` / `OptionalJwt`, JTI/`revoke_on_paths`), fail-closed `RbacLayer` (method & path OID RBAC), Built-in IdP (mTLS-to-JWT, DeviceAuth, JWKS/Webhook), `IpFilter` (CIDR), RFC 3986 `PathSanitizer`, auto `SecurityHeaders`/CORS, Edge Header Sanitization & Identity Forwarding | Pluggable, but requires custom code | Standard TLS, SNI routing |
| **gRPC Support** | **Full (Passthrough, JSON Transcoding via Reflection & Fan-Out Aggregation)** | Basic Proxying | Basic Proxying |
| **Response Caching** | **Process-wide L1 W-TinyLFU (`moka`) + cancellation-safe `Singleflight`, lazy `gzip`/`br` precompression, O(1) invalidation, optional Dragonfly/Redis L2 (`cache-l2-dragonfly`)** | Built-in `pingora-cache` (Rust API) | None built-in |
| **Observability** | OpenTelemetry (OTLP + W3C `traceparent`), Prometheus `/metrics`, Admin JSON (`/status`, `/upstreams`, `/healthz`), TLS/PQC handshake metrics & `praeco::tls` logs | Pluggable via Rust code | Pluggable via Rust code |
| **Middleware Model** | Declarative `tower::Service` stack via hot-reloadable TOML Configuration-File (with layer-order validation) | Callbacks / Traits on Session | Custom Filters |
| **WAF / Inspection** | Built-in Regex Path/Query Allow-Listing + Decompression Bomb & Payload Limits | Pluggable / Scriptable | Custom Filters |
| **Rate Limiting & DoS** | Built-in Token-Bucket & Fixed-Window Rate Limiters (IPv6 `/64`, fail-closed `max_entries`), Global & Per-IP Connection Limits, Concurrency Limits, HTTP/2 Rapid-Reset & Slowloris Hardening | `pingora-limits` crate (Rust API) | Basic connection limits |
| **Configuration** | Hot-Reloadable (SIGHUP + ArcSwap + Dry-Run) | Programmable (in Rust) | Dynamic (Zero-Downtime Hot-Reload) |
| **Load Balancing** | Advanced (RoundRobin, LeastConn, Sticky, Random, HighestScore) + 3-State Circuit Breaker | Advanced (Consistent Hash, Least Conn) | Advanced |
| **NAT Traversal / SNI Relay** | **Built-in `praeco-relay` SNI Relay Server (outbound mTLS + Yamux multiplexed tunnels, SAN-to-SNI auth, End-to-End TLS, fail-closed PROXY Protocol v2)** | External (`cloudflared`) | None built-in |
| **Library / Embedding** | **Embeddable (`runner` + `stack`, `cli` feature gate, `AsyncRead + AsyncWrite` generic)** | Library-first (Rust) | Binary daemon |

---

## 2. Advantages of `praeco-rs`

> [!TIP]
> **Why choose `praeco-rs`?** It shines in highly secure, zero-trust enterprise environments where gRPC interoperability, advanced load distribution, and strict rate control are primary requirements.

- **Declarative Middleware Pipeline & Automatic Security Baselines**: The entire middleware stack (`TraceId`, `Logger`, `IpFilter`, `Decompression`, `MaxPayload`, `Inspection`, `JwtAuth`, `Rbac`, `RateLimiter`, `ConcurrencyLimit`, `Compression`, `Cors`, `Cache`, `SecurityHeaders`, `AltSvc`, `Timing`, `Counter`, `Delay`) can be configured, reordered, and toggled on/off in `Config.toml` in seconds **without writing or recompiling Rust code**. Startup/reload validation enforces safe ordering (`TraceId` first, `Inspection` after `Decompression`, `Rbac` after `JwtAuth`, `Cache` after security/RBAC/CORS/compression) and automatically injects `PathSanitizerLayer` and `SecurityHeadersLayer` so even short-circuit responses (`401`/`403`/`429`/`503`) carry hardened headers.
- **Zero-Allocation IP Allowlist / Blocklist (`IpFilter` Layer)**: Pre-compiles IPv4 (`u32`) and IPv6 (`u128`) CIDR masks (`allow_cidrs` and `deny_cidrs`) with strict `deny`-before-`allow` precedence, dual-stack `::ffff:a.b.c.d` canonicalization, right-to-left `X-Forwarded-For` hop extraction (`trusted_proxy_hops`, when `trust_forwarded_headers = true`), and full compatibility with Relay Server `PROXY v2` client IP propagation—allowing administrative or internal servers to be locked down to VPN/office subnets at the edge with `403 Forbidden`.
- **Native OpenTelemetry (OTLP) Integration**: `praeco-rs` integrates directly with the `tracing` and `opentelemetry` ecosystem, exporting distributed traces to Jaeger, Zipkin, or Datadog via standard OTLP out of the box with configurable sampling (`otel_sample_ratio`). Incoming W3C `traceparent` (or `x-trace-id`) headers are extracted at the edge (`TraceIdLayer` & `TraceLayer`), linked as the OpenTelemetry parent context prior to span entry, and automatically propagated (`traceparent` + `x-trace-id`) across REST, gRPC passthrough, and dynamic JSON-to-gRPC transcoding hops.
- **Lightweight WAF, Decompression Bomb & Payload Protection**: Includes a Regex-based `InspectionLayer` validating `(method, path, query)` against an allow-list with zero heap allocations on the happy path, paired with `SrvDecompressionLayer` (`max_decompressed_bytes`) bomb protection and streaming `MaxPayloadLayer` (`max_bytes`) enforcement.
- **Strict RFC 3986 Path Sanitization & Traversal Protection**: Enforces canonical URI paths across all layers and upstream dispatch. Rejects directory traversal attempts (`..`, `%2e%2e`), encoded slashes (`%2f`), null bytes (`%00`), semicolon matrix parameters (`;` / `%3b`), and backslashes with `400 Bad Request`, normalizes trailing slashes on exact RBAC rules, and collapses multi-slashes (`//`) to eliminate semantic desync and RBAC/WAF bypasses.
- **Out-of-the-box REST to gRPC Gateway**: Unlike Pingora or Sōzu, `praeco-rs` can dynamically reflect backend gRPC schemas and translate incoming REST/JSON requests into binary Protobuf on the fly (JSON-to-gRPC transcoding) with non-blocking async I/O, upstream deadlines (`request_timeout_seconds`), configurable per-route response caps (`max_response_bytes`, default 4 MiB) paired with a 256 MiB process-wide response buffer budget, and automatic compression bypass for `application/grpc*` streams to preserve HTTP/2 trailers. This eliminates the need for separate sidecars like Envoy for transcoding.
- **Zero-Trust RBAC via Custom OIDs & Flexible Auth Modes**: The proxy natively extracts custom Object Identifiers (OIDs) directly from mTLS client certificates (`ClientCert` or `OptionalClientCert` for mixed authenticated/guest endpoints) or JWTs (`Jwt` or `OptionalJwt` for mixed public/JWT-protected endpoints) and maps them to internal `UserRole`s (e.g., Admin, Operator, Seller) using stack-allocated `SmallVec<[UserRole; 6]>` slices to avoid per-request heap allocations.
  * **Unified Fail-Closed `RbacLayer` (All Services)**: Define method- and path-level rules (`[Server.rbac] "/*" = ["Admin", "Seller"]`, `"/api/*" = ["Admin"]`, `"GET /users/*" = ["Viewer", "Admin"]`, explicit `["Admin", "Seller"]` endpoint exceptions, fail-closed empty deny-rules `[]`, and explicit public `["*"]`) enforced uniformly by the `"Rbac"` middleware layer across `Router`, `WebRouter`, `StaticFiles`, `Admin`, and embedded Tonic gRPC services. The gateway acts as a strict Policy Enforcement Point (PEP), rejecting unmatched or unauthorized calls at the edge with 403 Forbidden before backend resources are consumed.
  * **Identity Forwarding & Edge Header Sanitization**: Unconditionally strips client-supplied `Forwarded`, `X-Forwarded-*`, `X-Real-IP`, and `x-client-*` headers across HTTP/1.1, HTTP/2, and HTTP/3, re-populating `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`, and `X-Forwarded-Host` (including `:authority`) authoritatively from the verified socket/PROXY-v2 peer. If the upstream server needs to know who the caller is, the proxy forwards verified roles (`header_roles`), client IP (`header_client_ip`), SAN (`header_san`), or the client certificate (`header_cert`) via `[Server.client_cert_forwarding]`.
- **Advanced Upstream Management & 3-State Circuit Breaker**: Built-in support for multiple load-balancing strategies (`RoundRobin`, `Random`, `LeastConnections`, `Sticky`, `HighestScore`) combined with **Active Health Checking**, **Outlier Detection (`502`/`503`/`504` & gRPC `UNAVAILABLE`)**, a lock-free **3-State Circuit Breaker (`Closed` → `Open` → `HalfOpen` single-probe)**, and **Bounded Retry Buffering (`max_retry_buffer_bytes`, default 64 KiB)** ensures traffic is only routed to healthy nodes without thundering-herd probes or unbounded RAM buffering on large uploads. Client-side errors (payload limits, decompression bombs, client aborts on request bodies) are cleanly isolated from upstream transport failures so healthy upstreams are never blacklisted by malicious or broken clients.
- **Built-in Rate Limiting & Traffic Shaping**: Includes flexible token-bucket and fixed-window rate limiting strategies, global concurrency limits, and request timeouts. Rate limiters feature IPv6 `/64` subnet canonicalization (`canonical_client_ip`), ignore `X-Forwarded-For` headers by default (`trust_forwarded_headers = false`, and evaluate them right-to-left via `trusted_proxy_hops` when enabled), use an allocation-free `O(1)` fast-path with throttled 10s TTL sweeps, and enforce a **fail-closed `max_entries` cap** (`429 Too Many Requests` for unknown keys at capacity without evicting active buckets) to defeat cache-thrashing attacks.
- **Connection Limits & DoS / Protocol-Hardening**: Protects against Slowloris, socket exhaustion, and HTTP/2 Rapid-Reset attacks (CVE-2023-44487) via global and per-IP (IPv6 `/64`-aggregated) connection limits, strict stream caps (128 concurrent streams, max 20 pending reset streams), 64 KB header limits, bounded QUIC transport buffers with stateless address validation (`retry`), and Tokio task fault isolation (`panic = "unwind"` in release builds).
- **Built-in Admin & Telemetry Service (`Admin`)**: Exposes `/healthz`, `/status`, `/upstreams`, and Prometheus `/metrics` either on a dedicated internal loopback listener (`service = "Admin"`, read-only when unauthenticated) or mounted behind mTLS/JWT/RBAC inside a router (`backend_type = "admin"`, CSRF-protected & audit-logged `POST` controls), including per-layer security block counters, circuit-breaker states, and X.509 leaf certificate / CRL expiration monitoring.
- **Crash-Safe Zero-Downtime Configuration Reloads & Graceful Shutdown**: `praeco-rs` handles both `SIGINT` (`Ctrl-C`) and `SIGTERM` for graceful draining and OTel flush, and listens for `SIGHUP` signals to dynamically reload `Config.toml` (with strict `#[serde(deny_unknown_fields)]` schema checking) and rebuild its routing tables and TLS contexts on the fly using `ArcSwap` without dropping active connections. Reloads run through an isolated validation and dry-run phase: if a syntax, route, CORS/JWT constraint, or certificate error is detected, the old working configuration is preserved and the process continues safely without crashing. When listener bind parameters (`ip`, `port`, `protocol`, `tunnel`) change, old instances release their listening sockets before the replacement binds while draining in-flight requests for up to `graceful_shutdown_timeout_seconds`.
- **End-to-End mTLS Bridging & Strict PKI Isolation**: In addition to mTLS termination at the gateway (with fail-closed X.509 CRL `nextUpdate` validation and handshake-time `enforce_revocation_expiration()` enabled by default via `strict_crl = true`), the proxy can establish a completely **new mTLS connection to the upstream servers** using strictly isolated custom Root CAs (never polluting private PKI trust stores with public WebPKI roots).
- **Built-in Identity Provider (IdP) & JWT Revocation**: `praeco-rs` can act as a standalone Identity Provider, issuing its own signed JWTs directly to clients for downstream use. It utilizes its own mTLS capabilities to securely authenticate devices and support QR-code-based cross-device logins protected by a mandatory 6-character visual confirmation code (`user_code`, verified in constant time with a 3-attempt lockout **before** invoking external Claims Webhooks), mTLS-authenticated explicit JTI revocation (`POST /auth/revoke?jti=...`), automatic logout-path revocation (`revoke_on_paths` in `[Server.Layers.JWT]`), mandatory `jti` (`require_jti = true`), bounded token lifetimes (`max_token_lifetime_seconds = 2592000`), O(1) `kid` key routing (`"praeco-key-<N>"`), inline Ed25519 verification with 4 KiB pre-filtering, and a bounded `JwtRevocationStore` (`50,000` entries).
- **Process-Wide L1 Response Cache, `Singleflight` & Optional Distributed L2 (Dragonfly/Redis)**: Opt-in per-path caching (`CacheLayer`) backed by a process-wide `moka` W-TinyLFU RAM pool shared across `[[Server]]` instances, cancellation-safe `Singleflight` stampede protection, lazy `gzip`/`br` precompression, SHA-256 body-hashed `POST` RPC & Unary gRPC caching, `public`/`per_role`/`per_subject` isolation scopes, and O(1) generation-keyed mutation invalidation. With `--features cache-l2-dragonfly`, adds an `otp-actor`-supervised Dragonfly/Redis L2 tier with micro-batched writes, fail-open circuit breaking, and cross-node Pub/Sub invalidation.
- **Post-Quantum Cryptography (`X25519MLKEM768`) & TLS Handshake Observability**: Hybrid post-quantum key exchange (`X25519MLKEM768`) is enabled by default across `praeco-rs`, `praeco-relay-server`, and `praeco-client` via `rustls` (`aws-lc-rs`). Negotiated TLS parameters (`tls_version`, `cipher_suite`, `kx_group`, `pqc`, `alpn`) are logged under the dedicated `praeco::tls` tracing target and counted lock-free in Admin `/status` and Prometheus `/metrics`.
- **Hybrid App Hosting (`ServiceRegistry`) & Built-in Static File Server**: Beyond proxying and Identity Provider functions, Praeco can host both SPA-capable static frontends (`StaticFiles` / `backend_type = "static_files"`) and embedded in-process Rust `WebRouter<S>` or Tower/Tonic handlers (`service = "Web"` / `backend_type = "web"` via `ServiceRegistry`) alongside declarative `redirect`, `mock`, `rest`, `grpc`, `aggregate`, and `admin` routes behind one `Config.toml`—eliminating the need for separate Nginx or sidecar layers.
- **HTTP/3 Native & `Alt-Svc` Advertisement**: Full support for HTTP/3 over QUIC out of the box using `quinn` and `h3` on dual-stack HTTPS listeners (with optional `AltSvc` header advertisement), providing better performance on unreliable networks.
- **High-Throughput Runtime & Modular Embedding**: The CLI binary uses `mimalloc` (gated behind the default `cli` feature) and supports modular multi-file `includes` (`conf.d/*.toml`) as well as automatic local LAN binding (`ip = "local"`). Library consumers can disable `cli` (`default-features = false`) and embed `praeco_rs::runner` or `praeco_rs::stack` (`AsyncRead + AsyncWrite` generic) directly, including deterministic in-memory testing via `tokio::io::duplex`.
- **Outbound Zero-Trust Tunneling (SNI Relay)**: For deployments behind restrictive NATs or firewalls, `praeco-rs` can bypass local port binding entirely. Instead, it establishes an outbound, multiplexed mTLS connection (via Yamux) to a standalone Relay Server. The Relay Server verifies client certificate SAN-to-SNI authorization on `REGISTER`, propagates the real client IP via fail-closed HAProxy PROXY-Protocol v2 (`proxy_protocol = true`), and routes incoming internet traffic (Port 443) strictly via SNI to the corresponding Praeco instance with complete End-to-End TLS.

---

## 3. Disadvantages of `praeco-rs`

> [!WARNING]
> **Where it falls short**: `praeco-rs` is a feature-rich Zero-Trust API Gateway, but has a few current limitations to keep in mind.

- **No Per-Client Audience Authorization in the IdP**: The JWT `aud` claim only marks the target application (`?aud=...` is mandatory since `v0.8.3` and validated against `allowed_audiences`). The IdP does not restrict *which* client certificate may obtain *which* audience: every holder of a valid, non-revoked client certificate can request any listed audience. Effective permissions are still governed by roles (`oids`) and the target service's RBAC. See section [6.1](#61-per-client-audience-restriction-via-claims-webhook-idp) on the roadmap.

- **No Automatic Guard Against System CA Bundles in `ssl_client_ca`**: Although `praeco-rs` never loads the OS trust store or public `webpki-roots` into its mTLS verifier (always starting from an empty `RootCertStore`), it trusts every CA certificate inside the PEM file(s) configured via `[[Server.client_certs]].ssl_client_ca`. Accidentally pointing `ssl_client_ca` to a system CA bundle (e.g. `/etc/ssl/certs/ca-certificates.crt`) would allow any certificate issued by a public CA to complete the TLS handshake (even though OID-based RBAC would still reject unauthorized roles). Always ensure `ssl_client_ca` references exclusively your private CA certificate(s).

- **Community & Maturity**: Pingora is backed by Cloudflare processing trillions of requests. `praeco-rs` is currently a bespoke, highly specialized enterprise solution. While its core leverages production-ready crates (`hyper`, `tower`), the proxy itself lacks the widespread community testing of older proxies.

---

## 4. Benchmarks: Response Cache, Singleflight & Pure Echo

### 4.1 Local L1

Measured A/B comparison with identical minimal gateway configurations (without cache vs. with `CacheLayer` + lazy precompression + O(1) `Singleflight`) on Apple M4 Max (16 cores, macOS `arm64`, `--release`), `wrk -t4 -c32 -d5s --latency` against a local Python SQLite mock DB backend (`5,000` indexed rows, `10 ms` simulated query latency, ~5.5 KiB JSON / ~1.2 KiB `gzip` payload):

| Scenario | Without Cache | With Cache | Speedup | Avg Latency | p99 Latency | Backend DB Queries |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`GET /api/products`** (plain JSON) | 2,247.1 req/s | **183,945.3 req/s** | **81.9x** | 14.23 ms → **158.63 µs** | 18.62 ms → **219.00 µs** | 11,309 → **1** |
| **`GET /api/products`** (`gzip` precompressed) | 2,221.7 req/s | **185,449.2 req/s** | **83.5x** | 14.36 ms → **156.98 µs** | 18.37 ms → **212.00 µs** | 11,187 → **0*** |
| **`POST /api/query`** (SHA-256 body-hashed RPC) | 2,238.0 req/s | **183,886.8 req/s** | **82.2x** | 14.26 ms → **159.23 µs** | 18.18 ms → **218.00 µs** | 11,281 → **1** |

\* Served directly from the lazily precompressed `OnceCell` `gzip` variant populated on the already-warmed entry (`0` additional upstream calls, `0` per-HIT re-compression).  
**Invalidation & Stampede Protection (`Singleflight`):** Immediately after `POST /api/mutate` (O(1) generation invalidation), `32` concurrent clients requesting `/api/products` produced **`31 COALESCED` + `1 MISS`** and triggered **only `1` backend DB query** instead of `32`.  
**Reproduce locally:** Run `bench/cache/run_bench.sh` (`DURATION=5s CONNECTIONS=32 THREADS=4 DB_DELAY_MS=10 ./bench/cache/run_bench.sh`).

### 4.2 Distributed L2 (`--features cache-l2-dragonfly`)

With a local Dragonfly container (`./start_dragonfly.sh start && DURATION=3s ./bench/cache/run_bench.sh --build --l2`), restarting `praeco-rs` with a completely cold L1 RAM immediately served `HIT-L2` → `HIT` with **`0` backend DB queries**, achieving **188,973.5 req/s** (`156.96 µs` avg) on plain `GET`, **191,051.1 req/s** (`153.35 µs` avg) on `gzip`, and **188,070.5 req/s** (`158.02 µs` avg) on `POST /api/query` (vs. `~1,945 req/s` uncached and `~190k req/s` L1-only), preserving L1 hot-path speed while adding multi-node sharing and live Pub/Sub invalidation.

### 4.3 Pure Echo Baseline (No Logging, No Optional Layers — HTTP/1.1, HTTP/2 & HTTP/3 mTLS)

Measured in `--release` mode against [`bench/echo/config_echo.toml`](bench/echo/config_echo.toml) (`service = "Echo"`, `[Server.Layers] enabled = []`, `log_stdout = false`, `enable_opentelemetry = false` → `NoSubscriber` silent mode with **0 bytes** stdout/stderr output), plus an ephemeral ECDSA P-256 `ClientCert` mTLS listener on port `18443`, using `H2_TOOL=oha DURATION=5s CONNECTIONS=64 H2_MAX_STREAMS=128 ./bench/echo/run_bench.sh --all`:

**macOS — Apple M4 Max (16 cores, `arm64`):**

| Protocol | Scenario | Throughput | Avg Latency | p50 Latency | p99 Latency | Non-2xx |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| HTTP/1.1 (`wrk`) | **`GET /` (zero-copy)** | **178,510.8 req/s** | 318.94 µs | 321.00 µs | 385.00 µs | 0 |
| HTTP/1.1 (`wrk`) | **`POST /` (JSON echo)** | **180,437.2 req/s** | 324.87 µs | 325.00 µs | 387.00 µs | 0 |
| HTTP/2 `h2c` (`oha`) | **`GET /` (zero-copy)** | **1,125,819.5 req/s** | 7.25 ms | 5.64 ms | 26.64 ms | 0 |
| HTTP/2 `h2c` (`oha`) | **`POST /` (body echo)** | **959,079.9 req/s** | 8.51 ms | 6.60 ms | 35.23 ms | 0 |
| HTTP/2 `mTLS` (`praeco-client`) | **`GET /` (zero-copy)** | **887,828.0 req/s** | 9.21 ms | 4.57 ms | 87.92 ms | 0 |
| HTTP/2 `mTLS` (`praeco-client`) | **`POST /` (body echo)** | **620,316.0 req/s** | 13.18 ms | 8.92 ms | 77.06 ms | 0 |
| HTTP/3 `QUIC mTLS` (`praeco-client`) | **`GET /` (zero-copy)** | **212,356.0 req/s** | 4.82 ms | 4.68 ms | 7.05 ms | 0 |
| HTTP/3 `QUIC mTLS` (`praeco-client`) | **`POST /` (body echo)** | **226,867.0 req/s** | 4.51 ms | 4.39 ms | 6.55 ms | 0 |

**Linux — AMD Ryzen 9 5950X (16 cores / 32 threads, Ubuntu 22.04.5 LTS `x86_64`, Linux 6.8):**

| Protocol | Scenario | Throughput | Avg Latency | p50 Latency | p99 Latency | Non-2xx |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| HTTP/1.1 (`wrk`) | **`GET /` (zero-copy)** | **410,169.3 req/s** | 98.85 µs | 84.00 µs | 216.00 µs | 0 |
| HTTP/1.1 (`wrk`) | **`POST /` (JSON echo)** | **385,969.7 req/s** | 99.93 µs | 86.00 µs | 200.00 µs | 0 |
| HTTP/2 `h2c` (`oha`) | **`GET /` (zero-copy)** | **932,060.1 req/s** | 8.75 ms | 8.02 ms | 21.23 ms | 0 |
| HTTP/2 `h2c` (`oha`) | **`POST /` (body echo)** | **619,520.0 req/s** | 13.18 ms | 12.05 ms | 31.30 ms | 0 |
| HTTP/2 `mTLS` (`praeco-client`) | **`GET /` (zero-copy)** | **774,650.0 req/s** | 10.55 ms | 9.58 ms | 26.98 ms | 0 |
| HTTP/2 `mTLS` (`praeco-client`) | **`POST /` (body echo)** | **457,871.0 req/s** | 17.83 ms | 16.66 ms | 42.73 ms | 0 |
| HTTP/3 `QUIC mTLS` (`praeco-client`) | **`GET /` (zero-copy)** | **502,652.0 req/s** | 2.03 ms | 2.01 ms | 3.54 ms | 0 |
| HTTP/3 `QUIC mTLS` (`praeco-client`) | **`POST /` (body echo)** | **487,524.0 req/s** | 2.10 ms | 2.06 ms | 3.74 ms | 0 |

*(Notes: Non-pipelined HTTP/1.1 saturates macOS loopback syscalls at ~180k req/s, whereas Linux loopback reaches **410k req/s** at **< 100 µs** average latency. Multiplexed HTTP/2 batches HPACK-compressed frames across `64 × 128 = 8,192` in-flight streams—matching Praeco's `max_concurrent_streams(128)` cap—pushing plaintext `h2c` to **1.12M req/s** on M4 Max (**932k req/s** on Linux) and full TLS 1.3 + `ClientCert` **mTLS** to **888k req/s** on M4 Max (**775k req/s** on Linux, with significantly tighter p99 tail latency of **27 ms**). For HTTP/3 QUIC mTLS across `16 × 64 = 1,024` streams, Darwin lacks kernel UDP GSO/GRO (~212k–227k req/s on macOS), while Linux 6.8 enables `quinn-udp` `UDP_SEGMENT`/`UDP_GRO` batching automatically—more than doubling throughput to **503k req/s** (`GET`) and **488k req/s** (`POST`) at **~2.0 ms** avg latency.)*

**Reproduce locally:**
```bash
# HTTP/1.1 (wrk) + HTTP/2 h2c (oha) + HTTP/2 mTLS & HTTP/3 QUIC mTLS (praeco-client)
H2_TOOL=oha DURATION=5s CONNECTIONS=64 H2_MAX_STREAMS=128 ./bench/echo/run_bench.sh --all

# Omit H2_TOOL to benchmark h2c, h2 mTLS, and h3 mTLS with the same rustls generator (praeco-client)
DURATION=5s CONNECTIONS=64 H2_MAX_STREAMS=128 ./bench/echo/run_bench.sh --all
```

**Effective `wrk`, `oha`, and `praeco-client` commands executed:**
```bash
# HTTP/1.1 GET / (zero-copy Echo response)
wrk -t 4 -c 64 -d 5s --latency http://127.0.0.1:18180/

# HTTP/1.1 POST / (JSON body echo)
wrk -t 4 -c 64 -d 5s --latency -s bench/echo/wrk_post.lua http://127.0.0.1:18180/

# HTTP/2 h2c GET / & POST / (64 connections × 128 multiplexed streams)
oha --http2 --no-tui -z 5s -c 64 -p 128 http://127.0.0.1:18180/
oha --http2 --no-tui -z 5s -c 64 -p 128 -m POST -H "Content-Type: application/json" \
  -d '{"ping":"praeco","mode":"echo"}' http://127.0.0.1:18180/

# HTTP/2 mTLS GET / & POST / (TLS 1.3 + ClientCert, 64 connections × 128 streams)
target/release/client -s mtls --ca "$CA" --cert "$CERT" --key "$KEY" \
  -u 127.0.0.1:18443 -v h2 -p / -m GET --connections 64 --streams 128 -d 5s
target/release/client -s mtls --ca "$CA" --cert "$CERT" --key "$KEY" \
  -u 127.0.0.1:18443 -v h2 -p / -m POST --connections 64 --streams 128 -d 5s \
  --body '{"ping":"praeco","mode":"echo"}' --content-type "application/json"

# HTTP/3 QUIC mTLS GET / & POST / (TLS 1.3 + ClientCert, 16 connections × 64 streams)
target/release/client -s mtls --ca "$CA" --cert "$CERT" --key "$KEY" \
  -u 127.0.0.1:18443 -v h3 -p / -m GET --connections 16 --streams 64 -d 5s
target/release/client -s mtls --ca "$CA" --cert "$CERT" --key "$KEY" \
  -u 127.0.0.1:18443 -v h3 -p / -m POST --connections 16 --streams 64 -d 5s \
  --body '{"ping":"praeco","mode":"echo"}' --content-type "application/json"
```

---

## 5. Newly Added *(Recent Highlights)*

* **`v0.10.0`**: Upgraded to standalone `praeco-common 0.8.0` (typed `thiserror` TLS/JWT/X.509/CRL APIs, zero-Tokio core, 128-bit UUID OID decoding, deduplicated PKI & Bearer helpers), global `log_stdout` toggle (default `true`; supports file-only, OTLP-only, and zero-overhead `NoSubscriber` silent mode in `praeco-rs` & `praeco-relay-server`), global & per-server `log_level`, `SecurityHeaders.preserve_upstream`, and HTTP/2+HTTP/3 upstream interoperability hardening.
* **`v0.9.0-rc.2`**: TLS & Post-Quantum Cryptography (PQC) handshake observability (`praeco::tls` tracing target + `/status` and Prometheus `/metrics` PQC/classical/resumed counters).
* **`v0.9.0-rc.1`**: Hybrid app hosting via `ServiceRegistry` (`service = "Web"` / `backend_type = "web"` with `WebRouter<S>`) and declarative local `Router` backends (`static_files`, `redirect`, `mock`). See [ReadmeWeb.md](ReadmeWeb.md) and [`examples/hybrid_web_portal`](examples/hybrid_web_portal).
* **`v0.8.3`**: Optional distributed Dragonfly/Redis L2 cache (`--features cache-l2-dragonfly`, see [Config.md](Config.md#optional-distributed-l2-cache-cachel2)), `421 Misdirected Request` SNI/authority protection, and mandatory `?aud` on IdP token issuance.
* **`v0.8.1`**: Process-wide W-TinyLFU L1 response cache (`CacheLayer`) with cancellation-safe `Singleflight`, lazy `gzip`/`br` precompression, and O(1) generation invalidation.
* **`v0.8.0`**: Standalone fail-closed `RbacLayer` (method & path OID RBAC across all services), `OptionalJwt`, and `WebRouter` auth extractors.

> **Full Release History & Details:** For earlier releases (`v0.6.x`–`v0.7.x`) and complete change details, see [`server/CHANGELOG.md`](server/CHANGELOG.md) (`praeco-rs`), [`common/CHANGELOG.md`](common/CHANGELOG.md) (`praeco-common`), [`relay-server/CHANGELOG.md`](relay-server/CHANGELOG.md) (`praeco-relay-server`), and [`client/CHANGELOG.md`](client/CHANGELOG.md) (`praeco-client`).

---

## 6. Open Points & Roadmap

To elevate `praeco-rs` even further, the following points remain on the roadmap:

### 6.1 Per-Client Audience Restriction via Claims Webhook (IdP)
Today any valid client certificate may request any audience listed in `[Server.IdpParams].allowed_audiences`. Planned solution: extend the Claims Webhook (`claims_webhook_url`) so that, besides `oids`, it returns the audiences the authenticated subject (`sub`) is allowed to obtain, e.g. request `{"sub": "...", "cert_oids": [...], "requested_aud": "admin-dashboard"}` → response `{"oids": ["1"], "allowed_audiences": ["admin-dashboard"]}`. The IdP would then intersect the result with the global `allowed_audiences` and reject non-permitted requests with `403 Forbidden` (fail-closed on webhook errors, consistent with `on_webhook_failure`). Alternative without a webhook: a static SAN/CN → audiences mapping in `IdpParams`.

### 6.2 Post-Quantum Cryptography (PQC) Roadmap
Hybrid post-quantum key exchange (**`X25519MLKEM768`**) is already active by default across `praeco-rs`, `praeco-client`, and `praeco-relay-server` via `rustls` (`aws-lc-rs`, `prefer-post-quantum`), protecting against *Harvest Now, Decrypt Later* while remaining interoperable with modern browsers, `curl`/OpenSSL, and gRPC clients. Negotiated TLS parameters are logged under the dedicated tracing target `praeco::tls` and aggregated per server in `ServerMetrics` / Admin `/status` & `/metrics`. Remaining roadmap items:
- **Internal Control-Plane `ML-DSA` Certificates (`praeco-rs` ↔ `praeco-relay-server`):** Because both endpoints on the internal mTLS tunnel (`relay_ca`, port `7001`) are fully controlled by `rustls` + `aws-lc-rs` (which already support PKCS#8 `ML-DSA-44`/`65`/`87` keys and `rustls-webpki` verification), this link is the planned first target for pure PQC X.509 certificates (`ML-DSA-65`/`87`), while public-facing server certificates remain classical (ECDSA/RSA) until public CA and browser support matures.
- **QUIC / HTTP/3 (`quinn`) Handshake Observability:** Expose the negotiated `kx_group` and `cipher_suite` in QUIC/HTTP/3 `praeco::tls` logs and `ServerMetrics` once upstream `quinn` adds them to its public `HandshakeData` struct (avoiding private `__`-prefixed crate features or custom `quinn::crypto::Session` forks).
- **Optional Declarative KX-Group Policy (`Config.toml`):** If compliance profiles (e.g. CNSA 2.0 / BSI) require enforcing additional groups (`SECP256R1MLKEM768`, `MLKEM768`, `MLKEM1024`) or strict PQC-only policies, add opt-in `tls_kx_groups` / `[Server.server_certs].kx_groups` configuration on top of `rustls`'s `CryptoProvider`.

---

## 7. Usage / Quick Start

### 7.1 Configuration

`praeco-rs` is entirely driven by its declarative configuration file. 
Here is a **minimal example** of a `Config.toml` that sets up a simple reverse proxy with logging and compression:

```toml
# Config.toml
enable_opentelemetry = false
pki_base_oid = "1.3.6.1.4.1.32473"

[[Server]]
name = "api_gateway"
ip = "0.0.0.0"
port = 1336
protocol = "http"
authentication = "None"
service = "Router"
enabled = true

[Server.ReverseRoutes."/api/"]
upstreams = ["http://127.0.0.1:8080"]
backend_type = "rest"

[Server.RouterParams]
protocol = "http"
authentication = "None"

[Server.Layers]
enabled = ["Logger", "Compression", "ConcurrencyLimit"]

[Server.Layers.ConcurrencyLimit]
max_concurrent_requests = 1000
```

> **Full Configuration Reference:**
> The proxy offers extensive settings for mTLS, RBAC OIDs, JSON-to-gRPC transcoding, and rate limiting. 
> **See [Config.md](Config.md) for a complete documentation of all available parameters.**

### 7.2 Installation & Running

#### Option 1: Install via Cargo (Recommended)
If you just want to run the proxy, Cargo can download the source directly from GitHub, compile it in release mode, and install the `praeco-rs` executable into your `$PATH`:

```bash
cargo install --git https://github.com/AlfredWeirich/praeco-rs.git --package praeco-rs
```

Then start the proxy by simply calling the executable (it looks for `Config.toml` in the current directory, or you can pass the path):

```bash
praeco-rs
# OR with a specific config:
praeco-rs /path/to/your/Config.toml
```

#### Option 2: Run from Source (Development)
If you cloned the repository and want to run it directly from the source code:

```bash
cargo run -p praeco-rs --release
# OR using the provided start script:
./start_praeco.sh
```

**TLS / PQC Handshake Logging (`praeco::tls`):**
All negotiated TLS and QUIC handshake logs (`tls_version`, `cipher_suite`, `kx_group`, `pqc`, `alpn`, `handshake`) across `praeco-rs`, `praeco-relay-server`, and `praeco-client` use the dedicated tracing target `praeco::tls` (automatically wired into `./start_praeco.sh` and `./start_relay.sh`). This lets you silence or isolate handshake logs independently via `RUST_LOG` — while lock-free Admin `/status` and Prometheus `/metrics` PQC handshake counters keep recording unconditionally:

```bash
# Silence TLS/QUIC handshake logs in high-load production while keeping normal info logs:
RUST_LOG="info,praeco::tls=warn" praeco-rs

# Show only TLS/QUIC handshake negotiation logs (e.g. to verify X25519MLKEM768 / pqc=true):
RUST_LOG="warn,praeco::tls=info" praeco-rs
```

By default, it will look for `Config.toml` in the current working directory. You can instantly reload configuration changes at runtime without dropping connections by sending a `SIGHUP` signal to the process (or shut down gracefully via `Ctrl-C` / `SIGTERM`). Reloads are crash-safe: unknown config keys are rejected fail-fast (`#[serde(deny_unknown_fields)]`), and the new configuration, middleware constraints, and TLS certificates are fully validated in an isolated dry-run before activating, keeping the existing configuration intact if errors are found.

To run the full self-contained workspace test suite (using ephemeral runtime `rcgen` certificates via `common::test_pki::TestPki`, requiring no local `server_certs/` or `client_certs/` files):

```bash
cargo test --workspace --locked
```

#### Option 3: Embed `praeco-rs` as a Library Crate
You can embed Praeco's gateway stack, Tower middlewares, or full dual-stack / tunnel listeners inside your own Rust application without pulling in CLI-only dependencies (`mimalloc`, `tracing-subscriber`, `tracing-appender`, `opentelemetry-otlp`, `opentelemetry_sdk`, `num_cpus`) by disabling the default `cli` feature:

```toml
[dependencies]
praeco-rs = { version = "0.10", default-features = false }
# Enable the embedded WebRouter & typed extractors (State, Query, Path, Json, TraceId, UserRoles, JwtClaims, ...):
# praeco-rs = { version = "0.10", default-features = false, features = ["web"] }
# Enable the otp-actor-supervised Dragonfly/Redis distributed L2 response cache:
# praeco-rs = { version = "0.10", default-features = false, features = ["cache-l2-dragonfly"] }
```

Key library entry points re-exported at the crate root:
- `praeco_rs::registry` (`ServiceRegistry`, `RegisteredService`, `ServiceRegistryError`) – register named in-process `WebRouter` (`.register_web()`) or custom Tower / Tonic services (`.register_service()`) referenced declaratively by `Config.toml`.
- `praeco_rs::runner` (`run_cli_with_registry` *(feature `cli`)*, `run_with_config_and_registry`, `run_with_config_registry_and_signals`, `run_servers`, `run_servers_with_registry`, `start_single_server`, `start_single_server_with_socket_signal`, `run_dual_stack`, `spawn_dual_stack`, `DualStackHandles`, `run_tunnel`, `run_tunnel_with_timeout`, `spawn_router_health_checks`, `spawn_router_health_checks_in`, `CONNECTION_DRAIN_TIMEOUT`) – full CLI/`SIGHUP` lifecycle orchestration, supervised TCP (HTTP/1.1, HTTP/2), UDP/QUIC (HTTP/3), active health-check loops, graceful connection draining, and outbound mTLS/Yamux tunnel orchestration.
- `praeco_rs::stack` (`build_service_stack`, `build_service_stack_with_registry`, `build_service_stack_with_base`, `build_service_stack_with_cache` / `build_service_stack_with_registry_and_cache` / `build_service_stack_with_base_and_cache` *(feature `cache-l2-dragonfly`)*, `wrap_tonic_routes`, `apply_layers`, `build_rustls_config`, `serve_http_connection`, `serve_tls_connection`, `run_tunnel_over_stream`, `run_tunnel_over_stream_with_drain_timeout`) – composable Tower pipelines, custom/Tonic service wrappers, multi-node L2 cache wiring, and stream-level runners.
- `praeco_rs::web` *(feature `web`)* – composable `WebRouter<S = ()>` (`.get()`, `.post()`, `*_with_waf()`, `*_with_roles()`, `*_with_waf_and_roles()`, `.with_state()`, `.allowed_pathes()`, `.rbac_rules()`), `0–6`-argument Axum-style typed extractors (`State<S>`, `FromRef<T>`, `Query<T>`, `Path<T>`, `PathParams`, `Json<T>`, `TraceId`, `UserRoles`, `ClientOids`, `ClientSan`, `JwtClaims`), and `IntoResponse` for building embedded HTTPS/HTTP3 APIs directly behind Praeco's security stack.
- `praeco_rs::middleware` & `praeco_rs::configuration` – standalone Tower layers (`IpFilterLayer`, `JwtAuthLayer`, `RbacLayer`, `TokenBucketRateLimiterLayer`, `RouterService`, …) and TOML config parsing/finalization.

> **Web & Hybrid Application Guide:** For a detailed step-by-step walkthrough on building custom routers with `State<S>` / `FromRef<T>` (isolated vs. shared state across multiple routers), `ServiceRegistry`, and declarative `Config.toml` integration, see **[ReadmeWeb.md](ReadmeWeb.md)**.

```rust,no_run
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    rustls::crypto::aws_lc_rs::default_provider().install_default().ok();
    // Use Config::init (instead of Config::load) to also populate the global config
    // singleton used by mTLS OID extraction and the Admin telemetry service.
    let config = praeco_rs::configuration::Config::init("Config.toml")?;
    let cancel = CancellationToken::new();
    praeco_rs::run_servers(config, cancel).await;
    Ok(())
}
```

#### Option 4: Programmatic Embedding Without `Config.toml` (Binary gRPC Aggregator Example)
For applications that configure `ServerConfig` purely in Rust (`..Default::default()`, no `Config.toml` on disk) and wrap a typed `tonic` gRPC service (e.g. binary Protobuf-to-Protobuf fan-out) with Praeco's middleware stack, see [`server/examples/embedded_grpc_aggregator.rs`](server/examples/embedded_grpc_aggregator.rs):

- **What it does:** Spawns two typed `tonic` gRPC backend services (`user.UserService/GetUser` and `order.OrderService/CountOrders`), implements a typed Protobuf-to-Protobuf `aggregator.DashboardService/GetDashboard` service that fans out concurrently via `tokio::join!` while forwarding Praeco's `x-trace-id`, bridges `tonic::service::Routes` via `praeco_rs::wrap_tonic_routes`, wraps it with `praeco_rs::build_service_stack_with_base` (`TraceId`, `IpFilter`, `MaxPayload`, `TraceLayer`/`ServerMetrics`, and `PathSanitizerLayer`), starts the gateway with `start_single_server`, executes a real binary gRPC request against it, and shuts down cleanly via `CancellationToken`.
- **How to run it (with `--no-default-features`):**

```bash
cargo run -p praeco-rs --example embedded_grpc_aggregator --no-default-features
```

```text
Aggregator received request with x-trace-id="00-..."
Aggregated gRPC Response -> user_name='Alice (42)', order_count=7, cache-control=no-store
```

#### Option 5: Programmatic Embedding Without `Config.toml` (HTTPS + HTTP/3 Web Server Crate)
For a standalone binary crate embedding `praeco-rs` (`default-features = false, features = ["web"]`) as a hardened HTTPS + HTTP/3 (QUIC) web server with composable endpoint handlers, see [`examples/https_web_server`](examples/https_web_server):

- **What it does:** Keeps `src/main.rs` focused purely on wiring domain endpoints (`/`, `/healthz`, `/whoami`, `/admin/stats`, `/users/{id}`, `/greet?user_name=alice[&age=17]`, `POST /api/echo`) using `praeco_rs::web::{WebRouter, Path, Query, Json, TraceId, UserRoles, ClientOids, ClientSan, JwtClaims}` and `IntoResponse`, while `src/bootstrap.rs` encapsulates programmatic `ServerConfig` defaults, TLS 1.3 certs, and graceful `Ctrl+C` shutdown.
- **Full Praeco security stack:** Every endpoint is automatically protected by Praeco's full hardened middleware pipeline (`TraceId`, `SecurityHeaders`, `AltSvc`, `IpFilter`, `RateLimiter:TokenBucket`, `ConcurrencyLimit`, `MaxPayload`, `Decompression`, `Rbac` from `router.rbac_rules()`, and `Inspection` WAF whose `AllowedPathes` rules are derived directly from `router.allowed_pathes()`) plus TCP/UDP dual-stack HTTP/1.1, HTTP/2, and HTTP/3 (QUIC) via `start_single_server`.

```rust,no_run
use praeco_rs::web::{Json, Path, Query, TraceId, WebRouter};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct GreetQuery { user_name: String, age: Option<u8> }

#[derive(Serialize)]
struct GreetPayload { user_name: String, age: Option<u8>, greeting: String }

async fn greet(Query(GreetQuery { user_name, age }): Query<GreetQuery>) -> Json<GreetPayload> {
    let greeting = match age {
        Some(years) => format!("Hallo {user_name} ({years} Jahre)!"),
        None => format!("Hallo {user_name}!"),
    };
    Json(GreetPayload { user_name, age, greeting })
}

async fn get_user(Path(id): Path<String>, TraceId(trace_id): TraceId) -> String {
    format!("user={id}, trace_id={trace_id:?}\n")
}

// Excerpt from an HTTPS web server for the 'greet' and 'users' endpoints 
// (the other endpoints from the example have been omitted)

// Single source of truth: registers handlers and derives WAF + RBAC rules
let router = WebRouter::new()
    .get_with_waf_and_roles(
        "/users/{id}",             // 1. Route pattern (captures `{id}` for Path<String>)
        "/users/*",                // 2. WAF bucket key under [AllowedPathes.GET]
        "^/users/[A-Za-z0-9_-]+$", // 3. Strict WAF regex matched against path (+ query)
        &["*"],                    // 4. Allowed RBAC roles (`"*"` = public, or e.g. `&["Admin"]`)
        get_user,                  // 5. Async handler function
    )?
    .get_with_waf_and_roles(
        "/greet",
        "/greet",
        r"^/greet\?user_name=[A-Za-z0-9_-]+(?:&age=[0-9]{1,3})?$", // Validates query string too
        &["*"],
        greet,
    )?;
    /* This is equivalent to the following config.toml entries:
    [Server.AllowedPathes.GET]
        "/users/*" = ["^/users/[A-Za-z0-9_-]+$"]
        "/greet"   = ['^/greet\?user_name=[A-Za-z0-9_-]+(?:&age=[0-9]{1,3})?$']

    [Server.rbac]
        "GET /users/*" = ["*"]
        "GET /greet"   = ["*"]
    */
    

// Wire the router into Praeco's ServerConfig, middleware stack, and dual-stack listener:
// 1. Feed derived WAF + RBAC rules into ServerConfig (replaces [Server.AllowedPathes] & [Server.rbac]):
//    cfg.allowed_pathes = Some(router.allowed_pathes());
//    cfg.rbac           = Some(router.rbac_rules());
// 2. Wrap the router (as Tower base service) in Praeco's hardened middleware pipeline:
//    use praeco_rs::web::WebRouterExt;
//    let stack = praeco_rs::build_service_stack_with_base(&cfg, router.into_srv_service())?;
// 3. Start HTTPS (HTTP/1.1 + HTTP/2) + HTTP/3 (QUIC) listener (see examples/https_web_server/src/bootstrap.rs):
//    praeco_rs::start_single_server(cfg, cancel_token, Arc::new(ArcSwap::from_pointee(stack))).await?;
```

- **How to run and test it from the workspace:**

```bash
cargo run -p https_web_server      # listens on https://127.0.0.1:8443 (override via PORT=...)
cargo test -p https_web_server
```

- **Query the running server via `curl` (use `-k` for the bundled self-signed cert) or open any `GET` URL directly in a browser:**

```bash
curl -ik https://127.0.0.1:8443/
curl -k  https://127.0.0.1:8443/healthz
curl -k  https://127.0.0.1:8443/users/42
curl -k  "https://127.0.0.1:8443/greet?user_name=alice&age=17"
curl -k  https://127.0.0.1:8443/whoami
curl -k  -X POST https://127.0.0.1:8443/api/echo \
  -H "Content-Type: application/json" \
  -d '{"hello":"praeco","count":3}'

# Security checks (both return 403 Forbidden):
curl -ik https://127.0.0.1:8443/admin/stats   # RBAC requires "Admin" role
curl -ik https://127.0.0.1:8443/unknown       # Inspection WAF rejects unlisted path

# Optional HTTP/3 (QUIC) request (requires HTTP/3-enabled curl):
curl -k --http3-only https://127.0.0.1:8443/
```

#### Option 6: Hybrid `Config.toml` + Embedded Rust Portal (`examples/hybrid_web_portal`)
For an executable workspace example combining declarative `Config.toml` routing (`static_files` SPA, `redirect`, `mock`, `admin`) with pure `async fn` handlers in an in-process Rust `WebRouter` using `State<OrderStore>` + `.with_state(...)` via `ServiceRegistry` + `run_cli_with_registry` (protected by `Inspection`, `Rbac`, `Compression`, and `Cache` with `POST` invalidation on a single listener), see [`examples/hybrid_web_portal`](examples/hybrid_web_portal) and **[ReadmeWeb.md](ReadmeWeb.md)**:

```bash
# Once, to generate local self-signed certs for the HTTPS/H3 listener in ../certs/relay/:
./create_self_signed.sh

cargo run -p hybrid_web_portal       # listens on http://127.0.0.1:8080 and https://127.0.0.1:8443 (H1/H2/H3)
cargo test -p hybrid_web_portal

# Exercise all 5 local routes behind one Config.toml pipeline:
curl -i  http://127.0.0.1:8080/                           # SPA index.html (static_files)
curl -i  http://127.0.0.1:8080/old                        # 301 Location: /orders (redirect)
curl -s  http://127.0.0.1:8080/stub                       # static JSON stub (mock)
curl -i  "http://127.0.0.1:8080/api/orders?tenant=acme&currency=EUR"  # WebRouter (MISS -> HIT via Cache)
curl -i  "http://127.0.0.1:8080/api/orders?currency=EUR&min_amount=100000&tenant=acme"
curl -s  http://127.0.0.1:8080/api/orders -H "Content-Type: application/json" \
  -d '{"tenant":"acme","item":"TLS Token","currency":"EUR","amount_cents":9900}'
curl -i  http://127.0.0.1:8080/_admin/status              # 403 Forbidden without "Admin" role

# Dual-Stack HTTPS (HTTP/2) & HTTP/3 (QUIC) on port 8443 (shares L1 cache namespace):
curl -i --http2 --cacert ../certs/relay/public_ca.pem \
  "https://127.0.0.1:8443/api/orders?tenant=acme"
cargo run -p praeco-client --bin client -- -s https -v h3 \
  --ca ../certs/relay/public_ca.pem -u 127.0.0.1:8443 -p "/api/orders?tenant=acme" -i 1
```

---

## 8. Documentation

| Document | Description |
| :--- | :--- |
| **[Config.md](Config.md)** | Complete configuration reference for `Config.toml` (servers, layers, L1/L2 cache, RBAC, WAF, gRPC, tunnels) and `RelayConfig.toml`. |
| **[Config.reference.toml](Config.reference.toml)** | Annotated reference `Config.toml` covering all available keys. |
| **[ReadmeWeb.md](ReadmeWeb.md)** | Step-by-step guide for hybrid app hosting (`ServiceRegistry`, `WebRouter<S>`, `State<S>` / `FromRef<T>`, local backends). |
| **[idp.md](idp.md)** | Built-in Identity Provider (mTLS-to-JWT, QR/DeviceAuth, JWKS, Claims Webhook, JTI revocation). |
| **[Logging.md](Logging.md)** | Logging & tracing guide (`log_stdout`, `log_dir`, `log_level`, `RUST_LOG`, `praeco::tls`, OTLP, `SIGHUP` behavior, and recipes). |
| **[opentelemetrie.md](opentelemetrie.md)** | Deep-dive into OpenTelemetry (OTLP), Jaeger tracing, and `traceparent` propagation. |
| **[certs.md](certs.md)** | PKI, mTLS trust zones, isolated Root CAs, and CRL architecture *(German)*. |
| **[relay-server/README.md](relay-server/README.md)** | Standalone Layer-4 SNI Relay Server (`yamux` + `PROXY v2`) setup and configuration. |
| **[server/CHANGELOG.md](server/CHANGELOG.md)** | Full release history for `praeco-rs` (see also [`common`](common/CHANGELOG.md), [`relay-server`](relay-server/CHANGELOG.md), [`client`](client/CHANGELOG.md)). |

---

## 9. Full Production `Config.toml` Example

<details>
<summary>Click to expand a complete multi-server production <code>Config.toml</code> example</summary>

```toml
###############################################################################
# GLOBAL SYSTEM SETTINGS
# These settings affect the overall performance and base identity of the gateway.
###############################################################################

# The number of worker threads for the Tokio async runtime.
# Default: number of logical CPU cores (num_cpus::get()).
# Manual override is useful for high-performance tuning on dedicated hardware.
tokio_threads = 50

# Enable or disable background OpenTelemetry Tracing (Jaeger)
# If false, TraceLayer is silently skipped and no background export tasks are started.
enable_opentelemetry = true
jaeger_endpoint = "http://localhost:4317"
otel_log_level = "info"
# otel_sample_ratio = 1.0  # Trace sampling ratio (0.0 to 1.0, default: 1.0)

# The Base Object Identifier (OID) used for security validation (global fallback;
# can also be overridden per [[Server]] block).
# This acts as the root for interpreting client certificate extensions and JWT claims.
# Private Enterprise Number (PEN)
pki_base_oid = "1.3.6.1.4.1.32473"

# Automatically include all server configurations from the conf.d directory
includes = ["conf.d/*.toml"]

# Directory path for persistent log files.
# If commented out or omitted, the application will only log to Standard Output (stdout).
log_dir = "logs"

# =============================================================================
# XYZ_APP CONFIGURATION
# This file contains all server instances required for the XYZ_APP backend.
# =============================================================================

[[Server]]
# =============================================================================
# Main API Gateway (Internal - mTLS Required)
# =============================================================================
    name = "server_name" 
    ip = "0.0.0.0"
    port = 1336
    enabled = true
    protocol = "https"
    authentication = "ClientCert"
    service = "Router"

    [Server.Layers]
    enabled = ["TraceId", "Logger", "IpFilter", "Decompression", "MaxPayload", "Inspection", "RateLimiter:TokenBucket", "ConcurrencyLimit"]

    [Server.Layers.IpFilter]
    allow_cidrs = []
    deny_cidrs = []
    trust_forwarded_headers = false

    [Server.Layers.Decompression]
    max_decompressed_bytes = 10485760  # 10 MB limit

    [Server.connection_limits]
    max_connections = 10000
    max_connections_per_ip = 100

    [Server.server_certs]
    ssl_certificate = "PATH_TO_CERT/fullchain12.pem"
    ssl_certificate_key = "PATH_TO_CERT/privkey12.pem"

    [[Server.client_certs]]
    ssl_client_ca = "PATH_TO_CERT/ca.pem"
    ssl_client_crl = "PATH_TO_CERT/ca.crl.pem"

    [Server.client_cert_forwarding]
    header_cert = "x-client-cert"
    header_san = "x-client-san"

    [Server.Layers.ConcurrencyLimit]
    max_concurrent_requests = 10000

    [Server.Layers.MaxPayload]
    max_bytes = 10485760 # 10 MB Limit

    [Server.AllowedPathes.POST]
    "/ENDPOINT.ABC_Service/GetConversations" = ["^/ENDPOINT\\.ABC_Service/GetConversations$"]
    "/ENDPOINT.ABC_Service/GetMessages" = ["^/ENDPOINT\\.ABC_Service/GetMessages$"]
    # ...
    "/ENDPOINT.ABC_Service/UpdateMemberRole" = ["^/ENDPOINT\\.ABC_Service/UpdateMemberRole$"]
    "/ENDPOINT.ABC_Service/GetOrders" = ["^/ENDPOINT\\.ABC_Service/GetOrders$"]
    "/ENDPOINT.ABC_Service/UpdateOrderStatus" = ["^/ENDPOINT\\.ABC_Service/UpdateOrderStatus$"]

    [Server.ReverseRoutes."/"]
    upstreams = ["https://127.0.0.1:50051"]
    active_health_check_interval = 60
    backend_type = "grpc_passthrough"
    cooldown_seconds = 10
    max_retries = 2
    failure_threshold = 3
    max_retry_buffer_bytes = 65536

    [Server.RouterParams]
    protocol = "https"
    authentication = "ClientCert"
    ssl_client_certificate = "PATH_TO_CERT/proxy-client.pem"
    ssl_client_key = "PATH_TO_CERT/proxy-client.key"
    ssl_root_certificate = "PATH_TO_CERT/ca.pem"

    [Server.Layers.TokenBucketRateLimiter]
    max_capacity = 1000     
    refill = 50           
    duration_micros = 10000 

[[Server]]
# =============================================================================
# Onboarding Server (Public - no mTLS)
# =============================================================================
    name = "onboarding"
    ip = "0.0.0.0"
    port = 1337
    protocol = "https"
    service = "Router"
    enabled = true
    authentication = "None"

    [Server.server_certs]
    ssl_certificate = "PATH_TO_CERT/fullchain12.pem"
    ssl_certificate_key = "PATH_TO_CERT/privkey12.pem"

    [Server.Layers]
    enabled = ["MaxPayload", "Logger", "Inspection", "RateLimiter:TokenBucket", "ConcurrencyLimit"]

    [Server.Layers.ConcurrencyLimit]
    max_concurrent_requests = 128

    [Server.Layers.MaxPayload]
    max_bytes = 2000000 # 2 MB Limit (CSR requests are small)

    [Server.Layers.TokenBucketRateLimiter]
    max_capacity = 15     
    refill = 5           
    duration_micros = 1000000 
    key_by = "ip"

    [Server.AllowedPathes.POST]
    "/ENDPOINT.ObSrv/RequestOnboarding" = ["^/ENDPOINT\\.ObSrv/RequestOnboarding$"]
    "/ENDPOINT.ObSrv/SubmitOnboarding" = ["^/ENDPOINT\\.ObSrv/SubmitOnboarding$"]

    [Server.ReverseRoutes."/"]
    upstreams = ["https://127.0.0.1:50052"]
    backend_type = "grpc_passthrough"

    [Server.RouterParams]
    protocol = "https"
    authentication = "None"
    ssl_root_certificate = "PATH_TO_CERT/ca.pem"

[[Server]]
# =============================================================================
# Management & Admin Server (Port 1338 /admin & gRPC-Web)
# =============================================================================
    name = "admin"
    ip = "0.0.0.0"
    port = 1338
    protocol = "https"
    authentication = "ClientCert"
    service = "Router"
    enabled = true
    
    [Server.oid_mapping]
        "1" = "Admin"
        "2" = "Seller"
    
    [Server.server_certs]
        ssl_certificate = "PATH_TO_CERT/fullchain12.pem"
        ssl_certificate_key = "PATH_TO_CERT/privkey12.pem"
    
    [[Server.client_certs]]
        ssl_client_ca = "PATH_TO_CERT/ca.pem"
        ssl_client_crl = "PATH_TO_CERT/ca.crl.pem"
    
    [Server.client_cert_forwarding]
        header_cert = "x-client-cert"
        header_san = "x-client-san"
    
    [Server.Layers]
        enabled = ["Logger", "SecurityHeaders", "Decompression", "MaxPayload", "Inspection", "Rbac", "RateLimiter:TokenBucket", "ConcurrencyLimit"]
    
    [Server.Layers.SecurityHeaders]
        content_security_policy = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'"
        strict_transport_security = "max-age=63072000; includeSubDomains; preload"
        x_content_type_options = "nosniff"
        x_frame_options = "DENY"
    
    [Server.Layers.Decompression]
        max_decompressed_bytes = 10485760
    
    [Server.Layers.ConcurrencyLimit]
        max_concurrent_requests = 10000
    
    [Server.Layers.MaxPayload]
        max_bytes = 10485760
    
    [Server.Layers.TokenBucketRateLimiter]
        max_capacity = 1000
        refill = 50
        duration_micros = 10000
    
    [Server.AllowedPathes.GET]
        "/admin" = ["^/admin$"]
        "/admin/" = ["^/admin/$"]
        "/admin/index.html" = ["^/admin/index\\.html$"]
        "/favicon.ico" = ["^/favicon\\.ico$"]
        "/apple-touch-icon.png" = ["^/apple-touch-icon\\.png$"]
        "/apple-touch-icon-precomposed.png" = ["^/apple-touch-icon-precomposed\\.png$"]
    
    [Server.AllowedPathes.POST]
        "/api/WhoAmI" = ["^/api/WhoAmI$"]
        "/api/GetUsers" = ["^/api/GetUsers$"]
        "/api/GetAdminDevices" = ["^/api/GetAdminDevices$"]
        "/api/AdminBlockDevice" = ["^/api/AdminBlockDevice$"]
        # ...
        "/api/AdminAddMember" = ["^/api/AdminAddMember$"]
        "/api/AdminUpdateProductCreator" = ["^/api/AdminUpdateProductCreator$"]
        "/api/AdminCreateChannel" = ["^/api/AdminCreateChannel$"]
    
    [Server.ReverseRoutes."/"]
        upstreams = ["https://127.0.0.1:50053"]
        backend_type = "grpc_passthrough"

    [Server.rbac]
        "/*"                      = ["Admin", "Seller"]
        "/api/*"                  = ["Admin"]
        "/api/WhoAmI"             = ["Admin", "Seller"]
        "/api/AdminGetProducts"   = ["Admin", "Seller"]
        "/api/AdminUpsertProduct" = ["Admin", "Seller"]
        "/api/AdminDeleteProduct" = ["Admin", "Seller"]
    
    [Server.RouterParams]
        protocol = "https"
        authentication = "ClientCert"
        ssl_client_certificate = "PATH_TO_CERT/proxy-client.pem"
        ssl_client_key = "PATH_TO_CERT/proxy-client.key"
        ssl_root_certificate = "PATH_TO_CERT/ca.pem"

[[Server]]
# =============================================================================
# Local Admin & Prometheus Telemetry Server (/healthz, /status, /metrics)
# Tip: Can also be mounted behind mTLS/RBAC on a Router via backend_type = "admin"
# =============================================================================
    name = "local_admin"
    ip = "127.0.0.1"
    port = 9090
    enabled = true
    protocol = "http"
    authentication = "None"
    service = "Admin"

    [Server.Layers]
    enabled = []
```

</details>

---

## 10. Workspace Crates

This repository is organized as a modular Cargo workspace containing `praeco-rs`, the SNI Relay Server, and reusable standalone library crates:

### Core Gateway & Runtime Binaries
* [`server/` (`praeco-rs`)](server/Cargo.toml) – Core Zero-Trust API Gateway, library crate (`runner` + `stack` + optional `web` router), and CLI binary with granular Cargo features (`default = ["cli", "grpc", "http3", "relay"]`, plus opt-in `web`, `cache-l2-dragonfly`, `cache-l2-chaos`).
* [`relay-server/` (`praeco-relay-server`)](relay-server/README.md) – Standalone Layer-4 SNI Relay Server for outbound zero-trust reverse tunnels (`yamux` + `PROXY v2`).

### Standalone Reusable Library Crates
* [`common/` (`praeco-common`)](common/Readme.md) – Zero-Trust networking, TLS/PQC, X.509/CRL, Ed25519 JWT, OS socket tuning (`socket`), HAProxy PROXY Protocol v2, and ephemeral `test-pki` toolkit with typed `thiserror` errors (zero `anyhow`).
* [`limits/` (`praeco-limits`)](limits/Readme.md) – Float-free `u64`-nanosecond GCRA & fixed-window rate limiters, RAII global/per-IP `ConnectionTracker`, 3-state lock-free `CircuitBreaker` + EMA latency, and body-aware Tower `ConcurrencyLimitLayer`.
* [`shield/` (`praeco-shield`)](shield/Readme.md) – Edge HTTP security primitives and Tower middleware: RFC 3986 path sanitizer, IPv4/IPv6 CIDR filter, streaming `MaxPayload`, gzip/brotli decompression bomb guard, precomputed `SecurityHeadersLayer`, and W3C `traceparent` helpers.
* [`grpc-json/` (`praeco-grpc-json`)](grpc-json/Readme.md) – Dynamic JSON↔Protobuf gRPC framing codec, gRPC-to-HTTP status mapping, and dual-version `v1`/`v1alpha` Server Reflection schema cache (`ReflectionSchemaCache`).
* [`cache/` (`praeco-cache`)](cache/Readme.md) – Zero-HTTP async caching primitives: cancellation-safe `Singleflight` request coalescing and O(1) lock-free `GenerationFences` with bounded-memory namespace invalidation.
* [`web/` (`praeco-web`)](web/Readme.md) – Lightweight, zero-proxy-runtime HTTP handler SDK (`WebRouter<S>`, `State<S>`, `FromRef`, `Path`, `Query`, `Json`, mTLS/JWT/RBAC extractors, `AllowedPathes`, `BoxCloneSyncService`) usable directly inside `praeco_rs::ServiceRegistry`.
* [`cli-runtime/` (`praeco-cli-runtime`)](cli-runtime/Readme.md) – Shared CLI observability and lifecycle bootstrap (`FileFormatFields`, daily rolling file logs, OTLP gRPC export, silent `NoSubscriber` mode, and `SIGINT`/`SIGTERM` shutdown).

### Tools & Examples
* [`client/` (`praeco-client`)](client/Readme.md) – High-performance HTTP/2, HTTP/3 (QUIC), and gRPC load/test client with mTLS support.
* [`jwt_creator/`](jwt_creator/Readme.md) – CLI utility for generating Ed25519 keys and signing test JWTs.
* [`cert_decoder/`](cert_decoder/Readme.md) – Helper tool to inspect X.509 certificates and custom PKI OIDs.
* [`grpc_reflection/`](grpc_reflection/Readme.md) – Example gRPC backend with Server Reflection for testing JSON-to-gRPC transcoding.
* [`examples/https_web_server/`](examples/https_web_server/README.md) – Standalone embedded HTTPS + HTTP/3 web server example using `praeco-rs` with `default-features = false, features = ["web"]`, `RbacLayer` (mTLS / `OptionalJwt`), and no `Config.toml`.
* [`examples/hybrid_web_portal/`](examples/hybrid_web_portal/src/main.rs) – Hybrid `Config.toml` + in-process `WebRouter` portal example (`default-features = false, features = ["cli", "web"]`) combining `static_files`, `redirect`, `mock`, `web` (`State<OrderStore>`), and `/_admin` (see also [ReadmeWeb.md](ReadmeWeb.md)).
* [`server/examples/aggregate_fanout/`](server/examples/aggregate_fanout/README.md) – Standalone `backend_type = "aggregate"` fan-out gateway example combining gRPC-transcoding (via Reflection) and REST sub-targets.