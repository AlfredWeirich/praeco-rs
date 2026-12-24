# praeco-shield

**`praeco-shield`** is a standalone, fail-closed Rust library providing **edge HTTP security primitives and Tower middleware**: RFC 3986 path canonicalization & traversal protection, dual-stack IPv4/IPv6 CIDR access control (`deny`-before-`allow`), two-stage HTTP & gRPC streaming payload limits, Gzip/Brotli zip-bomb decompression guards, pre-parsed security headers, and W3C `traceparent` propagation.

Originally extracted from [praeco-rs](https://github.com/AlfredWeirich/praeco-rs), `praeco-shield` packages the fail-closed HTTP boundary layers that fill the gap where general-purpose crates like `tower-http` stop.

### Who Should Use This — and What For?

- **`axum`, `hyper`, `tower`, and `tonic` web & API servers:** Drop in battle-tested edge hardening (`PathSanitizerLayer`, `IpFilterLayer`, `MaxPayloadLayer`, `BoundedDecompressionLayer`, `SecurityHeadersLayer`, `TraceIdLayer`) to stop path traversal (`400`), unauthorized CIDRs (`403`), oversized HTTP/gRPC uploads (`413`), and Gzip/Brotli zip bombs before requests reach your handlers.
- **Reverse proxies, ingress controllers & custom API gateways:** Canonicalize URIs once at the edge so routing, WAF, RBAC, and upstream backends all observe identical paths, enforce dual-stack IPv4/IPv6 CIDR policies with spoofing-safe `X-Forwarded-For` hop resolution, and hook every rejection into your own metrics via `ShieldObserver`.
- **Synchronous / non-Tokio Rust services & tooling:** Use `default-features = false` to get pure RFC 3986 path validation (`Cow::Borrowed` on clean paths), `O(1)` bitwise CIDR matching (`IpCidr` / `IpAccessPolicy`), and W3C `traceparent` validation with **zero Tokio and zero Tower dependencies**.

### Core Capabilities

- **RFC 3986 Path Canonicalization & Traversal Shield (`path`):** Single-pass, zero-allocation validation (`Cow::Borrowed` on clean paths) rejecting raw/encoded null bytes (`\0`, `%00`), encoded slashes (`%2f`), backslashes (`\`, `%5c`), semicolon matrix parameters (`;`, `%3b`), double encoding (`%252e`, `%252f`), malformed `%` escapes, and `..` traversal segments — plus Tower `PathSanitizerLayer` writing canonical paths back into request URIs so routing, RBAC, and upstreams observe identical paths.
- **Dual-Stack IPv4/IPv6 CIDR Filtering (`cidr`):** `O(1)` bitwise `IpCidr` matching with automatic IPv4-mapped IPv6 (`::ffff:a.b.c.d`) unwrapping, strict `deny`-before-`allow` `IpAccessPolicy` (fail-closed when an allowlist is active without a client IP), spoofing-resistant right-to-left `X-Forwarded-For` / `X-Real-IP` extraction, and Tower `IpFilterLayer`.
- **Two-Stage HTTP & gRPC Streaming Payload Limits (`payload`, `tower` feature):** Strict fail-closed `Content-Length` header fast-reject combined with streaming `LimitedBody` enforcing single-body HTTP caps or per-message + cumulative gRPC stream caps under configurable `GrpcStreamPolicy` (`Disabled`, `AllowPrefixes`, `AllowAnyGrpcContentType`).
- **Zip-Bomb Request Decompression Guard (`decompression`, `decompression` feature):** Streaming `LimitedReader` (`AsyncRead`) and `BoundedDecompressionLayer` for Gzip and Brotli with hard decompressed output caps and automatic native gRPC passthrough.
- **Pre-Parsed Security Headers & W3C Trace Context (`headers`):** Zero-hot-path-allocation `SecurityHeadersLayer` (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, optional `preserve_upstream`), W3C `traceparent` validation/synthesis, and `TraceIdLayer`.

### Design Principles

- **Fail-closed everywhere:** Malformed `Content-Length`, missing client IPs under active allowlists, double-encoded paths, and invalid gRPC compression flags all reject cleanly.
- **Zero-allocation hot paths:** `Cow::Borrowed` clean paths, `O(1)` `u32`/`u128` CIDR bitmasks, `Arc`-shared pre-parsed `HeaderValue`s, and unboxed `#[pin_project]` futures + `ShieldRespBody`.
- **Typed `thiserror` domain errors & granular features:** Zero `anyhow`, `#[non_exhaustive]` error enums, and **MSRV: Rust 1.88+** (Edition 2024).

---

## Feature Flags

`default = ["tower", "decompression"]`

| Feature | Implies | Dependencies Added | Modules & Key Items |
|---|---|---|---|
| *(none — `default-features = false`)* | — | `http`, `praeco-common` *(core)*, `thiserror` *(zero async / zero Tokio)* | `path` (`sanitize_and_normalize_path*`, `sanitize_and_normalize_uri`, `PathSanitizeError`), `cidr` (`IpCidr`, `IpAccessPolicy`, `IpFilterRejection`, `extract_client_ip*`, `extract_forwarded_ip_from_headers`), `headers` (`SecurityHeadersConfig`, `is_valid_w3c_traceparent`, `extract_valid_traceparent`, `is_grpc_content_type`), `observer` (`ShieldObserver`, `PayloadRejectStage`, `NoopObserver`) |
| **`serde`** | — | `serde` | Derives `Serialize`/`Deserialize` (`deny_unknown_fields`) on `SecurityHeadersConfig` |
| **`tower`** *(default)* | — | `bytes`, `http-body`, `http-body-util`, `pin-project`, `tower`, `tracing`, `uuid` | `ShieldRespBody`, `PathSanitizerLayer`, `IpFilterLayer`, `MaxPayloadLayer`, `LimitedBody`, `GrpcStreamPolicy`, `SecurityHeadersLayer`, `TraceIdLayer`, `generate_w3c_traceparent` |
| **`decompression`** *(default)* | `tower` | `async-compression`, `futures-util`, `tokio` (`io-util`), `tokio-util` (`io`) | `LimitedReader`, `BoundedDecompressionLayer`, `DecompressedReqBody`, `DecompressionLimitExceeded`, `accepts_coding`, `append_vary_accept_encoding` |

### Installation Examples

```toml
# 1. Full default stack (all Tower security layers + zip-bomb decompression guard)
[dependencies]
praeco-shield = "0.1"

# 2. Pure synchronous core (path canonicalization, CIDR policies, W3C traceparent; zero Tokio/Tower)
[dependencies]
praeco-shield = { version = "0.1", default-features = false }

# 3. Tower security layers without Gzip/Brotli decompression dependencies
[dependencies]
praeco-shield = { version = "0.1", default-features = false, features = ["tower"] }

# 4. Full stack with serde support for SecurityHeadersConfig
[dependencies]
praeco-shield = { version = "0.1", features = ["serde"] }
```

---

## Quickstart & Examples

### 1. Pure Synchronous Path Canonicalization & Dual-Stack CIDR Policy

```rust
use praeco_shield::{IpAccessPolicy, sanitize_and_normalize_path_cow};
use std::net::IpAddr;

let clean = sanitize_and_normalize_path_cow("//api/./v1/%41%42/")?;
assert_eq!(clean, "/api/v1/AB/");
assert!(sanitize_and_normalize_path_cow("/public/%2e%2e/admin").is_err());

let policy = IpAccessPolicy::from_cidr_strings(&["10.0.0.0/8"], &["10.99.0.0/16"])?;
assert!(policy.evaluate(Some("::ffff:10.1.2.3".parse::<IpAddr>()?)).is_ok());
assert!(policy.evaluate(Some("::ffff:10.99.5.1".parse::<IpAddr>()?)).is_err());
```

### 2. Composing Tower Edge Security Layers (`feature = "tower"`)

```rust
use praeco_shield::{
    IpFilterLayer, MaxPayloadLayer, PathSanitizerLayer, SecurityHeadersConfig,
    SecurityHeadersLayer, TraceIdLayer,
};
use tower::ServiceBuilder;

let stack = ServiceBuilder::new()
    .layer(TraceIdLayer::new())
    .layer(SecurityHeadersLayer::new(SecurityHeadersConfig::default()))
    .layer(IpFilterLayer::from_cidr_strings(&["10.0.0.0/8"], &["10.99.0.0/16"])?)
    .layer(PathSanitizerLayer::new())
    .layer(MaxPayloadLayer::new(1024 * 1024));
```

### 3. Streaming Zip-Bomb Decompression Guard (`feature = "decompression"`)

```rust
use praeco_shield::BoundedDecompressionLayer;

// Decompresses gzip/br request bodies while aborting immediately if output exceeds 1 MiB.
// Native gRPC (`application/grpc*`) requests bypass HTTP decompression automatically.
let decomp_layer = BoundedDecompressionLayer::new(1024 * 1024).with_label("api-edge");
```

### Standalone Runnable Examples

Every example below is provided as a standalone runnable file under [`shield/examples/`](https://github.com/AlfredWeirich/praeco-rs/tree/main/shield/examples) (`cargo run -p praeco-shield --all-features --example <name>`):

1. **Zero-Async Path Canonicalization & Dual-Stack CIDR Policy** — [`examples/path_and_cidr_core.rs`](https://github.com/AlfredWeirich/praeco-rs/blob/main/shield/examples/path_and_cidr_core.rs)
2. **Full Tower Edge Security Stack with `ShieldObserver`** — [`examples/tower_security_stack.rs`](https://github.com/AlfredWeirich/praeco-rs/blob/main/shield/examples/tower_security_stack.rs)
3. **Gzip/Brotli Zip-Bomb Protection (`BoundedDecompressionLayer`)** — [`examples/decompression_bomb_guard.rs`](https://github.com/AlfredWeirich/praeco-rs/blob/main/shield/examples/decompression_bomb_guard.rs)

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
