# praeco-grpc-json

**`praeco-grpc-json`** is a standalone Rust library for **dynamic REST/JSON-to-gRPC transcoding** and **dual-version (`v1` + `v1alpha`) gRPC Server Reflection** — translate HTTP/JSON payloads to binary gRPC frames and back without compiling `.proto` stubs at build time.

Originally extracted from [praeco-rs](https://github.com/AlfredWeirich/praeco-rs) and `praeco-reflection`, `praeco-grpc-json` provides the core Envoy-style dynamic transcoding and reflection schema caching engine for Rust proxies, gateways, and developer tooling.

### Who Should Use This — and What For?

- **API gateways, reverse proxies & BFFs (`hyper`, `tower`, `axum`):** Expose internal gRPC microservices to web browsers and REST clients using standard JSON payloads without recompiling or redeploying the gateway whenever backend `.proto` files evolve.
- **gRPC CLI tools, test harnesses & inspection proxies:** Dynamically discover service schemas from any gRPC server speaking either `grpc.reflection.v1` or legacy `grpc.reflection.v1alpha` (with TLS/mTLS support from files or in-memory PEMs) and invoke RPCs from JSON.
- **Synchronous / embedded transcoding pipelines:** Use `default-features = false` for zero-Tokio, zero-Tonic JSON ↔ Protobuf gRPC LPM framing and canonical gRPC-to-HTTP status mapping against any preloaded `prost_reflect::DescriptorPool`.

### Core Capabilities

- **Zero-Codegen JSON ↔ Protobuf Framing (`codec`):** Parse `/<Service>/<Method>` paths (`parse_grpc_path`), resolve `MethodDescriptor`s (`resolve_method`), encode JSON directly into 5-byte length-prefixed gRPC frames (`encode_json_to_grpc_frame*`), validate incoming binary gRPC frames fail-closed (`extract_grpc_frame`), and decode Protobuf responses back to JSON (`decode_grpc_frame_to_json*`).
- **Canonical gRPC ↔ HTTP Status Mapping (`status`):** Map canonical gRPC status codes (`0..=16`) to standard HTTP `StatusCode`s (`map_grpc_status_to_http`) and decode percent-encoded `grpc-status` / `grpc-message` HTTP/2 headers and trailers (`extract_grpc_status`).
- **Dual-Version `v1` → `v1alpha` Server Reflection (`reflection` feature):** Probes `grpc.reflection.v1.ServerReflection` first and falls back automatically to `grpc.reflection.v1alpha.ServerReflection` on `UNIMPLEMENTED` over a single reused bidirectional stream with DoS bounds (`max_services`, `max_descriptor_files`) and fail-closed TLS/mTLS PEM loading (`PemInput::Path` & `PemInput::Bytes`).
- **Stale-While-Revalidate Schema Cache (`ReflectionSchemaCache`):** Lock-free read fast path within TTL, single-flight refresh locking, and automatic fallback to the last known good `DescriptorPool` during transient upstream reflection outages.

### Design Principles

- **Fail-closed framing & TLS:** Truncated frames, `u32` overflow lengths, unexpected compression flags, missing/empty CA or mTLS PEMs, and excessive descriptor counts return typed `thiserror` errors (`TranscodeError`, `ReflectionError`, both `#[non_exhaustive]`, zero `anyhow`).
- **Pay only for what you use:** `default-features = false` pulls **zero Tokio and zero Tonic** (MSRV: **Rust 1.88+**, Edition 2024).

---

## Feature Flags

`default = ["reflection"]`

| Feature | Implies | Dependencies Added | Modules & Key Items |
|---|---|---|---|
| *(none — `default-features = false`)* | — | `bytes`, `http`, `prost`, `prost-reflect` (`serde`), `serde`, `serde_json`, `thiserror`, `urlencoding` *(zero Tokio / zero Tonic)* | `codec` (`parse_grpc_path`, `resolve_method`, `encode_json_to_grpc_frame*`, `extract_grpc_frame`, `decode_grpc_frame_to_json*`, `TranscodeError`), `status` (`map_grpc_status_to_http`, `extract_grpc_status`) |
| **`reflection`** *(default)* | — | `tokio` (`fs`, `sync`, `time`), `tokio-stream`, `tonic`, `tonic-reflection`, `tracing` | `reflection` (`ReflectionClientConfig`, `ReflectionVersionPolicy`, `PemInput`, `fetch_descriptor_pool`, `ReflectionSchemaCache`, `CachedDescriptorPool`, `ReflectionError`) |

### Installation Examples

```toml
# 1. Full default stack (codec + status mapping + dual v1/v1alpha reflection & TTL cache)
[dependencies]
praeco-grpc-json = "0.1"

# 2. Pure synchronous JSON <-> Protobuf gRPC codec only (zero Tokio / zero Tonic)
[dependencies]
praeco-grpc-json = { version = "0.1", default-features = false }
```

---

## Quickstart & Examples

### 1. Zero-Codegen JSON ↔ Protobuf gRPC Framing (`default-features = false`)

```rust
use praeco_grpc_json::{
    decode_grpc_frame_to_json_by_name, encode_json_to_grpc_frame_by_name,
    map_grpc_status_to_http, parse_grpc_path,
};

let (service, method) = parse_grpc_path("/demo.EchoService/Say")?;
let grpc_frame = encode_json_to_grpc_frame_by_name(
    &pool,
    service,
    method,
    br#"{"text":"hello"}"#,
)?;
// Send `grpc_frame` over HTTP/2 (`content-type: application/grpc`, `te: trailers`) ...
let json_response = decode_grpc_frame_to_json_by_name(&pool, service, method, &grpc_frame)?;
assert_eq!(map_grpc_status_to_http(14), http::StatusCode::SERVICE_UNAVAILABLE);
```

### 2. Dual `v1` → `v1alpha` Reflection with TTL & Stale-While-Revalidate (`reflection` feature)

```rust
use praeco_grpc_json::{PemInput, ReflectionClientConfig, ReflectionSchemaCache};
use std::time::Duration;

let cache = ReflectionSchemaCache::new(Duration::from_secs(600));
let cfg = ReflectionClientConfig {
    root_ca: Some(PemInput::from_path("/etc/certs/ca.pem")),
    ..Default::default()
};
let uri: http::Uri = "https://grpc-backend.internal:50051".parse()?;
let pool = cache.get_or_refresh(&uri, &cfg).await?;
```

### Standalone Runnable Examples

Every example below is provided as a standalone runnable file under [`grpc-json/examples/`](https://github.com/AlfredWeirich/praeco-rs/tree/main/grpc-json/examples) (`cargo run -p praeco-grpc-json --all-features --example <name>`):

1. **Zero-Codegen JSON ↔ Protobuf gRPC Codec & Status Mapping** — [`examples/json_protobuf_codec.rs`](https://github.com/AlfredWeirich/praeco-rs/blob/main/grpc-json/examples/json_protobuf_codec.rs)
2. **Stale-While-Revalidate `ReflectionSchemaCache` & Fail-Closed TLS Config** — [`examples/reflection_schema_cache.rs`](https://github.com/AlfredWeirich/praeco-rs/blob/main/grpc-json/examples/reflection_schema_cache.rs)

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
