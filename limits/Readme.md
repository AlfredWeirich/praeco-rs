# praeco-limits

**`praeco-limits`** is a standalone, fail-closed Rust library for **float-free `u64`-nanosecond GCRA & fixed-window rate limiting, RAII global/per-IP connection tracking, lock-free 3-state circuit breaking with EMA latency, and body-aware Tower concurrency limiting**.

Originally extracted from [praeco-rs](https://github.com/AlfredWeirich/praeco-rs) and `praeco-relay-server`, `praeco-limits` unifies the production DoS-protection and upstream-resilience primitives needed by Rust network services.

### Who Should Use This — and What For?

- **Reverse proxies, API gateways & Layer-4/Layer-7 relays:** Enforce global and per-IP (IPv6 `/64`-canonicalized) connection caps with PROXY-Protocol v2 late binding (`ConnectionGuard::bind_ip`) and flood-resistant GCRA rate limits (`SharedOverflowBucket` or `FailClosed`) — with `default-features = false` pulling **zero Tokio, zero Hyper, and zero Tower**.
- **`hyper`, `tower`, `axum`, and `tonic` backend services:** Shed excess load fail-fast (`503 Service Unavailable` + `Retry-After: 1`) while holding semaphore permits until response bodies finish streaming (`PermitBody`), so slow or streaming clients cannot bypass concurrency quotas.
- **Load balancers & RPC/HTTP client pools:** Protect upstream backends with a lock-free 3-state circuit breaker (`Closed → Open → HalfOpen` with single-probe anti-thundering-herd and RAII abort recovery), atomic microsecond EMA latency tracking, and HTTP `502`/`503`/`504` + gRPC `UNAVAILABLE` (`14`) outlier classification.

### Core Capabilities

- **Float-Free `u64`-Nanosecond GCRA & Fixed-Window Rate Limiters (`rate_limit`):** Exact integer GCRA (Generic Cell Rate Algorithm) and fixed-window stores with zero floating-point drift (`NaN`/`inf`-free), zero-allocation hot-path lookups (`RateLimitKeyRef`), burst-only (`rate = 0`) support, IPv6 `/64` canonicalization, and configurable `SaturationPolicy` (`FailClosed` or `SharedOverflowBucket`) to defeat IPv6 flood/cache-thrashing attacks without evicting active clients.
- **RAII Global & Per-IP Connection Tracker (`conn_tracker`):** Atomic global and per-canonical-IP connection caps with zero-downtime `update_limits`, late peer IP binding (`ConnectionGuard::bind_ip` for HAProxy PROXY-Protocol v2), zero-leak `max_per_ip == 0` enforcement, configurable `UnspecifiedIpPolicy`, and optional `ConnectionMetrics` hooks.
- **Lock-Free 3-State Circuit Breaker & Atomic EMA (`circuit_breaker`):** `Closed → Open → HalfOpen` single-probe state machine with monotonic epoch guards, RAII `CircuitProbeGuard` preventing wedged probes on aborted requests, microsecond-precision `EmaLatency`, and optional HTTP `502`/`503`/`504` + gRPC `UNAVAILABLE` (`14`) outlier classification (`http-outlier`).
- **Body-Aware Tower Concurrency Limiter (`concurrency`, `tower` feature):** Fail-fast load shedding (`503 Service Unavailable` + `Retry-After: 1`) or bounded wait queues where `PermitBody` holds the semaphore permit until the response body stream finishes or drops.

### Design Principles

- **Zero floats in rate limiting:** Pure `u64` nanosecond arithmetic (`GcraConfig`, `KeyedGcraStore`, `KeyedFixedWindowStore`).
- **Fail-closed & bounded memory:** Hard `max_entries` caps, throttled sweeps, zero-count entry cleanup, and `#[non_exhaustive]` `thiserror` domain errors (zero `anyhow`).
- **Pay only for what you use:** `default-features = false` pulls **zero Tokio, zero Hyper, and zero Tower** (MSRV: **Rust 1.88+**, Edition 2024).

---

## Feature Flags

`default = ["http-outlier", "tower"]`

| Feature | Implies | Dependencies Added | Modules & Key Items |
|---|---|---|---|
| *(none — `default-features = false`)* | — | `dashmap`, `praeco-common` *(core)*, `thiserror` *(zero async / zero Tokio)* | `conn_tracker` (`ConnectionTracker`, `ConnectionGuard`, `AcquireError`, `UnspecifiedIpPolicy`, `ConnectionMetrics`), `rate_limit` (`GcraConfig`, `KeyedGcraStore`, `KeyedFixedWindowStore`, `SaturationPolicy`, `RateLimitKey*`), `circuit_breaker` (`CircuitBreaker`, `CircuitProbeGuard`, `CircuitState`, `EmaLatency`) |
| **`http-outlier`** *(default)* | — | `http` | `circuit_breaker`: `is_outlier_status`, `is_grpc_outlier_response` |
| **`tower`** *(default)* | `http-outlier` | `bytes`, `http-body`, `http-body-util`, `pin-project`, `tokio` (`sync`, `time`), `tower`, `tracing` | `concurrency`: `ConcurrencyLimitLayer`, `ConcurrencyLimitService`, `PermitBody`, `ConcurrencyRespBody`, `ConcurrencyMetrics` |

### Installation Examples

```toml
# 1. Full default stack (core + HTTP/gRPC outlier detection + Tower concurrency limiter)
[dependencies]
praeco-limits = "0.2"

# 2. Pure synchronous core for L4 proxies / relays / custom servers (zero Tokio / zero Tower!)
[dependencies]
praeco-limits = { version = "0.2", default-features = false }

# 3. Core + HTTP/gRPC outlier classification without Tower
[dependencies]
praeco-limits = { version = "0.2", default-features = false, features = ["http-outlier"] }
```

---

## Quickstart & Examples

### 1. Float-Free `u64` GCRA Rate Limiting & Saturation Policies

```rust
use praeco_limits::{GcraConfig, KeyedGcraStore, RateLimitKeyRef, SaturationPolicy};
use std::net::IpAddr;
use std::time::Duration;

// L7 fail-closed keyed store (users, client cert SANs, IPs, global)
let store = KeyedGcraStore::new(10_000, Duration::from_secs(300));
let cfg = GcraConfig::from_rate_per_sec(10, 5); // 10 req/s, burst 5
assert!(store.try_consume_ref(RateLimitKeyRef::User("alice"), cfg).is_ok());

// L4 flood-resistant store with O(1) shared overflow bucket on saturation
let l4 = KeyedGcraStore::with_saturation_policy(
    100_000,
    Duration::from_secs(120),
    SaturationPolicy::SharedOverflowBucket,
);
let ip: IpAddr = "198.51.100.1".parse().unwrap();
assert!(l4.try_consume_ip(ip, GcraConfig::from_rate_milli_per_sec(500, 2)).is_ok());
```

### 2. RAII Connection Tracker with IPv6 `/64` Canonicalization & PROXY v2 Late Binding

```rust
use praeco_limits::ConnectionTracker;
use std::net::IpAddr;

let tracker = ConnectionTracker::new(1_000, 16);
let mut guard = tracker.acquire(None)?; // e.g., before reading PROXY v2 header
let peer_ip: IpAddr = "2001:db8:abcd:ef12::42".parse().unwrap();
guard.bind_ip(peer_ip)?; // canonicalized to 2001:db8:abcd:ef12::/64
// Dropping `guard` automatically decrements global + per-IP counts and cleans up empty entries.
```

### 3. Lock-Free 3-State Circuit Breaker, `CircuitProbeGuard` & Outlier Detection

```rust
use praeco_limits::{CircuitBreaker, CircuitProbeGuard, CircuitState, is_outlier_status};
use http::StatusCode;

let cb = CircuitBreaker::new();
if is_outlier_status(StatusCode::SERVICE_UNAVAILABLE) {
    cb.record_failure(3);
}
// When cooldown elapses, claim the single HalfOpen recovery probe safely:
let mut probe = CircuitProbeGuard::new(&cb, 30);
// If dropped early (e.g. client disconnect), reverts HalfOpen -> Open automatically!
cb.record_success_with_epoch(probe.epoch());
probe.complete();
assert_eq!(cb.state(), CircuitState::Closed);
```

### 4. Body-Aware Tower Concurrency Limiter (`feature = "tower"`)

```rust
use praeco_limits::concurrency::ConcurrencyLimitLayer;
use std::time::Duration;

let layer = ConcurrencyLimitLayer::new(128)
    .with_label("api-edge")
    .with_load_shed(false)
    .with_queue_limit(Some(512))
    .with_queue_timeout(Some(Duration::from_secs(2)));
// Permits remain held by `PermitBody` until the response body stream finishes, errors, or drops.
```

### Standalone Runnable Examples

Every example below is provided as a standalone runnable file under [`limits/examples/`](https://github.com/AlfredWeirich/praeco-rs/tree/main/limits/examples) (`cargo run -p praeco-limits --all-features --example <name>`):

1. **Float-Free `u64` GCRA & Saturation Policies** — [`examples/gcra_rate_limiting.rs`](https://github.com/AlfredWeirich/praeco-rs/blob/main/limits/examples/gcra_rate_limiting.rs)
2. **RAII Global/Per-IP Connection Tracker & PROXY v2 Late Binding** — [`examples/connection_tracker.rs`](https://github.com/AlfredWeirich/praeco-rs/blob/main/limits/examples/connection_tracker.rs)
3. **Lock-Free 3-State Circuit Breaker, `CircuitProbeGuard` & gRPC Outlier Detection** — [`examples/circuit_breaker.rs`](https://github.com/AlfredWeirich/praeco-rs/blob/main/limits/examples/circuit_breaker.rs)
4. **Body-Aware Tower Concurrency Limiter & Load Shedding** — [`examples/tower_concurrency.rs`](https://github.com/AlfredWeirich/praeco-rs/blob/main/limits/examples/tower_concurrency.rs)

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
