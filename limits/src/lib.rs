#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! # `praeco-limits` — Fail-Closed Rate Limiting, Connection Tracking, Circuit Breaker & Load Shedding
//!
//! Standalone DoS-protection and resilience primitives extracted from `praeco-rs` and
//! `praeco-relay-server` for reverse proxies, API gateways, L4/L7 relays, and microservices.
//!
//! ## Core Capabilities
//!
//! - **Float-Free `u64`-Nanosecond GCRA & Fixed-Window Rate Limiters (`rate_limit`):**
//!   Exact integer GCRA (Generic Cell Rate Algorithm) and fixed-window stores with
//!   zero-allocation hot-path lookups (`RateLimitKeyRef`), IPv6 `/64` canonicalization,
//!   and configurable [`SaturationPolicy`] (`FailClosed` or `SharedOverflowBucket`) to
//!   defeat cache-thrashing attacks without evicting active clients.
//! - **RAII Global & Per-IP Connection Tracker (`conn_tracker`):** Atomic global and
//!   per-canonical-IP concurrency caps with hot-reloadable limits (`update_limits`),
//!   late peer IP binding (`ConnectionGuard::bind_ip` for PROXY-Protocol v2), zero-leak
//!   `max_per_ip == 0` handling, and pluggable [`ConnectionMetrics`] hooks.
//! - **Lock-Free 3-State Circuit Breaker & Atomic EMA Latency (`circuit_breaker`):**
//!   `Closed → Open → HalfOpen` single-probe state machine with monotonic epoch guards,
//!   RAII [`CircuitProbeGuard`] preventing wedged probes on client aborts, microsecond-precision
//!   [`EmaLatency`], and optional HTTP/gRPC outlier detection (`http-outlier`).
//! - **Body-Aware Tower Concurrency Limiter (`concurrency`, `tower` feature):**
//!   Load-shedding (`503 Service Unavailable` + `Retry-After: 1`) or bounded wait queue
//!   retaining the semaphore permit until the response body stream completes.
//!
//! ## Modules & Feature Flags
//!
//! Use `default-features = false` for the pure synchronous core (`conn_tracker`,
//! `rate_limit`, `circuit_breaker`) with **zero Tokio, Hyper, or Tower dependencies**
//! (MSRV: Rust 1.88+, Edition 2024).
//!
//! | Module | Cargo Feature | Dependencies Added | Purpose |
//! |--------|---------------|--------------------|---------|
//! | [`conn_tracker`] | *(always enabled)* | `dashmap`, `praeco-common`, `thiserror` | Global & per-IP RAII connection tracking with hot-reload & `bind_ip`. |
//! | [`rate_limit`] | *(always enabled)* | *(core)* | Float-free `u64` GCRA & fixed-window keyed rate limiters with `SaturationPolicy`. |
//! | [`circuit_breaker`] | *(always enabled)* / `http-outlier` | `http` *(optional)* | Lock-free 3-state circuit breaker, `CircuitProbeGuard`, `EmaLatency`, HTTP/gRPC outlier check. |
//! | `concurrency` | `tower` *(default)* | `tower`, `tokio`, `http-body*`, `bytes`, `pin-project`, `tracing` | Body-aware Tower `ConcurrencyLimitLayer` & `PermitBody`. |

pub mod circuit_breaker;
#[cfg(feature = "tower")]
pub mod concurrency;
pub mod conn_tracker;
pub mod rate_limit;

// ── Ergonomic Crate-Root Re-Exports ──────────────────────────────────────────

pub use circuit_breaker::{CircuitBreaker, CircuitProbeGuard, CircuitState, EmaLatency};
#[cfg(feature = "http-outlier")]
pub use circuit_breaker::{is_grpc_outlier_response, is_outlier_status};

#[cfg(feature = "tower")]
pub use concurrency::{
    ConcurrencyLimitFuture, ConcurrencyLimitLayer, ConcurrencyLimitService, ConcurrencyMetrics,
    ConcurrencyRespBody, PermitBody,
};

pub use conn_tracker::{
    AcquireError, ConnectionGuard, ConnectionMetrics, ConnectionTracker, UnspecifiedIpPolicy,
};

pub use rate_limit::{
    GcraConfig, KeyedFixedWindowStore, KeyedGcraStore, RateLimitKey, RateLimitKeyRef,
    SaturationPolicy,
};

#[cfg(test)]
mod error_trait_tests {
    fn assert_std_error_send_sync<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn all_domain_errors_are_std_error_send_sync_static() {
        assert_std_error_send_sync::<crate::conn_tracker::AcquireError>();
    }
}
