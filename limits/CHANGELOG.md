# Changelog

All notable changes to the `praeco-limits` crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.2.0] - 2026-12-24

Initial standalone release extracted from `praeco-rs` and `praeco-relay-server`.

### Added
* **RAII Global & Per-IP Connection Tracker (`conn_tracker`, zero Tokio/Tower):**
  * `ConnectionTracker`, `ConnectionGuard` (including `bind_ip` for HAProxy PROXY-Protocol v2 late peer resolution), `AcquireError` (`#[non_exhaustive]`), `UnspecifiedIpPolicy` (`SkipPerIp` / `CountPerIp`), `ConnectionMetrics` hook trait, live `update_limits`, IPv6 `/64` canonicalization via `praeco-common`, and zero-leak handling for `max_per_ip == 0`.
* **Float-Free `u64`-Nanosecond GCRA & Fixed-Window Rate Limiters (`rate_limit`, zero Tokio/Tower):**
  * `GcraConfig` (`new`, `from_rate_per_sec`, `from_rate_milli_per_sec`, `burst_only`), `KeyedGcraStore`, `KeyedFixedWindowStore`, zero-allocation `RateLimitKeyRef`, atomic `DashMap::entry` first-hit insertion (preventing concurrent `capacity = 1` overwrite races), IPv6 `/64` + IPv4-mapped IP canonicalization on IP keys, and configurable `SaturationPolicy` (`FailClosed` vs. `SharedOverflowBucket`).
* **Lock-Free 3-State Circuit Breaker & Atomic EMA (`circuit_breaker`):**
  * `CircuitState`, `CircuitBreaker`, RAII `CircuitProbeGuard` (reverts `HalfOpen -> Open` on mid-flight drop), microsecond-precision `EmaLatency`, plus optional HTTP/gRPC outlier classification (`is_outlier_status`, `is_grpc_outlier_response`) under `feature = "http-outlier"`.
* **Body-Aware Tower Concurrency Limiter (`concurrency`, `tower` feature):**
  * `ConcurrencyLimitLayer`, `ConcurrencyLimitService`, `PermitBody`, `ConcurrencyRespBody` (re-exported at crate root), and `ConcurrencyMetrics` supporting fail-fast `503 Service Unavailable` load-shedding and bounded wait queues with full Tower `poll_ready` compliance on queued clones (`ReadyToCall`).
* **Standalone Documentation & Runnable Examples (`Readme.md`, `examples/*.rs`):**
  * Enabled `[package.metadata.docs.rs]` with `all-features = true` and `doc_cfg`, and added 4 standalone Cargo examples.
