//! Rate limiting and connection tracking for the Praeco Relay Server.
//!
//! Powered by the shared [`praeco_limits`] crate (float-free `u64`-nanosecond GCRA
//! rate limiting with O(1) shared overflow bucket saturation, plus canonicalized
//! RAII connection tracking).

use praeco_limits::{
    AcquireError, ConnectionGuard, ConnectionTracker, GcraConfig, KeyedGcraStore, SaturationPolicy,
    UnspecifiedIpPolicy,
};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Maximum entries retained in the data-plane per-IP rate-limit table before
/// throttled expiry sweeps and shared `overflow_bucket` saturation fallback.
pub(crate) const MAX_RATE_LIMIT_ENTRIES: usize = 100_000;

/// Idle age after which rate-limit buckets are purged during sweeps.
const BUCKET_IDLE_TTL: Duration = Duration::from_secs(120);

/// Converts legacy `(rate_per_sec, burst)` float configuration into a float-free
/// [`GcraConfig`] for [`KeyedGcraStore`].
fn gcra_config_from_rate_burst(rate: f32, burst: f32) -> GcraConfig {
    let burst_cap = if !burst.is_finite() || burst < 1.0 {
        0usize
    } else {
        burst.floor().min(usize::MAX as f32) as usize
    };

    if !rate.is_finite() || rate <= 0.0 {
        GcraConfig::burst_only(burst_cap)
    } else {
        let milli_per_sec = (f64::from(rate) * 1000.0)
            .round()
            .clamp(1.0, u64::MAX as f64) as u64;
        GcraConfig::from_rate_milli_per_sec(milli_per_sec, burst_cap)
    }
}

/// Bounded per-IP rate-limit map backed by [`praeco_limits::KeyedGcraStore`] with
/// throttled expiry sweeps and an O(1) shared overflow bucket on saturation, preventing
/// O(n) scans and cache-thrashing attacks.
pub(crate) struct RateLimitTable {
    store: KeyedGcraStore,
}

impl RateLimitTable {
    pub(crate) fn with_capacity(max_entries: usize) -> Self {
        Self {
            store: KeyedGcraStore::with_saturation_policy(
                max_entries,
                BUCKET_IDLE_TTL,
                SaturationPolicy::SharedOverflowBucket,
            ),
        }
    }

    pub(crate) fn sweep_expired(&self, max_idle: Duration) {
        self.store.sweep_expired(max_idle);
    }

    pub(crate) fn check_and_consume(&self, ip: IpAddr, rate: f32, burst: f32) -> bool {
        let cfg = gcra_config_from_rate_burst(rate, burst);
        self.store.try_consume_ip(ip, cfg).is_ok()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.store.len()
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.store.is_empty()
    }

    #[cfg(test)]
    pub(crate) fn contains_ip(&self, ip: &IpAddr) -> bool {
        self.store.contains_ip(ip)
    }
}

/// Basic token bucket rate limiter tracking connection capacity per canonical IP.
///
/// Retained as a standalone public type for backwards compatibility; the relay's
/// internal data-plane table uses the float-free [`praeco_limits::KeyedGcraStore`].
pub struct TokenBucket {
    tokens: f32,
    last_update: Instant,
}

impl TokenBucket {
    /// Creates a new `TokenBucket` initialized with the maximum burst capacity.
    ///
    /// # Arguments
    ///
    /// * `burst` - The maximum number of tokens this bucket can hold.
    pub fn new(burst: f32) -> Self {
        Self {
            tokens: burst,
            last_update: Instant::now(),
        }
    }

    /// Attempts to consume a single token from the bucket.
    ///
    /// The bucket is refilled based on the elapsed time since the last update
    /// multiplied by the refill `rate`.
    ///
    /// # Arguments
    ///
    /// * `rate` - The number of tokens added per second.
    /// * `burst` - The maximum capacity of the bucket.
    ///
    /// # Returns
    ///
    /// Returns `true` if a token was successfully consumed, or `false` if the bucket is empty
    /// (indicating the rate limit has been exceeded).
    pub fn consume(&mut self, rate: f32, burst: f32) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_update).as_secs_f32();

        // Refill tokens based on elapsed time and rate
        let new_tokens = (self.tokens + elapsed * rate).min(burst);

        if new_tokens >= 1.0 {
            self.tokens = new_tokens - 1.0;
            self.last_update = now;
            true
        } else {
            false
        }
    }

    /// Returns the timestamp of the last bucket update.
    pub fn last_update(&self) -> Instant {
        self.last_update
    }
}

/// Canonicalizes an IP address:
/// - IPv4 addresses remain unchanged.
/// - IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are unwrapped to IPv4.
/// - Loopback (`::1`) and unspecified (`::`) IPv6 addresses remain unchanged.
/// - Standard IPv6 addresses are masked to a `/64` subnet prefix to prevent rate-limit and connection-limit evasion.
///
/// Re-exported from [`common::canonical_client_ip`] to keep the public
/// `praeco_relay_server::canonicalize_ip` API SemVer-compatible without duplicating logic.
pub use common::canonical_client_ip as canonicalize_ip;

/// Central connection tracker for the Relay Server.
/// Enforces global and per-canonical-IP concurrency limits using RAII guards.
pub struct RelayConnectionTracker {
    inner: ConnectionTracker,
}

/// RAII guard that decrements the connection count when dropped.
pub struct RelayConnectionGuard {
    _guard: ConnectionGuard,
}

impl RelayConnectionTracker {
    /// Creates a new [`RelayConnectionTracker`] with the given global and per-IP connection limits.
    pub fn new(max_global: usize, max_per_ip: usize) -> Self {
        Self {
            inner: ConnectionTracker::with_options(
                max_global,
                max_per_ip,
                UnspecifiedIpPolicy::CountPerIp,
                None,
            ),
        }
    }

    /// Attempts to acquire a connection slot for `raw_ip`.
    ///
    /// # Errors
    ///
    /// Returns an error message if either the global or per-IP limit is reached.
    pub fn acquire(
        self: &Arc<Self>,
        raw_ip: IpAddr,
    ) -> Result<RelayConnectionGuard, &'static str> {
        self.inner
            .acquire_ip(raw_ip)
            .map(|guard| RelayConnectionGuard { _guard: guard })
            .map_err(|err| match err {
                AcquireError::GlobalLimitReached { .. } => "Global connection limit reached",
                AcquireError::IpLimitReached { .. } => "Per-IP connection limit reached",
                _ => "Connection limit reached",
            })
    }

    /// Returns the current number of active connections across all IPs.
    pub fn current_global(&self) -> usize {
        self.inner.current_connections()
    }

    /// Returns the current number of active connections for the canonicalized `raw_ip`.
    pub fn current_for_ip(&self, raw_ip: IpAddr) -> usize {
        self.inner.connections_for_ip(raw_ip)
    }

    #[cfg(test)]
    pub(crate) fn tracked_ip_count(&self) -> usize {
        self.inner.tracked_ip_count()
    }
}

