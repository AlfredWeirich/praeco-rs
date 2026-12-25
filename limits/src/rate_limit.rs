//! Float-free `u64`-nanosecond GCRA (Generic Cell Rate Algorithm) and fixed-window
//! keyed rate limiters with zero-allocation hot-path lookups and configurable
//! saturation protection.
//!
//! ## Why Integer GCRA?
//!
//! Classic floating-point token buckets (`f32`/`f64`) suffer from mantissa rounding
//! drift (especially with large bursts and small refill rates) and `NaN`/`inf` edge
//! cases. GCRA tracks a single monotonic `u64` Theoretical Arrival Time (`tat_ns`)
//! per key in integer nanoseconds — mathematically equivalent to a continuous token
//! bucket, with exact `Retry-After` calculations and zero floating-point arithmetic.
//!
//! ## Saturation Protection ([`SaturationPolicy`])
//!
//! To prevent memory exhaustion and cache-thrashing attacks (e.g. IPv6 `/64` floods),
//! every store enforces a hard `max_entries` cap with throttled 1-second sweeps:
//! - [`SaturationPolicy::FailClosed`]: unknown keys arriving at capacity are rejected
//!   immediately (`Err(1)`) while already-tracked keys continue unaffected.
//! - [`SaturationPolicy::SharedOverflowBucket`]: unknown keys arriving at capacity
//!   share a single `O(1)` overflow bucket so legitimate new traffic is gently throttled
//!   without evicting tracked clients.

use std::fmt;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use praeco_common::canonical_client_ip;

const NANOS_PER_SEC: u64 = 1_000_000_000;
const PERIODIC_CLEANUP_INTERVAL: Duration = Duration::from_secs(10);
const SATURATED_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Identifies the subject being rate-limited.
#[derive(Clone, Debug, Hash, Eq, PartialEq)]
pub enum RateLimitKey {
    /// Authenticated user subject (e.g. JWT `sub`).
    User(String),
    /// Authenticated mTLS client certificate identity (e.g. SAN / CN).
    ClientCert(String),
    /// Canonicalized client IP address (IPv4 or IPv6 `/64`).
    Ip(IpAddr),
    /// Global shared bucket across all callers.
    Global,
}

impl fmt::Display for RateLimitKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(u) => write!(f, "user:{u}"),
            Self::ClientCert(c) => write!(f, "cert:{c}"),
            Self::Ip(ip) => write!(f, "ip:{ip}"),
            Self::Global => write!(f, "global"),
        }
    }
}

/// Borrowed zero-allocation key reference for hot-path rate-limit lookups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitKeyRef<'a> {
    /// Borrowed user subject string.
    User(&'a str),
    /// Borrowed `Arc<str>` client certificate identity (cheap `Arc::clone` on insert).
    ClientCertArc(&'a Arc<str>),
    /// Borrowed string slice client certificate identity.
    ClientCertStr(&'a str),
    /// Canonicalized IP address.
    Ip(IpAddr),
    /// Global bucket.
    Global,
}

impl<'a> RateLimitKeyRef<'a> {
    /// Borrows an owned [`RateLimitKey`] without heap allocation.
    #[inline]
    pub fn from_owned(key: &'a RateLimitKey) -> Self {
        match key {
            RateLimitKey::User(u) => Self::User(u.as_str()),
            RateLimitKey::ClientCert(c) => Self::ClientCertStr(c.as_str()),
            RateLimitKey::Ip(ip) => Self::Ip(*ip),
            RateLimitKey::Global => Self::Global,
        }
    }
}

impl fmt::Display for RateLimitKeyRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(u) => write!(f, "user:{u}"),
            Self::ClientCertArc(c) => write!(f, "cert:{c}"),
            Self::ClientCertStr(c) => write!(f, "cert:{c}"),
            Self::Ip(ip) => write!(f, "ip:{ip}"),
            Self::Global => write!(f, "global"),
        }
    }
}

/// Policy applied when a keyed rate-limit store reaches `max_entries` and a new
/// unknown key arrives (after a throttled cleanup sweep finds no expired/full buckets).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum SaturationPolicy {
    /// Reject unknown keys immediately with `Err(1)` without evicting tracked keys.
    #[default]
    FailClosed,

    /// Route unknown keys through a single `O(1)` shared overflow bucket so new traffic
    /// is globally throttled without evicting tracked keys.
    SharedOverflowBucket,
}

/// Partitioned concurrent key map enabling zero-allocation `&str` / `Arc<str>` lookups.
struct ShardedKeyMap<V> {
    users: DashMap<Arc<str>, V>,
    certs: DashMap<Arc<str>, V>,
    ips: DashMap<IpAddr, V>,
    global: DashMap<(), V>,
}

impl<V> ShardedKeyMap<V> {
    fn new() -> Self {
        Self {
            users: DashMap::new(),
            certs: DashMap::new(),
            ips: DashMap::new(),
            global: DashMap::new(),
        }
    }

    #[inline]
    fn with_existing_mut<R>(
        &self,
        key: RateLimitKeyRef<'_>,
        f: impl FnOnce(&mut V) -> R,
    ) -> Option<R> {
        match key {
            RateLimitKeyRef::User(u) => self.users.get_mut(u).map(|mut e| f(&mut *e)),
            RateLimitKeyRef::ClientCertArc(c) => {
                self.certs.get_mut(c.as_ref()).map(|mut e| f(&mut *e))
            }
            RateLimitKeyRef::ClientCertStr(c) => self.certs.get_mut(c).map(|mut e| f(&mut *e)),
            RateLimitKeyRef::Ip(ip) => {
                let canonical = canonical_client_ip(ip);
                self.ips.get_mut(&canonical).map(|mut e| f(&mut *e))
            }
            RateLimitKeyRef::Global => self.global.get_mut(&()).map(|mut e| f(&mut *e)),
        }
    }

    #[inline]
    fn update_or_insert<R>(
        &self,
        key: RateLimitKeyRef<'_>,
        on_occupied: impl FnOnce(&mut V) -> R,
        on_vacant: impl FnOnce() -> Result<(V, R), R>,
    ) -> R {
        macro_rules! apply_entry {
            ($map:expr, $owned_key:expr) => {
                match $map.entry($owned_key) {
                    Entry::Occupied(mut occ) => on_occupied(occ.get_mut()),
                    Entry::Vacant(vac) => match on_vacant() {
                        Ok((val, out)) => {
                            vac.insert(val);
                            out
                        }
                        Err(out) => out,
                    },
                }
            };
        }

        match key {
            RateLimitKeyRef::User(u) => apply_entry!(self.users, Arc::from(u)),
            RateLimitKeyRef::ClientCertArc(c) => apply_entry!(self.certs, Arc::clone(c)),
            RateLimitKeyRef::ClientCertStr(c) => apply_entry!(self.certs, Arc::from(c)),
            RateLimitKeyRef::Ip(ip) => apply_entry!(self.ips, canonical_client_ip(ip)),
            RateLimitKeyRef::Global => apply_entry!(self.global, ()),
        }
    }

    fn retain(&self, mut predicate: impl FnMut(&V) -> bool) {
        self.users.retain(|_, v| predicate(v));
        self.certs.retain(|_, v| predicate(v));
        self.ips.retain(|_, v| predicate(v));
        self.global.retain(|_, v| predicate(v));
    }

    #[inline]
    fn len(&self) -> usize {
        self.users.len() + self.certs.len() + self.ips.len() + self.global.len()
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.users.is_empty()
            && self.certs.is_empty()
            && self.ips.is_empty()
            && self.global.is_empty()
    }

    #[inline]
    fn contains_ip(&self, ip: &IpAddr) -> bool {
        self.ips.contains_key(&canonical_client_ip(*ip))
    }
}

// ============================================================================
//  FLOAT-FREE u64 GCRA RATE LIMITER
// ============================================================================

/// Integer-only GCRA (Generic Cell Rate Algorithm) rate-limit specification.
///
/// Models a burst of `capacity` tokens refilling at `refill_tokens` per `interval`
/// using pure `u64` nanosecond arithmetic (zero floats, zero `NaN`/`inf`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcraConfig {
    /// Maximum burst size (`0` denies every request fail-closed).
    capacity: usize,
    /// Emission interval `T` in nanoseconds per token, or `None` for burst-only (zero refill).
    emission_interval_ns: Option<u64>,
}

impl GcraConfig {
    /// Creates a [`GcraConfig`] from a burst `capacity` and refill rate of `refill_tokens`
    /// every `interval`.
    ///
    /// - If `capacity == 0`, every request is denied (`Err(1)`).
    /// - If `refill_tokens == 0`, the bucket grants up to `capacity` burst requests and
    ///   never refills until evicted by TTL cleanup.
    /// - If `interval` is zero while `refill_tokens > 0`, clamps `T` to `1 ns` (effectively
    ///   immediate refill without division-by-zero).
    pub fn new(capacity: usize, refill_tokens: usize, interval: Duration) -> Self {
        if refill_tokens == 0 {
            return Self {
                capacity,
                emission_interval_ns: None,
            };
        }
        let interval_ns = interval.as_nanos();
        let per_token_ns = (interval_ns / (refill_tokens as u128)).clamp(1, u64::MAX as u128) as u64;
        Self {
            capacity,
            emission_interval_ns: Some(per_token_ns),
        }
    }

    /// Creates a [`GcraConfig`] from an integer rate in tokens per second and a burst capacity.
    pub fn from_rate_per_sec(rate_per_sec: u64, burst: usize) -> Self {
        if rate_per_sec == 0 {
            return Self::burst_only(burst);
        }
        let per_token_ns = (u128::from(NANOS_PER_SEC) / u128::from(rate_per_sec))
            .clamp(1, u64::MAX as u128) as u64;
        Self {
            capacity: burst,
            emission_interval_ns: Some(per_token_ns),
        }
    }

    /// Creates a [`GcraConfig`] from a rate expressed in **milli-tokens per second**
    /// (e.g. `500` = 0.5 tokens/s, `10_000` = 10 tokens/s) and a burst capacity, allowing
    /// fractional per-second rates without floating-point arithmetic inside the limiter.
    pub fn from_rate_milli_per_sec(milli_tokens_per_sec: u64, burst: usize) -> Self {
        if milli_tokens_per_sec == 0 {
            return Self::burst_only(burst);
        }
        let numerator: u128 = u128::from(NANOS_PER_SEC) * 1000;
        let per_token_ns =
            (numerator / u128::from(milli_tokens_per_sec)).clamp(1, u64::MAX as u128) as u64;
        Self {
            capacity: burst,
            emission_interval_ns: Some(per_token_ns),
        }
    }

    /// Creates a burst-only [`GcraConfig`] that permits `burst` requests with zero refill.
    pub const fn burst_only(burst: usize) -> Self {
        Self {
            capacity: burst,
            emission_interval_ns: None,
        }
    }

    /// Returns the configured burst capacity.
    #[inline]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the per-token emission interval `T` in nanoseconds, or `None` if zero-refill.
    #[inline]
    pub const fn emission_interval_ns(&self) -> Option<u64> {
        self.emission_interval_ns
    }

    /// Returns the burst tolerance `tau = T * (capacity - 1)` in nanoseconds.
    #[inline]
    fn burst_tolerance_ns(&self) -> Option<u64> {
        let t = self.emission_interval_ns?;
        let extra = self.capacity.saturating_sub(1) as u64;
        Some(t.saturating_mul(extra))
    }
}

#[derive(Debug, Clone, Copy)]
enum BucketState {
    /// Standard GCRA state storing the Theoretical Arrival Time (`tat_ns`) since store origin.
    Gcra { tat_ns: u64 },
    /// Burst-only state (zero refill rate) storing remaining integer tokens.
    BurstOnly { remaining: u64 },
}

#[derive(Debug, Clone, Copy)]
struct GcraEntry {
    state: BucketState,
    last_seen_ns: u64,
}

impl GcraEntry {
    fn new_consumed(now_ns: u64, config: GcraConfig) -> Result<Self, u64> {
        if config.capacity == 0 {
            return Err(1);
        }
        let state = match config.emission_interval_ns {
            Some(t_ns) => BucketState::Gcra {
                tat_ns: now_ns.saturating_add(t_ns),
            },
            None => BucketState::BurstOnly {
                remaining: (config.capacity as u64) - 1,
            },
        };
        Ok(Self {
            state,
            last_seen_ns: now_ns,
        })
    }

    fn try_consume(&mut self, now_ns: u64, config: GcraConfig) -> Result<(), u64> {
        if config.capacity == 0 {
            return Err(1);
        }

        match (&mut self.state, config.emission_interval_ns) {
            (BucketState::Gcra { tat_ns }, Some(t_ns)) => {
                let tau_ns = config.burst_tolerance_ns().unwrap_or(0);
                let allow_at = tat_ns.saturating_sub(tau_ns);
                if now_ns >= allow_at {
                    *tat_ns = (*tat_ns).max(now_ns).saturating_add(t_ns);
                    self.last_seen_ns = now_ns;
                    Ok(())
                } else {
                    let wait_ns = allow_at.saturating_sub(now_ns);
                    let retry_after_secs = wait_ns.div_ceil(NANOS_PER_SEC).max(1);
                    Err(retry_after_secs)
                }
            }
            (BucketState::BurstOnly { remaining }, None) => {
                if *remaining >= 1 {
                    *remaining -= 1;
                    self.last_seen_ns = now_ns;
                    Ok(())
                } else {
                    Err(1)
                }
            }
            // Config mode switched dynamically (e.g. rate changed between 0 and >0): re-initialize.
            (_, Some(t_ns)) => {
                self.state = BucketState::Gcra {
                    tat_ns: now_ns.saturating_add(t_ns),
                };
                self.last_seen_ns = now_ns;
                Ok(())
            }
            (_, None) => {
                self.state = BucketState::BurstOnly {
                    remaining: (config.capacity as u64) - 1,
                };
                self.last_seen_ns = now_ns;
                Ok(())
            }
        }
    }

    /// Returns `true` if this bucket has refilled back to full capacity at `now_ns`.
    #[inline]
    fn is_fully_refilled(&self, now_ns: u64) -> bool {
        match self.state {
            BucketState::Gcra { tat_ns } => tat_ns <= now_ns,
            BucketState::BurstOnly { .. } => false,
        }
    }
}

struct GcraStoreInner {
    origin: Instant,
    entries: ShardedKeyMap<GcraEntry>,
    max_entries: usize,
    ttl_ns: u64,
    saturation_policy: SaturationPolicy,
    last_cleanup: Mutex<Instant>,
    overflow_bucket: Mutex<Option<GcraEntry>>,
}

/// Thread-safe keyed `u64`-nanosecond GCRA rate-limit store.
///
/// Cloning is an `O(1)` atomic reference-count bump sharing the underlying state.
#[derive(Clone)]
pub struct KeyedGcraStore {
    inner: Arc<GcraStoreInner>,
}

impl fmt::Debug for KeyedGcraStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedGcraStore")
            .field("len", &self.len())
            .field("max_entries", &self.inner.max_entries)
            .field("saturation_policy", &self.inner.saturation_policy)
            .finish()
    }
}

impl KeyedGcraStore {
    /// Creates a new [`KeyedGcraStore`] with [`SaturationPolicy::FailClosed`].
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self::with_saturation_policy(max_entries, ttl, SaturationPolicy::FailClosed)
    }

    /// Creates a new [`KeyedGcraStore`] with an explicit [`SaturationPolicy`].
    pub fn with_saturation_policy(
        max_entries: usize,
        ttl: Duration,
        saturation_policy: SaturationPolicy,
    ) -> Self {
        let now = Instant::now();
        let ttl_ns = ttl.as_nanos().min(u64::MAX as u128) as u64;
        Self {
            inner: Arc::new(GcraStoreInner {
                origin: now,
                entries: ShardedKeyMap::new(),
                max_entries: max_entries.max(1),
                ttl_ns,
                saturation_policy,
                last_cleanup: Mutex::new(now),
                overflow_bucket: Mutex::new(None),
            }),
        }
    }

    #[inline]
    fn elapsed_ns(&self, now: Instant) -> u64 {
        now.saturating_duration_since(self.inner.origin)
            .as_nanos()
            .min(u64::MAX as u128) as u64
    }

    /// Attempts to consume 1 token for `key` under `config`.
    ///
    /// Returns `Ok(())` when permitted, or `Err(retry_after_secs)` (`>= 1`) when limited.
    pub fn try_consume(&self, key: &RateLimitKey, config: GcraConfig) -> Result<(), u64> {
        self.try_consume_ref(RateLimitKeyRef::from_owned(key), config)
    }

    /// Zero-allocation variant of [`Self::try_consume`] accepting a borrowed [`RateLimitKeyRef`].
    pub fn try_consume_ref(&self, key: RateLimitKeyRef<'_>, config: GcraConfig) -> Result<(), u64> {
        self.try_consume_ref_at(key, config, Instant::now())
    }

    /// Convenience helper for IP-keyed callers (such as Layer-4 proxies and relays).
    pub fn try_consume_ip(&self, ip: IpAddr, config: GcraConfig) -> Result<(), u64> {
        self.try_consume_ref(RateLimitKeyRef::Ip(ip), config)
    }

    /// Deterministic timestamp variant of [`Self::try_consume_ref`] for unit/property tests
    /// and custom clocks.
    pub fn try_consume_ref_at(
        &self,
        key: RateLimitKeyRef<'_>,
        config: GcraConfig,
        now: Instant,
    ) -> Result<(), u64> {
        let now_ns = self.elapsed_ns(now);
        self.maybe_cleanup(now, now_ns);

        // 1. O(1) zero-allocation fast path for already-tracked keys.
        if let Some(res) = self
            .inner
            .entries
            .with_existing_mut(key, |entry| entry.try_consume(now_ns, config))
        {
            return res;
        }

        // 2. Slow path for unknown keys: enforce hard `max_entries` cap.
        if self.inner.entries.len() >= self.inner.max_entries {
            self.maybe_sweep_when_saturated(now, now_ns);
            if self.inner.entries.len() >= self.inner.max_entries {
                return match self.inner.saturation_policy {
                    SaturationPolicy::FailClosed => Err(1),
                    SaturationPolicy::SharedOverflowBucket => {
                        let mut guard = self
                            .inner
                            .overflow_bucket
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        match guard.as_mut() {
                            Some(entry) => entry.try_consume(now_ns, config),
                            None => {
                                let entry = GcraEntry::new_consumed(now_ns, config)?;
                                *guard = Some(entry);
                                Ok(())
                            }
                        }
                    }
                };
            }
        }

        self.inner.entries.update_or_insert(
            key,
            |existing| existing.try_consume(now_ns, config),
            || {
                GcraEntry::new_consumed(now_ns, config)
                    .map(|entry| (entry, Ok(())))
                    .map_err(Err)
            },
        )
    }

    /// Explicitly purges all entries idle for at least `self.ttl` relative to `now`.
    pub fn cleanup(&self, now: Instant) {
        let now_ns = self.elapsed_ns(now);
        let ttl_ns = self.inner.ttl_ns;
        self.inner
            .entries
            .retain(|entry| now_ns.saturating_sub(entry.last_seen_ns) < ttl_ns);
    }

    /// Explicitly purges all entries idle for at least `max_idle` relative to `Instant::now()`.
    pub fn sweep_expired(&self, max_idle: Duration) {
        let now_ns = self.elapsed_ns(Instant::now());
        let max_idle_ns = max_idle.as_nanos().min(u64::MAX as u128) as u64;
        self.inner
            .entries
            .retain(|entry| now_ns.saturating_sub(entry.last_seen_ns) < max_idle_ns);
    }

    fn maybe_cleanup(&self, now: Instant, now_ns: u64) {
        if let Ok(mut last) = self.inner.last_cleanup.try_lock()
            && now.saturating_duration_since(*last) > PERIODIC_CLEANUP_INTERVAL
        {
            *last = now;
            drop(last);
            let ttl_ns = self.inner.ttl_ns;
            self.inner
                .entries
                .retain(|entry| now_ns.saturating_sub(entry.last_seen_ns) < ttl_ns);
        }
    }

    fn maybe_sweep_when_saturated(&self, now: Instant, now_ns: u64) {
        if let Ok(mut last) = self.inner.last_cleanup.try_lock()
            && now.saturating_duration_since(*last) >= SATURATED_SWEEP_INTERVAL
        {
            *last = now;
            drop(last);
            let ttl_ns = self.inner.ttl_ns;
            self.inner.entries.retain(|entry| {
                now_ns.saturating_sub(entry.last_seen_ns) < ttl_ns
                    && !entry.is_fully_refilled(now_ns)
            });
        }
    }

    /// Returns the total number of tracked keys across all partitions.
    pub fn len(&self) -> usize {
        self.inner.entries.len()
    }

    /// Returns `true` if no keys are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.inner.entries.is_empty()
    }

    /// Returns `true` if `ip` currently has a dedicated tracked entry in the IP partition.
    pub fn contains_ip(&self, ip: &IpAddr) -> bool {
        self.inner.entries.contains_ip(ip)
    }
}

// ============================================================================
//  FIXED-WINDOW RATE LIMITER (Pure `Instant`, Zero Floats)
// ============================================================================

#[derive(Debug)]
struct FixedWindowEntry {
    next_allowed: Instant,
    last_seen: Instant,
}

/// Thread-safe keyed fixed-window rate-limit store (1 request per `limit_duration` per key).
#[derive(Clone)]
pub struct KeyedFixedWindowStore {
    entries: Arc<ShardedKeyMap<FixedWindowEntry>>,
    max_entries: usize,
    ttl: Duration,
    last_cleanup: Arc<Mutex<Instant>>,
}

impl fmt::Debug for KeyedFixedWindowStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyedFixedWindowStore")
            .field("len", &self.len())
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl KeyedFixedWindowStore {
    /// Creates a new [`KeyedFixedWindowStore`] with a hard `max_entries` cap (fail-closed)
    /// and idle entry `ttl`.
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: Arc::new(ShardedKeyMap::new()),
            max_entries: max_entries.max(1),
            ttl,
            last_cleanup: Arc::new(Mutex::new(Instant::now())),
        }
    }

    /// Checks whether `key` is allowed and records a request spaced by `limit_duration`.
    ///
    /// Returns `Ok(())` if permitted, or `Err(retry_after_secs)` (`>= 1`) when limited.
    pub fn check_and_record(&self, key: &RateLimitKey, limit_duration: Duration) -> Result<(), u64> {
        self.check_and_record_ref(RateLimitKeyRef::from_owned(key), limit_duration)
    }

    /// Zero-allocation variant of [`Self::check_and_record`] accepting a borrowed [`RateLimitKeyRef`].
    pub fn check_and_record_ref(
        &self,
        key: RateLimitKeyRef<'_>,
        limit_duration: Duration,
    ) -> Result<(), u64> {
        let now = Instant::now();
        self.maybe_cleanup(now);

        let check_existing = |entry: &mut FixedWindowEntry| -> Result<(), u64> {
            if now < entry.next_allowed {
                let wait_ns = entry
                    .next_allowed
                    .saturating_duration_since(now)
                    .as_nanos()
                    .min(u64::MAX as u128) as u64;
                let wait_secs = wait_ns.div_ceil(NANOS_PER_SEC).max(1);
                Err(wait_secs)
            } else {
                entry.last_seen = now;
                entry.next_allowed = now + limit_duration;
                Ok(())
            }
        };

        if let Some(res) = self.entries.with_existing_mut(key, check_existing) {
            return res;
        }

        if self.entries.len() >= self.max_entries {
            self.maybe_cleanup_when_full(now);
            if self.entries.len() >= self.max_entries {
                return Err(1);
            }
        }

        self.entries.update_or_insert(
            key,
            check_existing,
            || {
                Ok((
                    FixedWindowEntry {
                        next_allowed: now + limit_duration,
                        last_seen: now,
                    },
                    Ok(()),
                ))
            },
        )
    }

    /// Explicitly purges entries inactive for at least `self.ttl` relative to `now`.
    pub fn cleanup(&self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|entry| now.saturating_duration_since(entry.last_seen) < ttl);
    }

    fn maybe_cleanup(&self, now: Instant) {
        if let Ok(mut last) = self.last_cleanup.try_lock()
            && now.saturating_duration_since(*last) > PERIODIC_CLEANUP_INTERVAL
        {
            *last = now;
            drop(last);
            self.cleanup(now);
        }
    }

    fn maybe_cleanup_when_full(&self, now: Instant) {
        if let Ok(mut last) = self.last_cleanup.try_lock()
            && now.saturating_duration_since(*last) >= SATURATED_SWEEP_INTERVAL
        {
            *last = now;
            drop(last);
            let ttl = self.ttl;
            self.entries.retain(|entry| {
                now.saturating_duration_since(entry.last_seen) < ttl && now < entry.next_allowed
            });
        }
    }

    /// Returns the total number of tracked keys across all partitions.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no keys are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gcra_burst_refill_and_retry_after_deterministic() {
        let store = KeyedGcraStore::new(100, Duration::from_secs(300));
        let cfg = GcraConfig::new(3, 1, Duration::from_secs(2)); // 1 token every 2s, burst 3
        let key = RateLimitKeyRef::User("alice");
        let t0 = Instant::now();

        // Full burst of 3 succeeds immediately
        assert_eq!(store.try_consume_ref_at(key, cfg, t0), Ok(()));
        assert_eq!(store.try_consume_ref_at(key, cfg, t0), Ok(()));
        assert_eq!(store.try_consume_ref_at(key, cfg, t0), Ok(()));

        // 4th request at t0 is rejected with Retry-After = 2s
        assert_eq!(store.try_consume_ref_at(key, cfg, t0), Err(2));

        // After 1s still rejected with Retry-After = 1s
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(store.try_consume_ref_at(key, cfg, t1), Err(1));

        // At t0 + 2s exactly 1 token is available again
        let t2 = t0 + Duration::from_secs(2);
        assert_eq!(store.try_consume_ref_at(key, cfg, t2), Ok(()));
        assert_eq!(store.try_consume_ref_at(key, cfg, t2), Err(2));

        // After long idle (100s), bucket refills to full capacity 3 (never exceeds burst)
        let t_idle = t2 + Duration::from_secs(100);
        assert_eq!(store.try_consume_ref_at(key, cfg, t_idle), Ok(()));
        assert_eq!(store.try_consume_ref_at(key, cfg, t_idle), Ok(()));
        assert_eq!(store.try_consume_ref_at(key, cfg, t_idle), Ok(()));
        assert_eq!(store.try_consume_ref_at(key, cfg, t_idle), Err(2));
    }

    #[test]
    fn test_gcra_zero_capacity_and_burst_only_zero_refill() {
        let store = KeyedGcraStore::new(100, Duration::from_secs(300));
        let zero_cap = GcraConfig::new(0, 10, Duration::from_secs(1));
        assert_eq!(store.try_consume_ref(RateLimitKeyRef::Global, zero_cap), Err(1));
        assert_eq!(store.len(), 0);

        let burst_only = GcraConfig::burst_only(2);
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        assert_eq!(store.try_consume_ip(ip, burst_only), Ok(()));
        assert_eq!(store.try_consume_ip(ip, burst_only), Ok(()));
        assert_eq!(store.try_consume_ip(ip, burst_only), Err(1));
    }

    #[test]
    fn test_gcra_saturation_fail_closed_vs_shared_overflow_bucket() {
        let ip1: IpAddr = "198.51.100.1".parse().unwrap();
        let ip2: IpAddr = "198.51.100.2".parse().unwrap();
        let ip3: IpAddr = "198.51.100.3".parse().unwrap();
        let ip4: IpAddr = "198.51.100.4".parse().unwrap();
        let ip5: IpAddr = "198.51.100.5".parse().unwrap();
        let cfg = GcraConfig::burst_only(2);

        // 1. FailClosed rejects ip3 immediately at max_entries = 2
        let fc = KeyedGcraStore::with_saturation_policy(
            2,
            Duration::from_secs(120),
            SaturationPolicy::FailClosed,
        );
        assert!(fc.try_consume_ip(ip1, cfg).is_ok());
        assert!(fc.try_consume_ip(ip2, cfg).is_ok());
        assert_eq!(fc.try_consume_ip(ip3, cfg), Err(1));
        assert_eq!(fc.len(), 2);

        // 2. SharedOverflowBucket lets unknown IPs share burst=2 without evicting ip1/ip2
        let ov = KeyedGcraStore::with_saturation_policy(
            2,
            Duration::from_secs(120),
            SaturationPolicy::SharedOverflowBucket,
        );
        assert!(ov.try_consume_ip(ip1, cfg).is_ok());
        assert!(ov.try_consume_ip(ip2, cfg).is_ok());
        assert!(ov.try_consume_ip(ip3, cfg).is_ok());
        assert!(ov.try_consume_ip(ip4, cfg).is_ok());
        assert_eq!(ov.try_consume_ip(ip5, cfg), Err(1));
        assert_eq!(ov.len(), 2);
        assert!(ov.contains_ip(&ip1));
        assert!(ov.contains_ip(&ip2));
        assert!(ov.try_consume_ip(ip1, cfg).is_ok());
        assert_eq!(ov.try_consume_ip(ip1, cfg), Err(1));
    }

    #[test]
    fn test_gcra_milli_rate_equivalence_with_fractional_tokens() {
        let store = KeyedGcraStore::new(16, Duration::from_secs(60));
        // 2.5 tokens/sec => T = 400ms, burst 2
        let cfg = GcraConfig::from_rate_milli_per_sec(2500, 2);
        assert_eq!(cfg.emission_interval_ns(), Some(400_000_000));

        let t0 = Instant::now();
        let k = RateLimitKeyRef::Ip("10.0.0.1".parse().unwrap());
        assert!(store.try_consume_ref_at(k, cfg, t0).is_ok());
        assert!(store.try_consume_ref_at(k, cfg, t0).is_ok());
        assert!(store.try_consume_ref_at(k, cfg, t0 + Duration::from_millis(399)).is_err());
        assert!(store.try_consume_ref_at(k, cfg, t0 + Duration::from_millis(400)).is_ok());
    }

    #[test]
    fn test_fixed_window_store_fail_closed_and_cleanup() {
        let store = KeyedFixedWindowStore::new(1, Duration::from_millis(20));
        let k1 = RateLimitKey::User("u1".into());
        let k2 = RateLimitKey::User("u2".into());

        assert!(store.check_and_record(&k1, Duration::from_secs(5)).is_ok());
        assert!(store.check_and_record(&k1, Duration::from_secs(5)).is_err());
        assert_eq!(store.check_and_record(&k2, Duration::from_secs(5)), Err(1));
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn test_ip_canonicalization_ipv6_subnet_and_ipv4_mapped() {
        let v6_a: IpAddr = "2001:db8:abcd:ef12::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:ef12::9999".parse().unwrap();
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let v4_mapped: IpAddr = "::ffff:198.51.100.7".parse().unwrap();

        let gcra = KeyedGcraStore::new(16, Duration::from_secs(60));
        let cfg = GcraConfig::new(1, 1, Duration::from_secs(60));

        assert!(gcra.try_consume_ip(v6_a, cfg).is_ok());
        assert!(gcra.contains_ip(&v6_b));
        assert!(gcra.try_consume_ip(v6_b, cfg).is_err());

        assert!(gcra.try_consume_ip(v4, cfg).is_ok());
        assert!(gcra.contains_ip(&v4_mapped));
        assert!(gcra.try_consume_ip(v4_mapped, cfg).is_err());
        assert_eq!(gcra.len(), 2);

        let fw = KeyedFixedWindowStore::new(16, Duration::from_secs(60));
        assert!(
            fw.check_and_record(&RateLimitKey::Ip(v6_a), Duration::from_secs(60))
                .is_ok()
        );
        assert!(
            fw.check_and_record(&RateLimitKey::Ip(v6_b), Duration::from_secs(60))
                .is_err()
        );
        assert!(
            fw.check_and_record(&RateLimitKey::Ip(v4_mapped), Duration::from_secs(60))
                .is_ok()
        );
        assert!(
            fw.check_and_record(&RateLimitKey::Ip(v4), Duration::from_secs(60))
                .is_err()
        );
        assert_eq!(fw.len(), 2);
    }

    #[test]
    fn test_concurrent_first_hit_never_exceeds_capacity_one() {
        use std::sync::Barrier;

        let gcra = KeyedGcraStore::new(16, Duration::from_secs(60));
        let cfg = GcraConfig::new(1, 1, Duration::from_secs(60));
        let barrier_g = Arc::new(Barrier::new(16));
        let mut handles = Vec::new();
        for _ in 0..16 {
            let store = gcra.clone();
            let b = Arc::clone(&barrier_g);
            handles.push(std::thread::spawn(move || {
                b.wait();
                store.try_consume_ref(RateLimitKeyRef::User("race-user"), cfg)
            }));
        }
        let ok_gcra = handles
            .into_iter()
            .filter_map(|h| h.join().expect("thread joined").ok())
            .count();
        assert_eq!(ok_gcra, 1, "GCRA capacity=1 must allow exactly 1 concurrent first hit");

        let fw = KeyedFixedWindowStore::new(16, Duration::from_secs(60));
        let barrier_f = Arc::new(Barrier::new(16));
        let mut fw_handles = Vec::new();
        for _ in 0..16 {
            let store = fw.clone();
            let b = Arc::clone(&barrier_f);
            fw_handles.push(std::thread::spawn(move || {
                b.wait();
                store.check_and_record_ref(RateLimitKeyRef::User("race-fw"), Duration::from_secs(60))
            }));
        }
        let ok_fw = fw_handles
            .into_iter()
            .filter_map(|h| h.join().expect("thread joined").ok())
            .count();
        assert_eq!(ok_fw, 1, "FixedWindow must allow exactly 1 concurrent first hit");
    }
}
