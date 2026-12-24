//! # Rate Limiting Middleware
//!
//! This module provides two rate-limiting strategies, each implemented as a
//! Tower Layer + Service pair:
//!
//! 1. **[`SimpleRateLimiterLayer`]** – A fixed-window limiter that enforces a
//!    minimum duration between consecutive requests. Simple and deterministic.
//! 2. **[`TokenBucketRateLimiterLayer`]** – A token-bucket limiter that allows
//!    bursts up to a configured capacity while enforcing an average rate over
//!    time. More flexible for real-world traffic patterns.
//!
//! Both limiters support:
//! - **Keyed rate limiting**: Requests can be partitioned by Client IP (`RateLimitKeyStrategy::Ip`),
//!   authenticated identity (JWT `sub` or mTLS SAN, falling back to IP, `RateLimitKeyStrategy::Identity`),
//!   or server-wide (`RateLimitKeyStrategy::Global`).
//! - **Bounded state & fail-closed capacity**: Keyed states are tracked in thread-safe [`DashMap`] with
//!   a maximum entry cap and idle TTL cleanup to prevent unbounded memory consumption from IP spoofing /
//!   scanning. Unlike the L4 `praeco-relay-server` limiter (which routes excess unknown IPs into a shared
//!   `overflow_bucket` on saturation), this L7 middleware operates **strictly fail-closed** once `max_entries`
//!   is reached (unknown keys receive `429 Too Many Requests` without evicting existing entries).
//! - **Floating-point token precision**: Refills track fractional tokens without truncating elapsed intervals,
//!   preventing token drift.
//! - **RFC 6585 compliance**: All 429 Too Many Requests responses include a standardized `Retry-After` header.

// === Standard Library ===
use std::{
    fmt::Debug,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

// === External Crates ===
use bytes::Bytes;
use dashmap::DashMap;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode};
use pin_project::pin_project;
use tower::{Layer, Service};
#[allow(unused_imports)]
use tracing::{debug, info, trace, warn};

// === Internal Modules ===
use crate::{ServiceRespBody, SrvError};
pub use crate::configuration::RateLimitKeyStrategy;

// ============================================================================
//  RATE LIMIT KEY & EXTRACTOR
// ============================================================================

/// Identifies the client or principal being rate limited.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RateLimitKey {
    /// Authenticated user ID (e.g. from JWT `sub`).
    User(String),
    /// Authenticated client certificate Subject Alternative Name (SAN).
    ClientCert(String),
    /// Remote client IP address.
    Ip(std::net::IpAddr),
    /// Server-wide global bucket.
    Global,
}

impl std::fmt::Display for RateLimitKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User(u) => write!(f, "user:{}", u),
            Self::ClientCert(c) => write!(f, "cert:{}", c),
            Self::Ip(ip) => write!(f, "ip:{}", ip),
            Self::Global => write!(f, "global"),
        }
    }
}

/// Extracts a [`RateLimitKey`] from a request based on the selected [`RateLimitKeyStrategy`]
/// using the default `trusted_proxy_hops = 1`.
pub fn extract_rate_limit_key<ReqBody>(
    req: &Request<ReqBody>,
    strategy: RateLimitKeyStrategy,
    trust_forwarded_headers: bool,
) -> RateLimitKey {
    extract_rate_limit_key_with_hops(req, strategy, trust_forwarded_headers, 1)
}

/// Extracts a [`RateLimitKey`] from a request with an explicit `trusted_proxy_hops`
/// count for right-to-left `X-Forwarded-For` resolution.
pub fn extract_rate_limit_key_with_hops<ReqBody>(
    req: &Request<ReqBody>,
    strategy: RateLimitKeyStrategy,
    trust_forwarded_headers: bool,
    trusted_proxy_hops: usize,
) -> RateLimitKey {
    match strategy {
        RateLimitKeyStrategy::Global => RateLimitKey::Global,
        RateLimitKeyStrategy::Ip => {
            extract_ip_key(req, trust_forwarded_headers, trusted_proxy_hops)
        }
        RateLimitKeyStrategy::Identity => {
            // 1. Try JWT Claims `sub`
            if let Some(claims) = req.extensions().get::<common::Claims>()
                && !claims.sub.is_empty()
            {
                return RateLimitKey::User(claims.sub.clone());
            }
            // 2. Try mTLS client certificate SAN
            if let Some(san) = req.extensions().get::<crate::SanCertExtension>()
                && !san.0.is_empty()
            {
                return RateLimitKey::ClientCert(san.0.to_string());
            }
            // 3. Fallback to client IP
            extract_ip_key(req, trust_forwarded_headers, trusted_proxy_hops)
        }
    }
}

fn extract_ip_key<ReqBody>(
    req: &Request<ReqBody>,
    trust_forwarded_headers: bool,
    trusted_proxy_hops: usize,
) -> RateLimitKey {
    // 1. Direct TCP / QUIC / PROXY-v2 connection socket address
    if let Some(addr) = req.extensions().get::<std::net::SocketAddr>() {
        let ip = addr.ip();
        if !common::is_effectively_unspecified_ip(ip) {
            return RateLimitKey::Ip(common::canonical_client_ip(ip));
        }
    }

    // Only inspect X-Forwarded-For / X-Real-IP when explicitly configured as behind a trusted HTTP proxy
    if trust_forwarded_headers
        && let Some(ip) =
            super::ip_filter::extract_forwarded_ip_from_headers(req.headers(), trusted_proxy_hops)
    {
        return RateLimitKey::Ip(common::canonical_client_ip(ip));
    }

    RateLimitKey::Global
}

/// Borrowed representation of a [`RateLimitKey`] avoiding per-request heap allocations.
#[derive(Clone, Copy)]
enum RateLimitKeyRef<'a> {
    User(&'a str),
    ClientCertArc(&'a Arc<str>),
    ClientCertStr(&'a str),
    Ip(std::net::IpAddr),
    Global,
}

impl<'a> RateLimitKeyRef<'a> {
    fn from_owned(key: &'a RateLimitKey) -> Self {
        match key {
            RateLimitKey::User(u) => Self::User(u.as_str()),
            RateLimitKey::ClientCert(c) => Self::ClientCertStr(c.as_str()),
            RateLimitKey::Ip(ip) => Self::Ip(*ip),
            RateLimitKey::Global => Self::Global,
        }
    }
}

impl std::fmt::Display for RateLimitKeyRef<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::User(u) => write!(f, "user:{u}"),
            Self::ClientCertArc(c) => write!(f, "cert:{c}"),
            Self::ClientCertStr(c) => write!(f, "cert:{c}"),
            Self::Ip(ip) => write!(f, "ip:{ip}"),
            Self::Global => write!(f, "global"),
        }
    }
}

/// Extracts a borrowed [`RateLimitKeyRef`] from `req` without heap allocation on hot paths.
fn extract_rate_limit_key_ref<'a, ReqBody>(
    req: &'a Request<ReqBody>,
    strategy: RateLimitKeyStrategy,
    trust_forwarded_headers: bool,
    trusted_proxy_hops: usize,
) -> RateLimitKeyRef<'a> {
    match strategy {
        RateLimitKeyStrategy::Global => RateLimitKeyRef::Global,
        RateLimitKeyStrategy::Ip => {
            extract_ip_key_ref(req, trust_forwarded_headers, trusted_proxy_hops)
        }
        RateLimitKeyStrategy::Identity => {
            if let Some(claims) = req.extensions().get::<common::Claims>()
                && !claims.sub.is_empty()
            {
                return RateLimitKeyRef::User(claims.sub.as_str());
            }
            if let Some(san) = req.extensions().get::<crate::SanCertExtension>()
                && !san.0.is_empty()
            {
                return RateLimitKeyRef::ClientCertArc(&san.0);
            }
            extract_ip_key_ref(req, trust_forwarded_headers, trusted_proxy_hops)
        }
    }
}

fn extract_ip_key_ref<ReqBody>(
    req: &Request<ReqBody>,
    trust_forwarded_headers: bool,
    trusted_proxy_hops: usize,
) -> RateLimitKeyRef<'static> {
    match extract_ip_key(req, trust_forwarded_headers, trusted_proxy_hops) {
        RateLimitKey::Ip(ip) => RateLimitKeyRef::Ip(ip),
        _ => RateLimitKeyRef::Global,
    }
}

/// Partitioned concurrent rate-limit bucket map enabling zero-allocation `&str` / `Arc<str>` lookups.
struct ShardedKeyMap<V> {
    users: DashMap<Arc<str>, V>,
    certs: DashMap<Arc<str>, V>,
    ips: DashMap<std::net::IpAddr, V>,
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
            RateLimitKeyRef::Ip(ip) => self.ips.get_mut(&ip).map(|mut e| f(&mut *e)),
            RateLimitKeyRef::Global => self.global.get_mut(&()).map(|mut e| f(&mut *e)),
        }
    }

    #[inline]
    fn insert(&self, key: RateLimitKeyRef<'_>, value: V) {
        match key {
            RateLimitKeyRef::User(u) => {
                self.users.insert(Arc::from(u), value);
            }
            RateLimitKeyRef::ClientCertArc(c) => {
                self.certs.insert(Arc::clone(c), value);
            }
            RateLimitKeyRef::ClientCertStr(c) => {
                self.certs.insert(Arc::from(c), value);
            }
            RateLimitKeyRef::Ip(ip) => {
                self.ips.insert(ip, value);
            }
            RateLimitKeyRef::Global => {
                self.global.insert((), value);
            }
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
}

// ============================================================================
//  SIMPLE RATE LIMITER
// ============================================================================

#[derive(Debug)]
struct KeyedSimpleEntry {
    next_allowed: Instant,
    last_seen: Instant,
}

/// Thread-safe storage for keyed fixed-window rate limiter state.
#[derive(Clone)]
pub struct KeyedSimpleRateLimitStore {
    entries: Arc<ShardedKeyMap<KeyedSimpleEntry>>,
    max_entries: usize,
    ttl: Duration,
    last_cleanup: Arc<std::sync::Mutex<Instant>>,
}

impl KeyedSimpleRateLimitStore {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: Arc::new(ShardedKeyMap::new()),
            max_entries,
            ttl,
            last_cleanup: Arc::new(std::sync::Mutex::new(Instant::now())),
        }
    }

    pub fn check_and_record(&self, key: &RateLimitKey, limit_duration: Duration) -> Result<(), u64> {
        self.check_and_record_ref(RateLimitKeyRef::from_owned(key), limit_duration)
    }

    fn check_and_record_ref(
        &self,
        key: RateLimitKeyRef<'_>,
        limit_duration: Duration,
    ) -> Result<(), u64> {
        let now = Instant::now();
        self.maybe_cleanup(now);

        // 1. Fast path (O(1), zero-alloc for User/SAN/IP): Key is already tracked in the map
        if let Some(res) = self.entries.with_existing_mut(key, |entry| {
            if now < entry.next_allowed {
                let wait_secs = (entry.next_allowed.duration_since(now).as_secs_f64())
                    .ceil()
                    .max(1.0) as u64;
                Err(wait_secs)
            } else {
                entry.last_seen = now;
                entry.next_allowed = now + limit_duration;
                Ok(())
            }
        }) {
            return res;
        }

        // 2. Slow path for new unknown keys: enforce hard max_entries cap (Fail-Closed)
        if self.entries.len() >= self.max_entries {
            self.maybe_cleanup_when_full(now);
            if self.entries.len() >= self.max_entries {
                return Err(1);
            }
        }

        self.entries.insert(
            key,
            KeyedSimpleEntry {
                next_allowed: now + limit_duration,
                last_seen: now,
            },
        );
        Ok(())
    }

    /// Explicitly purges entries that have been inactive longer than `ttl`.
    pub fn cleanup(&self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|entry| now.duration_since(entry.last_seen) < ttl);
    }

    fn maybe_cleanup(&self, now: Instant) {
        if let Ok(mut last_cleanup) = self.last_cleanup.try_lock()
            && now.duration_since(*last_cleanup) > Duration::from_secs(10)
        {
            *last_cleanup = now;
            self.cleanup(now);
        }
    }

    fn maybe_cleanup_when_full(&self, now: Instant) {
        if let Ok(mut last_cleanup) = self.last_cleanup.try_lock()
            && now.duration_since(*last_cleanup) >= Duration::from_secs(1)
        {
            *last_cleanup = now;
            let ttl = self.ttl;
            self.entries.retain(|entry| {
                now.duration_since(entry.last_seen) < ttl && now < entry.next_allowed
            });
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// A fixed-window rate limiter layer.
#[derive(Clone)]
pub struct SimpleRateLimiterLayer {
    limit_duration: Duration,
    key_by: RateLimitKeyStrategy,
    max_entries: usize,
    ttl: Duration,
    trust_forwarded_headers: bool,
    trusted_proxy_hops: usize,
    server_name: &'static str,
}

impl SimpleRateLimiterLayer {
    /// Creates a new `SimpleRateLimiterLayer` with default `Identity` keying.
    pub fn new(per: Duration, server_name: &'static str) -> Self {
        Self::with_config(
            per,
            RateLimitKeyStrategy::Identity,
            10_000,
            Duration::from_secs(300),
            server_name,
        )
    }

    /// Creates a `SimpleRateLimiterLayer` with custom keying, capacity, and TTL settings.
    pub fn with_config(
        per: Duration,
        key_by: RateLimitKeyStrategy,
        max_entries: usize,
        ttl: Duration,
        server_name: &'static str,
    ) -> Self {
        Self {
            limit_duration: per,
            key_by,
            max_entries,
            ttl,
            trust_forwarded_headers: false,
            trusted_proxy_hops: 1,
            server_name,
        }
    }

    /// Sets whether to trust `X-Forwarded-For` / `X-Real-IP` headers when the socket IP is unspecified.
    pub fn with_trust_forwarded_headers(mut self, trust: bool) -> Self {
        self.trust_forwarded_headers = trust;
        self
    }

    /// Sets how many trusted reverse-proxy hops are skipped from the right of `X-Forwarded-For` (default: `1`).
    pub fn with_trusted_proxy_hops(mut self, hops: usize) -> Self {
        self.trusted_proxy_hops = hops;
        self
    }
}

impl<S> Layer<S> for SimpleRateLimiterLayer {
    type Service = SimpleRateLimiterService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        SimpleRateLimiterService::with_config(
            inner,
            self.limit_duration,
            self.key_by,
            self.max_entries,
            self.ttl,
            self.server_name,
        )
        .with_trust_forwarded_headers(self.trust_forwarded_headers)
        .with_trusted_proxy_hops(self.trusted_proxy_hops)
    }
}

/// Service that enforces the simple fixed-window rate limit.
#[derive(Clone)]
pub struct SimpleRateLimiterService<S> {
    inner: S,
    store: KeyedSimpleRateLimitStore,
    limit_duration: Duration,
    key_by: RateLimitKeyStrategy,
    trust_forwarded_headers: bool,
    trusted_proxy_hops: usize,
    server_name: &'static str,
}

impl<S> SimpleRateLimiterService<S> {
    pub fn new(inner: S, per: Duration, server_name: &'static str) -> Self {
        Self::with_config(
            inner,
            per,
            RateLimitKeyStrategy::Identity,
            10_000,
            Duration::from_secs(300),
            server_name,
        )
    }

    pub fn with_config(
        inner: S,
        per: Duration,
        key_by: RateLimitKeyStrategy,
        max_entries: usize,
        ttl: Duration,
        server_name: &'static str,
    ) -> Self {
        Self {
            inner,
            store: KeyedSimpleRateLimitStore::new(max_entries, ttl),
            limit_duration: per,
            key_by,
            trust_forwarded_headers: false,
            trusted_proxy_hops: 1,
            server_name,
        }
    }

    pub fn with_trust_forwarded_headers(mut self, trust: bool) -> Self {
        self.trust_forwarded_headers = trust;
        self
    }

    pub fn with_trusted_proxy_hops(mut self, hops: usize) -> Self {
        self.trusted_proxy_hops = hops;
        self
    }
}

#[pin_project(project = SimpleRateLimitFutureProj)]
pub enum SimpleRateLimitFuture<F> {
    Allowed {
        #[pin]
        inner: F,
    },
    Blocked {
        response: Option<Response<ServiceRespBody>>,
    },
}

impl<F, E> Future for SimpleRateLimitFuture<F>
where
    F: Future<Output = Result<Response<ServiceRespBody>, E>>,
{
    type Output = Result<Response<ServiceRespBody>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            SimpleRateLimitFutureProj::Allowed { inner } => inner.poll(cx),
            SimpleRateLimitFutureProj::Blocked { response } => crate::poll_ready_response(response),
        }
    }
}

impl<S, ReqBody> Service<Request<ReqBody>> for SimpleRateLimiterService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ServiceRespBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response<ServiceRespBody>;
    type Error = S::Error;
    type Future = SimpleRateLimitFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let key = extract_rate_limit_key_ref(
            &req,
            self.key_by,
            self.trust_forwarded_headers,
            self.trusted_proxy_hops,
        );
        let server_name = self.server_name;

        match self.store.check_and_record_ref(key, self.limit_duration) {
            Ok(()) => {
                trace!("{}: Allowed request for key {}", server_name, key);
                let fut = self.inner.call(req);
                SimpleRateLimitFuture::Allowed { inner: fut }
            }
            Err(retry_after_secs) => {
                crate::configuration::ServerMetrics::inc_rate_limited(server_name);
                warn!("{}: Too Many Requests for key {} (simple limiter)", server_name, key);
                let body: ServiceRespBody = Full::new(Bytes::from_static(b"Too Many Requests"))
                    .map_err(SrvError::from)
                    .boxed();

                let mut response = Response::new(body);
                *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                response.headers_mut().insert(
                    hyper::header::RETRY_AFTER,
                    hyper::header::HeaderValue::from(retry_after_secs),
                );
                SimpleRateLimitFuture::Blocked {
                    response: Some(response),
                }
            }
        }
    }
}

// ============================================================================
//  TOKEN BUCKET RATE LIMITER
// ============================================================================

#[derive(Debug)]
struct KeyedBucketEntry {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

/// Thread-safe storage for keyed token-bucket rate limiter states.
#[derive(Clone)]
pub struct KeyedTokenBucketStore {
    entries: Arc<ShardedKeyMap<KeyedBucketEntry>>,
    max_entries: usize,
    ttl: Duration,
    last_cleanup: Arc<std::sync::Mutex<Instant>>,
}

impl KeyedTokenBucketStore {
    pub fn new(max_entries: usize, ttl: Duration) -> Self {
        Self {
            entries: Arc::new(ShardedKeyMap::new()),
            max_entries,
            ttl,
            last_cleanup: Arc::new(std::sync::Mutex::new(Instant::now())),
        }
    }

    pub fn try_consume(
        &self,
        key: &RateLimitKey,
        capacity: usize,
        refill_tokens: usize,
        interval: Duration,
    ) -> Result<(), u64> {
        self.try_consume_ref(
            RateLimitKeyRef::from_owned(key),
            capacity,
            refill_tokens,
            interval,
        )
    }

    fn try_consume_ref(
        &self,
        key: RateLimitKeyRef<'_>,
        capacity: usize,
        refill_tokens: usize,
        interval: Duration,
    ) -> Result<(), u64> {
        let now = Instant::now();
        let cap_f64 = capacity as f64;
        let rate = refill_tokens as f64 / interval.as_secs_f64();

        self.maybe_cleanup(now);

        // 1. Fast path (O(1), zero-alloc for User/SAN/IP): Key is already tracked in the map
        if let Some(res) = self.entries.with_existing_mut(key, |entry| {
            let elapsed = now.duration_since(entry.last_refill);
            let added = elapsed.as_secs_f64() * rate;
            let new_tokens = (entry.tokens + added).min(cap_f64);

            if new_tokens >= 1.0 {
                entry.tokens = new_tokens - 1.0;
                entry.last_refill = now;
                entry.last_seen = now;
                Ok(())
            } else {
                let needed = 1.0 - new_tokens;
                let retry_after_secs = (needed / rate).ceil().max(1.0) as u64;
                Err(retry_after_secs)
            }
        }) {
            return res;
        }

        // 2. Slow path for new unknown keys: enforce hard max_entries cap (Fail-Closed)
        if self.entries.len() >= self.max_entries {
            self.maybe_cleanup_when_full(now, cap_f64, rate);
            if self.entries.len() >= self.max_entries {
                return Err(1);
            }
        }

        if cap_f64 >= 1.0 {
            self.entries.insert(
                key,
                KeyedBucketEntry {
                    tokens: cap_f64 - 1.0,
                    last_refill: now,
                    last_seen: now,
                },
            );
            Ok(())
        } else {
            Err(1)
        }
    }

    /// Explicitly purges entries that have been inactive longer than `ttl`.
    pub fn cleanup(&self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|entry| now.duration_since(entry.last_seen) < ttl);
    }

    fn maybe_cleanup(&self, now: Instant) {
        if let Ok(mut last_cleanup) = self.last_cleanup.try_lock()
            && now.duration_since(*last_cleanup) > Duration::from_secs(10)
        {
            *last_cleanup = now;
            self.cleanup(now);
        }
    }

    fn maybe_cleanup_when_full(&self, now: Instant, cap_f64: f64, rate: f64) {
        if let Ok(mut last_cleanup) = self.last_cleanup.try_lock()
            && now.duration_since(*last_cleanup) >= Duration::from_secs(1)
        {
            *last_cleanup = now;
            let ttl = self.ttl;
            self.entries.retain(|entry| {
                let within_ttl = now.duration_since(entry.last_seen) < ttl;
                let refilled =
                    entry.tokens + now.duration_since(entry.last_refill).as_secs_f64() * rate;
                within_ttl && (rate <= 0.0 || refilled < cap_f64)
            });
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// A token bucket rate limiter layer.
#[derive(Clone)]
pub struct TokenBucketRateLimiterLayer {
    capacity: usize,
    refill_tokens: usize,
    interval: Duration,
    key_by: RateLimitKeyStrategy,
    max_entries: usize,
    ttl: Duration,
    trust_forwarded_headers: bool,
    trusted_proxy_hops: usize,
    server_name: &'static str,
}

impl TokenBucketRateLimiterLayer {
    /// Creates a new `TokenBucketRateLimiterLayer` with default `Identity` keying.
    pub fn new(
        capacity: usize,
        refill_tokens: usize,
        interval: Duration,
        server_name: &'static str,
    ) -> Self {
        Self::with_config(
            capacity,
            refill_tokens,
            interval,
            RateLimitKeyStrategy::Identity,
            10_000,
            Duration::from_secs(300),
            server_name,
        )
    }

    /// Creates a `TokenBucketRateLimiterLayer` with custom keying, capacity, and TTL settings.
    pub fn with_config(
        capacity: usize,
        refill_tokens: usize,
        interval: Duration,
        key_by: RateLimitKeyStrategy,
        max_entries: usize,
        ttl: Duration,
        server_name: &'static str,
    ) -> Self {
        Self {
            capacity,
            refill_tokens,
            interval,
            key_by,
            max_entries,
            ttl,
            trust_forwarded_headers: false,
            trusted_proxy_hops: 1,
            server_name,
        }
    }

    /// Sets whether to trust `X-Forwarded-For` / `X-Real-IP` headers when the socket IP is unspecified.
    pub fn with_trust_forwarded_headers(mut self, trust: bool) -> Self {
        self.trust_forwarded_headers = trust;
        self
    }

    /// Sets how many trusted reverse-proxy hops are skipped from the right of `X-Forwarded-For` (default: `1`).
    pub fn with_trusted_proxy_hops(mut self, hops: usize) -> Self {
        self.trusted_proxy_hops = hops;
        self
    }
}

impl<S> Layer<S> for TokenBucketRateLimiterLayer {
    type Service = TokenBucketRateLimiterService<S>;
    fn layer(&self, inner: S) -> Self::Service {
        TokenBucketRateLimiterService::with_config(
            inner,
            self.capacity,
            self.refill_tokens,
            self.interval,
            self.key_by,
            self.max_entries,
            self.ttl,
            self.server_name,
        )
        .with_trust_forwarded_headers(self.trust_forwarded_headers)
        .with_trusted_proxy_hops(self.trusted_proxy_hops)
    }
}

/// Service that enforces the token-bucket rate limit.
#[derive(Clone)]
pub struct TokenBucketRateLimiterService<S> {
    inner: S,
    store: KeyedTokenBucketStore,
    capacity: usize,
    refill_tokens: usize,
    interval: Duration,
    key_by: RateLimitKeyStrategy,
    trust_forwarded_headers: bool,
    trusted_proxy_hops: usize,
    server_name: &'static str,
}

impl<S> TokenBucketRateLimiterService<S> {
    pub fn new(
        inner: S,
        capacity: usize,
        refill_tokens: usize,
        interval: Duration,
        server_name: &'static str,
    ) -> Self {
        Self::with_config(
            inner,
            capacity,
            refill_tokens,
            interval,
            RateLimitKeyStrategy::Identity,
            10_000,
            Duration::from_secs(300),
            server_name,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_config(
        inner: S,
        capacity: usize,
        refill_tokens: usize,
        interval: Duration,
        key_by: RateLimitKeyStrategy,
        max_entries: usize,
        ttl: Duration,
        server_name: &'static str,
    ) -> Self {
        Self {
            inner,
            store: KeyedTokenBucketStore::new(max_entries, ttl),
            capacity,
            refill_tokens,
            interval,
            key_by,
            trust_forwarded_headers: false,
            trusted_proxy_hops: 1,
            server_name,
        }
    }

    pub fn with_trust_forwarded_headers(mut self, trust: bool) -> Self {
        self.trust_forwarded_headers = trust;
        self
    }

    pub fn with_trusted_proxy_hops(mut self, hops: usize) -> Self {
        self.trusted_proxy_hops = hops;
        self
    }
}

#[pin_project(project = TokenBucketRateLimitFutureProj)]
pub enum TokenBucketRateLimitFuture<F> {
    Allowed {
        #[pin]
        inner: F,
    },
    Blocked {
        response: Option<Response<ServiceRespBody>>,
    },
}

impl<F, E> Future for TokenBucketRateLimitFuture<F>
where
    F: Future<Output = Result<Response<ServiceRespBody>, E>>,
{
    type Output = Result<Response<ServiceRespBody>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            TokenBucketRateLimitFutureProj::Allowed { inner } => inner.poll(cx),
            TokenBucketRateLimitFutureProj::Blocked { response } => {
                crate::poll_ready_response(response)
            }
        }
    }
}

impl<S, ReqBody> Service<Request<ReqBody>> for TokenBucketRateLimiterService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ServiceRespBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
{
    type Response = Response<ServiceRespBody>;
    type Error = S::Error;
    type Future = TokenBucketRateLimitFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let key = extract_rate_limit_key_ref(
            &req,
            self.key_by,
            self.trust_forwarded_headers,
            self.trusted_proxy_hops,
        );
        let server_name = self.server_name;

        match self.store.try_consume_ref(key, self.capacity, self.refill_tokens, self.interval) {
            Ok(()) => {
                debug!(
                    "{}: Token consumed for key {} (bucket limiter)",
                    server_name, key
                );
                let fut = self.inner.call(req);
                TokenBucketRateLimitFuture::Allowed { inner: fut }
            }
            Err(retry_after_secs) => {
                crate::configuration::ServerMetrics::inc_rate_limited(server_name);
                warn!(
                    "{}: Too Many Requests for key {} – bucket exhausted (bucket limiter)",
                    server_name, key
                );
                let body: ServiceRespBody = Full::new(Bytes::from_static(b"Too Many Requests"))
                    .map_err(SrvError::from)
                    .boxed();

                let mut response = Response::new(body);
                *response.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                response.headers_mut().insert(
                    hyper::header::RETRY_AFTER,
                    hyper::header::HeaderValue::from(retry_after_secs),
                );
                TokenBucketRateLimitFuture::Blocked {
                    response: Some(response),
                }
            }
        }
    }
}

// ============================================================================
//  UNIT TESTS
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    #[derive(Clone)]
    struct DummyOkService;

    impl Service<Request<Full<Bytes>>> for DummyOkService {
        type Response = Response<ServiceRespBody>;
        type Error = std::convert::Infallible;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _req: Request<Full<Bytes>>) -> Self::Future {
            let body: ServiceRespBody = Full::new(Bytes::from("OK")).map_err(SrvError::from).boxed();
            std::future::ready(Ok(Response::new(body)))
        }
    }

    #[tokio::test]
    async fn test_token_bucket_per_ip_isolation() {
        let svc = DummyOkService;
        let mut limiter = TokenBucketRateLimiterService::with_config(
            svc,
            2, // capacity = 2
            1, // refill = 1
            Duration::from_secs(60), // interval = 60s
            RateLimitKeyStrategy::Ip,
            100,
            Duration::from_secs(300),
            "test_server",
        );

        let ip_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 12345);
        let ip_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 54321);

        // Client A consumes token 1
        let mut req_a1 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req_a1.extensions_mut().insert(ip_a);
        let resp = limiter.call(req_a1).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Client A consumes token 2
        let mut req_a2 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req_a2.extensions_mut().insert(ip_a);
        let resp = limiter.call(req_a2).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // Client A is out of tokens -> 429 Too Many Requests with Retry-After
        let mut req_a3 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req_a3.extensions_mut().insert(ip_a);
        let resp = limiter.call(req_a3).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().contains_key(hyper::header::RETRY_AFTER));

        // Client B was NOT blocked because rate limiting is keyed per IP!
        let mut req_b1 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req_b1.extensions_mut().insert(ip_b);
        let resp = limiter.call(req_b1).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_token_bucket_per_identity_isolation() {

        let svc = DummyOkService;
        let mut limiter = TokenBucketRateLimiterService::with_config(
            svc,
            1, // capacity = 1
            1,
            Duration::from_secs(60),
            RateLimitKeyStrategy::Identity,
            100,
            Duration::from_secs(300),
            "test_server",
        );

        let claims_user1 = common::Claims::new("user-uuid-1", "praeco-idp", 9_999_999_999)
            .with_audience("admin-dashboard")
            .with_oids(["1"]);

        let claims_user2 = common::Claims::new("user-uuid-2", "praeco-idp", 9_999_999_999)
            .with_audience("admin-dashboard")
            .with_oids(["1"]);

        // User 1 consumes their single token
        let mut req1 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req1.extensions_mut().insert(claims_user1.clone());
        let resp = limiter.call(req1).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // User 1 is blocked on second request
        let mut req2 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req2.extensions_mut().insert(claims_user1);
        let resp = limiter.call(req2).await.unwrap();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);

        // User 2 has their own bucket and succeeds
        let mut req3 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req3.extensions_mut().insert(claims_user2);
        let resp = limiter.call(req3).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_simple_rate_limiter_retry_after() {

        let svc = DummyOkService;
        let mut limiter = SimpleRateLimiterService::with_config(
            svc,
            Duration::from_secs(5),
            RateLimitKeyStrategy::Global,
            100,
            Duration::from_secs(300),
            "test_server",
        );

        let req1 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        let resp1 = limiter.call(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        let req2 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        let resp2 = limiter.call(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);

        let retry_header = resp2.headers().get(hyper::header::RETRY_AFTER).unwrap().to_str().unwrap();
        let wait_secs: u64 = retry_header.parse().unwrap();
        assert!((1..=5).contains(&wait_secs));
    }

    #[test]
    fn test_token_bucket_float_refill_precision() {
        let store = KeyedTokenBucketStore::new(100, Duration::from_secs(300));
        let key = RateLimitKey::User("alice".to_string());

        // Capacity 1, refill 10 tokens per 1 second (1 token per 100ms)
        assert!(store.try_consume(&key, 1, 10, Duration::from_secs(1)).is_ok());

        // Immediately exhausted
        assert!(store.try_consume(&key, 1, 10, Duration::from_secs(1)).is_err());

        // Wait 120ms (enough for 1.2 tokens)
        std::thread::sleep(Duration::from_millis(120));

        // Must succeed without discarding fractional time!
        assert!(store.try_consume(&key, 1, 10, Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn test_store_pruning_lifecycle() {
        let store = KeyedTokenBucketStore::new(5, Duration::from_millis(50));
        let key1 = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));
        let key2 = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(2, 2, 2, 2)));

        assert!(store.try_consume(&key1, 10, 1, Duration::from_secs(1)).is_ok());
        assert!(store.try_consume(&key2, 10, 1, Duration::from_secs(1)).is_ok());
        assert_eq!(store.len(), 2);

        // Sleep to exceed 50ms TTL
        std::thread::sleep(Duration::from_millis(60));

        // Running cleanup prunes stale entries
        store.cleanup(Instant::now());
        assert_eq!(store.len(), 0);
    }

    #[tokio::test]
    async fn test_untrusted_forwarded_headers_ignored_by_default() {
        let svc = DummyOkService;
        let mut limiter = TokenBucketRateLimiterService::with_config(
            svc,
            1, // capacity = 1
            1,
            Duration::from_secs(60),
            RateLimitKeyStrategy::Ip,
            100,
            Duration::from_secs(300),
            "test_server",
        );

        let real_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), 4000);

        // Request 1 with spoofed X-Forwarded-For consumes the real peer's token
        let mut req1 = Request::builder()
            .uri("/")
            .header("x-forwarded-for", "203.0.113.1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req1.extensions_mut().insert(real_peer);
        let resp1 = limiter.call(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // Request 2 from the same peer with a DIFFERENT spoofed X-Forwarded-For must still be blocked!
        let mut req2 = Request::builder()
            .uri("/")
            .header("x-forwarded-for", "203.0.113.2")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req2.extensions_mut().insert(real_peer);
        let resp2 = limiter.call(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn test_store_max_entries_fail_closed_without_eviction() {
        let store = KeyedTokenBucketStore::new(2, Duration::from_secs(300));
        let key1 = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let key2 = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        let key3 = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));

        // Fill up to max_entries = 2 (each with capacity = 2)
        assert!(store.try_consume(&key1, 2, 1, Duration::from_secs(60)).is_ok());
        assert!(store.try_consume(&key2, 2, 1, Duration::from_secs(60)).is_ok());
        assert_eq!(store.len(), 2);

        // New unknown key3 must be rejected (Fail-Closed) when store is at capacity
        assert_eq!(store.try_consume(&key3, 2, 1, Duration::from_secs(60)), Err(1));
        assert_eq!(store.len(), 2);

        // Existing key1 was NOT evicted and still has its second token available
        assert!(store.try_consume(&key1, 2, 1, Duration::from_secs(60)).is_ok());
        // Third request on key1 is now rate-limited as expected
        assert!(store.try_consume(&key1, 2, 1, Duration::from_secs(60)).is_err());
    }

    #[tokio::test]
    async fn test_trusted_forwarded_headers_uses_rightmost_hop_and_blocks_leftmost_spoofing() {
        let svc = DummyOkService;
        let mut limiter = TokenBucketRateLimiterService::with_config(
            svc,
            1, // capacity = 1
            1,
            Duration::from_secs(60),
            RateLimitKeyStrategy::Ip,
            100,
            Duration::from_secs(300),
            "test_server",
        )
        .with_trust_forwarded_headers(true);

        let unspecified_peer: SocketAddr = "0.0.0.0:0".parse().unwrap();

        // Request 1: attacker spoofs leftmost XFF (203.0.113.1), proxy appends real client 198.51.100.7
        let mut req1 = Request::builder()
            .uri("/")
            .header("x-forwarded-for", "203.0.113.1, 198.51.100.7")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req1.extensions_mut().insert(unspecified_peer);
        let resp1 = limiter.call(req1).await.unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // Request 2: attacker rotates leftmost XFF (203.0.113.2), proxy still appends 198.51.100.7 -> 429!
        let mut req2 = Request::builder()
            .uri("/")
            .header("x-forwarded-for", "203.0.113.2, 198.51.100.7")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req2.extensions_mut().insert(unspecified_peer);
        let resp2 = limiter.call(req2).await.unwrap();
        assert_eq!(resp2.status(), StatusCode::TOO_MANY_REQUESTS);
    }

    #[test]
    fn test_rejected_requests_do_not_pin_stale_entries_across_ttl() {
        let store = KeyedTokenBucketStore::new(2, Duration::from_millis(40));
        let key1 = RateLimitKey::Ip(IpAddr::V4(Ipv4Addr::new(10, 1, 1, 1)));

        // Consume the single token (refill = 1 per 60s so it stays exhausted)
        assert!(store.try_consume(&key1, 1, 1, Duration::from_secs(60)).is_ok());
        assert!(store.try_consume(&key1, 1, 1, Duration::from_secs(60)).is_err());

        // Sleep past the 40ms TTL while issuing rejected requests
        std::thread::sleep(Duration::from_millis(25));
        assert!(store.try_consume(&key1, 1, 1, Duration::from_secs(60)).is_err());
        std::thread::sleep(Duration::from_millis(25));
        assert!(store.try_consume(&key1, 1, 1, Duration::from_secs(60)).is_err());

        // Because rejected requests do not refresh last_seen, cleanup evicts the stale entry
        store.cleanup(Instant::now());
        assert_eq!(store.len(), 0);
    }

    #[tokio::test]
    async fn test_g03_zero_alloc_client_cert_san_and_user_identity_isolation() {
        let mut tb_limiter = TokenBucketRateLimiterService::with_config(
            DummyOkService,
            1,
            1,
            Duration::from_secs(60),
            RateLimitKeyStrategy::Identity,
            100,
            Duration::from_secs(300),
            "test_g03_tb",
        );

        let mut req_d1 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req_d1
            .extensions_mut()
            .insert(crate::SanCertExtension(Arc::from("device-1.internal")));
        assert_eq!(tb_limiter.call(req_d1).await.unwrap().status(), StatusCode::OK);

        let mut req_d1_again = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req_d1_again
            .extensions_mut()
            .insert(crate::SanCertExtension(Arc::from("device-1.internal")));
        let blocked = tb_limiter.call(req_d1_again).await.unwrap();
        assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(blocked.headers().contains_key(hyper::header::RETRY_AFTER));

        let mut req_d2 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        req_d2
            .extensions_mut()
            .insert(crate::SanCertExtension(Arc::from("device-2.internal")));
        assert_eq!(tb_limiter.call(req_d2).await.unwrap().status(), StatusCode::OK);

        let mut simple_limiter = SimpleRateLimiterService::with_config(
            DummyOkService,
            Duration::from_secs(5),
            RateLimitKeyStrategy::Identity,
            100,
            Duration::from_secs(300),
            "test_g03_simple",
        );
        let mut s_d1 = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        s_d1.extensions_mut()
            .insert(crate::SanCertExtension(Arc::from("device-1.internal")));
        assert_eq!(simple_limiter.call(s_d1).await.unwrap().status(), StatusCode::OK);

        let mut s_d1_again = Request::builder().uri("/").body(Full::new(Bytes::new())).unwrap();
        s_d1_again
            .extensions_mut()
            .insert(crate::SanCertExtension(Arc::from("device-1.internal")));
        let s_blocked = simple_limiter.call(s_d1_again).await.unwrap();
        assert_eq!(s_blocked.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(s_blocked.headers().contains_key(hyper::header::RETRY_AFTER));
    }

    #[test]
    fn test_dual_stack_mapped_unspecified_socket_falls_through_to_xff() {
        let mut req = Request::builder()
            .uri("/api")
            .header("x-forwarded-for", "198.51.100.42")
            .body(Full::new(Bytes::new()))
            .unwrap();
        req.extensions_mut()
            .insert("[::ffff:0.0.0.0]:0".parse::<std::net::SocketAddr>().unwrap());

        assert_eq!(
            extract_rate_limit_key(&req, RateLimitKeyStrategy::Ip, true),
            RateLimitKey::Ip("198.51.100.42".parse().unwrap())
        );
        assert_eq!(
            extract_rate_limit_key(&req, RateLimitKeyStrategy::Ip, false),
            RateLimitKey::Global
        );
    }
}
