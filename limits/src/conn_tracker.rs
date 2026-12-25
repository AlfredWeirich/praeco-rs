//! Global and per-IP connection tracking with RAII guards.
//!
//! Prevents TCP/QUIC socket exhaustion, file-descriptor leaks, and Slowloris-style
//! denial of service using atomic global counters, per-canonical-IP `DashMap` tracking
//! (unwrapping IPv4-mapped IPv6 and masking IPv6 to `/64` via `praeco-common`),
//! hot-reloadable limits, and late peer IP binding for HAProxy PROXY-Protocol v2.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use praeco_common::canonical_client_ip;

/// Error returned when acquiring a connection permit fails due to configured limits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AcquireError {
    /// The global connection limit has been reached.
    #[error("Global connection limit reached ({current} >= {max})")]
    GlobalLimitReached {
        /// Active connection count observed when the permit was requested.
        current: usize,
        /// Configured global maximum connection count.
        max: usize,
    },

    /// The per-IP connection limit has been reached for the specified canonical client IP.
    #[error("Per-IP connection limit reached for {ip} ({current} >= {max})")]
    IpLimitReached {
        /// Canonicalized client IP address (IPv4 or IPv6 `/64` prefix).
        ip: IpAddr,
        /// Active connection count for `ip` when the permit was requested.
        current: usize,
        /// Configured per-IP maximum connection count.
        max: usize,
    },
}

/// Controls how unspecified addresses (`0.0.0.0`, `::`, `::ffff:0.0.0.0`) are treated
/// with respect to per-IP connection limits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnspecifiedIpPolicy {
    /// Skip per-IP tracking for unspecified addresses (only enforce the global limit).
    ///
    /// Appropriate when reverse-proxied or tunneled connections initially arrive with an
    /// unspecified peer address before [`ConnectionGuard::bind_ip`] resolves the real client IP.
    #[default]
    SkipPerIp,

    /// Enforce per-IP limits even for unspecified addresses (treating them like any other key).
    CountPerIp,
}

/// Optional observability hook receiving connection lifecycle events from [`ConnectionTracker`].
pub trait ConnectionMetrics: Send + Sync + 'static {
    /// Called after a connection permit is acquired.
    fn on_accepted(&self) {}
    /// Called when an active [`ConnectionGuard`] is dropped.
    fn on_released(&self) {}
    /// Called when a connection is rejected due to the global cap.
    fn on_rejected_global(&self) {}
    /// Called when a connection is rejected due to the per-IP cap.
    fn on_rejected_ip(&self) {}
}

struct TrackerInner {
    current_connections: AtomicUsize,
    max_connections: AtomicUsize,
    ip_counts: DashMap<IpAddr, usize>,
    max_connections_per_ip: AtomicUsize,
    unspecified_policy: UnspecifiedIpPolicy,
    metrics: Option<Arc<dyn ConnectionMetrics>>,
}

/// Tracks active connections globally and per canonical client IP using RAII permits.
///
/// Cloning a [`ConnectionTracker`] is an `O(1)` atomic reference-count increment sharing
/// the same counters and limits.
#[derive(Clone)]
pub struct ConnectionTracker {
    inner: Arc<TrackerInner>,
}

impl fmt::Debug for ConnectionTracker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionTracker")
            .field("current_connections", &self.current_connections())
            .field("max_connections", &self.max_connections())
            .field("max_connections_per_ip", &self.max_connections_per_ip())
            .field("tracked_ips", &self.tracked_ip_count())
            .field("unspecified_policy", &self.inner.unspecified_policy)
            .finish()
    }
}

impl ConnectionTracker {
    /// Creates a new [`ConnectionTracker`] with [`UnspecifiedIpPolicy::SkipPerIp`] and
    /// no metrics observer.
    pub fn new(max_connections: usize, max_connections_per_ip: usize) -> Self {
        Self::with_options(
            max_connections,
            max_connections_per_ip,
            UnspecifiedIpPolicy::SkipPerIp,
            None,
        )
    }

    /// Creates a new [`ConnectionTracker`] with explicit [`UnspecifiedIpPolicy`] and
    /// an optional [`ConnectionMetrics`] hook.
    pub fn with_options(
        max_connections: usize,
        max_connections_per_ip: usize,
        unspecified_policy: UnspecifiedIpPolicy,
        metrics: Option<Arc<dyn ConnectionMetrics>>,
    ) -> Self {
        Self {
            inner: Arc::new(TrackerInner {
                current_connections: AtomicUsize::new(0),
                max_connections: AtomicUsize::new(max_connections),
                ip_counts: DashMap::new(),
                max_connections_per_ip: AtomicUsize::new(max_connections_per_ip),
                unspecified_policy,
                metrics,
            }),
        }
    }

    /// Dynamically updates the global and per-IP connection limits in place (e.g. on `SIGHUP`)
    /// without losing active connection counters.
    pub fn update_limits(&self, max_connections: usize, max_connections_per_ip: usize) {
        self.inner
            .max_connections
            .store(max_connections, Ordering::SeqCst);
        self.inner
            .max_connections_per_ip
            .store(max_connections_per_ip, Ordering::SeqCst);
    }

    /// Returns `true` if `canonical_ip` should be counted in `ip_counts`.
    #[inline]
    fn should_track_ip(&self, canonical_ip: IpAddr) -> bool {
        match self.inner.unspecified_policy {
            UnspecifiedIpPolicy::SkipPerIp => !canonical_ip.is_unspecified(),
            UnspecifiedIpPolicy::CountPerIp => true,
        }
    }

    /// Attempts to increment the per-IP counter for `canonical_ip` without ever leaking
    /// zero-count entries into `ip_counts` (even when `max_per_ip == 0`).
    fn try_increment_ip(&self, canonical_ip: IpAddr, max_per_ip: usize) -> Result<(), AcquireError> {
        if max_per_ip == 0 {
            let current = self
                .inner
                .ip_counts
                .get(&canonical_ip)
                .map(|v| *v)
                .unwrap_or(0);
            return Err(AcquireError::IpLimitReached {
                ip: canonical_ip,
                current,
                max: 0,
            });
        }

        match self.inner.ip_counts.entry(canonical_ip) {
            Entry::Occupied(mut occ) => {
                let cur = *occ.get();
                if cur >= max_per_ip {
                    return Err(AcquireError::IpLimitReached {
                        ip: canonical_ip,
                        current: cur,
                        max: max_per_ip,
                    });
                }
                *occ.get_mut() = cur + 1;
                Ok(())
            }
            Entry::Vacant(vac) => {
                vac.insert(1);
                Ok(())
            }
        }
    }

    /// Attempts to acquire a connection permit for an optional client IP address.
    ///
    /// If `ip` is `Some(addr)`, the address is canonicalized via [`canonical_client_ip`]
    /// (unwrapping IPv4-mapped IPv6 and masking IPv6 to `/64`).
    ///
    /// # Errors
    ///
    /// Returns [`AcquireError::GlobalLimitReached`] or [`AcquireError::IpLimitReached`].
    pub fn acquire(&self, ip: Option<IpAddr>) -> Result<ConnectionGuard, AcquireError> {
        let canonical = ip.map(canonical_client_ip);
        let max_connections = self.max_connections();
        let max_connections_per_ip = self.max_connections_per_ip();

        // 1. Atomically reserve a global connection slot.
        let current = self
            .inner
            .current_connections
            .fetch_add(1, Ordering::SeqCst);
        if current >= max_connections {
            self.inner
                .current_connections
                .fetch_sub(1, Ordering::SeqCst);
            if let Some(m) = &self.inner.metrics {
                m.on_rejected_global();
            }
            return Err(AcquireError::GlobalLimitReached {
                current,
                max: max_connections,
            });
        }

        // 2. Reserve a per-IP slot (rolling back the global slot on failure).
        let tracked_ip = match canonical {
            Some(ip_addr) if self.should_track_ip(ip_addr) => {
                if let Err(err) = self.try_increment_ip(ip_addr, max_connections_per_ip) {
                    self.inner
                        .current_connections
                        .fetch_sub(1, Ordering::SeqCst);
                    if let Some(m) = &self.inner.metrics {
                        m.on_rejected_ip();
                    }
                    return Err(err);
                }
                Some(ip_addr)
            }
            _ => None,
        };

        if let Some(m) = &self.inner.metrics {
            m.on_accepted();
        }

        Ok(ConnectionGuard {
            tracker: self.clone(),
            tracked_ip,
        })
    }

    /// Convenience wrapper around [`Self::acquire`] for callers that always have a peer IP.
    ///
    /// # Errors
    ///
    /// Returns [`AcquireError::GlobalLimitReached`] or [`AcquireError::IpLimitReached`].
    pub fn acquire_ip(&self, ip: IpAddr) -> Result<ConnectionGuard, AcquireError> {
        self.acquire(Some(ip))
    }

    fn release(&self, tracked_ip: Option<IpAddr>) {
        self.inner
            .current_connections
            .fetch_sub(1, Ordering::SeqCst);
        if let Some(m) = &self.inner.metrics {
            m.on_released();
        }
        if let Some(ip_addr) = tracked_ip
            && let Entry::Occupied(mut occ) = self.inner.ip_counts.entry(ip_addr)
        {
            let count = occ.get_mut();
            if *count <= 1 {
                occ.remove();
            } else {
                *count -= 1;
            }
        }
    }

    /// Returns the current number of active connections across all clients.
    pub fn current_connections(&self) -> usize {
        self.inner.current_connections.load(Ordering::SeqCst)
    }

    /// Returns the active connection count for the canonicalized `ip`.
    pub fn connections_for_ip(&self, ip: IpAddr) -> usize {
        let canonical = canonical_client_ip(ip);
        self.inner
            .ip_counts
            .get(&canonical)
            .map(|v| *v)
            .unwrap_or(0)
    }

    /// Returns the number of distinct canonical IP entries currently tracked in memory.
    pub fn tracked_ip_count(&self) -> usize {
        self.inner.ip_counts.len()
    }

    /// Returns the configured global maximum number of connections.
    pub fn max_connections(&self) -> usize {
        self.inner.max_connections.load(Ordering::SeqCst)
    }

    /// Returns the configured maximum number of connections per canonical IP.
    pub fn max_connections_per_ip(&self) -> usize {
        self.inner.max_connections_per_ip.load(Ordering::SeqCst)
    }
}

/// RAII guard holding an active connection permit. Automatically decrements global and
/// per-IP counters (and cleans up zero-count IP map entries) on drop.
#[derive(Debug)]
pub struct ConnectionGuard {
    tracker: ConnectionTracker,
    tracked_ip: Option<IpAddr>,
}

impl ConnectionGuard {
    /// Returns the canonical client IP currently bound to this guard, if any.
    pub fn bound_ip(&self) -> Option<IpAddr> {
        self.tracked_ip
    }

    /// Associates a resolved client IP (e.g. from a HAProxy PROXY-Protocol v2 header)
    /// with this active connection guard, enforcing the per-IP connection limit.
    ///
    /// Calling `bind_ip` when an IP is already bound or when `ip` is skipped by the
    /// tracker's [`UnspecifiedIpPolicy`] is a no-op returning `Ok(())`.
    ///
    /// # Errors
    ///
    /// Returns [`AcquireError::IpLimitReached`] if the per-IP cap would be exceeded.
    pub fn bind_ip(&mut self, ip: IpAddr) -> Result<(), AcquireError> {
        let canonical = canonical_client_ip(ip);
        if self.tracked_ip.is_some() || !self.tracker.should_track_ip(canonical) {
            return Ok(());
        }

        let max_per_ip = self.tracker.max_connections_per_ip();
        if let Err(err) = self.tracker.try_increment_ip(canonical, max_per_ip) {
            if let Some(m) = &self.tracker.inner.metrics {
                m.on_rejected_ip();
            }
            return Err(err);
        }

        self.tracked_ip = Some(canonical);
        Ok(())
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.tracker.release(self.tracked_ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::atomic::AtomicU64;

    struct TestMetrics {
        accepted: AtomicU64,
        released: AtomicU64,
        rejected_global: AtomicU64,
        rejected_ip: AtomicU64,
    }

    impl ConnectionMetrics for TestMetrics {
        fn on_accepted(&self) {
            self.accepted.fetch_add(1, Ordering::Relaxed);
        }
        fn on_released(&self) {
            self.released.fetch_add(1, Ordering::Relaxed);
        }
        fn on_rejected_global(&self) {
            self.rejected_global.fetch_add(1, Ordering::Relaxed);
        }
        fn on_rejected_ip(&self) {
            self.rejected_ip.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[test]
    fn test_zero_max_per_ip_never_leaks_map_entries() {
        let tracker = ConnectionTracker::new(100, 0);
        for i in 1..=50u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, i));
            let err = tracker.acquire_ip(ip).unwrap_err();
            assert_eq!(
                err,
                AcquireError::IpLimitReached {
                    ip,
                    current: 0,
                    max: 0,
                }
            );
        }
        assert_eq!(tracker.current_connections(), 0);
        assert_eq!(tracker.tracked_ip_count(), 0);
    }

    #[test]
    fn test_global_per_ip_ipv6_canonicalization_and_metrics() {
        let metrics = Arc::new(TestMetrics {
            accepted: AtomicU64::new(0),
            released: AtomicU64::new(0),
            rejected_global: AtomicU64::new(0),
            rejected_ip: AtomicU64::new(0),
        });
        let tracker = ConnectionTracker::with_options(
            3,
            2,
            UnspecifiedIpPolicy::SkipPerIp,
            Some(metrics.clone()),
        );

        // Two distinct IPv6 hosts in the same /64 share one per-IP bucket
        let v6_a: IpAddr = "2001:db8:abcd:ef12::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:ef12::ffff".parse().unwrap();
        let g1 = tracker.acquire_ip(v6_a).unwrap();
        let g2 = tracker.acquire_ip(v6_b).unwrap();
        assert_eq!(tracker.connections_for_ip(v6_a), 2);
        assert_eq!(tracker.tracked_ip_count(), 1);

        assert!(matches!(
            tracker.acquire_ip(v6_a),
            Err(AcquireError::IpLimitReached { current: 2, max: 2, .. })
        ));
        assert_eq!(metrics.rejected_ip.load(Ordering::Relaxed), 1);

        // Third global slot succeeds for another IP, fourth fails globally
        let v4: IpAddr = "198.51.100.7".parse().unwrap();
        let g3 = tracker.acquire_ip(v4).unwrap();
        assert!(matches!(
            tracker.acquire_ip("198.51.100.8".parse().unwrap()),
            Err(AcquireError::GlobalLimitReached { current: 3, max: 3 })
        ));
        assert_eq!(metrics.rejected_global.load(Ordering::Relaxed), 1);

        drop(g1);
        drop(g2);
        drop(g3);
        assert_eq!(tracker.current_connections(), 0);
        assert_eq!(tracker.tracked_ip_count(), 0);
        assert_eq!(metrics.accepted.load(Ordering::Relaxed), 3);
        assert_eq!(metrics.released.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn test_late_bind_ip_and_unspecified_policies() {
        let tracker = ConnectionTracker::new(5, 1);
        let mut g1 = tracker.acquire(Some("0.0.0.0".parse().unwrap())).unwrap();
        let mut g2 = tracker.acquire(None).unwrap();
        assert_eq!(tracker.tracked_ip_count(), 0);

        let real_ip: IpAddr = "198.51.100.42".parse().unwrap();
        g1.bind_ip(real_ip).unwrap();
        assert_eq!(g1.bound_ip(), Some(real_ip));
        assert!(matches!(
            g2.bind_ip(real_ip),
            Err(AcquireError::IpLimitReached { current: 1, max: 1, .. })
        ));

        drop(g1);
        drop(g2);
        assert_eq!(tracker.tracked_ip_count(), 0);

        // CountPerIp counts 0.0.0.0 too
        let strict_tracker =
            ConnectionTracker::with_options(5, 1, UnspecifiedIpPolicy::CountPerIp, None);
        let _u1 = strict_tracker.acquire_ip("0.0.0.0".parse().unwrap()).unwrap();
        assert!(strict_tracker.acquire_ip("0.0.0.0".parse().unwrap()).is_err());
    }

    #[test]
    fn test_concurrent_acquisitions_and_dynamic_limit_updates() {
        let tracker = Arc::new(ConnectionTracker::new(50, 10));
        let mut handles = Vec::new();

        for ip_idx in 0..5u8 {
            let ip: IpAddr = Ipv4Addr::new(10, 0, 0, ip_idx + 1).into();
            for _ in 0..20 {
                let tracker_clone = Arc::clone(&tracker);
                handles.push(std::thread::spawn(move || tracker_clone.acquire(Some(ip))));
            }
        }

        let mut guards = Vec::new();
        let mut rejected = 0usize;
        for handle in handles {
            match handle.join().expect("thread joined") {
                Ok(g) => guards.push(g),
                Err(_) => rejected += 1,
            }
        }

        assert!(guards.len() <= 50);
        assert_eq!(guards.len() + rejected, 100);
        for ip_idx in 0..5u8 {
            let ip: IpAddr = Ipv4Addr::new(10, 0, 0, ip_idx + 1).into();
            assert!(tracker.connections_for_ip(ip) <= 10);
        }

        drop(guards);
        assert_eq!(tracker.current_connections(), 0);
        assert_eq!(tracker.tracked_ip_count(), 0);

        // Dynamic limit update in place
        tracker.update_limits(2, 1);
        assert_eq!(tracker.max_connections(), 2);
        assert_eq!(tracker.max_connections_per_ip(), 1);
        let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        let _g = tracker.acquire_ip(ip).unwrap();
        assert!(matches!(
            tracker.acquire_ip(ip),
            Err(AcquireError::IpLimitReached { max: 1, .. })
        ));
    }
}
