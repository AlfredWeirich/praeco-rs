//! # Connection Tracker
//!
//! Re-exports [`praeco_limits::ConnectionTracker`], [`praeco_limits::ConnectionGuard`],
//! and [`praeco_limits::AcquireError`] together with [`for_server`] for wiring
//! [`ServerMetrics`](crate::configuration::ServerMetrics) telemetry.

use std::sync::Arc;
use std::sync::atomic::Ordering;

pub use praeco_limits::{AcquireError, ConnectionGuard, ConnectionTracker};

#[derive(Debug)]
struct ServerConnectionMetrics(Arc<crate::configuration::ServerMetrics>);

impl praeco_limits::ConnectionMetrics for ServerConnectionMetrics {
    fn on_accepted(&self) {
        self.0.active_connections.fetch_add(1, Ordering::Relaxed);
    }

    fn on_released(&self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    fn on_rejected_global(&self) {
        self.0
            .connections_rejected_global
            .fetch_add(1, Ordering::Relaxed);
    }

    fn on_rejected_ip(&self) {
        self.0
            .connections_rejected_ip
            .fetch_add(1, Ordering::Relaxed);
    }
}

/// Creates a [`ConnectionTracker`] bound to `server_name` so active connections
/// and global/per-IP rejections are exported to
/// [`ServerMetrics`](crate::configuration::ServerMetrics).
pub fn for_server(
    max_connections: usize,
    max_connections_per_ip: usize,
    server_name: &str,
) -> ConnectionTracker {
    let metrics = crate::configuration::ServerMetrics::for_server(server_name);
    ConnectionTracker::with_options(
        max_connections,
        max_connections_per_ip,
        praeco_limits::UnspecifiedIpPolicy::SkipPerIp,
        Some(Arc::new(ServerConnectionMetrics(metrics))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_connection_tracker_updates_server_metrics() {
        let srv_name = "test_conn_tracker_metrics_srv";
        let tracker = for_server(2, 1, srv_name);
        let metrics = crate::configuration::ServerMetrics::for_server(srv_name);
        let ord = Ordering::Relaxed;

        let ip1: IpAddr = Ipv4Addr::new(198, 51, 100, 10).into();
        let ip2: IpAddr = Ipv4Addr::new(198, 51, 100, 11).into();
        let ip3: IpAddr = Ipv4Addr::new(198, 51, 100, 12).into();

        let g1 = tracker.acquire(Some(ip1)).expect("g1 ok");
        assert_eq!(metrics.active_connections.load(ord), 1);

        // Per-IP limit (1) exceeded -> increments connections_rejected_ip
        let err_ip = tracker.acquire(Some(ip1)).expect_err("ip1 limit exceeded");
        assert!(matches!(err_ip, AcquireError::IpLimitReached { .. }));
        assert_eq!(metrics.connections_rejected_ip.load(ord), 1);
        assert_eq!(metrics.active_connections.load(ord), 1);

        // Second connection from ip2 succeeds -> reaches global limit (2)
        let g2 = tracker.acquire(Some(ip2)).expect("g2 ok");
        assert_eq!(metrics.active_connections.load(ord), 2);

        // Global limit (2) exceeded -> increments connections_rejected_global
        let err_global = tracker.acquire(Some(ip3)).expect_err("global limit exceeded");
        assert!(matches!(err_global, AcquireError::GlobalLimitReached { .. }));
        assert_eq!(metrics.connections_rejected_global.load(ord), 1);
        assert_eq!(metrics.active_connections.load(ord), 2);

        // Free one slot, acquire with None, and test bind_ip rejection
        drop(g2);
        assert_eq!(metrics.active_connections.load(ord), 1);
        let mut g3 = tracker.acquire(None).expect("g3 ok");
        assert_eq!(metrics.active_connections.load(ord), 2);
        let err_bind = g3.bind_ip(ip1).expect_err("bind_ip should hit ip1 limit");
        assert!(matches!(err_bind, AcquireError::IpLimitReached { .. }));
        assert_eq!(metrics.connections_rejected_ip.load(ord), 2);

        drop(g3);
        drop(g1);
        assert_eq!(metrics.active_connections.load(ord), 0);
    }
}
