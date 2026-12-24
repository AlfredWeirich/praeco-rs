//! RAII global & per-IP connection tracking with IPv6 `/64` canonicalization,
//! dynamic limit hot-reload, and late PROXY-Protocol v2 IP binding.
//!
//! Run with:
//! `cargo run -p praeco-limits --no-default-features --example connection_tracker`

use std::net::IpAddr;

use praeco_limits::ConnectionTracker;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tracker = ConnectionTracker::new(100, 2);

    // Two IPv6 hosts in the same /64 subnet share one canonical per-IP quota
    let v6_a: IpAddr = "2001:db8:abcd:ef12::1".parse()?;
    let v6_b: IpAddr = "2001:db8:abcd:ef12::9999".parse()?;
    let g1 = tracker.acquire_ip(v6_a)?;
    let g2 = tracker.acquire_ip(v6_b)?;
    println!(
        "Active global={}, for /64 subnet={}",
        tracker.current_connections(),
        tracker.connections_for_ip(v6_a)
    );
    println!("3rd connection in same /64 -> {:?}", tracker.acquire_ip(v6_a));

    // Late IP binding (e.g. after parsing a HAProxy PROXY v2 header)
    let mut tunneled = tracker.acquire(None)?;
    tunneled.bind_ip("198.51.100.42".parse()?)?;
    println!("Bound tunneled peer IP: {:?}", tunneled.bound_ip());

    // Dynamic hot-reload (e.g. on SIGHUP)
    tracker.update_limits(200, 4);
    println!(
        "Updated limits: global={}, per_ip={}",
        tracker.max_connections(),
        tracker.max_connections_per_ip()
    );

    drop(g1);
    drop(g2);
    drop(tunneled);
    println!(
        "After drop: global={}, tracked_ips={}",
        tracker.current_connections(),
        tracker.tracked_ip_count()
    );

    Ok(())
}
