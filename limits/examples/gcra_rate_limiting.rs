//! Float-free `u64`-nanosecond GCRA rate limiting and saturation policies
//! (`FailClosed` vs. `SharedOverflowBucket`).
//!
//! Run with:
//! `cargo run -p praeco-limits --no-default-features --example gcra_rate_limiting`

use std::net::IpAddr;
use std::time::Duration;

use praeco_limits::{GcraConfig, KeyedGcraStore, RateLimitKeyRef, SaturationPolicy};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Fail-closed keyed GCRA limiter (burst 2, refilling 1 token per second)
    let store = KeyedGcraStore::new(1_000, Duration::from_secs(300));
    let policy = GcraConfig::new(2, 1, Duration::from_secs(1));

    let user = RateLimitKeyRef::User("alice");
    println!("alice req #1: {:?}", store.try_consume_ref(user, policy));
    println!("alice req #2: {:?}", store.try_consume_ref(user, policy));
    println!("alice req #3: {:?}", store.try_consume_ref(user, policy));

    // 2. Shared overflow bucket at saturation (defeats IPv6 /64 flood without evicting tracked IPs)
    let relay_store = KeyedGcraStore::with_saturation_policy(
        2,
        Duration::from_secs(120),
        SaturationPolicy::SharedOverflowBucket,
    );
    let burst_cfg = GcraConfig::from_rate_milli_per_sec(5_000, 2);
    for octet in 1..=5u8 {
        let ip: IpAddr = format!("198.51.100.{octet}").parse()?;
        println!(
            "ip={ip} -> {:?} (tracked={})",
            relay_store.try_consume_ip(ip, burst_cfg),
            relay_store.len()
        );
    }

    Ok(())
}
