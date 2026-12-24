//! Pure synchronous path canonicalization and dual-stack CIDR access policy example
//! (requires zero Tokio / zero Tower dependencies).
//!
//! Run with:
//! `cargo run -p praeco-shield --no-default-features --example path_and_cidr_core`

use std::net::IpAddr;

use praeco_shield::{
    IpAccessPolicy, is_valid_w3c_traceparent, sanitize_and_normalize_path_cow,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. RFC 3986 path canonicalization (Cow::Borrowed on already-clean paths)
    let clean = sanitize_and_normalize_path_cow("/api/v1/orders")?;
    println!("Clean path borrowed={}: {clean}", matches!(clean, std::borrow::Cow::Borrowed(_)));

    let normalized = sanitize_and_normalize_path_cow("//api/./v1/%41%42/")?;
    println!("Normalized path: {normalized}");

    let blocked = sanitize_and_normalize_path_cow("/public/%2e%2e/admin");
    println!("Traversal rejected: {blocked:?}");

    // 2. Dual-stack IPv4/IPv6 CIDR access policy (deny-before-allow)
    let policy = IpAccessPolicy::from_cidr_strings(
        &["10.0.0.0/8", "2001:db8::/32"],
        &["10.99.0.0/16"],
    )?;

    for raw in ["10.1.2.3", "::ffff:10.1.2.3", "::ffff:10.99.5.1", "198.51.100.7"] {
        let ip: IpAddr = raw.parse()?;
        println!("IP {raw:<18} -> {:?}", policy.evaluate(Some(ip)));
    }
    println!("Missing IP         -> {:?}", policy.evaluate(None));

    // 3. W3C traceparent validation
    let valid_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    println!("Valid W3C traceparent: {}", is_valid_w3c_traceparent(valid_tp));
    Ok(())
}
