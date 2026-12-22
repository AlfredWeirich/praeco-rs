//! Zero-dependency IP canonicalization, right-to-left XFF / RFC 7239 Forwarded
//! parsing, and control-character log sanitization.
//!
//! Run with:
//! `cargo run -p praeco-common --no-default-features --example ip_and_forwarding`

use std::net::IpAddr;

use praeco_common::net::{
    canonical_client_ip, canonical_client_ip_with_prefix, client_ip_from_forwarded,
    client_ip_from_xff, client_ip_from_xff_with_port, sanitize_control_chars,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. IPv6 /64 anti-rotation canonicalization & IPv4-mapped unwrapping
    let ipv6_client: IpAddr = "2001:db8:abcd:ef12:9999:8888:7777:6666".parse()?;
    let mapped_v4: IpAddr = "::ffff:198.51.100.42".parse()?;

    println!("IPv6 /64 canonical: {}", canonical_client_ip(ipv6_client));
    println!(
        "IPv6 /48 canonical: {}",
        canonical_client_ip_with_prefix(ipv6_client, 48)
    );
    println!(
        "IPv4-mapped unwrap: {}",
        canonical_client_ip(mapped_v4)
    );

    // 2. Right-to-left X-Forwarded-For (ignores spoofed leftmost client entries)
    let xff = "1.2.3.4, 198.51.100.7, 10.0.0.1";
    println!("XFF (2 trusted hops): {:?}", client_ip_from_xff(xff, 2));

    let xff_ports = "1.2.3.4, [2001:db8::42]:54321, 10.0.0.1:443";
    println!(
        "XFF with ports (2 trusted hops): {:?}",
        client_ip_from_xff_with_port(xff_ports, 2)
    );

    // 3. RFC 7239 Forwarded header (right-to-left, quote-aware)
    let forwarded = r#"for=1.2.3.4, for="[2001:db8:cafe::17]:4711";proto=https, for=10.0.0.1"#;
    println!(
        "RFC 7239 Forwarded (2 trusted hops): {:?}",
        client_ip_from_forwarded(forwarded, 2)
    );

    // 4. Zero-copy control-character & ANSI escape sanitization
    let safe = sanitize_control_chars("eu-central-gateway");
    let untrusted = sanitize_control_chars("user\x1b[31m_admin\r\n");
    println!("Clean string: {safe} | Sanitized untrusted: {untrusted}");

    Ok(())
}
