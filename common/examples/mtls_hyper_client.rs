//! Strict private-PKI isolation vs. WebPKI root stores, in-memory PEM mTLS,
//! and pre-configured Hyper 1.x HTTP/1.1 + HTTP/2 (gRPC) client pools.
//!
//! Run with:
//! `cargo run -p praeco-common --features "client,test-pki" --example mtls_hyper_client`

use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use praeco_common::client::{ClientPoolConfig, build_hyper_client};
use praeco_common::test_pki::TestPki;
use praeco_common::tls::{
    build_root_store, build_root_store_from_pem, build_tls_client_config,
    build_tls_client_config_from_pem,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Public HTTPS client backed by Mozilla WebPKI roots
    let public_roots = build_root_store(None)?;
    println!("Public WebPKI root store size: {} CAs", public_roots.len());
    let public_tls = build_tls_client_config(public_roots, None, None)?;
    let _public_client = build_hyper_client::<Full<Bytes>>(
        public_tls,
        ClientPoolConfig::low_latency().with_max_idle_per_host(Some(128)),
    );

    // 2. Private-PKI mTLS gRPC / HTTP/2 client configured purely from in-memory PEM bytes
    //    (ideal for Kubernetes secrets, Vault, or environment variables)
    let pki = TestPki::new();
    let ca_pem = std::fs::read(&pki.relay_ca_pem)?;
    let cert_pem = std::fs::read(&pki.praeco_client_pem)?;
    let key_pem = std::fs::read(&pki.praeco_client_key)?;

    // Strict PKI isolation: trusts ONLY our private CA (excludes public WebPKI roots!)
    let private_roots = build_root_store_from_pem(Some(&ca_pem))?;
    println!(
        "Isolated private PKI root store size: {} CA (WebPKI excluded)",
        private_roots.len()
    );

    let mtls_config =
        build_tls_client_config_from_pem(private_roots, Some(&cert_pem), Some(&key_pem))?;
    let grpc_pool = ClientPoolConfig::http2_grpc()
        .with_connect_timeout(Some(Duration::from_secs(3)))
        .with_max_idle_per_host(Some(64));

    let _grpc_client = build_hyper_client::<Full<Bytes>>(mtls_config, grpc_pool);
    println!("Configured both public HTTPS and isolated mTLS HTTP/2 gRPC Hyper clients.");

    Ok(())
}
