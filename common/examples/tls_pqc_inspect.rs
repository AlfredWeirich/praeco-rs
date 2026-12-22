//! Zero-copy TLS 1.3 & Post-Quantum (`X25519MLKEM768`) handshake inspection
//! and SHA-256 certificate fingerprinting.
//!
//! Run with:
//! `cargo run -p praeco-common --features "tls,test-pki" --example tls_pqc_inspect`

use std::io::Cursor;
use std::sync::Arc;

use praeco_common::test_pki::TestPki;
use praeco_common::tls::{
    TlsNegotiationSummary, build_root_store, build_tls_client_config, cert_sha256_fingerprint,
    load_certs, load_single_key,
};
use rustls::pki_types::ServerName;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let pki = TestPki::new();

    // Load server certificate chain & key
    let srv_certs = load_certs(&pki.praeco_public_pem, "demo-server")?;
    let srv_key = load_single_key(&pki.praeco_public_key, "demo-server")?;

    // Compute 32-byte SHA-256 fingerprint via rustls's aws-lc-rs provider (no extra hash crate)
    if let Some(fp) = cert_sha256_fingerprint(srv_certs[0].as_ref()) {
        let hex: String = fp.iter().map(|b| format!("{b:02x}")).collect();
        println!("Leaf cert SHA-256: {hex}");
    }

    let mut srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(srv_certs, srv_key)?;
    srv_cfg.alpn_protocols = vec![b"h2".to_vec()];

    let root_store = build_root_store(Some(&pki.public_ca_pem))?;
    let mut cli_cfg = build_tls_client_config(root_store, None, None)?;
    cli_cfg.alpn_protocols = vec![b"h2".to_vec()];

    // Perform a complete in-memory TLS 1.3 handshake
    let mut server = rustls::ServerConnection::new(Arc::new(srv_cfg))?;
    let mut client = rustls::ClientConnection::new(
        Arc::new(cli_cfg),
        ServerName::try_from("localhost".to_string())?,
    )?;

    let mut buf = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        buf.clear();
        let _ = client.write_tls(&mut buf)?;
        if !buf.is_empty() {
            server.read_tls(&mut Cursor::new(&buf))?;
            server.process_new_packets()?;
        }
        buf.clear();
        let _ = server.write_tls(&mut buf)?;
        if !buf.is_empty() {
            client.read_tls(&mut Cursor::new(&buf))?;
            client.process_new_packets()?;
        }
    }

    let summary = TlsNegotiationSummary::from_common_state(&server);
    println!("Negotiated TLS summary: {summary}");
    println!("Post-quantum ML-KEM active: {}", summary.is_pqc);

    Ok(())
}
