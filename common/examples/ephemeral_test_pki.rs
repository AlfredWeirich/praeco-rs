//! Self-contained ephemeral integration test fixture (`TestPki`) generating
//! isolated CAs, dynamic server/client certificates with custom RBAC OIDs,
//! CRLs, and Ed25519 JWT keypairs at runtime without the `openssl` CLI.
//!
//! Run with:
//! `cargo run -p praeco-common --features "crl,tls,jwt,test-pki" --example ephemeral_test_pki`

use praeco_common::test_pki::TestPki;
use praeco_common::tls::{build_root_store, build_tls_client_config};
use praeco_common::x509::{inspect_leaf_cert, load_cert_ders_file};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pki = TestPki::new();
    println!("Ephemeral PKI directory: {}", pki.root_dir().display());

    // 1. Dynamically issue a custom server leaf cert signed by the public test CA
    let (srv_pem, srv_key) = pki.issue_server_cert("orders-api", &["orders.internal", "127.0.0.1"]);
    println!("Issued server cert: {} (key: {})", srv_pem.display(), srv_key.display());

    // 2. Dynamically issue an mTLS client leaf cert with custom RBAC OID extensions
    let (cli_pem, cli_key) = pki.issue_client_cert_with_oids(
        "alice-operator",
        &["alice.internal"],
        &[
            (&[1, 3, 6, 1, 4, 1, 32473, 10], b"Orders-Read"),
            (&[1, 3, 6, 1, 4, 1, 32473, 20], b"Orders-Write"),
        ],
    );
    let cli_ders = load_cert_ders_file(&cli_pem)?;
    let meta = inspect_leaf_cert(cli_ders[0].as_ref(), Some(&[1, 3, 6, 1, 4, 1, 32473]))?;
    println!(
        "Issued mTLS client cert CN={:?} SANs={:?} OIDs={:?}",
        meta.subject_cn, meta.dns_sans, meta.custom_oid_suffixes
    );

    // 3. Build an isolated mTLS rustls ClientConfig using the issued client cert
    let roots = build_root_store(Some(&pki.relay_ca_pem))?;
    let _tls_cfg = build_tls_client_config(roots, Some(&cli_pem), Some(&cli_key))?;

    // 4. Generate an ephemeral Ed25519 JWT signing keypair
    let (jwt_priv, jwt_pub) = TestPki::generate_ed25519_keypair_pem();
    println!(
        "Generated Ed25519 JWT keypair ({} / {} bytes PEM)",
        jwt_priv.len(),
        jwt_pub.len()
    );

    Ok(())
}
