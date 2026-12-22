//! Single-pass X.509 leaf certificate inspection (CN, DNS/IP SANs, custom RBAC
//! OIDs, expiry) and fail-closed CRL validation & revocation checking.
//!
//! Run with:
//! `cargo run -p praeco-common --features "crl,test-pki" --example x509_and_crl`

use std::time::Duration;

use praeco_common::crl::{
    extract_revoked_serials_from_crls, inspect_crls, is_cert_serial_revoked, load_crls_file,
};
use praeco_common::test_pki::TestPki;
use praeco_common::x509::{
    cert_expires_within, inspect_leaf_cert, load_cert_ders_file, parse_oid_components,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let pki = TestPki::new();

    // 1. Inspect the client leaf certificate in a single DER pass
    let client_chain = load_cert_ders_file(&pki.praeco_client_pem)?;
    let leaf_der = client_chain[0].as_ref();
    let base_oid = parse_oid_components("1.3.6.1.4.1.32473")?;

    let meta = inspect_leaf_cert(leaf_der, Some(&base_oid))?;
    println!("Subject CN:         {:?}", meta.subject_cn);
    println!("DNS SANs:           {:?}", meta.dns_sans);
    println!("IP SANs:            {:?}", meta.ip_sans);
    println!("Custom OID suffixes:{:?}", meta.custom_oid_suffixes);
    println!(
        "Expires within 30d: {}",
        cert_expires_within(leaf_der, Duration::from_secs(30 * 86_400))?
    );

    // 2. Fail-closed CRL loading, expiration check, summary & serial revocation check
    let active_crls = load_crls_file(&pki.relay_crl_pem)?;
    let summary = inspect_crls(&active_crls, true)?;
    let active_serials = extract_revoked_serials_from_crls(&active_crls)?;
    println!(
        "Active CRL summary: {} CRL(s), {} revoked entry(ies), client revoked={}",
        summary.crl_count,
        summary.revoked_certs_count,
        is_cert_serial_revoked(leaf_der, &active_serials)?
    );

    let revoking_crls = load_crls_file(&pki.relay_crl_revoking_client_pem)?;
    let revoking_serials = extract_revoked_serials_from_crls(&revoking_crls)?;
    println!(
        "Revoking CRL check: client revoked={}",
        is_cert_serial_revoked(leaf_der, &revoking_serials)?
    );

    Ok(())
}
