//! Hardened Ed25519 (EdDSA) JWT signing, O(1) key rotation, RFC 7235 `Bearer`
//! parsing, typed `JwtError` handling, and custom application claims structs.
//!
//! Run with:
//! `cargo run -p praeco-common --features "jwt,test-pki" --example eddsa_jwt_rotation`

use std::time::{SystemTime, UNIX_EPOCH};

use praeco_common::jwt::{
    Claims, JwtError, JwtVerifyOptions, decoding_keys_from_pems, encoding_key_from_pem,
    extract_bearer_token, sign_jwt_claims, sign_jwt_with_kid, verify_jwt, verify_jwt_claims,
};
use praeco_common::test_pki::TestPki;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
struct BillingServiceClaims {
    sub: String,
    iss: String,
    aud: String,
    exp: u64,
    jti: String,
    tenant_id: String,
    scopes: Vec<String>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

    // Generate two Ed25519 keypairs to demonstrate zero-downtime key rotation
    let (_priv1_pem, pub1_pem) = TestPki::generate_ed25519_keypair_pem();
    let (priv2_pem, pub2_pem) = TestPki::generate_ed25519_keypair_pem();

    let enc_key_2 = encoding_key_from_pem(priv2_pem.as_bytes())?;
    let decoding_keys = decoding_keys_from_pems(&[pub1_pem.as_bytes(), pub2_pem.as_bytes()])?;

    // 1. Standard Praeco Claims signed with key slot #2 ("praeco-key-2")
    let claims = Claims::new("alice", "praeco-idp", now + 3600)
        .with_audience("billing-api")
        .with_oids(["1", "2.3"])
        .with_jti("jti-session-42")
        .with_iat(now);

    let token = sign_jwt_with_kid(&claims, &enc_key_2, Some("praeco-key-2"))?;
    let auth_header = format!("bearer {token}");
    let extracted = extract_bearer_token(&auth_header).ok_or("missing bearer token")?;

    let verified = verify_jwt(extracted, &decoding_keys, "praeco-idp", "billing-api")?;
    println!("Verified standard claims: sub={} oids={:?}", verified.sub, verified.oids);

    // 2. Typed error matching (unknown kid fails closed in O(1))
    let bad_kid_token = sign_jwt_with_kid(&claims, &enc_key_2, Some("praeco-key-99"))?;
    match verify_jwt(&bad_kid_token, &decoding_keys, "praeco-idp", "billing-api") {
        Err(JwtError::UnknownKeyId(kid)) => println!("Rejected unknown kid in O(1): {kid}"),
        other => println!("Unexpected result: {other:?}"),
    }

    // 3. Standalone custom claims struct with custom `kid` prefix ("acme-key-")
    let custom_claims = BillingServiceClaims {
        sub: "svc-invoicing".to_string(),
        iss: "acme-auth".to_string(),
        aud: "acme-billing".to_string(),
        exp: now + 900,
        jti: "acme-tok-7".to_string(),
        tenant_id: "eu-west-1".to_string(),
        scopes: vec!["invoices:read".to_string(), "invoices:write".to_string()],
    };
    let custom_token = sign_jwt_claims(&custom_claims, &enc_key_2, Some("acme-key-2"))?;
    let custom_opts = JwtVerifyOptions::default()
        .with_kid_prefix("acme-key-")
        .with_max_token_lifetime_secs(Some(3600));

    let verified_custom: BillingServiceClaims =
        verify_jwt_claims(&custom_token, &decoding_keys, "acme-auth", "acme-billing", &custom_opts)?;
    println!(
        "Verified custom claims: sub={} tenant={} scopes={:?}",
        verified_custom.sub, verified_custom.tenant_id, verified_custom.scopes
    );

    Ok(())
}
