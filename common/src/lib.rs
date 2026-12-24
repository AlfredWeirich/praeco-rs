#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! # `praeco-common` — Zero-Trust Networking, TLS/PQC, X.509, JWT & PROXYv2 Toolkit
//!
//! Standalone, fail-closed networking, PKI, and authentication primitives extracted
//! from `praeco-rs` for reverse proxies, API gateways, L4/L7 relays, internal
//! microservices, and gRPC backends.
//!
//! ## Core Capabilities
//!
//! - **Strict TLS / mTLS & Post-Quantum (`ML-KEM`) Visibility (`tls`, `tls-inspect`, `client`):**
//!   Isolated private-PKI root stores, file and in-memory PEM loaders, zero-copy handshake &
//!   `X25519MLKEM768` inspection, SHA-256 cert fingerprints, and a TLS-instrumented `hyper`
//!   HTTP/1.1 + HTTP/2 (gRPC) client pool.
//! - **X.509 Identity, Custom OIDs & Fail-Closed CRLs (`x509`, `crl`):** Single-pass leaf
//!   inspection (CN, DNS/IP SANs, validity, normalized serials, custom & 128-bit UUID OIDs
//!   `2.25.*`), strict CRL parsing, expiry enforcement, and revocation checks.
//! - **Hardened Ed25519 (`EdDSA`) JWTs (`jwt`):** 4 KiB pre-crypto caps, O(1) `kid` rotation,
//!   mandatory `jti`, RFC 7235 `Bearer` extraction, and built-in or generic custom claims.
//! - **Edge & Reverse-Proxy Networking (`net`, `proxy-protocol`):** Right-to-left
//!   `X-Forwarded-For` & RFC 7239 `Forwarded`, IPv6 subnet canonicalization, control-char
//!   sanitization, and HAProxy PROXY-Protocol v2 (`PROXY`, `LOCAL`, TLVs, `PrefixedStream`).
//! - **Ephemeral Runtime Test PKI (`test-pki`):** On-the-fly CAs, dynamic server/client certs
//!   with DER `UTF8String` OIDs, dynamic CRLs, and Ed25519 keypairs without `openssl`.
//!
//! ## Modules & Feature Flags
//!
//! Use `default-features = false` for the pure synchronous core (`net`, `config_path`) with
//! zero Tokio/async dependencies (MSRV: Rust 1.88+, Edition 2024).
//!
//! | Module | Cargo Feature | Dependencies Added | Purpose |
//! |--------|---------------|--------------------|---------|
//! | [`net`] | *(always enabled)* | *(none)* | Client IP canonicalization (`/64` & custom), `unwrap_ipv4_mapped`, XFF / RFC 7239 `Forwarded`, control-char sanitizing/escaping, `constant_time_eq`, and RFC 7235 `Bearer` extraction (+ `socket` feature for `configure_tcp_socket`). |
//! | [`config_path`] | *(always enabled)* | *(none)* | Deterministic CLI / Env / CWD / System config file lookup cascade. |
//! | `proxy_protocol` | `proxy-protocol` *(default)* | `tokio` (`io-util`) | HAProxy PROXY-Protocol v2 encoder/decoder, `LOCAL`, TLV parser, and `PrefixedStream` fallback. |
//! | `x509` | `x509` | `rustls-pki-types`, `x509-parser` | Single-pass X.509 leaf certificate inspection (DNS/IP SANs, custom & 128-bit UUID OIDs, serial, validity). |
//! | `crl` | `crl` *(default, implies `x509`)* | `x509` | Fail-closed X.509 CRL PEM/file loading, expiration checks, summary inspection, and revocation checks. |
//! | `tls` | `tls-inspect` / `tls` *(default)* | `rustls` (+ `webpki-roots` for `tls`) | Strict PKI vs. WebPKI root stores, file & in-memory PEM loaders, `CertifiedKey`, server mTLS `build_client_cert_verifier` (with `crl`), SHA-256 fingerprint, and zero-copy PQC handshake inspection. |
//! | `client` | `client` *(default, implies `tls`)* | `hyper`, `hyper-rustls`, `hyper-util`, `tower`, `tracing` | TLS-instrumented `HttpsConnector` and pre-configured Hyper HTTP/1.1 + HTTP/2 client pool. |
//! | `jwt` | `jwt` *(default)* | `jsonwebtoken`, `serde` | Hardened Ed25519 (`EdDSA`) JWT signing/verification, O(1) `kid` rotation, RFC 7235 `Bearer` parsing, and generic custom claims. |
//! | `test_pki` | `test-pki` | `rcgen`, `tempfile`, `time` | Ephemeral runtime PKI (CAs, dynamic server/client certs with DER `UTF8String` OIDs, dynamic CRLs, Ed25519 JWT keys) without `openssl`. |

#[cfg(feature = "client")]
pub mod client;
pub mod config_path;
#[cfg(feature = "crl")]
pub mod crl;
#[cfg(feature = "jwt")]
pub mod jwt;
pub mod net;
#[cfg(feature = "proxy-protocol")]
pub mod proxy_protocol;
#[cfg(any(test, feature = "test-pki"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
pub mod test_pki;
#[cfg(feature = "tls-inspect")]
pub mod tls;
#[cfg(feature = "x509")]
pub mod x509;

// ── Ergonomic Crate-Root Re-Exports ──────────────────────────────────────────

pub use net::{
    MAX_BEARER_TOKEN_LEN, canonical_client_ip, canonical_client_ip_with_prefix,
    client_ip_from_forwarded, client_ip_from_xff, client_ip_from_xff_with_port, constant_time_eq,
    escape_control_chars, extract_bearer_token, extract_bearer_token_with_max_len,
    is_effectively_unspecified_ip, sanitize_control_chars, unwrap_ipv4_mapped,
};
#[cfg(feature = "socket")]
pub use net::configure_tcp_socket;

#[cfg(feature = "tls-inspect")]
pub use tls::{
    TlsNegotiationSummary, cert_sha256_fingerprint, is_pqc_kx_group, sanitize_alpn_bytes,
};
#[cfg(feature = "tls")]
pub use tls::{
    TlsError, build_root_store, build_root_store_from_pem, build_root_store_with_webpki,
    build_root_store_with_webpki_from_pem, build_tls_client_config,
    build_tls_client_config_from_pem, load_certified_key, load_certified_key_from_pem, load_certs,
    load_certs_from_pem, load_single_key, load_single_key_from_pem,
};
#[cfg(all(feature = "tls", feature = "crl"))]
pub use tls::{
    BuiltClientVerifier, ClientCaSpec, ClientVerifierOptions, PemSource,
    build_client_cert_verifier,
};

#[cfg(feature = "jwt")]
pub use jwt::{
    Claims, DEFAULT_KID_PREFIX, DEFAULT_MAX_JWT_LIFETIME_SECS, JWT_EXP_LEEWAY_SECS, JwtError,
    JwtVerifyOptions, MAX_JWT_TOKEN_LEN, decoding_key_from_pem, decoding_keys_from_pems,
    encoding_key_from_pem, load_decoding_keys, load_encoding_key, sign_jwt, sign_jwt_claims,
    sign_jwt_with_kid, verify_jwt, verify_jwt_claims, verify_jwt_with_options,
};

#[cfg(test)]
mod error_trait_tests {
    fn assert_std_error_send_sync<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn all_domain_errors_are_std_error_send_sync_static() {
        assert_std_error_send_sync::<crate::config_path::ConfigPathError>();
        #[cfg(feature = "proxy-protocol")]
        assert_std_error_send_sync::<crate::proxy_protocol::ProxyProtocolError>();
        #[cfg(feature = "x509")]
        assert_std_error_send_sync::<crate::x509::X509Error>();
        #[cfg(feature = "crl")]
        assert_std_error_send_sync::<crate::crl::CrlValidationError>();
        #[cfg(feature = "tls")]
        assert_std_error_send_sync::<crate::tls::TlsError>();
        #[cfg(feature = "jwt")]
        assert_std_error_send_sync::<crate::jwt::JwtError>();
    }
}
