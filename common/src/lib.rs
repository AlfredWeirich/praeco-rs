#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! # `praeco-common` — Zero-Trust Networking, TLS/PQC, X.509, JWT & PROXYv2 Toolkit
//!
//! Standalone, fail-closed infrastructure primitives shared across the `praeco-rs`
//! ecosystem and designed for general-purpose Rust services, reverse proxies, and
//! gRPC backends. Uses typed `thiserror` domain errors throughout (zero `anyhow`
//! dependency).
//!
//! ## Modules & Feature Flags
//!
//! | Module | Cargo Feature | Dependencies Added | Purpose |
//! |--------|---------------|--------------------|---------|
//! | [`net`] | *(always enabled)* | *(none)* | Client IP canonicalization (`/64` & custom), XFF / RFC 7239 `Forwarded`, and control-char sanitizing. |
//! | [`config_path`] | *(always enabled)* | *(none)* | Deterministic CLI / Env / CWD / System config file lookup cascade. |
//! | `proxy_protocol` | `proxy-protocol` *(default)* | `tokio` (`io-util`) | HAProxy PROXY-Protocol v2 encoder/decoder, `LOCAL`, TLV parser, and `PrefixedStream` fallback. |
//! | `x509` | `x509` | `rustls-pki-types`, `x509-parser` | Single-pass X.509 leaf certificate inspection (DNS/IP SANs, custom & 128-bit UUID OIDs, serial, validity). |
//! | `crl` | `crl` *(default, implies `x509`)* | `x509` | Fail-closed X.509 CRL PEM/file loading, expiration checks, summary inspection, and revocation checks. |
//! | `tls` | `tls-inspect` / `tls` *(default)* | `rustls` (+ `webpki-roots` for `tls`) | Strict PKI vs. WebPKI root stores, file & in-memory PEM loaders, `CertifiedKey`, SHA-256 fingerprint, and zero-copy PQC handshake inspection. |
//! | `client` | `client` *(default, implies `tls`)* | `hyper`, `hyper-rustls`, `hyper-util`, `tower`, `tracing` | TLS-instrumented `HttpsConnector` and pre-configured Hyper HTTP/1.1 + HTTP/2 client pool. |
//! | `jwt` | `jwt` *(default)* | `jsonwebtoken`, `serde` | Hardened Ed25519 (`EdDSA`) JWT signing/verification, O(1) `kid` rotation, RFC 7235 `Bearer` parsing, and generic custom claims. |
//! | `test_pki` | `test-pki` | `rcgen`, `tempfile`, `time` | Ephemeral runtime PKI (CAs, dynamic server/client certs with SANs/OIDs, CRLs, Ed25519 JWT keys) without `openssl`. |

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
    canonical_client_ip, canonical_client_ip_with_prefix, client_ip_from_forwarded,
    client_ip_from_xff, client_ip_from_xff_with_port, sanitize_control_chars,
};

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

#[cfg(feature = "jwt")]
pub use jwt::{
    Claims, DEFAULT_KID_PREFIX, DEFAULT_MAX_JWT_LIFETIME_SECS, JWT_EXP_LEEWAY_SECS, JwtError,
    JwtVerifyOptions, MAX_JWT_TOKEN_LEN, decoding_key_from_pem, decoding_keys_from_pems,
    encoding_key_from_pem, extract_bearer_token, extract_bearer_token_with_max_len,
    load_decoding_keys, load_encoding_key, sign_jwt, sign_jwt_claims, sign_jwt_with_kid,
    verify_jwt, verify_jwt_claims, verify_jwt_with_options,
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
