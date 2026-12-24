# Changelog

All notable changes to the `praeco-common` crate will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [0.8.1] - 2026-12-24

Additive workspace deduplication & server mTLS verifier release (100% SemVer-compatible with `0.8.0`).

### Added
* **Zero-Dep Networking & Auth Core (`src/net.rs`, always enabled & re-exported at crate root):**
  * Exposed `unwrap_ipv4_mapped(ip)` and `is_effectively_unspecified_ip(ip)` (detecting `0.0.0.0`, `::`, and `::ffff:0.0.0.0`).
  * Added zero-copy `escape_control_chars(input) -> Cow<'_, str>` escaping `\n`, `\r`, `\t`, and all other ASCII/Unicode C1 control codes (`\u{...}`) for safe structured logging.
  * Added `constant_time_eq(a, b)` for timing-safe comparison of tokens, confirmation codes, and shared secrets.
  * Promoted RFC 7235 `extract_bearer_token`, `extract_bearer_token_with_max_len`, and `MAX_BEARER_TOKEN_LEN` into the zero-dep core (still re-exported from `jwt` for full backward compatibility) so non-JWT services do not need `jsonwebtoken`.
* **Optional OS TCP Socket Tuning (`socket` feature, `src/net.rs`):**
  * Added opt-in `socket = ["dep:socket2"]` feature exposing `configure_tcp_socket` (`TCP_NODELAY` and `TCP_KEEPALIVE` time/interval) working on both `std::net::TcpStream` and `tokio::net::TcpStream` with zero Tokio dependency.
* **Single-Pass Server mTLS `ClientCertVerifier` Builder (`tls` + `crl` features, `src/tls.rs`):**
  * Added `PemSource`, `ClientCaSpec`, `ClientVerifierOptions`, `BuiltClientVerifier`, and `build_client_cert_verifier` supporting single- and multi-CA mTLS setups from files or in-memory PEMs, fail-closed CRL loading & expiration checks, `enforce_revocation_expiration()`, `allow_unauthenticated()`, and returning parsed CA/CRL DERs and normalized revoked serials in one pass.
  * Added `TlsError::Crl` (under `crl`) and `TlsError::InvalidClientVerifier` variants to `#[non_exhaustive] TlsError`.

---

## [0.8.0] - 2026-12-22

Standalone Zero-Trust networking, TLS/PQC, X.509/CRL, Ed25519 JWT, and PROXY Protocol v2 release with typed `thiserror` APIs (zero `anyhow` dependency), in-memory PEM support, clean domain modules, and runnable examples.

### Added
* **Pure Synchronous Networking Core (`src/net.rs`, always enabled with zero Tokio/async dependencies & re-exported at crate root):**
  * Added `canonical_client_ip_with_prefix(ip, ipv6_prefix_len)` for configurable IPv6 subnet masking (`/48`, `/56`, `/64`, `/128`).
  * Added `client_ip_from_xff_with_port` (right-to-left `X-Forwarded-For` supporting optional port suffixes and bracketed IPv6 literals) and RFC 7239 `client_ip_from_forwarded(header, trusted_hops)`, validating all `trusted_hops` rightmost entries and rejecting unspecified addresses including IPv4-mapped `::ffff:0.0.0.0`.
  * Added zero-copy `sanitize_control_chars(input) -> Cow<'_, str>` to neutralize control/ANSI escape sequences in untrusted strings.
* **Extended HAProxy PROXY Protocol v2 (`proxy-protocol` default feature, `src/proxy_protocol.rs`):**
  * Gated `proxy_protocol` behind the new default-enabled `proxy-protocol` Cargo feature (`tokio` with `io-util` only) so `default-features = false`, `x509`, and `jwt` builds carry zero Tokio dependencies.
  * Added `MAX_PROXY_V2_PAYLOAD_LEN`, `PP2_TYPE_*` TLV constants, `ProxyV2Header`, `ProxyV2Command`, `ProxyV2Transport`, `ProxyV2Addresses`, `ProxyV2Tlv`, `ProxyV2TlvIter`, `read_proxy_v2_header`, `encode_proxy_v2_local`, strict HAProxy §2.2 family/transport and TLV framing validation (`UnsupportedAddressFamilyOrTransport`), and incremental `accept_optional_proxy_v2` with lossless `PrefixedStream` fallback (`Debug`, `get_ref`, `get_mut`, `remaining_prefix`).
* **X.509 Leaf Inspection (`x509` feature, `src/x509.rs`):**
  * Added the standalone `x509` Cargo feature (implied by `crl`) with `X509Error`, `LeafCertMetadata`, single-pass `inspect_leaf_cert`, `parse_oid_components`, `load_cert_ders_from_pem`, `load_cert_ders_file`, `extract_dns_sans`, `extract_custom_oids`, `extract_custom_oid_utf8_values` (supporting both standard enterprise OIDs and full 128-bit UUID OIDs `2.25.<UUID>` without `asn1-rs/bigint`), `extract_cert_validity_and_serial`, `cert_expires_within`, and canonical leading-`0x00` serial normalization across X.509 and CRL APIs.
* **CRL Loaders & Summary Inspection (`crl` feature, `src/crl.rs`):**
  * Added fail-closed `load_crls_from_pem`, `load_crls_file`, `CrlSummary`, `inspect_crls`, and `is_cert_serial_revoked`.
* **Typed TLS Module & In-Memory PEM APIs (`tls-inspect` / `tls` features, `src/tls.rs`):**
  * Added `TlsError` (`thiserror`), `cert_sha256_fingerprint`, `Display` for `TlsNegotiationSummary`, `load_certified_key`, `load_certified_key_from_pem`, and in-memory PEM variants (`load_certs_from_pem`, `load_single_key_from_pem`, `build_root_store_from_pem`, `build_root_store_with_webpki_from_pem`, `build_tls_client_config_from_pem`).
* **Hyper Client Pool Presets & Builders (`client` feature, `src/client.rs`):**
  * Added `ClientPoolConfig::http2_grpc()`, `ClientPoolConfig::low_latency()`, and chainable `.with_*` builder methods.
* **Standalone Ed25519 JWT Module (`jwt` feature, `src/jwt.rs`):**
  * Added `JwtError` (`thiserror`), in-memory PEM loaders (`encoding_key_from_pem`, `decoding_key_from_pem`, `decoding_keys_from_pems`), RFC 7235 `extract_bearer_token` & `extract_bearer_token_with_max_len`, `JWT_EXP_LEEWAY_SECS`, `DEFAULT_KID_PREFIX`, `Claims` builders (`Claims::new`, `.with_*`, `is_expired_at`), and single-verify generic `sign_jwt_claims` / `verify_jwt_claims<T>` supporting arbitrary custom claims structs and configurable `kid_prefix`.
* **Dynamic Ephemeral `TestPki` (`test-pki` feature, `src/test_pki.rs`):**
  * Added `TestPki::root_dir`, `TestPki::issue_server_cert`, `TestPki::issue_client_cert_with_oids`, `TestPki::encode_der_utf8_string`, `TestPki::issue_crl`, and `TestPki::generate_ed25519_keypair_pem`.
* **Standalone Documentation & Runnable Examples (`Readme.md`, `examples/*.rs`, `Cargo.toml`):**
  * Enabled `[package.metadata.docs.rs]` with `all-features = true` and `doc_cfg` feature badges.
  * Rewrote `Readme.md` with a complete feature-flag dependency matrix and added 8 standalone runnable Cargo examples under `examples/`.

### Changed (Breaking Changes for `0.8.0`)
* **`anyhow` Removal:** Removed `anyhow` completely from `praeco-common`; all `tls` and `jwt` APIs now return typed `TlsError` / `JwtError` enums (`thiserror`).
* **`proxy-protocol` Feature Gate:** Moved `proxy_protocol` behind the default-enabled `proxy-protocol` feature (`default = ["client", "crl", "jwt", "proxy-protocol", "tls"]`). Crates using `default-features = false` that need `proxy_protocol` must now opt into `features = ["proxy-protocol"]`.
* **`proxy_protocol::ProxyProtocolError`:** Marked `#[non_exhaustive]`, changed `InvalidMagic(Vec<u8>)` to zero-allocation `InvalidMagic([u8; 16])`, and added `UnsupportedCommand(u8)` and `UnsupportedAddressFamilyOrTransport(u8)`.
* **`config_path::ConfigPathError` & `crl::CrlValidationError`:** Marked `#[non_exhaustive]`; added `CrlValidationError::Io(String)` and `CrlValidationError::InvalidPem(String)`.
* **`tls` Path Signatures & Fail-Closed Client Auth:** `load_certs` / `load_single_key` accept `impl AsRef<Path>`; `build_root_store`, `build_root_store_with_webpki`, and `build_tls_client_config` accept `Option<&Path>` (replacing `&Option<String>` and `Option<&str>`). Supplying only one of client certificate or private key now fails closed with `TlsError::IncompleteClientAuth` instead of silently downgrading to unauthenticated TLS.
* **`client::ClientPoolConfig`:** Marked `#[non_exhaustive]` — construct via `ClientPoolConfig::default()`, `ClientPoolConfig::http2_grpc()`, or `ClientPoolConfig::low_latency()` plus `.with_*` builders.
* **`jwt::Claims`:** Changed `exp` from `usize` to `u64` and added optional `iat: Option<u64>` and `nbf: Option<u64>` fields (construct via `Claims::new(...)` + builders).
* **`jwt::JwtVerifyOptions`:** Marked `#[non_exhaustive]`, replaced `Copy` with `Clone`, added `leeway_secs`, `kid_prefix` (defaulting to `"praeco-key-"`), and `max_token_len`, and updated `verify_jwt_with_options` to borrow `&JwtVerifyOptions`.

### Migration Guide (`0.7` → `0.8`)
* `build_root_store(&opt_ca)` → `build_root_store(opt_ca.as_deref().map(Path::new))` (or `build_root_store(None)` for WebPKI).
* `build_tls_client_config(roots, cert.as_deref(), key.as_deref())` → `build_tls_client_config(roots, cert.as_deref().map(Path::new), key.as_deref().map(Path::new))`.
* `ClientPoolConfig { http2_only: true, ..Default::default() }` → `ClientPoolConfig::http2_grpc()` or `ClientPoolConfig::default().with_http2_only(true)`.
* `Claims { sub, iss, aud, exp, oids, jti }` → `Claims::new(sub, iss, exp_u64).with_audience(...).with_oids(...).with_jti(...)`.
* `verify_jwt_with_options(tok, keys, iss, aud, opts)` → `verify_jwt_with_options(tok, keys, iss, aud, &opts)` (build `opts` via `JwtVerifyOptions::default().with_*`).

---

## [0.7.0] - 2026-12-07

Zero-copy TLS/PQC handshake inspection helpers (`tls-inspect` feature) and TLS-instrumented `HttpsConnector` logging on target `praeco::tls`.

### Added
* **Zero-Copy TLS / PQC Inspection (`Cargo.toml`, `src/lib.rs`):**
  * Added the lightweight `tls-inspect` feature (`dep:rustls`, implied by `tls`) exposing `TlsNegotiationSummary<'a>`, `is_pqc_kx_group`, and `sanitize_alpn_bytes` for zero-copy inspection of negotiated TLS protocol version, cipher suite, key-exchange group (including `X25519MLKEM768` / PQC detection), sanitized ALPN, and handshake kind.

### Changed (Breaking Type Change for `0.7.0`)
* **TLS-Instrumented `client::HttpsConnector<T>` (`src/client.rs`):**
  * Replaced the `pub use hyper_rustls::HttpsConnector` re-export with a `pub struct HttpsConnector<T>` wrapper implementing `tower::Service<hyper::Uri>` that emits a `tracing::info!` event on target `"praeco::tls"` once per newly established HTTPS connection (with a zero-cost `tracing::enabled!` fast path). Callers relying on `build_hyper_client` remain source-compatible, while callers expecting the concrete `hyper_rustls::HttpsConnector<T>` type require updating.

---

## [0.6.0] - 2026-11-22

CRL parsing & expiration module, stricter fail-closed JWT/PKI defaults, and shared XFF IP extraction.

### Added
* **Shared CRL Module & Default `crl` Feature (`Cargo.toml`, `src/crl.rs`):**
  * Added the `crl` feature (included in `default`, enabling `rustls-pki-types` and `x509-parser`) with `CrlValidationError`, `check_crl_not_expired`, and `extract_revoked_serials_from_crls`.
* **Hardened JWT Verification API (`src/lib.rs`):**
  * Added `JwtVerifyOptions`, `verify_jwt_with_options`, `MAX_JWT_TOKEN_LEN` (4 KiB), and `DEFAULT_MAX_JWT_LIFETIME_SECS` (30 days) with `nbf` validation, O(1) `"praeco-key-<N>"` routing (rejecting unknown `kid`s immediately), mandatory non-empty `jti` (`require_jti = true` by default), and bounded remaining lifetime.
* **Right-to-Left `X-Forwarded-For` Extraction (`src/lib.rs`):**
  * Added `client_ip_from_xff(header, trusted_hops)` supporting multiple hops cleanly across IPv4/IPv6.

### Changed (Breaking Behavioral / Default-Feature Changes for `0.6.0`)
* `verify_jwt` now delegates to `verify_jwt_with_options(..., JwtVerifyOptions::default())`, enforcing the 4 KiB token limit, non-empty `jti`, `nbf`, and 30-day lifetime cap by default.
* `build_root_store` / `build_root_store_with_webpki` now fail closed via `root_store.add(cert)` on invalid or unparseable custom CA certificates instead of skipping them with a warning.
* `default` features changed from `["client", "jwt", "tls"]` to `["client", "crl", "jwt", "tls"]`.
