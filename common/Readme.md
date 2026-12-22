# praeco-common

**`praeco-common`** is a standalone, fail-closed Rust toolkit for **Zero-Trust networking, strict TLS/mTLS & Post-Quantum (`ML-KEM`) handshake inspection, X.509/CRL validation, Ed25519 (`EdDSA`) JWTs, HAProxy PROXY-Protocol v2, and ephemeral runtime test PKIs**.

Originally extracted from the [praeco-rs](https://github.com/AlfredWeirich/praeco-rs) API Gateway and Reverse Proxy, `praeco-common` is designed to be consumed independently by any Rust service, reverse proxy, gRPC backend, or mTLS microservice:

- **Typed `thiserror` domain errors throughout** — zero `anyhow` dependency (`TlsError`, `JwtError`, `X509Error`, `CrlValidationError`, `ProxyProtocolError`, `ConfigPathError`).
- **Fail-closed security defaults** — strict private-PKI isolation (`build_root_store` never merges public WebPKI CAs when a custom CA is supplied), 4 KiB pre-crypto JWT caps, O(1) `kid` key-slot routing, mandatory `jti`, and fail-closed CRL/DER parsing.
- **File & Cloud-native In-Memory PEM APIs** — every certificate, key, CRL, and Ed25519 loader supports both disk paths (`impl AsRef<Path>` / `Option<&Path>`) and in-memory PEM byte slices (`&[u8]`) for Kubernetes Secrets, Vault, and environment variables.
- **Granular Cargo features** — use `default-features = false` for the pure synchronous networking core (`net`, `config_path`) with zero Tokio/async dependencies (`thiserror` only), or enable only the modules you need.

*(The name **praeco** comes from Latin, meaning "herald" or "crier" — just as a historical herald controlled the flow of information and announced messages to the public, the Praeco ecosystem acts as the gatekeeper for your network traffic.)*

---

## Feature Flags

`default = ["client", "crl", "jwt", "proxy-protocol", "tls"]`

| Feature | Implies | Dependencies Added | Modules & Key Items |
|---|---|---|---|
| *(none — `default-features = false`)* | — | `thiserror` *(zero async / zero Tokio)* | `net` (`canonical_client_ip*`, `client_ip_from_xff*`, `client_ip_from_forwarded`, `sanitize_control_chars`), `config_path` |
| **`proxy-protocol`** *(default)* | — | `tokio` (`io-util` only) | `proxy_protocol`: `encode_proxy_v2*`, `read_proxy_v2*`, `accept_optional_proxy_v2`, `PrefixedStream` |
| **`x509`** | — | `rustls-pki-types`, `x509-parser` | `x509`: `X509Error`, `LeafCertMetadata`, single-pass `inspect_leaf_cert`, `parse_oid_components`, `load_cert_ders_*`, `extract_dns_sans`, `extract_custom_oids`, `extract_custom_oid_utf8_values` (incl. 128-bit UUID OIDs `2.25.*`), `extract_cert_validity_and_serial`, `cert_expires_within` |
| **`crl`** *(default)* | `x509` | *(via `x509`)* | `crl`: `CrlValidationError`, `load_crls_from_pem`, `load_crls_file`, `check_crl_not_expired`, `CrlSummary`, `inspect_crls`, `extract_revoked_serials_from_crls`, `is_cert_serial_revoked` |
| **`tls-inspect`** | — | `rustls` | `tls`: zero-copy `TlsNegotiationSummary` (+ `Display`), `is_pqc_kx_group`, `sanitize_alpn_bytes`, `cert_sha256_fingerprint` |
| **`tls`** *(default)* | `tls-inspect` | `rustls-pki-types`, `webpki-roots` | `tls`: `TlsError`, `load_certs*`, `load_single_key*`, `load_certified_key*`, `build_root_store*`, `build_root_store_with_webpki*`, `build_tls_client_config*` |
| **`jwt`** *(default)* | — | `jsonwebtoken`, `serde` | `jwt`: `JwtError`, `Claims` (+ builders), `JwtVerifyOptions`, `extract_bearer_token*`, `load_*_key*`, `*_key_from_pem`, `sign_jwt*`, `verify_jwt*`, generic `sign_jwt_claims` / `verify_jwt_claims<T>` |
| **`client`** *(default)* | `tls` | `hyper`, `hyper-rustls`, `hyper-util`, `tower`, `tracing` | `client`: TLS-instrumented `HttpsConnector` (`praeco::tls`), `ClientPoolConfig` (`http2_grpc()`, `low_latency()`, `.with_*`), `build_hyper_client` |
| **`test-pki`** | — | `rcgen`, `tempfile`, `time` | `test_pki::TestPki`: ephemeral runtime CAs, dynamic `issue_server_cert`, `issue_client_cert_with_oids`, CRLs, and `generate_ed25519_keypair_pem` (no `openssl` CLI needed) |

### Installation Examples

```toml
# 1. Full default stack (client, crl, jwt, proxy-protocol, tls)
[dependencies]
praeco-common = "0.8"

# 2. Pure synchronous core (IP canonicalization, XFF/Forwarded, sanitizing, config_path — zero Tokio!)
[dependencies]
praeco-common = { version = "0.8", default-features = false }

# 3. Lightweight Layer-4 proxy / relay (PROXYv2 + CRL/X.509 + TLS/PQC inspection, without hyper or webpki-roots)
[dependencies]
praeco-common = { version = "0.8", default-features = false, features = ["crl", "proxy-protocol", "tls-inspect"] }

# 4. Ed25519 JWT microservice only (zero Tokio!)
[dependencies]
praeco-common = { version = "0.8", default-features = false, features = ["jwt"] }

# 5. Ephemeral runtime PKI & Ed25519 keys for integration tests (no checked-in certs or openssl)
[dev-dependencies]
praeco-common = { version = "0.8", features = ["test-pki"] }
```

---

## Examples

Every example below is also provided as a standalone runnable file under [`examples/`](examples/) (`cargo run -p praeco-common --all-features --example <name>`).

### 1. Client IP Canonicalization, XFF / RFC 7239 `Forwarded` & Control-Char Sanitizing
*Always available (`default-features = false`) — full example: [`examples/ip_and_forwarding.rs`](examples/ip_and_forwarding.rs)*

```rust
use std::net::IpAddr;
use praeco_common::net::{
    canonical_client_ip, canonical_client_ip_with_prefix, client_ip_from_forwarded,
    client_ip_from_xff, client_ip_from_xff_with_port, sanitize_control_chars,
};

let ipv6: IpAddr = "2001:db8:abcd:ef12:9999:8888:7777:6666".parse()?;
assert_eq!(canonical_client_ip(ipv6), "2001:db8:abcd:ef12::".parse::<IpAddr>()?);
assert_eq!(canonical_client_ip_with_prefix(ipv6, 48), "2001:db8:abcd::".parse::<IpAddr>()?);
assert_eq!(canonical_client_ip("::ffff:198.51.100.42".parse()?), "198.51.100.42".parse::<IpAddr>()?);

// Right-to-left parsing ignores spoofed leftmost entries:
let xff_ip = client_ip_from_xff("1.2.3.4, 198.51.100.7, 10.0.0.1", 2);
let xff_port_ip = client_ip_from_xff_with_port("1.2.3.4, [2001:db8::42]:54321, 10.0.0.1:443", 2);
let rfc7239_ip = client_ip_from_forwarded(
    r#"for=1.2.3.4, for="[2001:db8:cafe::17]:4711";proto=https, for=10.0.0.1"#,
    2,
);

// Zero-copy on clean text; neutralizes ANSI/CSI control sequences on untrusted text:
let safe_log = sanitize_control_chars("role\x1b[31m_admin\r\n");
```

### 2. HAProxy PROXY-Protocol v2 (`PROXY`, `LOCAL`, TLVs & `PrefixedStream` Fallback)
*Requires feature `proxy-protocol` (default) — full example: [`examples/proxy_protocol_v2.rs`](examples/proxy_protocol_v2.rs)*

```rust
use std::io::Cursor;
use std::net::SocketAddr;
use praeco_common::proxy_protocol::{
    accept_optional_proxy_v2, encode_proxy_v2, encode_proxy_v2_local, read_proxy_v2_header,
};

let client: SocketAddr = "198.51.100.42:54321".parse()?;
let proxy: SocketAddr = "203.0.113.1:443".parse()?;

let mut wire = encode_proxy_v2(client, proxy);
wire.extend_from_slice(b"GET /health HTTP/1.1\r\n");

// Automatically detects PROXY v2 or falls back cleanly via PrefixedStream for plain traffic:
let (header, mut stream) = accept_optional_proxy_v2(Cursor::new(wire)).await?;
assert_eq!(header.as_ref().and_then(|h| h.client_addr()), Some(client));
assert_eq!(header.as_ref().and_then(|h| h.dst_addr()), Some(proxy));

// Fixed 16-byte LOCAL header for healthchecks:
let local_hdr = read_proxy_v2_header(&mut Cursor::new(encode_proxy_v2_local().to_vec())).await?;
```

### 3. Strict Private-PKI mTLS & Hyper HTTP/1.1 + HTTP/2 (gRPC) Client Pool
*Requires feature `client` — full example: [`examples/mtls_hyper_client.rs`](examples/mtls_hyper_client.rs)*

```rust
use std::time::Duration;
use http_body_util::Full;
use hyper::body::Bytes;
use praeco_common::client::{ClientPoolConfig, build_hyper_client};
use praeco_common::tls::{
    build_root_store, build_root_store_from_pem, build_tls_client_config,
    build_tls_client_config_from_pem,
};

// A) Public HTTPS client using Mozilla WebPKI roots:
let webpki_roots = build_root_store(None)?;
let public_tls = build_tls_client_config(webpki_roots, None, None)?;
let _public_client = build_hyper_client::<Full<Bytes>>(
    public_tls,
    ClientPoolConfig::low_latency().with_max_idle_per_host(Some(128)),
);

// B) Isolated private-PKI mTLS HTTP/2 gRPC client from in-memory PEM secrets:
let isolated_roots = build_root_store_from_pem(Some(ca_pem_bytes))?;
let mtls_tls = build_tls_client_config_from_pem(
    isolated_roots,
    Some(client_cert_pem_bytes),
    Some(client_key_pem_bytes),
)?;
let _grpc_client = build_hyper_client::<Full<Bytes>>(
    mtls_tls,
    ClientPoolConfig::http2_grpc().with_connect_timeout(Some(Duration::from_secs(3))),
);
```

### 4. Zero-Copy TLS 1.3 & Post-Quantum (`X25519MLKEM768`) Handshake Inspection
*Requires feature `tls-inspect` (or `tls`) — full example: [`examples/tls_pqc_inspect.rs`](examples/tls_pqc_inspect.rs)*

```rust
use praeco_common::tls::{TlsNegotiationSummary, cert_sha256_fingerprint};

let summary = TlsNegotiationSummary::from_common_state(&server_conn);
println!("Negotiated: {summary}"); // e.g. TLSv1_3/TLS13_AES_256_GCM_SHA384 kx=X25519MLKEM768(pqc=true) alpn=h2 handshake=Full
if summary.is_pqc {
    println!("Hybrid post-quantum key exchange active: {}", summary.kx_group);
}

// 32-byte SHA-256 certificate fingerprint via rustls's aws-lc-rs provider (no extra hash crate):
let fingerprint: Option<[u8; 32]> = cert_sha256_fingerprint(leaf_cert_der);
```

### 5. Single-Pass X.509 Leaf Inspection & Fail-Closed CRL Validation
*Requires feature `x509` / `crl` — full example: [`examples/x509_and_crl.rs`](examples/x509_and_crl.rs)*

```rust
use std::time::Duration;
use praeco_common::crl::{
    extract_revoked_serials_from_crls, inspect_crls, is_cert_serial_revoked, load_crls_file,
};
use praeco_common::x509::{
    cert_expires_within, inspect_leaf_cert, load_cert_ders_file, parse_oid_components,
};

let certs = load_cert_ders_file("client.pem")?;
let base_oid = parse_oid_components("1.3.6.1.4.1.32473")?;
let meta = inspect_leaf_cert(certs[0].as_ref(), Some(&base_oid))?;
println!("CN={:?} DNS={:?} OIDs={:?}", meta.subject_cn, meta.dns_sans, meta.custom_oid_suffixes);

let expiring_soon = cert_expires_within(certs[0].as_ref(), Duration::from_secs(30 * 86_400))?;

let crls = load_crls_file("ca.crl.pem")?;
let summary = inspect_crls(&crls, true)?; // fails closed if any CRL is expired or lacks nextUpdate
let revoked_serials = extract_revoked_serials_from_crls(&crls)?;
let is_revoked = is_cert_serial_revoked(certs[0].as_ref(), &revoked_serials)?;
```

### 6. Hardened Ed25519 (`EdDSA`) JWTs, Key Rotation, `Bearer` Parsing & Custom Claims
*Requires feature `jwt` — full example: [`examples/eddsa_jwt_rotation.rs`](examples/eddsa_jwt_rotation.rs)*

```rust
use praeco_common::jwt::{
    Claims, JwtError, JwtVerifyOptions, decoding_keys_from_pems, encoding_key_from_pem,
    extract_bearer_token, sign_jwt_claims, sign_jwt_with_kid, verify_jwt, verify_jwt_claims,
};
use serde::{Deserialize, Serialize};

let enc_key = encoding_key_from_pem(priv_pem.as_bytes())?;
let decoding_keys = decoding_keys_from_pems(&[old_pub_pem.as_bytes(), cur_pub_pem.as_bytes()])?;

// Standard Praeco Claims with O(1) kid slot routing ("praeco-key-2"):
let claims = Claims::new("alice", "praeco-idp", now + 3600)
    .with_audience("billing-api")
    .with_oids(["1", "2.3"])
    .with_jti("jti-session-42");

let token = sign_jwt_with_kid(&claims, &enc_key, Some("praeco-key-2"))?;
let raw_token = extract_bearer_token(&format!("bearer {token}")).unwrap();
match verify_jwt(raw_token, &decoding_keys, "praeco-idp", "billing-api") {
    Ok(verified) => println!("Authenticated {}", verified.sub),
    Err(JwtError::UnknownKeyId(kid)) => eprintln!("Unknown key ID: {kid}"),
    Err(JwtError::LifetimeExceedsPolicy { .. }) => eprintln!("Token lifetime too long"),
    Err(err) => eprintln!("Auth failed: {err}"),
}

// Standalone custom claims struct with custom kid prefix ("acme-key-"):
#[derive(Serialize, Deserialize)]
struct MyServiceClaims { sub: String, iss: String, aud: String, exp: u64, jti: String, tenant: String }

let opts = JwtVerifyOptions::default().with_kid_prefix("acme-key-");
let custom_jwt = sign_jwt_claims(&my_claims, &enc_key, Some("acme-key-2"))?;
let verified: MyServiceClaims =
    verify_jwt_claims(&custom_jwt, &decoding_keys, "acme-auth", "acme-api", &opts)?;
```

### 7. Deterministic CLI / Env / System Config Path Cascade
*Always available (`default-features = false`) — full example: [`examples/config_cascade.rs`](examples/config_cascade.rs)*

```rust
use std::path::Path;
use praeco_common::config_path::{ConfigPathSpec, resolve_config_path};

let path = resolve_config_path(&ConfigPathSpec {
    specific_env_var: "MYAPP_CONFIG",
    config_dir_subdir: "myapp",
    default_filename: "Config.toml",
    local_candidates: &["Config.toml", "config/Config.toml"],
    system_fallback: Path::new("/etc/myapp/Config.toml"),
})?;
```

### 8. Ephemeral Runtime Test PKI (`TestPki`, Zero `openssl`)
*Requires feature `test-pki` — full example: [`examples/ephemeral_test_pki.rs`](examples/ephemeral_test_pki.rs)*

```rust
use praeco_common::test_pki::TestPki;

let pki = TestPki::new();
let (srv_pem, srv_key) = pki.issue_server_cert("orders-api", &["orders.internal", "127.0.0.1"]);
let (cli_pem, cli_key) = pki.issue_client_cert_with_oids(
    "alice-operator",
    &["alice.internal"],
    &[(&[1, 3, 6, 1, 4, 1, 32473, 10], b"Orders-Read")],
);
let (jwt_priv_pem, jwt_pub_pem) = TestPki::generate_ed25519_keypair_pem();
```

---

## License

Dual-licensed under **MIT** or **Apache-2.0**, at your option.
