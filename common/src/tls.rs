//! TLS/mTLS root-store builders, certificate/key loaders (file & in-memory PEM),
//! SHA-256 certificate fingerprinting, and zero-copy TLS/PQC handshake inspection.
//!
//! ## Feature Gates
//!
//! * **`tls-inspect`** *(depends only on `rustls`)*: exposes [`TlsNegotiationSummary`],
//!   [`is_pqc_kx_group`], [`sanitize_alpn_bytes`], and [`cert_sha256_fingerprint`].
//! * **`tls`** *(implies `tls-inspect`, adds `rustls-pki-types` and `webpki-roots`)*:
//!   exposes [`TlsError`], file & in-memory PEM loaders ([`load_certs`], [`load_certs_from_pem`],
//!   [`load_single_key`], [`load_single_key_from_pem`], [`load_certified_key`],
//!   [`load_certified_key_from_pem`]), strict/WebPKI root-store builders
//!   ([`build_root_store`], [`build_root_store_from_pem`], [`build_root_store_with_webpki`],
//!   [`build_root_store_with_webpki_from_pem`]), and [`build_tls_client_config`] /
//!   [`build_tls_client_config_from_pem`].

use std::borrow::Cow;
use std::fmt;

#[cfg(feature = "tls")]
use std::path::{Path, PathBuf};
#[cfg(feature = "tls")]
use std::sync::Arc;

#[cfg(feature = "tls")]
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
#[cfg(feature = "tls")]
use thiserror::Error;

// ── Errors (`tls` feature) ───────────────────────────────────────────────────

/// Domain error returned by TLS certificate/key loaders and `rustls` builders.
///
/// Requires the `tls` feature.
#[cfg(feature = "tls")]
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum TlsError {
    /// Reading a certificate or private key file from disk failed.
    #[error("{label}: failed to read '{path}': {source}", path = path.display())]
    Io {
        /// Context label identifying the caller or server.
        label: String,
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Parsing PEM framing failed.
    #[error("{label}: invalid PEM data: {detail}")]
    InvalidPem {
        /// Context label identifying the caller or server.
        label: String,
        /// Description of the PEM error.
        detail: String,
    },

    /// The PEM input contained zero `CERTIFICATE` blocks.
    #[error("{label}: no certificates found in PEM input")]
    EmptyCertificates {
        /// Context label identifying the caller or server.
        label: String,
    },

    /// The PEM input contained no recognized private key (PKCS#1, PKCS#8, or SEC1).
    #[error("{label}: no private key found in PEM input")]
    MissingPrivateKey {
        /// Context label identifying the caller or server.
        label: String,
    },

    /// Adding a CA certificate to a [`RootCertStore`] failed (fail-closed).
    #[error("failed to add CA certificate to RootCertStore: {detail}")]
    InvalidRootCert {
        /// Reason reported by `rustls`/`webpki`.
        detail: String,
    },

    /// The active `rustls` [`CryptoProvider`](rustls::crypto::CryptoProvider) rejected a private key.
    #[error("{label}: invalid or unsupported private key: {detail}")]
    KeyRejected {
        /// Context label identifying the caller or server.
        label: String,
        /// Reason reported by the crypto provider.
        detail: String,
    },

    /// Only one of client certificate or private key was provided for mTLS client authentication.
    #[error(
        "incomplete mTLS client authentication configuration: both client certificate and private key must be provided together"
    )]
    IncompleteClientAuth,

    /// CRL loading or expiration validation failed while building a TLS/mTLS configuration.
    #[cfg(feature = "crl")]
    #[error(transparent)]
    Crl(#[from] crate::crl::CrlValidationError),

    /// Constructing a `rustls` `WebPkiClientVerifier` failed.
    #[error("{label}: failed to build mTLS client certificate verifier: {detail}")]
    InvalidClientVerifier {
        /// Context label identifying the caller or server.
        label: String,
        /// Reason reported by `rustls`.
        detail: String,
    },

    /// Error returned by `rustls` while constructing a TLS configuration.
    #[error("rustls configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

// ── Helpers (`tls-inspect` feature) ──────────────────────────────────────────

/// Computes a 32-byte SHA-256 fingerprint of a DER-encoded X.509 certificate
/// using `rustls`'s built-in `aws-lc-rs` SHA-256 provider (no extra hash crate needed).
///
/// Requires the `tls-inspect` feature (implied by `tls`).
pub fn cert_sha256_fingerprint(cert_der: &[u8]) -> Option<[u8; 32]> {
    let hash_provider = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256
        .tls13()?
        .common
        .hash_provider;
    let digest = hash_provider.hash(cert_der);
    <[u8; 32]>::try_from(digest.as_ref()).ok()
}

/// Sanitizes raw ALPN protocol bytes for structured logging, returning a zero-copy
/// borrow on printable ASCII tokens (e.g. `"h2"`, `"http/1.1"`, `"h3"`) and escaping
/// control or non-UTF-8 bytes to prevent log injection.
///
/// Requires the `tls-inspect` feature (implied by `tls`).
pub fn sanitize_alpn_bytes(raw: &[u8]) -> Cow<'_, str> {
    if raw.is_empty() {
        return Cow::Borrowed("none");
    }
    if let Ok(s) = std::str::from_utf8(raw)
        && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(raw.len());
    for &b in raw {
        match b {
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "\\x{b:02x}");
            }
        }
    }
    Cow::Owned(out)
}

/// Zero-copy summary of cryptographic parameters negotiated during a `rustls` TLS handshake.
///
/// Requires the `tls-inspect` feature (implied by `tls`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsNegotiationSummary<'a> {
    /// Negotiated TLS protocol version (e.g. `"TLSv1_3"` or `"TLSv1_2"`).
    pub protocol_version: Cow<'static, str>,
    /// Negotiated cipher suite (e.g. `"TLS13_AES_256_GCM_SHA384"`).
    pub cipher_suite: Cow<'static, str>,
    /// Negotiated key-exchange group (e.g. `"X25519MLKEM768"` or `"X25519"`).
    pub kx_group: Cow<'static, str>,
    /// Negotiated ALPN protocol, or `"none"` when no ALPN was negotiated.
    pub alpn: Cow<'a, str>,
    /// Handshake kind (`"Full"`, `"Resumed"`, `"FullWithHelloRetryRequest"`, or `"unknown"`).
    pub handshake_kind: &'static str,
    /// Whether the negotiated key-exchange group uses post-quantum / hybrid ML-KEM.
    pub is_pqc: bool,
}

impl fmt::Display for TlsNegotiationSummary<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}/{} kx={}(pqc={}) alpn={} handshake={}",
            self.protocol_version,
            self.cipher_suite,
            self.kx_group,
            self.is_pqc,
            self.alpn,
            self.handshake_kind,
        )
    }
}

/// Returns `true` if `group` is a post-quantum or hybrid ML-KEM key-exchange group.
///
/// Requires the `tls-inspect` feature (implied by `tls`).
pub fn is_pqc_kx_group(group: rustls::NamedGroup) -> bool {
    matches!(
        group,
        rustls::NamedGroup::MLKEM512
            | rustls::NamedGroup::MLKEM768
            | rustls::NamedGroup::MLKEM1024
            | rustls::NamedGroup::secp256r1MLKEM768
            | rustls::NamedGroup::X25519MLKEM768
    )
}

fn protocol_version_label(version: rustls::ProtocolVersion) -> Cow<'static, str> {
    match version {
        rustls::ProtocolVersion::TLSv1_3 => Cow::Borrowed("TLSv1_3"),
        rustls::ProtocolVersion::TLSv1_2 => Cow::Borrowed("TLSv1_2"),
        other => Cow::Owned(format!("{other:?}")),
    }
}

fn cipher_suite_label(suite: rustls::CipherSuite) -> Cow<'static, str> {
    use rustls::CipherSuite as CS;
    match suite {
        CS::TLS13_AES_256_GCM_SHA384 => Cow::Borrowed("TLS13_AES_256_GCM_SHA384"),
        CS::TLS13_AES_128_GCM_SHA256 => Cow::Borrowed("TLS13_AES_128_GCM_SHA256"),
        CS::TLS13_CHACHA20_POLY1305_SHA256 => Cow::Borrowed("TLS13_CHACHA20_POLY1305_SHA256"),
        CS::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => {
            Cow::Borrowed("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384")
        }
        CS::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => {
            Cow::Borrowed("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256")
        }
        CS::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
            Cow::Borrowed("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")
        }
        CS::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
            Cow::Borrowed("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")
        }
        CS::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
            Cow::Borrowed("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
        }
        CS::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
            Cow::Borrowed("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
        }
        other => Cow::Owned(format!("{other:?}")),
    }
}

fn named_group_label(group: rustls::NamedGroup) -> Cow<'static, str> {
    use rustls::NamedGroup as NG;
    match group {
        NG::X25519MLKEM768 => Cow::Borrowed("X25519MLKEM768"),
        NG::secp256r1MLKEM768 => Cow::Borrowed("secp256r1MLKEM768"),
        NG::MLKEM512 => Cow::Borrowed("MLKEM512"),
        NG::MLKEM768 => Cow::Borrowed("MLKEM768"),
        NG::MLKEM1024 => Cow::Borrowed("MLKEM1024"),
        NG::X25519 => Cow::Borrowed("X25519"),
        NG::secp256r1 => Cow::Borrowed("secp256r1"),
        NG::secp384r1 => Cow::Borrowed("secp384r1"),
        NG::secp521r1 => Cow::Borrowed("secp521r1"),
        other => Cow::Owned(format!("{other:?}")),
    }
}

impl<'a> TlsNegotiationSummary<'a> {
    /// Extracts the negotiated TLS parameters from a `rustls` [`CommonState`](rustls::CommonState)
    /// without heap allocations on standard TLS 1.2 / 1.3 cipher suites, groups, and ALPNs.
    pub fn from_common_state(state: &'a rustls::CommonState) -> Self {
        let protocol_version = state
            .protocol_version()
            .map(protocol_version_label)
            .unwrap_or(Cow::Borrowed("unknown"));
        let cipher_suite = state
            .negotiated_cipher_suite()
            .map(|cs| cipher_suite_label(cs.suite()))
            .unwrap_or(Cow::Borrowed("unknown"));
        let (kx_group, is_pqc) = match state.negotiated_key_exchange_group() {
            Some(kx) => {
                let name = kx.name();
                (named_group_label(name), is_pqc_kx_group(name))
            }
            None => (Cow::Borrowed("none"), false),
        };
        let alpn = state
            .alpn_protocol()
            .map(sanitize_alpn_bytes)
            .unwrap_or(Cow::Borrowed("none"));
        let handshake_kind = match state.handshake_kind() {
            Some(rustls::HandshakeKind::Full) => "Full",
            Some(rustls::HandshakeKind::FullWithHelloRetryRequest) => "FullWithHelloRetryRequest",
            Some(rustls::HandshakeKind::Resumed) => "Resumed",
            None => "unknown",
        };

        Self {
            protocol_version,
            cipher_suite,
            kx_group,
            alpn,
            handshake_kind,
            is_pqc,
        }
    }
}

// ── File & In-Memory PEM Loaders & Builders (`tls` feature) ──────────────────

#[cfg(feature = "tls")]
fn active_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
}

/// Decodes all `-----BEGIN CERTIFICATE-----` blocks from an in-memory PEM slice.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError::InvalidPem`] on invalid PEM data or
/// [`TlsError::EmptyCertificates`] when no certificate blocks are present.
#[cfg(feature = "tls")]
pub fn load_certs_from_pem(
    pem_bytes: &[u8],
    label: &str,
) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let certs = CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TlsError::InvalidPem {
            label: label.to_string(),
            detail: e.to_string(),
        })?;

    if certs.is_empty() {
        return Err(TlsError::EmptyCertificates {
            label: label.to_string(),
        });
    }

    Ok(certs)
}

/// Loads a list of DER-encoded certificates from a PEM file on disk.
///
/// Reads `path`, parses every `-----BEGIN CERTIFICATE-----` block, and returns
/// the decoded certificates.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError::Io`], [`TlsError::InvalidPem`], or [`TlsError::EmptyCertificates`].
#[cfg(feature = "tls")]
pub fn load_certs(
    path: impl AsRef<Path>,
    label: &str,
) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let path_ref = path.as_ref();
    let data = std::fs::read(path_ref).map_err(|source| TlsError::Io {
        label: label.to_string(),
        path: path_ref.to_path_buf(),
        source,
    })?;
    load_certs_from_pem(&data, label)
}

/// Decodes a single private key (**PKCS#1** RSA, **PKCS#8**, or **SEC1** EC)
/// from an in-memory PEM byte slice.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError::MissingPrivateKey`] or [`TlsError::InvalidPem`].
#[cfg(feature = "tls")]
pub fn load_single_key_from_pem(
    pem_bytes: &[u8],
    label: &str,
) -> Result<PrivateKeyDer<'static>, TlsError> {
    match PrivateKeyDer::from_pem_slice(pem_bytes) {
        Ok(key) => Ok(key),
        Err(rustls::pki_types::pem::Error::NoItemsFound) => Err(TlsError::MissingPrivateKey {
            label: label.to_string(),
        }),
        Err(e) => Err(TlsError::InvalidPem {
            label: label.to_string(),
            detail: e.to_string(),
        }),
    }
}

/// Loads a single private key (**PKCS#1** RSA, **PKCS#8**, or **SEC1** EC)
/// from a PEM file on disk.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError::Io`], [`TlsError::MissingPrivateKey`], or [`TlsError::InvalidPem`].
#[cfg(feature = "tls")]
pub fn load_single_key(
    path: impl AsRef<Path>,
    label: &str,
) -> Result<PrivateKeyDer<'static>, TlsError> {
    let path_ref = path.as_ref();
    let data = std::fs::read(path_ref).map_err(|source| TlsError::Io {
        label: label.to_string(),
        path: path_ref.to_path_buf(),
        source,
    })?;
    load_single_key_from_pem(&data, label)
}

/// Builds a `rustls` [`CertifiedKey`] from in-memory PEM certificate chain and
/// private key slices using the active `CryptoProvider` (falling back to `aws-lc-rs`).
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError`] if the PEM inputs cannot be parsed or the private key is rejected.
#[cfg(feature = "tls")]
pub fn load_certified_key_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
    label: &str,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let certs = load_certs_from_pem(cert_pem, label)?;
    let key = load_single_key_from_pem(key_pem, label)?;
    let provider = active_crypto_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| TlsError::KeyRejected {
            label: label.to_string(),
            detail: e.to_string(),
        })?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

/// Loads a `rustls` [`CertifiedKey`] from certificate chain and private key PEM files on disk.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError`] if either file cannot be read, parsed, or loaded into the crypto provider.
#[cfg(feature = "tls")]
pub fn load_certified_key(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    label: &str,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let certs = load_certs(cert_path, label)?;
    let key = load_single_key(key_path, label)?;
    let provider = active_crypto_provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key)
        .map_err(|e| TlsError::KeyRejected {
            label: label.to_string(),
            detail: e.to_string(),
        })?;
    Ok(Arc::new(CertifiedKey::new(certs, signing_key)))
}

#[cfg(feature = "tls")]
fn add_custom_ca_certs_from_pem(
    root_store: &mut RootCertStore,
    ca_pem: &[u8],
) -> Result<(), TlsError> {
    let root_certs = load_certs_from_pem(ca_pem, "root_store")?;
    for cert in root_certs {
        root_store
            .add(cert)
            .map_err(|e| TlsError::InvalidRootCert {
                detail: e.to_string(),
            })?;
    }
    Ok(())
}

/// Builds a [`RootCertStore`] from an optional in-memory custom CA PEM slice,
/// or falls back to Mozilla WebPKI roots when `ca_pem` is `None`.
///
/// # Security (Strict PKI Isolation)
///
/// When `ca_pem` is `Some(pem)`, **only** the custom CA certificates are trusted
/// (public WebPKI roots are excluded), and any unparsable or invalid CA certificate
/// fails closed with [`TlsError`].
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError`] if `ca_pem` contains invalid PEM, zero certificates, or
/// an invalid DER CA certificate.
#[cfg(feature = "tls")]
pub fn build_root_store_from_pem(ca_pem: Option<&[u8]>) -> Result<RootCertStore, TlsError> {
    let mut root_store = RootCertStore::empty();
    if let Some(pem) = ca_pem {
        add_custom_ca_certs_from_pem(&mut root_store, pem)?;
    } else {
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    Ok(root_store)
}

/// Builds a [`RootCertStore`] from an optional custom CA PEM file path,
/// or falls back to Mozilla WebPKI roots when `ca_path` is `None`.
///
/// When `ca_path` is `Some(path)`, **only** the custom CA certificates are trusted
/// (strict PKI isolation), and any invalid CA certificate fails closed.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError`] if the CA file cannot be read or contains invalid certificates.
#[cfg(feature = "tls")]
pub fn build_root_store(ca_path: Option<&Path>) -> Result<RootCertStore, TlsError> {
    match ca_path {
        Some(path) => {
            let data = std::fs::read(path).map_err(|source| TlsError::Io {
                label: "root_store".to_string(),
                path: path.to_path_buf(),
                source,
            })?;
            build_root_store_from_pem(Some(&data))
        }
        None => build_root_store_from_pem(None),
    }
}

/// Builds a [`RootCertStore`] containing both public Mozilla WebPKI roots and
/// an optional in-memory custom CA PEM slice.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError`] if `ca_pem` contains invalid PEM or invalid CA certificates.
#[cfg(feature = "tls")]
pub fn build_root_store_with_webpki_from_pem(
    ca_pem: Option<&[u8]>,
) -> Result<RootCertStore, TlsError> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_pem {
        add_custom_ca_certs_from_pem(&mut root_store, pem)?;
    }
    Ok(root_store)
}

/// Builds a [`RootCertStore`] containing both public Mozilla WebPKI roots and
/// an optional custom CA PEM file on disk.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError`] if the custom CA file cannot be read or contains invalid certificates.
#[cfg(feature = "tls")]
pub fn build_root_store_with_webpki(ca_path: Option<&Path>) -> Result<RootCertStore, TlsError> {
    match ca_path {
        Some(path) => {
            let data = std::fs::read(path).map_err(|source| TlsError::Io {
                label: "root_store".to_string(),
                path: path.to_path_buf(),
                source,
            })?;
            build_root_store_with_webpki_from_pem(Some(&data))
        }
        None => build_root_store_with_webpki_from_pem(None),
    }
}

/// Builds a `rustls` [`ClientConfig`] for outgoing TLS/mTLS connections using
/// optional in-memory client certificate and private key PEM slices.
///
/// - `(Some(cert_pem), Some(key_pem))`: configures mTLS client authentication.
/// - `(None, None)`: connects without presenting a client certificate.
/// - `(Some(_), None)` or `(None, Some(_))`: fails closed with [`TlsError::IncompleteClientAuth`]
///   to prevent silent mTLS downgrades on misconfiguration.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError`] if only one of certificate/key is supplied, if the TLS protocol
/// versions cannot be configured, or if the client certificate/key PEM inputs are invalid.
#[cfg(feature = "tls")]
pub fn build_tls_client_config_from_pem(
    root_store: RootCertStore,
    cert_pem: Option<&[u8]>,
    key_pem: Option<&[u8]>,
) -> Result<ClientConfig, TlsError> {
    let provider = active_crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(root_store);

    match (cert_pem, key_pem) {
        (Some(cert_bytes), Some(key_bytes)) => {
            let certs = load_certs_from_pem(cert_bytes, "mtlsclient")?;
            let key = load_single_key_from_pem(key_bytes, "mtlsclient")?;
            Ok(builder.with_client_auth_cert(certs, key)?)
        }
        (None, None) => Ok(builder.with_no_client_auth()),
        (Some(_), None) | (None, Some(_)) => Err(TlsError::IncompleteClientAuth),
    }
}

/// Builds a `rustls` [`ClientConfig`] for outgoing TLS/mTLS connections using
/// optional client certificate and private key PEM file paths.
///
/// - `(Some(cert), Some(key))`: configures mTLS client authentication.
/// - `(None, None)`: connects without presenting a client certificate.
/// - `(Some(_), None)` or `(None, Some(_))`: fails closed with [`TlsError::IncompleteClientAuth`]
///   to prevent silent mTLS downgrades on misconfiguration.
///
/// Requires the `tls` feature.
///
/// # Errors
///
/// Returns [`TlsError`] if only one of certificate/key is supplied, if client certificates
/// or private keys cannot be read or parsed, or if `rustls` rejects the configuration.
#[cfg(feature = "tls")]
pub fn build_tls_client_config(
    root_store: RootCertStore,
    cert: Option<&Path>,
    key: Option<&Path>,
) -> Result<ClientConfig, TlsError> {
    let provider = active_crypto_provider();
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(root_store);

    match (cert, key) {
        (Some(cert_path), Some(key_path)) => {
            let certs = load_certs(cert_path, "mtlsclient")?;
            let key = load_single_key(key_path, "mtlsclient")?;
            Ok(builder.with_client_auth_cert(certs, key)?)
        }
        (None, None) => Ok(builder.with_no_client_auth()),
        (Some(_), None) | (None, Some(_)) => Err(TlsError::IncompleteClientAuth),
    }
}

// ── Server mTLS Client Certificate Verifier (`tls` + `crl` features) ─────────

/// Source of PEM-encoded X.509 certificates or CRLs (filesystem path or in-memory byte slice).
///
/// Requires both `tls` and `crl` features.
#[cfg(all(feature = "tls", feature = "crl"))]
#[derive(Debug, Clone, Copy)]
pub enum PemSource<'a> {
    /// Load PEM data from a file path on disk.
    File(&'a Path),
    /// Load PEM data directly from an in-memory byte slice (e.g. Kubernetes Secrets or Vault).
    Bytes(&'a [u8]),
}

/// Specification of a single trusted client CA bundle and optional CRL for
/// [`build_client_cert_verifier`].
///
/// Requires both `tls` and `crl` features.
#[cfg(all(feature = "tls", feature = "crl"))]
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct ClientCaSpec<'a> {
    /// Trusted client CA certificate bundle (file or in-memory PEM).
    pub ca: PemSource<'a>,
    /// Optional X.509 CRL associated with this client CA (file or in-memory PEM).
    pub crl: Option<PemSource<'a>>,
    /// When `true` (default), expired or `nextUpdate`-less CRLs fail closed at load time.
    /// When `false`, expired CRLs are recorded in [`BuiltClientVerifier::crl_warnings`] instead.
    pub strict_crl: bool,
}

#[cfg(all(feature = "tls", feature = "crl"))]
impl<'a> ClientCaSpec<'a> {
    /// Creates a [`ClientCaSpec`] reading its CA bundle from a file path (`strict_crl = true`).
    pub fn from_file(ca_path: &'a Path) -> Self {
        Self {
            ca: PemSource::File(ca_path),
            crl: None,
            strict_crl: true,
        }
    }

    /// Creates a [`ClientCaSpec`] reading its CA bundle from an in-memory PEM slice (`strict_crl = true`).
    pub fn from_pem(ca_pem: &'a [u8]) -> Self {
        Self {
            ca: PemSource::Bytes(ca_pem),
            crl: None,
            strict_crl: true,
        }
    }

    /// Attaches a PEM CRL file on disk to this client CA specification.
    pub fn with_crl_file(mut self, crl_path: &'a Path) -> Self {
        self.crl = Some(PemSource::File(crl_path));
        self
    }

    /// Attaches an in-memory PEM CRL slice to this client CA specification.
    pub fn with_crl_pem(mut self, crl_pem: &'a [u8]) -> Self {
        self.crl = Some(PemSource::Bytes(crl_pem));
        self
    }

    /// Controls whether expired or `nextUpdate`-less CRLs fail closed (`true`) or warn (`false`).
    pub fn with_strict_crl(mut self, strict_crl: bool) -> Self {
        self.strict_crl = strict_crl;
        self
    }
}

/// Options governing [`build_client_cert_verifier`].
///
/// Requires both `tls` and `crl` features.
#[cfg(all(feature = "tls", feature = "crl"))]
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ClientVerifierOptions {
    /// Allow clients that do not present a certificate (`OptionalClientCert` mode; default: `false`).
    pub allow_unauthenticated: bool,
    /// Enable `rustls`'s handshake-time `enforce_revocation_expiration()` when CRLs are loaded
    /// (default: `true`).
    pub enforce_crl_expiration: bool,
    /// Context label included in error messages (default: `"mtls_server"`).
    pub label: String,
}

#[cfg(all(feature = "tls", feature = "crl"))]
impl Default for ClientVerifierOptions {
    fn default() -> Self {
        Self {
            allow_unauthenticated: false,
            enforce_crl_expiration: true,
            label: "mtls_server".to_string(),
        }
    }
}

#[cfg(all(feature = "tls", feature = "crl"))]
impl ClientVerifierOptions {
    /// Sets whether unauthenticated clients without a certificate are permitted.
    pub fn with_allow_unauthenticated(mut self, allow: bool) -> Self {
        self.allow_unauthenticated = allow;
        self
    }

    /// Sets whether `rustls` enforces CRL expiration (`nextUpdate`) during handshakes.
    pub fn with_enforce_crl_expiration(mut self, enforce: bool) -> Self {
        self.enforce_crl_expiration = enforce;
        self
    }

    /// Sets the context label used in error messages.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }
}

/// Output of [`build_client_cert_verifier`], bundling the constructed `rustls`
/// [`ClientCertVerifier`](rustls::server::danger::ClientCertVerifier) together with the
/// exact DER artifacts and normalized revoked serial numbers parsed in the same pass
/// (eliminating duplicate disk reads and startup TOCTOU windows).
///
/// Requires both `tls` and `crl` features.
#[cfg(all(feature = "tls", feature = "crl"))]
#[derive(Debug)]
#[non_exhaustive]
pub struct BuiltClientVerifier {
    /// Ready-to-use `rustls` client certificate verifier.
    pub verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    /// Raw DER bytes of every loaded client CA certificate (in load order).
    pub ca_ders: Vec<Vec<u8>>,
    /// Raw DER bytes of every loaded CRL (in load order).
    pub crl_ders: Vec<Vec<u8>>,
    /// Normalized revoked certificate serial numbers extracted from all loaded CRLs.
    pub revoked_serials: std::collections::HashSet<Vec<u8>>,
    /// Non-fatal CRL expiration warnings collected when `strict_crl = false`.
    pub crl_warnings: Vec<String>,
}

/// Builds a `rustls` [`WebPkiClientVerifier`](rustls::server::WebPkiClientVerifier)
/// from one or more [`ClientCaSpec`] entries (supporting both disk paths and in-memory PEMs)
/// in a **single pass** over all CA and CRL inputs.
///
/// Fails closed if `specs` is empty, if any CA bundle is empty or invalid, if any CRL is
/// empty/corrupt, or if a CRL with `strict_crl = true` is expired or lacks `nextUpdate`.
///
/// Requires both `tls` and `crl` features.
///
/// # Errors
///
/// Returns [`TlsError`] if any CA, CRL, or verifier configuration check fails.
#[cfg(all(feature = "tls", feature = "crl"))]
pub fn build_client_cert_verifier(
    specs: &[ClientCaSpec<'_>],
    options: &ClientVerifierOptions,
) -> Result<BuiltClientVerifier, TlsError> {
    if specs.is_empty() {
        return Err(TlsError::EmptyCertificates {
            label: options.label.clone(),
        });
    }

    let mut root_store = RootCertStore::empty();
    let mut ca_ders = Vec::new();
    let mut crl_ders = Vec::new();
    let mut all_crls = Vec::new();
    let mut revoked_serials = std::collections::HashSet::new();
    let mut crl_warnings = Vec::new();

    for spec in specs {
        let ca_certs = match spec.ca {
            PemSource::File(path) => load_certs(path, &options.label)?,
            PemSource::Bytes(bytes) => load_certs_from_pem(bytes, &options.label)?,
        };
        for ca in ca_certs {
            ca_ders.push(ca.as_ref().to_vec());
            root_store
                .add(ca)
                .map_err(|e| TlsError::InvalidRootCert {
                    detail: e.to_string(),
                })?;
        }

        if let Some(crl_src) = spec.crl {
            let (loaded_crls, crl_desc) = match crl_src {
                PemSource::File(path) => (
                    crate::crl::load_crls_file(path)?,
                    path.display().to_string(),
                ),
                PemSource::Bytes(bytes) => (
                    crate::crl::load_crls_from_pem(bytes)?,
                    "<in-memory-crl>".to_string(),
                ),
            };

            for crl in &loaded_crls {
                if let Err(err) = crate::crl::check_crl_not_expired(crl.as_ref()) {
                    if spec.strict_crl {
                        return Err(TlsError::Crl(err));
                    }
                    crl_warnings.push(format!("CRL '{crl_desc}': {err}"));
                }
            }

            let serials = crate::crl::extract_revoked_serials_from_crls(&loaded_crls)?;
            revoked_serials.extend(serials);

            for crl in loaded_crls {
                crl_ders.push(crl.as_ref().to_vec());
                all_crls.push(crl);
            }
        }
    }

    let provider = active_crypto_provider();
    let mut builder =
        rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(root_store), provider);

    if !all_crls.is_empty() {
        builder = builder.with_crls(all_crls);
        if options.enforce_crl_expiration {
            builder = builder.enforce_revocation_expiration();
        }
    }

    if options.allow_unauthenticated {
        builder = builder.allow_unauthenticated();
    }

    let verifier = builder
        .build()
        .map_err(|e| TlsError::InvalidClientVerifier {
            label: options.label.clone(),
            detail: e.to_string(),
        })?;

    Ok(BuiltClientVerifier {
        verifier,
        ca_ders,
        crl_ders,
        revoked_serials,
        crl_warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cert_sha256_fingerprint_deterministic_32_bytes() {
        let fp1 = cert_sha256_fingerprint(b"sample-der-cert-bytes").unwrap();
        let fp2 = cert_sha256_fingerprint(b"sample-der-cert-bytes").unwrap();
        let fp3 = cert_sha256_fingerprint(b"different-der-cert-bytes").unwrap();
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, fp3);
    }

    #[test]
    fn test_sanitize_alpn_bytes_and_pqc_group_detection() {
        assert_eq!(sanitize_alpn_bytes(b""), "none");
        assert_eq!(sanitize_alpn_bytes(b"h2"), "h2");
        assert_eq!(sanitize_alpn_bytes(b"h2\r\ninject"), "h2\\r\\ninject");
        assert!(is_pqc_kx_group(rustls::NamedGroup::X25519MLKEM768));
        assert!(is_pqc_kx_group(rustls::NamedGroup::secp256r1MLKEM768));
        assert!(!is_pqc_kx_group(rustls::NamedGroup::X25519));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn test_load_certs_and_key_error_variants() {
        assert!(matches!(
            load_certs("nonexistent_cert_path_12345.pem", "test_server"),
            Err(TlsError::Io { .. })
        ));
        assert!(matches!(
            load_single_key("nonexistent_key_path_12345.pem", "test_server"),
            Err(TlsError::Io { .. })
        ));
        assert!(matches!(
            load_certs_from_pem(b"not a pem", "test_server"),
            Err(TlsError::EmptyCertificates { .. })
        ));
        assert!(matches!(
            load_single_key_from_pem(b"not a key", "test_server"),
            Err(TlsError::MissingPrivateKey { .. })
        ));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn test_build_root_store_none_uses_webpki() {
        let store = build_root_store(None).expect("build_root_store should succeed with None");
        assert!(store.len() > 100);
        let store_pem = build_root_store_from_pem(None).expect("from_pem(None) uses WebPKI");
        assert_eq!(store.len(), store_pem.len());
    }

    #[cfg(feature = "tls")]
    #[test]
    fn test_build_root_store_custom_ca_isolates_and_excludes_webpki() {
        let pki = crate::test_pki::TestPki::new();

        let store = build_root_store(Some(&pki.relay_ca_pem))
            .expect("build_root_store should succeed with custom CA");
        assert_eq!(store.len(), 1);

        let ca_pem = std::fs::read(&pki.relay_ca_pem).unwrap();
        let store_pem = build_root_store_from_pem(Some(&ca_pem))
            .expect("build_root_store_from_pem should isolate custom CA");
        assert_eq!(store_pem.len(), 1);

        let combined_store = build_root_store_with_webpki(Some(&pki.relay_ca_pem))
            .expect("build_root_store_with_webpki should succeed");
        assert!(combined_store.len() > 100);

        let combined_pem = build_root_store_with_webpki_from_pem(Some(&ca_pem))
            .expect("build_root_store_with_webpki_from_pem should succeed");
        assert_eq!(combined_store.len(), combined_pem.len());
    }

    #[cfg(feature = "tls")]
    #[test]
    fn test_build_root_store_rejects_corrupt_der_cert_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let bad_pem = b"-----BEGIN CERTIFICATE-----\nAQIDBA==\n-----END CERTIFICATE-----\n";
        assert!(matches!(
            build_root_store_from_pem(Some(bad_pem)),
            Err(TlsError::InvalidRootCert { .. })
        ));
        assert!(matches!(
            build_root_store_with_webpki_from_pem(Some(bad_pem)),
            Err(TlsError::InvalidRootCert { .. })
        ));

        let pki = crate::test_pki::TestPki::new();
        let dir = pki
            .relay_ca_pem
            .parent()
            .ok_or("TestPki missing parent dir")?;
        let bad_ca_path = dir.join("corrupt_ca.pem");
        std::fs::write(&bad_ca_path, bad_pem)?;

        assert!(matches!(
            build_root_store(Some(&bad_ca_path)),
            Err(TlsError::InvalidRootCert { .. })
        ));
        assert!(matches!(
            build_root_store_with_webpki(Some(&bad_ca_path)),
            Err(TlsError::InvalidRootCert { .. })
        ));
        Ok(())
    }

    #[cfg(feature = "tls")]
    #[test]
    fn test_load_certified_key_and_in_memory_mtls_handshake_with_pqc_display()
    -> Result<(), Box<dyn std::error::Error>> {
        use rustls::pki_types::ServerName;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pki = crate::test_pki::TestPki::new();

        // Load CertifiedKey both from files and from in-memory PEM bytes
        let ck_file = load_certified_key(
            &pki.praeco_public_pem,
            &pki.praeco_public_key,
            "tls_summary_test",
        )?;
        let srv_cert_pem = std::fs::read(&pki.praeco_public_pem)?;
        let srv_key_pem = std::fs::read(&pki.praeco_public_key)?;
        let ck_mem = load_certified_key_from_pem(&srv_cert_pem, &srv_key_pem, "tls_summary_mem")?;
        assert_eq!(ck_file.cert.len(), ck_mem.cert.len());

        let srv_certs = load_certs(&pki.praeco_public_pem, "tls_summary_test")?;
        let srv_key = load_single_key(&pki.praeco_public_key, "tls_summary_test")?;
        let mut srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(srv_certs, srv_key)?;
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];

        let ca_pem = std::fs::read(&pki.public_ca_pem)?;
        let root_store = build_root_store_from_pem(Some(&ca_pem))?;
        let mut cli_cfg = build_tls_client_config_from_pem(root_store, None, None)?;
        cli_cfg.alpn_protocols = vec![b"h2".to_vec()];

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
                let mut cursor = std::io::Cursor::new(&buf);
                server.read_tls(&mut cursor)?;
                server.process_new_packets()?;
            }
            buf.clear();
            let _ = server.write_tls(&mut buf)?;
            if !buf.is_empty() {
                let mut cursor = std::io::Cursor::new(&buf);
                client.read_tls(&mut cursor)?;
                client.process_new_packets()?;
            }
        }

        let srv_summary = TlsNegotiationSummary::from_common_state(&server);
        let cli_summary = TlsNegotiationSummary::from_common_state(&client);

        assert_eq!(srv_summary.protocol_version, "TLSv1_3");
        assert_eq!(srv_summary.kx_group, "X25519MLKEM768");
        assert!(srv_summary.is_pqc);
        assert_eq!(srv_summary.alpn, "h2");
        assert_eq!(srv_summary.handshake_kind, "Full");
        assert_eq!(srv_summary, cli_summary);
        assert!(matches!(srv_summary.protocol_version, Cow::Borrowed(_)));
        assert!(matches!(srv_summary.cipher_suite, Cow::Borrowed(_)));
        assert!(matches!(srv_summary.kx_group, Cow::Borrowed(_)));
        assert!(matches!(srv_summary.alpn, Cow::Borrowed(_)));

        let rendered = srv_summary.to_string();
        assert!(rendered.contains("TLSv1_3/"));
        assert!(rendered.contains("kx=X25519MLKEM768(pqc=true)"));
        assert!(rendered.contains("alpn=h2"));
        assert!(rendered.contains("handshake=Full"));

        // Verify in-memory mTLS client config construction succeeds
        let relay_ca_pem = std::fs::read(&pki.relay_ca_pem)?;
        let cli_cert_pem = std::fs::read(&pki.praeco_client_pem)?;
        let cli_key_pem = std::fs::read(&pki.praeco_client_key)?;
        let mtls_store = build_root_store_from_pem(Some(&relay_ca_pem))?;
        let _mtls_cfg =
            build_tls_client_config_from_pem(mtls_store, Some(&cli_cert_pem), Some(&cli_key_pem))?;

        Ok(())
    }

    #[cfg(feature = "tls")]
    #[test]
    fn test_build_tls_client_config_rejects_partial_client_auth_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let pki = crate::test_pki::TestPki::new();
        let relay_ca_pem = std::fs::read(&pki.relay_ca_pem)?;
        let cli_cert_pem = std::fs::read(&pki.praeco_client_pem)?;
        let cli_key_pem = std::fs::read(&pki.praeco_client_key)?;

        // File-based API: cert without key and key without cert fail closed
        assert!(matches!(
            build_tls_client_config(
                build_root_store(Some(&pki.relay_ca_pem))?,
                Some(&pki.praeco_client_pem),
                None,
            ),
            Err(TlsError::IncompleteClientAuth)
        ));
        assert!(matches!(
            build_tls_client_config(
                build_root_store(Some(&pki.relay_ca_pem))?,
                None,
                Some(&pki.praeco_client_key),
            ),
            Err(TlsError::IncompleteClientAuth)
        ));

        // In-memory PEM API: cert without key and key without cert fail closed
        assert!(matches!(
            build_tls_client_config_from_pem(
                build_root_store_from_pem(Some(&relay_ca_pem))?,
                Some(&cli_cert_pem),
                None,
            ),
            Err(TlsError::IncompleteClientAuth)
        ));
        assert!(matches!(
            build_tls_client_config_from_pem(
                build_root_store_from_pem(Some(&relay_ca_pem))?,
                None,
                Some(&cli_key_pem),
            ),
            Err(TlsError::IncompleteClientAuth)
        ));

        Ok(())
    }

    #[cfg(all(feature = "tls", feature = "crl"))]
    #[test]
    fn test_build_client_cert_verifier_file_and_pem_with_crl_artifacts()
    -> Result<(), Box<dyn std::error::Error>> {
        let pki = crate::test_pki::TestPki::new();

        // Empty specs must fail closed
        assert!(matches!(
            build_client_cert_verifier(&[], &ClientVerifierOptions::default()),
            Err(TlsError::EmptyCertificates { .. })
        ));

        // File-based CA + revoking CRL in a single pass
        let spec_file = ClientCaSpec::from_file(&pki.relay_ca_pem)
            .with_crl_file(&pki.relay_crl_revoking_client_pem);
        let built_file = build_client_cert_verifier(
            &[spec_file],
            &ClientVerifierOptions::default()
                .with_label("relay-test")
                .with_allow_unauthenticated(false)
                .with_enforce_crl_expiration(true),
        )?;
        assert_eq!(built_file.ca_ders.len(), 1);
        assert_eq!(built_file.crl_ders.len(), 1);
        assert_eq!(built_file.revoked_serials.len(), 1);
        assert!(built_file.crl_warnings.is_empty());

        let client_certs = crate::x509::load_cert_ders_file(&pki.praeco_client_pem)?;
        assert!(crate::crl::is_cert_serial_revoked(
            client_certs[0].as_ref(),
            &built_file.revoked_serials
        )?);

        // In-memory PEM parity + optional unauthenticated mode
        let ca_pem = std::fs::read(&pki.relay_ca_pem)?;
        let crl_pem = std::fs::read(&pki.relay_crl_revoking_client_pem)?;
        let spec_mem = ClientCaSpec::from_pem(&ca_pem).with_crl_pem(&crl_pem);
        let built_mem = build_client_cert_verifier(
            &[spec_mem],
            &ClientVerifierOptions::default().with_allow_unauthenticated(true),
        )?;
        assert_eq!(built_mem.ca_ders, built_file.ca_ders);
        assert_eq!(built_mem.crl_ders, built_file.crl_ders);
        assert_eq!(built_mem.revoked_serials, built_file.revoked_serials);

        Ok(())
    }
}
