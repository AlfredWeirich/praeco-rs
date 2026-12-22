//! X.509 certificate inspection, SAN/OID extraction, and validity utilities.
//!
//! Enabled via the `x509` Cargo feature (also implied by `crl`). Provides
//! single-pass DER parsing for leaf certificates so mTLS servers, relays, and
//! CLI diagnostic tools share one consistent implementation without pulling in
//! `rustls` or `webpki-roots`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls_pki_types::{CertificateDer, pem::PemObject};
use thiserror::Error;
use x509_parser::der_parser::ber::BerObjectContent;
use x509_parser::prelude::{FromDer, GeneralName, ParsedExtension, X509Certificate};

/// Errors returned when loading or inspecting X.509 certificates and OIDs.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum X509Error {
    /// Reading a certificate file from disk failed.
    #[error("Failed to read certificate file: {0}")]
    Io(String),

    /// The PEM input contained zero `CERTIFICATE` blocks.
    #[error("PEM input contains no X.509 certificate blocks")]
    EmptyPem,

    /// Decoding PEM framing failed.
    #[error("Failed to decode certificate PEM: {0}")]
    InvalidPem(String),

    /// DER parsing of an X.509 certificate failed.
    #[error("Failed to parse X.509 DER certificate: {0}")]
    ParseDer(String),

    /// A dot-separated OID string was empty or contained invalid integer components.
    #[error("Invalid OID string: {0}")]
    InvalidOid(String),
}

/// Identity and validity metadata extracted in a single DER pass from an X.509 leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeafCertMetadata {
    /// First Common Name (`CN`) attribute from the certificate Subject DN, if present.
    pub subject_cn: Option<String>,
    /// All DNS Subject Alternative Names (`DNSName`) in certificate order.
    pub dns_sans: Vec<String>,
    /// All IP Subject Alternative Names (`IPAddress`, IPv4 and IPv6) in certificate order.
    pub ip_sans: Vec<IpAddr>,
    /// Raw DER integer bytes of the certificate serial number.
    pub serial_raw: Vec<u8>,
    /// Certificate `notBefore` validity timestamp (UNIX seconds).
    pub not_before_unix: i64,
    /// Certificate `notAfter` validity timestamp (UNIX seconds).
    pub not_after_unix: i64,
    /// Trailing dot-separated OID suffixes for extensions matching the requested `base_oid`.
    pub custom_oid_suffixes: Vec<String>,
}

impl LeafCertMetadata {
    /// Returns `true` if `unix_now` is strictly past [`Self::not_after_unix`].
    pub fn is_expired_at(&self, unix_now: i64) -> bool {
        unix_now > self.not_after_unix
    }

    /// Returns `true` if the certificate is already expired or will expire within `window`
    /// relative to `unix_now`.
    pub fn expires_within_at(&self, unix_now: i64, window: Duration) -> bool {
        let window_secs = i64::try_from(window.as_secs()).unwrap_or(i64::MAX);
        let threshold = unix_now.saturating_add(window_secs);
        self.not_after_unix <= threshold
    }
}

/// Parses a dot-separated OID string (e.g. `"1.3.6.1.4.1.32473"`) into its numeric
/// arc components.
///
/// # Errors
///
/// Returns [`X509Error::InvalidOid`] if `oid_str` is empty/whitespace or any component
/// fails `u64` parsing.
pub fn parse_oid_components(oid_str: &str) -> Result<Vec<u64>, X509Error> {
    let trimmed = oid_str.trim();
    if trimmed.is_empty() {
        return Err(X509Error::InvalidOid("OID must not be empty".to_string()));
    }
    trimmed
        .split('.')
        .map(|part| {
            part.parse::<u64>()
                .map_err(|_| X509Error::InvalidOid(format!("invalid OID component '{part}'")))
        })
        .collect()
}

/// Decodes all `-----BEGIN CERTIFICATE-----` blocks from a PEM byte slice into
/// DER-encoded [`CertificateDer`] items.
///
/// Fails closed if the PEM input is malformed or contains zero certificates.
///
/// # Errors
///
/// Returns [`X509Error::InvalidPem`] on PEM framing errors or [`X509Error::EmptyPem`]
/// when no certificates are present.
pub fn load_cert_ders_from_pem(
    pem_bytes: &[u8],
) -> Result<Vec<CertificateDer<'static>>, X509Error> {
    let certs = CertificateDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| X509Error::InvalidPem(e.to_string()))?;
    if certs.is_empty() {
        return Err(X509Error::EmptyPem);
    }
    Ok(certs)
}

/// Reads a PEM certificate file from disk and decodes all `CERTIFICATE` blocks.
///
/// # Errors
///
/// Returns [`X509Error::Io`], [`X509Error::InvalidPem`], or [`X509Error::EmptyPem`].
pub fn load_cert_ders_file(path: impl AsRef<Path>) -> Result<Vec<CertificateDer<'static>>, X509Error> {
    let path_ref = path.as_ref();
    let bytes = std::fs::read(path_ref)
        .map_err(|e| X509Error::Io(format!("'{}': {e}", path_ref.display())))?;
    load_cert_ders_from_pem(&bytes)
}

/// Extracts matching OID suffixes relative to `base_oid` from an already-parsed certificate.
///
/// Compares raw `u64` OID arc components before allocating any string.
fn extract_oids_from_parsed(x509: &X509Certificate<'_>, base_oid: Option<&[u64]>) -> Vec<String> {
    let mut oids = Vec::new();
    let base_components = match base_oid {
        Some(v) if !v.is_empty() => v,
        _ => return oids,
    };

    for ext in x509.extensions() {
        let Some(mut oid_iter) = ext.oid.iter() else {
            continue;
        };

        let mut is_match = true;
        for &base_part in base_components {
            match oid_iter.next() {
                Some(cert_part) if cert_part == base_part => {}
                _ => {
                    is_match = false;
                    break;
                }
            }
        }

        if is_match {
            let suffix_parts: Vec<String> = oid_iter.map(|u| u.to_string()).collect();
            if !suffix_parts.is_empty() {
                oids.push(suffix_parts.join("."));
            }
        }
    }
    oids
}

/// Checks whether `oid` starts with `base_components` and has at least one trailing arc.
fn oid_matches_prefix(oid: &x509_parser::oid_registry::Oid<'_>, base_components: &[u64]) -> bool {
    let Some(mut oid_iter) = oid.iter() else {
        return false;
    };
    for &base_part in base_components {
        match oid_iter.next() {
            Some(cert_part) if cert_part == base_part => {}
            _ => return false,
        }
    }
    oid_iter.next().is_some()
}

/// Parses a DER-encoded X.509 leaf certificate in a **single pass** and extracts its
/// Subject CN, DNS/IP SANs, serial number, validity timestamps, and optional custom
/// OID suffixes matching `base_oid`.
///
/// # Errors
///
/// Returns [`X509Error::ParseDer`] if `cert_der` is not a valid DER X.509 certificate.
pub fn inspect_leaf_cert(
    cert_der: &[u8],
    base_oid: Option<&[u64]>,
) -> Result<LeafCertMetadata, X509Error> {
    let (_, x509) =
        X509Certificate::from_der(cert_der).map_err(|e| X509Error::ParseDer(e.to_string()))?;

    let subject_cn = x509
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);

    let mut dns_sans = Vec::new();
    let mut ip_sans = Vec::new();
    for ext in x509.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                match name {
                    GeneralName::DNSName(domain) => dns_sans.push((*domain).to_string()),
                    GeneralName::IPAddress(bytes) => {
                        if let Ok(octets) = <[u8; 4]>::try_from(*bytes) {
                            ip_sans.push(IpAddr::V4(Ipv4Addr::from(octets)));
                        } else if let Ok(octets) = <[u8; 16]>::try_from(*bytes) {
                            ip_sans.push(IpAddr::V6(Ipv6Addr::from(octets)));
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let custom_oid_suffixes = extract_oids_from_parsed(&x509, base_oid);
    let validity = x509.validity();

    Ok(LeafCertMetadata {
        subject_cn,
        dns_sans,
        ip_sans,
        serial_raw: x509.raw_serial().to_vec(),
        not_before_unix: validity.not_before.timestamp(),
        not_after_unix: validity.not_after.timestamp(),
        custom_oid_suffixes,
    })
}

/// Extracts all DNS Subject Alternative Names (`DNSName`) from a DER-encoded X.509 certificate.
///
/// # Errors
///
/// Returns [`X509Error::ParseDer`] if `cert_der` cannot be parsed.
pub fn extract_dns_sans(cert_der: &[u8]) -> Result<Vec<String>, X509Error> {
    let (_, x509) =
        X509Certificate::from_der(cert_der).map_err(|e| X509Error::ParseDer(e.to_string()))?;
    let mut dns_sans = Vec::new();
    for ext in x509.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::DNSName(dns) = name {
                    dns_sans.push((*dns).to_string());
                }
            }
        }
    }
    Ok(dns_sans)
}

/// Extracts dot-separated OID suffixes matching `base_oid` from a DER-encoded X.509 certificate.
///
/// Returns an empty `Vec` if `base_oid` is empty or no extension matches.
///
/// # Errors
///
/// Returns [`X509Error::ParseDer`] if `cert_der` cannot be parsed.
pub fn extract_custom_oids(cert_der: &[u8], base_oid: &[u64]) -> Result<Vec<String>, X509Error> {
    let (_, x509) =
        X509Certificate::from_der(cert_der).map_err(|e| X509Error::ParseDer(e.to_string()))?;
    Ok(extract_oids_from_parsed(&x509, Some(base_oid)))
}

/// Extracts `(full_oid_string, optional_utf8_value)` pairs from a DER-encoded X.509 certificate.
///
/// - When `base_oid` is `Some(prefix)` (non-empty), only extensions strictly under `prefix`
///   (e.g. `&[2, 25]` for UUID-based OIDs) are included; `Some(&[])` yields an empty `Vec`.
/// - When `base_oid` is `None`, all extensions in the certificate are returned.
///
/// The optional string value is populated when the extension payload decodes as a DER
/// `UTF8String`.
///
/// # Errors
///
/// Returns [`X509Error::ParseDer`] if `cert_der` cannot be parsed.
pub fn extract_custom_oid_utf8_values(
    cert_der: &[u8],
    base_oid: Option<&[u64]>,
) -> Result<Vec<(String, Option<String>)>, X509Error> {
    let (_, x509) =
        X509Certificate::from_der(cert_der).map_err(|e| X509Error::ParseDer(e.to_string()))?;

    if matches!(base_oid, Some([])) {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for ext in x509.extensions() {
        if let Some(prefix) = base_oid
            && !oid_matches_prefix(&ext.oid, prefix)
        {
            continue;
        }
        let utf8_val = x509_parser::der_parser::parse_der(ext.value)
            .ok()
            .and_then(|(_, ber)| match ber.content {
                BerObjectContent::UTF8String(s) => Some(s.to_string()),
                _ => None,
            });
        out.push((ext.oid.to_string(), utf8_val));
    }
    Ok(out)
}

/// Extracts a certificate's `notAfter` UNIX timestamp (seconds) and raw DER serial bytes.
///
/// # Errors
///
/// Returns [`X509Error::ParseDer`] if `cert_der` cannot be parsed.
pub fn extract_cert_validity_and_serial(cert_der: &[u8]) -> Result<(i64, Vec<u8>), X509Error> {
    let (_, x509) =
        X509Certificate::from_der(cert_der).map_err(|e| X509Error::ParseDer(e.to_string()))?;
    Ok((x509.validity().not_after.timestamp(), x509.raw_serial().to_vec()))
}

/// Returns `true` if the DER-encoded certificate is already expired or will expire
/// within `window` from the current wall-clock time.
///
/// # Errors
///
/// Returns [`X509Error::ParseDer`] if `cert_der` cannot be parsed.
pub fn cert_expires_within(cert_der: &[u8], window: Duration) -> Result<bool, X509Error> {
    let (not_after, _) = extract_cert_validity_and_serial(cert_der)?;
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let window_secs = i64::try_from(window.as_secs()).unwrap_or(i64::MAX);
    Ok(not_after <= now_ts.saturating_add(window_secs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_oid_components_valid_and_invalid() {
        assert_eq!(
            parse_oid_components("1.3.6.1.4.1.32473").unwrap(),
            vec![1, 3, 6, 1, 4, 1, 32473]
        );
        assert_eq!(parse_oid_components(" 2.25 ").unwrap(), vec![2, 25]);
        assert!(matches!(parse_oid_components(""), Err(X509Error::InvalidOid(_))));
        assert!(matches!(parse_oid_components("   "), Err(X509Error::InvalidOid(_))));
        assert!(matches!(parse_oid_components("1.3..4"), Err(X509Error::InvalidOid(_))));
        assert!(matches!(parse_oid_components("1.abc.2"), Err(X509Error::InvalidOid(_))));
    }

    #[test]
    fn test_inspect_leaf_cert_extracts_cn_sans_oids_and_validity() {
        let pki = crate::test_pki::TestPki::new();

        // 1. Public server cert has DNS SANs and IP SAN 127.0.0.1
        let srv_certs = load_cert_ders_file(&pki.praeco_public_pem).unwrap();
        assert_eq!(srv_certs.len(), 1);
        let srv_meta = inspect_leaf_cert(srv_certs[0].as_ref(), None).unwrap();
        assert_eq!(srv_meta.subject_cn.as_deref(), Some("api.example.test"));
        assert!(srv_meta.dns_sans.contains(&"localhost".to_string()));
        assert!(srv_meta.dns_sans.contains(&"api.example.test".to_string()));
        assert!(srv_meta.ip_sans.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!srv_meta.is_expired_at(srv_meta.not_before_unix));
        assert!(!cert_expires_within(srv_certs[0].as_ref(), Duration::from_secs(60)).unwrap());

        // 2. Client cert has custom enterprise OID 1.3.6.1.4.1.32473.1 and serial 1001
        let client_certs = load_cert_ders_file(&pki.praeco_client_pem).unwrap();
        let base_oid = parse_oid_components("1.3.6.1.4.1.32473").unwrap();
        let cli_meta = inspect_leaf_cert(client_certs[0].as_ref(), Some(&base_oid)).unwrap();
        assert_eq!(cli_meta.subject_cn.as_deref(), Some("praeco-gateway-client"));
        assert_eq!(cli_meta.custom_oid_suffixes, vec!["1"]);
        assert_eq!(
            extract_custom_oids(client_certs[0].as_ref(), &base_oid).unwrap(),
            vec!["1"]
        );
        assert_eq!(
            extract_dns_sans(client_certs[0].as_ref()).unwrap(),
            vec![
                "api.example.test",
                "onboarding.example.test",
                "admin.example.test",
                "idp.example.test"
            ]
        );

        let (not_after, serial) = extract_cert_validity_and_serial(client_certs[0].as_ref()).unwrap();
        assert_eq!(not_after, cli_meta.not_after_unix);
        assert_eq!(serial, cli_meta.serial_raw);

        // 3. No-SAN client cert returns empty SAN lists cleanly
        let nosan_certs = load_cert_ders_file(&pki.nosan_client_pem).unwrap();
        let nosan_meta = inspect_leaf_cert(nosan_certs[0].as_ref(), Some(&base_oid)).unwrap();
        assert!(nosan_meta.dns_sans.is_empty());
        assert!(nosan_meta.ip_sans.is_empty());
        assert!(nosan_meta.custom_oid_suffixes.is_empty());
    }

    #[test]
    fn test_extract_custom_oid_utf8_values_decodes_der_utf8string() {
        use rcgen::{CertificateParams, CustomExtension, KeyPair};

        // Construct a DER-encoded UTF8String ("Admin-Role") under UUID arc 2.25.42
        let mut der_utf8 = vec![0x0C, b"Admin-Role".len() as u8];
        der_utf8.extend_from_slice(b"Admin-Role");

        let mut params = CertificateParams::default();
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(&[2, 25, 42], der_utf8));
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(&[2, 25, 99], vec![0xFF, 0x00]));
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();

        let extracted = extract_custom_oid_utf8_values(cert.der().as_ref(), Some(&[2, 25])).unwrap();
        assert_eq!(
            extracted,
            vec![
                ("2.25.42".to_string(), Some("Admin-Role".to_string())),
                ("2.25.99".to_string(), None),
            ]
        );
        assert!(
            extract_custom_oid_utf8_values(cert.der().as_ref(), Some(&[]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn test_corrupt_der_and_empty_pem_fail_closed() {
        assert!(matches!(
            inspect_leaf_cert(b"not-der", None),
            Err(X509Error::ParseDer(_))
        ));
        assert!(matches!(
            load_cert_ders_from_pem(b"no pem blocks here"),
            Err(X509Error::EmptyPem)
        ));
        assert!(matches!(
            load_cert_ders_file("nonexistent_x509_cert_file.pem"),
            Err(X509Error::Io(_))
        ));
    }
}
