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
    /// Normalized big-endian certificate serial number bytes (leading `0x00` ASN.1
    /// sign-padding stripped; `[0x00]` preserved for serial `0`).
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
/// arc components, validating canonical decimal components and ITU-T X.660 root arc
/// constraints (`arcs.len() >= 2`, `arcs[0] <= 2`, and `arcs[1] < 40` when `arcs[0] < 2`).
///
/// # Errors
///
/// Returns [`X509Error::InvalidOid`] if `oid_str` is empty/whitespace, contains non-digit
/// components (such as `"+1"`), fails `u64` parsing, or violates ITU-T X.660 root arc rules.
pub fn parse_oid_components(oid_str: &str) -> Result<Vec<u64>, X509Error> {
    let trimmed = oid_str.trim();
    if trimmed.is_empty() {
        return Err(X509Error::InvalidOid("OID must not be empty".to_string()));
    }
    let arcs: Vec<u64> = trimmed
        .split('.')
        .map(|part| {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(X509Error::InvalidOid(format!(
                    "invalid OID component '{part}'"
                )));
            }
            part.parse::<u64>()
                .map_err(|_| X509Error::InvalidOid(format!("invalid OID component '{part}'")))
        })
        .collect::<Result<Vec<_>, _>>()?;

    if arcs.len() < 2 {
        return Err(X509Error::InvalidOid(
            "OID must contain at least two numeric arcs".to_string(),
        ));
    }
    if arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err(X509Error::InvalidOid(format!(
            "invalid ITU-T X.660 root arcs '{}.{}'",
            arcs[0], arcs[1]
        )));
    }
    Ok(arcs)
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

/// Decodes raw DER/BER OBJECT IDENTIFIER value octets (ITU-T X.690 §8.19) into
/// numeric `u128` arcs, supporting both standard enterprise OIDs and full 128-bit
/// UUID-based OIDs (`2.25.<128-bit-UUID>`) without requiring `asn1-rs/bigint`.
///
/// Returns `None` if the DER encoding is empty, truncated, non-canonical, or contains
/// an arc exceeding `u128::MAX`.
fn decode_oid_arcs_u128(der_bytes: &[u8]) -> Option<Vec<u128>> {
    if der_bytes.is_empty() {
        return None;
    }

    let mut arcs = Vec::with_capacity(8);
    let mut idx = 0usize;

    // Decode a single base-128 big-endian VLQ subidentifier into `u128`.
    let read_subid = |pos: &mut usize| -> Option<u128> {
        let first = *der_bytes.get(*pos)?;
        // ITU-T X.690 §8.19.2: subidentifier must be minimally encoded (no leading 0x80).
        if first == 0x80 {
            return None;
        }
        let mut val = 0u128;
        loop {
            let b = *der_bytes.get(*pos)?;
            *pos += 1;
            if val > (u128::MAX >> 7) {
                return None;
            }
            val = (val << 7) | u128::from(b & 0x7F);
            if (b & 0x80) == 0 {
                return Some(val);
            }
        }
    };

    let first_subid = read_subid(&mut idx)?;
    let (arc0, arc1) = if first_subid < 40 {
        (0u128, first_subid)
    } else if first_subid < 80 {
        (1u128, first_subid - 40)
    } else {
        (2u128, first_subid - 80)
    };
    arcs.push(arc0);
    arcs.push(arc1);

    while idx < der_bytes.len() {
        arcs.push(read_subid(&mut idx)?);
    }

    Some(arcs)
}

/// Checks whether `arcs` strictly starts with `base_components` and has at least one trailing arc.
#[inline]
fn arcs_match_prefix(arcs: &[u128], base_components: &[u64]) -> bool {
    arcs.len() > base_components.len()
        && arcs
            .iter()
            .zip(base_components.iter())
            .all(|(&arc, &base)| arc == u128::from(base))
}

/// Formats numeric OID arcs as a dot-separated string (e.g. `"2.25.329800735698586629295641978511506172918"`).
fn format_oid_arcs(arcs: &[u128]) -> String {
    let mut out = String::new();
    for (i, arc) in arcs.iter().enumerate() {
        if i > 0 {
            out.push('.');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{arc}");
    }
    out
}

/// Extracts matching OID suffixes relative to `base_oid` from an already-parsed certificate.
///
/// Compares raw numeric OID arc components (up to 128-bit arcs, supporting both enterprise
/// and `2.25.<UUID>` OIDs) before allocating any string.
fn extract_oids_from_parsed(x509: &X509Certificate<'_>, base_oid: Option<&[u64]>) -> Vec<String> {
    let mut oids = Vec::new();
    let base_components = match base_oid {
        Some(v) if !v.is_empty() => v,
        _ => return oids,
    };

    for ext in x509.extensions() {
        let Some(arcs) = decode_oid_arcs_u128(ext.oid.as_bytes()) else {
            continue;
        };
        if arcs_match_prefix(&arcs, base_components) {
            oids.push(format_oid_arcs(&arcs[base_components.len()..]));
        }
    }
    oids
}

/// Normalizes DER/BER X.509 serial integer bytes by stripping leading `0x00`
/// sign-padding bytes (while preserving `[0x00]` for serial `0`) so certificates
/// and CRL entries compare identically even when CAs/CRL tools disagree on
/// leading `0x00` padding for MSB-set serials.
#[inline]
pub(crate) fn normalize_serial_bytes(raw: &[u8]) -> &[u8] {
    match raw.iter().position(|&b| b != 0) {
        Some(idx) => &raw[idx..],
        None if raw.is_empty() => raw,
        None => &raw[raw.len() - 1..],
    }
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
        serial_raw: normalize_serial_bytes(x509.raw_serial()).to_vec(),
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
        let oid_str = match decode_oid_arcs_u128(ext.oid.as_bytes()) {
            Some(arcs) => {
                if let Some(prefix) = base_oid
                    && !arcs_match_prefix(&arcs, prefix)
                {
                    continue;
                }
                format_oid_arcs(&arcs)
            }
            None => {
                if base_oid.is_some() {
                    continue;
                }
                ext.oid.to_string()
            }
        };
        let utf8_val = x509_parser::der_parser::parse_der(ext.value)
            .ok()
            .and_then(|(rem, ber)| {
                if !rem.is_empty() {
                    return None;
                }
                match ber.content {
                    BerObjectContent::UTF8String(s) => Some(s.to_string()),
                    _ => None,
                }
            });
        out.push((oid_str, utf8_val));
    }
    Ok(out)
}

/// Extracts a certificate's `notAfter` UNIX timestamp (seconds) and normalized big-endian
/// serial number bytes (leading `0x00` ASN.1 sign-padding stripped; `[0x00]` preserved for
/// serial `0`).
///
/// # Errors
///
/// Returns [`X509Error::ParseDer`] if `cert_der` cannot be parsed.
pub fn extract_cert_validity_and_serial(cert_der: &[u8]) -> Result<(i64, Vec<u8>), X509Error> {
    let (_, x509) =
        X509Certificate::from_der(cert_der).map_err(|e| X509Error::ParseDer(e.to_string()))?;
    Ok((
        x509.validity().not_after.timestamp(),
        normalize_serial_bytes(x509.raw_serial()).to_vec(),
    ))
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
        assert!(matches!(parse_oid_components("+1.3"), Err(X509Error::InvalidOid(_))));
        assert!(matches!(parse_oid_components("1"), Err(X509Error::InvalidOid(_))));
        assert!(matches!(parse_oid_components("3.1"), Err(X509Error::InvalidOid(_))));
        assert!(matches!(parse_oid_components("1.40"), Err(X509Error::InvalidOid(_))));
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

        // DER UTF8String followed by trailing smuggled garbage must NOT decode as valid UTF8String
        let mut der_utf8_trailing = der_utf8.clone();
        der_utf8_trailing.extend_from_slice(b"trailing");

        let mut params = CertificateParams::default();
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(&[2, 25, 42], der_utf8));
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(&[2, 25, 99], vec![0xFF, 0x00]));
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(&[2, 25, 100], der_utf8_trailing));
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();

        let extracted = extract_custom_oid_utf8_values(cert.der().as_ref(), Some(&[2, 25])).unwrap();
        assert_eq!(
            extracted,
            vec![
                ("2.25.42".to_string(), Some("Admin-Role".to_string())),
                ("2.25.99".to_string(), None),
                ("2.25.100".to_string(), None),
            ]
        );
        assert!(
            extract_custom_oid_utf8_values(cert.der().as_ref(), Some(&[]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn test_128bit_uuid_oid_arc_supported_across_all_x509_extractors() {
        use rcgen::{CertificateParams, CustomExtension, KeyPair};

        // Real 128-bit UUID (RFC 4122 example f81d4fae-7dec-11d0-a765-00a0c91e6bf6)
        // exceeds u64::MAX and exercises 19-byte base-128 DER VLQ encoding under arc 2.25.
        let uuid_u128: u128 = 0xf81d_4fae_7dec_11d0_a765_00a0_c91e_6bf6;
        let uuid_dec = uuid_u128.to_string();
        assert_eq!(uuid_dec, "329800735698586629295641978511506172918");

        // Encode `2.25.<uuid_u128>` in DER OID value bytes (1 byte for 2*40+25=0x69 + 19 VLQ bytes = 20 bytes)
        let mut uuid_oid_der = vec![0x69u8];
        let mut vlq_rev = Vec::new();
        let mut v = uuid_u128;
        vlq_rev.push((v & 0x7F) as u8);
        v >>= 7;
        while v > 0 {
            vlq_rev.push(((v & 0x7F) as u8) | 0x80);
            v >>= 7;
        }
        vlq_rev.reverse();
        assert_eq!(vlq_rev.len(), 19);
        uuid_oid_der.extend_from_slice(&vlq_rev);
        assert_eq!(uuid_oid_der.len(), 20);

        // Verify direct decoder round-trip including u128::MAX boundary
        assert_eq!(
            decode_oid_arcs_u128(&uuid_oid_der),
            Some(vec![2, 25, uuid_u128])
        );
        let mut max_oid_der = vec![0x69u8, 0x83];
        max_oid_der.extend(std::iter::repeat_n(0xFFu8, 17));
        max_oid_der.push(0x7F);
        assert_eq!(
            decode_oid_arcs_u128(&max_oid_der),
            Some(vec![2, 25, u128::MAX])
        );

        // Build a real X.509 certificate with a placeholder 20-byte OID body under `2.25`,
        // then swap the 20-byte OID body in-place (preserving every DER length byte).
        let placeholder_arcs: [u64; 21] = [
            2, 25, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
        ];
        let placeholder_der: Vec<u8> = std::iter::once(0x69u8).chain(1u8..=19u8).collect();
        let mut der_utf8 = vec![0x0C, b"UUID-Role-Admin".len() as u8];
        der_utf8.extend_from_slice(b"UUID-Role-Admin");

        let mut params = CertificateParams::default();
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(&placeholder_arcs, der_utf8));
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();

        let mut patched_der = cert.der().as_ref().to_vec();
        let pos = patched_der
            .windows(placeholder_der.len())
            .position(|w| w == placeholder_der.as_slice())
            .expect("placeholder OID bytes present in DER");
        patched_der[pos..pos + placeholder_der.len()].copy_from_slice(&uuid_oid_der);

        // End-to-end verification across all three public X.509 OID APIs
        let meta = inspect_leaf_cert(&patched_der, Some(&[2, 25])).unwrap();
        assert_eq!(meta.custom_oid_suffixes, vec![uuid_dec.clone()]);

        let suffixes = extract_custom_oids(&patched_der, &[2, 25]).unwrap();
        assert_eq!(suffixes, vec![uuid_dec.clone()]);

        let full_values = extract_custom_oid_utf8_values(&patched_der, Some(&[2, 25])).unwrap();
        assert_eq!(
            full_values,
            vec![(
                format!("2.25.{uuid_dec}"),
                Some("UUID-Role-Admin".to_string())
            )]
        );
    }

    #[test]
    fn test_normalize_serial_bytes_strips_leading_zero_padding() {
        assert_eq!(normalize_serial_bytes(&[0x00, 0x80]), &[0x80]);
        assert_eq!(normalize_serial_bytes(&[0x80]), &[0x80]);
        assert_eq!(normalize_serial_bytes(&[0x00, 0x00, 0x05]), &[0x05]);
        assert_eq!(normalize_serial_bytes(&[0x00, 0x00]), &[0x00]);
        assert_eq!(normalize_serial_bytes(&[0x00]), &[0x00]);
        assert!(normalize_serial_bytes(&[]).is_empty());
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
