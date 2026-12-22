//! Shared X.509 CRL loading, expiration validation, summary inspection, and
//! serial-revocation checking.
//!
//! Used by both `praeco-rs` and `praeco-relay-server` so CRL handling cannot diverge.

use std::collections::HashSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rustls_pki_types::{CertificateRevocationListDer, pem::PemObject};
use thiserror::Error;

/// Error returned when loading, validating, or parsing an X.509 CRL.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrlValidationError {
    /// Reading a CRL file from disk failed.
    #[error("Failed to read CRL file: {0}")]
    Io(String),

    /// Decoding PEM framing failed.
    #[error("Failed to decode CRL PEM: {0}")]
    InvalidPem(String),

    /// The CRL input contained zero `X509 CRL` PEM blocks.
    #[error("CRL contains no entries/blocks")]
    Empty,

    /// DER parsing of the X.509 CRL or certificate failed.
    #[error("Failed to parse CRL: {0}")]
    Parse(String),

    /// The CRL lacks the mandatory `nextUpdate` timestamp.
    #[error("CRL does not contain a nextUpdate field")]
    MissingNextUpdate,

    /// The CRL's `nextUpdate` timestamp is in the past.
    #[error("CRL has expired (nextUpdate: {next_update})")]
    Expired {
        /// Human-readable `nextUpdate` value reported by the CRL.
        next_update: String,
    },
}

/// Aggregated metadata computed across one or more X.509 CRLs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct CrlSummary {
    /// Number of CRL blocks inspected.
    pub crl_count: usize,
    /// Total number of revoked certificate entries across all inspected CRLs.
    pub revoked_certs_count: usize,
    /// Earliest `nextUpdate` timestamp (UNIX seconds) found across the CRLs, if any.
    pub earliest_next_update_unix: Option<i64>,
}

/// Decodes all `-----BEGIN X509 CRL-----` PEM blocks from an in-memory byte slice.
///
/// Fails closed if the PEM framing is invalid or contains zero CRL blocks.
///
/// # Errors
///
/// Returns [`CrlValidationError::InvalidPem`] or [`CrlValidationError::Empty`].
pub fn load_crls_from_pem(
    pem_bytes: &[u8],
) -> Result<Vec<CertificateRevocationListDer<'static>>, CrlValidationError> {
    let crls = CertificateRevocationListDer::pem_slice_iter(pem_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CrlValidationError::InvalidPem(e.to_string()))?;
    if crls.is_empty() {
        return Err(CrlValidationError::Empty);
    }
    Ok(crls)
}

/// Reads a PEM-encoded CRL file from disk and decodes all `X509 CRL` blocks.
///
/// Fails closed if the file cannot be read, contains invalid PEM framing, or
/// has zero CRL blocks.
///
/// # Errors
///
/// Returns [`CrlValidationError::Io`], [`CrlValidationError::InvalidPem`], or
/// [`CrlValidationError::Empty`].
pub fn load_crls_file(
    path: impl AsRef<Path>,
) -> Result<Vec<CertificateRevocationListDer<'static>>, CrlValidationError> {
    let path_ref = path.as_ref();
    let bytes = std::fs::read(path_ref)
        .map_err(|e| CrlValidationError::Io(format!("'{}': {e}", path_ref.display())))?;
    load_crls_from_pem(&bytes)
}

fn current_unix_timestamp() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Checks a single DER-encoded X.509 CRL for structural validity and expiration (`nextUpdate`).
///
/// # Errors
///
/// Returns [`CrlValidationError::Parse`], [`CrlValidationError::MissingNextUpdate`],
/// or [`CrlValidationError::Expired`].
pub fn check_crl_not_expired(crl_der: &[u8]) -> Result<(), CrlValidationError> {
    let (_, parsed_crl) = x509_parser::parse_x509_crl(crl_der)
        .map_err(|e| CrlValidationError::Parse(e.to_string()))?;

    let Some(next_update) = parsed_crl.next_update() else {
        return Err(CrlValidationError::MissingNextUpdate);
    };

    if next_update.timestamp() < current_unix_timestamp() {
        return Err(CrlValidationError::Expired {
            next_update: next_update.to_string(),
        });
    }

    Ok(())
}

/// Inspects a non-empty slice of DER-encoded CRLs in a single pass, returning an
/// aggregated [`CrlSummary`] (total CRL count, revoked certificate count, and
/// earliest `nextUpdate`).
///
/// When `enforce_not_expired` is `true`, fails closed with
/// [`CrlValidationError::MissingNextUpdate`] or [`CrlValidationError::Expired`]
/// if any CRL lacks `nextUpdate` or has expired.
///
/// # Errors
///
/// Returns [`CrlValidationError::Empty`], [`CrlValidationError::Parse`],
/// [`CrlValidationError::MissingNextUpdate`], or [`CrlValidationError::Expired`].
pub fn inspect_crls(
    crls: &[CertificateRevocationListDer<'_>],
    enforce_not_expired: bool,
) -> Result<CrlSummary, CrlValidationError> {
    if crls.is_empty() {
        return Err(CrlValidationError::Empty);
    }

    let now_ts = current_unix_timestamp();
    let mut revoked_certs_count = 0usize;
    let mut earliest_next_update_unix: Option<i64> = None;

    for crl_der in crls {
        let (_, parsed_crl) = x509_parser::parse_x509_crl(crl_der.as_ref())
            .map_err(|e| CrlValidationError::Parse(e.to_string()))?;

        revoked_certs_count = revoked_certs_count
            .saturating_add(parsed_crl.iter_revoked_certificates().count());

        match parsed_crl.next_update() {
            Some(next_update) => {
                let ts = next_update.timestamp();
                if enforce_not_expired && ts < now_ts {
                    return Err(CrlValidationError::Expired {
                        next_update: next_update.to_string(),
                    });
                }
                earliest_next_update_unix = Some(match earliest_next_update_unix {
                    Some(existing) => existing.min(ts),
                    None => ts,
                });
            }
            None if enforce_not_expired => {
                return Err(CrlValidationError::MissingNextUpdate);
            }
            None => {}
        }
    }

    Ok(CrlSummary {
        crl_count: crls.len(),
        revoked_certs_count,
        earliest_next_update_unix,
    })
}

/// Extracts all revoked certificate serial numbers from a non-empty slice of DER-encoded CRLs.
///
/// Fails closed if `crls` is empty or any CRL fails X.509 DER parsing so corrupt/truncated
/// CRL files can never silently downgrade to an empty revocation list.
///
/// # Errors
///
/// Returns [`CrlValidationError::Empty`] or [`CrlValidationError::Parse`].
pub fn extract_revoked_serials_from_crls(
    crls: &[CertificateRevocationListDer<'_>],
) -> Result<HashSet<Vec<u8>>, CrlValidationError> {
    if crls.is_empty() {
        return Err(CrlValidationError::Empty);
    }

    let mut serials = HashSet::new();
    for crl_der in crls {
        let (_, parsed_crl) = x509_parser::parse_x509_crl(crl_der.as_ref())
            .map_err(|e| CrlValidationError::Parse(e.to_string()))?;
        for revoked in parsed_crl.iter_revoked_certificates() {
            serials.insert(crate::x509::normalize_serial_bytes(revoked.raw_serial()).to_vec());
        }
    }
    Ok(serials)
}

/// Checks whether a DER-encoded X.509 certificate's serial number appears in
/// `revoked_serials` (as returned by [`extract_revoked_serials_from_crls`]).
///
/// # Errors
///
/// Returns [`CrlValidationError::Parse`] if `cert_der` cannot be parsed as an X.509 certificate.
pub fn is_cert_serial_revoked(
    cert_der: &[u8],
    revoked_serials: &HashSet<Vec<u8>>,
) -> Result<bool, CrlValidationError> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert_der)
        .map_err(|e| CrlValidationError::Parse(e.to_string()))?;
    Ok(revoked_serials.contains(crate::x509::normalize_serial_bytes(cert.raw_serial())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_revoked_serials_rejects_empty_and_corrupt_crls() {
        assert_eq!(
            extract_revoked_serials_from_crls(&[]),
            Err(CrlValidationError::Empty)
        );

        let corrupt = vec![CertificateRevocationListDer::from(b"not-a-crl".to_vec())];
        assert!(matches!(
            extract_revoked_serials_from_crls(&corrupt),
            Err(CrlValidationError::Parse(_))
        ));
    }

    #[test]
    fn test_check_crl_not_expired_rejects_corrupt_der() {
        assert!(matches!(
            check_crl_not_expired(b"corrupt-der"),
            Err(CrlValidationError::Parse(_))
        ));
    }

    #[test]
    fn test_load_crls_inspect_and_revocation_check_with_test_pki() {
        let pki = crate::test_pki::TestPki::new();
        let client_certs = crate::x509::load_cert_ders_file(&pki.praeco_client_pem).unwrap();
        let client_der = client_certs[0].as_ref();

        // Non-revoking CRL (revokes serial 9999)
        let ok_crls = load_crls_file(&pki.relay_crl_pem).unwrap();
        assert_eq!(ok_crls.len(), 1);
        let ok_summary = inspect_crls(&ok_crls, true).unwrap();
        assert_eq!(ok_summary.crl_count, 1);
        assert_eq!(ok_summary.revoked_certs_count, 1);
        assert!(ok_summary.earliest_next_update_unix.is_some());
        let ok_serials = extract_revoked_serials_from_crls(&ok_crls).unwrap();
        assert!(!is_cert_serial_revoked(client_der, &ok_serials).unwrap());

        // Revoking CRL (revokes praeco_client serial 1001)
        let rev_pem = std::fs::read(&pki.relay_crl_revoking_client_pem).unwrap();
        let rev_crls = load_crls_from_pem(&rev_pem).unwrap();
        let rev_serials = extract_revoked_serials_from_crls(&rev_crls).unwrap();
        assert!(is_cert_serial_revoked(client_der, &rev_serials).unwrap());

        // Fail-closed error paths
        assert_eq!(load_crls_from_pem(b"not a pem"), Err(CrlValidationError::Empty));
        assert!(matches!(
            load_crls_file("nonexistent_crl_file.pem"),
            Err(CrlValidationError::Io(_))
        ));
        assert!(matches!(
            is_cert_serial_revoked(b"bad-der", &rev_serials),
            Err(CrlValidationError::Parse(_))
        ));
    }
}
