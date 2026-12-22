//! Ephemeral runtime PKI & Ed25519 key generator for unit and integration tests.
//!
//! Generates self-contained CAs, server/client certificates (with SANs and custom
//! RBAC OID extensions), no-SAN certificates, Certificate Revocation Lists (CRLs),
//! and Ed25519 JWT keypairs inside a [`tempfile::TempDir`] using `rcgen` — removing
//! any dependency on checked-in certificate files or the `openssl` CLI.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{
    BasicConstraints, Certificate, CertificateParams, CertificateRevocationListParams,
    CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyIdMethod,
    KeyPair, KeyUsagePurpose, PKCS_ED25519, RevocationReason, RevokedCertParams, SerialNumber,
};
use tempfile::TempDir;

/// Ephemeral test PKI directory containing public and relay CAs, leaf certs, and CRLs.
///
/// The temporary directory and all files inside it are cleaned up automatically when
/// the `TestPki` instance is dropped.
pub struct TestPki {
    _dir: TempDir,
    public_ca_cert: Certificate,
    public_ca_key: KeyPair,
    relay_ca_cert: Certificate,
    relay_ca_key: KeyPair,
    next_serial: AtomicU64,
    /// Path to the public Root CA PEM (`public_ca.pem`).
    pub public_ca_pem: PathBuf,
    /// Path to the public server leaf cert PEM (`praeco_public.pem`).
    pub praeco_public_pem: PathBuf,
    /// Path to the public server leaf private key PEM (`praeco_public.key`).
    pub praeco_public_key: PathBuf,
    /// Path to the relay control-plane CA PEM (`relay_ca.pem`, no DNS SANs).
    pub relay_ca_pem: PathBuf,
    /// Path to the relay server leaf cert PEM (`relay_server.pem`).
    pub relay_server_pem: PathBuf,
    /// Path to the relay server leaf private key PEM (`relay_server.key`).
    pub relay_server_key: PathBuf,
    /// Path to the Praeco client leaf cert PEM (`praeco_client.pem`, with SANs & OID `.1`).
    pub praeco_client_pem: PathBuf,
    /// Path to the Praeco client leaf private key PEM (`praeco_client.key`).
    pub praeco_client_key: PathBuf,
    /// Path to a valid non-revoking CRL PEM (`relay_ca.crl.pem`, revokes serial `9999`).
    pub relay_crl_pem: PathBuf,
    /// Path to a CRL PEM that explicitly revokes `praeco_client.pem` (`relay_ca_revoked_client.crl.pem`).
    pub relay_crl_revoking_client_pem: PathBuf,
    /// Path to a client leaf cert signed by `relay_ca` WITHOUT any DNS SAN (`nosan_client.pem`).
    pub nosan_client_pem: PathBuf,
    /// Path to `nosan_client`'s private key PEM (`nosan_client.key`).
    pub nosan_client_key: PathBuf,
}

impl TestPki {
    /// Generates a complete ephemeral PKI in a fresh temporary directory.
    ///
    /// # Panics
    ///
    /// Panics if certificate generation or writing to the temporary directory fails.
    pub fn new() -> Self {
        let dir = TempDir::new().expect("create temp PKI directory");
        let root = dir.path();

        // ── 1. Public CA + Praeco public server cert ─────────────────────────
        let (public_ca_cert, public_ca_key) = make_ca("Praeco Test Public CA");
        let public_ca_pem = root.join("public_ca.pem");
        std::fs::write(&public_ca_pem, public_ca_cert.pem()).expect("write public_ca.pem");

        let mut pub_srv_params = CertificateParams::new(vec![
            "localhost".to_string(),
            "127.0.0.1".to_string(),
            "api.example.test".to_string(),
            "onboarding.example.test".to_string(),
            "admin.example.test".to_string(),
            "idp.example.test".to_string(),
        ])
        .expect("public server SANs");
        pub_srv_params.distinguished_name = cn_dn("api.example.test");
        pub_srv_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        pub_srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let pub_srv_key = KeyPair::generate().expect("generate public server key");
        let pub_srv_cert = pub_srv_params
            .signed_by(&pub_srv_key, &public_ca_cert, &public_ca_key)
            .expect("sign public server cert");

        let praeco_public_pem = root.join("praeco_public.pem");
        let praeco_public_key = root.join("praeco_public.key");
        std::fs::write(&praeco_public_pem, pub_srv_cert.pem()).expect("write praeco_public.pem");
        std::fs::write(&praeco_public_key, pub_srv_key.serialize_pem())
            .expect("write praeco_public.key");

        // ── 2. Relay CA (strictly NO DNS SANs) + Relay Server + Praeco Client ─
        let (relay_ca_cert, relay_ca_key) = make_ca("Praeco Test Relay CA");
        let relay_ca_pem = root.join("relay_ca.pem");
        std::fs::write(&relay_ca_pem, relay_ca_cert.pem()).expect("write relay_ca.pem");

        let mut relay_srv_params =
            CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .expect("relay server SANs");
        relay_srv_params.distinguished_name = cn_dn("relay.test.local");
        relay_srv_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        relay_srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let relay_srv_key = KeyPair::generate().expect("generate relay server key");
        let relay_srv_cert = relay_srv_params
            .signed_by(&relay_srv_key, &relay_ca_cert, &relay_ca_key)
            .expect("sign relay server cert");

        let relay_server_pem = root.join("relay_server.pem");
        let relay_server_key = root.join("relay_server.key");
        std::fs::write(&relay_server_pem, relay_srv_cert.pem()).expect("write relay_server.pem");
        std::fs::write(&relay_server_key, relay_srv_key.serialize_pem())
            .expect("write relay_server.key");

        let client_serial: u64 = 1001;
        let mut client_params = CertificateParams::new(vec![
            "api.example.test".to_string(),
            "onboarding.example.test".to_string(),
            "admin.example.test".to_string(),
            "idp.example.test".to_string(),
        ])
        .expect("client SANs");
        client_params.serial_number = Some(SerialNumber::from(client_serial));
        client_params.distinguished_name = cn_dn("praeco-gateway-client");
        client_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        client_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let mut oid_ext = CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 32473, 1],
            Self::encode_der_utf8_string("Proxy-RBAC-Role"),
        );
        oid_ext.set_criticality(false);
        client_params.custom_extensions.push(oid_ext);

        let client_key = KeyPair::generate().expect("generate client key");
        let client_cert = client_params
            .signed_by(&client_key, &relay_ca_cert, &relay_ca_key)
            .expect("sign client cert");

        let praeco_client_pem = root.join("praeco_client.pem");
        let praeco_client_key = root.join("praeco_client.key");
        std::fs::write(&praeco_client_pem, client_cert.pem()).expect("write praeco_client.pem");
        std::fs::write(&praeco_client_key, client_key.serialize_pem())
            .expect("write praeco_client.key");

        // ── 3. No-SAN client cert signed by Relay CA ─────────────────────────
        let mut nosan_params = CertificateParams::default();
        nosan_params.serial_number = Some(SerialNumber::from(1003u64));
        nosan_params.distinguished_name = cn_dn("NoSanClient");
        nosan_params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        nosan_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let nosan_key = KeyPair::generate().expect("generate no-SAN key");
        let nosan_cert = nosan_params
            .signed_by(&nosan_key, &relay_ca_cert, &relay_ca_key)
            .expect("sign no-SAN cert");

        let nosan_client_pem = root.join("nosan_client.pem");
        let nosan_client_key = root.join("nosan_client.key");
        std::fs::write(&nosan_client_pem, nosan_cert.pem()).expect("write nosan_client.pem");
        std::fs::write(&nosan_client_key, nosan_key.serialize_pem())
            .expect("write nosan_client.key");

        // ── 4. CRLs signed by Relay CA ───────────────────────────────────────
        let now = time::OffsetDateTime::now_utc();
        let this_update = now - time::Duration::hours(1);
        let next_update = now + time::Duration::days(3650);

        let non_revoking_crl = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs: vec![RevokedCertParams {
                serial_number: SerialNumber::from(9999u64),
                revocation_time: this_update,
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&relay_ca_cert, &relay_ca_key)
        .expect("sign non-revoking CRL");
        let relay_crl_pem = root.join("relay_ca.crl.pem");
        std::fs::write(
            &relay_crl_pem,
            non_revoking_crl.pem().expect("encode CRL PEM"),
        )
        .expect("write relay_ca.crl.pem");

        let revoking_crl = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number: SerialNumber::from(2u64),
            issuing_distribution_point: None,
            revoked_certs: vec![RevokedCertParams {
                serial_number: SerialNumber::from(client_serial),
                revocation_time: this_update,
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            }],
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&relay_ca_cert, &relay_ca_key)
        .expect("sign revoking CRL");
        let relay_crl_revoking_client_pem = root.join("relay_ca_revoked_client.crl.pem");
        std::fs::write(
            &relay_crl_revoking_client_pem,
            revoking_crl.pem().expect("encode revoking CRL PEM"),
        )
        .expect("write relay_ca_revoked_client.crl.pem");

        Self {
            _dir: dir,
            public_ca_cert,
            public_ca_key,
            relay_ca_cert,
            relay_ca_key,
            next_serial: AtomicU64::new(2000),
            public_ca_pem,
            praeco_public_pem,
            praeco_public_key,
            relay_ca_pem,
            relay_server_pem,
            relay_server_key,
            praeco_client_pem,
            praeco_client_key,
            relay_crl_pem,
            relay_crl_revoking_client_pem,
            nosan_client_pem,
            nosan_client_key,
        }
    }

    /// Returns the path to the temporary root directory holding all generated PEM files.
    pub fn root_dir(&self) -> &Path {
        self._dir.path()
    }

    /// Issues an additional server leaf certificate (`ServerAuth`) signed by the public CA,
    /// writing `<name>.pem` and `<name>.key` into [`Self::root_dir`].
    ///
    /// # Panics
    ///
    /// Panics if certificate generation or writing to disk fails.
    pub fn issue_server_cert(&self, name: &str, sans: &[&str]) -> (PathBuf, PathBuf) {
        let san_vec: Vec<String> = sans.iter().map(|s| (*s).to_string()).collect();
        let mut params = CertificateParams::new(san_vec).expect("valid server SANs");
        params.serial_number = Some(SerialNumber::from(
            self.next_serial.fetch_add(1, Ordering::Relaxed),
        ));
        let cn = sans.first().copied().unwrap_or(name);
        params.distinguished_name = cn_dn(cn);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

        let key = KeyPair::generate().expect("generate server key");
        let cert = params
            .signed_by(&key, &self.public_ca_cert, &self.public_ca_key)
            .expect("sign server cert");

        let cert_path = self.root_dir().join(format!("{name}.pem"));
        let key_path = self.root_dir().join(format!("{name}.key"));
        std::fs::write(&cert_path, cert.pem()).expect("write issued server cert");
        std::fs::write(&key_path, key.serialize_pem()).expect("write issued server key");
        (cert_path, key_path)
    }

    /// Issues an additional mTLS client leaf certificate (`ClientAuth`) signed by the relay CA
    /// with arbitrary DNS/IP SANs and custom X.509 OID extensions, writing `<name>.pem` and
    /// `<name>.key` into [`Self::root_dir`].
    ///
    /// Each `(oid, content)` entry passes raw DER extension content into the X.509 extension's
    /// `extnValue` `OCTET STRING`. For string values compatible with OpenSSL's `ASN1:UTF8String:...`
    /// and `x509::extract_custom_oid_utf8_values`, wrap strings with [`Self::encode_der_utf8_string`].
    ///
    /// # Panics
    ///
    /// Panics if certificate generation or writing to disk fails.
    pub fn issue_client_cert_with_oids(
        &self,
        name: &str,
        sans: &[&str],
        custom_oids: &[(&[u64], &[u8])],
    ) -> (PathBuf, PathBuf) {
        let san_vec: Vec<String> = sans.iter().map(|s| (*s).to_string()).collect();
        let mut params = CertificateParams::new(san_vec).expect("valid client SANs");
        params.serial_number = Some(SerialNumber::from(
            self.next_serial.fetch_add(1, Ordering::Relaxed),
        ));
        params.distinguished_name = cn_dn(name);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];

        for (oid, content) in custom_oids {
            let mut ext = CustomExtension::from_oid_content(oid, (*content).to_vec());
            ext.set_criticality(false);
            params.custom_extensions.push(ext);
        }

        let key = KeyPair::generate().expect("generate client key");
        let cert = params
            .signed_by(&key, &self.relay_ca_cert, &self.relay_ca_key)
            .expect("sign client cert");

        let cert_path = self.root_dir().join(format!("{name}.pem"));
        let key_path = self.root_dir().join(format!("{name}.key"));
        std::fs::write(&cert_path, cert.pem()).expect("write issued client cert");
        std::fs::write(&key_path, key.serialize_pem()).expect("write issued client key");
        (cert_path, key_path)
    }

    /// Encodes a UTF-8 string as an ASN.1 DER `UTF8String` (`0x0C <len> <bytes>`),
    /// matching OpenSSL's `ASN1:UTF8String:...` extension format for use with
    /// [`Self::issue_client_cert_with_oids`] and `x509::extract_custom_oid_utf8_values`.
    pub fn encode_der_utf8_string(value: &str) -> Vec<u8> {
        let bytes = value.as_bytes();
        let len = bytes.len();
        let mut out = Vec::with_capacity(2 + std::mem::size_of::<usize>() + len);
        out.push(0x0C); // ASN.1 UNIVERSAL UTF8String
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let be = len.to_be_bytes();
            let first_non_zero = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
            let len_octets = &be[first_non_zero..];
            out.push(0x80 | (len_octets.len() as u8));
            out.extend_from_slice(len_octets);
        }
        out.extend_from_slice(bytes);
        out
    }

    /// Issues a CRL signed by the relay CA revoking all provided big-endian serial numbers
    /// (for example `&meta.serial_raw` from `x509::inspect_leaf_cert`), writing
    /// `<name>.crl.pem` into [`Self::root_dir`].
    ///
    /// # Panics
    ///
    /// Panics if CRL generation or writing to disk fails.
    pub fn issue_crl(&self, name: &str, revoked_serials: &[&[u8]]) -> PathBuf {
        let now = time::OffsetDateTime::now_utc();
        let this_update = now - time::Duration::hours(1);
        let next_update = now + time::Duration::days(3650);
        let crl_number = SerialNumber::from(self.next_serial.fetch_add(1, Ordering::Relaxed));

        let revoked_certs = revoked_serials
            .iter()
            .map(|serial| RevokedCertParams {
                serial_number: SerialNumber::from_slice(serial),
                revocation_time: this_update,
                reason_code: Some(RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .collect();

        let crl = CertificateRevocationListParams {
            this_update,
            next_update,
            crl_number,
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: KeyIdMethod::Sha256,
        }
        .signed_by(&self.relay_ca_cert, &self.relay_ca_key)
        .expect("sign dynamic CRL");

        let crl_path = self.root_dir().join(format!("{name}.crl.pem"));
        std::fs::write(&crl_path, crl.pem().expect("encode dynamic CRL PEM"))
            .expect("write issued CRL");
        crl_path
    }

    /// Generates an ephemeral Ed25519 keypair encoded as `(private_key_pkcs8_pem, public_key_spki_pem)`,
    /// ready for `jwt::encoding_key_from_pem` and `jwt::decoding_key_from_pem`.
    ///
    /// # Panics
    ///
    /// Panics if Ed25519 key generation fails.
    pub fn generate_ed25519_keypair_pem() -> (String, String) {
        let kp = KeyPair::generate_for(&PKCS_ED25519).expect("generate Ed25519 keypair");
        (kp.serialize_pem(), kp.public_key_pem())
    }

    /// Convenience helper returning a `&str` for a path.
    pub fn s(path: &Path) -> &str {
        path.to_str().expect("temp path must be valid UTF-8")
    }
}

impl Default for TestPki {
    fn default() -> Self {
        Self::new()
    }
}

fn cn_dn(cn: &str) -> DistinguishedName {
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    dn
}

fn make_ca(cn: &str) -> (Certificate, KeyPair) {
    let mut params = CertificateParams::default();
    params.distinguished_name = cn_dn(cn);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::CrlSign,
    ];
    let key = KeyPair::generate().expect("generate CA key");
    let cert = params.self_signed(&key).expect("self-sign CA");
    (cert, key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dynamic_cert_issuance_and_ed25519_keypair() {
        let pki = TestPki::new();
        assert!(pki.root_dir().is_dir());

        let (srv_pem, srv_key) =
            pki.issue_server_cert("billing-srv", &["billing.internal", "127.0.0.1"]);
        assert!(srv_pem.is_file());
        assert!(srv_key.is_file());

        let role_der = TestPki::encode_der_utf8_string("Billing-Admin");
        assert_eq!(&role_der[..2], &[0x0C, b"Billing-Admin".len() as u8]);
        let long_str = "a".repeat(200);
        let long_der = TestPki::encode_der_utf8_string(&long_str);
        assert_eq!(&long_der[..3], &[0x0C, 0x81, 200]);

        let (cli_pem, cli_key) = pki.issue_client_cert_with_oids(
            "alice-client",
            &["alice.internal"],
            &[(&[1, 3, 6, 1, 4, 1, 32473, 42], &role_der)],
        );
        assert!(cli_pem.is_file());
        assert!(cli_key.is_file());

        let crl_path = pki.issue_crl("dynamic", &[&2001u64.to_be_bytes()]);
        assert!(crl_path.is_file());

        #[cfg(feature = "crl")]
        {
            let ders = crate::x509::load_cert_ders_file(&cli_pem).unwrap();
            let leaf = ders[0].as_ref();
            let meta =
                crate::x509::inspect_leaf_cert(leaf, Some(&[1, 3, 6, 1, 4, 1, 32473])).unwrap();
            assert_eq!(meta.custom_oid_suffixes, vec!["42"]);

            let utf8_oids = crate::x509::extract_custom_oid_utf8_values(
                leaf,
                Some(&[1, 3, 6, 1, 4, 1, 32473]),
            )
            .unwrap();
            assert_eq!(
                utf8_oids,
                vec![(
                    "1.3.6.1.4.1.32473.42".to_string(),
                    Some("Billing-Admin".to_string())
                )]
            );

            let rev_crl_path = pki.issue_crl("revoke-alice", &[&meta.serial_raw]);
            let crls = crate::crl::load_crls_file(&rev_crl_path).unwrap();
            let serials = crate::crl::extract_revoked_serials_from_crls(&crls).unwrap();
            assert!(crate::crl::is_cert_serial_revoked(leaf, &serials).unwrap());
        }

        let (priv_pem, pub_pem) = TestPki::generate_ed25519_keypair_pem();
        assert!(priv_pem.contains("BEGIN PRIVATE KEY"));
        assert!(pub_pem.contains("BEGIN PUBLIC KEY"));
    }
}
