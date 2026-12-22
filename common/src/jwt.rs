//! Hardened Ed25519 (`EdDSA`) JWT signing, verification, key rotation, and
//! RFC 7235 `Bearer` token extraction.
//!
//! Requires the `jwt` Cargo feature (`jsonwebtoken` + `serde`, zero `anyhow` dependency).
//!
//! ## Security Defaults
//!
//! * Strictly enforces **EdDSA (Ed25519)** — symmetric and RSA algorithms are rejected.
//! * Enforces a pre-crypto length cap ([`MAX_JWT_TOKEN_LEN`] = 4 KiB) and 3-segment
//!   compact JWS structure before base64 decoding or signature verification.
//! * Supports O(1) `kid` routing (`"<prefix><1-based-index>"`, defaulting to `"praeco-key-"`),
//!   failing closed immediately on unknown or out-of-range key IDs.
//! * Enforces `exp`, `nbf`, `iss`, `aud`, non-empty `sub`, mandatory bounded `jti`
//!   (by default), and a bounded maximum remaining token lifetime ([`DEFAULT_MAX_JWT_LIFETIME_SECS`]).

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, decode_header, encode};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use thiserror::Error;

/// Maximum allowed serialized JWT length in bytes (4 KiB) to reject oversized
/// payloads before base64 decoding or Ed25519 signature verification.
pub const MAX_JWT_TOKEN_LEN: usize = 4096;

/// Default maximum allowed remaining JWT lifetime (`exp - now`) in seconds (30 days).
pub const DEFAULT_MAX_JWT_LIFETIME_SECS: u64 = 30 * 24 * 3600;

/// Default clock-skew leeway in seconds applied to `exp`, `nbf`, and the upper
/// remaining-lifetime policy check.
pub const JWT_EXP_LEEWAY_SECS: u64 = 60;

/// Default Key ID (`kid`) prefix used for 1-based O(1) key-slot routing (`"praeco-key-<N>"`).
pub const DEFAULT_KID_PREFIX: &str = "praeco-key-";

/// Maximum allowed `jti` claim length in bytes.
const MAX_JTI_CLAIM_LEN: usize = 256;

/// Domain error returned by JWT key loaders, signing, and verification routines.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum JwtError {
    /// Reading a PEM key file from disk failed.
    #[error("failed to read JWT key file '{path}': {source}", path = path.display())]
    KeyReadIo {
        /// Path that could not be read.
        path: PathBuf,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Parsing an Ed25519 PEM key failed.
    #[error("invalid Ed25519 PEM key: {detail}")]
    InvalidKeyPem {
        /// Error detail reported by `jsonwebtoken`.
        detail: String,
    },

    /// The token was empty or exceeded the configured maximum byte length.
    #[error("JWT verification failed: token length {len} out of bounds (max {max})")]
    TokenLengthOutOfBounds {
        /// Actual token length in bytes.
        len: usize,
        /// Configured maximum length in bytes.
        max: usize,
    },

    /// The token did not have 3 non-empty dot-separated compact JWS segments.
    #[error("JWT verification failed: malformed compact JWS structure")]
    MalformedJws,

    /// No decoding keys were supplied to verify against.
    #[error("JWT verification failed: no decoding keys configured")]
    EmptyDecodingKeys,

    /// The expected issuer policy string was empty or whitespace-only.
    #[error("JWT verification failed: expected_issuer must not be empty")]
    EmptyExpectedIssuer,

    /// The expected audience policy string was empty or whitespace-only.
    #[error("JWT verification failed: expected_audience must not be empty")]
    EmptyExpectedAudience,

    /// Decoding the compact JWS header failed.
    #[error("JWT verification failed: invalid JWS header")]
    InvalidHeader,

    /// The JWS header specified an algorithm other than `EdDSA`.
    #[error("JWT verification failed: unsupported algorithm (expected EdDSA)")]
    UnsupportedAlgorithm,

    /// The JWS header `kid` did not match the configured prefix or key slot range.
    #[error("JWT verification failed: unknown key ID (kid) '{0}'")]
    UnknownKeyId(String),

    /// Signature verification or standard claim validation (`exp`/`nbf`/`iss`/`aud`) failed.
    #[error("JWT verification failed with all candidate keys")]
    VerificationFailed,

    /// The verified token carried an empty or whitespace-only `sub` claim.
    #[error("JWT verification failed: subject (sub) must not be empty")]
    EmptySubject,

    /// The `jti` claim was missing, blank, or exceeded 256 bytes while `require_jti` was enabled.
    #[error("JWT verification failed: missing or invalid jti claim")]
    MissingOrInvalidJti,

    /// The remaining token lifetime (`exp - now`) exceeded the configured maximum policy.
    #[error(
        "JWT verification failed: remaining lifetime ({remaining_secs}s) exceeds maximum policy ({max_secs}s)"
    )]
    LifetimeExceedsPolicy {
        /// Remaining seconds until `exp`.
        remaining_secs: u64,
        /// Configured maximum lifetime in seconds.
        max_secs: u64,
    },

    /// Signing a JWT payload failed.
    #[error("failed to sign JWT: {0}")]
    SignFailed(String),
}

/// Standard Praeco JWT Claims payload for authentication and RBAC authorization.
///
/// Carries standard registered claims (`sub`, `iss`, `aud`, `exp`, `jti`, `iat`, `nbf`)
/// together with `oids` (custom OID suffixes mapped to roles downstream).
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Claims {
    /// Subject identifier (usually user ID or service account ID).
    pub sub: String,
    /// Issuer of the JWT.
    pub iss: String,
    /// Optional audience of the JWT.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// Expiration time as a UNIX timestamp (seconds since epoch).
    pub exp: u64,
    /// Custom OID suffixes for role mapping (e.g. `["1", "2.3"]`).
    ///
    /// Defaults to an empty `Vec` when deserializing standard JWTs that omit `oids`.
    #[serde(default)]
    pub oids: Vec<String>,
    /// Optional JWT ID (used for revocation / denylisting).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Optional Issued-At (`iat`) UNIX timestamp (seconds since epoch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
    /// Optional Not-Before (`nbf`) UNIX timestamp (seconds since epoch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
}

impl Claims {
    /// Creates a new [`Claims`] with required `sub`, `iss`, and `exp` fields.
    pub fn new(sub: impl Into<String>, iss: impl Into<String>, exp: u64) -> Self {
        Self {
            sub: sub.into(),
            iss: iss.into(),
            aud: None,
            exp,
            oids: Vec::new(),
            jti: None,
            iat: None,
            nbf: None,
        }
    }

    /// Sets the `aud` (audience) claim.
    pub fn with_audience(mut self, aud: impl Into<String>) -> Self {
        self.aud = Some(aud.into());
        self
    }

    /// Sets the `oids` (custom RBAC OID suffix list) claim.
    pub fn with_oids<I, S>(mut self, oids: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.oids = oids.into_iter().map(Into::into).collect();
        self
    }

    /// Sets the `jti` (JWT ID) claim.
    pub fn with_jti(mut self, jti: impl Into<String>) -> Self {
        self.jti = Some(jti.into());
        self
    }

    /// Sets the `iat` (Issued At) UNIX timestamp in seconds.
    pub fn with_iat(mut self, iat: u64) -> Self {
        self.iat = Some(iat);
        self
    }

    /// Sets the `nbf` (Not Before) UNIX timestamp in seconds.
    pub fn with_nbf(mut self, nbf: u64) -> Self {
        self.nbf = Some(nbf);
        self
    }

    /// Returns `true` if `unix_now` is strictly greater than [`Self::exp`].
    pub fn is_expired_at(&self, unix_now: u64) -> bool {
        unix_now > self.exp
    }
}

/// Policy options for JWT verification ([`verify_jwt_with_options`] and [`verify_jwt_claims`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JwtVerifyOptions {
    /// Whether a non-empty `jti` claim (`<= 256` bytes) is mandatory (default: `true`).
    pub require_jti: bool,
    /// Maximum allowed remaining token lifetime (`exp - now`) in seconds.
    ///
    /// Defaults to `Some(DEFAULT_MAX_JWT_LIFETIME_SECS)` (30 days).
    /// Set to `None` to disable the upper lifetime bound.
    pub max_token_lifetime_secs: Option<u64>,
    /// Clock-skew leeway in seconds applied to `exp`, `nbf`, and upper lifetime bounds
    /// (default: [`JWT_EXP_LEEWAY_SECS`] = 60s).
    pub leeway_secs: u64,
    /// Optional Key ID (`kid`) prefix for 1-based O(1) key-slot routing.
    ///
    /// Defaults to `Some(Cow::Borrowed("praeco-key-"))`. When `Some(prefix)`, tokens
    /// carrying a `kid` header must match `"<prefix><1-based-index>"` within
    /// `1..=decoding_keys.len()`, failing closed with [`JwtError::UnknownKeyId`] otherwise.
    /// When `None`, `kid` routing is disabled and all keys are tried in order.
    pub kid_prefix: Option<Cow<'static, str>>,
    /// Maximum accepted compact JWS byte length before crypto (default: [`MAX_JWT_TOKEN_LEN`]).
    pub max_token_len: usize,
}

impl Default for JwtVerifyOptions {
    fn default() -> Self {
        Self {
            require_jti: true,
            max_token_lifetime_secs: Some(DEFAULT_MAX_JWT_LIFETIME_SECS),
            leeway_secs: JWT_EXP_LEEWAY_SECS,
            kid_prefix: Some(Cow::Borrowed(DEFAULT_KID_PREFIX)),
            max_token_len: MAX_JWT_TOKEN_LEN,
        }
    }
}

impl JwtVerifyOptions {
    /// Sets whether a non-empty `jti` claim is required.
    pub fn with_require_jti(mut self, require_jti: bool) -> Self {
        self.require_jti = require_jti;
        self
    }

    /// Sets the maximum allowed remaining lifetime (`exp - now`) in seconds (`None` disables the cap).
    pub fn with_max_token_lifetime_secs(mut self, max_secs: Option<u64>) -> Self {
        self.max_token_lifetime_secs = max_secs;
        self
    }

    /// Sets clock-skew leeway in seconds.
    pub fn with_leeway_secs(mut self, leeway_secs: u64) -> Self {
        self.leeway_secs = leeway_secs;
        self
    }

    /// Sets a custom Key ID (`kid`) prefix for O(1) 1-based slot routing (e.g. `"myapp-key-"`).
    pub fn with_kid_prefix(mut self, prefix: impl Into<Cow<'static, str>>) -> Self {
        self.kid_prefix = Some(prefix.into());
        self
    }

    /// Disables prefix-based `kid` slot routing so all decoding keys are tried in order.
    pub fn without_kid_prefix(mut self) -> Self {
        self.kid_prefix = None;
        self
    }

    /// Sets the maximum serialized JWT length in bytes.
    pub fn with_max_token_len(mut self, max_len: usize) -> Self {
        self.max_token_len = max_len;
        self
    }
}

/// Parses an Ed25519 public key from an in-memory PEM slice into a [`DecodingKey`].
///
/// # Errors
///
/// Returns [`JwtError::InvalidKeyPem`] if `pem_bytes` is not a valid Ed25519 public key PEM.
pub fn decoding_key_from_pem(pem_bytes: &[u8]) -> Result<DecodingKey, JwtError> {
    DecodingKey::from_ed_pem(pem_bytes).map_err(|e| JwtError::InvalidKeyPem {
        detail: e.to_string(),
    })
}

/// Parses multiple Ed25519 public key PEM slices into [`DecodingKey`]s for key rotation.
///
/// # Errors
///
/// Returns [`JwtError::InvalidKeyPem`] if any slice is not a valid Ed25519 public key PEM.
pub fn decoding_keys_from_pems(pems: &[&[u8]]) -> Result<Vec<DecodingKey>, JwtError> {
    let mut keys = Vec::with_capacity(pems.len());
    for pem in pems {
        keys.push(decoding_key_from_pem(pem)?);
    }
    Ok(keys)
}

/// Loads Ed25519 public key files from disk and converts them into [`DecodingKey`]s.
///
/// Supports **key rotation**: the server can hold multiple valid keys simultaneously.
///
/// # Errors
///
/// Returns [`JwtError::KeyReadIo`] or [`JwtError::InvalidKeyPem`].
pub fn load_decoding_keys<P: AsRef<Path>>(key_paths: &[P]) -> Result<Vec<DecodingKey>, JwtError> {
    let mut keys = Vec::with_capacity(key_paths.len());
    for path in key_paths {
        let path_ref = path.as_ref();
        let pem = std::fs::read(path_ref).map_err(|source| JwtError::KeyReadIo {
            path: path_ref.to_path_buf(),
            source,
        })?;
        keys.push(decoding_key_from_pem(&pem)?);
    }
    Ok(keys)
}

/// Parses an Ed25519 private key from an in-memory PEM slice into an [`EncodingKey`].
///
/// # Errors
///
/// Returns [`JwtError::InvalidKeyPem`] if `pem_bytes` is not a valid Ed25519 private key PEM.
pub fn encoding_key_from_pem(pem_bytes: &[u8]) -> Result<EncodingKey, JwtError> {
    EncodingKey::from_ed_pem(pem_bytes).map_err(|e| JwtError::InvalidKeyPem {
        detail: e.to_string(),
    })
}

/// Loads an Ed25519 private key file from disk and converts it into an [`EncodingKey`].
///
/// # Errors
///
/// Returns [`JwtError::KeyReadIo`] or [`JwtError::InvalidKeyPem`].
pub fn load_encoding_key(path: impl AsRef<Path>) -> Result<EncodingKey, JwtError> {
    let path_ref = path.as_ref();
    let pem = std::fs::read(path_ref).map_err(|source| JwtError::KeyReadIo {
        path: path_ref.to_path_buf(),
        source,
    })?;
    encoding_key_from_pem(&pem)
}

/// Extracts a `Bearer` token from an HTTP `Authorization` header value using
/// case-insensitive scheme matching per RFC 7235 with a caller-specified maximum
/// token byte length (`max_len`).
///
/// Returns `None` if the scheme is not `Bearer`, if the token is empty, contains
/// internal whitespace, or exceeds `max_len`.
///
/// For servers that distinguish between "no `Authorization` header" and "malformed
/// `Authorization` header" (e.g. optional-JWT routes that must still return `401` on
/// invalid credentials), check header presence before calling this helper.
pub fn extract_bearer_token_with_max_len(
    authorization_header: &str,
    max_len: usize,
) -> Option<&str> {
    let trimmed = authorization_header.trim();
    if trimmed.len() < 7 {
        return None;
    }
    let (scheme, rest) = trimmed.split_at(6);
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    if !rest.starts_with([' ', '\t']) {
        return None;
    }
    let token = rest.trim();
    if token.is_empty()
        || token.len() > max_len
        || token.bytes().any(|b| b.is_ascii_whitespace())
    {
        return None;
    }
    Some(token)
}

/// Extracts a `Bearer` token from an HTTP `Authorization` header value using
/// case-insensitive scheme matching per RFC 7235 and the default [`MAX_JWT_TOKEN_LEN`] cap.
///
/// To align the length bound with a custom [`JwtVerifyOptions::with_max_token_len`],
/// use [`extract_bearer_token_with_max_len`].
pub fn extract_bearer_token(authorization_header: &str) -> Option<&str> {
    extract_bearer_token_with_max_len(authorization_header, MAX_JWT_TOKEN_LEN)
}

#[derive(Deserialize)]
struct StandardClaimBounds {
    sub: String,
    exp: u64,
    #[serde(default)]
    jti: Option<String>,
}

fn prepare_verification<'k>(
    token: &str,
    decoding_keys: &'k [DecodingKey],
    expected_issuer: &str,
    expected_audience: &str,
    options: &JwtVerifyOptions,
) -> Result<(&'k [DecodingKey], Validation), JwtError> {
    if token.is_empty() || token.len() > options.max_token_len {
        return Err(JwtError::TokenLengthOutOfBounds {
            len: token.len(),
            max: options.max_token_len,
        });
    }

    let mut segments = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return Err(JwtError::MalformedJws);
    };
    if h.is_empty() || p.is_empty() || s.is_empty() {
        return Err(JwtError::MalformedJws);
    }

    if decoding_keys.is_empty() {
        return Err(JwtError::EmptyDecodingKeys);
    }

    let iss_list: Vec<&str> = expected_issuer
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if iss_list.is_empty() {
        return Err(JwtError::EmptyExpectedIssuer);
    }

    let aud_list: Vec<&str> = expected_audience
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if aud_list.is_empty() {
        return Err(JwtError::EmptyExpectedAudience);
    }

    let header = decode_header(token).map_err(|_| JwtError::InvalidHeader)?;
    if header.alg != jsonwebtoken::Algorithm::EdDSA {
        return Err(JwtError::UnsupportedAlgorithm);
    }

    let candidate_keys: &'k [DecodingKey] = match (header.kid.as_deref(), options.kid_prefix.as_deref()) {
        (Some(kid), Some(prefix)) => {
            let idx = kid
                .strip_prefix(prefix)
                .and_then(|idx_str| {
                    if idx_str.is_empty()
                        || idx_str.starts_with('0')
                        || !idx_str.bytes().all(|b| b.is_ascii_digit())
                    {
                        return None;
                    }
                    idx_str.parse::<usize>().ok()
                })
                .filter(|&i| i >= 1 && i <= decoding_keys.len())
                .ok_or_else(|| JwtError::UnknownKeyId(kid.to_string()))?;
            &decoding_keys[idx - 1..idx]
        }
        _ => decoding_keys,
    };

    let mut validation = Validation::new(jsonwebtoken::Algorithm::EdDSA);
    validation.leeway = options.leeway_secs;
    validation.set_issuer(&iss_list);
    validation.set_audience(&aud_list);
    validation.validate_nbf = true;
    if options.require_jti {
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub", "jti"]);
    } else {
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    }

    Ok((candidate_keys, validation))
}

fn validate_standard_bounds(
    sub: &str,
    exp: u64,
    jti: Option<&str>,
    options: &JwtVerifyOptions,
) -> Result<(), JwtError> {
    if sub.trim().is_empty() {
        return Err(JwtError::EmptySubject);
    }

    if options.require_jti {
        let valid_jti = jti
            .is_some_and(|id| !id.trim().is_empty() && id.len() <= MAX_JTI_CLAIM_LEN);
        if !valid_jti {
            return Err(JwtError::MissingOrInvalidJti);
        }
    }

    if let Some(max_lifetime_secs) = options.max_token_lifetime_secs {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let remaining = exp.saturating_sub(now);
        if remaining > max_lifetime_secs.saturating_add(options.leeway_secs) {
            return Err(JwtError::LifetimeExceedsPolicy {
                remaining_secs: remaining,
                max_secs: max_lifetime_secs,
            });
        }
    }

    Ok(())
}

/// Verifies a JWT token into standard Praeco [`Claims`] using default policy options
/// ([`JwtVerifyOptions::default()`]: mandatory `jti`, `"praeco-key-"` O(1) routing,
/// and 30-day maximum remaining lifetime).
///
/// # Errors
///
/// Returns a typed [`JwtError`] describing the exact verification failure.
pub fn verify_jwt(
    token: &str,
    decoding_keys: &[DecodingKey],
    expected_issuer: &str,
    expected_audience: &str,
) -> Result<Claims, JwtError> {
    verify_jwt_with_options(
        token,
        decoding_keys,
        expected_issuer,
        expected_audience,
        &JwtVerifyOptions::default(),
    )
}

/// Verifies a JWT token into standard Praeco [`Claims`] with explicit [`JwtVerifyOptions`].
///
/// # Errors
///
/// Returns a typed [`JwtError`] describing the exact verification failure.
pub fn verify_jwt_with_options(
    token: &str,
    decoding_keys: &[DecodingKey],
    expected_issuer: &str,
    expected_audience: &str,
    options: &JwtVerifyOptions,
) -> Result<Claims, JwtError> {
    let (candidate_keys, validation) =
        prepare_verification(token, decoding_keys, expected_issuer, expected_audience, options)?;

    let mut verified_claims: Option<Claims> = None;
    for key in candidate_keys {
        if let Ok(data) = decode::<Claims>(token, key, &validation) {
            verified_claims = Some(data.claims);
            break;
        }
    }

    let claims = verified_claims.ok_or(JwtError::VerificationFailed)?;
    validate_standard_bounds(&claims.sub, claims.exp, claims.jti.as_deref(), options)?;
    Ok(claims)
}

/// Verifies an EdDSA JWT token into an arbitrary caller-defined claims type `T`,
/// enforcing the same fail-closed security policies as [`verify_jwt_with_options`]
/// (length cap, compact JWS structure, EdDSA-only, O(1) `kid` routing, `iss`/`aud`/`exp`/`nbf`,
/// non-empty `sub`, optional mandatory `jti`, and maximum remaining lifetime).
///
/// The JWT JSON payload must carry standard registered claims (`sub` as string, `iss`,
/// `aud`, `exp` as `u64`, and `jti` as string when `options.require_jti` is `true`),
/// independent of which fields `T` itself deserializes.
///
/// # Errors
///
/// Returns a typed [`JwtError`] describing the exact verification failure.
pub fn verify_jwt_claims<T: DeserializeOwned>(
    token: &str,
    decoding_keys: &[DecodingKey],
    expected_issuer: &str,
    expected_audience: &str,
    options: &JwtVerifyOptions,
) -> Result<T, JwtError> {
    let (candidate_keys, validation) =
        prepare_verification(token, decoding_keys, expected_issuer, expected_audience, options)?;

    let mut verified_claims: Option<T> = None;
    for key in candidate_keys {
        if let Ok(data) = decode::<T>(token, key, &validation) {
            verified_claims = Some(data.claims);
            break;
        }
    }

    let claims = verified_claims.ok_or(JwtError::VerificationFailed)?;

    // The Ed25519 signature and registered claims (`exp`/`nbf`/`iss`/`aud`) have already
    // been cryptographically verified on `token` above. Decode only the standard bound
    // fields (`sub`/`exp`/`jti`) without repeating Ed25519 signature verification.
    let bounds: StandardClaimBounds = jsonwebtoken::dangerous::insecure_decode_claims(token)
        .map_err(|_| JwtError::VerificationFailed)?;
    validate_standard_bounds(&bounds.sub, bounds.exp, bounds.jti.as_deref(), options)?;
    Ok(claims)
}

/// Signs an arbitrary serializable claims struct `T` using **EdDSA (Ed25519)** and an
/// optional Key ID (`kid`).
///
/// # Errors
///
/// Returns [`JwtError::SignFailed`] if encoding fails.
pub fn sign_jwt_claims<T: Serialize>(
    claims: &T,
    encoding_key: &EncodingKey,
    kid: Option<&str>,
) -> Result<String, JwtError> {
    let mut header = Header::new(jsonwebtoken::Algorithm::EdDSA);
    header.kid = kid.map(str::to_string);
    encode(&header, claims, encoding_key).map_err(|e| JwtError::SignFailed(e.to_string()))
}

/// Signs standard Praeco [`Claims`] using **EdDSA (Ed25519)** with default `kid: "praeco-key-1"`.
///
/// # Errors
///
/// Returns [`JwtError::SignFailed`] if encoding fails.
pub fn sign_jwt(claims: &Claims, encoding_key: &EncodingKey) -> Result<String, JwtError> {
    sign_jwt_with_kid(claims, encoding_key, Some("praeco-key-1"))
}

/// Signs standard Praeco [`Claims`] using **EdDSA (Ed25519)** and an optional Key ID (`kid`).
///
/// # Errors
///
/// Returns [`JwtError::SignFailed`] if encoding fails.
pub fn sign_jwt_with_kid(
    claims: &Claims,
    encoding_key: &EncodingKey,
    kid: Option<&str>,
) -> Result<String, JwtError> {
    sign_jwt_claims(claims, encoding_key, kid)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    #[test]
    fn test_load_keys_nonexistent_file_returns_typed_io_error() {
        assert!(matches!(
            load_decoding_keys(&["nonexistent_jwt_key_12345.pem"]),
            Err(JwtError::KeyReadIo { .. })
        ));
        assert!(matches!(
            load_encoding_key("nonexistent_jwt_priv_12345.pem"),
            Err(JwtError::KeyReadIo { .. })
        ));
        assert!(matches!(
            encoding_key_from_pem(b"not a pem"),
            Err(JwtError::InvalidKeyPem { .. })
        ));
        assert!(matches!(
            decoding_key_from_pem(b"not a pem"),
            Err(JwtError::InvalidKeyPem { .. })
        ));
    }

    #[test]
    fn test_extract_bearer_token_rfc7235() {
        assert_eq!(extract_bearer_token("Bearer abc.def.ghi"), Some("abc.def.ghi"));
        assert_eq!(extract_bearer_token("  bearer\tabc.def.ghi  "), Some("abc.def.ghi"));
        assert_eq!(extract_bearer_token("BEARER token123"), Some("token123"));
        assert_eq!(extract_bearer_token("Basic dXNlcjpwYXNz"), None);
        assert_eq!(extract_bearer_token("Bearer "), None);
        assert_eq!(extract_bearer_token("Bearertoken"), None);
        assert_eq!(extract_bearer_token("Bearer a b"), None);
        let huge = format!("Bearer {}", "a".repeat(MAX_JWT_TOKEN_LEN + 1));
        assert_eq!(extract_bearer_token(&huge), None);
        assert_eq!(
            extract_bearer_token_with_max_len(&huge, MAX_JWT_TOKEN_LEN + 1),
            Some(&huge[7..])
        );
    }

    #[test]
    fn test_verify_jwt_multiple_audiences_and_builders() {
        let (priv_pem, pub_pem) = crate::test_pki::TestPki::generate_ed25519_keypair_pem();
        let enc_key = encoding_key_from_pem(priv_pem.as_bytes()).unwrap();
        let dec_key = decoding_key_from_pem(pub_pem.as_bytes()).unwrap();
        let now = now_secs();

        let claims = Claims::new("user-1", "praeco-idp", now + 3600)
            .with_audience("admin-dashboard")
            .with_oids(["1"])
            .with_jti("jti-123")
            .with_iat(now);
        assert!(!claims.is_expired_at(now));
        assert!(claims.is_expired_at(now + 3601));

        let token = sign_jwt(&claims, &enc_key).unwrap();

        assert!(verify_jwt(&token, std::slice::from_ref(&dec_key), "praeco-idp", "admin-dashboard").is_ok());
        assert!(
            verify_jwt(
                &token,
                std::slice::from_ref(&dec_key),
                "praeco-idp",
                "praeco-admin, admin-dashboard"
            )
            .is_ok()
        );
        assert!(matches!(
            verify_jwt(&token, &[dec_key], "praeco-idp", "wrong-aud"),
            Err(JwtError::VerificationFailed)
        ));
    }

    #[test]
    fn test_verify_jwt_enforces_typed_error_variants() {
        let (priv_pem, pub_pem) = crate::test_pki::TestPki::generate_ed25519_keypair_pem();
        let (_, other_pub_pem) = crate::test_pki::TestPki::generate_ed25519_keypair_pem();
        let enc_key = encoding_key_from_pem(priv_pem.as_bytes()).unwrap();
        let dec_keys = decoding_keys_from_pems(&[other_pub_pem.as_bytes(), pub_pem.as_bytes()]).unwrap();
        let dec_key = dec_keys[1].clone();
        let now = now_secs();

        let valid_claims = Claims::new("user-1", "praeco-idp", now + 3600)
            .with_audience("admin-dashboard")
            .with_oids(["1"])
            .with_jti("jti-valid");
        let valid_token = sign_jwt(&valid_claims, &enc_key).unwrap();

        // Empty issuer / audience / keys
        assert!(matches!(
            verify_jwt(&valid_token, std::slice::from_ref(&dec_key), " , ", "admin-dashboard"),
            Err(JwtError::EmptyExpectedIssuer)
        ));
        assert!(matches!(
            verify_jwt(&valid_token, std::slice::from_ref(&dec_key), "praeco-idp", ""),
            Err(JwtError::EmptyExpectedAudience)
        ));
        assert!(matches!(
            verify_jwt(&valid_token, &[], "praeco-idp", "admin-dashboard"),
            Err(JwtError::EmptyDecodingKeys)
        ));

        // Missing jti rejected by default, accepted when require_jti = false
        let claims_no_jti = Claims::new("user-1", "praeco-idp", now + 3600)
            .with_audience("admin-dashboard");
        let token_no_jti = sign_jwt(&claims_no_jti, &enc_key).unwrap();
        assert!(matches!(
            verify_jwt(&token_no_jti, std::slice::from_ref(&dec_key), "praeco-idp", "admin-dashboard"),
            Err(JwtError::MissingOrInvalidJti)
        ));
        let opts_no_jti = JwtVerifyOptions::default().with_require_jti(false);
        assert!(
            verify_jwt_with_options(
                &token_no_jti,
                std::slice::from_ref(&dec_key),
                "praeco-idp",
                "admin-dashboard",
                &opts_no_jti,
            )
            .is_ok()
        );

        // Excessive lifetime rejected by default, accepted when cap disabled
        let claims_far_exp = Claims::new("user-1", "praeco-idp", 9_999_999_999)
            .with_audience("admin-dashboard")
            .with_jti("jti-far");
        let token_far_exp = sign_jwt(&claims_far_exp, &enc_key).unwrap();
        assert!(matches!(
            verify_jwt(&token_far_exp, std::slice::from_ref(&dec_key), "praeco-idp", "admin-dashboard"),
            Err(JwtError::LifetimeExceedsPolicy { .. })
        ));
        let opts_unlimited = JwtVerifyOptions::default().with_max_token_lifetime_secs(None);
        assert!(
            verify_jwt_with_options(
                &token_far_exp,
                std::slice::from_ref(&dec_key),
                "praeco-idp",
                "admin-dashboard",
                &opts_unlimited,
            )
            .is_ok()
        );

        // kid O(1) routing & unknown kid rejection
        let token_kid_2 = sign_jwt_with_kid(&valid_claims, &enc_key, Some("praeco-key-2")).unwrap();
        assert!(verify_jwt(&token_kid_2, &dec_keys, "praeco-idp", "admin-dashboard").is_ok());

        let token_kid_oob = sign_jwt_with_kid(&valid_claims, &enc_key, Some("praeco-key-99")).unwrap();
        assert!(matches!(
            verify_jwt(&token_kid_oob, &dec_keys, "praeco-idp", "admin-dashboard"),
            Err(JwtError::UnknownKeyId(_))
        ));

        let token_unknown_prefix =
            sign_jwt_with_kid(&valid_claims, &enc_key, Some("external-random-kid")).unwrap();
        assert!(matches!(
            verify_jwt(&token_unknown_prefix, &dec_keys, "praeco-idp", "admin-dashboard"),
            Err(JwtError::UnknownKeyId(_))
        ));

        // Non-canonical kid suffixes ("+2", "02") are rejected fail-closed
        for non_canonical in ["praeco-key-+2", "praeco-key-02"] {
            let bad = sign_jwt_with_kid(&valid_claims, &enc_key, Some(non_canonical)).unwrap();
            assert!(matches!(
                verify_jwt(&bad, &dec_keys, "praeco-idp", "admin-dashboard"),
                Err(JwtError::UnknownKeyId(_))
            ));
        }

        // Standard external Ed25519 JWT omitting `"oids"` deserializes cleanly into `Claims`
        #[derive(Serialize)]
        struct MinimalExternalClaims<'a> {
            sub: &'a str,
            iss: &'a str,
            aud: &'a str,
            exp: u64,
            jti: &'a str,
        }
        let minimal_token = sign_jwt_claims(
            &MinimalExternalClaims {
                sub: "external-user",
                iss: "praeco-idp",
                aud: "admin-dashboard",
                exp: now + 600,
                jti: "ext-jti-1",
            },
            &enc_key,
            Some("praeco-key-2"),
        )
        .unwrap();
        let verified_min =
            verify_jwt(&minimal_token, &dec_keys, "praeco-idp", "admin-dashboard").unwrap();
        assert_eq!(verified_min.sub, "external-user");
        assert!(verified_min.oids.is_empty());

        // Oversized & malformed JWS
        let oversized = format!("a.{}.c", "b".repeat(MAX_JWT_TOKEN_LEN));
        assert!(matches!(
            verify_jwt(&oversized, std::slice::from_ref(&dec_key), "praeco-idp", "admin-dashboard"),
            Err(JwtError::TokenLengthOutOfBounds { .. })
        ));
        assert!(matches!(
            verify_jwt("not-a-jwt", std::slice::from_ref(&dec_key), "praeco-idp", "admin-dashboard"),
            Err(JwtError::MalformedJws)
        ));

        // Blank subject, blank/oversized jti, future nbf
        let blank_sub = sign_jwt(
            &Claims {
                sub: "   ".to_string(),
                ..valid_claims.clone()
            },
            &enc_key,
        )
        .unwrap();
        assert!(matches!(
            verify_jwt(&blank_sub, std::slice::from_ref(&dec_key), "praeco-idp", "admin-dashboard"),
            Err(JwtError::EmptySubject)
        ));

        let blank_jti = sign_jwt(
            &Claims {
                jti: Some("   ".to_string()),
                ..valid_claims.clone()
            },
            &enc_key,
        )
        .unwrap();
        assert!(matches!(
            verify_jwt(&blank_jti, std::slice::from_ref(&dec_key), "praeco-idp", "admin-dashboard"),
            Err(JwtError::MissingOrInvalidJti)
        ));

        let future_nbf = sign_jwt(&valid_claims.clone().with_nbf(now + 3600), &enc_key).unwrap();
        assert!(matches!(
            verify_jwt(&future_nbf, std::slice::from_ref(&dec_key), "praeco-idp", "admin-dashboard"),
            Err(JwtError::VerificationFailed)
        ));
    }

    #[test]
    fn test_custom_claims_and_custom_kid_prefix() {
        #[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
        struct ServiceClaims {
            sub: String,
            iss: String,
            aud: String,
            exp: u64,
            jti: String,
            tenant_id: String,
            scopes: Vec<String>,
        }

        let (priv_pem, pub_pem) = crate::test_pki::TestPki::generate_ed25519_keypair_pem();
        let (_, other_pub_pem) = crate::test_pki::TestPki::generate_ed25519_keypair_pem();
        let enc_key = encoding_key_from_pem(priv_pem.as_bytes()).unwrap();
        let dec_keys = decoding_keys_from_pems(&[other_pub_pem.as_bytes(), pub_pem.as_bytes()]).unwrap();
        let now = now_secs();

        let custom = ServiceClaims {
            sub: "svc-billing".to_string(),
            iss: "acme-auth".to_string(),
            aud: "acme-api".to_string(),
            exp: now + 900,
            jti: "tok-42".to_string(),
            tenant_id: "eu-west-1".to_string(),
            scopes: vec!["invoices:read".to_string()],
        };

        let token = sign_jwt_claims(&custom, &enc_key, Some("acme-key-2")).unwrap();

        // Rejected under default "praeco-key-" prefix
        assert!(matches!(
            verify_jwt_claims::<ServiceClaims>(
                &token,
                &dec_keys,
                "acme-auth",
                "acme-api",
                &JwtVerifyOptions::default(),
            ),
            Err(JwtError::UnknownKeyId(_))
        ));

        // Accepted with custom "acme-key-" prefix
        let acme_opts = JwtVerifyOptions::default().with_kid_prefix("acme-key-");
        let verified: ServiceClaims =
            verify_jwt_claims(&token, &dec_keys, "acme-auth", "acme-api", &acme_opts).unwrap();
        assert_eq!(verified, custom);

        // Also accepted when kid prefix routing is explicitly disabled
        let any_kid_opts = JwtVerifyOptions::default().without_kid_prefix();
        let verified_any: ServiceClaims =
            verify_jwt_claims(&token, &dec_keys, "acme-auth", "acme-api", &any_kid_opts).unwrap();
        assert_eq!(verified_any, custom);
    }
}
