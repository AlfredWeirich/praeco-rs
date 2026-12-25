//! Zero-copy request extension types for RBAC roles and verified mTLS client
//! certificate metadata.
//!
//! Shared between `praeco-web` handlers and `praeco-rs` middleware so both sides
//! read and write the exact same `http::Extensions` types without adapters.

use std::ops::Deref;
use std::sync::Arc;

use serde::{Deserialize, Serialize};

/// Authorization role assigned to a caller from mTLS certificate OIDs or verified JWT claims.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq, Hash)]
#[serde(transparent)]
pub struct UserRole(pub String);

impl UserRole {
    /// Default role for unidentified or low-privileged clients (`"Guest"`).
    #[must_use]
    pub fn guest() -> Self {
        Self("Guest".to_string())
    }
}

/// Stack-allocated role vector holding up to `N` (default `6`) roles inline
/// without heap allocation on the request hot path.
pub type RoleVec<const N: usize = 6> = smallvec::SmallVec<[UserRole; N]>;

/// Verified client certificate PEM stored behind a shared `Arc<str>` so
/// per-request extension injection clones only a reference count rather than
/// the full certificate text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PemCertExtension(pub Arc<str>);

impl From<String> for PemCertExtension {
    fn from(value: String) -> Self {
        Self(Arc::from(value))
    }
}

impl From<&str> for PemCertExtension {
    fn from(value: &str) -> Self {
        Self(Arc::from(value))
    }
}

impl From<Arc<str>> for PemCertExtension {
    fn from(value: Arc<str>) -> Self {
        Self(value)
    }
}

impl Deref for PemCertExtension {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for PemCertExtension {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Verified client certificate Subject Alternative Name (SAN) stored behind a
/// shared `Arc<str>` to avoid per-request heap allocations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanCertExtension(pub Arc<str>);

impl From<String> for SanCertExtension {
    fn from(value: String) -> Self {
        Self(Arc::from(value))
    }
}

impl From<&str> for SanCertExtension {
    fn from(value: &str) -> Self {
        Self(Arc::from(value))
    }
}

impl From<Arc<str>> for SanCertExtension {
    fn from(value: Arc<str>) -> Self {
        Self(value)
    }
}

impl Deref for SanCertExtension {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<str> for SanCertExtension {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

/// Raw OID suffix strings extracted from a verified mTLS client certificate,
/// stored behind an [`Arc`] so per-request extension injection is zero-copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidCertExtension(pub Arc<Vec<String>>);

impl From<Vec<String>> for OidCertExtension {
    fn from(value: Vec<String>) -> Self {
        Self(Arc::new(value))
    }
}

impl From<Arc<Vec<String>>> for OidCertExtension {
    fn from(value: Arc<Vec<String>>) -> Self {
        Self(value)
    }
}

impl Deref for OidCertExtension {
    type Target = [String];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl AsRef<[String]> for OidCertExtension {
    fn as_ref(&self) -> &[String] {
        &self.0
    }
}

/// Extracts the caller's assigned [`UserRole`]s from HTTP request [`http::Extensions`].
///
/// Supports `Arc<RoleVec<6>>` (hot-path), stack-allocated `RoleVec<6>`, and
/// `Arc<Vec<UserRole>>`.
#[inline]
#[must_use]
pub fn extract_user_roles_from_extensions(extensions: &http::Extensions) -> Option<&[UserRole]> {
    extensions
        .get::<Arc<RoleVec<6>>>()
        .map(|r| r.as_slice())
        .or_else(|| extensions.get::<RoleVec<6>>().map(|r| r.as_slice()))
        .or_else(|| extensions.get::<Arc<Vec<UserRole>>>().map(|r| r.as_slice()))
}

/// Extracts the caller's assigned [`UserRole`]s from [`http::request::Parts`].
#[inline]
#[must_use]
pub fn extract_user_roles(parts: &http::request::Parts) -> Option<&[UserRole]> {
    extract_user_roles_from_extensions(&parts.extensions)
}
