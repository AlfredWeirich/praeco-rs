//! Declarative WAF path allowlist contract ([`AllowedPathes`]).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Per-HTTP-method path allowlist mapping base paths / prefixes (e.g. `"/api"` or
/// `"/users/*"`) to lists of regular-expression pattern strings.
///
/// Produced automatically by `WebRouter::allowed_pathes` *(feature `router`)*
/// and consumed by Praeco's `Inspection` WAF middleware layer.
#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllowedPathes {
    /// Allowed `GET` path patterns.
    #[serde(rename = "GET")]
    pub get: Option<HashMap<String, Vec<String>>>,
    /// Allowed `POST` path patterns.
    #[serde(rename = "POST")]
    pub post: Option<HashMap<String, Vec<String>>>,
    /// Allowed `PUT` path patterns.
    #[serde(rename = "PUT")]
    pub put: Option<HashMap<String, Vec<String>>>,
    /// Allowed `DELETE` path patterns.
    #[serde(rename = "DELETE")]
    pub delete: Option<HashMap<String, Vec<String>>>,
    /// Allowed `PATCH` path patterns.
    #[serde(rename = "PATCH")]
    pub patch: Option<HashMap<String, Vec<String>>>,
    /// Allowed `HEAD` path patterns.
    #[serde(rename = "HEAD")]
    pub head: Option<HashMap<String, Vec<String>>>,
}

impl AllowedPathes {
    /// Returns `true` if no HTTP method map is populated.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.get.is_none()
            && self.post.is_none()
            && self.put.is_none()
            && self.delete.is_none()
            && self.patch.is_none()
            && self.head.is_none()
    }
}

