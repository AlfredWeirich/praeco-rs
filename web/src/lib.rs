#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! # `praeco-web` — Lightweight HTTP Router, Typed Extractors & Identity SDK
//!
//! Standalone, zero-proxy-runtime web handler SDK extracted from
//! [`praeco-rs`](https://github.com/AlfredWeirich/praeco-rs):
//!
//! - **Core types (always available, even with `default-features = false`):**
//!   - [`identity`] — Shared zero-copy mTLS/RBAC extension types
//!     ([`UserRole`], [`RoleVec`], [`PemCertExtension`], [`SanCertExtension`],
//!     [`OidCertExtension`], [`extract_user_roles_from_extensions`], [`extract_user_roles`]).
//!   - [`policy`] — Declarative WAF allowlist contract ([`AllowedPathes`]).
//!   - [`service`] — Type-erased, `Clone + Send + Sync` Tower service wrapper
//!     ([`BoxCloneSyncService`], [`BoxCloneSyncServiceExt`], [`CloneSyncService`]).
//!   - [`error`] — Typed [`WebError`] and canonical [`WebBody`] / [`BoxedWebService`] aliases.
//! - **Composable router & extractors (`router` feature, default):**
//!   - `WebRouter` backed by `matchit` radix trees with automatic `405 Method Not Allowed`
//!     (`Allow` header), WAF allowlist derivation (`allowed_pathes()`), and RBAC rule export
//!     (`rbac_rules()`).
//!   - Compile-time-safe application state via `State<S>` and `FromRef<T>`.
//!   - Typed async extractors (`0..=6` handler arguments): `Path<T>`, `PathParams`,
//!     `Query<T>`, `Json<T>`, `TraceId`, `UserRoles`, `ClientOids`, `ClientSan`,
//!     and `JwtClaims` *(feature `jwt`)*.
//!   - Zero `hyper`, `quinn`, `h3`, `tonic`, `rustls`, `moka`, or `opentelemetry` dependencies.

pub mod error;
pub mod identity;
pub mod policy;
#[cfg(feature = "router")]
#[cfg_attr(docsrs, doc(cfg(feature = "router")))]
pub mod router;
pub mod service;

pub use error::{BoxedWebService, MappedWebService, WebBody, WebError};
pub use identity::{
    OidCertExtension, PemCertExtension, RoleVec, SanCertExtension, UserRole, extract_user_roles,
    extract_user_roles_from_extensions,
};
pub use policy::AllowedPathes;
pub use service::{BoxCloneSyncService, BoxCloneSyncServiceExt, CloneSyncService, ServiceFn, service_fn};

#[cfg(feature = "jwt")]
#[cfg_attr(docsrs, doc(cfg(feature = "jwt")))]
pub use common::Claims;

#[cfg(feature = "router")]
#[cfg_attr(docsrs, doc(cfg(feature = "router")))]
pub use router::{
    BoxExtractFuture, ClientOids, ClientSan, ExtractError, FromRef, FromRequest, FromRequestParts,
    Handler, IntoResponse, Json, Path, PathParams, Query, Rejection, State, TraceId, UserRoles,
    WebRouter, WebRouterError, json_response, text_response,
};

#[cfg(all(feature = "router", feature = "jwt"))]
#[cfg_attr(docsrs, doc(cfg(all(feature = "router", feature = "jwt"))))]
pub use router::JwtClaims;

#[cfg(test)]
mod error_trait_tests {
    fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn all_domain_errors_are_std_error_send_sync_static() {
        assert_error_bounds::<crate::WebError>();
        #[cfg(feature = "router")]
        assert_error_bounds::<crate::WebRouterError>();
    }
}
