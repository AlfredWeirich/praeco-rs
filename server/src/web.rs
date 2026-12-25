//! # Embedded Web Router & Extractors (`web` feature)
//!
//! Re-exports the standalone [`praeco_web`] router and typed extractors alongside
//! [`into_srv_service`] / [`WebRouterExt`] for mounting any [`WebRouter<()>`]
//! directly into Praeco's [`BoxedCloneService`] stack or [`crate::ServiceRegistry`].

use crate::{BoxedCloneService, SrvError};

pub use praeco_web::{
    AllowedPathes, BoxExtractFuture, BoxedWebService, Claims, ClientOids, ClientSan, ExtractError,
    FromRef, FromRequest, FromRequestParts, Handler, IntoResponse, Json, JwtClaims, Path,
    PathParams, Query, Rejection, State, TraceId, UserRole, UserRoles, WebBody, WebError,
    WebRouter, WebRouterError, json_response, text_response,
};

/// Converts a stateless [`praeco_web::WebRouter<()>`] into a Praeco
/// [`BoxedCloneService`], losslessly translating between [`SrvError`] and
/// [`WebError`] across request and response bodies.
#[must_use]
pub fn into_srv_service(router: WebRouter<()>) -> BoxedCloneService {
    router.into_mapped_service(WebError::from, SrvError::from)
}

/// Convenience extension trait adding [`WebRouterExt::into_srv_service`] to
/// [`WebRouter<()>`] for callers wiring [`crate::build_service_stack_with_base`].
pub trait WebRouterExt {
    /// Converts this router into a Praeco [`BoxedCloneService`].
    fn into_srv_service(self) -> BoxedCloneService;
}

impl WebRouterExt for WebRouter<()> {
    fn into_srv_service(self) -> BoxedCloneService {
        into_srv_service(self)
    }
}
