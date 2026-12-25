//! Unified error and body type aliases for [`praeco-web`](crate).

use std::convert::Infallible;

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::combinators::BoxBody;
use thiserror::Error;

use crate::service::BoxCloneSyncService;

/// Typed error enum flowing through [`WebBody`] and [`BoxedWebService`].
///
/// Mirrors Praeco's middleware error semantics (`PayloadTooLarge`,
/// `DecompressionLimitExceeded`, `ClientAborted`) without depending on `hyper`
/// or `hyper-util`, allowing lossless 1:1 mapping into proxy error types.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WebError {
    /// Infallible placeholder allowing infallible bodies (`Empty`, `Full`) to
    /// convert cleanly into [`WebBody`].
    #[error("infallible: {0}")]
    Infallible(#[from] Infallible),

    /// Client request body exceeded the configured maximum payload limit (`413 Payload Too Large`).
    #[error("payload limit exceeded: {current} > {max}")]
    PayloadTooLarge {
        /// Observed byte count.
        current: usize,
        /// Configured byte limit.
        max: usize,
    },

    /// Decompressed request body exceeded the decompression bomb limit (`413 Payload Too Large`).
    #[error("decompressed payload exceeds maximum allowed size: limit {max}")]
    DecompressionLimitExceeded {
        /// Configured decompressed byte limit.
        max: usize,
    },

    /// Client closed the connection, reset the stream, or aborted the request (`400 Bad Request`).
    #[error("client aborted: {0}")]
    ClientAborted(String),

    /// Lower-level transport or HTTP framing error.
    #[error("transport error: {0}")]
    Transport(String),

    /// Catch-all application or HTTP construction error.
    #[error("internal error: {0}")]
    Other(String),
}

impl From<String> for WebError {
    fn from(value: String) -> Self {
        Self::Other(value)
    }
}

/// Canonical boxed HTTP body type used across `praeco-web` handlers and services.
pub type WebBody = BoxBody<Bytes, WebError>;

/// Type-erased, cheaply cloneable `Send + Sync` Tower HTTP service produced by
/// `WebRouter::into_service` *(feature `router`)*.
pub type BoxedWebService = BoxCloneSyncService<Request<WebBody>, Response<WebBody>, WebError>;

/// Type-erased, cheaply cloneable `Send + Sync` Tower HTTP service mapped onto a
/// host-defined body/service error type `E`, produced by
/// `WebRouter::into_mapped_service` *(feature `router`)*.
pub type MappedWebService<E> =
    BoxCloneSyncService<Request<BoxBody<Bytes, E>>, Response<BoxBody<Bytes, E>>, E>;
