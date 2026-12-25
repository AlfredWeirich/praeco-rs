#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
#![cfg_attr(docsrs, feature(doc_cfg))]
//! # `praeco-shield`
//!
//! Standalone, fail-closed **HTTP edge security primitives and Tower middleware** for Rust
//! reverse proxies, API gateways, and `hyper`/`tower`/`axum`/`tonic` services.
//!
//! ## Core Capabilities
//!
//! - **RFC 3986 Path Canonicalization & Traversal Shield ([`path`]):** Single-pass, zero-allocation
//!   validation on clean paths (`sanitize_and_normalize_path_cow`, `sanitize_and_normalize_uri`)
//!   rejecting null bytes, encoded slashes (`%2f`), backslashes, semicolons (`;`/`%3b`), double
//!   encoding, and `..` traversal segments — plus Tower `PathSanitizerLayer` (`tower` feature).
//! - **Dual-Stack IPv4/IPv6 CIDR Filtering ([`cidr`]):** `O(1)` bitwise [`cidr::IpCidr`] matching
//!   with automatic IPv4-mapped IPv6 (`::ffff:a.b.c.d`) unwrapping, strict `deny`-before-`allow`
//!   [`cidr::IpAccessPolicy`], right-to-left `X-Forwarded-For` / `X-Real-IP` extraction, and Tower
//!   `IpFilterLayer` (`tower` feature).
//! - **Security Headers & W3C Trace Context ([`headers`]):** Pre-parsed, zero-hot-path-allocation
//!   `SecurityHeadersLayer` (`tower` feature) with `preserve_upstream` mode, W3C `traceparent`
//!   validation & synthesis, and `TraceIdLayer`.
//! - **Two-Stage HTTP & gRPC Streaming Payload Limits (`payload`, `tower` feature):** Strict
//!   `Content-Length` header fast-reject combined with streaming `LimitedBody` enforcing
//!   per-message + cumulative caps for gRPC frames under configurable `GrpcStreamPolicy`.
//! - **Zip-Bomb Request Decompression Guard (`decompression`, `decompression` feature):**
//!   Streaming `LimitedReader` and `BoundedDecompressionLayer` for Gzip and Brotli with hard
//!   decompressed byte budgets and automatic gRPC passthrough.
//!
//! ## Feature Flags
//!
//! `default = ["tower", "decompression"]`
//!
//! - `default-features = false` — pure synchronous `path`, `cidr`, `headers` (config & validators),
//!   and `observer` with **zero Tokio, zero Tower, and zero async dependencies**.
//! - `serde` — derives `serde::Serialize` / `serde::Deserialize` on [`headers::SecurityHeadersConfig`].
//! - `tower` *(default)* — enables all Tower middleware layers (`PathSanitizerLayer`, `IpFilterLayer`,
//!   `MaxPayloadLayer`, `SecurityHeadersLayer`, `TraceIdLayer`) and zero-allocation `ShieldRespBody`.
//! - `decompression` *(default, implies `tower`)* — enables `LimitedReader` and
//!   `BoundedDecompressionLayer`.

pub mod cidr;
#[cfg(feature = "decompression")]
#[cfg_attr(docsrs, doc(cfg(feature = "decompression")))]
pub mod decompression;
pub mod headers;
pub mod observer;
pub mod path;
#[cfg(feature = "tower")]
#[cfg_attr(docsrs, doc(cfg(feature = "tower")))]
pub mod payload;

pub use cidr::{
    CidrParseError, IpAccessPolicy, IpCidr, IpFilterRejection, extract_client_ip,
    extract_client_ip_with_hops, extract_forwarded_ip_from_headers, unwrap_ipv4_mapped,
};
pub use headers::{
    SecurityHeadersConfig, extract_valid_traceparent, is_grpc_content_type,
    is_valid_w3c_traceparent,
};
pub use observer::{NoopObserver, PayloadRejectStage, ShieldObserver};
pub use path::{
    PathSanitizeError, sanitize_and_normalize_path, sanitize_and_normalize_path_cow,
    sanitize_and_normalize_uri,
};

#[cfg(feature = "tower")]
#[cfg_attr(docsrs, doc(cfg(feature = "tower")))]
pub use cidr::{IpFilterFuture, IpFilterLayer, IpFilterService};
#[cfg(feature = "tower")]
#[cfg_attr(docsrs, doc(cfg(feature = "tower")))]
pub use headers::{
    SecurityHeadersFuture, SecurityHeadersLayer, SecurityHeadersService, TraceIdLayer,
    TraceIdService, generate_w3c_traceparent,
};
#[cfg(feature = "tower")]
#[cfg_attr(docsrs, doc(cfg(feature = "tower")))]
pub use path::{PathSanitizerFuture, PathSanitizerLayer, PathSanitizerService};
#[cfg(feature = "tower")]
#[cfg_attr(docsrs, doc(cfg(feature = "tower")))]
pub use payload::{
    GrpcStreamPolicy, LimitedBody, MaxPayloadFuture, MaxPayloadLayer, MaxPayloadService,
    PayloadBodyError, PayloadLimitError, check_content_length_headers, is_payload_limit_error,
};
#[cfg(feature = "decompression")]
#[cfg_attr(docsrs, doc(cfg(feature = "decompression")))]
pub use decompression::{
    BoundedDecompressionFuture, BoundedDecompressionLayer, BoundedDecompressionService,
    DecompressedReqBody, DecompressionBodyError, DecompressionLimitExceeded, LimitedReader,
    RequestContentEncoding, UnsupportedContentEncoding, accepts_coding,
    append_vary_accept_encoding, classify_request_content_encoding, is_decompression_limit_error,
};

#[cfg(feature = "tower")]
mod resp_body {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use http_body::{Body, Frame, SizeHint};
    use http_body_util::Full;
    use pin_project::pin_project;

    /// Zero-allocation response body returned by `praeco-shield` Tower middleware.
    ///
    /// Passes the inner service's body `B` through unchanged on allowed requests while
    /// returning a lightweight static or text body on short-circuit rejections (`400`, `403`, `413`).
    #[derive(Debug)]
    #[pin_project(project = ShieldRespBodyProj)]
    pub enum ShieldRespBody<B> {
        /// Allowed request passed through to the inner service.
        Allowed(#[pin] B),
        /// Short-circuit security rejection body emitted by the middleware.
        Rejected(#[pin] Full<Bytes>),
    }

    impl<B> Body for ShieldRespBody<B>
    where
        B: Body<Data = Bytes>,
    {
        type Data = Bytes;
        type Error = B::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            match self.project() {
                ShieldRespBodyProj::Allowed(body) => body.poll_frame(cx),
                ShieldRespBodyProj::Rejected(body) => {
                    body.poll_frame(cx).map(|opt| {
                        opt.map(|res| match res {
                            Ok(frame) => Ok(frame),
                            Err(infallible) => match infallible {},
                        })
                    })
                }
            }
        }

        fn is_end_stream(&self) -> bool {
            match self {
                Self::Allowed(body) => body.is_end_stream(),
                Self::Rejected(body) => body.is_end_stream(),
            }
        }

        fn size_hint(&self) -> SizeHint {
            match self {
                Self::Allowed(body) => body.size_hint(),
                Self::Rejected(body) => body.size_hint(),
            }
        }
    }
}

#[cfg(feature = "tower")]
#[cfg_attr(docsrs, doc(cfg(feature = "tower")))]
pub use resp_body::ShieldRespBody;

#[cfg(test)]
mod error_trait_tests {
    use super::*;

    fn assert_error_bounds<E: std::error::Error + Send + Sync + 'static>() {}

    #[test]
    fn all_domain_errors_are_std_error_send_sync_static() {
        assert_error_bounds::<PathSanitizeError>();
        assert_error_bounds::<CidrParseError>();
        #[cfg(feature = "tower")]
        {
            assert_error_bounds::<PayloadLimitError>();
            assert_error_bounds::<PayloadBodyError<std::io::Error>>();
        }
        #[cfg(feature = "decompression")]
        {
            assert_error_bounds::<DecompressionLimitExceeded>();
            assert_error_bounds::<DecompressionBodyError>();
        }
    }
}
