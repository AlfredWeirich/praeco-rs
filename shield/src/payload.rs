//! Two-stage HTTP & gRPC streaming request payload size enforcement (`413 Payload Too Large`).
//!
//! - **Stage 1 (`Content-Length` header fast-reject):** Inspects every `Content-Length`
//!   header fail-closed (malformed, overflowing, or `> max_bytes` values are rejected immediately
//!   without reading the body).
//! - **Stage 2 (Streaming [`LimitedBody`]):** Counts bytes across incoming body frames and aborts
//!   as soon as `max_bytes` is exceeded. For native gRPC streams permitted by [`GrpcStreamPolicy`],
//!   parses the 5-byte gRPC message prefix (`[flag: u8][length: u32 BE]`), enforcing `max_bytes`
//!   per individual message plus an optional cumulative `max_stream_bytes` cap.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::Full;
use pin_project::pin_project;
use tower::{Layer, Service};

use crate::ShieldRespBody;
use crate::observer::{PayloadRejectStage, ShieldObserver};
use crate::path::sanitize_and_normalize_path_cow;

/// Default multiplier applied to `max_bytes` for cumulative `application/grpc`
/// stream body limits when no explicit stream cap is configured.
pub const DEFAULT_GRPC_STREAM_MULTIPLIER: usize = 64;

/// Error raised by [`LimitedBody`] when an incoming request payload violates configured bounds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PayloadLimitError {
    /// Cumulative HTTP body, gRPC message frame, or cumulative gRPC stream exceeded its byte cap.
    #[error("Payload size {current} exceeds maximum allowed limit of {max} bytes")]
    PayloadTooLarge {
        /// Observed or declared byte count.
        current: usize,
        /// Configured upper bound in bytes.
        max: usize,
    },
}

/// Composite body error emitted by [`LimitedBody`], distinguishing a [`PayloadLimitError`]
/// from errors produced by the underlying request body `E`.
#[derive(Debug)]
pub enum PayloadBodyError<E> {
    /// The request payload exceeded a configured byte limit (or used an invalid gRPC frame flag).
    Limit(PayloadLimitError),
    /// The wrapped request body returned an error.
    Inner(E),
}

impl<E: fmt::Display> fmt::Display for PayloadBodyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Limit(e) => fmt::Display::fmt(e, f),
            Self::Inner(e) => fmt::Display::fmt(e, f),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for PayloadBodyError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Limit(e) => Some(e),
            Self::Inner(e) => Some(e),
        }
    }
}

/// Returns `true` if `err` or any error in its `.source()` chain is a [`PayloadLimitError`]
/// or `http_body_util::LengthLimitError`.
pub fn is_payload_limit_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = current {
        if e.downcast_ref::<PayloadLimitError>().is_some()
            || e.downcast_ref::<http_body_util::LengthLimitError>().is_some()
        {
            return true;
        }
        current = e.source();
    }
    false
}

/// Controls when [`MaxPayloadLayer`] allows `Content-Type: application/grpc` requests
/// to use per-message gRPC framing and the cumulative `max_stream_bytes` cap instead
/// of the strict single-body `max_bytes` cap.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GrpcStreamPolicy {
    /// Never allow gRPC framing / `max_stream_bytes` expansion; every request is
    /// strictly bounded by `max_bytes` regardless of its `Content-Type` header.
    Disabled,
    /// Allow gRPC framing only when the sanitized request URI path matches one of
    /// the configured route prefixes on a path-segment boundary.
    AllowPrefixes(Arc<[String]>),
    /// Allow gRPC framing for any request advertising `Content-Type: application/grpc*`
    /// (excluding base64 `application/grpc-web-text`).
    #[default]
    AllowAnyGrpcContentType,
}

fn matches_route_prefix(normalized_path: &str, prefix: &str) -> bool {
    let normalized_prefix = prefix.trim_end_matches('/');
    if normalized_prefix.is_empty() {
        return prefix == "/";
    }
    normalized_path == normalized_prefix
        || normalized_path
            .strip_prefix(normalized_prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

impl GrpcStreamPolicy {
    /// Returns `true` if `raw_uri_path` is permitted to activate gRPC message-frame accounting
    /// under this policy. Paths that fail RFC 3986 sanitization fail closed (`false`).
    pub fn allows_path(&self, raw_uri_path: &str) -> bool {
        match self {
            Self::Disabled => false,
            Self::AllowAnyGrpcContentType => true,
            Self::AllowPrefixes(prefixes) => {
                let Ok(normalized) = sanitize_and_normalize_path_cow(raw_uri_path) else {
                    return false;
                };
                prefixes
                    .iter()
                    .any(|prefix| matches_route_prefix(&normalized, prefix))
            }
        }
    }
}

/// Checks whether a request's `Content-Type` header is a binary gRPC framing type
/// (`application/grpc*`, excluding base64 `application/grpc-web-text`).
pub fn is_binary_grpc_framing_content_type(headers: &HeaderMap) -> bool {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|s| {
            let b = s.trim().as_bytes();
            b.len() >= 16
                && b[..16].eq_ignore_ascii_case(b"application/grpc")
                && !(b.len() >= 25 && b[..25].eq_ignore_ascii_case(b"application/grpc-web-text"))
        })
}

/// Validates all `Content-Length` headers fail-closed against `max_bytes`.
///
/// Returns `Ok(())` when every present `Content-Length` header parses as a valid `usize <= max_bytes`,
/// or `Err(PayloadLimitError::PayloadTooLarge)` when any header is malformed, overflows `usize`,
/// or exceeds `max_bytes`.
pub fn check_content_length_headers(
    headers: &HeaderMap,
    max_bytes: usize,
) -> Result<(), PayloadLimitError> {
    for val in headers.get_all(CONTENT_LENGTH) {
        match val.to_str().ok().and_then(|s| s.trim().parse::<usize>().ok()) {
            Some(len) if len <= max_bytes => {}
            Some(len) => {
                return Err(PayloadLimitError::PayloadTooLarge {
                    current: len,
                    max: max_bytes,
                });
            }
            None => {
                return Err(PayloadLimitError::PayloadTooLarge {
                    current: usize::MAX,
                    max: max_bytes,
                });
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum GrpcFramingState {
    Header { buf: [u8; 5], pos: usize },
    Payload { remaining: usize },
}

/// Streaming HTTP/gRPC [`Body`] wrapper that enforces byte limits on incoming frames.
#[pin_project]
pub struct LimitedBody<B> {
    #[pin]
    inner: B,
    max_bytes: usize,
    max_stream_bytes: Option<usize>,
    current_bytes: usize,
    grpc_state: Option<GrpcFramingState>,
}

impl<B> LimitedBody<B> {
    /// Wraps `inner` with byte limits.
    ///
    /// When `grpc_framing` is `true`, `max_bytes` caps each individual gRPC message frame
    /// and `max_stream_bytes` (if `Some`) caps the cumulative stream byte count.
    /// When `grpc_framing` is `false`, `max_bytes` caps the entire cumulative HTTP body.
    pub fn new(
        inner: B,
        max_bytes: usize,
        max_stream_bytes: Option<usize>,
        grpc_framing: bool,
    ) -> Self {
        let grpc_state = if grpc_framing {
            Some(GrpcFramingState::Header {
                buf: [0u8; 5],
                pos: 0,
            })
        } else {
            None
        };
        Self {
            inner,
            max_bytes,
            max_stream_bytes,
            current_bytes: 0,
            grpc_state,
        }
    }
}

impl<B> Body for LimitedBody<B>
where
    B: Body<Data = Bytes>,
{
    type Data = Bytes;
    type Error = PayloadBodyError<B::Error>;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();

        match this.inner.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    if let Some(state) = this.grpc_state {
                        *this.current_bytes = this.current_bytes.saturating_add(data.len());
                        if let Some(max_stream) = *this.max_stream_bytes
                            && *this.current_bytes > max_stream
                        {
                            return Poll::Ready(Some(Err(PayloadBodyError::Limit(
                                PayloadLimitError::PayloadTooLarge {
                                    current: *this.current_bytes,
                                    max: max_stream,
                                },
                            ))));
                        }

                        let mut offset = 0;
                        while offset < data.len() {
                            match state {
                                GrpcFramingState::Header { buf, pos } => {
                                    let needed = 5 - *pos;
                                    let available = data.len() - offset;
                                    let to_copy = needed.min(available);
                                    buf[*pos..*pos + to_copy]
                                        .copy_from_slice(&data[offset..offset + to_copy]);
                                    *pos += to_copy;
                                    offset += to_copy;

                                    if *pos == 5 {
                                        if buf[0] > 1 {
                                            return Poll::Ready(Some(Err(
                                                PayloadBodyError::Limit(
                                                    PayloadLimitError::PayloadTooLarge {
                                                        current: *this.current_bytes,
                                                        max: *this.max_bytes,
                                                    },
                                                ),
                                            )));
                                        }
                                        let msg_len = u32::from_be_bytes([
                                            buf[1], buf[2], buf[3], buf[4],
                                        ]) as usize;
                                        if msg_len > *this.max_bytes {
                                            return Poll::Ready(Some(Err(
                                                PayloadBodyError::Limit(
                                                    PayloadLimitError::PayloadTooLarge {
                                                        current: msg_len,
                                                        max: *this.max_bytes,
                                                    },
                                                ),
                                            )));
                                        }
                                        *state = GrpcFramingState::Payload { remaining: msg_len };
                                    }
                                }
                                GrpcFramingState::Payload { remaining } => {
                                    let available = data.len() - offset;
                                    let consumed = available.min(*remaining);
                                    *remaining -= consumed;
                                    offset += consumed;

                                    if *remaining == 0 {
                                        *state = GrpcFramingState::Header {
                                            buf: [0u8; 5],
                                            pos: 0,
                                        };
                                    }
                                }
                            }
                        }
                    } else {
                        *this.current_bytes = this.current_bytes.saturating_add(data.len());
                        if *this.current_bytes > *this.max_bytes {
                            return Poll::Ready(Some(Err(PayloadBodyError::Limit(
                                PayloadLimitError::PayloadTooLarge {
                                    current: *this.current_bytes,
                                    max: *this.max_bytes,
                                },
                            ))));
                        }
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(PayloadBodyError::Inner(e)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Tower [`Layer`] enforcing two-stage HTTP and gRPC streaming request payload size limits.
#[derive(Clone)]
pub struct MaxPayloadLayer {
    max_bytes: usize,
    max_stream_bytes: Option<usize>,
    grpc_stream_policy: GrpcStreamPolicy,
    label: Arc<str>,
    observer: Option<Arc<dyn ShieldObserver>>,
}

impl fmt::Debug for MaxPayloadLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaxPayloadLayer")
            .field("max_bytes", &self.max_bytes)
            .field("max_stream_bytes", &self.max_stream_bytes)
            .field("grpc_stream_policy", &self.grpc_stream_policy)
            .field("label", &self.label)
            .finish()
    }
}

impl MaxPayloadLayer {
    /// Creates a new [`MaxPayloadLayer`] with `max_bytes` single-body / per-gRPC-message cap
    /// and a default cumulative gRPC stream cap of `max_bytes * 64`.
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            max_stream_bytes: Some(max_bytes.saturating_mul(DEFAULT_GRPC_STREAM_MULTIPLIER)),
            grpc_stream_policy: GrpcStreamPolicy::AllowAnyGrpcContentType,
            label: Arc::from("max-payload"),
            observer: None,
        }
    }

    /// Overrides the cumulative stream byte cap for gRPC streams.
    pub fn with_max_stream_bytes(mut self, max_stream_bytes: Option<usize>) -> Self {
        self.max_stream_bytes = max_stream_bytes;
        self
    }

    /// Configures when `Content-Type: application/grpc` may use gRPC message-frame accounting.
    pub fn with_grpc_stream_policy(mut self, policy: GrpcStreamPolicy) -> Self {
        self.grpc_stream_policy = policy;
        self
    }

    /// Sets the context label emitted in warning logs.
    pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
        self.label = label.into();
        self
    }

    /// Attaches an optional [`ShieldObserver`] invoked when a payload is rejected with `413`.
    pub fn with_observer(mut self, observer: Arc<dyn ShieldObserver>) -> Self {
        self.observer = Some(observer);
        self
    }
}

impl<S> Layer<S> for MaxPayloadLayer {
    type Service = MaxPayloadService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        MaxPayloadService {
            inner,
            max_bytes: self.max_bytes,
            max_stream_bytes: self.max_stream_bytes,
            grpc_stream_policy: self.grpc_stream_policy.clone(),
            label: Arc::clone(&self.label),
            observer: self.observer.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`MaxPayloadLayer`].
#[derive(Clone)]
pub struct MaxPayloadService<S> {
    inner: S,
    max_bytes: usize,
    max_stream_bytes: Option<usize>,
    grpc_stream_policy: GrpcStreamPolicy,
    label: Arc<str>,
    observer: Option<Arc<dyn ShieldObserver>>,
}

/// Zero-allocation future returned by [`MaxPayloadService`].
#[pin_project(project = MaxPayloadFutureProj)]
pub enum MaxPayloadFuture<F, RespBody> {
    /// Request was rejected in Stage 1 (`Content-Length` header check).
    HeaderRejected {
        /// Ready `413 Payload Too Large` response.
        response: Option<Response<ShieldRespBody<RespBody>>>,
    },
    /// Request body was wrapped in [`LimitedBody`] and forwarded to the inner service.
    Streaming {
        /// Inner service future.
        #[pin]
        inner: F,
        /// Context label for logging.
        label: Arc<str>,
        /// Optional metrics observer.
        observer: Option<Arc<dyn ShieldObserver>>,
    },
}

impl<F, RespBody, E> Future for MaxPayloadFuture<F, RespBody>
where
    F: Future<Output = Result<Response<RespBody>, E>>,
    E: std::error::Error + 'static,
{
    type Output = Result<Response<ShieldRespBody<RespBody>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            MaxPayloadFutureProj::HeaderRejected { response } => {
                let resp = response
                    .take()
                    .unwrap_or_else(|| build_413_response("Payload too large (Header check)"));
                Poll::Ready(Ok(resp))
            }
            MaxPayloadFutureProj::Streaming {
                inner,
                label,
                observer,
            } => match std::task::ready!(inner.poll(cx)) {
                Ok(resp) => Poll::Ready(Ok(resp.map(ShieldRespBody::Allowed))),
                Err(e) => {
                    if is_payload_limit_error(&e) {
                        if let Some(obs) = observer {
                            obs.on_payload_too_large(PayloadRejectStage::Streaming);
                        }
                        let msg = "Payload too large (Streaming check)";
                        tracing::warn!(label = %label, "{msg}");
                        Poll::Ready(Ok(build_413_response(msg)))
                    } else {
                        Poll::Ready(Err(e))
                    }
                }
            },
        }
    }
}

impl<S, ReqBody, RespBody> Service<Request<ReqBody>> for MaxPayloadService<S>
where
    S: Service<Request<LimitedBody<ReqBody>>, Response = Response<RespBody>>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    S::Error: std::error::Error + Send + 'static,
    ReqBody: Body<Data = Bytes> + Send + 'static,
    RespBody: Body<Data = Bytes> + Send + 'static,
{
    type Response = Response<ShieldRespBody<RespBody>>;
    type Error = S::Error;
    type Future = MaxPayloadFuture<S::Future, RespBody>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        if check_content_length_headers(req.headers(), self.max_bytes).is_err() {
            if let Some(obs) = &self.observer {
                obs.on_payload_too_large(PayloadRejectStage::Header);
            }
            let msg = "Payload too large (Header check)";
            tracing::warn!(label = %self.label, "{msg}");
            return MaxPayloadFuture::HeaderRejected {
                response: Some(build_413_response(msg)),
            };
        }

        let is_grpc = is_binary_grpc_framing_content_type(req.headers())
            && self.grpc_stream_policy.allows_path(req.uri().path());

        let (parts, body) = req.into_parts();
        let limited = LimitedBody::new(body, self.max_bytes, self.max_stream_bytes, is_grpc);
        let req = Request::from_parts(parts, limited);

        MaxPayloadFuture::Streaming {
            inner: self.inner.call(req),
            label: Arc::clone(&self.label),
            observer: self.observer.clone(),
        }
    }
}

fn build_413_response<RespBody>(msg: &'static str) -> Response<ShieldRespBody<RespBody>> {
    let mut resp = Response::new(ShieldRespBody::Rejected(Full::new(Bytes::from_static(
        msg.as_bytes(),
    ))));
    *resp.status_mut() = StatusCode::PAYLOAD_TOO_LARGE;
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tower::{ServiceExt, service_fn};

    #[tokio::test]
    async fn test_max_payload_header_and_streaming_and_grpc_policy() {
        let inner = service_fn(|mut req: Request<LimitedBody<Full<Bytes>>>| async move {
            let mut total = 0usize;
            while let Some(frame) = req.body_mut().frame().await {
                let frame = frame?;
                if let Some(d) = frame.data_ref() {
                    total += d.len();
                }
            }
            Ok::<_, PayloadBodyError<std::convert::Infallible>>(Response::new(Full::new(
                Bytes::from(total.to_string()),
            )))
        });

        let svc = MaxPayloadLayer::new(16)
            .with_grpc_stream_policy(GrpcStreamPolicy::AllowPrefixes(Arc::from([
                "/grpc.Chat".to_string()
            ])))
            .layer(inner);

        // 1. Header check rejects immediately
        let r1 = svc
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/upload")
                    .header(CONTENT_LENGTH, "100")
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r1.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 2. Streaming HTTP cap rejects > 16 bytes
        let r2 = svc
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/upload")
                    .body(Full::new(Bytes::from(vec![b'A'; 20])))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r2.status(), StatusCode::PAYLOAD_TOO_LARGE);

        // 3. Matching gRPC prefix permits multiple 10-byte frames (> 16 cumulative)
        let mut msg = Vec::new();
        for ch in *b"AB" {
            msg.push(0x00);
            msg.extend_from_slice(&(10u32).to_be_bytes());
            msg.extend_from_slice(&[ch; 10]);
        }
        let r3 = svc
            .oneshot(
                Request::builder()
                    .uri("/grpc.Chat/Stream")
                    .header(CONTENT_TYPE, "application/grpc")
                    .body(Full::new(Bytes::from(msg)))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r3.status(), StatusCode::OK);
    }
}
