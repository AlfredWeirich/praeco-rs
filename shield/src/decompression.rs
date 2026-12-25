//! Streaming Gzip and Brotli request decompression with zip-bomb protection
//! ([`LimitedReader`] & [`BoundedDecompressionLayer`]), plus `Accept-Encoding`
//! negotiation and `Vary` header helpers.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder};
use bytes::Bytes;
use futures_util::StreamExt;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue, VARY};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, BodyStream, Full, StreamBody, combinators::BoxBody};
use pin_project::pin_project;
use tokio::io::{AsyncRead, ReadBuf};
use tokio_util::io::{ReaderStream, StreamReader};
use tower::{Layer, Service};

use crate::ShieldRespBody;
use crate::headers::is_grpc_content_type;
use crate::observer::ShieldObserver;

/// Marker error emitted inside an `io::Error` when [`LimitedReader`] exceeds
/// its configured `max_bytes` budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("Decompressed payload exceeds maximum allowed size of {max} bytes")]
pub struct DecompressionLimitExceeded {
    /// Configured upper bound on decompressed output bytes.
    pub max: usize,
}

/// Returns `true` if `err` wraps a [`DecompressionLimitExceeded`] marker error.
pub fn is_decompression_limit_error(err: &io::Error) -> bool {
    err.get_ref()
        .is_some_and(|inner| inner.is::<DecompressionLimitExceeded>())
}

/// Typed body error emitted by [`DecompressedReqBody`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DecompressionBodyError {
    /// Decompressed output exceeded the configured `max` byte budget.
    #[error("Decompressed payload exceeds maximum allowed size of {max} bytes")]
    LimitExceeded {
        /// Configured upper bound on decompressed output bytes.
        max: usize,
    },
    /// Underlying I/O or codec error while reading or decompressing frames.
    #[error("Decompression I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Supported single-layer request content encodings handled by [`BoundedDecompressionLayer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestContentEncoding {
    /// `gzip` (or `x-gzip`) compression.
    Gzip,
    /// Brotli (`br`) compression.
    Brotli,
    /// Explicit `identity` (no compression; header may be stripped safely).
    Identity,
}

/// Error returned when a request carries an unsupported, malformed, or stacked `Content-Encoding`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Unsupported or stacked Content-Encoding header")]
pub struct UnsupportedContentEncoding;

/// Inspects all `Content-Encoding` headers fail-closed per RFC 9110 §8.4.
///
/// - Returns `Ok(None)` when no `Content-Encoding` header is present.
/// - Returns `Ok(Some(Gzip | Brotli | Identity))` when **all** `Content-Encoding` headers
///   yield exactly one recognized single-layer coding token.
/// - Returns `Err(UnsupportedContentEncoding)` if any header contains invalid UTF-8,
///   empty comma tokens, unknown codings (e.g. `deflate`, `zstd`), or multiple/stacked
///   codings (e.g. `gzip, br` or two `Content-Encoding` headers).
pub fn classify_request_content_encoding(
    headers: &HeaderMap,
) -> Result<Option<RequestContentEncoding>, UnsupportedContentEncoding> {
    let mut found: Option<RequestContentEncoding> = None;
    for val in headers.get_all(CONTENT_ENCODING) {
        let s = val.to_str().map_err(|_| UnsupportedContentEncoding)?;
        for raw_tok in s.split(',') {
            let tok = raw_tok.trim();
            if tok.is_empty() || found.is_some() {
                return Err(UnsupportedContentEncoding);
            }
            found = Some(match tok {
                t if t.eq_ignore_ascii_case("gzip") || t.eq_ignore_ascii_case("x-gzip") => {
                    RequestContentEncoding::Gzip
                }
                t if t.eq_ignore_ascii_case("br") => RequestContentEncoding::Brotli,
                t if t.eq_ignore_ascii_case("identity") => RequestContentEncoding::Identity,
                _ => return Err(UnsupportedContentEncoding),
            });
        }
    }
    Ok(found)
}

/// Checks whether `accept_encoding` permits `target_coding` with a quality value `0 < q <= 1`.
pub fn accepts_coding(accept_encoding: &str, target_coding: &str) -> bool {
    for item in accept_encoding.split(',') {
        let mut parts = item.trim().split(';');
        let Some(coding) = parts.next().map(str::trim) else {
            continue;
        };
        if !coding.eq_ignore_ascii_case(target_coding) {
            continue;
        }
        let mut allowed = true;
        for param in parts {
            if let Some((k, v)) = param.trim().split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
                && !matches!(v.trim().parse::<f32>(), Ok(q) if q > 0.0 && q <= 1.0)
            {
                allowed = false;
            }
        }
        if allowed {
            return true;
        }
    }
    false
}

/// Ensures `Vary` includes `Accept-Encoding` so caches do not serve compressed responses
/// to plain-text clients.
pub fn append_vary_accept_encoding(headers: &mut HeaderMap) {
    let already_has_accept_encoding = headers.get_all(VARY).iter().any(|val| {
        val.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("accept-encoding"))
        })
    });
    if !already_has_accept_encoding {
        headers.append(VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

/// [`AsyncRead`] wrapper enforcing a hard upper bound on cumulative bytes produced
/// (zip-bomb protection).
///
/// Once the inner reader produces more than `max_bytes` bytes, `poll_read` aborts with
/// `io::ErrorKind::InvalidData` wrapping [`DecompressionLimitExceeded`].
#[pin_project]
pub struct LimitedReader<R> {
    #[pin]
    inner: R,
    max_bytes: usize,
    remaining: usize,
}

impl<R> LimitedReader<R> {
    /// Creates a new [`LimitedReader`] allowing at most `max_bytes` of output.
    pub fn new(inner: R, max_bytes: usize) -> Self {
        Self {
            inner,
            max_bytes,
            remaining: max_bytes,
        }
    }

    /// Returns the number of bytes still permitted before aborting.
    pub fn remaining(&self) -> usize {
        self.remaining
    }
}

impl<R: AsyncRead> AsyncRead for LimitedReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.project();
        let before = buf.filled().len();

        match this.inner.poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let bytes_read = buf.filled().len() - before;
                if bytes_read > *this.remaining {
                    *this.remaining = 0;
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        DecompressionLimitExceeded {
                            max: *this.max_bytes,
                        },
                    )))
                } else {
                    *this.remaining -= bytes_read;
                    Poll::Ready(Ok(()))
                }
            }
            other => other,
        }
    }
}

/// Request body forwarded by [`BoundedDecompressionService`]: either passed through
/// untouched (uncompressed or native gRPC) or decompressed through [`LimitedReader`].
#[pin_project(project = DecompressedReqBodyProj)]
pub enum DecompressedReqBody<B> {
    /// Request was not gzip/brotli compressed (or is native gRPC) and passed through untouched.
    Passthrough(#[pin] B),
    /// Request body is streamed through a bounded Gzip or Brotli decoder.
    Decompressed(#[pin] BoxBody<Bytes, DecompressionBodyError>),
}

impl<B> Body for DecompressedReqBody<B>
where
    B: Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Data = Bytes;
    type Error = DecompressionBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.project() {
            DecompressedReqBodyProj::Passthrough(body) => body
                .poll_frame(cx)
                .map_err(|e| DecompressionBodyError::Io(io::Error::other(e))),
            DecompressedReqBodyProj::Decompressed(body) => body.poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Passthrough(body) => body.is_end_stream(),
            Self::Decompressed(body) => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Passthrough(body) => body.size_hint(),
            Self::Decompressed(body) => body.size_hint(),
        }
    }
}

/// Tower [`Layer`] that transparently decompresses Gzip and Brotli request bodies with a
/// hard [`LimitedReader`] output byte cap (zip-bomb protection) while bypassing native gRPC.
#[derive(Clone)]
pub struct BoundedDecompressionLayer {
    max_decompressed_bytes: usize,
    label: Arc<str>,
    observer: Option<Arc<dyn ShieldObserver>>,
}

impl fmt::Debug for BoundedDecompressionLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedDecompressionLayer")
            .field("max_decompressed_bytes", &self.max_decompressed_bytes)
            .field("label", &self.label)
            .finish()
    }
}

impl BoundedDecompressionLayer {
    /// Creates a new [`BoundedDecompressionLayer`] with the given `max_decompressed_bytes` cap.
    pub fn new(max_decompressed_bytes: usize) -> Self {
        Self {
            max_decompressed_bytes,
            label: Arc::from("bounded-decompression"),
            observer: None,
        }
    }

    /// Sets the context label emitted in trace logs.
    pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
        self.label = label.into();
        self
    }

    /// Attaches an optional [`ShieldObserver`] invoked when a decompression bomb is aborted.
    pub fn with_observer(mut self, observer: Arc<dyn ShieldObserver>) -> Self {
        self.observer = Some(observer);
        self
    }
}

impl<S> Layer<S> for BoundedDecompressionLayer {
    type Service = BoundedDecompressionService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        BoundedDecompressionService {
            inner,
            max_decompressed_bytes: self.max_decompressed_bytes,
            label: Arc::clone(&self.label),
            observer: self.observer.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`BoundedDecompressionLayer`].
#[derive(Clone)]
pub struct BoundedDecompressionService<S> {
    inner: S,
    max_decompressed_bytes: usize,
    label: Arc<str>,
    observer: Option<Arc<dyn ShieldObserver>>,
}

fn wrap_decoder<R: AsyncRead + Send + Sync + 'static>(
    decoder: R,
    max_bytes: usize,
    observer: Option<Arc<dyn ShieldObserver>>,
) -> BoxBody<Bytes, DecompressionBodyError> {
    let limited = LimitedReader::new(decoder, max_bytes);
    let stream = ReaderStream::new(limited).map(|res| res.map(Frame::data));
    StreamBody::new(stream)
        .map_err(move |e: io::Error| {
            if is_decompression_limit_error(&e) {
                if let Some(obs) = &observer {
                    obs.on_decompression_limit_exceeded(max_bytes);
                }
                DecompressionBodyError::LimitExceeded { max: max_bytes }
            } else {
                DecompressionBodyError::Io(e)
            }
        })
        .boxed()
}

/// Future returned by [`BoundedDecompressionService`].
#[pin_project(project = BoundedDecompressionFutureProj)]
pub enum BoundedDecompressionFuture<F, RespBody> {
    /// Request passed `Content-Encoding` validation and was forwarded to the inner service.
    Allowed {
        /// Inner service future.
        #[pin]
        inner: F,
    },
    /// Request carried an unsupported, malformed, or stacked `Content-Encoding` header.
    Rejected {
        /// Ready `415 Unsupported Media Type` response.
        response: Option<Response<ShieldRespBody<RespBody>>>,
    },
}

impl<F, RespBody, E> Future for BoundedDecompressionFuture<F, RespBody>
where
    F: Future<Output = Result<Response<RespBody>, E>>,
{
    type Output = Result<Response<ShieldRespBody<RespBody>>, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            BoundedDecompressionFutureProj::Allowed { inner } => {
                let resp = std::task::ready!(inner.poll(cx))?;
                Poll::Ready(Ok(resp.map(ShieldRespBody::Allowed)))
            }
            BoundedDecompressionFutureProj::Rejected { response } => {
                let resp = response.take().unwrap_or_else(build_415_response);
                Poll::Ready(Ok(resp))
            }
        }
    }
}

fn build_415_response<RespBody>() -> Response<ShieldRespBody<RespBody>> {
    let mut resp = Response::new(ShieldRespBody::Rejected(Full::new(Bytes::from_static(
        b"Unsupported Content-Encoding",
    ))));
    *resp.status_mut() = StatusCode::UNSUPPORTED_MEDIA_TYPE;
    resp
}

impl<S, ReqBody, RespBody> Service<Request<ReqBody>> for BoundedDecompressionService<S>
where
    S: Service<Request<DecompressedReqBody<ReqBody>>, Response = Response<RespBody>>
        + Send
        + 'static,
    S::Future: Send + 'static,
    ReqBody: Body<Data = Bytes> + Send + Sync + Unpin + 'static,
    ReqBody::Error: Into<Box<dyn std::error::Error + Send + Sync>> + Send + 'static,
    RespBody: Body<Data = Bytes> + Send + 'static,
{
    type Response = Response<ShieldRespBody<RespBody>>;
    type Error = S::Error;
    type Future = BoundedDecompressionFuture<S::Future, RespBody>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        let is_grpc = req
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_grpc_content_type);

        let encoding = if is_grpc {
            None
        } else {
            match classify_request_content_encoding(req.headers()) {
                Ok(enc) => enc,
                Err(_) => {
                    tracing::warn!(
                        label = %self.label,
                        "Rejecting unsupported or stacked Content-Encoding header"
                    );
                    return BoundedDecompressionFuture::Rejected {
                        response: Some(build_415_response()),
                    };
                }
            }
        };

        let (mut parts, body) = req.into_parts();
        let active_encoding = match encoding {
            None => {
                return BoundedDecompressionFuture::Allowed {
                    inner: self.inner.call(Request::from_parts(
                        parts,
                        DecompressedReqBody::Passthrough(body),
                    )),
                };
            }
            Some(RequestContentEncoding::Identity) => {
                parts.headers.remove(CONTENT_ENCODING);
                return BoundedDecompressionFuture::Allowed {
                    inner: self.inner.call(Request::from_parts(
                        parts,
                        DecompressedReqBody::Passthrough(body),
                    )),
                };
            }
            Some(enc @ (RequestContentEncoding::Gzip | RequestContentEncoding::Brotli)) => enc,
        };

        let encoding_label = match active_encoding {
            RequestContentEncoding::Gzip => "gzip",
            RequestContentEncoding::Brotli => "br",
            RequestContentEncoding::Identity => unreachable!(),
        };
        tracing::trace!(
            label = %self.label,
            encoding = encoding_label,
            max_bytes = self.max_decompressed_bytes,
            "Decompressing incoming request body"
        );

        let body_stream = BodyStream::new(body);
        let data_stream = body_stream.filter_map(|r| {
            std::future::ready(match r {
                Ok(frame) => frame.into_data().ok().map(Ok),
                Err(e) => Some(Err(io::Error::other(e))),
            })
        });
        let body_reader = StreamReader::new(data_stream);

        let boxed = match active_encoding {
            RequestContentEncoding::Gzip => wrap_decoder(
                GzipDecoder::new(body_reader),
                self.max_decompressed_bytes,
                self.observer.clone(),
            ),
            RequestContentEncoding::Brotli => wrap_decoder(
                BrotliDecoder::new(body_reader),
                self.max_decompressed_bytes,
                self.observer.clone(),
            ),
            RequestContentEncoding::Identity => unreachable!(),
        };

        let mut new_req = Request::from_parts(parts, DecompressedReqBody::Decompressed(boxed));
        new_req.headers_mut().remove(CONTENT_ENCODING);
        new_req.headers_mut().remove(CONTENT_LENGTH);
        BoundedDecompressionFuture::Allowed {
            inner: self.inner.call(new_req),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_compression::tokio::write::GzipEncoder;
    use http_body_util::Full;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;
    use tower::{ServiceExt, service_fn};

    #[tokio::test]
    async fn test_bounded_decompression_allows_exact_cap_and_aborts_bomb() {
        struct CountingObs(AtomicUsize);
        impl ShieldObserver for CountingObs {
            fn on_decompression_limit_exceeded(&self, _max: usize) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let obs = Arc::new(CountingObs(AtomicUsize::new(0)));
        let svc = BoundedDecompressionLayer::new(64)
            .with_observer(obs.clone())
            .layer(service_fn(|mut req: Request<DecompressedReqBody<Full<Bytes>>>| async move {
                let data = req.body_mut().collect().await?.to_bytes();
                Ok::<_, DecompressionBodyError>(Response::new(Full::new(data)))
            }));

        // 1. Exact 64-byte payload succeeds
        let mut enc_ok = GzipEncoder::new(Vec::new());
        enc_ok.write_all(&[b'X'; 64]).await.unwrap();
        enc_ok.shutdown().await.unwrap();
        let req_ok = Request::builder()
            .header(CONTENT_ENCODING, "GZIP")
            .body(Full::new(Bytes::from(enc_ok.into_inner())))
            .unwrap();
        let resp_ok = svc.clone().oneshot(req_ok).await.unwrap();
        assert_eq!(resp_ok.into_body().collect().await.unwrap().to_bytes().len(), 64);

        // 2. 512-byte zip bomb aborts with LimitExceeded and triggers observer
        let mut enc_bomb = GzipEncoder::new(Vec::new());
        enc_bomb.write_all(&[b'A'; 512]).await.unwrap();
        enc_bomb.shutdown().await.unwrap();
        let req_bomb = Request::builder()
            .header(CONTENT_ENCODING, "gzip")
            .body(Full::new(Bytes::from(enc_bomb.into_inner())))
            .unwrap();
        let err = svc.oneshot(req_bomb).await.unwrap_err();
        assert!(matches!(
            err,
            DecompressionBodyError::LimitExceeded { max: 64 }
        ));
        assert_eq!(obs.0.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn test_accepts_coding_and_vary_helper() {
        assert!(accepts_coding("gzip, br", "gzip"));
        assert!(!accepts_coding("gzip;q=0, br", "gzip"));
        assert!(accepts_coding("gzip;q=0, br", "br"));
        assert!(!accepts_coding("gzip;q=NaN", "gzip"));
        assert!(!accepts_coding("gzip;q=1.5", "gzip"));
        assert!(!accepts_coding("gzip;q=bad", "gzip"));

        let mut hdrs = HeaderMap::new();
        append_vary_accept_encoding(&mut hdrs);
        append_vary_accept_encoding(&mut hdrs);
        assert_eq!(hdrs.get_all(VARY).iter().count(), 1);
    }

    #[tokio::test]
    async fn test_content_encoding_smuggling_rejected_with_415() {
        let svc = BoundedDecompressionLayer::new(64).layer(service_fn(
            |req: Request<DecompressedReqBody<Full<Bytes>>>| async move {
                assert!(req.headers().get(CONTENT_ENCODING).is_none());
                Ok::<_, DecompressionBodyError>(Response::new(Full::new(Bytes::from_static(b"ok"))))
            },
        ));

        for raw in ["deflate", "gzip, br", "zstd", "gzip, "] {
            let req = Request::builder()
                .header(CONTENT_ENCODING, raw)
                .body(Full::new(Bytes::new()))
                .unwrap();
            let resp = svc.clone().oneshot(req).await.unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "expected 415 for Content-Encoding: {raw}"
            );
        }

        // Dual header smuggling (`identity` + `gzip`) must fail closed with 415.
        let mut smuggled = Request::builder()
            .body(Full::new(Bytes::new()))
            .unwrap();
        smuggled
            .headers_mut()
            .append(CONTENT_ENCODING, HeaderValue::from_static("identity"));
        smuggled
            .headers_mut()
            .append(CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        assert_eq!(
            svc.clone().oneshot(smuggled).await.unwrap().status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );

        // Single `identity` passes through cleanly with header stripped.
        let id_req = Request::builder()
            .header(CONTENT_ENCODING, "identity")
            .body(Full::new(Bytes::from_static(b"plain")))
            .unwrap();
        assert_eq!(svc.oneshot(id_req).await.unwrap().status(), StatusCode::OK);
    }
}
