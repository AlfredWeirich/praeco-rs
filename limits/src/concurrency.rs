//! Body-aware Tower concurrency limiting middleware with fail-fast load shedding
//! (`503 Service Unavailable` + `Retry-After: 1`) and bounded wait-queue support.
//!
//! Unlike naive request-head concurrency limiters that release permits as soon as
//! response headers are returned, [`PermitBody`] retains the semaphore permit until
//! the entire response body stream is consumed or dropped — preventing slow or
//! streaming clients from bypassing concurrency quotas.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body::{Body, Frame, SizeHint};
use http_body_util::Full;
use pin_project::pin_project;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower::{Layer, Service};

/// Optional observability hook invoked when [`ConcurrencyLimitService`] rejects a
/// request due to load-shedding, a full wait queue, or a queue timeout.
pub trait ConcurrencyMetrics: Send + Sync + 'static {
    /// Called each time a request is rejected with `503 Service Unavailable`.
    fn on_rejected(&self);
}

/// Response body wrapper holding an [`OwnedSemaphorePermit`] until the inner body
/// stream completes (`None`), errors, or is dropped.
#[pin_project]
pub struct PermitBody<B> {
    #[pin]
    inner: B,
    permit: Option<OwnedSemaphorePermit>,
}

impl<B> PermitBody<B> {
    /// Wraps `inner` together with an active [`OwnedSemaphorePermit`].
    pub fn new(inner: B, permit: OwnedSemaphorePermit) -> Self {
        Self {
            inner,
            permit: Some(permit),
        }
    }

    /// Returns a shared reference to the inner body.
    pub fn get_ref(&self) -> &B {
        &self.inner
    }
}

impl<B: Body> Body for PermitBody<B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        let res = this.inner.poll_frame(cx);
        if matches!(&res, Poll::Ready(None) | Poll::Ready(Some(Err(_)))) {
            this.permit.take();
        }
        res
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Zero-allocation response body returned by [`ConcurrencyLimitService`], preserving
/// the inner body type `B` (wrapped in [`PermitBody`]) on allowed requests and
/// returning a static `503 Service Unavailable` body on rejections.
#[pin_project(project = ConcurrencyRespBodyProj)]
pub enum ConcurrencyRespBody<B> {
    /// Allowed response body retaining its semaphore permit until EOF/drop.
    Allowed(#[pin] PermitBody<B>),
    /// Short-circuit `503 Service Unavailable` rejection body.
    Rejected(#[pin] Full<Bytes>),
}

impl<B> Body for ConcurrencyRespBody<B>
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
            ConcurrencyRespBodyProj::Allowed(body) => body.poll_frame(cx),
            ConcurrencyRespBodyProj::Rejected(body) => body
                .poll_frame(cx)
                .map(|opt| opt.map(|res| match res {
                    Ok(frame) => Ok(frame),
                    Err(infallible) => match infallible {},
                })),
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

#[derive(Debug)]
struct QueueSlotGuard {
    queued: Arc<AtomicUsize>,
}

impl Drop for QueueSlotGuard {
    fn drop(&mut self) {
        self.queued.fetch_sub(1, Ordering::Release);
    }
}

fn build_503_response<B>() -> Response<ConcurrencyRespBody<B>> {
    let mut response = Response::new(ConcurrencyRespBody::Rejected(Full::new(
        Bytes::from_static(b"Service Unavailable"),
    )));
    *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, header::HeaderValue::from_static("1"));
    response
}

/// Tower [`Layer`] enforcing a maximum number of concurrent in-flight requests
/// (holding each permit until response body completion).
#[derive(Clone)]
pub struct ConcurrencyLimitLayer {
    semaphore: Arc<Semaphore>,
    label: Arc<str>,
    load_shed: bool,
    queue_timeout: Option<Duration>,
    max_queue_size: Option<usize>,
    queued_requests: Arc<AtomicUsize>,
    metrics: Option<Arc<dyn ConcurrencyMetrics>>,
}

impl fmt::Debug for ConcurrencyLimitLayer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcurrencyLimitLayer")
            .field("label", &self.label)
            .field("available_permits", &self.semaphore.available_permits())
            .field("load_shed", &self.load_shed)
            .field("queue_timeout", &self.queue_timeout)
            .field("max_queue_size", &self.max_queue_size)
            .finish()
    }
}

impl ConcurrencyLimitLayer {
    /// Creates a new [`ConcurrencyLimitLayer`] with fail-fast load-shedding enabled
    /// (`load_shed = true`) and a bounded default wait queue if load-shedding is disabled.
    pub fn new(max_requests: usize) -> Self {
        let default_queue_cap = max_requests.saturating_mul(4).clamp(64, 4096);
        Self {
            semaphore: Arc::new(Semaphore::new(max_requests)),
            label: Arc::from("concurrency"),
            load_shed: true,
            queue_timeout: None,
            max_queue_size: Some(default_queue_cap),
            queued_requests: Arc::new(AtomicUsize::new(0)),
            metrics: None,
        }
    }

    /// Sets the context label used in tracing warnings.
    pub fn with_label(mut self, label: impl Into<Arc<str>>) -> Self {
        self.label = label.into();
        self
    }

    /// Controls fail-fast load shedding (`true` -> immediate `503`, `false` -> bounded queue).
    pub fn with_load_shed(mut self, load_shed: bool) -> Self {
        self.load_shed = load_shed;
        self
    }

    /// Sets an optional timeout while waiting in the queue when `load_shed == false`.
    pub fn with_queue_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.queue_timeout = timeout;
        self
    }

    /// Sets an upper bound on waiting requests when `load_shed == false` (`None` = unbounded).
    pub fn with_queue_limit(mut self, max_queue_size: Option<usize>) -> Self {
        self.max_queue_size = max_queue_size;
        self
    }

    /// Attaches an optional [`ConcurrencyMetrics`] observer.
    pub fn with_metrics(mut self, metrics: Arc<dyn ConcurrencyMetrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Returns the number of currently available concurrency permits.
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }
}

impl<S> Layer<S> for ConcurrencyLimitLayer {
    type Service = ConcurrencyLimitService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ConcurrencyLimitService {
            inner,
            semaphore: self.semaphore.clone(),
            label: self.label.clone(),
            load_shed: self.load_shed,
            queue_timeout: self.queue_timeout,
            max_queue_size: self.max_queue_size,
            queued_requests: self.queued_requests.clone(),
            metrics: self.metrics.clone(),
        }
    }
}

/// Tower [`Service`] produced by [`ConcurrencyLimitLayer`].
#[derive(Clone)]
pub struct ConcurrencyLimitService<S> {
    inner: S,
    semaphore: Arc<Semaphore>,
    label: Arc<str>,
    load_shed: bool,
    queue_timeout: Option<Duration>,
    max_queue_size: Option<usize>,
    queued_requests: Arc<AtomicUsize>,
    metrics: Option<Arc<dyn ConcurrencyMetrics>>,
}

impl<S> ConcurrencyLimitService<S> {
    /// Returns the number of currently available concurrency permits.
    pub fn available_permits(&self) -> usize {
        self.semaphore.available_permits()
    }
}

type AcquireFuture = Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, ()>> + Send>>;

/// Future returned by [`ConcurrencyLimitService`].
#[pin_project(project = ConcurrencyLimitFutureProj)]
pub enum ConcurrencyLimitFuture<F, S, ReqBody, RespBody> {
    /// Request acquired a permit and is being served by `inner`.
    Processing {
        /// Inner service future.
        #[pin]
        inner: F,
        /// Active concurrency permit transferred into [`PermitBody`] once headers arrive.
        permit: Option<OwnedSemaphorePermit>,
    },
    /// Request is waiting in the bounded queue for a semaphore permit.
    Waiting {
        /// Permit acquisition task (with optional timeout and queue slot guard).
        #[pin]
        acquire_task: AcquireFuture,
        /// Deferred incoming request.
        req: Option<Request<ReqBody>>,
        /// Cloned inner service invoked once a permit is obtained.
        inner: S,
        /// Context label for logging.
        label: Arc<str>,
        /// Optional rejection metrics hook.
        metrics: Option<Arc<dyn ConcurrencyMetrics>>,
    },
    /// Permit acquired; polling the cloned inner service for readiness before `call`.
    ReadyToCall {
        /// Cloned inner service being polled ready.
        inner: S,
        /// Deferred request to dispatch once `inner.poll_ready` succeeds.
        req: Option<Request<ReqBody>>,
        /// Active concurrency permit transferred to `Processing` on dispatch.
        permit: Option<OwnedSemaphorePermit>,
    },
    /// Request was immediately rejected with `503 Service Unavailable`.
    Immediate {
        /// Ready `503` response.
        response: Option<Response<ConcurrencyRespBody<RespBody>>>,
    },
}

impl<S, ReqBody, RespBody> Service<Request<ReqBody>> for ConcurrencyLimitService<S>
where
    S: Service<Request<ReqBody>, Response = Response<RespBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqBody: Send + 'static,
    RespBody: Body<Data = Bytes> + Send + 'static,
{
    type Response = Response<ConcurrencyRespBody<RespBody>>;
    type Error = S::Error;
    type Future = ConcurrencyLimitFuture<S::Future, S, ReqBody, RespBody>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqBody>) -> Self::Future {
        if let Ok(permit) = self.semaphore.clone().try_acquire_owned() {
            let fut = self.inner.call(req);
            return ConcurrencyLimitFuture::Processing {
                inner: fut,
                permit: Some(permit),
            };
        }

        if self.load_shed {
            if let Some(m) = &self.metrics {
                m.on_rejected();
            }
            tracing::warn!(label = %self.label, "Concurrency limit reached (load-shedding)");
            return ConcurrencyLimitFuture::Immediate {
                response: Some(build_503_response()),
            };
        }

        // Enforce optional bounded queue capacity before allocating a waiting future.
        let queue_guard = if let Some(max_q) = self.max_queue_size {
            let mut cur = self.queued_requests.load(Ordering::Acquire);
            loop {
                if cur >= max_q {
                    if let Some(m) = &self.metrics {
                        m.on_rejected();
                    }
                    tracing::warn!(
                        label = %self.label,
                        max_queue_size = max_q,
                        "Concurrency queue full; rejecting request"
                    );
                    return ConcurrencyLimitFuture::Immediate {
                        response: Some(build_503_response()),
                    };
                }
                match self.queued_requests.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            Some(QueueSlotGuard {
                queued: self.queued_requests.clone(),
            })
        } else {
            None
        };

        let sem = self.semaphore.clone();
        let acquire_task: AcquireFuture = if let Some(timeout_dur) = self.queue_timeout {
            Box::pin(async move {
                let _guard = queue_guard;
                match tokio::time::timeout(timeout_dur, sem.acquire_owned()).await {
                    Ok(Ok(p)) => Ok(p),
                    _ => Err(()),
                }
            })
        } else {
            Box::pin(async move {
                let _guard = queue_guard;
                sem.acquire_owned().await.map_err(|_| ())
            })
        };

        ConcurrencyLimitFuture::Waiting {
            acquire_task,
            req: Some(req),
            inner: self.inner.clone(),
            label: self.label.clone(),
            metrics: self.metrics.clone(),
        }
    }
}

impl<F, S, ReqBody, RespBody, E> Future for ConcurrencyLimitFuture<F, S, ReqBody, RespBody>
where
    F: Future<Output = Result<Response<RespBody>, E>>,
    S: Service<Request<ReqBody>, Response = Response<RespBody>, Future = F, Error = E> + Clone,
    RespBody: Body<Data = Bytes>,
{
    type Output = Result<Response<ConcurrencyRespBody<RespBody>>, E>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        loop {
            match self.as_mut().project() {
                ConcurrencyLimitFutureProj::Immediate { response } => {
                    let resp = response
                        .take()
                        .unwrap_or_else(build_503_response);
                    return Poll::Ready(Ok(resp));
                }
                ConcurrencyLimitFutureProj::Waiting {
                    acquire_task,
                    req,
                    inner,
                    label,
                    metrics,
                } => match acquire_task.poll(cx) {
                    Poll::Ready(Ok(permit)) => {
                        let Some(request) = req.take() else {
                            drop(permit);
                            return Poll::Ready(Ok(build_503_response()));
                        };
                        let svc = inner.clone();
                        self.set(ConcurrencyLimitFuture::ReadyToCall {
                            inner: svc,
                            req: Some(request),
                            permit: Some(permit),
                        });
                    }
                    Poll::Ready(Err(())) => {
                        if let Some(m) = metrics {
                            m.on_rejected();
                        }
                        tracing::warn!(label = %label, "Concurrency queue timeout; rejecting request");
                        return Poll::Ready(Ok(build_503_response()));
                    }
                    Poll::Pending => return Poll::Pending,
                },
                ConcurrencyLimitFutureProj::ReadyToCall { inner, req, permit } => {
                    match inner.poll_ready(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => {
                            drop(permit.take());
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(())) => {
                            let Some(request) = req.take() else {
                                drop(permit.take());
                                return Poll::Ready(Ok(build_503_response()));
                            };
                            let fut = inner.call(request);
                            let active_permit = permit.take();
                            self.set(ConcurrencyLimitFuture::Processing {
                                inner: fut,
                                permit: active_permit,
                            });
                        }
                    }
                }
                ConcurrencyLimitFutureProj::Processing { inner, permit } => {
                    return match inner.poll(cx) {
                        Poll::Ready(Ok(resp)) => {
                            let (parts, body) = resp.into_parts();
                            let wrapped = match permit.take() {
                                Some(p) => ConcurrencyRespBody::Allowed(PermitBody::new(body, p)),
                                None => ConcurrencyRespBody::Rejected(Full::new(Bytes::new())),
                            };
                            Poll::Ready(Ok(Response::from_parts(parts, wrapped)))
                        }
                        Poll::Ready(Err(err)) => {
                            drop(permit.take());
                            Poll::Ready(Err(err))
                        }
                        Poll::Pending => Poll::Pending,
                    };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::convert::Infallible;
    use tower::ServiceExt;

    #[derive(Clone)]
    struct EchoService;

    impl Service<Request<Full<Bytes>>> for EchoService {
        type Response = Response<Full<Bytes>>;
        type Error = Infallible;
        type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _req: Request<Full<Bytes>>) -> Self::Future {
            std::future::ready(Ok(Response::new(Full::new(Bytes::from_static(b"ok")))))
        }
    }

    #[tokio::test]
    async fn test_permit_held_until_response_body_dropped_and_load_sheds_with_503() {
        let layer = ConcurrencyLimitLayer::new(1).with_load_shed(true);
        let svc = layer.layer(EchoService);

        let resp1 = svc
            .clone()
            .oneshot(Request::new(Full::new(Bytes::new())))
            .await
            .unwrap();
        assert_eq!(resp1.status(), StatusCode::OK);

        // While resp1's body is still alive, a 2nd request is load-shed with 503
        let resp2 = svc
            .clone()
            .oneshot(Request::new(Full::new(Bytes::new())))
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp2.headers().get(header::RETRY_AFTER).unwrap(), "1");

        // Dropping resp1 releases the permit
        drop(resp1);
        let resp3 = svc
            .oneshot(Request::new(Full::new(Bytes::new())))
            .await
            .unwrap();
        assert_eq!(resp3.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_queued_request_polls_cloned_service_ready_before_call() {
        struct StrictReadyService {
            ready: bool,
        }

        impl Clone for StrictReadyService {
            fn clone(&self) -> Self {
                Self { ready: false }
            }
        }

        impl Service<Request<Full<Bytes>>> for StrictReadyService {
            type Response = Response<Full<Bytes>>;
            type Error = Infallible;
            type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

            fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
                self.ready = true;
                Poll::Ready(Ok(()))
            }

            fn call(&mut self, _req: Request<Full<Bytes>>) -> Self::Future {
                assert!(
                    self.ready,
                    "Tower contract violated: poll_ready must be called on clone before call"
                );
                self.ready = false;
                std::future::ready(Ok(Response::new(Full::new(Bytes::from_static(b"ok")))))
            }
        }

        let layer = ConcurrencyLimitLayer::new(1).with_load_shed(false);
        let mut svc = layer.layer(StrictReadyService { ready: false });

        // Hold the sole permit via resp1's body.
        let resp1 = svc
            .ready()
            .await
            .unwrap()
            .call(Request::new(Full::new(Bytes::new())))
            .await
            .unwrap();

        // Dispatch a second request that enters the `Waiting` queue.
        let mut svc2 = svc.clone();
        let queued = tokio::spawn(async move {
            svc2.ready()
                .await
                .unwrap()
                .call(Request::new(Full::new(Bytes::new())))
                .await
                .unwrap()
        });

        tokio::task::yield_now().await;
        drop(resp1);
        let resp2 = queued.await.expect("queued task must not panic");
        assert_eq!(resp2.status(), StatusCode::OK);
    }
}
