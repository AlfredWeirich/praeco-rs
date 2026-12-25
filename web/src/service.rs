//! Type-erased, `Clone + Send + Sync` Tower service wrapper.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use tower::Service;

/// Object-safe helper trait backing [`BoxCloneSyncService`].
pub trait CloneSyncService<R, U, E>: Send + Sync {
    /// Clones this boxed service dynamically.
    fn clone_box(&self) -> Box<dyn CloneSyncService<R, U, E>>;
    /// Polls service readiness.
    fn poll_ready_box(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), E>>;
    /// Invokes the service and returns a boxed `Send` future.
    fn call_box(&mut self, request: R) -> Pin<Box<dyn Future<Output = Result<U, E>> + Send>>;
}

impl<R, U, E, S> CloneSyncService<R, U, E> for S
where
    S: Service<R, Response = U, Error = E> + Clone + Send + Sync + 'static,
    S::Future: Send + 'static,
{
    fn clone_box(&self) -> Box<dyn CloneSyncService<R, U, E>> {
        Box::new(self.clone())
    }

    fn poll_ready_box(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), E>> {
        self.poll_ready(cx)
    }

    fn call_box(&mut self, request: R) -> Pin<Box<dyn Future<Output = Result<U, E>> + Send>> {
        Box::pin(self.call(request))
    }
}

/// A type-erased, `Clone + Send + Sync` Tower [`Service`].
///
/// Allows middleware pipelines and routers with heterogeneous concrete types to
/// be stored uniformly (e.g. inside registries, `ArcSwap`, or route tables) and
/// cloned cheaply across connections.
pub struct BoxCloneSyncService<T, U, E>(Box<dyn CloneSyncService<T, U, E>>);

impl<T, U, E> BoxCloneSyncService<T, U, E> {
    /// Boxes any `Clone + Send + Sync + 'static` Tower [`Service`].
    pub fn new<S>(inner: S) -> Self
    where
        S: Service<T, Response = U, Error = E> + Clone + Send + Sync + 'static,
        S::Future: Send + 'static,
    {
        Self(Box::new(inner))
    }
}

impl<T, U, E> Clone for BoxCloneSyncService<T, U, E> {
    fn clone(&self) -> Self {
        Self(self.0.clone_box())
    }
}

impl<T, U, E> Service<T> for BoxCloneSyncService<T, U, E> {
    type Response = U;
    type Error = E;
    type Future = Pin<Box<dyn Future<Output = Result<U, E>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), E>> {
        self.0.poll_ready_box(cx)
    }

    fn call(&mut self, request: T) -> Self::Future {
        self.0.call_box(request)
    }
}

/// Extension trait adding `.boxed_clone_sync()` to any compatible Tower [`Service`].
pub trait BoxCloneSyncServiceExt<T>: Service<T> {
    /// Converts `self` into a [`BoxCloneSyncService`].
    fn boxed_clone_sync(self) -> BoxCloneSyncService<T, Self::Response, Self::Error>
    where
        Self: Sized + Clone + Send + Sync + 'static,
        Self::Future: Send + 'static;
}

impl<R, S: Service<R>> BoxCloneSyncServiceExt<R> for S {
    fn boxed_clone_sync(self) -> BoxCloneSyncService<R, Self::Response, Self::Error>
    where
        Self: Sized + Clone + Send + Sync + 'static,
        Self::Future: Send + 'static,
    {
        BoxCloneSyncService::new(self)
    }
}

/// Minimal zero-dependency `tower::Service` adapter wrapping an async closure
/// (avoiding `tower/util`, which pulls in `tokio` and `tracing`).
#[derive(Clone, Copy, Debug)]
pub struct ServiceFn<T>(T);

/// Returns a new [`ServiceFn`] wrapping the given closure.
#[must_use]
pub const fn service_fn<T>(f: T) -> ServiceFn<T> {
    ServiceFn(f)
}

impl<T, F, Request, R, E> Service<Request> for ServiceFn<T>
where
    T: FnMut(Request) -> F,
    F: Future<Output = Result<R, E>>,
{
    type Response = R;
    type Error = E;
    type Future = F;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request) -> Self::Future {
        (self.0)(req)
    }
}

