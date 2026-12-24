//! Body-aware Tower concurrency limiting with fail-fast `503 Service Unavailable`
//! load shedding.
//!
//! Run with:
//! `cargo run -p praeco-limits --features "tower" --example tower_concurrency`

use std::convert::Infallible;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::Full;
use praeco_limits::ConcurrencyLimitLayer;
use tower::{Layer, Service, ServiceExt};

#[derive(Clone)]
struct DemoBackend;

impl Service<Request<Full<Bytes>>> for DemoBackend {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _req: Request<Full<Bytes>>) -> Self::Future {
        std::future::ready(Ok(Response::new(Full::new(Bytes::from_static(b"hello")))))
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let svc = ConcurrencyLimitLayer::new(1)
        .with_label("demo-api")
        .with_load_shed(true)
        .layer(DemoBackend);

    let active_response = svc.clone().oneshot(Request::new(Full::new(Bytes::new()))).await?;
    println!("Request 1 status: {} (body still held)", active_response.status());

    let shed_response = svc.clone().oneshot(Request::new(Full::new(Bytes::new()))).await?;
    println!("Request 2 while body active: {}", shed_response.status());

    drop(active_response);
    let recovered = svc.oneshot(Request::new(Full::new(Bytes::new()))).await?;
    println!("Request 3 after body dropped: {}", recovered.status());

    Ok(())
}
