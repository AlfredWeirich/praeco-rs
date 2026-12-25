//! Demonstrates `WebRouter` with compile-time-safe `State<S>`, `FromRef<T>`
//! sub-state injection, and Tower `ServiceExt::oneshot` execution — with zero
//! dependency on `praeco-rs`, `hyper`, or `rustls`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Empty, Full};
use praeco_web::{FromRef, Json, Path, State, WebBody, WebError, WebRouter};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;

#[derive(Clone)]
struct AppState {
    service_name: Arc<str>,
    hits: Arc<AtomicU64>,
}

impl FromRef<AppState> for Arc<AtomicU64> {
    fn from_ref(input: &AppState) -> Self {
        Arc::clone(&input.hits)
    }
}

#[derive(Deserialize)]
struct CreateNote {
    title: String,
}

#[derive(Serialize)]
struct NoteResponse {
    id: u64,
    service: String,
    title: String,
    total_hits: u64,
}

async fn health(State(hits): State<Arc<AtomicU64>>) -> String {
    let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
    format!("ok (hits={n})")
}

async fn create_note(
    State(app): State<AppState>,
    Path(id): Path<u64>,
    Json(payload): Json<CreateNote>,
) -> (StatusCode, Json<NoteResponse>) {
    let total_hits = app.hits.fetch_add(1, Ordering::SeqCst) + 1;
    (
        StatusCode::CREATED,
        Json(NoteResponse {
            id,
            service: app.service_name.to_string(),
            title: payload.title,
            total_hits,
        }),
    )
}

fn empty_req(method: Method, uri: &str) -> Result<Request<WebBody>, http::Error> {
    Request::builder()
        .method(method)
        .uri(uri)
        .body(Empty::<Bytes>::new().map_err(WebError::from).boxed())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state = AppState {
        service_name: Arc::from("notes-api"),
        hits: Arc::new(AtomicU64::new(0)),
    };

    let svc = WebRouter::new()
        .get("/healthz", health)?
        .post("/notes/{id}", create_note)?
        .with_state(state)
        .into_service();

    let res = svc.clone().oneshot(empty_req(Method::GET, "/healthz")?).await?;
    println!(
        "GET /healthz -> {} {}",
        res.status(),
        String::from_utf8_lossy(&res.collect().await?.to_bytes())
    );

    let post_req = Request::builder()
        .method(Method::POST)
        .uri("/notes/42")
        .body(
            Full::new(Bytes::from_static(br#"{"title":"Modular Praeco"}"#))
                .map_err(WebError::from)
                .boxed(),
        )?;
    let res = svc.oneshot(post_req).await?;
    println!(
        "POST /notes/42 -> {} {}",
        res.status(),
        String::from_utf8_lossy(&res.collect().await?.to_bytes())
    );

    Ok(())
}

