//! Streaming Gzip request decompression with hard zip-bomb byte cap.
//!
//! Run with:
//! `cargo run -p praeco-shield --all-features --example decompression_bomb_guard`

use async_compression::tokio::write::GzipEncoder;
use bytes::Bytes;
use http::{Request, Response, header::CONTENT_ENCODING};
use http_body_util::{BodyExt, Full};
use praeco_shield::{BoundedDecompressionLayer, DecompressedReqBody, DecompressionBodyError};
use tokio::io::AsyncWriteExt;
use tower::{Layer, ServiceExt, service_fn};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let svc = BoundedDecompressionLayer::new(64).layer(service_fn(
        |mut req: Request<DecompressedReqBody<Full<Bytes>>>| async move {
            let body = req.body_mut().collect().await?.to_bytes();
            Ok::<_, DecompressionBodyError>(Response::new(Full::new(body)))
        },
    ));

    // 1. Small compressed payload (32 bytes <= 64 byte cap) succeeds
    let mut enc_ok = GzipEncoder::new(Vec::new());
    enc_ok.write_all(&[b'A'; 32]).await?;
    enc_ok.shutdown().await?;
    let req_ok = Request::builder()
        .header(CONTENT_ENCODING, "gzip")
        .body(Full::new(Bytes::from(enc_ok.into_inner())))?;
    let resp_ok = svc.clone().oneshot(req_ok).await?;
    let decoded = resp_ok.into_body().collect().await?.to_bytes();
    println!("Valid gzip decoded length: {} bytes", decoded.len());

    // 2. Oversized compressed payload (1024 bytes > 64 byte cap) aborts immediately
    let mut enc_bomb = GzipEncoder::new(Vec::new());
    enc_bomb.write_all(&[b'Z'; 1024]).await?;
    enc_bomb.shutdown().await?;
    let req_bomb = Request::builder()
        .header(CONTENT_ENCODING, "gzip")
        .body(Full::new(Bytes::from(enc_bomb.into_inner())))?;
    let err = svc.oneshot(req_bomb).await.unwrap_err();
    println!("Decompression bomb aborted: {err}");
    Ok(())
}
