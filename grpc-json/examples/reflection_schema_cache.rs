//! Demonstrates `ReflectionSchemaCache` stale-while-revalidate fallback and
//! fail-closed TLS PEM validation.
//!
//! Run with:
//! `cargo run -p praeco-grpc-json --all-features --example reflection_schema_cache`

use std::sync::Arc;
use std::time::Duration;

use http::Uri;
use praeco_grpc_json::{
    DescriptorPool, PemInput, ReflectionClientConfig, ReflectionSchemaCache,
    fetch_descriptor_pool,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Stale-while-revalidate cache falls back to seeded pool when upstream is unreachable
    let seed = Arc::new(DescriptorPool::new());
    let cache = ReflectionSchemaCache::with_seed(Duration::ZERO, Arc::clone(&seed));
    let unreachable: Uri = "http://127.0.0.1:1".parse()?;
    let cfg = ReflectionClientConfig {
        connect_timeout: Duration::from_millis(50),
        request_timeout: Duration::from_millis(50),
        ..Default::default()
    };

    let resolved = cache.get_or_refresh(&unreachable, &cfg).await?;
    println!(
        "Stale-while-revalidate returned seeded pool: {}",
        Arc::ptr_eq(&resolved, &seed)
    );

    // 2. Fail-closed TLS validation rejects empty PEM immediately before network I/O
    let https_uri: Uri = "https://127.0.0.1:50051".parse()?;
    let bad_tls = ReflectionClientConfig {
        root_ca: Some(PemInput::from_bytes(Vec::new())),
        ..Default::default()
    };
    let err = fetch_descriptor_pool(&https_uri, &bad_tls).await.unwrap_err();
    println!("Fail-closed TLS check: {err}");
    Ok(())
}
