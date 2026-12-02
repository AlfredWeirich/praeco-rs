#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]
//! # Server Binary — Entry Point
//!
//! Launches Praeco via [`praeco_rs::run_cli_with_registry`] using an empty
//! [`ServiceRegistry`](praeco_rs::ServiceRegistry) (pure declarative `Config.toml` mode).
//!
//! Hybrid Rust applications that register custom in-process `WebRouter` or Tower/Tonic
//! handlers can call [`praeco_rs::run_cli_with_registry`] directly with a populated
//! [`ServiceRegistry`](praeco_rs::ServiceRegistry).

/// Use mimalloc as the global allocator for reduced contention
/// under heavy multi-threaded workloads (5–15% throughput gain).
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> Result<(), anyhow::Error> {
    praeco_rs::run_cli_with_registry(praeco_rs::ServiceRegistry::new())
}
