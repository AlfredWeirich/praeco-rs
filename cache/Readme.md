# `praeco-cache`

[![Crates.io](https://img.shields.io/crates/v/praeco-cache.svg)](https://crates.io/crates/praeco-cache)
[![Docs.rs](https://docs.rs/praeco-cache/badge.svg)](https://docs.rs/praeco-cache)
[![License](https://img.shields.io/crates/l/praeco-cache.svg)](https://github.com/AlfredWeirich/praeco-rs/blob/main/LICENSE-MIT)

Protocol-agnostic, zero-HTTP async caching primitives extracted from [`praeco-rs`](https://github.com/AlfredWeirich/praeco-rs): cancellation-safe [`Singleflight`] request coalescing and O(1) lock-free [`GenerationFences`] for bounded-memory cache invalidation.

### Who Should Use This — and What For?

- **Reverse proxies, API gateways, and BFF services**: Eliminate cache stampedes / thundering herds on hot cache misses with [`Singleflight`] so 1,000 simultaneous requests trigger only **one** upstream call, while safely cancelling the upstream call if every caller disconnects.
- **Multi-tenant or namespaced caches (`moka`, `dashmap`, Redis/Dragonfly L1+L2)**: Embed [`GenerationFences`] tokens (`(global_gen, namespace_gen)`) in cache keys to invalidate entire tenants or route groups in O(1) time without scanning the store or leaking memory when arbitrary namespace names are invalidated.
- **Database/RPC/auth metadata loaders (JWKS, OIDC discovery, reflection pools, feature flags)**: Coalesce concurrent cold fetches or refreshes using `Singleflight::work` or `Singleflight::work_with_input` with zero HTTP, Hyper, or Tower dependencies.

## Core Capabilities

| Module | Types | Purpose |
|--------|-------|---------|
| `singleflight` | `Singleflight<K, T>`, `CoalescedResult<T, I>`, `FlightAborted` | Cancellation-safe request coalescing: partial caller drops do not abort other waiters; dropping all waiters cancels the decoupled worker task via `CancellationToken`; worker panics isolate cleanly with `Err(FlightAborted)` and `Arc::ptr_eq`-guarded map cleanup. |
| `generation` | `GenerationFences`, `GenerationToken`, `DEFAULT_MAX_TRACKED_NAMESPACES` | O(1) lock-free `(global_gen, namespace_gen)` invalidation fences backed by `AtomicU64` + `DashMap`, with a strict cardinality cap (default `4096`) falling back to global invalidation on overflow. |

## Design Principles

- **Zero HTTP/framework coupling** — Depends only on `dashmap`, `thiserror`, `tokio` (`macros`, `rt`, `sync`), and `tokio-util`.
- **Zero-copy follower fallback (`work_with_input`)** — Only the leader consumes its `input`; followers receive their original `input` back in `CoalescedResult::Follower(result, input)` in case the leader's result turns out not to be shareable (e.g. `Cache-Control: no-store`).
- **Fail-safe concurrency** — No `DashMap` guard is ever held across `.await`; panic-safe RAII drop guards guarantee keys never leak.

## Quickstart

```toml
[dependencies]
praeco-cache = "0.1"
```

```rust
use praeco_cache::{GenerationFences, Singleflight};

# #[tokio::main]
# async fn main() -> Result<(), praeco_cache::FlightAborted> {
let singleflight: Singleflight<String, String> = Singleflight::new();
let fences = GenerationFences::new();

let gen_token = fences.current("orders");
let cache_key = format!("orders:{}:{}:/items/42", gen_token.0, gen_token.1);

let (payload, shared) = singleflight
    .work(cache_key, || async { r#"{"id":42}"#.to_string() })
    .await?;

assert_eq!(payload, r#"{"id":42}"#);
assert!(!shared);

// O(1) invalidation of the entire "orders" namespace:
fences.invalidate_namespace("orders");
assert_ne!(fences.current("orders"), gen_token);
# Ok(())
# }
```

## Runnable Examples

```bash
cargo run -p praeco-cache --example singleflight_coalescing
cargo run -p praeco-cache --example generation_fences
```

## License

Dual-licensed under `MIT OR Apache-2.0`.

